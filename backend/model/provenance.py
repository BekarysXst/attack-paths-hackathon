"""Minimal sufficient sets of weaknesses (why-provenance over a monotone attack graph).

Every state «attacker controls node N as user/admin» keeps an antichain of minimal weakness sets
that are enough to reach it. Sets are integer bit masks. A move combines the reasons for controlling
the source node with the reasons for having learned the key or password it needs, so an attack may
branch: take a key on one node, use it from another. A set that contains another sufficient set is
absorbed, therefore cycles, detours and reordered steps disappear without special cases, and the
fixed point is complete: every minimal set is found unless the operation limit is hit.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from heapq import heappop, heappush

from backend.model.edges import AttackGraph, Edge, State, Token


@dataclass(frozen=True, slots=True)
class ProvenanceResult:
    masks: tuple[int, ...]
    aborted: bool


def goal_reachable(
    edges: Sequence[Edge], graph: AttackGraph, start: State, goal_node: str, need_admin: bool
) -> bool:
    """Cheap yes/no closure without enumerating explanations."""
    user, admin, tokens = _closure(edges, graph, start)
    del tokens
    return goal_node in admin or (not need_admin and goal_node in user)


def _closure(
    edges: Sequence[Edge], graph: AttackGraph, start: State
) -> tuple[set[str], set[str], set[Token]]:
    user: set[str] = {start[0]}
    admin: set[str] = {start[0]} if start[1] == "admin" else set()
    tokens: set[Token] = set()
    pending = list(edges)
    changed = True
    while changed:
        changed = False
        for token, holders in graph.holders.items():
            if token not in tokens and any(
                h.node_id in (admin if h.needs_admin else user) for h in holders
            ):
                tokens.add(token)
                changed = True
        rest: list[Edge] = []
        for edge in pending:
            if edge.from_node in (admin if edge.from_admin else user) and (
                edge.token is None or edge.token in tokens
            ):
                node, priv = edge.to_state
                if node not in user or (priv == "admin" and node not in admin):
                    user.add(node)
                    if priv == "admin":
                        admin.add(node)
                    changed = True
            else:
                rest.append(edge)
        pending = rest
    return user, admin, tokens


def _shrink_to_minimal(
    edges: Sequence[Edge], graph: AttackGraph, start: State, goal_node: str, need_admin: bool
) -> set[str]:
    """One minimal weakness set of a reachable goal: drop every weakness that is not needed."""
    left = {e.mech for e in edges}
    for mech in sorted(left):
        smaller = [e for e in edges if e.mech in left and e.mech != mech]
        if goal_reachable(smaller, graph, start, goal_node, need_admin):
            left.discard(mech)
    return left


_Key = tuple[str, object, str]  # ("node", node, privilege) or ("token", token, "")


def minimal_weakness_sets(
    edges: Sequence[Edge],
    graph: AttackGraph,
    mech_bit: dict[str, int],
    start: State,
    goal_node: str,
    need_admin: bool,
    max_operations: int,
) -> ProvenanceResult:
    """Compute all minimal weakness sets sufficient for the goal.

    Sets are settled from the smallest to the largest. A set can only be absorbed by a smaller one,
    so everything found before the limit is final: a cut-off list is a true lower bound. A yes/no
    closure runs first, therefore an empty answer is always exact, even under the limit.
    """
    if not goal_reachable(edges, graph, start, goal_node, need_admin):
        return ProvenanceResult(masks=(), aborted=False)

    # Networks and ports do not matter for sufficiency: keep one rule per (weakness, source).
    rules = sorted(
        {(e.mech, e.from_node, e.from_admin, e.to_state, e.token) for e in edges},
        key=lambda r: (r[0], r[1]),
    )
    by_source: dict[_Key, list[tuple[_Key | None, _Key, int]]] = {}
    by_token: dict[_Key, list[tuple[_Key, _Key, int]]] = {}
    for mech, from_node, from_admin, (to_node, to_priv), needed in rules:
        source: _Key = ("node", from_node, "admin" if from_admin else "user")
        target: _Key = ("node", to_node, to_priv)
        token: _Key | None = None if needed is None else ("token", needed, "")
        by_source.setdefault(source, []).append((token, target, mech_bit[mech]))
        if token is not None:
            by_token.setdefault(token, []).append((source, target, mech_bit[mech]))
    learned: dict[_Key, list[_Key]] = {}
    for held, holders in graph.holders.items():
        for holder in holders:
            place: _Key = ("node", holder.node_id, "admin" if holder.needs_admin else "user")
            learned.setdefault(place, []).append(("token", held, ""))

    goal: _Key = ("node", goal_node, "admin" if need_admin else "user")
    settled: dict[_Key, list[int]] = {goal: []}
    done = settled[goal]
    heap: list[tuple[int, int, _Key, int]] = []
    queued: set[tuple[_Key, int]] = set()
    operations = 0

    def push(key: _Key, mask: int) -> None:
        if (key, mask) not in queued:
            queued.add((key, mask))
            heappush(heap, (mask.bit_count(), len(queued), key, mask))

    push(("node", start[0], start[1]), 0)
    aborted = False
    while heap:
        _, _, key, mask = heappop(heap)
        chain = settled.setdefault(key, [])
        operations += 1 + len(chain) + len(done)
        if operations > max_operations:
            aborted = True
            break
        # Whatever contains a finished explanation cannot lead to another minimal one.
        if any(m & mask == m for m in done) or any(m & mask == m for m in chain):
            continue
        chain.append(mask)
        if key == goal:
            continue
        kind, name, priv = key
        if kind == "token":
            for source, target, bit in by_token.get(key, ()):
                others = settled.get(source, ())
                operations += len(others)
                for other in others:
                    push(target, mask | other | bit)
            continue
        if priv == "admin":
            push(("node", name, "user"), mask)
        for token_key in learned.get(key, ()):
            push(token_key, mask)
        for token, target, bit in by_source.get(key, ()):
            if token is None:
                push(target, mask | bit)
                continue
            others = settled.get(token, ())
            operations += len(others)
            for other in others:
                push(target, mask | other | bit)

    if aborted and not done:
        names = _shrink_to_minimal(edges, graph, start, goal_node, need_admin)
        done.append(sum(mech_bit[name] for name in names))
    return ProvenanceResult(masks=tuple(sorted(done)), aborted=aborted)


__all__ = ["ProvenanceResult", "goal_reachable", "minimal_weakness_sets"]
