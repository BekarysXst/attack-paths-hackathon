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

from backend.model.edges import AttackGraph, Edge, State, Token


@dataclass(frozen=True, slots=True)
class ProvenanceResult:
    masks: tuple[int, ...]
    aborted: bool


class _Limit(Exception):
    pass


def _insert(antichain: list[int], mask: int) -> bool:
    """Insert a mask keeping only minimal ones; return True when the antichain changed."""
    for existing in antichain:
        if existing & mask == existing:
            return False
    antichain[:] = [m for m in antichain if m & mask != mask]
    antichain.append(mask)
    return True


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


def minimal_weakness_sets(
    edges: Sequence[Edge],
    graph: AttackGraph,
    mech_bit: dict[str, int],
    start: State,
    goal_node: str,
    need_admin: bool,
    max_operations: int,
) -> ProvenanceResult:
    """Compute all minimal weakness sets sufficient for the goal."""
    user: dict[str, list[int]] = {start[0]: [0]}
    admin: dict[str, list[int]] = {start[0]: [0]} if start[1] == "admin" else {}
    tokens: dict[Token, list[int]] = {}
    # Networks and ports do not matter for sufficiency: keep one rule per (weakness, source).
    rules = sorted(
        {(e.mech, e.from_node, e.from_admin, e.to_state, e.token) for e in edges},
        key=lambda r: (r[0], r[1]),
    )
    operations = 0
    aborted = False

    def spend(amount: int) -> None:
        nonlocal operations
        operations += amount
        if operations > max_operations:
            raise _Limit

    # A rule is re-applied only when the reasons it is built from have changed.
    applied: dict[int, tuple[tuple[int, ...], tuple[int, ...]]] = {}
    try:
        changed = True
        while changed:
            changed = False
            for token, holders in graph.holders.items():
                chain = tokens.setdefault(token, [])
                for holder in holders:
                    source = admin if holder.needs_admin else user
                    for mask in tuple(source.get(holder.node_id, ())):
                        spend(1)
                        changed |= _insert(chain, mask)
            for number, rule in enumerate(rules):
                mech, from_node, from_admin, (to_node, to_priv), needed = rule
                source_masks = tuple((admin if from_admin else user).get(from_node, ()))
                if not source_masks:
                    continue
                token_masks = (0,) if needed is None else tuple(tokens.get(needed, ()))
                if applied.get(number) == (source_masks, token_masks):
                    continue
                applied[number] = (source_masks, token_masks)
                bit = mech_bit[mech]
                for source_mask in source_masks:
                    for token_mask in token_masks:
                        spend(1)
                        mask = source_mask | token_mask | bit
                        if to_priv == "admin":
                            changed |= _insert(admin.setdefault(to_node, []), mask)
                        changed |= _insert(user.setdefault(to_node, []), mask)
    except _Limit:
        aborted = True

    reached = (admin if need_admin else user).get(goal_node, [])
    return ProvenanceResult(masks=tuple(sorted(reached)), aborted=aborted)


__all__ = ["ProvenanceResult", "goal_reachable", "minimal_weakness_sets"]
