"""Deterministic attack-path and complexity evaluation engine (SPEC 5, 5.1).

A path is a minimal set of weaknesses that is enough to reach the goal: remove any one of them and
the goal is no longer reachable. Keys, passwords and stored credentials learned on one controlled
node may be used from any other controlled node.

Invariants:
- Zero network, database, filesystem or wall-clock calls.
- Zero hardcoded node names, addresses or expected path counts.
- Confirmed, conditional and insufficient-data results are never mixed.
- Duplicate facts, cycles, detours and step order do not multiply paths; a shared action is counted
  once (SPEC 5.1: 2+1+3=6, not 8).
- Weights change scores and order only, never which paths exist.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

from backend.contracts.common import AccessLevel, PathStatus, SnapshotCompleteness
from backend.contracts.config_schemas import InventoryConfig, WeightsConfig
from backend.contracts.domain import (
    ActionCostItem,
    AttackPath,
    ConditionItem,
    Fact,
    ModelEvaluationResult,
)
from backend.model.edges import AttackGraph, Edge, Holder, State, build_attack_graph
from backend.model.facts_index import build_index
from backend.model.provenance import goal_reachable, minimal_weakness_sets

DEFAULT_MAX_OPERATIONS = 25_000_000


@dataclass(frozen=True, slots=True)
class _RouteStep:
    edge: Edge
    holder: Holder | None


def compute_complexity_score(
    actions: Sequence[ActionCostItem],
) -> tuple[int, list[ActionCostItem]]:
    """Sum action weights over unique `step_key` items (no double counting, SPEC 5.1)."""
    unique: dict[str, ActionCostItem] = {}
    for item in actions:
        unique.setdefault(item.step_key, item)
    items = list(unique.values())
    return sum(item.weight for item in items), items


def combine_joint_branches(
    branches: Sequence[Sequence[ActionCostItem]],
) -> tuple[int, list[ActionCostItem]]:
    """Combine mandatory AND-branches without double-counting shared actions (SPEC 5.1, T06)."""
    return compute_complexity_score([item for branch in branches for item in branch])


def _plan_route(
    mechs: frozenset[str],
    edges: Sequence[Edge],
    graph: AttackGraph,
    start: State,
    goal_node: str,
) -> list[_RouteStep]:
    """Order the weaknesses of one path into a readable, causally valid sequence of moves."""
    pending = set(mechs)
    usable = [e for e in edges if e.mech in mechs]
    controlled: dict[str, bool] = {start[0]: start[1] == "admin"}
    order: list[str] = [start[0]]
    route: list[_RouteStep] = []

    def find_holder(edge: Edge) -> Holder | None:
        assert edge.token is not None
        ready = [
            h
            for h in graph.holders.get(edge.token, ())
            if h.node_id in controlled and (controlled[h.node_id] or not h.needs_admin)
        ]
        ready.sort(key=lambda h: (h.node_id != edge.from_node, order.index(h.node_id)))
        return ready[0] if ready else None

    needed_tokens = {e.token for e in usable if e.token is not None}
    token_nodes = {h.node_id for t in needed_tokens for h in graph.holders.get(t, ())}

    while pending:
        options: list[tuple[tuple[object, ...], Edge, Holder | None]] = []
        for edge in usable:
            if edge.mech not in pending or edge.from_node not in controlled:
                continue
            if edge.from_admin and not controlled[edge.from_node]:
                continue
            holder = find_holder(edge) if edge.token is not None else None
            if edge.token is not None and holder is None:
                continue
            rank: tuple[object, ...] = (
                edge.to_state[0] == goal_node,  # the goal is always the last move
                len(edge.missing),
                holder is not None and holder.node_id != edge.from_node,  # avoid needless carrying
                edge.from_node != order[-1],  # keep a chain when the model allows it
                edge.to_state[0] not in token_nodes,  # collect keys before using them
                edge.key,
            )
            options.append((rank, edge, holder))
        if not options:
            break
        _, edge, holder = min(options, key=lambda item: item[0])
        route.append(_RouteStep(edge, holder))
        pending.discard(edge.mech)
        node, priv = edge.to_state
        if node not in controlled:
            order.append(node)
        controlled[node] = controlled.get(node, False) or priv == "admin"
    return route


def _step_condition(step: _RouteStep) -> ConditionItem:
    edge, holder = step.edge, step.holder
    children = [p.to_condition() for p in edge.premises]
    if holder is not None and not any(c.id == holder.premise.id for c in children):
        children.insert(1, holder.premise.to_condition())
    sources = {c.source for c in children}
    fact_ids = sorted({fid for c in children for fid in c.fact_ids})
    return ConditionItem(
        id=f"and-{edge.key}",
        kind="and_group",
        label=f"И: {edge.title}",
        fact_ids=fact_ids,
        source="mixed" if len(sources) > 1 else children[0].source,
        is_simulation=any(c.is_simulation for c in children),
        satisfied=edge.confirmed,
        missing_reason="; ".join(edge.missing) if edge.missing else None,
        children=children,
    )


def _step_action(step: _RouteStep, weights: WeightsConfig) -> ActionCostItem:
    edge, holder = step.edge, step.holder
    spec = weights.actions.get(edge.action_id)
    if spec is None:
        raise ValueError(f"Неизвестное действие '{edge.action_id}' отсутствует в weights.yaml")
    return ActionCostItem(
        action_id=edge.action_id,
        title=spec.title,
        weight=spec.weight,
        rationale=spec.rationale,
        step_key=edge.key,
        from_node=edge.from_node,
        to_node=edge.to_state[0],
        network=edge.network,
        port=edge.port,
        carried_kind=edge.token[0] if edge.token is not None else None,
        carried_id=edge.token[1] if edge.token is not None else None,
        carried_from_node=holder.node_id if holder is not None else None,
    )


_CARRIED_NAME = {
    "ssh_key": "ключ получен",
    "password": "пароль узнан",
    "stored_credential": "учётные данные получены",
}


def _step_text(step: _RouteStep) -> str:
    edge, holder = step.edge, step.holder
    if holder is None or edge.token is None or holder.node_id == edge.from_node:
        return edge.text
    return f"{edge.text} ({_CARRIED_NAME[edge.token[0]]} на {holder.node_id})"


def _path_id(goal_id: str, status: PathStatus, mechs: frozenset[str]) -> str:
    """The ID depends on the weaknesses only: re-routing or new weights do not rename a path."""
    canonical = f"{goal_id}|{status.value}|" + "|".join(sorted(mechs))
    return "P-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:10].upper()


def _materialize_path(
    *,
    goal_id: str,
    target_node: str,
    access_level: AccessLevel,
    status: PathStatus,
    mechs: frozenset[str],
    route: list[_RouteStep],
    start_node: str,
    weights: WeightsConfig,
) -> AttackPath:
    path_id = _path_id(goal_id, status, mechs)

    nodes = [start_node]
    for step in route:
        if step.edge.to_state[0] not in nodes:
            nodes.append(step.edge.to_state[0])

    score, actions = compute_complexity_score([_step_action(s, weights) for s in route])
    conditions = [_step_condition(s) for s in route]
    missing = sorted({m for s in route for m in s.edge.missing})
    uses_sim = any(c.is_simulation for c in conditions)
    uses_manual = any(child.source == "manual" for c in conditions for child in c.children)

    prefix = "Условный путь" if status == PathStatus.CONDITIONAL else "Путь"
    if uses_sim:
        prefix += " [Имитация]"
    explanation = f"{prefix} ({' → '.join(nodes)}): {'; '.join(_step_text(s) for s in route)}."
    if missing:
        explanation += f" Не хватает подтверждений: {'; '.join(missing)}."

    return AttackPath(
        id=path_id,
        display_index=None,
        goal_id=goal_id,
        target_node=target_node,
        access_level=access_level,
        status=status,
        nodes_involved=nodes,
        required_conditions=conditions,
        fact_ids=sorted({fid for c in conditions for fid in c.fact_ids}),
        uses_manual_fact=uses_manual,
        uses_simulation=uses_sim,
        missing_confirmations=missing,
        actions=actions,
        complexity_score=score,
        explanation=explanation,
    )


def evaluate_model(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    facts: Sequence[Fact],
    goal_id: str,
    completeness: SnapshotCompleteness = SnapshotCompleteness.COMPLETE,
    mgmt_isolation_ok: bool = True,
    max_paths: int = 100,
    max_operations: int = DEFAULT_MAX_OPERATIONS,
) -> ModelEvaluationResult:
    """Evaluate all minimal confirmed and conditional attack paths deterministically."""
    goal = inventory.goal_map().get(goal_id)
    if goal is None:
        raise ValueError(f"Неизвестная цель '{goal_id}' отсутствует в inventory.yaml")

    start: State = (inventory.lab.start.node_id, inventory.lab.start.privilege)
    need_admin = goal.access_level == AccessLevel.ADMIN
    graph = build_attack_graph(build_index(inventory, facts))
    mech_names = sorted({e.mech for e in graph.edges})
    mech_bit = {name: 1 << i for i, name in enumerate(mech_names)}

    def names(mask: int) -> frozenset[str]:
        return frozenset(n for n, bit in mech_bit.items() if mask & bit)

    certain = [e for e in graph.edges if e.confirmed]
    confirmed = minimal_weakness_sets(
        certain, graph, mech_bit, start, goal.target_node, need_admin, max_operations
    )
    confirmed_masks = list(confirmed.masks)
    if len(certain) == len(graph.edges):
        conditional_masks: list[int] = []
        aborted = confirmed.aborted
    else:
        possible = minimal_weakness_sets(
            graph.edges, graph, mech_bit, start, goal.target_node, need_admin, max_operations
        )
        conditional_masks = [
            m for m in possible.masks if not any(c & m == c for c in confirmed.masks)
        ]
        aborted = confirmed.aborted or possible.aborted
        if confirmed.aborted:
            # A set missing from an unfinished list may still need no assumption at all.
            sure = [
                m
                for m in conditional_masks
                if goal_reachable(
                    [e for e in certain if mech_bit[e.mech] & m],
                    graph,
                    start,
                    goal.target_node,
                    need_admin,
                )
            ]
            confirmed_masks += sure
            conditional_masks = [m for m in conditional_masks if m not in sure]

    def build(masks: Sequence[int], edges: Sequence[Edge], status: PathStatus) -> list[AttackPath]:
        paths = []
        for mask in masks:
            mechs = names(mask)
            route = _plan_route(mechs, edges, graph, start, goal.target_node)
            paths.append(
                _materialize_path(
                    goal_id=goal.id,
                    target_node=goal.target_node,
                    access_level=goal.access_level,
                    status=status,
                    mechs=mechs,
                    route=route,
                    start_node=start[0],
                    weights=weights,
                )
            )
        return sorted(paths, key=lambda p: (p.complexity_score, p.id))

    confirmed_paths = build(confirmed_masks, certain, PathStatus.CONFIRMED)
    conditional_paths = build(conditional_masks, graph.edges, PathStatus.CONDITIONAL)
    found_confirmed, found_conditional = len(confirmed_paths), len(conditional_paths)
    truncated = aborted or found_confirmed > max_paths or found_conditional > max_paths
    shown_confirmed = confirmed_paths[:max_paths]
    for number, path in enumerate(shown_confirmed, start=1):
        path.display_index = number

    notes: list[str] = []
    if completeness != SnapshotCompleteness.COMPLETE:
        notes.append(
            f"Снимок неполный ({completeness.value}): вывод об отсутствии путей недоступен."
        )
    if not mgmt_isolation_ok:
        notes.append(
            "Нарушена изоляция служебной сети mgmt: стенд не соответствует заявленной конфигурации."
        )
    if aborted:
        notes.append(
            f"Превышен лимит расчёта модели ({max_operations} операций): "
            f"найдено не менее {found_confirmed} путей."
        )
    elif truncated:
        notes.append(
            f"Показано {len(shown_confirmed)} из {found_confirmed} найденных подтверждённых путей."
        )

    return ModelEvaluationResult(
        goal_id=goal.id,
        target_node=goal.target_node,
        access_level=goal.access_level,
        rules_version=inventory.rules_version,
        weights_version=weights.weights_version,
        complete_search=(
            not aborted and completeness == SnapshotCompleteness.COMPLETE and mgmt_isolation_ok
        ),
        truncated=truncated,
        count_lower_bound_only=aborted,
        confirmed_paths=shown_confirmed,
        conditional_paths=conditional_paths[:max_paths],
        found_confirmed_count=found_confirmed,
        found_conditional_count=found_conditional,
        confirmed_path_ids=[p.id for p in confirmed_paths],
        conditional_path_ids=[p.id for p in conditional_paths],
        evaluation_notes=notes,
    )


__all__ = [
    "DEFAULT_MAX_OPERATIONS",
    "combine_joint_branches",
    "compute_complexity_score",
    "evaluate_model",
    "goal_reachable",
]


def path_ids_open_before(
    *,
    inventory: InventoryConfig,
    before: Sequence[Fact],
    now: Sequence[Fact],
    goal_id: str,
    max_operations: int = DEFAULT_MAX_OPERATIONS,
) -> set[str]:
    """Confirmed paths of `now` that need nothing but moves already possible in `before`.

    Nodes report one after another. When a shorter way closes first, a longer one that was always
    there becomes minimal for a moment; it is not a path that the last change has opened. Ports are
    ignored, so a service that moved to another port does not count as a new move either.
    """
    goal = inventory.goal_map()[goal_id]
    old = build_attack_graph(build_index(inventory, before))
    new = build_attack_graph(build_index(inventory, now))

    def move(e: Edge) -> tuple[object, ...]:
        return e.mech, e.from_node, e.from_admin, e.to_state, e.token, e.network

    old_moves = {move(e) for e in old.edges if e.confirmed}
    edges = [e for e in new.edges if e.confirmed and move(e) in old_moves]
    graph = AttackGraph(edges=edges, holders={})
    for token, holders in new.holders.items():
        places = {(h.node_id, h.needs_admin) for h in old.holders.get(token, [])}
        graph.holders[token] = [h for h in holders if (h.node_id, h.needs_admin) in places]
    names = sorted({e.mech for e in edges})
    found = minimal_weakness_sets(
        edges,
        graph,
        {name: 1 << i for i, name in enumerate(names)},
        (inventory.lab.start.node_id, inventory.lab.start.privilege),
        goal.target_node,
        goal.access_level == AccessLevel.ADMIN,
        max_operations,
    )
    return {
        _path_id(
            goal.id,
            PathStatus.CONFIRMED,
            frozenset(name for i, name in enumerate(names) if mask & (1 << i)),
        )
        for mask in found.masks
    }
