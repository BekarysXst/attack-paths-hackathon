"""Minimal admissible remediation plan and read-only forecast (SPEC 6).

- Objective: fewest changes first, then fewest not-yet-approved ones, then lowest ops_cost.
- ops_cost of a change and path complexity are different quantities and are never mixed.
- Measures that break a mandatory operation or observability are never recommended. This is checked
  twice: by the catalog flags and by the network flows each operation needs.
- Every plan is verified by the full model on a changed copy of facts, so a bypass that was hidden
  behind a shorter path is found before anybody touches the stand.
- «Минимальный план» is claimed only after every smaller admissible set has been rejected.
- Nothing is executed (`AUTO_REMEDIATE=false`).
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from itertools import combinations

from backend.contracts.api import PlanPreviewResponse, RejectedMeasureInfo
from backend.contracts.common import AccessLevel, PlanOptimalityStatus, SnapshotCompleteness
from backend.contracts.config_schemas import (
    CatalogConfig,
    InventoryConfig,
    RemediationMeasureSpec,
    WeightsConfig,
)
from backend.contracts.domain import (
    ModelEvaluationResult,
    PlanForecast,
    RejectedSubsetCheck,
    RemediationPlan,
    Snapshot,
)
from backend.model.edges import State, build_attack_graph
from backend.model.engine import DEFAULT_MAX_OPERATIONS, evaluate_model
from backend.model.facts_index import build_index
from backend.model.provenance import goal_reachable
from backend.plans.effects import apply_measures_to_facts, broken_operations

_PROOF_ROWS = 64
_PROOF_ROW_OPERATIONS = 300_000
_MAX_MODEL_RUNS = 3000
_RESIDUAL_SHOWN = 5


def _evaluate(
    inventory: InventoryConfig,
    weights: WeightsConfig,
    snapshot: Snapshot,
    goal_id: str,
    measures: Sequence[RemediationMeasureSpec] = (),
    *,
    max_operations: int = DEFAULT_MAX_OPERATIONS,
) -> ModelEvaluationResult:
    return evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=apply_measures_to_facts(snapshot.facts, measures),
        goal_id=goal_id,
        completeness=snapshot.completeness,
        mgmt_isolation_ok=snapshot.mgmt_isolation_ok,
        max_operations=max_operations,
    )


def _broken_by(
    inventory: InventoryConfig, snapshot: Snapshot, measures: Sequence[RemediationMeasureSpec]
) -> list[str]:
    """Declared and computed damage to mandatory operations."""
    declared = {op for m in measures for op in m.breaks_operations}
    after = apply_measures_to_facts(snapshot.facts, measures)
    return sorted(declared | set(broken_operations(inventory, snapshot.facts, after)))


def _forecast(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    snapshot: Snapshot,
    goal_id: str,
    baseline: ModelEvaluationResult,
    measures: Sequence[RemediationMeasureSpec],
) -> tuple[PlanForecast, ModelEvaluationResult]:
    """Run the full model on a changed copy of facts."""
    after = _evaluate(inventory, weights, snapshot, goal_id, measures)
    before_ids = set(baseline.confirmed_path_ids)
    after_ids = set(after.confirmed_path_ids)
    # An unfinished list proves neither that a path is gone nor that it is new.
    gone = set() if after.count_lower_bound_only else before_ids - after_ids
    new = set() if baseline.count_lower_bound_only else after_ids - before_ids
    broken = _broken_by(inventory, snapshot, measures)
    blind = any(m.breaks_observability for m in measures)
    forecast = PlanForecast(
        baseline_confirmed_count=baseline.found_confirmed_count,
        baseline_conditional_count=baseline.found_conditional_count,
        predicted_confirmed_count=after.found_confirmed_count,
        predicted_conditional_count=after.found_conditional_count,
        eliminated_path_ids=sorted(gone),
        remaining_path_ids=sorted(before_ids & after_ids),
        newly_introduced_path_ids=sorted(new),
        affected_operations=sorted({s for m in measures for s in m.affected_services}),
        breaks_operations=broken,
        breaks_observability=blind,
        all_paths_eliminated=(
            after.found_confirmed_count == 0
            and after.found_conditional_count == 0
            and after.complete_search
        ),
        ops_safe=not broken and not blind,
    )
    return forecast, after


def _stable_plan_id(snapshot_id: str, goal_id: str, measure_ids: Sequence[str]) -> str:
    canonical = f"{snapshot_id}|{goal_id}|" + ",".join(sorted(measure_ids))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:10].upper()
    return f"PLAN-{digest}"


def check_plan_staleness(
    plan: RemediationPlan,
    *,
    latest_snapshot_id: str | None,
    current_manual_facts_version: int,
) -> tuple[bool, str | None]:
    """Detect whether the source snapshot or manual facts changed since plan calculation (T16)."""
    reasons: list[str] = []
    if latest_snapshot_id is not None and plan.source_snapshot_id != latest_snapshot_id:
        reasons.append(
            f"появился более новый снимок {latest_snapshot_id} "
            f"(план рассчитан по {plan.source_snapshot_id})"
        )
    if plan.source_manual_facts_version != current_manual_facts_version:
        reasons.append(
            f"изменилась версия ручных фактов "
            f"({plan.source_manual_facts_version} → {current_manual_facts_version})"
        )
    if reasons:
        return (
            True,
            "План устарел: " + "; ".join(reasons) + ". Требуется пересчёт на актуальном снимке.",
        )
    return False, None


def preview_remediation_plan(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    catalog: CatalogConfig,
    snapshot: Snapshot,
    measure_ids: Sequence[str],
    goal_id: str | None = None,
    latest_snapshot_id: str | None = None,
    current_manual_facts_version: int | None = None,
    extra_measures: Sequence[RemediationMeasureSpec] = (),
) -> PlanPreviewResponse:
    """Compute a read-only forecast for operator-selected measures (SPEC 6, T10, T16)."""
    goal = goal_id or snapshot.goal_id
    known = {m.id: m for m in (*catalog.measures, *extra_measures)}
    selected: list[RemediationMeasureSpec] = []
    for measure_id in dict.fromkeys(measure_ids):
        if measure_id not in known:
            raise ValueError("Указанная мера отсутствует в каталоге стенда")
        selected.append(known[measure_id])

    rejected: list[RejectedMeasureInfo] = []
    for measure in selected:
        broken = _broken_by(inventory, snapshot, [measure])
        if measure.breaks_observability:
            reason = "Нарушает наблюдаемость стенда (отключает контроль узла)"
        elif broken:
            reason = "Нарушает обязательные рабочие операции: " + ", ".join(broken)
        else:
            continue
        rejected.append(
            RejectedMeasureInfo(
                measure_id=measure.id,
                reason=reason,
                breaks_operations=broken,
                breaks_observability=measure.breaks_observability,
            )
        )

    forecast, after = _forecast(
        inventory=inventory,
        weights=weights,
        snapshot=snapshot,
        goal_id=goal,
        baseline=_evaluate(inventory, weights, snapshot, goal),
        measures=selected,
    )

    reasons: list[str] = []
    if latest_snapshot_id is not None and snapshot.id != latest_snapshot_id:
        reasons.append(f"исходный снимок {snapshot.id} заменён на {latest_snapshot_id}")
    if (
        current_manual_facts_version is not None
        and snapshot.manual_facts_version != current_manual_facts_version
    ):
        reasons.append(
            f"версия ручных фактов изменилась "
            f"({snapshot.manual_facts_version} → {current_manual_facts_version})"
        )

    return PlanPreviewResponse(
        source_snapshot_id=snapshot.id,
        stale=bool(reasons),
        stale_reason=(
            "Прогноз рассчитан по устаревшим данным: " + "; ".join(reasons) if reasons else None
        ),
        selected_measure_ids=[m.id for m in selected],
        forecast=forecast,
        rejected_measures=rejected,
        residual_paths=[*after.confirmed_paths, *after.conditional_paths][:_RESIDUAL_SHOWN],
        applied_to_lab=False,
    )


class _Search:
    """Exhaustive search over admissible measures in order of set size.

    A change never opens a path, so if a set leaves a path then every part of it does too. Each
    failed set is therefore grown to a largest set that still leaves a path (`_open_sets`), and all
    its parts are rejected later without running the model again. Limits are counted in operations,
    not in seconds: the same snapshot always gives the same plan.
    """

    def __init__(
        self,
        *,
        inventory: InventoryConfig,
        weights: WeightsConfig,
        snapshot: Snapshot,
        goal_id: str,
        measures: Sequence[RemediationMeasureSpec],
        budget: int,
        max_size: int | None,
    ) -> None:
        self.inventory, self.weights = inventory, weights
        self.snapshot, self.goal_id = snapshot, goal_id
        self.measures = sorted(measures, key=lambda m: (m.origin != "catalog", m.ops_cost, m.id))
        self._bit = {m.id: 1 << i for i, m in enumerate(self.measures)}
        self._open_sets: list[int] = []
        self._model_runs = 0
        self.budget = budget
        self.max_size = len(measures) if max_size is None else min(max_size, len(measures))
        self.checked = 0
        self.hit_limit = False
        self.rejected: list[RejectedSubsetCheck] = []
        self.rejected_total = 0
        goal = inventory.goal_map()[goal_id]
        self._start: State = (inventory.lab.start.node_id, inventory.lab.start.privilege)
        self._target = goal.target_node
        self._need_admin = goal.access_level == AccessLevel.ADMIN

    def closes_everything(self, measures: Sequence[RemediationMeasureSpec]) -> bool:
        """Yes/no answer that covers confirmed and conditional moves alike."""
        mask = self._mask(measures)
        if any(mask & known == mask for known in self._open_sets):
            return False
        if self._closed_by_model(measures):
            return True
        self._remember_open_set(measures)
        return False

    def _mask(self, measures: Sequence[RemediationMeasureSpec]) -> int:
        return sum(self._bit[m.id] for m in measures)

    def _closed_by_model(self, measures: Sequence[RemediationMeasureSpec]) -> bool:
        self._model_runs += 1
        facts = apply_measures_to_facts(self.snapshot.facts, measures)
        graph = build_attack_graph(build_index(self.inventory, facts))
        return not goal_reachable(graph.edges, graph, self._start, self._target, self._need_admin)

    def _remember_open_set(self, measures: Sequence[RemediationMeasureSpec]) -> None:
        """Add every measure that still leaves a path; whole groups are tried first."""
        grown = list(measures)
        taken = {m.id for m in measures}
        groups = [[m for m in self.measures if m.id not in taken]]
        while groups:
            group = groups.pop()
            if not group:
                continue
            if not self._closed_by_model([*grown, *group]):
                grown += group
            elif len(group) > 1:
                half = len(group) // 2
                groups += [group[half:], group[:half]]
        self._open_sets.append(self._mask(grown))

    def _reject(self, combo: Sequence[RemediationMeasureSpec], broken: list[str]) -> None:
        self.rejected_total += 1
        if len(self.rejected) >= _PROOF_ROWS:
            return
        left = _evaluate(
            self.inventory,
            self.weights,
            self.snapshot,
            self.goal_id,
            combo,
            max_operations=_PROOF_ROW_OPERATIONS,
        )
        self.rejected.append(
            RejectedSubsetCheck(
                measure_ids=[m.id for m in combo],
                reason="breaks_operation" if broken else "residual_paths",
                # An unfinished count is not shown as if it were exact.
                remaining_paths_count=(
                    None
                    if left.count_lower_bound_only
                    else left.found_confirmed_count + left.found_conditional_count
                ),
                broken_operations=broken,
            )
        )

    def _out_of_budget(self) -> bool:
        return self.checked >= self.budget or self._model_runs >= _MAX_MODEL_RUNS

    def run(self, *, new_only: bool = False) -> list[RemediationMeasureSpec] | None:
        """Smallest closing set; `new_only` skips sets of approved measures checked before."""
        for size in range(1, self.max_size + 1):
            best: tuple[tuple[int, int, tuple[str, ...]], list[RemediationMeasureSpec]] | None = (
                None
            )
            for combo in combinations(self.measures, size):
                if new_only and all(m.origin == "catalog" for m in combo):
                    continue
                if self._out_of_budget():
                    self.hit_limit = True
                    return best[1] if best else None
                self.checked += 1
                if not self.closes_everything(combo):
                    self._reject(combo, [])
                    continue
                broken = _broken_by(self.inventory, self.snapshot, combo) if size > 1 else []
                if broken:
                    self._reject(combo, broken)
                    continue
                rank = (
                    sum(m.origin != "catalog" for m in combo),
                    sum(m.ops_cost for m in combo),
                    tuple(sorted(m.id for m in combo)),
                )
                if best is None or rank < best[0]:
                    best = (rank, list(combo))
            if best is not None:
                return best[1]
        return None

    def any_closing_set(self) -> list[RemediationMeasureSpec] | None:
        """A closing set without redundant measures, for when the exhaustive search ran out.

        It is not claimed to be the smallest. The result is still checked by the full model.
        """
        chosen: list[RemediationMeasureSpec] = []
        while not self.closes_everything(chosen):
            mask = self._mask(chosen)
            unhit = [known for known in self._open_sets if mask & known == mask]
            useful = [
                (sum(not known & self._bit[m.id] for known in unhit), -order, m)
                for order, m in enumerate(self.measures)
                if not mask & self._bit[m.id]
            ]
            for hits, _, measure in sorted(useful, key=lambda item: item[:2], reverse=True):
                if not hits:
                    return None
                if not _broken_by(self.inventory, self.snapshot, [*chosen, measure]):
                    chosen.append(measure)
                    break
            else:
                return None
        for measure in sorted(chosen, key=lambda m: self._bit[m.id], reverse=True):
            fewer = [m for m in chosen if m.id != measure.id]
            if self.closes_everything(fewer):
                chosen = fewer
        return chosen


def solve_remediation_plan(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    catalog: CatalogConfig,
    snapshot: Snapshot,
    goal_id: str | None = None,
    baseline_eval: ModelEvaluationResult | None = None,
    max_search_evaluations: int = 300_000,
    max_subset_size: int | None = None,
    extra_measures: Sequence[RemediationMeasureSpec] = (),
) -> RemediationPlan:
    """Find the smallest admissible plan; at equal size approved measures win over derived ones."""
    goal = goal_id or snapshot.goal_id
    base = baseline_eval or _evaluate(inventory, weights, snapshot, goal)

    admissible: list[RemediationMeasureSpec] = []
    dangerous: list[tuple[RemediationMeasureSpec, list[str]]] = []
    proof: list[RejectedSubsetCheck] = []
    for measure in (*catalog.measures, *extra_measures):
        broken = _broken_by(inventory, snapshot, [measure])
        if not broken and not measure.breaks_observability:
            admissible.append(measure)
            continue
        dangerous.append((measure, broken))
        proof.append(
            RejectedSubsetCheck(
                measure_ids=[measure.id],
                reason=(
                    "breaks_observability" if measure.breaks_observability else "breaks_operation"
                ),
                broken_operations=broken,
            )
        )

    def result(
        status: PlanOptimalityStatus,
        label: str,
        chosen: Sequence[RemediationMeasureSpec] = (),
        *,
        search: _Search | None = None,
        explanation: str | None = None,
    ) -> RemediationPlan:
        measures = sorted(chosen, key=lambda m: m.id)
        ids = [m.id for m in measures]
        forecast, _ = _forecast(
            inventory=inventory,
            weights=weights,
            snapshot=snapshot,
            goal_id=goal,
            baseline=base,
            measures=measures,
        )
        rows = [*proof, *(search.rejected if search else [])]
        return RemediationPlan(
            id=_stable_plan_id(snapshot.id, goal, ids or [status.value]),
            source_snapshot_id=snapshot.id,
            source_manual_facts_version=snapshot.manual_facts_version,
            goal_id=goal,
            selected_measure_ids=ids,
            measures=measures,
            total_measures_count=len(measures),
            total_ops_cost=sum(m.ops_cost for m in measures),
            forecast=forecast,
            optimality_status=status,
            optimality_label=label,
            proof_table=rows,
            conflict_explanation=explanation,
            checked_subsets_count=search.checked if search else 0,
            proof_table_truncated=bool(search and search.rejected_total > len(search.rejected)),
            auto_remediate=False,
        )

    # The model always reports at least one path of a reachable goal, so a reached calculation limit
    # makes the list of paths shorter but never makes the snapshot itself incomplete.
    data_complete = (
        snapshot.completeness == SnapshotCompleteness.COMPLETE and snapshot.mgmt_isolation_ok
    )
    no_paths = base.found_confirmed_count == 0 and base.found_conditional_count == 0
    if no_paths and data_complete:
        return result(PlanOptimalityStatus.MINIMAL_PROVEN, "Минимальный план")
    if no_paths:
        return result(
            PlanOptimalityStatus.DATA_INCOMPLETE,
            "План не рассчитан: не хватает данных",
            explanation="Снимок неполный, поэтому отсутствие путей не доказано.",
        )

    approved = [m for m in admissible if m.origin == "catalog"]
    stages = [approved] if len(approved) == len(admissible) else [approved, admissible]
    search: _Search | None = None
    for measures in stages:
        search = _Search(
            inventory=inventory,
            weights=weights,
            snapshot=snapshot,
            goal_id=goal,
            measures=measures,
            budget=max_search_evaluations,
            max_size=max_subset_size,
        )
        # All measures together are the strongest set: if even it fails, no subset can succeed.
        if max_subset_size is None and not search.closes_everything(measures):
            continue
        chosen = search.run()
        if chosen is None and search.hit_limit and max_subset_size is None:
            chosen = search.any_closing_set()
        if chosen is None:
            if search.hit_limit:
                return result(
                    PlanOptimalityStatus.SEARCH_INCOMPLETE,
                    "Поиск не завершён",
                    search=search,
                    explanation=(
                        f"Проверено {search.checked} наборов мер, лимит исчерпан. "
                        "Утверждать, что допустимого плана нет, нельзя."
                    ),
                )
            continue
        note = None
        if measures is approved and len(stages) > 1 and len(chosen) > 1 and not search.hit_limit:
            shorter = _Search(
                inventory=inventory,
                weights=weights,
                snapshot=snapshot,
                goal_id=goal,
                measures=admissible,
                budget=max_search_evaluations,
                max_size=len(chosen) - 1,
            )
            fewer = shorter.run(new_only=True)
            search.checked += shorter.checked
            search.rejected += shorter.rejected[: _PROOF_ROWS - len(search.rejected)]
            search.rejected_total += shorter.rejected_total
            search.hit_limit = shorter.hit_limit
            if fewer is not None:
                note = (
                    f"Только утверждёнными мерами понадобилось бы больше правок ({len(chosen)}): "
                    + ", ".join(sorted(m.id for m in chosen))
                    + ". Более короткий план использует новые меры, их должен согласовать владелец."
                )
                chosen = fewer
        new = [m.id for m in chosen if m.origin != "catalog"]
        if new and note is None:
            note = (
                "Утверждённых мер недостаточно. Добавлены новые меры, их должен согласовать "
                "владелец: " + ", ".join(new)
            )
        if not data_complete:
            return result(
                PlanOptimalityStatus.DATA_INCOMPLETE,
                "Предварительный план: данные неполные",
                chosen,
                search=search,
                explanation="После полного снимка пересчитайте план: могут найтись другие пути.",
            )
        suffix = f" {note}" if note else ""
        if search.hit_limit:
            return result(
                PlanOptimalityStatus.FEASIBLE_UNPROVEN,
                "Подходящий план, минимальность не подтверждена",
                chosen,
                search=search,
                explanation=(
                    f"План закрывает все пути. Проверено {search.checked} наборов мер, лимит "
                    "исчерпан: план с меньшим числом мер не исключён." + suffix
                ),
            )
        return result(
            PlanOptimalityStatus.MINIMAL_PROVEN,
            "Минимальный план",
            chosen,
            search=search,
            explanation=note,
        )

    parts: list[str] = []
    if dangerous:
        described = ", ".join(
            f"{m.id} ("
            + ("отключает контроль узла" if not ops else "ломает " + "/".join(ops))
            + ")"
            for m, ops in dangerous
        )
        parts.append(f"Отклонены недопустимые меры: {described}.")
    parts.append(
        "Даже все допустимые меры вместе не закрывают все пути без нарушения рабочих операций."
        if admissible
        else "Не осталось ни одной меры, которая сохраняет рабочие операции и контроль узлов."
    )
    return result(
        PlanOptimalityStatus.INFEASIBLE_CONFLICT,
        "Допустимого плана нет (конфликт ограничений)",
        search=search,
        explanation=" ".join(parts),
    )
