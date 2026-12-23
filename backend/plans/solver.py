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
from backend.contracts.common import AccessLevel, PlanOptimalityStatus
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
from backend.model.engine import evaluate_model
from backend.model.facts_index import build_index
from backend.model.provenance import goal_reachable
from backend.plans.effects import apply_measures_to_facts, broken_operations

_PROOF_ROWS = 64
_RESIDUAL_SHOWN = 5


def _evaluate(
    inventory: InventoryConfig,
    weights: WeightsConfig,
    snapshot: Snapshot,
    goal_id: str,
    measures: Sequence[RemediationMeasureSpec] = (),
) -> ModelEvaluationResult:
    return evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=apply_measures_to_facts(snapshot.facts, measures),
        goal_id=goal_id,
        completeness=snapshot.completeness,
        mgmt_isolation_ok=snapshot.mgmt_isolation_ok,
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
    before_ids = {p.id for p in baseline.confirmed_paths}
    after_ids = {p.id for p in after.confirmed_paths}
    broken = _broken_by(inventory, snapshot, measures)
    blind = any(m.breaks_observability for m in measures)
    forecast = PlanForecast(
        baseline_confirmed_count=baseline.found_confirmed_count,
        baseline_conditional_count=baseline.found_conditional_count,
        predicted_confirmed_count=after.found_confirmed_count,
        predicted_conditional_count=after.found_conditional_count,
        eliminated_path_ids=sorted(before_ids - after_ids),
        remaining_path_ids=sorted(before_ids & after_ids),
        newly_introduced_path_ids=sorted(after_ids - before_ids),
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
    """Exhaustive search over admissible measures in order of set size."""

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
        facts = apply_measures_to_facts(self.snapshot.facts, measures)
        graph = build_attack_graph(build_index(self.inventory, facts))
        return not goal_reachable(graph.edges, graph, self._start, self._target, self._need_admin)

    def _reject(self, combo: Sequence[RemediationMeasureSpec], broken: list[str]) -> None:
        self.rejected_total += 1
        if len(self.rejected) >= _PROOF_ROWS:
            return
        left = _evaluate(self.inventory, self.weights, self.snapshot, self.goal_id, combo)
        self.rejected.append(
            RejectedSubsetCheck(
                measure_ids=[m.id for m in combo],
                reason="breaks_operation" if broken else "residual_paths",
                remaining_paths_count=left.found_confirmed_count + left.found_conditional_count,
                broken_operations=broken,
            )
        )

    def run(self, *, new_only: bool = False) -> list[RemediationMeasureSpec] | None:
        """Smallest closing set; `new_only` skips sets of approved measures checked before."""
        for size in range(1, self.max_size + 1):
            best: tuple[tuple[int, int, tuple[str, ...]], list[RemediationMeasureSpec]] | None = (
                None
            )
            for combo in combinations(self.measures, size):
                if new_only and all(m.origin == "catalog" for m in combo):
                    continue
                if self.checked >= self.budget:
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


def solve_remediation_plan(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    catalog: CatalogConfig,
    snapshot: Snapshot,
    goal_id: str | None = None,
    baseline_eval: ModelEvaluationResult | None = None,
    max_search_evaluations: int = 3000,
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

    no_paths = base.found_confirmed_count == 0 and base.found_conditional_count == 0
    if no_paths and base.complete_search:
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
        if not base.complete_search:
            return result(
                PlanOptimalityStatus.DATA_INCOMPLETE,
                "Предварительный план: данные неполные",
                chosen,
                search=search,
                explanation="После полного снимка пересчитайте план: могут найтись другие пути.",
            )
        if search.hit_limit:
            return result(
                PlanOptimalityStatus.FEASIBLE_UNPROVEN,
                "Подходящий план, минимальность не подтверждена",
                chosen,
                search=search,
                explanation=note,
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
