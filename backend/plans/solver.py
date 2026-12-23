"""Minimal admissible remediation plan solver and full-model forecast simulator (SPEC 6).

Invariants:
- Objective: minimize number of admissible administrative changes, then minimize total ops_cost.
- Operational cost (ops_cost) and path complexity score are strictly separate quantities.
- Measures breaking mandatory working operations or observability are strictly excluded.
- Every candidate plan is verified on a full copy of the model (`evaluate_model`),
  detecting both remaining paths and any newly introduced paths.
- Optimality label «Минимальный план» is emitted ONLY when exhaustive search over all smaller
  admissible subsets proved no smaller valid plan exists (with proof_table preserved).
- Distinguishes `infeasible_conflict` from `search_incomplete` («Поиск не завершён»).
- `AUTO_REMEDIATE=false`: never executes commands or mutates the lab/snapshot.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from itertools import combinations

from backend.contracts.api import PlanPreviewResponse, RejectedMeasureInfo
from backend.contracts.common import FactType, PlanOptimalityStatus
from backend.contracts.config_schemas import (
    CatalogConfig,
    InventoryConfig,
    MeasureEffectSpec,
    RemediationMeasureSpec,
    WeightsConfig,
)
from backend.contracts.domain import (
    Fact,
    ModelEvaluationResult,
    PlanForecast,
    RejectedSubsetCheck,
    RemediationPlan,
    Snapshot,
)
from backend.model.engine import evaluate_model


def _build_key_owner_map(facts: Sequence[Fact]) -> dict[str, set[str]]:
    """Map node_id -> set of SSH key_ids owned by that node."""
    owners: dict[str, set[str]] = {}
    for fact in facts:
        if fact.fact_type == FactType.SSH_KEY_IDENTITY:
            kid = str(fact.attributes.get("key_id", "")).strip()
            if kid:
                owners.setdefault(fact.node_id, set()).add(kid)
    return owners


def _apply_single_effect(
    facts: list[Fact],
    effect: MeasureEffectSpec,
    key_owners: dict[str, set[str]],
) -> list[Fact]:
    """Return a transformed copy of facts after applying one declarative measure effect."""
    result: list[Fact] = []
    kind = effect.kind

    for fact in facts:
        attrs = dict(fact.attributes)

        if kind == "remove_fact_id":
            if effect.fact_id and fact.id == effect.fact_id:
                continue
            result.append(fact)

        elif kind == "block_service_in_network":
            if (
                fact.fact_type in (FactType.OPEN_PORT, FactType.SERVICE)
                and fact.node_id == effect.node_id
            ):
                port_match = effect.port is None or attrs.get("port") == effect.port
                svc_match = (
                    effect.service is None
                    or str(attrs.get("service", "")).lower() == effect.service.lower()
                )
                if port_match and svc_match:
                    if effect.network is None:
                        continue
                    raw_zones = attrs.get("zones")
                    if isinstance(raw_zones, list):
                        remaining = [z for z in raw_zones if str(z) != effect.network]
                        if not remaining:
                            continue
                        attrs["zones"] = remaining
                        result.append(fact.model_copy(update={"attributes": attrs}))
                        continue
                    if attrs.get("zone") == effect.network:
                        continue
            if (
                fact.fact_type == FactType.NETWORK_REACHABILITY
                and (fact.target_node_id or attrs.get("target_node")) == effect.node_id
            ):
                port_match = effect.port is None or attrs.get("port") == effect.port
                net_match = effect.network is None or attrs.get("network") == effect.network
                svc_match = (
                    effect.service is None
                    or str(attrs.get("service", "")).lower() == effect.service.lower()
                )
                if port_match and net_match and (port_match or svc_match):
                    attrs["reachable"] = False
                    result.append(fact.model_copy(update={"attributes": attrs}))
                    continue
            result.append(fact)

        elif kind == "block_node_network":
            if (
                fact.fact_type in (FactType.OPEN_PORT, FactType.SERVICE)
                and fact.node_id == effect.node_id
                and effect.network is not None
            ):
                raw_zones = attrs.get("zones")
                if isinstance(raw_zones, list):
                    remaining = [z for z in raw_zones if str(z) != effect.network]
                    if not remaining:
                        continue
                    attrs["zones"] = remaining
                    result.append(fact.model_copy(update={"attributes": attrs}))
                    continue
                if attrs.get("zone") == effect.network:
                    continue
            if (
                fact.fact_type == FactType.NETWORK_REACHABILITY
                and effect.network is not None
                and attrs.get("network") == effect.network
                and (
                    fact.node_id == effect.node_id
                    or (fact.target_node_id or attrs.get("target_node")) == effect.node_id
                )
            ):
                attrs["reachable"] = False
                result.append(fact.model_copy(update={"attributes": attrs}))
                continue
            result.append(fact)

        elif kind == "revoke_ssh_key_trust":
            if fact.fact_type == FactType.SSH_KEY_TRUST and fact.node_id == effect.node_id:
                user_match = (
                    effect.target_user is None
                    or str(attrs.get("target_user", "")).lower() == effect.target_user.lower()
                )
                source_match = True
                if effect.source_node_id is not None:
                    owned_keys = key_owners.get(effect.source_node_id, set())
                    kid = str(attrs.get("key_id", ""))
                    comment = str(attrs.get("key_comment", "") or "").lower()
                    source_match = (
                        kid in owned_keys
                        or f"key-{effect.source_node_id.lower()}" in comment
                        or f"-{effect.source_node_id.lower()}" in kid.lower()
                    )
                if user_match and source_match:
                    continue
            result.append(fact)

        elif kind == "disable_ssh_password_auth":
            if (
                fact.fact_type in (FactType.OPEN_PORT, FactType.SERVICE)
                and fact.node_id == effect.node_id
                and (
                    str(attrs.get("service", "")).lower() == "ssh"
                    or attrs.get("port") == 22
                )
            ):
                attrs["password_authentication"] = False
                result.append(fact.model_copy(update={"attributes": attrs}))
                continue
            result.append(fact)

        elif kind == "remove_simulated_vuln":
            if fact.fact_type == FactType.SIMULATED_VULN and (
                effect.node_id is None or fact.node_id == effect.node_id
            ):
                scen = str(fact.scenario_name or attrs.get("scenario_name") or "")
                if effect.scenario_name is None or scen == effect.scenario_name:
                    continue
            result.append(fact)

        elif kind == "revoke_stored_credential":
            if fact.fact_type == FactType.STORED_CREDENTIAL and (
                effect.node_id is None or fact.node_id == effect.node_id
            ):
                cid = str(attrs.get("cred_id", fact.id))
                if effect.cred_id is None or cid == effect.cred_id:
                    continue
            result.append(fact)

        elif kind == "revoke_password_reuse":
            if fact.fact_type == FactType.PASSWORD_REUSE:
                gid = str(attrs.get("group_id", fact.id))
                group_match = effect.group_id is None or gid == effect.group_id
                node_match = (
                    effect.node_id is None
                    or fact.node_id == effect.node_id
                    or fact.target_node_id == effect.node_id
                    or (
                        isinstance(attrs.get("nodes"), list)
                        and effect.node_id in attrs.get("nodes", [])
                    )
                )
                if group_match and node_match:
                    continue
            result.append(fact)

        else:
            result.append(fact)

    return result


def apply_measures_to_facts(
    facts: Sequence[Fact],
    measures: Sequence[RemediationMeasureSpec],
) -> list[Fact]:
    """Produce a new facts list by applying all effects of the chosen measures in order."""
    current = [f.model_copy(deep=True) for f in facts]
    key_owners = _build_key_owner_map(current)
    for measure in measures:
        for effect in measure.effects:
            current = _apply_single_effect(current, effect, key_owners)
    return current


def _evaluate_forecast(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    snapshot: Snapshot,
    goal_id: str,
    baseline_eval: ModelEvaluationResult,
    measures: Sequence[RemediationMeasureSpec],
) -> tuple[PlanForecast, ModelEvaluationResult]:
    """Run the full model on a transformed copy of snapshot facts to verify forecast."""
    transformed_facts = apply_measures_to_facts(snapshot.facts, measures)
    sim_eval = evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=transformed_facts,
        goal_id=goal_id,
        completeness=snapshot.completeness,
        mgmt_isolation_ok=snapshot.mgmt_isolation_ok,
    )

    baseline_ids = {p.id for p in baseline_eval.confirmed_paths}
    sim_ids = {p.id for p in sim_eval.confirmed_paths}

    eliminated = sorted(baseline_ids - sim_ids)
    remaining = sorted(baseline_ids & sim_ids)
    newly_introduced = sorted(sim_ids - baseline_ids)

    affected_ops = sorted({svc for m in measures for svc in m.affected_services})
    broken_ops = sorted({op for m in measures for op in m.breaks_operations})
    breaks_obs = any(m.breaks_observability for m in measures)

    all_eliminated = (
        sim_eval.found_confirmed_count == 0
        and sim_eval.found_conditional_count == 0
        and len(newly_introduced) == 0
    )
    ops_safe = len(broken_ops) == 0 and not breaks_obs

    forecast = PlanForecast(
        baseline_confirmed_count=baseline_eval.found_confirmed_count,
        baseline_conditional_count=baseline_eval.found_conditional_count,
        predicted_confirmed_count=sim_eval.found_confirmed_count,
        predicted_conditional_count=sim_eval.found_conditional_count,
        eliminated_path_ids=eliminated,
        remaining_path_ids=remaining,
        newly_introduced_path_ids=newly_introduced,
        affected_operations=affected_ops,
        breaks_operations=broken_ops,
        breaks_observability=breaks_obs,
        all_paths_eliminated=all_eliminated,
        ops_safe=ops_safe,
    )
    return forecast, sim_eval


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
) -> PlanPreviewResponse:
    """Compute a read-only forecast for operator-selected measures (SPEC 6, T10, T16)."""
    effective_goal = goal_id or snapshot.goal_id
    measure_map = catalog.measure_map()

    selected_measures: list[RemediationMeasureSpec] = []
    rejected: list[RejectedMeasureInfo] = []

    seen: set[str] = set()
    for mid in measure_ids:
        if mid in seen:
            continue
        seen.add(mid)
        measure = measure_map.get(mid)
        if measure is None:
            raise ValueError(f"Неизвестная мера '{mid}' отсутствует в каталоге")
        selected_measures.append(measure)
        if measure.breaks_observability:
            rejected.append(
                RejectedMeasureInfo(
                    measure_id=measure.id,
                    reason="Нарушает наблюдаемость стенда (отключает контроль узла)",
                    breaks_observability=True,
                )
            )
        elif measure.breaks_operations:
            rejected.append(
                RejectedMeasureInfo(
                    measure_id=measure.id,
                    reason=(
                        "Нарушает обязательные рабочие операции: "
                        + ", ".join(measure.breaks_operations)
                    ),
                    breaks_operations=list(measure.breaks_operations),
                )
            )

    baseline_eval = evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=snapshot.facts,
        goal_id=effective_goal,
        completeness=snapshot.completeness,
        mgmt_isolation_ok=snapshot.mgmt_isolation_ok,
    )
    forecast, _ = _evaluate_forecast(
        inventory=inventory,
        weights=weights,
        snapshot=snapshot,
        goal_id=effective_goal,
        baseline_eval=baseline_eval,
        measures=selected_measures,
    )

    stale = False
    stale_reason: str | None = None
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
    if reasons:
        stale = True
        stale_reason = "Прогноз рассчитан по устаревшим данным: " + "; ".join(reasons)

    return PlanPreviewResponse(
        source_snapshot_id=snapshot.id,
        stale=stale,
        stale_reason=stale_reason,
        selected_measure_ids=[m.id for m in selected_measures],
        forecast=forecast,
        rejected_measures=rejected,
        applied_to_lab=False,
    )


def solve_remediation_plan(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    catalog: CatalogConfig,
    snapshot: Snapshot,
    goal_id: str | None = None,
    baseline_eval: ModelEvaluationResult | None = None,
    max_search_evaluations: int = 512,
    max_subset_size: int | None = None,
) -> RemediationPlan:
    """Find the minimal admissible remediation plan with minimality proof table (SPEC 6)."""
    effective_goal = goal_id or snapshot.goal_id
    base_eval = baseline_eval or evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=snapshot.facts,
        goal_id=effective_goal,
        completeness=snapshot.completeness,
        mgmt_isolation_ok=snapshot.mgmt_isolation_ok,
    )

    # Separate admissible measures from inadmissible ones (breaking working ops or observability).
    admissible: list[RemediationMeasureSpec] = []
    inadmissible: list[RemediationMeasureSpec] = []
    for measure in catalog.measures:
        if measure.breaks_observability or measure.breaks_operations:
            inadmissible.append(measure)
        else:
            admissible.append(measure)

    proof_table: list[RejectedSubsetCheck] = []
    for bad in inadmissible:
        if bad.breaks_observability:
            proof_table.append(
                RejectedSubsetCheck(
                    measure_ids=[bad.id],
                    reason="breaks_observability",
                    remaining_paths_count=None,
                    broken_operations=list(bad.breaks_operations),
                )
            )
        else:
            proof_table.append(
                RejectedSubsetCheck(
                    measure_ids=[bad.id],
                    reason="breaks_operation",
                    remaining_paths_count=None,
                    broken_operations=list(bad.breaks_operations),
                )
            )

    # Trivial case: already 0 confirmed and 0 conditional paths.
    if base_eval.found_confirmed_count == 0 and base_eval.found_conditional_count == 0:
        empty_forecast = PlanForecast(
            baseline_confirmed_count=0,
            baseline_conditional_count=0,
            predicted_confirmed_count=0,
            predicted_conditional_count=0,
            all_paths_eliminated=True,
            ops_safe=True,
        )
        return RemediationPlan(
            id=_stable_plan_id(snapshot.id, effective_goal, []),
            source_snapshot_id=snapshot.id,
            source_manual_facts_version=snapshot.manual_facts_version,
            goal_id=effective_goal,
            selected_measure_ids=[],
            measures=[],
            total_measures_count=0,
            total_ops_cost=0,
            forecast=empty_forecast,
            optimality_status=PlanOptimalityStatus.MINIMAL_PROVEN,
            optimality_label="Минимальный план",
            proof_table=proof_table,
            conflict_explanation=None,
            stale=False,
            stale_reason=None,
            auto_remediate=False,
        )

    limit_k = (
        min(max_subset_size, len(admissible))
        if max_subset_size is not None
        else len(admissible)
    )

    evaluations = 0
    hit_limit = False
    best_cardinality: int | None = None
    best_solution: (
        tuple[int, tuple[str, ...], list[RemediationMeasureSpec], PlanForecast] | None
    ) = None

    # Sort admissible measures deterministically by (ops_cost, id)
    ordered_admissible = sorted(admissible, key=lambda m: (m.ops_cost, m.id))

    for k in range(1, limit_k + 1):
        if best_cardinality is not None and k > best_cardinality:
            break

        level_completed = True
        for combo in combinations(ordered_admissible, k):
            if evaluations >= max_search_evaluations:
                hit_limit = True
                level_completed = False
                break
            evaluations += 1

            forecast, _ = _evaluate_forecast(
                inventory=inventory,
                weights=weights,
                snapshot=snapshot,
                goal_id=effective_goal,
                baseline_eval=base_eval,
                measures=combo,
            )
            if forecast.all_paths_eliminated and forecast.ops_safe:
                total_cost = sum(m.ops_cost for m in combo)
                ids_tuple = tuple(sorted(m.id for m in combo))
                if best_cardinality is None:
                    best_cardinality = k
                if best_solution is None or (total_cost, ids_tuple) < (
                    best_solution[0],
                    best_solution[1],
                ):
                    best_solution = (total_cost, ids_tuple, list(combo), forecast)
            else:
                # Record proof table entries for rejected subsets smaller than/at search frontier
                if len(proof_table) < 64:
                    proof_table.append(
                        RejectedSubsetCheck(
                            measure_ids=[m.id for m in combo],
                            reason="residual_paths",
                            remaining_paths_count=(
                                forecast.predicted_confirmed_count
                                + forecast.predicted_conditional_count
                            ),
                            broken_operations=[],
                        )
                    )

        if best_solution is not None and not level_completed:
            # Found a valid solution at cardinality k, but hit evaluation limit before checking
            # all tie-breaking combinations at cardinality k.
            break

    if best_solution is not None:
        total_cost, ids_tuple, chosen_measures, chosen_forecast = best_solution
        chosen_measures.sort(key=lambda m: m.id)
        if not hit_limit:
            status = PlanOptimalityStatus.MINIMAL_PROVEN
            label = "Минимальный план"
        else:
            status = PlanOptimalityStatus.FEASIBLE_UNPROVEN
            label = "Подходящий план, минимальность не подтверждена"

        return RemediationPlan(
            id=_stable_plan_id(snapshot.id, effective_goal, ids_tuple),
            source_snapshot_id=snapshot.id,
            source_manual_facts_version=snapshot.manual_facts_version,
            goal_id=effective_goal,
            selected_measure_ids=list(ids_tuple),
            measures=chosen_measures,
            total_measures_count=len(chosen_measures),
            total_ops_cost=total_cost,
            forecast=chosen_forecast,
            optimality_status=status,
            optimality_label=label,
            proof_table=proof_table,
            conflict_explanation=None,
            stale=False,
            stale_reason=None,
            auto_remediate=False,
        )

    # No valid solution found: distinguish search limit exceeded vs true infeasibility (SPEC 6.5)
    no_change_forecast = PlanForecast(
        baseline_confirmed_count=base_eval.found_confirmed_count,
        baseline_conditional_count=base_eval.found_conditional_count,
        predicted_confirmed_count=base_eval.found_confirmed_count,
        predicted_conditional_count=base_eval.found_conditional_count,
        eliminated_path_ids=[],
        remaining_path_ids=[p.id for p in base_eval.confirmed_paths],
        newly_introduced_path_ids=[],
        all_paths_eliminated=False,
        ops_safe=True,
    )

    if hit_limit:
        return RemediationPlan(
            id=_stable_plan_id(snapshot.id, effective_goal, ["SEARCH_INCOMPLETE"]),
            source_snapshot_id=snapshot.id,
            source_manual_facts_version=snapshot.manual_facts_version,
            goal_id=effective_goal,
            selected_measure_ids=[],
            measures=[],
            total_measures_count=0,
            total_ops_cost=0,
            forecast=no_change_forecast,
            optimality_status=PlanOptimalityStatus.SEARCH_INCOMPLETE,
            optimality_label="Поиск не завершён",
            proof_table=proof_table,
            conflict_explanation=(
                f"Превышен лимит расчёта ({max_search_evaluations} проверок комбинаций). "
                "Поиск не завершён — утверждать отсутствие допустимого плана нельзя."
            ),
            stale=False,
            stale_reason=None,
            auto_remediate=False,
        )

    # True conflict of constraints (T12)
    conflict_parts: list[str] = []
    if inadmissible:
        bad_desc = ", ".join(
            f"{m.id} ("
            + (
                "нарушает наблюдаемость"
                if m.breaks_observability
                else "ломает " + "/".join(m.breaks_operations)
            )
            + ")"
            for m in inadmissible
        )
        conflict_parts.append(f"Отклонены недопустимые меры: {bad_desc}.")
    if not admissible:
        conflict_parts.append(
            "В каталоге не осталось ни одной допустимой меры, сохраняющей рабочие операции "
            "и наблюдаемость стенда."
        )
    else:
        conflict_parts.append(
            "Даже совокупность всех допустимых мер каталога не устраняет все пути до цели "
            "без нарушения рабочих операций."
        )

    return RemediationPlan(
        id=_stable_plan_id(snapshot.id, effective_goal, ["INFEASIBLE"]),
        source_snapshot_id=snapshot.id,
        source_manual_facts_version=snapshot.manual_facts_version,
        goal_id=effective_goal,
        selected_measure_ids=[],
        measures=[],
        total_measures_count=0,
        total_ops_cost=0,
        forecast=no_change_forecast,
        optimality_status=PlanOptimalityStatus.INFEASIBLE_CONFLICT,
        optimality_label="Допустимого плана нет (конфликт ограничений)",
        proof_table=proof_table,
        conflict_explanation=" ".join(conflict_parts),
        stale=False,
        stale_reason=None,
        auto_remediate=False,
    )
