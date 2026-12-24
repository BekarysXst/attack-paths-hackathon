"""Report assembly, graph construction, strict verdict calculation, and comparisons (SPEC 4, 6)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Literal

from backend.api.attention import build_attention_items
from backend.api.operations_history import judge_operations
from backend.contracts import (
    ActionCostItem,
    AttackPath,
    CatalogConfig,
    ComparisonResult,
    Fact,
    FactSource,
    GraphEdge,
    GraphNode,
    InventoryConfig,
    ModelEvaluationResult,
    NodeCoverageStatus,
    OperationCheckResult,
    OperationStatus,
    OverallVerdict,
    PlanOptimalityStatus,
    RemediationPlan,
    Report,
    ReportGraph,
    ReportSummary,
    Snapshot,
    SnapshotCompleteness,
    WeightsConfig,
)
from backend.model import evaluate_model
from backend.plans import derive_measures, solve_remediation_plan
from backend.snapshots import OperationsRecord, facts_fingerprint


def _plural_ru(n: int, one: str, few: str, many: str) -> str:
    n_abs = abs(n)
    if n_abs % 10 == 1 and n_abs % 100 != 11:
        return one
    if 2 <= n_abs % 10 <= 4 and not (12 <= n_abs % 100 <= 14):
        return few
    return many


def _verb_lead(n: int) -> str:
    return "ведёт" if abs(n) % 10 == 1 and abs(n) % 100 != 11 else "ведут"


def _verb_close(n: int) -> str:
    return "закроет" if abs(n) % 10 == 1 and abs(n) % 100 != 11 else "закроют"


def _merge_source_kind(
    a: Literal["auto", "manual", "mixed"],
    b: Literal["auto", "manual", "mixed"],
) -> Literal["auto", "manual", "mixed"]:
    if a == b:
        return a
    return "mixed"


def _edge_network(action: ActionCostItem, inventory: InventoryConfig) -> str:
    """Network of a step: the model names it, older stored reports need a guess."""
    if action.from_node == action.to_node:
        return "local"
    if action.network is not None:
        return action.network
    node_map = inventory.node_map()
    model_nets = {net.id for net in inventory.networks if net.included_in_model}
    src, dst = node_map.get(action.from_node), node_map.get(action.to_node)
    if src is not None and dst is not None:
        for net_id in src.app_networks:
            if net_id in dst.app_networks and net_id in model_nets:
                return net_id
    return "unknown"


def _build_graph(
    inventory: InventoryConfig,
    snapshot: Snapshot,
    confirmed_paths: Sequence[AttackPath],
) -> ReportGraph:
    coverage_by_node = {nc.node_id: nc.status for nc in snapshot.node_coverage}

    graph_nodes = [
        GraphNode(
            id=node.id,
            label=node.name,
            role=node.role,
            app_networks=list(node.app_networks),
            mgmt_network=node.mgmt_network,
            is_start=(node.id == snapshot.start_node),
            is_target=(node.id == snapshot.target_node),
            coverage_status=coverage_by_node.get(node.id, NodeCoverageStatus.MISSING),
            addresses=dict(node.addresses),
        )
        for node in inventory.nodes
    ]

    edge_acc: dict[tuple[str, str, str, str], dict[str, object]] = {}

    for path in confirmed_paths:
        cond_by_id = {c.id: c for c in path.required_conditions}
        for idx, action in enumerate(path.actions):
            cond = cond_by_id.get(f"and-{action.step_key}")
            if cond is None and idx < len(path.required_conditions):
                cond = path.required_conditions[idx]

            network = _edge_network(action, inventory)
            is_joint = bool(
                cond is not None and cond.kind == "and_group" and len(cond.children) > 1
            )
            source_kind: Literal["auto", "manual", "mixed"] = (
                cond.source if cond is not None else "auto"
            )
            is_sim = bool(cond.is_simulation) if cond is not None else path.uses_simulation

            edge_key = (action.from_node, action.to_node, action.action_id, network)
            existing = edge_acc.get(edge_key)
            if existing is None:
                edge_acc[edge_key] = {
                    "id": f"edge-{action.from_node}-{action.to_node}-{action.action_id}-{network}",
                    "source": action.from_node,
                    "target": action.to_node,
                    "network": network,
                    "label": action.title,
                    "action_id": action.action_id,
                    "path_ids": {path.id},
                    "is_joint_condition": is_joint,
                    "source_kind": source_kind,
                    "is_simulation": is_sim,
                }
            else:
                path_ids = existing["path_ids"]
                assert isinstance(path_ids, set)
                path_ids.add(path.id)
                existing["is_joint_condition"] = bool(existing["is_joint_condition"]) or is_joint
                prev_src = existing["source_kind"]
                assert prev_src in ("auto", "manual", "mixed")
                existing["source_kind"] = _merge_source_kind(prev_src, source_kind)
                existing["is_simulation"] = bool(existing["is_simulation"]) or is_sim

    graph_edges: list[GraphEdge] = []
    for key in sorted(edge_acc.keys()):
        item = edge_acc[key]
        raw_pids = item["path_ids"]
        assert isinstance(raw_pids, set)
        src_kind = item["source_kind"]
        assert src_kind in ("auto", "manual", "mixed")
        graph_edges.append(
            GraphEdge(
                id=str(item["id"]),
                source=str(item["source"]),
                target=str(item["target"]),
                network=str(item["network"]),
                label=str(item["label"]),
                action_id=str(item["action_id"]),
                path_ids=sorted(raw_pids),
                is_joint_condition=bool(item["is_joint_condition"]),
                source_kind=src_kind,
                is_simulation=bool(item["is_simulation"]),
            )
        )

    return ReportGraph(nodes=graph_nodes, edges=graph_edges)


def _compute_summary(
    inventory: InventoryConfig,
    snapshot: Snapshot,
    eval_res: ModelEvaluationResult,
    plan: RemediationPlan,
    working_operations: Sequence[OperationCheckResult],
    *,
    last_complete_snapshot: Snapshot | None = None,
    unproven_operations: Sequence[str] = (),
) -> ReportSummary:
    target_label = "базы" if snapshot.target_node == "db" else snapshot.target_node
    blocked_reasons: list[str] = []

    if snapshot.completeness == SnapshotCompleteness.COMPLETE and snapshot.mgmt_isolation_ok:
        last_complete_id: str | None = snapshot.id
        last_complete_at: datetime | None = snapshot.completed_at
    elif last_complete_snapshot is not None and last_complete_snapshot.mgmt_isolation_ok:
        last_complete_id = last_complete_snapshot.id
        last_complete_at = last_complete_snapshot.completed_at
    else:
        last_complete_id = None
        last_complete_at = None

    failed_ops = [op for op in working_operations if op.status == OperationStatus.FAILED]
    baseline_failed_ops = [
        op for op in working_operations if op.status == OperationStatus.BASELINE_FAILED
    ]
    not_run_ops = [op for op in working_operations if op.status == OperationStatus.NOT_RUN]
    expected_op_ids = {op.id for op in inventory.working_operations}
    checked_op_ids = {op.operation_id for op in working_operations}
    missing_op_ids = sorted(expected_op_ids - checked_op_ids)

    op_names = {op.id: op.name for op in inventory.working_operations}

    if not snapshot.mgmt_isolation_ok:
        verdict = OverallVerdict.MGMT_ISOLATION_VIOLATED
        green_allowed = False
        blocked_reasons.append(
            "Нарушена изоляция служебной сети mgmt: стенд не соответствует заявленной конфигурации"
        )
        headline = "Нарушена изоляция служебной сети mgmt"
        subheadline = "Сеть управления mgmt не должна участвовать в прикладных переходах стенда"
        verdict_text = (
            "Нарушена изоляция служебной сети mgmt: стенд не соответствует заявленной конфигурации"
        )

    elif snapshot.completeness != SnapshotCompleteness.COMPLETE or (
        not eval_res.complete_search and eval_res.found_confirmed_count == 0
    ):
        verdict = OverallVerdict.INCOMPLETE_CHECK
        green_allowed = False
        if snapshot.completeness != SnapshotCompleteness.COMPLETE:
            blocked_reasons.append(
                f"Неполный охват стенда ({snapshot.observed_nodes_count} из "
                f"{snapshot.expected_nodes_count})"
            )
            blocked_reasons.extend(snapshot.missing_reasons)
        if not eval_res.complete_search:
            blocked_reasons.append("Поиск путей в модели не был завершён полностью")

        headline = (
            f"Проверка неполная: охват {snapshot.observed_nodes_count} из "
            f"{snapshot.expected_nodes_count} узлов"
        )
        if snapshot.missing_reasons:
            subheadline = "; ".join(snapshot.missing_reasons[:2])
        elif eval_res.evaluation_notes:
            subheadline = eval_res.evaluation_notes[0]
        else:
            subheadline = "Вывод об отсутствии путей недоступен до восстановления полного охвата"
        verdict_text = f"Проверка неполная: {subheadline}"

    elif eval_res.found_confirmed_count == 0 and eval_res.found_conditional_count == 0:
        if failed_ops:
            verdict = OverallVerdict.PLAN_REJECTED_OPS_FAILED
            green_allowed = False
            for op in failed_ops:
                err_part = f": {op.error}" if op.error else ""
                blocked_reasons.append(f"Рабочая операция {op.operation_id} не пройдена{err_part}")
            for op in baseline_failed_ops:
                blocked_reasons.append(f"Операция «{op.name}» не работала ещё до исправлений")

            failed_names = ", ".join(op.operation_id for op in failed_ops)
            hints = [op.recovery_hint for op in failed_ops if op.recovery_hint]
            headline = "План не принят: нарушена обязательная рабочая операция"
            subheadline = f"Не пройдены операции: {failed_names}. " + (
                hints[0] if hints else "Восстановите рабочий сервис и повторите проверку."
            )
            verdict_text = (
                "План не принят: пути исчезли, но обязательная рабочая операция "
                "не проходит проверку"
            )
        elif baseline_failed_ops:
            verdict = OverallVerdict.BASELINE_OPS_FAILED
            green_allowed = False
            names = ", ".join(f"«{op.name}»" for op in baseline_failed_ops)
            hints = [op.recovery_hint for op in baseline_failed_ops if op.recovery_hint]
            blocked_reasons.append(f"Исходный сбой не устранён: {names}")
            headline = "Путей не найдено, но сервис не работал ещё до исправлений"
            subheadline = f"Не проходит: {names}. " + (hints[0] if hints else "")
            verdict_text = (
                f"Исходный сбой: {names}. Проверка не проходила ещё до исправлений, они его не "
                "вызывали. Пока сбой не устранён, нельзя подтвердить, что правки сохранили "
                "рабочий доступ"
            )
        elif unproven_operations:
            verdict = OverallVerdict.BASELINE_OPS_FAILED
            green_allowed = False
            names = ", ".join(f"«{op_names.get(i, i)}»" for i in unproven_operations)
            blocked_reasons.append(f"Нет исправной исходной проверки для сравнения: {names}")
            headline = "Путей не найдено, но сравнить работу сервисов не с чем"
            subheadline = (
                f"До исправлений был сбой: {names}. Верните исходное состояние, "
                "убедитесь, что обе операции проходят, и примените правки ещё раз"
            )
            verdict_text = (
                f"Путей не найдено, операции сейчас проходят. Но до исправлений был сбой: "
                f"{names}. Поэтому не подтверждено, что правки сохранили рабочий доступ"
            )
        elif not working_operations or not_run_ops or missing_op_ids:
            verdict = OverallVerdict.INCOMPLETE_CHECK
            green_allowed = False
            blocked_reasons.append("Обязательные рабочие операции ещё не проверены")
            headline = "Проверка неполная: рабочие операции не проверены"
            subheadline = (
                "Для подтверждения безопасности необходимо выполнить проверку "
                "обязательных рабочих операций"
            )
            verdict_text = "Проверка неполная: обязательные рабочие операции не проверены"
        else:
            verdict = OverallVerdict.NO_PATHS_VERIFIED
            green_allowed = True
            headline = f"Путей до {target_label} не найдено"
            subheadline = "Обязательные рабочие сервисы доступны и подтверждены"
            verdict_text = (
                "В пределах проверенной модели путей до базы не найдено. Рабочие сервисы доступны"
            )

    else:
        verdict = OverallVerdict.PATHS_FOUND
        green_allowed = False
        if eval_res.found_confirmed_count > 0:
            n_conf = eval_res.found_confirmed_count
            at_least = "не менее " if eval_res.count_lower_bound_only else ""
            blocked_reasons.append(f"Найдено подтверждённых путей: {at_least}{n_conf}")
            if eval_res.count_lower_bound_only:
                headline = (
                    f"До {target_label} найдено не менее {n_conf} "
                    f"{_plural_ru(n_conf, 'пути', 'путей', 'путей')}"
                )
            else:
                headline = (
                    f"До {target_label} {_verb_lead(n_conf)} {n_conf} "
                    f"{_plural_ru(n_conf, 'путь', 'пути', 'путей')}"
                )
        else:
            n_cond = eval_res.found_conditional_count
            headline = (
                f"До {target_label} найдено {n_cond} "
                f"{_plural_ru(n_cond, 'условный путь', 'условных пути', 'условных путей')}"
            )

        if eval_res.found_conditional_count > 0:
            blocked_reasons.append(
                f"Есть нерешённые условные пути: {eval_res.found_conditional_count}"
            )

        for op in failed_ops:
            blocked_reasons.append(f"Рабочая операция {op.operation_id} не пройдена")
        for op in baseline_failed_ops:
            blocked_reasons.append(
                f"Исходный сбой: операция «{op.name}» не работает ещё до исправлений"
            )

        if (
            plan.optimality_status
            in (PlanOptimalityStatus.MINIMAL_PROVEN, PlanOptimalityStatus.FEASIBLE_UNPROVEN)
            and plan.total_measures_count > 0
        ):
            n_m = plan.total_measures_count
            subheadline = (
                f"{n_m} {_plural_ru(n_m, 'правка', 'правки', 'правок')} "
                f"{_verb_close(n_m)} все пути по расчёту"
            )
        elif plan.optimality_status == PlanOptimalityStatus.INFEASIBLE_CONFLICT:
            subheadline = "Допустимого плана без нарушения рабочих сервисов не найдено"
        elif plan.optimality_status == PlanOptimalityStatus.SEARCH_INCOMPLETE:
            subheadline = "Поиск плана не завершён — превышен лимит расчёта"
        elif plan.optimality_status == PlanOptimalityStatus.DATA_INCOMPLETE:
            subheadline = "Для плана не хватает данных, нужна полная проверка"
        else:
            subheadline = "Требуется применение и проверка защитных мер"
        n_shown = len(eval_res.confirmed_paths)
        if n_shown < eval_res.found_confirmed_count:
            subheadline += f". Показаны {n_shown} самых простых путей из {at_least}{n_conf}"

        verdict_text = f"{headline}. {subheadline}"

    return ReportSummary(
        found_confirmed_count=eval_res.found_confirmed_count,
        shown_confirmed_count=len(eval_res.confirmed_paths),
        found_conditional_count=eval_res.found_conditional_count,
        shown_conditional_count=len(eval_res.conditional_paths),
        truncated=eval_res.truncated,
        count_lower_bound_only=eval_res.count_lower_bound_only,
        headline=headline,
        subheadline=subheadline,
        verdict=verdict,
        verdict_text=verdict_text,
        green_allowed=green_allowed,
        green_blocked_reasons=blocked_reasons,
        last_complete_snapshot_id=last_complete_id,
        last_complete_at=last_complete_at,
    )


def build_report(
    inventory: InventoryConfig,
    weights: WeightsConfig,
    catalog: CatalogConfig,
    snapshot: Snapshot,
    working_operations: Sequence[OperationCheckResult],
    *,
    last_complete_snapshot: Snapshot | None = None,
    before_fix: OperationsRecord | None = None,
) -> Report:
    """Evaluate model, solve remediation plan, construct graph, and return full Report.

    `before_fix` is the operations record of the last snapshot with paths (see
    `judge_operations`), used to tell an initial fault from a fault caused by fixes.
    """
    eval_res = evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=snapshot.facts,
        goal_id=snapshot.goal_id,
        completeness=snapshot.completeness,
        mgmt_isolation_ok=snapshot.mgmt_isolation_ok,
    )
    judged_operations, unproven_operations = judge_operations(
        working_operations,
        before_fix,
        has_paths=eval_res.found_confirmed_count > 0,
        facts_fingerprint=facts_fingerprint(snapshot.facts),
    )
    derived = derive_measures(inventory, catalog, snapshot.facts)
    recommended_plan = solve_remediation_plan(
        inventory=inventory,
        weights=weights,
        catalog=catalog,
        snapshot=snapshot,
        goal_id=snapshot.goal_id,
        baseline_eval=eval_res,
        extra_measures=derived,
    )
    graph = _build_graph(inventory, snapshot, eval_res.confirmed_paths)
    summary = _compute_summary(
        inventory=inventory,
        snapshot=snapshot,
        eval_res=eval_res,
        plan=recommended_plan,
        working_operations=judged_operations,
        last_complete_snapshot=last_complete_snapshot,
        unproven_operations=unproven_operations,
    )
    return Report(
        snapshot_id=snapshot.id,
        snapshot=snapshot,
        summary=summary,
        confirmed_paths=eval_res.confirmed_paths,
        conditional_paths=eval_res.conditional_paths,
        recommended_plan=recommended_plan,
        catalog_measures=[*catalog.measures, *derived],
        working_operations=judged_operations,
        attention_items=build_attention_items(inventory, snapshot),
        graph=graph,
    )


def with_paths_shown(
    report: Report, inventory: InventoryConfig, paths: Sequence[AttackPath]
) -> Report:
    """Add paths that the length limit cut from the list, for example the new paths of a round."""
    listed = {p.id for p in report.confirmed_paths}
    extra = [p for p in paths if p.id not in listed]
    if not extra:
        return report
    shown = [*report.confirmed_paths, *extra]
    return report.model_copy(
        update={
            "confirmed_paths": shown,
            "graph": _build_graph(inventory, report.snapshot, shown),
            "summary": report.summary.model_copy(update={"shown_confirmed_count": len(shown)}),
        }
    )


def _describe_manual_fact_changes(
    before_snap: Snapshot,
    after_snap: Snapshot,
) -> list[str]:
    before_manual: dict[str, Fact] = {
        f.id: f for f in before_snap.facts if f.source == FactSource.MANUAL
    }
    after_manual: dict[str, Fact] = {
        f.id: f for f in after_snap.facts if f.source == FactSource.MANUAL
    }
    changes: list[str] = []

    for fid in sorted(after_manual.keys() - before_manual.keys()):
        f = after_manual[fid]
        changes.append(f"Добавлен ручной факт {fid} ({f.subject}, статус: {f.status.value})")

    for fid in sorted(before_manual.keys() - after_manual.keys()):
        f = before_manual[fid]
        changes.append(f"Удалён или отозван ручной факт {fid} ({f.subject})")

    for fid in sorted(before_manual.keys() & after_manual.keys()):
        fb = before_manual[fid]
        fa = after_manual[fid]
        if fb.status != fa.status:
            changes.append(
                f"Изменён статус ручного факта {fid}: {fb.status.value} → {fa.status.value}"
            )
        elif fb.subject != fa.subject or fb.attributes != fa.attributes:
            changes.append(f"Обновлён ручной факт {fid} ({fa.subject})")

    if before_snap.manual_facts_version != after_snap.manual_facts_version and not changes:
        changes.append(
            f"Изменилась версия ручных фактов: "
            f"v{before_snap.manual_facts_version} → v{after_snap.manual_facts_version}"
        )

    return changes


def _comparison_verdict(before_report: Report, after_report: Report) -> tuple[OverallVerdict, str]:
    """Green in a comparison also needs working operations in its own "before" snapshot."""
    summary = after_report.summary
    if not summary.green_allowed:
        return summary.verdict, summary.verdict_text
    before_ops = {op.operation_id: op for op in before_report.working_operations}
    failed: list[str] = []
    not_run: list[str] = []
    for op in after_report.working_operations:
        before = before_ops.get(op.operation_id)
        if before is None or before.status == OperationStatus.NOT_RUN:
            not_run.append(f"«{op.name}»")
        elif before.status != OperationStatus.PASSED:
            failed.append(f"«{op.name}»")
    if failed:
        return (
            OverallVerdict.BASELINE_OPS_FAILED,
            f"Путей не найдено, но в снимке «до» был сбой: {', '.join(failed)}. "
            "Эта пара снимков не подтверждает, что правки сохранили рабочий доступ",
        )
    if not_run:
        return (
            OverallVerdict.INCOMPLETE_CHECK,
            f"Путей не найдено, но в снимке «до» нет проверки: {', '.join(not_run)}. "
            "Сравните со снимком, где рабочие операции проверены",
        )
    return summary.verdict, summary.verdict_text


def compare_reports(
    before_snap: Snapshot,
    before_report: Report,
    after_snap: Snapshot,
    after_report: Report,
) -> ComparisonResult:
    """Compare two comparable snapshots/reports or return explicit refusal (SPEC 4, 9, T07)."""
    refusal_reasons: list[str] = []

    if before_snap.inventory_version != after_snap.inventory_version:
        refusal_reasons.append(
            f"Различается версия инвентаря стенда: "
            f"{before_snap.inventory_version} ≠ {after_snap.inventory_version}"
        )
    before_nodes = {nc.node_id for nc in before_snap.node_coverage}
    after_nodes = {nc.node_id for nc in after_snap.node_coverage}
    if before_snap.expected_nodes_count != after_snap.expected_nodes_count or (
        before_nodes and after_nodes and before_nodes != after_nodes
    ):
        refusal_reasons.append("Различается состав узлов стенда")
    if before_snap.start_node != after_snap.start_node:
        refusal_reasons.append(
            f"Различается стартовый узел: {before_snap.start_node} ≠ {after_snap.start_node}"
        )
    if before_snap.start_privilege != after_snap.start_privilege:
        refusal_reasons.append(
            f"Различается стартовая привилегия: "
            f"{before_snap.start_privilege} ≠ {after_snap.start_privilege}"
        )
    if before_snap.goal_id != after_snap.goal_id:
        refusal_reasons.append(
            f"Различаются цели оценки: {before_snap.goal_id} ≠ {after_snap.goal_id}"
        )
    if before_snap.target_node != after_snap.target_node:
        refusal_reasons.append(
            f"Различается целевой узел: {before_snap.target_node} ≠ {after_snap.target_node}"
        )
    if before_snap.access_level != after_snap.access_level:
        refusal_reasons.append(
            f"Различается уровень доступа цели: "
            f"{before_snap.access_level.value} ≠ {after_snap.access_level.value}"
        )
    if before_snap.rules_version != after_snap.rules_version:
        refusal_reasons.append(
            f"Различается версия правил модели: "
            f"{before_snap.rules_version} ≠ {after_snap.rules_version}"
        )

    for label, snap, report in (
        ("до", before_snap, before_report),
        ("после", after_snap, after_report),
    ):
        totals = report.summary
        if snap.completeness != SnapshotCompleteness.COMPLETE:
            reasons = "; ".join(snap.missing_reasons[:3])
            refusal_reasons.append(
                f"Снимок «{label}» неполный: отсутствие пути в нём ничего не доказывает"
                + (f" ({reasons})" if reasons else "")
            )
        elif not snap.mgmt_isolation_ok:
            refusal_reasons.append(
                f"В снимке «{label}» нарушена изоляция служебной сети: выводы по нему недоступны"
            )
        elif report.summary.truncated or report.summary.count_lower_bound_only:
            refusal_reasons.append(
                f"В снимке «{label}» список путей неполный: показано "
                f"{totals.shown_confirmed_count + totals.shown_conditional_count} из "
                + ("не менее " if totals.count_lower_bound_only else "")
                + str(totals.found_confirmed_count + totals.found_conditional_count)
            )

    weights_changed = before_snap.weights_version != after_snap.weights_version
    manual_changes = _describe_manual_fact_changes(before_snap, after_snap)

    if refusal_reasons:
        return ComparisonResult(
            comparable=False,
            refusal_reasons=refusal_reasons,
            before_snapshot_id=before_snap.id,
            before_at=before_snap.completed_at,
            after_snapshot_id=after_snap.id,
            after_at=after_snap.completed_at,
            goal_id=after_snap.goal_id if before_snap.goal_id == after_snap.goal_id else None,
            access_level=(
                after_snap.access_level
                if before_snap.access_level == after_snap.access_level
                else None
            ),
            rules_version=(
                after_snap.rules_version
                if before_snap.rules_version == after_snap.rules_version
                else None
            ),
            weights_version_changed=weights_changed,
            manual_fact_changes=manual_changes,
            before_operations=list(before_report.working_operations),
            after_operations=list(after_report.working_operations),
            verdict=after_report.summary.verdict,
            verdict_text="Сравнение невозможно: " + "; ".join(refusal_reasons),
        )

    before_by_id = {p.id: p for p in before_report.confirmed_paths}
    after_by_id = {p.id: p for p in after_report.confirmed_paths}

    added_paths = [after_by_id[pid] for pid in sorted(after_by_id.keys() - before_by_id.keys())]
    # A path that only lost a confirmation did not disappear: it stays, now as conditional.
    still_possible = {p.id: p for p in after_report.conditional_paths} | after_by_id
    removed_paths = [
        before_by_id[pid] for pid in sorted(before_by_id.keys() - still_possible.keys())
    ]
    persisted_paths = [
        still_possible[pid] for pid in sorted(before_by_id.keys() & still_possible.keys())
    ]
    verdict, verdict_text = _comparison_verdict(before_report, after_report)

    if weights_changed:
        manual_changes.append(
            f"Изменилась версия весов ({before_snap.weights_version} → "
            f"{after_snap.weights_version}): оценки сложности без пересчёта "
            "в одной версии не сравниваются"
        )

    return ComparisonResult(
        comparable=True,
        refusal_reasons=[],
        before_snapshot_id=before_snap.id,
        before_at=before_snap.completed_at,
        after_snapshot_id=after_snap.id,
        after_at=after_snap.completed_at,
        goal_id=after_snap.goal_id,
        access_level=after_snap.access_level,
        rules_version=after_snap.rules_version,
        weights_version_changed=weights_changed,
        added_paths=added_paths,
        removed_paths=removed_paths,
        persisted_paths=persisted_paths,
        manual_fact_changes=manual_changes,
        before_operations=list(before_report.working_operations),
        after_operations=list(after_report.working_operations),
        verdict=verdict,
        verdict_text=verdict_text,
    )


__all__ = ["build_report", "compare_reports"]
