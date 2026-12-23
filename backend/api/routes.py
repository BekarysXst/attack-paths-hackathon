"""FastAPI /api/v1 router, role enforcement, sanitized errors, and round/check orchestration."""

from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from fastapi import APIRouter, Depends, Header, Query, Request

from backend.api.ops_runner import OperationsRunnerProtocol
from backend.api.report_builder import build_report, compare_reports
from backend.contracts import (
    API_PREFIX,
    CONTRACT_SCHEMA_VERSION,
    AgentNodeReport,
    AgentReportAckResponse,
    CatalogConfig,
    CheckCreateRequest,
    CheckRun,
    CheckStatus,
    ComparisonResult,
    Fact,
    FactsListResponse,
    FactSource,
    FactStatus,
    InventoryConfig,
    JuryRound,
    LabSummaryResponse,
    ManualFactCreateRequest,
    ManualFactRevokeRequest,
    OperationCheckResult,
    OperationStatus,
    PlanPreviewRequest,
    PlanPreviewResponse,
    Report,
    Role,
    RoundEvent,
    RoundShownRequest,
    RoundStartRequest,
    RoundStatus,
    Snapshot,
    SnapshotCompleteness,
    SnapshotListResponse,
    WeightsConfig,
    utc_now,
    validate_no_secret_keys_or_values,
)
from backend.model import evaluate_model
from backend.plans import check_plan_staleness, preview_remediation_plan
from backend.snapshots import (
    Database,
    ImmutableRecordError,
    ManualFactsService,
    RecordNotFoundError,
    SnapshotService,
)
from backend.snapshots.facts import collect_latest_auto_facts, evaluate_manual_fact_status


class ForbiddenRoleError(PermissionError):
    """Raised when an observer attempts a mutating operator-only endpoint (T19)."""


@dataclass
class AppState:
    """Shared runtime state attached to `app.state.ctx`."""

    inventory: InventoryConfig
    weights: WeightsConfig
    catalog: CatalogConfig
    db: Database
    ops_runner: OperationsRunnerProtocol
    executor: ThreadPoolExecutor = field(
        default_factory=lambda: ThreadPoolExecutor(max_workers=4, thread_name_prefix="check-worker")
    )
    check_lock: threading.Lock = field(default_factory=threading.Lock)
    check_seq_lock: threading.Lock = field(default_factory=threading.Lock)
    check_seq: int = 0
    check_sequences: dict[str, int] = field(default_factory=dict)


def get_ctx(request: Request) -> AppState:
    """Retrieve the AppState container from FastAPI application state."""
    ctx: AppState = request.app.state.ctx
    return ctx


def get_caller_role(x_role: str | None = Header(default=None, alias="X-Role")) -> Role:
    """Parse X-Role header (defaults to `observer` when omitted)."""
    if x_role is None or not x_role.strip():
        return Role.OBSERVER
    norm = x_role.strip().lower()
    if norm == Role.OBSERVER.value:
        return Role.OBSERVER
    if norm == Role.OPERATOR.value:
        return Role.OPERATOR
    raise ForbiddenRoleError("Недопустимое значение заголовка X-Role")


def require_operator(role: Role = Depends(get_caller_role)) -> Role:
    """Enforce operator role on mutating endpoints (SPEC 9, T19)."""
    if role != Role.OPERATOR:
        raise ForbiddenRoleError("Операция доступна только роли operator (получено: observer)")
    return role


def _not_run_operations(inventory: InventoryConfig) -> list[OperationCheckResult]:
    return [
        OperationCheckResult(
            operation_id=op.id,
            name=op.name,
            node_id=op.node_id,
            status=OperationStatus.NOT_RUN,
            checked_at=None,
            duration_ms=None,
            details="Рабочая операция ещё не запускалась для данного снимка",
        )
        for op in inventory.working_operations
    ]


def _refresh_report_staleness(state: AppState, report: Report) -> Report:
    if report.recommended_plan is None:
        return report
    latest_snap = state.db.get_latest_snapshot(goal_id=report.snapshot.goal_id)
    current_mf_ver = state.db.get_manual_facts_version()
    stale, stale_reason = check_plan_staleness(
        report.recommended_plan,
        latest_snapshot_id=latest_snap.id if latest_snap else None,
        current_manual_facts_version=current_mf_ver,
    )
    if (
        stale == report.recommended_plan.stale
        and stale_reason == report.recommended_plan.stale_reason
    ):
        return report
    updated_plan = report.recommended_plan.model_copy(
        update={"stale": stale, "stale_reason": stale_reason}
    )
    return report.model_copy(update={"recommended_plan": updated_plan})


def _get_latest_valid_complete_snapshot(
    db: Database,
    *,
    goal_id: str | None = None,
) -> Snapshot | None:
    candidates = db.list_snapshots(
        goal_id=goal_id,
        completeness=SnapshotCompleteness.COMPLETE,
        limit=20,
    )
    for snap in candidates:
        if snap.mgmt_isolation_ok:
            return snap
    return None


def _get_or_build_report(state: AppState, snapshot: Snapshot) -> Report:
    existing = state.db.get_report(snapshot.id)
    if existing is not None:
        return _refresh_report_staleness(state, existing)

    last_complete = _get_latest_valid_complete_snapshot(state.db, goal_id=snapshot.goal_id)
    built = build_report(
        state.inventory,
        state.weights,
        state.catalog,
        snapshot,
        _not_run_operations(state.inventory),
        last_complete_snapshot=last_complete,
    )
    return _refresh_report_staleness(state, built)


def _maybe_advance_active_round(
    state: AppState,
    snapshot: Snapshot,
    report: Report,
    *,
    source_kind: FactSource | None = None,
    manual_action: str | None = None,
) -> None:
    """Transition an active RUNNING round to AWAITING_RENDER if new paths appeared."""
    active_round = state.db.get_active_round(goal_id=snapshot.goal_id)
    if active_round is None or active_round.status != RoundStatus.RUNNING:
        return
    if snapshot.id == active_round.baseline_snapshot_id:
        return

    baseline_snap = state.db.get_snapshot(active_round.baseline_snapshot_id)
    if baseline_snap is None:
        return
    baseline_report = _get_or_build_report(state, baseline_snap)

    baseline_ids = {p.id for p in baseline_report.confirmed_paths}
    current_ids = {p.id for p in report.confirmed_paths}
    new_path_ids = sorted(current_ids - baseline_ids)
    if not new_path_ids:
        return

    baseline_facts_by_id = {f.id: f for f in baseline_snap.facts}
    changed_fact_ids = sorted(
        f.id
        for f in snapshot.facts
        if f.id not in baseline_facts_by_id
        or baseline_facts_by_id[f.id].status != f.status
        or baseline_facts_by_id[f.id].attributes != f.attributes
    )

    sources_set: set[FactSource] = set(active_round.data_sources)
    if source_kind is not None:
        sources_set.add(source_kind)
    for f in snapshot.facts:
        if f.id in changed_fact_ids:
            sources_set.add(f.source)
    if not sources_set:
        sources_set.add(FactSource.AUTO)

    manual_actions = list(active_round.manual_actions)
    if manual_action:
        manual_actions.append(manual_action)

    now = utc_now()
    event = RoundEvent(
        timestamp=now,
        kind="paths_detected",
        message=f"Обнаружено новых путей до цели: {len(new_path_ids)}",
        snapshot_id=snapshot.id,
    )
    updated_round = active_round.model_copy(
        update={
            "status": RoundStatus.AWAITING_RENDER,
            "detected_snapshot_id": snapshot.id,
            "detected_at": now,
            "new_path_ids": new_path_ids,
            "changed_fact_ids": changed_fact_ids,
            "data_sources": sorted(sources_set, key=lambda s: s.value),
            "manual_actions": manual_actions,
            "events": [*active_round.events, event],
        }
    )
    state.db.update_round(updated_round)


def _detect_and_record_round_change(
    state: AppState,
    *,
    source_kind: FactSource,
    manual_action: str | None = None,
) -> None:
    """When a jury round is RUNNING, evaluate current facts and publish snapshot if paths grew."""
    active_round = state.db.get_active_round()
    if active_round is None or active_round.status != RoundStatus.RUNNING:
        return

    baseline_snap = state.db.get_snapshot(active_round.baseline_snapshot_id)
    if baseline_snap is None:
        return
    baseline_report = _get_or_build_report(state, baseline_snap)
    baseline_ids = {p.id for p in baseline_report.confirmed_paths}

    now = utc_now()
    with state.db.connect():
        latest_reports = state.db.get_latest_agent_reports()
        raw_manual = state.db.list_manual_facts()

    auto_facts = collect_latest_auto_facts(
        latest_reports,
        stale_after_sec=state.inventory.timing.stale_after_sec,
        now=now,
    )
    manual_facts = [
        evaluate_manual_fact_status(mf, now=now)
        for mf in raw_manual
        if mf.status in (FactStatus.ACTIVE, FactStatus.EXPIRED)
    ]
    eval_res = evaluate_model(
        inventory=state.inventory,
        weights=state.weights,
        facts=[*auto_facts, *manual_facts],
        goal_id=active_round.goal_id,
    )
    new_ids = {p.id for p in eval_res.confirmed_paths} - baseline_ids
    if not new_ids:
        return

    with state.check_lock:
        # Re-check round status inside lock to avoid duplicate snapshot creation.
        fresh_round = state.db.get_round(active_round.id)
        if fresh_round is None or fresh_round.status != RoundStatus.RUNNING:
            return
        prev_complete = _get_latest_valid_complete_snapshot(
            state.db, goal_id=active_round.goal_id
        )
        snapshot = SnapshotService.build_and_save_snapshot(
            state.db,
            state.inventory,
            state.weights,
            goal_id=active_round.goal_id,
            now=utc_now(),
        )
        working_ops = state.ops_runner.run_all(state.inventory)
        last_complete = (
            snapshot
            if (
                snapshot.completeness == SnapshotCompleteness.COMPLETE
                and snapshot.mgmt_isolation_ok
            )
            else prev_complete
        )
        report = build_report(
            state.inventory,
            state.weights,
            state.catalog,
            snapshot,
            working_ops,
            last_complete_snapshot=last_complete,
        )
        state.db.save_report(report)
        _maybe_advance_active_round(
            state,
            snapshot,
            report,
            source_kind=source_kind,
            manual_action=manual_action,
        )


def _find_newer_completed_check(
    state: AppState,
    *,
    check_id: str,
    goal_id: str,
    started_at: datetime,
    my_seq: int,
) -> CheckRun | None:
    completed = state.db.list_checks(
        status=CheckStatus.COMPLETED,
        goal_id=goal_id,
        limit=50,
    )
    for other in completed:
        if other.id == check_id or other.superseded_by_check_id is not None:
            continue
        other_seq = state.check_sequences.get(other.id)
        if other_seq is not None:
            if other_seq > my_seq:
                return other
        elif other.started_at > started_at:
            return other
    return None


def _execute_check_task(state: AppState, check_id: str, my_seq: int) -> None:
    """Background worker executing ops checks and building an atomic snapshot/report."""
    try:
        initial = state.db.get_check(check_id)
        if initial is None:
            return
        running = initial.model_copy(update={"status": CheckStatus.RUNNING})
        state.db.update_check(running)

        working_ops = state.ops_runner.run_all(state.inventory)

        with state.check_lock:
            current = state.db.get_check(check_id)
            if current is None:
                return

            newer = _find_newer_completed_check(
                state,
                check_id=check_id,
                goal_id=current.goal_id,
                started_at=current.started_at,
                my_seq=my_seq,
            )
            completed_at = utc_now()
            duration_ms = max(
                0,
                int((completed_at - current.started_at).total_seconds() * 1000),
            )

            if newer is not None:
                superseded = current.model_copy(
                    update={
                        "status": CheckStatus.COMPLETED,
                        "completed_at": completed_at,
                        "duration_ms": duration_ms,
                        "snapshot_id": None,
                        "working_operations": working_ops,
                        "superseded_by_check_id": newer.id,
                        "errors": [
                            f"Опоздавший ответ проверки отклонён: уже завершена более новая "
                            f"проверка {newer.id}"
                        ],
                    }
                )
                state.db.update_check(superseded)
                return

            prev_complete = _get_latest_valid_complete_snapshot(
                state.db, goal_id=current.goal_id
            )
            snapshot = SnapshotService.build_and_save_snapshot(
                state.db,
                state.inventory,
                state.weights,
                goal_id=current.goal_id,
                started_at=current.started_at,
                now=completed_at,
            )
            last_complete = (
                snapshot
                if (
                    snapshot.completeness == SnapshotCompleteness.COMPLETE
                    and snapshot.mgmt_isolation_ok
                )
                else prev_complete
            )
            report = build_report(
                state.inventory,
                state.weights,
                state.catalog,
                snapshot,
                working_ops,
                last_complete_snapshot=last_complete,
            )
            state.db.save_report(report)

            done_check = current.model_copy(
                update={
                    "status": CheckStatus.COMPLETED,
                    "completed_at": completed_at,
                    "duration_ms": duration_ms,
                    "snapshot_id": snapshot.id,
                    "working_operations": working_ops,
                    "outcome": report.summary.verdict,
                }
            )
            state.db.update_check(done_check)
            _maybe_advance_active_round(state, snapshot, report)

    except Exception as exc:
        existing = state.db.get_check(check_id)
        if existing is not None:
            completed_at = utc_now()
            duration_ms = max(
                0,
                int((completed_at - existing.started_at).total_seconds() * 1000),
            )
            failed = existing.model_copy(
                update={
                    "status": CheckStatus.FAILED,
                    "completed_at": completed_at,
                    "duration_ms": duration_ms,
                    "errors": [f"Ошибка выполнения проверки: {type(exc).__name__}"],
                }
            )
            state.db.update_check(failed)


def build_api_router() -> APIRouter:
    """Create the versioned `/api/v1` router matching `openapi_spec.py`."""
    router = APIRouter(prefix=API_PREFIX)

    @router.get("/lab", response_model=LabSummaryResponse)
    def get_lab(
        role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> LabSummaryResponse:
        latest = state.db.get_latest_snapshot()
        latest_complete = _get_latest_valid_complete_snapshot(state.db)
        active_round = state.db.get_active_round()
        return LabSummaryResponse(
            schema_version=CONTRACT_SCHEMA_VERSION,
            inventory_version=state.inventory.inventory_version,
            rules_version=state.inventory.rules_version,
            weights_version=state.weights.weights_version,
            catalog_version=state.catalog.catalog_version,
            lab_id=state.inventory.lab.id,
            lab_name=state.inventory.lab.name,
            mode=state.inventory.lab.mode,
            auto_remediate=False,
            start=state.inventory.lab.start,
            timing=state.inventory.timing,
            networks=state.inventory.networks,
            nodes=state.inventory.nodes,
            goals=state.inventory.goals,
            working_operations=state.inventory.working_operations,
            current_role=role,
            latest_snapshot_id=latest.id if latest else None,
            latest_complete_snapshot_id=latest_complete.id if latest_complete else None,
            active_round_id=active_round.id if active_round else None,
        )

    @router.post("/checks", response_model=CheckRun)
    def create_check(
        body: CheckCreateRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> CheckRun:
        if body.goal_id not in state.inventory.goal_map():
            raise ValueError("Указанная цель отсутствует в инвентаре стенда")

        now = utc_now()
        check_id = f"chk-{now.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
        candidate = CheckRun(
            id=check_id,
            idempotency_key=body.idempotency_key,
            goal_id=body.goal_id,
            status=CheckStatus.PENDING,
            started_at=now,
        )
        persisted, created = state.db.create_or_get_check_by_idempotency_key(candidate)
        if not created:
            if persisted.goal_id != body.goal_id:
                raise ImmutableRecordError(
                    "Ключ идемпотентности уже привязан к проверке другой цели"
                )
            return persisted

        with state.check_seq_lock:
            state.check_seq += 1
            seq = state.check_seq
            state.check_sequences[persisted.id] = seq

        state.executor.submit(_execute_check_task, state, persisted.id, seq)
        return persisted

    @router.get("/checks/{check_id}", response_model=CheckRun)
    def get_check(
        check_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> CheckRun:
        check = state.db.get_check(check_id)
        if check is None:
            raise RecordNotFoundError(f"Проверка '{check_id}' не найдена")
        return check

    @router.get("/snapshots", response_model=SnapshotListResponse)
    def list_snapshots(
        goal_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> SnapshotListResponse:
        items = state.db.list_snapshots(goal_id=goal_id, limit=limit, offset=offset)
        return SnapshotListResponse(items=items)

    @router.get("/snapshots/{snapshot_id}", response_model=Snapshot)
    def get_snapshot(
        snapshot_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> Snapshot:
        snap = state.db.get_snapshot(snapshot_id)
        if snap is None:
            raise RecordNotFoundError(f"Снимок '{snapshot_id}' не найден")
        return snap

    @router.get("/reports/{snapshot_id}", response_model=Report)
    def get_report(
        snapshot_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> Report:
        snap = state.db.get_snapshot(snapshot_id)
        if snap is None:
            raise RecordNotFoundError(f"Снимок '{snapshot_id}' не найден")
        return _get_or_build_report(state, snap)

    @router.post("/plans/preview", response_model=PlanPreviewResponse)
    def preview_plan(
        body: PlanPreviewRequest,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> PlanPreviewResponse:
        snap = state.db.get_snapshot(body.snapshot_id)
        if snap is None:
            raise RecordNotFoundError(f"Снимок '{body.snapshot_id}' не найден")

        effective_goal = body.goal_id or snap.goal_id
        if effective_goal not in state.inventory.goal_map():
            raise ValueError("Указанная цель отсутствует в инвентаре стенда")

        measure_map = state.catalog.measure_map()
        for mid in body.measure_ids:
            if mid not in measure_map:
                raise ValueError("Указанная мера отсутствует в каталоге стенда")

        latest_snap = state.db.get_latest_snapshot(goal_id=effective_goal)
        current_mf_ver = state.db.get_manual_facts_version()
        return preview_remediation_plan(
            inventory=state.inventory,
            weights=state.weights,
            catalog=state.catalog,
            snapshot=snap,
            measure_ids=body.measure_ids,
            goal_id=effective_goal,
            latest_snapshot_id=latest_snap.id if latest_snap else None,
            current_manual_facts_version=current_mf_ver,
        )

    @router.get("/comparisons", response_model=ComparisonResult)
    def compare_snapshots(
        before: str = Query(...),
        after: str = Query(...),
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> ComparisonResult:
        before_snap = state.db.get_snapshot(before)
        if before_snap is None:
            raise RecordNotFoundError(f"Исходный снимок '{before}' не найден")
        after_snap = state.db.get_snapshot(after)
        if after_snap is None:
            raise RecordNotFoundError(f"Новый снимок '{after}' не найден")

        before_report = _get_or_build_report(state, before_snap)
        after_report = _get_or_build_report(state, after_snap)
        return compare_reports(before_snap, before_report, after_snap, after_report)

    @router.get("/facts", response_model=FactsListResponse)
    def list_facts(
        node_id: str | None = Query(default=None),
        source: str | None = Query(default=None),
        status: str | None = Query(default=None),
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> FactsListResponse:
        if node_id is not None and node_id not in state.inventory.node_map():
            raise ValueError("Указанный узел отсутствует в инвентаре стенда")
        if source is not None and source not in (FactSource.AUTO.value, FactSource.MANUAL.value):
            raise ValueError("Недопустимый фильтр источника факта (допустимо: auto, manual)")
        if status is not None and status not in {s.value for s in FactStatus}:
            raise ValueError("Недопустимый фильтр статуса факта")
        return ManualFactsService.list_facts(
            state.db,
            state.inventory,
            node_id=node_id,
            source=source,
            status=status,
        )

    @router.post("/facts", response_model=Fact)
    def create_fact(
        body: ManualFactCreateRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> Fact:
        node_map = state.inventory.node_map()
        if body.node_id not in node_map:
            raise ValueError("Указанный узел отсутствует в инвентаре стенда")
        if body.target_node_id is not None and body.target_node_id not in node_map:
            raise ValueError("Указанный целевой узел отсутствует в инвентаре стенда")
        created = ManualFactsService.create_manual_fact(state.db, state.inventory, body)
        _detect_and_record_round_change(
            state,
            source_kind=FactSource.MANUAL,
            manual_action=f"Создан ручной факт {created.id}",
        )
        return created

    @router.post("/facts/{fact_id}/revoke", response_model=Fact)
    def revoke_fact(
        fact_id: str,
        body: ManualFactRevokeRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> Fact:
        return ManualFactsService.revoke_manual_fact(state.db, fact_id, body)

    @router.post("/rounds", response_model=JuryRound)
    def start_round(
        body: RoundStartRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> JuryRound:
        if body.goal_id not in state.inventory.goal_map():
            raise ValueError("Указанная цель отсутствует в инвентаре стенда")
        if body.note is not None:
            validate_no_secret_keys_or_values(body.note, field_path="note")

        baseline = state.db.get_snapshot(body.baseline_snapshot_id)
        if baseline is None:
            raise RecordNotFoundError(
                f"Базовый снимок '{body.baseline_snapshot_id}' не найден"
            )

        started_monotonic_ns = time.monotonic_ns()
        now = utc_now()
        round_id = f"round-{now.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
        limit_ms = state.inventory.timing.jury_round_limit_ms

        jury_round = JuryRound(
            id=round_id,
            baseline_snapshot_id=baseline.id,
            goal_id=body.goal_id,
            status=RoundStatus.RUNNING,
            started_at=now,
            limit_ms=limit_ms,
            events=[
                RoundEvent(
                    timestamp=now,
                    kind="round_started",
                    message=(
                        f"Раунд запущен от базового снимка {baseline.id} "
                        f"(режим отсчёта: {body.change_timestamp_mode})"
                    ),
                    snapshot_id=baseline.id,
                )
            ],
        )
        return state.db.save_round(jury_round, started_monotonic_ns=started_monotonic_ns)

    @router.get("/rounds/{round_id}", response_model=JuryRound)
    def get_round(
        round_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> JuryRound:
        jury_round = state.db.get_round(round_id)
        if jury_round is None:
            raise RecordNotFoundError(f"Раунд жюри '{round_id}' не найден")
        return jury_round

    @router.post("/rounds/{round_id}/shown", response_model=JuryRound)
    def mark_round_shown(
        round_id: str,
        body: RoundShownRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> JuryRound:
        jury_round = state.db.get_round(round_id)
        if jury_round is None:
            raise RecordNotFoundError(f"Раунд жюри '{round_id}' не найден")

        if jury_round.status in (
            RoundStatus.COMPLETED_WITHIN_LIMIT,
            RoundStatus.COMPLETED_OVER_LIMIT,
        ):
            return jury_round

        started_ns = state.db.get_round_monotonic_ns(round_id)
        if started_ns is None:
            raise RecordNotFoundError(f"Метка времени раунда '{round_id}' не найдена")

        snap = state.db.get_snapshot(body.snapshot_id)
        if snap is None:
            raise RecordNotFoundError(f"Снимок '{body.snapshot_id}' не найден")
        if snap.id == jury_round.baseline_snapshot_id:
            raise ValueError(
                "Фиксация показа требует новый снимок, отличный от baseline_snapshot_id"
            )
        if snap.goal_id != jury_round.goal_id:
            raise ValueError("Цель нового снимка не совпадает с целью активного раунда")

        now_ns = time.monotonic_ns()
        now = utc_now()
        duration_ms = max(0, int((now_ns - started_ns) // 1_000_000))
        limit_ms = state.inventory.timing.jury_round_limit_ms
        within_limit = duration_ms <= limit_ms
        final_status = (
            RoundStatus.COMPLETED_WITHIN_LIMIT
            if within_limit
            else RoundStatus.COMPLETED_OVER_LIMIT
        )
        verdict_text = (
            f"Результат показан за {duration_ms} мс (в пределах норматива ≤ {limit_ms} мс)"
            if within_limit
            else f"Результат показан за {duration_ms} мс (превышен норматив {limit_ms} мс)"
        )
        event = RoundEvent(
            timestamp=now,
            kind="result_shown",
            message=verdict_text,
            snapshot_id=snap.id,
        )
        merged_paths = sorted(set(jury_round.new_path_ids) | set(body.new_path_ids))
        updated = jury_round.model_copy(
            update={
                "status": final_status,
                "detected_snapshot_id": jury_round.detected_snapshot_id or snap.id,
                "detected_at": jury_round.detected_at or now,
                "shown_at": now,
                "duration_ms": duration_ms,
                "limit_ms": limit_ms,
                "within_limit": within_limit,
                "new_path_ids": merged_paths,
                "events": [*jury_round.events, event],
                "verdict_text": verdict_text,
            }
        )
        return state.db.update_round(updated)

    @router.post("/agent/reports", response_model=AgentReportAckResponse)
    def ingest_agent_report(
        body: AgentNodeReport,
        x_agent_id: str | None = Header(default=None, alias="X-Agent-Id"),
        state: AppState = Depends(get_ctx),
    ) -> AgentReportAckResponse:
        node_spec = state.inventory.node_map().get(body.node_id)
        if node_spec is None:
            raise ValueError("Указанный узел не зарегистрирован в инвентаре стенда")
        if body.agent_id != node_spec.agent_id:
            raise ValueError("Указанный agent_id не соответствует зарегистрированному агенту узла")
        if x_agent_id is not None and x_agent_id != node_spec.agent_id:
            raise ValueError(
                "Заголовок X-Agent-Id не соответствует зарегистрированному агенту узла"
            )

        ack = SnapshotService.ingest_agent_report(
            state.db,
            state.inventory,
            body,
            agent_id_header=x_agent_id,
        )
        _detect_and_record_round_change(state, source_kind=FactSource.AUTO)
        return ack

    return router


__all__ = ["AppState", "ForbiddenRoleError", "build_api_router", "get_caller_role", "get_ctx"]
