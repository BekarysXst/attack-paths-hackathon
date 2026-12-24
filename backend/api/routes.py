"""FastAPI /api/v1 router: request validation, access checks, and calls to the services."""

from __future__ import annotations

from fastapi import APIRouter, Cookie, Depends, Header, Query, Request, Response

from backend.api.checks import maybe_start_auto_check, report_requested_from, start_check
from backend.api.errors import (
    ApiProblem,
    ForbiddenRoleError,
    bad_request,
    conflict,
    invalid_field,
    not_found,
)
from backend.api.fact_policy import check_manual_fact, check_texts
from backend.api.publication import assemble_report, not_run_operations
from backend.api.report_builder import compare_reports
from backend.api.rounds import (
    Moment,
    mark_shown,
    present_round,
    start_round,
    stop_round,
    track_round_change,
)
from backend.api.security import SESSION_COOKIE, SESSION_MAX_AGE_SEC, verify_agent_token
from backend.api.state import AppState
from backend.contracts import (
    API_PREFIX,
    CONTRACT_SCHEMA_VERSION,
    ActionCreateRequest,
    ActionsResponse,
    AgentNodeReport,
    AgentReportAckResponse,
    AgentTaskAck,
    AgentTaskResult,
    AgentTasksResponse,
    CheckCreateRequest,
    CheckRun,
    ComparisonResult,
    Fact,
    FactsListResponse,
    FactSource,
    FactStatus,
    ForesightPathsResponse,
    ForesightResponse,
    JuryRound,
    LabAction,
    LabSummaryResponse,
    ManualFactCreateRequest,
    ManualFactRevokeRequest,
    PlanPreviewRequest,
    PlanPreviewResponse,
    ProbeTarget,
    RemediationMeasureSpec,
    Report,
    Role,
    RoundForecastResponse,
    RoundShownRequest,
    RoundStartRequest,
    RoundStopRequest,
    Snapshot,
    SnapshotListResponse,
    utc_now,
    validate_no_secret_keys_or_values,
)
from backend.plans import (
    check_plan_staleness,
    derive_measures,
    find_foreseen,
    foresee,
    paths_after_change,
    preview_remediation_plan,
)
from backend.snapshots import ManualFactsService, SnapshotService


def get_ctx(request: Request) -> AppState:
    """Retrieve the AppState container from FastAPI application state."""
    ctx: AppState = request.app.state.ctx
    return ctx


def get_caller_role(x_role: str | None = Header(default=None, alias="X-Role")) -> Role:
    """Parse the claimed role from X-Role (`observer` when omitted)."""
    norm = (x_role or "").strip().lower()
    if norm in ("", Role.OBSERVER.value):
        return Role.OBSERVER
    if norm == Role.OPERATOR.value:
        return Role.OPERATOR
    raise ForbiddenRoleError


def _client_key(
    request: Request,
    x_real_ip: str | None = Header(default=None),
    state: AppState = Depends(get_ctx),
) -> str:
    """Client address; X-Real-IP is believed only when our own proxy sent it."""
    host = request.client.host if request.client is not None else "unknown"
    if x_real_ip and state.proxies.trusts(host):
        return f"{host}|{x_real_ip[:64]}"
    return host


def _remember_operator(response: Response, session: str | None) -> None:
    """Give the browser a session value; a page script cannot read it."""
    if session is not None:
        response.set_cookie(
            SESSION_COOKIE,
            session,
            max_age=SESSION_MAX_AGE_SEC,
            path=API_PREFIX,
            httponly=True,
            samesite="strict",
        )


def require_operator(
    response: Response,
    role: Role = Depends(get_caller_role),
    code: str | None = Header(default=None, alias="X-Operator-Code"),
    session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
    client: str = Depends(_client_key),
    state: AppState = Depends(get_ctx),
) -> Role:
    """Enforce the operator role and, when configured, the operator code (SPEC 9, T19)."""
    if role != Role.OPERATOR:
        raise ForbiddenRoleError
    _remember_operator(response, state.gate.verify(code, client, session))
    return role


def _require_goal(state: AppState, goal_id: str) -> None:
    if goal_id not in state.inventory.goal_map():
        raise bad_request("Указанная цель отсутствует в инвентаре стенда", field="goal_id")


def _require_snapshot(state: AppState, snapshot_id: str) -> Snapshot:
    snapshot = state.db.get_snapshot(snapshot_id)
    if snapshot is None:
        raise not_found("Снимок не найден")
    return snapshot


def _latest_id_for_plan(state: AppState, snapshot_id: str, goal_id: str) -> str | None:
    """Latest snapshot ID for the staleness check.

    A newer snapshot with the same meaning (only operations or time differ) does not make a plan
    outdated, so the plan's own snapshot is returned for it.
    """
    latest_id = state.db.get_latest_snapshot_id(goal_id=goal_id)
    if latest_id is None or latest_id == snapshot_id:
        return latest_id
    source = state.db.get_operations_record(snapshot_id)
    latest = state.db.get_operations_record(latest_id)
    if (
        source is not None
        and latest is not None
        and source.facts_fingerprint is not None
        and source.facts_fingerprint == latest.facts_fingerprint
    ):
        return snapshot_id
    return latest_id


def _with_plan_staleness(state: AppState, report: Report) -> Report:
    plan = report.recommended_plan
    if plan is None:
        return report
    stale, reason = check_plan_staleness(
        plan,
        latest_snapshot_id=_latest_id_for_plan(state, report.snapshot_id, report.snapshot.goal_id),
        current_manual_facts_version=state.db.get_manual_facts_version(),
    )
    return report.model_copy(
        update={
            "recommended_plan": plan.model_copy(update={"stale": stale, "stale_reason": reason})
        }
    )


def _report_for(state: AppState, snapshot: Snapshot) -> Report:
    stored = state.db.get_report(snapshot.id)
    report = stored or assemble_report(state, snapshot, not_run_operations(state.inventory))
    return _with_plan_staleness(state, report)


def _has_new_probe_targets(
    state: AppState, report: AgentNodeReport, targets: list[ProbeTarget]
) -> bool:
    """True once per new port or network: the node should probe it now, not one interval later."""
    probed = {
        (p.target_node, p.port, net) for p in report.peer_reachability for net in (p.network, "")
    }
    hinted = state.hinted_probes.setdefault(report.node_id, set())
    fresh = (
        {(t.node_id, t.port, net) for t in targets for net in t.addresses or [""]} - probed - hinted
    )
    hinted |= fresh
    return bool(fresh)


def _plan_outdated(message: str) -> ApiProblem:
    """Its own code: the screen waits for the new check and repeats the confirmed command."""
    return ApiProblem(409, "plan_outdated", message)


def _measures_to_run(state: AppState, body: ActionCreateRequest) -> list[RemediationMeasureSpec]:
    """Measures of an up-to-date plan that keep the services and the observability working."""
    if body.snapshot_id is None or not body.target_ids:
        raise bad_request("Не указаны правки или снимок, по которому они выбраны")
    snapshot = _require_snapshot(state, body.snapshot_id)
    if _latest_id_for_plan(state, snapshot.id, snapshot.goal_id) != snapshot.id:
        raise _plan_outdated("Стенд изменился после этого плана. Посмотрите обновлённый план")
    drift = state.live.drift_from(snapshot.id, state.live.observe(utc_now()))
    if drift is not None and drift.changed:
        raise _plan_outdated("Стенд изменился после этого плана. Дождитесь новой проверки")
    derived = derive_measures(state.inventory, state.catalog, snapshot.facts)
    known = {m.id: m for m in (*derived, *state.catalog.measures)}
    if not known.keys() >= set(body.target_ids):
        raise bad_request("Такой меры нет в каталоге и в этом снимке", field="target_ids")
    measures = [known[measure_id] for measure_id in dict.fromkeys(body.target_ids)]
    forecast = preview_remediation_plan(
        inventory=state.inventory,
        weights=state.weights,
        catalog=state.catalog,
        snapshot=snapshot,
        measure_ids=[m.id for m in measures],
        goal_id=snapshot.goal_id,
        extra_measures=derived,
    ).forecast
    if forecast.breaks_operations or forecast.breaks_observability:
        raise conflict("Эти правки ломают рабочий сервис или наблюдение за узлом")
    if any(m.needs_owner_approval for m in measures) and not body.owner_approved:
        raise conflict("Сначала получите согласие владельца узла и отметьте это")
    return measures


def _require_allowed_in_round(state: AppState, body: ActionCreateRequest) -> None:
    """Refuse a button that would open old paths itself: the round must count only new changes."""
    active = state.db.get_active_round()
    if active is None:
        return
    if body.kind == "restore":
        raise conflict("Идёт раунд. Вернуть стенд можно после его завершения")
    if body.kind == "undo" and body.target_ids:
        undone = state.actions.find(body.target_ids[0])
        if undone is not None and (
            undone.kind == "measure" or undone.created_at < active.started_at
        ):
            raise conflict("Идёт раунд. Отменить это действие можно после его завершения")


def _run_action(state: AppState, body: ActionCreateRequest) -> LabAction:
    if body.kind == "measure":
        return state.actions.apply_measures(_measures_to_run(state, body))
    if body.kind == "restore":
        return state.actions.restore(state.decoys.state().planted_node_ids)
    if len(body.target_ids) != 1:
        raise bad_request("Нужно указать одну цель действия", field="target_ids")
    if body.kind == "undo":
        return state.actions.undo(body.target_ids[0])
    if body.kind == "decoy":
        return state.actions.plant_decoy(body.target_ids[0])
    return state.actions.apply_weakness(body.target_ids[0])


def build_api_router() -> APIRouter:
    """Create the versioned `/api/v1` router matching `openapi_spec.py`."""
    router = APIRouter(prefix=API_PREFIX)

    @router.get("/lab", response_model=LabSummaryResponse)
    def get_lab(
        response: Response,
        role: Role = Depends(get_caller_role),
        code: str | None = Header(default=None, alias="X-Operator-Code"),
        session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
        client: str = Depends(_client_key),
        state: AppState = Depends(get_ctx),
    ) -> LabSummaryResponse:
        current_role, new_session = state.gate.verified_role(role, code, client, session)
        _remember_operator(response, new_session)
        latest_id = state.db.get_latest_snapshot_id()
        active_round = state.db.get_active_round()
        inventory = state.inventory
        return LabSummaryResponse(
            schema_version=CONTRACT_SCHEMA_VERSION,
            inventory_version=inventory.inventory_version,
            rules_version=inventory.rules_version,
            weights_version=state.weights.weights_version,
            catalog_version=state.catalog.catalog_version,
            lab_id=inventory.lab.id,
            lab_name=inventory.lab.name,
            mode=inventory.lab.mode,
            auto_remediate=False,
            start=inventory.lab.start,
            timing=inventory.timing,
            networks=inventory.networks,
            nodes=inventory.nodes,
            goals=inventory.goals,
            working_operations=inventory.working_operations,
            current_role=current_role,
            latest_snapshot_id=latest_id,
            latest_complete_snapshot_id=state.db.get_latest_snapshot_id(trustworthy_only=True),
            active_round_id=active_round.id if active_round else None,
            operator_code_required=state.gate.required,
            live=state.live.live_state(utc_now(), latest_id),
            decoys=state.decoys.state(),
        )

    @router.post("/checks", response_model=CheckRun)
    def create_check(
        body: CheckCreateRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> CheckRun:
        _require_goal(state, body.goal_id)
        return start_check(state, body.goal_id, idempotency_key=body.idempotency_key)

    @router.get("/checks/{check_id}", response_model=CheckRun)
    def get_check(
        check_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> CheckRun:
        check = state.db.get_check(check_id)
        if check is None:
            raise not_found("Проверка не найдена")
        return check

    @router.get("/snapshots", response_model=SnapshotListResponse)
    def list_snapshots(
        goal_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> SnapshotListResponse:
        return SnapshotListResponse(
            items=state.db.list_snapshot_items(goal_id=goal_id, limit=limit, offset=offset)
        )

    @router.get("/snapshots/{snapshot_id}", response_model=Snapshot)
    def get_snapshot(
        snapshot_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> Snapshot:
        return _require_snapshot(state, snapshot_id)

    @router.get("/reports/{snapshot_id}", response_model=Report)
    def get_report(
        snapshot_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> Report:
        return _report_for(state, _require_snapshot(state, snapshot_id))

    @router.post("/plans/preview", response_model=PlanPreviewResponse)
    def preview_plan(
        body: PlanPreviewRequest,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> PlanPreviewResponse:
        snapshot = _require_snapshot(state, body.snapshot_id)
        goal_id = body.goal_id or snapshot.goal_id
        _require_goal(state, goal_id)

        derived = derive_measures(state.inventory, state.catalog, snapshot.facts)
        known_ids = {m.id for m in (*state.catalog.measures, *derived)}
        if not known_ids.issuperset(body.measure_ids):
            raise bad_request(
                "Указанная мера отсутствует в каталоге и среди мер этого снимка",
                field="measure_ids",
            )
        return preview_remediation_plan(
            inventory=state.inventory,
            weights=state.weights,
            catalog=state.catalog,
            snapshot=snapshot,
            measure_ids=body.measure_ids,
            goal_id=goal_id,
            latest_snapshot_id=_latest_id_for_plan(state, snapshot.id, goal_id),
            current_manual_facts_version=state.db.get_manual_facts_version(),
            extra_measures=derived,
        )

    @router.get("/foresight/{snapshot_id}", response_model=ForesightResponse)
    def get_foresight(
        snapshot_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> ForesightResponse:
        snapshot = _require_snapshot(state, snapshot_id)
        derived = derive_measures(state.inventory, state.catalog, snapshot.facts)
        return foresee(
            inventory=state.inventory,
            weights=state.weights,
            snapshot=snapshot,
            measures=[*state.catalog.measures, *derived],
        )

    @router.get("/foresight/{snapshot_id}/{change_id}", response_model=ForesightPathsResponse)
    def get_foresight_paths(
        snapshot_id: str,
        change_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> ForesightPathsResponse:
        paths = paths_after_change(
            inventory=state.inventory,
            weights=state.weights,
            snapshot=_require_snapshot(state, snapshot_id),
            change_id=change_id,
        )
        if paths is None:
            raise not_found("Такого изменения нет в списке для этого снимка")
        return ForesightPathsResponse(change_id=change_id, paths=paths)

    @router.get("/comparisons", response_model=ComparisonResult)
    def compare_snapshots(
        before: str = Query(...),
        after: str = Query(...),
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> ComparisonResult:
        before_snap = _require_snapshot(state, before)
        after_snap = _require_snapshot(state, after)
        return compare_reports(
            before_snap,
            _report_for(state, before_snap),
            after_snap,
            _report_for(state, after_snap),
        )

    @router.get("/facts", response_model=FactsListResponse)
    def list_facts(
        node_id: str | None = Query(default=None),
        source: str | None = Query(default=None),
        status: str | None = Query(default=None),
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> FactsListResponse:
        if node_id is not None and node_id not in state.inventory.node_map():
            raise bad_request("Указанный узел отсутствует в инвентаре стенда", field="node_id")
        if source is not None and source not in {s.value for s in FactSource}:
            raise bad_request(
                "Недопустимый фильтр источника факта (допустимо: auto, manual)", field="source"
            )
        if status is not None and status not in {s.value for s in FactStatus}:
            raise bad_request("Недопустимый фильтр статуса факта", field="status")
        return ManualFactsService.list_facts(
            state.db, state.inventory, node_id=node_id, source=source, status=status
        )

    @router.post("/facts", response_model=Fact)
    def create_fact(
        body: ManualFactCreateRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> Fact:
        check_manual_fact(body, state.inventory)
        if body.supersedes_fact_id is not None:
            old = state.db.get_manual_fact(body.supersedes_fact_id)
            if old is not None and old.fact_type != body.fact_type:
                raise invalid_field("Исправление не меняет категорию факта", field="fact_type")
        created = ManualFactsService.create_manual_fact(state.db, state.inventory, body)
        verb = "Исправлен" if body.supersedes_fact_id else "Создан"
        track_round_change(
            state, source=FactSource.MANUAL, manual_action=f"{verb} ручной факт {created.id}"
        )
        maybe_start_auto_check(state)
        return created

    @router.post("/facts/{fact_id}/revoke", response_model=Fact)
    def revoke_fact(
        fact_id: str,
        body: ManualFactRevokeRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> Fact:
        check_texts({"reason": body.reason, "author": body.author})
        revoked = ManualFactsService.revoke_manual_fact(state.db, fact_id, body)
        track_round_change(
            state, source=FactSource.MANUAL, manual_action=f"Отозван ручной факт {revoked.id}"
        )
        maybe_start_auto_check(state)
        return revoked

    @router.post("/rounds", response_model=JuryRound)
    def create_round(
        body: RoundStartRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> JuryRound:
        moment = Moment.now()
        _require_goal(state, body.goal_id)
        if body.note is not None:
            try:
                validate_no_secret_keys_or_values(body.note, field_path="note")
            except ValueError as exc:
                raise invalid_field(
                    "Поле содержит запрещённый формат секретных данных", field="note"
                ) from exc
        return start_round(state, body, moment)

    @router.get("/rounds/{round_id}", response_model=JuryRound)
    def get_round(
        round_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> JuryRound:
        jury_round = state.db.get_round(round_id)
        if jury_round is None:
            raise not_found("Раунд жюри не найден")
        return present_round(state, jury_round)

    @router.get("/rounds/{round_id}/forecast", response_model=RoundForecastResponse)
    def get_round_forecast(
        round_id: str,
        _role: Role = Depends(get_caller_role),
        state: AppState = Depends(get_ctx),
    ) -> RoundForecastResponse:
        jury_round = state.db.get_round(round_id)
        if jury_round is None:
            raise not_found("Раунд жюри не найден")
        baseline = _require_snapshot(state, jury_round.baseline_snapshot_id)
        detected = (
            _require_snapshot(state, jury_round.detected_snapshot_id)
            if jury_round.detected_snapshot_id is not None
            else baseline
        )
        changes, checked, opening = find_foreseen(
            inventory=state.inventory,
            weights=state.weights,
            before=baseline,
            after=detected,
            new_path_ids=jury_round.new_path_ids,
        )
        return RoundForecastResponse(
            round_id=round_id,
            checked_count=checked,
            opening_count=opening,
            change_id=changes[0].id if changes else None,
            title="; ".join(c.title for c in changes) or None,
        )

    @router.post("/rounds/{round_id}/shown", response_model=JuryRound)
    def mark_round_shown(
        round_id: str,
        body: RoundShownRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> JuryRound:
        moment = Moment.now()
        finished = mark_shown(state, round_id, body.snapshot_id, body.new_path_ids, moment)
        maybe_start_auto_check(state)
        return finished

    @router.post("/rounds/{round_id}/stop", response_model=JuryRound)
    def cancel_round(
        round_id: str,
        body: RoundStopRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> JuryRound:
        stopped = stop_round(state, round_id, body.reason, conclude=body.conclude)
        maybe_start_auto_check(state)
        return stopped

    @router.get("/actions", response_model=ActionsResponse)
    def list_actions(
        _role: Role = Depends(get_caller_role), state: AppState = Depends(get_ctx)
    ) -> ActionsResponse:
        return state.actions.overview()

    @router.post("/actions", response_model=LabAction)
    def start_action(
        body: ActionCreateRequest,
        _role: Role = Depends(require_operator),
        state: AppState = Depends(get_ctx),
    ) -> LabAction:
        # The lock keeps a round from starting between the check and the command.
        with state.round_lock:
            _require_allowed_in_round(state, body)
            action = _run_action(state, body)
        track_round_change(
            state, source=FactSource.AUTO, manual_action=f"Кнопка на экране: {action.title}"
        )
        return action

    @router.get("/agent/tasks", response_model=AgentTasksResponse)
    def take_agent_tasks(
        node_id: str = Query(min_length=1, max_length=64),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        state: AppState = Depends(get_ctx),
    ) -> AgentTasksResponse:
        verify_agent_token(state.settings.agent_tokens, node_id, x_agent_token)
        return AgentTasksResponse(tasks=state.actions.take_tasks(node_id))

    @router.post("/agent/tasks/result", response_model=AgentTaskAck)
    def finish_agent_task(
        body: AgentTaskResult,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        state: AppState = Depends(get_ctx),
    ) -> AgentTaskAck:
        verify_agent_token(state.settings.agent_tokens, body.node_id, x_agent_token)
        return AgentTaskAck(accepted=state.actions.accept_result(body))

    @router.post("/agent/reports", response_model=AgentReportAckResponse)
    def ingest_agent_report(
        body: AgentNodeReport,
        x_agent_id: str | None = Header(default=None, alias="X-Agent-Id"),
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        state: AppState = Depends(get_ctx),
    ) -> AgentReportAckResponse:
        node_spec = state.inventory.node_map().get(body.node_id)
        if node_spec is None:
            raise bad_request(
                "Указанный узел не зарегистрирован в инвентаре стенда", field="node_id"
            )
        verify_agent_token(state.settings.agent_tokens, body.node_id, x_agent_token)
        if body.agent_id != node_spec.agent_id or x_agent_id not in (None, node_spec.agent_id):
            raise bad_request(
                "Идентификатор агента не соответствует зарегистрированному агенту узла",
                field="agent_id",
            )
        try:
            # A snapshot refuses such values too; one bad report must not block every check.
            validate_no_secret_keys_or_values(body.model_dump(mode="json"), field_path="report")
        except ValueError as exc:
            raise invalid_field(
                "Отчёт содержит запрещённый формат секретных данных", field="report"
            ) from exc

        ack = SnapshotService.ingest_agent_report(
            state.db, state.inventory, body, agent_id_header=x_agent_id
        )
        if ack.accepted:  # otherwise a newer report of this node is already stored
            state.decoys.observe(body)
            state.notify_report()
            track_round_change(state, source=FactSource.AUTO)
            maybe_start_auto_check(state)
        # Both are evaluated: one request to report covers new ports and a waiting check.
        new_ports = _has_new_probe_targets(state, body, ack.probe_targets)
        wanted = report_requested_from(state, body.node_id)
        return ack.model_copy(update={"report_now": new_ports or wanted})

    return router


__all__ = ["build_api_router", "get_caller_role", "get_ctx", "require_operator"]
