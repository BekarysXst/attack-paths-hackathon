"""Check lifecycle: wait for fresh reports, run operations, publish snapshot with its report."""

from __future__ import annotations

import time
import uuid
from datetime import datetime

from backend.api.errors import conflict, log_unexpected
from backend.api.publication import assemble_report
from backend.api.rounds import advance_round_with_report
from backend.api.state import AppState
from backend.contracts import (
    CheckRun,
    CheckStatus,
    OperationCheckResult,
    OperationStatus,
    Report,
    RoundStatus,
    Snapshot,
    utc_now,
)
from backend.model import evaluate_model
from backend.snapshots import SnapshotService, facts_fingerprint, nodes_with_fresh_reports

RESTART_REASON = "Проверка прервана перезапуском приложения. Запустите её снова"
_AWAITING_RENDER_HOLD_SEC = 30.0


class CheckInterruptedError(Exception):
    """The service is stopping while a check is still running."""


def report_requested_from(state: AppState, node_id: str) -> bool:
    """True while some check still waits for new data of this node."""
    for since in list(state.waiting_checks.values()):
        heads = state.db.list_report_heads_since(since)
        if node_id not in nodes_with_fresh_reports(heads, since=since):
            return True
    return False


def _has_paths_now(state: AppState, goal_id: str) -> bool:
    result = evaluate_model(
        inventory=state.inventory,
        weights=state.weights,
        facts=state.live.observe(utc_now()).facts,
        goal_id=goal_id,
    )
    return result.found_confirmed_count > 0


def _wait_for_reports(
    state: AppState, check: CheckRun, since: datetime, *, automatic: bool
) -> tuple[CheckRun, bool]:
    """Block until every node sent data collected after `since`, or the timeout passed.

    Returns False as the second value when an automatic check stopped waiting because a path
    appeared meanwhile: such news must not wait for the remaining nodes.
    """
    expected = {node.id for node in state.inventory.nodes}
    deadline = time.monotonic() + state.report_wait_sec
    state.waiting_checks[check.id] = since
    try:
        while True:
            with state.reports_arrived:
                version = state.reports_version
            answered = nodes_with_fresh_reports(
                state.db.list_report_heads_since(since), since=since
            )
            waiting_for = sorted(expected - answered)
            if check.phase != "waiting_reports" or waiting_for != check.waiting_for_nodes:
                check = check.model_copy(
                    update={"phase": "waiting_reports", "waiting_for_nodes": waiting_for}
                )
                state.db.update_check(check)
            remaining = deadline - time.monotonic()
            if not waiting_for or remaining <= 0:
                return check, True
            if automatic and _has_paths_now(state, check.goal_id):
                return check, False
            if state.stopping.is_set():
                raise CheckInterruptedError
            with state.reports_arrived:
                if state.reports_version == version:
                    state.reports_arrived.wait(timeout=min(remaining, 1.0))
    finally:
        state.waiting_checks.pop(check.id, None)


def _find_newer_completed_check(
    state: AppState, *, check_id: str, goal_id: str, started_at: datetime, my_seq: int
) -> CheckRun | None:
    for other in state.db.list_checks(status=CheckStatus.COMPLETED, goal_id=goal_id, limit=50):
        if other.id == check_id or other.superseded_by_check_id is not None:
            continue
        other_seq = state.check_sequences.get(other.id)
        if other_seq is not None:
            if other_seq > my_seq:
                return other
        elif other.started_at > started_at:
            return other
    return None


def _elapsed_ms(started_at: datetime, now: datetime) -> int:
    return max(0, int((now - started_at).total_seconds() * 1000))


def _publish(
    state: AppState,
    check: CheckRun,
    operations: list[OperationCheckResult],
    *,
    since: datetime | None,
    green_needs_wait: bool,
) -> tuple[Snapshot, Report] | None:
    """Save snapshot, report and check result together.

    Returns None without saving when `green_needs_wait` and the result would be green.
    """
    now = utc_now()
    snapshot = SnapshotService.build_snapshot(
        state.db,
        state.inventory,
        state.weights,
        goal_id=check.goal_id,
        started_at=check.started_at,
        now=now,
        reports_required_since=since,
    )
    report = assemble_report(state, snapshot, operations)
    if green_needs_wait and report.summary.green_allowed:
        return None
    completed_at = utc_now()
    with state.db.transaction():
        state.db.save_snapshot_with_report(
            snapshot, report, facts_fingerprint=facts_fingerprint(snapshot.facts)
        )
        state.db.update_check(
            check.model_copy(
                update={
                    "status": CheckStatus.COMPLETED,
                    "phase": "done",
                    "completed_at": completed_at,
                    "duration_ms": _elapsed_ms(check.started_at, completed_at),
                    "snapshot_id": snapshot.id,
                    "working_operations": report.working_operations,
                    "outcome": report.summary.verdict,
                }
            )
        )
    return snapshot, report


def _supersede(
    state: AppState, check: CheckRun, newer: CheckRun, operations: list[OperationCheckResult]
) -> None:
    now = utc_now()
    state.db.update_check(
        check.model_copy(
            update={
                "status": CheckStatus.COMPLETED,
                "phase": "done",
                "completed_at": now,
                "duration_ms": _elapsed_ms(check.started_at, now),
                "working_operations": operations,
                "superseded_by_check_id": newer.id,
                "errors": [
                    "Опоздавший ответ проверки отклонён: уже завершена более новая "
                    f"проверка {newer.id}"
                ],
            }
        )
    )


def _run_check(state: AppState, check: CheckRun, my_seq: int, *, automatic: bool) -> None:
    """Run a check to the end.

    A check started by a person waits for reports collected after its start. An automatic one
    publishes bad news from stored reports at once, but a green result makes it start over and
    wait: "no paths" is shown only from data collected after that moment.
    """
    check = check.model_copy(update={"status": CheckStatus.RUNNING})
    state.db.update_check(check)
    can_wait = state.report_wait_sec > 0
    since = check.started_at if can_wait and not automatic else None
    while True:
        if since is not None:
            check, waited = _wait_for_reports(state, check, since, automatic=automatic)
            since = since if waited else None
        check = check.model_copy(update={"phase": "operations", "waiting_for_nodes": []})
        state.db.update_check(check)
        operations = state.ops_runner.run_all(state.inventory)

        check = check.model_copy(update={"phase": "model"})
        state.db.update_check(check)
        with state.check_lock:
            newer = _find_newer_completed_check(
                state,
                check_id=check.id,
                goal_id=check.goal_id,
                started_at=check.started_at,
                my_seq=my_seq,
            )
            if newer is not None:
                _supersede(state, check, newer, operations)
                return
            published = _publish(
                state,
                check,
                operations,
                since=since,
                green_needs_wait=can_wait and since is None,
            )
        if published is not None:
            advance_round_with_report(state, *published)
            return
        since = utc_now()


def _check_worker(state: AppState, check_id: str, my_seq: int, automatic: bool) -> None:
    """Background entry point: any failure ends the check with a sanitized reason."""
    try:
        check = state.db.get_check(check_id)
        if check is not None:
            _run_check(state, check, my_seq, automatic=automatic)
    except Exception as exc:
        interrupted = isinstance(exc, CheckInterruptedError)
        if not interrupted:
            log_unexpected(exc)
        check = state.db.get_check(check_id)
        # A failure after publication (round bookkeeping) must not undo a finished check.
        if check is not None and check.status != CheckStatus.COMPLETED:
            now = utc_now()
            reason = (
                RESTART_REASON
                if interrupted
                else f"Ошибка выполнения проверки: {type(exc).__name__}"
            )
            state.db.update_check(
                check.model_copy(
                    update={
                        "status": CheckStatus.FAILED,
                        "completed_at": now,
                        "duration_ms": _elapsed_ms(check.started_at, now),
                        "waiting_for_nodes": [],
                        "errors": [reason],
                    }
                )
            )
    finally:
        with state.check_seq_lock:
            state.running_checks.discard(check_id)


def start_check(
    state: AppState, goal_id: str, *, idempotency_key: str | None = None, automatic: bool = False
) -> CheckRun:
    """Create a check and run it in background; a repeated key returns the existing check."""
    now = utc_now()
    candidate = CheckRun(
        id=f"chk-{now.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}",
        idempotency_key=idempotency_key,
        goal_id=goal_id,
        status=CheckStatus.PENDING,
        started_at=now,
    )
    persisted, created = state.db.create_or_get_check_by_idempotency_key(candidate)
    if not created:
        if persisted.goal_id != goal_id:
            raise conflict("Ключ идемпотентности уже привязан к проверке другой цели")
        return persisted

    with state.check_seq_lock:
        state.check_seq += 1
        seq = state.check_seq
        state.check_sequences[persisted.id] = seq
        state.running_checks.add(persisted.id)
    state.executor.submit(_check_worker, state, persisted.id, seq, automatic)
    return persisted


def _auto_check_goal(state: AppState, latest: str | None) -> str:
    """Keep watching the goal the operator looked at last."""
    snapshot = state.db.get_snapshot(latest) if latest is not None else None
    if snapshot is not None and snapshot.goal_id in state.inventory.goal_map():
        return snapshot.goal_id
    default = next((g for g in state.inventory.goals if g.is_default), state.inventory.goals[0])
    return default.id


def _new_path_is_being_shown(state: AppState, now: datetime) -> bool:
    """Do not replace the snapshot a jury round is about to show; a forgotten round expires."""
    active = state.db.get_active_round()
    return (
        active is not None
        and active.status == RoundStatus.AWAITING_RENDER
        and active.detected_at is not None
        and (now - active.detected_at).total_seconds() < _AWAITING_RENDER_HOLD_SEC
    )


def maybe_start_auto_check(
    state: AppState, *, changed_operations: tuple[str, ...] = ()
) -> CheckRun | None:
    """Start a check when the lab differs by meaning from the latest snapshot.

    Nothing is started while another check runs, within the minimum gap after the previous
    automatic one, or twice for an unchanged state within the retry interval. The last rule keeps
    the database from growing when a check cannot remove the difference (a node that answers
    too late).
    `changed_operations` describes operations whose result no longer matches the latest report.
    """
    if not state.settings.auto_check or state.stopping.is_set():
        return None
    with state.auto_lock:
        now = utc_now()
        # Observed even while a check runs: a change that comes and goes must be counted.
        current = state.live.observe(now)
        with state.check_seq_lock:
            if state.running_checks:
                return None
        mono = time.monotonic()
        since_last = mono - state.last_auto_check_at if state.last_auto_check_at else None
        if since_last is not None and since_last < state.settings.auto_check_min_gap_sec:
            return None

        latest = state.db.get_latest_snapshot_id()
        warming_up = mono - state.started_monotonic < state.auto_check_grace_sec
        if not current.all_fresh and (latest is None or warming_up):
            return None
        if latest is not None:
            drift = state.live.drift_from(latest, current)
            record = state.db.get_operations_record(latest)
            not_run = record is None or OperationStatus.NOT_RUN in record.statuses.values()
            if not (changed_operations or not_run or (drift is not None and drift.changed)):
                return None
        if _new_path_is_being_shown(state, now):
            return None

        trigger = (latest is None, changed_operations, current.revision)
        if (
            trigger == state.last_auto_trigger
            and since_last is not None
            and since_last < state.settings.auto_check_retry_sec
        ):
            return None
        state.last_auto_check_at = mono
        state.last_auto_trigger = trigger
        return start_check(state, _auto_check_goal(state, latest), automatic=True)


__all__ = [
    "RESTART_REASON",
    "maybe_start_auto_check",
    "report_requested_from",
    "start_check",
]
