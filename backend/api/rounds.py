"""Jury round: start conditions, change tracking, detection of new paths, server-side timing."""

from __future__ import annotations

import time
import uuid
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from backend.api.errors import ApiProblem, bad_request, conflict, not_found
from backend.api.publication import assemble_report, not_run_operations
from backend.api.report_builder import with_paths_shown
from backend.api.state import AppState
from backend.contracts import (
    FactSource,
    JuryRound,
    ModelEvaluationResult,
    OperationStatus,
    Report,
    RoundEvent,
    RoundStartRequest,
    RoundStatus,
    Snapshot,
    SnapshotCompleteness,
    utc_now,
)
from backend.model import evaluate_model
from backend.snapshots import (
    SnapshotService,
    current_clock_id,
    diff_facts,
    facts_fingerprint,
)

ACTIVE_STATUSES = (RoundStatus.RUNNING, RoundStatus.AWAITING_RENDER)
COMPLETED_STATUSES = (RoundStatus.COMPLETED_WITHIN_LIMIT, RoundStatus.COMPLETED_OVER_LIMIT)
_CLOCK_TOLERANCE_MS = 2000
_MAX_EVENTS = 200
_ALL_PATHS = 1_000_000
_NEW_PATHS_SHOWN = 100


@dataclass(frozen=True, slots=True)
class Moment:
    """One instant on both clocks, taken as early as possible in a request."""

    monotonic_ns: int
    wall: datetime

    @classmethod
    def now(cls) -> Moment:
        return cls(monotonic_ns=time.monotonic_ns(), wall=utc_now())


@dataclass(frozen=True, slots=True)
class Elapsed:
    ms: int
    clock: Literal["monotonic", "wall"]


def measure_elapsed(state: AppState, jury_round: JuryRound, moment: Moment) -> Elapsed:
    """Time since the round start, never shorter than it really was.

    The monotonic clock is used while it is the same clock the round was started on. After a host
    reboot its value starts over, and during suspend it stands still: in both cases the wall
    clock is longer and wins. Wall time cannot be shorter than the latest recorded event.
    """
    started_ns = state.db.get_round_monotonic_ns(jury_round.id)
    clock_id = state.db.get_round_clock_id(jury_round.id)
    wall_ms = int((moment.wall - jury_round.started_at).total_seconds() * 1000)
    if (
        started_ns is not None
        and clock_id == current_clock_id()
        and moment.monotonic_ns >= started_ns
    ):
        monotonic_ms = (moment.monotonic_ns - started_ns) // 1_000_000
        if wall_ms - monotonic_ms <= _CLOCK_TOLERANCE_MS:
            return Elapsed(ms=monotonic_ms, clock="monotonic")
    event_offsets = [
        int((e.timestamp - jury_round.started_at).total_seconds() * 1000) for e in jury_round.events
    ]
    return Elapsed(ms=max(0, wall_ms, *event_offsets), clock="wall")


def present_round(
    state: AppState, jury_round: JuryRound, moment: Moment | None = None
) -> JuryRound:
    """Add the live server-side timer to a response while the round is active."""
    if jury_round.status not in ACTIVE_STATUSES:
        return jury_round
    elapsed = measure_elapsed(state, jury_round, moment or Moment.now())
    return jury_round.model_copy(update={"elapsed_ms": elapsed.ms})


def _event(now: datetime, kind: str, message: str, snapshot_id: str | None = None) -> RoundEvent:
    return RoundEvent(timestamp=now, kind=kind, message=message, snapshot_id=snapshot_id)


def _baseline_rejected(message: str) -> ApiProblem:
    return ApiProblem(409, "baseline_rejected", message, field="baseline_snapshot_id")


def _require_usable_baseline(
    state: AppState, baseline: Snapshot, goal_id: str, now: datetime
) -> None:
    """The countdown is honest only when it starts from a verified copy of the current state."""
    if baseline.goal_id != goal_id:
        raise _baseline_rejected("Исходный снимок сделан для другой цели. Нужна новая проверка")
    if baseline.completeness != SnapshotCompleteness.COMPLETE:
        raise _baseline_rejected("Исходный снимок неполный. Нужна новая полная проверка")
    if not baseline.mgmt_isolation_ok:
        raise _baseline_rejected("В исходном снимке нарушена изоляция служебной сети")
    if (
        baseline.inventory_version != state.inventory.inventory_version
        or baseline.rules_version != state.inventory.rules_version
    ):
        raise _baseline_rejected(
            "Исходный снимок сделан по другой версии правил или состава стенда. "
            "Нужна новая проверка"
        )
    current = state.live.observe(now)
    if not current.all_fresh:
        raise _baseline_rejected(
            f"Сейчас нет свежих данных от узлов: {', '.join(current.silent_nodes)}. "
            "Дождитесь их отчётов"
        )
    if not all(nc.mgmt_isolation_ok for nc in current.coverage):
        raise _baseline_rejected("Сейчас нарушена изоляция служебной сети стенда")
    if current.fingerprint != facts_fingerprint(baseline.facts):
        drift = state.live.drift_from(baseline.id, current)
        count = drift.count if drift is not None else 0
        raise _baseline_rejected(
            f"Состояние стенда уже отличается от исходного снимка (отличий: {count}). "
            "Нужна новая проверка"
        )


def start_round(state: AppState, body: RoundStartRequest, moment: Moment) -> JuryRound:
    """Start a round; the same request repeated returns the round that is already running."""
    with state.round_lock:
        active = state.db.get_active_round()
        if active is not None:
            if (
                active.baseline_snapshot_id == body.baseline_snapshot_id
                and active.goal_id == body.goal_id
            ):
                return present_round(state, active)
            raise conflict("Раунд уже идёт. Завершите или остановите его, затем начните новый")

        if state.actions.busy():
            raise conflict("Команда с экрана ещё выполняется. Начните раунд через несколько секунд")

        baseline = state.db.get_snapshot(body.baseline_snapshot_id)
        if baseline is None:
            raise not_found("Исходный снимок не найден")
        _require_usable_baseline(state, baseline, body.goal_id, moment.wall)

        events = [
            _event(
                moment.wall,
                "round_started",
                f"Раунд запущен от исходного снимка {baseline.id} "
                f"(режим отсчёта: {body.change_timestamp_mode})",
                baseline.id,
            )
        ]
        record = state.db.get_operations_record(baseline.id)
        if record is None or set(record.statuses.values()) != {OperationStatus.PASSED}:
            events.append(
                _event(
                    moment.wall,
                    "baseline_operations_warning",
                    "В исходном снимке не подтверждена работа всех обязательных сервисов",
                    baseline.id,
                )
            )
        jury_round = JuryRound(
            id=f"round-{moment.wall.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}",
            baseline_snapshot_id=baseline.id,
            goal_id=body.goal_id,
            status=RoundStatus.RUNNING,
            started_at=moment.wall,
            limit_ms=state.inventory.timing.jury_round_limit_ms,
            events=events,
        )
        state.db.save_round(
            jury_round,
            started_monotonic_ns=moment.monotonic_ns,
            clock_id=current_clock_id(),
        )
        return present_round(state, jury_round)


def _evaluate(state: AppState, snapshot: Snapshot) -> ModelEvaluationResult:
    """Every path, not the shortened list of a report: a new path may be at its very end."""
    return evaluate_model(
        inventory=state.inventory,
        weights=state.weights,
        facts=snapshot.facts,
        goal_id=snapshot.goal_id,
        completeness=snapshot.completeness,
        mgmt_isolation_ok=snapshot.mgmt_isolation_ok,
        max_paths=_ALL_PATHS,
    )


def _baseline_path_ids(state: AppState, baseline: Snapshot) -> tuple[set[str], set[str]]:
    """Paths of the baseline by the current rules (a stored report may be from an older build)."""
    result = _evaluate(state, baseline)
    return (
        {p.id for p in result.confirmed_paths},
        {p.id for p in result.conditional_paths},
    )


def _with_observation(
    state: AppState,
    jury_round: JuryRound,
    baseline: Snapshot,
    snapshot: Snapshot,
    *,
    fallback_source: FactSource,
    manual_action: str | None,
    moment: Moment,
) -> JuryRound:
    """Record what differs from the baseline now; events mark each new set of differences."""
    diff = diff_facts(baseline.facts, snapshot.facts)
    events = list(jury_round.events)
    if diff.changes != jury_round.changes:
        message = (
            f"Замечены изменения на стенде: {len(diff.changes)}"
            if diff.changes
            else "Изменения отменены: стенд снова совпадает с исходным снимком"
        )
        events.append(_event(moment.wall, "change_observed", message))
    if measure_elapsed(state, jury_round, moment).ms > jury_round.limit_ms and not any(
        e.kind == "limit_exceeded" for e in events
    ):
        events.append(
            _event(moment.wall, "limit_exceeded", "Норматив времени превышен, проверка идёт дальше")
        )
    sources = set(diff.sources) or set(jury_round.data_sources)
    if not sources and manual_action is not None:
        sources = {fallback_source}
    actions = [*jury_round.manual_actions, *([manual_action] if manual_action else [])]
    return jury_round.model_copy(
        update={
            "changes": diff.changes,
            "changed_fact_ids": diff.fact_ids,
            "data_sources": sorted(sources, key=lambda s: s.value),
            "manual_actions": actions,
            "events": events[:1] + events[1:][-_MAX_EVENTS:],
        }
    )


def _as_detected(
    jury_round: JuryRound, snapshot_id: str, new_path_ids: Collection[str]
) -> JuryRound:
    now = utc_now()
    return jury_round.model_copy(
        update={
            "status": RoundStatus.AWAITING_RENDER,
            "detected_snapshot_id": snapshot_id,
            "detected_at": now,
            "new_path_ids": sorted(new_path_ids),
            "events": [
                *jury_round.events,
                _event(
                    now,
                    "paths_detected",
                    f"Обнаружено новых путей до цели: {len(new_path_ids)}",
                    snapshot_id,
                ),
            ],
        }
    )


def track_round_change(
    state: AppState, *, source: FactSource, manual_action: str | None = None
) -> None:
    """Update the running round after a new report or a manual fact change.

    The whole read-compare-write sequence runs under one lock and reads the latest stored data,
    so of several simultaneous reports the last one to get the lock sees all of them. A new path
    is published right away, with operations marked as not run: slow service checks must not
    delay the result the jury is waiting for.
    """
    with state.round_lock:
        active = state.db.get_active_round()
        if active is None or active.status != RoundStatus.RUNNING:
            return
        baseline = state.db.get_snapshot(active.baseline_snapshot_id)
        if baseline is None:
            return
        moment = Moment.now()
        snapshot = SnapshotService.build_snapshot(
            state.db, state.inventory, state.weights, goal_id=active.goal_id, now=moment.wall
        )
        updated = _with_observation(
            state,
            active,
            baseline,
            snapshot,
            fallback_source=source,
            manual_action=manual_action,
            moment=moment,
        )
        result = _evaluate(state, snapshot)
        known, known_conditional = _baseline_path_ids(state, baseline)
        updated = updated.model_copy(
            update={
                "new_conditional_path_ids": sorted(
                    {p.id for p in result.conditional_paths} - known_conditional - known
                )
            }
        )
        new_paths = {p.id for p in result.confirmed_paths} - known
        if new_paths:
            report = with_paths_shown(
                assemble_report(state, snapshot, not_run_operations(state.inventory)),
                state.inventory,
                [p for p in result.confirmed_paths if p.id in new_paths][:_NEW_PATHS_SHOWN],
            )
            with state.db.transaction():
                state.db.save_snapshot_with_report(
                    snapshot, report, facts_fingerprint=facts_fingerprint(snapshot.facts)
                )
                state.db.update_round(_as_detected(updated, snapshot.id, new_paths))
            return
        if updated != active:
            state.db.update_round(updated)


def advance_round_with_report(state: AppState, snapshot: Snapshot, report: Report) -> None:
    """Let a finished check finish detection too when it is the first to see a new path."""
    with state.round_lock:
        active = state.db.get_active_round(goal_id=snapshot.goal_id)
        if (
            active is None
            or active.status != RoundStatus.RUNNING
            or snapshot.completed_at < active.started_at
        ):
            return
        baseline = state.db.get_snapshot(active.baseline_snapshot_id)
        if baseline is None:
            return
        known, _ = _baseline_path_ids(state, baseline)
        new_paths = {p.id for p in _evaluate(state, snapshot).confirmed_paths} - known
        if not new_paths:
            return
        if not new_paths & {p.id for p in report.confirmed_paths}:
            # The saved report cannot show them: publish one that does.
            track_round_change(state, source=FactSource.AUTO)
            return
        observed = _with_observation(
            state,
            active,
            baseline,
            snapshot,
            fallback_source=FactSource.AUTO,
            manual_action=None,
            moment=Moment.now(),
        )
        state.db.update_round(_as_detected(observed, snapshot.id, new_paths))


def mark_shown(
    state: AppState, round_id: str, snapshot_id: str, path_ids: Collection[str], moment: Moment
) -> JuryRound:
    """Finish a round when its new result is on the screen; duration and verdict are ours."""
    with state.round_lock:
        jury_round = state.db.get_round(round_id)
        if jury_round is None:
            raise not_found("Раунд жюри не найден")
        if jury_round.status not in ACTIVE_STATUSES and jury_round.status not in COMPLETED_STATUSES:
            raise conflict("Раунд остановлен, показ результата не засчитывается")
        if jury_round.status == RoundStatus.RUNNING:
            raise conflict("Новый путь ещё не обнаружен, показывать нечего")
        if snapshot_id != jury_round.detected_snapshot_id:
            raise bad_request(
                "Показан другой снимок: ожидается тот, в котором обнаружен новый путь",
                field="snapshot_id",
            )
        shown = set(path_ids)
        if not shown or not shown <= set(jury_round.new_path_ids):
            raise bad_request(
                "Среди показанных путей есть путь, который не относится к новым",
                field="new_path_ids",
            )
        if jury_round.status in COMPLETED_STATUSES:
            return jury_round

        elapsed = measure_elapsed(state, jury_round, moment)
        within_limit = elapsed.ms <= jury_round.limit_ms
        verdict_text = f"Результат показан за {elapsed.ms} мс " + (
            f"(в пределах норматива ≤ {jury_round.limit_ms} мс)"
            if within_limit
            else f"(превышен норматив {jury_round.limit_ms} мс)"
        )
        events = list(jury_round.events)
        if elapsed.clock == "wall":
            events.append(
                _event(
                    moment.wall,
                    "wall_clock_used",
                    "Во время раунда счётчик времени компьютера прерывался, поэтому "
                    "длительность посчитана по системным часам",
                )
            )
        events.append(
            _event(
                moment.wall,
                "result_shown",
                f"{verdict_text}. Показано новых путей: {len(shown)} "
                f"из {len(jury_round.new_path_ids)}",
                snapshot_id,
            )
        )
        return state.db.update_round(
            jury_round.model_copy(
                update={
                    "status": (
                        RoundStatus.COMPLETED_WITHIN_LIMIT
                        if within_limit
                        else RoundStatus.COMPLETED_OVER_LIMIT
                    ),
                    "shown_at": moment.wall,
                    "duration_ms": elapsed.ms,
                    "within_limit": within_limit,
                    "events": events,
                    "verdict_text": verdict_text,
                }
            )
        )


def stop_round(state: AppState, round_id: str, reason: str) -> JuryRound:
    """Cancel an active round without a result; the record stays in history."""
    with state.round_lock:
        jury_round = state.db.get_round(round_id)
        if jury_round is None:
            raise not_found("Раунд жюри не найден")
        if jury_round.status == RoundStatus.CANCELLED:
            return jury_round
        if jury_round.status not in ACTIVE_STATUSES:
            raise conflict("Раунд уже завершён, остановить его нельзя")
        return state.db.update_round(
            jury_round.model_copy(
                update={
                    "status": RoundStatus.CANCELLED,
                    "stop_reason": reason,
                    "verdict_text": "Раунд остановлен оператором без результата",
                    "events": [
                        *jury_round.events,
                        _event(utc_now(), "round_stopped", "Раунд остановлен оператором"),
                    ],
                }
            )
        )


def note_restart(state: AppState) -> None:
    """Record in an active round that the service was restarted while the clock was running."""
    with state.round_lock:
        active = state.db.get_active_round()
        if active is None:
            return
        same_clock = state.db.get_round_clock_id(active.id) == current_clock_id()
        message = "Приложение перезапущено во время раунда. " + (
            "Отсчёт продолжается по тем же часам"
            if same_clock
            else "Компьютер тоже перезагружался, поэтому отсчёт идёт по системным часам"
        )
        state.db.update_round(
            active.model_copy(
                update={"events": [*active.events, _event(utc_now(), "app_restarted", message)]}
            )
        )


__all__ = [
    "Elapsed",
    "Moment",
    "advance_round_with_report",
    "mark_shown",
    "measure_elapsed",
    "note_restart",
    "present_round",
    "start_round",
    "stop_round",
    "track_round_change",
]
