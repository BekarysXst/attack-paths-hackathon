"""Jury round: start conditions, change tracking, detection of new paths, server-side timing."""

from __future__ import annotations

import time
import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from backend.api.attention import open_questions
from backend.api.errors import ApiProblem, bad_request, conflict, not_found
from backend.api.publication import assemble_report, not_run_operations
from backend.api.report_builder import with_paths_shown
from backend.api.state import AppState
from backend.contracts import (
    AttackPath,
    Fact,
    FactSource,
    FactType,
    JuryRound,
    ModelEvaluationResult,
    OperationStatus,
    Report,
    RoundChange,
    RoundEvent,
    RoundStartRequest,
    RoundStatus,
    Snapshot,
    SnapshotCompleteness,
    utc_now,
)
from backend.model import evaluate_model, path_ids_open_before
from backend.snapshots import (
    SnapshotService,
    current_clock_id,
    diff_facts,
    facts_fingerprint,
)

ACTIVE_STATUSES = (RoundStatus.RUNNING, RoundStatus.AWAITING_RENDER)
COMPLETED_STATUSES = (RoundStatus.COMPLETED_WITHIN_LIMIT, RoundStatus.COMPLETED_OVER_LIMIT)
_CLOCK_TOLERANCE_MS = 2000
# Every node reports at least once in 10 seconds, so by then the consequences are known.
_CHECKED_MS = 14_000
_QUIET_MS = 4_000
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
    return jury_round.model_copy(update={"elapsed_ms": _since_change(jury_round, elapsed.ms)})


def _since_change(jury_round: JuryRound, elapsed_ms: int) -> int:
    """The time limit counts from the change of the lab (SPEC 8), not from the start button."""
    if jury_round.change_offset_ms is None:
        return 0
    return max(0, elapsed_ms - jury_round.change_offset_ms)


def _last_old_reports(state: AppState, jury_round: JuryRound, elapsed_ms: int) -> Mapping[str, int]:
    """For every node, the time of its report before the latest one, from the round start.

    A change that the latest report brings happened after that moment, so time counted from it is
    never shorter than the real one. A node missing here has no earlier report in this round.
    """
    seen: dict[str, list[datetime]] = {}
    for head in state.db.list_report_heads_since(jury_round.started_at):
        seen.setdefault(head.node_id, []).append(min(head.reported_at, head.received_at))
    started = jury_round.started_at
    return {
        node_id: max(0, min(elapsed_ms, int((times[-2] - started).total_seconds() * 1000)))
        for node_id, times in seen.items()
        if len(times) > 1
    }


def _change_offsets(
    state: AppState,
    jury_round: JuryRound,
    changes: Sequence[RoundChange],
    facts: Mapping[str, Fact],
    elapsed_ms: int,
) -> dict[str, int]:
    """Earliest possible time of every automatic change, kept from the first time it was seen."""
    known = {c.fact_id: c for c in jury_round.changes}
    old_reports = _last_old_reports(state, jury_round, elapsed_ms)
    offsets = {
        c.fact_id: (
            jury_round.change_offsets[c.fact_id]
            if known.get(c.fact_id) == c and c.fact_id in jury_round.change_offsets
            else old_reports.get(c.node_id, 0)
        )
        for c in changes
        if c.source == FactSource.AUTO
    }
    # A node probes a new port only after it learns about it, so its previous report proves
    # nothing: reachability is as old as the change of the node behind it.
    for change in changes:
        fact = facts.get(change.fact_id)
        if change.fact_id not in offsets or fact is None or not _is_reachability(change):
            continue
        behind = [
            offsets[c.fact_id]
            for c in changes
            if c.fact_id in offsets
            and not _is_reachability(c)
            and c.node_id in (fact.node_id, fact.target_node_id)
        ]
        offsets[change.fact_id] = min([offsets[change.fact_id], *behind])
    return offsets


def _is_reachability(change: RoundChange) -> bool:
    return change.fact_type == FactType.NETWORK_REACHABILITY


def _opened_at_ms(jury_round: JuryRound, new_paths: Sequence[AttackPath]) -> int:
    """Start of the count for a found path: only the changes the path rests on matter.

    A path could not exist before the last of them. If it rests on none (a removed restriction,
    an answer of a person), the earliest change of the round is taken: never too short.
    """
    offsets = jury_round.change_offsets
    earliest = min(offsets.values(), default=0)
    return min(
        (
            max((offsets[f] for f in path.fact_ids if f in offsets), default=earliest)
            for path in new_paths
        ),
        default=0,
    )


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
    wait = state.live.settling_sec(state.settings.settle_sec)
    if wait > 0:
        raise ApiProblem(
            409,
            "lab_settling",
            "Узлы ещё сообщают о прошлом изменении стенда. Раунд начнётся через несколько секунд",
            retry_after_sec=wait,
        )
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


def _newly_opened(
    state: AppState, baseline: Snapshot, snapshot: Snapshot, known: set[str]
) -> list[AttackPath]:
    """Confirmed paths that the change has opened, without detours that were always possible."""
    fresh = [p for p in _evaluate(state, snapshot).confirmed_paths if p.id not in known]
    if not fresh:
        return []
    old = path_ids_open_before(
        inventory=state.inventory,
        before=baseline.facts,
        now=snapshot.facts,
        goal_id=snapshot.goal_id,
    )
    return [p for p in fresh if p.id not in old]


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
    elapsed_ms = measure_elapsed(state, jury_round, moment).ms
    offset, seen = jury_round.change_offset_ms, jury_round.change_seen_ms
    first = jury_round.change_first_ms
    offsets: dict[str, int] = {}
    questions = len(
        open_questions(state.inventory, snapshot) - open_questions(state.inventory, baseline)
    )
    if not diff.changes:
        offset = first = seen = None
    else:
        facts = {f.id: f for f in (*baseline.facts, *snapshot.facts)}
        offsets = _change_offsets(state, jury_round, diff.changes, facts, elapsed_ms)
        fresh = [c for c in diff.changes if c not in jury_round.changes]
        if offset is None or first is None:
            # A manual fact alone has no time of its own: count from the start of the round.
            offset = min(offsets.values(), default=0)
            first = elapsed_ms
        elif not jury_round.open_questions:
            later = [
                offsets[c.fact_id]
                for c in fresh
                if c.fact_id in offsets and not _is_reachability(c) and offsets[c.fact_id] > first
            ]
            if later:  # surely made after the previous change was seen: a new action
                offset, first = min(later), elapsed_ms
        if fresh or seen is None or len(diff.changes) != len(jury_round.changes):
            seen = elapsed_ms
    checked = (
        first is not None
        and seen is not None
        and elapsed_ms - first >= _CHECKED_MS
        and elapsed_ms - seen >= _QUIET_MS
        and snapshot.completeness == SnapshotCompleteness.COMPLETE
    )
    counted = jury_round.model_copy(update={"change_offset_ms": offset})
    if diff.changes != jury_round.changes:
        message = (
            f"Замечены изменения на стенде: {len(diff.changes)}"
            if diff.changes
            else "Изменения отменены: стенд снова совпадает с исходным снимком"
        )
        events.append(_event(moment.wall, "change_observed", message))
    if _since_change(counted, elapsed_ms) > jury_round.limit_ms and not any(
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
            "change_offset_ms": offset,
            "change_offsets": offsets,
            "change_first_ms": first,
            "change_seen_ms": seen,
            "checked_without_path": checked,
            "open_questions": questions,
            "changed_fact_ids": diff.fact_ids,
            "data_sources": sorted(sources, key=lambda s: s.value),
            "manual_actions": actions,
            "events": events[:1] + events[1:][-_MAX_EVENTS:],
        }
    )


def _as_detected(
    jury_round: JuryRound, snapshot_id: str, new_paths: Sequence[AttackPath]
) -> JuryRound:
    now = utc_now()
    new_path_ids = {p.id for p in new_paths}
    return jury_round.model_copy(
        update={
            "status": RoundStatus.AWAITING_RENDER,
            "change_offset_ms": _opened_at_ms(jury_round, new_paths),
            "checked_without_path": False,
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
        new_paths = _newly_opened(state, baseline, snapshot, known)
        if new_paths:
            report = with_paths_shown(
                assemble_report(state, snapshot, not_run_operations(state.inventory)),
                state.inventory,
                new_paths[:_NEW_PATHS_SHOWN],
            )
            with state.db.transaction():
                state.db.save_snapshot_with_report(
                    snapshot, report, facts_fingerprint=facts_fingerprint(snapshot.facts)
                )
                state.db.update_round(_as_detected(updated, snapshot.id, new_paths))
            return
        elapsed_ms = measure_elapsed(state, updated, moment).ms
        if (
            updated.checked_without_path
            and _since_change(updated, elapsed_ms) > updated.limit_ms
            and not updated.open_questions
            and not updated.new_conditional_path_ids
        ):
            updated = _without_new_path(
                updated,
                updated.limit_ms,
                f"За {updated.limit_ms // 1000} с после изменения новых путей до цели не появилось",
                moment,
            )
        if updated != active:
            state.db.update_round(updated)


def _without_new_path(
    jury_round: JuryRound, elapsed_ms: int, text: str, moment: Moment
) -> JuryRound:
    return jury_round.model_copy(
        update={
            "status": RoundStatus.COMPLETED_NO_PATH,
            "elapsed_ms": elapsed_ms,
            "verdict_text": text,
            "events": [
                *(e for e in jury_round.events if e.kind != "limit_exceeded"),
                _event(moment.wall, "no_new_path", text),
            ],
        }
    )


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
        new_paths = _newly_opened(state, baseline, snapshot, known)
        if not new_paths:
            return
        if not {p.id for p in new_paths} & {p.id for p in report.confirmed_paths}:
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
            raise conflict("Раунд уже закончен, показ результата не засчитывается")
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
        duration_ms = _since_change(jury_round, elapsed.ms)
        within_limit = duration_ms <= jury_round.limit_ms
        verdict_text = f"Результат показан за {duration_ms} мс после изменения " + (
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
                    "duration_ms": duration_ms,
                    "within_limit": within_limit,
                    "events": events,
                    "verdict_text": verdict_text,
                }
            )
        )


def _conclude(state: AppState, jury_round: JuryRound, moment: Moment) -> JuryRound:
    """End a round whose change is checked and opens nothing; the server decides if it is so."""
    if jury_round.status != RoundStatus.RUNNING or not jury_round.checked_without_path:
        raise conflict("Проверка изменения ещё не закончена. Подождите или остановите раунд")
    text = "Изменение проверено: новых путей до цели нет"
    if jury_round.open_questions or jury_round.new_conditional_path_ids:
        text = "Изменение проверено: подтверждённых новых путей нет, вопрос остался без ответа"
    elapsed_ms = measure_elapsed(state, jury_round, moment).ms
    return _without_new_path(jury_round, _since_change(jury_round, elapsed_ms), text, moment)


def stop_round(state: AppState, round_id: str, reason: str, *, conclude: bool = False) -> JuryRound:
    """End an active round that has no path to show; the record stays in history."""
    with state.round_lock:
        jury_round = state.db.get_round(round_id)
        if jury_round is None:
            raise not_found("Раунд жюри не найден")
        if jury_round.status in (RoundStatus.CANCELLED, RoundStatus.COMPLETED_NO_PATH):
            return jury_round
        if jury_round.status not in ACTIVE_STATUSES:
            raise conflict("Раунд уже завершён, остановить его нельзя")
        moment = Moment.now()
        if conclude:
            return state.db.update_round(_conclude(state, jury_round, moment))
        elapsed = measure_elapsed(state, jury_round, moment)
        return state.db.update_round(
            jury_round.model_copy(
                update={
                    "status": RoundStatus.CANCELLED,
                    "elapsed_ms": _since_change(jury_round, elapsed.ms),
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
