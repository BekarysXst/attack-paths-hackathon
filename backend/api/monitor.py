"""Background watchers: silent agents and working operations that changed on their own."""

from __future__ import annotations

import logging
import threading
import time

from backend.api.checks import maybe_start_auto_check
from backend.api.errors import log_unexpected
from backend.api.state import AppState
from backend.contracts import OperationStatus

logger = logging.getLogger("attack_paths.api")

_FAILING_OPS_WATCH_SEC = 10.0
_OPS_CONFIRM_DELAY_SEC = 2.0


def _changed_operations(state: AppState) -> tuple[str, ...]:
    """Operations whose pass/fail result differs from the latest report."""
    latest = state.db.get_latest_snapshot_id()
    record = state.db.get_operations_record(latest) if latest is not None else None
    if record is None:
        return ()
    now_passed = {
        r.operation_id: r.status == OperationStatus.PASSED
        for r in state.ops_runner.run_all(state.inventory)
    }
    return tuple(
        f"{op_id}={'passed' if now_passed[op_id] else 'failed'}"
        for op_id, status in sorted(record.statuses.items())
        if op_id in now_passed and now_passed[op_id] != (status == OperationStatus.PASSED)
    )


def watch_operations_once(state: AppState) -> bool:
    """Start a check if operations changed and stayed changed for a second look."""
    changed = _changed_operations(state)
    if not changed or state.stopping.wait(_OPS_CONFIRM_DELAY_SEC):
        return False
    if _changed_operations(state) != changed:
        return False
    return maybe_start_auto_check(state, changed_operations=changed) is not None


def _freshness_loop(state: AppState) -> None:
    while not state.stopping.wait(state.settings.monitor_tick_sec):
        try:
            maybe_start_auto_check(state)
        except Exception as exc:
            log_unexpected(exc)


def _operations_loop(state: AppState) -> None:
    last_run = time.monotonic()
    while not state.stopping.wait(1.0):
        try:
            latest = state.db.get_latest_snapshot_id()
            record = state.db.get_operations_record(latest) if latest is not None else None
            if record is None or state.running_checks:
                continue
            healthy = set(record.statuses.values()) <= {OperationStatus.PASSED}
            period = state.settings.ops_watch_sec
            if not healthy:
                period = min(period, _FAILING_OPS_WATCH_SEC)
            if time.monotonic() - last_run >= period:
                watch_operations_once(state)
                last_run = time.monotonic()
        except Exception as exc:
            log_unexpected(exc)


def start_watchers(state: AppState) -> list[threading.Thread]:
    """Start watchers for automatic checks; nothing runs when they are turned off."""
    if not state.settings.auto_check:
        return []
    loops = [("freshness-watch", _freshness_loop)]
    if state.settings.ops_watch_sec > 0:
        loops.append(("operations-watch", _operations_loop))
    threads = [
        threading.Thread(target=loop, args=(state,), name=name, daemon=True)
        for name, loop in loops
    ]
    for thread in threads:
        thread.start()
    return threads


__all__ = ["start_watchers", "watch_operations_once"]
