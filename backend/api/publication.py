"""Assembly of a report for a snapshot that is about to be published."""

from __future__ import annotations

from collections.abc import Sequence

from backend.api.report_builder import build_report
from backend.api.state import AppState
from backend.contracts import (
    InventoryConfig,
    OperationCheckResult,
    OperationStatus,
    Report,
    Snapshot,
    SnapshotCompleteness,
)


def not_run_operations(inventory: InventoryConfig) -> list[OperationCheckResult]:
    """Placeholder results for a snapshot published before operations were checked."""
    return [
        OperationCheckResult(
            operation_id=op.id,
            name=op.name,
            node_id=op.node_id,
            status=OperationStatus.NOT_RUN,
            details="Рабочая операция ещё не запускалась для данного снимка",
        )
        for op in inventory.working_operations
    ]


def assemble_report(
    state: AppState, snapshot: Snapshot, operations: Sequence[OperationCheckResult]
) -> Report:
    """Build a report with its history context: last trustworthy snapshot and operations."""
    last_complete: Snapshot | None = None
    is_trustworthy = (
        snapshot.completeness == SnapshotCompleteness.COMPLETE and snapshot.mgmt_isolation_ok
    )
    if not is_trustworthy:
        last_id = state.db.get_latest_snapshot_id(goal_id=snapshot.goal_id, trustworthy_only=True)
        last_complete = state.db.get_snapshot(last_id) if last_id is not None else None
    return build_report(
        state.inventory,
        state.weights,
        state.catalog,
        snapshot,
        operations,
        last_complete_snapshot=last_complete,
        before_fix=state.db.find_operations_before_fix(
            inventory_version=state.inventory.inventory_version
        ),
    )


__all__ = ["assemble_report", "not_run_operations"]
