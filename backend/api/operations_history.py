"""Tell a fault that existed before the fixes from a fault caused by a change (SPEC 2.2)."""

from __future__ import annotations

from collections.abc import Sequence

from backend.contracts import OperationCheckResult, OperationStatus
from backend.snapshots import OperationsRecord

_INITIAL_FAILURE_DETAILS = "Сбой был до исправлений: правки его не вызывали"


def judge_operations(
    results: Sequence[OperationCheckResult],
    before_fix: OperationsRecord | None,
    *,
    has_paths: bool,
    facts_fingerprint: str,
) -> tuple[list[OperationCheckResult], list[str]]:
    """Return operation results with fault origin and IDs that cannot confirm the fixes.

    The baseline (`before_fix`) is the newest complete, mgmt-isolated snapshot with confirmed
    paths where operations were really run, whatever its goal: that is the lab right before the
    fixes that closed the last path. Its own statuses already carry the origin of a fault, so one
    step back is enough even when fixes were applied one by one.

    A failed operation is an initial fault (`baseline_failed`) when
    - the baseline already marked it so, or
    - this is the first snapshot with paths, so nothing was fixed yet, or
    - the baseline passed, but facts of the lab are the same as then: no change can be blamed.
    Any other failure is `failed`: it appeared after the lab was changed.

    When paths are gone and an operation passes now but was an initial fault in the baseline, its
    ID is returned separately. Nobody saw it work before the fixes, so "the fixes kept it working"
    is not proven, and the green result stays blocked. A complete snapshot that has paths and
    working operations becomes the new baseline and removes the block.
    """
    judged: list[OperationCheckResult] = []
    unproven: list[str] = []
    for result in results:
        before = before_fix.statuses.get(result.operation_id) if before_fix is not None else None
        if result.status == OperationStatus.FAILED:
            same_lab = (
                before_fix is not None and before_fix.facts_fingerprint == facts_fingerprint
            )
            initial = (
                before == OperationStatus.BASELINE_FAILED
                or (before is None and has_paths)
                or (before == OperationStatus.PASSED and has_paths and same_lab)
            )
            if initial:
                result = result.model_copy(
                    update={
                        "status": OperationStatus.BASELINE_FAILED,
                        "details": "; ".join(
                            part for part in (result.details, _INITIAL_FAILURE_DETAILS) if part
                        ),
                    }
                )
        elif (
            result.status == OperationStatus.PASSED
            and before == OperationStatus.BASELINE_FAILED
            and not has_paths
        ):
            unproven.append(result.operation_id)
        judged.append(result)
    return judged, unproven


__all__ = ["judge_operations"]
