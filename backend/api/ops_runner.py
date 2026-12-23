"""Mandatory working operations checker (`web_health` and `backup_verify`, SPEC 2.2)."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, Protocol

import httpx

from backend.contracts import (
    InventoryConfig,
    OperationCheckResult,
    OperationStatus,
    WorkingOperationSpec,
    utc_now,
)


class OperationsRunnerProtocol(Protocol):
    """Protocol for injectable working operations runners."""

    def run_all(self, inventory: InventoryConfig) -> list[OperationCheckResult]:
        """Run all mandatory working operations defined in inventory."""


def _safe_detail(value: object) -> str:
    """Service answers are shown on the screen: keep a short plain word, drop the rest."""
    text = "".join(ch if ch.isalnum() or ch in "_-. " else " " for ch in str(value))
    return " ".join(text.split())[:80] or "unexpected_status"


def _default_client_factory(timeout_sec: float) -> httpx.Client:
    return httpx.Client(timeout=timeout_sec)


class WorkingOperationsRunner:
    """Executes real HTTP checks for `web_health` and `backup_verify` over mgmt."""

    def __init__(
        self,
        *,
        client_factory: Callable[[float], httpx.Client] | None = None,
    ) -> None:
        self._client_factory = client_factory or _default_client_factory

    def run_all(self, inventory: InventoryConfig) -> list[OperationCheckResult]:
        """Run every working operation from inventory and return sanitized results."""
        return [self._run_one(op) for op in inventory.working_operations]

    def _run_one(self, op: WorkingOperationSpec) -> OperationCheckResult:
        started_ns = time.monotonic_ns()
        checked_at = utc_now()
        try:
            with self._client_factory(float(op.timeout_sec)) as client:
                if op.kind == "http_check":
                    response = client.get(op.endpoint)
                elif op.kind == "backup_check":
                    response = client.post(op.endpoint)
                else:
                    return OperationCheckResult(
                        operation_id=op.id,
                        name=op.name,
                        node_id=op.node_id,
                        status=OperationStatus.FAILED,
                        checked_at=checked_at,
                        duration_ms=self._elapsed_ms(started_ns),
                        details="",
                        error=f"Неподдерживаемый тип рабочей операции: {op.kind}",
                        recovery_hint=op.recovery_hint,
                    )
        except httpx.TimeoutException:
            return OperationCheckResult(
                operation_id=op.id,
                name=op.name,
                node_id=op.node_id,
                status=OperationStatus.FAILED,
                checked_at=checked_at,
                duration_ms=self._elapsed_ms(started_ns),
                details="",
                error=f"Таймаут обращения к {op.endpoint} ({op.timeout_sec}с)",
                recovery_hint=op.recovery_hint,
            )
        except httpx.HTTPError as exc:
            return OperationCheckResult(
                operation_id=op.id,
                name=op.name,
                node_id=op.node_id,
                status=OperationStatus.FAILED,
                checked_at=checked_at,
                duration_ms=self._elapsed_ms(started_ns),
                details="",
                error=f"Сетевая ошибка при проверке {op.id}: {type(exc).__name__}",
                recovery_hint=op.recovery_hint,
            )

        duration_ms = self._elapsed_ms(started_ns)
        if response.status_code != 200:
            return OperationCheckResult(
                operation_id=op.id,
                name=op.name,
                node_id=op.node_id,
                status=OperationStatus.FAILED,
                checked_at=checked_at,
                duration_ms=duration_ms,
                details=f"HTTP {response.status_code}",
                error=f"Операция {op.id} вернула HTTP {response.status_code} вместо 200",
                recovery_hint=op.recovery_hint,
            )

        try:
            payload: Any = response.json()
        except ValueError:
            return OperationCheckResult(
                operation_id=op.id,
                name=op.name,
                node_id=op.node_id,
                status=OperationStatus.FAILED,
                checked_at=checked_at,
                duration_ms=duration_ms,
                details="HTTP 200 (invalid JSON)",
                error=f"Операция {op.id} вернула некорректный JSON-ответ",
                recovery_hint=op.recovery_hint,
            )

        if not isinstance(payload, dict):
            return OperationCheckResult(
                operation_id=op.id,
                name=op.name,
                node_id=op.node_id,
                status=OperationStatus.FAILED,
                checked_at=checked_at,
                duration_ms=duration_ms,
                details="HTTP 200",
                error=f"Операция {op.id} вернула JSON-ответ неверного формата",
                recovery_hint=op.recovery_hint,
            )

        if op.kind == "http_check":
            passed = payload.get("status") == "ok"
            if passed:
                return OperationCheckResult(
                    operation_id=op.id,
                    name=op.name,
                    node_id=op.node_id,
                    status=OperationStatus.PASSED,
                    checked_at=checked_at,
                    duration_ms=duration_ms,
                    details="HTTP 200, status=ok",
                )
            detail_reason = _safe_detail(
                payload.get("detail") or payload.get("status") or "unexpected_status"
            )
            return OperationCheckResult(
                operation_id=op.id,
                name=op.name,
                node_id=op.node_id,
                status=OperationStatus.FAILED,
                checked_at=checked_at,
                duration_ms=duration_ms,
                details="HTTP 200",
                error=f"Операция {op.id} не подтвердила status=ok ({detail_reason})",
                recovery_hint=op.recovery_hint,
            )

        # backup_check
        status_val = payload.get("status")
        verified_val = payload.get("verified")
        isolated_verified = payload.get("verified_in_isolated_tempdir")
        passed = (
            status_val in (None, "ok")
            and verified_val is not False
            and (status_val == "ok" or verified_val is True or isolated_verified is True)
        )
        if passed:
            return OperationCheckResult(
                operation_id=op.id,
                name=op.name,
                node_id=op.node_id,
                status=OperationStatus.PASSED,
                checked_at=checked_at,
                duration_ms=duration_ms,
                details="HTTP 200, резервная копия проверена во временной области",
            )

        detail_reason = _safe_detail(
            payload.get("detail") or status_val or "verification_failed"
        )
        return OperationCheckResult(
            operation_id=op.id,
            name=op.name,
            node_id=op.node_id,
            status=OperationStatus.FAILED,
            checked_at=checked_at,
            duration_ms=duration_ms,
            details="HTTP 200",
            error=f"Проверка резервной копии {op.id} не пройдена ({detail_reason})",
            recovery_hint=op.recovery_hint,
        )

    @staticmethod
    def _elapsed_ms(started_ns: int) -> int:
        return max(0, int((time.monotonic_ns() - started_ns) // 1_000_000))


__all__ = ["OperationsRunnerProtocol", "WorkingOperationsRunner"]
