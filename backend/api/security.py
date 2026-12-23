"""Access checks (operator code, agent tokens) and protective ASGI middleware."""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from collections.abc import Mapping

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.api.errors import ApiProblem, log_unexpected, payload_too_large, problem_response
from backend.contracts import Role

FAILURE_WINDOW_SEC = 60.0
MAX_FAILURES_PER_CLIENT = 5
MAX_FAILURES_TOTAL = 50

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).digest()


def tokens_equal(expected: str, received: str) -> bool:
    """Constant-time comparison; hashing first hides the length as well."""
    return hmac.compare_digest(_digest(expected), _digest(received))


class OperatorGate:
    """Verifies the operator code and slows down guessing.

    Only distinct wrong codes count as failures: a browser that keeps polling with one outdated
    code must not lock the operator out, while guessing needs a new code every time. The limit is
    per client address, with a higher common limit against guessing from many addresses.
    """

    def __init__(self, code: str | None) -> None:
        self._code = code
        self._lock = threading.Lock()
        self._failures: dict[tuple[str, bytes], float] = {}

    @property
    def required(self) -> bool:
        return self._code is not None

    def _is_limited(self, client: str, now: float) -> bool:
        self._failures = {
            key: at for key, at in self._failures.items() if now - at < FAILURE_WINDOW_SEC
        }
        own = sum(1 for addr, _digest_ in self._failures if addr == client)
        return own >= MAX_FAILURES_PER_CLIENT or len(self._failures) >= MAX_FAILURES_TOTAL

    def verify(self, code: str | None, client: str) -> None:
        """Raise a sanitized ApiProblem unless the caller may act as the operator."""
        if self._code is None:
            return
        if not code:
            raise ApiProblem(
                403,
                "operator_code_required",
                "Для действий оператора нужен код оператора",
                field="X-Operator-Code",
            )
        now = time.monotonic()
        with self._lock:
            if self._is_limited(client, now):
                raise ApiProblem(
                    429,
                    "rate_limited",
                    "Слишком много неверных кодов. Подождите минуту и повторите",
                    field="X-Operator-Code",
                )
            if tokens_equal(self._code, code):
                return
            self._failures.setdefault((client, _digest(code)), now)
        raise ApiProblem(
            403, "operator_code_invalid", "Неверный код оператора", field="X-Operator-Code"
        )

    def verified_role(self, role: Role, code: str | None, client: str) -> Role:
        """Role the caller really has: operator without a valid code is an observer."""
        if role != Role.OPERATOR:
            return Role.OBSERVER
        try:
            self.verify(code, client)
        except ApiProblem:
            return Role.OBSERVER
        return Role.OPERATOR


def verify_agent_token(
    tokens: Mapping[str, str] | None, node_id: str, received: str | None
) -> None:
    """Check the node token. A node without a configured token is refused, not trusted."""
    if tokens is None:
        return
    expected = tokens.get(node_id)
    matches = tokens_equal(expected or "", received or "")
    if expected is None or not received or not matches:
        raise ApiProblem(
            401, "unauthorized", "Отчёт отклонён: агент не подтвердил себя токеном узла"
        )


class ProtectionMiddleware:
    """Limits body size, adds security headers, and turns unexpected failures into a clean 500."""

    def __init__(self, app: ASGIApp, *, max_body_bytes: int) -> None:
        self._app = app
        self._max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        response_started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                headers = MutableHeaders(scope=message)
                for name, value in _SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        declared = next(
            (v for k, v in scope.get("headers", []) if k.lower() == b"content-length"), b"0"
        )
        if declared.isdigit() and int(declared) > self._max_body_bytes:
            response = problem_response(
                413, "payload_too_large", "Тело запроса больше допустимого размера"
            )
            await response(scope, receive, send_with_headers)
            return

        received_bytes = 0

        async def limited_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self._max_body_bytes:
                    raise payload_too_large()
            return message

        try:
            await self._app(scope, limited_receive, send_with_headers)
        except Exception as exc:
            log_unexpected(exc)
            if response_started:
                return
            response = (
                problem_response(400, "invalid_request", "Слишком глубокая вложенность данных")
                if isinstance(exc, RecursionError)
                else problem_response(500, "internal_error", "Внутренняя ошибка сервиса")
            )
            await response(scope, receive, send_with_headers)


__all__ = ["OperatorGate", "ProtectionMiddleware", "tokens_equal", "verify_agent_token"]
