"""Access checks (operator code, agent tokens) and protective ASGI middleware."""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import socket
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping, Sequence

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.api.errors import ApiProblem, log_unexpected, payload_too_large, problem_response
from backend.contracts import Role

FAILURE_WINDOW_SEC = 60.0
MAX_FAILURES_PER_CLIENT = 5
MAX_FAILURES_TOTAL = 50
MAX_SESSIONS = 500
SESSION_COOKIE = "operator_session"
SESSION_MAX_AGE_SEC = 12 * 3600
PROXY_LOOKUP_SEC = 30.0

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


class ProxyTrust:
    """Tells which peers may name the real client address in X-Real-IP: only our own proxy."""

    def __init__(self, names: Sequence[str]) -> None:
        self._names = tuple(names)
        self._lock = threading.Lock()
        self._addresses: frozenset[str] = frozenset()
        self._looked_up_at: float | None = None

    def trusts(self, peer: str) -> bool:
        if peer in self._names:
            return True
        with self._lock:
            now = time.monotonic()
            if self._looked_up_at is None or now - self._looked_up_at >= PROXY_LOOKUP_SEC:
                self._looked_up_at = now
                self._addresses = frozenset(a for name in self._names for a in _resolve(name))
            return peer in self._addresses


def _resolve(name: str) -> list[str]:
    try:
        return socket.gethostbyname_ex(name)[2]
    except OSError:
        return []


class OperatorGate:
    """Verifies the operator code and slows down guessing.

    Only distinct wrong codes count as failures: a browser that keeps polling with one outdated
    code must not lock the operator out, while guessing needs a new code every time. The limit is
    per client address, with a higher common limit against guessing from many addresses.

    While the limit is reached even the right code is refused, otherwise the refusal would tell
    a guesser which code is right. The exception is a browser that has already proved the code:
    it holds a random session value that cannot be guessed, so somebody else's mistakes do not
    stop its work. The session never replaces the code, both are needed.
    """

    def __init__(self, code: str | None) -> None:
        self._code = code
        self._lock = threading.Lock()
        self._failures: dict[tuple[str, bytes], float] = {}
        self._sessions: OrderedDict[bytes, None] = OrderedDict()

    @property
    def required(self) -> bool:
        return self._code is not None

    def _wait_sec(self, client: str, now: float) -> int:
        """Seconds until this client may try again; 0 while the limits are not reached."""
        self._failures = {
            key: at for key, at in self._failures.items() if now - at < FAILURE_WINDOW_SEC
        }
        own = sorted(at for (addr, _), at in self._failures.items() if addr == client)
        every = sorted(self._failures.values())
        wait = 0.0
        for times, limit in ((own, MAX_FAILURES_PER_CLIENT), (every, MAX_FAILURES_TOTAL)):
            if len(times) >= limit:
                wait = max(wait, times[len(times) - limit] + FAILURE_WINDOW_SEC - now)
        return math.ceil(wait)

    def verify(self, code: str | None, client: str, session: str | None = None) -> str | None:
        """Raise a sanitized ApiProblem unless the caller may act as the operator.

        Returns a new session value for a browser that has none yet.
        """
        if self._code is None:
            return None
        if not code:
            raise ApiProblem(
                403,
                "operator_code_required",
                "Для действий оператора нужен код оператора",
                field="X-Operator-Code",
            )
        right = tokens_equal(self._code, code)
        now = time.monotonic()
        with self._lock:
            known = session is not None and _digest(session) in self._sessions
            if right and known and session is not None:
                self._sessions.move_to_end(_digest(session))
                return None
            wait = self._wait_sec(client, now)
            if wait > 0:
                raise ApiProblem(
                    429,
                    "rate_limited",
                    f"Слишком много неверных кодов. Повторите через {wait} с",
                    field="X-Operator-Code",
                    retry_after_sec=wait,
                )
            if right:
                fresh = secrets.token_urlsafe(32)
                self._sessions[_digest(fresh)] = None
                while len(self._sessions) > MAX_SESSIONS:
                    self._sessions.popitem(last=False)
                return fresh
            self._failures.setdefault((client, _digest(code)), now)
        raise ApiProblem(
            403, "operator_code_invalid", "Неверный код оператора", field="X-Operator-Code"
        )

    def verified_role(
        self, role: Role, code: str | None, client: str, session: str | None = None
    ) -> tuple[Role, str | None]:
        """Role the caller really has (operator without a valid code is an observer), session."""
        if role != Role.OPERATOR:
            return Role.OBSERVER, None
        try:
            return Role.OPERATOR, self.verify(code, client, session)
        except ApiProblem:
            return Role.OBSERVER, None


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
    """Limits body size, adds security headers, and turns unexpected failures into a clean 500.

    `larger_bodies` maps a path to its own limit: a node with thousands of keys sends a long report.
    """

    def __init__(
        self, app: ASGIApp, *, max_body_bytes: int, larger_bodies: Mapping[str, int] | None = None
    ) -> None:
        self._app = app
        self._max_body_bytes = max_body_bytes
        self._larger_bodies = dict(larger_bodies or {})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        response_started = False
        max_bytes = self._larger_bodies.get(scope["path"], self._max_body_bytes)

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
        if declared.isdigit() and int(declared) > max_bytes:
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
                if received_bytes > max_bytes:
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


__all__ = [
    "SESSION_COOKIE",
    "SESSION_MAX_AGE_SEC",
    "OperatorGate",
    "ProtectionMiddleware",
    "ProxyTrust",
    "tokens_equal",
    "verify_agent_token",
]
