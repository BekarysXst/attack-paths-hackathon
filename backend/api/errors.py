"""Sanitized API errors: a response names the problem and never repeats what the client sent."""

from __future__ import annotations

import logging
import traceback
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.contracts import (
    ActionCreateRequest,
    AgentNodeReport,
    AgentTaskResult,
    ApiErrorDetail,
    ApiErrorResponse,
    CheckCreateRequest,
    ManualFactCreateRequest,
    ManualFactRevokeRequest,
    PlanPreviewRequest,
    RoundShownRequest,
    RoundStartRequest,
    RoundStopRequest,
)
from backend.snapshots import ImmutableRecordError, RecordNotFoundError

logger = logging.getLogger("attack_paths.api")

_REQUEST_MODELS: tuple[type[BaseModel], ...] = (
    ActionCreateRequest,
    AgentNodeReport,
    AgentTaskResult,
    CheckCreateRequest,
    ManualFactCreateRequest,
    ManualFactRevokeRequest,
    PlanPreviewRequest,
    RoundShownRequest,
    RoundStartRequest,
    RoundStopRequest,
)
_PARAMETER_NAMES = frozenset(
    {"path", "query", "header", "goal_id", "limit", "offset", "before", "after", "node_id"}
    | {"source", "status", "check_id", "snapshot_id", "fact_id", "round_id", "x-role"}
)
_UNKNOWN_FIELD = "неизвестное поле"

_SECRET_KEY_SUFFIX = "запрещено политикой обезличенности данных"
_SECRET_VALUE_SUFFIX = "содержит запрещённый формат секретных данных"
_AUTO_ONLY_SUFFIX = "собирается только автоматически; ручной ввод запрещён"
_SAFE_VALIDATOR_TEXTS = frozenset(
    {
        "Для simulated_vuln обязательна пометка is_simulation=true",
        "Для simulated_vuln обязательно указать scenario_name",
    }
)
_HTTP_TEXTS = {
    400: "Некорректный запрос",
    404: "Запрошенный ресурс не найден",
    405: "Метод не поддерживается для этого ресурса",
    413: "Тело запроса больше допустимого размера",
}


class ApiProblem(Exception):
    """Expected refusal. `message` is written by us and must not contain client input."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        field: str | None = None,
        retry_after_sec: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.field = field
        self.retry_after_sec = retry_after_sec


class ForbiddenRoleError(PermissionError):
    """Raised when an observer attempts a mutating operator-only endpoint (T19)."""


def bad_request(message: str, *, field: str | None = None) -> ApiProblem:
    return ApiProblem(400, "invalid_request", message, field=field)


def not_found(message: str) -> ApiProblem:
    return ApiProblem(404, "not_found", message)


def conflict(message: str) -> ApiProblem:
    return ApiProblem(409, "conflict", message)


def invalid_field(message: str, *, field: str) -> ApiProblem:
    return ApiProblem(422, "validation_error", message, field=field)


def _collect_field_names(models: tuple[type[BaseModel], ...]) -> frozenset[str]:
    names: set[str] = set()
    pending = list(models)
    seen: set[type[BaseModel]] = set()
    while pending:
        model = pending.pop()
        if model in seen:
            continue
        seen.add(model)
        for name, info in model.model_fields.items():
            names.add(name)
            for arg in (info.annotation, *getattr(info.annotation, "__args__", ())):
                if isinstance(arg, type) and issubclass(arg, BaseModel):
                    pending.append(arg)
    return frozenset(names)


_KNOWN_FIELDS = _collect_field_names(_REQUEST_MODELS) | _PARAMETER_NAMES


def _safe_field(loc: tuple[Any, ...], err_type: str) -> str | None:
    """Location of the error made only of names from our own schema and list indexes."""
    if err_type == "json_invalid":
        return None
    parts: list[str] = []
    for part in loc:
        if part == "body":
            continue
        if isinstance(part, int):
            parts.append(str(part))
        else:
            parts.append(part if part in _KNOWN_FIELDS else _UNKNOWN_FIELD)
    if err_type == "extra_forbidden" and parts:
        parts[-1] = _UNKNOWN_FIELD
    return ".".join(parts) or None


def _safe_validator_text(raw: str) -> tuple[str | None, str]:
    """Map messages of contract validators to (field, reason) without user-supplied key names."""
    text = raw.removeprefix("Value error, ").strip()
    if text in _SAFE_VALIDATOR_TEXTS:
        return None, text
    if text.endswith(_AUTO_ONLY_SUFFIX):
        return "fact_type", f"Эта категория {_AUTO_ONLY_SUFFIX}"
    for suffix in (_SECRET_KEY_SUFFIX, _SECRET_VALUE_SUFFIX):
        if text.startswith("Поле '") and text.endswith(suffix):
            root = text.removeprefix("Поле '").split("'")[0].split(".")[0].split("[")[0]
            field = root if root in _KNOWN_FIELDS else None
            return field, f"Поле {suffix}"
    return None, "Значение поля нарушает правила схемы"


def _describe_validation_error(err: dict[str, Any]) -> ApiErrorDetail:
    err_type = str(err.get("type", ""))
    field = _safe_field(tuple(err.get("loc", ())), err_type)
    if err_type == "value_error":
        named, reason = _safe_validator_text(str(err.get("msg", "")))
        return ApiErrorDetail(field=named or field, reason=reason)
    reasons = {
        "extra_forbidden": "Лишнее незаявленное поле запрещено схемой",
        "missing": "Обязательное поле отсутствует",
        "json_invalid": "Некорректный формат JSON в теле запроса",
        "string_too_short": "Длина строкового поля не соответствует ограничениям схемы",
        "string_too_long": "Длина строкового поля не соответствует ограничениям схемы",
        "literal_error": "Значение поля не входит в допустимый перечень",
        "enum": "Значение поля не входит в допустимый перечень",
    }
    if err_type in reasons:
        return ApiErrorDetail(field=field, reason=reasons[err_type])
    if err_type.endswith(("_parsing", "_type")):
        return ApiErrorDetail(field=field, reason="Некорректный тип значения поля")
    return ApiErrorDetail(field=field, reason="Поле не прошло проверку схемы контракта")


def problem_response(
    status: int, code: str, message: str, details: list[ApiErrorDetail] | None = None
) -> JSONResponse:
    """Build the single error envelope used by every refusal."""
    payload = ApiErrorResponse(
        error_code=code,
        message=message,
        details=details or [ApiErrorDetail(field=None, reason=message)],
    )
    return JSONResponse(status_code=status, content=payload.model_dump(mode="json"))


def log_unexpected(exc: BaseException) -> None:
    """Log the place of a failure. The text and traceback may quote client data, so they are cut."""
    frames = traceback.extract_tb(exc.__traceback__)
    where = f"{frames[-1].filename.rsplit('/', 1)[-1]}:{frames[-1].lineno}" if frames else "?"
    logger.error("Unexpected %s at %s", type(exc).__name__, where)


def register_exception_handlers(app: FastAPI) -> None:
    """Attach sanitized handlers for every error class the service can raise."""

    @app.exception_handler(RequestValidationError)
    async def _validation(_request: Request, exc: RequestValidationError) -> JSONResponse:
        details = [_describe_validation_error(dict(err)) for err in exc.errors()[:20]]
        return problem_response(422, "validation_error", "Ошибка валидации входных данных", details)

    @app.exception_handler(ApiProblem)
    async def _problem(_request: Request, exc: ApiProblem) -> JSONResponse:
        response = problem_response(
            exc.status,
            exc.code,
            exc.message,
            [ApiErrorDetail(field=exc.field, reason=exc.message)],
        )
        if exc.retry_after_sec is not None:
            response.headers["Retry-After"] = str(exc.retry_after_sec)
        return response

    @app.exception_handler(ForbiddenRoleError)
    async def _forbidden(_request: Request, _exc: ForbiddenRoleError) -> JSONResponse:
        message = "Операция доступна только оператору"
        return problem_response(
            403, "forbidden", message, [ApiErrorDetail(field="X-Role", reason=message)]
        )

    @app.exception_handler(RecordNotFoundError)
    async def _missing(_request: Request, _exc: RecordNotFoundError) -> JSONResponse:
        return problem_response(404, "not_found", "Запрошенная запись не найдена")

    @app.exception_handler(ImmutableRecordError)
    async def _immutable(_request: Request, _exc: ImmutableRecordError) -> JSONResponse:
        return problem_response(
            409, "conflict", "Запись уже завершена или изменена и не может быть переписана"
        )

    @app.exception_handler(ValueError)
    async def _value(_request: Request, exc: ValueError) -> JSONResponse:
        log_unexpected(exc)
        return problem_response(400, "invalid_request", "Некорректный запрос")

    @app.exception_handler(StarletteHTTPException)
    async def _http(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        message = _HTTP_TEXTS.get(exc.status_code, "Ошибка HTTP-запроса")
        code = "payload_too_large" if exc.status_code == 413 else f"http_{exc.status_code}"
        return problem_response(exc.status_code, code, message)


def payload_too_large() -> HTTPException:
    return HTTPException(status_code=413)


__all__ = [
    "ApiProblem",
    "ForbiddenRoleError",
    "bad_request",
    "conflict",
    "invalid_field",
    "log_unexpected",
    "not_found",
    "payload_too_large",
    "problem_response",
    "register_exception_handlers",
]
