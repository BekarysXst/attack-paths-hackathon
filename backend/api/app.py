"""FastAPI application factory, lifespan initialization, CORS, and sanitized error handlers."""

from __future__ import annotations

import os
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.api.ops_runner import OperationsRunnerProtocol, WorkingOperationsRunner
from backend.api.routes import AppState, ForbiddenRoleError, build_api_router
from backend.contracts import (
    CONTRACT_SCHEMA_VERSION,
    ApiErrorDetail,
    ApiErrorResponse,
    CatalogConfig,
    InventoryConfig,
    WeightsConfig,
    load_catalog_config,
    load_inventory_config,
    load_weights_config,
)
from backend.snapshots import (
    Database,
    ImmutableRecordError,
    ManualFactsService,
    RecordNotFoundError,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _resolve_config_dir(config_dir: str | Path | None) -> Path:
    if config_dir is not None:
        return Path(config_dir)
    env_dir = os.environ.get("CONFIG_DIR")
    if env_dir:
        return Path(env_dir)
    return _REPO_ROOT / "config"


def _resolve_db_path(db_path: str | Path | None) -> Path:
    if db_path is not None:
        return Path(db_path)
    env_path = os.environ.get("DB_PATH")
    if env_path:
        return Path(env_path)
    return Path(tempfile.gettempdir()) / "attack-paths" / "attack_paths.sqlite3"


def _sanitize_validation_reason(err: dict[str, Any]) -> str:
    err_type = str(err.get("type", ""))
    if err_type == "extra_forbidden":
        return "Лишнее незаявленное поле запрещено схемой"
    if err_type == "missing":
        return "Обязательное поле отсутствует"
    if err_type == "json_invalid":
        return "Некорректный формат JSON в теле запроса"
    if err_type == "value_error":
        raw_msg = str(err.get("msg", "Некорректное значение"))
        return raw_msg.removeprefix("Value error, ").strip() or "Некорректное значение поля"
    if err_type in ("string_too_short", "string_too_long"):
        return "Длина строкового поля не соответствует ограничениям схемы"
    if err_type in ("int_parsing", "int_type", "float_parsing", "bool_parsing"):
        return "Некорректный тип значения поля"
    if err_type in ("literal_error", "enum"):
        return "Значение поля не входит в допустимый перечень"
    return "Поле не прошло проверку схемы контракта"


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        details: list[ApiErrorDetail] = []
        for err in exc.errors():
            loc_parts = [str(part) for part in err.get("loc", ()) if part != "body"]
            field = ".".join(loc_parts) if loc_parts else None
            details.append(
                ApiErrorDetail(
                    field=field,
                    reason=_sanitize_validation_reason(dict(err)),
                )
            )
        payload = ApiErrorResponse(
            error_code="validation_error",
            message="Ошибка валидации входных данных",
            details=details,
        )
        return JSONResponse(status_code=422, content=payload.model_dump(mode="json"))

    @app.exception_handler(ForbiddenRoleError)
    async def _handle_forbidden(
        _request: Request,
        exc: ForbiddenRoleError,
    ) -> JSONResponse:
        payload = ApiErrorResponse(
            error_code="forbidden",
            message=str(exc) or "Недостаточно прав для выполнения операции",
            details=[ApiErrorDetail(field="X-Role", reason=str(exc))],
        )
        return JSONResponse(status_code=403, content=payload.model_dump(mode="json"))

    @app.exception_handler(RecordNotFoundError)
    async def _handle_not_found(
        _request: Request,
        exc: RecordNotFoundError,
    ) -> JSONResponse:
        payload = ApiErrorResponse(
            error_code="not_found",
            message=str(exc) or "Запрошенный ресурс не найден",
            details=[ApiErrorDetail(field=None, reason=str(exc))],
        )
        return JSONResponse(status_code=404, content=payload.model_dump(mode="json"))

    @app.exception_handler(ImmutableRecordError)
    async def _handle_conflict(
        _request: Request,
        exc: ImmutableRecordError,
    ) -> JSONResponse:
        payload = ApiErrorResponse(
            error_code="conflict",
            message=str(exc) or "Конфликт состояния или версии записи",
            details=[ApiErrorDetail(field=None, reason=str(exc))],
        )
        return JSONResponse(status_code=409, content=payload.model_dump(mode="json"))

    @app.exception_handler(ValueError)
    async def _handle_value_error(
        _request: Request,
        exc: ValueError,
    ) -> JSONResponse:
        payload = ApiErrorResponse(
            error_code="invalid_request",
            message=str(exc) or "Некорректный запрос",
            details=[ApiErrorDetail(field=None, reason=str(exc))],
        )
        return JSONResponse(status_code=400, content=payload.model_dump(mode="json"))

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        _request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        reason = str(exc.detail) if exc.detail else "Ошибка HTTP-запроса"
        payload = ApiErrorResponse(
            error_code=f"http_{exc.status_code}",
            message=reason,
            details=[ApiErrorDetail(field=None, reason=reason)],
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump(mode="json"))


def create_app(
    *,
    db_path: str | Path | None = None,
    config_dir: str | Path | None = None,
    ops_runner: OperationsRunnerProtocol | None = None,
    inventory: InventoryConfig | None = None,
    weights: WeightsConfig | None = None,
    catalog: CatalogConfig | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application with SQLite persistence and /api/v1 routes."""
    cfg_dir = _resolve_config_dir(config_dir)
    loaded_inventory = inventory or load_inventory_config(cfg_dir / "inventory.yaml")
    loaded_weights = weights or load_weights_config(cfg_dir / "weights.yaml")
    loaded_catalog = catalog or load_catalog_config(cfg_dir / "catalog.yaml")
    db = Database(_resolve_db_path(db_path))
    runner = ops_runner or WorkingOperationsRunner()

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        ctx: AppState = fastapi_app.state.ctx
        ctx.db.init_schema()
        ManualFactsService.seed_baseline_facts(ctx.db, ctx.inventory)
        try:
            yield
        finally:
            ctx.executor.shutdown(wait=True)

    fastapi_app = FastAPI(
        title="Пути атаки в сети — API v1",
        version=CONTRACT_SCHEMA_VERSION,
        description="Версионированный сервис учебного стенда «Пути атаки в сети» (SPEC v1.0).",
        lifespan=lifespan,
    )

    fastapi_app.state.ctx = AppState(
        inventory=loaded_inventory,
        weights=loaded_weights,
        catalog=loaded_catalog,
        db=db,
        ops_runner=runner,
    )

    fastapi_app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    _register_exception_handlers(fastapi_app)
    fastapi_app.include_router(build_api_router())
    return fastapi_app


app = create_app()


__all__ = ["app", "create_app"]
