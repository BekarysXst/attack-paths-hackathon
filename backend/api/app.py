"""FastAPI application factory: configuration, startup recovery, middleware."""

from __future__ import annotations

import os
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.checks import RESTART_REASON
from backend.api.errors import register_exception_handlers
from backend.api.monitor import start_watchers
from backend.api.ops_runner import OperationsRunnerProtocol, WorkingOperationsRunner
from backend.api.rounds import note_restart
from backend.api.routes import build_api_router
from backend.api.security import ProtectionMiddleware
from backend.api.settings import ApiSettings, logger
from backend.api.state import AppState
from backend.contracts import (
    API_PREFIX,
    CONTRACT_SCHEMA_VERSION,
    CatalogConfig,
    InventoryConfig,
    WeightsConfig,
    load_catalog_config,
    load_inventory_config,
    load_weights_config,
)
from backend.snapshots import Database, ManualFactsService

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


def _warn_about_access(ctx: AppState) -> None:
    """Say once at startup which protections are off; values never reach the log."""
    tokens = ctx.settings.agent_tokens
    if tokens is None:
        logger.warning("AGENT_TOKENS is not set: agent reports are accepted without a token")
    else:
        missing = sorted({n.id for n in ctx.inventory.nodes} - set(tokens))
        if missing:
            logger.warning("No agent token for nodes: %s, they will be refused", ", ".join(missing))
    if not ctx.gate.required:
        logger.warning("No operator code is asked: the operator role is open to everyone")


def create_app(
    *,
    db_path: str | Path | None = None,
    config_dir: str | Path | None = None,
    ops_runner: OperationsRunnerProtocol | None = None,
    inventory: InventoryConfig | None = None,
    weights: WeightsConfig | None = None,
    catalog: CatalogConfig | None = None,
    settings: ApiSettings | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application with SQLite persistence and /api/v1 routes."""
    cfg_dir = _resolve_config_dir(config_dir)
    loaded_inventory = inventory or load_inventory_config(cfg_dir / "inventory.yaml")
    loaded_weights = weights or load_weights_config(cfg_dir / "weights.yaml")
    loaded_catalog = catalog or load_catalog_config(cfg_dir / "catalog.yaml")
    loaded_settings = settings or ApiSettings.from_env()
    db = Database(
        _resolve_db_path(db_path), reports_keep_per_node=loaded_settings.agent_reports_keep
    )
    runner = ops_runner or WorkingOperationsRunner()

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        ctx: AppState = fastapi_app.state.ctx
        ctx.db.init_schema()
        ManualFactsService.seed_baseline_facts(ctx.db, ctx.inventory)
        interrupted = ctx.db.fail_unfinished_checks(RESTART_REASON)
        if interrupted:
            logger.warning("Checks interrupted by restart: %d", len(interrupted))
        note_restart(ctx)
        _warn_about_access(ctx)
        watchers = start_watchers(ctx)
        try:
            yield
        finally:
            ctx.stopping.set()
            ctx.notify_report()
            for watcher in watchers:
                watcher.join(timeout=5)
            ctx.executor.shutdown(wait=True)

    fastapi_app = FastAPI(
        title="Пути атаки в сети — API v1",
        version=CONTRACT_SCHEMA_VERSION,
        description="Версионированный сервис учебного стенда «Пути атаки в сети» (SPEC v1.0).",
        lifespan=lifespan,
        docs_url=None,  # Swagger UI loads scripts from a CDN, the lab works offline
        redoc_url=None,
    )

    fastapi_app.state.ctx = AppState(
        inventory=loaded_inventory,
        weights=loaded_weights,
        catalog=loaded_catalog,
        db=db,
        ops_runner=runner,
        settings=loaded_settings,
    )

    fastapi_app.add_middleware(
        ProtectionMiddleware,
        max_body_bytes=loaded_settings.max_body_bytes,
        larger_bodies={f"{API_PREFIX}/agent/reports": loaded_settings.max_report_bytes},
    )
    if loaded_settings.cors_origins:
        fastapi_app.add_middleware(
            CORSMiddleware,
            allow_origins=list(loaded_settings.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type", "X-Role", "X-Operator-Code"],
        )

    register_exception_handlers(fastapi_app)
    fastapi_app.include_router(build_api_router())
    return fastapi_app


app = create_app()


__all__ = ["app", "create_app"]
