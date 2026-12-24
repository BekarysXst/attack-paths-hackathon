"""Canonical OpenAPI v1 schema builder for parallel backend/frontend development (SPEC 9)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query

from backend.contracts.agent import AgentNodeReport
from backend.contracts.api import (
    ActionCreateRequest,
    ActionsResponse,
    AgentReportAckResponse,
    AgentTaskAck,
    AgentTaskResult,
    AgentTasksResponse,
    CheckCreateRequest,
    FactsListResponse,
    ForesightPathsResponse,
    ForesightResponse,
    LabAction,
    LabSummaryResponse,
    ManualFactCreateRequest,
    ManualFactRevokeRequest,
    PlanPreviewRequest,
    PlanPreviewResponse,
    RoundForecastResponse,
    RoundShownRequest,
    RoundStartRequest,
    RoundStopRequest,
    SnapshotListResponse,
)
from backend.contracts.common import API_PREFIX, CONTRACT_SCHEMA_VERSION, ApiErrorResponse
from backend.contracts.domain import (
    CheckRun,
    ComparisonResult,
    Fact,
    JuryRound,
    Report,
    Snapshot,
)


def build_contract_app() -> FastAPI:
    """Build a minimal FastAPI app declaring the frozen /api/v1 OpenAPI contract."""
    app = FastAPI(
        title="Пути атаки в сети — API v1",
        version=CONTRACT_SCHEMA_VERSION,
        description="Версионированный контракт учебного стенда «Пути атаки в сети» (SPEC v1.0).",
    )

    err_responses: dict[int | str, dict[str, Any]] = {
        400: {"model": ApiErrorResponse},
        403: {"model": ApiErrorResponse},
        404: {"model": ApiErrorResponse},
        409: {"model": ApiErrorResponse},
        422: {"model": ApiErrorResponse},
    }

    @app.get(f"{API_PREFIX}/lab", response_model=LabSummaryResponse, responses=err_responses)
    def get_lab() -> Any:  # pragma: no cover - schema declaration only
        raise NotImplementedError

    @app.post(f"{API_PREFIX}/checks", response_model=CheckRun, responses=err_responses)
    def create_check(body: CheckCreateRequest) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(f"{API_PREFIX}/checks/{{check_id}}", response_model=CheckRun, responses=err_responses)
    def get_check(check_id: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(
        f"{API_PREFIX}/snapshots", response_model=SnapshotListResponse, responses=err_responses
    )
    def list_snapshots() -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(
        f"{API_PREFIX}/snapshots/{{snapshot_id}}", response_model=Snapshot, responses=err_responses
    )
    def get_snapshot(snapshot_id: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(
        f"{API_PREFIX}/reports/{{snapshot_id}}", response_model=Report, responses=err_responses
    )
    def get_report(snapshot_id: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(
        f"{API_PREFIX}/plans/preview",
        response_model=PlanPreviewResponse,
        responses=err_responses,
    )
    def preview_plan(body: PlanPreviewRequest) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(
        f"{API_PREFIX}/foresight/{{snapshot_id}}",
        response_model=ForesightResponse,
        responses=err_responses,
    )
    def get_foresight(snapshot_id: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(
        f"{API_PREFIX}/foresight/{{snapshot_id}}/{{change_id}}",
        response_model=ForesightPathsResponse,
        responses=err_responses,
    )
    def get_foresight_paths(snapshot_id: str, change_id: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(
        f"{API_PREFIX}/rounds/{{round_id}}/forecast",
        response_model=RoundForecastResponse,
        responses=err_responses,
    )
    def get_round_forecast(round_id: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(
        f"{API_PREFIX}/comparisons",
        response_model=ComparisonResult,
        responses=err_responses,
    )
    def compare_snapshots(
        before: str = Query(...),
        after: str = Query(...),
    ) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(f"{API_PREFIX}/facts", response_model=FactsListResponse, responses=err_responses)
    def list_facts(
        node_id: str | None = None,
        source: str | None = None,
        status: str | None = None,
    ) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(f"{API_PREFIX}/facts", response_model=Fact, responses=err_responses)
    def create_fact(body: ManualFactCreateRequest) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(
        f"{API_PREFIX}/facts/{{fact_id}}/revoke", response_model=Fact, responses=err_responses
    )
    def revoke_fact(fact_id: str, body: ManualFactRevokeRequest) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(f"{API_PREFIX}/rounds", response_model=JuryRound, responses=err_responses)
    def start_round(body: RoundStartRequest) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(f"{API_PREFIX}/rounds/{{round_id}}", response_model=JuryRound, responses=err_responses)
    def get_round(round_id: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(
        f"{API_PREFIX}/rounds/{{round_id}}/shown",
        response_model=JuryRound,
        responses=err_responses,
    )
    def mark_round_shown(round_id: str, body: RoundShownRequest) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(
        f"{API_PREFIX}/rounds/{{round_id}}/stop",
        response_model=JuryRound,
        responses=err_responses,
    )
    def stop_round(round_id: str, body: RoundStopRequest) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(
        f"{API_PREFIX}/agent/reports",
        response_model=AgentReportAckResponse,
        responses=err_responses,
    )
    def ingest_agent_report(body: AgentNodeReport) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(f"{API_PREFIX}/actions", response_model=ActionsResponse, responses=err_responses)
    def list_actions() -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(f"{API_PREFIX}/actions", response_model=LabAction, responses=err_responses)
    def start_action(body: ActionCreateRequest) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.get(
        f"{API_PREFIX}/agent/tasks", response_model=AgentTasksResponse, responses=err_responses
    )
    def take_agent_tasks(node_id: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    @app.post(
        f"{API_PREFIX}/agent/tasks/result", response_model=AgentTaskAck, responses=err_responses
    )
    def finish_agent_task(body: AgentTaskResult) -> Any:  # pragma: no cover
        raise NotImplementedError

    return app


def export_openapi_schema(target_path: Path | str) -> dict[str, Any]:
    """Generate and write the frozen OpenAPI JSON schema."""
    schema = build_contract_app().openapi()
    Path(target_path).write_text(
        json.dumps(schema, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return schema
