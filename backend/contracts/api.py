"""HTTP /api/v1 request and response contract models (SPEC 9)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field, model_validator

from backend.contracts.common import (
    AUTO_ONLY_FACT_TYPES,
    CONTRACT_SCHEMA_VERSION,
    FactStatus,
    FactType,
    OperatingMode,
    Role,
    StrictModel,
    validate_no_secret_keys_or_values,
)
from backend.contracts.config_schemas import (
    GoalSpec,
    NetworkSpec,
    NodeSpec,
    StartStateSpec,
    TimingConfig,
    WorkingOperationSpec,
)
from backend.contracts.domain import (
    CheckRun,
    ComparisonResult,
    Fact,
    JuryRound,
    PlanForecast,
    Report,
    Snapshot,
)


class LabSummaryResponse(StrictModel):
    """Response for GET /api/v1/lab."""

    schema_version: str = CONTRACT_SCHEMA_VERSION
    inventory_version: str
    rules_version: str
    weights_version: str
    catalog_version: str
    lab_id: str
    lab_name: str
    mode: OperatingMode
    auto_remediate: Literal[False] = False
    start: StartStateSpec
    timing: TimingConfig
    networks: list[NetworkSpec]
    nodes: list[NodeSpec]
    goals: list[GoalSpec]
    working_operations: list[WorkingOperationSpec]
    current_role: Role
    latest_snapshot_id: str | None = None
    latest_complete_snapshot_id: str | None = None
    active_round_id: str | None = None


class CheckCreateRequest(StrictModel):
    """Request for POST /api/v1/checks."""

    goal_id: str = Field(default="db_any", min_length=1, max_length=64)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)
    trigger: Literal["manual", "round", "verification"] = "manual"


class PlanPreviewRequest(StrictModel):
    """Request for POST /api/v1/plans/preview."""

    snapshot_id: str = Field(min_length=1, max_length=128)
    measure_ids: list[str] = Field(default_factory=list)
    goal_id: str | None = Field(default=None, min_length=1, max_length=64)


class RejectedMeasureInfo(StrictModel):
    measure_id: str
    reason: str
    breaks_operations: list[str] = Field(default_factory=list)
    breaks_observability: bool = False


class PlanPreviewResponse(StrictModel):
    """Response for POST /api/v1/plans/preview (never mutates lab or snapshot)."""

    source_snapshot_id: str
    stale: bool = False
    stale_reason: str | None = None
    selected_measure_ids: list[str]
    forecast: PlanForecast
    rejected_measures: list[RejectedMeasureInfo] = Field(default_factory=list)
    applied_to_lab: Literal[False] = False


class ManualFactCreateRequest(StrictModel):
    """Request for POST /api/v1/facts (manual & simulation facts only, no secrets)."""

    fact_type: FactType
    node_id: str = Field(min_length=1, max_length=64)
    target_node_id: str | None = Field(default=None, min_length=1, max_length=64)
    subject: str = Field(min_length=3, max_length=240)
    rationale: str = Field(min_length=3, max_length=500)
    author: str = Field(min_length=1, max_length=100)
    expires_at: datetime | None = None
    is_simulation: bool = False
    scenario_name: str | None = Field(default=None, max_length=100)
    supersedes_fact_id: str | None = Field(default=None, max_length=128)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_manual_policy(self) -> ManualFactCreateRequest:
        if self.fact_type in AUTO_ONLY_FACT_TYPES:
            raise ValueError(
                f"Категория '{self.fact_type}' собирается только автоматически; "
                "ручной ввод запрещён"
            )
        if self.fact_type == FactType.SIMULATED_VULN:
            if not self.is_simulation:
                raise ValueError("Для simulated_vuln обязательна пометка is_simulation=true")
            if not self.scenario_name:
                raise ValueError("Для simulated_vuln обязательно указать scenario_name")
        validate_no_secret_keys_or_values(self.subject, field_path="subject")
        validate_no_secret_keys_or_values(self.rationale, field_path="rationale")
        validate_no_secret_keys_or_values(self.attributes, field_path="attributes")
        return self


class ManualFactRevokeRequest(StrictModel):
    """Request for POST /api/v1/facts/{id}/revoke."""

    reason: str = Field(min_length=3, max_length=300)
    author: str = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def _validate_sanitized(self) -> ManualFactRevokeRequest:
        validate_no_secret_keys_or_values(self.reason, field_path="reason")
        return self


class FactsListResponse(StrictModel):
    """Response for GET /api/v1/facts."""

    manual_facts_version: int
    total_count: int
    items: list[Fact]


class FactStatusFilter(StrictModel):
    node_id: str | None = None
    source: Literal["auto", "manual"] | None = None
    status: FactStatus | None = None


class RoundStartRequest(StrictModel):
    """Request for POST /api/v1/rounds (strictly forbids client-supplied duration/verdict)."""

    baseline_snapshot_id: str = Field(min_length=1, max_length=128)
    goal_id: str = Field(default="db_any", min_length=1, max_length=64)
    change_timestamp_mode: Literal["event_time", "observer_start"] = "observer_start"
    note: str | None = Field(default=None, max_length=300)


class RoundShownRequest(StrictModel):
    """Request for POST /api/v1/rounds/{id}/shown.

    Client reports ONLY which snapshot and new path IDs rendered on screen.
    Duration and limit verdict are strictly computed by the server (SPEC 8, 9).
    """

    snapshot_id: str = Field(min_length=1, max_length=128)
    new_path_ids: list[str] = Field(min_length=1)


class AgentReportAckResponse(StrictModel):
    """Response for POST /api/v1/agent/reports."""

    accepted: bool
    node_id: str
    received_at: datetime
    facts_recorded: int


class SnapshotListResponse(StrictModel):
    items: list[Snapshot]


__all__ = [
    "AgentReportAckResponse",
    "CheckCreateRequest",
    "CheckRun",
    "ComparisonResult",
    "Fact",
    "FactsListResponse",
    "JuryRound",
    "LabSummaryResponse",
    "ManualFactCreateRequest",
    "ManualFactRevokeRequest",
    "PlanPreviewRequest",
    "PlanPreviewResponse",
    "RejectedMeasureInfo",
    "Report",
    "RoundShownRequest",
    "RoundStartRequest",
    "Snapshot",
    "SnapshotListResponse",
]
