"""HTTP /api/v1 request and response contract models (SPEC 9)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

from backend.contracts.common import (
    AUTO_ONLY_FACT_TYPES,
    CONTRACT_SCHEMA_VERSION,
    FactStatus,
    FactType,
    OperatingMode,
    Role,
    SnapshotCompleteness,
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
    AttackPath,
    CheckRun,
    ComparisonResult,
    Fact,
    JuryRound,
    NodeCoverage,
    PlanForecast,
    Report,
    Snapshot,
)


class LiveState(StrictModel):
    """Current agent freshness and drift versus the latest snapshot (cheap to poll)."""

    server_time: datetime
    fresh_nodes_count: int = Field(ge=0)
    expected_nodes_count: int = Field(ge=1)
    node_coverage: list[NodeCoverage] = Field(default_factory=list)
    compared_snapshot_id: str | None = None
    changed_since_snapshot: bool | None = Field(
        default=None, description="None — сравнивать не с чем"
    )
    changes_count: int = Field(default=0, ge=0)


class DecoyAlarm(StrictModel):
    """Somebody used a decoy key or carried it to another node."""

    id: str
    kind: Literal["used", "copied"]
    decoy_node_id: str
    seen_node_id: str = Field(description="Узел, который отклонил ключ или на который его унесли")
    source_node_id: str | None = None
    source_ip: str | None = None
    user: str
    attempts: int = 0
    first_at: datetime
    last_at: datetime


class DecoyState(StrictModel):
    """Planted decoy keys and alarms raised by them."""

    planted_node_ids: list[str] = Field(default_factory=list)
    alarms: list[DecoyAlarm] = Field(default_factory=list)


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
    operator_code_required: bool = False
    live: LiveState | None = None
    decoys: DecoyState = Field(default_factory=DecoyState)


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
    residual_paths: list[AttackPath] = Field(
        default_factory=list,
        description="Пути, которые останутся после выбранных мер, включая обходные (до 5)",
    )
    applied_to_lab: Literal[False] = False


class ForesightChange(StrictModel):
    """One imagined change of the stand and what it would do to the goal."""

    id: str
    kind: str
    title: str
    node_id: str
    other_node_id: str | None = None
    verdict: Literal["opens", "unclear", "safe"]
    new_paths_count: int = 0
    easiest_route: list[str] = Field(default_factory=list)
    easiest_score: int | None = None
    missing: list[str] = Field(default_factory=list)


class ForesightStrengthening(StrictModel):
    """A measure that leaves fewer single mistakes able to open the goal."""

    measure_id: str
    title: str
    opening_after: int


class ForesightChokepoint(StrictModel):
    """Node that new paths pass through: the right place for a decoy key."""

    node_id: str
    changes_count: int


class ForesightResponse(StrictModel):
    """Response for GET /api/v1/foresight/{snapshot_id} (read-only, computed on a copy)."""

    snapshot_id: str
    goal_id: str
    closed_now: bool
    reliable: bool
    checked_count: int
    opening_count: int
    items: list[ForesightChange]
    strengthening: list[ForesightStrengthening] = Field(default_factory=list)
    chokepoints: list[ForesightChokepoint] = Field(default_factory=list)


class ForesightPathsResponse(StrictModel):
    """New paths after one imagined change, easiest first (up to 5)."""

    change_id: str
    paths: list[AttackPath]


class RoundForecastResponse(StrictModel):
    """Whether the new paths of a jury round were listed before the round began."""

    round_id: str
    checked_count: int
    opening_count: int
    change_id: str | None = Field(
        default=None, description="Изменение, для которого этот путь был посчитан заранее"
    )
    title: str | None = None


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


class RoundStopRequest(StrictModel):
    """Request for POST /api/v1/rounds/{id}/stop (end a round that has no new path to show)."""

    reason: str = Field(min_length=3, max_length=300)
    conclude: bool = Field(
        default=False,
        description="Закончить раунд итогом «изменение проверено, новых путей нет». Сервер "
        "откажет, если проверка изменения ещё не закончена",
    )

    @model_validator(mode="after")
    def _validate_sanitized(self) -> RoundStopRequest:
        validate_no_secret_keys_or_values(self.reason, field_path="reason")
        return self


class ProbeTarget(StrictModel):
    """Peer port the agent should include in reachability probes."""

    node_id: str
    port: int = Field(ge=1, le=65535)
    service: str = Field(min_length=1, max_length=64)
    addresses: dict[str, str] = Field(
        default_factory=dict,
        description="Адреса соседа по его отчёту в общих сетях, где слушает этот порт",
    )


class AgentReportAckResponse(StrictModel):
    """Response for POST /api/v1/agent/reports."""

    accepted: bool
    node_id: str
    received_at: datetime
    facts_recorded: int
    probe_targets: list[ProbeTarget] = Field(default_factory=list)
    report_now: bool = Field(
        default=False, description="Идёт проверка: агенту стоит прислать отчёт сразу"
    )


ActionKind = Literal["measure", "weakness", "decoy", "undo", "restore"]
ActionStatus = Literal["running", "done", "failed"]


class ActionCreateRequest(StrictModel):
    """Request for POST /api/v1/actions. Names what to do; a command is never accepted."""

    kind: ActionKind
    target_ids: list[Annotated[str, Field(min_length=1, max_length=128)]] = Field(
        default_factory=list, max_length=10
    )
    snapshot_id: str | None = Field(default=None, min_length=1, max_length=128)
    owner_approved: bool = False


class LabAction(StrictModel):
    """One action the operator started from the screen."""

    id: str
    kind: ActionKind
    title: str
    target_ids: list[str]
    node_ids: list[str]
    status: ActionStatus
    message: str | None = None
    created_at: datetime
    finished_at: datetime | None = None
    can_undo: bool = False
    undone: bool = False
    undoes_id: str | None = None


class WeaknessInfo(StrictModel):
    """Prepared weakness for a jury round; `action_id` is set while it is present."""

    id: str
    title: str
    expected: str
    action_id: str | None = None


class ActionsResponse(StrictModel):
    """Response for GET /api/v1/actions."""

    enabled: bool
    items: list[LabAction] = Field(default_factory=list)
    weaknesses: list[WeaknessInfo] = Field(default_factory=list)


class AgentTask(StrictModel):
    """Command the node checks against its own allowlist before running."""

    id: str
    tool: Literal["remediate", "weakness"]
    args: list[str]
    expires_in_sec: float | None = Field(
        default=None,
        ge=0,
        description="Через сколько секунд узел уже не должен начинать команду",
    )


class AgentTasksResponse(StrictModel):
    """Response for GET /api/v1/agent/tasks."""

    tasks: list[AgentTask] = Field(default_factory=list)


class AgentTaskResult(StrictModel):
    """Request for POST /api/v1/agent/tasks/result."""

    node_id: str = Field(min_length=1, max_length=64)
    task_id: str = Field(min_length=1, max_length=64)
    ok: bool
    output: str = Field(default="", max_length=400)


class AgentTaskAck(StrictModel):
    accepted: bool


class SnapshotListItem(StrictModel):
    """Snapshot metadata without the heavy facts list."""

    id: str
    started_at: datetime
    completed_at: datetime
    mode: OperatingMode
    goal_id: str
    target_node: str
    completeness: SnapshotCompleteness
    observed_nodes_count: int
    expected_nodes_count: int
    mgmt_isolation_ok: bool
    manual_facts_version: int
    facts_count: int = Field(ge=0)
    found_confirmed_count: int | None = None
    operations_checked: bool = True


class SnapshotListResponse(StrictModel):
    items: list[SnapshotListItem]


__all__ = [
    "ActionCreateRequest",
    "ActionKind",
    "ActionStatus",
    "ActionsResponse",
    "AgentReportAckResponse",
    "AgentTask",
    "AgentTaskAck",
    "AgentTaskResult",
    "AgentTasksResponse",
    "CheckCreateRequest",
    "CheckRun",
    "ComparisonResult",
    "Fact",
    "FactsListResponse",
    "JuryRound",
    "LabAction",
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
    "SnapshotListItem",
    "SnapshotListResponse",
    "WeaknessInfo",
]
