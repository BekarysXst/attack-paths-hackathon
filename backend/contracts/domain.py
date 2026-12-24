"""Core domain models shared across snapshots, model engine, plans solver, and API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from backend.contracts.common import (
    AccessLevel,
    CheckStatus,
    FactSource,
    FactStatus,
    FactType,
    NodeCoverageStatus,
    OperatingMode,
    OperationStatus,
    OverallVerdict,
    PathStatus,
    PlanOptimalityStatus,
    RoundStatus,
    SnapshotCompleteness,
    StrictModel,
)
from backend.contracts.config_schemas import RemediationMeasureSpec


class Fact(StrictModel):
    """Single observed or declarative fact with provenance and freshness."""

    id: str
    fact_type: FactType
    node_id: str
    target_node_id: str | None = None
    subject: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    source: FactSource
    observed_at: datetime
    fresh: bool = True
    status: FactStatus = FactStatus.ACTIVE
    rationale: str
    is_simulation: bool = False
    scenario_name: str | None = None
    author: str | None = None
    expires_at: datetime | None = None
    supersedes_fact_id: str | None = None
    revoked_at: datetime | None = None
    revoked_by: str | None = None
    revoke_reason: str | None = None
    conflict_with_fact_id: str | None = None


class FactConflict(StrictModel):
    """Explicitly surfaced conflict between manual and automatic facts (SPEC 4)."""

    auto_fact_id: str
    manual_fact_id: str
    node_id: str
    reason: str


class NodeCoverage(StrictModel):
    """Per-node observation freshness status inside a snapshot."""

    node_id: str
    status: NodeCoverageStatus
    last_report_at: datetime | None = None
    age_seconds: float | None = None
    mgmt_isolation_ok: bool = True


class Snapshot(StrictModel):
    """Immutable point-in-time snapshot of lab state and facts (SPEC 4)."""

    id: str
    started_at: datetime
    completed_at: datetime
    mode: OperatingMode
    inventory_version: str
    rules_version: str
    weights_version: str
    manual_facts_version: int = Field(ge=0)
    start_node: str
    start_privilege: Literal["user", "admin"] = "user"
    goal_id: str
    target_node: str
    access_level: AccessLevel
    expected_nodes_count: int = Field(ge=1)
    observed_nodes_count: int = Field(ge=0)
    completeness: SnapshotCompleteness
    missing_reasons: list[str] = Field(default_factory=list)
    mgmt_isolation_ok: bool = True
    node_coverage: list[NodeCoverage] = Field(default_factory=list)
    facts: list[Fact] = Field(default_factory=list)
    fact_conflicts: list[FactConflict] = Field(default_factory=list)


class ActionCostItem(StrictModel):
    """Unique action contribution to path complexity score (SPEC 5.1)."""

    action_id: str
    title: str
    weight: Literal[1, 2, 3]
    rationale: str
    step_key: str = Field(
        ...,
        description="Уникальный ключ шага для дедупликации общей части ветвей",
    )
    from_node: str
    to_node: str
    network: str | None = None
    port: int | None = None
    carried_kind: Literal["ssh_key", "password", "stored_credential"] | None = Field(
        default=None, description="Вид переносимого доступа, если шаг его использует"
    )
    carried_id: str | None = Field(
        default=None, description="Отпечаток ключа или учебная метка, без секрета"
    )
    carried_from_node: str | None = Field(
        default=None, description="Узел, на котором этот доступ был получен"
    )


class ConditionItem(StrictModel):
    """Structured condition / premise participating in an explanation (AND/OR)."""

    id: str
    kind: Literal["fact", "and_group", "action"]
    label: str
    fact_ids: list[str] = Field(default_factory=list)
    source: Literal["auto", "manual", "mixed"] = "auto"
    is_simulation: bool = False
    satisfied: bool = True
    missing_reason: str | None = None
    children: list[ConditionItem] = Field(default_factory=list)


class AttackPath(StrictModel):
    """One minimal sufficient explanation reaching the goal in the educational model."""

    id: str = Field(..., description="Стабильный детерминированный ID пути")
    display_index: int | None = None
    goal_id: str
    target_node: str
    access_level: AccessLevel
    status: PathStatus
    nodes_involved: list[str]
    required_conditions: list[ConditionItem]
    fact_ids: list[str]
    uses_manual_fact: bool = False
    uses_simulation: bool = False
    missing_confirmations: list[str] = Field(default_factory=list)
    actions: list[ActionCostItem]
    complexity_score: int = Field(ge=0)
    explanation: str


class ModelEvaluationResult(StrictModel):
    """Pure in-memory deterministic output of backend/model engine."""

    goal_id: str
    target_node: str
    access_level: AccessLevel
    rules_version: str
    weights_version: str
    complete_search: bool = True
    truncated: bool = False
    count_lower_bound_only: bool = False
    confirmed_paths: list[AttackPath] = Field(default_factory=list)
    conditional_paths: list[AttackPath] = Field(default_factory=list)
    found_confirmed_count: int = Field(ge=0)
    found_conditional_count: int = Field(ge=0)
    # Every found path, also those cut from the lists above. Compare results by these only.
    confirmed_path_ids: list[str] = Field(default_factory=list)
    conditional_path_ids: list[str] = Field(default_factory=list)
    evaluation_notes: list[str] = Field(default_factory=list)


class OperationCheckResult(StrictModel):
    """Result of one mandatory working operation (web_health or backup_verify)."""

    operation_id: str
    name: str
    node_id: str
    status: OperationStatus
    checked_at: datetime | None = None
    duration_ms: int | None = None
    details: str = ""
    error: str | None = None
    recovery_hint: str | None = None


class RejectedSubsetCheck(StrictModel):
    """Record in the minimality proof table for smaller measure subsets (SPEC 6)."""

    measure_ids: list[str]
    reason: Literal["residual_paths", "breaks_operation", "breaks_observability"]
    remaining_paths_count: int | None = None
    broken_operations: list[str] = Field(default_factory=list)


class PlanForecast(StrictModel):
    """Simulated effect of selected measures on a full copy of the model."""

    baseline_confirmed_count: int
    baseline_conditional_count: int
    predicted_confirmed_count: int
    predicted_conditional_count: int
    eliminated_path_ids: list[str] = Field(default_factory=list)
    remaining_path_ids: list[str] = Field(default_factory=list)
    newly_introduced_path_ids: list[str] = Field(default_factory=list)
    affected_operations: list[str] = Field(default_factory=list)
    breaks_operations: list[str] = Field(default_factory=list)
    breaks_observability: bool = False
    all_paths_eliminated: bool = False
    ops_safe: bool = True


class RemediationPlan(StrictModel):
    """Recommended remediation plan anchored to a specific snapshot."""

    id: str
    source_snapshot_id: str
    source_manual_facts_version: int
    goal_id: str
    selected_measure_ids: list[str] = Field(default_factory=list)
    measures: list[RemediationMeasureSpec] = Field(default_factory=list)
    total_measures_count: int = Field(ge=0)
    total_ops_cost: int = Field(ge=0)
    forecast: PlanForecast
    optimality_status: PlanOptimalityStatus
    optimality_label: str
    proof_table: list[RejectedSubsetCheck] = Field(default_factory=list)
    conflict_explanation: str | None = None
    checked_subsets_count: int = Field(
        default=0, ge=0, description="Сколько наборов мер реально проверено на модели"
    )
    proof_table_truncated: bool = False
    stale: bool = False
    stale_reason: str | None = None
    auto_remediate: Literal[False] = False


class GraphNode(StrictModel):
    id: str
    label: str
    role: str
    app_networks: list[str]
    mgmt_network: str
    is_start: bool
    is_target: bool
    coverage_status: NodeCoverageStatus
    addresses: dict[str, str]


class GraphEdge(StrictModel):
    id: str
    source: str
    target: str
    network: str
    label: str
    action_id: str
    path_ids: list[str] = Field(default_factory=list)
    is_joint_condition: bool = False
    source_kind: Literal["auto", "manual", "mixed"] = "auto"
    is_simulation: bool = False


class ReportGraph(StrictModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class ReportSummary(StrictModel):
    found_confirmed_count: int
    shown_confirmed_count: int
    found_conditional_count: int
    shown_conditional_count: int
    truncated: bool = False
    count_lower_bound_only: bool = False
    headline: str
    subheadline: str
    verdict: OverallVerdict
    verdict_text: str
    green_allowed: bool
    green_blocked_reasons: list[str] = Field(default_factory=list)
    last_complete_snapshot_id: str | None = None
    last_complete_at: datetime | None = None


class SuggestedFact(StrictModel):
    """Prefilled manual fact the operator may confirm in one click (never auto-applied)."""

    fact_type: FactType
    node_id: str
    target_node_id: str | None = None
    subject: str
    rationale: str
    attributes: dict[str, Any] = Field(default_factory=dict)
    button_label: str


class AttentionItem(StrictModel):
    """Automatically observed oddity that needs a human answer to become a path or not."""

    id: str
    kind: Literal["new_account", "new_service", "unknown_key_owner", "unknown_sshd_config"]
    node_id: str
    title: str
    details: str
    fact_ids: list[str] = Field(default_factory=list)
    suggested_facts: list[SuggestedFact] = Field(default_factory=list)


class Report(StrictModel):
    """Full report rendered on the main UI screen for a snapshot."""

    snapshot_id: str
    snapshot: Snapshot
    summary: ReportSummary
    confirmed_paths: list[AttackPath] = Field(default_factory=list)
    conditional_paths: list[AttackPath] = Field(default_factory=list)
    recommended_plan: RemediationPlan | None = None
    catalog_measures: list[RemediationMeasureSpec] = Field(default_factory=list)
    working_operations: list[OperationCheckResult] = Field(default_factory=list)
    attention_items: list[AttentionItem] = Field(default_factory=list)
    graph: ReportGraph


class CheckRun(StrictModel):
    """Asynchronous check execution state (SPEC 4, 9)."""

    id: str
    idempotency_key: str | None = None
    goal_id: str
    status: CheckStatus
    started_at: datetime
    completed_at: datetime | None = None
    duration_ms: int | None = None
    snapshot_id: str | None = None
    phase: Literal["waiting_reports", "operations", "model", "done"] | None = None
    waiting_for_nodes: list[str] = Field(default_factory=list)
    working_operations: list[OperationCheckResult] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    outcome: OverallVerdict | None = None
    superseded_by_check_id: str | None = None


class ComparisonResult(StrictModel):
    """Before/after comparison of two comparable snapshots or explicit refusal (SPEC 4, 9)."""

    comparable: bool
    refusal_reasons: list[str] = Field(default_factory=list)
    before_snapshot_id: str
    before_at: datetime | None = None
    after_snapshot_id: str
    after_at: datetime | None = None
    goal_id: str | None = None
    access_level: AccessLevel | None = None
    rules_version: str | None = None
    weights_version_changed: bool = False
    added_paths: list[AttackPath] = Field(default_factory=list)
    removed_paths: list[AttackPath] = Field(default_factory=list)
    persisted_paths: list[AttackPath] = Field(default_factory=list)
    manual_fact_changes: list[str] = Field(default_factory=list)
    before_operations: list[OperationCheckResult] = Field(default_factory=list)
    after_operations: list[OperationCheckResult] = Field(default_factory=list)
    verdict: OverallVerdict | None = None
    verdict_text: str = ""


class RoundEvent(StrictModel):
    timestamp: datetime
    kind: str
    message: str
    snapshot_id: str | None = None


class RoundChange(StrictModel):
    """Fact-level difference between the round baseline and the latest observation."""

    kind: Literal["added", "removed", "changed"]
    node_id: str
    fact_type: FactType
    fact_id: str
    subject: str
    source: FactSource


class JuryRound(StrictModel):
    """Jury live round record with server-computed duration & verdict (SPEC 8, T17, T18)."""

    id: str
    baseline_snapshot_id: str
    goal_id: str
    status: RoundStatus
    started_at: datetime
    detected_snapshot_id: str | None = None
    detected_at: datetime | None = None
    shown_at: datetime | None = None
    duration_ms: int | None = None
    limit_ms: int = 120000
    within_limit: bool | None = None
    new_path_ids: list[str] = Field(default_factory=list)
    new_conditional_path_ids: list[str] = Field(default_factory=list)
    changed_fact_ids: list[str] = Field(default_factory=list)
    changes: list[RoundChange] = Field(default_factory=list)
    elapsed_ms: int | None = Field(
        default=None,
        description="Прошло от изменения стенда по часам сервера на момент ответа; "
        "пока изменений нет, ноль",
    )
    change_offset_ms: int | None = Field(
        default=None,
        description="Когда после старта раунда началось изменение: последний момент, в который "
        "узел ещё сообщал прежнее состояние. Пока изменений нет, пусто",
    )
    change_offsets: dict[str, int] = Field(
        default_factory=dict, description="То же для каждого изменённого факта, по его ID"
    )
    change_first_ms: int | None = Field(
        default=None, description="Когда замечено первое отличие текущего изменения"
    )
    change_seen_ms: int | None = Field(
        default=None, description="Когда после старта раунда замечено последнее отличие"
    )
    checked_without_path: bool = Field(
        default=False,
        description="После изменения отчитались все узлы, подтверждённого нового пути нет",
    )
    open_questions: int = Field(
        default=0, description="Сколько вопросов к человеку появилось и ждёт ответа"
    )
    stop_reason: str | None = None
    data_sources: list[FactSource] = Field(default_factory=list)
    manual_actions: list[str] = Field(default_factory=list)
    events: list[RoundEvent] = Field(default_factory=list)
    verdict_text: str = ""
