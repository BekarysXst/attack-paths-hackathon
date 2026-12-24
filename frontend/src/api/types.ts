/**
 * TypeScript contracts strictly mirroring backend/contracts/{common,config_schemas,domain,api}.py.
 */

export const API_VERSION = "v1" as const;
export const API_PREFIX = "/api/v1" as const;
export const CONTRACT_SCHEMA_VERSION = "1.1.0" as const;

export type OperatingMode = "lab" | "demo";
export type NetworkLayer = "application" | "management";
export type AccessLevel = "any" | "admin";
export type Role = "observer" | "operator";
export type FactSource = "auto" | "manual";

export type FactType =
  | "open_port"
  | "service"
  | "network_reachability"
  | "ssh_key_trust"
  | "ssh_key_identity"
  | "local_account"
  | "password_reuse"
  | "stored_credential"
  | "simulated_vuln"
  | "mgmt_isolation";

export type ManualFactType = "password_reuse" | "stored_credential" | "simulated_vuln";
export type AutoOnlyFactType = Exclude<FactType, ManualFactType>;

export const MANUAL_FACT_TYPES: readonly ManualFactType[] = [
  "password_reuse",
  "stored_credential",
  "simulated_vuln",
] as const;

export const AUTO_ONLY_FACT_TYPES: readonly AutoOnlyFactType[] = [
  "open_port",
  "service",
  "network_reachability",
  "ssh_key_trust",
  "ssh_key_identity",
  "local_account",
  "mgmt_isolation",
] as const;

export type FactStatus = "active" | "stale" | "revoked" | "expired" | "superseded";
export type NodeCoverageStatus = "fresh" | "stale" | "missing";
export type SnapshotCompleteness = "complete" | "incomplete" | "stale" | "aborted";
export type PathStatus = "confirmed" | "conditional" | "insufficient_data";
export type OperationStatus = "passed" | "failed" | "not_run" | "baseline_failed";
export type CheckStatus = "pending" | "running" | "completed" | "failed";

export type OverallVerdict =
  | "paths_found"
  | "no_paths_verified"
  | "plan_rejected_ops_failed"
  | "incomplete_check"
  | "mgmt_isolation_violated"
  | "baseline_ops_failed";

export type PlanOptimalityStatus =
  | "minimal_proven"
  | "feasible_unproven"
  | "infeasible_conflict"
  | "search_incomplete"
  | "data_incomplete";

export type RoundStatus =
  | "running"
  | "awaiting_render"
  | "completed_within_limit"
  | "completed_over_limit"
  | "completed_no_path"
  | "cancelled"
  | "failed";

export interface ApiErrorDetail {
  field: string | null;
  reason: string;
}

export interface ApiErrorResponse {
  error_code: string;
  message: string;
  details: ApiErrorDetail[];
}

// --- Config schemas ---

export interface StartStateSpec {
  node_id: string;
  privilege: "user" | "admin";
  label: string;
}

export interface TimingConfig {
  report_interval_sec: number;
  stale_after_sec: number;
  active_poll_interval_ms: number;
  idle_poll_interval_ms: number;
  jury_round_limit_ms: number;
  jury_round_target_ms: number;
}

export interface NetworkSpec {
  id: string;
  name: string;
  cidr: string;
  layer: NetworkLayer;
  included_in_model: boolean;
}

export interface NodeSpec {
  id: string;
  name: string;
  role: string;
  agent_id: string;
  app_networks: string[];
  mgmt_network: string;
  addresses: Record<string, string>;
  is_start: boolean;
  is_critical_target: boolean;
  expected_accounts?: string[];
}

export interface GoalSpec {
  id: string;
  name: string;
  description: string;
  target_node: string;
  access_level: AccessLevel;
  is_default: boolean;
}

export interface WorkingOperationSpec {
  id: string;
  name: string;
  node_id: string;
  kind: "http_check" | "backup_check";
  description: string;
  endpoint: string;
  depends_on_nodes: string[];
  required_flows?: { from_node: string; to_node: string; port: number }[];
  timeout_sec: number;
  recovery_hint: string;
}

export type MeasureEffectKind =
  | "block_service_in_network"
  | "revoke_ssh_key_trust"
  | "disable_ssh_password_auth"
  | "lock_account"
  | "remove_simulated_vuln"
  | "revoke_stored_credential"
  | "revoke_password_reuse"
  | "block_node_network"
  | "remove_fact_id";

export interface MeasureEffectSpec {
  kind: MeasureEffectKind;
  node_id: string | null;
  target_node_id: string | null;
  source_node_id: string | null;
  target_user: string | null;
  key_id?: string | null;
  service: string | null;
  port: number | null;
  network: string | null;
  scenario_name: string | null;
  cred_id: string | null;
  group_id: string | null;
  fact_id: string | null;
}

export interface RemediationMeasureSpec {
  id: string;
  title: string;
  description: string;
  target_node: string;
  owner: string;
  ops_cost: number;
  preconditions: string[];
  affected_services: string[];
  breaks_operations: string[];
  breaks_observability: boolean;
  service_risk: string;
  effects: MeasureEffectSpec[];
  command_template: string;
  verification_step: string;
  rollback_command: string;
  origin?: "catalog" | "derived";
  needs_owner_approval?: boolean;
  addresses_fact_ids?: string[];
}

// --- Domain models ---

export interface Fact {
  id: string;
  fact_type: FactType;
  node_id: string;
  target_node_id: string | null;
  subject: string;
  attributes: Record<string, unknown>;
  source: FactSource;
  observed_at: string;
  fresh: boolean;
  status: FactStatus;
  rationale: string;
  is_simulation: boolean;
  scenario_name: string | null;
  author: string | null;
  expires_at: string | null;
  supersedes_fact_id: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  revoke_reason: string | null;
  conflict_with_fact_id: string | null;
}

export interface FactConflict {
  auto_fact_id: string;
  manual_fact_id: string;
  node_id: string;
  reason: string;
}

export interface NodeCoverage {
  node_id: string;
  status: NodeCoverageStatus;
  last_report_at: string | null;
  age_seconds: number | null;
  mgmt_isolation_ok: boolean;
}

export interface Snapshot {
  id: string;
  started_at: string;
  completed_at: string;
  mode: OperatingMode;
  inventory_version: string;
  rules_version: string;
  weights_version: string;
  manual_facts_version: number;
  start_node: string;
  start_privilege: "user" | "admin";
  goal_id: string;
  target_node: string;
  access_level: AccessLevel;
  expected_nodes_count: number;
  observed_nodes_count: number;
  completeness: SnapshotCompleteness;
  missing_reasons: string[];
  mgmt_isolation_ok: boolean;
  node_coverage: NodeCoverage[];
  facts: Fact[];
  fact_conflicts: FactConflict[];
}

export type CarriedKind = "ssh_key" | "password" | "stored_credential";

export interface ActionCostItem {
  action_id: string;
  title: string;
  weight: 1 | 2 | 3;
  rationale: string;
  step_key: string;
  from_node: string;
  to_node: string;
  network?: string | null;
  port?: number | null;
  carried_kind?: CarriedKind | null;
  carried_id?: string | null;
  carried_from_node?: string | null;
}

export interface ConditionItem {
  id: string;
  kind: "fact" | "and_group" | "action";
  label: string;
  fact_ids: string[];
  source: "auto" | "manual" | "mixed";
  is_simulation: boolean;
  satisfied: boolean;
  missing_reason: string | null;
  children: ConditionItem[];
}

export interface AttackPath {
  id: string;
  display_index: number | null;
  goal_id: string;
  target_node: string;
  access_level: AccessLevel;
  status: PathStatus;
  nodes_involved: string[];
  required_conditions: ConditionItem[];
  fact_ids: string[];
  uses_manual_fact: boolean;
  uses_simulation: boolean;
  missing_confirmations: string[];
  actions: ActionCostItem[];
  complexity_score: number;
  explanation: string;
}

export interface OperationCheckResult {
  operation_id: string;
  name: string;
  node_id: string;
  status: OperationStatus;
  checked_at: string | null;
  duration_ms: number | null;
  details: string;
  error: string | null;
  recovery_hint: string | null;
}

export interface RejectedSubsetCheck {
  measure_ids: string[];
  reason: "residual_paths" | "breaks_operation" | "breaks_observability";
  remaining_paths_count: number | null;
  broken_operations: string[];
}

export interface PlanForecast {
  baseline_confirmed_count: number;
  baseline_conditional_count: number;
  predicted_confirmed_count: number;
  predicted_conditional_count: number;
  eliminated_path_ids: string[];
  remaining_path_ids: string[];
  newly_introduced_path_ids: string[];
  affected_operations: string[];
  breaks_operations: string[];
  breaks_observability: boolean;
  all_paths_eliminated: boolean;
  ops_safe: boolean;
}

export interface RemediationPlan {
  id: string;
  source_snapshot_id: string;
  source_manual_facts_version: number;
  goal_id: string;
  selected_measure_ids: string[];
  measures: RemediationMeasureSpec[];
  total_measures_count: number;
  total_ops_cost: number;
  forecast: PlanForecast;
  optimality_status: PlanOptimalityStatus;
  optimality_label: string;
  proof_table: RejectedSubsetCheck[];
  conflict_explanation: string | null;
  checked_subsets_count?: number;
  proof_table_truncated?: boolean;
  stale: boolean;
  stale_reason: string | null;
  auto_remediate: false;
}

export interface GraphNode {
  id: string;
  label: string;
  role: string;
  app_networks: string[];
  mgmt_network: string;
  is_start: boolean;
  is_target: boolean;
  coverage_status: NodeCoverageStatus;
  addresses: Record<string, string>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  network: string;
  label: string;
  action_id: string;
  path_ids: string[];
  is_joint_condition: boolean;
  source_kind: "auto" | "manual" | "mixed";
  is_simulation: boolean;
}

export interface ReportGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface ReportSummary {
  found_confirmed_count: number;
  shown_confirmed_count: number;
  found_conditional_count: number;
  shown_conditional_count: number;
  truncated: boolean;
  count_lower_bound_only: boolean;
  headline: string;
  subheadline: string;
  verdict: OverallVerdict;
  verdict_text: string;
  green_allowed: boolean;
  green_blocked_reasons: string[];
  last_complete_snapshot_id: string | null;
  last_complete_at: string | null;
}

export interface SuggestedFact {
  fact_type: FactType;
  node_id: string;
  target_node_id: string | null;
  subject: string;
  rationale: string;
  attributes: Record<string, unknown>;
  button_label: string;
}

export interface AttentionItem {
  id: string;
  kind: "new_account" | "new_service" | "unknown_key_owner" | "unknown_sshd_config";
  node_id: string;
  title: string;
  details: string;
  fact_ids: string[];
  suggested_facts: SuggestedFact[];
}

export interface Report {
  snapshot_id: string;
  snapshot: Snapshot;
  summary: ReportSummary;
  confirmed_paths: AttackPath[];
  conditional_paths: AttackPath[];
  recommended_plan: RemediationPlan | null;
  catalog_measures: RemediationMeasureSpec[];
  working_operations: OperationCheckResult[];
  attention_items?: AttentionItem[];
  graph: ReportGraph;
}

export type CheckPhase = "waiting_reports" | "operations" | "model" | "done";

export interface CheckRun {
  id: string;
  idempotency_key: string | null;
  goal_id: string;
  status: CheckStatus;
  started_at: string;
  completed_at: string | null;
  duration_ms: number | null;
  snapshot_id: string | null;
  phase?: CheckPhase | null;
  waiting_for_nodes?: string[];
  working_operations: OperationCheckResult[];
  errors: string[];
  outcome: OverallVerdict | null;
  superseded_by_check_id: string | null;
}

export interface ComparisonResult {
  comparable: boolean;
  refusal_reasons: string[];
  before_snapshot_id: string;
  before_at: string | null;
  after_snapshot_id: string;
  after_at: string | null;
  goal_id: string | null;
  access_level: AccessLevel | null;
  rules_version: string | null;
  weights_version_changed: boolean;
  added_paths: AttackPath[];
  removed_paths: AttackPath[];
  persisted_paths: AttackPath[];
  manual_fact_changes: string[];
  before_operations: OperationCheckResult[];
  after_operations: OperationCheckResult[];
  verdict: OverallVerdict | null;
  verdict_text: string;
}

export interface RoundEvent {
  timestamp: string;
  kind: string;
  message: string;
  snapshot_id: string | null;
}

export interface RoundChange {
  kind: "added" | "removed" | "changed";
  node_id: string;
  fact_type: FactType;
  fact_id: string;
  subject: string;
  source: FactSource;
}

export interface JuryRound {
  id: string;
  baseline_snapshot_id: string;
  goal_id: string;
  status: RoundStatus;
  started_at: string;
  detected_snapshot_id: string | null;
  detected_at: string | null;
  shown_at: string | null;
  duration_ms: number | null;
  limit_ms: number;
  within_limit: boolean | null;
  new_path_ids: string[];
  new_conditional_path_ids?: string[];
  changed_fact_ids: string[];
  changes?: RoundChange[];
  /** Прошло от изменения стенда; пока изменений нет, ноль. */
  elapsed_ms?: number | null;
  change_offset_ms?: number | null;
  checked_without_path?: boolean;
  open_questions?: number;
  stop_reason?: string | null;
  data_sources: FactSource[];
  manual_actions: string[];
  events: RoundEvent[];
  verdict_text: string;
}

// --- Прогноз: что будет после одного изменения ---

export type ForesightKind =
  | "grant_key"
  | "copy_key"
  | "same_password"
  | "allow_password"
  | "open_ssh"
  | "join_network"
  | "save_access"
  | "vulnerable_service";

export interface ForesightChange {
  id: string;
  kind: ForesightKind;
  title: string;
  node_id: string;
  other_node_id: string | null;
  verdict: "opens" | "unclear" | "safe";
  new_paths_count: number;
  easiest_route: string[];
  easiest_score: number | null;
  missing: string[];
}

export interface ForesightStrengthening {
  measure_id: string;
  title: string;
  opening_after: number;
}

export interface ForesightChokepoint {
  node_id: string;
  changes_count: number;
}

export interface ForesightResponse {
  snapshot_id: string;
  goal_id: string;
  closed_now: boolean;
  reliable: boolean;
  checked_count: number;
  opening_count: number;
  items: ForesightChange[];
  strengthening: ForesightStrengthening[];
  chokepoints: ForesightChokepoint[];
}

export interface ForesightPathsResponse {
  change_id: string;
  paths: AttackPath[];
}

export interface RoundForecastResponse {
  round_id: string;
  checked_count: number;
  opening_count: number;
  change_id: string | null;
  title: string | null;
}

// --- API Request / Response payloads ---

export interface LiveState {
  server_time: string;
  fresh_nodes_count: number;
  expected_nodes_count: number;
  node_coverage: NodeCoverage[];
  compared_snapshot_id: string | null;
  changed_since_snapshot: boolean | null;
  changes_count: number;
}

export interface DecoyAlarm {
  id: string;
  /** used — ключом пробовали войти, copied — его нашли на другом узле. */
  kind: "used" | "copied";
  decoy_node_id: string;
  seen_node_id: string;
  source_node_id: string | null;
  source_ip: string | null;
  user: string;
  attempts: number;
  first_at: string;
  last_at: string;
}

export interface DecoyState {
  planted_node_ids: string[];
  alarms: DecoyAlarm[];
}

export interface LabSummaryResponse {
  schema_version: string;
  inventory_version: string;
  rules_version: string;
  weights_version: string;
  catalog_version: string;
  lab_id: string;
  lab_name: string;
  mode: OperatingMode;
  auto_remediate: false;
  start: StartStateSpec;
  timing: TimingConfig;
  networks: NetworkSpec[];
  nodes: NodeSpec[];
  goals: GoalSpec[];
  working_operations: WorkingOperationSpec[];
  current_role: Role;
  latest_snapshot_id: string | null;
  latest_complete_snapshot_id: string | null;
  active_round_id: string | null;
  operator_code_required?: boolean;
  live?: LiveState | null;
  decoys?: DecoyState;
}

export interface CheckCreateRequest {
  goal_id?: string;
  idempotency_key?: string | null;
  trigger?: "manual" | "round" | "verification";
}

export interface PlanPreviewRequest {
  snapshot_id: string;
  measure_ids?: string[];
  goal_id?: string | null;
}

export interface RejectedMeasureInfo {
  measure_id: string;
  reason: string;
  breaks_operations: string[];
  breaks_observability: boolean;
}

export interface PlanPreviewResponse {
  source_snapshot_id: string;
  stale: boolean;
  stale_reason: string | null;
  selected_measure_ids: string[];
  forecast: PlanForecast;
  rejected_measures: RejectedMeasureInfo[];
  residual_paths?: AttackPath[];
  applied_to_lab: false;
}

export interface ManualFactCreateRequest {
  fact_type: ManualFactType | FactType;
  node_id: string;
  target_node_id?: string | null;
  subject: string;
  rationale: string;
  author: string;
  expires_at?: string | null;
  is_simulation?: boolean;
  scenario_name?: string | null;
  supersedes_fact_id?: string | null;
  attributes?: Record<string, unknown>;
}

export interface ManualFactRevokeRequest {
  reason: string;
  author: string;
}

export interface FactsListResponse {
  manual_facts_version: number;
  total_count: number;
  items: Fact[];
}

export interface FactStatusFilter {
  node_id?: string | null;
  source?: FactSource | null;
  status?: FactStatus | null;
}

export interface RoundStartRequest {
  baseline_snapshot_id: string;
  goal_id?: string;
  change_timestamp_mode?: "event_time" | "observer_start";
  note?: string | null;
}

export interface RoundShownRequest {
  snapshot_id: string;
  new_path_ids: string[];
}

export interface RoundStopRequest {
  conclude?: boolean;
  reason: string;
}

export interface SnapshotListItem {
  id: string;
  started_at: string;
  completed_at: string;
  mode: OperatingMode;
  goal_id: string;
  target_node: string;
  completeness: SnapshotCompleteness;
  observed_nodes_count: number;
  expected_nodes_count: number;
  mgmt_isolation_ok: boolean;
  manual_facts_version: number;
  facts_count: number;
  found_confirmed_count: number | null;
  /** false у мгновенного снимка раунда: он показан раньше, чем проверены сервисы. */
  operations_checked: boolean;
}

export interface SnapshotListResponse {
  items: SnapshotListItem[];
}

export type ActionKind = "measure" | "weakness" | "decoy" | "undo" | "restore";
export type ActionStatus = "running" | "done" | "failed";

/** Экран называет, что сделать. Саму команду он не передаёт: её берёт сервер. */
export interface ActionCreateRequest {
  kind: ActionKind;
  target_ids?: string[];
  snapshot_id?: string | null;
  owner_approved?: boolean;
}

export interface LabAction {
  id: string;
  kind: ActionKind;
  title: string;
  target_ids: string[];
  node_ids: string[];
  status: ActionStatus;
  message: string | null;
  created_at: string;
  finished_at: string | null;
  can_undo: boolean;
  undone: boolean;
  undoes_id: string | null;
}

export interface WeaknessInfo {
  id: string;
  title: string;
  expected: string;
  /** Заполнено, пока слабость внесена: этим действием её и убирают. */
  action_id: string | null;
}

export interface ActionsResponse {
  enabled: boolean;
  items: LabAction[];
  weaknesses: WeaknessInfo[];
}
