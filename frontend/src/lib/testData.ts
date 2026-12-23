import type { ActionCostItem, AttackPath, JuryRound, LiveState, Report } from "../api/types";

/** Заготовки для проверок: только поля, от которых зависит логика экрана. */
export function action(from: string, to: string, extra: Partial<ActionCostItem> = {}): ActionCostItem {
  return {
    action_id: "ssh_with_trusted_key",
    title: "SSH",
    cost: 1,
    description: "",
    from_node: from,
    to_node: to,
    ...extra,
  } as ActionCostItem;
}

export function path(id: string, actions: ActionCostItem[], extra: Partial<AttackPath> = {}): AttackPath {
  return {
    id,
    target_node: "db",
    actions,
    nodes_involved: [],
    missing_confirmations: [],
    ...extra,
  } as unknown as AttackPath;
}

export function report(id: string, paths: AttackPath[], snapshot: Record<string, unknown> = {}): Report {
  return {
    snapshot_id: id,
    snapshot: {
      id,
      goal_id: "db_any",
      completeness: "complete",
      completed_at: "2026-12-24T10:00:00Z",
      ...snapshot,
    },
    confirmed_paths: paths,
    conditional_paths: [],
  } as unknown as Report;
}

export function live(extra: Partial<LiveState> = {}): LiveState {
  return {
    server_time: "2026-12-24T12:00:00Z",
    fresh_nodes_count: 6,
    expected_nodes_count: 6,
    node_coverage: [],
    compared_snapshot_id: "s1",
    changed_since_snapshot: false,
    changes_count: 0,
    ...extra,
  } as LiveState;
}

export function round(extra: Partial<JuryRound> = {}): JuryRound {
  return {
    id: "r1",
    baseline_snapshot_id: "s0",
    goal_id: "db_any",
    status: "running",
    started_at: "2026-12-24T12:00:00Z",
    limit_ms: 120000,
    elapsed_ms: 0,
    duration_ms: null,
    within_limit: null,
    detected_snapshot_id: null,
    new_path_ids: [],
    ...extra,
  } as unknown as JuryRound;
}
