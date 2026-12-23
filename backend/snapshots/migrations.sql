-- @version: 1
-- SQLite schema for Attack Paths snapshot, fact, report, check, and round storage.
-- Designed for single-writer WAL mode with short transactions and immutable snapshots/reports.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    reported_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    mgmt_isolation_ok INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_reports_node_received
    ON agent_reports (node_id, received_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS manual_facts_meta (
    key TEXT PRIMARY KEY,
    int_value INTEGER NOT NULL
);

INSERT OR IGNORE INTO manual_facts_meta (key, int_value)
VALUES ('manual_facts_version', 0);

CREATE TABLE IF NOT EXISTS manual_facts (
    id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    fact_type TEXT NOT NULL,
    node_id TEXT NOT NULL,
    target_node_id TEXT,
    subject TEXT NOT NULL,
    rationale TEXT NOT NULL,
    author TEXT NOT NULL,
    is_simulation INTEGER NOT NULL,
    scenario_name TEXT,
    status TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    expires_at TEXT,
    supersedes_fact_id TEXT,
    revoked_at TEXT,
    revoked_by TEXT,
    revoke_reason TEXT,
    attributes_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_manual_facts_status_node
    ON manual_facts (status, node_id);

CREATE INDEX IF NOT EXISTS idx_manual_facts_version
    ON manual_facts (version ASC, id ASC);

CREATE TABLE IF NOT EXISTS snapshots (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    goal_id TEXT NOT NULL,
    completeness TEXT NOT NULL,
    expected_nodes_count INTEGER NOT NULL,
    observed_nodes_count INTEGER NOT NULL,
    manual_facts_version INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_snapshots_completed
    ON snapshots (completed_at DESC);

CREATE INDEX IF NOT EXISTS idx_snapshots_completeness_completed
    ON snapshots (completeness, completed_at DESC);

CREATE TRIGGER IF NOT EXISTS trg_snapshots_immutable_update
BEFORE UPDATE ON snapshots
BEGIN
    SELECT RAISE(ABORT, 'snapshots are immutable and cannot be updated');
END;

CREATE TABLE IF NOT EXISTS reports (
    snapshot_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY (snapshot_id) REFERENCES snapshots(id)
);

CREATE TRIGGER IF NOT EXISTS trg_reports_immutable_update
BEFORE UPDATE ON reports
BEGIN
    SELECT RAISE(ABORT, 'reports are immutable and cannot be updated');
END;

CREATE TABLE IF NOT EXISTS checks (
    id TEXT PRIMARY KEY,
    idempotency_key TEXT UNIQUE,
    goal_id TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    duration_ms INTEGER,
    snapshot_id TEXT,
    outcome TEXT,
    superseded_by_check_id TEXT,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checks_started
    ON checks (started_at DESC);

CREATE INDEX IF NOT EXISTS idx_checks_status
    ON checks (status, started_at DESC);

CREATE TABLE IF NOT EXISTS rounds (
    id TEXT PRIMARY KEY,
    baseline_snapshot_id TEXT NOT NULL,
    goal_id TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    started_monotonic_ns INTEGER NOT NULL,
    detected_snapshot_id TEXT,
    shown_at TEXT,
    duration_ms INTEGER,
    within_limit INTEGER,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rounds_status_started
    ON rounds (status, started_at DESC);
