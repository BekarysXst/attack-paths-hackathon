"""SQLite storage layer with WAL mode, migrations, and atomic transactions."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from backend.contracts import (
    AgentNodeReport,
    CheckRun,
    CheckStatus,
    Fact,
    FactSource,
    FactStatus,
    FactType,
    JuryRound,
    OperationStatus,
    Report,
    RoundStatus,
    Snapshot,
    SnapshotCompleteness,
    SnapshotListItem,
    utc_now,
    validate_no_secret_keys_or_values,
)

DEFAULT_REPORTS_KEEP_PER_NODE = 60
DEFAULT_MIGRATIONS_PATH = Path(__file__).resolve().with_name("migrations.sql")
_VERSION_MARKER_RE = re.compile(r"^--\s*@version:\s*(\d+)\s*$")
_MANUAL_FACTS_VERSION_KEY = "manual_facts_version"
_ACTIVE_ROUND_STATUSES = (RoundStatus.RUNNING.value, RoundStatus.AWAITING_RENDER.value)


class DatabaseError(Exception):
    """Base error for SQLite snapshot storage operations."""


class ImmutableRecordError(ValueError, DatabaseError):
    """Raised when attempting to overwrite or mutate an immutable snapshot or report."""


class RecordNotFoundError(KeyError, DatabaseError):
    """Raised when an expected record does not exist in SQLite."""


@dataclass(frozen=True, slots=True)
class StoredAgentReport:
    """Persisted agent node report with server reception timestamp."""

    id: int
    node_id: str
    agent_id: str
    reported_at: datetime
    received_at: datetime
    mgmt_isolation_ok: bool
    report: AgentNodeReport


@dataclass(frozen=True, slots=True)
class AgentReportHead:
    """Cheap metadata of the latest report of a node (payload is not parsed)."""

    id: int
    node_id: str
    reported_at: datetime
    received_at: datetime
    mgmt_isolation_ok: bool


@dataclass(frozen=True, slots=True)
class OperationsRecord:
    """Working operations of a stored report with the context needed to judge them later."""

    snapshot_id: str
    completed_at: datetime
    statuses: dict[str, OperationStatus]
    facts_fingerprint: str | None


def _parse_ops_json(raw: str | None) -> dict[str, OperationStatus]:
    if not raw:
        return {}
    return {str(item["operation_id"]): OperationStatus(item["status"]) for item in json.loads(raw)}


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _to_iso(dt: datetime) -> str:
    return _ensure_utc(dt).isoformat()


def _from_iso(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_migrations(sql_text: str) -> list[tuple[int, str]]:
    """Split migrations.sql into ordered (version, sql) pairs using `-- @version: N` headers."""
    sections: list[tuple[int, list[str]]] = []
    current_version: int | None = None
    current_lines: list[str] = []

    for line in sql_text.splitlines():
        match = _VERSION_MARKER_RE.match(line.strip())
        if match:
            if current_version is not None:
                sections.append((current_version, current_lines))
            current_version = int(match.group(1))
            current_lines = []
        else:
            current_lines.append(line)

    if current_version is not None:
        sections.append((current_version, current_lines))
    elif sql_text.strip():
        sections.append((1, sql_text.splitlines()))

    return [(ver, "\n".join(lines).strip()) for ver, lines in sections if "\n".join(lines).strip()]


def _row_to_manual_fact(row: sqlite3.Row) -> Fact:
    status = FactStatus(row["status"])
    return Fact(
        id=row["id"],
        fact_type=FactType(row["fact_type"]),
        node_id=row["node_id"],
        target_node_id=row["target_node_id"],
        subject=row["subject"],
        attributes=json.loads(row["attributes_json"]),
        source=FactSource.MANUAL,
        observed_at=_from_iso(row["observed_at"]),
        fresh=status == FactStatus.ACTIVE,
        status=status,
        rationale=row["rationale"],
        is_simulation=bool(row["is_simulation"]),
        scenario_name=row["scenario_name"],
        author=row["author"],
        expires_at=_from_iso(row["expires_at"]) if row["expires_at"] else None,
        supersedes_fact_id=row["supersedes_fact_id"],
        revoked_at=_from_iso(row["revoked_at"]) if row["revoked_at"] else None,
        revoked_by=row["revoked_by"],
        revoke_reason=row["revoke_reason"],
        conflict_with_fact_id=None,
    )


def _operations_checked(ops_json: str | None) -> bool:
    """False for the instant snapshot of a round: it is published before services are checked."""
    return (
        ops_json is not None and OperationStatus.NOT_RUN not in _parse_ops_json(ops_json).values()
    )


def _row_to_operations_record(row: sqlite3.Row) -> OperationsRecord:
    return OperationsRecord(
        snapshot_id=row["id"],
        completed_at=_from_iso(row["completed_at"]),
        statuses=_parse_ops_json(row["ops_json"]),
        facts_fingerprint=row["facts_fingerprint"],
    )


def _row_to_report_head(row: sqlite3.Row) -> AgentReportHead:
    return AgentReportHead(
        id=int(row["id"]),
        node_id=row["node_id"],
        reported_at=_from_iso(row["reported_at"]),
        received_at=_from_iso(row["received_at"]),
        mgmt_isolation_ok=bool(row["mgmt_isolation_ok"]),
    )


class Database:
    """Thread-safe single-writer SQLite persistence layer for snapshots, facts, and rounds."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        migrations_path: str | Path = DEFAULT_MIGRATIONS_PATH,
        reports_keep_per_node: int = DEFAULT_REPORTS_KEEP_PER_NODE,
    ) -> None:
        self.reports_keep_per_node = max(2, reports_keep_per_node)
        self.db_path = Path(db_path)
        self.migrations_path = Path(migrations_path)
        self._lock = threading.RLock()
        self._active_conn: sqlite3.Connection | None = None
        self._tx_depth = 0

        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a connection configured with WAL, foreign keys, and busy_timeout."""
        with self._lock:
            if self._active_conn is not None:
                yield self._active_conn
                return
            conn = self._open_connection()
            try:
                yield conn
            finally:
                conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Short atomic IMMEDIATE transaction guarded by an in-process RLock."""
        with self._lock:
            is_outermost = self._tx_depth == 0
            if is_outermost:
                conn = self._open_connection()
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                except Exception:
                    conn.close()
                    raise
                self._active_conn = conn
            else:
                assert self._active_conn is not None
                conn = self._active_conn

            self._tx_depth += 1
            try:
                yield conn
            except Exception:
                self._tx_depth -= 1
                if is_outermost:
                    try:
                        conn.execute("ROLLBACK;")
                    finally:
                        self._active_conn = None
                        conn.close()
                raise
            else:
                self._tx_depth -= 1
                if is_outermost:
                    try:
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
                    finally:
                        self._active_conn = None
                        conn.close()

    def init_schema(self) -> None:
        """Apply SQL migrations idempotently and record applied versions in schema_migrations."""
        sql_text = self.migrations_path.read_text(encoding="utf-8")
        migrations = _parse_migrations(sql_text)

        with self._lock:
            conn = self._open_connection()
            try:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS schema_migrations ("
                    "version INTEGER PRIMARY KEY, "
                    "applied_at TEXT NOT NULL)"
                )
                applied = {
                    int(row["version"])
                    for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
                }
                for version, sql_block in migrations:
                    if version in applied:
                        continue
                    now_iso = _to_iso(utc_now())
                    script = (
                        "BEGIN IMMEDIATE;\n"
                        f"{sql_block}\n"
                        "INSERT INTO schema_migrations (version, applied_at) "
                        f"VALUES ({version}, '{now_iso}');\n"
                        "COMMIT;\n"
                    )
                    conn.executescript(script)
            finally:
                conn.close()

    def get_applied_migrations(self) -> list[int]:
        """Return sorted list of applied migration versions."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version ASC"
            ).fetchall()
            return [int(row["version"]) for row in rows]

    def _bump_manual_facts_version(self, conn: sqlite3.Connection) -> int:
        conn.execute(
            "INSERT OR IGNORE INTO manual_facts_meta (key, int_value) VALUES (?, 0)",
            (_MANUAL_FACTS_VERSION_KEY,),
        )
        row = conn.execute(
            "UPDATE manual_facts_meta SET int_value = int_value + 1 "
            "WHERE key = ? RETURNING int_value",
            (_MANUAL_FACTS_VERSION_KEY,),
        ).fetchone()
        assert row is not None
        return int(row["int_value"])

    # ------------------------------------------------------------------
    # Operator actions
    # ------------------------------------------------------------------

    def save_action_payload(self, action_id: str, created_at: datetime, payload_json: str) -> None:
        """Insert or replace one operator action."""
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO lab_actions (id, created_at, payload_json) VALUES (?, ?, ?) "
                "ON CONFLICT (id) DO UPDATE SET payload_json = excluded.payload_json",
                (action_id, _to_iso(created_at), payload_json),
            )

    def save_decoys(self, payload_json: str) -> None:
        """Store the state of the decoy watch."""
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO decoys (id, payload_json) VALUES (1, ?) "
                "ON CONFLICT (id) DO UPDATE SET payload_json = excluded.payload_json",
                (payload_json,),
            )

    def load_decoys(self) -> str | None:
        """Return the stored state of the decoy watch, if any."""
        with self.connect() as conn:
            row = conn.execute("SELECT payload_json FROM decoys WHERE id = 1").fetchone()
        return str(row["payload_json"]) if row else None

    def list_action_payloads(self) -> list[str]:
        """Return stored operator actions, oldest first."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM lab_actions ORDER BY created_at ASC, rowid ASC"
            ).fetchall()
        return [str(row["payload_json"]) for row in rows]

    # ------------------------------------------------------------------
    # Agent reports
    # ------------------------------------------------------------------

    def save_agent_report(
        self,
        report: AgentNodeReport,
        *,
        received_at: datetime | None = None,
    ) -> StoredAgentReport:
        """Persist a validated, anonymized node agent push report."""
        ts_received = received_at or utc_now()
        payload_json = report.model_dump_json()

        with self.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO agent_reports (
                    node_id, agent_id, reported_at, received_at, mgmt_isolation_ok, payload_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    report.node_id,
                    report.agent_id,
                    _to_iso(report.reported_at),
                    _to_iso(ts_received),
                    int(report.mgmt_isolation_ok),
                    payload_json,
                ),
            )
            row_id = int(cursor.lastrowid or 0)
            self._prune_agent_reports(conn, report.node_id)

        return StoredAgentReport(
            id=row_id,
            node_id=report.node_id,
            agent_id=report.agent_id,
            reported_at=_ensure_utc(report.reported_at),
            received_at=_ensure_utc(ts_received),
            mgmt_isolation_ok=report.mgmt_isolation_ok,
            report=report,
        )

    def _prune_agent_reports(self, conn: sqlite3.Connection, node_id: str) -> None:
        """Keep only the newest reports of a node; snapshots hold their own copy of the facts."""
        conn.execute(
            """
            DELETE FROM agent_reports
            WHERE node_id = :node AND id NOT IN (
                SELECT id FROM agent_reports WHERE node_id = :node
                ORDER BY received_at DESC, id DESC LIMIT :keep
            )
            """,
            {"node": node_id, "keep": self.reports_keep_per_node},
        )

    def get_latest_report_heads(self) -> dict[str, AgentReportHead]:
        """Return latest report metadata per node without reading payloads."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, node_id, reported_at, received_at, mgmt_isolation_ok FROM (
                    SELECT id, node_id, reported_at, received_at, mgmt_isolation_ok,
                        ROW_NUMBER() OVER (
                            PARTITION BY node_id ORDER BY received_at DESC, id DESC
                        ) AS rn
                    FROM agent_reports
                )
                WHERE rn = 1
                """
            ).fetchall()
        return {row["node_id"]: _row_to_report_head(row) for row in rows}

    def list_report_heads_since(self, since: datetime) -> list[AgentReportHead]:
        """Return metadata of reports received strictly after `since`, oldest first."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, node_id, reported_at, received_at, mgmt_isolation_ok
                FROM agent_reports WHERE received_at > ? ORDER BY received_at ASC, id ASC
                """,
                (_to_iso(since),),
            ).fetchall()
        return [_row_to_report_head(row) for row in rows]

    def get_latest_agent_reports(self) -> dict[str, StoredAgentReport]:
        """Return the latest report per node_id ordered by received_at DESC, id DESC."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    id, node_id, agent_id, reported_at, received_at,
                    mgmt_isolation_ok, payload_json
                FROM (
                    SELECT
                        id, node_id, agent_id, reported_at, received_at,
                        mgmt_isolation_ok, payload_json,
                        ROW_NUMBER() OVER (
                            PARTITION BY node_id
                            ORDER BY received_at DESC, id DESC
                        ) AS rn
                    FROM agent_reports
                )
                WHERE rn = 1
                ORDER BY node_id ASC
                """
            ).fetchall()

        result: dict[str, StoredAgentReport] = {}
        for row in rows:
            parsed = AgentNodeReport.model_validate_json(row["payload_json"])
            result[row["node_id"]] = StoredAgentReport(
                id=int(row["id"]),
                node_id=row["node_id"],
                agent_id=row["agent_id"],
                reported_at=_from_iso(row["reported_at"]),
                received_at=_from_iso(row["received_at"]),
                mgmt_isolation_ok=bool(row["mgmt_isolation_ok"]),
                report=parsed,
            )
        return result

    # ------------------------------------------------------------------
    # Manual facts & monotonic version counter
    # ------------------------------------------------------------------

    def get_manual_facts_version(self) -> int:
        """Read current monotonic manual_facts_version."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT int_value FROM manual_facts_meta WHERE key = ?",
                (_MANUAL_FACTS_VERSION_KEY,),
            ).fetchone()
            return int(row["int_value"]) if row is not None else 0

    def insert_manual_fact(self, fact: Fact) -> Fact:
        """Insert a new manual fact and atomically increment manual_facts_version."""
        if fact.source != FactSource.MANUAL:
            raise ValueError("Only manual facts can be stored in manual_facts")
        if not fact.author or not fact.author.strip():
            raise ValueError("Manual fact requires a non-empty author")

        validate_no_secret_keys_or_values(fact.subject, field_path="subject")
        validate_no_secret_keys_or_values(fact.rationale, field_path="rationale")
        validate_no_secret_keys_or_values(fact.attributes, field_path="attributes")
        if fact.revoke_reason is not None:
            validate_no_secret_keys_or_values(fact.revoke_reason, field_path="revoke_reason")

        attributes_json = json.dumps(fact.attributes, ensure_ascii=False)

        with self.transaction() as conn:
            new_version = self._bump_manual_facts_version(conn)
            try:
                conn.execute(
                    """
                    INSERT INTO manual_facts (
                        id, version, fact_type, node_id, target_node_id, subject, rationale,
                        author, is_simulation, scenario_name, status, observed_at, expires_at,
                        supersedes_fact_id, revoked_at, revoked_by, revoke_reason, attributes_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fact.id,
                        new_version,
                        fact.fact_type.value,
                        fact.node_id,
                        fact.target_node_id,
                        fact.subject,
                        fact.rationale,
                        fact.author,
                        int(fact.is_simulation),
                        fact.scenario_name,
                        fact.status.value,
                        _to_iso(fact.observed_at),
                        _to_iso(fact.expires_at) if fact.expires_at else None,
                        fact.supersedes_fact_id,
                        _to_iso(fact.revoked_at) if fact.revoked_at else None,
                        fact.revoked_by,
                        fact.revoke_reason,
                        attributes_json,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ImmutableRecordError(f"Manual fact '{fact.id}' already exists") from exc

        return fact.model_copy(update={"fresh": fact.status == FactStatus.ACTIVE})

    def get_manual_fact(self, fact_id: str) -> Fact | None:
        """Fetch a manual fact by ID."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM manual_facts WHERE id = ?",
                (fact_id,),
            ).fetchone()
            return _row_to_manual_fact(row) if row is not None else None

    def list_manual_facts(
        self,
        *,
        node_id: str | None = None,
        status: FactStatus | None = None,
        include_inactive: bool = True,
    ) -> list[Fact]:
        """List manual facts with optional node_id and status filtering."""
        clauses: list[str] = []
        params: list[object] = []

        if node_id is not None:
            clauses.append("node_id = ?")
            params.append(node_id)

        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        elif not include_inactive:
            clauses.append("status = ?")
            params.append(FactStatus.ACTIVE.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM manual_facts {where_sql} ORDER BY version ASC, id ASC"

        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [_row_to_manual_fact(row) for row in rows]

    def update_manual_fact_status(
        self,
        fact_id: str,
        status: FactStatus,
        *,
        revoked_at: datetime | None = None,
        revoked_by: str | None = None,
        revoke_reason: str | None = None,
    ) -> Fact:
        """Update status of a manual fact (e.g. revoked/expired/superseded) and bump version."""
        if revoke_reason is not None:
            validate_no_secret_keys_or_values(revoke_reason, field_path="revoke_reason")

        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM manual_facts WHERE id = ?",
                (fact_id,),
            ).fetchone()
            if existing is None:
                raise RecordNotFoundError(f"Manual fact '{fact_id}' not found")

            new_version = self._bump_manual_facts_version(conn)
            next_revoked_at = (
                _to_iso(revoked_at) if revoked_at is not None else existing["revoked_at"]
            )
            next_revoked_by = revoked_by if revoked_by is not None else existing["revoked_by"]
            next_revoke_reason = (
                revoke_reason if revoke_reason is not None else existing["revoke_reason"]
            )

            conn.execute(
                """
                UPDATE manual_facts
                SET status = ?, version = ?, revoked_at = ?, revoked_by = ?, revoke_reason = ?
                WHERE id = ?
                """,
                (
                    status.value,
                    new_version,
                    next_revoked_at,
                    next_revoked_by,
                    next_revoke_reason,
                    fact_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM manual_facts WHERE id = ?",
                (fact_id,),
            ).fetchone()
            assert updated is not None
            return _row_to_manual_fact(updated)

    # ------------------------------------------------------------------
    # Immutable snapshots
    # ------------------------------------------------------------------

    def save_snapshot(
        self, snapshot: Snapshot, *, facts_fingerprint: str | None = None
    ) -> Snapshot:
        """Persist an immutable snapshot. Fails if snapshot.id already exists."""
        validate_no_secret_keys_or_values(snapshot.model_dump(mode="json"), field_path="snapshot")
        payload_json = snapshot.model_dump_json()

        with self.transaction() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO snapshots (
                        id, started_at, completed_at, goal_id, completeness,
                        expected_nodes_count, observed_nodes_count,
                        manual_facts_version, payload_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        snapshot.id,
                        _to_iso(snapshot.started_at),
                        _to_iso(snapshot.completed_at),
                        snapshot.goal_id,
                        snapshot.completeness.value,
                        snapshot.expected_nodes_count,
                        snapshot.observed_nodes_count,
                        snapshot.manual_facts_version,
                        payload_json,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ImmutableRecordError(
                    f"Snapshot '{snapshot.id}' already exists and cannot be overwritten"
                ) from exc
            conn.execute(
                """
                INSERT INTO snapshot_index (
                    snapshot_id, mode, target_node, inventory_version, mgmt_isolation_ok,
                    facts_count, facts_fingerprint
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.id,
                    snapshot.mode.value,
                    snapshot.target_node,
                    snapshot.inventory_version,
                    int(snapshot.mgmt_isolation_ok),
                    len(snapshot.facts),
                    facts_fingerprint,
                ),
            )
        return snapshot

    def save_snapshot_with_report(
        self, snapshot: Snapshot, report: Report, *, facts_fingerprint: str | None = None
    ) -> None:
        """Publish a snapshot and its report atomically: readers never see one without the other."""
        with self.transaction():
            self.save_snapshot(snapshot, facts_fingerprint=facts_fingerprint)
            self.save_report(report)

    def list_snapshot_items(
        self, *, goal_id: str | None = None, limit: int = 50, offset: int = 0
    ) -> list[SnapshotListItem]:
        """List snapshot metadata newest first without reading snapshot payloads."""
        where_sql = "WHERE s.goal_id = ?" if goal_id is not None else ""
        params: list[object] = [goal_id] if goal_id is not None else []
        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT s.id, s.started_at, s.completed_at, s.goal_id, s.completeness,
                    s.observed_nodes_count, s.expected_nodes_count, s.manual_facts_version,
                    i.mode, i.target_node, i.mgmt_isolation_ok, i.facts_count,
                    i.found_confirmed_count, i.ops_json
                FROM snapshots AS s JOIN snapshot_index AS i ON i.snapshot_id = s.id
                {where_sql}
                ORDER BY s.completed_at DESC, s.rowid DESC LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [
            SnapshotListItem(
                id=row["id"],
                started_at=_from_iso(row["started_at"]),
                completed_at=_from_iso(row["completed_at"]),
                mode=row["mode"],
                goal_id=row["goal_id"],
                target_node=row["target_node"],
                completeness=SnapshotCompleteness(row["completeness"]),
                observed_nodes_count=row["observed_nodes_count"],
                expected_nodes_count=row["expected_nodes_count"],
                mgmt_isolation_ok=bool(row["mgmt_isolation_ok"]),
                manual_facts_version=row["manual_facts_version"],
                facts_count=row["facts_count"],
                found_confirmed_count=row["found_confirmed_count"],
                operations_checked=_operations_checked(row["ops_json"]),
            )
            for row in rows
        ]

    def get_latest_snapshot_id(
        self, *, goal_id: str | None = None, trustworthy_only: bool = False
    ) -> str | None:
        """ID of the newest snapshot; `trustworthy_only` = complete and mgmt-isolated."""
        clauses: list[str] = []
        params: list[object] = []
        if goal_id is not None:
            clauses.append("s.goal_id = ?")
            params.append(goal_id)
        if trustworthy_only:
            clauses.append("s.completeness = ? AND i.mgmt_isolation_ok = 1")
            params.append(SnapshotCompleteness.COMPLETE.value)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as conn:
            row = conn.execute(
                f"""
                SELECT s.id FROM snapshots AS s
                JOIN snapshot_index AS i ON i.snapshot_id = s.id
                {where_sql} ORDER BY s.completed_at DESC, s.rowid DESC LIMIT 1
                """,
                params,
            ).fetchone()
        return str(row["id"]) if row is not None else None

    def get_operations_record(self, snapshot_id: str) -> OperationsRecord | None:
        """Operation statuses stored with a report, or None when there is no report."""
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT s.id, s.completed_at, i.ops_json, i.facts_fingerprint
                FROM snapshots AS s JOIN snapshot_index AS i ON i.snapshot_id = s.id
                WHERE s.id = ? AND i.ops_json IS NOT NULL
                """,
                (snapshot_id,),
            ).fetchone()
        return _row_to_operations_record(row) if row is not None else None

    def find_operations_before_fix(self, *, inventory_version: str) -> OperationsRecord | None:
        """Newest complete snapshot that still had confirmed paths and really ran operations."""
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT s.id, s.completed_at, i.ops_json, i.facts_fingerprint
                FROM snapshots AS s JOIN snapshot_index AS i ON i.snapshot_id = s.id
                WHERE s.completeness = ? AND i.mgmt_isolation_ok = 1
                    AND i.inventory_version = ? AND i.found_confirmed_count > 0
                    AND i.ops_json IS NOT NULL
                ORDER BY s.completed_at DESC, s.rowid DESC LIMIT 20
                """,
                (SnapshotCompleteness.COMPLETE.value, inventory_version),
            ).fetchall()
        for row in rows:
            record = _row_to_operations_record(row)
            if record.statuses and OperationStatus.NOT_RUN not in record.statuses.values():
                return record
        return None

    def get_snapshot(self, snapshot_id: str) -> Snapshot | None:
        """Fetch an immutable snapshot by ID."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM snapshots WHERE id = ?",
                (snapshot_id,),
            ).fetchone()
            return Snapshot.model_validate_json(row["payload_json"]) if row is not None else None

    def list_snapshots(
        self,
        *,
        goal_id: str | None = None,
        completeness: SnapshotCompleteness | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Snapshot]:
        """List snapshots newest first."""
        clauses: list[str] = []
        params: list[object] = []

        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)
        if completeness is not None:
            clauses.append("completeness = ?")
            params.append(completeness.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        query = (
            f"SELECT payload_json FROM snapshots {where_sql} "
            "ORDER BY completed_at DESC, rowid DESC LIMIT ? OFFSET ?"
        )

        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [Snapshot.model_validate_json(row["payload_json"]) for row in rows]

    def get_latest_snapshot(self, *, goal_id: str | None = None) -> Snapshot | None:
        """Return the most recently completed snapshot (optionally filtered by goal_id)."""
        items = self.list_snapshots(goal_id=goal_id, limit=1, offset=0)
        return items[0] if items else None

    def get_latest_complete_snapshot(self, *, goal_id: str | None = None) -> Snapshot | None:
        """Return the most recent snapshot with completeness='complete'."""
        items = self.list_snapshots(
            goal_id=goal_id,
            completeness=SnapshotCompleteness.COMPLETE,
            limit=1,
            offset=0,
        )
        return items[0] if items else None

    # ------------------------------------------------------------------
    # Immutable reports
    # ------------------------------------------------------------------

    def save_report(self, report: Report, *, created_at: datetime | None = None) -> Report:
        """Persist an immutable report linked to an existing snapshot."""
        validate_no_secret_keys_or_values(report.model_dump(mode="json"), field_path="report")
        ts_created = created_at or utc_now()
        payload_json = report.model_dump_json()

        with self.transaction() as conn:
            snap_exists = conn.execute(
                "SELECT 1 FROM snapshots WHERE id = ?",
                (report.snapshot_id,),
            ).fetchone()
            if snap_exists is None:
                raise RecordNotFoundError(
                    f"Cannot save report: snapshot '{report.snapshot_id}' does not exist"
                )
            try:
                conn.execute(
                    """
                    INSERT INTO reports (snapshot_id, created_at, payload_json)
                    VALUES (?, ?, ?)
                    """,
                    (report.snapshot_id, _to_iso(ts_created), payload_json),
                )
            except sqlite3.IntegrityError as exc:
                raise ImmutableRecordError(
                    f"Report for snapshot '{report.snapshot_id}' already exists"
                ) from exc
            ops = [
                {"operation_id": op.operation_id, "status": op.status.value}
                for op in report.working_operations
            ]
            conn.execute(
                """
                UPDATE snapshot_index SET found_confirmed_count = ?, ops_json = ?
                WHERE snapshot_id = ?
                """,
                (report.summary.found_confirmed_count, json.dumps(ops), report.snapshot_id),
            )
        return report

    def get_report(self, snapshot_id: str) -> Report | None:
        """Fetch an immutable report by snapshot_id."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM reports WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
            return Report.model_validate_json(row["payload_json"]) if row is not None else None

    # ------------------------------------------------------------------
    # Asynchronous checks with idempotency
    # ------------------------------------------------------------------

    def create_or_get_check_by_idempotency_key(self, check: CheckRun) -> tuple[CheckRun, bool]:
        """Atomically return existing CheckRun for idempotency_key or insert a new one.

        Returns (check_run, created) where created is True when inserted, False when deduplicated.
        """
        payload_json = check.model_dump_json()

        with self.transaction() as conn:
            if check.idempotency_key is not None:
                existing = conn.execute(
                    "SELECT payload_json FROM checks WHERE idempotency_key = ?",
                    (check.idempotency_key,),
                ).fetchone()
                if existing is not None:
                    return CheckRun.model_validate_json(existing["payload_json"]), False

            try:
                conn.execute(
                    """
                    INSERT INTO checks (
                        id, idempotency_key, goal_id, status, started_at, completed_at,
                        duration_ms, snapshot_id, outcome, superseded_by_check_id, payload_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        check.id,
                        check.idempotency_key,
                        check.goal_id,
                        check.status.value,
                        _to_iso(check.started_at),
                        _to_iso(check.completed_at) if check.completed_at else None,
                        check.duration_ms,
                        check.snapshot_id,
                        check.outcome.value if check.outcome else None,
                        check.superseded_by_check_id,
                        payload_json,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ImmutableRecordError(f"Check '{check.id}' already exists") from exc

        return check, True

    def update_check(self, check: CheckRun) -> CheckRun:
        """Update mutable status/result fields of an existing check run."""
        payload_json = check.model_dump_json()

        with self.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE checks
                SET status = ?, completed_at = ?, duration_ms = ?, snapshot_id = ?,
                    outcome = ?, superseded_by_check_id = ?, payload_json = ?
                WHERE id = ?
                """,
                (
                    check.status.value,
                    _to_iso(check.completed_at) if check.completed_at else None,
                    check.duration_ms,
                    check.snapshot_id,
                    check.outcome.value if check.outcome else None,
                    check.superseded_by_check_id,
                    payload_json,
                    check.id,
                ),
            )
            if cursor.rowcount == 0:
                raise RecordNotFoundError(f"Check '{check.id}' not found")
        return check

    def get_check(self, check_id: str) -> CheckRun | None:
        """Fetch a check run by ID."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM checks WHERE id = ?",
                (check_id,),
            ).fetchone()
            return CheckRun.model_validate_json(row["payload_json"]) if row is not None else None

    def list_checks(
        self,
        *,
        status: CheckStatus | None = None,
        goal_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CheckRun]:
        """List check runs newest first."""
        clauses: list[str] = []
        params: list[object] = []

        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        query = (
            f"SELECT payload_json FROM checks {where_sql} "
            "ORDER BY started_at DESC, rowid DESC LIMIT ? OFFSET ?"
        )

        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [CheckRun.model_validate_json(row["payload_json"]) for row in rows]

    def fail_unfinished_checks(self, reason: str, *, now: datetime | None = None) -> list[str]:
        """Mark checks left pending/running by a previous process as failed with a reason."""
        ts_now = _ensure_utc(now) if now is not None else utc_now()
        failed: list[str] = []
        with self.transaction():
            for status in (CheckStatus.PENDING, CheckStatus.RUNNING):
                while batch := self.list_checks(status=status, limit=100):
                    for check in batch:
                        elapsed = (ts_now - check.started_at).total_seconds()
                        self.update_check(
                            check.model_copy(
                                update={
                                    "status": CheckStatus.FAILED,
                                    "completed_at": ts_now,
                                    "duration_ms": max(0, int(elapsed * 1000)),
                                    "waiting_for_nodes": [],
                                    "errors": [*check.errors, reason],
                                }
                            )
                        )
                        failed.append(check.id)
        return failed

    # ------------------------------------------------------------------
    # Jury live rounds with server monotonic clock persistence
    # ------------------------------------------------------------------

    def save_round(
        self,
        jury_round: JuryRound,
        *,
        started_monotonic_ns: int | None = None,
        clock_id: str | None = None,
    ) -> JuryRound:
        """Persist a new jury round with its monotonic start and the ID of that clock."""
        monotonic_ns = (
            started_monotonic_ns if started_monotonic_ns is not None else time.monotonic_ns()
        )
        within_limit_int = (
            int(jury_round.within_limit) if jury_round.within_limit is not None else None
        )
        payload_json = jury_round.model_dump_json()

        with self.transaction() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO rounds (
                        id, baseline_snapshot_id, goal_id, status, started_at,
                        started_monotonic_ns, detected_snapshot_id, shown_at,
                        duration_ms, within_limit, payload_json, clock_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        jury_round.id,
                        jury_round.baseline_snapshot_id,
                        jury_round.goal_id,
                        jury_round.status.value,
                        _to_iso(jury_round.started_at),
                        monotonic_ns,
                        jury_round.detected_snapshot_id,
                        _to_iso(jury_round.shown_at) if jury_round.shown_at else None,
                        jury_round.duration_ms,
                        within_limit_int,
                        payload_json,
                        clock_id,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ImmutableRecordError(f"Round '{jury_round.id}' already exists") from exc

        return jury_round

    def update_round(self, jury_round: JuryRound) -> JuryRound:
        """Update jury round progression without altering started_monotonic_ns."""
        within_limit_int = (
            int(jury_round.within_limit) if jury_round.within_limit is not None else None
        )
        payload_json = jury_round.model_dump_json()

        with self.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE rounds
                SET status = ?, detected_snapshot_id = ?, shown_at = ?,
                    duration_ms = ?, within_limit = ?, payload_json = ?
                WHERE id = ?
                """,
                (
                    jury_round.status.value,
                    jury_round.detected_snapshot_id,
                    _to_iso(jury_round.shown_at) if jury_round.shown_at else None,
                    jury_round.duration_ms,
                    within_limit_int,
                    payload_json,
                    jury_round.id,
                ),
            )
            if cursor.rowcount == 0:
                raise RecordNotFoundError(f"Round '{jury_round.id}' not found")
        return jury_round

    def get_round(self, round_id: str) -> JuryRound | None:
        """Restore full JuryRound state from SQLite by ID."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM rounds WHERE id = ?",
                (round_id,),
            ).fetchone()
            return JuryRound.model_validate_json(row["payload_json"]) if row is not None else None

    def get_round_monotonic_ns(self, round_id: str) -> int | None:
        """Return server-recorded started_monotonic_ns for a round."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT started_monotonic_ns FROM rounds WHERE id = ?",
                (round_id,),
            ).fetchone()
            return int(row["started_monotonic_ns"]) if row is not None else None

    def get_round_clock_id(self, round_id: str) -> str | None:
        """Return the identity of the monotonic clock the round was started on."""
        with self.connect() as conn:
            row = conn.execute("SELECT clock_id FROM rounds WHERE id = ?", (round_id,)).fetchone()
            return row["clock_id"] if row is not None else None

    def get_active_round(self, *, goal_id: str | None = None) -> JuryRound | None:
        """Return the latest active round (running or awaiting_render) for F5 recovery."""
        clauses = ["status IN (?, ?)"]
        params: list[object] = [_ACTIVE_ROUND_STATUSES[0], _ACTIVE_ROUND_STATUSES[1]]
        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)

        query = (
            f"SELECT payload_json FROM rounds WHERE {' AND '.join(clauses)} "
            "ORDER BY started_at DESC, rowid DESC LIMIT 1"
        )
        with self.connect() as conn:
            row = conn.execute(query, params).fetchone()
            return JuryRound.model_validate_json(row["payload_json"]) if row is not None else None

    def list_rounds(
        self,
        *,
        status: RoundStatus | None = None,
        goal_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[JuryRound]:
        """List jury rounds newest first."""
        clauses: list[str] = []
        params: list[object] = []

        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if goal_id is not None:
            clauses.append("goal_id = ?")
            params.append(goal_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([limit, offset])
        query = (
            f"SELECT payload_json FROM rounds {where_sql} "
            "ORDER BY started_at DESC, rowid DESC LIMIT ? OFFSET ?"
        )

        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [JuryRound.model_validate_json(row["payload_json"]) for row in rows]
