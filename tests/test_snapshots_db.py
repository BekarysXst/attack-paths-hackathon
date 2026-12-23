"""Unit tests for SQLite snapshot storage, migrations, WAL, and invariants (Wave 1: E2-1)."""

from __future__ import annotations

import sqlite3
import threading
from datetime import timedelta
from pathlib import Path

import pytest

from backend.contracts import (
    AccessLevel,
    AgentNodeReport,
    CheckRun,
    CheckStatus,
    Fact,
    FactSource,
    FactStatus,
    FactType,
    JuryRound,
    ListeningServiceReport,
    NodeCoverage,
    NodeCoverageStatus,
    OperatingMode,
    OverallVerdict,
    Report,
    ReportGraph,
    ReportSummary,
    RoundEvent,
    RoundStatus,
    Snapshot,
    SnapshotCompleteness,
    utc_now,
)
from backend.snapshots import Database, ImmutableRecordError, RecordNotFoundError
from backend.snapshots.db import DEFAULT_MIGRATIONS_PATH


def _make_snapshot(
    snapshot_id: str,
    *,
    completeness: SnapshotCompleteness = SnapshotCompleteness.COMPLETE,
    goal_id: str = "db_any",
    observed_nodes_count: int = 6,
    manual_facts_version: int = 0,
    offset_seconds: int = 0,
) -> Snapshot:
    base_time = utc_now() + timedelta(seconds=offset_seconds)
    return Snapshot(
        id=snapshot_id,
        started_at=base_time,
        completed_at=base_time + timedelta(seconds=1),
        mode=OperatingMode.LAB,
        inventory_version="1.0.0",
        rules_version="1.0.0",
        weights_version="1.0.0",
        manual_facts_version=manual_facts_version,
        start_node="ws",
        start_privilege="user",
        goal_id=goal_id,
        target_node="db",
        access_level=AccessLevel.ANY if goal_id == "db_any" else AccessLevel.ADMIN,
        expected_nodes_count=6,
        observed_nodes_count=observed_nodes_count,
        completeness=completeness,
        missing_reasons=(
            [] if completeness == SnapshotCompleteness.COMPLETE else ["узел db недоступен"]
        ),
        mgmt_isolation_ok=True,
        node_coverage=[
            NodeCoverage(
                node_id="ws",
                status=NodeCoverageStatus.FRESH,
                last_report_at=base_time,
                age_seconds=1.0,
                mgmt_isolation_ok=True,
            )
        ],
        facts=[],
        fact_conflicts=[],
    )


def _make_report(snapshot: Snapshot) -> Report:
    return Report(
        snapshot_id=snapshot.id,
        snapshot=snapshot,
        summary=ReportSummary(
            found_confirmed_count=0,
            shown_confirmed_count=0,
            found_conditional_count=0,
            shown_conditional_count=0,
            headline="Путей до базы не найдено",
            subheadline="Проверено 6/6 узлов",
            verdict=OverallVerdict.NO_PATHS_VERIFIED,
            verdict_text="В пределах проверенной модели путей до базы не найдено.",
            green_allowed=True,
        ),
        confirmed_paths=[],
        conditional_paths=[],
        recommended_plan=None,
        catalog_measures=[],
        working_operations=[],
        graph=ReportGraph(nodes=[], edges=[]),
    )


def _make_manual_fact(
    fact_id: str,
    *,
    node_id: str = "app",
    status: FactStatus = FactStatus.ACTIVE,
    supersedes_fact_id: str | None = None,
) -> Fact:
    return Fact(
        id=fact_id,
        fact_type=FactType.PASSWORD_REUSE,
        node_id=node_id,
        target_node_id="db",
        subject="Совпадение пароля учётной записи svc-app",
        attributes={"reuse_group": "grp-alpha"},
        source=FactSource.MANUAL,
        observed_at=utc_now(),
        fresh=status == FactStatus.ACTIVE,
        status=status,
        rationale="Подтверждено владельцем стенда для сценария",
        is_simulation=False,
        author="operator",
        supersedes_fact_id=supersedes_fact_id,
    )


def test_init_schema_idempotent_and_enables_wal_pragmas(tmp_path: Path) -> None:
    db_file = tmp_path / "nested" / "attack_paths.db"
    db = Database(db_file)
    db.init_schema()
    # Second call must be idempotent
    db.init_schema()

    assert db.get_applied_migrations() == [1, 2]

    with db.connect() as conn:
        journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        synchronous = conn.execute("PRAGMA synchronous;").fetchone()[0]
        foreign_keys = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        busy_timeout = conn.execute("PRAGMA busy_timeout;").fetchone()[0]

        assert str(journal_mode).lower() == "wal"
        assert int(synchronous) == 1  # NORMAL
        assert int(foreign_keys) == 1
        assert int(busy_timeout) == 5000

        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {
            "schema_migrations",
            "agent_reports",
            "manual_facts_meta",
            "manual_facts",
            "snapshots",
            "reports",
            "checks",
            "rounds",
        }.issubset(tables)


def test_transaction_rolls_back_on_error_and_supports_nested_rlock(tmp_path: Path) -> None:
    db = Database(tmp_path / "tx.db")
    db.init_schema()

    fact1 = _make_manual_fact("fact-1")
    with pytest.raises(RuntimeError, match="boom"), db.transaction():
        db.insert_manual_fact(fact1)
        raise RuntimeError("boom")

    assert db.get_manual_fact("fact-1") is None
    assert db.get_manual_facts_version() == 0

    # Nested transactions via RLock commit cleanly together
    with db.transaction():
        db.insert_manual_fact(fact1)
        assert db.get_manual_fact("fact-1") is not None

    assert db.get_manual_fact("fact-1") is not None
    assert db.get_manual_facts_version() == 1


def test_agent_reports_save_and_get_latest_per_node(tmp_path: Path) -> None:
    db = Database(tmp_path / "agents.db")
    db.init_schema()

    t0 = utc_now()
    r1 = AgentNodeReport(
        node_id="app",
        agent_id="agent-app",
        reported_at=t0,
        listening_services=[
            ListeningServiceReport(
                port=8080, service="http", bind_address="0.0.0.0", zones=["user"]
            )
        ],
        mgmt_isolation_ok=True,
    )
    r2 = AgentNodeReport(
        node_id="app",
        agent_id="agent-app",
        reported_at=t0 + timedelta(seconds=10),
        listening_services=[
            ListeningServiceReport(
                port=8443, service="https", bind_address="0.0.0.0", zones=["core"]
            )
        ],
        mgmt_isolation_ok=False,
        mgmt_isolation_notes="unexpected listener on mgmt",
    )
    r_db = AgentNodeReport(
        node_id="db",
        agent_id="agent-db",
        reported_at=t0 + timedelta(seconds=5),
        mgmt_isolation_ok=True,
    )

    saved1 = db.save_agent_report(r1, received_at=t0)
    saved2 = db.save_agent_report(r2, received_at=t0 + timedelta(seconds=10))
    saved_db = db.save_agent_report(r_db, received_at=t0 + timedelta(seconds=5))

    latest = db.get_latest_agent_reports()
    assert set(latest.keys()) == {"app", "db"}
    assert latest["app"].id == saved2.id
    assert latest["app"].id != saved1.id
    assert latest["app"].mgmt_isolation_ok is False
    assert latest["app"].report.listening_services[0].port == 8443
    assert latest["db"].id == saved_db.id


def test_manual_facts_monotonic_version_and_lifecycle(tmp_path: Path) -> None:
    db = Database(tmp_path / "facts.db")
    db.init_schema()

    assert db.get_manual_facts_version() == 0

    f1 = _make_manual_fact("mf-1", node_id="app")
    db.insert_manual_fact(f1)
    assert db.get_manual_facts_version() == 1

    f2 = _make_manual_fact("mf-2", node_id="dev")
    db.insert_manual_fact(f2)
    assert db.get_manual_facts_version() == 2

    revoked_at = utc_now()
    updated = db.update_manual_fact_status(
        "mf-1",
        FactStatus.REVOKED,
        revoked_at=revoked_at,
        revoked_by="operator",
        revoke_reason="Пароли разделены",
    )
    assert updated.status == FactStatus.REVOKED
    assert updated.fresh is False
    assert updated.revoked_by == "operator"
    assert db.get_manual_facts_version() == 3

    f3 = _make_manual_fact("mf-3", node_id="app", supersedes_fact_id="mf-1")
    db.insert_manual_fact(f3)
    assert db.get_manual_facts_version() == 4

    active_only = db.list_manual_facts(include_inactive=False)
    assert [f.id for f in active_only] == ["mf-2", "mf-3"]

    app_facts = db.list_manual_facts(node_id="app")
    assert [f.id for f in app_facts] == ["mf-1", "mf-3"]

    revoked_only = db.list_manual_facts(status=FactStatus.REVOKED)
    assert [f.id for f in revoked_only] == ["mf-1"]

    with pytest.raises(RecordNotFoundError):
        db.update_manual_fact_status("missing-fact", FactStatus.EXPIRED)

    # Defense-in-depth: secret keys rejected before DB insert
    bad_fact = Fact(
        id="mf-bad",
        fact_type=FactType.STORED_CREDENTIAL,
        node_id="app",
        subject="Секрет",
        attributes={"password": "CANARY-LEAK-TEST"},
        source=FactSource.MANUAL,
        observed_at=utc_now(),
        rationale="Не должен попасть в БД",
        author="operator",
    )
    with pytest.raises(ValueError):
        db.insert_manual_fact(bad_fact)


def test_snapshots_and_reports_are_immutable_and_queryable(tmp_path: Path) -> None:
    db = Database(tmp_path / "snapshots.db")
    db.init_schema()

    s1 = _make_snapshot("snap-1", completeness=SnapshotCompleteness.COMPLETE, offset_seconds=1)
    s2 = _make_snapshot(
        "snap-2",
        completeness=SnapshotCompleteness.INCOMPLETE,
        observed_nodes_count=5,
        offset_seconds=2,
    )
    s3 = _make_snapshot(
        "snap-3",
        completeness=SnapshotCompleteness.COMPLETE,
        goal_id="db_admin",
        offset_seconds=3,
    )

    db.save_snapshot(s1)
    db.save_snapshot(s2)
    db.save_snapshot(s3)

    # Cannot overwrite an existing snapshot
    with pytest.raises(ImmutableRecordError):
        db.save_snapshot(s1)

    # SQLite trigger also blocks raw UPDATE on snapshots
    with db.connect() as conn, pytest.raises(sqlite3.DatabaseError, match="immutable"):
        conn.execute("UPDATE snapshots SET completeness = 'aborted' WHERE id = 'snap-1'")

    assert db.get_snapshot("snap-2") == s2
    assert db.get_latest_snapshot() == s3
    assert db.get_latest_snapshot(goal_id="db_any") == s2
    assert db.get_latest_complete_snapshot() == s3
    assert db.get_latest_complete_snapshot(goal_id="db_any") == s1
    assert [s.id for s in db.list_snapshots()] == ["snap-3", "snap-2", "snap-1"]

    # Reports: foreign key + immutability
    orphan_report = _make_report(_make_snapshot("snap-missing"))
    with pytest.raises(RecordNotFoundError):
        db.save_report(orphan_report)

    r1 = _make_report(s1)
    db.save_report(r1)
    assert db.get_report("snap-1") == r1

    with pytest.raises(ImmutableRecordError):
        db.save_report(r1)


def test_checks_idempotency_key_and_updates(tmp_path: Path) -> None:
    db = Database(tmp_path / "checks.db")
    db.init_schema()

    t0 = utc_now()
    c1 = CheckRun(
        id="chk-1",
        idempotency_key="idem-abc",
        goal_id="db_any",
        status=CheckStatus.PENDING,
        started_at=t0,
    )
    saved, created = db.create_or_get_check_by_idempotency_key(c1)
    assert created is True
    assert saved.id == "chk-1"

    # Duplicate request with same idempotency_key returns existing CheckRun
    c1_dup = CheckRun(
        id="chk-2",
        idempotency_key="idem-abc",
        goal_id="db_any",
        status=CheckStatus.PENDING,
        started_at=t0 + timedelta(seconds=1),
    )
    deduped, created_dup = db.create_or_get_check_by_idempotency_key(c1_dup)
    assert created_dup is False
    assert deduped.id == "chk-1"

    # Multiple checks without idempotency_key are allowed
    c_no_key = CheckRun(
        id="chk-3",
        idempotency_key=None,
        goal_id="db_any",
        status=CheckStatus.RUNNING,
        started_at=t0 + timedelta(seconds=2),
    )
    saved_no_key, created_no_key = db.create_or_get_check_by_idempotency_key(c_no_key)
    assert created_no_key is True
    assert saved_no_key.id == "chk-3"

    # Update check
    completed = saved.model_copy(
        update={
            "status": CheckStatus.COMPLETED,
            "completed_at": t0 + timedelta(seconds=3),
            "duration_ms": 3000,
            "outcome": OverallVerdict.PATHS_FOUND,
        }
    )
    db.update_check(completed)
    loaded = db.get_check("chk-1")
    assert loaded is not None
    assert loaded.status == CheckStatus.COMPLETED
    assert loaded.outcome == OverallVerdict.PATHS_FOUND

    assert [c.id for c in db.list_checks()] == ["chk-3", "chk-1"]
    assert [c.id for c in db.list_checks(status=CheckStatus.RUNNING)] == ["chk-3"]


def test_rounds_monotonic_clock_and_full_f5_recovery(tmp_path: Path) -> None:
    db_path = tmp_path / "rounds.db"
    db = Database(db_path)
    db.init_schema()

    t0 = utc_now()
    mono_start = 1_000_000_000_000
    r1 = JuryRound(
        id="rnd-1",
        baseline_snapshot_id="snap-0",
        goal_id="db_any",
        status=RoundStatus.RUNNING,
        started_at=t0,
        events=[RoundEvent(timestamp=t0, kind="started", message="Раунд запущен")],
    )
    db.save_round(r1, started_monotonic_ns=mono_start)

    # Progress round to awaiting_render -> completed
    r1_detected = r1.model_copy(
        update={
            "status": RoundStatus.AWAITING_RENDER,
            "detected_snapshot_id": "snap-1",
            "detected_at": t0 + timedelta(seconds=12),
            "new_path_ids": ["path-1"],
            "data_sources": [FactSource.AUTO],
        }
    )
    db.update_round(r1_detected)

    # Simulate page reload (F5) with a brand new Database instance reading the same SQLite file
    db_after_reload = Database(db_path)
    active = db_after_reload.get_active_round()
    assert active is not None
    assert active.id == "rnd-1"
    assert active.status == RoundStatus.AWAITING_RENDER
    assert active.detected_snapshot_id == "snap-1"
    assert db_after_reload.get_round_monotonic_ns("rnd-1") == mono_start

    # Complete the round and confirm active round clears while history stays intact
    r1_done = r1_detected.model_copy(
        update={
            "status": RoundStatus.COMPLETED_WITHIN_LIMIT,
            "shown_at": t0 + timedelta(seconds=13),
            "duration_ms": 13000,
            "within_limit": True,
            "verdict_text": "Успешно в пределах 120 000 мс",
        }
    )
    db_after_reload.update_round(r1_done)

    assert db_after_reload.get_active_round() is None
    restored = db_after_reload.get_round("rnd-1")
    assert restored == r1_done
    assert db_after_reload.get_round_monotonic_ns("rnd-1") == mono_start
    assert [r.id for r in db_after_reload.list_rounds()] == ["rnd-1"]


def test_concurrent_manual_fact_inserts_preserve_monotonic_versions(tmp_path: Path) -> None:
    db = Database(tmp_path / "concurrent.db")
    db.init_schema()

    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            for j in range(5):
                db.insert_manual_fact(_make_manual_fact(f"mf-{idx}-{j}"))
        except Exception as exc:  # pragma: no cover - failure collector
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert db.get_manual_facts_version() == 20
    assert len(db.list_manual_facts()) == 20


def test_agent_reports_retention_keeps_newest_per_node(tmp_path: Path) -> None:
    db = Database(tmp_path / "retention.db", reports_keep_per_node=3)
    db.init_schema()
    t0 = utc_now()
    for i in range(10):
        for node in ("app", "db"):
            db.save_agent_report(
                AgentNodeReport(node_id=node, agent_id=f"agent-{node}", reported_at=t0),
                received_at=t0 + timedelta(seconds=i),
            )
    with db.connect() as conn:
        rows = conn.execute("SELECT node_id, COUNT(*) FROM agent_reports GROUP BY node_id")
        assert {row[0]: row[1] for row in rows} == {"app": 3, "db": 3}
    assert db.get_latest_report_heads()["app"].received_at == t0 + timedelta(seconds=9)
    assert db.get_latest_agent_reports()["db"].received_at == t0 + timedelta(seconds=9)


def test_database_of_the_first_release_is_upgraded_with_its_data(tmp_path: Path) -> None:
    """The stand keeps its volume between versions: old snapshots must appear in the light list."""
    text = DEFAULT_MIGRATIONS_PATH.read_text(encoding="utf-8")
    old_migrations = tmp_path / "v1.sql"
    old_migrations.write_text(text.split("-- @version: 2")[0], encoding="utf-8")
    old = Database(tmp_path / "old.db", migrations_path=old_migrations)
    old.init_schema()
    snapshot = _make_snapshot("snap-old")
    report = _make_report(snapshot)
    with old.transaction() as conn:
        conn.execute(
            "INSERT INTO snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                snapshot.id,
                snapshot.started_at.isoformat(),
                snapshot.completed_at.isoformat(),
                snapshot.goal_id,
                snapshot.completeness.value,
                6,
                6,
                0,
                snapshot.model_dump_json(),
            ),
        )
        conn.execute(
            "INSERT INTO reports VALUES (?, ?, ?)",
            (snapshot.id, snapshot.completed_at.isoformat(), report.model_dump_json()),
        )

    db = Database(tmp_path / "old.db")
    db.init_schema()
    assert db.get_applied_migrations() == [1, 2]
    (item,) = db.list_snapshot_items()
    assert (item.id, item.found_confirmed_count, item.mgmt_isolation_ok) == ("snap-old", 0, True)
    assert db.get_snapshot("snap-old") == snapshot
    assert db.get_latest_snapshot_id(trustworthy_only=True) == "snap-old"
