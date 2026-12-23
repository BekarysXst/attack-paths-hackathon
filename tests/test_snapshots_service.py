"""Unit and acceptance tests for ManualFactsService and SnapshotService (T08, T09, T19)."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from backend.contracts import (
    AgentNodeReport,
    AuthorizedKeyReport,
    Fact,
    FactSource,
    FactStatus,
    FactType,
    InventoryConfig,
    ListeningServiceReport,
    LocalAccountReport,
    ManualFactCreateRequest,
    ManualFactRevokeRequest,
    NodeCoverageStatus,
    PeerReachabilityReport,
    PublicKeyIdentityReport,
    SnapshotCompleteness,
    SshdEffectiveConfigReport,
    WeightsConfig,
    load_inventory_config,
    load_weights_config,
    utc_now,
)
from backend.model.engine import evaluate_model
from backend.snapshots import (
    Database,
    ManualFactsService,
    RecordNotFoundError,
    SnapshotService,
    diff_facts,
    facts_fingerprint,
    nodes_with_fresh_reports,
)
from backend.snapshots.db import AgentReportHead

ROOT_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture()
def inventory() -> InventoryConfig:
    return load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")


@pytest.fixture()
def weights() -> WeightsConfig:
    return load_weights_config(ROOT_DIR / "config" / "weights.yaml")


@pytest.fixture()
def db(tmp_path: Path) -> Database:
    database = Database(tmp_path / "snapshots_service.db")
    database.init_schema()
    return database


def _make_report(
    node_id: str,
    agent_id: str,
    reported_at: datetime,
    *,
    listening_services: list[ListeningServiceReport] | None = None,
    sshd_config: SshdEffectiveConfigReport | None = None,
    authorized_keys: list[AuthorizedKeyReport] | None = None,
    public_key_identities: list[PublicKeyIdentityReport] | None = None,
    peer_reachability: list[PeerReachabilityReport] | None = None,
    mgmt_isolation_ok: bool = True,
    mgmt_isolation_notes: str | None = None,
) -> AgentNodeReport:
    return AgentNodeReport(
        node_id=node_id,
        agent_id=agent_id,
        reported_at=reported_at,
        listening_services=listening_services or [],
        sshd_config=sshd_config,
        authorized_keys=authorized_keys or [],
        public_key_identities=public_key_identities or [],
        peer_reachability=peer_reachability or [],
        mgmt_isolation_ok=mgmt_isolation_ok,
        mgmt_isolation_notes=mgmt_isolation_notes,
    )


def _ingest_minimal_all_nodes(
    db: Database,
    inventory: InventoryConfig,
    ts: datetime,
    *,
    exclude: set[str] | None = None,
    overrides: dict[str, AgentNodeReport] | None = None,
) -> None:
    excluded = exclude or set()
    override_map = overrides or {}
    for node in inventory.nodes:
        if node.id in excluded:
            continue
        report = override_map.get(
            node.id,
            _make_report(
                node.id,
                node.agent_id,
                ts,
                listening_services=[
                    ListeningServiceReport(
                        port=22,
                        service="ssh",
                        bind_address=node.addresses[node.app_networks[0]],
                        zones=[node.app_networks[0]],
                    )
                ],
                sshd_config=SshdEffectiveConfigReport(
                    running=True,
                    ports=[22],
                    password_authentication=(node.id == "bak"),
                    permit_root_login="prohibit-password" if node.id == "db" else "no",
                    pubkey_authentication=True,
                ),
            ),
        )
        SnapshotService.ingest_agent_report(db, inventory, report, now=ts)


def test_seed_baseline_facts_is_idempotent(
    db: Database,
    inventory: InventoryConfig,
) -> None:
    t0 = utc_now()
    seeded = ManualFactsService.seed_baseline_facts(db, inventory, now=t0)
    assert len(seeded) == len(inventory.baseline_declarative_facts) == 4
    v1 = db.get_manual_facts_version()
    assert v1 == 4

    # Calling again must not duplicate or bump version
    second = ManualFactsService.seed_baseline_facts(db, inventory, now=t0 + timedelta(seconds=5))
    assert second == []
    assert db.get_manual_facts_version() == v1
    assert len(db.list_manual_facts()) == 4


def test_seed_baseline_facts_skips_when_manual_facts_already_exist(
    db: Database,
    inventory: InventoryConfig,
) -> None:
    t0 = utc_now()
    req = ManualFactCreateRequest(
        fact_type=FactType.STORED_CREDENTIAL,
        node_id="ws",
        target_node_id="dev",
        subject="Условные учётные данные ws -> dev",
        rationale="Тестовая запись до сидирования",
        author="operator",
        attributes={"cred_id": "cred-pre", "target_service": "ssh", "target_port": 22},
    )
    created = ManualFactsService.create_manual_fact(db, inventory, req, now=t0)
    assert created.status == FactStatus.ACTIVE
    assert db.get_manual_facts_version() == 1

    seeded = ManualFactsService.seed_baseline_facts(db, inventory, now=t0)
    assert seeded == []
    assert db.get_manual_facts_version() == 1
    assert [f.id for f in db.list_manual_facts()] == [created.id]


def test_manual_fact_create_supersede_revoke_and_snapshot_immutability_t08(
    db: Database,
    inventory: InventoryConfig,
    weights: WeightsConfig,
) -> None:
    t0 = utc_now()
    _ingest_minimal_all_nodes(db, inventory, t0)

    # Reject unknown node_id or target_node_id
    with pytest.raises(ValueError, match="отсутствует в инвентаре"):
        ManualFactsService.create_manual_fact(
            db,
            inventory,
            ManualFactCreateRequest(
                fact_type=FactType.PASSWORD_REUSE,
                node_id="ghost-node",
                subject="Неизвестный узел",
                rationale="Должно быть отклонено",
                author="operator",
            ),
            now=t0,
        )
    with pytest.raises(ValueError, match="Целевой узел"):
        ManualFactsService.create_manual_fact(
            db,
            inventory,
            ManualFactCreateRequest(
                fact_type=FactType.STORED_CREDENTIAL,
                node_id="ws",
                target_node_id="ghost-target",
                subject="Неизвестная цель",
                rationale="Должно быть отклонено",
                author="operator",
            ),
            now=t0,
        )

    # Create manual fact v1
    f1 = ManualFactsService.create_manual_fact(
        db,
        inventory,
        ManualFactCreateRequest(
            fact_type=FactType.STORED_CREDENTIAL,
            node_id="app",
            target_node_id="db",
            subject="Условные учётные данные app -> db:5432",
            rationale="Подтверждено владельцем стенда",
            author="operator-1",
            attributes={
                "cred_id": "cred-app-db-v1",
                "target_service": "db",
                "target_port": 5432,
                "target_access_level": "any",
            },
        ),
        now=t0,
    )
    assert f1.status == FactStatus.ACTIVE
    assert f1.fresh is True
    assert db.get_manual_facts_version() == 1

    snap1 = SnapshotService.build_and_save_snapshot(db, inventory, weights, now=t0)
    assert snap1.manual_facts_version == 1
    assert any(f.id == f1.id and f.status == FactStatus.ACTIVE for f in snap1.facts)

    # Supersede (amend) fact -> old becomes SUPERSEDED (preserved in history), new ACTIVE
    with pytest.raises(RecordNotFoundError):
        ManualFactsService.create_manual_fact(
            db,
            inventory,
            ManualFactCreateRequest(
                fact_type=FactType.STORED_CREDENTIAL,
                node_id="app",
                target_node_id="db",
                subject="Попытка исправить несуществующий факт",
                rationale="Проверка ошибки",
                author="operator-1",
                supersedes_fact_id="non-existent-id",
            ),
            now=t0 + timedelta(seconds=2),
        )

    f2 = ManualFactsService.create_manual_fact(
        db,
        inventory,
        ManualFactCreateRequest(
            fact_type=FactType.STORED_CREDENTIAL,
            node_id="app",
            target_node_id="db",
            subject="Уточнённые учётные данные app -> db:5432 (admin)",
            rationale="Уточнение области действия",
            author="operator-2",
            supersedes_fact_id=f1.id,
            attributes={
                "cred_id": "cred-app-db-v2",
                "target_service": "db",
                "target_port": 5432,
                "target_access_level": "admin",
            },
        ),
        now=t0 + timedelta(seconds=5),
    )
    assert f2.status == FactStatus.ACTIVE
    assert f2.supersedes_fact_id == f1.id
    assert db.get_manual_facts_version() == 3  # +1 supersede old, +1 insert new

    old_f1 = db.get_manual_fact(f1.id)
    assert old_f1 is not None
    assert old_f1.status == FactStatus.SUPERSEDED
    assert old_f1.fresh is False

    snap2 = SnapshotService.build_and_save_snapshot(
        db, inventory, weights, now=t0 + timedelta(seconds=6)
    )
    assert snap2.manual_facts_version == 3
    snap2_manual_ids = {f.id for f in snap2.facts if f.source == FactSource.MANUAL}
    assert snap2_manual_ids == {f2.id}

    # Revoke f2 -> status REVOKED, history stays visible in list_facts
    revoked = ManualFactsService.revoke_manual_fact(
        db,
        f2.id,
        ManualFactRevokeRequest(reason="Учётные данные удалены со стенда", author="operator-2"),
        now=t0 + timedelta(seconds=10),
    )
    assert revoked.status == FactStatus.REVOKED
    assert revoked.fresh is False
    assert revoked.revoked_by == "operator-2"
    assert revoked.revoke_reason == "Учётные данные удалены со стенда"
    assert db.get_manual_facts_version() == 4

    with pytest.raises(RecordNotFoundError):
        ManualFactsService.revoke_manual_fact(
            db,
            "missing-id",
            ManualFactRevokeRequest(reason="Не существует", author="operator"),
            now=t0 + timedelta(seconds=10),
        )

    listed_all = ManualFactsService.list_facts(
        db, inventory, source=FactSource.MANUAL, now=t0 + timedelta(seconds=10)
    )
    assert listed_all.manual_facts_version == 4
    assert {f.id: f.status for f in listed_all.items} == {
        f1.id: FactStatus.SUPERSEDED,
        f2.id: FactStatus.REVOKED,
    }

    snap3 = SnapshotService.build_and_save_snapshot(
        db, inventory, weights, now=t0 + timedelta(seconds=11)
    )
    assert [f for f in snap3.facts if f.source == FactSource.MANUAL] == []

    # Old snapshots remain strictly immutable in DB
    reloaded_snap1 = db.get_snapshot(snap1.id)
    assert reloaded_snap1 == snap1
    assert any(f.id == f1.id and f.status == FactStatus.ACTIVE for f in reloaded_snap1.facts)


def test_manual_fact_expiration_lifecycle_t08(
    db: Database,
    inventory: InventoryConfig,
    weights: WeightsConfig,
) -> None:
    t0 = utc_now()
    _ingest_minimal_all_nodes(db, inventory, t0)

    expiring = ManualFactsService.create_manual_fact(
        db,
        inventory,
        ManualFactCreateRequest(
            fact_type=FactType.SIMULATED_VULN,
            node_id="web",
            target_node_id="web",
            subject="Имитация: временный сценарий SIM-TMP-01",
            rationale="Срок действия ограничен 15 секундами",
            author="operator",
            is_simulation=True,
            scenario_name="SIM-TMP-01",
            expires_at=t0 + timedelta(seconds=15),
            attributes={"target_service": "http", "target_port": 8080},
        ),
        now=t0,
    )

    # Before expiration: active & fresh
    before = ManualFactsService.list_facts(
        db,
        inventory,
        source=FactSource.MANUAL,
        status=FactStatus.ACTIVE,
        now=t0 + timedelta(seconds=10),
    )
    assert [f.id for f in before.items] == [expiring.id]
    assert before.items[0].fresh is True

    snap_before = SnapshotService.build_and_save_snapshot(
        db, inventory, weights, now=t0 + timedelta(seconds=10)
    )
    snap_before_manual = [f for f in snap_before.facts if f.id == expiring.id]
    assert len(snap_before_manual) == 1
    assert snap_before_manual[0].status == FactStatus.ACTIVE
    assert snap_before_manual[0].fresh is True

    # At exact expiration boundary (expires_at <= now): EXPIRED & fresh=False
    _ingest_minimal_all_nodes(db, inventory, t0 + timedelta(seconds=15))
    at_exp = ManualFactsService.list_facts(
        db,
        inventory,
        source=FactSource.MANUAL,
        status=FactStatus.EXPIRED,
        now=t0 + timedelta(seconds=15),
    )
    assert [f.id for f in at_exp.items] == [expiring.id]
    assert at_exp.items[0].status == FactStatus.EXPIRED
    assert at_exp.items[0].fresh is False

    active_after = ManualFactsService.list_facts(
        db,
        inventory,
        source=FactSource.MANUAL,
        status=FactStatus.ACTIVE,
        now=t0 + timedelta(seconds=15),
    )
    assert active_after.items == []

    snap_after = SnapshotService.build_and_save_snapshot(
        db, inventory, weights, now=t0 + timedelta(seconds=15)
    )
    snap_after_manual = [f for f in snap_after.facts if f.id == expiring.id]
    assert len(snap_after_manual) == 1
    assert snap_after_manual[0].status == FactStatus.EXPIRED
    assert snap_after_manual[0].fresh is False

    # Earlier snapshot stayed immutable with ACTIVE status
    assert db.get_snapshot(snap_before.id) == snap_before


def test_source_conflicts_surface_without_overwriting_auto_facts_t08(
    db: Database,
    inventory: InventoryConfig,
    weights: WeightsConfig,
) -> None:
    t0 = utc_now()

    # Baseline reports: bak allows password auth, app is reachable from web:22 -> zero conflicts
    baseline_overrides = {
        "bak": _make_report(
            "bak",
            "agent-bak",
            t0,
            listening_services=[
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.29.0.15", zones=["user"]
                )
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True,
                ports=[22],
                password_authentication=True,
                permit_root_login="no",
                pubkey_authentication=True,
            ),
        ),
        "app": _make_report(
            "app",
            "agent-app",
            t0,
            listening_services=[
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.29.0.14", zones=["user"]
                )
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True,
                ports=[22],
                password_authentication=False,
                permit_root_login="no",
                pubkey_authentication=True,
            ),
        ),
        "web": _make_report(
            "web",
            "agent-web",
            t0,
            listening_services=[
                ListeningServiceReport(
                    port=8080, service="http", bind_address="172.29.0.12", zones=["user"]
                )
            ],
            peer_reachability=[
                PeerReachabilityReport(
                    network="user", target_node="app", port=22, service="ssh", reachable=True
                )
            ],
        ),
    }
    _ingest_minimal_all_nodes(db, inventory, t0, overrides=baseline_overrides)
    ManualFactsService.seed_baseline_facts(db, inventory, now=t0)

    clean_snap = SnapshotService.build_and_save_snapshot(db, inventory, weights, now=t0)
    assert clean_snap.fact_conflicts == []

    # Now bak disables password_authentication=False AND web reports app:22 reachable=False
    t1 = t0 + timedelta(seconds=10)
    conflict_overrides = {
        "bak": _make_report(
            "bak",
            "agent-bak",
            t1,
            listening_services=[
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.29.0.15", zones=["user"]
                )
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True,
                ports=[22],
                password_authentication=False,
                permit_root_login="no",
                pubkey_authentication=True,
            ),
        ),
        "web": _make_report(
            "web",
            "agent-web",
            t1,
            listening_services=[
                ListeningServiceReport(
                    port=8080, service="http", bind_address="172.29.0.12", zones=["user"]
                )
            ],
            peer_reachability=[
                PeerReachabilityReport(
                    network="user", target_node="app", port=22, service="ssh", reachable=False
                )
            ],
        ),
    }
    _ingest_minimal_all_nodes(db, inventory, t1, overrides=conflict_overrides)

    listed = ManualFactsService.list_facts(db, inventory, now=t1)
    by_id = {f.id: f for f in listed.items}
    assert by_id["seed-pwd-dev-bak"].conflict_with_fact_id is not None
    assert by_id["seed-cred-web-app"].conflict_with_fact_id is not None

    snap_conflict = SnapshotService.build_and_save_snapshot(db, inventory, weights, now=t1)
    assert len(snap_conflict.fact_conflicts) == 2
    conflict_manual_ids = {c.manual_fact_id for c in snap_conflict.fact_conflicts}
    assert conflict_manual_ids == {"seed-pwd-dev-bak", "seed-cred-web-app"}

    # Auto facts are NEVER overwritten or suppressed by manual facts
    snap_by_id = {f.id: f for f in snap_conflict.facts}
    bak_auto_id = snap_by_id["seed-pwd-dev-bak"].conflict_with_fact_id
    assert bak_auto_id is not None
    bak_auto = snap_by_id[bak_auto_id]
    assert bak_auto.source == FactSource.AUTO
    assert bak_auto.attributes["password_authentication"] is False
    assert bak_auto.conflict_with_fact_id == "seed-pwd-dev-bak"

    web_auto_id = snap_by_id["seed-cred-web-app"].conflict_with_fact_id
    assert web_auto_id is not None
    web_auto = snap_by_id[web_auto_id]
    assert web_auto.source == FactSource.AUTO
    assert web_auto.attributes["reachable"] is False


def test_missing_node_produces_5_of_6_incomplete_snapshot_t09(
    db: Database,
    inventory: InventoryConfig,
    weights: WeightsConfig,
) -> None:
    t0 = utc_now()
    _ingest_minimal_all_nodes(db, inventory, t0, exclude={"db"})

    snap = SnapshotService.build_and_save_snapshot(db, inventory, weights, now=t0)
    assert snap.expected_nodes_count == 6
    assert snap.observed_nodes_count == 5
    assert snap.completeness == SnapshotCompleteness.INCOMPLETE
    assert any("db" in reason for reason in snap.missing_reasons)

    cov = {nc.node_id: nc for nc in snap.node_coverage}
    assert cov["db"].status == NodeCoverageStatus.MISSING
    assert cov["db"].last_report_at is None
    assert cov["db"].age_seconds is None
    for nid in ("ws", "web", "dev", "app", "bak"):
        assert cov[nid].status == NodeCoverageStatus.FRESH

    # Model evaluation must block complete_search when snapshot is incomplete
    eval_res = evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=snap.facts,
        goal_id="db_any",
        completeness=snap.completeness,
        mgmt_isolation_ok=snap.mgmt_isolation_ok,
    )
    assert eval_res.complete_search is False
    assert any("Снимок неполный" in note for note in eval_res.evaluation_notes)


def test_stale_report_over_30s_and_mgmt_isolation_flag_t09(
    db: Database,
    inventory: InventoryConfig,
    weights: WeightsConfig,
) -> None:
    t0 = utc_now()
    _ingest_minimal_all_nodes(db, inventory, t0)

    # Exactly 30s is still within stale_after_sec=30 -> COMPLETE
    snap_boundary = SnapshotService.build_and_save_snapshot(
        db, inventory, weights, now=t0 + timedelta(seconds=30)
    )
    assert snap_boundary.expected_nodes_count == 6
    assert snap_boundary.observed_nodes_count == 6
    assert snap_boundary.completeness == SnapshotCompleteness.COMPLETE

    # At t0 + 31s, refresh 5 nodes but leave `bak` stale (31s > 30s), and mark `app` mgmt violated
    t1 = t0 + timedelta(seconds=31)
    _ingest_minimal_all_nodes(
        db,
        inventory,
        t1,
        exclude={"bak"},
        overrides={
            "app": _make_report(
                "app",
                "agent-app",
                t1,
                mgmt_isolation_ok=False,
                mgmt_isolation_notes="ip_forward=1 между mgmt и user",
            )
        },
    )

    snap_stale = SnapshotService.build_and_save_snapshot(db, inventory, weights, now=t1)
    assert snap_stale.expected_nodes_count == 6
    assert snap_stale.observed_nodes_count == 5
    assert snap_stale.completeness == SnapshotCompleteness.STALE
    assert snap_stale.mgmt_isolation_ok is False
    assert any("bak" in reason for reason in snap_stale.missing_reasons)

    cov = {nc.node_id: nc for nc in snap_stale.node_coverage}
    assert cov["bak"].status == NodeCoverageStatus.STALE
    assert cov["bak"].age_seconds == pytest.approx(31.0)

    bak_facts = [f for f in snap_stale.facts if f.source == FactSource.AUTO and f.node_id == "bak"]
    assert bak_facts
    assert all(f.fresh is False and f.status == FactStatus.STALE for f in bak_facts)


def test_rejects_unknown_node_and_mismatched_agent_id_t19(
    db: Database,
    inventory: InventoryConfig,
) -> None:
    t0 = utc_now()

    unknown_report = _make_report("node-99", "agent-99", t0)
    with pytest.raises(ValueError, match="Неизвестный узел"):
        SnapshotService.ingest_agent_report(db, inventory, unknown_report, now=t0)

    spoofed_agent = _make_report("ws", "wrong-agent-id", t0)
    with pytest.raises(ValueError, match="agent_id"):
        SnapshotService.ingest_agent_report(db, inventory, spoofed_agent, now=t0)

    valid_ws = _make_report("ws", "agent-ws", t0)
    with pytest.raises(ValueError, match="Заголовок"):
        SnapshotService.ingest_agent_report(
            db, inventory, valid_ws, agent_id_header="wrong-header", now=t0
        )

    assert db.get_latest_agent_reports() == {}

    ack = SnapshotService.ingest_agent_report(
        db, inventory, valid_ws, agent_id_header="agent-ws", now=t0
    )
    assert ack.accepted is True
    assert ack.node_id == "ws"
    assert ack.facts_recorded == 1  # MGMT_ISOLATION


def test_agent_report_to_facts_deterministic_and_model_compatible(
    db: Database,
    inventory: InventoryConfig,
    weights: WeightsConfig,
) -> None:
    t0 = utc_now()
    r_a = _make_report(
        "app",
        "agent-app",
        t0,
        listening_services=[
            ListeningServiceReport(
                port=8000, service="app", bind_address="172.29.0.14", zones=["user"]
            ),
            ListeningServiceReport(
                port=22, service="ssh", bind_address="172.29.0.14", zones=["user"]
            ),
        ],
        sshd_config=SshdEffectiveConfigReport(
            running=True,
            ports=[22],
            password_authentication=False,
            permit_root_login="no",
            pubkey_authentication=True,
        ),
        authorized_keys=[
            AuthorizedKeyReport(target_user="ops", key_id="SHA256:ws-key", from_restrictions=[]),
        ],
        public_key_identities=[
            PublicKeyIdentityReport(user="ops", key_id="SHA256:app-key"),
        ],
        peer_reachability=[
            PeerReachabilityReport(
                network="core", target_node="db", port=5432, service="db", reachable=True
            ),
            PeerReachabilityReport(
                network="core", target_node="db", port=22, service="ssh", reachable=True
            ),
        ],
    )
    # Reversed ordering of all nested lists must produce identical facts
    r_b = _make_report(
        "app",
        "agent-app",
        t0,
        listening_services=list(reversed(r_a.listening_services)),
        sshd_config=r_a.sshd_config,
        authorized_keys=list(reversed(r_a.authorized_keys)),
        public_key_identities=list(reversed(r_a.public_key_identities)),
        peer_reachability=list(reversed(r_a.peer_reachability)),
    )
    assert SnapshotService.agent_report_to_facts(
        r_a, fresh=True
    ) == SnapshotService.agent_report_to_facts(r_b, fresh=True)

    # Full 6-node realistic scenario feeds cleanly into evaluate_model
    ManualFactsService.seed_baseline_facts(db, inventory, now=t0)
    full_reports = {
        "ws": _make_report(
            "ws",
            "agent-ws",
            t0,
            public_key_identities=[PublicKeyIdentityReport(user="ops", key_id="SHA256:ws-key")],
            peer_reachability=[
                PeerReachabilityReport(
                    network="user", target_node="app", port=22, service="ssh", reachable=True
                ),
                PeerReachabilityReport(
                    network="user", target_node="web", port=8080, service="http", reachable=True
                ),
            ],
        ),
        "web": _make_report(
            "web",
            "agent-web",
            t0,
            listening_services=[
                ListeningServiceReport(
                    port=8080, service="http", bind_address="172.29.0.12", zones=["user"]
                )
            ],
            peer_reachability=[
                PeerReachabilityReport(
                    network="user", target_node="app", port=22, service="ssh", reachable=True
                )
            ],
        ),
        "dev": _make_report(
            "dev",
            "agent-dev",
            t0,
            listening_services=[
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.29.0.13", zones=["user"]
                )
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True, ports=[22], password_authentication=False, pubkey_authentication=True
            ),
            peer_reachability=[
                PeerReachabilityReport(
                    network="user", target_node="bak", port=22, service="ssh", reachable=True
                )
            ],
        ),
        "app": r_a,
        "bak": _make_report(
            "bak",
            "agent-bak",
            t0,
            listening_services=[
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.29.0.15", zones=["user"]
                )
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True, ports=[22], password_authentication=True, pubkey_authentication=True
            ),
            public_key_identities=[PublicKeyIdentityReport(user="ops", key_id="SHA256:bak-key")],
            peer_reachability=[
                PeerReachabilityReport(
                    network="core", target_node="db", port=22, service="ssh", reachable=True
                )
            ],
        ),
        "db": _make_report(
            "db",
            "agent-db",
            t0,
            listening_services=[
                ListeningServiceReport(
                    port=5432, service="db", bind_address="172.30.0.16", zones=["core"]
                ),
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.30.0.16", zones=["core"]
                ),
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True,
                ports=[22],
                password_authentication=False,
                permit_root_login="prohibit-password",
                pubkey_authentication=True,
            ),
            authorized_keys=[
                AuthorizedKeyReport(
                    target_user="root", key_id="SHA256:bak-key", from_restrictions=[]
                )
            ],
        ),
    }
    _ingest_minimal_all_nodes(db, inventory, t0, overrides=full_reports)
    snap = SnapshotService.build_and_save_snapshot(db, inventory, weights, now=t0)
    assert snap.completeness == SnapshotCompleteness.COMPLETE
    assert snap.observed_nodes_count == 6
    assert snap.fact_conflicts == []

    eval_res = evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=snap.facts,
        goal_id="db_any",
        completeness=snap.completeness,
        mgmt_isolation_ok=snap.mgmt_isolation_ok,
    )
    assert eval_res.complete_search is True
    assert eval_res.found_confirmed_count >= 2
    assert any(p.nodes_involved == ["ws", "app", "db"] for p in eval_res.confirmed_paths)


def test_new_report_fields_become_facts_as_agreed(inventory: InventoryConfig) -> None:
    report = _make_report(
        "bak",
        "agent-bak",
        utc_now(),
        listening_services=[
            ListeningServiceReport(
                port=2222, service="tcp-2222", bind_address="172.29.0.15", zones=["user"]
            ),
            ListeningServiceReport(
                port=2222, service="ssh", bind_address="172.30.0.15", zones=["core"]
            ),
            ListeningServiceReport(
                port=8080, service="http", bind_address="172.29.0.15", zones=["user"]
            ),
        ],
        sshd_config=SshdEffectiveConfigReport(
            running=True, ports=[2222], password_authentication=True, permit_root_login="no"
        ),
        authorized_keys=[
            AuthorizedKeyReport(
                target_user="deploy",
                key_id="K1",
                from_restrictions=["!172.29.0.13", "172.29.0.0/24"],
                target_is_admin=True,
            ),
            AuthorizedKeyReport(target_user="ops", key_id="K1"),
            AuthorizedKeyReport(target_user="ops", key_id="K1"),
        ],
        public_key_identities=[
            PublicKeyIdentityReport(user="ops", key_id="K2", requires_admin=True),
            PublicKeyIdentityReport(user="ops", key_id="K2", origin="ssh_dir"),
        ],
    )
    report.local_accounts = [
        LocalAccountReport(user="ops", pwd_login="enabled"),
        LocalAccountReport(user="audit", is_admin=True, pwd_login="locked"),
    ]
    facts = SnapshotService.agent_report_to_facts(report, fresh=True)
    assert len({f.id for f in facts}) == len(facts)
    by_type: dict[FactType, list[dict[str, object]]] = {}
    for fact in facts:
        by_type.setdefault(fact.fact_type, []).append(fact.attributes)

    ssh = [a for a in by_type[FactType.OPEN_PORT] if a["port"] == 2222]
    assert [a["service"] for a in ssh] == ["ssh", "ssh"]
    assert all(a["password_authentication"] is True and a["sshd_running"] is True for a in ssh)
    web = next(a for a in by_type[FactType.OPEN_PORT] if a["port"] == 8080)
    assert "password_authentication" not in web

    trusts = {str(a["target_user"]): a for a in by_type[FactType.SSH_KEY_TRUST]}
    assert len(by_type[FactType.SSH_KEY_TRUST]) == 2
    assert trusts["deploy"]["from_restrictions"] == ["!172.29.0.13", "172.29.0.0/24"]
    assert trusts["deploy"]["target_is_admin"] is True
    assert by_type[FactType.SSH_KEY_IDENTITY] == [
        {"user": "ops", "key_id": "K2", "requires_admin": False, "origin": "ssh_dir"}
    ]
    assert by_type[FactType.LOCAL_ACCOUNT] == [
        {
            "user": "audit",
            "is_admin": True,
            "login_shell": True,
            "pwd_login": "locked",
            "expected": False,
        },
        {
            "user": "ops",
            "is_admin": False,
            "login_shell": True,
            "pwd_login": "enabled",
            "expected": True,
        },
    ]

    report.sshd_config = SshdEffectiveConfigReport(
        running=True, ports=[2222], config_known=False, password_authentication=True
    )
    unknown = [
        f.attributes
        for f in SnapshotService.agent_report_to_facts(report, fresh=True)
        if f.attributes.get("service") == "ssh"
    ]
    assert unknown and all(a["password_authentication"] is None for a in unknown)


def test_places_outside_inventory_are_ignored(db: Database, inventory: InventoryConfig) -> None:
    report = _make_report(
        "ws",
        "agent-ws",
        utc_now(),
        listening_services=[
            ListeningServiceReport(
                port=80, service="http", bind_address="0.0.0.0", zones=["user", "mgmt", "home"]
            )
        ],
        peer_reachability=[
            PeerReachabilityReport(
                network=net, target_node=node, port=22, service="ssh", reachable=True
            )
            for net, node in (("user", "dev"), ("user", "printer"), ("mgmt", "dev"))
        ],
    )
    SnapshotService.ingest_agent_report(db, inventory, report)
    stored = db.get_latest_agent_reports()["ws"].report
    assert stored.listening_services[0].zones == ["user"]
    assert [(p.network, p.target_node) for p in stored.peer_reachability] == [("user", "dev")]


def test_ssh_on_another_port_is_not_a_conflict(db: Database, inventory: InventoryConfig) -> None:
    """Port 22 is closed because sshd moved, so the password fact is still valid."""
    t0 = utc_now()
    bak = _make_report(
        "bak",
        "agent-bak",
        t0,
        listening_services=[
            ListeningServiceReport(
                port=2222, service="ssh", bind_address="172.29.0.15", zones=["user"]
            )
        ],
        sshd_config=SshdEffectiveConfigReport(
            running=True, ports=[2222], password_authentication=True
        ),
    )
    dev = _make_report(
        "dev",
        "agent-dev",
        t0,
        peer_reachability=[
            PeerReachabilityReport(
                network="user", target_node="bak", port=port, service="ssh", reachable=port == 2222
            )
            for port in (22, 2222)
        ],
    )
    _ingest_minimal_all_nodes(db, inventory, t0, overrides={"bak": bak, "dev": dev})
    ManualFactsService.seed_baseline_facts(db, inventory, now=t0)
    facts = {f.id: f for f in ManualFactsService.list_facts(db, inventory, now=t0).items}
    assert facts["seed-pwd-dev-bak"].conflict_with_fact_id is None


@pytest.mark.parametrize(
    ("reports", "expected"),
    [
        ([(1.0, 1.2)], True),  # collected and received after the start
        ([(-0.5, 0.5)], False),  # collected before the start
        ([(-3600.0, 1.0)], False),  # agent clock is behind: one early report proves nothing
        ([(-3600.0, 1.0), (-3599.0, 2.0)], True),  # the second one was collected after the first
        ([(-3590.0, 6.0)], True),  # arrived later than any collection may take
        ([(3600.0, 1.0)], False),  # agent clock is ahead: its time is not trusted either
        ([(-3.0, -1.0)], False),
    ],
)
def test_fresh_report_rule_survives_clock_skew(
    reports: list[tuple[float, float]], expected: bool
) -> None:
    start = utc_now()
    heads = [
        AgentReportHead(
            id=i,
            node_id="dev",
            reported_at=start + timedelta(seconds=collected),
            received_at=start + timedelta(seconds=received),
            mgmt_isolation_ok=True,
        )
        for i, (collected, received) in enumerate(reports)
    ]
    assert (nodes_with_fresh_reports(heads, since=start) == {"dev"}) is expected


def test_diff_ignores_time_and_pairs_versions_of_one_thing(inventory: InventoryConfig) -> None:
    def facts(zones: list[str], *, seconds: int, reachable: bool) -> list[Fact]:
        ts = utc_now() + timedelta(seconds=seconds)
        app = _make_report(
            "app",
            "agent-app",
            ts,
            listening_services=[
                ListeningServiceReport(port=22, service="ssh", bind_address="0.0.0.0", zones=zones)
            ],
        )
        result = SnapshotService.agent_report_to_facts(app, fresh=seconds == 0)
        for node in ("ws", "dev"):
            peer = _make_report(
                node,
                f"agent-{node}",
                ts,
                peer_reachability=[
                    PeerReachabilityReport(
                        network="user",
                        target_node="app",
                        port=22,
                        service="ssh",
                        reachable=reachable,
                    )
                ],
            )
            result += SnapshotService.agent_report_to_facts(peer, fresh=True)
        return result

    base = facts(["core"], seconds=0, reachable=False)
    later = facts(["core"], seconds=60, reachable=False)
    assert facts_fingerprint(base) == facts_fingerprint(later)
    assert diff_facts(base, later).changes == []

    opened = facts(["core", "user"], seconds=60, reachable=True)
    assert facts_fingerprint(base) != facts_fingerprint(opened)
    diff = diff_facts(base, opened)
    assert [(c.kind, c.fact_type) for c in diff.changes] == [
        ("changed", FactType.OPEN_PORT),
        ("changed", FactType.NETWORK_REACHABILITY),
    ]
    assert diff.changes[1].subject == "Порт app:22 в сети user теперь доступен с узлов: dev, ws"
    assert len(diff.fact_ids) == 4
