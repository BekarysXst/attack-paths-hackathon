"""Unit tests for the remediation plan solver and forecast simulator (E4-2: T10, T11, T12, T16)."""

from __future__ import annotations

from pathlib import Path

from backend.contracts import (
    AccessLevel,
    CatalogConfig,
    Fact,
    FactSource,
    FactType,
    MeasureEffectSpec,
    OperatingMode,
    PlanOptimalityStatus,
    RemediationMeasureSpec,
    Snapshot,
    SnapshotCompleteness,
    load_inventory_config,
    load_weights_config,
    utc_now,
)
from backend.plans import (
    check_plan_staleness,
    preview_remediation_plan,
    solve_remediation_plan,
)

ROOT = Path(__file__).resolve().parent.parent


def _f(
    fid: str,
    ftype: FactType,
    node_id: str,
    attrs: dict[str, object],
    *,
    target_node_id: str | None = None,
    source: FactSource = FactSource.AUTO,
    is_simulation: bool = False,
    scenario_name: str | None = None,
) -> Fact:
    return Fact(
        id=fid,
        fact_type=ftype,
        node_id=node_id,
        target_node_id=target_node_id,
        subject=f"Fact {fid}",
        attributes=attrs,
        source=source,
        observed_at=utc_now(),
        rationale="test",
        is_simulation=is_simulation,
        scenario_name=scenario_name,
        author="tester" if source == FactSource.MANUAL else None,
    )


def _three_path_snapshot() -> Snapshot:
    """Synthetic 3-path snapshot matching the SPEC 6 acceptance example (A, B, C, D)."""
    inv = load_inventory_config(ROOT / "config" / "inventory.yaml")
    weights = load_weights_config(ROOT / "config" / "weights.yaml")
    now = utc_now()
    facts = [
        # Path 01: ws -> app (SSH key) -> db:5432 (stored cred)
        _f(
            "p-app-22", FactType.OPEN_PORT, "app", {"port": 22, "service": "ssh", "zones": ["user"]}
        ),
        _f(
            "r-ws-app-22",
            FactType.NETWORK_REACHABILITY,
            "ws",
            {"network": "user", "port": 22, "service": "ssh", "reachable": True},
            target_node_id="app",
        ),
        _f("id-ws", FactType.SSH_KEY_IDENTITY, "ws", {"user": "ops", "key_id": "KEY-WS"}),
        _f("tr-app-ws", FactType.SSH_KEY_TRUST, "app", {"target_user": "ops", "key_id": "KEY-WS"}),
        # Path 02: ws -> web (sim vuln) -> app:22 (stored cred) -> db:5432
        _f(
            "p-web-8080",
            FactType.OPEN_PORT,
            "web",
            {"port": 8080, "service": "http", "zones": ["user"]},
        ),
        _f(
            "r-ws-web-8080",
            FactType.NETWORK_REACHABILITY,
            "ws",
            {"network": "user", "port": 8080, "service": "http", "reachable": True},
            target_node_id="web",
        ),
        _f(
            "sim-web",
            FactType.SIMULATED_VULN,
            "web",
            {"target_service": "http", "target_port": 8080, "grants_access_level": "any"},
            source=FactSource.MANUAL,
            is_simulation=True,
            scenario_name="SIM-WEB-01",
        ),
        _f(
            "r-web-app-22",
            FactType.NETWORK_REACHABILITY,
            "web",
            {"network": "user", "port": 22, "service": "ssh", "reachable": True},
            target_node_id="app",
        ),
        _f(
            "cred-web-app",
            FactType.STORED_CREDENTIAL,
            "web",
            {"cred_id": "c-web-app", "target_service": "ssh", "target_port": 22},
            target_node_id="app",
            source=FactSource.MANUAL,
        ),
        # Shared app -> db:5432
        _f(
            "p-db-5432",
            FactType.OPEN_PORT,
            "db",
            {"port": 5432, "service": "db", "zones": ["core"]},
        ),
        _f(
            "r-app-db-5432",
            FactType.NETWORK_REACHABILITY,
            "app",
            {"network": "core", "port": 5432, "service": "db", "reachable": True},
            target_node_id="db",
        ),
        _f(
            "cred-app-db",
            FactType.STORED_CREDENTIAL,
            "app",
            {"cred_id": "c-app-db", "target_service": "db", "target_port": 5432},
            target_node_id="db",
            source=FactSource.MANUAL,
        ),
        # Path 03: ws -> bak (password reuse + PasswordAuthentication=True) -> db:22 (root SSH key)
        _f(
            "p-bak-22",
            FactType.OPEN_PORT,
            "bak",
            {"port": 22, "service": "ssh", "zones": ["user"], "password_authentication": True},
        ),
        _f(
            "r-ws-bak-22",
            FactType.NETWORK_REACHABILITY,
            "ws",
            {"network": "user", "port": 22, "service": "ssh", "reachable": True},
            target_node_id="bak",
        ),
        _f(
            "pwd-ws-bak",
            FactType.PASSWORD_REUSE,
            "ws",
            {"group_id": "grp-1", "nodes": ["ws", "bak"], "target_service": "ssh"},
            target_node_id="bak",
            source=FactSource.MANUAL,
        ),
        _f(
            "p-db-22",
            FactType.OPEN_PORT,
            "db",
            {
                "port": 22,
                "service": "ssh",
                "zones": ["core"],
                "permit_root_login": "prohibit-password",
            },
        ),
        _f(
            "r-bak-db-22",
            FactType.NETWORK_REACHABILITY,
            "bak",
            {"network": "core", "port": 22, "service": "ssh", "reachable": True},
            target_node_id="db",
        ),
        _f("id-bak", FactType.SSH_KEY_IDENTITY, "bak", {"user": "ops", "key_id": "KEY-BAK"}),
        _f("tr-db-bak", FactType.SSH_KEY_TRUST, "db", {"target_user": "root", "key_id": "KEY-BAK"}),
    ]
    return Snapshot(
        id="snap-t11",
        started_at=now,
        completed_at=now,
        mode=OperatingMode.LAB,
        inventory_version=inv.inventory_version,
        rules_version=inv.rules_version,
        weights_version=weights.weights_version,
        manual_facts_version=3,
        start_node="ws",
        start_privilege="user",
        goal_id="db_any",
        target_node="db",
        access_level=AccessLevel.ANY,
        expected_nodes_count=6,
        observed_nodes_count=6,
        completeness=SnapshotCompleteness.COMPLETE,
        mgmt_isolation_ok=True,
        facts=facts,
    )


def _measure(
    mid: str,
    target_node: str,
    effects: list[MeasureEffectSpec],
    *,
    ops_cost: int = 1,
    breaks_ops: list[str] | None = None,
    breaks_obs: bool = False,
) -> RemediationMeasureSpec:
    return RemediationMeasureSpec(
        id=mid,
        title=f"Мера {mid}",
        description=f"Описание {mid}",
        target_node=target_node,
        owner="owner",
        ops_cost=ops_cost,
        breaks_operations=breaks_ops or [],
        breaks_observability=breaks_obs,
        service_risk="risk",
        effects=effects,
        command_template=f"echo {mid}",
        verification_step="check",
        rollback_command=f"echo rollback {mid}",
    )


def test_t11_measures_a_b_c_then_add_d() -> None:
    """T11: A closes 01+02, B closes 03, C breaks backup -> {A, B}; adding D -> {D}."""
    inv = load_inventory_config(ROOT / "config" / "inventory.yaml")
    weights = load_weights_config(ROOT / "config" / "weights.yaml")
    snap = _three_path_snapshot()

    m_a = _measure(
        "A",
        "app",
        [
            MeasureEffectSpec(
                kind="block_service_in_network",
                node_id="app",
                service="ssh",
                port=22,
                network="user",
            )
        ],
        ops_cost=2,
    )
    m_b = _measure(
        "B",
        "db",
        [
            MeasureEffectSpec(
                kind="revoke_ssh_key_trust", node_id="db", target_user="root", source_node_id="bak"
            )
        ],
        ops_cost=1,
    )
    m_c = _measure(
        "C",
        "db",
        [
            MeasureEffectSpec(
                kind="block_service_in_network",
                node_id="db",
                service="db",
                port=5432,
                network="core",
            ),
            MeasureEffectSpec(
                kind="block_service_in_network",
                node_id="db",
                service="ssh",
                port=22,
                network="core",
            ),
        ],
        ops_cost=1,
        breaks_ops=["backup_verify"],
    )

    cat_abc = CatalogConfig(
        schema_version="1.0.0", catalog_version="1.0.0", measures=[m_a, m_b, m_c]
    )
    plan_abc = solve_remediation_plan(
        inventory=inv, weights=weights, catalog=cat_abc, snapshot=snap
    )
    assert plan_abc.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN
    assert plan_abc.selected_measure_ids == ["A", "B"]
    assert plan_abc.forecast.baseline_confirmed_count == 3
    assert plan_abc.forecast.predicted_confirmed_count == 0
    assert plan_abc.forecast.ops_safe is True
    assert any(
        entry.measure_ids == ["C"] and entry.reason == "breaks_operation"
        for entry in plan_abc.proof_table
    )

    # Add admissible measure D closing all 3 paths -> minimal plan becomes ["D"]
    m_d = _measure(
        "D",
        "app",
        [
            MeasureEffectSpec(
                kind="block_service_in_network",
                node_id="app",
                service="ssh",
                port=22,
                network="user",
            ),
            MeasureEffectSpec(
                kind="revoke_ssh_key_trust", node_id="db", target_user="root", source_node_id="bak"
            ),
        ],
        ops_cost=3,
    )
    cat_abcd = CatalogConfig(
        schema_version="1.0.0", catalog_version="1.0.0", measures=[m_a, m_b, m_c, m_d]
    )
    plan_abcd = solve_remediation_plan(
        inventory=inv, weights=weights, catalog=cat_abcd, snapshot=snap
    )
    assert plan_abcd.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN
    assert plan_abcd.selected_measure_ids == ["D"]
    assert plan_abcd.total_measures_count == 1
    assert plan_abcd.forecast.predicted_confirmed_count == 0


def test_t12_infeasible_conflict_vs_search_incomplete() -> None:
    """T12: all measures break ops -> infeasible_conflict (distinct from search_incomplete)."""
    inv = load_inventory_config(ROOT / "config" / "inventory.yaml")
    weights = load_weights_config(ROOT / "config" / "weights.yaml")
    snap = _three_path_snapshot()

    bad1 = _measure(
        "BAD-1",
        "db",
        [
            MeasureEffectSpec(
                kind="block_service_in_network",
                node_id="db",
                service="db",
                port=5432,
                network="core",
            )
        ],
        breaks_ops=["web_health", "backup_verify"],
    )
    bad2 = _measure("BAD-2", "db", [], breaks_obs=True)
    cat = CatalogConfig(schema_version="1.0.0", catalog_version="1.0.0", measures=[bad1, bad2])

    plan = solve_remediation_plan(inventory=inv, weights=weights, catalog=cat, snapshot=snap)
    assert plan.optimality_status == PlanOptimalityStatus.INFEASIBLE_CONFLICT
    assert plan.selected_measure_ids == []
    assert plan.conflict_explanation is not None
    assert "BAD-1" in plan.conflict_explanation
    assert plan.auto_remediate is False

    # Search limit hit with admissible measures: a closing plan without a proof of minimality
    m_a = _measure(
        "A",
        "app",
        [
            MeasureEffectSpec(
                kind="block_service_in_network",
                node_id="app",
                service="ssh",
                port=22,
                network="user",
            )
        ],
    )
    m_b = _measure(
        "B",
        "db",
        [
            MeasureEffectSpec(
                kind="revoke_ssh_key_trust", node_id="db", target_user="root", source_node_id="bak"
            )
        ],
    )
    cat_ok = CatalogConfig(schema_version="1.0.0", catalog_version="1.0.0", measures=[m_a, m_b])
    plan_limited = solve_remediation_plan(
        inventory=inv, weights=weights, catalog=cat_ok, snapshot=snap, max_search_evaluations=1
    )
    assert plan_limited.optimality_status == PlanOptimalityStatus.FEASIBLE_UNPROVEN
    assert plan_limited.optimality_label == "Подходящий план, минимальность не подтверждена"
    assert plan_limited.forecast.all_paths_eliminated

    # No closing plan inside the requested size either -> SEARCH_INCOMPLETE (distinct status!)
    unknown = solve_remediation_plan(
        inventory=inv,
        weights=weights,
        catalog=cat_ok,
        snapshot=snap,
        max_search_evaluations=1,
        max_subset_size=2,
    )
    assert unknown.optimality_status == PlanOptimalityStatus.SEARCH_INCOMPLETE
    assert unknown.optimality_label == "Поиск не завершён"
    assert unknown.measures == []


def test_t10_and_t16_preview_is_readonly_and_detects_stale_plan() -> None:
    """T10 & T16: preview never mutates snapshot; snapshot/fact changes mark plan stale."""
    inv = load_inventory_config(ROOT / "config" / "inventory.yaml")
    weights = load_weights_config(ROOT / "config" / "weights.yaml")
    snap = _three_path_snapshot()
    orig_facts_count = len(snap.facts)

    m_a = _measure(
        "A",
        "app",
        [
            MeasureEffectSpec(
                kind="block_service_in_network",
                node_id="app",
                service="ssh",
                port=22,
                network="user",
            )
        ],
    )
    m_b = _measure(
        "B",
        "db",
        [
            MeasureEffectSpec(
                kind="revoke_ssh_key_trust", node_id="db", target_user="root", source_node_id="bak"
            )
        ],
    )
    cat = CatalogConfig(schema_version="1.0.0", catalog_version="1.0.0", measures=[m_a, m_b])

    preview = preview_remediation_plan(
        inventory=inv,
        weights=weights,
        catalog=cat,
        snapshot=snap,
        measure_ids=["A"],
    )
    assert preview.applied_to_lab is False
    assert preview.forecast.baseline_confirmed_count == 3
    assert preview.forecast.predicted_confirmed_count == 1
    assert len(snap.facts) == orig_facts_count  # Snapshot untouched!

    # T16: stale detection when manual_facts_version or latest_snapshot_id advances
    plan = solve_remediation_plan(inventory=inv, weights=weights, catalog=cat, snapshot=snap)
    is_stale_same, _ = check_plan_staleness(
        plan, latest_snapshot_id="snap-t11", current_manual_facts_version=3
    )
    assert is_stale_same is False

    is_stale_fact, reason_fact = check_plan_staleness(
        plan, latest_snapshot_id="snap-t11", current_manual_facts_version=4
    )
    assert is_stale_fact is True
    assert reason_fact is not None and "устарел" in reason_fact.lower()

    preview_stale = preview_remediation_plan(
        inventory=inv,
        weights=weights,
        catalog=cat,
        snapshot=snap,
        measure_ids=["A", "B"],
        latest_snapshot_id="snap-newer",
        current_manual_facts_version=4,
    )
    assert preview_stale.stale is True
    assert preview_stale.stale_reason is not None
