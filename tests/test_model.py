"""Unit tests for the pure deterministic attack-path model engine (E3-2: T03–T07)."""

from __future__ import annotations

from pathlib import Path

from backend.contracts import (
    AccessLevel,
    ActionCostItem,
    Fact,
    FactSource,
    FactStatus,
    FactType,
    PathStatus,
    SnapshotCompleteness,
    load_inventory_config,
    load_weights_config,
    utc_now,
)
from backend.model import (
    combine_joint_branches,
    compute_complexity_score,
    evaluate_model,
)

ROOT = Path(__file__).resolve().parent.parent


def _load_configs():  # type: ignore[no-untyped-def]
    return (
        load_inventory_config(ROOT / "config" / "inventory.yaml"),
        load_weights_config(ROOT / "config" / "weights.yaml"),
    )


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
    status: FactStatus = FactStatus.ACTIVE,
    fresh: bool = True,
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
        fresh=fresh,
        status=status,
        rationale="test",
        is_simulation=is_simulation,
        scenario_name=scenario_name,
        author="tester" if source == FactSource.MANUAL else None,
    )


def test_t03_all_five_condition_classes_positive_and_negative() -> None:
    """T03: positive and negative examples for all 5 condition classes."""
    inv, weights = _load_configs()

    # 1. Open port + SSH key trust + key identity (ws -> app) + stored cred (app -> db)
    facts_pos = [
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
        _f(
            "tr-app-ws",
            FactType.SSH_KEY_TRUST,
            "app",
            {"target_user": "ops", "key_id": "KEY-WS", "from_restrictions": []},
        ),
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
            {
                "cred_id": "c1",
                "target_service": "db",
                "target_port": 5432,
                "target_access_level": "any",
            },
            target_node_id="db",
            source=FactSource.MANUAL,
        ),
    ]
    res = evaluate_model(inventory=inv, weights=weights, facts=facts_pos, goal_id="db_any")
    assert res.found_confirmed_count == 1
    p = res.confirmed_paths[0]
    assert p.nodes_involved == ["ws", "app", "db"]
    assert p.uses_manual_fact is True
    assert p.uses_simulation is False
    assert p.complexity_score == 2

    # Negative: from_restriction blocks ws on app
    facts_blocked_from = [
        f
        if f.id != "tr-app-ws"
        else _f(
            "tr-app-ws",
            FactType.SSH_KEY_TRUST,
            "app",
            {"target_user": "ops", "key_id": "KEY-WS", "from_restrictions": ["172.29.0.99"]},
        )
        for f in facts_pos
    ]
    res_neg_from = evaluate_model(
        inventory=inv, weights=weights, facts=facts_blocked_from, goal_id="db_any"
    )
    assert res_neg_from.found_confirmed_count == 0

    # Password reuse positive vs negative (PasswordAuthentication=False)
    facts_pwd_base = [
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
            "p-db-5432",
            FactType.OPEN_PORT,
            "db",
            {"port": 5432, "service": "db", "zones": ["core"]},
        ),
        _f(
            "r-bak-db-5432",
            FactType.NETWORK_REACHABILITY,
            "bak",
            {"network": "core", "port": 5432, "service": "db", "reachable": True},
            target_node_id="db",
        ),
        _f(
            "cred-bak-db",
            FactType.STORED_CREDENTIAL,
            "bak",
            {
                "cred_id": "c-bak",
                "target_service": "db",
                "target_port": 5432,
                "target_access_level": "any",
            },
            target_node_id="db",
            source=FactSource.MANUAL,
        ),
    ]
    res_pwd = evaluate_model(inventory=inv, weights=weights, facts=facts_pwd_base, goal_id="db_any")
    assert res_pwd.found_confirmed_count == 1
    assert res_pwd.confirmed_paths[0].complexity_score == 3  # 2 (pwd reuse) + 1 (stored cred)

    # Disable PasswordAuthentication -> 0 confirmed, 0 conditional
    facts_pwd_off = [
        f
        if f.id != "p-bak-22"
        else _f(
            "p-bak-22",
            FactType.OPEN_PORT,
            "bak",
            {"port": 22, "service": "ssh", "zones": ["user"], "password_authentication": False},
        )
        for f in facts_pwd_base
    ]
    res_pwd_off = evaluate_model(
        inventory=inv, weights=weights, facts=facts_pwd_off, goal_id="db_any"
    )
    assert res_pwd_off.found_confirmed_count == 0
    assert res_pwd_off.found_conditional_count == 0

    # Simulated vulnerability positive + explicit "Имитация" mark vs revoked negative
    facts_sim = [
        _f(
            "p-app-8000",
            FactType.OPEN_PORT,
            "app",
            {"port": 8000, "service": "app", "zones": ["user"]},
        ),
        _f(
            "r-ws-app-8000",
            FactType.NETWORK_REACHABILITY,
            "ws",
            {"network": "user", "port": 8000, "service": "app", "reachable": True},
            target_node_id="app",
        ),
        _f(
            "sim-app-rce",
            FactType.SIMULATED_VULN,
            "app",
            {"target_service": "app", "target_port": 8000, "grants_access_level": "any"},
            source=FactSource.MANUAL,
            is_simulation=True,
            scenario_name="SIM-APP-01",
        ),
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
            {
                "cred_id": "c1",
                "target_service": "db",
                "target_port": 5432,
                "target_access_level": "any",
            },
            target_node_id="db",
            source=FactSource.MANUAL,
        ),
    ]
    res_sim = evaluate_model(inventory=inv, weights=weights, facts=facts_sim, goal_id="db_any")
    assert res_sim.found_confirmed_count == 1
    assert res_sim.confirmed_paths[0].uses_simulation is True
    assert "Имитация" in res_sim.confirmed_paths[0].explanation

    # Revoked simulation fact -> no path
    facts_sim_revoked = [
        f if f.id != "sim-app-rce" else f.model_copy(update={"status": FactStatus.REVOKED})
        for f in facts_sim
    ]
    res_sim_rev = evaluate_model(
        inventory=inv, weights=weights, facts=facts_sim_revoked, goal_id="db_any"
    )
    assert res_sim_rev.found_confirmed_count == 0


def test_t04_joint_condition_partial_is_conditional_until_all_parts_confirmed() -> None:
    """T04: partial AND is conditional (not confirmed); full AND yields 1 confirmed path."""
    inv, weights = _load_configs()

    # Only trust + service + reachability on app, NO ssh_key_identity on ws yet
    partial_facts = [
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
        _f(
            "tr-app-ws",
            FactType.SSH_KEY_TRUST,
            "app",
            {"target_user": "ops", "key_id": "KEY-UNKNOWN"},
        ),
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
            {
                "cred_id": "c1",
                "target_service": "db",
                "target_port": 5432,
                "target_access_level": "any",
            },
            target_node_id="db",
            source=FactSource.MANUAL,
        ),
    ]
    res_partial = evaluate_model(
        inventory=inv, weights=weights, facts=partial_facts, goal_id="db_any"
    )
    assert res_partial.found_confirmed_count == 0
    assert res_partial.found_conditional_count == 1
    assert res_partial.conditional_paths[0].status == PathStatus.CONDITIONAL
    assert res_partial.conditional_paths[0].missing_confirmations

    # Confirm the missing key identity on ws -> now 1 confirmed, 0 conditional
    full_facts = [
        *partial_facts,
        _f("id-ws", FactType.SSH_KEY_IDENTITY, "ws", {"user": "ops", "key_id": "KEY-UNKNOWN"}),
    ]
    res_full = evaluate_model(inventory=inv, weights=weights, facts=full_facts, goal_id="db_any")
    assert res_full.found_confirmed_count == 1
    assert res_full.found_conditional_count == 0


def test_t05_alternative_or_paths_removing_one_keeps_other() -> None:
    """T05: removing one OR alternative preserves the second path."""
    inv, weights = _load_configs()
    common_db = [
        _f(
            "p-db-5432",
            FactType.OPEN_PORT,
            "db",
            {"port": 5432, "service": "db", "zones": ["core"]},
        ),
        _f(
            "r-app-db",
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
    ]
    alt1 = [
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
        _f("id-ws", FactType.SSH_KEY_IDENTITY, "ws", {"user": "ops", "key_id": "K1"}),
        _f("tr-app", FactType.SSH_KEY_TRUST, "app", {"target_user": "ops", "key_id": "K1"}),
    ]
    alt2 = [
        _f(
            "p-app-8000",
            FactType.OPEN_PORT,
            "app",
            {"port": 8000, "service": "app", "zones": ["user"]},
        ),
        _f(
            "r-ws-app-8000",
            FactType.NETWORK_REACHABILITY,
            "ws",
            {"network": "user", "port": 8000, "service": "app", "reachable": True},
            target_node_id="app",
        ),
        _f(
            "cred-ws-app",
            FactType.STORED_CREDENTIAL,
            "ws",
            {"cred_id": "c-ws-app", "target_service": "app", "target_port": 8000},
            target_node_id="app",
            source=FactSource.MANUAL,
        ),
    ]

    res_both = evaluate_model(
        inventory=inv, weights=weights, facts=[*common_db, *alt1, *alt2], goal_id="db_any"
    )
    assert res_both.found_confirmed_count == 2

    res_only_alt2 = evaluate_model(
        inventory=inv, weights=weights, facts=[*common_db, *alt2], goal_id="db_any"
    )
    assert res_only_alt2.found_confirmed_count == 1
    assert res_only_alt2.confirmed_paths[0].id in {p.id for p in res_both.confirmed_paths}


def test_t06_dedup_cycles_and_shared_branch_score_equals_6_not_8() -> None:
    """T06: duplicate facts, cycles without foundation, and SPEC 5.1 shared branch (2+1+3=6)."""
    # 1. Exact SPEC 5.1 arithmetic check: shared(2) + branch1(1) + branch2(3) == 6 (NOT 8)
    shared = ActionCostItem(
        action_id="ssh_with_password_reuse",
        title="Общая операция",
        weight=2,
        rationale="shared",
        step_key="shared-op",
        from_node="ws",
        to_node="dev",
    )
    op_a = ActionCostItem(
        action_id="ssh_with_trusted_key",
        title="Ветвь 1",
        weight=1,
        rationale="branch1",
        step_key="branch1-op",
        from_node="dev",
        to_node="app",
    )
    op_b = ActionCostItem(
        action_id="exploit_simulated_vuln",
        title="Ветвь 2",
        weight=3,
        rationale="branch2",
        step_key="branch2-op",
        from_node="dev",
        to_node="web",
    )
    score, unique_items = combine_joint_branches([[shared, op_a], [shared, op_b]])
    assert score == 6
    assert len(unique_items) == 3

    # Order-invariance of compute_complexity_score
    score_rev, _ = compute_complexity_score([op_b, shared, op_a, shared])
    assert score_rev == 6

    # 2. Duplicate facts and mutual cycle ws <-> dev do NOT multiply paths or create fake paths
    inv, weights = _load_configs()
    cycle_and_dup_facts = [
        _f(
            "p-dev-22-a",
            FactType.OPEN_PORT,
            "dev",
            {"port": 22, "service": "ssh", "zones": ["user"]},
        ),
        _f(
            "p-dev-22-b",
            FactType.OPEN_PORT,
            "dev",
            {"port": 22, "service": "ssh", "zones": ["user"]},
        ),
        _f("p-ws-22", FactType.OPEN_PORT, "ws", {"port": 22, "service": "ssh", "zones": ["user"]}),
        _f(
            "r-ws-dev-1",
            FactType.NETWORK_REACHABILITY,
            "ws",
            {"network": "user", "port": 22, "service": "ssh", "reachable": True},
            target_node_id="dev",
        ),
        _f(
            "r-ws-dev-2",
            FactType.NETWORK_REACHABILITY,
            "ws",
            {"network": "user", "port": 22, "service": "ssh", "reachable": True},
            target_node_id="dev",
        ),
        _f(
            "r-dev-ws",
            FactType.NETWORK_REACHABILITY,
            "dev",
            {"network": "user", "port": 22, "service": "ssh", "reachable": True},
            target_node_id="ws",
        ),
        _f("id-ws-1", FactType.SSH_KEY_IDENTITY, "ws", {"user": "ops", "key_id": "K1"}),
        _f("id-ws-2", FactType.SSH_KEY_IDENTITY, "ws", {"user": "ops", "key_id": "K1"}),
        _f("tr-dev-1", FactType.SSH_KEY_TRUST, "dev", {"target_user": "ops", "key_id": "K1"}),
        _f("tr-dev-2", FactType.SSH_KEY_TRUST, "dev", {"target_user": "ops", "key_id": "K1"}),
        _f("id-dev", FactType.SSH_KEY_IDENTITY, "dev", {"user": "ops", "key_id": "K2"}),
        _f("tr-ws", FactType.SSH_KEY_TRUST, "ws", {"target_user": "ops", "key_id": "K2"}),
    ]
    res_cycle = evaluate_model(
        inventory=inv, weights=weights, facts=cycle_and_dup_facts, goal_id="db_any"
    )
    assert res_cycle.found_confirmed_count == 0


def test_t07_goal_any_vs_admin_and_weight_change_does_not_alter_existence() -> None:
    """T07: user access confirms db_any but NOT db_admin; weights never alter path existence."""
    inv, weights = _load_configs()
    facts = [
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
        _f("id-ws", FactType.SSH_KEY_IDENTITY, "ws", {"user": "ops", "key_id": "K-WS"}),
        _f("tr-app", FactType.SSH_KEY_TRUST, "app", {"target_user": "ops", "key_id": "K-WS"}),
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
            {
                "cred_id": "c1",
                "target_service": "db",
                "target_port": 5432,
                "target_access_level": "any",
            },
            target_node_id="db",
            source=FactSource.MANUAL,
        ),
    ]

    res_any = evaluate_model(inventory=inv, weights=weights, facts=facts, goal_id="db_any")
    res_admin = evaluate_model(inventory=inv, weights=weights, facts=facts, goal_id="db_admin")

    assert res_any.access_level == AccessLevel.ANY
    assert res_admin.access_level == AccessLevel.ADMIN
    assert res_any.found_confirmed_count == 1
    assert res_admin.found_confirmed_count == 0

    # Changing action weight from 1 to 3 changes complexity_score, never path existence or ID
    altered_weights = weights.model_copy(deep=True)
    altered_weights.actions["ssh_with_trusted_key"].weight = 3
    res_alt = evaluate_model(inventory=inv, weights=altered_weights, facts=facts, goal_id="db_any")
    assert res_alt.found_confirmed_count == 1
    assert res_alt.confirmed_paths[0].id == res_any.confirmed_paths[0].id
    assert res_alt.confirmed_paths[0].complexity_score == 4

    # Incomplete snapshot blocks complete_search
    res_inc = evaluate_model(
        inventory=inv,
        weights=weights,
        facts=[],
        goal_id="db_any",
        completeness=SnapshotCompleteness.INCOMPLETE,
    )
    assert res_inc.complete_search is False
