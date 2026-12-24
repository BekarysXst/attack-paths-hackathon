"""Regression tests for plan defects found by the v1.0 audit, on the shape of the real stand."""

from __future__ import annotations

import random
from itertools import combinations

import pytest
from test_audit_model import INV, ROOT, WEIGHTS, Lab, _random_lab

from backend.contracts import (
    AccessLevel,
    FactType,
    OperatingMode,
    PlanOptimalityStatus,
    PlanPreviewResponse,
    RemediationPlan,
    Snapshot,
    SnapshotCompleteness,
    load_catalog_config,
    utc_now,
)
from backend.model import evaluate_model
from backend.plans import (
    apply_measures_to_facts,
    broken_operations,
    derive_measures,
    preview_remediation_plan,
    solve_remediation_plan,
)

CATALOG = load_catalog_config(ROOT / "config" / "catalog.yaml")
JURY_KEY = "SHA256:" + "A" * 43


def _stand() -> Lab:
    """The baseline stand of inventory.yaml as agents report it."""
    lab = Lab()
    lab.ssh("app", permit_root_login="no").ssh("dev", permit_root_login="no")
    lab.ssh("bak", permit_root_login="no", password_authentication=True).ssh("db")
    lab.add(FactType.OPEN_PORT, "web", port=8080, service="http", zones=["user"])
    lab.add(FactType.OPEN_PORT, "app", port=8000, service="http", zones=["user", "core"])
    lab.add(FactType.OPEN_PORT, "db", port=5432, service="db", zones=["core"])
    nodes = INV.node_map()
    open_ports = {"web": [8080], "app": [22, 8000], "dev": [22], "bak": [22], "db": [22, 5432]}
    for a in nodes:
        for b, ports in open_ports.items():
            for port in ports:
                if a != b:
                    lab.reach(a, b, port)
        lab.key(a, f"K-{a}", origin="lab_label")
        lab.add(FactType.MGMT_ISOLATION, a, mgmt_isolation_ok=True)
        login = "enabled" if a in ("dev", "bak") else "locked"
        lab.add(FactType.LOCAL_ACCOUNT, a, user="ops", pwd_login=login, expected=True)
    lab.trust("app", "K-ws").trust("dev", "K-ws").trust("db", "K-bak", "root")
    for spec in INV.baseline_declarative_facts:
        lab.add(
            spec.fact_type, spec.node_id, spec.target_node_id, spec.scenario_name, **spec.attributes
        )
    return lab


def _snapshot(
    lab: Lab, completeness: SnapshotCompleteness = SnapshotCompleteness.COMPLETE
) -> Snapshot:
    now = utc_now()
    return Snapshot(
        id="snap",
        started_at=now,
        completed_at=now,
        mode=OperatingMode.LAB,
        inventory_version=INV.inventory_version,
        rules_version=INV.rules_version,
        weights_version=WEIGHTS.weights_version,
        manual_facts_version=1,
        start_node="ws",
        goal_id="db_any",
        target_node="db",
        access_level=AccessLevel.ANY,
        expected_nodes_count=6,
        observed_nodes_count=6,
        completeness=completeness,
        facts=lab.facts,
    )


def _solve(lab: Lab, **kw: object) -> RemediationPlan:
    completeness = kw.pop("completeness", SnapshotCompleteness.COMPLETE)
    return solve_remediation_plan(
        inventory=INV,
        weights=WEIGHTS,
        catalog=CATALOG,
        snapshot=_snapshot(lab, completeness),  # type: ignore[arg-type]
        extra_measures=derive_measures(INV, CATALOG, lab.facts),
        **kw,  # type: ignore[arg-type]
    )


def _preview(lab: Lab, ids: list[str]) -> PlanPreviewResponse:
    return preview_remediation_plan(
        inventory=INV,
        weights=WEIGHTS,
        catalog=CATALOG,
        snapshot=_snapshot(lab),
        measure_ids=ids,
        extra_measures=derive_measures(INV, CATALOG, lab.facts),
    )


def test_baseline_plan_closes_the_bypass_that_v1_plan_left() -> None:
    lab = _stand()
    assert lab.run().found_confirmed_count == 4

    old = _preview(lab, ["M-01", "M-02"])
    assert old.forecast.all_paths_eliminated is False
    fresh = [p for p in old.residual_paths if p.id in old.forecast.newly_introduced_path_ids]
    step = next(a for p in fresh for a in p.actions if (a.from_node, a.to_node) == ("bak", "app"))
    assert (step.from_node, step.network, step.carried_from_node) == ("bak", "core", "ws")

    plan = _solve(lab)
    assert plan.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN
    assert plan.selected_measure_ids == ["M-01", "M-03"]
    assert plan.forecast.all_paths_eliminated and plan.forecast.ops_safe
    assert plan.checked_subsets_count == 28  # 7 single measures + 21 pairs


def test_new_weakness_outside_the_catalog_gets_its_own_measure() -> None:
    lab = _stand().trust("db", JURY_KEY, "root")
    lab.key("bak", JURY_KEY, origin="ssh_dir").key("dev", JURY_KEY, origin="ssh_dir")
    lab.ssh("ws").reach("bak", "ws", 22)
    lab.trust("bak", "K-ws")  # ws can now enter bak with its own key
    plan = _solve(lab)
    assert plan.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN
    assert plan.forecast.all_paths_eliminated
    new = [m for m in plan.measures if m.origin == "derived"]
    assert new and all(m.needs_owner_approval for m in new)
    assert all(m.id.startswith("N-") for m in new)
    assert "согласовать" in (plan.conflict_explanation or "")


def test_revoking_a_node_key_does_not_touch_a_key_copied_to_that_node() -> None:
    lab = _stand().trust("db", JURY_KEY, "root").key("bak", JURY_KEY, origin="ssh_dir")
    m02 = CATALOG.measure_map()["M-02"]
    left = [
        f.attributes["key_id"]
        for f in apply_measures_to_facts(lab.facts, [m02])
        if f.fact_type == FactType.SSH_KEY_TRUST and f.node_id == "db"
    ]
    assert left == [JURY_KEY]


def test_measure_for_new_account_and_moved_ssh_port() -> None:
    lab = _stand()
    lab.ssh("app", port=2222, password_authentication=True).reach("ws", "app", 2222)
    lab.add(FactType.LOCAL_ACCOUNT, "app", user="temp", pwd_login="enabled", expected=False)
    lab.add(
        FactType.PASSWORD_REUSE, "ws", "app", group_id="j", nodes=["ws", "app"], target_user="temp"
    )
    ids = {m.id.split("-")[1] for m in derive_measures(INV, CATALOG, lab.facts)}
    assert {"ACC", "PWD"} <= ids or "M-01" in _solve(lab).selected_measure_ids
    after = apply_measures_to_facts(lab.facts, [CATALOG.measure_map()["M-01"]])
    ports = {
        f.attributes["port"]: f.attributes["zones"]
        for f in after
        if f.node_id == "app"
        and f.fact_type == FactType.OPEN_PORT
        and f.attributes["service"] == "ssh"
    }
    assert ports == {22: ["core"], 2222: ["core"]}  # the measure limits sshd on every port


def test_plan_is_never_called_minimal_on_incomplete_data() -> None:
    plan = _solve(_stand(), completeness=SnapshotCompleteness.INCOMPLETE)
    assert plan.optimality_status == PlanOptimalityStatus.DATA_INCOMPLETE
    assert plan.forecast.all_paths_eliminated is False
    empty = _solve(Lab(), completeness=SnapshotCompleteness.INCOMPLETE)
    assert empty.optimality_status == PlanOptimalityStatus.DATA_INCOMPLETE


def test_declared_damage_matches_damage_computed_from_required_flows() -> None:
    facts = _stand().facts
    for measure in CATALOG.measures:
        computed = broken_operations(INV, facts, apply_measures_to_facts(facts, [measure]))
        assert computed == sorted(measure.breaks_operations), measure.id


def test_required_credential_is_not_proposed_for_removal() -> None:
    lab = _stand()
    empty = CATALOG.model_copy(update={"measures": CATALOG.measures[-1:]})
    derived = derive_measures(INV, empty, lab.facts)
    creds = [e.cred_id for m in derived for e in m.effects if e.cred_id]
    assert creds == ["cred-web-app-ssh"]


@pytest.mark.parametrize("bad", ["ops; rm -rf /", "a b", "$(id)"])
def test_unsafe_names_never_reach_a_command(bad: str) -> None:
    lab = _stand().trust("db", "K-ws", bad).trust("dev", bad)
    for measure in derive_measures(INV, CATALOG, lab.facts):
        assert bad not in measure.command_template and bad not in measure.rollback_command


def test_measures_only_remove_possibilities_and_plan_is_really_minimal() -> None:
    rng = random.Random(7)
    checked = 0
    for _ in range(120):
        lab = _random_lab(rng)
        measures = derive_measures(INV, CATALOG, lab.facts)[:5]
        if not measures or not lab.run().confirmed_paths:
            continue

        def closed(subset: tuple[object, ...], facts=lab.facts) -> bool:  # type: ignore[no-untyped-def]
            res = evaluate_model(
                inventory=INV,
                weights=WEIGHTS,
                facts=apply_measures_to_facts(facts, subset),  # type: ignore[arg-type]
                goal_id="db_any",
            )
            return res.found_confirmed_count + res.found_conditional_count == 0

        solo = CATALOG.model_copy(update={"measures": measures})
        plan = solve_remediation_plan(
            inventory=INV, weights=WEIGHTS, catalog=solo, snapshot=_snapshot(lab)
        )
        sizes = [
            k
            for k in range(1, len(measures) + 1)
            if any(closed(c) for c in combinations(measures, k))
        ]
        if sizes:
            assert plan.total_measures_count == sizes[0]
            assert closed(tuple(measures))
            checked += 1
        else:
            assert plan.optimality_status == PlanOptimalityStatus.INFEASIBLE_CONFLICT
    assert checked > 5


def test_one_new_key_is_answered_with_one_measure_not_three_approved() -> None:
    """The jury trusts one key on the repaired stand: revoking that key is the shortest answer."""
    lab = _stand()
    repaired = apply_measures_to_facts(
        lab.facts, [m for m in CATALOG.measures if m.id in ("M-01", "M-03")]
    )
    lab.facts = list(repaired)
    real_key = "SHA256:" + "B" * 43
    lab.key("ws", real_key, origin="ssh_dir").trust("bak", real_key)
    plan = _solve(lab)
    assert plan.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN
    assert plan.total_measures_count == 1
    assert plan.measures[0].origin == "derived"
    assert "утверждён" in (plan.conflict_explanation or "").lower()
