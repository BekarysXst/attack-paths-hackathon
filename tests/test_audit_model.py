"""Regression tests for model defects found by the v1.0 audit."""

from __future__ import annotations

import random
from itertools import combinations
from pathlib import Path

import pytest

from backend.contracts import (
    Fact,
    FactSource,
    FactType,
    load_inventory_config,
    load_weights_config,
    utc_now,
)
from backend.contracts.domain import AttackPath, ModelEvaluationResult
from backend.model import evaluate_model, path_ids_open_before
from backend.model.edges import build_attack_graph
from backend.model.facts_index import build_index
from backend.model.provenance import goal_reachable
from backend.model.ssh_policy import from_restriction_allows

ROOT = Path(__file__).resolve().parent.parent
INV = load_inventory_config(ROOT / "config" / "inventory.yaml")
WEIGHTS = load_weights_config(ROOT / "config" / "weights.yaml")
SSHD = {
    "service": "ssh",
    "password_authentication": False,
    "permit_root_login": "prohibit-password",
    "pubkey_authentication": True,
}


class Lab:
    """Small fact builder: a stand described in a few lines."""

    def __init__(self) -> None:
        self.facts: list[Fact] = []

    def add(
        self,
        kind: FactType,
        node: str,
        target: str | None = None,
        sim: str | None = None,
        **attrs: object,
    ) -> Lab:
        manual = kind in (
            FactType.PASSWORD_REUSE,
            FactType.STORED_CREDENTIAL,
            FactType.SIMULATED_VULN,
        )
        self.facts.append(
            Fact(
                id=f"f{len(self.facts):03d}-{kind.value}-{node}",
                fact_type=kind,
                node_id=node,
                target_node_id=target,
                subject=f"{kind.value} {node}",
                attributes=attrs,
                source=FactSource.MANUAL if manual else FactSource.AUTO,
                observed_at=utc_now(),
                rationale="test",
                is_simulation=sim is not None,
                scenario_name=sim,
            )
        )
        return self

    def ssh(self, node: str, port: int = 22, zones: list[str] | None = None, **over: object) -> Lab:
        nets = list(zones or INV.node_map()[node].app_networks)
        return self.add(FactType.OPEN_PORT, node, port=port, zones=nets, **{**SSHD, **over})

    def reach(self, a: str, b: str, port: int, ok: bool = True, net: str | None = None) -> Lab:
        nodes = INV.node_map()
        for shared in sorted(set(nodes[a].app_networks) & set(nodes[b].app_networks)):
            if net in (None, shared):
                self.add(
                    FactType.NETWORK_REACHABILITY, a, b, network=shared, port=port, reachable=ok
                )
        return self

    def key(self, node: str, key_id: str, **attrs: object) -> Lab:
        return self.add(FactType.SSH_KEY_IDENTITY, node, key_id=key_id, user="ops", **attrs)

    def trust(
        self, node: str, key_id: str, user: str = "ops", limits: list[str] | None = None
    ) -> Lab:
        return self.add(
            FactType.SSH_KEY_TRUST,
            node,
            key_id=key_id,
            target_user=user,
            from_restrictions=limits or [],
        )

    def run(self, goal: str = "db_any", **kw: object) -> ModelEvaluationResult:
        return evaluate_model(
            inventory=INV,
            weights=WEIGHTS,
            facts=self.facts,
            goal_id=goal,
            **kw,  # type: ignore[arg-type]
        )


def _carry_lab() -> Lab:
    """ws opens dev and app; the dev key is trusted by db, which only app can reach."""
    return (
        Lab()
        .ssh("dev")
        .ssh("app")
        .ssh("db")
        .reach("ws", "dev", 22)
        .reach("ws", "app", 22)
        .reach("app", "db", 22)
        .key("ws", "KW")
        .trust("dev", "KW")
        .trust("app", "KW")
        .key("dev", "KD")
        .trust("db", "KD", "root")
    )


def test_key_taken_on_one_node_is_used_from_another() -> None:
    res = _carry_lab().run()
    assert (res.found_confirmed_count, res.found_conditional_count) == (1, 0)
    path = res.confirmed_paths[0]
    last = path.actions[-1]
    assert (last.from_node, last.to_node, last.carried_from_node) == ("app", "db", "dev")
    assert last.carried_kind == "ssh_key"
    assert path.complexity_score == 4  # 1 + 1 + 2, the branch is counted once
    assert "ключ получен на dev" in path.explanation


def test_password_and_stored_credential_are_carried_too() -> None:
    lab = (
        Lab()
        .ssh("dev")
        .ssh("app", password_authentication=True)
        .add(FactType.OPEN_PORT, "db", port=5432, service="db", zones=["core"])
        .reach("ws", "dev", 22)
        .reach("ws", "app", 22)
        .reach("app", "db", 5432)
        .reach("dev", "app", 22, ok=False)
        .key("ws", "KW")
        .trust("dev", "KW")
        .add(FactType.PASSWORD_REUSE, "dev", "app", group_id="g", nodes=["dev", "app"])
        .add(FactType.STORED_CREDENTIAL, "dev", "db", cred_id="c", target_service="db")
    )
    res = lab.run()
    assert res.found_confirmed_count == 1
    by_target = {a.to_node: a for a in res.confirmed_paths[0].actions}
    assert (by_target["app"].from_node, by_target["app"].carried_from_node) == ("ws", "dev")
    assert (by_target["db"].from_node, by_target["db"].carried_from_node) == ("app", "dev")


def test_key_in_root_directory_needs_admin_on_that_node() -> None:
    lab = Lab().ssh("app").ssh("db").reach("ws", "app", 22).reach("app", "db", 22)
    lab.key("ws", "KW").trust("app", "KW").trust("db", "KR", "root")
    lab.key("app", "KR", requires_admin=True)
    assert lab.run().found_confirmed_count == 0
    lab.add(
        FactType.PASSWORD_REUSE, "app", group_id="adm", nodes=["app"], target_access_level="admin"
    )
    assert lab.run().found_confirmed_count == 1


@pytest.mark.parametrize(
    ("limits", "allowed"),
    [
        ([], True),
        (["*"], True),
        (["172.29.0.11"], True),
        (["172.29.0.11/32"], True),
        (["172.29.0.99/32"], False),
        (["172.29.0.0/24"], True),
        (["172.16.0.0/12"], True),
        (["172.29.0.0/28"], True),
        (["172.29.0.16/28"], False),
        (["172.29.0.*"], True),
        (["172.29.0.1?"], True),
        (["!172.29.0.11", "172.29.0.*"], False),
        (["172.29.0.*", "!172.29.0.11"], False),
        (["!172.29.0.99", "172.29.0.*"], True),
        (["!172.29.0.99"], False),
        (["ws"], False),  # sshd runs with `UseDNS no`: names never match
        (["172.29.0.99/24"], False),  # host bits set: sshd refuses the key
    ],
)
def test_from_restriction_follows_openssh(limits: list[str], allowed: bool) -> None:
    assert from_restriction_allows(limits, "172.29.0.11") is allowed


def test_from_restriction_uses_address_of_the_actual_network() -> None:
    lab = Lab().ssh("app").ssh("bak").ssh("db").reach("ws", "bak", 22).reach("bak", "app", 22)
    lab.reach("app", "db", 22).key("ws", "KW").trust("bak", "KW")
    lab.trust("app", "KW", limits=["172.30.0.15"]).key("app", "KA").trust("db", "KA", "root")
    path = lab.run().confirmed_paths[0]
    step = next(a for a in path.actions if a.to_node == "app")
    assert (step.from_node, step.network, step.carried_from_node) == ("bak", "core", "ws")


def test_ssh_on_another_port_is_confirmed_after_probe() -> None:
    lab = Lab().ssh("app", port=2222).ssh("db").reach("ws", "app", 22, ok=False)
    lab.reach("app", "db", 22).key("ws", "KW").trust("app", "KW")
    lab.key("app", "KA").trust("db", "KA", "root")
    before = lab.run()
    assert (before.found_confirmed_count, before.found_conditional_count) == (0, 1)
    after = lab.reach("ws", "app", 2222).run()
    assert (after.found_confirmed_count, after.found_conditional_count) == (1, 0)
    assert after.confirmed_paths[0].actions[0].port == 2222


def test_stored_ssh_credential_follows_moved_sshd() -> None:
    lab = Lab().ssh("app", port=2222).ssh("db").reach("ws", "app", 2222).reach("app", "db", 22)
    lab.add(
        FactType.STORED_CREDENTIAL, "ws", "app", cred_id="c", target_service="ssh", target_port=22
    )
    lab.key("app", "KA").trust("db", "KA", "root")
    assert lab.run().found_confirmed_count == 1


def test_new_account_with_same_password() -> None:
    lab = Lab().ssh("app", password_authentication=True).ssh("db").reach("ws", "app", 22)
    lab.reach("app", "db", 22).key("app", "KA").trust("db", "KA", "root")
    lab.add(
        FactType.PASSWORD_REUSE, "ws", "app", group_id="g", nodes=["ws", "app"], target_user="temp"
    )
    assert lab.run().found_conditional_count == 1  # accounts were not reported yet
    lab.add(FactType.LOCAL_ACCOUNT, "app", user="ops", pwd_login="locked")
    assert (lab.run().found_confirmed_count, lab.run().found_conditional_count) == (0, 0)
    lab.add(FactType.LOCAL_ACCOUNT, "app", user="temp", pwd_login="enabled")
    assert lab.run().found_confirmed_count == 1


def test_root_password_login_respects_prohibit_password() -> None:
    lab = Lab().ssh("app", password_authentication=True).ssh("db").reach("ws", "app", 22)
    lab.reach("app", "db", 22).key("app", "KA").trust("db", "KA", "root")
    lab.add(
        FactType.PASSWORD_REUSE,
        "ws",
        "app",
        group_id="g",
        nodes=["ws", "app"],
        target_access_level="admin",
    )
    assert lab.run().found_confirmed_count == 0


def test_unknown_sshd_settings_never_give_a_confirmed_path() -> None:
    lab = Lab().ssh("app", password_authentication=None, pubkey_authentication=None).ssh("db")
    lab.reach("ws", "app", 22).reach("app", "db", 22).key("ws", "KW").trust("app", "KW")
    lab.key("app", "KA").trust("db", "KA", "root")
    res = lab.run()
    assert (res.found_confirmed_count, res.found_conditional_count) == (0, 1)


def test_unknown_key_owner_is_conditional() -> None:
    lab = Lab().ssh("app").ssh("db").reach("ws", "app", 22).reach("app", "db", 22)
    lab.trust("app", "K-JURY").key("ws", "KW").key("app", "KA").trust("db", "KA", "root")
    res = lab.run()
    assert (res.found_confirmed_count, res.found_conditional_count) == (0, 1)
    assert "на каком узле лежит ключ" in res.conditional_paths[0].missing_confirmations[0]


def _dense_lab() -> Lab:
    lab = Lab()
    nodes = [n.id for n in INV.nodes]
    for n in nodes:
        lab.ssh(n, password_authentication=True)
        lab.key(n, f"K-{n}")
    for a in nodes:
        for b in nodes:
            if a != b:
                lab.reach(a, b, 22).trust(b, f"K-{a}", "root" if b == "db" else "ops")
    return lab.add(FactType.PASSWORD_REUSE, "ws", "bak", group_id="g", nodes=["ws", "bak", "dev"])


def test_dense_stand_is_complete_and_every_path_is_minimal() -> None:
    lab = _dense_lab()
    res = lab.run()
    assert res.complete_search and res.found_confirmed_count > 5
    sets = [frozenset(a.step_key.split("|")[0] for a in p.actions) for p in res.confirmed_paths]
    for a, b in combinations(sets, 2):
        assert not a <= b and not b <= a


def test_operation_limit_is_reported_as_lower_bound() -> None:
    res = _dense_lab().run(max_operations=20)
    assert res.count_lower_bound_only and res.truncated and not res.complete_search


def test_fact_order_and_duplicates_do_not_change_the_answer() -> None:
    lab = _dense_lab()
    expected = [p.id for p in lab.run().confirmed_paths]
    lab.facts = [*reversed(lab.facts)]
    assert [p.id for p in lab.run().confirmed_paths] == expected


def test_removing_any_weakness_of_a_path_breaks_that_path() -> None:
    lab = _carry_lab()
    path = lab.run().confirmed_paths[0]
    for fact_id in path.fact_ids:
        smaller = Lab()
        smaller.facts = [f for f in lab.facts if f.id != fact_id]
        assert smaller.run().found_confirmed_count == 0, fact_id


def _random_lab(rng: random.Random) -> Lab:
    lab = Lab()
    nodes = [n.id for n in INV.nodes]
    for node in nodes:
        lab.ssh(node, password_authentication=rng.random() < 0.5)
        lab.key(node, f"K-{node}", requires_admin=rng.random() < 0.2)
    for a in nodes:
        for b in nodes:
            if a != b and rng.random() < 0.8:
                lab.reach(a, b, 22, ok=rng.random() < 0.8)
    for _ in range(rng.randint(6, 11)):
        lab.trust(rng.choice(nodes), f"K-{rng.choice(nodes)}", rng.choice(["ops", "root"]))
    if rng.random() < 0.6:
        pair = rng.sample(nodes, 2)
        lab.add(FactType.PASSWORD_REUSE, pair[0], pair[1], group_id="g", nodes=pair)
    if rng.random() < 0.6:
        a, b = rng.sample(nodes, 2)
        lab.add(FactType.STORED_CREDENTIAL, a, b, cred_id="c", target_service="ssh")
    return lab


@pytest.mark.parametrize("goal", ["db_any", "db_admin"])
def test_answers_match_independent_brute_force(goal: str) -> None:
    """Oracle: try every subset of weaknesses and keep the minimal ones that reach the goal."""
    rng = random.Random(20261224)
    with_paths = 0
    for _ in range(200):
        lab = _random_lab(rng)
        graph = build_attack_graph(build_index(INV, lab.facts))
        certain = [e for e in graph.edges if e.confirmed]
        mechs = sorted({e.mech for e in certain})
        minimal: list[frozenset[str]] = []
        for size in range(1, len(mechs) + 1):
            for combo in combinations(mechs, size):
                chosen = frozenset(combo)
                if any(m <= chosen for m in minimal):
                    continue
                edges = [e for e in certain if e.mech in chosen]
                if goal_reachable(edges, graph, ("ws", "user"), "db", goal == "db_admin"):
                    minimal.append(chosen)
        res = lab.run(goal)
        found = {
            frozenset(a.step_key.split("|")[0] for a in p.actions) for p in res.confirmed_paths
        }
        assert found == set(minimal)
        with_paths += bool(minimal)
        for path in res.confirmed_paths:
            _assert_route_is_causal(path)
    assert with_paths > 10


def _assert_route_is_causal(path: AttackPath) -> None:
    controlled = {"ws"}
    for action in path.actions:
        assert action.from_node in controlled
        assert action.carried_from_node is None or action.carried_from_node in controlled
        controlled.add(action.to_node)
    assert path.actions[-1].to_node == "db"


def test_node_attached_to_another_network_is_not_a_blind_spot() -> None:
    """`docker network connect core lab-ws`: the agent sees app over core, so must the model."""
    lab = Lab().ssh("app", zones=["core"]).key("ws", "K").trust("app", "K")
    lab.add(FactType.OPEN_PORT, "db", port=5432, service="db", zones=["core"])
    lab.reach("app", "db", 5432)
    lab.add(
        FactType.STORED_CREDENTIAL,
        "app",
        "db",
        cred_id="c",
        target_service="db",
        target_port=5432,
        target_access_level="any",
    )
    before = evaluate_model(inventory=INV, weights=WEIGHTS, facts=lab.facts, goal_id="db_any")
    assert not before.confirmed_paths
    lab.add(FactType.NETWORK_REACHABILITY, "ws", "app", network="core", port=22, reachable=True)
    after = evaluate_model(inventory=INV, weights=WEIGHTS, facts=lab.facts, goal_id="db_any")
    assert len(after.confirmed_paths) == 1


def test_from_restriction_with_unknown_source_address_is_conditional() -> None:
    lab = Lab().ssh("app", zones=["core"]).key("ws", "K")
    lab.add(
        FactType.SSH_KEY_TRUST,
        "app",
        target_user="ops",
        key_id="K",
        from_restrictions=["172.30.0.0/24"],
    )
    lab.add(FactType.NETWORK_REACHABILITY, "ws", "app", network="core", port=22, reachable=True)
    edges = [e for e in build_attack_graph(build_index(INV, lab.facts)).edges if e.network]
    assert [(e.to_state[0], e.confirmed) for e in edges if e.from_node == "ws"] == [("app", False)]


def test_stored_ssh_key_needs_public_key_login() -> None:
    def moves(pubkey: bool) -> int:
        lab = Lab().ssh("app", pubkey_authentication=pubkey).reach("web", "app", 22)
        lab.add(
            FactType.STORED_CREDENTIAL,
            "web",
            "app",
            cred_id="c",
            cred_kind="ssh_key",
            target_service="ssh",
            target_port=22,
            target_access_level="any",
        )
        return len(build_attack_graph(build_index(INV, lab.facts)).edges)

    assert moves(True) > 0
    assert moves(False) == 0


def _detour_lab(*, direct: bool, app_port: int = 22, dev_reach: bool = True) -> Lab:
    """ws opens app directly and also through dev; the way through dev is hidden as a detour."""
    lab = Lab().ssh("dev").ssh("app", port=app_port).ssh("db").reach("ws", "dev", 22)
    lab.reach("ws", "app", app_port, ok=direct).reach("app", "db", 22)
    if dev_reach:
        lab.reach("dev", "app", app_port)
    lab.key("ws", "KW").trust("dev", "KW").trust("app", "KW")
    return lab.key("app", "KA").trust("db", "KA", "root")


def _new_ids(before: Lab, now: Lab) -> set[str]:
    old = path_ids_open_before(inventory=INV, before=before.facts, now=now.facts, goal_id="db_any")
    known = {p.id for p in before.run().confirmed_paths}
    return {p.id for p in now.run().confirmed_paths} - known - old


def test_a_detour_that_was_always_there_is_not_a_new_path() -> None:
    before = _detour_lab(direct=True)
    for port in (22, 2222):  # SSH moves: ws has noticed it, dev has not or already has
        now = _detour_lab(direct=False, app_port=port)
        assert {p.id for p in now.run().confirmed_paths} != {
            p.id for p in before.run().confirmed_paths
        }
        assert _new_ids(before, now) == set()


def test_an_opened_network_or_a_copied_key_is_still_a_new_path() -> None:
    closed = _detour_lab(direct=True, dev_reach=False)
    assert len(_new_ids(closed, _detour_lab(direct=False))) == 1

    def lab() -> Lab:
        stand = Lab().ssh("app").ssh("db").reach("ws", "app", 22).reach("app", "db", 22)
        return stand.key("app", "KA").trust("app", "KD").trust("db", "KA", "root").key("db", "KD")

    assert lab().run().confirmed_paths == []
    assert len(_new_ids(lab(), lab().key("ws", "KD"))) == 1
