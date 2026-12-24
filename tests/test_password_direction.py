"""A shared password works both ways, whatever order a person entered the nodes in."""

from __future__ import annotations

import itertools
from collections.abc import Sequence

import pytest
from test_model import _f, _load_configs

from backend.contracts import Fact, FactSource, FactType
from backend.model import evaluate_model


def _lab(accounts: dict[str, bool]) -> list[Fact]:
    """ws reaches app and bak over SSH with passwords; both of them lead to db."""
    facts: list[Fact] = []
    for node in ("app", "bak"):
        ssh = {"port": 22, "service": "ssh", "zones": ["user"], "password_authentication": True}
        facts.append(_f(f"port-{node}", FactType.OPEN_PORT, node, ssh))
        reach = {"network": "user", "port": 22, "reachable": True}
        facts.append(
            _f(f"r-ws-{node}", FactType.NETWORK_REACHABILITY, "ws", reach, target_node_id=node)
        )
        to_db = {"network": "core", "port": 5432, "reachable": True}
        facts.append(
            _f(f"r-{node}-db", FactType.NETWORK_REACHABILITY, node, to_db, target_node_id="db")
        )
        cred = {"cred_id": f"c-{node}", "target_service": "db", "target_port": 5432}
        facts.append(
            _f(
                f"cred-{node}",
                FactType.STORED_CREDENTIAL,
                node,
                cred,
                target_node_id="db",
                source=FactSource.MANUAL,
            )
        )
    listener = {"port": 5432, "service": "db", "zones": ["core"]}
    facts.append(_f("port-db", FactType.OPEN_PORT, "db", listener))
    for node, is_admin in accounts.items():
        attrs = {"user": "ops", "pwd_login": "enabled", "is_admin": is_admin}
        facts.append(_f(f"acc-{node}", FactType.LOCAL_ACCOUNT, node, attrs))
    return facts


def _group(nodes: Sequence[str], target: str | None, **extra: object) -> Fact:
    attrs = {"group_id": "g", "nodes": list(nodes), "target_user": "ops", **extra}
    return _f(
        "pwd",
        FactType.PASSWORD_REUSE,
        nodes[0],
        attrs,
        target_node_id=target,
        source=FactSource.MANUAL,
    )


def _entered(facts: list[Fact]) -> set[str]:
    inventory, weights = _load_configs()
    result = evaluate_model(inventory=inventory, weights=weights, facts=facts, goal_id="db_any")
    return {path.nodes_involved[1] for path in result.confirmed_paths}


@pytest.mark.parametrize("order", list(itertools.permutations(["ws", "app", "bak"])))
def test_named_password_opens_every_node_of_the_group(order: tuple[str, ...]) -> None:
    facts = _lab({"ws": False, "app": False, "bak": False})
    assert _entered([*facts, _group(order, order[-1])]) == {"app", "bak"}


@pytest.mark.parametrize("order", [("ws", "app"), ("app", "ws")])
def test_named_password_of_two_nodes_ignores_the_order(order: tuple[str, str]) -> None:
    facts = _lab({"ws": False, "app": False, "bak": False})
    assert _entered([*facts, _group(order, order[1])]) == {"app"}


def test_a_node_without_this_account_is_not_opened() -> None:
    facts = _lab({"ws": False, "app": False, "bak": False})
    without = [f for f in facts if f.id != "acc-app"]
    other = _f("acc-app-2", FactType.LOCAL_ACCOUNT, "app", {"user": "web", "pwd_login": "enabled"})
    assert _entered([*without, other, _group(["ws", "app", "bak"], "bak")]) == {"bak"}


def test_declared_admin_level_belongs_to_the_named_target_only() -> None:
    inventory, weights = _load_configs()
    facts = [*_lab({"ws": False, "app": False, "bak": False})]
    facts.append(_group(["ws", "app", "bak"], "bak", target_access_level="admin"))
    result = evaluate_model(inventory=inventory, weights=weights, facts=facts, goal_id="db_any")
    actions = {(a.to_node, a.action_id) for p in result.confirmed_paths for a in p.actions}
    assert ("bak", "priv_esc_with_password_reuse") in actions
    assert ("app", "ssh_with_password_reuse") in actions
