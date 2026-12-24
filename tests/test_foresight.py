"""Foresight: an imagined change must give the same answer as the same change made for real."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_actions import OPERATOR, _snapshot
from test_actions import lab as lab

from backend.api.state import AppState
from backend.contracts import (
    AgentNodeReport,
    AttackPath,
    Fact,
    FactSource,
    FactType,
    Snapshot,
    SnapshotCompleteness,
    load_catalog_config,
    load_inventory_config,
    load_weights_config,
)
from backend.model import evaluate_model
from backend.plans import (
    apply_measures_to_facts,
    find_foreseen,
    foresee,
    paths_after_change,
)
from backend.plans.foresight import Change, _digest, list_changes
from backend.snapshots import SnapshotService

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = load_inventory_config(ROOT / "config" / "inventory.yaml")
WEIGHTS = load_weights_config(ROOT / "config" / "weights.yaml")
CATALOG = load_catalog_config(ROOT / "config" / "catalog.yaml")


def _real(name: str) -> Snapshot:
    """Facts collected by the agents on the running stand."""
    raw = (ROOT / "tests" / "fixtures" / f"{name}.json").read_text(encoding="utf-8")
    return Snapshot.model_validate(json.loads(raw))


def _path_ids(snapshot: Snapshot, facts: list[Fact] | None = None) -> set[str]:
    result = evaluate_model(
        inventory=INVENTORY,
        weights=WEIGHTS,
        facts=snapshot.facts if facts is None else facts,
        goal_id=snapshot.goal_id,
    )
    return {p.id for p in result.confirmed_paths}


@pytest.fixture(scope="module")
def closed() -> Snapshot:
    return _real("stand_closed")


def test_closed_stand_lists_the_mistakes_that_reopen_it(closed: Snapshot) -> None:
    result = foresee(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=closed, measures=CATALOG.measures
    )
    assert result.closed_now
    assert result.checked_count == len(result.items) > 100
    assert result.opening_count == sum(i.verdict == "opens" for i in result.items) > 0
    opening = {i.id for i in result.items if i.verdict == "opens"}
    assert "grant_key.bak.ws.ops" in opening
    assert "allow_password.bak" in opening
    assert "open_ssh.app.user" in opening
    assert not any(i.verdict == "unclear" for i in result.items)


def test_prediction_equals_what_the_stand_showed_after_the_real_change() -> None:
    """Between these two snapshots `web` was really plugged into the network of the database."""
    before, after = _real("stand_before_web_core"), _real("stand_after_web_core")
    assert _path_ids(before) == set()
    predicted = paths_after_change(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=before, change_id="join_network.web.core"
    )
    assert predicted
    assert {p.id for p in predicted} == _path_ids(after)


def _paths(snapshot: Snapshot, facts: list[Fact] | None = None) -> list[AttackPath]:
    return evaluate_model(
        inventory=INVENTORY,
        weights=WEIGHTS,
        facts=snapshot.facts if facts is None else facts,
        goal_id=snapshot.goal_id,
    ).confirmed_paths


def test_every_verdict_matches_a_full_recalculation(closed: Snapshot) -> None:
    result = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=closed)
    verdicts = {i.id: i.verdict for i in result.items}
    for change in list_changes(INVENTORY, closed):
        opened = bool(_path_ids(closed, change.apply(list(closed.facts))))
        assert opened == (verdicts[change.id] == "opens"), change.id


def test_strengthening_counts_are_real(closed: Snapshot) -> None:
    result = foresee(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=closed, measures=CATALOG.measures
    )
    assert result.strengthening
    changes = {c.id: c for c in list_changes(INVENTORY, closed)}
    opening = [i.id for i in result.items if i.verdict == "opens"]
    measures = {m.id: m for m in CATALOG.measures}
    for hint in result.strengthening:
        assert not measures[hint.measure_id].breaks_operations
        facts = apply_measures_to_facts(closed.facts, [measures[hint.measure_id]])
        left = [c for c in opening if _path_ids(closed, changes[c].apply(list(facts)))]
        assert len(left) == hint.opening_after < result.opening_count


def test_imagining_leaves_the_snapshot_alone(closed: Snapshot) -> None:
    before = closed.model_dump_json()
    foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=closed)
    assert closed.model_dump_json() == before


def test_incomplete_data_never_promises_safety(closed: Snapshot) -> None:
    partial = closed.model_copy(update={"completeness": SnapshotCompleteness.INCOMPLETE})
    result = foresee(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=partial, measures=CATALOG.measures
    )
    assert not result.reliable
    assert not result.closed_now
    assert result.strengthening == []
    assert {i.verdict for i in result.items} == {"opens", "unclear"}


def test_api_gives_the_list_and_the_paths(lab: tuple[TestClient, AppState]) -> None:
    client, state = lab
    snapshot_id = _snapshot(client, state)
    listed = client.get(f"/api/v1/foresight/{snapshot_id}")
    assert listed.status_code == 200, listed.text
    opening = [i for i in listed.json()["items"] if i["verdict"] == "opens"]
    assert opening
    detail = client.get(f"/api/v1/foresight/{snapshot_id}/{opening[0]['id']}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["paths"][0]["nodes_involved"] == opening[0]["easiest_route"]
    assert client.get(f"/api/v1/foresight/{snapshot_id}/grant_key.nowhere").status_code == 404
    assert client.get("/api/v1/foresight/snap-none").status_code == 404
    started = client.post(
        "/api/v1/rounds", json={"baseline_snapshot_id": snapshot_id}, headers=OPERATOR
    )
    assert started.status_code == 200, started.text
    forecast = client.get(f"/api/v1/rounds/{started.json()['id']}/forecast")
    assert forecast.status_code == 200, forecast.text
    assert forecast.json()["change_id"] is None
    assert forecast.json()["opening_count"] == listed.json()["opening_count"]
    assert client.get("/api/v1/rounds/round-none/forecast").status_code == 404


def test_real_snapshots_hold_no_secrets(closed: Snapshot) -> None:
    kinds = {f.fact_type for f in closed.facts}
    assert FactType.SSH_KEY_TRUST in kinds
    assert "PRIVATE KEY" not in closed.model_dump_json()


# ------------------------------------------------------------------ the same change made for real


def _reports(snapshot: Snapshot) -> dict[str, AgentNodeReport]:
    """Reports the agents would send for this stand: the same data, before it becomes facts."""
    reports = {}
    for node in INVENTORY.nodes:
        facts = [f for f in snapshot.facts if f.source == FactSource.AUTO and f.node_id == node.id]

        def of(kind: FactType, *names: str, facts: list[Fact] = facts) -> list[dict[str, Any]]:
            return [
                {n: f.attributes[n] for n in names if n in f.attributes}
                for f in facts
                if f.fact_type == kind
            ]

        ssh = [
            f.attributes
            for f in facts
            if f.fact_type == FactType.OPEN_PORT and f.attributes["service"] == "ssh"
        ]
        reports[node.id] = AgentNodeReport.model_validate(
            {
                "node_id": node.id,
                "agent_id": node.agent_id,
                "reported_at": snapshot.completed_at,
                "listening_services": of(
                    FactType.OPEN_PORT, "port", "service", "bind_address", "zones"
                ),
                "sshd_config": {
                    "running": bool(ssh),
                    "ports": [a["port"] for a in ssh],
                    "password_authentication": ssh[0]["password_authentication"] if ssh else True,
                    "pubkey_authentication": True,
                    "permit_root_login": (
                        ssh[0]["permit_root_login"] if ssh else "prohibit-password"
                    ),
                },
                "authorized_keys": of(
                    FactType.SSH_KEY_TRUST,
                    "target_user",
                    "target_is_admin",
                    "key_id",
                    "key_comment",
                    "from_restrictions",
                    "source_path",
                ),
                "public_key_identities": of(
                    FactType.SSH_KEY_IDENTITY,
                    "user",
                    "key_id",
                    "key_comment",
                    "requires_admin",
                    "origin",
                ),
                "local_accounts": of(
                    FactType.LOCAL_ACCOUNT, "user", "is_admin", "login_shell", "pwd_login"
                ),
            }
        )
    return reports


def _collected(snapshot: Snapshot, reports: dict[str, AgentNodeReport]) -> Snapshot:
    """Snapshot of these reports; every node probes every listener it shares a network with."""
    networks = {
        n.id: set(n.app_networks) | {z for s in reports[n.id].listening_services for z in s.zones}
        for n in INVENTORY.nodes
    }
    for f in snapshot.facts:
        if f.fact_type == FactType.NETWORK_REACHABILITY and f.attributes["reachable"]:
            networks[f.node_id].add(str(f.attributes["network"]))
    for node, extra in JOINED.items():
        networks[node].add(extra)
    facts = [f for f in snapshot.facts if f.source != FactSource.AUTO]
    for node, report in reports.items():
        peers = [
            {
                "network": zone,
                "target_node": other,
                "port": svc.port,
                "service": svc.service,
                "reachable": True,
            }
            for other, known in reports.items()
            if other != node
            for svc in known.listening_services
            for zone in svc.zones
            if zone in networks[node]
        ]
        full = AgentNodeReport.model_validate({**report.model_dump(), "peer_reachability": peers})
        facts += SnapshotService.agent_report_to_facts(full, fresh=True)
    return snapshot.model_copy(update={"facts": facts})


JOINED: dict[str, str] = {}


def _manual(snapshot: Snapshot, kind: FactType, node: str, target: str, **attrs: Any) -> Fact:
    hole = kind == FactType.SIMULATED_VULN
    return Fact(
        id=f"operator-{kind.value}-{node}-{target}",
        fact_type=kind,
        node_id=node,
        target_node_id=target,
        subject="Указал владелец стенда",
        rationale="проверка",
        attributes=attrs,
        source=FactSource.MANUAL,
        is_simulation=hole,
        scenario_name="Служба без пароля" if hole else None,
        observed_at=snapshot.completed_at,
    )


def _made_for_real(snapshot: Snapshot, change: Change) -> Snapshot:
    """What the agents and the operator would report after a person did exactly this."""
    reports = {n: r.model_dump(mode="json") for n, r in _reports(snapshot).items()}
    manual: list[Fact] = []
    node, other, details = change.node_id, change.other_node_id, change.id.split(".")[2:]
    mine = reports[node]
    JOINED.clear()
    listener = {"service": "ssh", "protocol": "tcp", "bind_address": "0.0.0.0"}
    if change.kind == "grant_key":
        key = {"user": "ops", "key_id": f"SHA256:made-on-{other}", "origin": "ssh_dir"}
        reports[str(other)]["public_key_identities"].append(key)
        admin = any(a["user"] == details[1] and a["is_admin"] for a in mine["local_accounts"])
        mine["authorized_keys"].append(
            {"target_user": details[1], "key_id": key["key_id"], "target_is_admin": admin}
        )
    elif change.kind == "copy_key":
        known = {
            k["key_id"]
            for r in reports.values()
            for k in [*r["public_key_identities"], *r["authorized_keys"]]
        }
        (key_id,) = [k for k in known if _digest(k) == details[0]]
        mine["public_key_identities"].append({"user": "ops", "key_id": key_id, "origin": "ssh_dir"})
    elif change.kind == "same_password":
        group = {"group_id": "grp-real", "nodes": [node, other], "target_service": "ssh"}
        manual.append(_manual(snapshot, FactType.PASSWORD_REUSE, node, str(other), **group))
    elif change.kind == "allow_password":
        mine["sshd_config"]["password_authentication"] = True
    elif change.kind == "open_ssh":
        zones = next(n.app_networks for n in INVENTORY.nodes if n.id == node)
        old = [s for s in mine["listening_services"] if s["service"] == "ssh"]
        taken = {s["port"] for s in mine["listening_services"]} - {s["port"] for s in old}
        port = old[0]["port"] if old else 2222 if 22 in taken else 22
        mine["listening_services"] = [s for s in mine["listening_services"] if s not in old]
        zones = [z for z in zones if z == details[0] or any(z in s["zones"] for s in old)]
        mine["listening_services"].append({**listener, "port": port, "zones": zones})
        mine["sshd_config"] = {**mine["sshd_config"], "running": True, "ports": [port]}
    elif change.kind == "join_network":
        JOINED[node] = details[0]
        for svc in mine["listening_services"]:
            if svc["bind_address"] == "0.0.0.0":
                svc["zones"].append(details[0])
    elif change.kind == "save_access":
        service = "db" if details[1] == "5432" else "ssh"
        access = {"cred_id": "c", "target_service": service, "target_port": int(details[1])}
        manual.append(_manual(snapshot, FactType.STORED_CREDENTIAL, node, str(other), **access))
    else:
        assert change.kind == "vulnerable_service"
        port = 6379 if details[0] == "new" else int(details[0])
        if details[0] == "new":
            zones = next(n.app_networks for n in INVENTORY.nodes if n.id == node)
            mine["listening_services"].append(
                {**listener, "service": "redis", "port": port, "zones": zones}
            )
        hole = {"target_service": "redis", "target_port": port, "grants_access_level": "any"}
        manual.append(_manual(snapshot, FactType.SIMULATED_VULN, node, node, **hole))
    after = _collected(snapshot, {n: AgentNodeReport.model_validate(r) for n, r in reports.items()})
    return after.model_copy(update={"facts": [*after.facts, *manual]})


def _ssh_admin_on_bak(snapshot: Snapshot) -> Snapshot:
    """Somebody made `ops` an administrator of `bak` and cut `db` out of every wildcard but SSH."""
    facts = [
        f.model_copy(update={"attributes": {**f.attributes, "is_admin": True}})
        if f.fact_type == FactType.LOCAL_ACCOUNT
        and (f.node_id, f.attributes["user"]) == ("bak", "ops")
        else f
        for f in snapshot.facts
    ]
    return snapshot.model_copy(update={"facts": facts})


def _database_listens_everywhere(snapshot: Snapshot) -> Snapshot:
    """The database accepts any address and `ws` keeps access to it: only the network is missing."""
    facts = [
        f.model_copy(update={"attributes": {**f.attributes, "bind_address": "0.0.0.0"}})
        if f.fact_type == FactType.OPEN_PORT and f.node_id == "db"
        else f
        for f in snapshot.facts
    ]
    saved = {"cred_id": "ws-db", "target_service": "db", "target_port": 5432}
    facts.append(_manual(snapshot, FactType.STORED_CREDENTIAL, "ws", "db", **saved))
    return snapshot.model_copy(update={"facts": facts})


def _trusts_a_lost_key(snapshot: Snapshot) -> Snapshot:
    """`bak` trusts a key whose private half is on no node; `ops` lost its login on `dev`."""
    reports = {n: r.model_dump(mode="json") for n, r in _reports(snapshot).items()}
    reports["bak"]["authorized_keys"].append({"target_user": "ops", "key_id": "SHA256:lost"})
    for account in reports["dev"]["local_accounts"]:
        account["login_shell"] = account["user"] != "ops"
    return _collected(snapshot, {n: AgentNodeReport.model_validate(r) for n, r in reports.items()})


STANDS = {
    "closed": lambda: _real("stand_closed"),
    "open": lambda: _real("stand_after_web_core"),
    "admin": lambda: _ssh_admin_on_bak(_real("stand_closed")),
    "database": lambda: _database_listens_everywhere(_real("stand_before_web_core")),
    "lost key": lambda: _trusts_a_lost_key(_real("stand_closed")),
}


@pytest.mark.parametrize("stand", sorted(STANDS))
def test_every_verdict_equals_the_same_change_reported_by_the_agents(stand: str) -> None:
    JOINED.clear()
    before = STANDS[stand]()
    assert _path_ids(_collected(before, _reports(before))) == _path_ids(before)
    known = _path_ids(before)
    result = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=before)
    items = {i.id: i for i in result.items}
    wrong = []
    for change in list_changes(INVENTORY, before):
        real = [p for p in _paths(_made_for_real(before, change)) if p.id not in known]
        item = items[change.id]
        said = (item.verdict == "opens", item.new_paths_count, item.easiest_score)
        seen = (bool(real), len(real), real[0].complexity_score if real else None)
        if said != seen:
            wrong.append((change.id, said, seen))
    assert wrong == []


def _ids(snapshot: Snapshot) -> set[str]:
    return {c.id for c in list_changes(INVENTORY, snapshot)}


def _with_account(snapshot: Snapshot, node: str, user: str, **attrs: Any) -> Snapshot:
    facts = [
        f.model_copy(update={"attributes": {**f.attributes, **attrs}})
        if f.fact_type == FactType.LOCAL_ACCOUNT
        and (f.node_id, f.attributes["user"]) == (node, user)
        else f
        for f in snapshot.facts
    ]
    return snapshot.model_copy(update={"facts": facts})


def test_a_node_that_joins_the_user_network_brings_its_services() -> None:
    before = _database_listens_everywhere(_real("stand_before_web_core"))
    result = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=before)
    verdicts = {i.id: i.verdict for i in result.items}
    assert verdicts["join_network.db.user"] == "opens"


def test_a_key_trusted_in_advance_can_still_be_brought(closed: Snapshot) -> None:
    before = _trusts_a_lost_key(closed)
    assert f"copy_key.ws.{_digest('SHA256:lost')}" in _ids(before)
    result = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=before)
    opening = {i.id for i in result.items if i.verdict == "opens"}
    assert f"copy_key.ws.{_digest('SHA256:lost')}" in opening


def test_a_new_service_is_in_the_list(closed: Snapshot) -> None:
    result = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=closed)
    verdicts = {i.id: i.verdict for i in result.items}
    assert verdicts["vulnerable_service.bak.new"] == "opens"
    assert "vulnerable_service.ws.new" not in verdicts


def test_a_closed_account_is_not_offered_and_a_new_one_with_its_password_is(
    closed: Snapshot,
) -> None:
    assert "grant_key.bak.ws.ops" in _ids(closed)
    assert "same_password.dev.bak" not in _ids(closed) | {
        i.replace("bak.dev", "dev.bak") for i in _ids(closed)
    }
    locked = _with_account(closed, "bak", "ops", login_shell=False, pwd_login="locked")
    assert "grant_key.bak.ws.ops" not in _ids(locked)
    assert "same_password.bak.dev" in _ids(locked)


def test_saved_access_to_one_service_does_not_hide_the_other(closed: Snapshot) -> None:
    ids = _ids(closed)
    assert "save_access.app.db.5432" not in ids  # already there
    assert "save_access.app.db.22" in ids


def test_nothing_is_invented_about_a_silent_node(closed: Snapshot) -> None:
    partial = closed.model_copy(
        update={
            "completeness": SnapshotCompleteness.INCOMPLETE,
            "facts": [
                f for f in closed.facts if f.node_id != "bak" or f.source == FactSource.MANUAL
            ],
        }
    )
    assert not {i for i in _ids(partial) if i.startswith("open_ssh.bak")}
    result = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=partial)
    assert "safe" not in {i.verdict for i in result.items}


# ------------------------------------------------------------------ "this path was in our forecast"


def _foreseen(before: Snapshot, after: Snapshot) -> list[str]:
    changes, checked, opening = find_foreseen(
        inventory=INVENTORY,
        weights=WEIGHTS,
        before=before,
        after=after,
        new_path_ids=_path_ids(after) - _path_ids(before),
    )
    assert checked > opening > 0
    return [c.id for c in changes]


def test_real_change_is_found_in_the_list_made_before_it() -> None:
    before, after = _real("stand_before_web_core"), _real("stand_after_web_core")
    assert _foreseen(before, after) == ["join_network.web.core"]
    assert _foreseen(before, before) == []


@pytest.mark.parametrize("stand", sorted(STANDS))
def test_every_dangerous_change_is_recognised_when_it_happens(stand: str) -> None:
    JOINED.clear()
    before = STANDS[stand]()
    known = _path_ids(before)
    missed = []
    for change in list_changes(INVENTORY, before):
        after = _made_for_real(before, change)
        if _path_ids(after) - known:
            found = _foreseen(before, after)
            if found != [change.id]:
                missed.append((change.id, found))
    assert missed == []


def _change_reports(snapshot: Snapshot, edit: Callable[[dict[str, Any]], None]) -> Snapshot:
    JOINED.clear()
    reports = {n: r.model_dump(mode="json") for n, r in _reports(snapshot).items()}
    edit(reports)
    return _collected(snapshot, {n: AgentNodeReport.model_validate(r) for n, r in reports.items()})


def _bring(reports: dict[str, Any], node: str, key: str) -> None:
    reports[node]["public_key_identities"].append(
        {"user": "ops", "key_id": key, "origin": "ssh_dir"}
    )


def _trust(reports: dict[str, Any], node: str, user: str, key: str) -> None:
    reports[node]["authorized_keys"].append({"target_user": user, "key_id": key})


def _account(reports: dict[str, Any], node: str, user: str) -> None:
    reports[node]["local_accounts"].append({"user": user, "pwd_login": "enabled"})


JURY = "SHA256:made-by-the-jury"


def test_a_brand_new_key_still_matches_its_prediction(closed: Snapshot) -> None:
    """The jury makes its own key: the fingerprint is unknown beforehand, the route is not."""

    def edit(reports: dict[str, Any]) -> None:
        _bring(reports, "dev", JURY)
        _trust(reports, "bak", "ops", JURY)

    assert _foreseen(closed, _change_reports(closed, edit)) == ["grant_key.bak.dev.ops"]


def test_another_account_is_not_the_one_we_listed(closed: Snapshot) -> None:
    def edit(reports: dict[str, Any]) -> None:
        _bring(reports, "dev", JURY)
        _account(reports, "bak", "temp")
        _trust(reports, "bak", "temp", JURY)

    after = _change_reports(closed, edit)
    assert _path_ids(after)
    assert _foreseen(closed, after) == []

    def both(reports: dict[str, Any]) -> None:
        edit(reports)
        _trust(reports, "bak", "ops", JURY)

    assert _foreseen(closed, _change_reports(closed, both)) == []


def test_two_changes_that_work_only_together_were_not_listed(closed: Snapshot) -> None:
    """A key trusted on `web` and SSH started there: neither opens anything alone."""
    saved = _manual(
        closed,
        FactType.STORED_CREDENTIAL,
        "web",
        "bak",
        cred_id="web-bak",
        target_service="ssh",
        target_port=22,
    )
    before = closed.model_copy(update={"facts": [*closed.facts, saved]})

    def edit(reports: dict[str, Any]) -> None:
        _trust(reports, "web", "ops", _key_of(before, "ws"))
        reports["web"]["listening_services"] = [
            s for s in reports["web"]["listening_services"] if s["port"] != 8080
        ]
        reports["web"]["listening_services"].append(
            {"port": 22, "service": "ssh", "bind_address": "0.0.0.0", "zones": ["user"]}
        )
        reports["web"]["sshd_config"] = {
            "running": True,
            "ports": [22],
            "password_authentication": False,
            "pubkey_authentication": True,
            "permit_root_login": "no",
        }

    after = _change_reports(before, edit)
    assert _path_ids(after) - _path_ids(before)
    assert _foreseen(before, after) == []


def _key_of(snapshot: Snapshot, node: str) -> str:
    return next(
        str(f.attributes["key_id"])
        for f in snapshot.facts
        if f.fact_type == FactType.SSH_KEY_IDENTITY and f.node_id == node
    )


def test_two_listed_changes_at_once_are_both_named(closed: Snapshot) -> None:
    def edit(reports: dict[str, Any]) -> None:
        _bring(reports, "dev", JURY)
        _trust(reports, "bak", "ops", JURY)
        _trust(reports, "bak", "ops", _key_of(closed, "ws"))

    found = _foreseen(closed, _change_reports(closed, edit))
    assert sorted(found) == ["grant_key.bak.dev.ops", "grant_key.bak.ws.ops"]


def test_harmless_changes_do_not_spoil_the_match(closed: Snapshot) -> None:
    def edit(reports: dict[str, Any]) -> None:
        _trust(reports, "bak", "ops", _key_of(closed, "ws"))
        _account(reports, "app", "temp")
        _bring(reports, "app", JURY)

    assert _foreseen(closed, _change_reports(closed, edit)) == ["grant_key.bak.ws.ops"]


def test_the_same_route_by_another_key_is_named_after_the_real_change(closed: Snapshot) -> None:
    """A stranger's key trusted earlier comes to `dev`: nobody granted anything in the round."""
    before = _change_reports(closed, lambda r: _trust(r, "bak", "ops", "SHA256:lost"))
    after = _change_reports(before, lambda r: _bring(r, "dev", "SHA256:lost"))
    assert _foreseen(before, after) == [f"copy_key.dev.{_digest('SHA256:lost')}"]


def test_a_new_account_with_a_known_password_matches(closed: Snapshot) -> None:
    before = _change_reports(
        closed, lambda r: r["bak"]["sshd_config"].update(password_authentication=True)
    )
    off = [f for f in before.facts if f.fact_type != FactType.PASSWORD_REUSE]
    before = before.model_copy(update={"facts": off})
    assert _path_ids(before) == set()
    after = _change_reports(before, lambda r: _account(r, "bak", "temp"))
    group = _manual(
        closed,
        FactType.PASSWORD_REUSE,
        "bak",
        "dev",
        group_id="grp-temp",
        target_user="temp",
        nodes=["bak", "dev"],
    )
    after = after.model_copy(update={"facts": [*after.facts, group]})
    assert _path_ids(after)
    assert _foreseen(before, after) == ["same_password.bak.dev"]


def test_a_grown_stand_is_still_answered_quickly(closed: Snapshot) -> None:
    def edit(reports: dict[str, Any]) -> None:
        names = ["web", "dev", "app", "bak", "db"]
        for i in range(8):
            _bring(reports, names[i % 5], f"SHA256:grown{i}")
            _trust(reports, names[(i * 2 + 1) % 5], "ops", f"SHA256:grown{i}")

    grown = _change_reports(closed, edit)
    started = time.monotonic()
    result = foresee(
        inventory=INVENTORY, weights=WEIGHTS, snapshot=grown, measures=CATALOG.measures
    )
    assert result.checked_count > 150
    assert time.monotonic() - started < 20  # about 2 s on a laptop, CI machines are slower
