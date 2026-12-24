"""Decoy keys: a key that opens nothing, and an alarm when somebody touches it."""

from __future__ import annotations

import contextlib
import importlib.util
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_actions import OPERATOR, TOKENS, _run_everything, _snapshot, _start
from test_actions import lab as lab

from backend.api.state import AppState
from backend.contracts import AgentNodeReport, utc_now
from backend.plans import foresee

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("lab_agent_decoy", ROOT / "lab/agent/agent.py")
assert _spec and _spec.loader
agent: Any = importlib.util.module_from_spec(_spec)
import sys  # noqa: E402

sys.modules[_spec.name] = agent
_spec.loader.exec_module(agent)

DECOY = "SHA256:" + "D" * 43
OTHER = "SHA256:" + "O" * 43
FAILED = "Failed publickey for {user} from {ip} port 40112 ssh2: ED25519 {key}\n"


def _refused(user: str = "root", ip: str = "172.30.0.14", key: str = DECOY) -> str:
    return FAILED.format(user=user, ip=ip, key=key)


# ------------------------------------------------------------------ the node reads its journal


def test_journal_counts_only_refused_keys(tmp_path: Path) -> None:
    journal = tmp_path / "sshd.log"
    journal.write_text(
        "Server listening on 0.0.0.0 port 22.\n"
        'Connection from 172.30.0.14 port 1 on 172.30.0.16 port 22 rdomain ""\n'
        + _refused()
        + _refused()
        + _refused(user="ops", key=OTHER)
        + "Failed password for ops from 172.30.0.14 port 2 ssh2\n",
        encoding="utf-8",
    )
    log = agent.RejectedKeyLog(journal)
    assert log.report() == [
        {"key_id": DECOY, "user": "root", "source_ip": "172.30.0.14", "count": 2},
        {"key_id": OTHER, "user": "ops", "source_ip": "172.30.0.14", "count": 1},
    ]


def test_probes_of_neighbours_do_not_look_like_news(tmp_path: Path) -> None:
    """Otherwise every probe would wake the probed node, and its report would wake the rest."""
    journal = tmp_path / "sshd.log"
    journal.write_text(_refused(), encoding="utf-8")
    log = agent.RejectedKeyLog(journal)
    before = log.refresh()
    with journal.open("a", encoding="utf-8") as fh:
        fh.write("Connection from 172.30.0.14 port 9 on 172.30.0.16 port 22\n" * 50)
    assert log.refresh() == before
    with journal.open("a", encoding="utf-8") as fh:
        fh.write(_refused()[:40])
    assert log.refresh() == before  # half a line is not a line yet
    with journal.open("a", encoding="utf-8") as fh:
        fh.write(_refused()[40:])
    assert log.refresh() != before


def test_journal_from_an_intruder_cannot_smuggle_text(tmp_path: Path) -> None:
    journal = tmp_path / "sshd.log"
    journal.write_bytes(
        _refused(user="<script>alert(1)</script>").encode() + b"\xff\xfe broken\n" + b"x" * 9000
    )
    (entry,) = agent.RejectedKeyLog(journal).report()
    assert entry["user"] == "?"
    assert agent.RejectedKeyLog(tmp_path / "absent").report() == []


def test_recreated_journal_is_read_from_the_start(tmp_path: Path) -> None:
    journal = tmp_path / "sshd.log"
    journal.write_text("noise\n" * 100 + _refused(), encoding="utf-8")
    log = agent.RejectedKeyLog(journal)
    log.refresh()
    journal.write_text(_refused(), encoding="utf-8")
    assert log.report()[0]["count"] == 2


@pytest.mark.parametrize("args", [["plant-decoy"], ["remove-decoy"]])
def test_node_runs_decoy_commands_from_its_allowlist(
    args: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    ran: list[Any] = []

    def fake_run(command: Any, **_kwargs: Any) -> Any:
        ran.append(command)
        raise OSError

    monkeypatch.setattr(agent.subprocess, "run", fake_run)
    monkeypatch.setattr(agent.subprocess, "Popen", fake_run)
    task = {"id": "t", "tool": "remediate", "args": args}
    with contextlib.suppress(OSError):
        agent.run_task(task)
    assert ran and list(ran[0])[-1] == args[0]
    ran.clear()
    agent.run_task({**task, "args": [*args, "/etc"]})
    assert ran == []


def test_long_journal_is_read_whole_after_a_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A partial count looks like a recreated node, and the same attempts are counted twice."""
    monkeypatch.setattr(agent, "MAX_SSHD_LOG_CHUNK", 64)
    journal = tmp_path / "sshd.log"
    journal.write_text((_refused() + "Connection from 172.30.0.14\n" * 9) * 5, encoding="utf-8")
    assert agent.RejectedKeyLog(journal).report()[0]["count"] == 5


def test_storm_of_other_keys_does_not_hide_the_decoy(tmp_path: Path) -> None:
    journal = tmp_path / "sshd.log"
    storm = [f"SHA256:{i:043d}" for i in range(agent.MAX_REJECTED_KEYS + 50)]
    journal.write_text("".join(_refused(key=k) for k in storm), encoding="utf-8")
    log = agent.RejectedKeyLog(journal)
    log.refresh()
    with journal.open("a", encoding="utf-8") as fh:
        fh.write(_refused())
    report = log.report()
    assert len(report) == agent.MAX_REJECTED_KEYS
    assert DECOY in {entry["key_id"] for entry in report}
    _report("db", keys=[], rejected=report)  # the service accepts a list this long


def test_replaced_journal_is_noticed_even_when_it_is_longer(tmp_path: Path) -> None:
    journal = tmp_path / "sshd.log"
    journal.write_text(_refused(), encoding="utf-8")
    log = agent.RejectedKeyLog(journal)
    log.refresh()
    fresh = tmp_path / "new.log"
    fresh.write_text(_refused() + "noise\n" * 100, encoding="utf-8")
    fresh.replace(journal)
    assert log.report()[0]["count"] == 2


def test_key_planted_while_the_report_is_collected_is_a_decoy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marks = iter([set(), set(), {DECOY}])  # the mark appears between two readings
    monkeypatch.setattr(agent, "_lab_label_ids", lambda _path: next(marks, {DECOY}))
    found = {"user": "ops", "key_id": DECOY, "requires_admin": False, "origin": "ssh_dir"}
    monkeypatch.setattr(agent, "_collect_ssh_dir_keys", lambda _account: [dict(found)])
    (item,) = agent.collect_public_key_identities(tmp_path, [None])
    assert item["origin"] == "decoy"


# ------------------------------------------------------------------ the service raises an alarm


def _report(node: str, *, keys: list[dict[str, Any]], rejected: list[dict[str, Any]]) -> Any:
    return AgentNodeReport.model_validate(
        {
            "node_id": node,
            "agent_id": f"agent-{node}",
            "reported_at": utc_now().isoformat(),
            "public_key_identities": keys,
            "rejected_keys": rejected,
        }
    )


def _key(origin: str, key: str = DECOY) -> dict[str, Any]:
    return {"user": "ops", "key_id": key, "origin": origin}


def _hit(count: int, key: str = DECOY) -> dict[str, Any]:
    return {"key_id": key, "user": "root", "source_ip": "172.30.0.14", "count": count}


def test_attempt_with_the_decoy_raises_one_growing_alarm(
    lab: tuple[TestClient, AppState],
) -> None:
    _, state = lab
    watch = state.decoys
    watch.observe(_report("app", keys=[_key("decoy")], rejected=[]))
    assert watch.state().planted_node_ids == ["app"]
    watch.observe(_report("db", keys=[], rejected=[_hit(1), _hit(4, OTHER)]))
    watch.observe(_report("db", keys=[], rejected=[_hit(1), _hit(4, OTHER)]))
    (alarm,) = watch.state().alarms
    assert (alarm.kind, alarm.decoy_node_id, alarm.seen_node_id) == ("used", "app", "db")
    assert (alarm.source_node_id, alarm.user, alarm.attempts) == ("app", "root", 1)
    watch.observe(_report("db", keys=[], rejected=[_hit(3)]))
    assert [a.attempts for a in watch.state().alarms] == [3]
    watch.observe(_report("db", keys=[], rejected=[_hit(1)]))  # the node was recreated
    assert [a.attempts for a in watch.state().alarms] == [4]


def test_copied_decoy_raises_an_alarm_and_survives_a_restart(
    lab: tuple[TestClient, AppState],
) -> None:
    from backend.api.decoys import DecoyWatch

    _, state = lab
    state.decoys.observe(_report("app", keys=[_key("decoy")], rejected=[]))
    state.decoys.observe(_report("ws", keys=[_key("ssh_dir")], rejected=[]))
    state.decoys.observe(_report("ws", keys=[_key("ssh_dir", OTHER)], rejected=[]))
    again = DecoyWatch(state.db, state.inventory).state()
    assert [(a.kind, a.seen_node_id) for a in again.alarms] == [("copied", "ws")]
    # Removing the decoy keeps the evidence, a new decoy starts a new history.
    state.decoys.observe(_report("app", keys=[], rejected=[]))
    assert state.decoys.state().planted_node_ids == []
    assert len(state.decoys.state().alarms) == 1
    state.decoys.observe(_report("app", keys=[_key("decoy", OTHER)], rejected=[]))
    assert state.decoys.state().alarms == []


def test_screen_can_plant_and_remove_a_decoy(lab: tuple[TestClient, AppState]) -> None:
    client, _ = lab
    body = {"kind": "decoy", "target_ids": ["app"]}
    assert client.post("/api/v1/actions", json=body).status_code == 403
    refused = client.post(
        "/api/v1/actions", json={**body, "target_ids": ["nowhere"]}, headers=OPERATOR
    )
    assert refused.status_code == 400
    started = client.post("/api/v1/actions", json=body, headers=OPERATOR)
    assert started.status_code == 200, started.text
    tasks = client.get(
        "/api/v1/agent/tasks", params={"node_id": "app"}, headers={"X-Agent-Token": TOKENS["app"]}
    )
    assert [t["args"] for t in tasks.json()["tasks"]] == [["plant-decoy"]], tasks.text
    assert client.get("/api/v1/lab").json()["decoys"] == {"planted_node_ids": [], "alarms": []}


def _watch(state: AppState) -> Any:
    state.decoys.observe(_report("app", keys=[_key("decoy")], rejected=[]))
    return state.decoys


def _seen(watch: Any) -> list[tuple[str, str, int]]:
    return [(a.kind, a.seen_node_id, a.attempts) for a in watch.state().alarms]


def test_attempt_after_the_node_was_recreated_is_not_lost(
    lab: tuple[TestClient, AppState],
) -> None:
    watch = _watch(lab[1])
    watch.observe(_report("db", keys=[], rejected=[_hit(2)]))
    watch.observe(_report("db", keys=[], rejected=[]))  # a new container, an empty journal
    watch.observe(_report("db", keys=[], rejected=[_hit(2)]))
    assert _seen(watch) == [("used", "db", 4)]


def test_late_report_does_not_repeat_the_alarm(lab: tuple[TestClient, AppState]) -> None:
    watch = _watch(lab[1])
    late = _report("db", keys=[], rejected=[_hit(3)])
    newest = _report("db", keys=[], rejected=[_hit(5)])
    watch.observe(newest)
    watch.observe(late)
    watch.observe(_report("db", keys=[], rejected=[_hit(5)]))
    assert _seen(watch) == [("used", "db", 5)]


def test_decoy_that_vanished_for_a_moment_keeps_its_alarms(
    lab: tuple[TestClient, AppState],
) -> None:
    watch = _watch(lab[1])
    watch.observe(_report("db", keys=[], rejected=[_hit(2)]))
    watch.observe(_report("app", keys=[], rejected=[]))
    watch.observe(_report("app", keys=[_key("decoy")], rejected=[]))
    assert _seen(watch) == [("used", "db", 2)]
    watch.observe(_report("db", keys=[], rejected=[_hit(2)]))
    assert _seen(watch) == [("used", "db", 2)]


def test_key_stolen_before_the_replanting_still_raises_the_alarm(
    lab: tuple[TestClient, AppState],
) -> None:
    watch = _watch(lab[1])
    watch.observe(_report("ws", keys=[_key("ssh_dir")], rejected=[]))
    watch.observe(_report("db", keys=[], rejected=[_hit(1)]))
    watch.observe(_report("app", keys=[], rejected=[]))
    watch.observe(_report("app", keys=[_key("decoy", OTHER)], rejected=[]))
    # What was already known does not come back by itself...
    watch.observe(_report("ws", keys=[_key("ssh_dir")], rejected=[]))
    watch.observe(_report("db", keys=[], rejected=[_hit(1)]))
    assert _seen(watch) == []
    # ...but the stolen key is still a decoy.
    watch.observe(_report("db", keys=[], rejected=[_hit(2)]))
    assert _seen(watch) == [("used", "db", 1)]


def test_second_theft_is_news(lab: tuple[TestClient, AppState]) -> None:
    watch = _watch(lab[1])
    watch.observe(_report("ws", keys=[_key("ssh_dir")], rejected=[]))
    (first,) = watch.state().alarms
    watch.observe(_report("ws", keys=[_key("ssh_dir")], rejected=[]))
    assert watch.state().alarms == [first]
    watch.observe(_report("ws", keys=[], rejected=[]))
    watch.observe(_report("ws", keys=[_key("ssh_dir")], rejected=[]))
    (again,) = watch.state().alarms
    assert (again.id, again.first_at) == (first.id, first.first_at)
    assert again.last_at > first.last_at and again.attempts == first.attempts + 1


def test_another_node_cannot_claim_the_decoy_as_its_own(
    lab: tuple[TestClient, AppState],
) -> None:
    watch = _watch(lab[1])
    watch.observe(_report("dev", keys=[_key("decoy")], rejected=[]))
    assert watch.state().planted_node_ids == ["app"]
    assert _seen(watch) == [("copied", "dev", 0)]
    watch.observe(_report("app", keys=[_key("decoy")], rejected=[]))
    assert _seen(watch) == [("copied", "dev", 0)]


def test_working_key_declared_a_decoy_raises_nothing(lab: tuple[TestClient, AppState]) -> None:
    client, state = lab
    _snapshot(client, state)
    reports = state.db.get_latest_agent_reports()
    trusted = next(k.key_id for r in reports.values() for k in r.report.authorized_keys)
    watch = state.decoys
    watch.observe(_report("dev", keys=[_key("decoy", trusted)], rejected=[]))
    assert watch.state().planted_node_ids == []
    watch.observe(_report("ws", keys=[_key("lab_label", trusted)], rejected=[]))
    assert watch.state().alarms == []


def test_two_decoys_live_separately(lab: tuple[TestClient, AppState]) -> None:
    watch = _watch(lab[1])
    watch.observe(_report("bak", keys=[_key("decoy", OTHER)], rejected=[]))
    watch.observe(_report("db", keys=[], rejected=[_hit(1), _hit(2, OTHER)]))
    assert {(a.decoy_node_id, a.attempts) for a in watch.state().alarms} == {("app", 1), ("bak", 2)}
    watch.observe(_report("bak", keys=[_key("decoy", "SHA256:" + "N" * 43)], rejected=[]))
    assert [a.decoy_node_id for a in watch.state().alarms] == ["app"]


def test_storm_of_names_stays_readable_and_loses_nothing(
    lab: tuple[TestClient, AppState],
) -> None:
    watch = _watch(lab[1])
    watch.observe(_report("ws", keys=[_key("ssh_dir")], rejected=[]))
    storm = [{**_hit(1), "user": f"user{i}"} for i in range(150)]
    for _ in range(3):
        watch.observe(_report("db", keys=[], rejected=storm))
    alarms = watch.state().alarms
    assert len(alarms) < 10
    assert sum(a.attempts for a in alarms) == 150
    assert "copied" in {a.kind for a in alarms}


def test_made_up_fingerprint_raises_nothing(lab: tuple[TestClient, AppState]) -> None:
    watch = _watch(lab[1])
    watch.observe(_report("db", keys=[], rejected=[_hit(9, "SHA256:" + "Z" * 43)]))
    assert watch.state().alarms == []


def test_restoring_the_stand_removes_a_decoy_planted_by_hand(
    lab: tuple[TestClient, AppState],
) -> None:
    client, state = lab
    state.decoys.observe(_report("ws", keys=[_key("decoy")], rejected=[]))
    assert _start(client, "restore").status_code == 200
    assert ("ws", ["remove-decoy"]) in _run_everything(client)


def test_decoy_does_not_make_the_plan_or_the_round_look_changed() -> None:
    from test_foresight import _real

    from backend.contracts import FactType
    from backend.snapshots.diff import diff_facts, facts_fingerprint

    closed = _real("stand_closed")
    key = next(f for f in closed.facts if f.fact_type == FactType.SSH_KEY_IDENTITY)
    planted = key.model_copy(
        update={"id": "decoy", "attributes": {**key.attributes, "key_id": DECOY, "origin": "decoy"}}
    )
    after = [*closed.facts, planted]
    assert facts_fingerprint(after) == facts_fingerprint(closed.facts)
    assert diff_facts(closed.facts, after).changes == []


# ------------------------------------------------------------------ the model stays honest


def test_place_for_the_decoy_comes_from_the_forecast() -> None:
    from test_foresight import INVENTORY, WEIGHTS, _real

    closed = _real("stand_closed")
    result = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=closed)
    counts = {c.node_id: c.changes_count for c in result.chokepoints}
    assert not {"ws", "db"} & set(counts)
    assert result.chokepoints[0].changes_count == max(counts.values()) <= result.opening_count


def test_decoy_opens_nothing_and_adds_no_imagined_copies() -> None:
    from test_foresight import INVENTORY, WEIGHTS, _paths, _real

    from backend.contracts import Fact, FactSource, FactType

    closed = _real("stand_closed")
    moment: datetime = closed.completed_at
    decoy = Fact(
        id="decoy",
        fact_type=FactType.SSH_KEY_IDENTITY,
        node_id="app",
        subject="приманка",
        rationale="проверка",
        attributes={"user": "ops", "key_id": DECOY, "origin": "decoy", "requires_admin": False},
        source=FactSource.AUTO,
        observed_at=moment,
    )
    with_decoy = closed.model_copy(update={"facts": [*closed.facts, decoy]})
    assert _paths(with_decoy) == []
    before = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=closed)
    after = foresee(inventory=INVENTORY, weights=WEIGHTS, snapshot=with_decoy)
    assert [i.id for i in after.items] == [i.id for i in before.items]
