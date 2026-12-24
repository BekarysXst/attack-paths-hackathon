"""Decoy keys: a key that opens nothing, and an alarm when somebody touches it."""

from __future__ import annotations

import contextlib
import importlib.util
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_actions import OPERATOR, TOKENS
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
