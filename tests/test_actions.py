"""Operator actions from the screen: who may start them, what a node accepts, how they end."""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_agent import agent
from test_api import ROOT_DIR, MockOpsRunner

from backend.api import ApiSettings, create_app
from backend.api.actions import WEAKNESSES, ActionService, parse_measure_command
from backend.api.state import AppState
from backend.contracts import load_catalog_config, utc_now
from backend.plans import derive_measures

CODE = "test-operator-code"
NODES = ("ws", "web", "dev", "app", "bak", "db")
TOKENS = {n: f"token-of-{n}" for n in NODES}
ON = ApiSettings(report_wait_sec=0, operator_code=CODE, agent_tokens=TOKENS, ui_actions=True)
OPERATOR = {"X-Role": "operator", "X-Operator-Code": CODE}
PUBLIC_KEY = f"ssh-ed25519 {'A' * 68} jury-copied-key"
JsonDict = dict[str, Any]


@pytest.fixture()
def lab(tmp_path: Path) -> Iterator[tuple[TestClient, AppState]]:
    app = create_app(db_path=tmp_path / "a.sqlite3", ops_runner=MockOpsRunner(), settings=ON)
    with TestClient(app) as client:
        yield client, app.state.ctx


def _start(client: TestClient, kind: str, *targets: str, **extra: Any) -> Any:
    body = {"kind": kind, "target_ids": list(targets), **extra}
    return client.post("/api/v1/actions", json=body, headers=OPERATOR)


def _tasks(client: TestClient, node: str) -> list[JsonDict]:
    resp = client.get(
        "/api/v1/agent/tasks", params={"node_id": node}, headers={"X-Agent-Token": TOKENS[node]}
    )
    assert resp.status_code == 200, resp.text
    tasks: list[JsonDict] = resp.json()["tasks"]
    return tasks


def _answer(
    client: TestClient, node: str, task: JsonDict, ok: bool = True, output: str = ""
) -> bool:
    resp = client.post(
        "/api/v1/agent/tasks/result",
        json={"node_id": node, "task_id": task["id"], "ok": ok, "output": output},
        headers={"X-Agent-Token": TOKENS[node]},
    )
    assert resp.status_code == 200, resp.text
    return bool(resp.json()["accepted"])


def _run_everything(client: TestClient) -> list[tuple[str, list[str]]]:
    """Play all nodes until nothing is left; every command must pass the agent allowlist."""
    ran: list[tuple[str, list[str]]] = []
    for _ in range(5):
        batch = [(node, task) for node in NODES for task in _tasks(client, node)]
        for node, task in batch:
            assert agent.task_argv(task) is not None, task
            output = PUBLIC_KEY if task["args"] == ["apply", "copy-key-source"] else ""
            assert _answer(client, node, task, output=output)
            ran.append((node, task["args"]))
        if not batch:
            break
    return ran


def _latest(client: TestClient) -> JsonDict:
    item: JsonDict = client.get("/api/v1/actions").json()["items"][0]
    return item


def _snapshot(client: TestClient, state: AppState) -> str:
    from test_api import _push_baseline_six_nodes

    original = client.post

    def post_with_token(url: str, **kwargs: Any) -> Any:
        node = kwargs.get("json", {}).get("node_id")
        kwargs["headers"] = {**(kwargs.get("headers") or {}), "X-Agent-Token": TOKENS[node]}
        return original(url, **kwargs)

    client.post = post_with_token  # type: ignore[method-assign]
    try:
        _push_baseline_six_nodes(client, state.inventory)
    finally:
        client.post = original  # type: ignore[method-assign]
    check = client.post("/api/v1/checks", json={"goal_id": "db_any"}, headers=OPERATOR).json()
    for _ in range(200):
        current = client.get(f"/api/v1/checks/{check['id']}").json()
        if current["status"] == "completed":
            return str(current["snapshot_id"])
    raise AssertionError("check did not finish")


# ---------------------------------------------------------------- who may start


def test_only_the_operator_starts_actions(lab: tuple[TestClient, AppState]) -> None:
    client, _ = lab
    body = {"kind": "weakness", "target_ids": ["trust-key"]}
    assert client.post("/api/v1/actions", json=body).status_code == 403
    for headers in ({"X-Role": "operator"}, {**OPERATOR, "X-Operator-Code": "000000"}):
        assert client.post("/api/v1/actions", json=body, headers=headers).status_code == 403
    assert client.get("/api/v1/actions").json()["items"] == []
    assert _tasks(client, "bak") == []


@pytest.mark.parametrize(
    "off",
    [
        {"ui_actions": False},
        {"agent_tokens": None},
        {"operator_code": None},
    ],
)
def test_actions_stay_off_without_every_protection(tmp_path: Path, off: JsonDict) -> None:
    settings = ApiSettings(
        **{
            "report_wait_sec": 0,
            "operator_code": CODE,
            "agent_tokens": TOKENS,
            "ui_actions": True,
            **off,
        }
    )
    app = create_app(db_path=tmp_path / "a.sqlite3", ops_runner=MockOpsRunner(), settings=settings)
    with TestClient(app) as client:
        assert client.get("/api/v1/actions").json()["enabled"] is False
        assert _start(client, "weakness", "trust-key").status_code == 403
        assert _start(client, "restore").status_code == 403


def test_the_open_role_keeps_the_buttons(tmp_path: Path) -> None:
    settings = ApiSettings.from_env(
        {
            "OPERATOR_OPEN": "true",
            "OPERATOR_CODE": CODE,
            "UI_ACTIONS": "true",
            "AGENT_TOKENS": ",".join(f"{node}={token}" for node, token in TOKENS.items()),
            "REPORT_WAIT_SEC": "0",
        }
    )
    app = create_app(db_path=tmp_path / "a.sqlite3", ops_runner=MockOpsRunner(), settings=settings)
    with TestClient(app) as client:
        assert client.get("/api/v1/actions").json()["enabled"] is True
        body = {"kind": "weakness", "target_ids": ["trust-key"]}
        assert client.post("/api/v1/actions", json=body).status_code == 403
        opened = client.post("/api/v1/actions", json=body, headers={"X-Role": "operator"})
        assert opened.status_code in (200, 201, 202), opened.text


def test_a_command_cannot_be_sent_from_the_browser(lab: tuple[TestClient, AppState]) -> None:
    client, _ = lab
    for extra in ({"command": "id"}, {"args": ["id"]}, {"node_id": "db"}):
        assert _start(client, "weakness", "trust-key", **extra).status_code == 422
    for target in ("trust-key; id", "../../bin/sh", "copy-key-source", "$(id)"):
        resp = _start(client, "weakness", target)
        assert resp.status_code == 400
        assert target not in resp.text


# ---------------------------------------------------------------- node side


def test_a_node_gets_only_its_own_tasks_and_only_once(lab: tuple[TestClient, AppState]) -> None:
    client, _ = lab
    assert _start(client, "weakness", "trust-key").status_code == 200
    params = {"node_id": "bak"}
    for headers in ({}, {"X-Agent-Token": TOKENS["ws"]}):
        assert client.get("/api/v1/agent/tasks", params=params, headers=headers).status_code == 401
    assert _tasks(client, "ws") == []
    (task,) = _tasks(client, "bak")
    assert _tasks(client, "bak") == [], "handed out once"
    assert _answer(client, "ws", task) is False, "another node cannot answer for bak"
    assert _answer(client, "bak", task) is True
    assert _latest(client)["status"] == "done"
    assert _answer(client, "bak", task) is False, "a repeated answer changes nothing"


@pytest.mark.parametrize(
    "task",
    [
        {"tool": "sh", "args": ["-c", "id"]},
        {"tool": "remediate", "args": []},
        {"tool": "remediate", "args": ["restrict-ssh-user", "extra"]},
        {"tool": "remediate", "args": ["lock-account", "ops; id"]},
        {"tool": "remediate", "args": ["lock-account", "ops\n"]},
        {"tool": "remediate", "args": ["restrict-ssh", "mgmt"]},
        {"tool": "remediate", "args": ["revoke-key", "ops", "SHA256:short"]},
        {"tool": "remediate", "args": "restrict-ssh-user"},
        {"tool": "weakness", "args": ["apply", "unknown"]},
        {"tool": "weakness", "args": ["apply", "copy-key-target", "ssh-rsa", "A" * 68, "x"]},
        {"tool": ["remediate"], "args": ["restrict-ssh-user"]},
        "restrict-ssh-user",
        None,
    ],
)
def test_the_agent_refuses_everything_outside_its_list(
    task: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("must not be started")

    monkeypatch.setattr(agent.subprocess, "run", never)
    ok, message = agent.run_task(task)
    assert ok is False
    assert "белый список" in message


def test_the_agent_runs_without_a_shell_and_hides_its_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: JsonDict = {}

    def fake(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.update(argv=argv, **kwargs)
        return subprocess.CompletedProcess(argv, 0, "first\nlast\n", "")

    monkeypatch.setenv("AGENT_TOKEN", "secret-token")
    monkeypatch.setattr(agent.subprocess, "run", fake)
    result = agent.run_task({"tool": "remediate", "args": ["restrict-ssh-user"]})
    assert result == (True, "last")
    assert seen["argv"] == ["/usr/local/bin/lab-remediate.sh", "restrict-ssh-user"]
    assert "shell" not in seen
    assert set(seen["env"]) == {"PATH"}


def test_the_worker_survives_failures_and_reports_again() -> None:
    sent: list[tuple[str, bool, str]] = []
    answers = iter([False, True])

    def report(task_id: str, ok: bool, output: str) -> bool:
        sent.append((task_id, ok, output))
        return next(answers)

    worker = agent.TaskWorker(
        fetch=lambda: [{"id": "t1"}, "broken"],
        report=report,
        run=lambda _task: (True, "out"),
        sleep=lambda _sec: None,
    )
    assert worker.step() == agent.TASK_POLL_SEC
    assert sent == [("t1", True, "out")] * 2
    worker.fetch = lambda: None
    assert worker.step() == agent.RETRY_AFTER_FAILURE_SEC


# ---------------------------------------------------------------- measures


def test_plan_runs_from_the_screen_and_can_be_undone(lab: tuple[TestClient, AppState]) -> None:
    client, state = lab
    snapshot_id = _snapshot(client, state)
    resp = _start(client, "measure", "M-01", "M-03", snapshot_id=snapshot_id)
    assert resp.status_code == 200, resp.text
    assert resp.json()["node_ids"] == ["app", "bak"]
    assert _start(client, "weakness", "trust-key").status_code == 409, "one at a time"
    assert _run_everything(client) == [
        ("app", ["restrict-ssh-user"]),
        ("bak", ["disable-ssh-password-auth"]),
    ]
    done = _latest(client)
    assert (done["status"], done["can_undo"]) == ("done", True)

    assert _start(client, "undo", done["id"]).status_code == 200
    assert _run_everything(client) == [
        ("app", ["restore-ssh-user"]),
        ("bak", ["enable-ssh-password-auth"]),
    ]
    first = client.get("/api/v1/actions").json()["items"][1]
    assert (first["undone"], first["can_undo"]) == (True, False)
    assert _start(client, "undo", done["id"]).status_code == 409


def test_harmful_unknown_and_outdated_measures_are_refused(
    lab: tuple[TestClient, AppState],
) -> None:
    client, state = lab
    snapshot_id = _snapshot(client, state)
    for bad in ("M-08-BAD-DB", "M-09-BAD-BAK", "M-10-BAD-OBS"):
        assert _start(client, "measure", bad, snapshot_id=snapshot_id).status_code == 409
        assert _start(client, "measure", "M-01", bad, snapshot_id=snapshot_id).status_code == 409
    assert _start(client, "measure", "M-99", snapshot_id=snapshot_id).status_code == 400
    assert _start(client, "measure", "M-01").status_code == 400
    assert _start(client, "measure", "M-01", snapshot_id="snap-none").status_code == 404
    assert client.get("/api/v1/actions").json()["items"] == []


def test_a_measure_without_approval_needs_an_explicit_yes(
    lab: tuple[TestClient, AppState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, state = lab
    snapshot_id = _snapshot(client, state)
    approved = next(m for m in state.catalog.measures if m.id == "M-03")
    measure = approved.model_copy(update={"id": "N-PWD-BAK-0001", "needs_owner_approval": True})
    monkeypatch.setattr("backend.api.routes.derive_measures", lambda *_args: [measure])
    refused = _start(client, "measure", measure.id, snapshot_id=snapshot_id)
    assert refused.status_code == 409
    allowed = _start(client, "measure", measure.id, snapshot_id=snapshot_id, owner_approved=True)
    assert allowed.status_code == 200, allowed.text


def test_every_useful_measure_has_an_allowed_command(lab: tuple[TestClient, AppState]) -> None:
    client, state = lab
    snapshot = state.db.get_snapshot(_snapshot(client, state))
    assert snapshot is not None
    measures = [
        *load_catalog_config(ROOT_DIR / "config" / "catalog.yaml").measures,
        *derive_measures(state.inventory, state.catalog, snapshot.facts),
    ]
    for measure in measures:
        if measure.breaks_operations or measure.breaks_observability:
            assert parse_measure_command(measure.command_template, measure.target_node) is None
            continue
        for command in (measure.command_template, measure.rollback_command):
            step = parse_measure_command(command, measure.target_node)
            assert step is not None, command
            assert agent.task_argv({"tool": step.tool, "args": step.args}) is not None, command


@pytest.mark.parametrize(
    "command",
    [
        "docker exec lab-app /usr/local/bin/lab-remediate.sh restrict-ssh-user; id",
        "docker exec lab-app /bin/sh -c id",
        "docker exec -it lab-app /usr/local/bin/lab-remediate.sh restrict-ssh-user",
        "docker exec lab-db /usr/local/bin/lab-remediate.sh restrict-ssh-user",
        "# НЕПРИМЕНИМО",
    ],
)
def test_only_plain_catalog_commands_are_parsed(command: str) -> None:
    assert parse_measure_command(command, "app") is None


# ---------------------------------------------------------------- weaknesses and restore


@pytest.mark.parametrize("name", sorted(WEAKNESSES))
def test_every_weakness_can_be_added_and_removed(
    lab: tuple[TestClient, AppState], name: str
) -> None:
    client, _ = lab
    assert _start(client, "weakness", name).status_code == 200
    assert _run_everything(client)
    listed = {w["id"]: w for w in client.get("/api/v1/actions").json()["weaknesses"]}
    assert listed[name]["action_id"] is not None
    assert _start(client, "weakness", name).status_code == 409, "already present"
    assert _start(client, "undo", listed[name]["action_id"]).status_code == 200
    assert _run_everything(client)
    listed = {w["id"]: w for w in client.get("/api/v1/actions").json()["weaknesses"]}
    assert listed[name]["action_id"] is None
    assert _start(client, "weakness", name).status_code == 200


def test_copied_key_waits_for_a_real_public_key(lab: tuple[TestClient, AppState]) -> None:
    client, _ = lab
    _start(client, "weakness", "copy-key")
    assert _tasks(client, "bak") == [], "bak waits for dev"
    (task,) = _tasks(client, "dev")
    assert _answer(client, "dev", task, output="ssh-ed25519 AAAA other; id")
    assert _latest(client)["status"] == "failed"
    assert _tasks(client, "bak") == []


def test_restore_removes_weaknesses_before_rolling_measures_back(
    lab: tuple[TestClient, AppState],
) -> None:
    client, state = lab
    _start(client, "measure", "M-01", snapshot_id=_snapshot(client, state))
    _run_everything(client)
    _start(client, "weakness", "trust-key")
    _run_everything(client)
    assert _start(client, "restore").status_code == 200
    ran = _run_everything(client)
    undo = [i for i, (_, args) in enumerate(ran) if args[0] == "undo"]
    back = [i for i, (_, args) in enumerate(ran) if args[0] != "undo"]
    assert max(undo) < min(back)
    assert ("app", ["restore-ssh-user"]) in ran
    assert len(ran) == len({(n, *a) for n, a in ran}), "nothing runs twice"
    assert not any(i["can_undo"] for i in client.get("/api/v1/actions").json()["items"])


# ---------------------------------------------------------------- failures and restarts


def test_failure_is_shown_without_leaking_node_output(lab: tuple[TestClient, AppState]) -> None:
    client, _ = lab
    _start(client, "weakness", "trust-key")
    (task,) = _tasks(client, "bak")
    _answer(client, "bak", task, ok=False, output="-----BEGIN OPENSSH PRIVATE KEY-----")
    failed = _latest(client)
    assert failed["status"] == "failed"
    assert "bak" in failed["message"]
    assert "PRIVATE" not in failed["message"]
    assert _start(client, "weakness", "ssh-port").status_code == 200, "the queue is free again"


def test_silent_node_ends_the_action_and_never_gets_an_old_command(
    lab: tuple[TestClient, AppState], monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = lab
    _start(client, "weakness", "trust-key")
    monkeypatch.setattr("backend.api.actions.utc_now", lambda: utc_now() + timedelta(seconds=31))
    assert _tasks(client, "bak") == []
    failed = _latest(client)
    assert failed["status"] == "failed"
    assert "bak" in failed["message"]


def test_journal_survives_a_restart(lab: tuple[TestClient, AppState]) -> None:
    client, state = lab
    _start(client, "weakness", "trust-key")
    _run_everything(client)
    again = ActionService(state.db, state.inventory, state.catalog, enabled=True)
    (item,) = again.overview().items
    assert (item.status, item.can_undo) == ("done", True)
    assert again.undo(item.id).kind == "undo"
