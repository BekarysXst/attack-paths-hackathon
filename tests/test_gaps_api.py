"""Gaps of the API, rounds and operator actions.

Tests marked "ПАДАЕТ" fail on purpose: each one reproduces a confirmed defect.
"""

from __future__ import annotations

import base64
import os
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_actions import CODE, NODES, ON, PUBLIC_KEY, TOKENS, _answer, _latest, _start, _tasks
from test_api import OPERATOR_HEADERS, MockOpsRunner
from test_audit_api import (
    QUIET,
    JsonDict,
    _age_reports,
    _app_report,
    _clean_baseline,
    _lab,
    _node_report,
    _start_round,
    _ws_report,
    inv,
)

from backend.api import create_app
from backend.api.rounds import Moment, mark_shown
from backend.contracts import InventoryConfig, utc_now

__all__ = ["inv"]  # fixture

REPORTS = "/api/v1/agent/reports"
FACT: JsonDict = {
    "fact_type": "password_reuse",
    "node_id": "dev",
    "target_node_id": "bak",
    "subject": "Один пароль",
    "rationale": "Подтвердил владелец",
    "author": "operator",
    "attributes": {"group_id": "g1", "nodes": ["dev", "bak"], "target_user": "temp"},
}


def _together(count: int, call: Callable[[], Any]) -> list[Any]:
    results: list[Any] = []
    threads = [threading.Thread(target=lambda: results.append(call())) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return results


def _quiet_client(tmp_path: Path, settings: Any = QUIET) -> TestClient:
    """Client that returns a 500 response instead of raising the server exception."""
    app = create_app(
        db_path=tmp_path / "gaps.sqlite3", ops_runner=MockOpsRunner(), settings=settings
    )
    return TestClient(app, raise_server_exceptions=False)


# --------------------------------------------------------------- operator code


def _code(client: TestClient, code: str, address: str | None = None) -> Any:
    headers = {**OPERATOR_HEADERS, "X-Operator-Code": code}
    if address is not None:
        headers["X-Real-IP"] = address
    return client.post("/api/v1/checks", json={}, headers=headers)


def test_guessing_does_not_lock_out_the_operator(tmp_path: Path) -> None:
    """One visible address for everybody: a guesser must not stop the operator's browser."""
    with _lab(tmp_path, replace(QUIET, operator_code=CODE)) as (client, _):
        first = _code(client, CODE)
        assert first.status_code == 200
        cookie = first.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie and CODE not in cookie
        guesser = TestClient(client.app)
        assert [_code(guesser, f"wrong-{n}").status_code for n in range(7)] == [403] * 5 + [429] * 2
        assert _code(client, CODE).status_code == 200
        lab = client.get("/api/v1/lab", headers={**OPERATOR_HEADERS, "X-Operator-Code": CODE})
        assert lab.json()["current_role"] == "operator"


def test_limit_still_holds_against_guessing(tmp_path: Path) -> None:
    with _lab(tmp_path, replace(QUIET, operator_code=CODE)) as (client, _):
        assert _code(client, CODE).status_code == 200
        guesser = TestClient(client.app)
        guesser.cookies.set("operator_session", "invented")
        for number in range(5):
            _code(guesser, f"wrong-{number}")
        refused = _code(guesser, CODE)
        assert refused.status_code == 429, "the refusal must not tell which code is right"
        wait = int(refused.headers["Retry-After"])
        assert 0 < wait <= 60 and f"через {wait} с" in refused.json()["message"]
        assert _code(client, "wrong-again").status_code == 429, "a session does not replace a code"


def test_invented_addresses_do_not_lock_out_everyone(tmp_path: Path) -> None:
    """X-Real-IP is believed only when our own proxy sends it."""
    with _lab(tmp_path, replace(QUIET, operator_code=CODE)) as (client, _):
        direct = TestClient(client.app, client=("10.9.0.9", 40000))
        for number in range(55):
            _code(direct, f"wrong-{number}", f"198.51.100.{number}")
        proxy = TestClient(client.app, client=("frontend", 40000))
        assert _code(proxy, CODE, "192.0.2.10").status_code == 200


def test_proxy_separates_its_clients(tmp_path: Path) -> None:
    with _lab(tmp_path, replace(QUIET, operator_code=CODE)) as (client, _):
        proxy = TestClient(client.app, client=("frontend", 40000))
        for number in range(6):
            _code(proxy, f"wrong-{number}", "192.0.2.66")
        assert _code(proxy, CODE, "192.0.2.66").status_code == 429
        assert _code(proxy, CODE, "192.0.2.10").status_code == 200


# --------------------------------------------------------------- reports


def test_late_report_does_not_replace_a_newer_one(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, _):
        old = _app_report(inv, open_ssh=False)
        time.sleep(0.01)
        new = _app_report(inv, open_ssh=True)
        acks = [client.post(REPORTS, json=payload).json() for payload in (new, old, new)]
        assert [a["accepted"] for a in acks] == [True, False, True], "the same report may repeat"
        items = client.get("/api/v1/facts?node_id=app").json()["items"]
        assert any(f["fact_type"] == "ssh_key_trust" for f in items)


@pytest.mark.parametrize("case", ["clock was ahead", "clock was set back"])
def test_wrong_clock_does_not_mute_a_node(tmp_path: Path, inv: InventoryConfig, case: str) -> None:
    with _lab(tmp_path) as (client, state):
        ahead = timedelta(hours=1) if case == "clock was ahead" else timedelta()
        first = _app_report(inv, open_ssh=False, ts=utc_now() + ahead)
        assert client.post(REPORTS, json=first).json()["accepted"] is True
        if case == "clock was set back":
            _age_reports(state, "app", 16)
        later = _app_report(inv, open_ssh=True, ts=utc_now() - timedelta(minutes=5))
        assert client.post(REPORTS, json=later).json()["accepted"] is True


@pytest.mark.parametrize("moment", ["0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"])
def test_extreme_dates_are_refused_cleanly(
    tmp_path: Path, inv: InventoryConfig, moment: str
) -> None:
    with _quiet_client(tmp_path) as client:
        report = client.post(REPORTS, json={**_node_report(inv, "ws"), "reported_at": moment})
        fact = client.post(
            "/api/v1/facts", json={**FACT, "expires_at": moment}, headers=OPERATOR_HEADERS
        )
        assert (report.status_code, fact.status_code) == (422, 422)


def test_many_ports_do_not_crowd_out_a_neighbour(tmp_path: Path, inv: InventoryConfig) -> None:
    def service(port: int, name: str) -> JsonDict:
        zones = ["user", "core"]
        return {"port": port, "service": name, "bind_address": "0.0.0.0", "zones": zones}

    with _lab(tmp_path) as (client, _):
        many = [service(20000 + i, "python3") for i in range(100)]
        client.post(REPORTS, json={**_node_report(inv, "app"), "listening_services": many})
        moved = [service(2222, "ssh")]
        client.post(REPORTS, json={**_node_report(inv, "bak"), "listening_services": moved})
        targets = client.post(REPORTS, json=_node_report(inv, "ws")).json()["probe_targets"]
        assert len(targets) == 64
        assert (targets[0]["node_id"], targets[0]["port"]) == ("bak", 2222), "SSH goes first"


def _many_keys(count: int) -> list[JsonDict]:
    return [
        {
            "target_user": "ops",
            "key_id": f"SHA256:{base64.b64encode(os.urandom(32)).decode()[:43]}",
            "key_comment": f"user{i}@corp",
        }
        for i in range(count)
    ]


def test_thousands_of_keys_are_accepted(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, _):
        payload = {**_node_report(inv, "app"), "authorized_keys": _many_keys(4000)}
        started = time.monotonic()
        ack = client.post(REPORTS, json=payload)
        assert ack.status_code == 200, ack.text
        assert ack.json()["facts_recorded"] > 4000
        assert time.monotonic() - started < 3
        fact = {**FACT, "rationale": "x" * 300_000}
        refused = client.post("/api/v1/facts", json=fact, headers=OPERATOR_HEADERS)
        assert refused.status_code == 413, "only reports may be long"


def test_oversized_report_is_refused_cleanly(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, _):
        payload = {**_node_report(inv, "app"), "authorized_keys": _many_keys(10_000)}
        resp = client.post(REPORTS, json=payload)
        assert (resp.status_code, resp.json()["error_code"]) == (413, "payload_too_large")


# --------------------------------------------------------------- rounds


@pytest.mark.parametrize(("limit_ms", "within"), [(120_000, True), (120_001, False)])
def test_round_limit_is_inclusive(
    tmp_path: Path, inv: InventoryConfig, limit_ms: int, within: bool
) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        client.post(REPORTS, json=_app_report(inv, open_ssh=True))
        client.post(REPORTS, json=_ws_report(inv, app_ssh=True))
        found = client.get(f"/api/v1/rounds/{round_id}").json()
        stored, start_ns = state.db.get_round(round_id), state.db.get_round_monotonic_ns(round_id)
        assert stored is not None and start_ns is not None
        moment = Moment(
            start_ns + limit_ms * 1_000_000, stored.started_at + timedelta(milliseconds=limit_ms)
        )
        done = mark_shown(
            state, round_id, found["detected_snapshot_id"], found["new_path_ids"], moment
        )
        assert (done.duration_ms, done.within_limit) == (limit_ms, within)


def test_parallel_starts_and_shows_give_one_result(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, _):
        baseline = _clean_baseline(client, inv)
        ids = {r["id"] for r in _together(8, lambda: _start_round(client, baseline))}
        assert len(ids) == 1
        url = f"/api/v1/rounds/{ids.pop()}"
        client.post(REPORTS, json=_app_report(inv, open_ssh=True))
        client.post(REPORTS, json=_ws_report(inv, app_ssh=True))
        found = client.get(url).json()
        body = {
            "snapshot_id": found["detected_snapshot_id"],
            "new_path_ids": found["new_path_ids"],
        }
        shown = _together(
            8, lambda: client.post(f"{url}/shown", json=body, headers=OPERATOR_HEADERS).json()
        )
        assert len({r["duration_ms"] for r in shown}) == 1
        events = [e["kind"] for e in client.get(url).json()["events"]]
        assert events.count("result_shown") == 1


# --------------------------------------------------------------- operator actions


def _operator_client(client: TestClient) -> None:
    """Add the operator code and node tokens to the shared helpers of other test files."""
    original = client.post

    def post(url: str, **kwargs: Any) -> Any:
        headers = dict(kwargs.pop("headers", None) or {})
        if url == REPORTS:
            headers["X-Agent-Token"] = TOKENS[kwargs["json"]["node_id"]]
        elif headers.get("X-Role"):
            headers.setdefault("X-Operator-Code", CODE)
        return original(url, headers=headers, **kwargs)

    client.post = post  # type: ignore[method-assign]


def test_restore_is_refused_or_recorded_in_a_round(tmp_path: Path, inv: InventoryConfig) -> None:
    # ПАДАЕТ: возврат стенда откатывает меры и сам открывает пути. Раунд засчитает их как
    # находку, а в его записи нет следа, что изменение сделала кнопка возврата.
    with _lab(tmp_path, ON) as (client, _):
        _operator_client(client)
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        refused = _start(client, "restore").status_code == 409
        recorded = client.get(f"/api/v1/rounds/{round_id}").json()["manual_actions"]
        assert refused or recorded


def test_double_clicks_start_one_action(tmp_path: Path) -> None:
    with _lab(tmp_path, ON) as (client, _):
        codes = [
            r.status_code for r in _together(8, lambda: _start(client, "weakness", "ssh-port"))
        ]
        assert sorted(codes) == [200] + [409] * 7
        handed = [task for tasks in _together(6, lambda: _tasks(client, "app")) for task in tasks]
        assert len(handed) == 1
        assert _answer(client, "app", handed[0])
        action = _latest(client)["id"]
        codes = [r.status_code for r in _together(5, lambda: _start(client, "undo", action))]
        assert sorted(codes) == [200] + [409] * 4
        assert _answer(client, "app", _tasks(client, "app")[0])
        assert _start(client, "undo", _latest(client)["id"]).status_code == 409, "undo of an undo"


def test_a_command_tells_when_it_is_too_late_to_start(tmp_path: Path) -> None:
    """The screen reports a silent node after 30 s; the node must not run the command later."""
    with _lab(tmp_path, ON) as (client, state):
        assert _start(client, "weakness", "trust-key").status_code == 200
        record = next(iter(state.actions._all().values()))
        record.stage_started_at -= timedelta(seconds=20)
        (task,) = _tasks(client, "bak")
        assert 0 < task["expires_in_sec"] <= 5


def test_action_continues_after_a_restart(tmp_path: Path) -> None:
    with _lab(tmp_path, ON) as (client, _):
        assert _start(client, "weakness", "copy-key").status_code == 200
        first = _tasks(client, "dev")[0]
    with _lab(tmp_path, ON) as (client, _):
        assert all(_tasks(client, node) == [] for node in NODES), "nothing is handed out twice"
        assert _answer(client, "dev", first, output=PUBLIC_KEY)
        second = _tasks(client, "bak")
        assert [t["args"][:2] for t in second] == [["apply", "copy-key-target"]]
        assert _answer(client, "bak", second[0])
        assert _latest(client)["status"] == "done"


def test_answer_after_timeout_does_not_change_the_journal(tmp_path: Path) -> None:
    with _lab(tmp_path, ON) as (client, state):
        _start(client, "weakness", "new-account")
        task = _tasks(client, "bak")[0]
        record = next(iter(state.actions._all().values()))
        record.stage_started_at -= timedelta(seconds=31)
        assert not _answer(client, "bak", task)
        item = _latest(client)
        assert (item["status"], item["can_undo"]) == ("failed", True), "it may have been applied"
