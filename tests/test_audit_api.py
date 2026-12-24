"""Audit of the API: fresh data, automatic checks, strict rounds, access control, no leaks."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_api import (
    OPERATOR_HEADERS,
    ROOT_DIR,
    MockOpsRunner,
    _agent_report,
    _push_baseline_six_nodes,
    _run_check_and_wait,
)

from backend.api import ApiSettings, create_app
from backend.api.checks import start_check
from backend.api.monitor import watch_operations_once
from backend.api.state import AppState
from backend.contracts import (
    AuthorizedKeyReport,
    CheckRun,
    CheckStatus,
    InventoryConfig,
    ListeningServiceReport,
    LocalAccountReport,
    OperationStatus,
    PeerReachabilityReport,
    PublicKeyIdentityReport,
    SshdEffectiveConfigReport,
    load_inventory_config,
    utc_now,
)

CANARY = "CANARY-9f31-LEAK"
QUIET = ApiSettings(report_wait_sec=0)
JsonDict = dict[str, Any]


@pytest.fixture()
def inv() -> InventoryConfig:
    return load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")


@contextmanager
def _lab(
    tmp_path: Path, settings: ApiSettings = QUIET, runner: MockOpsRunner | None = None
) -> Iterator[tuple[TestClient, AppState]]:
    app = create_app(
        db_path=tmp_path / "audit.sqlite3", ops_runner=runner or MockOpsRunner(), settings=settings
    )
    with TestClient(app) as client:
        yield client, app.state.ctx


def _wait_until(condition: Callable[[], Any], timeout: float = 5.0) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = condition()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("condition was not met in time")


def _push(client: TestClient, payload: JsonDict, **headers: str) -> JsonDict:
    resp = client.post("/api/v1/agent/reports", json=payload, headers=headers)
    assert resp.status_code == 200, resp.text
    data: JsonDict = resp.json()
    return data


def _node_report(inv: InventoryConfig, node: str, **kwargs: Any) -> JsonDict:
    accounts = kwargs.pop("local_accounts", None)
    ts = kwargs.pop("ts", None) or utc_now()
    payload: JsonDict = dict(_agent_report(node, inv.node_map()[node].agent_id, ts, **kwargs))
    if accounts is not None:
        payload["local_accounts"] = [a.model_dump(mode="json") for a in accounts]
    return payload


def _dev_report(inv: InventoryConfig, *, trusted: bool, **kwargs: Any) -> JsonDict:
    """`dev` of the clean lab; `trusted` opens ws -> dev by the ws key."""
    return _node_report(
        inv,
        "dev",
        listening_services=[
            ListeningServiceReport(
                port=22, service="ssh", bind_address="172.29.0.13", zones=["user"]
            )
        ],
        sshd_config=SshdEffectiveConfigReport(
            running=True, ports=[22], password_authentication=False, pubkey_authentication=True
        ),
        authorized_keys=(
            [AuthorizedKeyReport(target_user="ops", key_id="KEY-WS")] if trusted else []
        ),
        peer_reachability=[
            PeerReachabilityReport(
                network="user", target_node="bak", port=22, service="ssh", reachable=False
            )
        ],
        **kwargs,
    )


def _app_report(inv: InventoryConfig, *, open_ssh: bool, **kwargs: Any) -> JsonDict:
    """`app` of the clean lab; `open_ssh` opens SSH for the ws key."""
    services = [
        ListeningServiceReport(port=8000, service="app", bind_address="172.29.0.14", zones=["user"])
    ]
    if open_ssh:
        services.append(
            ListeningServiceReport(
                port=22, service="ssh", bind_address="172.29.0.14", zones=["user"]
            )
        )
    return _node_report(
        inv,
        "app",
        listening_services=services,
        sshd_config=SshdEffectiveConfigReport(
            running=True, ports=[22], password_authentication=False, pubkey_authentication=True
        ),
        authorized_keys=(
            [AuthorizedKeyReport(target_user="ops", key_id="KEY-WS")] if open_ssh else []
        ),
        peer_reachability=[
            PeerReachabilityReport(
                network="core", target_node="db", port=5432, service="db", reachable=True
            )
        ],
        **kwargs,
    )


def _ws_report(inv: InventoryConfig, *, app_ssh: bool) -> JsonDict:
    return _node_report(
        inv,
        "ws",
        public_key_identities=[PublicKeyIdentityReport(user="ops", key_id="KEY-WS")],
        peer_reachability=[
            PeerReachabilityReport(
                network="user", target_node="app", port=22, service="ssh", reachable=app_ssh
            ),
            PeerReachabilityReport(
                network="user", target_node="web", port=8080, service="http", reachable=True
            ),
            PeerReachabilityReport(
                network="user", target_node="dev", port=22, service="ssh", reachable=True
            ),
        ],
    )


def _start_round(client: TestClient, snapshot_id: str) -> JsonDict:
    resp = client.post(
        "/api/v1/rounds", json={"baseline_snapshot_id": snapshot_id}, headers=OPERATOR_HEADERS
    )
    assert resp.status_code == 200, resp.text
    data: JsonDict = resp.json()
    return data


def _clean_baseline(client: TestClient, inv: InventoryConfig) -> str:
    """Zero paths; the ws key exists, so opening SSH on app creates a path."""
    _push_baseline_six_nodes(client, inv, include_paths=False)
    _push(client, _ws_report(inv, app_ssh=False))
    return str(_run_check_and_wait(client)["snapshot_id"])


def _age_reports(state: AppState, node: str, seconds: float) -> None:
    """Pretend that a node went silent `seconds` ago."""
    past = (utc_now() - timedelta(seconds=seconds)).isoformat()
    with state.db.transaction() as conn:
        conn.execute("UPDATE agent_reports SET received_at = ? WHERE node_id = ?", (past, node))


def _snapshot_count(state: AppState) -> int:
    return len(state.db.list_snapshot_items(limit=200))


# ----------------------------------------------------------------------
# 1. A check uses data collected after its start
# ----------------------------------------------------------------------


def test_check_waits_for_reports_collected_after_its_start(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path, ApiSettings(report_wait_sec=10)) as (client, _):
        _push_baseline_six_nodes(client, inv)
        check = client.post("/api/v1/checks", json={}, headers=OPERATOR_HEADERS).json()
        url = f"/api/v1/checks/{check['id']}"
        waiting = _wait_until(
            lambda: (c := client.get(url).json())["phase"] == "waiting_reports" and c
        )
        assert waiting["status"] == "running"
        assert waiting["waiting_for_nodes"] == ["app", "bak", "db", "dev", "web", "ws"]

        # Received after the start but collected before it: old data, ask for a new report.
        started = datetime.fromisoformat(check["started_at"])
        old = _dev_report(inv, trusted=True, ts=started - timedelta(milliseconds=200))
        assert _push(client, old)["report_now"] is True
        fresh = _push(client, _dev_report(inv, trusted=True))
        assert fresh["report_now"] is False
        _wait_until(lambda: "dev" not in client.get(url).json()["waiting_for_nodes"])
        assert client.get(url).json()["status"] == "running"

        _push_baseline_six_nodes(client, inv, include_paths=False)
        done = _wait_until(lambda: (c := client.get(url).json())["status"] == "completed" and c)
        assert done["phase"] == "done"
        assert done["waiting_for_nodes"] == []
        report = client.get(f"/api/v1/reports/{done['snapshot_id']}").json()
        assert report["snapshot"]["completeness"] == "complete"
        assert report["summary"]["found_confirmed_count"] == 0, "old reports must not be used"


def test_node_without_new_report_is_stale_for_the_check(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path, ApiSettings(report_wait_sec=0.6)) as (client, _):
        _push_baseline_six_nodes(client, inv, include_paths=False)
        check = client.post("/api/v1/checks", json={}, headers=OPERATOR_HEADERS).json()
        time.sleep(0.05)
        _push_baseline_six_nodes(client, inv, include_paths=False, exclude={"dev"})
        url = f"/api/v1/checks/{check['id']}"
        done = _wait_until(lambda: (c := client.get(url).json())["status"] == "completed" and c)
        report = client.get(f"/api/v1/reports/{done['snapshot_id']}").json()
        assert report["snapshot"]["observed_nodes_count"] == 5
        assert report["summary"]["verdict"] == "incomplete_check"
        assert report["summary"]["green_allowed"] is False
        assert any(
            "dev" in r and "не прислал новый отчёт" in r
            for r in report["snapshot"]["missing_reasons"]
        )
        stale = {
            f["fresh"]
            for f in report["snapshot"]["facts"]
            if f["node_id"] == "dev" and f["source"] == "auto"
        }
        assert stale == {False}


# ----------------------------------------------------------------------
# 3. Probe targets
# ----------------------------------------------------------------------


def test_neighbours_are_asked_to_probe_ssh_on_a_new_port(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path) as (client, _):
        _push_baseline_six_nodes(client, inv)
        moved = _node_report(
            inv,
            "bak",
            listening_services=[
                ListeningServiceReport(
                    port=2222, service="tcp-2222", bind_address="0.0.0.0", zones=["user", "core"]
                ),
                ListeningServiceReport(
                    port=9090, service="backup", bind_address="172.28.0.15", zones=[]
                ),
            ],
            sshd_config=SshdEffectiveConfigReport(running=True, ports=[2222]),
        )
        _push(client, moved)
        first = _push(client, _ws_report(inv, app_ssh=True))
        targets = {(t["node_id"], t["port"]): t["service"] for t in first["probe_targets"]}
        assert targets[("bak", 2222)] == "ssh"
        assert ("bak", 9090) not in targets, "mgmt-only service must not be probed"
        assert not [n for n, _ in targets if n in ("ws", "db")], "own ports and unreachable zones"
        assert first["report_now"] is True, "a new port is worth probing right away"
        assert _push(client, _ws_report(inv, app_ssh=True))["report_now"] is False, "asked once"


# ----------------------------------------------------------------------
# 4. Automatic checks and live state
# ----------------------------------------------------------------------

AUTO = ApiSettings(
    auto_check=True,
    auto_check_min_gap_sec=0.0,
    auto_check_grace_sec=0.0,
    monitor_tick_sec=0.05,
    report_wait_sec=0,
)


def _idle(state: AppState) -> bool:
    return not state.running_checks


def test_first_check_starts_itself_and_repeats_only_on_change(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path, AUTO) as (client, state):
        _push_baseline_six_nodes(client, inv, exclude={"db"})
        time.sleep(0.2)
        assert _snapshot_count(state) == 0, "no first snapshot until all nodes answered"
        _push_baseline_six_nodes(client, inv)
        _wait_until(lambda: _snapshot_count(state) == 1 and _idle(state))

        for _ in range(3):
            _push_baseline_six_nodes(client, inv)
        time.sleep(0.3)
        assert _snapshot_count(state) == 1, "same facts with new timestamps are not a change"
        live = client.get("/api/v1/lab").json()["live"]
        assert live["changed_since_snapshot"] is False
        assert (live["fresh_nodes_count"], live["expected_nodes_count"]) == (6, 6)

        _push(client, _dev_report(inv, trusted=False))
        _wait_until(lambda: _snapshot_count(state) == 2 and _idle(state))
        lab = client.get("/api/v1/lab").json()
        assert lab["live"]["compared_snapshot_id"] == lab["latest_snapshot_id"]
        assert lab["live"]["changed_since_snapshot"] is False


def test_state_that_came_back_is_checked_again_at_once(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    """A -> B -> A where B was published by somebody else's check must not wait a minute."""
    settings = replace(AUTO, report_wait_sec=5.0)
    with _lab(tmp_path, settings) as (client, state):
        _push_baseline_six_nodes(client, inv)
        _wait_until(lambda: _snapshot_count(state) == 1 and _idle(state))
        _push(client, _dev_report(inv, trusted=False))
        _wait_until(lambda: _snapshot_count(state) == 2 and _idle(state))
        _push(client, _dev_report(inv, trusted=True))
        _wait_until(lambda: _snapshot_count(state) == 3 and _idle(state))

        start_check(state, "db_any")
        _push(client, _dev_report(inv, trusted=False))
        _push_baseline_six_nodes(client, inv, exclude={"dev"})
        _wait_until(lambda: _snapshot_count(state) == 4 and _idle(state))

        _push(client, _dev_report(inv, trusted=True))
        _wait_until(lambda: _snapshot_count(state) == 5 and _idle(state))
        assert client.get("/api/v1/lab").json()["live"]["changed_since_snapshot"] is False


def test_silent_node_is_noticed_without_any_request(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path, AUTO) as (client, state):
        _push_baseline_six_nodes(client, inv)
        _wait_until(lambda: _snapshot_count(state) == 1 and _idle(state))
        _age_reports(state, "dev", 31)
        _wait_until(lambda: _snapshot_count(state) == 2 and _idle(state))
        latest = client.get("/api/v1/snapshots").json()["items"][0]
        assert latest["observed_nodes_count"] == 5
        time.sleep(0.3)
        assert _snapshot_count(state) == 2


def test_manual_fact_change_starts_a_check(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path, AUTO) as (client, state):
        _push_baseline_six_nodes(client, inv)
        _wait_until(lambda: _snapshot_count(state) == 1 and _idle(state))
        client.post(
            "/api/v1/facts/seed-pwd-dev-bak/revoke",
            json={"reason": "Пароли разведены", "author": "operator"},
            headers=OPERATOR_HEADERS,
        )
        _wait_until(lambda: _snapshot_count(state) == 2 and _idle(state))


def test_live_state_counts_changes_without_auto_check(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, state):
        assert client.get("/api/v1/lab").json()["live"]["changed_since_snapshot"] is None
        _push_baseline_six_nodes(client, inv)
        _run_check_and_wait(client)
        _push(client, _dev_report(inv, trusted=False))
        live = client.get("/api/v1/lab").json()["live"]
        assert live["changed_since_snapshot"] is True
        assert live["changes_count"] >= 1
        time.sleep(0.1)
        assert _snapshot_count(state) == 1


def test_automatic_green_waits_for_fresh_reports(tmp_path: Path, inv: InventoryConfig) -> None:
    """Paths are shown at once, "no paths" only after every node confirmed it again."""
    with _lab(tmp_path, replace(AUTO, report_wait_sec=10)) as (client, state):
        _push_baseline_six_nodes(client, inv)
        _wait_until(lambda: _snapshot_count(state) == 1 and _idle(state))
        for payload in (_dev_report(inv, trusted=False), _app_report(inv, open_ssh=False)):
            _push(client, payload)
            _wait_until(lambda: _idle(state) or state.waiting_checks)
        _wait_until(lambda: state.waiting_checks)
        _push_baseline_six_nodes(client, inv, include_paths=False, exclude={"db"})
        time.sleep(0.2)
        assert state.waiting_checks, "one node has not confirmed yet"
        before = client.get("/api/v1/snapshots").json()["items"][0]
        assert before["found_confirmed_count"] > 0
        _push_baseline_six_nodes(client, inv, include_paths=False)
        _wait_until(
            lambda: client.get("/api/v1/snapshots").json()["items"][0]["found_confirmed_count"] == 0
        )


def test_new_path_does_not_wait_for_a_pending_green_check(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path, replace(AUTO, report_wait_sec=30)) as (client, state):
        _push_baseline_six_nodes(client, inv, include_paths=False)
        _wait_until(lambda: state.waiting_checks)
        assert _snapshot_count(state) == 0, "green is not shown before it is confirmed"
        _push_baseline_six_nodes(client, inv, include_paths=True)
        _wait_until(
            lambda: (
                (items := client.get("/api/v1/snapshots").json()["items"])
                and items[0]["found_confirmed_count"] > 0
            )
        )


def test_operation_failure_alone_refreshes_the_screen(
    tmp_path: Path, inv: InventoryConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("backend.api.monitor._OPS_CONFIRM_DELAY_SEC", 0.0)
    runner = MockOpsRunner()
    with _lab(tmp_path, AUTO, runner) as (client, state):
        _push_baseline_six_nodes(client, inv)
        _wait_until(lambda: _snapshot_count(state) == 1 and _idle(state))
        assert watch_operations_once(state) is False
        runner.backup_status = OperationStatus.FAILED
        assert watch_operations_once(state) is True
        _wait_until(lambda: _snapshot_count(state) == 2 and _idle(state))


# ----------------------------------------------------------------------
# 5. Jury round
# ----------------------------------------------------------------------


def _refusal(client: TestClient, snapshot_id: str) -> JsonDict:
    resp = client.post(
        "/api/v1/rounds", json={"baseline_snapshot_id": snapshot_id}, headers=OPERATOR_HEADERS
    )
    assert resp.status_code == 409, resp.text
    data: JsonDict = resp.json()
    return data


def test_round_starts_only_from_a_complete_current_baseline(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path) as (client, state):
        _push_baseline_six_nodes(client, inv, include_paths=False, exclude={"dev"})
        incomplete = str(_run_check_and_wait(client)["snapshot_id"])
        assert "неполный" in _refusal(client, incomplete)["message"]

        baseline = _clean_baseline(client, inv)
        _push(client, _app_report(inv, open_ssh=True))
        refused = _refusal(client, baseline)
        assert refused["error_code"] == "baseline_rejected"
        assert "отличается" in refused["message"]

        _push(client, _app_report(inv, open_ssh=False))
        _age_reports(state, "dev", 31)
        assert "dev" in _refusal(client, baseline)["message"]
        _push(client, _dev_report(inv, trusted=False))

        first = _start_round(client, baseline)
        assert isinstance(first["elapsed_ms"], int)
        assert _start_round(client, baseline)["id"] == first["id"], "double click"
        other = str(_run_check_and_wait(client)["snapshot_id"])
        assert _refusal(client, other)["error_code"] == "conflict"


def test_round_tracks_changes_and_publishes_path_before_operations(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    runner = MockOpsRunner()
    with _lab(tmp_path, runner=runner) as (client, _):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        url = f"/api/v1/rounds/{round_id}"
        calls = runner.calls
        runner.before_return = lambda: time.sleep(5)  # slow operations must not be waited for

        _push(client, _app_report(inv, open_ssh=True))
        mid = client.get(url).json()
        assert mid["status"] == "running"
        assert {(c["node_id"], c["fact_type"], c["kind"]) for c in mid["changes"]} == {
            ("app", "open_port", "added"),
            ("app", "ssh_key_trust", "added"),
        }
        assert len(mid["changed_fact_ids"]) == 2

        early = client.post(
            f"{url}/shown",
            json={"snapshot_id": "snap-x", "new_path_ids": ["P-1"]},
            headers=OPERATOR_HEADERS,
        )
        assert early.status_code == 409, "nothing to show yet"

        _push(client, _ws_report(inv, app_ssh=True))
        found = client.get(url).json()
        assert found["status"] == "awaiting_render"
        assert runner.calls == calls
        assert found["new_path_ids"] and found["data_sources"] == ["auto"]
        reach = [c for c in found["changes"] if c["fact_type"] == "network_reachability"]
        assert len(reach) == 1 and "теперь доступен" in reach[0]["subject"]
        assert client.get(f"/api/v1/reports/{found['detected_snapshot_id']}").status_code == 200
        listed = {i["id"]: i for i in client.get("/api/v1/snapshots").json()["items"]}
        assert listed[found["detected_snapshot_id"]]["operations_checked"] is False
        assert listed[found["baseline_snapshot_id"]]["operations_checked"] is True

        def show(snapshot_id: str, ids: list[str]) -> Any:
            return client.post(
                f"{url}/shown",
                json={"snapshot_id": snapshot_id, "new_path_ids": ids},
                headers=OPERATOR_HEADERS,
            )

        snap, ids = found["detected_snapshot_id"], found["new_path_ids"]
        assert show(found["baseline_snapshot_id"], ids).status_code == 400
        unknown = show(snap, [*ids, CANARY])
        assert unknown.status_code == 400 and CANARY not in unknown.text
        assert client.get(url).json()["status"] == "awaiting_render"

        done = show(snap, ids)
        assert done.status_code == 200
        assert done.json()["status"] == "completed_within_limit"
        assert done.json()["elapsed_ms"] is None
        again = show(snap, ids).json()
        assert again["duration_ms"] == done.json()["duration_ms"], "repeat keeps the result"


def test_round_reports_reverted_change_and_revoked_manual_fact(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path) as (client, _):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        url = f"/api/v1/rounds/{round_id}"
        _push(client, _dev_report(inv, trusted=True))
        assert len(client.get(url).json()["changes"]) == 1
        _push(client, _dev_report(inv, trusted=False))
        assert client.get(url).json()["changes"] == []

        client.post(
            "/api/v1/facts/seed-pwd-dev-bak/revoke",
            json={"reason": "Пароли разведены", "author": "operator"},
            headers=OPERATOR_HEADERS,
        )
        data = client.get(url).json()
        assert [(c["kind"], c["source"]) for c in data["changes"]] == [("removed", "manual")]
        assert data["data_sources"] == ["manual"]
        assert any("seed-pwd-dev-bak" in a for a in data["manual_actions"])


def test_parallel_reports_do_not_lose_round_events(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, _):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        payloads = [
            _app_report(inv, open_ssh=True),
            _ws_report(inv, app_ssh=True),
            *[_dev_report(inv, trusted=bool(i % 2)) for i in range(6)],
        ]
        threads = [threading.Thread(target=_push, args=(client, p)) for p in payloads]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        data = client.get(f"/api/v1/rounds/{round_id}").json()
        assert data["status"] == "awaiting_render"
        assert [e["kind"] for e in data["events"]].count("paths_detected") == 1


def test_stop_round_requires_operator_and_keeps_history(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path) as (client, _):
        baseline = _clean_baseline(client, inv)
        round_id = _start_round(client, baseline)["id"]
        url = f"/api/v1/rounds/{round_id}/stop"
        body = {"reason": "Жюри передумало"}
        assert client.post(url, json=body).status_code == 403
        stopped = client.post(url, json=body, headers=OPERATOR_HEADERS).json()
        assert (stopped["status"], stopped["stop_reason"]) == ("cancelled", "Жюри передумало")
        assert client.get("/api/v1/lab").json()["active_round_id"] is None
        assert _start_round(client, baseline)["id"] != round_id


def test_restart_keeps_round_and_never_shortens_time(
    tmp_path: Path, inv: InventoryConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        # The round was started 100 s ago, the counter of the new boot is almost zero.
        jury_round = state.db.get_round(round_id)
        assert jury_round is not None
        past = jury_round.started_at - timedelta(seconds=100)
        state.db.update_round(jury_round.model_copy(update={"started_at": past}))
        _age_reports(state, "app", 200)  # no report between the start and the change
        stuck = CheckRun(
            id="chk-stuck", goal_id="db_any", status=CheckStatus.RUNNING, started_at=past
        )
        state.db.create_or_get_check_by_idempotency_key(stuck)

    monkeypatch.setattr("backend.api.rounds.current_clock_id", lambda: "boot-other")
    with _lab(tmp_path) as (client, _):
        assert client.get("/api/v1/lab").json()["active_round_id"] == round_id
        interrupted = client.get("/api/v1/checks/chk-stuck").json()
        assert interrupted["status"] == "failed"
        assert "перезапуск" in interrupted["errors"][0]

        _push(client, _app_report(inv, open_ssh=True))
        _push(client, _ws_report(inv, app_ssh=True))
        found = client.get(f"/api/v1/rounds/{round_id}").json()
        assert found["change_offset_ms"] == 0, "no report before the change in this round"
        assert found["elapsed_ms"] >= 100_000
        done = client.post(
            f"/api/v1/rounds/{round_id}/shown",
            json={
                "snapshot_id": found["detected_snapshot_id"],
                "new_path_ids": found["new_path_ids"],
            },
            headers=OPERATOR_HEADERS,
        ).json()
        assert done["duration_ms"] >= 100_000
        kinds = [e["kind"] for e in done["events"]]
        assert "app_restarted" in kinds and "wall_clock_used" in kinds


# ----------------------------------------------------------------------
# 6-7. Initial operation failure and comparison
# ----------------------------------------------------------------------


def _report_after_check(client: TestClient) -> JsonDict:
    check = _run_check_and_wait(client)
    assert check["status"] == "completed", check
    data: JsonDict = client.get(f"/api/v1/reports/{check['snapshot_id']}").json()
    return data


def _statuses(report: JsonDict) -> dict[str, str]:
    return {op["operation_id"]: op["status"] for op in report["working_operations"]}


def test_operation_broken_before_fixes_blocks_green_until_healthy_baseline(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    runner = MockOpsRunner(backup_status=OperationStatus.FAILED)
    with _lab(tmp_path, runner=runner) as (client, _):
        _push_baseline_six_nodes(client, inv)
        before = _report_after_check(client)
        assert _statuses(before)["backup_verify"] == "baseline_failed"

        _push_baseline_six_nodes(client, inv, include_paths=False)
        still_broken = _report_after_check(client)
        assert _statuses(still_broken)["backup_verify"] == "baseline_failed"
        assert still_broken["summary"]["verdict"] == "baseline_ops_failed"
        assert "План не принят" not in still_broken["summary"]["verdict_text"]

        runner.backup_status = OperationStatus.PASSED
        for _ in range(2):
            recovered = _report_after_check(client)
            assert _statuses(recovered)["backup_verify"] == "passed"
            assert recovered["summary"]["verdict"] == "baseline_ops_failed"
            assert recovered["summary"]["green_allowed"] is False
            assert recovered["summary"]["green_blocked_reasons"]

        compared = client.get(
            "/api/v1/comparisons",
            params={"before": before["snapshot_id"], "after": recovered["snapshot_id"]},
        ).json()
        assert compared["verdict"] == "baseline_ops_failed"

        # A healthy snapshot with paths is the new baseline, then green is proven.
        _push_baseline_six_nodes(client, inv)
        assert _statuses(_report_after_check(client))["backup_verify"] == "passed"
        _push_baseline_six_nodes(client, inv, include_paths=False)
        assert _report_after_check(client)["summary"]["green_allowed"] is True


def test_operation_broken_by_a_partial_fix_is_not_called_initial(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    runner = MockOpsRunner()
    with _lab(tmp_path, runner=runner) as (client, _):
        _push_baseline_six_nodes(client, inv)
        _report_after_check(client)
        runner.backup_status = OperationStatus.FAILED
        _push(client, _dev_report(inv, trusted=False))
        partial = _report_after_check(client)
        assert partial["summary"]["found_confirmed_count"] > 0
        assert _statuses(partial)["backup_verify"] == "failed"
        _push_baseline_six_nodes(client, inv, include_paths=False)
        assert _report_after_check(client)["summary"]["verdict"] == "plan_rejected_ops_failed"
        runner.backup_status = OperationStatus.PASSED
        assert _report_after_check(client)["summary"]["green_allowed"] is True


def test_operation_that_broke_on_its_own_is_an_initial_fault(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    runner = MockOpsRunner()
    with _lab(tmp_path, runner=runner) as (client, _):
        _push_baseline_six_nodes(client, inv)
        _report_after_check(client)
        runner.backup_status = OperationStatus.FAILED
        assert _statuses(_report_after_check(client))["backup_verify"] == "baseline_failed"


def test_comparison_refuses_incomplete_snapshot(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, state):
        _push_baseline_six_nodes(client, inv)
        before = _report_after_check(client)["snapshot_id"]
        _age_reports(state, "app", 31)
        after = _report_after_check(client)["snapshot_id"]
        result = client.get("/api/v1/comparisons", params={"before": before, "after": after}).json()
        assert result["comparable"] is False
        assert result["removed_paths"] == []
        assert any("после" in r and "app" in r for r in result["refusal_reasons"])


# ----------------------------------------------------------------------
# 8. Access control and leaks
# ----------------------------------------------------------------------


def test_agent_token_is_required_when_configured(
    tmp_path: Path, inv: InventoryConfig, caplog: pytest.LogCaptureFixture
) -> None:
    env = {"AGENT_TOKENS": "ws=tok-ws-1, web=tok-web-1", "REPORT_WAIT_SEC": "0", "AUTO_CHECK": "0"}
    settings = ApiSettings.from_env(env)
    assert "tok-ws-1" not in repr(settings)
    with caplog.at_level(logging.DEBUG), _lab(tmp_path, settings) as (client, state):
        report = _ws_report(inv, app_ssh=False)
        for headers in ({}, {"X-Agent-Token": CANARY}, {"X-Agent-Token": "tok-web-1"}):
            resp = client.post("/api/v1/agent/reports", json=report, headers=headers)
            assert resp.status_code == 401
            assert resp.json()["error_code"] == "unauthorized"
            assert CANARY not in resp.text
        no_token_node = client.post(
            "/api/v1/agent/reports",
            json=_dev_report(inv, trusted=False),
            headers={"X-Agent-Token": ""},
        )
        assert no_token_node.status_code == 401, "node without a configured token is refused"
        assert state.db.get_latest_report_heads() == {}
        _push(client, report, **{"X-Agent-Token": "tok-ws-1"})
    assert CANARY not in caplog.text and "tok-ws-1" not in caplog.text


def test_unset_or_broken_agent_tokens(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    assert ApiSettings.from_env({}).agent_tokens is None
    assert ApiSettings.from_env({"AGENT_TOKENS": CANARY}).agent_tokens == {}, "closed, not open"
    with _lab(tmp_path):
        pass
    assert caplog.text.count("AGENT_TOKENS is not set") == 1
    assert CANARY not in caplog.text


def test_operator_code_and_rate_limit(tmp_path: Path) -> None:
    with _lab(tmp_path, replace(QUIET, operator_code="2468-code")) as (client, _):

        def role(headers: dict[str, str]) -> JsonDict:
            data: JsonDict = client.get("/api/v1/lab", headers=headers).json()
            return data

        good = {**OPERATOR_HEADERS, "X-Operator-Code": "2468-code"}
        assert role(OPERATOR_HEADERS)["operator_code_required"] is True
        assert role(OPERATOR_HEADERS)["current_role"] == "observer"
        assert role(good)["current_role"] == "operator"
        assert role({"X-Operator-Code": "2468-code"})["current_role"] == "observer"

        def post(headers: dict[str, str]) -> Any:
            return client.post("/api/v1/checks", json={}, headers=headers)

        missing = post(OPERATOR_HEADERS)
        assert (missing.status_code, missing.json()["error_code"]) == (
            403,
            "operator_code_required",
        )
        # A tab polling with one outdated code is one failure, not many.
        for _ in range(10):
            role({**OPERATOR_HEADERS, "X-Operator-Code": CANARY})
        assert post(good).status_code == 200
        for i in range(4):
            wrong = post({**OPERATOR_HEADERS, "X-Operator-Code": f"{CANARY}{i}"})
            assert wrong.status_code == 403 and CANARY not in wrong.text
        blocked = post({**OPERATOR_HEADERS, "X-Operator-Code": "one-more"})
        assert blocked.status_code == 429
        assert post(good).status_code == 200, "a browser that proved the code keeps working"
        client.cookies.clear()
        assert post(good).status_code == 429, "guessing must not learn the right code"
        assert role(good)["current_role"] == "observer"
        assert client.get("/api/v1/snapshots").status_code == 200, "reading is never blocked"


def test_no_input_is_echoed_anywhere(
    tmp_path: Path, inv: InventoryConfig, caplog: pytest.LogCaptureFixture
) -> None:
    fact: JsonDict = {
        "fact_type": "password_reuse",
        "node_id": "dev",
        "target_node_id": "bak",
        "subject": "Совпадение паролей",
        "rationale": "Подтвердил владелец",
        "author": "operator",
    }
    agent_report = _ws_report(inv, app_ssh=False)
    bodies: list[tuple[str, JsonDict]] = [
        ("/facts", {**fact, CANARY: 1}),
        ("/facts", {**fact, "fact_type": CANARY}),
        ("/facts", {**fact, "node_id": CANARY}),
        ("/facts", {**fact, "target_node_id": CANARY}),
        ("/facts", {**fact, "supersedes_fact_id": CANARY}),
        ("/facts", {**fact, "expires_at": CANARY}),
        ("/facts", {**fact, "attributes": {CANARY: 1}}),
        ("/facts", {**fact, "attributes": {f"password_{CANARY}": 1}}),
        ("/facts", {**fact, "attributes": {"group_id": {"password": {CANARY: 1}}}}),
        ("/facts", {**fact, "attributes": {"group_id": f"{CANARY} with spaces"}}),
        ("/facts", {**fact, "attributes": {"group_id": CANARY * 9}}),
        ("/facts", {**fact, "attributes": {"nodes": ["dev", CANARY]}}),
        ("/facts", {**fact, "attributes": {"target_access_level": CANARY}}),
        ("/facts", {**fact, "subject": f"$6${CANARY}"}),
        (f"/facts/{CANARY}/revoke", {"reason": "Проверка", "author": "operator"}),
        (f"/facts/{CANARY}/revoke", {"reason": f"$6${CANARY}", "author": "operator"}),
        ("/checks", {"goal_id": CANARY}),
        ("/checks", {"trigger": CANARY}),
        ("/checks", {"goal_id": {CANARY: CANARY}}),
        ("/plans/preview", {"snapshot_id": CANARY}),
        ("/rounds", {"baseline_snapshot_id": CANARY}),
        ("/rounds", {"baseline_snapshot_id": "x", "goal_id": CANARY}),
        ("/rounds", {"baseline_snapshot_id": "x", "note": f"$6${CANARY}"}),
        ("/rounds", {"baseline_snapshot_id": "x", "change_timestamp_mode": CANARY}),
        (f"/rounds/{CANARY}/shown", {"snapshot_id": CANARY, "new_path_ids": [CANARY]}),
        (f"/rounds/{CANARY}/stop", {"reason": "Проверка"}),
        (f"/{CANARY}", {}),
        ("/agent/reports", {CANARY: CANARY}),
        ("/agent/reports", {**agent_report, "node_id": CANARY}),
        ("/agent/reports", {**agent_report, "agent_id": CANARY}),
        ("/agent/reports", {**agent_report, "mgmt_isolation_notes": f"$y${CANARY}"}),
    ]
    paths = [
        f"/{CANARY}",
        f"/checks/{CANARY}",
        f"/snapshots/{CANARY}",
        f"/reports/{CANARY}",
        f"/rounds/{CANARY}",
        f"/comparisons?before={CANARY}&after={CANARY}",
        f"/comparisons?{CANARY}=1",
        f"/facts?node_id={CANARY}",
        f"/facts?source={CANARY}",
        f"/facts?status={CANARY}",
        f"/snapshots?limit={CANARY}",
        f"/snapshots?goal_id={CANARY}",
    ]
    with caplog.at_level(logging.DEBUG), _lab(tmp_path) as (client, _):
        for path, body in bodies:
            resp = client.post(f"/api/v1{path}", json=body, headers=OPERATOR_HEADERS)
            assert 400 <= resp.status_code < 500, (path, resp.status_code)
            assert CANARY not in resp.text, (path, resp.text)
            assert set(resp.json()) == {"error_code", "message", "details"}
        for path in paths:
            resp = client.get(f"/api/v1{path}", headers={"X-Role": "operator"})
            assert resp.status_code < 500 and CANARY not in resp.text, (path, resp.text)
        raw = client.post(
            "/api/v1/facts", content=f'{{"{CANARY}": '.encode(), headers=OPERATOR_HEADERS
        )
        assert raw.status_code == 422 and CANARY not in raw.text
        assert CANARY not in client.get("/api/v1/lab", headers={"X-Role": CANARY}).text
    # The test HTTP client logs its own URLs; the service must not.
    server_log = [r.getMessage() for r in caplog.records if not r.name.startswith("http")]
    assert not [line for line in server_log if CANARY in line]
    with sqlite3.connect(tmp_path / "audit.sqlite3") as conn:
        assert CANARY not in "\n".join(conn.iterdump())


def test_unexpected_failure_is_a_clean_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    with _lab(tmp_path) as (client, state):

        def boom(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError(CANARY)

        monkeypatch.setattr(state.db, "get_check", boom)
        resp = client.get("/api/v1/checks/x")
        assert resp.status_code == 500
        assert resp.json()["error_code"] == "internal_error"
        assert CANARY not in resp.text and CANARY not in caplog.text
        assert "RuntimeError" in caplog.text


def test_body_limit_and_security_headers(tmp_path: Path) -> None:
    with _lab(tmp_path, replace(QUIET, max_body_bytes=2048)) as (client, _):
        declared = client.post("/api/v1/checks", content=b"x" * 4096, headers=OPERATOR_HEADERS)
        chunked = client.post(
            "/api/v1/checks", content=iter([b"x" * 1500] * 3), headers=OPERATOR_HEADERS
        )
        for resp in (declared, chunked):
            assert resp.status_code == 413
            assert resp.json()["error_code"] == "payload_too_large"
        ok = client.get("/api/v1/lab", headers={"Origin": "http://evil.example"})
        assert ok.headers["x-content-type-options"] == "nosniff"
        assert ok.headers["cache-control"] == "no-store"
        assert "access-control-allow-origin" not in ok.headers


# ----------------------------------------------------------------------
# 9-12. Lists, attention items, measures, graph
# ----------------------------------------------------------------------


def test_snapshot_list_is_light(
    tmp_path: Path, inv: InventoryConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _lab(tmp_path) as (client, state):
        _push_baseline_six_nodes(client, inv)
        report = _report_after_check(client)

        def forbidden(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("list must not load full snapshots")

        monkeypatch.setattr(state.db, "list_snapshots", forbidden)
        monkeypatch.setattr(state.db, "get_snapshot", forbidden)
        item = client.get("/api/v1/snapshots").json()["items"][0]
        assert "facts" not in item
        assert item["id"] == report["snapshot_id"]
        assert item["facts_count"] == len(report["snapshot"]["facts"])
        assert item["found_confirmed_count"] == 4
        assert item["mode"] == "lab" and item["target_node"] == "db"


def test_new_account_suggestion_becomes_a_path_only_after_confirmation(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    def bak(*, password: bool | None) -> JsonDict:
        known = password is not None
        return _node_report(
            inv,
            "bak",
            listening_services=[
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.29.0.15", zones=["user"]
                )
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True,
                ports=[22],
                config_known=known,
                password_authentication=password,
                pubkey_authentication=True if known else None,
            ),
            local_accounts=[
                LocalAccountReport(user="root", is_admin=True, pwd_login="locked"),
                LocalAccountReport(user="ops", pwd_login="enabled"),
                LocalAccountReport(user="audit", pwd_login="enabled"),
                LocalAccountReport(user="daemon2", login_shell=False),
            ],
        )

    with _lab(tmp_path) as (client, _):
        _push_baseline_six_nodes(client, inv)
        _push(client, bak(password=False))
        items = _report_after_check(client)["attention_items"]
        accounts = [i for i in items if i["kind"] == "new_account"]
        assert [i["title"] for i in accounts] == ["На узле bak новая учётная запись audit"]
        assert "выключен" in accounts[0]["details"]

        _push(client, bak(password=True))
        item = next(
            i for i in _report_after_check(client)["attention_items"] if i["kind"] == "new_account"
        )
        groups = [s["attributes"]["group_id"] for s in item["suggested_facts"]]
        assert groups[0] == "grp-ops-01", "the known group comes first"
        ws = next(s for s in item["suggested_facts"] if s["node_id"] == "ws")
        assert ws["attributes"]["target_user"] == "audit"
        assert ws["attributes"]["nodes"] == ["ws", "bak"]
        assert not [s for s in item["suggested_facts"] if s["node_id"] == "db"]

        for suggestion in item["suggested_facts"]:
            body = {k: v for k, v in suggestion.items() if k != "button_label"}
            resp = client.post(
                "/api/v1/facts", json={**body, "author": "operator"}, headers=OPERATOR_HEADERS
            )
            assert resp.status_code == 200, resp.text
        answered = _report_after_check(client)["attention_items"]
        assert not [i for i in answered if i["kind"] == "new_account"]

        _push(client, bak(password=None))
        kinds = {i["kind"] for i in _report_after_check(client)["attention_items"]}
        assert "unknown_sshd_config" in kinds


def test_unknown_key_owner_is_reported(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, _):
        _push_baseline_six_nodes(client, inv, include_paths=False)
        _push(client, _dev_report(inv, trusted=True))
        items = _report_after_check(client)["attention_items"]
        assert [(i["kind"], i["node_id"]) for i in items] == [("unknown_key_owner", "dev")]
        _push(client, _ws_report(inv, app_ssh=False))
        assert _report_after_check(client)["attention_items"] == []


def test_graph_edges_follow_actions(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, _):
        _push_baseline_six_nodes(client, inv)
        report = _report_after_check(client)
        expected = {
            (a["from_node"], a["to_node"], a["network"] or "local", p["id"])
            for p in report["confirmed_paths"]
            for a in p["actions"]
        }
        actual = {
            (e["source"], e["target"], e["network"], pid)
            for e in report["graph"]["edges"]
            for pid in e["path_ids"]
        }
        assert actual == expected


def test_derived_measure_can_be_previewed(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, _):
        _push_baseline_six_nodes(client, inv)
        # A new trust for the ws key straight on bak: no catalog measure is about it.
        _push(
            client,
            _node_report(
                inv,
                "bak",
                listening_services=[
                    ListeningServiceReport(
                        port=22, service="ssh", bind_address="0.0.0.0", zones=["user", "core"]
                    )
                ],
                sshd_config=SshdEffectiveConfigReport(
                    running=True,
                    ports=[22],
                    password_authentication=False,
                    pubkey_authentication=True,
                ),
                authorized_keys=[AuthorizedKeyReport(target_user="ops", key_id="KEY-WS")],
                public_key_identities=[PublicKeyIdentityReport(user="ops", key_id="KEY-BAK")],
                peer_reachability=[
                    PeerReachabilityReport(
                        network="core", target_node="db", port=22, service="ssh", reachable=True
                    )
                ],
            ),
        )
        report = _report_after_check(client)
        derived = [m["id"] for m in report["catalog_measures"] if m["origin"] == "derived"]
        assert derived
        preview = client.post(
            "/api/v1/plans/preview",
            json={"snapshot_id": report["snapshot_id"], "measure_ids": derived[:1]},
        )
        assert preview.status_code == 200, preview.text
        assert preview.json()["applied_to_lab"] is False


def test_repeated_revoke_keeps_the_first_record(tmp_path: Path) -> None:
    with _lab(tmp_path) as (client, state):
        url = "/api/v1/facts/seed-pwd-dev-bak/revoke"
        first = {"reason": "Пароли разведены", "author": "operator"}
        assert client.post(url, json=first, headers=OPERATOR_HEADERS).status_code == 200
        second = {"reason": "Другая причина", "author": "someone"}
        assert client.post(url, json=second, headers=OPERATOR_HEADERS).status_code == 409
        fact = state.db.get_manual_fact("seed-pwd-dev-bak")
        assert fact is not None and fact.revoke_reason == "Пароли разведены"


@pytest.mark.parametrize(("value", "is_open"), [("true", True), ("false", False), ("", False)])
def test_operator_role_is_open_only_when_asked(value: str, is_open: bool) -> None:
    settings = ApiSettings.from_env({"OPERATOR_CODE": "123456", "OPERATOR_OPEN": value})
    assert (settings.operator_code is None) is is_open
