"""A round counts from the change of the lab and always ends, even when nothing has opened."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from test_api import OPERATOR_HEADERS, _run_check_and_wait
from test_audit_api import (
    _app_report,
    _clean_baseline,
    _dev_report,
    _lab,
    _push,
    _start_round,
    _ws_report,
    inv,
)

from backend.api import ApiSettings
from backend.api.state import AppState
from backend.contracts import InventoryConfig, utc_now

__all__ = ["inv"]


def _started_ago(state: AppState, round_id: str, seconds: float) -> None:
    stored = state.db.get_round(round_id)
    assert stored is not None
    past = utc_now() - timedelta(seconds=seconds)
    state.db.update_round(stored.model_copy(update={"started_at": past}))


def _date_reports(state: AppState, node: str, seconds: float) -> None:
    past = (utc_now() - timedelta(seconds=seconds)).isoformat()
    with state.db.transaction() as conn:
        conn.execute(
            "UPDATE agent_reports SET received_at = ?, reported_at = ? WHERE node_id = ?",
            (past, past, node),
        )


def _stop(client: TestClient, round_id: str, *, conclude: bool) -> Any:
    return client.post(
        f"/api/v1/rounds/{round_id}/stop",
        json={"reason": "Изменение проверено", "conclude": conclude},
        headers=OPERATOR_HEADERS,
    )


def test_time_before_the_change_is_not_counted(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        url = f"/api/v1/rounds/{round_id}"
        _started_ago(state, round_id, 300)  # the jury has been typing for five minutes
        _date_reports(state, "ws", 6)
        waiting = client.get(url).json()
        assert (waiting["elapsed_ms"], waiting["change_offset_ms"]) == (0, None)

        _push(client, _app_report(inv, open_ssh=False))
        _date_reports(state, "app", 5)
        _push(client, _app_report(inv, open_ssh=True))
        _push(client, _ws_report(inv, app_ssh=True))
        found = client.get(url).json()
        assert found["status"] == "awaiting_render"
        done = client.post(
            f"{url}/shown",
            json={
                "snapshot_id": found["detected_snapshot_id"],
                "new_path_ids": found["new_path_ids"],
            },
            headers=OPERATOR_HEADERS,
        ).json()
        # Not shorter than the gap since the last report with the old state.
        assert 5_000 <= done["duration_ms"] < 20_000
        assert done["within_limit"] is True


@pytest.mark.parametrize(("pause", "restarts"), [(10, False), (100, True)])
def test_a_later_change_is_a_new_action(
    tmp_path: Path, inv: InventoryConfig, pause: int, restarts: bool
) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        _push(client, _dev_report(inv, trusted=True))
        _started_ago(state, round_id, pause)
        _push(client, _app_report(inv, open_ssh=False))
        _date_reports(state, "app", 4)
        _push(client, _app_report(inv, open_ssh=True))
        offset = client.get(f"/api/v1/rounds/{round_id}").json()["change_offset_ms"]
        assert (offset > 90_000) is restarts


def test_round_ends_by_itself_when_the_change_opens_nothing(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        url = f"/api/v1/rounds/{round_id}"
        _push(client, _dev_report(inv, trusted=True))
        assert _stop(client, round_id, conclude=True).status_code == 409, "not checked yet"
        assert client.get(url).json()["status"] == "running"

        _started_ago(state, round_id, 121)
        _push(client, _dev_report(inv, trusted=True))
        ended = client.get(url).json()
        assert ended["status"] == "completed_no_path"
        assert ended["elapsed_ms"] == ended["limit_ms"] and ended["duration_ms"] is None
        assert "не появилось" in ended["verdict_text"]
        assert client.get("/api/v1/lab").json()["active_round_id"] is None


def test_checked_change_can_be_concluded_and_the_timer_stops(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        _push(client, _dev_report(inv, trusted=True))
        _started_ago(state, round_id, 20)
        _push(client, _dev_report(inv, trusted=True))
        assert client.get(f"/api/v1/rounds/{round_id}").json()["checked_without_path"] is True
        ended = _stop(client, round_id, conclude=True).json()
        assert ended["status"] == "completed_no_path"
        assert 20_000 <= ended["elapsed_ms"] < 30_000
        assert _stop(client, round_id, conclude=True).json()["elapsed_ms"] == ended["elapsed_ms"]


def test_silent_node_keeps_the_round_open(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        _push(client, _dev_report(inv, trusted=True))
        _started_ago(state, round_id, 200)
        _date_reports(state, "bak", 60)
        _push(client, _dev_report(inv, trusted=True))
        assert client.get(f"/api/v1/rounds/{round_id}").json()["status"] == "running"
        assert _stop(client, round_id, conclude=True).status_code == 409


def test_cancelled_round_keeps_its_time(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        _push(client, _dev_report(inv, trusted=True))
        _started_ago(state, round_id, 9)
        stopped = _stop(client, round_id, conclude=False).json()
        assert stopped["status"] == "cancelled"
        assert 9_000 <= stopped["elapsed_ms"] < 15_000


def test_unrelated_change_does_not_hide_a_slow_result(tmp_path: Path, inv: InventoryConfig) -> None:
    """The path rests on the old change of app, so the later key on dev must not restart it."""
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        url = f"/api/v1/rounds/{round_id}"
        _push(client, _app_report(inv, open_ssh=True))
        _started_ago(state, round_id, 110)
        _push(client, _dev_report(inv, trusted=False))
        _date_reports(state, "dev", 5)
        _push(client, _dev_report(inv, trusted=True))
        assert client.get(url).json()["change_offset_ms"] > 90_000, "a new action on the screen"

        _push(client, _ws_report(inv, app_ssh=True))
        found = client.get(url).json()
        assert found["status"] == "awaiting_render"
        assert found["change_offset_ms"] < 5_000 and found["elapsed_ms"] >= 105_000


def test_open_question_keeps_the_round_but_lets_a_person_end_it(
    tmp_path: Path, inv: InventoryConfig
) -> None:
    with _lab(tmp_path) as (client, state):
        round_id = _start_round(client, _clean_baseline(client, inv))["id"]
        url = f"/api/v1/rounds/{round_id}"
        report = _dev_report(inv, trusted=False)
        report["listening_services"].append(
            {"port": 9000, "service": "unknown", "bind_address": "172.29.0.13", "zones": ["user"]}
        )
        _push(client, report)
        _started_ago(state, round_id, 200)
        _push(client, report)
        waiting = client.get(url).json()
        assert waiting["status"] == "running", "an answer may still open a path"
        assert (waiting["open_questions"], waiting["checked_without_path"]) == (1, True)
        ended = _stop(client, round_id, conclude=True).json()
        assert ended["status"] == "completed_no_path"
        assert "без ответа" in ended["verdict_text"]


def test_round_waits_until_the_lab_is_quiet(tmp_path: Path, inv: InventoryConfig) -> None:
    with _lab(tmp_path, ApiSettings(report_wait_sec=0, settle_sec=12)) as (client, state):
        _clean_baseline(client, inv)
        client.get("/api/v1/lab")  # every open screen asks once a second
        _push(client, _dev_report(inv, trusted=True))
        client.get("/api/v1/lab")
        baseline = str(_run_check_and_wait(client)["snapshot_id"])
        body = {"baseline_snapshot_id": baseline}
        refused = client.post("/api/v1/rounds", json=body, headers=OPERATOR_HEADERS)
        assert (refused.status_code, refused.json()["error_code"]) == (409, "lab_settling")
        assert state.live.settling_sec(0) == 0
        assert 0 < state.live.settling_sec(12) <= 12
