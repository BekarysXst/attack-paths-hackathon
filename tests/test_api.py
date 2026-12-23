"""API, ops runner, report builder, and acceptance tests (T07, T13-T17, T19)."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.api import WorkingOperationsRunner, create_app
from backend.contracts import (
    AgentNodeReport,
    AuthorizedKeyReport,
    CheckStatus,
    InventoryConfig,
    ListeningServiceReport,
    LocalAccountReport,
    OperationCheckResult,
    OperationStatus,
    OverallVerdict,
    PeerReachabilityReport,
    PublicKeyIdentityReport,
    RoundStatus,
    SshdEffectiveConfigReport,
    load_inventory_config,
    utc_now,
)
from backend.contracts.openapi_spec import build_contract_app

ROOT_DIR = Path(__file__).resolve().parent.parent
OPERATOR_HEADERS = {"X-Role": "operator"}
OBSERVER_HEADERS = {"X-Role": "observer"}


class MockOpsRunner:
    """Configurable mock WorkingOperationsRunner for deterministic API tests."""

    def __init__(
        self,
        *,
        web_status: OperationStatus = OperationStatus.PASSED,
        backup_status: OperationStatus = OperationStatus.PASSED,
        before_return: Callable[[], None] | None = None,
    ) -> None:
        self.web_status = web_status
        self.backup_status = backup_status
        self.before_return = before_return
        self.calls = 0

    def run_all(self, inventory: InventoryConfig) -> list[OperationCheckResult]:
        self.calls += 1
        if self.before_return is not None:
            self.before_return()
        now = utc_now()
        results: list[OperationCheckResult] = []
        for op in inventory.working_operations:
            st = self.web_status if op.id == "web_health" else self.backup_status
            results.append(
                OperationCheckResult(
                    operation_id=op.id,
                    name=op.name,
                    node_id=op.node_id,
                    status=st,
                    checked_at=now,
                    duration_ms=5,
                    details=(
                        "mock check ok"
                        if st == OperationStatus.PASSED
                        else "mock check failed"
                    ),
                    error=None if st == OperationStatus.PASSED else f"Сбой {op.id} в тесте",
                    recovery_hint=None if st == OperationStatus.PASSED else op.recovery_hint,
                )
            )
        return results


def _agent_report(
    node_id: str,
    agent_id: str,
    ts: datetime,
    *,
    listening_services: list[ListeningServiceReport] | None = None,
    sshd_config: SshdEffectiveConfigReport | None = None,
    authorized_keys: list[AuthorizedKeyReport] | None = None,
    public_key_identities: list[PublicKeyIdentityReport] | None = None,
    peer_reachability: list[PeerReachabilityReport] | None = None,
    mgmt_isolation_ok: bool = True,
) -> dict[str, object]:
    model = AgentNodeReport(
        node_id=node_id,
        agent_id=agent_id,
        reported_at=ts,
        listening_services=listening_services or [],
        sshd_config=sshd_config,
        authorized_keys=authorized_keys or [],
        public_key_identities=public_key_identities or [],
        peer_reachability=peer_reachability or [],
        local_accounts=[LocalAccountReport(user="ops", pwd_login="enabled")],
        mgmt_isolation_ok=mgmt_isolation_ok,
    )
    return model.model_dump(mode="json")


def _push_baseline_six_nodes(
    client: TestClient,
    inventory: InventoryConfig,
    *,
    include_paths: bool = True,
    exclude: set[str] | None = None,
    db_mgmt_isolation_ok: bool = True,
) -> None:
    """Push 6-node agent reports; when include_paths=True creates 3 baseline paths for db_any."""
    ts = utc_now()
    excluded = exclude or set()
    node_map = inventory.node_map()

    reports: dict[str, dict[str, object]] = {
        "ws": _agent_report(
            "ws",
            node_map["ws"].agent_id,
            ts,
            public_key_identities=(
                [PublicKeyIdentityReport(user="ops", key_id="KEY-WS")]
                if include_paths
                else []
            ),
            peer_reachability=(
                [
                    PeerReachabilityReport(
                        network="user", target_node="app", port=22, service="ssh", reachable=True
                    ),
                    PeerReachabilityReport(
                        network="user", target_node="web", port=8080, service="http", reachable=True
                    ),
                    PeerReachabilityReport(
                        network="user", target_node="dev", port=22, service="ssh", reachable=True
                    ),
                ]
                if include_paths
                else [
                    PeerReachabilityReport(
                        network="user", target_node="app", port=22, service="ssh", reachable=False
                    ),
                    PeerReachabilityReport(
                        network="user", target_node="web", port=8080, service="http", reachable=True
                    ),
                    PeerReachabilityReport(
                        network="user", target_node="dev", port=22, service="ssh", reachable=True
                    ),
                ]
            ),
        ),
        "web": _agent_report(
            "web",
            node_map["web"].agent_id,
            ts,
            listening_services=[
                ListeningServiceReport(
                    port=8080, service="http", bind_address="172.29.0.12", zones=["user"]
                )
            ],
            peer_reachability=(
                [
                    PeerReachabilityReport(
                        network="user", target_node="app", port=22, service="ssh", reachable=True
                    ),
                    PeerReachabilityReport(
                        network="user", target_node="app", port=8000, service="app", reachable=True
                    ),
                ]
                if include_paths
                else [
                    PeerReachabilityReport(
                        network="user", target_node="app", port=22, service="ssh", reachable=False
                    ),
                    PeerReachabilityReport(
                        network="user", target_node="app", port=8000, service="app", reachable=True
                    ),
                ]
            ),
        ),
        "dev": _agent_report(
            "dev",
            node_map["dev"].agent_id,
            ts,
            listening_services=[
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.29.0.13", zones=["user"]
                )
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True, ports=[22], password_authentication=False, pubkey_authentication=True
            ),
            authorized_keys=(
                [AuthorizedKeyReport(target_user="ops", key_id="KEY-WS")]
                if include_paths
                else []
            ),
            peer_reachability=(
                [
                    PeerReachabilityReport(
                        network="user", target_node="bak", port=22, service="ssh", reachable=True
                    )
                ]
                if include_paths
                else [
                    PeerReachabilityReport(
                        network="user", target_node="bak", port=22, service="ssh", reachable=False
                    )
                ]
            ),
        ),
        "app": _agent_report(
            "app",
            node_map["app"].agent_id,
            ts,
            listening_services=(
                [
                    ListeningServiceReport(
                        port=22, service="ssh", bind_address="172.29.0.14", zones=["user"]
                    ),
                    ListeningServiceReport(
                        port=8000, service="app", bind_address="172.29.0.14", zones=["user"]
                    ),
                ]
                if include_paths
                else [
                    ListeningServiceReport(
                        port=8000, service="app", bind_address="172.29.0.14", zones=["user"]
                    ),
                ]
            ),
            sshd_config=SshdEffectiveConfigReport(
                running=True, ports=[22], password_authentication=False, pubkey_authentication=True
            ),
            authorized_keys=(
                [AuthorizedKeyReport(target_user="ops", key_id="KEY-WS")]
                if include_paths
                else []
            ),
            peer_reachability=[
                PeerReachabilityReport(
                    network="core", target_node="db", port=5432, service="db", reachable=True
                )
            ],
        ),
        "bak": _agent_report(
            "bak",
            node_map["bak"].agent_id,
            ts,
            listening_services=[
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.29.0.15", zones=["user"]
                )
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True,
                ports=[22],
                password_authentication=include_paths,
                pubkey_authentication=True,
            ),
            public_key_identities=(
                [PublicKeyIdentityReport(user="ops", key_id="KEY-BAK")]
                if include_paths
                else []
            ),
            peer_reachability=(
                [
                    PeerReachabilityReport(
                        network="core", target_node="db", port=22, service="ssh", reachable=True
                    ),
                    PeerReachabilityReport(
                        network="core", target_node="db", port=5432, service="db", reachable=True
                    ),
                ]
                if include_paths
                else [
                    PeerReachabilityReport(
                        network="core", target_node="db", port=22, service="ssh", reachable=False
                    ),
                    PeerReachabilityReport(
                        network="core", target_node="db", port=5432, service="db", reachable=True
                    ),
                ]
            ),
        ),
        "db": _agent_report(
            "db",
            node_map["db"].agent_id,
            ts,
            listening_services=[
                ListeningServiceReport(
                    port=5432, service="db", bind_address="172.30.0.16", zones=["core"]
                ),
                ListeningServiceReport(
                    port=22, service="ssh", bind_address="172.30.0.16", zones=["core"]
                ),
            ],
            sshd_config=SshdEffectiveConfigReport(
                running=True,
                ports=[22],
                password_authentication=False,
                permit_root_login="prohibit-password",
                pubkey_authentication=True,
            ),
            authorized_keys=(
                [AuthorizedKeyReport(target_user="root", key_id="KEY-BAK")]
                if include_paths
                else []
            ),
            mgmt_isolation_ok=db_mgmt_isolation_ok,
        ),
    }

    for nid, payload in reports.items():
        if nid in excluded:
            continue
        resp = client.post("/api/v1/agent/reports", json=payload)
        assert resp.status_code == 200, resp.text
        assert resp.json()["accepted"] is True


def _run_check_and_wait(
    client: TestClient,
    *,
    goal_id: str = "db_any",
    idempotency_key: str | None = None,
) -> dict[str, object]:
    body: dict[str, object] = {"goal_id": goal_id}
    if idempotency_key is not None:
        body["idempotency_key"] = idempotency_key
    resp = client.post("/api/v1/checks", json=body, headers=OPERATOR_HEADERS)
    assert resp.status_code == 200, resp.text
    check_id = resp.json()["id"]

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        poll = client.get(f"/api/v1/checks/{check_id}")
        assert poll.status_code == 200
        data: dict[str, object] = poll.json()
        if data["status"] in (CheckStatus.COMPLETED.value, CheckStatus.FAILED.value):
            return data
        time.sleep(0.01)
    raise AssertionError(f"Check {check_id} did not complete within timeout")


def test_openapi_routes_match_frozen_contract(tmp_path: Path) -> None:
    """Verify runtime FastAPI app exposes every /api/v1 path & method from openapi_spec.py."""
    frozen = build_contract_app().openapi()["paths"]
    runtime_app = create_app(db_path=tmp_path / "contract.sqlite3", ops_runner=MockOpsRunner())
    runtime = runtime_app.openapi()["paths"]

    for path, methods in frozen.items():
        assert path in runtime, f"Missing API route {path}"
        for method in methods:
            assert method in runtime[path], f"Missing {method.upper()} on {path}"


def test_working_operations_runner_http_checks() -> None:
    """Verify WorkingOperationsRunner executes GET web_health and POST backup_verify via httpx."""
    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.method == "POST" and request.url.path == "/backup/verify":
            return httpx.Response(200, json={"status": "ok", "verified": True})
        return httpx.Response(404, json={"status": "error"})

    ok_runner = WorkingOperationsRunner(
        client_factory=lambda timeout: httpx.Client(
            transport=httpx.MockTransport(ok_handler), timeout=timeout
        )
    )
    ok_results = ok_runner.run_all(inv)
    assert [r.status for r in ok_results] == [OperationStatus.PASSED, OperationStatus.PASSED]

    def fail_backup_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(503, json={"status": "error", "detail": "db_unreachable"})

    fail_runner = WorkingOperationsRunner(
        client_factory=lambda timeout: httpx.Client(
            transport=httpx.MockTransport(fail_backup_handler), timeout=timeout
        )
    )
    fail_results = fail_runner.run_all(inv)
    by_id = {r.operation_id: r for r in fail_results}
    assert by_id["web_health"].status == OperationStatus.PASSED
    assert by_id["backup_verify"].status == OperationStatus.FAILED
    assert by_id["backup_verify"].error is not None
    assert by_id["backup_verify"].recovery_hint is not None


def test_t07_goal_switch_and_comparison_refusal(tmp_path: Path) -> None:
    """T07: db_any vs db_admin yield different results; GET /comparisons refuses cross-goal."""
    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")
    app = create_app(db_path=tmp_path / "t07.sqlite3", ops_runner=MockOpsRunner())

    with TestClient(app) as client:
        # Push nodes where user access to db exists (app->db:5432 stored_credential),
        # but NO admin access to db (remove root SSH key on db).
        _push_baseline_six_nodes(client, inv, include_paths=True)
        # Override db so root SSH key is absent -> only db_any (user) access exists
        node_db = inv.node_map()["db"]
        resp = client.post(
            "/api/v1/agent/reports",
            json=_agent_report(
                "db",
                node_db.agent_id,
                utc_now(),
                listening_services=[
                    ListeningServiceReport(
                        port=5432, service="db", bind_address="172.30.0.16", zones=["core"]
                    )
                ],
                sshd_config=SshdEffectiveConfigReport(
                    running=True, ports=[22], password_authentication=False, permit_root_login="no"
                ),
                authorized_keys=[],
            ),
        )
        assert resp.status_code == 200

        chk_any = _run_check_and_wait(client, goal_id="db_any")
        chk_admin = _run_check_and_wait(client, goal_id="db_admin")
        snap_any = str(chk_any["snapshot_id"])
        snap_admin = str(chk_admin["snapshot_id"])

        rep_any = client.get(f"/api/v1/reports/{snap_any}").json()
        rep_admin = client.get(f"/api/v1/reports/{snap_admin}").json()

        assert rep_any["summary"]["found_confirmed_count"] >= 1
        assert rep_any["summary"]["verdict"] == OverallVerdict.PATHS_FOUND.value
        assert rep_admin["summary"]["found_confirmed_count"] == 0
        assert rep_admin["summary"]["verdict"] == OverallVerdict.NO_PATHS_VERIFIED.value

        comp = client.get(
            f"/api/v1/comparisons?before={snap_any}&after={snap_admin}"
        )
        assert comp.status_code == 200
        comp_data = comp.json()
        assert comp_data["comparable"] is False
        assert len(comp_data["refusal_reasons"]) >= 2


def test_t13_and_t16_remediation_comparison_and_staleness(tmp_path: Path) -> None:
    """T13 & T16: preview is read-only, plan turns stale on new facts, fix -> NO_PATHS_VERIFIED."""
    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")
    app = create_app(db_path=tmp_path / "t13.sqlite3", ops_runner=MockOpsRunner())

    with TestClient(app) as client:
        _push_baseline_six_nodes(client, inv, include_paths=True)
        chk_before = _run_check_and_wait(client, goal_id="db_any")
        snap_before = str(chk_before["snapshot_id"])

        rep_before = client.get(f"/api/v1/reports/{snap_before}").json()
        assert rep_before["summary"]["found_confirmed_count"] == 3
        assert rep_before["summary"]["verdict"] == OverallVerdict.PATHS_FOUND.value
        assert rep_before["summary"]["green_allowed"] is False
        assert rep_before["recommended_plan"]["stale"] is False
        assert len(rep_before["graph"]["nodes"]) == 6
        assert len(rep_before["graph"]["edges"]) >= 1

        # Preview plan (read-only, available to observer as well)
        preview = client.post(
            "/api/v1/plans/preview",
            json={"snapshot_id": snap_before, "measure_ids": ["M-01", "M-02"]},
            headers=OBSERVER_HEADERS,
        )
        assert preview.status_code == 200
        preview_data = preview.json()
        assert preview_data["applied_to_lab"] is False
        assert preview_data["forecast"]["all_paths_eliminated"] is True
        assert preview_data["forecast"]["ops_safe"] is True

        # T16: Add a manual fact -> old report's recommended_plan becomes stale dynamically
        mf_resp = client.post(
            "/api/v1/facts",
            json={
                "fact_type": "password_reuse",
                "node_id": "ws",
                "target_node_id": "dev",
                "subject": "Временная учебная группа",
                "rationale": "Проверка устаревания плана T16",
                "author": "operator",
                "attributes": {"group_id": "grp-test-stale", "nodes": ["ws", "dev"]},
            },
            headers=OPERATOR_HEADERS,
        )
        assert mf_resp.status_code == 200
        mf_id = mf_resp.json()["id"]

        rep_before_stale = client.get(f"/api/v1/reports/{snap_before}").json()
        assert rep_before_stale["recommended_plan"]["stale"] is True
        assert rep_before_stale["recommended_plan"]["stale_reason"] is not None

        # Revoke the temporary fact
        rev = client.post(
            f"/api/v1/facts/{mf_id}/revoke",
            json={"reason": "Откат временного факта", "author": "operator"},
            headers=OPERATOR_HEADERS,
        )
        assert rev.status_code == 200

        # T13: Simulate manual remediation applied on lab -> 0 paths + both ops PASSED
        _push_baseline_six_nodes(client, inv, include_paths=False)
        chk_after = _run_check_and_wait(client, goal_id="db_any")
        snap_after = str(chk_after["snapshot_id"])

        rep_after = client.get(f"/api/v1/reports/{snap_after}").json()
        assert rep_after["summary"]["found_confirmed_count"] == 0
        assert rep_after["summary"]["found_conditional_count"] == 0
        assert rep_after["summary"]["verdict"] == OverallVerdict.NO_PATHS_VERIFIED.value
        assert rep_after["summary"]["green_allowed"] is True
        assert (
            rep_after["summary"]["verdict_text"]
            == "В пределах проверенной модели путей до базы не найдено. Рабочие сервисы доступны"
        )

        comp = client.get(
            f"/api/v1/comparisons?before={snap_before}&after={snap_after}"
        )
        assert comp.status_code == 200
        comp_data = comp.json()
        assert comp_data["comparable"] is True
        assert len(comp_data["removed_paths"]) == 3
        assert comp_data["added_paths"] == []
        assert comp_data["persisted_paths"] == []
        assert comp_data["verdict"] == OverallVerdict.NO_PATHS_VERIFIED.value
        assert all(
            op["status"] == OperationStatus.PASSED.value
            for op in comp_data["after_operations"]
        )


def test_t14_zero_paths_but_backup_verify_failed_rejects_plan(tmp_path: Path) -> None:
    """T14: 0 paths but backup_verify FAILED -> PLAN_REJECTED_OPS_FAILED, green_allowed=False."""
    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")
    runner = MockOpsRunner(
        web_status=OperationStatus.PASSED,
        backup_status=OperationStatus.FAILED,
    )
    app = create_app(db_path=tmp_path / "t14.sqlite3", ops_runner=runner)

    with TestClient(app) as client:
        _push_baseline_six_nodes(client, inv, include_paths=False)
        chk = _run_check_and_wait(client, goal_id="db_any")
        snap_id = str(chk["snapshot_id"])

        rep = client.get(f"/api/v1/reports/{snap_id}").json()
        assert rep["summary"]["found_confirmed_count"] == 0
        assert rep["summary"]["verdict"] == OverallVerdict.PLAN_REJECTED_OPS_FAILED.value
        assert rep["summary"]["green_allowed"] is False
        assert "План не принят" in rep["summary"]["verdict_text"]
        assert any("backup_verify" in r for r in rep["summary"]["green_blocked_reasons"])


def test_t15_check_idempotency_and_late_check_superseded(tmp_path: Path) -> None:
    """T15: duplicate idempotency_key returns existing check; late check is superseded."""
    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")

    first_started = threading.Event()
    release_first = threading.Event()
    call_counter = 0
    counter_lock = threading.Lock()

    class LateSimOpsRunner(MockOpsRunner):
        def run_all(self, inventory: InventoryConfig) -> list[OperationCheckResult]:
            nonlocal call_counter
            with counter_lock:
                call_counter += 1
                my_call = call_counter
            if my_call == 2:
                # Second check invocation is the slow Check 1 (first was idempotent check)
                first_started.set()
                release_first.wait(timeout=5.0)
            return super().run_all(inventory)

    app = create_app(db_path=tmp_path / "t15.sqlite3", ops_runner=LateSimOpsRunner())

    with TestClient(app) as client:
        _push_baseline_six_nodes(client, inv, include_paths=True)

        # 1. Idempotency key deduplication
        r1 = client.post(
            "/api/v1/checks",
            json={"goal_id": "db_any", "idempotency_key": "idem-key-001"},
            headers=OPERATOR_HEADERS,
        )
        r2 = client.post(
            "/api/v1/checks",
            json={"goal_id": "db_any", "idempotency_key": "idem-key-001"},
            headers=OPERATOR_HEADERS,
        )
        assert r1.status_code == 200 and r2.status_code == 200
        assert r1.json()["id"] == r2.json()["id"]

        # Wait for idempotent check to finish
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            st = client.get(f"/api/v1/checks/{r1.json()['id']}").json()
            if st["status"] == CheckStatus.COMPLETED.value:
                break
            time.sleep(0.01)

        # 2. Late response protection: start slow check A, then fast check B
        chk_a_resp = client.post(
            "/api/v1/checks",
            json={"goal_id": "db_any", "idempotency_key": "slow-check-a"},
            headers=OPERATOR_HEADERS,
        )
        assert chk_a_resp.status_code == 200
        chk_a_id = chk_a_resp.json()["id"]
        assert first_started.wait(timeout=5.0)

        chk_b = _run_check_and_wait(client, goal_id="db_any", idempotency_key="fast-check-b")
        assert chk_b["status"] == CheckStatus.COMPLETED.value
        snap_b = chk_b["snapshot_id"]
        assert snap_b is not None

        # Now release slow Check A
        release_first.set()
        deadline = time.monotonic() + 5.0
        chk_a_final: dict[str, object] = {}
        while time.monotonic() < deadline:
            chk_a_final = client.get(f"/api/v1/checks/{chk_a_id}").json()
            if chk_a_final["status"] == CheckStatus.COMPLETED.value:
                break
            time.sleep(0.01)

        assert chk_a_final["superseded_by_check_id"] == chk_b["id"]
        assert chk_a_final["snapshot_id"] is None

        lab = client.get("/api/v1/lab").json()
        assert lab["latest_snapshot_id"] == snap_b


@pytest.mark.parametrize(
    ("elapsed_ms", "expected_within", "expected_status"),
    [
        (119_999, True, RoundStatus.COMPLETED_WITHIN_LIMIT.value),
        (120_000, True, RoundStatus.COMPLETED_WITHIN_LIMIT.value),
        (120_001, False, RoundStatus.COMPLETED_OVER_LIMIT.value),
    ],
)
def test_t17_jury_round_server_timing_boundaries_and_reload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    elapsed_ms: int,
    expected_within: bool,
    expected_status: str,
) -> None:
    """T17: 119999/120000 -> within_limit=True, 120001 -> False; F5 recovery; rejects duration."""
    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")
    app = create_app(db_path=tmp_path / f"t17_{elapsed_ms}.sqlite3", ops_runner=MockOpsRunner())

    with TestClient(app) as client:
        _push_baseline_six_nodes(client, inv, include_paths=False)
        chk_base = _run_check_and_wait(client, goal_id="db_any")
        snap_base = str(chk_base["snapshot_id"])

        # Client attempting to supply duration_ms on POST /rounds or /shown must be rejected (422)
        bad_start = client.post(
            "/api/v1/rounds",
            json={
                "baseline_snapshot_id": snap_base,
                "goal_id": "db_any",
                "duration_ms": 1000,
            },
            headers=OPERATOR_HEADERS,
        )
        assert bad_start.status_code == 422

        # Control monotonic clock ONLY around start_round and mark_round_shown
        base_ns = 10_000_000_000_000
        monkeypatch.setattr(time, "monotonic_ns", lambda: base_ns)
        start_resp = client.post(
            "/api/v1/rounds",
            json={"baseline_snapshot_id": snap_base, "goal_id": "db_any"},
            headers=OPERATOR_HEADERS,
        )
        assert start_resp.status_code == 200
        round_id = start_resp.json()["id"]
        assert start_resp.json()["status"] == RoundStatus.RUNNING.value

        # Simulate agent report creating a new attack path during active round -> AWAITING_RENDER
        monkeypatch.undo()
        node_dev = inv.node_map()["dev"]
        node_ws = inv.node_map()["ws"]
        client.post(
            "/api/v1/agent/reports",
            json=_agent_report(
                "ws",
                node_ws.agent_id,
                utc_now(),
                public_key_identities=[PublicKeyIdentityReport(user="ops", key_id="KEY-WS")],
                peer_reachability=[
                    PeerReachabilityReport(
                        network="user", target_node="app", port=22, service="ssh", reachable=True
                    ),
                ],
            ),
        )
        node_app = inv.node_map()["app"]
        client.post(
            "/api/v1/agent/reports",
            json=_agent_report(
                "app",
                node_app.agent_id,
                utc_now(),
                listening_services=[
                    ListeningServiceReport(
                        port=22, service="ssh", bind_address="172.29.0.14", zones=["user"]
                    ),
                    ListeningServiceReport(
                        port=8000, service="app", bind_address="172.29.0.14", zones=["user"]
                    ),
                ],
                sshd_config=SshdEffectiveConfigReport(
                    running=True,
                    ports=[22],
                    password_authentication=False,
                    pubkey_authentication=True,
                ),
                authorized_keys=[AuthorizedKeyReport(target_user="ops", key_id="KEY-WS")],
                peer_reachability=[
                    PeerReachabilityReport(
                        network="core", target_node="db", port=5432, service="db", reachable=True
                    )
                ],
            ),
        )
        _ = node_dev

        restored_mid = client.get(f"/api/v1/rounds/{round_id}").json()
        assert restored_mid["status"] == RoundStatus.AWAITING_RENDER.value
        detected_snap = restored_mid["detected_snapshot_id"]
        assert detected_snap is not None
        assert len(restored_mid["new_path_ids"]) >= 1

        # Client attempting to supply duration_ms on /shown must be rejected (422)
        bad_shown = client.post(
            f"/api/v1/rounds/{round_id}/shown",
            json={
                "snapshot_id": detected_snap,
                "new_path_ids": restored_mid["new_path_ids"],
                "duration_ms": 500,
            },
            headers=OPERATOR_HEADERS,
        )
        assert bad_shown.status_code == 422

        # Server computes duration_ms from monotonic_ns delta
        monkeypatch.setattr(time, "monotonic_ns", lambda: base_ns + elapsed_ms * 1_000_000)
        shown_resp = client.post(
            f"/api/v1/rounds/{round_id}/shown",
            json={
                "snapshot_id": detected_snap,
                "new_path_ids": restored_mid["new_path_ids"],
            },
            headers=OPERATOR_HEADERS,
        )
        monkeypatch.undo()

        assert shown_resp.status_code == 200
        shown_data = shown_resp.json()
        assert shown_data["duration_ms"] == elapsed_ms
        assert shown_data["within_limit"] is expected_within
        assert shown_data["status"] == expected_status

        # F5 reload restoration via GET /rounds/{id}
        reloaded = client.get(f"/api/v1/rounds/{round_id}").json()
        assert reloaded["id"] == round_id
        assert reloaded["duration_ms"] == elapsed_ms
        assert reloaded["within_limit"] is expected_within
        assert reloaded["status"] == expected_status


def test_t19_rbac_unknown_node_and_canary_leak_prevention(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """T19: observer gets 403; unknown node and secret fields rejected; canary never leaks."""
    canary = "CANARY-LEAK-TEST-777"
    db_file = tmp_path / "t19.sqlite3"
    app = create_app(db_path=db_file, ops_runner=MockOpsRunner())

    with caplog.at_level(logging.DEBUG), TestClient(app) as client:
        # 1. Observer (default and explicit) blocked with 403 on all mutating endpoints
        for hdrs in ({}, OBSERVER_HEADERS):
            r_chk = client.post("/api/v1/checks", json={"goal_id": "db_any"}, headers=hdrs)
            assert r_chk.status_code == 403
            assert r_chk.json()["error_code"] == "forbidden"

            r_fact = client.post(
                "/api/v1/facts",
                json={
                    "fact_type": "password_reuse",
                    "node_id": "ws",
                    "subject": "Попытка наблюдателя",
                    "rationale": "Проверка 403",
                    "author": "obs",
                },
                headers=hdrs,
            )
            assert r_fact.status_code == 403

            r_rev = client.post(
                "/api/v1/facts/seed-cred-app-db/revoke",
                json={"reason": "Попытка наблюдателя", "author": "obs"},
                headers=hdrs,
            )
            assert r_rev.status_code == 403

            r_rnd = client.post(
                "/api/v1/rounds",
                json={"baseline_snapshot_id": "snap-missing", "goal_id": "db_any"},
                headers=hdrs,
            )
            assert r_rnd.status_code == 403

            r_shw = client.post(
                "/api/v1/rounds/round-missing/shown",
                json={"snapshot_id": "snap-other", "new_path_ids": ["P-1"]},
                headers=hdrs,
            )
            assert r_shw.status_code == 403

        # 2. Unknown node rejected (400) without echoing canary
        r_unk_fact = client.post(
            "/api/v1/facts",
            json={
                "fact_type": "password_reuse",
                "node_id": canary,
                "subject": "Неизвестный узел",
                "rationale": "Проверка отклонения неизвестного узла",
                "author": "operator",
            },
            headers=OPERATOR_HEADERS,
        )
        assert r_unk_fact.status_code in (400, 422)
        assert canary not in r_unk_fact.text

        r_unk_agent = client.post(
            "/api/v1/agent/reports",
            json=_agent_report(canary, "agent-unknown", utc_now()),
        )
        assert r_unk_agent.status_code in (400, 422)
        assert canary not in r_unk_agent.text

        # 3. Forbidden secret field (extra field + nested attributes.password + private key marker)
        r_extra_secret = client.post(
            "/api/v1/facts",
            json={
                "fact_type": "password_reuse",
                "node_id": "ws",
                "subject": "Запрещённое поле на верхнем уровне",
                "rationale": "Проверка T19",
                "author": "operator",
                "password": canary,
            },
            headers=OPERATOR_HEADERS,
        )
        assert r_extra_secret.status_code == 422
        assert canary not in r_extra_secret.text

        r_nested_secret = client.post(
            "/api/v1/facts",
            json={
                "fact_type": "password_reuse",
                "node_id": "ws",
                "subject": "Запрещённое поле в attributes",
                "rationale": "Проверка T19",
                "author": "operator",
                "attributes": {"password": canary},
            },
            headers=OPERATOR_HEADERS,
        )
        assert r_nested_secret.status_code == 422
        assert canary not in r_nested_secret.text

        r_marker = client.post(
            "/api/v1/facts",
            json={
                "fact_type": "stored_credential",
                "node_id": "ws",
                "target_node_id": "app",
                "subject": f"-----BEGIN OPENSSH PRIVATE KEY----- {canary}",
                "rationale": "Проверка маркера ключа",
                "author": "operator",
            },
            headers=OPERATOR_HEADERS,
        )
        assert r_marker.status_code == 422
        assert canary not in r_marker.text

    # 4. Verify canary NEVER appeared in logs or anywhere in SQLite database
    assert canary not in caplog.text

    with sqlite3.connect(db_file) as conn:
        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        ]
        for table in tables:
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            for row in rows:
                assert canary not in repr(row), f"Canary leaked into SQLite table {table}"


def test_incomplete_snapshot_and_mgmt_isolation_block_green(tmp_path: Path) -> None:
    """Verify 5/6 coverage -> INCOMPLETE_CHECK and mgmt=False -> MGMT_ISOLATION_VIOLATED."""
    inv = load_inventory_config(ROOT_DIR / "config" / "inventory.yaml")
    app = create_app(db_path=tmp_path / "safety.sqlite3", ops_runner=MockOpsRunner())

    with TestClient(app) as client:
        # 1. Full clean snapshot first
        _push_baseline_six_nodes(client, inv, include_paths=False)
        chk_ok = _run_check_and_wait(client, goal_id="db_any")
        snap_ok = str(chk_ok["snapshot_id"])

        # 2. Violation of mgmt isolation
        _push_baseline_six_nodes(client, inv, include_paths=False, db_mgmt_isolation_ok=False)
        chk_mgmt = _run_check_and_wait(client, goal_id="db_any")
        rep_mgmt = client.get(f"/api/v1/reports/{chk_mgmt['snapshot_id']}").json()
        assert rep_mgmt["summary"]["verdict"] == OverallVerdict.MGMT_ISOLATION_VIOLATED.value
        assert rep_mgmt["summary"]["green_allowed"] is False
        assert rep_mgmt["summary"]["last_complete_snapshot_id"] == snap_ok

    # 3. Missing node (5/6) in fresh DB
    app2 = create_app(db_path=tmp_path / "safety_5_6.sqlite3", ops_runner=MockOpsRunner())
    with TestClient(app2) as client2:
        _push_baseline_six_nodes(client2, inv, include_paths=False, exclude={"dev"})
        chk_5_6 = _run_check_and_wait(client2, goal_id="db_any")
        rep_5_6 = client2.get(f"/api/v1/reports/{chk_5_6['snapshot_id']}").json()
        assert rep_5_6["snapshot"]["observed_nodes_count"] == 5
        assert rep_5_6["snapshot"]["expected_nodes_count"] == 6
        assert rep_5_6["summary"]["verdict"] == OverallVerdict.INCOMPLETE_CHECK.value
        assert rep_5_6["summary"]["green_allowed"] is False
