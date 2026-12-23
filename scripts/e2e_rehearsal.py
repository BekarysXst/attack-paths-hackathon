#!/usr/bin/env python3
"""Live end-to-end acceptance verifier & 3-round jury rehearsal runner (Wave 5: E7-1, E7-2).

Verifies against the running Docker Compose stack (6 lab nodes + backend + frontend):
- T01: Clean reset, 6/6 coverage, web_health & backup_verify pass, 3 baseline paths reproduced.
- T02: Separate live mutations of (1) port, (2) sshd service config, (3) trusted SSH public key
       reflected in fresh `auto` facts without touching central app data.
- T13: Manual remediation (M-01 + M-02) -> 0 paths + ops pass -> green verdict + comparison.
- T14: 0 paths + broken backup_verify -> "План не принят" (plan_rejected_ops_failed).
- T09 (live): Missing node -> 5/6 coverage -> "Проверка неполная", green blocked.
- T18 / E7-2: 3 independent live jury round rehearsals after clean reset + remediation,
              recording exact server-measured ms durations (target <= 90s, limit <= 120s).
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx

BASE_URL = "http://127.0.0.1:5173/api/v1"
ROOT = Path(__file__).resolve().parent.parent


def _operator_code() -> str:
    """Read the operator code created by scripts/init_env.sh (empty when it is not set)."""
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return ""
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if line.startswith("OPERATOR_CODE="):
            return line.split("=", 1)[1].strip()
    return ""


OP_HEADERS = {"X-Role": "operator", "X-Operator-Code": _operator_code()}


def run_cmd(cmd: list[str], *, check: bool = True) -> str:
    proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout.strip()


def trigger_and_wait_check(client: httpx.Client, goal_id: str = "db_any") -> dict[str, Any]:
    resp = client.post(
        f"{BASE_URL}/checks",
        json={"goal_id": goal_id, "trigger": "verification"},
        headers=OP_HEADERS,
        timeout=15,
    )
    resp.raise_for_status()
    check_id = resp.json()["id"]
    for _ in range(60):
        st = client.get(f"{BASE_URL}/checks/{check_id}", headers=OP_HEADERS, timeout=10).json()
        if st["status"] in ("completed", "failed"):
            return st
        time.sleep(0.5)
    raise TimeoutError(f"Check {check_id} did not complete in time")


def wait_fresh_push(seconds: float = 11.5) -> None:
    time.sleep(seconds)


def reset_and_wait_6_of_6(client: httpx.Client) -> dict[str, Any]:
    run_cmd(["./scripts/reset_lab.sh"])
    # Wait for all 6 nodes to push fresh post-reset reports (10s interval)
    wait_fresh_push(11.5)
    chk = trigger_and_wait_check(client, "db_any")
    assert chk["status"] == "completed", chk
    rep = client.get(f"{BASE_URL}/reports/{chk['snapshot_id']}", headers=OP_HEADERS, timeout=10).json()
    assert rep["snapshot"]["observed_nodes_count"] == 6, rep["snapshot"]["node_coverage"]
    assert rep["snapshot"]["completeness"] == "complete"
    assert rep["snapshot"]["mgmt_isolation_ok"] is True
    return rep


def apply_recommended_remediation() -> None:
    run_cmd(["docker", "exec", "lab-app", "/usr/local/bin/lab-remediate.sh", "restrict-ssh-user"])
    run_cmd(["docker", "exec", "lab-db", "/usr/local/bin/lab-remediate.sh", "revoke-bak-root-key"])


def main() -> int:
    results: dict[str, Any] = {"tests": {}, "rehearsals": []}
    with httpx.Client() as client:
        # ------------------------------------------------------------------
        # T01: Clean reset and baseline reproduction
        # ------------------------------------------------------------------
        print("=== [T01] Clean reset & baseline reproduction ===")
        rep_base = reset_and_wait_6_of_6(client)
        assert rep_base["summary"]["found_confirmed_count"] == 3, rep_base["summary"]
        assert all(op["status"] == "passed" for op in rep_base["working_operations"])
        assert rep_base["recommended_plan"]["selected_measure_ids"] == ["M-01", "M-02"]
        results["tests"]["T01"] = {
            "status": "PASS",
            "snapshot_id": rep_base["snapshot_id"],
            "coverage": f"{rep_base['snapshot']['observed_nodes_count']}/6",
            "confirmed_paths": rep_base["summary"]["found_confirmed_count"],
            "plan": rep_base["recommended_plan"]["selected_measure_ids"],
        }
        print("  PASS T01:", results["tests"]["T01"])

        # ------------------------------------------------------------------
        # T02: Live auto-detection of port, service (sshd), and SSH public key
        # ------------------------------------------------------------------
        print("=== [T02] Live auto-detection of port, service, SSH key ===")
        # 1) Port: restrict sshd on app from user (closes port 22 on user)
        run_cmd(["docker", "exec", "lab-app", "/usr/local/bin/lab-remediate.sh", "restrict-ssh-user"])
        # 2) Service config: disable PasswordAuthentication on bak
        run_cmd(["docker", "exec", "lab-bak", "/usr/local/bin/lab-remediate.sh", "disable-ssh-password-auth"])
        # 3) Trusted SSH public key: revoke bak root key on db
        run_cmd(["docker", "exec", "lab-db", "/usr/local/bin/lab-remediate.sh", "revoke-bak-root-key"])
        wait_fresh_push(11.5)
        chk_t02 = trigger_and_wait_check(client, "db_any")
        rep_t02 = client.get(f"{BASE_URL}/reports/{chk_t02['snapshot_id']}", headers=OP_HEADERS, timeout=10).json()
        auto_facts = [f for f in rep_t02["snapshot"]["facts"] if f["source"] == "auto"]

        # Verify all 3 auto changes reflected
        app_ssh_ports = [
            f for f in auto_facts
            if f["node_id"] == "app" and f["fact_type"] == "open_port" and f["attributes"].get("port") == 22
        ]
        assert all("user" not in f["attributes"].get("zones", []) for f in app_ssh_ports), app_ssh_ports

        bak_ssh_ports = [
            f for f in auto_facts
            if f["node_id"] == "bak" and f["fact_type"] == "open_port" and f["attributes"].get("port") == 22
        ]
        assert bak_ssh_ports and bak_ssh_ports[0]["attributes"].get("password_authentication") is False, bak_ssh_ports

        db_root_trusts = [
            f for f in auto_facts
            if f["node_id"] == "db" and f["fact_type"] == "ssh_key_trust" and f["attributes"].get("target_user") == "root"
        ]
        assert len(db_root_trusts) == 0, db_root_trusts

        results["tests"]["T02"] = {
            "status": "PASS",
            "snapshot_id": rep_t02["snapshot_id"],
            "app_port22_user_closed": True,
            "bak_sshd_password_auth": False,
            "db_root_ssh_trust_count": 0,
        }
        print("  PASS T02:", results["tests"]["T02"])

        # ------------------------------------------------------------------
        # T13: Verified remediation -> 0 paths + ops OK -> green verdict + comparison
        # ------------------------------------------------------------------
        print("=== [T13] Verified remediation + before/after comparison ===")
        assert rep_t02["summary"]["found_confirmed_count"] == 0
        assert rep_t02["summary"]["verdict"] == "no_paths_verified", rep_t02["summary"]
        assert rep_t02["summary"]["green_allowed"] is True
        assert all(op["status"] == "passed" for op in rep_t02["working_operations"])

        cmp_resp = client.get(
            f"{BASE_URL}/comparisons",
            params={"before": rep_base["snapshot_id"], "after": rep_t02["snapshot_id"]},
            headers=OP_HEADERS,
            timeout=10,
        ).json()
        assert cmp_resp["comparable"] is True
        assert len(cmp_resp["removed_paths"]) == 3
        assert len(cmp_resp["added_paths"]) == 0
        results["tests"]["T13"] = {
            "status": "PASS",
            "verdict": rep_t02["summary"]["verdict"],
            "verdict_text": rep_t02["summary"]["verdict_text"],
            "removed_paths": len(cmp_resp["removed_paths"]),
        }
        print("  PASS T13:", results["tests"]["T13"])

        # ------------------------------------------------------------------
        # T14: Paths=0, but backup_verify fails -> "План не принят"
        # ------------------------------------------------------------------
        print("=== [T14] Paths=0 with failed backup_verify -> plan rejected ===")
        run_cmd(["docker", "exec", "lab-bak", "pkill", "-f", "backup_service.py"], check=False)
        time.sleep(1.0)
        chk_t14 = trigger_and_wait_check(client, "db_any")
        rep_t14 = client.get(f"{BASE_URL}/reports/{chk_t14['snapshot_id']}", headers=OP_HEADERS, timeout=10).json()
        assert rep_t14["summary"]["found_confirmed_count"] == 0
        assert rep_t14["summary"]["verdict"] == "plan_rejected_ops_failed", rep_t14["summary"]
        assert rep_t14["summary"]["green_allowed"] is False
        assert "План не принят" in rep_t14["summary"]["verdict_text"]
        results["tests"]["T14"] = {
            "status": "PASS",
            "verdict": rep_t14["summary"]["verdict"],
            "ops": [(o["operation_id"], o["status"]) for o in rep_t14["working_operations"]],
        }
        print("  PASS T14:", results["tests"]["T14"])

        # ------------------------------------------------------------------
        # T09 (live): Node stopped -> 5/6 coverage -> incomplete_check
        # ------------------------------------------------------------------
        print("=== [T09-live] Stop lab-dev & wait stale -> 5/6 incomplete_check ===")
        run_cmd(["docker", "stop", "lab-dev"])
        print("  Waiting 32s for lab-dev report to expire (>30s stale threshold)...")
        time.sleep(32.0)
        chk_t09 = trigger_and_wait_check(client, "db_any")
        rep_t09 = client.get(f"{BASE_URL}/reports/{chk_t09['snapshot_id']}", headers=OP_HEADERS, timeout=10).json()
        assert rep_t09["snapshot"]["expected_nodes_count"] == 6
        assert rep_t09["snapshot"]["observed_nodes_count"] == 5, rep_t09["snapshot"]["node_coverage"]
        assert rep_t09["summary"]["verdict"] == "incomplete_check", rep_t09["summary"]
        assert rep_t09["summary"]["green_allowed"] is False
        assert rep_t09["summary"]["last_complete_snapshot_id"] is not None
        results["tests"]["T09_live"] = {
            "status": "PASS",
            "coverage": f"{rep_t09['snapshot']['observed_nodes_count']}/{rep_t09['snapshot']['expected_nodes_count']}",
            "verdict": rep_t09["summary"]["verdict"],
            "last_complete_snapshot_id": rep_t09["summary"]["last_complete_snapshot_id"],
        }
        print("  PASS T09-live:", results["tests"]["T09_live"])

        # ------------------------------------------------------------------
        # E7-2 / T18: 3 Independent Live Jury Round Rehearsals (<= 120 000 ms)
        # ------------------------------------------------------------------
        rehearsal_scenarios = [
            (
                "Rehearsal 1 (auto SSH public key trust)",
                "Жюри добавляет доверие к публичному ключу bak в /root/.ssh/authorized_keys на db",
                [
                    ["docker", "exec", "lab-db", "/usr/local/bin/lab-remediate.sh", "restore-bak-root-key"],
                ],
            ),
            (
                "Rehearsal 2 (auto open port / sshd interface)",
                "Жюри открывает SSH на интерфейсе user узла app (restore-ssh-user)",
                [
                    ["docker", "exec", "lab-app", "/usr/local/bin/lab-remediate.sh", "restore-ssh-user"],
                ],
            ),
            (
                "Rehearsal 3 (auto previously unconfigured ws->bak->db key chain)",
                "Жюри добавляет новый ключ ws.pub на bak и bak.pub на db для ops (новый путь ws->bak->db)",
                [
                    ["docker", "exec", "lab-bak", "bash", "-c", "mkdir -p /home/ops/.ssh && cat /etc/lab-keys-src/ws.pub >> /home/ops/.ssh/authorized_keys && chown -R ops:ops /home/ops/.ssh && chmod 600 /home/ops/.ssh/authorized_keys"],
                    ["docker", "exec", "lab-db", "bash", "-c", "mkdir -p /home/ops/.ssh && cat /etc/lab-keys-src/bak.pub >> /home/ops/.ssh/authorized_keys && chown -R ops:ops /home/ops/.ssh && chmod 600 /home/ops/.ssh/authorized_keys"],
                ],
            ),
        ]

        for idx, (label, desc, commands) in enumerate(rehearsal_scenarios, start=1):
            print(f"=== [E7-2] {label} ===")
            # Clean reset -> apply M-01 & M-02 -> verify clean 0-path green baseline
            reset_and_wait_6_of_6(client)
            apply_recommended_remediation()
            wait_fresh_push(11.5)
            chk_clean = trigger_and_wait_check(client, "db_any")
            rep_clean = client.get(
                f"{BASE_URL}/reports/{chk_clean['snapshot_id']}", headers=OP_HEADERS, timeout=10
            ).json()
            assert rep_clean["summary"]["found_confirmed_count"] == 0, rep_clean["summary"]
            assert rep_clean["summary"]["green_allowed"] is True, rep_clean["summary"]

            # Start jury round simultaneously with jury mutation
            rnd = client.post(
                f"{BASE_URL}/rounds",
                json={
                    "baseline_snapshot_id": rep_clean["snapshot_id"],
                    "goal_id": "db_any",
                    "change_timestamp_mode": "observer_start",
                    "note": desc,
                },
                headers=OP_HEADERS,
                timeout=10,
            ).json()
            round_id = rnd["id"]

            # Execute jury change on live containers
            for cmd in commands:
                run_cmd(cmd)

            # Poll GET /rounds/{id} every 1s until automatic agent push triggers awaiting_render
            detected_round = None
            for _ in range(90):
                cur = client.get(f"{BASE_URL}/rounds/{round_id}", headers=OP_HEADERS, timeout=10).json()
                if cur["status"] == "awaiting_render" and cur["detected_snapshot_id"] and cur["new_path_ids"]:
                    detected_round = cur
                    break
                time.sleep(1.0)
            assert detected_round is not None, f"{label} did not detect new path in time!"

            # Simulate UI fetching report for detected snapshot and confirming first render
            det_rep = client.get(
                f"{BASE_URL}/reports/{detected_round['detected_snapshot_id']}",
                headers=OP_HEADERS,
                timeout=10,
            ).json()
            assert det_rep["summary"]["found_confirmed_count"] >= 1
            shown = client.post(
                f"{BASE_URL}/rounds/{round_id}/shown",
                json={
                    "snapshot_id": detected_round["detected_snapshot_id"],
                    "new_path_ids": detected_round["new_path_ids"],
                },
                headers=OP_HEADERS,
                timeout=10,
            ).json()
            assert shown["within_limit"] is True, shown
            assert shown["duration_ms"] <= 120000

            rec = {
                "rehearsal": idx,
                "label": label,
                "round_id": round_id,
                "baseline_snapshot_id": rep_clean["snapshot_id"],
                "detected_snapshot_id": shown["detected_snapshot_id"],
                "duration_ms": shown["duration_ms"],
                "within_limit": shown["within_limit"],
                "new_paths": [
                    f"{p['id']} ({'->'.join(p['nodes_involved'])})"
                    for p in det_rep["confirmed_paths"]
                    if p["id"] in shown["new_path_ids"]
                ],
                "data_sources": shown["data_sources"],
            }
            results["rehearsals"].append(rec)
            print(f"  PASS {label}: {shown['duration_ms']} ms (<= 120000 ms) paths={rec['new_paths']}")

        # Leave stand cleanly reset to 6/6 baseline after rehearsals!
        print("=== Restoring clean 6/6 baseline state ===")
        rep_final = reset_and_wait_6_of_6(client)
        assert rep_final["summary"]["found_confirmed_count"] == 3

    print("\n=== ALL LIVE ACCEPTANCE CHECKS & 3 REHEARSALS PASSED ===")
    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
