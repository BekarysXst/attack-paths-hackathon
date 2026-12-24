"""Contract and configuration validation tests (Wave 0: E0-1, E0-2)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.contracts import (
    API_PREFIX,
    AccessLevel,
    AgentNodeReport,
    FactType,
    ManualFactCreateRequest,
    NetworkLayer,
    RoundShownRequest,
    RoundStartRequest,
    load_catalog_config,
    load_inventory_config,
    load_weights_config,
    utc_now,
)
from backend.contracts.openapi_spec import build_contract_app

ROOT = Path(__file__).resolve().parent.parent


def test_inventory_yaml_valid_and_matches_spec() -> None:
    inv = load_inventory_config(ROOT / "config" / "inventory.yaml")
    assert inv.lab.auto_remediate is False
    assert inv.lab.start.node_id == "ws"
    assert inv.lab.start.label == "user@ws"
    assert len(inv.nodes) == 6
    assert {n.id for n in inv.nodes} == {"ws", "web", "dev", "app", "bak", "db"}

    mgmt_nets = [n for n in inv.networks if n.layer == NetworkLayer.MANAGEMENT]
    assert len(mgmt_nets) == 1
    assert mgmt_nets[0].id == "mgmt"
    assert mgmt_nets[0].included_in_model is False

    goals = inv.goal_map()
    assert goals["db_any"].access_level == AccessLevel.ANY
    assert goals["db_admin"].access_level == AccessLevel.ADMIN

    op_ids = {op.id for op in inv.working_operations}
    assert op_ids == {"web_health", "backup_verify"}
    assert inv.timing.report_interval_sec == 10
    assert inv.timing.stale_after_sec == 30
    assert inv.timing.jury_round_limit_ms == 120000


def test_weights_yaml_valid_and_bounded_1_to_3() -> None:
    weights = load_weights_config(ROOT / "config" / "weights.yaml")
    assert set(weights.scale_definitions.keys()) == {1, 2, 3}
    for action_id, spec in weights.actions.items():
        assert spec.weight in (1, 2, 3), f"Invalid weight for {action_id}"
        assert spec.rationale.strip()


def test_catalog_yaml_valid_and_has_safe_and_unsafe_examples() -> None:
    inv = load_inventory_config(ROOT / "config" / "inventory.yaml")
    catalog = load_catalog_config(ROOT / "config" / "catalog.yaml")
    node_ids = set(inv.node_map().keys())
    op_ids = {op.id for op in inv.working_operations}

    assert len(catalog.measures) >= 8
    for measure in catalog.measures:
        assert measure.target_node in node_ids
        assert measure.ops_cost >= 1
        assert measure.rollback_command.strip()
        for broken in measure.breaks_operations:
            assert broken in op_ids

    assert any(m.breaks_operations for m in catalog.measures)
    assert any(m.breaks_observability for m in catalog.measures)


def test_manual_fact_rejects_auto_only_category() -> None:
    with pytest.raises(ValidationError):
        ManualFactCreateRequest(
            fact_type=FactType.OPEN_PORT,
            node_id="app",
            subject="Попытка подменить порт вручную",
            rationale="Не должно быть разрешено",
            author="operator",
        )


def test_manual_fact_rejects_secret_fields_and_values() -> None:
    with pytest.raises(ValidationError) as exc_info:
        ManualFactCreateRequest(
            fact_type=FactType.STORED_CREDENTIAL,
            node_id="app",
            target_node_id="db",
            subject="Учётные данные",
            rationale="Тест безопасности",
            author="operator",
            attributes={"password": "CANARY-SECRET-VALUE-999"},
        )
    # T19: secret canary string must not be echoed in validation error message
    assert "CANARY-SECRET-VALUE-999" not in str(exc_info.value)

    with pytest.raises(ValidationError):
        ManualFactCreateRequest(
            fact_type=FactType.STORED_CREDENTIAL,
            node_id="app",
            subject="Ключ",
            rationale="Попытка передать приватный ключ",
            author="operator",
            attributes={"note": "-----BEGIN OPENSSH PRIVATE KEY-----"},
        )


def test_round_requests_forbid_client_duration_or_verdict() -> None:
    with pytest.raises(ValidationError):
        RoundShownRequest.model_validate(
            {
                "snapshot_id": "snap-1",
                "new_path_ids": ["path-1"],
                "duration_ms": 1000,
            }
        )

    with pytest.raises(ValidationError):
        RoundStartRequest.model_validate(
            {
                "baseline_snapshot_id": "snap-0",
                "within_limit": True,
            }
        )


def test_agent_report_accepts_sanitized_payload() -> None:
    report = AgentNodeReport(
        node_id="app",
        agent_id="agent-app",
        reported_at=utc_now(),
        mgmt_isolation_ok=True,
    )
    assert report.node_id == "app"


def test_openapi_v1_contains_all_spec_endpoints() -> None:
    schema = build_contract_app().openapi()
    paths = set(schema["paths"].keys())
    expected = {
        f"{API_PREFIX}/lab",
        f"{API_PREFIX}/checks",
        f"{API_PREFIX}/checks/{{check_id}}",
        f"{API_PREFIX}/snapshots",
        f"{API_PREFIX}/snapshots/{{snapshot_id}}",
        f"{API_PREFIX}/reports/{{snapshot_id}}",
        f"{API_PREFIX}/plans/preview",
        f"{API_PREFIX}/comparisons",
        f"{API_PREFIX}/foresight/{{snapshot_id}}",
        f"{API_PREFIX}/foresight/{{snapshot_id}}/{{change_id}}",
        f"{API_PREFIX}/facts",
        f"{API_PREFIX}/facts/{{fact_id}}/revoke",
        f"{API_PREFIX}/rounds",
        f"{API_PREFIX}/rounds/{{round_id}}",
        f"{API_PREFIX}/rounds/{{round_id}}/forecast",
        f"{API_PREFIX}/rounds/{{round_id}}/shown",
        f"{API_PREFIX}/agent/reports",
        f"{API_PREFIX}/actions",
        f"{API_PREFIX}/agent/tasks",
        f"{API_PREFIX}/agent/tasks/result",
    }
    assert expected.issubset(paths)
