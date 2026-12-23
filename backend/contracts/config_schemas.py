"""Pydantic schemas and YAML loaders for config/inventory.yaml, weights.yaml, catalog.yaml."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, model_validator

from backend.contracts.common import (
    AccessLevel,
    FactSource,
    FactType,
    NetworkLayer,
    OperatingMode,
    StrictModel,
    validate_no_secret_keys_or_values,
)


class StartStateSpec(StrictModel):
    node_id: str
    privilege: Literal["user", "admin"] = "user"
    label: str


class LabMetaSpec(StrictModel):
    id: str
    name: str
    mode: OperatingMode = OperatingMode.LAB
    auto_remediate: Literal[False] = False
    start: StartStateSpec


class TimingConfig(StrictModel):
    report_interval_sec: int = Field(ge=1, le=300)
    stale_after_sec: int = Field(ge=5, le=600)
    active_poll_interval_ms: int = Field(ge=200, le=10000)
    idle_poll_interval_ms: int = Field(ge=1000, le=60000)
    jury_round_limit_ms: int = Field(default=120000, ge=1000)
    jury_round_target_ms: int = Field(default=90000, ge=1000)

    @model_validator(mode="after")
    def _validate_timing_order(self) -> TimingConfig:
        if self.stale_after_sec <= self.report_interval_sec:
            raise ValueError("stale_after_sec должен быть больше report_interval_sec")
        if self.jury_round_target_ms > self.jury_round_limit_ms:
            raise ValueError("jury_round_target_ms не может превышать jury_round_limit_ms")
        return self


class NetworkSpec(StrictModel):
    id: str
    name: str
    cidr: str
    layer: NetworkLayer
    included_in_model: bool

    @model_validator(mode="after")
    def _validate_mgmt_excluded(self) -> NetworkSpec:
        if self.layer == NetworkLayer.MANAGEMENT and self.included_in_model:
            raise ValueError("Служебная сеть mgmt не может включаться в прикладную модель")
        return self


class NodeSpec(StrictModel):
    id: str
    name: str
    role: str
    agent_id: str
    app_networks: list[str] = Field(min_length=1)
    mgmt_network: str = "mgmt"
    addresses: dict[str, str]
    is_start: bool = False
    is_critical_target: bool = False
    expected_accounts: list[str] = Field(
        default_factory=lambda: ["root", "ops"],
        description="Штатные учётные записи узла; остальные показываются как новые",
    )


class GoalSpec(StrictModel):
    id: str
    name: str
    description: str
    target_node: str
    access_level: AccessLevel
    is_default: bool = False


class RequiredFlowSpec(StrictModel):
    """Network flow a mandatory working operation cannot live without."""

    from_node: str
    to_node: str
    port: int = Field(ge=1, le=65535)


class WorkingOperationSpec(StrictModel):
    id: str
    name: str
    node_id: str
    kind: Literal["http_check", "backup_check"]
    description: str
    endpoint: str
    depends_on_nodes: list[str] = Field(min_length=1)
    required_flows: list[RequiredFlowSpec] = Field(default_factory=list)
    timeout_sec: int = Field(default=10, ge=1, le=60)
    recovery_hint: str


class BaselineDeclarativeFactSpec(StrictModel):
    id: str
    fact_type: FactType
    node_id: str
    target_node_id: str | None = None
    subject: str
    source: FactSource = FactSource.MANUAL
    is_simulation: bool = False
    scenario_name: str | None = None
    author: str
    rationale: str
    attributes: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_sanitized(self) -> BaselineDeclarativeFactSpec:
        validate_no_secret_keys_or_values(self.attributes, field_path=f"baseline_fact.{self.id}")
        if self.fact_type == FactType.SIMULATED_VULN and not self.is_simulation:
            raise ValueError("Факт simulated_vuln обязан иметь is_simulation=True")
        return self


class InventoryConfig(StrictModel):
    schema_version: str
    inventory_version: str
    rules_version: str
    lab: LabMetaSpec
    timing: TimingConfig
    networks: list[NetworkSpec] = Field(min_length=1)
    nodes: list[NodeSpec] = Field(min_length=1)
    goals: list[GoalSpec] = Field(min_length=1)
    working_operations: list[WorkingOperationSpec] = Field(min_length=1)
    baseline_declarative_facts: list[BaselineDeclarativeFactSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_references(self) -> InventoryConfig:
        node_ids = {n.id for n in self.nodes}
        net_ids = {net.id for net in self.networks}
        if len(node_ids) != len(self.nodes):
            raise ValueError("Дублирующиеся ID узлов в inventory.yaml")
        if self.lab.start.node_id not in node_ids:
            raise ValueError(f"Стартовый узел {self.lab.start.node_id} отсутствует в списке nodes")
        for node in self.nodes:
            for net in node.app_networks:
                if net not in net_ids:
                    raise ValueError(f"Узел {node.id} ссылается на неизвестную сеть {net}")
            if node.mgmt_network not in net_ids:
                raise ValueError(
                    f"Узел {node.id} ссылается на неизвестную служебную сеть {node.mgmt_network}"
                )
        for goal in self.goals:
            if goal.target_node not in node_ids:
                raise ValueError(f"Цель {goal.id} ссылается на неизвестный узел {goal.target_node}")
        for op in self.working_operations:
            if op.node_id not in node_ids:
                raise ValueError(
                    f"Рабочая операция {op.id} ссылается на неизвестный узел {op.node_id}"
                )
            for dep in op.depends_on_nodes:
                if dep not in node_ids:
                    raise ValueError(
                        f"Рабочая операция {op.id} зависит от неизвестного узла {dep}"
                    )
            for flow in op.required_flows:
                if flow.from_node not in node_ids or flow.to_node not in node_ids:
                    raise ValueError(
                        f"Рабочая операция {op.id}: required_flows ссылается на неизвестный узел"
                    )
        return self

    def node_map(self) -> dict[str, NodeSpec]:
        return {n.id: n for n in self.nodes}

    def goal_map(self) -> dict[str, GoalSpec]:
        return {g.id: g for g in self.goals}


class ActionWeightSpec(StrictModel):
    weight: Literal[1, 2, 3]
    title: str
    rationale: str


class WeightsConfig(StrictModel):
    schema_version: str
    weights_version: str
    scale_definitions: dict[int, str]
    actions: dict[str, ActionWeightSpec] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_scale(self) -> WeightsConfig:
        if set(self.scale_definitions.keys()) != {1, 2, 3}:
            raise ValueError("scale_definitions должен описывать строго шкалу {1, 2, 3}")
        return self


class MeasureEffectSpec(StrictModel):
    kind: Literal[
        "block_service_in_network",
        "revoke_ssh_key_trust",
        "disable_ssh_password_auth",
        "lock_account",
        "remove_simulated_vuln",
        "revoke_stored_credential",
        "revoke_password_reuse",
        "block_node_network",
        "remove_fact_id",
    ]
    node_id: str | None = None
    target_node_id: str | None = None
    source_node_id: str | None = None
    target_user: str | None = None
    key_id: str | None = None
    service: str | None = None
    port: int | None = None
    network: str | None = None
    scenario_name: str | None = None
    cred_id: str | None = None
    group_id: str | None = None
    fact_id: str | None = None


class RemediationMeasureSpec(StrictModel):
    id: str
    title: str
    description: str
    target_node: str
    owner: str
    ops_cost: int = Field(ge=1)
    preconditions: list[str] = Field(default_factory=list)
    affected_services: list[str] = Field(default_factory=list)
    breaks_operations: list[str] = Field(default_factory=list)
    breaks_observability: bool = False
    service_risk: str
    effects: list[MeasureEffectSpec] = Field(default_factory=list)
    command_template: str
    verification_step: str
    rollback_command: str
    origin: Literal["catalog", "derived"] = Field(
        default="catalog",
        description="catalog — утверждена владельцем; derived — построена по факту снимка",
    )
    needs_owner_approval: bool = False
    addresses_fact_ids: list[str] = Field(default_factory=list)


class CatalogConfig(StrictModel):
    schema_version: str
    catalog_version: str
    measures: list[RemediationMeasureSpec] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_unique_ids(self) -> CatalogConfig:
        ids = [m.id for m in self.measures]
        if len(ids) != len(set(ids)):
            raise ValueError("Дублирующиеся ID мер в catalog.yaml")
        return self

    def measure_map(self) -> dict[str, RemediationMeasureSpec]:
        return {m.id: m for m in self.measures}


def load_inventory_config(path: Path | str) -> InventoryConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return InventoryConfig.model_validate(data)


def load_weights_config(path: Path | str) -> WeightsConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return WeightsConfig.model_validate(data)


def load_catalog_config(path: Path | str) -> CatalogConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return CatalogConfig.model_validate(data)
