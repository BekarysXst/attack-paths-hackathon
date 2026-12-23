"""Declarative measure effects applied to a copy of snapshot facts (never to the stand).

Every effect only removes possibilities: it closes a port, a login method or a trust record. That is
why a superset of measures can never leave more paths than its subset.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from backend.contracts.common import FactStatus, FactType
from backend.contracts.config_schemas import (
    InventoryConfig,
    MeasureEffectSpec,
    RemediationMeasureSpec,
)
from backend.contracts.domain import Fact

_LISTENERS = (FactType.OPEN_PORT, FactType.SERVICE)


def _is_ssh(fact: Fact) -> bool:
    service = str(fact.attributes.get("service", "")).lower()
    return service == "ssh" or (fact.attributes.get("port") == 22 and service in ("", "unknown"))


def _target(fact: Fact) -> object:
    return fact.target_node_id or fact.attributes.get("target_node")


def _blocked_ports(facts: Iterable[Fact], effect: MeasureEffectSpec) -> set[int]:
    """Ports of the node covered by the effect; without `port` the service decides."""
    ports: set[int] = set()
    for fact in facts:
        if fact.fact_type not in _LISTENERS or fact.node_id != effect.node_id:
            continue
        port = fact.attributes.get("port")
        if not isinstance(port, int) or (effect.port is not None and port != effect.port):
            continue
        name = (effect.service or "").lower()
        same = _is_ssh(fact) if name == "ssh" else fact.attributes.get("service") == name
        if not name or same:
            ports.add(port)
    if effect.port is not None:
        ports.add(effect.port)
    return ports


def _close_listener(fact: Fact, network: str | None) -> Fact:
    zones = fact.attributes.get("zones")
    current = (
        [str(z) for z in zones] if isinstance(zones, list) else [str(fact.attributes.get("zone"))]
    )
    left = [] if network is None else [z for z in current if z != network]
    attrs = {k: v for k, v in fact.attributes.items() if k != "zone"} | {"zones": left}
    return fact.model_copy(update={"attributes": attrs})


def _with(fact: Fact, **changes: object) -> Fact:
    return fact.model_copy(update={"attributes": {**fact.attributes, **changes}})


def _original_keys(facts: Iterable[Fact], node_id: str) -> set[str]:
    """Keys issued to the node itself, not the ones somebody copied there later."""
    return {
        str(f.attributes.get("key_id"))
        for f in facts
        if f.fact_type == FactType.SSH_KEY_IDENTITY
        and f.node_id == node_id
        and f.attributes.get("origin", "lab_label") == "lab_label"
    }


def _apply_effect(facts: list[Fact], effect: MeasureEffectSpec) -> list[Fact]:
    kind, node, net = effect.kind, effect.node_id, effect.network
    result: list[Fact] = []

    if kind == "block_service_in_network":
        ports = _blocked_ports(facts, effect)
        for fact in facts:
            on_port = fact.attributes.get("port") in ports
            if fact.fact_type in _LISTENERS and fact.node_id == node and on_port:
                fact = _close_listener(fact, net)
            elif (
                fact.fact_type == FactType.NETWORK_REACHABILITY
                and _target(fact) == node
                and on_port
                and net in (None, fact.attributes.get("network"))
            ):
                fact = _with(fact, reachable=False)
            result.append(fact)
        return result

    if kind == "block_node_network":
        for fact in facts:
            if fact.fact_type in _LISTENERS and fact.node_id == node:
                fact = _close_listener(fact, net)
            elif (
                fact.fact_type == FactType.NETWORK_REACHABILITY
                and fact.attributes.get("network") == net
                and node in (fact.node_id, _target(fact))
            ):
                fact = _with(fact, reachable=False)
            result.append(fact)
        return result

    if kind == "disable_ssh_password_auth":
        return [
            _with(f, password_authentication=False)
            if f.fact_type in _LISTENERS and f.node_id == node and _is_ssh(f)
            else f
            for f in facts
        ]

    if kind == "lock_account":
        return [
            _with(f, pwd_login="locked")
            if f.fact_type == FactType.LOCAL_ACCOUNT
            and f.node_id == node
            and f.attributes.get("user") == effect.target_user
            else f
            for f in facts
        ]

    issued = _original_keys(facts, effect.source_node_id) if effect.source_node_id else set()

    def removed(fact: Fact) -> bool:
        attrs = fact.attributes
        if kind == "remove_fact_id":
            return effect.fact_id is not None and fact.id == effect.fact_id
        if kind == "revoke_ssh_key_trust":
            return (
                fact.fact_type == FactType.SSH_KEY_TRUST
                and fact.node_id == node
                and effect.target_user in (None, attrs.get("target_user"))
                and effect.key_id in (None, attrs.get("key_id"))
                and (effect.source_node_id is None or attrs.get("key_id") in issued)
            )
        if kind == "remove_simulated_vuln":
            name = fact.scenario_name or attrs.get("scenario_name")
            return (
                fact.fact_type == FactType.SIMULATED_VULN
                and node in (None, fact.node_id)
                and effect.scenario_name in (None, name)
            )
        if kind == "revoke_stored_credential":
            return (
                fact.fact_type == FactType.STORED_CREDENTIAL
                and node in (None, fact.node_id)
                and effect.cred_id in (None, attrs.get("cred_id", fact.id))
            )
        if kind == "revoke_password_reuse":
            members = attrs.get("nodes")
            nodes = {fact.node_id, fact.target_node_id}
            nodes |= set(members) if isinstance(members, list) else set()
            return (
                fact.fact_type == FactType.PASSWORD_REUSE
                and (node is None or node in nodes)
                and effect.group_id in (None, attrs.get("group_id", fact.id))
            )
        return False

    return [f for f in facts if not removed(f)]


def apply_measures_to_facts(
    facts: Sequence[Fact], measures: Sequence[RemediationMeasureSpec]
) -> list[Fact]:
    """Return a new facts list after all effects of the chosen measures."""
    current = list(facts)
    for measure in measures:
        for effect in measure.effects:
            current = _apply_effect(current, effect)
    return current


def broken_operations(
    inventory: InventoryConfig, before: Sequence[Fact], after: Sequence[Fact]
) -> list[str]:
    """Operations whose required network flow worked before the change and does not work after."""

    def open_flows(facts: Sequence[Fact]) -> set[tuple[str, object, object]]:
        return {
            (f.node_id, _target(f), f.attributes.get("port"))
            for f in facts
            if f.fact_type == FactType.NETWORK_REACHABILITY
            and f.status == FactStatus.ACTIVE
            and f.attributes.get("reachable") is True
        }

    lost = open_flows(before) - open_flows(after)
    return sorted(
        op.id
        for op in inventory.working_operations
        if any((fl.from_node, fl.to_node, fl.port) in lost for fl in op.required_flows)
    )


__all__ = ["apply_measures_to_facts", "broken_operations"]
