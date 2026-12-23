"""Deterministic indexes over usable snapshot facts (pure, no I/O)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from backend.contracts.common import FactStatus, FactType
from backend.contracts.config_schemas import InventoryConfig, NodeSpec
from backend.contracts.domain import Fact

ADMIN_USERS: frozenset[str] = frozenset({"root", "admin"})

DEFAULT_PORTS: dict[str, int] = {
    "ssh": 22,
    "http": 8080,
    "web": 8080,
    "app": 8000,
    "db": 5432,
}


@dataclass(frozen=True, slots=True)
class ServiceInfo:
    """One listening port of a node merged from all facts about it."""

    node_id: str
    port: int
    service: str
    zones: frozenset[str]
    fact_ids: tuple[str, ...]
    password_authentication: bool | None
    pubkey_authentication: bool | None
    permit_root_login: str | None
    login_config_unknown: bool
    auth_required: bool

    @property
    def is_ssh(self) -> bool:
        return self.service == "ssh" or (self.port == 22 and self.service in ("unknown", ""))


@dataclass(frozen=True, slots=True)
class ReachInfo:
    network: str
    reachable: bool
    fact_id: str


@dataclass(slots=True)
class FactsIndex:
    """Everything the edge builder needs, already filtered and deduplicated."""

    inventory: InventoryConfig
    model_networks: frozenset[str]
    nodes: dict[str, NodeSpec]
    services: dict[tuple[str, int], ServiceInfo] = field(default_factory=dict)
    reach: dict[tuple[str, str, int, str], ReachInfo] = field(default_factory=dict)
    key_trusts: list[Fact] = field(default_factory=list)
    key_holders: dict[str, list[tuple[str, bool, Fact]]] = field(default_factory=dict)
    password_groups: list[Fact] = field(default_factory=list)
    stored_credentials: list[Fact] = field(default_factory=list)
    simulated_vulns: list[Fact] = field(default_factory=list)
    accounts: dict[str, dict[str, Fact]] = field(default_factory=dict)
    reported_nodes: set[str] = field(default_factory=set)
    observed_networks: dict[str, set[str]] = field(default_factory=dict)

    def networks_of(self, node_id: str) -> set[str]:
        """Declared networks plus those where the node was really seen: it may be re-plugged."""
        return set(self.nodes[node_id].app_networks) | self.observed_networks.get(node_id, set())

    def shared_networks(self, a: str, b: str) -> list[str]:
        return sorted(self.networks_of(a) & self.networks_of(b) & self.model_networks)

    def ssh_ports(self, node_id: str) -> list[int]:
        ports = sorted(
            p for (nid, p), svc in self.services.items() if nid == node_id and svc.is_ssh
        )
        return ports or [DEFAULT_PORTS["ssh"]]


def text_attr(fact: Fact, name: str, default: str = "") -> str:
    value = fact.attributes.get(name)
    return default if value is None else str(value).strip()


def group_nodes_of(fact: Fact, known_nodes: Iterable[str]) -> list[str]:
    """Nodes where the password of this group is valid (and can be learned)."""
    known = set(known_nodes)
    raw = fact.attributes.get("nodes")
    nodes = {str(n) for n in raw} if isinstance(raw, list) else set()
    nodes.add(fact.node_id)
    if fact.target_node_id:
        nodes.add(fact.target_node_id)
    return sorted(nodes & known)


def credential_port(fact: Fact, default_service: str) -> int:
    service = text_attr(fact, "target_service", default_service).lower()
    raw = fact.attributes.get("target_port")
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    return DEFAULT_PORTS.get(service, DEFAULT_PORTS[default_service])


def _merge_service(
    node_id: str, port: int, facts: Sequence[Fact], nets: frozenset[str]
) -> ServiceInfo:
    zones: set[str] = set()
    service = "unknown"
    password: bool | None = None
    pubkey: bool | None = None
    permit_root: str | None = None
    unknown = False
    auth_required = True
    for fact in facts:
        attrs = fact.attributes
        raw_zones = attrs.get("zones")
        if isinstance(raw_zones, list):
            zones.update(str(z) for z in raw_zones)
        elif isinstance(attrs.get("zone"), str):
            zones.add(str(attrs["zone"]))
        if service == "unknown" and isinstance(attrs.get("service"), str):
            service = str(attrs["service"]).lower()
        # An explicit None means "the agent could not read sshd settings".
        if "password_authentication" in attrs:
            value = attrs["password_authentication"]
            if isinstance(value, bool):
                password = value or bool(password)
            else:
                unknown = True
        if isinstance(attrs.get("pubkey_authentication"), bool):
            pubkey = bool(attrs["pubkey_authentication"]) or bool(pubkey)
        if isinstance(attrs.get("permit_root_login"), str):
            permit_root = str(attrs["permit_root_login"])
        if attrs.get("auth_required") is False:
            auth_required = False
    return ServiceInfo(
        node_id=node_id,
        port=port,
        service=service,
        zones=frozenset(zones) & nets,
        fact_ids=tuple(f.id for f in facts),
        password_authentication=password,
        pubkey_authentication=pubkey,
        permit_root_login=permit_root,
        login_config_unknown=unknown,
        auth_required=auth_required,
    )


def build_index(inventory: InventoryConfig, facts: Sequence[Fact]) -> FactsIndex:
    """Keep active fresh facts about known nodes and merge duplicates deterministically."""
    nets = frozenset(net.id for net in inventory.networks if net.included_in_model)
    index = FactsIndex(inventory=inventory, model_networks=nets, nodes=inventory.node_map())
    usable = sorted(
        (
            f
            for f in facts
            if f.status == FactStatus.ACTIVE and f.fresh and f.node_id in index.nodes
        ),
        key=lambda f: f.id,
    )

    raw_services: dict[tuple[str, int], list[Fact]] = {}
    trusts: dict[tuple[str, ...], Fact] = {}
    holders: dict[tuple[str, str], tuple[bool, Fact]] = {}
    for fact in usable:
        attrs = fact.attributes
        kind = fact.fact_type
        if kind in (FactType.OPEN_PORT, FactType.SERVICE):
            port = attrs.get("port")
            if isinstance(port, int):
                raw_services.setdefault((fact.node_id, port), []).append(fact)
        elif kind == FactType.NETWORK_REACHABILITY:
            target = fact.target_node_id or attrs.get("target_node")
            net, port, ok = attrs.get("network"), attrs.get("port"), attrs.get("reachable")
            if target not in index.nodes or net not in nets:
                continue
            if not isinstance(port, int) or not isinstance(ok, bool):
                continue
            key = (fact.node_id, str(target), port, str(net))
            previous = index.reach.get(key)
            if previous is None or (ok and not previous.reachable):
                index.reach[key] = ReachInfo(network=str(net), reachable=ok, fact_id=fact.id)
            if ok:
                index.observed_networks.setdefault(fact.node_id, set()).add(str(net))
        elif kind == FactType.SSH_KEY_TRUST:
            if text_attr(fact, "key_id"):
                raw_from = attrs.get("from_restrictions")
                limits = [str(x) for x in raw_from] if isinstance(raw_from, list) else []
                user = text_attr(fact, "target_user", "ops")
                sig = (fact.node_id, text_attr(fact, "key_id"), user, *limits)
                trusts.setdefault(sig, fact)
        elif kind == FactType.SSH_KEY_IDENTITY:
            key_id = text_attr(fact, "key_id")
            needs_admin = attrs.get("requires_admin") is True
            known = holders.get((key_id, fact.node_id))
            if key_id and (known is None or (known[0] and not needs_admin)):
                holders[(key_id, fact.node_id)] = (needs_admin, fact)
        elif kind == FactType.LOCAL_ACCOUNT:
            index.accounts.setdefault(fact.node_id, {}).setdefault(text_attr(fact, "user"), fact)
        elif kind == FactType.MGMT_ISOLATION:
            # Present in every agent report: a port missing from such a report is closed.
            index.reported_nodes.add(fact.node_id)
        elif kind == FactType.PASSWORD_REUSE:
            index.password_groups.append(fact)
        elif kind == FactType.STORED_CREDENTIAL:
            target = fact.target_node_id or text_attr(fact, "target_node")
            if target in index.nodes:
                index.stored_credentials.append(fact)
        elif kind == FactType.SIMULATED_VULN and fact.is_simulation:
            index.simulated_vulns.append(fact)

    for (node_id, port), items in sorted(raw_services.items()):
        info = _merge_service(node_id, port, items, nets)
        index.services[(node_id, port)] = info  # no zones: listens outside the model networks
        index.observed_networks.setdefault(node_id, set()).update(info.zones)
    index.key_trusts = [trusts[sig] for sig in sorted(trusts)]
    for (key_id, node_id), (needs_admin, fact) in sorted(holders.items()):
        index.key_holders.setdefault(key_id, []).append((node_id, needs_admin, fact))
    return index


__all__ = [
    "ADMIN_USERS",
    "DEFAULT_PORTS",
    "FactsIndex",
    "ReachInfo",
    "ServiceInfo",
    "build_index",
    "credential_port",
    "group_nodes_of",
    "text_attr",
]
