"""Pure in-memory deterministic attack-path and complexity evaluation engine (SPEC 5, 5.1).

Invariants:
- Zero network, database, filesystem, or wall-clock calls.
- Zero hardcoded node names, IP addresses, or expected path counts.
- Supports all 5 condition classes (ports/services+reachability, SSH key trust,
  password reuse, stored credentials, simulated vulnerability) with explicit AND/OR logic.
- Distinguishes confirmed, conditional, and insufficient-data states.
- Deduplicates duplicate facts, order permutations of independent steps, cycles,
  non-minimal supersets, and shared actions across branches (SPEC 5.1: 2+1+3=6, not 8).
- Changing weights changes scores/order only — never which paths exist.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from backend.contracts.common import (
    AccessLevel,
    FactStatus,
    FactType,
    PathStatus,
    SnapshotCompleteness,
)
from backend.contracts.config_schemas import InventoryConfig, NodeSpec, WeightsConfig
from backend.contracts.domain import (
    ActionCostItem,
    AttackPath,
    ConditionItem,
    Fact,
    ModelEvaluationResult,
)

Privilege = Literal["user", "admin"]
State = tuple[str, Privilege]

_DEFAULT_PORTS: dict[str, int] = {
    "ssh": 22,
    "http": 8080,
    "web": 8080,
    "app": 8000,
    "db": 5432,
}


@dataclass(frozen=True, slots=True)
class _ServiceInfo:
    node_id: str
    port: int
    service: str
    zones: frozenset[str]
    fact_ids: tuple[str, ...]
    password_authentication: bool | None
    permit_root_login: str | None
    pubkey_authentication: bool | None
    auth_required: bool


@dataclass(frozen=True, slots=True)
class _ReachInfo:
    from_node: str
    to_node: str
    port: int
    network: str
    reachable: bool
    fact_id: str


@dataclass(frozen=True, slots=True)
class _Step:
    step_key: str
    mechanism_key: str
    from_state: State
    to_state: State
    action_id: str
    network: str | None
    confirmed: bool
    missing_confirmations: tuple[str, ...]
    condition: ConditionItem
    fact_ids: tuple[str, ...]
    uses_manual_fact: bool
    uses_simulation: bool
    explanation_part: str


def compute_complexity_score(
    actions: Sequence[ActionCostItem],
) -> tuple[int, list[ActionCostItem]]:
    """Sum action weights over unique `step_key` items (no double counting, SPEC 5.1)."""
    seen: set[str] = set()
    unique_actions: list[ActionCostItem] = []
    for item in actions:
        if item.step_key in seen:
            continue
        seen.add(item.step_key)
        unique_actions.append(item)
    total = sum(item.weight for item in unique_actions)
    return total, unique_actions


def combine_joint_branches(
    branches: Sequence[Sequence[ActionCostItem]],
) -> tuple[int, list[ActionCostItem]]:
    """Combine mandatory AND-branches without double-counting shared actions (SPEC 5.1 T06).

    Example (SPEC 5.1):
    - Branch 1: shared(2), branch1_only(1)
    - Branch 2: shared(2), branch2_only(3)
    Result: (6, [shared, branch1_only, branch2_only]) — NOT 8.
    """
    flattened: list[ActionCostItem] = []
    for branch in branches:
        flattened.extend(branch)
    return compute_complexity_score(flattened)


def _is_usable_fact(fact: Fact) -> bool:
    return fact.status == FactStatus.ACTIVE and fact.fresh


def _is_truthy_permit_root(value: str | None) -> bool | None:
    if value is None:
        return None
    norm = value.strip().lower()
    if norm in ("no", "false", "0"):
        return False
    if norm in ("yes", "prohibit-password", "without-password", "forced-commands-only"):
        return True
    return None


def _shared_app_networks(
    node_a: NodeSpec,
    node_b: NodeSpec,
    model_networks: set[str],
) -> list[str]:
    nets_a = set(node_a.app_networks) & model_networks
    nets_b = set(node_b.app_networks) & model_networks
    return sorted(nets_a & nets_b)


def _from_restriction_allows(
    restrictions: Sequence[str],
    source_node: NodeSpec,
    shared_networks: Sequence[str],
) -> bool:
    if not restrictions:
        return True
    source_tokens: set[str] = {source_node.id.lower()}
    for net in shared_networks:
        addr = source_node.addresses.get(net)
        if addr:
            source_tokens.add(addr.lower())
    for raw in restrictions:
        token = raw.strip().lower()
        if not token or token == "*":
            return True
        if token in source_tokens:
            return True
        if token.endswith(".*"):
            prefix = token[:-1]
            if any(st.startswith(prefix) for st in source_tokens):
                return True
        if "/" in token:
            net_prefix = token.split("/", 1)[0].rsplit(".", 1)[0] + "."
            if any(st.startswith(net_prefix) for st in source_tokens):
                return True
    return False


def _make_action_item(
    weights: WeightsConfig,
    action_id: str,
    step_key: str,
    from_node: str,
    to_node: str,
) -> ActionCostItem:
    spec = weights.actions.get(action_id)
    if spec is None:
        raise ValueError(f"Неизвестное действие '{action_id}' отсутствует в weights.yaml")
    return ActionCostItem(
        action_id=action_id,
        title=spec.title,
        weight=spec.weight,
        rationale=spec.rationale,
        step_key=step_key,
        from_node=from_node,
        to_node=to_node,
    )


def _stable_path_id(goal_id: str, step_keys: frozenset[str], status: PathStatus) -> str:
    canonical = f"{goal_id}|{status.value}|" + "|".join(sorted(step_keys))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:10].upper()
    return f"P-{digest}"


def _build_indexes(
    inventory: InventoryConfig,
    facts: Sequence[Fact],
) -> tuple[
    dict[tuple[str, int], _ServiceInfo],
    dict[tuple[str, str, int], list[_ReachInfo]],
    dict[str, list[Fact]],
    dict[str, set[tuple[str, str]]],
    list[Fact],
    list[Fact],
    list[Fact],
]:
    """Deduplicate active fresh facts into deterministic semantic indexes."""
    model_networks = {net.id for net in inventory.networks if net.included_in_model}
    node_ids = set(inventory.node_map().keys())

    # 1. Services / open ports indexed by (node_id, port)
    raw_services: dict[tuple[str, int], list[Fact]] = {}
    # 2. Network reachability indexed by (from_node, to_node, port)
    raw_reach: dict[tuple[str, str, int, str], _ReachInfo] = {}
    # 3. SSH key trusts on target node
    ssh_trusts: dict[str, dict[tuple[str, str, tuple[str, ...]], Fact]] = {}
    # 4. SSH public key identities owned by source node: node_id -> set[(key_id, fact_id)]
    ssh_identities: dict[str, dict[str, str]] = {}
    # 5. Manual/scenario facts (deduplicated by semantic signature)
    pwd_reuse_map: dict[tuple[str, tuple[str, ...], str, str], Fact] = {}
    stored_cred_map: dict[tuple[str, str, str, int | None, str, str], Fact] = {}
    sim_vuln_map: dict[tuple[str, str, str, int | None, str], Fact] = {}

    usable_facts = sorted(
        (f for f in facts if _is_usable_fact(f) and f.node_id in node_ids),
        key=lambda f: f.id,
    )

    for fact in usable_facts:
        attrs = fact.attributes
        if fact.fact_type in (FactType.OPEN_PORT, FactType.SERVICE):
            port_raw = attrs.get("port")
            if not isinstance(port_raw, int):
                continue
            raw_services.setdefault((fact.node_id, port_raw), []).append(fact)

        elif fact.fact_type == FactType.NETWORK_REACHABILITY:
            target = fact.target_node_id or attrs.get("target_node")
            net = attrs.get("network")
            port_raw = attrs.get("port")
            reachable = attrs.get("reachable")
            if (
                not isinstance(target, str)
                or target not in node_ids
                or not isinstance(net, str)
                or net not in model_networks
                or not isinstance(port_raw, int)
                or not isinstance(reachable, bool)
            ):
                continue
            r_key = (fact.node_id, target, port_raw, net)
            # Deterministic merge: if any duplicate exists, prefer reachable=True if confirmed,
            # otherwise keep deterministic latest by fact.id (already sorted).
            prev = raw_reach.get(r_key)
            if prev is None or (reachable and not prev.reachable):
                raw_reach[r_key] = _ReachInfo(
                    from_node=fact.node_id,
                    to_node=target,
                    port=port_raw,
                    network=net,
                    reachable=reachable,
                    fact_id=fact.id,
                )

        elif fact.fact_type == FactType.SSH_KEY_TRUST:
            key_id = str(attrs.get("key_id", "")).strip()
            target_user = str(attrs.get("target_user", "ops")).strip()
            raw_from = attrs.get("from_restrictions", [])
            restrictions = tuple(
                sorted(str(x).strip() for x in raw_from if str(x).strip())
                if isinstance(raw_from, list)
                else ()
            )
            if not key_id:
                continue
            node_trusts = ssh_trusts.setdefault(fact.node_id, {})
            t_sig = (key_id, target_user, restrictions)
            node_trusts.setdefault(t_sig, fact)

        elif fact.fact_type == FactType.SSH_KEY_IDENTITY:
            key_id = str(attrs.get("key_id", "")).strip()
            if not key_id:
                continue
            node_ids_map = ssh_identities.setdefault(fact.node_id, {})
            node_ids_map.setdefault(key_id, fact.id)

        elif fact.fact_type == FactType.PASSWORD_REUSE:
            group_id = str(attrs.get("group_id", fact.id)).strip()
            nodes_raw = attrs.get("nodes")
            group_nodes: set[str] = set()
            if isinstance(nodes_raw, list):
                group_nodes.update(str(n) for n in nodes_raw if str(n) in node_ids)
            group_nodes.add(fact.node_id)
            if fact.target_node_id and fact.target_node_id in node_ids:
                group_nodes.add(fact.target_node_id)
            svc = str(attrs.get("target_service", "ssh")).strip().lower()
            lvl = str(attrs.get("target_access_level", "any")).strip().lower()
            p_sig = (group_id, tuple(sorted(group_nodes)), svc, lvl)
            pwd_reuse_map.setdefault(p_sig, fact)

        elif fact.fact_type == FactType.STORED_CREDENTIAL:
            target_node = fact.target_node_id or str(attrs.get("target_node", "")).strip()
            if target_node not in node_ids:
                continue
            cred_id = str(attrs.get("cred_id", fact.id)).strip()
            svc = str(attrs.get("target_service", "ssh")).strip().lower()
            port_opt = attrs.get("target_port")
            port_val = port_opt if isinstance(port_opt, int) else _DEFAULT_PORTS.get(svc)
            lvl = str(attrs.get("target_access_level", "any")).strip().lower()
            c_sig = (fact.node_id, target_node, cred_id, port_val, svc, lvl)
            stored_cred_map.setdefault(c_sig, fact)

        elif fact.fact_type == FactType.SIMULATED_VULN:
            if not fact.is_simulation:
                continue
            scenario = str(fact.scenario_name or attrs.get("scenario_name") or fact.id).strip()
            svc = str(attrs.get("target_service", "http")).strip().lower()
            port_opt = attrs.get("target_port")
            port_val = port_opt if isinstance(port_opt, int) else _DEFAULT_PORTS.get(svc)
            lvl = str(attrs.get("grants_access_level", "any")).strip().lower()
            s_sig = (fact.node_id, scenario, svc, port_val, lvl)
            sim_vuln_map.setdefault(s_sig, fact)

    services: dict[tuple[str, int], _ServiceInfo] = {}
    for (node_id, port), s_facts in raw_services.items():
        zones: set[str] = set()
        service_name = "unknown"
        pwd_auth: bool | None = None
        permit_root: str | None = None
        pubkey_auth: bool | None = None
        auth_required = True
        for sf in s_facts:
            raw_zones = sf.attributes.get("zones", [])
            if isinstance(raw_zones, list):
                zones.update(str(z) for z in raw_zones if str(z) in model_networks)
            elif isinstance(sf.attributes.get("zone"), str):
                z = str(sf.attributes["zone"])
                if z in model_networks:
                    zones.add(z)
            if service_name == "unknown" and isinstance(sf.attributes.get("service"), str):
                service_name = str(sf.attributes["service"]).lower()
            if isinstance(sf.attributes.get("password_authentication"), bool):
                pwd_auth = sf.attributes["password_authentication"]
            if isinstance(sf.attributes.get("permit_root_login"), str):
                permit_root = sf.attributes["permit_root_login"]
            if isinstance(sf.attributes.get("pubkey_authentication"), bool):
                pubkey_auth = sf.attributes["pubkey_authentication"]
            if sf.attributes.get("auth_required") is False:
                auth_required = False
        if not zones:
            # Skip services that do not listen on any model application network (e.g. mgmt-only).
            continue
        services[(node_id, port)] = _ServiceInfo(
            node_id=node_id,
            port=port,
            service=service_name,
            zones=frozenset(zones),
            fact_ids=tuple(sf.id for sf in s_facts),
            password_authentication=pwd_auth,
            permit_root_login=permit_root,
            pubkey_authentication=pubkey_auth,
            auth_required=auth_required,
        )

    reach_by_edge: dict[tuple[str, str, int], list[_ReachInfo]] = {}
    for r_info in raw_reach.values():
        reach_by_edge.setdefault((r_info.from_node, r_info.to_node, r_info.port), []).append(r_info)
    for items in reach_by_edge.values():
        items.sort(key=lambda r: (r.network, r.fact_id))

    trusts_out: dict[str, list[Fact]] = {
        nid: [tmap[k] for k in sorted(tmap.keys())] for nid, tmap in ssh_trusts.items()
    }
    identities_out: dict[str, set[tuple[str, str]]] = {
        nid: set(kmap.items()) for nid, kmap in ssh_identities.items()
    }

    return (
        services,
        reach_by_edge,
        trusts_out,
        identities_out,
        [pwd_reuse_map[k] for k in sorted(pwd_reuse_map.keys())],
        [stored_cred_map[k] for k in sorted(stored_cred_map.keys())],
        [sim_vuln_map[k] for k in sorted(sim_vuln_map.keys())],
    )


def _check_reachability(
    from_node: NodeSpec,
    to_node: NodeSpec,
    port: int,
    shared_nets: Sequence[str],
    service_info: _ServiceInfo | None,
    reach_by_edge: dict[tuple[str, str, int], list[_ReachInfo]],
) -> tuple[Literal["confirmed", "refuted", "unknown"], _ReachInfo | None, str | None]:
    """Check network reachability in shared application networks."""
    if not shared_nets:
        return "refuted", None, None

    if service_info is not None:
        applicable_nets = [n for n in shared_nets if n in service_info.zones]
        if not applicable_nets:
            return "refuted", None, None
    else:
        applicable_nets = list(shared_nets)

    records = [
        r
        for r in reach_by_edge.get((from_node.id, to_node.id, port), [])
        if r.network in applicable_nets
    ]
    positive = [r for r in records if r.reachable]
    if positive:
        return "confirmed", positive[0], None
    if records:
        return "refuted", None, None
    return (
        "unknown",
        None,
        f"Не подтверждена сетевая доступность {from_node.id} → {to_node.id}:{port} "
        f"(сети: {', '.join(applicable_nets)})",
    )


def _build_steps(
    inventory: InventoryConfig,
    facts: Sequence[Fact],
) -> dict[State, list[_Step]]:
    """Build all deterministic transition steps (confirmed and conditional) from facts."""
    model_networks = {net.id for net in inventory.networks if net.included_in_model}
    node_map = inventory.node_map()
    all_nodes = sorted(node_map.values(), key=lambda n: n.id)

    (
        services,
        reach_by_edge,
        ssh_trusts,
        ssh_identities,
        pwd_reuse_facts,
        stored_cred_facts,
        sim_vuln_facts,
    ) = _build_indexes(inventory, facts)

    steps_by_state: dict[State, list[_Step]] = {}
    seen_step_keys: set[tuple[State, str]] = set()

    def add_step(step: _Step) -> None:
        key = (step.from_state, step.step_key)
        if key in seen_step_keys:
            return
        seen_step_keys.add(key)
        steps_by_state.setdefault(step.from_state, []).append(step)

    def add_step_for_both_privs(
        from_node_id: str,
        to_state: State,
        step_key: str,
        mechanism_key: str,
        action_id: str,
        network: str | None,
        confirmed: bool,
        missing: Sequence[str],
        condition: ConditionItem,
        fact_ids: Sequence[str],
        uses_manual: bool,
        uses_sim: bool,
        explanation_part: str,
    ) -> None:
        # Both user and admin on from_node can initiate network transitions to another node.
        for priv in ("user", "admin"):
            from_state: State = (from_node_id, priv)
            if from_state == to_state:
                continue
            add_step(
                _Step(
                    step_key=step_key,
                    mechanism_key=mechanism_key,
                    from_state=from_state,
                    to_state=to_state,
                    action_id=action_id,
                    network=network,
                    confirmed=confirmed,
                    missing_confirmations=tuple(missing),
                    condition=condition,
                    fact_ids=tuple(sorted(set(fact_ids))),
                    uses_manual_fact=uses_manual,
                    uses_simulation=uses_sim,
                    explanation_part=explanation_part,
                )
            )

    # Track which key_ids have confirmed owners on any node so we don't fabricate
    # spurious conditional SSH steps for nodes that already reported different key identities.
    known_key_owners: dict[str, set[str]] = {}
    for owner_nid, id_pairs in ssh_identities.items():
        for kid, _fid in id_pairs:
            known_key_owners.setdefault(kid, set()).add(owner_nid)

    # ------------------------------------------------------------------
    # Class 1 & 2: SSH with trusted public key (auto + auto + auto)
    # ------------------------------------------------------------------
    for to_node in all_nodes:
        trusts = ssh_trusts.get(to_node.id, [])
        if not trusts:
            continue
        # Find SSH ports on to_node (default 22)
        ssh_services = [
            svc
            for (nid, _port), svc in services.items()
            if nid == to_node.id and (svc.service == "ssh" or svc.port == 22)
        ]
        ssh_ports = sorted({s.port for s in ssh_services}) or [22]

        for trust_fact in trusts:
            key_id = str(trust_fact.attributes.get("key_id", ""))
            target_user = str(trust_fact.attributes.get("target_user", "ops")).strip()
            raw_from = trust_fact.attributes.get("from_restrictions", [])
            restrictions: list[str] = (
                [str(x) for x in raw_from] if isinstance(raw_from, list) else []
            )
            is_admin = target_user.lower() in ("root", "admin")
            target_priv: Privilege = "admin" if is_admin else "user"
            action_id = "ssh_admin_with_trusted_key" if is_admin else "ssh_with_trusted_key"

            for from_node in all_nodes:
                if from_node.id == to_node.id:
                    continue
                shared_nets = _shared_app_networks(from_node, to_node, model_networks)
                if not shared_nets:
                    continue
                if not _from_restriction_allows(restrictions, from_node, shared_nets):
                    continue

                id_matches = [
                    fid for (kid, fid) in ssh_identities.get(from_node.id, set()) if kid == key_id
                ]

                for port in ssh_ports:
                    svc_info = services.get((to_node.id, port))
                    # Explicit sshd policy refusals
                    if svc_info is not None:
                        if svc_info.pubkey_authentication is False:
                            continue
                        if is_admin and _is_truthy_permit_root(svc_info.permit_root_login) is False:
                            continue

                    reach_state, reach_info, reach_missing = _check_reachability(
                        from_node, to_node, port, shared_nets, svc_info, reach_by_edge
                    )
                    if reach_state == "refuted":
                        continue

                    missing: list[str] = []
                    children: list[ConditionItem] = []
                    fact_ids: list[str] = [trust_fact.id]

                    children.append(
                        ConditionItem(
                            id=f"cond-trust-{trust_fact.id}",
                            kind="fact",
                            label=(
                                f"Доверие к SSH-ключу {key_id} для {target_user}@{to_node.id}"
                            ),
                            fact_ids=[trust_fact.id],
                            source="auto",
                            satisfied=True,
                        )
                    )

                    if id_matches:
                        id_fid = sorted(id_matches)[0]
                        fact_ids.append(id_fid)
                        children.append(
                            ConditionItem(
                                id=f"cond-keyid-{id_fid}",
                                kind="fact",
                                label=f"Публичный ключ {key_id} присутствует на {from_node.id}",
                                fact_ids=[id_fid],
                                source="auto",
                                satisfied=True,
                            )
                        )
                    else:
                        msg = (
                            f"Не подтверждено наличие соответствующего SSH-ключа {key_id} "
                            f"на узле {from_node.id}"
                        )
                        missing.append(msg)
                        children.append(
                            ConditionItem(
                                id=f"cond-keyid-missing-{from_node.id}-{to_node.id}",
                                kind="fact",
                                label=msg,
                                fact_ids=[],
                                source="auto",
                                satisfied=False,
                                missing_reason=msg,
                            )
                        )

                    if svc_info is not None:
                        fact_ids.extend(svc_info.fact_ids)
                        children.append(
                            ConditionItem(
                                id=f"cond-svc-{to_node.id}-{port}",
                                kind="fact",
                                label=f"Открыт порт {port}/tcp (ssh) на {to_node.id}",
                                fact_ids=list(svc_info.fact_ids),
                                source="auto",
                                satisfied=True,
                            )
                        )
                    else:
                        msg = f"Не подтверждена открытая служба SSH на {to_node.id}:{port}"
                        missing.append(msg)
                        children.append(
                            ConditionItem(
                                id=f"cond-svc-missing-{to_node.id}-{port}",
                                kind="fact",
                                label=msg,
                                fact_ids=[],
                                source="auto",
                                satisfied=False,
                                missing_reason=msg,
                            )
                        )

                    if reach_state == "confirmed" and reach_info is not None:
                        fact_ids.append(reach_info.fact_id)
                        net_used = reach_info.network
                        children.append(
                            ConditionItem(
                                id=f"cond-reach-{reach_info.fact_id}",
                                kind="fact",
                                label=(
                                    f"Сетевая доступность {from_node.id} → {to_node.id}:{port} "
                                    f"в сети {reach_info.network}"
                                ),
                                fact_ids=[reach_info.fact_id],
                                source="auto",
                                satisfied=True,
                            )
                        )
                    else:
                        net_used = shared_nets[0]
                        assert reach_missing is not None
                        missing.append(reach_missing)
                        children.append(
                            ConditionItem(
                                id=f"cond-reach-missing-{from_node.id}-{to_node.id}-{port}",
                                kind="fact",
                                label=reach_missing,
                                fact_ids=[],
                                source="auto",
                                satisfied=False,
                                missing_reason=reach_missing,
                            )
                        )

                    # Avoid spurious conditional SSH-key steps when:
                    # 1. neither key identity nor service is confirmed, OR
                    # 2. key_id is already confirmed to belong to another node AND from_node
                    #    has already reported its own public key identities (without key_id).
                    if missing and not id_matches:
                        if svc_info is None:
                            continue
                        owners = known_key_owners.get(key_id, set())
                        if (
                            owners
                            and from_node.id not in owners
                            and ssh_identities.get(from_node.id)
                        ):
                            continue

                    step_key = (
                        f"{action_id}:{from_node.id}->{to_node.id}:{target_priv}:key:{key_id}"
                    )
                    mech_key = f"{action_id}:->{to_node.id}:{target_priv}:key:{key_id}"
                    cond = ConditionItem(
                        id=f"and-{step_key}",
                        kind="and_group",
                        label=f"И: вход по SSH-ключу {from_node.id} → {target_user}@{to_node.id}",
                        fact_ids=sorted(set(fact_ids)),
                        source="auto",
                        satisfied=len(missing) == 0,
                        missing_reason="; ".join(missing) if missing else None,
                        children=children,
                    )
                    add_step_for_both_privs(
                        from_node_id=from_node.id,
                        to_state=(to_node.id, target_priv),
                        step_key=step_key,
                        mechanism_key=mech_key,
                        action_id=action_id,
                        network=net_used,
                        confirmed=len(missing) == 0,
                        missing=missing,
                        condition=cond,
                        fact_ids=fact_ids,
                        uses_manual=False,
                        uses_sim=False,
                        explanation_part=(
                            f"переход {from_node.id} → {target_user}@{to_node.id} по доверенному "
                            f"SSH-ключу ({key_id}) через сеть {net_used}"
                        ),
                    )

    # ------------------------------------------------------------------
    # Class 3: Password reuse (manual AND sshd password_authentication=True AND reachability)
    # ------------------------------------------------------------------
    for pwd_fact in pwd_reuse_facts:
        group_id = str(pwd_fact.attributes.get("group_id", pwd_fact.id))
        raw_nodes = pwd_fact.attributes.get("nodes", [])
        group_nodes: set[str] = {pwd_fact.node_id}
        if isinstance(raw_nodes, list):
            group_nodes.update(str(n) for n in raw_nodes if str(n) in node_map)
        if pwd_fact.target_node_id and pwd_fact.target_node_id in node_map:
            group_nodes.add(pwd_fact.target_node_id)
        lvl = str(pwd_fact.attributes.get("target_access_level", "any")).lower()
        target_priv = "admin" if lvl == "admin" else "user"

        sorted_group = sorted(group_nodes)
        # Local privilege escalation if single node with admin target_access_level
        if len(sorted_group) == 1 and target_priv == "admin":
            nid = sorted_group[0]
            step_key = f"priv_esc_with_password_reuse:{nid}->{nid}:admin:grp:{group_id}"
            cond = ConditionItem(
                id=f"and-{step_key}",
                kind="and_group",
                label=f"И: повышение прав на {nid} по совпадению паролей ({group_id})",
                fact_ids=[pwd_fact.id],
                source="manual",
                satisfied=True,
                children=[
                    ConditionItem(
                        id=f"cond-pwd-{pwd_fact.id}",
                        kind="fact",
                        label=pwd_fact.subject,
                        fact_ids=[pwd_fact.id],
                        source="manual",
                        satisfied=True,
                    )
                ],
            )
            add_step(
                _Step(
                    step_key=step_key,
                    mechanism_key=step_key,
                    from_state=(nid, "user"),
                    to_state=(nid, "admin"),
                    action_id="priv_esc_with_password_reuse",
                    network=None,
                    confirmed=True,
                    missing_confirmations=(),
                    condition=cond,
                    fact_ids=(pwd_fact.id,),
                    uses_manual_fact=True,
                    uses_simulation=False,
                    explanation_part=(
                        f"повышение прав на {nid} до администратора за счёт совпадения "
                        f"паролей (группа {group_id}, ручной факт)"
                    ),
                )
            )

        for from_id in sorted_group:
            for to_id in sorted_group:
                if from_id == to_id:
                    continue
                from_node = node_map[from_id]
                to_node = node_map[to_id]
                shared_nets = _shared_app_networks(from_node, to_node, model_networks)
                if not shared_nets:
                    continue

                ssh_services = [
                    svc
                    for (nid, _p), svc in services.items()
                    if nid == to_id and (svc.service == "ssh" or svc.port == 22)
                ]
                ssh_ports = sorted({s.port for s in ssh_services}) or [22]
                action_id = (
                    "priv_esc_with_password_reuse"
                    if target_priv == "admin"
                    else "ssh_with_password_reuse"
                )

                for port in ssh_ports:
                    svc_info = services.get((to_id, port))
                    # Explicit refusal when sshd explicitly disables PasswordAuthentication
                    if svc_info is not None and svc_info.password_authentication is False:
                        continue
                    if (
                        target_priv == "admin"
                        and svc_info is not None
                        and _is_truthy_permit_root(svc_info.permit_root_login) is False
                    ):
                        continue

                    reach_state, reach_info, reach_missing = _check_reachability(
                        from_node, to_node, port, shared_nets, svc_info, reach_by_edge
                    )
                    if reach_state == "refuted":
                        continue

                    missing = []
                    fact_ids = [pwd_fact.id]
                    children = [
                        ConditionItem(
                            id=f"cond-pwd-{pwd_fact.id}",
                            kind="fact",
                            label=f"Совпадение паролей ({group_id}, ручной факт)",
                            fact_ids=[pwd_fact.id],
                            source="manual",
                            satisfied=True,
                        )
                    ]

                    if svc_info is not None and svc_info.password_authentication is True:
                        fact_ids.extend(svc_info.fact_ids)
                        children.append(
                            ConditionItem(
                                id=f"cond-sshd-pwd-{to_id}-{port}",
                                kind="fact",
                                label=f"SSH на {to_id}:{port} разрешает PasswordAuthentication",
                                fact_ids=list(svc_info.fact_ids),
                                source="auto",
                                satisfied=True,
                            )
                        )
                    else:
                        msg = (
                            f"Не подтверждена включённая парольная аутентификация SSH "
                            f"на {to_id}:{port}"
                        )
                        missing.append(msg)
                        children.append(
                            ConditionItem(
                                id=f"cond-sshd-pwd-missing-{to_id}-{port}",
                                kind="fact",
                                label=msg,
                                fact_ids=[],
                                source="auto",
                                satisfied=False,
                                missing_reason=msg,
                            )
                        )

                    if reach_state == "confirmed" and reach_info is not None:
                        fact_ids.append(reach_info.fact_id)
                        net_used = reach_info.network
                        children.append(
                            ConditionItem(
                                id=f"cond-reach-{reach_info.fact_id}",
                                kind="fact",
                                label=(
                                    f"Сетевая доступность {from_id} → {to_id}:{port} "
                                    f"в сети {reach_info.network}"
                                ),
                                fact_ids=[reach_info.fact_id],
                                source="auto",
                                satisfied=True,
                            )
                        )
                    else:
                        net_used = shared_nets[0]
                        assert reach_missing is not None
                        missing.append(reach_missing)
                        children.append(
                            ConditionItem(
                                id=f"cond-reach-missing-{from_id}-{to_id}-{port}",
                                kind="fact",
                                label=reach_missing,
                                fact_ids=[],
                                source="auto",
                                satisfied=False,
                                missing_reason=reach_missing,
                            )
                        )

                    step_key = f"{action_id}:{from_id}->{to_id}:{target_priv}:grp:{group_id}"
                    mech_key = f"{action_id}:->{to_id}:{target_priv}:grp:{group_id}"
                    cond = ConditionItem(
                        id=f"and-{step_key}",
                        kind="and_group",
                        label=f"И: вход по совпадению паролей {from_id} → {to_id} ({group_id})",
                        fact_ids=sorted(set(fact_ids)),
                        source="mixed",
                        satisfied=len(missing) == 0,
                        missing_reason="; ".join(missing) if missing else None,
                        children=children,
                    )
                    add_step_for_both_privs(
                        from_node_id=from_id,
                        to_state=(to_id, target_priv),
                        step_key=step_key,
                        mechanism_key=mech_key,
                        action_id=action_id,
                        network=net_used,
                        confirmed=len(missing) == 0,
                        missing=missing,
                        condition=cond,
                        fact_ids=fact_ids,
                        uses_manual=True,
                        uses_sim=False,
                        explanation_part=(
                            f"вход {from_id} → {to_id} по SSH за счёт совпадения паролей "
                            f"(группа {group_id}, ручной факт) и PasswordAuthentication=yes"
                        ),
                    )

    # ------------------------------------------------------------------
    # Class 4: Stored credentials (manual AND service/reachability)
    # ------------------------------------------------------------------
    for cred_fact in stored_cred_facts:
        from_id = cred_fact.node_id
        to_id = cred_fact.target_node_id or str(cred_fact.attributes.get("target_node", ""))
        if to_id not in node_map:
            continue
        cred_id = str(cred_fact.attributes.get("cred_id", cred_fact.id))
        svc = str(cred_fact.attributes.get("target_service", "ssh")).lower()
        raw_port = cred_fact.attributes.get("target_port")
        port = raw_port if isinstance(raw_port, int) else _DEFAULT_PORTS.get(svc, 22)
        lvl = str(cred_fact.attributes.get("target_access_level", "any")).lower()
        target_priv = "admin" if lvl == "admin" else "user"

        if svc == "ssh":
            action_id = (
                "ssh_admin_with_trusted_key" if target_priv == "admin" else "ssh_with_stored_cred"
            )
        elif target_priv == "admin":
            action_id = "db_admin_with_stored_cred"
        else:
            action_id = "service_access_with_stored_cred"

        # Local privilege escalation on same node
        if from_id == to_id and target_priv == "admin":
            step_key = f"{action_id}:{from_id}->{to_id}:admin:cred:{cred_id}"
            cond = ConditionItem(
                id=f"and-{step_key}",
                kind="and_group",
                label=f"И: повышение прав на {from_id} по сохранённым учётным данным ({cred_id})",
                fact_ids=[cred_fact.id],
                source="manual",
                satisfied=True,
                children=[
                    ConditionItem(
                        id=f"cond-cred-{cred_fact.id}",
                        kind="fact",
                        label=f"Сохранённые учётные данные {cred_id} (ручной факт)",
                        fact_ids=[cred_fact.id],
                        source="manual",
                        satisfied=True,
                    )
                ],
            )
            add_step(
                _Step(
                    step_key=step_key,
                    mechanism_key=step_key,
                    from_state=(from_id, "user"),
                    to_state=(to_id, "admin"),
                    action_id=action_id,
                    network=None,
                    confirmed=True,
                    missing_confirmations=(),
                    condition=cond,
                    fact_ids=(cred_fact.id,),
                    uses_manual_fact=True,
                    uses_simulation=False,
                    explanation_part=(
                        f"повышение прав на {from_id} до администратора по сохранённым "
                        f"учётным данным ({cred_id}, ручной факт)"
                    ),
                )
            )
            continue

        if from_id == to_id:
            continue

        from_node = node_map[from_id]
        to_node = node_map[to_id]
        shared_nets = _shared_app_networks(from_node, to_node, model_networks)
        if not shared_nets:
            continue

        svc_info = services.get((to_id, port))
        reach_state, reach_info, reach_missing = _check_reachability(
            from_node, to_node, port, shared_nets, svc_info, reach_by_edge
        )
        if reach_state == "refuted":
            continue

        missing = []
        fact_ids = [cred_fact.id]
        children = [
            ConditionItem(
                id=f"cond-cred-{cred_fact.id}",
                kind="fact",
                label=f"Сохранённые учётные данные {cred_id} ({from_id} → {to_id}:{port}, ручной)",
                fact_ids=[cred_fact.id],
                source="manual",
                satisfied=True,
            )
        ]

        if svc_info is not None:
            fact_ids.extend(svc_info.fact_ids)
            children.append(
                ConditionItem(
                    id=f"cond-svc-{to_id}-{port}",
                    kind="fact",
                    label=f"Открытая служба {svc_info.service} ({port}/tcp) на {to_id}",
                    fact_ids=list(svc_info.fact_ids),
                    source="auto",
                    satisfied=True,
                )
            )
        else:
            msg = f"Не подтверждена открытая служба {svc} на {to_id}:{port}"
            missing.append(msg)
            children.append(
                ConditionItem(
                    id=f"cond-svc-missing-{to_id}-{port}",
                    kind="fact",
                    label=msg,
                    fact_ids=[],
                    source="auto",
                    satisfied=False,
                    missing_reason=msg,
                )
            )

        if reach_state == "confirmed" and reach_info is not None:
            fact_ids.append(reach_info.fact_id)
            net_used = reach_info.network
            children.append(
                ConditionItem(
                    id=f"cond-reach-{reach_info.fact_id}",
                    kind="fact",
                    label=(
                        f"Сетевая доступность {from_id} → {to_id}:{port} "
                        f"в сети {reach_info.network}"
                    ),
                    fact_ids=[reach_info.fact_id],
                    source="auto",
                    satisfied=True,
                )
            )
        else:
            net_used = shared_nets[0]
            assert reach_missing is not None
            missing.append(reach_missing)
            children.append(
                ConditionItem(
                    id=f"cond-reach-missing-{from_id}-{to_id}-{port}",
                    kind="fact",
                    label=reach_missing,
                    fact_ids=[],
                    source="auto",
                    satisfied=False,
                    missing_reason=reach_missing,
                )
            )

        step_key = f"{action_id}:{from_id}->{to_id}:{target_priv}:cred:{cred_id}"
        cond = ConditionItem(
            id=f"and-{step_key}",
            kind="and_group",
            label=f"И: доступ {from_id} → {to_id}:{port} по сохранённым учётным данным ({cred_id})",
            fact_ids=sorted(set(fact_ids)),
            source="mixed",
            satisfied=len(missing) == 0,
            missing_reason="; ".join(missing) if missing else None,
            children=children,
        )
        add_step_for_both_privs(
            from_node_id=from_id,
            to_state=(to_id, target_priv),
            step_key=step_key,
            mechanism_key=step_key,
            action_id=action_id,
            network=net_used,
            confirmed=len(missing) == 0,
            missing=missing,
            condition=cond,
            fact_ids=fact_ids,
            uses_manual=True,
            uses_sim=False,
            explanation_part=(
                f"подключение {from_id} → {to_id}:{port} ({svc}) по сохранённым учётным "
                f"данным ({cred_id}, ручной факт) через сеть {net_used}"
            ),
        )

    # ------------------------------------------------------------------
    # Class 5: Simulated vulnerability (manual/simulation AND service/reachability)
    # ------------------------------------------------------------------
    for sim_fact in sim_vuln_facts:
        to_id = sim_fact.node_id
        to_node = node_map[to_id]
        scenario = str(sim_fact.scenario_name or sim_fact.id)
        svc = str(sim_fact.attributes.get("target_service", "http")).lower()
        raw_port = sim_fact.attributes.get("target_port")
        port = raw_port if isinstance(raw_port, int) else _DEFAULT_PORTS.get(svc, 8080)
        lvl = str(sim_fact.attributes.get("grants_access_level", "any")).lower()
        target_priv = "admin" if lvl == "admin" else "user"
        req_net = sim_fact.attributes.get("requires_reachable_from")

        # Local privilege escalation simulation if grants admin and no remote network required
        if target_priv == "admin" and req_net is None and svc in ("local", "kernel", "sudo"):
            step_key = f"priv_esc_simulated_vuln:{to_id}->{to_id}:admin:sim:{scenario}"
            cond = ConditionItem(
                id=f"and-{step_key}",
                kind="and_group",
                label=f"Имитация ({scenario}): повышение прав на {to_id}",
                fact_ids=[sim_fact.id],
                source="manual",
                is_simulation=True,
                satisfied=True,
                children=[
                    ConditionItem(
                        id=f"cond-sim-{sim_fact.id}",
                        kind="fact",
                        label=f"Имитация уязвимости {scenario} на {to_id}",
                        fact_ids=[sim_fact.id],
                        source="manual",
                        is_simulation=True,
                        satisfied=True,
                    )
                ],
            )
            add_step(
                _Step(
                    step_key=step_key,
                    mechanism_key=step_key,
                    from_state=(to_id, "user"),
                    to_state=(to_id, "admin"),
                    action_id="priv_esc_simulated_vuln",
                    network=None,
                    confirmed=True,
                    missing_confirmations=(),
                    condition=cond,
                    fact_ids=(sim_fact.id,),
                    uses_manual_fact=True,
                    uses_simulation=True,
                    explanation_part=(
                        f"Имитация ({scenario}): повышение прав до администратора на {to_id}"
                    ),
                )
            )
            continue

        svc_info = services.get((to_id, port))
        for from_node in all_nodes:
            if from_node.id == to_id:
                continue
            shared_nets = _shared_app_networks(from_node, to_node, model_networks)
            if isinstance(req_net, str) and req_net in model_networks:
                shared_nets = [n for n in shared_nets if n == req_net]
            if not shared_nets:
                continue

            reach_state, reach_info, reach_missing = _check_reachability(
                from_node, to_node, port, shared_nets, svc_info, reach_by_edge
            )
            if reach_state == "refuted":
                continue

            missing = []
            fact_ids = [sim_fact.id]
            children = [
                ConditionItem(
                    id=f"cond-sim-{sim_fact.id}",
                    kind="fact",
                    label=f"Имитация уязвимой службы ({scenario}) на {to_id}:{port}",
                    fact_ids=[sim_fact.id],
                    source="manual",
                    is_simulation=True,
                    satisfied=True,
                )
            ]

            if svc_info is not None:
                fact_ids.extend(svc_info.fact_ids)
                children.append(
                    ConditionItem(
                        id=f"cond-svc-{to_id}-{port}",
                        kind="fact",
                        label=f"Открытая служба {svc_info.service} ({port}/tcp) на {to_id}",
                        fact_ids=list(svc_info.fact_ids),
                        source="auto",
                        satisfied=True,
                    )
                )
            else:
                msg = f"Не подтверждена открытая служба {svc} на {to_id}:{port}"
                missing.append(msg)
                children.append(
                    ConditionItem(
                        id=f"cond-svc-missing-{to_id}-{port}",
                        kind="fact",
                        label=msg,
                        fact_ids=[],
                        source="auto",
                        satisfied=False,
                        missing_reason=msg,
                    )
                )

            if reach_state == "confirmed" and reach_info is not None:
                fact_ids.append(reach_info.fact_id)
                net_used = reach_info.network
                children.append(
                    ConditionItem(
                        id=f"cond-reach-{reach_info.fact_id}",
                        kind="fact",
                        label=(
                            f"Сетевая доступность {from_node.id} → {to_id}:{port} "
                            f"в сети {reach_info.network}"
                        ),
                        fact_ids=[reach_info.fact_id],
                        source="auto",
                        satisfied=True,
                    )
                )
            else:
                net_used = shared_nets[0]
                assert reach_missing is not None
                missing.append(reach_missing)
                children.append(
                    ConditionItem(
                        id=f"cond-reach-missing-{from_node.id}-{to_id}-{port}",
                        kind="fact",
                        label=reach_missing,
                        fact_ids=[],
                        source="auto",
                        satisfied=False,
                        missing_reason=reach_missing,
                    )
                )

            step_key = (
                f"exploit_simulated_vuln:{from_node.id}->{to_id}:{target_priv}:sim:{scenario}"
            )
            mech_key = f"exploit_simulated_vuln:->{to_id}:{target_priv}:sim:{scenario}"
            cond = ConditionItem(
                id=f"and-{step_key}",
                kind="and_group",
                label=(
                    f"И (Имитация {scenario}): доступ {from_node.id} → {to_id}:{port}"
                ),
                fact_ids=sorted(set(fact_ids)),
                source="mixed",
                is_simulation=True,
                satisfied=len(missing) == 0,
                missing_reason="; ".join(missing) if missing else None,
                children=children,
            )
            add_step_for_both_privs(
                from_node_id=from_node.id,
                to_state=(to_id, target_priv),
                step_key=step_key,
                mechanism_key=mech_key,
                action_id="exploit_simulated_vuln",
                network=net_used,
                confirmed=len(missing) == 0,
                missing=missing,
                condition=cond,
                fact_ids=fact_ids,
                uses_manual=True,
                uses_sim=True,
                explanation_part=(
                    f"Имитация ({scenario}): доступ {from_node.id} → {to_id}:{port} "
                    f"через открытую службу {svc} в сети {net_used}"
                ),
            )

    # ------------------------------------------------------------------
    # Class 1b: Open unauthenticated service (auth_required=False, auto + auto)
    # ------------------------------------------------------------------
    for (to_id, port), svc_info in sorted(services.items()):
        if svc_info.auth_required:
            continue
        to_node = node_map[to_id]
        for from_node in all_nodes:
            if from_node.id == to_id:
                continue
            shared_nets = _shared_app_networks(from_node, to_node, model_networks)
            if not shared_nets:
                continue
            reach_state, reach_info, _reach_missing = _check_reachability(
                from_node, to_node, port, shared_nets, svc_info, reach_by_edge
            )
            if reach_state != "confirmed" or reach_info is None:
                continue
            fact_ids = [*svc_info.fact_ids, reach_info.fact_id]
            step_key = f"service_access_open:{from_node.id}->{to_id}:user:port:{port}"
            mech_key = f"service_access_open:->{to_id}:user:port:{port}"
            cond = ConditionItem(
                id=f"and-{step_key}",
                kind="and_group",
                label=(
                    f"И: открытая служба без аутентификации "
                    f"{from_node.id} → {to_id}:{port}"
                ),
                fact_ids=sorted(set(fact_ids)),
                source="auto",
                satisfied=True,
                children=[
                    ConditionItem(
                        id=f"cond-open-{to_id}-{port}",
                        kind="fact",
                        label=f"Открытая служба {svc_info.service} ({port}/tcp) без аутентификации",
                        fact_ids=list(svc_info.fact_ids),
                        source="auto",
                        satisfied=True,
                    ),
                    ConditionItem(
                        id=f"cond-reach-{reach_info.fact_id}",
                        kind="fact",
                        label=(
                            f"Сетевая доступность {from_node.id} → {to_id}:{port} "
                            f"в сети {reach_info.network}"
                        ),
                        fact_ids=[reach_info.fact_id],
                        source="auto",
                        satisfied=True,
                    ),
                ],
            )
            add_step_for_both_privs(
                from_node_id=from_node.id,
                to_state=(to_id, "user"),
                step_key=step_key,
                mechanism_key=mech_key,
                action_id="service_access_open",
                network=reach_info.network,
                confirmed=True,
                missing=(),
                condition=cond,
                fact_ids=fact_ids,
                uses_manual=False,
                uses_sim=False,
                explanation_part=(
                    f"подключение к открытой службе {svc_info.service} на {to_id}:{port} "
                    f"из {from_node.id} в сети {reach_info.network}"
                ),
            )

    for state in steps_by_state:
        steps_by_state[state].sort(key=lambda s: s.step_key)
    return steps_by_state


def _is_goal_state(state: State, target_node: str, access_level: AccessLevel) -> bool:
    node_id, priv = state
    if node_id != target_node:
        return False
    if access_level == AccessLevel.ADMIN:
        return priv == "admin"
    return True


def _prune_non_minimal(
    candidates: list[tuple[frozenset[str], list[_Step]]],
) -> list[tuple[frozenset[str], list[_Step]]]:
    """Keep only minimal sufficient explanations (no strict supersets, deduplicated by set).

    Minimality checks both exact step sets and mechanism sets so redundant detours
    into the same broadcast vulnerability (e.g. ws->dev->web->app->db when ws->web->app->db
    already holds with the exact same SIM-WEB-01 mechanism) are pruned as non-minimal.
    """
    # Deduplicate permutations of the exact same step set first
    by_set: dict[frozenset[str], list[_Step]] = {}
    for step_set, step_seq in candidates:
        existing = by_set.get(step_set)
        if existing is None or tuple(s.step_key for s in step_seq) < tuple(
            s.step_key for s in existing
        ):
            by_set[step_set] = step_seq

    # Sort by cardinality ascending so smaller explanations always precede supersets
    ordered = sorted(by_set.items(), key=lambda kv: (len(kv[0]), sorted(kv[0])))
    minimal: list[tuple[frozenset[str], frozenset[str], list[_Step]]] = []
    for step_set, step_seq in ordered:
        mech_set = frozenset(s.mechanism_key for s in step_seq)
        if any(
            existing_steps < step_set or existing_mechs < mech_set
            for existing_steps, existing_mechs, _ in minimal
        ):
            continue
        minimal.append((step_set, mech_set, step_seq))
    return [(s_set, s_seq) for s_set, _, s_seq in minimal]


def _materialize_path(
    *,
    goal_id: str,
    target_node: str,
    access_level: AccessLevel,
    status: PathStatus,
    steps: list[_Step],
    weights: WeightsConfig,
) -> AttackPath:
    step_keys = frozenset(s.step_key for s in steps)
    path_id = _stable_path_id(goal_id, step_keys, status)

    nodes_ordered: list[str] = []
    if steps:
        nodes_ordered.append(steps[0].from_state[0])
        for step in steps:
            if not nodes_ordered or nodes_ordered[-1] != step.to_state[0]:
                nodes_ordered.append(step.to_state[0])

    raw_actions = [
        _make_action_item(
            weights=weights,
            action_id=step.action_id,
            step_key=step.step_key,
            from_node=step.from_state[0],
            to_node=step.to_state[0],
        )
        for step in steps
    ]
    complexity_score, unique_actions = compute_complexity_score(raw_actions)

    all_fact_ids = sorted({fid for step in steps for fid in step.fact_ids})
    missing_list = sorted({m for step in steps for m in step.missing_confirmations})
    uses_manual = any(step.uses_manual_fact for step in steps)
    uses_sim = any(step.uses_simulation for step in steps)

    chain_str = " → ".join(nodes_ordered)
    parts_str = "; ".join(step.explanation_part for step in steps)
    prefix = "Условный путь" if status == PathStatus.CONDITIONAL else "Путь"
    if uses_sim:
        prefix += " [Имитация]"
    explanation = f"{prefix} ({chain_str}): {parts_str}."
    if missing_list:
        explanation += f" Не хватает подтверждений: {'; '.join(missing_list)}."

    return AttackPath(
        id=path_id,
        display_index=None,
        goal_id=goal_id,
        target_node=target_node,
        access_level=access_level,
        status=status,
        nodes_involved=nodes_ordered,
        required_conditions=[step.condition for step in steps],
        fact_ids=all_fact_ids,
        uses_manual_fact=uses_manual,
        uses_simulation=uses_sim,
        missing_confirmations=missing_list,
        actions=unique_actions,
        complexity_score=complexity_score,
        explanation=explanation,
    )


def evaluate_model(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    facts: Sequence[Fact],
    goal_id: str,
    completeness: SnapshotCompleteness = SnapshotCompleteness.COMPLETE,
    mgmt_isolation_ok: bool = True,
    max_paths: int = 100,
    max_depth: int | None = None,
    max_expansions: int = 10000,
) -> ModelEvaluationResult:
    """Evaluate all minimal confirmed and conditional attack paths deterministically."""
    goal = inventory.goal_map().get(goal_id)
    if goal is None:
        raise ValueError(f"Неизвестная цель '{goal_id}' отсутствует в inventory.yaml")

    start_state: State = (inventory.lab.start.node_id, inventory.lab.start.privilege)
    depth_limit = max_depth if max_depth is not None else max(len(inventory.nodes) * 2, 6)

    steps_by_state = _build_steps(inventory, facts)

    confirmed_raw: list[tuple[frozenset[str], list[_Step]]] = []
    conditional_raw: list[tuple[frozenset[str], list[_Step]]] = []

    expansions = 0
    aborted_by_limit = False

    def dfs(
        current: State,
        visited_states: set[State],
        visited_nodes_priv: dict[str, set[Privilege]],
        path_steps: list[_Step],
        is_conditional: bool,
    ) -> None:
        nonlocal expansions, aborted_by_limit
        if aborted_by_limit:
            return
        if _is_goal_state(current, goal.target_node, goal.access_level):
            if path_steps:
                step_set = frozenset(s.step_key for s in path_steps)
                if is_conditional:
                    conditional_raw.append((step_set, list(path_steps)))
                else:
                    confirmed_raw.append((step_set, list(path_steps)))
            return
        if len(path_steps) >= depth_limit:
            return

        for step in steps_by_state.get(current, ()):
            expansions += 1
            if expansions > max_expansions:
                aborted_by_limit = True
                return
            next_state = step.to_state
            if next_state in visited_states:
                continue
            # Prevent cycles revisiting a node with equal or lower privilege
            prev_privs = visited_nodes_priv.get(next_state[0], set())
            if next_state[1] in prev_privs or "admin" in prev_privs:
                continue

            visited_states.add(next_state)
            visited_nodes_priv.setdefault(next_state[0], set()).add(next_state[1])
            path_steps.append(step)

            dfs(
                next_state,
                visited_states,
                visited_nodes_priv,
                path_steps,
                is_conditional or (not step.confirmed),
            )

            path_steps.pop()
            visited_nodes_priv[next_state[0]].remove(next_state[1])
            visited_states.remove(next_state)

    dfs(
        start_state,
        {start_state},
        {start_state[0]: {start_state[1]}},
        [],
        False,
    )

    confirmed_min = _prune_non_minimal(confirmed_raw)
    confirmed_step_sets = [s for s, _ in confirmed_min]

    # Prune conditional paths that are supersets of an already confirmed minimal path
    conditional_min_all = _prune_non_minimal(conditional_raw)
    conditional_min = [
        (c_set, c_seq)
        for c_set, c_seq in conditional_min_all
        if not any(conf_set <= c_set for conf_set in confirmed_step_sets)
    ]

    confirmed_paths = [
        _materialize_path(
            goal_id=goal.id,
            target_node=goal.target_node,
            access_level=goal.access_level,
            status=PathStatus.CONFIRMED,
            steps=seq,
            weights=weights,
        )
        for _, seq in confirmed_min
    ]
    confirmed_paths.sort(key=lambda p: (p.complexity_score, p.id))

    conditional_paths = [
        _materialize_path(
            goal_id=goal.id,
            target_node=goal.target_node,
            access_level=goal.access_level,
            status=PathStatus.CONDITIONAL,
            steps=seq,
            weights=weights,
        )
        for _, seq in conditional_min
    ]
    conditional_paths.sort(key=lambda p: (p.complexity_score, p.id))

    found_confirmed = len(confirmed_paths)
    found_conditional = len(conditional_paths)

    truncated = aborted_by_limit or found_confirmed > max_paths or found_conditional > max_paths
    shown_confirmed = confirmed_paths[:max_paths]
    shown_conditional = conditional_paths[:max_paths]

    for idx, p in enumerate(shown_confirmed, start=1):
        p.display_index = idx

    notes: list[str] = []
    if completeness != SnapshotCompleteness.COMPLETE:
        notes.append(
            f"Снимок неполный ({completeness.value}): вывод об отсутствии путей недоступен."
        )
    if not mgmt_isolation_ok:
        notes.append(
            "Нарушена изоляция служебной сети mgmt: стенд не соответствует заявленной конфигурации."
        )
    if aborted_by_limit:
        notes.append(
            f"Превышен лимит обхода модели ({max_expansions} шагов): "
            f"найдено не менее {found_confirmed} путей."
        )
    elif truncated:
        notes.append(
            f"Показано {len(shown_confirmed)} из {found_confirmed} найденных подтверждённых путей."
        )

    complete_search = (
        not aborted_by_limit
        and completeness == SnapshotCompleteness.COMPLETE
        and mgmt_isolation_ok
    )

    return ModelEvaluationResult(
        goal_id=goal.id,
        target_node=goal.target_node,
        access_level=goal.access_level,
        rules_version=inventory.rules_version,
        weights_version=weights.weights_version,
        complete_search=complete_search,
        truncated=truncated,
        count_lower_bound_only=aborted_by_limit,
        confirmed_paths=shown_confirmed,
        conditional_paths=shown_conditional,
        found_confirmed_count=found_confirmed,
        found_conditional_count=found_conditional,
        evaluation_notes=notes,
    )
