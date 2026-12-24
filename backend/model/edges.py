"""Transition rules: which weaknesses let an attacker move, and what each move requires.

An `Edge` is one way to use one weakness (`mech`): from a given node, through a given network and
port. A weakness that relies on a key, password or stored credential names the `token`; the token is
known once ANY node holding it is controlled, so it can be carried to another node and used there.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from backend.contracts.domain import ConditionItem, Fact
from backend.model.facts_index import (
    ADMIN_USERS,
    FactsIndex,
    ServiceInfo,
    credential_port,
    group_nodes_of,
    text_attr,
)
from backend.model.ssh_policy import from_restriction_allows, root_login_allowed

Privilege = Literal["user", "admin"]
State = tuple[str, Privilege]
Token = tuple[Literal["ssh_key", "password", "stored_credential"], str]


@dataclass(frozen=True, slots=True)
class Premise:
    """One observable condition of an edge."""

    id: str
    label: str
    fact_ids: tuple[str, ...]
    source: Literal["auto", "manual"]
    satisfied: bool = True
    is_simulation: bool = False

    def to_condition(self) -> ConditionItem:
        return ConditionItem(
            id=self.id,
            kind="fact",
            label=self.label,
            fact_ids=list(self.fact_ids),
            source=self.source,
            is_simulation=self.is_simulation,
            satisfied=self.satisfied,
            missing_reason=None if self.satisfied else self.label,
        )


@dataclass(frozen=True, slots=True)
class Edge:
    mech: str
    action_id: str
    from_node: str
    from_admin: bool
    to_state: State
    token: Token | None
    network: str | None
    port: int | None
    premises: tuple[Premise, ...]
    title: str
    text: str

    @property
    def confirmed(self) -> bool:
        return all(p.satisfied for p in self.premises)

    @property
    def missing(self) -> tuple[str, ...]:
        return tuple(p.label for p in self.premises if not p.satisfied)

    @property
    def key(self) -> str:
        """Unique usage key: weakness + where from + channel + how certain it is."""
        suffix = "" if self.confirmed else ":?"
        return f"{self.mech}|{self.from_node}|{self.network}|{self.port}{suffix}"


@dataclass(frozen=True, slots=True)
class Holder:
    """Node on which a token can be obtained."""

    node_id: str
    needs_admin: bool
    premise: Premise


@dataclass(slots=True)
class AttackGraph:
    edges: list[Edge]
    holders: dict[Token, list[Holder]]


@dataclass(frozen=True, slots=True)
class _Channel:
    network: str
    port: int
    service: ServiceInfo | None
    premises: tuple[Premise, ...]


def short_key(fact: Fact) -> str:
    """Readable key label: comment when present, otherwise a shortened fingerprint."""
    comment = text_attr(fact, "key_comment")
    key_id = text_attr(fact, "key_id")
    if comment:
        return comment
    return key_id if len(key_id) <= 20 else f"{key_id[:19]}…"


def _seen_ports(index: FactsIndex, node_id: str) -> str:
    return ", ".join(str(p) for n, p in sorted(index.services) if n == node_id) or "нет"


def _channels(
    index: FactsIndex,
    from_id: str,
    to_id: str,
    ports: list[int],
    service_label: str,
    only_network: str | None = None,
    declared: bool = False,
) -> list[_Channel]:
    """All network routes to the ports that are not refuted by observations.

    `declared`: a person named this service in a fact. If the agent does not see the port, the two
    disagree (a mistyped port, a service that is down): the move stays as conditional, not hidden.
    """
    result: list[_Channel] = []
    for port in ports:
        service = index.services.get((to_id, port))
        contradicted = service is None and to_id in index.reported_nodes
        if contradicted and not declared:
            continue
        missing_service = f"Не подтверждена открытая служба {service_label} на {to_id}:{port}"
        if contradicted:
            missing_service = (
                f"Агент не видит службу на {to_id}:{port}, хотя она указана в факте (открыты "
                f"порты: {_seen_ports(index, to_id)}). Проверьте порт или отзовите факт"
            )
        for net in index.shared_networks(from_id, to_id):
            if only_network is not None and net != only_network:
                continue
            if service is not None and net not in service.zones:
                continue
            probe = index.reach.get((from_id, to_id, port, net))
            if probe is not None and not probe.reachable:
                continue
            premises: list[Premise] = []
            if service is not None:
                premises.append(
                    Premise(
                        id=f"cond-svc-{to_id}-{port}",
                        label=f"Открыт порт {port}/tcp ({service.service}) на {to_id}",
                        fact_ids=service.fact_ids,
                        source="auto",
                    )
                )
            else:
                premises.append(
                    Premise(
                        id=f"cond-svc-missing-{to_id}-{port}",
                        label=missing_service,
                        fact_ids=(),
                        source="auto",
                        satisfied=False,
                    )
                )
            if probe is not None:
                premises.append(
                    Premise(
                        id=f"cond-reach-{probe.fact_id}",
                        label=f"Сетевая доступность {from_id} → {to_id}:{port} в сети {net}",
                        fact_ids=(probe.fact_id,),
                        source="auto",
                    )
                )
            else:
                premises.append(
                    Premise(
                        id=f"cond-reach-missing-{from_id}-{to_id}-{port}-{net}",
                        label=(
                            f"Не подтверждена сетевая доступность {from_id} → {to_id}:{port} "
                            f"в сети {net}"
                        ),
                        fact_ids=(),
                        source="auto",
                        satisfied=False,
                    )
                )
            result.append(_Channel(net, port, service, tuple(premises)))
    return result


def _unknown_sshd(to_id: str, port: int) -> Premise:
    return Premise(
        id=f"cond-sshd-unknown-{to_id}-{port}",
        label=f"Не удалось прочитать настройки входа SSH на {to_id}:{port}",
        fact_ids=(),
        source="auto",
        satisfied=False,
    )


def _ssh_key_edges(index: FactsIndex) -> tuple[list[Edge], dict[Token, list[Holder]]]:
    edges: list[Edge] = []
    holders: dict[Token, list[Holder]] = {}
    for trust in index.key_trusts:
        to_id = trust.node_id
        key_id = text_attr(trust, "key_id")
        user = text_attr(trust, "target_user", "ops")
        is_root = user.lower() == "root"
        is_admin = trust.attributes.get("target_is_admin") is True or user.lower() in ADMIN_USERS
        priv: Privilege = "admin" if is_admin else "user"
        action = "ssh_admin_with_trusted_key" if is_admin else "ssh_with_trusted_key"
        raw_from = trust.attributes.get("from_restrictions")
        limits = [str(x) for x in raw_from] if isinstance(raw_from, list) else []
        token: Token = ("ssh_key", key_id)
        known = index.key_holders.get(key_id, [])
        if known and token not in holders:
            holders[token] = [
                Holder(
                    node_id=node_id,
                    needs_admin=needs_admin,
                    premise=Premise(
                        id=f"cond-keyid-{fact.id}",
                        label=f"Ключ {short_key(fact)} находится на {node_id}",
                        fact_ids=(fact.id,),
                        source="auto",
                    ),
                )
                for node_id, needs_admin, fact in known
            ]
        limit_note = f", разрешён только из: {', '.join(limits)}" if limits else ""
        trust_premise = Premise(
            id=f"cond-trust-{trust.id}",
            label=f"{user}@{to_id} доверяет ключу {short_key(trust)}{limit_note}",
            fact_ids=(trust.id,),
            source="auto",
        )
        for from_id in sorted(index.nodes):
            if from_id == to_id:
                continue
            for ch in _channels(index, from_id, to_id, index.ssh_ports(to_id), "SSH"):
                source_ip = index.nodes[from_id].addresses.get(ch.network)
                address_unknown = bool(limits) and source_ip is None
                if not address_unknown and not from_restriction_allows(limits, source_ip):
                    continue
                premises = [trust_premise]
                if address_unknown:
                    premises.append(
                        Premise(
                            id=f"cond-from-unknown-{from_id}-{to_id}-{ch.network}",
                            label=(
                                f"Адрес {from_id} в сети {ch.network} неизвестен, поэтому "
                                "ограничение ключа по адресу не проверено"
                            ),
                            fact_ids=(),
                            source="auto",
                            satisfied=False,
                        )
                    )
                if ch.service is not None:
                    if ch.service.pubkey_authentication is False:
                        continue
                    if (
                        is_root
                        and root_login_allowed(ch.service.permit_root_login, by_password=False)
                        is False
                    ):
                        continue
                    if ch.service.login_config_unknown:
                        premises.append(_unknown_sshd(to_id, ch.port))
                elif not known:
                    continue  # neither the key owner nor the service is known: no useful hint
                if not known:
                    premises.append(
                        Premise(
                            id=f"cond-keyid-missing-{to_id}-{trust.id}",
                            label=(
                                f"Не найдено, на каком узле лежит ключ {short_key(trust)}, "
                                f"которому доверяет {user}@{to_id}"
                            ),
                            fact_ids=(),
                            source="auto",
                            satisfied=False,
                        )
                    )
                premises.extend(ch.premises)
                edges.append(
                    Edge(
                        mech=f"{action}:{to_id}:{user}:key:{key_id}",
                        action_id=action,
                        from_node=from_id,
                        from_admin=False,
                        to_state=(to_id, priv),
                        token=token if known else None,
                        network=ch.network,
                        port=ch.port,
                        premises=tuple(premises),
                        title=f"вход по SSH-ключу {from_id} → {user}@{to_id}",
                        text=(
                            f"вход {from_id} → {user}@{to_id}:{ch.port} по доверенному SSH-ключу "
                            f"{short_key(trust)} через сеть {ch.network}"
                        ),
                    )
                )
    return edges, holders


def _account_premise(index: FactsIndex, node_id: str, user: str) -> tuple[Premise | None, bool]:
    """Return (premise, refuted) for a concrete login account on the target node."""
    accounts = index.accounts.get(node_id)
    if not accounts:
        return (
            Premise(
                id=f"cond-acc-missing-{node_id}-{user}",
                label=f"Не подтверждена учётная запись {user} на {node_id}",
                fact_ids=(),
                source="auto",
                satisfied=False,
            ),
            False,
        )
    fact = accounts.get(user)
    if fact is None or text_attr(fact, "pwd_login") == "locked":
        return None, True
    return (
        Premise(
            id=f"cond-acc-{fact.id}",
            label=f"Учётная запись {user} есть на {node_id}",
            fact_ids=(fact.id,),
            source="auto",
        ),
        False,
    )


def _password_edges(index: FactsIndex) -> tuple[list[Edge], dict[Token, list[Holder]]]:
    edges: list[Edge] = []
    holders: dict[Token, list[Holder]] = {}
    for fact in index.password_groups:
        if text_attr(fact, "target_service", "ssh").lower() != "ssh":
            continue
        group = text_attr(fact, "group_id", fact.id)
        members = group_nodes_of(fact, index.nodes)
        user = text_attr(fact, "target_user")
        level = text_attr(fact, "target_access_level", "any").lower()
        premise = Premise(
            id=f"cond-pwd-{fact.id}",
            label=f"Одинаковый пароль на {', '.join(members)} (группа {group}, указано вручную)",
            fact_ids=(fact.id,),
            source="manual",
        )

        if len(members) == 1:
            if level == "admin":
                node_id = members[0]
                edges.append(
                    Edge(
                        mech=f"priv_esc_with_password_reuse:{node_id}:admin:grp:{group}",
                        action_id="priv_esc_with_password_reuse",
                        from_node=node_id,
                        from_admin=False,
                        to_state=(node_id, "admin"),
                        token=None,
                        network=None,
                        port=None,
                        premises=(premise,),
                        title=f"повышение прав на {node_id} по совпадению паролей ({group})",
                        text=(
                            f"повышение прав на {node_id} до администратора за счёт совпадения "
                            f"паролей (группа {group}, указано вручную)"
                        ),
                    )
                )
            continue

        token: Token = ("password", group)
        known = holders.setdefault(token, [])
        known.extend(
            Holder(node_id=n, needs_admin=False, premise=premise)
            for n in members
            if n not in {h.node_id for h in known}
        )
        named_target = fact.target_node_id if user and fact.target_node_id in members else None
        for to_id in members:
            account: Premise | None = None
            # The declared level describes the named target; elsewhere the account itself decides.
            is_admin = level == "admin" and named_target in (None, to_id)
            if user:
                account, refuted = _account_premise(index, to_id, user)
                if refuted:
                    continue
                account_fact = index.accounts.get(to_id, {}).get(user)
                is_admin = is_admin or (
                    account_fact is not None and account_fact.attributes.get("is_admin") is True
                )
            root_login = user.lower() == "root" if user else is_admin
            priv: Privilege = "admin" if is_admin else "user"
            action = "priv_esc_with_password_reuse" if is_admin else "ssh_with_password_reuse"
            who = f"{user}@{to_id}" if user else to_id
            for from_id in sorted(index.nodes):
                if from_id == to_id:
                    continue
                for ch in _channels(index, from_id, to_id, index.ssh_ports(to_id), "SSH"):
                    premises = [premise]
                    if account is not None:
                        premises.append(account)
                    allowed = ch.service.password_authentication if ch.service else None
                    if allowed is False:
                        continue
                    if (
                        root_login
                        and ch.service is not None
                        and root_login_allowed(ch.service.permit_root_login, by_password=True)
                        is False
                    ):
                        continue
                    if allowed is True and ch.service is not None:
                        premises.append(
                            Premise(
                                id=f"cond-sshd-pwd-{to_id}-{ch.port}",
                                label=f"SSH на {to_id}:{ch.port} разрешает вход по паролю",
                                fact_ids=ch.service.fact_ids,
                                source="auto",
                            )
                        )
                    else:
                        premises.append(
                            Premise(
                                id=f"cond-sshd-pwd-missing-{to_id}-{ch.port}",
                                label=(
                                    f"Не подтверждено, что SSH на {to_id}:{ch.port} "
                                    "разрешает вход по паролю"
                                ),
                                fact_ids=(),
                                source="auto",
                                satisfied=False,
                            )
                        )
                    premises.extend(ch.premises)
                    edges.append(
                        Edge(
                            mech=f"{action}:{to_id}:{user or priv}:grp:{group}",
                            action_id=action,
                            from_node=from_id,
                            from_admin=False,
                            to_state=(to_id, priv),
                            token=token,
                            network=ch.network,
                            port=ch.port,
                            premises=tuple(premises),
                            title=f"вход по совпадению паролей {from_id} → {who} ({group})",
                            text=(
                                f"вход {from_id} → {who}:{ch.port} по SSH с тем же паролем "
                                f"(группа {group}, указано вручную) через сеть {ch.network}"
                            ),
                        )
                    )
    return edges, holders


def _stored_credential_edges(index: FactsIndex) -> tuple[list[Edge], dict[Token, list[Holder]]]:
    edges: list[Edge] = []
    holders: dict[Token, list[Holder]] = {}
    for fact in index.stored_credentials:
        owner = fact.node_id
        to_id = fact.target_node_id or text_attr(fact, "target_node")
        cred = text_attr(fact, "cred_id", fact.id)
        service = text_attr(fact, "target_service", "ssh").lower()
        is_admin = text_attr(fact, "target_access_level", "any").lower() == "admin"
        priv: Privilege = "admin" if is_admin else "user"
        if service == "ssh":
            action = "ssh_admin_with_trusted_key" if is_admin else "ssh_with_stored_cred"
        else:
            action = "db_admin_with_stored_cred" if is_admin else "service_access_with_stored_cred"
        premise = Premise(
            id=f"cond-cred-{fact.id}",
            label=f"На {owner} сохранены учётные данные {cred} для {to_id} (указано вручную)",
            fact_ids=(fact.id,),
            source="manual",
        )

        if owner == to_id:
            if is_admin:
                edges.append(
                    Edge(
                        mech=f"{action}:{to_id}:admin:cred:{cred}",
                        action_id=action,
                        from_node=owner,
                        from_admin=False,
                        to_state=(to_id, "admin"),
                        token=None,
                        network=None,
                        port=None,
                        premises=(premise,),
                        title=f"повышение прав на {owner} по сохранённым учётным данным ({cred})",
                        text=(
                            f"повышение прав на {owner} до администратора по сохранённым учётным "
                            f"данным ({cred}, указано вручную)"
                        ),
                    )
                )
            continue

        token: Token = ("stored_credential", f"{cred}->{to_id}")
        known = holders.setdefault(token, [])
        if owner not in {h.node_id for h in known}:
            known.append(Holder(node_id=owner, needs_admin=False, premise=premise))
        # An SSH login keeps working when sshd is moved, so every SSH port of the target counts.
        ports = index.ssh_ports(to_id) if service == "ssh" else [credential_port(fact, "db")]
        cred_kind = text_attr(fact, "cred_kind").lower()
        for from_id in sorted(index.nodes):
            if from_id == to_id:
                continue
            for ch in _channels(index, from_id, to_id, ports, service):
                unknown: tuple[Premise, ...] = ()
                if service == "ssh" and ch.service is not None:
                    if ch.service.login_config_unknown:
                        unknown = (_unknown_sshd(to_id, ch.port),)
                    if cred_kind == "password" and ch.service.password_authentication is False:
                        continue
                    if cred_kind == "ssh_key" and ch.service.pubkey_authentication is False:
                        continue
                edges.append(
                    Edge(
                        mech=f"{action}:{to_id}:{priv}:cred:{cred}",
                        action_id=action,
                        from_node=from_id,
                        from_admin=False,
                        to_state=(to_id, priv),
                        token=token,
                        network=ch.network,
                        port=ch.port,
                        # Where the credential was taken is the holder's fact, not this move's.
                        premises=(*unknown, *ch.premises),
                        title=(
                            f"доступ {from_id} → {to_id}:{ch.port} по сохранённым учётным "
                            f"данным ({cred})"
                        ),
                        text=(
                            f"подключение {from_id} → {to_id}:{ch.port} ({service}) по сохранённым "
                            f"учётным данным ({cred}, указано вручную) через сеть {ch.network}"
                        ),
                    )
                )
    return edges, holders


def _simulation_edges(index: FactsIndex) -> list[Edge]:
    edges: list[Edge] = []
    for fact in index.simulated_vulns:
        to_id = fact.node_id
        scenario = str(fact.scenario_name or text_attr(fact, "scenario_name") or fact.id).strip()
        service = text_attr(fact, "target_service", "http").lower()
        is_admin = text_attr(fact, "grants_access_level", "any").lower() == "admin"
        priv: Privilege = "admin" if is_admin else "user"
        required_net = fact.attributes.get("requires_reachable_from")
        premise = Premise(
            id=f"cond-sim-{fact.id}",
            label=f"Имитация уязвимости {scenario} на {to_id}",
            fact_ids=(fact.id,),
            source="manual",
            is_simulation=True,
        )
        if is_admin and required_net is None and service in ("local", "kernel", "sudo"):
            edges.append(
                Edge(
                    mech=f"priv_esc_simulated_vuln:{to_id}:admin:sim:{scenario}",
                    action_id="priv_esc_simulated_vuln",
                    from_node=to_id,
                    from_admin=False,
                    to_state=(to_id, "admin"),
                    token=None,
                    network=None,
                    port=None,
                    premises=(premise,),
                    title=f"Имитация ({scenario}): повышение прав на {to_id}",
                    text=f"Имитация ({scenario}): повышение прав до администратора на {to_id}",
                )
            )
            continue
        only_net = str(required_net) if required_net in index.model_networks else None
        for from_id in sorted(index.nodes):
            if from_id == to_id:
                continue
            ports = [credential_port(fact, "http")]
            for ch in _channels(index, from_id, to_id, ports, service, only_net, declared=True):
                edges.append(
                    Edge(
                        mech=f"exploit_simulated_vuln:{to_id}:{priv}:sim:{scenario}",
                        action_id="exploit_simulated_vuln",
                        from_node=from_id,
                        from_admin=False,
                        to_state=(to_id, priv),
                        token=None,
                        network=ch.network,
                        port=ch.port,
                        premises=(premise, *ch.premises),
                        title=f"Имитация {scenario}: доступ {from_id} → {to_id}:{ch.port}",
                        text=(
                            f"Имитация ({scenario}): доступ {from_id} → {to_id}:{ch.port} через "
                            f"открытую службу {service} в сети {ch.network}"
                        ),
                    )
                )
    return edges


def _open_service_edges(index: FactsIndex) -> list[Edge]:
    edges: list[Edge] = []
    for (to_id, port), service in sorted(index.services.items()):
        if service.auth_required:
            continue
        for from_id in sorted(index.nodes):
            if from_id == to_id:
                continue
            for ch in _channels(index, from_id, to_id, [port], service.service):
                if not all(p.satisfied for p in ch.premises):
                    continue
                edges.append(
                    Edge(
                        mech=f"service_access_open:{to_id}:user:port:{port}",
                        action_id="service_access_open",
                        from_node=from_id,
                        from_admin=False,
                        to_state=(to_id, "user"),
                        token=None,
                        network=ch.network,
                        port=port,
                        premises=ch.premises,
                        title=f"служба без аутентификации {from_id} → {to_id}:{port}",
                        text=(
                            f"подключение к службе {service.service} без аутентификации на "
                            f"{to_id}:{port} из {from_id} в сети {ch.network}"
                        ),
                    )
                )
    return edges


def build_attack_graph(index: FactsIndex) -> AttackGraph:
    """Build every usable or not-yet-confirmed transition, in a deterministic order."""
    key_edges, key_holders = _ssh_key_edges(index)
    pwd_edges, pwd_holders = _password_edges(index)
    cred_edges, cred_holders = _stored_credential_edges(index)
    all_edges = [
        *key_edges,
        *pwd_edges,
        *cred_edges,
        *_simulation_edges(index),
        *_open_service_edges(index),
    ]
    unique: dict[str, Edge] = {}
    for edge in all_edges:
        unique.setdefault(edge.key, edge)
    return AttackGraph(
        edges=[unique[k] for k in sorted(unique)],
        holders={**key_holders, **pwd_holders, **cred_holders},
    )


__all__ = [
    "AttackGraph",
    "Edge",
    "Holder",
    "Premise",
    "Privilege",
    "State",
    "Token",
    "build_attack_graph",
]
