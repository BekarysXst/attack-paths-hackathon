"""What one more mistake would do: every single change is tried on a copy of the snapshot.

The same path model answers for the current state and for each imagined one, so an answer here is
exactly what the screen would show after the change is really made. Nothing touches the stand.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from backend.contracts.api import (
    ForesightChange,
    ForesightChokepoint,
    ForesightResponse,
    ForesightStrengthening,
)
from backend.contracts.common import (
    AccessLevel,
    FactSource,
    FactStatus,
    FactType,
    SnapshotCompleteness,
)
from backend.contracts.config_schemas import (
    InventoryConfig,
    RemediationMeasureSpec,
    WeightsConfig,
)
from backend.contracts.domain import AttackPath, Fact, ModelEvaluationResult, Snapshot
from backend.model.edges import State, build_attack_graph, short_key
from backend.model.engine import evaluate_model
from backend.model.facts_index import (
    FactsIndex,
    build_index,
    credential_port,
    group_nodes_of,
    text_attr,
)
from backend.model.provenance import goal_reachable
from backend.plans.effects import apply_measures_to_facts, broken_operations

DEFAULT_USER = "ops"
NEW_SERVICE_PORT = 9000
PATHS_SHOWN = 5
_ALL_PATHS = 1_000_000
_EVERYWHERE = ("0.0.0.0", "*", "::")


@dataclass(frozen=True, slots=True)
class Change:
    """One imagined change: what a person would call it and how it alters the facts."""

    id: str
    kind: str
    title: str
    node_id: str
    other_node_id: str | None
    apply: Callable[[list[Fact]], list[Fact]]


def _digest(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:10]


class _Builder:
    """Makes imagined facts that look like the ones the agents and people report."""

    def __init__(self, inventory: InventoryConfig, snapshot: Snapshot) -> None:
        self.inventory = inventory
        self.at = snapshot.completed_at
        self.facts = snapshot.facts
        self.index: FactsIndex = build_index(inventory, snapshot.facts)

    def fact(
        self, kind: FactType, node: str, attributes: dict[str, object], target: str | None = None
    ) -> Fact:
        manual = kind in (
            FactType.PASSWORD_REUSE,
            FactType.STORED_CREDENTIAL,
            FactType.SIMULATED_VULN,
        )
        described = f"{kind.value}|{node}|{target}|{sorted(attributes.items(), key=str)}"
        return Fact(
            id=f"if-{kind.value}-{node}-{_digest(described)}",
            fact_type=kind,
            node_id=node,
            target_node_id=target,
            subject=f"Предположение: {kind.value} на {node}",
            attributes=attributes,
            source=FactSource.MANUAL if manual else FactSource.AUTO,
            observed_at=self.at,
            rationale="Предположение для расчёта, на стенде этого нет",
            is_simulation=kind == FactType.SIMULATED_VULN,
            scenario_name=(
                str(attributes["scenario_name"]) if kind == FactType.SIMULATED_VULN else None
            ),
        )

    # ------------------------------------------------------------------ what is on the stand

    def users(self, node: str) -> list[str]:
        """Accounts one could log into: observed ones, otherwise the usual account; and root."""
        accounts = self.index.accounts.get(node)
        if not accounts:
            return [DEFAULT_USER, "root"]
        known = [u for u, f in sorted(accounts.items()) if f.attributes.get("login_shell") is True]
        return list(dict.fromkeys([*known, "root"]))

    def is_admin(self, node: str, user: str) -> bool:
        account = self.index.accounts.get(node, {}).get(user)
        return user == "root" or (
            account is not None and account.attributes.get("is_admin") is True
        )

    def password_works(self, group: Fact, node: str) -> bool:
        """Whether the account of this group can still log into the node with its password."""
        user, accounts = text_attr(group, "target_user"), self.index.accounts.get(node)
        if not user or not accounts:
            return True
        account = accounts.get(user)
        return (
            account is not None
            and account.attributes.get("login_shell") is not False
            and text_attr(account, "pwd_login") != "locked"
        )

    def moved_in(self, node: str, network: str) -> list[Fact]:
        """Services of the node that listen on every address appear in a newly joined network."""
        ids = {i for (n, _), s in self.index.services.items() if n == node for i in s.fact_ids}
        listeners = [
            f for f in self.facts if f.id in ids and f.attributes.get("bind_address") in _EVERYWHERE
        ]
        shown = [
            f.model_copy(
                update={
                    "id": f"if-{network}-{f.id}",
                    "attributes": {**f.attributes, "zones": [network]},
                }
            )
            for f in listeners
        ]
        ports = sorted({int(f.attributes["port"]) for f in listeners})
        return [
            *shown,
            *(f for port in ports for f in self.reach(self.members(network), node, port, network)),
        ]

    def key_of(self, node: str) -> tuple[str, bool]:
        """Key that already lies on the node, or a new one when there is none."""
        for key_id in sorted(self.index.key_holders):
            for holder, needs_admin, fact in self.index.key_holders[key_id]:
                issued = fact.attributes.get("origin", "lab_label") == "lab_label"
                if holder == node and not needs_admin and issued:
                    return key_id, True
        return f"new-key-of-{node}", False

    def ssh_ports(self, node: str) -> list[int]:
        return [p for (n, p), s in sorted(self.index.services.items()) if n == node and s.is_ssh]

    def reach(self, sources: Iterable[str], target: str, port: int, network: str) -> list[Fact]:
        return [
            self.fact(
                FactType.NETWORK_REACHABILITY,
                source,
                {"network": network, "target_node": target, "port": port, "reachable": True},
                target,
            )
            for source in sources
            if source != target
        ]

    def members(self, network: str) -> list[str]:
        return [n for n in sorted(self.index.nodes) if network in self.index.networks_of(n)]


def _add(*new: Fact) -> Callable[[list[Fact]], list[Fact]]:
    return lambda facts: [*facts, *new]


def _credential_service(fact: Fact) -> str:
    return text_attr(fact, "target_service", "ssh").lower()


def _service_name(index: FactsIndex, node: str, port: int) -> str:
    service = index.services[(node, port)]
    return "ssh" if service.is_ssh else service.service


def _allow_passwords(node: str) -> Callable[[list[Fact]], list[Fact]]:
    def change(facts: list[Fact]) -> list[Fact]:
        return [
            f.model_copy(update={"attributes": {**f.attributes, "password_authentication": True}})
            if f.node_id == node
            and f.fact_type in (FactType.OPEN_PORT, FactType.SERVICE)
            and f.attributes.get("service") == "ssh"
            else f
            for f in facts
        ]

    return change


def list_changes(inventory: InventoryConfig, snapshot: Snapshot) -> list[Change]:
    """Every single change this module can imagine and that is not already in place."""
    make = _Builder(inventory, snapshot)
    index = make.index
    nodes = sorted(index.nodes)
    start = inventory.lab.start.node_id
    found: dict[str, Change] = {}

    def keep(
        kind: str,
        title: str,
        node: str,
        apply: Callable[[list[Fact]], list[Fact]],
        *details: str,
        other: str | None = None,
    ) -> None:
        change_id = ".".join([kind, node, *(d for d in (other, *details) if d)])
        found.setdefault(change_id, Change(change_id, kind, title, node, other, apply))

    trusted = {
        (t.node_id, text_attr(t, "target_user", DEFAULT_USER), text_attr(t, "key_id"))
        for t in index.key_trusts
        if not t.attributes.get("from_restrictions")
    }
    for source in nodes:
        key_id, exists = make.key_of(source)
        identity = make.fact(
            FactType.SSH_KEY_IDENTITY, source, {"user": DEFAULT_USER, "key_id": key_id}
        )
        for target in nodes:
            if target in (source, start):
                continue
            for user in make.users(target):
                if (target, user, key_id) in trusted:
                    continue
                trust = make.fact(
                    FactType.SSH_KEY_TRUST,
                    target,
                    {
                        "target_user": user,
                        "target_is_admin": make.is_admin(target, user),
                        "key_id": key_id,
                        "from_restrictions": [],
                    },
                )
                keep(
                    "grant_key",
                    f"Разрешить вход с {source} на {target} по SSH-ключу ({user})",
                    target,
                    _add(trust) if exists else _add(identity, trust),
                    user,
                    other=source,
                )

    def keep_copies(key_id: str, label: str, where: set[str]) -> None:
        for target in nodes:
            if target not in where:
                copied = make.fact(
                    FactType.SSH_KEY_IDENTITY,
                    target,
                    {"user": DEFAULT_USER, "key_id": key_id, "origin": "copied"},
                )
                keep(
                    "copy_key",
                    f"Скопировать закрытый ключ {label} на {target}",
                    target,
                    _add(copied),
                    _digest(key_id),
                )

    for key_id, holders in sorted(index.key_holders.items()):
        if any(fact.attributes.get("origin") == "decoy" for _, _, fact in holders):
            continue
        where = {node for node, needs_admin, _ in holders if not needs_admin}
        keep_copies(key_id, short_key(holders[0][2]), where)
    # A trusted key whose private half is nowhere on the stand waits for somebody to bring it.
    for trust in index.key_trusts:
        if text_attr(trust, "key_id") not in index.key_holders:
            keep_copies(text_attr(trust, "key_id"), short_key(trust), set())

    grouped = [
        {n for n in group_nodes_of(f, index.nodes) if make.password_works(f, n)}
        for f in index.password_groups
    ]
    for i, first in enumerate(nodes):
        for second in nodes[i + 1 :]:
            if any({first, second} <= group for group in grouped):
                continue
            same = make.fact(
                FactType.PASSWORD_REUSE,
                first,
                {"group_id": f"if-{first}-{second}", "nodes": [first, second]},
                second,
            )
            keep(
                "same_password",
                f"Поставить один пароль на {first} и {second}",
                first,
                _add(same),
                other=second,
            )

    for node in nodes:
        ports = make.ssh_ports(node)
        if any(index.services[(node, p)].password_authentication is False for p in ports):
            keep(
                "allow_password",
                f"Разрешить вход по паролю в SSH на {node}",
                node,
                _allow_passwords(node),
            )
        for network in sorted(index.model_networks):
            inside = network in index.networks_of(node)
            # A silent node may already have SSH open there: nothing to imagine without its report.
            if inside and node != start and node in index.reported_nodes:
                port = ports[0] if ports else (2222 if (node, 22) in index.services else 22)
                if not any(network in index.services[(node, p)].zones for p in ports):
                    known = index.services.get((node, port))
                    listener = make.fact(
                        FactType.OPEN_PORT,
                        node,
                        {
                            "port": port,
                            "service": "ssh",
                            "zones": [network],
                            "password_authentication": (
                                # sshd accepts passwords unless its settings say otherwise.
                                known.password_authentication if known else True
                            ),
                            "pubkey_authentication": (
                                known.pubkey_authentication if known else True
                            ),
                            "permit_root_login": (
                                known.permit_root_login if known else "prohibit-password"
                            ),
                        },
                    )
                    reach = make.reach(make.members(network), node, port, network)
                    keep(
                        "open_ssh",
                        f"Открыть SSH на {node} для сети {network}",
                        node,
                        _add(listener, *reach),
                        network,
                    )
            if not inside:
                opened = [
                    fact
                    for (target, port), service in sorted(index.services.items())
                    if network in service.zones
                    for fact in make.reach([node], target, port, network)
                ]
                keep(
                    "join_network",
                    f"Подключить {node} к сети {network}",
                    node,
                    _add(*opened, *make.moved_in(node, network)),
                    network,
                )

    saved = {
        (
            f.node_id,
            f.target_node_id or text_attr(f, "target_node"),
            _credential_service(f),
        )
        for f in index.stored_credentials
    }
    holes = {(v.node_id, credential_port(v, "http")) for v in index.simulated_vulns}
    for (target, port), service in sorted(index.services.items()):
        if not service.zones:
            continue
        name = _service_name(index, target, port)
        if name in ("ssh", "db"):
            for source in nodes:
                if source in (target,) or (source, target, name) in saved:
                    continue
                access = make.fact(
                    FactType.STORED_CREDENTIAL,
                    source,
                    {
                        "cred_id": f"if-{source}-{target}-{port}",
                        "target_service": name,
                        "target_port": port,
                    },
                    target,
                )
                keep(
                    "save_access",
                    f"Сохранить на {source} доступ к {target}:{port}",
                    source,
                    _add(access),
                    str(port),
                    other=target,
                )
        if not service.is_ssh and service.auth_required:
            hole = make.fact(
                FactType.SIMULATED_VULN,
                target,
                {
                    "scenario_name": f"IF-{target}-{port}",
                    "target_service": service.service,
                    "target_port": port,
                },
            )
            if (target, port) not in holes:
                keep(
                    "vulnerable_service",
                    f"Уязвимая служба на {target}:{port} (имитация)",
                    target,
                    _add(hole),
                    str(port),
                )
    for node in nodes:
        networks = sorted(index.networks_of(node) & index.model_networks)
        if node == start or not networks:
            continue
        port = next(p for p in range(NEW_SERVICE_PORT, 65536) if (node, p) not in index.services)
        listener = make.fact(
            FactType.OPEN_PORT, node, {"port": port, "service": "tcp", "zones": networks}
        )
        hole = make.fact(
            FactType.SIMULATED_VULN,
            node,
            {
                "scenario_name": f"IF-{node}-new",
                "target_service": "tcp",
                "target_port": port,
                "grants_access_level": "any",
            },
        )
        reach = [f for net in networks for f in make.reach(make.members(net), node, port, net)]
        keep(
            "vulnerable_service",
            f"Запустить на {node} новую службу без пароля (имитация)",
            node,
            _add(listener, hole, *reach),
            "new",
        )
    return [found[change_id] for change_id in sorted(found)]


def _evaluate(
    inventory: InventoryConfig, weights: WeightsConfig, snapshot: Snapshot, facts: Sequence[Fact]
) -> ModelEvaluationResult:
    """Every path, not the shortened list of a report: the new one may be at its very end."""
    return evaluate_model(
        inventory=inventory,
        weights=weights,
        facts=facts,
        goal_id=snapshot.goal_id,
        completeness=snapshot.completeness,
        mgmt_isolation_ok=snapshot.mgmt_isolation_ok,
        max_paths=_ALL_PATHS,
    )


class _Trial:
    """Recalculates the model for altered facts and keeps only what is new."""

    def __init__(
        self, inventory: InventoryConfig, weights: WeightsConfig, snapshot: Snapshot
    ) -> None:
        self._args = (inventory, weights, snapshot)
        self.base = _evaluate(*self._args, snapshot.facts)
        self._known = set(self.base.confirmed_path_ids)
        self._known_conditional = set(self.base.conditional_path_ids)
        self._moves = self._moves_of(snapshot.facts)

    def _moves_of(self, facts: Sequence[Fact]) -> tuple[frozenset[str], frozenset[object]]:
        """Everything the search depends on: usable moves and who holds which key or password."""
        graph = build_attack_graph(build_index(self._args[0], facts))
        return (
            frozenset(e.key for e in graph.edges),
            frozenset((t, h.node_id, h.needs_admin) for t, hs in graph.holders.items() for h in hs),
        )

    def fresh(self, facts: Sequence[Fact]) -> tuple[list[AttackPath], list[AttackPath]]:
        """New confirmed and new conditional paths, easiest first."""
        if self._moves_of(facts) == self._moves:
            return [], []  # the same moves give the same paths: no need to search again
        after = _evaluate(*self._args, facts)
        return (
            [p for p in after.confirmed_paths if p.id not in self._known],
            [p for p in after.conditional_paths if p.id not in self._known_conditional],
        )


def _is_open(inventory: InventoryConfig, goal_id: str, facts: Sequence[Fact]) -> bool:
    """Cheap yes/no answer, without listing the paths."""
    goal = inventory.goal_map()[goal_id]
    graph = build_attack_graph(build_index(inventory, facts))
    start: State = (inventory.lab.start.node_id, inventory.lab.start.privilege)
    certain = [e for e in graph.edges if e.confirmed]
    need_admin = goal.access_level == AccessLevel.ADMIN
    return goal_reachable(certain, graph, start, goal.target_node, need_admin)


def paths_after_change(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    snapshot: Snapshot,
    change_id: str,
) -> list[AttackPath] | None:
    """New confirmed paths after one change, easiest first; None for an unknown change."""
    change = next((c for c in list_changes(inventory, snapshot) if c.id == change_id), None)
    if change is None:
        return None
    trial = _Trial(inventory, weights, snapshot)
    return trial.fresh(change.apply(list(snapshot.facts)))[0][:PATHS_SHOWN]


def foresee(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    snapshot: Snapshot,
    measures: Sequence[RemediationMeasureSpec] = (),
) -> ForesightResponse:
    """Try every single change and tell which ones open a new path to the goal."""
    trial = _Trial(inventory, weights, snapshot)
    base = trial.base
    known = base.confirmed_path_ids
    # A missing node hides facts: then "nothing new" is not an answer, only "opens" is.
    reliable = (
        snapshot.completeness == SnapshotCompleteness.COMPLETE
        and snapshot.mgmt_isolation_ok
        and not base.truncated
    )
    changes = list_changes(inventory, snapshot)
    items: list[ForesightChange] = []
    crossed: Counter[str] = Counter()
    ends = {inventory.lab.start.node_id, snapshot.target_node}
    for change in changes:
        fresh, maybe = trial.fresh(change.apply(list(snapshot.facts)))
        verdict: Literal["opens", "unclear", "safe"] = (
            "opens" if fresh else "unclear" if maybe or not reliable else "safe"
        )
        crossed.update({n for p in fresh for n in p.nodes_involved} - ends)
        items.append(
            ForesightChange(
                id=change.id,
                kind=change.kind,
                title=change.title,
                node_id=change.node_id,
                other_node_id=change.other_node_id,
                verdict=verdict,
                new_paths_count=len(fresh),
                easiest_route=fresh[0].nodes_involved if fresh else [],
                easiest_score=fresh[0].complexity_score if fresh else None,
                missing=maybe[0].missing_confirmations if maybe and not fresh else [],
            )
        )
    rank = {"opens": 0, "unclear": 1, "safe": 2}
    items.sort(key=lambda i: (rank[i.verdict], i.easiest_score or 0, i.id))
    opening = {i.id for i in items if i.verdict == "opens"}

    strengthening: list[ForesightStrengthening] = []
    if not known and reliable:
        for measure in measures:
            if measure.breaks_operations or measure.breaks_observability:
                continue
            stronger = apply_measures_to_facts(snapshot.facts, [measure])
            if broken_operations(inventory, snapshot.facts, stronger):
                continue
            left = sum(
                _is_open(inventory, snapshot.goal_id, change.apply(list(stronger)))
                for change in changes
                if change.id in opening
            )
            if left < len(opening):
                strengthening.append(
                    ForesightStrengthening(
                        measure_id=measure.id, title=measure.title, opening_after=left
                    )
                )
        strengthening.sort(key=lambda s: (s.opening_after, s.measure_id))

    return ForesightResponse(
        snapshot_id=snapshot.id,
        goal_id=snapshot.goal_id,
        closed_now=reliable and not known,
        reliable=reliable,
        checked_count=len(items),
        opening_count=len(opening),
        items=items,
        strengthening=strengthening,
        chokepoints=[
            ForesightChokepoint(node_id=node, changes_count=count)
            for node, count in sorted(crossed.items(), key=lambda c: (-c[1], c[0]))
        ],
    )


def _current(facts: Iterable[Fact]) -> list[Fact]:
    return [f for f in facts if f.status == FactStatus.ACTIVE and f.fresh]


def _as_made(
    change: Change, before: Snapshot, after: Snapshot, old: FactsIndex, new: FactsIndex
) -> list[Fact] | None:
    """The state before with this change as it was really made; None when nobody made it.

    A prediction cannot know the fingerprint of a future key or the name of a password group, so
    for such changes the real facts are taken, but only those this change consists of.
    """
    node, other, details = change.node_id, change.other_node_id, change.id.split(".")[2:]
    seen = {f.id: f.attributes for f in _current(before.facts)}
    added = [f for f in _current(after.facts) if seen.get(f.id) != f.attributes]

    def real(*facts: Fact) -> list[Fact] | None:
        return [*before.facts, *facts] if facts else None

    if change.kind == "grant_key":
        held = {k for k, holders in new.key_holders.items() if any(h[0] == other for h in holders)}
        trusts = [
            f
            for f in added
            if f.fact_type == FactType.SSH_KEY_TRUST
            and f.node_id == node
            and text_attr(f, "target_user", DEFAULT_USER) == details[1]
            and text_attr(f, "key_id") in held
        ]
        keys = {text_attr(f, "key_id") for f in trusts}
        brought = [
            f
            for f in added
            if f.fact_type == FactType.SSH_KEY_IDENTITY
            and f.node_id == other
            and text_attr(f, "key_id") in keys
        ]
        return real(*trusts, *brought) if trusts else None
    if change.kind == "same_password":
        groups = [
            f
            for f in added
            if f.fact_type == FactType.PASSWORD_REUSE
            and {node, other} <= set(group_nodes_of(f, new.nodes))
        ]
        users = {text_attr(f, "target_user") for f in groups}
        accounts = [
            f
            for f in added
            if f.fact_type == FactType.LOCAL_ACCOUNT
            and f.node_id in (node, other)
            and text_attr(f, "user") in users
        ]
        return real(*groups, *accounts) if groups else None
    if change.kind == "save_access":
        return real(
            *(
                f
                for f in added
                if f.fact_type == FactType.STORED_CREDENTIAL
                and (f.node_id, f.target_node_id or text_attr(f, "target_node")) == (node, other)
                and _credential_service(f) == _service_name(old, str(other), int(details[1]))
            )
        )
    if change.kind == "vulnerable_service":
        holes = [f for f in added if f.fact_type == FactType.SIMULATED_VULN and f.node_id == node]
        if details[0] != "new":
            return real(*(f for f in holes if credential_port(f, "http") == int(details[0])))
        ports = {credential_port(f, "http") for f in holes}
        ports = {p for p in ports if (node, p) in new.services and (node, p) not in old.services}
        return real(
            *(f for f in holes if credential_port(f, "http") in ports),
            *(
                f
                for f in added
                if f.attributes.get("port") in ports
                and (
                    (f.fact_type == FactType.OPEN_PORT and f.node_id == node)
                    or (f.fact_type == FactType.NETWORK_REACHABILITY and f.target_node_id == node)
                )
            ),
        )

    def holds(index: FactsIndex) -> bool:
        if change.kind == "copy_key":
            return any(
                _digest(key_id) == details[0] and holder == node and not needs_admin
                for key_id, holders in index.key_holders.items()
                for holder, needs_admin, _ in holders
            )
        if change.kind == "join_network":
            return details[0] in index.networks_of(node)
        ssh = [s for (n, _), s in index.services.items() if n == node and s.is_ssh]
        if change.kind == "allow_password":
            return any(s.password_authentication for s in ssh)
        return any(details[0] in s.zones for s in ssh)

    return change.apply(list(before.facts)) if holds(new) and not holds(old) else None


def find_foreseen(
    *,
    inventory: InventoryConfig,
    weights: WeightsConfig,
    before: Snapshot,
    after: Snapshot,
    new_path_ids: Collection[str],
) -> tuple[list[Change], int, int]:
    """Find the listed changes that were really made and explain every new path, count the list.

    The list is built from `before` alone, so it could not be fitted to the answer. Each new path
    must follow from one listed change by itself; a path that needs two changes at once does not.
    """
    changes = list_changes(inventory, before)
    trial = _Trial(inventory, weights, before)
    opened = {c.id: trial.fresh(c.apply(list(before.facts)))[0] for c in changes}
    opening = [c for c in changes if opened[c.id]]
    old, new = build_index(inventory, before.facts), build_index(inventory, after.facts)
    left = set(new_path_ids)
    explained: list[tuple[set[str], Change]] = []
    for change in opening:
        made = _as_made(change, before, after, old, new) if left else None
        if made is None:
            continue
        routes = {frozenset(p.nodes_involved) for p in opened[change.id]}
        real = trial.fresh(made)[0]
        ids = {p.id for p in real if frozenset(p.nodes_involved) in routes} & left
        if ids:
            explained.append((ids, change))
    chosen: list[Change] = []
    while left:
        useful = [e for e in explained if e[0] & left]
        if not useful:
            return [], len(changes), len(opening)
        ids, change = max(useful, key=lambda e: len(e[0] & left))
        chosen.append(change)
        left -= ids
    return chosen, len(changes), len(opening)


__all__ = ["Change", "find_foreseen", "foresee", "list_changes", "paths_after_change"]
