"""Independent answer book for the path engine, written from the task statement, not from the code.

`Stand` is a plain description of a lab. `Oracle` works only on that description: it grows the set
of captured accounts and learned secrets to a fixed point and enumerates minimal sets of weaknesses
by «find one, then forbid each of its members» (Reiter's hitting-set tree). It never imports
anything from `backend.model`. `render` turns the same stand into the facts agents would report.
"""

from __future__ import annotations

import copy
import fnmatch
import ipaddress
import random
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from itertools import combinations
from pathlib import Path
from typing import Any

import pytest

from backend.contracts import (
    AttackPath,
    CatalogConfig,
    Fact,
    FactSource,
    FactStatus,
    FactType,
    InventoryConfig,
    MeasureEffectSpec,
    ModelEvaluationResult,
    OperatingMode,
    PlanOptimalityStatus,
    RemediationMeasureSpec,
    RemediationPlan,
    Snapshot,
    SnapshotCompleteness,
    load_catalog_config,
    load_inventory_config,
    load_weights_config,
    utc_now,
)
from backend.model import evaluate_model
from backend.plans import derive_measures, preview_remediation_plan, solve_remediation_plan

ROOT = Path(__file__).resolve().parent.parent
INV = load_inventory_config(ROOT / "config" / "inventory.yaml")
WEIGHTS = load_weights_config(ROOT / "config" / "weights.yaml")
CATALOG = load_catalog_config(ROOT / "config" / "catalog.yaml")

Weak = tuple[str, ...]  # (kind, target node, user or level, identifier)
Truth = bool | None  # None: the agents could not tell


@dataclass
class Ssh:
    port: int = 22
    nets: tuple[str, ...] = ()
    pwd: bool = False
    pubkey: bool = True
    root: str = "prohibit-password"
    known: bool = True


@dataclass
class Trust:
    node: str
    user: str
    key: str
    limits: tuple[str, ...] = ()


@dataclass
class Group:
    gid: str
    members: tuple[str, ...]
    user: str | None = None
    target: str | None = None
    admin: bool = False


@dataclass
class Cred:
    cid: str
    owner: str
    target: str
    service: str = "ssh"  # ssh | db | http
    port: int = 22
    kind: str = "unspecified"
    admin: bool = False


@dataclass
class Sim:
    name: str
    node: str
    port: int = 8080
    service: str = "http"
    net: str | None = None
    admin: bool = False
    local: bool = False


@dataclass
class Stand:
    nets: dict[str, str]  # network -> "172.29.0."
    homes: dict[str, tuple[str, ...]]  # node -> declared networks
    start: str
    goal: str
    start_admin: bool = False
    plugged: dict[str, tuple[str, ...]] = field(default_factory=dict)  # networks added by hand
    ssh: dict[str, list[Ssh]] = field(default_factory=dict)
    apps: dict[tuple[str, int], tuple[str, tuple[str, ...], bool]] = field(default_factory=dict)
    accounts: dict[str, dict[str, tuple[bool, bool]]] = field(default_factory=dict)
    blocked: set[tuple[str, str, int, str]] = field(default_factory=set)
    unprobed: set[tuple[str, str, int, str]] = field(default_factory=set)
    silent_accounts: set[str] = field(default_factory=set)
    keys: list[tuple[str, str, bool]] = field(default_factory=list)  # node, key, root's home
    trusts: list[Trust] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)
    creds: list[Cred] = field(default_factory=list)
    sims: list[Sim] = field(default_factory=list)
    hosts: dict[str, int] = field(default_factory=dict)  # last octet of the address

    def ip(self, node: str, net: str) -> str:
        return f"{self.nets[net]}{self.hosts.get(node, 11 + sorted(self.homes).index(node))}"

    def on(self, node: str) -> set[str]:
        return set(self.homes[node]) | set(self.plugged.get(node, ()))


def _all(*parts: Truth) -> Truth:
    if False in parts:
        return False
    return None if None in parts else True


def _any(parts: Iterable[Truth]) -> Truth:
    best: Truth = False
    for part in parts:
        if part is True:
            return True
        if part is None:
            best = None
    return best


def from_allows(limits: tuple[str, ...], ip: str) -> bool:
    """authorized_keys `from=`: a refused address wins, otherwise one pattern has to match."""
    if not limits:
        return True
    good = False
    for item in limits:
        body = item.removeprefix("!")
        if "/" in body:
            hit = ipaddress.ip_address(ip) in ipaddress.ip_network(body)
        else:
            hit = fnmatch.fnmatchcase(ip, body)
        if hit and item.startswith("!"):
            return False
        good = good or hit
    return good


class Oracle:
    """`local_su`: also count logins from a node to itself (su, ssh to localhost)."""

    def __init__(
        self,
        stand: Stand,
        *,
        local_su: bool = False,
    ) -> None:
        self.s = stand
        self.local_su = local_su
        self.nodes = sorted(stand.homes)

    # ------------------------------------------------------------ facts of the network

    def _listens(self, node: str, port: int) -> set[str]:
        found: set[str] = set()
        for sshd in self.s.ssh.get(node, ()):
            if sshd.port == port:
                found |= set(sshd.nets)
        if (node, port) in self.s.apps:
            found |= set(self.s.apps[(node, port)][1])
        return found

    def _address_known(self, node: str, net: str) -> bool:
        return net in self.s.homes[node]

    def _known_on(self, node: str) -> set[str]:
        """Networks where the reports prove the node is present."""
        s = self.s
        seen = set(s.homes[node])
        for net in s.plugged.get(node, ()):
            ports = [x.port for x in s.ssh.get(node, ())] + [p for n, p in s.apps if n == node]
            if any(net in self._listens(node, p) for p in ports):
                seen.add(net)
            for peer in self.nodes:
                if peer != node and self._address_known(peer, net):
                    for port in {x.port for x in s.ssh.get(peer, ())} | {
                        p for n, p in s.apps if n == peer
                    }:
                        if self._probe(node, peer, port, net) is True:
                            seen.add(net)
        return seen

    def _probe(self, a: str, b: str, port: int, net: str) -> Truth:
        """What node `a` knows about the port of `b`; probes need the inventory address of b."""
        spot = (a, b, port, net)
        if not self._address_known(b, net) or spot in self.s.unprobed:
            return None
        return net in self._listens(b, port) and spot not in self.s.blocked

    def reach(self, a: str, b: str, port: int, net: str) -> Truth:
        if net not in self._known_on(a) & self._known_on(b) or net not in self._listens(b, port):
            return False
        return self._probe(a, b, port, net)

    # ------------------------------------------------------------ one use of one weakness

    def _root_ok(self, sshd: Ssh, by_password: bool) -> Truth:
        if not sshd.known:
            return None
        return sshd.root == "yes" or (sshd.root == "prohibit-password" and not by_password)

    def _ssh_routes(self, a: str, b: str) -> Iterator[tuple[Ssh, str, Truth]]:
        for sshd in self.s.ssh.get(b, ()):
            for net in sorted(self.s.nets):
                yield sshd, net, self.reach(a, b, sshd.port, net)

    def use_key(self, t: Trust, a: str) -> Truth:
        if not any(key == t.key for _, key, _ in self.s.keys):
            return _all(None, self._use_key(t, a))
        return self._use_key(t, a)

    def _use_key(self, t: Trust, a: str) -> Truth:
        ways: list[Truth] = []
        for sshd, net, open_ in self._ssh_routes(a, t.node):
            source: Truth = True
            if t.limits:
                source = (
                    from_allows(t.limits, self.s.ip(a, net))
                    if self._address_known(a, net)
                    else None
                )
            auth: Truth = sshd.pubkey if sshd.known else None
            root: Truth = self._root_ok(sshd, False) if t.user == "root" else True
            ways.append(_all(open_, source, auth, root))
        return _any(ways)

    def account(self, node: str, user: str) -> Truth:
        if node in self.s.silent_accounts:
            return None
        known = self.s.accounts.get(node, {}).get(user)
        return known is not None and not known[1]

    def group_admin(self, g: Group, node: str) -> bool:
        info = self.s.accounts.get(node, {}).get(g.user or "")
        declared = g.admin and (not g.user or g.target in (None, node))
        return declared or (info is not None and info[0] and node not in self.s.silent_accounts)

    def use_password(self, g: Group, node: str, a: str) -> Truth:
        ways: list[Truth] = []
        for sshd, _, open_ in self._ssh_routes(a, node):
            as_root = g.user == "root" or (g.user is None and g.admin)
            root: Truth = self._root_ok(sshd, True) if as_root else True
            ways.append(_all(open_, sshd.pwd if sshd.known else None, root))
        return _all(_any(ways), self.account(node, g.user) if g.user else True)

    def use_cred(self, c: Cred, a: str) -> Truth:
        if c.service != "ssh":
            return _any(self.reach(a, c.target, c.port, net) for net in self.s.nets)
        ways: list[Truth] = []
        for sshd, _, open_ in self._ssh_routes(a, c.target):
            unknown: Truth = None
            auth: Truth = True if sshd.known else unknown
            if c.kind == "password":
                auth = sshd.pwd if sshd.known else unknown
            elif c.kind == "ssh_key":
                auth = sshd.pubkey if sshd.known else unknown
            ways.append(_all(open_, auth))
        return _any(ways)

    def use_sim(self, v: Sim, a: str) -> Truth:
        listed = (v.node, v.port) in self.s.apps or any(
            d.port == v.port for d in self.s.ssh.get(v.node, ())
        )
        if not listed:  # the person and the agent disagree about the port
            common = self._known_on(a) & self._known_on(v.node)
            for net in common if v.net is None else common & {v.net}:
                # Neighbours always probe port 22, so there a refusal is on record.
                if v.port != 22 or self._probe(a, v.node, 22, net) is None:
                    return None
            return False
        return _any(
            self.reach(a, v.node, v.port, net) for net in self.s.nets if v.net in (None, net)
        )

    # ------------------------------------------------------------ weaknesses and the closure

    def _own_ssh(self, t: Trust) -> bool:
        daemons = self.s.ssh.get(t.node, ())
        return not t.limits and any(d.pubkey and self._root_ok(d, False) for d in daemons)

    def _own_su(self, g: Group, node: str) -> bool:
        return self.group_admin(g, node) and (g.user is None or self.account(node, g.user) is True)

    def weaknesses(self) -> set[Weak]:
        s = self.s
        found: set[Weak] = {("key", t.node, t.user, t.key) for t in s.trusts}
        for g in s.groups:
            if len(g.members) == 1:
                if g.admin:
                    found.add(("pwd", g.members[0], "admin", g.gid))
                continue
            for node in g.members:
                found.add(("pwd", node, self._who(g, node), g.gid))
        for c in s.creds:
            if c.owner != c.target or c.admin:
                found.add(("cred", c.target, "admin" if c.admin else "user", c.cid))
        for v in s.sims:
            found.add(("sim", v.node, "admin" if v.admin else "user", v.name))
        for (node, port), (_, _, open_access) in s.apps.items():
            if open_access:
                found.add(("open", node, "user", str(port)))
        return found

    def _who(self, g: Group, node: str) -> str:
        return g.user or ("admin" if self.group_admin(g, node) else "user")

    def _secrets(self, low: set[str], high: set[str]) -> set[tuple[str, str]]:
        """Everything readable on captured nodes: only root reads the home directory of root."""
        s = self.s
        got = {("key", k) for n, k, rooted in s.keys if n in (high if rooted else low)}
        got |= {("key", t.key) for t in s.trusts if not any(k == t.key for _, k, _ in s.keys)}
        got |= {("pwd", g.gid) for g in s.groups if low & set(g.members)}
        got |= {("cred", f"{c.cid}>{c.target}") for c in s.creds if c.owner in low}
        return got

    def reached(self, chosen: Iterable[Weak], *, possible: bool = False, admin: bool) -> bool:
        s, use = self.s, set(chosen)

        def ok(value: Truth) -> bool:
            return value is True or (possible and value is None)

        low = {s.start}
        high = {s.start} if s.start_admin else set()
        while True:
            before = (len(low), len(high))
            secrets = self._secrets(low, high)
            gained: list[tuple[str, bool]] = []
            for t in s.trusts:
                if ("key", t.node, t.user, t.key) not in use or ("key", t.key) not in secrets:
                    continue
                is_root = t.user == "root" or s.accounts.get(t.node, {}).get(t.user, (False,))[0]
                if any(ok(self.use_key(t, a)) for a in low - {t.node}):
                    gained.append((t.node, bool(is_root)))
                elif self.local_su and t.node in low and is_root and self._own_ssh(t):
                    gained.append((t.node, True))
            for g in s.groups:
                if len(g.members) == 1:
                    node = g.members[0]
                    if ("pwd", node, "admin", g.gid) in use and node in low and g.admin:
                        gained.append((node, True))
                    continue
                for node in g.members:
                    if ("pwd", node, self._who(g, node), g.gid) not in use:
                        continue
                    if ("pwd", g.gid) not in secrets:
                        continue
                    if any(ok(self.use_password(g, node, a)) for a in low - {node}):
                        gained.append((node, self.group_admin(g, node)))
                    elif self.local_su and node in low and self._own_su(g, node):
                        gained.append((node, True))
            for c in s.creds:
                level = "admin" if c.admin else "user"
                if ("cred", c.target, level, c.cid) not in use:
                    continue
                if c.owner == c.target:
                    if c.admin and c.owner in low:
                        gained.append((c.target, True))
                elif ("cred", f"{c.cid}>{c.target}") in secrets and any(
                    ok(self.use_cred(c, a)) for a in low - {c.target}
                ):
                    gained.append((c.target, c.admin))
            for v in s.sims:
                if ("sim", v.node, "admin" if v.admin else "user", v.name) not in use:
                    continue
                if v.local:
                    if v.node in low:
                        gained.append((v.node, True))
                elif any(ok(self.use_sim(v, a)) for a in low - {v.node}):
                    gained.append((v.node, v.admin))
            for (node, port), (_, _, open_access) in s.apps.items():
                # An unauthenticated service is an observation, never a guess.
                listed = open_access and ("open", node, "user", str(port)) in use
                ways = [self.reach(a, node, port, n) for a in low - {node} for n in s.nets]
                if listed and True in ways:
                    gained.append((node, False))
            for node, as_admin in gained:
                low.add(node)
                if as_admin:
                    high.add(node)
            if (len(low), len(high)) == before:
                return s.goal in (high if admin else low)

    def minimal(self, *, possible: bool = False, admin: bool) -> set[frozenset[Weak]]:
        """Every minimal set differs from a found one by missing at least one of its members."""
        found: set[frozenset[Weak]] = set()
        visited: set[frozenset[Weak]] = set()
        stack = [frozenset(self.weaknesses())]
        while stack:
            allowed = stack.pop()
            if allowed in visited:
                continue
            visited.add(allowed)
            core = next((m for m in found if m <= allowed), None)
            if core is None:
                if not self.reached(allowed, possible=possible, admin=admin):
                    continue
                left = set(allowed)
                for item in sorted(allowed):
                    if self.reached(left - {item}, possible=possible, admin=admin):
                        left.discard(item)
                core = frozenset(left)
                found.add(core)
            stack += [allowed - {item} for item in core]
        return found

    def answer(self, *, admin: bool) -> tuple[set[frozenset[Weak]], set[frozenset[Weak]]]:
        sure = self.minimal(admin=admin)
        maybe = self.minimal(admin=admin, possible=True)
        return sure, {m for m in maybe if not any(c <= m for c in sure)}


WEIGHT = {
    ("key", "user"): 1,
    ("key", "admin"): 2,
    ("pwd", "user"): 2,
    ("pwd", "admin"): 2,
    ("cred", "user"): 1,
    ("cred", "admin"): 2,
    ("sim", "user"): 3,
    ("sim", "admin"): 3,
    ("open", "user"): 1,
}


def score(stand: Stand, weak: Iterable[Weak]) -> int:
    total = 0
    for kind, node, who, _ in weak:
        level = "admin" if who in ("admin", "root") else "user"
        if stand.accounts.get(node, {}).get(who, (False,))[0]:
            level = "admin"
        total += WEIGHT[(kind, level)]
    return total


# ---------------------------------------------------------------- the same stand as facts


def inventory_for(stand: Stand, template: InventoryConfig) -> InventoryConfig:
    raw = template.model_dump(mode="json")
    raw["lab"]["start"] |= {
        "node_id": stand.start,
        "privilege": "admin" if stand.start_admin else "user",
    }
    raw["networks"] = [
        {
            "id": net,
            "name": net,
            "cidr": f"{prefix}0/24",
            "layer": "application",
            "included_in_model": True,
        }
        for net, prefix in stand.nets.items()
    ] + [n for n in raw["networks"] if n["id"] == "mgmt"]
    raw["nodes"] = [
        {
            "id": node,
            "name": node,
            "role": node,
            "agent_id": f"agent-{node}",
            "app_networks": list(nets),
            "mgmt_network": "mgmt",
            "addresses": {net: stand.ip(node, net) for net in nets},
        }
        for node, nets in stand.homes.items()
    ]
    for goal in raw["goals"]:
        goal["target_node"] = stand.goal
    raw["working_operations"] = [
        {**raw["working_operations"][0], "node_id": stand.goal, "depends_on_nodes": [stand.goal]}
        | {"required_flows": []}
    ]
    raw["baseline_declarative_facts"] = []
    return InventoryConfig.model_validate(raw)


class _Writer:
    def __init__(self) -> None:
        self.facts: list[Fact] = []

    def add(
        self,
        kind: FactType,
        node: str,
        target: str | None = None,
        scenario: str | None = None,
        **attrs: Any,
    ) -> Fact:
        manual = kind in (
            FactType.PASSWORD_REUSE,
            FactType.STORED_CREDENTIAL,
            FactType.SIMULATED_VULN,
        )
        fact = Fact(
            id=f"f{len(self.facts):04d}-{kind.value}",
            fact_type=kind,
            node_id=node,
            target_node_id=target,
            subject=f"{kind.value} {node}",
            attributes=attrs,
            source=FactSource.MANUAL if manual else FactSource.AUTO,
            observed_at=utc_now(),
            rationale="oracle",
            is_simulation=scenario is not None,
            scenario_name=scenario,
        )
        self.facts.append(fact)
        return fact


def render(stand: Stand) -> list[Fact]:
    s, book, w = stand, Oracle(stand), _Writer()
    nodes = sorted(s.homes)
    ports: dict[str, dict[int, str]] = {n: {22: "ssh"} for n in nodes}
    for node in nodes:
        w.add(FactType.MGMT_ISOLATION, node, mgmt_isolation_ok=True)
        for d in s.ssh.get(node, ()):
            ports[node][d.port] = "ssh"
            w.add(
                FactType.OPEN_PORT,
                node,
                port=d.port,
                service="ssh",
                zones=sorted(d.nets),
                password_authentication=d.pwd if d.known else None,
                pubkey_authentication=d.pubkey if d.known else None,
                permit_root_login=d.root if d.known else None,
            )
        if node not in s.silent_accounts:
            for user, (is_admin, locked) in s.accounts.get(node, {}).items():
                login = "locked" if locked else "enabled"
                w.add(FactType.LOCAL_ACCOUNT, node, user=user, is_admin=is_admin, pwd_login=login)
    for (node, port), (service, nets, open_access) in s.apps.items():
        ports[node][port] = service
        extra: dict[str, Any] = {"auth_required": False} if open_access else {}
        w.add(FactType.OPEN_PORT, node, port=port, service=service, zones=sorted(nets), **extra)
    for a in nodes:
        for b in nodes:
            for net in sorted(s.on(a)):
                if a == b or not book._address_known(b, net):
                    continue
                for port in ports[b]:
                    seen = book._probe(a, b, port, net)
                    if seen is not None:
                        w.add(
                            FactType.NETWORK_REACHABILITY,
                            a,
                            b,
                            network=net,
                            port=port,
                            reachable=seen,
                        )
    for node, key, rooted in s.keys:
        w.add(FactType.SSH_KEY_IDENTITY, node, key_id=key, requires_admin=rooted)
    for t in s.trusts:
        is_admin = t.user == "root" or s.accounts.get(t.node, {}).get(t.user, (False,))[0]
        w.add(
            FactType.SSH_KEY_TRUST,
            t.node,
            target_user=t.user,
            target_is_admin=is_admin,
            key_id=t.key,
            from_restrictions=list(t.limits),
        )
    for g in s.groups:
        attrs: dict[str, Any] = {"group_id": g.gid, "nodes": list(g.members)}
        attrs |= {"target_service": "ssh", "target_access_level": "admin" if g.admin else "any"}
        if g.user:
            attrs["target_user"] = g.user
        first = next((m for m in g.members if m != g.target), g.members[0])
        w.add(FactType.PASSWORD_REUSE, first, g.target, **attrs)
    for c in s.creds:
        w.add(
            FactType.STORED_CREDENTIAL,
            c.owner,
            c.target,
            cred_id=c.cid,
            cred_kind=c.kind,
            target_service=c.service,
            target_port=c.port,
            target_access_level="admin" if c.admin else "any",
        )
    for v in s.sims:
        attrs = {"target_service": v.service, "grants_access_level": "admin" if v.admin else "any"}
        if not v.local:
            attrs["target_port"] = v.port
        if v.net is not None:
            attrs["requires_reachable_from"] = v.net
        w.add(FactType.SIMULATED_VULN, v.node, v.node, v.name, **attrs)
    return w.facts


def with_noise(rng: random.Random, facts: list[Fact]) -> list[Fact]:
    """Duplicates, history and contradicting old observations: none of them may matter."""
    result = list(facts)
    dead = (FactStatus.EXPIRED, FactStatus.REVOKED, FactStatus.STALE, FactStatus.SUPERSEDED)
    for fact in rng.sample(facts, min(len(facts), 12)):
        result.append(fact.model_copy(update={"id": f"dup-{fact.id}"}))
    for number, fact in enumerate(rng.sample(facts, min(len(facts), 12))):
        attrs = dict(fact.attributes)
        for name in ("reachable", "password_authentication", "pubkey_authentication"):
            if isinstance(attrs.get(name), bool):
                attrs[name] = not attrs[name]
        if "key_id" in attrs:
            attrs["from_restrictions"] = []
            attrs["target_user"] = "root"
        others = sorted({f.node_id for f in facts})
        result.append(
            fact.model_copy(
                update={
                    "id": f"old-{number}-{fact.id}",
                    "node_id": rng.choice(others),
                    "attributes": attrs,
                    "status": rng.choice(dead),
                    "fresh": False,
                    "observed_at": fact.observed_at - timedelta(hours=1),
                }
            )
        )
    rng.shuffle(result)
    return result


def random_stand(rng: random.Random, size: int | None = None, richness: float = 1.0) -> Stand:
    """Any mix the jury may produce by hand; most of the draws are plain, some are odd."""
    count = size or rng.randint(3, 9)
    names = rng.sample(["ws", "web", "dev", "app", "bak", "db", "n7", "x1", "zed"], min(count, 9))
    names += [f"h{i}" for i in range(count - len(names))]
    nets = {
        n: f"172.{29 + i}.0." for i, n in enumerate(["user", "core", "dmz"][: rng.randint(1, 3)])
    }
    homes = {
        n: tuple(
            sorted(
                rng.sample(sorted(nets), rng.choice([1, 1, 2, len(nets)]) % (len(nets) + 1) or 1)
            )
        )
        for n in names
    }
    start, goal = names[0], names[-1]
    s = Stand(nets=nets, homes=homes, start=start, goal=goal, start_admin=rng.random() < 0.1)
    if rng.random() < 0.2:
        node = rng.choice(names)
        extra = sorted(set(nets) - set(homes[node]))
        if extra:
            s.plugged[node] = (rng.choice(extra),)
    users = ["ops", "root", "temp", "deploy"]
    for n in names:
        nets_on = tuple(sorted(s.on(n)))
        if rng.random() < 0.88:
            daemons = [Ssh(port=rng.choice([22, 22, 22, 2222]))]
            if rng.random() < 0.15:
                daemons.append(Ssh(port=rng.choice([2200, 443])))
            for d in daemons:
                d.nets = nets_on if rng.random() < 0.85 else (rng.choice(nets_on),)
                d.pwd = rng.random() < 0.5
                d.pubkey = rng.random() < 0.93
                d.root = rng.choice(["yes", "prohibit-password", "prohibit-password", "no"])
                d.known = rng.random() < 0.94
            s.ssh[n] = daemons
        s.accounts[n] = {"root": (True, rng.random() < 0.6), "ops": (False, rng.random() < 0.3)}
        if rng.random() < 0.35:
            s.accounts[n]["temp"] = (rng.random() < 0.3, rng.random() < 0.2)
        if rng.random() < 0.06:
            s.silent_accounts.add(n)
        for port, service in ((8080, "http"), (5432, "db")):
            if rng.random() < 0.35:
                zone = nets_on if rng.random() < 0.8 else (rng.choice(nets_on),)
                s.apps[(n, port)] = (service, zone, rng.random() < 0.05)
        s.keys.append((n, f"SHA256:{n}", rng.random() < 0.15))
        if rng.random() < 0.15:  # somebody copied a key of another node here
            s.keys.append((n, f"SHA256:{rng.choice(names)}", rng.random() < 0.2))
    s.keys = sorted(set(s.keys))
    for a in names:
        for b in names:
            for net in nets:
                for port in (22, 2222, 2200, 443, 8080, 5432):
                    roll = rng.random()
                    if roll < 0.12:
                        s.blocked.add((a, b, port, net))
                    elif roll < 0.15:
                        s.unprobed.add((a, b, port, net))

    def limits() -> tuple[str, ...]:
        if rng.random() < 0.7:
            return ()
        peer = rng.choice(names)
        net = rng.choice(sorted(nets))
        address = s.ip(peer, net)
        return rng.choice(
            [
                (address,),
                (f"{address}/32",),
                (f"{nets[net]}0/24",),
                (f"{nets[net]}0/28",),
                (f"{nets[net]}*",),
                (f"{nets[net]}1?",),
                (f"!{address}", f"{nets[net]}*"),
                (f"{nets[net]}*", f"!{address}"),
                ("172.16.0.0/12",),
            ]
        )

    seen: set[tuple[str, str, str]] = set()
    for _ in range(round(rng.randint(2, 7) * richness)):
        node = rng.choice(names)
        user = rng.choice(["ops", "ops", "root", "deploy"])
        key = f"SHA256:{rng.choice([*names, 'nobody'])}"
        if (node, user, key) not in seen:
            seen.add((node, user, key))
            s.trusts.append(Trust(node, user, key, limits()))
            if rng.random() < 0.1:
                s.trusts.append(Trust(node, user, key, limits()))  # a second line, other from=
    for i in range(rng.choice([0, 1, 1, 2, 3])):
        members = tuple(rng.sample(names, min(len(names), rng.choice([1, 2, 2, 3]))))
        who = rng.choice([None, "ops", "ops", *users])
        target = rng.choice([None, members[-1]]) if len(members) > 1 else None
        s.groups.append(Group(f"g{i}", members, who, target, rng.random() < 0.2))
    for i in range(rng.choice([0, 1, 1, 2, 3])):
        owner, node = rng.choice(names), rng.choice(names)
        service, port = rng.choice([("ssh", 22), ("db", 5432), ("http", 8080)])
        kind = rng.choice(["ssh_key", "password", "unspecified"])
        s.creds.append(Cred(f"c{i}", owner, node, service, port, kind, rng.random() < 0.25))
        if rng.random() < 0.15:  # the same credential is stored on one more node
            s.creds.append(
                Cred(f"c{i}", rng.choice(names), node, service, port, kind, s.creds[-1].admin)
            )
    for i in range(rng.choice([0, 0, 1, 2])):
        local = rng.random() < 0.25
        port, service = rng.choice([(8080, "http"), (5432, "db"), (22, "ssh")])
        s.sims.append(
            Sim(
                f"SIM-{i}",
                rng.choice(names),
                port,
                "local" if local else service,
                None if local or rng.random() < 0.7 else rng.choice(sorted(nets)),
                local or rng.random() < 0.2,
                local,
            )
        )
    return s


# ---------------------------------------------------------------- helpers of the tests


KIND = {"key": "key", "grp": "pwd", "cred": "cred", "sim": "sim", "port": "open"}


def weak_set(path: AttackPath) -> frozenset[Weak]:
    found: set[Weak] = set()
    for action in path.actions:
        _, node, who, kind, ident = action.step_key.split("|")[0].split(":", 4)
        found.add((KIND[kind], node, who, ident))
    return frozenset(found)


def evaluate(
    stand: Stand, goal: str = "db_any", facts: Sequence[Fact] | None = None
) -> ModelEvaluationResult:
    return evaluate_model(
        inventory=inventory_for(stand, INV),
        weights=WEIGHTS,
        facts=render(stand) if facts is None else facts,
        goal_id=goal,
        max_paths=100_000,
    )


def found_sets(res: ModelEvaluationResult) -> tuple[set[frozenset[Weak]], set[frozenset[Weak]]]:
    return {weak_set(p) for p in res.confirmed_paths}, {weak_set(p) for p in res.conditional_paths}


def key_of(node: str) -> str:
    return "SHA256:" + (node * 22)[:43]


def lab() -> Stand:
    """The stand of inventory.yaml, described by hand."""
    user, both = ("user",), ("core", "user")
    order = ["ws", "web", "dev", "app", "bak", "db"]
    return Stand(
        nets={"user": "172.29.0.", "core": "172.30.0."},
        homes={"ws": user, "web": user, "dev": user, "app": both, "bak": both, "db": ("core",)},
        hosts={node: 11 + i for i, node in enumerate(order)},
        start="ws",
        goal="db",
        ssh={
            "app": [Ssh(nets=both, root="no")],
            "dev": [Ssh(nets=user, root="no")],
            "bak": [Ssh(nets=both, root="no", pwd=True)],
            "db": [Ssh(nets=("core",))],
        },
        apps={
            ("web", 8080): ("http", user, False),
            ("app", 8000): ("http", both, False),
            ("db", 5432): ("db", ("core",), False),
        },
        accounts={
            n: {"root": (True, True), "ops": (False, n not in ("dev", "bak"))} for n in order
        },
        keys=[(n, key_of(n), False) for n in order],
        trusts=[
            Trust("app", "ops", key_of("ws")),
            Trust("dev", "ops", key_of("ws")),
            Trust("db", "root", key_of("bak")),
        ],
        groups=[Group("grp-ops-01", ("dev", "bak"), "ops", "bak")],
        creds=[
            Cred("cred-app-db-rw", "app", "db", "db", 5432),
            Cred("cred-bak-db-dump", "bak", "db", "db", 5432),
            Cred("cred-web-app-ssh", "web", "app", "ssh", 22, "ssh_key"),
        ],
        sims=[Sim("SIM-WEB-01", "web", 8080, "http", "user")],
    )


def repaired_lab() -> Stand:
    """The same stand after M-01 and M-03."""
    stand = lab()
    stand.ssh["app"][0].nets = ("core",)
    stand.ssh["bak"][0].pwd = False
    return stand


def open_ssh(stand: Stand, node: str, *, passwords: bool = False) -> None:
    if node not in stand.ssh:
        stand.ssh[node] = [Ssh(nets=tuple(sorted(stand.on(node))), root="no")]
    if passwords:
        stand.accounts[node]["ops"] = (False, False)
        for daemon in stand.ssh[node]:
            daemon.pwd = True


def add_key(stand: Stand, node: str, source: str) -> None:
    open_ssh(stand, node)
    stand.accounts[node].setdefault("ops", (False, True))
    stand.trusts.append(Trust(node, "ops", key_of(source)))


def add_password(stand: Stand, node: str, source: str) -> None:
    open_ssh(stand, node, passwords=True)
    stand.groups.append(Group("jury", (source, node), "ops", node))


def add_ssh_credential(stand: Stand, node: str, source: str) -> None:
    open_ssh(stand, node)
    stand.creds.append(Cred("jury", source, node))


def add_db_credential(stand: Stand, node: str, source: str) -> None:
    stand.creds.append(Cred("jury", source, node, "db", 5432))


def add_copied_key(stand: Stand, node: str, source: str) -> None:
    stand.keys.append((source, key_of(node), False))


def add_simulation(stand: Stand, node: str, _source: str) -> None:
    open_ssh(stand, node)
    stand.sims.append(Sim("JURY", node, 22, "ssh"))


def add_network(stand: Stand, node: str, _source: str) -> None:
    extra = sorted({"user", "core"} - set(stand.homes[node]))
    if extra:
        stand.plugged[node] = (extra[0],)


JURY: list[Callable[[Stand, str, str], None]] = [
    add_key,
    add_password,
    add_ssh_credential,
    add_db_credential,
    add_copied_key,
    add_simulation,
    add_network,
]


# ---------------------------------------------------------------- the engine against the oracle


def test_oracle_agrees_with_trying_every_subset() -> None:
    """The oracle itself is checked by the slowest and simplest method there is."""
    with_paths = 0
    for seed in range(400):
        stand = random_stand(random.Random(seed), size=4)
        oracle = Oracle(stand)
        items = sorted(oracle.weaknesses())
        if len(items) > 8:
            continue
        slow: list[frozenset[Weak]] = []
        for size in range(1, len(items) + 1):
            for combo in combinations(items, size):
                fits = not any(m <= set(combo) for m in slow)
                if fits and oracle.reached(combo, admin=False):
                    slow.append(frozenset(combo))
        assert oracle.minimal(admin=False) == set(slow), seed
        with_paths += bool(slow)
    assert with_paths > 20


@pytest.mark.parametrize("part", range(4))
def test_every_path_is_found_and_nothing_else(part: int) -> None:
    confirmed = conditional = 0
    for seed in range(part * 1000, part * 1000 + 350):
        rng = random.Random(seed)
        stand = random_stand(rng, richness=rng.choice([1, 1.5, 2]))
        oracle = Oracle(stand)
        if len(oracle.weaknesses()) > 18:
            continue
        facts = with_noise(rng, render(stand))
        for goal in ("db_any", "db_admin"):
            expected = oracle.answer(admin=goal == "db_admin")
            res = evaluate(stand, goal, facts)
            assert found_sets(res) == expected, (seed, goal)
            for path in res.confirmed_paths:
                assert path.complexity_score == score(stand, weak_set(path)), (seed, path.id)
            confirmed += len(expected[0])
            conditional += len(expected[1])
    assert confirmed > 60 and conditional > 60


@pytest.mark.parametrize("make", [lab, repaired_lab])
def test_every_weakness_on_every_pair_of_nodes(make: Callable[[], Stand]) -> None:
    """The jury may add any weakness anywhere: the answer must match and the plan must close it."""
    assert len(Oracle(lab()).minimal(admin=False)) == 4
    assert not Oracle(repaired_lab()).answer(admin=False)[0]
    new_paths = 0
    for change in JURY:
        for node, source in ((a, b) for a in INV.node_map() for b in INV.node_map() if a != b):
            stand = make()
            change(stand, node, source)
            oracle = Oracle(stand)
            sure, maybe = oracle.answer(admin=False)
            facts = render(stand)
            assert found_sets(evaluate(stand, facts=facts)) == (sure, maybe), (change, node, source)
            new_paths += bool(sure)
            if source != "ws":
                continue  # the plan is slower; its own brute-force test is below
            plan = solve(stand, facts, CATALOG)
            assert plan.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN
            assert plan.forecast.all_paths_eliminated and plan.forecast.ops_safe
            after = apply_to_stand(stand, plan.measures)
            assert not Oracle(after).reached(
                Oracle(after).weaknesses(), possible=True, admin=False
            ), (change, node, source)
    assert new_paths > 10


def test_order_and_repetition_do_not_change_the_answer() -> None:
    for seed in range(60):
        rng = random.Random(seed)
        stand = random_stand(rng, richness=2)
        facts = render(stand)
        first = evaluate(stand, facts=facts)
        assert evaluate(stand, facts=facts) == first
        rng.shuffle(facts)
        assert evaluate(stand, facts=facts) == first


# ---------------------------------------------------------------- the plan against brute force


def snapshot_of(stand: Stand, facts: list[Fact], inventory: InventoryConfig) -> Snapshot:
    goal = inventory.goal_map()["db_any"]
    return Snapshot(
        id="s",
        started_at=utc_now(),
        completed_at=utc_now(),
        mode=OperatingMode.LAB,
        inventory_version="1",
        rules_version="1",
        weights_version="1",
        manual_facts_version=1,
        start_node=stand.start,
        goal_id=goal.id,
        target_node=stand.goal,
        access_level=goal.access_level,
        expected_nodes_count=len(stand.homes),
        observed_nodes_count=len(stand.homes),
        completeness=SnapshotCompleteness.COMPLETE,
        facts=facts,
    )


def solve(
    stand: Stand, facts: list[Fact], catalog: CatalogConfig, budget: int = 3000
) -> RemediationPlan:
    same = set(stand.homes) == set(INV.node_map())
    inventory = INV if same and stand.hosts else inventory_for(stand, INV)
    return solve_remediation_plan(
        inventory=inventory,
        weights=WEIGHTS,
        catalog=catalog,
        snapshot=snapshot_of(stand, facts, inventory),
        extra_measures=derive_measures(inventory, catalog, facts),
        max_search_evaluations=budget,
    )


def apply_to_stand(stand: Stand, measures: Iterable[RemediationMeasureSpec]) -> Stand:
    """What an administrator would do by hand, on the description and not on the facts."""
    s = copy.deepcopy(stand)
    for e in (effect for m in measures for effect in m.effects):
        node = e.node_id or ""
        daemons = s.ssh.get(node, [])
        if e.kind == "block_service_in_network":
            for d in daemons if e.service == "ssh" else []:
                d.nets = tuple(n for n in d.nets if n != e.network)
            for (owner, port), (service, nets, free) in list(s.apps.items()):
                if owner == node and service == e.service:
                    left = tuple(n for n in nets if n != e.network)
                    s.apps[(owner, port)] = (service, left, free)
        elif e.kind == "disable_ssh_password_auth":
            for d in daemons:
                d.pwd = False
        elif e.kind == "lock_account":
            s.accounts[node][e.target_user or ""] = (False, True)
        elif e.kind == "remove_simulated_vuln":
            s.sims = [v for v in s.sims if (v.node, v.name) != (node, e.scenario_name)]
        elif e.kind == "revoke_stored_credential":
            s.creds = [c for c in s.creds if (c.owner, c.cid) != (node, e.cred_id)]
        elif e.kind == "revoke_ssh_key_trust":
            own = {key for owner, key, _ in s.keys if owner == e.source_node_id}
            s.trusts = [
                t
                for t in s.trusts
                if t.node != node
                or e.target_user not in (None, t.user)
                or e.key_id not in (None, t.key)
                or (e.source_node_id is not None and t.key not in own)
            ]
        else:
            raise AssertionError(e.kind)
    return s


def measure(number: int, cost: int, **effect: Any) -> RemediationMeasureSpec:
    return RemediationMeasureSpec(
        id=f"C-{number:02}",
        title="t",
        description="d",
        target_node=effect["node_id"],
        owner="o",
        ops_cost=cost,
        service_risk="r",
        effects=[MeasureEffectSpec(**effect)],
        command_template="c",
        verification_step="v",
        rollback_command="r",
    )


def random_catalog(rng: random.Random, stand: Stand) -> CatalogConfig:
    names, measures = sorted(stand.homes), []
    for number in range(rng.randint(1, 5)):
        node, cost = rng.choice(names), rng.randint(1, 3)
        effect: dict[str, Any] = {"kind": "disable_ssh_password_auth"}
        roll = rng.random()
        if roll < 0.4:
            effect = {"kind": "block_service_in_network", "network": rng.choice(list(stand.nets))}
            effect["service"] = rng.choice(["ssh", "ssh", "http", "db"])
        elif roll < 0.8:
            effect = {"kind": "revoke_ssh_key_trust", "source_node_id": rng.choice(names)}
        measures.append(measure(number, cost, node_id=node, **effect))
    return CatalogConfig(schema_version="1", catalog_version="1", measures=measures)


def test_plan_is_closing_and_smallest_against_brute_force() -> None:
    checked = 0
    for seed in range(260):
        rng = random.Random(seed)
        stand = random_stand(rng, richness=2)
        for daemons in stand.ssh.values():
            for d in daemons:
                d.known = True
        facts = render(stand)
        everything = Oracle(stand).weaknesses()
        if not Oracle(stand).reached(everything, possible=True, admin=False):
            continue
        catalog = random_catalog(rng, stand)
        derived = derive_measures(inventory_for(stand, INV), catalog, facts)
        pool = [*catalog.measures, *derived]
        if len(pool) > 9:
            continue

        def closes(chosen: Sequence[RemediationMeasureSpec], stand: Stand = stand) -> bool:
            left = Oracle(apply_to_stand(stand, chosen))
            return not left.reached(left.weaknesses(), possible=True, admin=False)

        best: tuple[int, int, int] | None = None
        for size in range(1, len(pool) + 1):
            ranks = [
                (size, sum(m.origin != "catalog" for m in c), sum(m.ops_cost for m in c))
                for c in combinations(pool, size)
                if closes(c)
            ]
            if ranks:
                best = min(ranks)
                break
        plan = solve(stand, facts, catalog, budget=100_000)
        if best is None:
            assert plan.optimality_status == PlanOptimalityStatus.INFEASIBLE_CONFLICT, seed
            continue
        assert plan.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN, seed
        assert closes(plan.measures) and plan.forecast.all_paths_eliminated, seed
        new = sum(m.origin != "catalog" for m in plan.measures)
        assert (plan.total_measures_count, new, plan.total_ops_cost) == best, seed
        checked += 1
    assert checked > 15


# ---------------------------------------------------------------- confirmed defects
# Each test below fails on a real defect of the product, not of the test. `strict` turns the test
# red as soon as the defect is fixed: then delete the marker.


def test_same_password_works_in_both_directions() -> None:
    """A false «0 paths»: the operator names the same two nodes in the other order."""
    counts = []
    for source, target in (("ws", "app"), ("app", "ws")):
        stand = lab()
        stand.trusts, stand.sims, stand.creds = [], [], stand.creds[:1]
        open_ssh(stand, "app", passwords=True)
        stand.groups = [Group("jury", (source, target), "ops", target)]
        assert len(Oracle(stand).minimal(admin=False)) == 1
        counts.append(evaluate(stand).found_confirmed_count)
    assert counts == [1, 1]


def test_credential_for_unreadable_sshd_is_conditional() -> None:
    stand = lab()
    stand.trusts, stand.groups = [], []
    stand.ssh["app"][0].known = False
    sure, maybe = Oracle(stand).answer(admin=False)
    assert (len(sure), len(maybe)) == (0, 1)
    assert found_sets(evaluate(stand)) == (sure, maybe)


def test_one_credential_on_two_nodes_can_be_closed() -> None:
    """Both copies can be deleted, yet the product says that no admissible plan exists."""
    stand = lab()
    stand.trusts, stand.groups, stand.sims = [Trust("dev", "ops", key_of("ws"))], [], []
    stand.creds = [Cred("shared", "dev", "app"), Cred("shared", "ws", "app"), stand.creds[0]]
    only_observer = CATALOG.model_copy(update={"measures": CATALOG.measures[-1:]})
    assert len(Oracle(stand).minimal(admin=False)) == 1
    plan = solve(stand, render(stand), only_observer)
    assert plan.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN


def test_harmful_catalog_measure_hides_the_derived_one() -> None:
    """The catalog measure also cuts web -> app:8000 and does not say so: it covers nothing."""
    stand = lab()
    stand.trusts, stand.groups, stand.sims = stand.trusts[:1], [], []
    stand.ssh["app"][0].nets = ("user",)
    harmful = measure(1, 1, node_id="app", kind="block_service_in_network", network="user")
    harmful.effects = [
        harmful.effects[0].model_copy(update={"service": name}) for name in ("ssh", "http")
    ]
    plan = solve(stand, render(stand), CATALOG.model_copy(update={"measures": [harmful]}))
    assert plan.optimality_status == PlanOptimalityStatus.MINIMAL_PROVEN


def test_forecast_does_not_call_old_hidden_paths_new() -> None:
    """11 keys to app times 10 credentials to db: 110 paths, 10 of them are not shown."""
    stand = lab()
    names = [f"SHA256:{n:043}" for n in range(11)]
    stand.trusts = [Trust("app", "ops", key) for key in names]
    stand.keys += [("ws", key, False) for key in names]
    stand.creds = [Cred(f"c{n}", "app", "db", "db", 5432) for n in range(10)]
    stand.sims, stand.groups = [], []
    facts = render(stand)
    every = {p.id for p in evaluate(stand, facts=facts).confirmed_paths}
    assert len(every) == 110
    one_key = measure(1, 1, kind="revoke_ssh_key_trust", node_id="app", key_id=names[0])
    forecast = preview_remediation_plan(
        inventory=INV,
        weights=WEIGHTS,
        catalog=CATALOG.model_copy(update={"measures": [one_key]}),
        snapshot=snapshot_of(stand, facts, INV),
        measure_ids=[one_key.id],
    ).forecast
    assert (forecast.baseline_confirmed_count, forecast.predicted_confirmed_count) == (110, 100)
    assert not set(forecast.newly_introduced_path_ids) & every


def test_calculation_limit_never_hides_reachability_and_shows_only_true_paths() -> None:
    """Whatever the limit, a reachable goal has a path and every listed set is truly minimal."""
    stand = lab()
    sure, _ = Oracle(stand).answer(admin=False)
    for limit in (1, 10, 30, 100, 300):
        res = evaluate_model(
            inventory=inventory_for(stand, INV),
            weights=WEIGHTS,
            facts=render(stand),
            goal_id="db_any",
            max_operations=limit,
        )
        listed, maybe = found_sets(res)
        assert listed and listed <= sure and not maybe
        assert res.count_lower_bound_only == (listed != sure) or listed == sure


def test_simulation_on_a_port_the_agent_does_not_see_is_not_silent() -> None:
    """8080 instead of 8000: zero paths without a word would look like safety."""
    stand = lab()
    stand.trusts, stand.groups = [], []
    stand.sims = [Sim("SIM-APP", "app", 8080, "http", "user")]
    res = evaluate(stand)
    assert (res.found_confirmed_count, res.found_conditional_count) == (0, 1)
    assert "открыты порты: 22, 8000" in res.conditional_paths[0].missing_confirmations[0]


def test_interrupted_search_still_offers_a_closing_plan() -> None:
    """The limit is spent: the operator still gets a closing plan, not called minimal."""
    plan = solve(lab(), render(lab()), CATALOG, budget=8)
    assert plan.optimality_status == PlanOptimalityStatus.FEASIBLE_UNPROVEN
    assert plan.measures and plan.forecast.all_paths_eliminated


@pytest.mark.xfail(strict=True, reason="a model limit: no move from a node to itself")
def test_limit_known_root_password_on_a_captured_node() -> None:
    """ops@db is captured, the password of root@db is known: `su` needs no SSH."""
    stand = repaired_lab()
    stand.trusts = [Trust("db", "ops", key_of("ws"))]
    stand.plugged["ws"] = ("core",)
    stand.accounts["db"] = {"root": (True, False), "ops": (False, True)}
    stand.groups = [Group("rootpw", ("ws", "db"), "root", "db", admin=True)]
    assert Oracle(stand, local_su=True).minimal(admin=True)
    assert evaluate(stand, "db_admin").found_confirmed_count > 0
