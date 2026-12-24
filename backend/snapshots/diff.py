"""Semantic fingerprint and fact-level difference of two lab observations (timestamps ignored)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from backend.contracts import (
    Fact,
    FactSource,
    FactStatus,
    FactType,
    NodeCoverage,
    RoundChange,
)

ChangeKind = Literal["added", "removed", "changed"]
_IGNORED_ATTRIBUTES = frozenset({"notes"})


@dataclass(frozen=True, slots=True)
class FactsDiff:
    """Human-sized list of changes plus raw IDs of every fact behind it."""

    changes: list[RoundChange] = field(default_factory=list)
    fact_ids: list[str] = field(default_factory=list)
    sources: frozenset[FactSource] = frozenset()


def _meaning(fact: Fact) -> str:
    attributes = {k: v for k, v in fact.attributes.items() if k not in _IGNORED_ATTRIBUTES}
    return json.dumps(
        [fact.fact_type.value, fact.node_id, fact.target_node_id, fact.scenario_name, attributes],
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )


def semantic_facts(facts: Iterable[Fact]) -> dict[str, Fact]:
    """Facts that describe the lab right now.

    Automatic facts stay even when their node went silent (freshness is tracked per node).
    Revoked, replaced and expired manual facts no longer describe anything, so they drop out.
    A planted decoy opens nothing and is watched separately: it must not make a plan outdated.
    """
    return {
        f.id: f
        for f in facts
        if (f.source == FactSource.AUTO or f.status == FactStatus.ACTIVE)
        and not (f.fact_type == FactType.SSH_KEY_IDENTITY and f.attributes.get("origin") == "decoy")
    }


def facts_fingerprint(facts: Iterable[Fact]) -> str:
    """Stable hash of facts meaning: equal for two reports that differ only in time."""
    current = semantic_facts(facts)
    raw = "\n".join(f"{fid}\t{_meaning(current[fid])}" for fid in sorted(current))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def coverage_signature(coverage: Iterable[NodeCoverage]) -> dict[str, str]:
    """Freshness word per node, without ages and timestamps."""
    return {nc.node_id: nc.status.value for nc in coverage}


def _pair_key(fact: Fact) -> tuple[Any, ...]:
    """Loose identity: two versions of one thing whose fact IDs differ."""
    attrs = fact.attributes
    if fact.fact_type == FactType.OPEN_PORT:
        return (fact.fact_type, fact.node_id, attrs.get("port"))
    if fact.fact_type == FactType.SSH_KEY_TRUST:
        return (fact.fact_type, fact.node_id, attrs.get("target_user"), attrs.get("key_id"))
    return (fact.fact_type, fact.node_id, fact.id)


def _change(kind: ChangeKind, fact: Fact, subject: str | None = None) -> RoundChange:
    return RoundChange(
        kind=kind,
        node_id=fact.node_id,
        fact_type=fact.fact_type,
        fact_id=fact.id,
        subject=subject or fact.subject,
        source=fact.source,
    )


def _group_reachability(
    items: Sequence[tuple[ChangeKind, Fact]],
) -> list[RoundChange]:
    """One opened port changes a probe on every neighbour: show it as one line."""
    groups: dict[tuple[str, int, str, str], list[tuple[ChangeKind, Fact]]] = {}
    for kind, fact in items:
        attrs = fact.attributes
        if kind == "removed":
            state = "больше не проверяется"
        elif attrs.get("reachable") is True:
            state = "теперь доступен"
        else:
            state = "теперь недоступен"
        target = fact.target_node_id or str(attrs.get("target_node", ""))
        key = (target, int(attrs.get("port", 0)), str(attrs.get("network", "")), state)
        groups.setdefault(key, []).append((kind, fact))

    changes: list[RoundChange] = []
    for (target, port, network, state), members in sorted(groups.items()):
        members.sort(key=lambda item: item[1].node_id)
        kinds = {kind for kind, _ in members}
        merged: ChangeKind = kinds.pop() if len(kinds) == 1 else "changed"
        sources = ", ".join(dict.fromkeys(f.node_id for _, f in members))
        first = members[0][1]
        changes.append(
            RoundChange(
                kind=merged,
                node_id=target or first.node_id,
                fact_type=FactType.NETWORK_REACHABILITY,
                fact_id=first.id,
                subject=f"Порт {target}:{port} в сети {network} {state} с узлов: {sources}",
                source=first.source,
            )
        )
    return changes


def diff_facts(before: Iterable[Fact], after: Iterable[Fact]) -> FactsDiff:
    """Compare two observations by meaning and group consequences of one action together."""
    old: Mapping[str, Fact] = semantic_facts(before)
    new: Mapping[str, Fact] = semantic_facts(after)

    added = {fid: new[fid] for fid in new.keys() - old.keys()}
    removed = {fid: old[fid] for fid in old.keys() - new.keys()}
    changed = {
        fid: new[fid] for fid in old.keys() & new.keys() if _meaning(old[fid]) != _meaning(new[fid])
    }
    touched = {**added, **removed, **changed}
    if not touched:
        return FactsDiff()

    reach: list[tuple[ChangeKind, Fact]] = []
    direct: list[RoundChange] = []

    removed_by_key: dict[tuple[Any, ...], list[str]] = {}
    for fid in sorted(removed):
        removed_by_key.setdefault(_pair_key(removed[fid]), []).append(fid)
    paired: set[str] = set()

    for fid in sorted(added):
        fact = added[fid]
        if fact.fact_type == FactType.NETWORK_REACHABILITY:
            reach.append(("added", fact))
            continue
        previous = fact.supersedes_fact_id if fact.supersedes_fact_id in removed else None
        candidates = removed_by_key.get(_pair_key(fact), [])
        if previous is None and candidates:
            previous = candidates.pop(0)
        if previous is not None:
            paired.add(previous)
        direct.append(_change("changed" if previous is not None else "added", fact))
    for fid in sorted(changed):
        fact = changed[fid]
        if fact.fact_type == FactType.NETWORK_REACHABILITY:
            reach.append(("changed", fact))
        else:
            direct.append(_change("changed", fact))
    for fid in sorted(removed.keys() - paired):
        fact = removed[fid]
        if fact.fact_type == FactType.NETWORK_REACHABILITY:
            reach.append(("removed", fact))
        else:
            direct.append(_change("removed", fact))

    direct.sort(key=lambda c: (c.source != FactSource.MANUAL, c.node_id, c.fact_type, c.fact_id))
    return FactsDiff(
        changes=[*direct, *_group_reachability(reach)],
        fact_ids=sorted(touched),
        sources=frozenset(f.source for f in touched.values()),
    )


__all__ = [
    "FactsDiff",
    "coverage_signature",
    "diff_facts",
    "facts_fingerprint",
    "semantic_facts",
]
