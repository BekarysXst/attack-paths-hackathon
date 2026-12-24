"""Cheap view of the lab as it is now, compared by meaning with a stored snapshot."""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass
from datetime import datetime

from backend.contracts import (
    Fact,
    FactStatus,
    InventoryConfig,
    LiveState,
    NodeCoverage,
    NodeCoverageStatus,
    WeightsConfig,
)
from backend.snapshots import (
    Database,
    FactsDiff,
    SnapshotService,
    coverage_signature,
    diff_facts,
    facts_fingerprint,
    observe_coverage,
)
from backend.snapshots.facts import evaluate_manual_fact_status


@dataclass(frozen=True, slots=True)
class CurrentState:
    """Facts and freshness observed at one moment.

    `revision` grows with every change of the lab, so a state that came back is a new one.
    """

    coverage: list[NodeCoverage]
    facts: list[Fact]
    fingerprint: str
    revision: int

    @property
    def all_fresh(self) -> bool:
        return all(nc.status == NodeCoverageStatus.FRESH for nc in self.coverage)

    @property
    def silent_nodes(self) -> list[str]:
        return [nc.node_id for nc in self.coverage if nc.status != NodeCoverageStatus.FRESH]

    @property
    def signature(self) -> tuple[str, tuple[tuple[str, str], ...]]:
        """Changes only when the lab changes, never because time passed."""
        return self.fingerprint, tuple(sorted(coverage_signature(self.coverage).items()))


@dataclass(frozen=True, slots=True)
class Drift:
    """Difference between a snapshot and the current state."""

    facts: FactsDiff
    freshness_changed_nodes: list[str]

    @property
    def changed(self) -> bool:
        return bool(self.facts.fact_ids or self.freshness_changed_nodes)

    @property
    def count(self) -> int:
        return len(self.facts.changes) + len(self.freshness_changed_nodes)


class LiveTracker:
    """Caches parsed reports and diffs: polling once a second must not re-parse the same data."""

    def __init__(self, db: Database, inventory: InventoryConfig, weights: WeightsConfig) -> None:
        self._db = db
        self._inventory = inventory
        self._weights = weights
        self._lock = threading.Lock()
        self._facts_key: tuple[object, ...] | None = None
        self._facts: list[Fact] = []
        self._fingerprint = ""
        self._facts_changed_at: float | None = None
        self._signature: object = None
        self._revision = 0
        self._drift_key: tuple[object, ...] | None = None
        self._drift: Drift | None = None

    def observe(self, now: datetime) -> CurrentState:
        """Return current facts and node freshness, reusing parsed facts when nothing arrived."""
        with self._lock:
            with self._db.connect():
                heads = self._db.get_latest_report_heads()
                manual = [
                    evaluate_manual_fact_status(f, now=now) for f in self._db.list_manual_facts()
                ]
                coverage = observe_coverage(self._inventory, heads, now=now)
                key: tuple[object, ...] = (
                    tuple(sorted((n, h.id) for n, h in heads.items())),
                    tuple(sorted(coverage_signature(coverage).items())),
                    self._db.get_manual_facts_version(),
                    tuple(f.id for f in manual if f.status == FactStatus.ACTIVE),
                )
                if key != self._facts_key:
                    snapshot = SnapshotService.build_snapshot(
                        self._db, self._inventory, self._weights, now=now
                    )
                    self._facts = snapshot.facts
                    fingerprint = facts_fingerprint(snapshot.facts)
                    if self._fingerprint and fingerprint != self._fingerprint:
                        self._facts_changed_at = time.monotonic()
                    self._fingerprint = fingerprint
                    self._facts_key = key
            signature = (self._fingerprint, tuple(sorted(coverage_signature(coverage).items())))
            if signature != self._signature:
                self._signature = signature
                self._revision += 1
            return CurrentState(
                coverage=coverage,
                facts=self._facts,
                fingerprint=self._fingerprint,
                revision=self._revision,
            )

    def settling_sec(self, quiet_sec: float) -> int:
        """Whole seconds left until the lab has been quiet for `quiet_sec`; 0 when it has.

        After a change other nodes notice its consequences one by one, up to 10 seconds later.
        """
        with self._lock:
            if self._facts_changed_at is None:
                return 0
            return max(0, math.ceil(quiet_sec - (time.monotonic() - self._facts_changed_at)))

    def drift_from(self, snapshot_id: str, current: CurrentState) -> Drift | None:
        """Compare the current state with a stored snapshot; None if it does not exist."""
        key: tuple[object, ...] = (snapshot_id, current.signature)
        with self._lock:
            if key == self._drift_key:
                return self._drift
        snapshot = self._db.get_snapshot(snapshot_id)
        if snapshot is None:
            return None
        before = coverage_signature(snapshot.node_coverage)
        after = coverage_signature(current.coverage)
        drift = Drift(
            facts=diff_facts(snapshot.facts, current.facts),
            freshness_changed_nodes=sorted(n for n in after if before.get(n) != after[n]),
        )
        with self._lock:
            self._drift_key, self._drift = key, drift
        return drift

    def live_state(self, now: datetime, latest_snapshot_id: str | None) -> LiveState:
        """Build the LiveState block of GET /lab."""
        current = self.observe(now)
        drift = (
            self.drift_from(latest_snapshot_id, current) if latest_snapshot_id is not None else None
        )
        return LiveState(
            server_time=now,
            fresh_nodes_count=len(current.coverage) - len(current.silent_nodes),
            expected_nodes_count=len(self._inventory.nodes),
            node_coverage=current.coverage,
            compared_snapshot_id=latest_snapshot_id if drift is not None else None,
            changed_since_snapshot=drift.changed if drift is not None else None,
            changes_count=drift.count if drift is not None else 0,
        )


__all__ = ["CurrentState", "Drift", "LiveTracker"]
