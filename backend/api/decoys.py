"""Decoy keys: who planted them, and every attempt to use or copy one.

A decoy opens nothing, so nobody has a reason to touch it. Any use is an alarm. Nodes report only
fingerprints of keys that sshd rejected; the key itself never leaves its node.
"""

from __future__ import annotations

import hashlib
import ipaddress
import threading
from datetime import datetime, timedelta

from pydantic import Field

from backend.contracts import (
    AgentNodeReport,
    DecoyAlarm,
    DecoyState,
    InventoryConfig,
    StrictModel,
    utc_now,
)
from backend.snapshots import Database

_MAX_ALARMS = 50
_MAX_NAMES = 5  # different login names from one address shown separately
_LATE = timedelta(seconds=15)  # a longer step back means the clock of the node was changed


class _Stored(StrictModel):
    """Everything the service remembers between restarts."""

    decoys: dict[str, str] = Field(default_factory=dict)  # key fingerprint -> its node
    planted: dict[str, str] = Field(default_factory=dict)  # node -> key lying there now
    copies: dict[str, list[str]] = Field(default_factory=dict)  # node -> stolen keys lying there
    seen_counts: dict[str, int] = Field(default_factory=dict)
    reported: dict[str, datetime] = Field(default_factory=dict)  # node -> time of its last report
    alarms: dict[str, DecoyAlarm] = Field(default_factory=dict)


class DecoyWatch:
    """Matches rejected and copied keys against the planted decoys."""

    def __init__(self, db: Database, inventory: InventoryConfig) -> None:
        self._db = db
        self._lock = threading.Lock()
        self._loaded: _Stored | None = None
        self._node_by_ip = {
            ipaddress.ip_address(address): node.id
            for node in inventory.nodes
            for address in node.addresses.values()
        }

    @property
    def _stored(self) -> _Stored:
        """Read on first use: the service is built before the database schema exists."""
        if self._loaded is None:
            raw = self._db.load_decoys()
            self._loaded = _Stored.model_validate_json(raw) if raw else _Stored()
        return self._loaded

    def state(self) -> DecoyState:
        """Planted decoys and alarms, newest first."""
        with self._lock:
            alarms = sorted(self._stored.alarms.values(), key=lambda a: a.last_at, reverse=True)
            return DecoyState(planted_node_ids=sorted(self._stored.planted), alarms=alarms)

    def observe(self, report: AgentNodeReport) -> None:
        """Take one accepted report into account."""
        with self._lock:
            node, stored = report.node_id, self._stored
            last = stored.reported.get(node)
            if last is not None and timedelta(0) < last - report.reported_at <= _LATE:
                return  # overtaken by a newer report, its counters are already in
            before = stored.model_dump_json(exclude={"reported"})
            stored.reported[node] = report.reported_at
            self._see_planted(report)
            self._see_copies(report)
            self._see_rejected(report)
            if stored.model_dump_json(exclude={"reported"}) != before:
                self._db.save_decoys(stored.model_dump_json())

    def _see_planted(self, report: AgentNodeReport) -> None:
        node, stored = report.node_id, self._stored
        own = [
            i.key_id
            for i in report.public_key_identities
            if i.origin == "decoy" and self._home_for(i.key_id, node) == node
        ]
        if not own:
            stored.planted.pop(node, None)
            return
        for key_id in own:
            if key_id not in stored.decoys:
                # A new decoy starts a new history. The old key stays known: if it was stolen,
                # its use is still an alarm.
                stored.alarms = {k: a for k, a in stored.alarms.items() if a.decoy_node_id != node}
                stored.decoys[key_id] = node
        if stored.planted.get(node) not in own:
            stored.planted[node] = own[-1]

    def _home_for(self, key_id: str, node: str) -> str | None:
        """Node the decoy belongs to; None when a working key is declared a decoy."""
        home = self._stored.decoys.get(key_id)
        if home is not None:
            return home
        for other, latest in self._db.get_latest_agent_reports().items():
            issued = other != node and any(
                i.key_id == key_id and i.origin == "lab_label"
                for i in latest.report.public_key_identities
            )
            if issued or any(k.key_id == key_id for k in latest.report.authorized_keys):
                return None
        return node

    def _see_copies(self, report: AgentNodeReport) -> None:
        node, stored = report.node_id, self._stored
        copies = {
            i.key_id: i.user
            for i in report.public_key_identities
            if stored.decoys.get(i.key_id, node) != node
        }
        for key_id, user in copies.items():
            if key_id not in stored.copies.get(node, []):
                self._raise("copied", key_id, node, None, user, hits=0)
        stored.copies[node] = sorted(copies)

    def _see_rejected(self, report: AgentNodeReport) -> None:
        node, stored = report.node_id, self._stored
        counts = {
            f"{node}|{r.source_ip}|{r.user}|{r.key_id}": r
            for r in report.rejected_keys
            if r.key_id in stored.decoys
        }
        # A journal never forgets by itself: a missing or smaller number means it began anew.
        stored.seen_counts = {
            c: n for c, n in stored.seen_counts.items() if c in counts or c.split("|")[0] != node
        }
        for counter, rejected in counts.items():
            known = stored.seen_counts.get(counter, 0)
            new = rejected.count - known if rejected.count >= known else rejected.count
            stored.seen_counts[counter] = rejected.count
            if new > 0:
                source_ip = str(rejected.source_ip)
                self._raise("used", rejected.key_id, node, source_ip, rejected.user, hits=new)

    def _raise(
        self, kind: str, key_id: str, node: str, source_ip: str | None, user: str, *, hits: int
    ) -> None:
        def id_for(name: str) -> str:
            raw = f"{kind}|{key_id}|{node}|{source_ip}|{name}"
            return f"alarm-{hashlib.sha256(raw.encode()).hexdigest()[:12]}"

        alarm_id = id_for(user)
        if alarm_id not in self._stored.alarms:
            same_source = [
                a
                for a in self._stored.alarms.values()
                if (a.kind, a.decoy_node_id, a.seen_node_id, a.source_ip)
                == (kind, self._stored.decoys[key_id], node, source_ip)
            ]
            if len(same_source) >= _MAX_NAMES:
                user, alarm_id = "?", id_for("?")  # guessing names: one line for the rest
        now = utc_now()
        known = self._stored.alarms.get(alarm_id)
        if known is not None:
            # A repeated copy counts as well: the screen shows an alarm again when it grows.
            self._stored.alarms[alarm_id] = known.model_copy(
                update={"last_at": now, "attempts": known.attempts + max(hits, 1)}
            )
            return
        source = self._node_by_ip.get(ipaddress.ip_address(source_ip)) if source_ip else None
        self._stored.alarms[alarm_id] = DecoyAlarm(
            id=alarm_id,
            kind="used" if kind == "used" else "copied",
            decoy_node_id=self._stored.decoys[key_id],
            seen_node_id=node,
            source_node_id=source,
            source_ip=source_ip,
            user=user,
            attempts=hits,
            first_at=now,
            last_at=now,
        )
        if len(self._stored.alarms) > _MAX_ALARMS:
            oldest = min(self._stored.alarms.values(), key=lambda a: a.last_at)
            del self._stored.alarms[oldest.id]


__all__ = ["DecoyWatch"]
