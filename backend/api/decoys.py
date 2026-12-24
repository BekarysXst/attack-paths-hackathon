"""Decoy keys: who planted them, and every attempt to use or copy one.

A decoy opens nothing, so nobody has a reason to touch it. Any use is an alarm. Nodes report only
fingerprints of keys that sshd rejected; the key itself never leaves its node.
"""

from __future__ import annotations

import hashlib
import ipaddress
import threading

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


class _Stored(StrictModel):
    """Everything the service remembers between restarts."""

    decoys: dict[str, str] = Field(default_factory=dict)  # key fingerprint -> its node
    planted: dict[str, str] = Field(default_factory=dict)  # node -> key lying there now
    seen_counts: dict[str, int] = Field(default_factory=dict)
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
            before = self._stored.model_dump_json()
            node = report.node_id
            planted = [i.key_id for i in report.public_key_identities if i.origin == "decoy"]
            if planted:
                if self._stored.planted.get(node) != planted[0]:
                    self._forget(node)
                self._stored.planted[node] = planted[0]
                self._stored.decoys[planted[0]] = node
            else:
                self._stored.planted.pop(node, None)
            for item in report.public_key_identities:
                home = self._stored.decoys.get(item.key_id)
                if home is not None and home != node and item.origin != "decoy":
                    self._raise("copied", item.key_id, node, None, item.user, hits=0)
            for rejected in report.rejected_keys:
                if rejected.key_id not in self._stored.decoys:
                    continue
                source_ip = str(rejected.source_ip)
                counter = f"{node}|{source_ip}|{rejected.user}|{rejected.key_id}"
                known = self._stored.seen_counts.get(counter, 0)
                # A smaller number means the node was recreated and its journal began anew.
                new = rejected.count - known if rejected.count >= known else rejected.count
                self._stored.seen_counts[counter] = rejected.count
                if new > 0:
                    self._raise("used", rejected.key_id, node, source_ip, rejected.user, hits=new)
            after = self._stored.model_dump_json()
            if after != before:
                self._db.save_decoys(after)

    def _forget(self, node: str) -> None:
        """A new decoy on the node starts a new history."""
        old = {key for key, home in self._stored.decoys.items() if home == node}
        for key in old:
            del self._stored.decoys[key]
        self._stored.alarms = {
            k: a for k, a in self._stored.alarms.items() if a.decoy_node_id != node
        }
        self._stored.seen_counts = {
            k: n for k, n in self._stored.seen_counts.items() if k.rsplit("|", 1)[1] not in old
        }

    def _raise(
        self, kind: str, key_id: str, node: str, source_ip: str | None, user: str, *, hits: int
    ) -> None:
        raw = f"{kind}|{key_id}|{node}|{source_ip}|{user}"
        alarm_id = f"alarm-{hashlib.sha256(raw.encode()).hexdigest()[:12]}"
        now = utc_now()
        known = self._stored.alarms.get(alarm_id)
        if known is not None:
            if hits:
                self._stored.alarms[alarm_id] = known.model_copy(
                    update={"last_at": now, "attempts": known.attempts + hits}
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
