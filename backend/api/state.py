"""Shared runtime state of the API service."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from backend.api.actions import ActionService
from backend.api.decoys import DecoyWatch
from backend.api.live import LiveTracker
from backend.api.ops_runner import OperationsRunnerProtocol
from backend.api.security import OperatorGate, ProxyTrust
from backend.api.settings import ApiSettings
from backend.contracts import CatalogConfig, InventoryConfig, WeightsConfig
from backend.snapshots import Database


@dataclass
class AppState:
    """Runtime state attached to `app.state.ctx`.

    Lock order: `check_lock` or `auto_lock` first, then `round_lock`, then the database lock.
    """

    inventory: InventoryConfig
    weights: WeightsConfig
    catalog: CatalogConfig
    db: Database
    ops_runner: OperationsRunnerProtocol
    settings: ApiSettings = field(default_factory=ApiSettings)
    executor: ThreadPoolExecutor = field(
        default_factory=lambda: ThreadPoolExecutor(max_workers=8, thread_name_prefix="check-worker")
    )
    check_lock: threading.Lock = field(default_factory=threading.Lock)
    check_seq_lock: threading.Lock = field(default_factory=threading.Lock)
    check_seq: int = 0
    check_sequences: dict[str, int] = field(default_factory=dict)
    running_checks: set[str] = field(default_factory=set)
    round_lock: threading.RLock = field(default_factory=threading.RLock)
    auto_lock: threading.Lock = field(default_factory=threading.Lock)
    stopping: threading.Event = field(default_factory=threading.Event)
    started_monotonic: float = field(default_factory=time.monotonic)
    # Reports arrival: checks waiting for fresh data sleep on this condition.
    reports_arrived: threading.Condition = field(default_factory=threading.Condition)
    reports_version: int = 0
    waiting_checks: dict[str, datetime] = field(default_factory=dict)
    hinted_probes: dict[str, set[tuple[str, int, str]]] = field(default_factory=dict)
    last_auto_check_at: float | None = None
    last_auto_trigger: object = None
    live: LiveTracker = field(init=False)
    gate: OperatorGate = field(init=False)
    proxies: ProxyTrust = field(init=False)
    actions: ActionService = field(init=False)
    decoys: DecoyWatch = field(init=False)

    def __post_init__(self) -> None:
        self.live = LiveTracker(self.db, self.inventory, self.weights)
        self.decoys = DecoyWatch(self.db, self.inventory)
        self.gate = OperatorGate(self.settings.operator_code)
        self.proxies = ProxyTrust(self.settings.trusted_proxies)
        # Commands from the screen need node tokens and an operator code. OPERATOR_OPEN lifts the
        # code on purpose; a code that was simply forgotten keeps the commands off.
        self.actions = ActionService(
            self.db,
            self.inventory,
            self.catalog,
            enabled=self.settings.ui_actions
            and (self.gate.required or self.settings.operator_open)
            and self.settings.agent_tokens is not None,
        )

    @property
    def report_wait_sec(self) -> float:
        """How long a check waits for new reports; 0 turns waiting off."""
        if self.settings.report_wait_sec is not None:
            return self.settings.report_wait_sec
        return float(self.inventory.timing.report_interval_sec + 5)

    @property
    def auto_check_grace_sec(self) -> float:
        """Pause after startup during which silent nodes are not news yet."""
        if self.settings.auto_check_grace_sec is not None:
            return self.settings.auto_check_grace_sec
        return float(self.inventory.timing.report_interval_sec + 5)

    def notify_report(self) -> None:
        """Wake checks that wait for fresh agent reports."""
        with self.reports_arrived:
            self.reports_version += 1
            self.reports_arrived.notify_all()


__all__ = ["AppState"]
