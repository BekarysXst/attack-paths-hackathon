"""Agent report ingestion and immutable point-in-time snapshot assembly service."""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Collection, Mapping
from datetime import datetime, timedelta
from ipaddress import IPv4Network

from backend.contracts import (
    AgentNodeReport,
    AgentReportAckResponse,
    Fact,
    FactStatus,
    FactType,
    InventoryConfig,
    NodeCoverage,
    NodeCoverageStatus,
    ProbeTarget,
    Snapshot,
    SnapshotCompleteness,
    WeightsConfig,
    utc_now,
)
from backend.snapshots.db import AgentReportHead, Database, StoredAgentReport
from backend.snapshots.diff import facts_fingerprint
from backend.snapshots.facts import (
    agent_report_to_facts as _agent_report_to_facts,
)
from backend.snapshots.facts import (
    detect_fact_conflicts,
    ensure_utc,
    evaluate_manual_fact_status,
)

# Agents share the host clock. A larger gap between "collected" and "received" means the agent
# clock cannot be trusted, and freshness falls back to server-side reception times.
_MAX_CLOCK_LEAD = timedelta(seconds=2)
_MAX_REPORT_LAG = timedelta(seconds=8)
_UNTRUSTED_CLOCK_MIN_DELAY = timedelta(seconds=5)
_MAX_PROBE_TARGETS = 64
# After this long a report is accepted whatever its date, so a clock set back cannot mute a node.
_LATE_REPORT_WINDOW = timedelta(seconds=15)


def nodes_with_fresh_reports(
    heads: Collection[AgentReportHead],
    *,
    since: datetime,
) -> set[str]:
    """Nodes whose data was certainly collected after `since`.

    `reported_at` is the agent clock at collection, `received_at` is the server clock. With a sane
    agent clock both must be later than `since`. With a skewed clock a report proves itself when
    it is the second one received after `since` or arrived at least 5 s later (collection takes
    less), so an agent with a wrong clock delays a check but cannot block it.
    """
    start = ensure_utc(since)
    fresh: set[str] = set()
    seen: set[str] = set()
    for head in sorted(heads, key=lambda h: (h.received_at, h.id)):
        if head.received_at <= start:
            continue
        lag = head.received_at - head.reported_at
        clock_ok = -_MAX_CLOCK_LEAD <= lag <= _MAX_REPORT_LAG
        if (
            (clock_ok and head.reported_at > start)
            or head.node_id in seen
            or (not clock_ok and head.received_at - start >= _UNTRUSTED_CLOCK_MIN_DELAY)
        ):
            fresh.add(head.node_id)
        seen.add(head.node_id)
    return fresh


def _is_late(
    previous: AgentReportHead | None, reported_at: datetime, received_at: datetime
) -> bool:
    """True for a report collected before the one we already have, delivered after it."""
    return (
        previous is not None
        and ensure_utc(reported_at) < previous.reported_at
        and previous.reported_at - previous.received_at <= _MAX_CLOCK_LEAD
        and received_at - previous.received_at <= _LATE_REPORT_WINDOW
    )


def observe_coverage(
    inventory: InventoryConfig,
    reports: Mapping[str, AgentReportHead] | Mapping[str, StoredAgentReport],
    *,
    now: datetime,
    answered: Collection[str] | None = None,
) -> list[NodeCoverage]:
    """Freshness of every inventory node; `answered` limits fresh nodes for a waiting check."""
    coverage: list[NodeCoverage] = []
    for node in inventory.nodes:
        head = reports.get(node.id)
        if head is None:
            coverage.append(NodeCoverage(node_id=node.id, status=NodeCoverageStatus.MISSING))
            continue
        age_seconds = max(0.0, (now - head.received_at).total_seconds())
        is_stale = age_seconds > inventory.timing.stale_after_sec or (
            answered is not None and node.id not in answered
        )
        coverage.append(
            NodeCoverage(
                node_id=node.id,
                status=NodeCoverageStatus.STALE if is_stale else NodeCoverageStatus.FRESH,
                last_report_at=head.received_at,
                age_seconds=round(age_seconds, 3),
                mgmt_isolation_ok=head.mgmt_isolation_ok,
            )
        )
    return coverage


def _missing_reason(coverage: NodeCoverage, stale_after_sec: int) -> str | None:
    if coverage.status == NodeCoverageStatus.FRESH:
        return None
    if coverage.age_seconds is None:
        return f"Узел {coverage.node_id} не прислал ни одного отчёта"
    if coverage.age_seconds > stale_after_sec:
        return (
            f"Данные узла {coverage.node_id} устарели "
            f"({coverage.age_seconds:.1f}с > {stale_after_sec}с)"
        )
    return (
        f"Узел {coverage.node_id} не прислал новый отчёт за время проверки: "
        "его данные собраны до её начала"
    )


def build_probe_targets(
    inventory: InventoryConfig,
    latest_reports: dict[str, StoredAgentReport],
    node_id: str,
) -> list[ProbeTarget]:
    """Listening ports of other nodes in application networks shared with `node_id`.

    SSH and the ports of working services go first and every neighbour has its own share of the
    limit, so a node with hundreds of open ports does not push out the SSH port of another one.
    """
    node_map = inventory.node_map()
    model_nets = {net.id for net in inventory.networks if net.included_in_model}
    own_nets = set(node_map[node_id].app_networks) & model_nets
    if node_id in latest_reports:
        own_nets |= set(latest_reports[node_id].report.app_addresses)
    targets: dict[tuple[str, int], str] = {}
    shared: dict[tuple[str, int], set[str]] = {}
    for peer_id, stored in latest_reports.items():
        if peer_id == node_id or peer_id not in node_map:
            continue
        for fact in _agent_report_to_facts(stored.report, fresh=True):
            if fact.fact_type != FactType.OPEN_PORT:
                continue
            common = own_nets & set(fact.attributes["zones"])
            if common:
                key = (peer_id, int(fact.attributes["port"]))
                targets.setdefault(key, str(fact.attributes["service"]))
                shared.setdefault(key, set()).update(common)
    needed = {(f.to_node, f.port) for op in inventory.working_operations for f in op.required_flows}

    def order(target: tuple[tuple[str, int], str]) -> tuple[int, str, int]:
        (peer, port), service = target
        rank = 0 if service == "ssh" else 1 if (peer, port) in needed else 2
        return rank, peer, port

    share = _MAX_PROBE_TARGETS // max(1, len({peer for peer, _ in targets}))
    taken: Counter[str] = Counter()
    first: list[ProbeTarget] = []
    rest: list[ProbeTarget] = []
    for (peer, port), service in sorted(targets.items(), key=order):
        taken[peer] += 1
        chosen = first if taken[peer] <= share else rest
        known = latest_reports[peer].report.app_addresses
        addresses = {net: str(known[net]) for net in sorted(shared[peer, port]) if net in known}
        chosen.append(ProbeTarget(node_id=peer, port=port, service=service, addresses=addresses))
    return (first + rest)[:_MAX_PROBE_TARGETS]


def _drop_unknown_places(report: AgentNodeReport, inventory: InventoryConfig) -> AgentNodeReport:
    """Ignore zones, networks and peers outside the inventory: the lab has fixed borders."""
    node_ids = {n.id for n in inventory.nodes}
    nets = {net.id: IPv4Network(net.cidr) for net in inventory.networks if net.included_in_model}
    return report.model_copy(
        update={
            "app_addresses": {
                net: address
                for net, address in report.app_addresses.items()
                if net in nets and address in nets[net]
            },
            "listening_services": [
                svc.model_copy(update={"zones": [z for z in svc.zones if z in nets]})
                for svc in report.listening_services
            ],
            "peer_reachability": [
                p
                for p in report.peer_reachability
                if p.target_node in node_ids and p.network in nets
            ],
        }
    )


class SnapshotService:
    """Service for validating agent reports and building immutable lab snapshots."""

    @staticmethod
    def ingest_agent_report(
        db: Database,
        inventory: InventoryConfig,
        report: AgentNodeReport,
        *,
        agent_id_header: str | None = None,
        now: datetime | None = None,
    ) -> AgentReportAckResponse:
        """Accept a push report only from a registered inventory node with matching agent_id."""
        node_spec = inventory.node_map().get(report.node_id)
        if node_spec is None:
            raise ValueError("Неизвестный узел не зарегистрирован в инвентаре стенда")
        if report.agent_id != node_spec.agent_id:
            raise ValueError(
                f"Поле agent_id не соответствует зарегистрированному агенту узла '{report.node_id}'"
            )
        if agent_id_header is not None and agent_id_header != node_spec.agent_id:
            raise ValueError(
                "Заголовок агента не соответствует зарегистрированному агенту узла "
                f"'{report.node_id}'"
            )

        received_at = ensure_utc(now) if now is not None else utc_now()
        known_report = _drop_unknown_places(report, inventory)
        with db.transaction():
            previous = db.get_latest_report_heads().get(report.node_id)
            accepted = not _is_late(previous, report.reported_at, received_at)
            if accepted:
                db.save_agent_report(known_report, received_at=received_at)
        facts = _agent_report_to_facts(known_report, fresh=True) if accepted else []
        return AgentReportAckResponse(
            accepted=accepted,
            node_id=report.node_id,
            received_at=received_at,
            facts_recorded=len(facts),
            probe_targets=build_probe_targets(
                inventory, db.get_latest_agent_reports(), report.node_id
            ),
        )

    @staticmethod
    def agent_report_to_facts(report: AgentNodeReport, *, fresh: bool) -> list[Fact]:
        """Convert an AgentNodeReport into deterministic Fact records compatible with the model."""
        return _agent_report_to_facts(report, fresh=fresh)

    @staticmethod
    def build_snapshot(
        db: Database,
        inventory: InventoryConfig,
        weights: WeightsConfig,
        *,
        goal_id: str = "db_any",
        started_at: datetime | None = None,
        now: datetime | None = None,
        reports_required_since: datetime | None = None,
    ) -> Snapshot:
        """Assemble node coverage, auto/manual facts, and conflicts without saving anything.

        With `reports_required_since` a node counts as fresh only if its data was collected after
        that moment; otherwise it is stale for this snapshot, whatever its age.
        """
        goal = inventory.goal_map().get(goal_id)
        if goal is None:
            raise ValueError("Неизвестная цель отсутствует в инвентаре стенда")

        ts_now = ensure_utc(now) if now is not None else utc_now()
        ts_started = ensure_utc(started_at) if started_at is not None else ts_now
        ts_completed = ts_now if ts_now >= ts_started else ts_started

        with db.connect():
            latest_reports = db.get_latest_agent_reports()
            manual_facts_version = db.get_manual_facts_version()
            raw_manual_facts = db.list_manual_facts()
            answered = (
                nodes_with_fresh_reports(
                    db.list_report_heads_since(reports_required_since),
                    since=reports_required_since,
                )
                if reports_required_since is not None
                else None
            )

        node_coverage = observe_coverage(inventory, latest_reports, now=ts_now, answered=answered)
        missing_reasons = [
            reason
            for nc in node_coverage
            if (reason := _missing_reason(nc, inventory.timing.stale_after_sec)) is not None
        ]
        node_map = inventory.node_map()
        auto_facts: list[Fact] = []
        for nc in node_coverage:
            stored = latest_reports.get(nc.node_id)
            if stored is not None:
                auto_facts.extend(
                    _agent_report_to_facts(
                        stored.report,
                        fresh=nc.status == NodeCoverageStatus.FRESH,
                        expected_accounts=node_map[nc.node_id].expected_accounts,
                    )
                )

        fresh_nodes = [nc for nc in node_coverage if nc.status == NodeCoverageStatus.FRESH]
        if any(nc.status == NodeCoverageStatus.MISSING for nc in node_coverage):
            completeness = SnapshotCompleteness.INCOMPLETE
        elif any(nc.status == NodeCoverageStatus.STALE for nc in node_coverage):
            completeness = SnapshotCompleteness.STALE
        else:
            completeness = SnapshotCompleteness.COMPLETE

        snapshot_manual_facts: list[Fact] = []
        for mf in raw_manual_facts:
            evaluated = evaluate_manual_fact_status(mf, now=ts_now)
            if evaluated.status in (FactStatus.ACTIVE, FactStatus.EXPIRED):
                snapshot_manual_facts.append(evaluated)

        updated_auto, updated_manual, fact_conflicts = detect_fact_conflicts(
            auto_facts,
            snapshot_manual_facts,
        )

        return Snapshot(
            id=f"snap-{ts_completed.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}",
            started_at=ts_started,
            completed_at=ts_completed,
            mode=inventory.lab.mode,
            inventory_version=inventory.inventory_version,
            rules_version=inventory.rules_version,
            weights_version=weights.weights_version,
            manual_facts_version=manual_facts_version,
            start_node=inventory.lab.start.node_id,
            start_privilege=inventory.lab.start.privilege,
            goal_id=goal.id,
            target_node=goal.target_node,
            access_level=goal.access_level,
            expected_nodes_count=len(inventory.nodes),
            observed_nodes_count=len(fresh_nodes),
            completeness=completeness,
            missing_reasons=missing_reasons,
            mgmt_isolation_ok=all(nc.mgmt_isolation_ok for nc in fresh_nodes),
            node_coverage=node_coverage,
            facts=[*updated_auto, *updated_manual],
            fact_conflicts=fact_conflicts,
        )

    @staticmethod
    def build_and_save_snapshot(
        db: Database,
        inventory: InventoryConfig,
        weights: WeightsConfig,
        *,
        goal_id: str = "db_any",
        started_at: datetime | None = None,
        now: datetime | None = None,
    ) -> Snapshot:
        """Assemble and persist an immutable Snapshot without a report."""
        with db.transaction():
            snapshot = SnapshotService.build_snapshot(
                db, inventory, weights, goal_id=goal_id, started_at=started_at, now=now
            )
            return db.save_snapshot(snapshot, facts_fingerprint=facts_fingerprint(snapshot.facts))


__all__ = ["SnapshotService", "build_probe_targets", "nodes_with_fresh_reports", "observe_coverage"]
