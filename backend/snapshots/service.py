"""Agent report ingestion and immutable point-in-time snapshot assembly service."""

from __future__ import annotations

import uuid
from datetime import datetime

from backend.contracts import (
    AgentNodeReport,
    AgentReportAckResponse,
    Fact,
    FactStatus,
    InventoryConfig,
    NodeCoverage,
    NodeCoverageStatus,
    Snapshot,
    SnapshotCompleteness,
    WeightsConfig,
    utc_now,
)
from backend.snapshots.db import Database
from backend.snapshots.facts import (
    agent_report_to_facts as _agent_report_to_facts,
)
from backend.snapshots.facts import (
    detect_fact_conflicts,
    ensure_utc,
    evaluate_manual_fact_status,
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
            raise ValueError(
                f"Неизвестный узел '{report.node_id}' не зарегистрирован в инвентаре стенда"
            )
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
        stored = db.save_agent_report(report, received_at=received_at)
        facts = _agent_report_to_facts(report, fresh=True)
        return AgentReportAckResponse(
            accepted=True,
            node_id=report.node_id,
            received_at=stored.received_at,
            facts_recorded=len(facts),
        )

    @staticmethod
    def agent_report_to_facts(report: AgentNodeReport, *, fresh: bool) -> list[Fact]:
        """Convert an AgentNodeReport into deterministic Fact records compatible with the model."""
        return _agent_report_to_facts(report, fresh=fresh)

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
        """Assemble node coverage, auto/manual facts, and conflicts into an immutable Snapshot."""
        goal = inventory.goal_map().get(goal_id)
        if goal is None:
            raise ValueError(f"Неизвестная цель '{goal_id}' отсутствует в инвентаре стенда")

        ts_now = ensure_utc(now) if now is not None else utc_now()
        ts_started = ensure_utc(started_at) if started_at is not None else ts_now
        ts_completed = ts_now if ts_now >= ts_started else ts_started

        expected_nodes_count = len(inventory.nodes)
        stale_after_sec = inventory.timing.stale_after_sec

        with db.transaction():
            latest_reports = db.get_latest_agent_reports()
            manual_facts_version = db.get_manual_facts_version()
            raw_manual_facts = db.list_manual_facts()

            node_coverage: list[NodeCoverage] = []
            missing_reasons: list[str] = []
            auto_facts: list[Fact] = []

            for node in inventory.nodes:
                stored = latest_reports.get(node.id)
                if stored is None:
                    node_coverage.append(
                        NodeCoverage(
                            node_id=node.id,
                            status=NodeCoverageStatus.MISSING,
                            last_report_at=None,
                            age_seconds=None,
                            mgmt_isolation_ok=True,
                        )
                    )
                    missing_reasons.append(f"Узел {node.id} не прислал ни одного отчёта")
                    continue

                age_seconds = max(0.0, (ts_now - stored.received_at).total_seconds())
                is_stale = age_seconds > stale_after_sec
                cov_status = NodeCoverageStatus.STALE if is_stale else NodeCoverageStatus.FRESH
                node_coverage.append(
                    NodeCoverage(
                        node_id=node.id,
                        status=cov_status,
                        last_report_at=stored.received_at,
                        age_seconds=round(age_seconds, 3),
                        mgmt_isolation_ok=stored.mgmt_isolation_ok,
                    )
                )
                if is_stale:
                    missing_reasons.append(
                        f"Данные узла {node.id} устарели ({age_seconds:.1f}с > {stale_after_sec}с)"
                    )
                auto_facts.extend(_agent_report_to_facts(stored.report, fresh=not is_stale))

            fresh_nodes = [
                nc for nc in node_coverage if nc.status == NodeCoverageStatus.FRESH
            ]
            observed_nodes_count = len(fresh_nodes)

            has_missing = any(nc.status == NodeCoverageStatus.MISSING for nc in node_coverage)
            has_stale = any(nc.status == NodeCoverageStatus.STALE for nc in node_coverage)
            if has_missing:
                completeness = SnapshotCompleteness.INCOMPLETE
            elif has_stale:
                completeness = SnapshotCompleteness.STALE
            else:
                completeness = SnapshotCompleteness.COMPLETE

            mgmt_isolation_ok = all(nc.mgmt_isolation_ok for nc in fresh_nodes)

            snapshot_manual_facts: list[Fact] = []
            for mf in raw_manual_facts:
                evaluated = evaluate_manual_fact_status(mf, now=ts_now)
                if evaluated.status in (FactStatus.ACTIVE, FactStatus.EXPIRED):
                    snapshot_manual_facts.append(evaluated)

            updated_auto, updated_manual, fact_conflicts = detect_fact_conflicts(
                auto_facts,
                snapshot_manual_facts,
            )

            snapshot = Snapshot(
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
                expected_nodes_count=expected_nodes_count,
                observed_nodes_count=observed_nodes_count,
                completeness=completeness,
                missing_reasons=missing_reasons,
                mgmt_isolation_ok=mgmt_isolation_ok,
                node_coverage=node_coverage,
                facts=[*updated_auto, *updated_manual],
                fact_conflicts=fact_conflicts,
            )
            return db.save_snapshot(snapshot)


__all__ = ["SnapshotService"]
