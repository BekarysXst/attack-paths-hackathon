"""SQLite snapshot, manual fact, check, and round persistence package."""

from backend.snapshots.clock import current_clock_id
from backend.snapshots.db import (
    DEFAULT_MIGRATIONS_PATH,
    AgentReportHead,
    Database,
    DatabaseError,
    ImmutableRecordError,
    OperationsRecord,
    RecordNotFoundError,
    StoredAgentReport,
)
from backend.snapshots.diff import (
    FactsDiff,
    coverage_signature,
    diff_facts,
    facts_fingerprint,
)
from backend.snapshots.facts import ManualFactsService
from backend.snapshots.service import (
    SnapshotService,
    build_probe_targets,
    nodes_with_fresh_reports,
    observe_coverage,
)

__all__ = [
    "DEFAULT_MIGRATIONS_PATH",
    "AgentReportHead",
    "Database",
    "DatabaseError",
    "FactsDiff",
    "ImmutableRecordError",
    "ManualFactsService",
    "OperationsRecord",
    "RecordNotFoundError",
    "SnapshotService",
    "StoredAgentReport",
    "build_probe_targets",
    "coverage_signature",
    "current_clock_id",
    "diff_facts",
    "facts_fingerprint",
    "nodes_with_fresh_reports",
    "observe_coverage",
]
