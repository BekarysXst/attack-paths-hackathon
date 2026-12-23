import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiClient, ApiError } from "../api/client";
import {
  CheckRun,
  JuryRound,
  LabSummaryResponse,
  Report,
  Role,
  Snapshot,
} from "../api/types";

export const DEFAULT_ACTIVE_POLL_MS = 1000;
export const DEFAULT_IDLE_POLL_MS = 5000;
export const DEFAULT_STALE_AFTER_SEC = 30;
export const REFRESHING_PREVIOUS_MESSAGE =
  "На экране предыдущий снимок, идёт обновление…";

export interface UseLabPollingResult {
  lab: LabSummaryResponse | null;
  report: Report | null;
  snapshots: Snapshot[];
  activeCheck: CheckRun | null;
  activeRound: JuryRound | null;
  selectedGoalId: string;
  role: Role;
  setRole: (role: Role) => void;
  selectGoal: (goalId: string) => void;
  triggerCheck: (
    goalIdOverride?: string,
    trigger?: "manual" | "round" | "verification"
  ) => Promise<CheckRun | null>;
  refreshNow: () => Promise<void>;
  isInitialLoading: boolean;
  isFetchingReport: boolean;
  isCheckRunning: boolean;
  isRefreshingPreviousVisible: boolean;
  refreshNotice: string | null;
  isStaleByClock: boolean;
  snapshotAgeSec: number | null;
  staleAfterSec: number;
  nowMs: number;
  error: string | null;
  clearError: () => void;
}

function makeIdempotencyKey(goalId: string): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `chk-${goalId}-${crypto.randomUUID()}`;
  }
  return `chk-${goalId}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function formatApiError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.details.length > 0) {
      const detailText = err.details
        .map((d) => (d.field ? `${d.field}: ${d.reason}` : d.reason))
        .join("; ");
      return `${err.message} (${detailText})`;
    }
    return err.message;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return "Не удалось получить данные от сервера";
}

export function useLabPolling(initialRole: Role = "operator"): UseLabPollingResult {
  const [role, setRoleState] = useState<Role>(initialRole);
  const [lab, setLab] = useState<LabSummaryResponse | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [activeCheck, setActiveCheck] = useState<CheckRun | null>(null);
  const [activeRound, setActiveRound] = useState<JuryRound | null>(null);
  const [selectedGoalId, setSelectedGoalId] = useState<string>("db_any");
  const [isInitialLoading, setIsInitialLoading] = useState<boolean>(true);
  const [isFetchingReport, setIsFetchingReport] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const roleRef = useRef<Role>(role);
  roleRef.current = role;

  const reportRef = useRef<Report | null>(report);
  reportRef.current = report;

  const selectedGoalRef = useRef<string>(selectedGoalId);
  selectedGoalRef.current = selectedGoalId;

  const goalInitializedRef = useRef<boolean>(false);
  const checkInFlightRef = useRef<boolean>(false);
  const loadedSnapshotIdRef = useRef<string | null>(null);

  const setRole = useCallback((nextRole: Role) => {
    apiClient.setRole(nextRole);
    setRoleState(nextRole);
  }, []);

  const clearError = useCallback(() => {
    setError(null);
  }, []);

  // Clock ticker (1s) for automatic staleness detection (SPEC 4) & round timer
  useEffect(() => {
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  // Load report for a snapshot without ever clearing the previous report (SPEC 7.2)
  const loadReportForSnapshot = useCallback(
    async (snapshotId: string, forceGoalCheck: boolean = false) => {
      if (!snapshotId) {
        return;
      }
      if (loadedSnapshotIdRef.current === snapshotId && reportRef.current !== null) {
        return;
      }

      setIsFetchingReport(true);
      try {
        const nextReport = await apiClient.getReport(snapshotId, { role: roleRef.current });
        const currentReport = reportRef.current;

        // Guard against late response of an older snapshot for the same goal (SPEC 4, T15)
        if (
          !forceGoalCheck &&
          currentReport !== null &&
          currentReport.snapshot.goal_id === nextReport.snapshot.goal_id
        ) {
          const currentCompleted = Date.parse(currentReport.snapshot.completed_at);
          const nextCompleted = Date.parse(nextReport.snapshot.completed_at);
          if (
            Number.isFinite(currentCompleted) &&
            Number.isFinite(nextCompleted) &&
            nextCompleted < currentCompleted
          ) {
            return;
          }
        }

        loadedSnapshotIdRef.current = nextReport.snapshot_id;
        setReport(nextReport);
        setError(null);
      } catch (err) {
        setError(formatApiError(err));
      } finally {
        setIsFetchingReport(false);
      }
    },
    []
  );

  // Refresh lab summary, snapshot list, and active round
  const refreshSummary = useCallback(async () => {
    try {
      const nextLab = await apiClient.getLab({ role: roleRef.current });
      setLab(nextLab);

      if (!goalInitializedRef.current && nextLab.goals.length > 0) {
        const defaultGoal = nextLab.goals.find((g) => g.is_default) ?? nextLab.goals[0];
        setSelectedGoalId(defaultGoal.id);
        selectedGoalRef.current = defaultGoal.id;
        goalInitializedRef.current = true;
      }

      // Fetch snapshots list (safe read-only call)
      try {
        const snapRes = await apiClient.listSnapshots({ role: roleRef.current });
        setSnapshots(snapRes.items);

        // Pick latest snapshot matching selected goal, or fallback to latest_snapshot_id
        const matchingGoalSnapshot = snapRes.items.find(
          (s) => s.goal_id === selectedGoalRef.current
        );
        const targetSnapshotId =
          matchingGoalSnapshot?.id ?? nextLab.latest_snapshot_id ?? null;

        if (targetSnapshotId && targetSnapshotId !== loadedSnapshotIdRef.current) {
          await loadReportForSnapshot(targetSnapshotId);
        }
      } catch {
        if (
          nextLab.latest_snapshot_id &&
          nextLab.latest_snapshot_id !== loadedSnapshotIdRef.current
        ) {
          await loadReportForSnapshot(nextLab.latest_snapshot_id);
        }
      }

      // Sync active jury round if present
      if (nextLab.active_round_id) {
        try {
          const roundData = await apiClient.getRound(nextLab.active_round_id, {
            role: roleRef.current,
          });
          setActiveRound(roundData);
        } catch {
          // Keep last known round state if transient read error
        }
      } else {
        setActiveRound((prev) =>
          prev && (prev.status === "running" || prev.status === "awaiting_render")
            ? null
            : prev
        );
      }

      setError(null);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setIsInitialLoading(false);
    }
  }, [loadReportForSnapshot]);

  // Initial fetch on mount
  useEffect(() => {
    void refreshSummary();
  }, [refreshSummary]);

  const triggerCheck = useCallback(
    async (
      goalIdOverride?: string,
      trigger: "manual" | "round" | "verification" = "manual"
    ): Promise<CheckRun | null> => {
      if (roleRef.current === "observer") {
        setError("Наблюдатель не может запускать проверку (только чтение).");
        return null;
      }
      if (checkInFlightRef.current) {
        return activeCheck;
      }
      const goalId = goalIdOverride ?? selectedGoalRef.current;
      checkInFlightRef.current = true;
      setError(null);

      try {
        const created = await apiClient.createCheck(
          {
            goal_id: goalId,
            idempotency_key: makeIdempotencyKey(goalId),
            trigger,
          },
          { role: roleRef.current }
        );
        setActiveCheck(created);

        if (created.status === "completed" && created.snapshot_id) {
          await loadReportForSnapshot(created.snapshot_id, true);
          await refreshSummary();
        }
        return created;
      } catch (err) {
        setError(formatApiError(err));
        return null;
      } finally {
        checkInFlightRef.current = false;
      }
    },
    [activeCheck, loadReportForSnapshot, refreshSummary]
  );

  const selectGoal = useCallback(
    (goalId: string) => {
      if (goalId === selectedGoalRef.current) {
        return;
      }
      setSelectedGoalId(goalId);
      selectedGoalRef.current = goalId;

      const existingForGoal = snapshots.find((s) => s.goal_id === goalId);
      if (existingForGoal) {
        void loadReportForSnapshot(existingForGoal.id, true);
      }

      // SPEC 2: switching goal starts a separate evaluation when operator is active
      if (roleRef.current === "operator") {
        void triggerCheck(goalId, "manual");
      }
    },
    [loadReportForSnapshot, snapshots, triggerCheck]
  );

  const isCheckRunning =
    activeCheck !== null &&
    (activeCheck.status === "pending" || activeCheck.status === "running");

  const activePollMs = lab?.timing.active_poll_interval_ms ?? DEFAULT_ACTIVE_POLL_MS;
  const idlePollMs = lab?.timing.idle_poll_interval_ms ?? DEFAULT_IDLE_POLL_MS;

  // Poll active check every 1000 ms (SPEC 3)
  useEffect(() => {
    if (!isCheckRunning || !activeCheck) {
      return;
    }

    const intervalId = window.setInterval(async () => {
      try {
        const updated = await apiClient.getCheck(activeCheck.id, {
          role: roleRef.current,
        });
        setActiveCheck(updated);

        if (updated.status === "completed" && updated.snapshot_id) {
          await loadReportForSnapshot(updated.snapshot_id, true);
          await refreshSummary();
        } else if (updated.status === "failed") {
          if (updated.errors.length > 0) {
            setError(updated.errors.join("; "));
          }
          await refreshSummary();
        }
      } catch (err) {
        setError(formatApiError(err));
      }
    }, activePollMs);

    return () => window.clearInterval(intervalId);
  }, [activeCheck, activePollMs, isCheckRunning, loadReportForSnapshot, refreshSummary]);

  // Idle summary polling every 5000 ms (SPEC 3)
  useEffect(() => {
    if (isCheckRunning) {
      return;
    }

    const intervalId = window.setInterval(() => {
      void refreshSummary();
    }, idlePollMs);

    return () => window.clearInterval(intervalId);
  }, [idlePollMs, isCheckRunning, refreshSummary]);

  const staleAfterSec = lab?.timing.stale_after_sec ?? DEFAULT_STALE_AFTER_SEC;

  const { isStaleByClock, snapshotAgeSec } = useMemo(() => {
    if (!report) {
      return { isStaleByClock: false, snapshotAgeSec: null };
    }
    const completedMs = Date.parse(report.snapshot.completed_at);
    if (!Number.isFinite(completedMs)) {
      return { isStaleByClock: true, snapshotAgeSec: null };
    }
    const ageSec = Math.max(0, Math.floor((nowMs - completedMs) / 1000));
    const snapshotMarkedStale = report.snapshot.completeness === "stale";
    const anyNodeExpiredByClock = report.snapshot.node_coverage.some((nc) => {
      if (nc.last_report_at) {
        const reportMs = Date.parse(nc.last_report_at);
        if (Number.isFinite(reportMs) && (nowMs - reportMs) / 1000 > staleAfterSec) {
          return true;
        }
      }
      return false;
    });

    return {
      isStaleByClock:
        snapshotMarkedStale || ageSec > staleAfterSec || anyNodeExpiredByClock,
      snapshotAgeSec: ageSec,
    };
  }, [nowMs, report, staleAfterSec]);

  // SPEC 7.2: never clear previous graph/report during update; surface explicit notice
  const isRefreshingPreviousVisible =
    report !== null && (isCheckRunning || isFetchingReport);

  const refreshNotice = isRefreshingPreviousVisible ? REFRESHING_PREVIOUS_MESSAGE : null;

  return {
    lab,
    report,
    snapshots,
    activeCheck,
    activeRound,
    selectedGoalId,
    role,
    setRole,
    selectGoal,
    triggerCheck,
    refreshNow: refreshSummary,
    isInitialLoading,
    isFetchingReport,
    isCheckRunning,
    isRefreshingPreviousVisible,
    refreshNotice,
    isStaleByClock,
    snapshotAgeSec,
    staleAfterSec,
    nowMs,
    error,
    clearError,
  };
}
