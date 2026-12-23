import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, describeError } from "../api/client";
import type { CheckRun, JuryRound, LabSummaryResponse, Report } from "../api/types";
import { anchorClock, ClockAnchor, serverNow } from "../lib/clock";
import { computeFreshness, Freshness, LinkStatus } from "../lib/freshness";
import { diffReports, ReportDiff } from "../lib/reportDiff";
import { isRoundActive, RoundReading } from "../lib/round";
import { nodeNames, NodeNames } from "../lib/words";

const FALLBACK_ACTIVE_MS = 1000;
const FALLBACK_IDLE_MS = 5000;
const DIFF_VISIBLE_MS = 30000;
/** Один сорвавшийся запрос — не потеря связи: предупреждаем со второго подряд. */
const FAILURES_BEFORE_LOST = 2;
const LAST_ROUND_KEY = "attack-paths-last-round";
const GOAL_KEY = "attack-paths-goal";

export const monotonicNow = (): number => performance.now();

export interface LabStore {
  lab: LabSummaryResponse | null;
  report: Report | null;
  names: NodeNames;
  link: LinkStatus;
  freshness: Freshness;
  clock: ClockAnchor | null;
  serverNowMs: () => number | null;
  goalId: string;
  selectGoal: (goalId: string) => void;
  check: CheckRun | null;
  checking: boolean;
  /** Запустить проверку и дождаться снимка. null — не вышло, причина уже в `problem`. */
  runCheck: (trigger?: "manual" | "round" | "verification") => Promise<string | null>;
  refresh: () => Promise<void>;
  diff: ReportDiff | null;
  dismissDiff: () => void;
  roundReading: RoundReading | null;
  setRound: (round: JuryRound) => void;
  problem: string | null;
  reportProblem: (message: string | null) => void;
}

function makeKey(): string {
  const random =
    typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  return `ui-${random}`;
}

function remember(key: string, value: string): void {
  try {
    window.sessionStorage.setItem(key, value);
  } catch {
    // После перезагрузки страницы выбор и итог прошлого раунда просто не восстановятся.
  }
}

function remembered(key: string): string | null {
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

const wait = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

export function useLab(onRefused: (message: string) => void): LabStore {
  const [lab, setLab] = useState<LabSummaryResponse | null>(null);
  const [report, setReportState] = useState<Report | null>(null);
  const [link, setLink] = useState<LinkStatus>("connecting");
  const [clock, setClock] = useState<ClockAnchor | null>(null);
  const [goalId, setGoalId] = useState("db_any");
  const [check, setCheck] = useState<CheckRun | null>(null);
  const [checking, setChecking] = useState(false);
  const [diff, setDiff] = useState<ReportDiff | null>(null);
  const [roundReading, setRoundReading] = useState<RoundReading | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [resolvedLatestId, setResolvedLatestId] = useState<string | null>(null);

  const reportRef = useRef<Report | null>(null);
  const goalRef = useRef(goalId);
  const goalChosen = useRef(false);
  const handledLatest = useRef<string | null>(null);
  const failures = useRef(0);
  const checkingRef = useRef(false);
  const roundRef = useRef<JuryRound | null>(null);
  const clockRef = useRef<ClockAnchor | null>(null);
  const refused = useRef(onRefused);
  refused.current = onRefused;

  const setRound = useCallback((round: JuryRound) => {
    // Ответы могут прийти не по порядку: законченный раунд обратно не «оживает».
    const previous = roundRef.current;
    if (previous?.id === round.id && !isRoundActive(previous) && isRoundActive(round)) {
      return;
    }
    roundRef.current = round;
    remember(LAST_ROUND_KEY, round.id);
    setRoundReading({ round, receivedAt: monotonicNow() });
  }, []);

  const showReport = useCallback((next: Report) => {
    const previous = reportRef.current;
    const sameGoal = previous?.snapshot.goal_id === next.snapshot.goal_id;
    if (
      previous &&
      sameGoal &&
      Date.parse(next.snapshot.completed_at) < Date.parse(previous.snapshot.completed_at)
    ) {
      return; // Опоздавший старый ответ не затирает новый (T15).
    }
    const change = diffReports(previous, next);
    if (change) {
      setDiff(change);
    } else if (!sameGoal) {
      setDiff(null);
    }
    reportRef.current = next;
    setReportState(next);
  }, []);

  const loadLatest = useCallback(
    async (latestId: string | null) => {
      if (!latestId) {
        return;
      }
      const goal = goalRef.current;
      const marker = `${goal}|${latestId}`;
      if (handledLatest.current === marker) {
        return;
      }
      let next =
        reportRef.current?.snapshot_id === latestId
          ? reportRef.current
          : await api.getReport(latestId);
      if (next.snapshot.goal_id !== goal) {
        const { items } = await api.listSnapshots(goal, 1);
        const own = items.find((item) => item.goal_id === goal);
        if (!own) {
          handledLatest.current = marker;
          setResolvedLatestId(latestId);
          return;
        }
        next =
          reportRef.current?.snapshot_id === own.id
            ? reportRef.current
            : await api.getReport(own.id);
      }
      if (goalRef.current !== goal) {
        return;
      }
      showReport(next);
      handledLatest.current = marker;
      setResolvedLatestId(latestId);
    },
    [showReport]
  );

  /** false — сервер не ответил, стоит повторить раньше обычного. */
  const poll = useCallback(async (): Promise<boolean> => {
    try {
      const next = await api.getLab();
      if (!goalChosen.current && next.goals.length > 0) {
        // Сервер сам перепроверяет ту цель, что проверялась последней: с неё и начинаем,
        // иначе после обновления страницы на экране остался бы неживой снимок.
        const last = next.latest_snapshot_id ? await api.getReport(next.latest_snapshot_id) : null;
        const known = (id?: string | null) => next.goals.find((g) => g.id === id);
        const preferred =
          known(remembered(GOAL_KEY)) ??
          known(last?.snapshot.goal_id) ??
          next.goals.find((g) => g.is_default) ??
          next.goals[0];
        goalChosen.current = true;
        goalRef.current = preferred.id;
        setGoalId(preferred.id);
        if (last?.snapshot.goal_id === preferred.id) {
          showReport(last);
        }
      }
      if (next.live) {
        const anchor = anchorClock(next.live.server_time, monotonicNow());
        clockRef.current = anchor;
        setClock(anchor);
      }
      setLab(next);
      await loadLatest(next.latest_snapshot_id);

      const known = roundRef.current;
      const roundId =
        next.active_round_id ??
        (isRoundActive(known) ? known.id : known ? null : remembered(LAST_ROUND_KEY));
      if (roundId) {
        try {
          setRound(await api.getRound(roundId));
        } catch (err) {
          if (!(err instanceof ApiError) || err.status !== 404) {
            throw err;
          }
          roundRef.current = null;
          setRoundReading(null);
          window.sessionStorage.removeItem(LAST_ROUND_KEY);
        }
      }
      failures.current = 0;
      setLink("ok");
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.isForbidden) {
        refused.current(err.message);
        return true;
      }
      failures.current += 1;
      if (failures.current >= FAILURES_BEFORE_LOST) {
        setLink("lost");
      }
      return false;
    }
  }, [loadLatest, setRound, showReport]);
  const refresh = useCallback(async () => {
    await poll();
  }, [poll]);

  const activeMs = lab?.timing.active_poll_interval_ms ?? FALLBACK_ACTIVE_MS;
  const idleMs = lab?.timing.idle_poll_interval_ms ?? FALLBACK_IDLE_MS;
  // Пока стенд меняется или связь потеряна, новости нужны быстрее.
  const hurry =
    link !== "ok" ||
    isRoundActive(roundReading?.round ?? null) ||
    lab?.live?.changed_since_snapshot === true;
  const interval = hurry ? activeMs : idleMs;

  // Один запрос за другим: следующий опрос начинается после ответа на предыдущий.
  useEffect(() => {
    let stopped = false;
    let timer = 0;
    const loop = async () => {
      const answered = await poll();
      if (!stopped) {
        timer = window.setTimeout(() => void loop(), answered ? interval : activeMs);
      }
    };
    timer = window.setTimeout(() => void loop(), lab === null ? 0 : interval);
    const onVisible = () => {
      if (document.visibilityState === "visible") {
        void poll();
      }
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
    // lab нужен только для первого запуска; перезапускать цикл на каждый ответ нельзя.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [poll, interval, activeMs]);

  useEffect(() => {
    if (!diff) {
      return undefined;
    }
    const timer = window.setTimeout(() => setDiff(null), DIFF_VISIBLE_MS);
    return () => window.clearTimeout(timer);
  }, [diff]);

  const runCheck = useCallback(
    async (
      trigger: "manual" | "round" | "verification" = "manual"
    ): Promise<string | null> => {
      if (checkingRef.current) {
        return null;
      }
      checkingRef.current = true;
      setChecking(true);
      setProblem(null);
      try {
        let current = await api.createCheck({
          goal_id: goalRef.current,
          idempotency_key: makeKey(),
          trigger,
        });
        setCheck(current);
        let misses = 0;
        while (current.status === "pending" || current.status === "running") {
          await wait(activeMs);
          try {
            current = await api.getCheck(current.id);
            misses = 0;
            setCheck(current);
          } catch (err) {
            misses += 1;
            const gone = err instanceof ApiError && err.status === 404;
            if (gone || misses > 20) {
              setProblem("Проверка прервалась: сервер перезапустился. Запустите её ещё раз.");
              return null;
            }
          }
        }
        if (current.status === "failed") {
          setProblem(`Проверка не удалась: ${current.errors.join("; ") || "причина не указана"}`);
          return null;
        }
        if (current.snapshot_id) {
          showReport(await api.getReport(current.snapshot_id));
          await refresh();
          return current.snapshot_id;
        }
        await refresh(); // Проверку обогнала более новая: её результат уже последний.
        return reportRef.current?.snapshot_id ?? null;
      } catch (err) {
        if (err instanceof ApiError && err.isForbidden) {
          refused.current(err.message);
        } else {
          setProblem(describeError(err));
        }
        return null;
      } finally {
        checkingRef.current = false;
        setChecking(false);
        setCheck(null);
      }
    },
    [activeMs, refresh, showReport]
  );

  const selectGoal = useCallback(
    (next: string) => {
      goalRef.current = next;
      goalChosen.current = true;
      handledLatest.current = null;
      remember(GOAL_KEY, next);
      setResolvedLatestId(null);
      setGoalId(next);
      void refresh();
    },
    [refresh]
  );

  const names = useMemo(() => nodeNames(lab), [lab]);
  const freshness = useMemo(
    () =>
      computeFreshness({
        link,
        live: lab?.live,
        report,
        latestSnapshotId: lab?.latest_snapshot_id ?? null,
        resolvedLatestId,
        checking,
        goalId,
        nodeName: names,
      }),
    [link, lab, report, checking, goalId, names, resolvedLatestId]
  );

  return {
    lab,
    // Ответ на другой вопрос не показываем вовсе, а не с оговоркой.
    report: report?.snapshot.goal_id === goalId ? report : null,
    names,
    link,
    freshness,
    clock,
    serverNowMs: useCallback(() => serverNow(clockRef.current, monotonicNow()), []),
    goalId,
    selectGoal,
    check,
    checking,
    runCheck,
    refresh,
    diff,
    dismissDiff: useCallback(() => setDiff(null), []),
    roundReading,
    setRound,
    problem,
    reportProblem: setProblem,
  };
}
