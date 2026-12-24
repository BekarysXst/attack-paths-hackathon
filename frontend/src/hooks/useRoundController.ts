import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, describeError } from "../api/client";
import type { Report } from "../api/types";
import {
  decideBaseline,
  displayablePathIds,
  isRoundActive,
  PaintEnvironment,
  snapshotToShow,
  waitUntilPainted,
} from "../lib/round";
import type { LabStore } from "./useLab";

const RETRY_MS = 1000;

export interface RoundController {
  /** Отчёт с новым путём раунда: именно его путь выводится на экран. */
  report: Report | null;
  preparing: string | null;
  error: string | null;
  start: () => Promise<void>;
  stop: (reason: string, conclude?: boolean) => Promise<string | null>;
}

const nextFrame = (): Promise<void> =>
  new Promise((done) => window.requestAnimationFrame(() => done()));

function pathElement(id: string): HTMLElement | null {
  return document.querySelector<HTMLElement>(`[data-round-path-id="${CSS.escape(id)}"]`);
}

function drawingElement(): HTMLElement | null {
  return document.querySelector<HTMLElement>("[data-round-drawing]");
}

function isOnScreen(element: HTMLElement | null): boolean {
  const box = element?.getBoundingClientRect();
  if (!box || box.height === 0 || box.width === 0) {
    return false;
  }
  const visible = Math.min(box.bottom, window.innerHeight) - Math.max(box.top, 0);
  return visible >= Math.min(box.height, window.innerHeight) * 0.6;
}

function browserPaint(): PaintEnvironment {
  return {
    isVisible: () => document.visibilityState === "visible",
    nextFrame,
    // Одной кнопки с именем пути мало: схема с ним тоже должна быть в окне.
    visiblePathIds: (ids) =>
      isOnScreen(drawingElement()) ? ids.filter((id) => isOnScreen(pathElement(id))) : [],
    bringIntoView: () => {
      drawingElement()?.scrollIntoView({ block: "nearest", behavior: "auto" });
      document
        .querySelector("[data-round-path-id]")
        ?.scrollIntoView({ block: "center", behavior: "auto" });
    },
  };
}

/** Закрываем окна поверх экрана: под ними новый путь никто не увидит. */
function closeDialogs(): void {
  document.querySelectorAll<HTMLDialogElement>("dialog[open]").forEach((d) => d.close());
}

/**
 * Раунд живёт на уровне приложения. Какая бы вкладка ни была открыта, при новом пути
 * контроллер сам выводит его на экран, ждёт отрисовки и только потом сообщает серверу.
 */
export function useRoundController(
  store: LabStore,
  canOperate: boolean,
  roundScreenOpen: boolean,
  openRoundScreen: () => void,
  onRefused: (message: string) => void
): RoundController {
  const [report, setReport] = useState<Report | null>(null);
  const [preparing, setPreparing] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const openRef = useRef(openRoundScreen);
  openRef.current = openRoundScreen;
  const refusedRef = useRef(onRefused);
  refusedRef.current = onRefused;

  const { roundReading, setRound, runCheck, report: mainReport, freshness } = store;
  const round = roundReading?.round ?? null;
  const pendingSnapshot = snapshotToShow(round);
  const neededSnapshot = round?.detected_snapshot_id ?? null;

  // Отчёт именно того снимка, в котором сервер нашёл новый путь.
  useEffect(() => {
    if (!neededSnapshot || report?.snapshot_id === neededSnapshot) {
      return undefined;
    }
    if (mainReport?.snapshot_id === neededSnapshot) {
      setReport(mainReport);
      return undefined;
    }
    let cancelled = false;
    let timer = 0;
    api.getReport(neededSnapshot).then(
      (next) => {
        if (!cancelled) {
          setReport(next);
        }
      },
      () => {
        timer = window.setTimeout(() => setAttempt((n) => n + 1), RETRY_MS);
      }
    );
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [neededSnapshot, mainReport, report, attempt]);

  useEffect(() => {
    if (pendingSnapshot) {
      closeDialogs();
      openRef.current();
    }
  }, [pendingSnapshot]);

  const roundId = round?.id ?? null;
  const showKey =
    round && pendingSnapshot ? displayablePathIds(round, report).join("|") : "";

  useEffect(() => {
    if (!roundId || !pendingSnapshot || !showKey || !roundScreenOpen || !canOperate) {
      return undefined;
    }
    let cancelled = false;
    let timer = 0;
    const candidates = showKey.split("|");
    void (async () => {
      const seen = await waitUntilPainted(candidates, browserPaint(), () => cancelled);
      if (cancelled) {
        return;
      }
      if (seen.length === 0) {
        timer = window.setTimeout(() => setAttempt((n) => n + 1), RETRY_MS);
        return;
      }
      try {
        const done = await api.markRoundShown(roundId, {
          snapshot_id: pendingSnapshot,
          new_path_ids: seen,
        });
        setError(null);
        setRound(done);
      } catch (err) {
        if (err instanceof ApiError && err.isForbidden) {
          refusedRef.current(err.message);
          return;
        }
        setError(`Путь на экране, но сервер не принял отметку о показе: ${describeError(err)}`);
        timer = window.setTimeout(() => setAttempt((n) => n + 1), RETRY_MS);
      }
    })();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [roundId, pendingSnapshot, showKey, roundScreenOpen, canOperate, attempt, setRound]);

  const trusted = freshness.trusted;
  const start = useCallback(async () => {
    setError(null);
    const takeFresh = async (why: string): Promise<string | null> => {
      setPreparing(why);
      return runCheck("manual");
    };
    try {
      let baseline =
        decideBaseline(mainReport, trusted) === "use_current" && mainReport
          ? mainReport.snapshot_id
          : await takeFresh("Сначала снимаем свежее исходное состояние стенда");
      let retakes = 0;
      for (let waits = 0; baseline; ) {
        try {
          setPreparing("Запускаем отсчёт");
          const started = await api.startRound({
            baseline_snapshot_id: baseline,
            goal_id: store.goalId,
          });
          setReport(null);
          setRound(started);
          return;
        } catch (err) {
          if (err instanceof ApiError && err.errorCode === "lab_settling" && waits < 20) {
            waits += 1;
            setPreparing("Ждём, пока узлы сообщат о прошлом изменении");
            await new Promise((done) => window.setTimeout(done, 1000));
            continue;
          }
          const canRetake =
            err instanceof ApiError &&
            !err.isForbidden &&
            !err.isUnavailable &&
            err.errorCode !== "conflict" && // Раунд уже идёт: новый снимок тут не поможет.
            err.errorCode !== "lab_settling" &&
            retakes === 0;
          if (!canRetake) {
            throw err;
          }
          retakes += 1;
          baseline = await takeFresh(
            "Сервер не принял прежний снимок как исходный, снимаем новый"
          );
        }
      }
      setError("Раунд не начат: не удалось получить полный исходный снимок.");
    } catch (err) {
      if (err instanceof ApiError && err.isForbidden) {
        refusedRef.current(err.message);
      } else {
        setError(`Раунд не начат: ${describeError(err)}`);
      }
    } finally {
      setPreparing(null);
    }
  }, [mainReport, trusted, runCheck, setRound, store.goalId]);

  const stop = useCallback(
    async (reason: string, conclude = false): Promise<string | null> => {
      if (!isRoundActive(round)) {
        return null;
      }
      try {
        setRound(await api.stopRound(round.id, { reason, conclude }));
        return null;
      } catch (err) {
        return describeError(err);
      }
    },
    [round, setRound]
  );

  return { report, preparing, error, start, stop };
}
