import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Flag,
  Play,
  RefreshCw,
  ShieldAlert,
  Timer,
} from "lucide-react";
import { ApiError, apiClient } from "../api/client";
import {
  AttackPath,
  JuryRound,
  LabSummaryResponse,
  Report,
  Role,
  Snapshot,
} from "../api/types";
import { formatRoundDuration } from "../utils/duration";

export const ACTIVE_ROUND_STORAGE_KEY = "attack-paths-active-round-id-v1";

export interface RoundViewProps {
  lab: LabSummaryResponse | null;
  report: Report | null;
  snapshots: Snapshot[];
  activeRound: JuryRound | null;
  selectedGoalId: string;
  role: Role;
  nowMs: number;
  onTriggerCheck: () => void;
  onRoundUpdated: () => void;
}

function formatIsoTime(iso: string | null | undefined): string {
  if (!iso) {
    return "—";
  }
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) {
    return "—";
  }
  return new Date(ms).toLocaleTimeString("ru-RU", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function RoundView({
  lab,
  report,
  snapshots,
  activeRound,
  selectedGoalId,
  role,
  nowMs,
  onTriggerCheck,
  onRoundUpdated,
}: RoundViewProps) {
  const [round, setRound] = useState<JuryRound | null>(activeRound);
  const [baselineSnapshotId, setBaselineSnapshotId] = useState<string>("");
  const [note, setNote] = useState<string>("");
  const [changeMode, setChangeMode] = useState<"observer_start" | "event_time">(
    "observer_start"
  );
  const [isStarting, setIsStarting] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [detectedReport, setDetectedReport] = useState<Report | null>(null);
  const [history, setHistory] = useState<JuryRound[]>([]);

  const shownSentForRoundRef = useRef<Set<string>>(new Set());

  // Sync round from parent polling or localStorage recovery after F5 (T17)
  useEffect(() => {
    if (activeRound) {
      setRound(activeRound);
      try {
        window.localStorage.setItem(ACTIVE_ROUND_STORAGE_KEY, activeRound.id);
      } catch {
        // Ignore storage quota errors
      }
      return;
    }
    try {
      const savedId = window.localStorage.getItem(ACTIVE_ROUND_STORAGE_KEY);
      if (savedId && (!round || round.id !== savedId)) {
        void apiClient
          .getRound(savedId, { role })
          .then((loaded) => setRound(loaded))
          .catch(() => {
            // Keep existing state if saved round no longer exists
          });
      }
    } catch {
      // Ignore storage errors
    }
  }, [activeRound, role, round]);

  // Default baseline snapshot selection: latest complete snapshot for current goal
  useEffect(() => {
    if (baselineSnapshotId) {
      return;
    }
    const matchingComplete = snapshots.find(
      (s) => s.completeness === "complete" && s.goal_id === selectedGoalId
    );
    if (matchingComplete) {
      setBaselineSnapshotId(matchingComplete.id);
    } else if (report?.snapshot.id) {
      setBaselineSnapshotId(report.snapshot.id);
    } else if (snapshots[0]) {
      setBaselineSnapshotId(snapshots[0].id);
    }
  }, [baselineSnapshotId, snapshots, selectedGoalId, report]);

  const isRoundLive =
    round !== null &&
    (round.status === "running" || round.status === "awaiting_render");

  // Poll active round every 1s (SPEC 3, 8)
  useEffect(() => {
    if (!round || !isRoundLive) {
      return;
    }
    const timer = window.setInterval(() => {
      void apiClient
        .getRound(round.id, { role })
        .then((fresh) => {
          setRound(fresh);
          if (
            fresh.status === "completed_within_limit" ||
            fresh.status === "completed_over_limit"
          ) {
            setHistory((prev) =>
              prev.some((r) => r.id === fresh.id) ? prev : [fresh, ...prev]
            );
          }
        })
        .catch(() => {
          // Do not reset round timer on transient request error (SPEC 8.4)
        });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [round, isRoundLive, role]);

  // Fetch detected report when backend signals a new path snapshot
  useEffect(() => {
    if (!round?.detected_snapshot_id) {
      setDetectedReport(null);
      return;
    }
    if (detectedReport?.snapshot_id === round.detected_snapshot_id) {
      return;
    }
    void apiClient
      .getReport(round.detected_snapshot_id, { role })
      .then((rep) => setDetectedReport(rep))
      .catch(() => {
        // Retry on next poll cycle without resetting timer
      });
  }, [round?.detected_snapshot_id, detectedReport?.snapshot_id, role]);

  // Matched rendered new paths on screen
  const renderedNewPaths: AttackPath[] = useMemo(() => {
    if (!round || !detectedReport) {
      return [];
    }
    const newIdSet = new Set(round.new_path_ids);
    return detectedReport.confirmed_paths.filter((p) => newIdSet.has(p.id));
  }, [round, detectedReport]);

  // CRITICAL SPEC 8.3 & T18: Send POST /rounds/{id}/shown ONLY AFTER the new path
  // is actually rendered on screen (next animation frame), never before!
  useEffect(() => {
    if (
      !round ||
      round.status !== "awaiting_render" ||
      !round.detected_snapshot_id ||
      renderedNewPaths.length === 0 ||
      role !== "operator"
    ) {
      return;
    }
    if (shownSentForRoundRef.current.has(round.id)) {
      return;
    }
    const snapshotId = round.detected_snapshot_id;
    const pathIds = renderedNewPaths.map((p) => p.id);

    const frameId = window.requestAnimationFrame(() => {
      shownSentForRoundRef.current.add(round.id);
      void apiClient
        .markRoundShown(
          round.id,
          { snapshot_id: snapshotId, new_path_ids: pathIds },
          { role }
        )
        .then((completed) => {
          setRound(completed);
          setHistory((prev) =>
            prev.some((r) => r.id === completed.id)
              ? prev.map((r) => (r.id === completed.id ? completed : r))
              : [completed, ...prev]
          );
          onRoundUpdated();
        })
        .catch((err: unknown) => {
          shownSentForRoundRef.current.delete(round.id);
          setErrorMsg(
            err instanceof ApiError
              ? err.message
              : "Не удалось зафиксировать время показа нового пути"
          );
        });
    });

    return () => window.cancelAnimationFrame(frameId);
  }, [round, renderedNewPaths, role, onRoundUpdated]);

  const handleStartRound = useCallback(async () => {
    if (role !== "operator") {
      return;
    }
    if (!baselineSnapshotId) {
      setErrorMsg("Сначала выберите или получите исходный снимок стенда.");
      return;
    }
    setErrorMsg(null);
    setIsStarting(true);
    try {
      const started = await apiClient.startRound(
        {
          baseline_snapshot_id: baselineSnapshotId,
          goal_id: selectedGoalId,
          change_timestamp_mode: changeMode,
          note: note.trim() || null,
        },
        { role }
      );
      shownSentForRoundRef.current.delete(started.id);
      setDetectedReport(null);
      setRound(started);
      try {
        window.localStorage.setItem(ACTIVE_ROUND_STORAGE_KEY, started.id);
      } catch {
        // Ignore storage errors
      }
      onRoundUpdated();
    } catch (err: unknown) {
      setErrorMsg(
        err instanceof ApiError
          ? err.message
          : "Не удалось запустить живой раунд жюри"
      );
    } finally {
      setIsStarting(false);
    }
  }, [role, baselineSnapshotId, selectedGoalId, changeMode, note, onRoundUpdated]);

  // Compute displayed duration: use server duration_ms when completed, live elapsed while running.
  // Verdict ALWAYS comes strictly from server round.within_limit via Qwen's formatRoundDuration!
  const displayDurationMs = useMemo(() => {
    if (!round) {
      return 0;
    }
    if (round.duration_ms !== null) {
      return round.duration_ms;
    }
    const startMs = Date.parse(round.started_at);
    return Number.isFinite(startMs) ? Math.max(0, nowMs - startMs) : 0;
  }, [round, nowMs]);

  const formatted = useMemo(() => {
    const limitMs = round?.limit_ms ?? lab?.timing.jury_round_limit_ms ?? 120000;
    return formatRoundDuration(
      displayDurationMs,
      round ? round.within_limit : null,
      limitMs
    );
  }, [round, lab, displayDurationMs]);

  const isOverLimitRunning =
    isRoundLive &&
    displayDurationMs > (round?.limit_ms ?? lab?.timing.jury_round_limit_ms ?? 120000);

  const baselineOpsAllPassed =
    report !== null &&
    report.working_operations.length > 0 &&
    report.working_operations.every((op) => op.status === "passed");

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
      <section className="panel-card" aria-label="Управление живым раундом жюри">
        <div className="panel-header">
          <h2 className="panel-title">
            <Timer size={16} className="accent-icon" aria-hidden="true" />
            <span>Живой раунд жюри (норматив ≤ {formatted.limitSecondsText})</span>
          </h2>
          <div className="topbar-controls">
            {round && (
              <span className="status-badge badge-neutral">
                <span>
                  ID раунда: <strong className="mono">{round.id}</strong>
                </span>
              </span>
            )}
            <span
              className={`status-badge ${
                formatted.verdict === "within_limit"
                  ? "badge-ok"
                  : formatted.verdict === "over_limit" || isOverLimitRunning
                    ? "badge-danger"
                    : "badge-accent"
              }`}
            >
              {formatted.verdict === "within_limit" ? (
                <CheckCircle2 size={13} aria-hidden="true" />
              ) : formatted.verdict === "over_limit" || isOverLimitRunning ? (
                <ShieldAlert size={13} aria-hidden="true" />
              ) : (
                <Clock size={13} aria-hidden="true" />
              )}
              <span>
                {isOverLimitRunning
                  ? "Лимит превышен — проверка продолжается"
                  : formatted.verdictLabel}
              </span>
            </span>
          </div>
        </div>

        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
          {errorMsg && (
            <div className="error-banner" role="alert">
              <div className="error-banner-msg">
                <AlertTriangle size={15} aria-hidden="true" />
                <span>{errorMsg}</span>
              </div>
            </div>
          )}

          {/* Big Stopwatch & Server Verdict Strip */}
          <div className="grid-3col">
            <div className="kpi-box">
              <div className="kpi-label">Таймер раунда (MM:SS.mmm)</div>
              <div
                className="kpi-value mono"
                style={{ fontSize: "28px", letterSpacing: "0.02em" }}
                data-testid="round-timer-clock"
              >
                {round ? formatted.clockText : "00:00.000"}
              </div>
              <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                Точное время:{" "}
                <strong className="mono">
                  {round ? formatted.secondsText : "0.000 с"}
                </strong>{" "}
                (лимит ≤ {formatted.limitSecondsText}, ориентир 90 с)
              </div>
            </div>

            <div className="kpi-box">
              <div className="kpi-label">Состояние раунда</div>
              <div className="kpi-value" style={{ fontSize: "16px" }}>
                {!round
                  ? "Ожидание старта"
                  : round.status === "running"
                    ? "Ожидание изменения и нового пути…"
                    : round.status === "awaiting_render"
                      ? "Новый путь обнаружен — фиксация показа…"
                      : round.status === "completed_within_limit"
                        ? "Завершён в пределах лимита"
                        : round.status === "completed_over_limit"
                          ? "Завершён с превышением лимита"
                          : "Сбой раунда"}
              </div>
              <div style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                {round?.verdict_text ||
                  "Вердикт рассчитывается строго на сервере по факту первого показа пути на экране."}
              </div>
            </div>

            <div className="kpi-box">
              <div className="kpi-label">Снимки и источники</div>
              <div style={{ fontSize: "12.5px", lineHeight: 1.5 }}>
                <div>
                  Исходный:{" "}
                  <strong className="mono">
                    {round?.baseline_snapshot_id ?? (baselineSnapshotId || "—")}
                  </strong>
                </div>
                <div>
                  Новый:{" "}
                  <strong className="mono">
                    {round?.detected_snapshot_id ?? "—"}
                  </strong>
                </div>
                <div>
                  Источники:{" "}
                  <strong>
                    {round && round.data_sources.length > 0
                      ? round.data_sources.join(", ")
                      : "—"}
                  </strong>
                </div>
              </div>
            </div>
          </div>

          {/* Start Controls */}
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "flex-end",
              gap: "10px",
              padding: "12px",
              background: "var(--bg-page)",
              borderRadius: "8px",
              border: "1px solid var(--border)",
            }}
          >
            <label style={{ display: "flex", flexDirection: "column", gap: "4px", fontSize: "12px" }}>
              <span>Исходный снимок (до изменения жюри)</span>
              <select
                className="select-input"
                value={baselineSnapshotId}
                onChange={(e) => setBaselineSnapshotId(e.target.value)}
                disabled={isRoundLive || role === "observer"}
              >
                {snapshots.length === 0 && (
                  <option value="">Нет доступных снимков</option>
                )}
                {snapshots.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.id} · {s.goal_id} · {s.observed_nodes_count}/
                    {s.expected_nodes_count} ({formatIsoTime(s.completed_at)})
                  </option>
                ))}
              </select>
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: "4px", fontSize: "12px" }}>
              <span>Отсчёт начала</span>
              <select
                className="select-input"
                value={changeMode}
                onChange={(e) =>
                  setChangeMode(e.target.value as "observer_start" | "event_time")
                }
                disabled={isRoundLive || role === "observer"}
              >
                <option value="observer_start">Старт наблюдателя (в момент изменения)</option>
                <option value="event_time">Время события источника</option>
              </select>
            </label>

            <label style={{ display: "flex", flexDirection: "column", gap: "4px", fontSize: "12px", flex: "1 1 200px" }}>
              <span>Заметка раунда (опционально)</span>
              <input
                type="text"
                className="select-input"
                placeholder="Например: Репетиция #1 — жюри добавило ключ на bak"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                disabled={isRoundLive || role === "observer"}
              />
            </label>

            <button
              type="button"
              className="primary-btn"
              onClick={() => void handleStartRound()}
              disabled={role === "observer" || isStarting || isRoundLive || !baselineSnapshotId}
              title={
                role === "observer"
                  ? "В режиме наблюдателя запуск раунда отключён"
                  : "Зафиксировать момент изменения жюри и начать отсчёт"
              }
            >
              <Play size={14} aria-hidden="true" />
              <span>{isStarting ? "Запуск…" : "Начать раунд жюри"}</span>
            </button>

            {isRoundLive && (
              <button
                type="button"
                className="secondary-btn"
                onClick={onTriggerCheck}
                disabled={role === "observer"}
                title="Запустить внеочередную проверку стенда (таймер раунда не сбрасывается)"
              >
                <RefreshCw size={14} aria-hidden="true" />
                <span>Проверить стенд сейчас</span>
              </button>
            )}
          </div>

          {!baselineOpsAllPassed && report && (
            <div style={{ fontSize: "12px", color: "var(--warn-fg)" }}>
              Обратите внимание: перед боевым раундом убедитесь, что обе обязательные рабочие
              операции (web_health и backup_verify) проходят успешно (SPEC 8.1).
            </div>
          )}

          {/* Rendered New Paths (Stopping Condition for SPEC 8.3 & T18) */}
          {renderedNewPaths.length > 0 && (
            <div
              data-testid="round-new-paths"
              style={{
                border: "1px solid var(--accent)",
                background: "var(--accent-soft)",
                borderRadius: "8px",
                padding: "12px",
                display: "flex",
                flexDirection: "column",
                gap: "8px",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "8px", fontWeight: 700 }}>
                <Flag size={15} className="accent-icon" aria-hidden="true" />
                <span>
                  Обнаружен и отрисован новый путь ({renderedNewPaths.length}):
                </span>
              </div>
              <ul className="summary-list">
                {renderedNewPaths.map((p) => (
                  <li key={p.id} className="summary-item" style={{ background: "#fff" }}>
                    <div className="summary-item-top">
                      <span className="summary-item-title">
                        <span className="mono">{p.id}</span>:{" "}
                        <span className="mono">{p.nodes_involved.join(" → ")}</span>
                      </span>
                      <span className="status-badge badge-accent">
                        <span>Сложность: {p.complexity_score}</span>
                      </span>
                    </div>
                    <p className="summary-item-desc">{p.explanation}</p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </section>

      {/* Event Log */}
      <section className="panel-card" aria-label="Журнал событий раунда">
        <div className="panel-header">
          <h3 className="panel-title">
            <Clock size={15} className="accent-icon" aria-hidden="true" />
            <span>Журнал событий раунда</span>
          </h3>
          {round && (
            <span className="status-badge badge-neutral">
              <span>
                Старт: <strong className="mono">{formatIsoTime(round.started_at)}</strong> ·
                Показ: <strong className="mono">{formatIsoTime(round.shown_at)}</strong>
              </span>
            </span>
          )}
        </div>
        <div className="panel-body">
          {!round || round.events.length === 0 ? (
            <p style={{ margin: 0, fontSize: "13px", color: "var(--text-muted)" }}>
              События появятся после запуска живого раунда. При обновлении страницы (F5) ID раунда,
              таймер и журнал автоматически восстанавливаются с сервера.
            </p>
          ) : (
            <ul className="summary-list">
              {round.events.map((ev, idx) => (
                <li key={`${ev.timestamp}-${idx}`} className="summary-item">
                  <div className="summary-item-top">
                    <span className="summary-item-title">{ev.message}</span>
                    <span className="status-badge badge-neutral">
                      <span className="mono">{formatIsoTime(ev.timestamp)}</span>
                    </span>
                  </div>
                  <p className="summary-item-desc">
                    Тип: <span className="mono">{ev.kind}</span>
                    {ev.snapshot_id ? (
                      <>
                        {" "}
                        · Снимок: <span className="mono">{ev.snapshot_id}</span>
                      </>
                    ) : null}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {history.length > 0 && (
        <section className="panel-card" aria-label="Завершённые раунды сессии">
          <div className="panel-header">
            <h3 className="panel-title">Завершённые раунды ({history.length})</h3>
          </div>
          <div className="panel-body">
            <ul className="summary-list">
              {history.map((r) => {
                const f = formatRoundDuration(r.duration_ms ?? 0, r.within_limit, r.limit_ms);
                return (
                  <li key={r.id} className="summary-item">
                    <div className="summary-item-top">
                      <span className="summary-item-title mono">
                        {r.id} ({r.baseline_snapshot_id} → {r.detected_snapshot_id ?? "—"})
                      </span>
                      <span
                        className={`status-badge ${
                          f.verdict === "within_limit" ? "badge-ok" : "badge-danger"
                        }`}
                      >
                        <span>
                          {f.secondsText} · {f.verdictLabel}
                        </span>
                      </span>
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>
        </section>
      )}
    </div>
  );
}
