import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Eye,
  Play,
  RefreshCw,
  Server,
  Shield,
  Target,
  Timer,
  UserCheck,
} from "lucide-react";
import {
  GoalSpec,
  JuryRound,
  LabSummaryResponse,
  Report,
  Role,
} from "../api/types";

export interface TopBarProps {
  lab: LabSummaryResponse | null;
  report: Report | null;
  selectedGoalId: string;
  onSelectGoal: (goalId: string) => void;
  role: Role;
  onChangeRole: (role: Role) => void;
  onRecheck: () => void;
  isCheckRunning: boolean;
  isRefreshingPreviousVisible: boolean;
  refreshNotice: string | null;
  isStaleByClock: boolean;
  snapshotAgeSec: number | null;
  activeRound: JuryRound | null;
  nowMs: number;
  onOpenRoundTab: () => void;
}

const FALLBACK_GOALS: GoalSpec[] = [
  {
    id: "db_any",
    name: "Любой доступ к db",
    description: "Основная цель: любой доступ к базе db",
    target_node: "db",
    access_level: "any",
    is_default: true,
  },
  {
    id: "db_admin",
    name: "Административный доступ к db",
    description: "Дополнительный режим: административный доступ к базе db",
    target_node: "db",
    access_level: "admin",
    is_default: false,
  },
];

function formatClockTime(iso: string | null | undefined): string {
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

function formatRoundElapsed(startedAtIso: string, nowMs: number): string {
  const startMs = Date.parse(startedAtIso);
  if (!Number.isFinite(startMs)) {
    return "0.0 с";
  }
  const elapsedSec = Math.max(0, (nowMs - startMs) / 1000);
  return `${elapsedSec.toFixed(1)} с`;
}

export function TopBar({
  lab,
  report,
  selectedGoalId,
  onSelectGoal,
  role,
  onChangeRole,
  onRecheck,
  isCheckRunning,
  isRefreshingPreviousVisible,
  refreshNotice,
  isStaleByClock,
  snapshotAgeSec,
  activeRound,
  nowMs,
  onOpenRoundTab,
}: TopBarProps) {
  const goals = lab && lab.goals.length > 0 ? lab.goals : FALLBACK_GOALS;
  const expectedNodes =
    report?.snapshot.expected_nodes_count ?? lab?.nodes.length ?? 6;
  const observedNodes = report?.snapshot.observed_nodes_count ?? null;
  const coverageComplete =
    observedNodes !== null && observedNodes >= expectedNodes;

  const isRoundActive =
    activeRound !== null &&
    (activeRound.status === "running" ||
      activeRound.status === "awaiting_render");

  const startLabel =
    lab?.start.label ??
    (report
      ? `${report.snapshot.start_privilege}@${report.snapshot.start_node}`
      : "user@ws");

  const isDemoMode = (report?.snapshot.mode ?? lab?.mode) === "demo";

  return (
    <header className="topbar" aria-label="Панель состояния стенда">
      <div className="topbar-row">
        <div className="topbar-identity">
          <div className="topbar-brand">
            <Shield size={18} className="accent-icon" aria-hidden="true" />
            <span className="topbar-stand-name">
              {lab?.lab_name ?? "Учебный стенд (6 узлов)"}
            </span>
          </div>

          <span
            className={`status-badge ${isDemoMode ? "badge-warn" : "badge-neutral"}`}
            title="Явный режим работы приложения"
          >
            <Server size={13} aria-hidden="true" />
            <span>{isDemoMode ? "Демо" : "Стенд"}</span>
          </span>

          <span className="meta-chip" title="Исходное состояние модели">
            <span>Старт:</span>
            <strong className="mono">{startLabel}</strong>
          </span>
        </div>

        <div className="topbar-controls">
          <label className="control-group" htmlFor="goal-select">
            <Target size={14} className="muted-icon" aria-hidden="true" />
            <span className="control-label">Цель:</span>
            <select
              id="goal-select"
              className="select-input"
              value={selectedGoalId}
              onChange={(e) => onSelectGoal(e.target.value)}
            >
              {goals.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </label>

          <div className="topbar-metrics">
            <span
              className={`status-badge ${
                report === null
                  ? "badge-neutral"
                  : isStaleByClock
                    ? "badge-warn"
                    : "badge-ok"
              }`}
              title={
                report
                  ? `Снимок ${report.snapshot.id}, возраст ${snapshotAgeSec ?? 0} с`
                  : "Снимок ещё не получен"
              }
            >
              {isStaleByClock ? (
                <AlertTriangle size={13} aria-hidden="true" />
              ) : (
                <Clock size={13} aria-hidden="true" />
              )}
              <span>
                Снимок: <strong className="mono">{formatClockTime(report?.snapshot.completed_at)}</strong>
                {report && snapshotAgeSec !== null
                  ? isStaleByClock
                    ? ` (Устарел · ${snapshotAgeSec} с)`
                    : ` (Свежий · ${snapshotAgeSec} с)`
                  : ""}
              </span>
            </span>

            <span
              className={`status-badge ${
                observedNodes === null
                  ? "badge-neutral"
                  : coverageComplete
                    ? "badge-ok"
                    : "badge-warn"
              }`}
              title="Охват зарегистрированных узлов стенда"
            >
              {coverageComplete ? (
                <CheckCircle2 size={13} aria-hidden="true" />
              ) : (
                <AlertTriangle size={13} aria-hidden="true" />
              )}
              <span>
                Охват:{" "}
                <strong className="mono">
                  {observedNodes !== null
                    ? `${observedNodes}/${expectedNodes}`
                    : `—/${expectedNodes}`}
                </strong>
              </span>
            </span>

            {isRoundActive && activeRound && (
              <button
                type="button"
                className="status-badge badge-accent round-pill-btn"
                onClick={onOpenRoundTab}
                title="Перейти к активному раунду жюри"
              >
                <Timer size={13} aria-hidden="true" />
                <span>
                  Раунд жюри:{" "}
                  <strong className="mono">
                    {formatRoundElapsed(activeRound.started_at, nowMs)}
                  </strong>
                </span>
              </button>
            )}
          </div>

          <div className="role-switcher" role="group" aria-label="Роль пользователя">
            <button
              type="button"
              className={`role-btn ${role === "operator" ? "role-btn-active" : ""}`}
              onClick={() => onChangeRole("operator")}
              aria-pressed={role === "operator"}
            >
              <UserCheck size={13} aria-hidden="true" />
              <span>Оператор</span>
            </button>
            <button
              type="button"
              className={`role-btn ${role === "observer" ? "role-btn-active" : ""}`}
              onClick={() => onChangeRole("observer")}
              aria-pressed={role === "observer"}
            >
              <Eye size={13} aria-hidden="true" />
              <span>Наблюдатель</span>
            </button>
          </div>

          <button
            type="button"
            className="primary-btn"
            onClick={onRecheck}
            disabled={role === "observer" || isCheckRunning}
            title={
              role === "observer"
                ? "В режиме наблюдателя запуск проверки отключён"
                : "Запустить новую проверку стенда и рабочих операций"
            }
          >
            {isCheckRunning ? (
              <RefreshCw size={14} className="spin" aria-hidden="true" />
            ) : (
              <Play size={14} aria-hidden="true" />
            )}
            <span>{isCheckRunning ? "Проверка…" : "Проверить снова"}</span>
          </button>
        </div>
      </div>

      {isRefreshingPreviousVisible && refreshNotice && (
        <div className="refresh-banner" role="status" aria-live="polite">
          <RefreshCw size={14} className="spin" aria-hidden="true" />
          <span>{refreshNotice}</span>
        </div>
      )}
    </header>
  );
}
