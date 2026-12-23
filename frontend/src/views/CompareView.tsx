import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  GitCompare,
  MinusCircle,
  PlusCircle,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { apiClient, ApiError } from "../api/client";
import {
  AccessLevel,
  AttackPath,
  ComparisonResult,
  OperationCheckResult,
  OperationStatus,
  OverallVerdict,
  PathStatus,
  Role,
  Snapshot,
} from "../api/types";

export interface CompareViewProps {
  snapshots: Snapshot[];
  role: Role;
  onRefreshSnapshots: () => void;
}

interface ErrorBannerState {
  message: string;
  details: Array<{ field: string | null; reason: string }>;
}

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) {
    return "—";
  }
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) {
    return iso;
  }
  return new Date(ms).toLocaleString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatShortTime(iso: string | null | undefined): string {
  if (!iso) {
    return "—";
  }
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) {
    return iso;
  }
  return new Date(ms).toLocaleTimeString("ru-RU", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatAccessLevel(level: AccessLevel | null | undefined): string {
  if (level === "admin") {
    return "Административный (admin)";
  }
  if (level === "any") {
    return "Любой доступ (any)";
  }
  return "—";
}

function areSnapshotsComparableKeyMatch(a: Snapshot, b: Snapshot): boolean {
  return (
    a.id !== b.id &&
    a.goal_id === b.goal_id &&
    a.access_level === b.access_level &&
    a.start_node === b.start_node &&
    a.start_privilege === b.start_privilege &&
    a.target_node === b.target_node &&
    a.rules_version === b.rules_version &&
    a.inventory_version === b.inventory_version
  );
}

function sortSnapshotsNewestFirst(snapshots: Snapshot[]): Snapshot[] {
  return [...snapshots].sort((a, b) => {
    const tA = Date.parse(a.completed_at);
    const tB = Date.parse(b.completed_at);
    if (Number.isFinite(tA) && Number.isFinite(tB) && tB !== tA) {
      return tB - tA;
    }
    return b.id.localeCompare(a.id);
  });
}

function pickDefaultPair(orderedNewestFirst: Snapshot[]): {
  beforeId: string;
  afterId: string;
} {
  if (orderedNewestFirst.length === 0) {
    return { beforeId: "", afterId: "" };
  }
  if (orderedNewestFirst.length === 1) {
    return {
      beforeId: orderedNewestFirst[0].id,
      afterId: orderedNewestFirst[0].id,
    };
  }

  for (let i = 0; i < orderedNewestFirst.length; i += 1) {
    const afterSnap = orderedNewestFirst[i];
    for (let j = i + 1; j < orderedNewestFirst.length; j += 1) {
      const beforeSnap = orderedNewestFirst[j];
      if (areSnapshotsComparableKeyMatch(beforeSnap, afterSnap)) {
        return { beforeId: beforeSnap.id, afterId: afterSnap.id };
      }
    }
  }

  return {
    beforeId: orderedNewestFirst[1].id,
    afterId: orderedNewestFirst[0].id,
  };
}

function getVerdictPresentation(verdict: OverallVerdict | null): {
  className: string;
  label: string;
  isOk: boolean;
} {
  switch (verdict) {
    case "no_paths_verified":
      return {
        className: "badge-ok",
        label: "Подтверждено безопасно",
        isOk: true,
      };
    case "plan_rejected_ops_failed":
      return {
        className: "badge-danger",
        label: "План не принят",
        isOk: false,
      };
    case "mgmt_isolation_violated":
      return {
        className: "badge-danger",
        label: "Нарушена изоляция mgmt",
        isOk: false,
      };
    case "incomplete_check":
      return {
        className: "badge-warn",
        label: "Проверка неполная",
        isOk: false,
      };
    case "paths_found":
      return {
        className: "badge-danger",
        label: "Обнаружены пути",
        isOk: false,
      };
    default:
      return {
        className: "badge-neutral",
        label: "Результат сравнения",
        isOk: false,
      };
  }
}

function getPathStatusBadge(status: PathStatus): {
  className: string;
  label: string;
} {
  switch (status) {
    case "confirmed":
      return { className: "badge-danger", label: "Подтверждён" };
    case "conditional":
      return { className: "badge-warn", label: "Условно" };
    case "insufficient_data":
      return { className: "badge-neutral", label: "Недостаточно данных" };
  }
}

function getOperationStatusBadge(status: OperationStatus): {
  className: string;
  label: string;
  isOk: boolean;
} {
  switch (status) {
    case "passed":
      return { className: "badge-ok", label: "Работает", isOk: true };
    case "failed":
      return { className: "badge-danger", label: "Сбой", isOk: false };
    case "baseline_failed":
      return { className: "badge-danger", label: "Исходный сбой", isOk: false };
    case "not_run":
      return { className: "badge-neutral", label: "Не проверялась", isOk: false };
  }
}

function describeOperationDiff(
  beforeOp: OperationCheckResult | undefined,
  afterOp: OperationCheckResult | undefined
): { className: string; text: string } {
  if (!beforeOp && !afterOp) {
    return { className: "badge-neutral", text: "Нет данных" };
  }
  if (!beforeOp && afterOp) {
    return {
      className: afterOp.status === "passed" ? "badge-ok" : "badge-warn",
      text: "Добавлена проверка",
    };
  }
  if (beforeOp && !afterOp) {
    return { className: "badge-warn", text: "Отсутствует после" };
  }
  if (!beforeOp || !afterOp) {
    return { className: "badge-neutral", text: "—" };
  }

  if (beforeOp.status === "passed" && afterOp.status === "passed") {
    return { className: "badge-ok", text: "Сохранена (работает)" };
  }
  if (beforeOp.status !== "passed" && afterOp.status === "passed") {
    return { className: "badge-ok", text: "Восстановлена" };
  }
  if (beforeOp.status === "passed" && afterOp.status !== "passed") {
    return {
      className: "badge-danger",
      text: "Нарушена после изменений",
    };
  }
  return { className: "badge-danger", text: "Сбой сохраняется" };
}

function formatApiError(err: unknown): ErrorBannerState {
  if (err instanceof ApiError) {
    return {
      message: err.message,
      details: err.details,
    };
  }
  if (err instanceof Error) {
    return { message: err.message, details: [] };
  }
  return { message: "Не удалось выполнить сравнение снимков.", details: [] };
}

interface PathListSectionProps {
  title: string;
  emptyText: string;
  paths: AttackPath[];
  badgeClassName: string;
  weightsVersionChanged: boolean;
  icon: "removed" | "added" | "persisted";
}

function PathListSection({
  title,
  emptyText,
  paths,
  badgeClassName,
  weightsVersionChanged,
  icon,
}: PathListSectionProps) {
  return (
    <section className="panel-card" aria-label={title}>
      <div className="panel-header">
        <h3 className="panel-title">
          {icon === "removed" ? (
            <MinusCircle size={15} className="accent-icon" aria-hidden="true" />
          ) : icon === "added" ? (
            <PlusCircle size={15} className="muted-icon" aria-hidden="true" />
          ) : (
            <GitCompare size={15} className="muted-icon" aria-hidden="true" />
          )}
          <span>{title}</span>
        </h3>
        <span className={`status-badge ${badgeClassName}`}>
          <span className="mono">{paths.length}</span>
        </span>
      </div>
      <div className="panel-body">
        {paths.length === 0 ? (
          <p className="summary-item-desc" style={{ padding: "6px 2px" }}>
            {emptyText}
          </p>
        ) : (
          <ul className="summary-list">
            {paths.map((path, idx) => {
              const statusBadge = getPathStatusBadge(path.status);
              return (
                <li key={path.id} className="summary-item">
                  <div className="summary-item-top">
                    <span className="summary-item-title">
                      Путь #{path.display_index ?? idx + 1}:{" "}
                      <span className="mono">{path.nodes_involved.join(" → ")}</span>
                    </span>
                    <div className="topbar-controls">
                      <span className={`status-badge ${statusBadge.className}`}>
                        <span>{statusBadge.label}</span>
                      </span>
                      {path.uses_manual_fact && (
                        <span className="status-badge badge-warn">
                          <span>Ручной факт</span>
                        </span>
                      )}
                      {path.uses_simulation && (
                        <span className="status-badge badge-warn">
                          <span>Имитация</span>
                        </span>
                      )}
                      <span
                        className="status-badge badge-neutral"
                        title={
                          weightsVersionChanged
                            ? "Версия весов изменилась — не сравнивать баллы напрямую без пересчёта"
                            : "Суммарная сложность действий в модели"
                        }
                      >
                        <span>
                          Сложность:{" "}
                          <strong className="mono">{path.complexity_score}</strong>
                          {weightsVersionChanged ? " (веса изменились)" : ""}
                        </span>
                      </span>
                    </div>
                  </div>
                  <p className="summary-item-desc">{path.explanation}</p>
                  <p
                    className="summary-item-desc mono"
                    style={{ marginTop: 4, color: "var(--text-muted)", fontSize: 11 }}
                  >
                    ID: {path.id}
                  </p>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}

export function CompareView({
  snapshots,
  role,
  onRefreshSnapshots,
}: CompareViewProps) {
  const orderedSnapshots = useMemo(
    () => sortSnapshotsNewestFirst(snapshots),
    [snapshots]
  );

  const defaultPair = useMemo(
    () => pickDefaultPair(orderedSnapshots),
    [orderedSnapshots]
  );

  const [beforeId, setBeforeId] = useState<string>(defaultPair.beforeId);
  const [afterId, setAfterId] = useState<string>(defaultPair.afterId);
  const [comparison, setComparison] = useState<ComparisonResult | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [error, setError] = useState<ErrorBannerState | null>(null);

  const requestSeqRef = useRef<number>(0);

  // Sync default selection when snapshots load or previously selected snapshots disappear
  useEffect(() => {
    const idSet = new Set(orderedSnapshots.map((s) => s.id));
    const hasBefore = beforeId !== "" && idSet.has(beforeId);
    const hasAfter = afterId !== "" && idSet.has(afterId);

    if (!hasBefore || !hasAfter) {
      setBeforeId(defaultPair.beforeId);
      setAfterId(defaultPair.afterId);
    }
  }, [orderedSnapshots, defaultPair, beforeId, afterId]);

  const runCompare = useCallback(
    async (targetBeforeId: string, targetAfterId: string) => {
      if (!targetBeforeId || !targetAfterId) {
        setComparison(null);
        return;
      }

      const seq = requestSeqRef.current + 1;
      requestSeqRef.current = seq;
      setIsLoading(true);
      setError(null);

      try {
        const result = await apiClient.compareSnapshots(
          targetBeforeId,
          targetAfterId,
          { role }
        );
        if (requestSeqRef.current !== seq) {
          return;
        }
        setComparison(result);
      } catch (err) {
        if (requestSeqRef.current !== seq) {
          return;
        }
        setError(formatApiError(err));
      } finally {
        if (requestSeqRef.current === seq) {
          setIsLoading(false);
        }
      }
    },
    [role]
  );

  useEffect(() => {
    if (beforeId && afterId) {
      void runCompare(beforeId, afterId);
    } else {
      setComparison(null);
    }
  }, [beforeId, afterId, runCompare]);

  const beforeSnap = useMemo(
    () => orderedSnapshots.find((s) => s.id === beforeId) ?? null,
    [orderedSnapshots, beforeId]
  );
  const afterSnap = useMemo(
    () => orderedSnapshots.find((s) => s.id === afterId) ?? null,
    [orderedSnapshots, afterId]
  );

  const mergedOperationRows = useMemo(() => {
    if (!comparison) {
      return [];
    }
    const beforeMap = new Map(
      comparison.before_operations.map((op) => [op.operation_id, op])
    );
    const afterMap = new Map(
      comparison.after_operations.map((op) => [op.operation_id, op])
    );

    const priorityOrder = ["web_health", "backup_verify"];
    const allIds = Array.from(
      new Set([
        ...priorityOrder.filter((id) => beforeMap.has(id) || afterMap.has(id)),
        ...comparison.before_operations.map((op) => op.operation_id),
        ...comparison.after_operations.map((op) => op.operation_id),
      ])
    );

    return allIds.map((opId) => {
      const beforeOp = beforeMap.get(opId);
      const afterOp = afterMap.get(opId);
      return {
        operationId: opId,
        name: afterOp?.name ?? beforeOp?.name ?? opId,
        nodeId: afterOp?.node_id ?? beforeOp?.node_id ?? "—",
        beforeOp,
        afterOp,
      };
    });
  }, [comparison]);

  const verdictBadge = comparison
    ? getVerdictPresentation(comparison.verdict)
    : null;

  return (
    <section
      className="panel-card"
      aria-label="Сравнение До и После"
      style={{ flex: 1, minHeight: 0 }}
    >
      <div className="panel-header" style={{ flexWrap: "wrap" }}>
        <h2 className="panel-title">
          <GitCompare size={16} className="accent-icon" aria-hidden="true" />
          <span>До / После — сравнение снимков</span>
        </h2>

        <div className="topbar-controls">
          <span className="status-badge badge-neutral">
            <span>
              Снимков в истории:{" "}
              <strong className="mono">{orderedSnapshots.length}</strong>
            </span>
          </span>
          <button
            type="button"
            className="secondary-btn"
            onClick={onRefreshSnapshots}
            title="Обновить список снимков"
          >
            <RefreshCw size={13} aria-hidden="true" />
            <span>Обновить снимки</span>
          </button>
        </div>
      </div>

      <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {orderedSnapshots.length === 0 ? (
          <div className="empty-state">
            <GitCompare size={28} className="muted-icon" aria-hidden="true" />
            <h2>Снимки для сравнения отсутствуют</h2>
            <p>
              Сравнение сопоставимых снимков (одинаковый состав стенда, старт, цель,
              уровень доступа и версия правил) появится после создания снимков.
            </p>
          </div>
        ) : (
          <>
            {/* Селекторы «До» и «После» */}
            <div
              className="summary-item"
              style={{
                display: "flex",
                flexWrap: "wrap",
                alignItems: "flex-end",
                gap: 10,
                background: "var(--bg-muted)",
              }}
            >
              <label
                className="control-group"
                htmlFor="compare-before-select"
                style={{ flex: "1 1 280px", flexDirection: "column", alignItems: "stretch" }}
              >
                <span className="control-label">Снимок «До» (исходный):</span>
                <select
                  id="compare-before-select"
                  className="select-input"
                  value={beforeId}
                  onChange={(e) => setBeforeId(e.target.value)}
                >
                  {orderedSnapshots.map((snap) => (
                    <option key={snap.id} value={snap.id}>
                      {snap.id} · {formatShortTime(snap.completed_at)} · {snap.goal_id} (
                      {snap.access_level}) · {snap.observed_nodes_count}/
                      {snap.expected_nodes_count}
                    </option>
                  ))}
                </select>
              </label>

              <button
                type="button"
                className="secondary-btn"
                onClick={() => {
                  setBeforeId(afterId);
                  setAfterId(beforeId);
                }}
                disabled={!beforeId || !afterId}
                title="Поменять снимки «До» и «После» местами"
                style={{ height: 30 }}
              >
                <ArrowLeftRight size={13} aria-hidden="true" />
                <span>Местами</span>
              </button>

              <label
                className="control-group"
                htmlFor="compare-after-select"
                style={{ flex: "1 1 280px", flexDirection: "column", alignItems: "stretch" }}
              >
                <span className="control-label">Снимок «После» (новый):</span>
                <select
                  id="compare-after-select"
                  className="select-input"
                  value={afterId}
                  onChange={(e) => setAfterId(e.target.value)}
                >
                  {orderedSnapshots.map((snap) => (
                    <option key={snap.id} value={snap.id}>
                      {snap.id} · {formatShortTime(snap.completed_at)} · {snap.goal_id} (
                      {snap.access_level}) · {snap.observed_nodes_count}/
                      {snap.expected_nodes_count}
                    </option>
                  ))}
                </select>
              </label>

              <button
                type="button"
                className="primary-btn"
                onClick={() => {
                  void runCompare(beforeId, afterId);
                }}
                disabled={!beforeId || !afterId || isLoading}
              >
                <RefreshCw
                  size={13}
                  className={isLoading ? "spin" : undefined}
                  aria-hidden="true"
                />
                <span>{isLoading ? "Сравнение…" : "Сравнить"}</span>
              </button>

              <button
                type="button"
                className="secondary-btn"
                onClick={() => {
                  setBeforeId(defaultPair.beforeId);
                  setAfterId(defaultPair.afterId);
                }}
                disabled={
                  !defaultPair.beforeId ||
                  (beforeId === defaultPair.beforeId && afterId === defaultPair.afterId)
                }
                style={{ height: 30 }}
              >
                <span>Последние сопоставимые</span>
              </button>
            </div>

            {orderedSnapshots.length === 1 && (
              <div
                className="status-badge badge-warn"
                style={{ whiteSpace: "normal", padding: "8px 10px" }}
              >
                <AlertTriangle size={15} aria-hidden="true" />
                <span>
                  В истории пока только один снимок. Для сравнения изменений «До / После»
                  выполните ещё одну проверку стенда.
                </span>
              </div>
            )}

            {error && (
              <div className="error-banner" role="alert">
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  <div className="error-banner-msg">
                    <AlertTriangle size={16} aria-hidden="true" />
                    <span>{error.message}</span>
                  </div>
                  {error.details.length > 0 && (
                    <ul style={{ margin: "2px 0 0 22px", padding: 0, fontSize: 12 }}>
                      {error.details.map((d, i) => (
                        <li key={i}>
                          {d.field ? (
                            <>
                              <span className="mono">{d.field}</span>: {d.reason}
                            </>
                          ) : (
                            d.reason
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}

            {comparison && (
              <>
                {/* Метаданные двух снимков: два ID, два времени, цель, уровень доступа, версия правил */}
                <div className="grid-2col">
                  <div className="kpi-box">
                    <div className="kpi-label">Снимок «До»</div>
                    <div className="kpi-value mono" style={{ fontSize: 13 }}>
                      {comparison.before_snapshot_id}
                    </div>
                    <div className="summary-item-desc" style={{ marginTop: 3 }}>
                      Время:{" "}
                      <strong>
                        {formatDateTime(
                          comparison.before_at ?? beforeSnap?.completed_at
                        )}
                      </strong>
                      {beforeSnap && (
                        <>
                          {" · "}Цель: <span className="mono">{beforeSnap.goal_id}</span> (
                          <span className="mono">{beforeSnap.access_level}</span>)
                          {" · "}Охват:{" "}
                          <span className="mono">
                            {beforeSnap.observed_nodes_count}/
                            {beforeSnap.expected_nodes_count}
                          </span>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="kpi-box">
                    <div className="kpi-label">Снимок «После»</div>
                    <div className="kpi-value mono" style={{ fontSize: 13 }}>
                      {comparison.after_snapshot_id}
                    </div>
                    <div className="summary-item-desc" style={{ marginTop: 3 }}>
                      Время:{" "}
                      <strong>
                        {formatDateTime(
                          comparison.after_at ?? afterSnap?.completed_at
                        )}
                      </strong>
                      {afterSnap && (
                        <>
                          {" · "}Цель: <span className="mono">{afterSnap.goal_id}</span> (
                          <span className="mono">{afterSnap.access_level}</span>)
                          {" · "}Охват:{" "}
                          <span className="mono">
                            {afterSnap.observed_nodes_count}/
                            {afterSnap.expected_nodes_count}
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                <div
                  className="topbar-controls"
                  style={{
                    padding: "6px 10px",
                    background: "var(--bg-page)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: 6,
                  }}
                >
                  <span className="meta-chip">
                    <span>Цель:</span>
                    <strong className="mono">
                      {comparison.goal_id ??
                        (beforeSnap && afterSnap && beforeSnap.goal_id === afterSnap.goal_id
                          ? beforeSnap.goal_id
                          : `${beforeSnap?.goal_id ?? "?"} ≠ ${afterSnap?.goal_id ?? "?"}`)}
                    </strong>
                  </span>
                  <span className="meta-chip">
                    <span>Уровень доступа:</span>
                    <strong>
                      {comparison.access_level
                        ? formatAccessLevel(comparison.access_level)
                        : beforeSnap && afterSnap
                          ? `${beforeSnap.access_level} / ${afterSnap.access_level}`
                          : "—"}
                    </strong>
                  </span>
                  <span className="meta-chip">
                    <span>Версия правил:</span>
                    <strong className="mono">
                      {comparison.rules_version
                        ? `v${comparison.rules_version}`
                        : beforeSnap && afterSnap
                          ? `v${beforeSnap.rules_version} / v${afterSnap.rules_version}`
                          : "—"}
                    </strong>
                  </span>
                </div>

                {/* Отказ сравнения при comparable === false */}
                {!comparison.comparable ? (
                  <div
                    role="alert"
                    style={{
                      padding: "12px 14px",
                      borderRadius: 8,
                      background: "var(--danger-bg)",
                      border: "1px solid var(--danger-border)",
                      color: "var(--danger-text)",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 8,
                        fontWeight: 700,
                        fontSize: 14,
                        marginBottom: 6,
                      }}
                    >
                      <ShieldAlert size={18} aria-hidden="true" />
                      <span>
                        Прямое сравнение заблокировано — снимки несопоставимы
                      </span>
                    </div>
                    <p style={{ margin: "0 0 6px", fontSize: 13 }}>
                      Сравнение «До / После» допустимо только при одинаковом составе и
                      границах стенда, старте, цели, уровне доступа и версии правил.
                    </p>
                    {comparison.refusal_reasons.length > 0 ? (
                      <ul style={{ margin: 0, paddingLeft: 20, fontSize: 13 }}>
                        {comparison.refusal_reasons.map((reason, idx) => (
                          <li key={idx} style={{ marginBottom: 2 }}>
                            {reason}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p style={{ margin: 0, fontSize: 13 }}>
                        Причина отказа не указана сервером.
                      </p>
                    )}
                  </div>
                ) : (
                  <>
                    {/* Итог сравнения: verdict + verdict_text со значком и словами */}
                    <div
                      className="verdict-strip"
                      style={{
                        borderColor: verdictBadge?.isOk
                          ? "var(--ok-border)"
                          : "var(--border-color)",
                        background: verdictBadge?.isOk
                          ? "var(--ok-bg)"
                          : "var(--bg-surface)",
                      }}
                    >
                      <div className="verdict-text-group">
                        <h3
                          style={{
                            margin: 0,
                            fontSize: 16,
                            fontWeight: 700,
                            color: "var(--text-primary)",
                          }}
                        >
                          {comparison.verdict_text || verdictBadge?.label}
                        </h3>
                        <p>
                          Исчезло путей:{" "}
                          <strong className="mono">{comparison.removed_paths.length}</strong>{" "}
                          · Появилось:{" "}
                          <strong className="mono">{comparison.added_paths.length}</strong>{" "}
                          · Сохранилось:{" "}
                          <strong className="mono">
                            {comparison.persisted_paths.length}
                          </strong>
                        </p>
                      </div>

                      {verdictBadge && (
                        <span className={`status-badge ${verdictBadge.className}`}>
                          {verdictBadge.isOk ? (
                            <ShieldCheck size={15} aria-hidden="true" />
                          ) : (
                            <ShieldAlert size={15} aria-hidden="true" />
                          )}
                          <span>{verdictBadge.label}</span>
                        </span>
                      )}
                    </div>

                    {/* Предупреждение при weights_version_changed */}
                    {comparison.weights_version_changed && (
                      <div
                        role="status"
                        style={{
                          padding: "8px 12px",
                          borderRadius: 6,
                          background: "var(--warn-bg)",
                          border: "1px solid var(--warn-border)",
                          color: "var(--warn-text)",
                          display: "flex",
                          alignItems: "center",
                          gap: 8,
                          fontSize: 13,
                          fontWeight: 600,
                        }}
                      >
                        <AlertTriangle size={16} aria-hidden="true" />
                        <span>
                          Изменилась версия весов сложности: оценки в баллах «До» и «После»
                          нельзя сравнивать напрямую без пересчёта в одной версии весов.
                        </span>
                      </div>
                    )}

                    {/* Отдельная строка: Изменения ручных фактов */}
                    <div
                      className="summary-item"
                      style={{
                        background:
                          comparison.manual_fact_changes.length > 0
                            ? "var(--warn-bg)"
                            : "var(--bg-page)",
                        borderColor:
                          comparison.manual_fact_changes.length > 0
                            ? "var(--warn-border)"
                            : "var(--border-subtle)",
                      }}
                    >
                      <div className="summary-item-top">
                        <span className="summary-item-title">
                          Изменения ручных фактов
                        </span>
                        <span
                          className={`status-badge ${
                            comparison.manual_fact_changes.length > 0
                              ? "badge-warn"
                              : "badge-neutral"
                          }`}
                        >
                          <span>
                            Изменений:{" "}
                            <strong className="mono">
                              {comparison.manual_fact_changes.length}
                            </strong>
                          </span>
                        </span>
                      </div>
                      {comparison.manual_fact_changes.length === 0 ? (
                        <p className="summary-item-desc">
                          Между снимками состав ручных фактов не менялся.
                        </p>
                      ) : (
                        <ul
                          style={{
                            margin: "4px 0 0",
                            paddingLeft: 18,
                            fontSize: 12,
                            color: "var(--text-primary)",
                          }}
                        >
                          {comparison.manual_fact_changes.map((change, idx) => (
                            <li key={idx} style={{ marginBottom: 2 }}>
                              {change}
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    {/* Отдельные списки: Исчезнувшие, Появившиеся, Сохранившиеся пути */}
                    <div className="grid-3col">
                      <PathListSection
                        title="Исчезнувшие пути"
                        emptyText="Устранённых путей нет."
                        paths={comparison.removed_paths}
                        badgeClassName={
                          comparison.removed_paths.length > 0
                            ? "badge-ok"
                            : "badge-neutral"
                        }
                        weightsVersionChanged={comparison.weights_version_changed}
                        icon="removed"
                      />
                      <PathListSection
                        title="Появившиеся пути"
                        emptyText="Новых путей не обнаружено."
                        paths={comparison.added_paths}
                        badgeClassName={
                          comparison.added_paths.length > 0
                            ? "badge-danger"
                            : "badge-neutral"
                        }
                        weightsVersionChanged={comparison.weights_version_changed}
                        icon="added"
                      />
                      <PathListSection
                        title="Сохранившиеся пути"
                        emptyText="Сохранившихся путей нет."
                        paths={comparison.persisted_paths}
                        badgeClassName={
                          comparison.persisted_paths.length > 0
                            ? "badge-warn"
                            : "badge-neutral"
                        }
                        weightsVersionChanged={comparison.weights_version_changed}
                        icon="persisted"
                      />
                    </div>

                    {/* Сравнительная таблица обязательных рабочих операций «До» и «После» */}
                    <section
                      className="panel-card"
                      aria-label="Сравнение обязательных рабочих операций До и После"
                    >
                      <div className="panel-header">
                        <h3 className="panel-title">
                          <CheckCircle2
                            size={15}
                            className="accent-icon"
                            aria-hidden="true"
                          />
                          <span>
                            Обязательные рабочие операции: «До» и «После»
                          </span>
                        </h3>
                        <span className="status-badge badge-neutral">
                          <span>Операций: {mergedOperationRows.length}</span>
                        </span>
                      </div>

                      {mergedOperationRows.length === 0 ? (
                        <p className="summary-item-desc">
                          Сведения о проверке рабочих операций отсутствуют в выбранных
                          снимках.
                        </p>
                      ) : (
                        <div style={{ overflowX: "auto" }}>
                          <table
                            style={{
                              width: "100%",
                              borderCollapse: "collapse",
                              fontSize: 13,
                            }}
                          >
                            <thead>
                              <tr
                                style={{
                                  textAlign: "left",
                                  borderBottom: "1px solid var(--border-color)",
                                  background: "var(--bg-muted)",
                                }}
                              >
                                <th style={{ padding: "7px 10px" }}>Операция</th>
                                <th style={{ padding: "7px 10px" }}>До</th>
                                <th style={{ padding: "7px 10px" }}>После</th>
                                <th style={{ padding: "7px 10px" }}>
                                  Изменение и восстановление
                                </th>
                              </tr>
                            </thead>
                            <tbody>
                              {mergedOperationRows.map((row) => {
                                const beforeBadge = row.beforeOp
                                  ? getOperationStatusBadge(row.beforeOp.status)
                                  : null;
                                const afterBadge = row.afterOp
                                  ? getOperationStatusBadge(row.afterOp.status)
                                  : null;
                                const diff = describeOperationDiff(
                                  row.beforeOp,
                                  row.afterOp
                                );

                                return (
                                  <tr
                                    key={row.operationId}
                                    style={{
                                      borderBottom: "1px solid var(--border-subtle)",
                                      verticalAlign: "top",
                                    }}
                                  >
                                    <td style={{ padding: "8px 10px" }}>
                                      <div style={{ fontWeight: 700 }}>{row.name}</div>
                                      <div
                                        className="mono"
                                        style={{
                                          fontSize: 12,
                                          color: "var(--text-muted)",
                                        }}
                                      >
                                        {row.operationId} · узел {row.nodeId}
                                      </div>
                                    </td>
                                    <td style={{ padding: "8px 10px" }}>
                                      {row.beforeOp && beforeBadge ? (
                                        <div
                                          style={{
                                            display: "flex",
                                            flexDirection: "column",
                                            gap: 4,
                                            alignItems: "flex-start",
                                          }}
                                        >
                                          <span
                                            className={`status-badge ${beforeBadge.className}`}
                                          >
                                            {beforeBadge.isOk ? (
                                              <CheckCircle2 size={12} aria-hidden="true" />
                                            ) : (
                                              <AlertTriangle size={12} aria-hidden="true" />
                                            )}
                                            <span>{beforeBadge.label}</span>
                                          </span>
                                          <span
                                            style={{
                                              fontSize: 12,
                                              color: "var(--text-secondary)",
                                            }}
                                          >
                                            {row.beforeOp.error ?? row.beforeOp.details}
                                            {row.beforeOp.duration_ms !== null
                                              ? ` (${row.beforeOp.duration_ms} мс)`
                                              : ""}
                                          </span>
                                        </div>
                                      ) : (
                                        <span className="summary-item-desc">—</span>
                                      )}
                                    </td>
                                    <td style={{ padding: "8px 10px" }}>
                                      {row.afterOp && afterBadge ? (
                                        <div
                                          style={{
                                            display: "flex",
                                            flexDirection: "column",
                                            gap: 4,
                                            alignItems: "flex-start",
                                          }}
                                        >
                                          <span
                                            className={`status-badge ${afterBadge.className}`}
                                          >
                                            {afterBadge.isOk ? (
                                              <CheckCircle2 size={12} aria-hidden="true" />
                                            ) : (
                                              <AlertTriangle size={12} aria-hidden="true" />
                                            )}
                                            <span>{afterBadge.label}</span>
                                          </span>
                                          <span
                                            style={{
                                              fontSize: 12,
                                              color: "var(--text-secondary)",
                                            }}
                                          >
                                            {row.afterOp.error ?? row.afterOp.details}
                                            {row.afterOp.duration_ms !== null
                                              ? ` (${row.afterOp.duration_ms} мс)`
                                              : ""}
                                          </span>
                                        </div>
                                      ) : (
                                        <span className="summary-item-desc">—</span>
                                      )}
                                    </td>
                                    <td style={{ padding: "8px 10px" }}>
                                      <div
                                        style={{
                                          display: "flex",
                                          flexDirection: "column",
                                          gap: 4,
                                          alignItems: "flex-start",
                                        }}
                                      >
                                        <span
                                          className={`status-badge ${diff.className}`}
                                        >
                                          <span>{diff.text}</span>
                                        </span>
                                        {row.afterOp &&
                                          row.afterOp.status !== "passed" &&
                                          row.afterOp.recovery_hint && (
                                            <span
                                              style={{
                                                fontSize: 12,
                                                color: "var(--danger-text)",
                                              }}
                                            >
                                              Восстановление: {row.afterOp.recovery_hint}
                                            </span>
                                          )}
                                      </div>
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </section>
                  </>
                )}
              </>
            )}
          </>
        )}
      </div>
    </section>
  );
}

export default CompareView;
