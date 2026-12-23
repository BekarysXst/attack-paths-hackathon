import { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import {
  PlanOptimalityStatus,
  PlanPreviewResponse,
  RejectedSubsetCheck,
  RemediationMeasureSpec,
  Report,
  Role,
} from "../api/types";

export interface PlanPanelProps {
  report: Report | null;
  role: Role;
  selectedMeasureIds: string[];
  onToggleMeasure: (measureId: string) => void;
  onResetToRecommended: () => void;
  onHoverMeasure: (measureId: string | null) => void;
  hoveredMeasureId: string | null;
  preview: PlanPreviewResponse | null;
  isPreviewLoading: boolean;
  previewError: string | null;
  isRefreshing: boolean;
  onRecheck: () => void;
}

function getOptimalityBadgeClass(status: PlanOptimalityStatus): string {
  switch (status) {
    case "minimal_proven":
      return "badge-ok";
    case "feasible_unproven":
      return "badge-warn";
    case "infeasible_conflict":
      return "badge-danger";
    case "search_incomplete":
      return "badge-warn";
  }
}

function getOptimalityText(
  status: PlanOptimalityStatus,
  label: string
): string {
  if (label && label.trim().length > 0) {
    return label;
  }
  switch (status) {
    case "minimal_proven":
      return "Минимальный план";
    case "feasible_unproven":
      return "Подходящий план, минимальность не подтверждена";
    case "infeasible_conflict":
      return "Допустимого плана нет (конфликт ограничений)";
    case "search_incomplete":
      return "Поиск не завершён";
  }
}

function formatProofReason(entry: RejectedSubsetCheck): string {
  switch (entry.reason) {
    case "breaks_observability":
      return "Нарушает наблюдаемость стенда";
    case "breaks_operation":
      return entry.broken_operations.length > 0
        ? `Ломает рабочие операции: ${entry.broken_operations.join(", ")}`
        : "Ломает рабочие операции";
    case "residual_paths":
      return entry.remaining_paths_count !== null
        ? `Остаются пути к цели (${entry.remaining_paths_count})`
        : "Не закрывает все пути к цели";
  }
}

function isSameSelection(a: string[], b: string[]): boolean {
  if (a.length !== b.length) {
    return false;
  }
  const setA = new Set(a);
  return b.every((id) => setA.has(id));
}

export function PlanPanel({
  report,
  role,
  selectedMeasureIds,
  onToggleMeasure,
  onResetToRecommended,
  onHoverMeasure,
  hoveredMeasureId,
  preview,
  isPreviewLoading,
  previewError,
  isRefreshing,
  onRecheck,
}: PlanPanelProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [expandedOpsIds, setExpandedOpsIds] = useState<Set<string>>(new Set());
  const [rejectedOpen, setRejectedOpen] = useState<boolean>(false);

  const plan = report?.recommended_plan ?? null;
  const catalog = report?.catalog_measures ?? [];

  const admissibleMeasures = catalog.filter(
    (m) => !m.breaks_observability && m.breaks_operations.length === 0
  );
  const inadmissibleMeasures = catalog.filter(
    (m) => m.breaks_observability || m.breaks_operations.length > 0
  );

  const recommendedIds = plan?.selected_measure_ids ?? [];
  const recommendedSet = new Set(recommendedIds);
  const selectedSet = new Set(selectedMeasureIds);

  // Order admissible measures: recommended first, then remaining catalog items
  const orderedAdmissible = [...admissibleMeasures].sort((a, b) => {
    const aRec = recommendedSet.has(a.id) ? 0 : 1;
    const bRec = recommendedSet.has(b.id) ? 0 : 1;
    if (aRec !== bRec) {
      return aRec - bRec;
    }
    return a.ops_cost - b.ops_cost || a.id.localeCompare(b.id);
  });

  const activeForecast = preview?.forecast ?? plan?.forecast ?? null;
  const isPlanStale = Boolean(plan?.stale || preview?.stale);
  const staleReasonText =
    preview?.stale_reason ??
    plan?.stale_reason ??
    "Исходный снимок или ручные факты изменились — требуется пересчёт плана.";

  const totalSelectedOpsCost = orderedAdmissible
    .filter((m) => selectedSet.has(m.id))
    .reduce((acc, m) => acc + m.ops_cost, 0);

  const handleCopyCommand = async (measure: RemediationMeasureSpec) => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(measure.command_template);
      }
      setCopiedId(measure.id);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === measure.id ? null : prev));
      }, 2000);
    } catch {
      setCopiedId(measure.id);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === measure.id ? null : prev));
      }, 2000);
    }
  };

  const toggleVerifyRollback = (measureId: string) => {
    setExpandedOpsIds((prev) => {
      const next = new Set(prev);
      if (next.has(measureId)) {
        next.delete(measureId);
      } else {
        next.add(measureId);
      }
      return next;
    });
  };

  return (
    <aside className="panel-card" aria-label="Предлагаемый план исправлений">
      <div className="panel-header">
        <h2 className="panel-title">
          <Wrench size={15} className="accent-icon" aria-hidden="true" />
          <span>План исправлений</span>
        </h2>

        {plan && (
          <span
            className={`status-badge ${getOptimalityBadgeClass(plan.optimality_status)}`}
            title="Статус оптимальности расчёта плана"
          >
            <span>{getOptimalityText(plan.optimality_status, plan.optimality_label)}</span>
          </span>
        )}
      </div>

      <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {!report || !plan ? (
          <div className="empty-state">
            <Wrench size={26} className="muted-icon" aria-hidden="true" />
            <h2>План ожидает отчёт</h2>
            <p>
              После первого снимка здесь появятся допустимые меры, прогноз на копии
              модели и инструкции для ручного применения оператором.
            </p>
          </div>
        ) : (
          <>
            {/* Stale plan warning with recalculation button */}
            {isPlanStale && (
              <div
                role="status"
                style={{
                  padding: "7px 9px",
                  borderRadius: 6,
                  background: "var(--warn-bg)",
                  border: "1px solid var(--warn-border)",
                  color: "var(--warn-text)",
                  fontSize: 12,
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  flexWrap: "wrap",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, flex: "1 1 180px" }}>
                  <AlertTriangle size={14} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <span>{staleReasonText}</span>
                </div>
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={onRecheck}
                  disabled={isRefreshing || role === "observer"}
                  title={
                    role === "observer"
                      ? "Пересчёт через новую проверку доступен в роли Оператора"
                      : "Запустить повторную проверку и пересчитать план"
                  }
                >
                  <RefreshCw size={12} className={isRefreshing ? "spin" : ""} aria-hidden="true" />
                  <span>Пересчитать</span>
                </button>
              </div>
            )}

            {/* Conflict or incomplete search explanation */}
            {plan.conflict_explanation && (
              <div
                role="alert"
                style={{
                  padding: "7px 9px",
                  borderRadius: 6,
                  background:
                    plan.optimality_status === "infeasible_conflict"
                      ? "var(--danger-bg)"
                      : "var(--warn-bg)",
                  border: `1px solid ${
                    plan.optimality_status === "infeasible_conflict"
                      ? "var(--danger-border)"
                      : "var(--warn-border)"
                  }`,
                  color:
                    plan.optimality_status === "infeasible_conflict"
                      ? "var(--danger-text)"
                      : "var(--warn-text)",
                  fontSize: 12,
                }}
              >
                <strong>
                  {plan.optimality_status === "infeasible_conflict"
                    ? "Конфликт ограничений: "
                    : "Поиск не завершён: "}
                </strong>
                {plan.conflict_explanation}
              </div>
            )}

            {/* Forecast block (ONLY updated by POST /api/v1/plans/preview) */}
            {activeForecast && (
              <section
                aria-label="Прогноз выбранных мер"
                style={{
                  border: "1px solid var(--accent-border)",
                  borderRadius: 8,
                  background: "var(--accent-soft)",
                  padding: "8px 10px",
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 6,
                    flexWrap: "wrap",
                  }}
                >
                  <strong style={{ fontSize: 12, color: "var(--accent)" }}>
                    Прогноз — изменения ещё не применены к стенду (AUTO_REMEDIATE=false)
                  </strong>
                  {isPreviewLoading && (
                    <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      Обновление прогноза…
                    </span>
                  )}
                </div>

                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                    gap: 6,
                    fontSize: 12,
                  }}
                >
                  <div
                    style={{
                      background: "var(--bg-surface)",
                      borderRadius: 6,
                      padding: "5px 7px",
                      border: "1px solid var(--border-subtle)",
                    }}
                  >
                    <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      Подтверждённых путей
                    </div>
                    <div style={{ fontWeight: 700, color: "var(--text-primary)" }}>
                      <span className="mono">{activeForecast.baseline_confirmed_count}</span> →{" "}
                      <span
                        className="mono"
                        style={{
                          color:
                            activeForecast.predicted_confirmed_count === 0
                              ? "var(--ok-text)"
                              : "var(--danger-text)",
                        }}
                      >
                        {activeForecast.predicted_confirmed_count}
                      </span>{" "}
                      <span style={{ fontSize: 11, fontWeight: 500, color: "var(--text-muted)" }}>
                        (по прогнозу)
                      </span>
                    </div>
                  </div>

                  <div
                    style={{
                      background: "var(--bg-surface)",
                      borderRadius: 6,
                      padding: "5px 7px",
                      border: "1px solid var(--border-subtle)",
                    }}
                  >
                    <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      Рабочие сервисы
                    </div>
                    <div
                      style={{
                        fontWeight: 700,
                        color: activeForecast.ops_safe
                          ? "var(--ok-text)"
                          : "var(--danger-text)",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 4,
                      }}
                    >
                      {activeForecast.ops_safe ? (
                        <>
                          <CheckCircle2 size={13} aria-hidden="true" />
                          <span>Сохранены</span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert size={13} aria-hidden="true" />
                          <span>Нарушены</span>
                        </>
                      )}
                    </div>
                  </div>
                </div>

                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 6,
                    flexWrap: "wrap",
                    fontSize: 11,
                    color: "var(--text-secondary)",
                  }}
                >
                  <span>
                    Выбрано мер: <strong className="mono">{selectedMeasureIds.length}</strong> ·
                    Затраты: <strong className="mono">{totalSelectedOpsCost}</strong>
                    {activeForecast.predicted_conditional_count > 0
                      ? ` · Условных: ${activeForecast.predicted_conditional_count}`
                      : ""}
                  </span>
                  {!isSameSelection(selectedMeasureIds, recommendedIds) && (
                    <button
                      type="button"
                      className="secondary-btn"
                      style={{ height: 22, padding: "0 7px", fontSize: 11 }}
                      onClick={onResetToRecommended}
                    >
                      Вернуть план
                    </button>
                  )}
                </div>

                {activeForecast.newly_introduced_path_ids.length > 0 && (
                  <div style={{ fontSize: 11, color: "var(--danger-text)", fontWeight: 600 }}>
                    Внимание: выбранная комбинация создаёт новые пути (
                    {activeForecast.newly_introduced_path_ids.length}).
                  </div>
                )}

                {preview && preview.rejected_measures.length > 0 && (
                  <div style={{ fontSize: 11, color: "var(--danger-text)", fontWeight: 600 }}>
                    Недопустимые меры в выборе:{" "}
                    {preview.rejected_measures
                      .map((r) => `${r.measure_id} (${r.reason})`)
                      .join("; ")}
                  </div>
                )}

                {previewError && (
                  <div style={{ fontSize: 11, color: "var(--danger-text)", fontWeight: 600 }}>
                    Ошибка расчёта прогноза: {previewError}
                  </div>
                )}
              </section>
            )}

            {/* Admissible Measures Checklist */}
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  fontSize: 12,
                  fontWeight: 700,
                  color: "var(--text-secondary)",
                }}
              >
                <span>Допустимые меры ({orderedAdmissible.length})</span>
                <span style={{ fontSize: 11, fontWeight: 500, color: "var(--text-muted)" }}>
                  Наведите для подсветки путей
                </span>
              </div>

              <ul className="summary-list">
                {orderedAdmissible.map((m) => {
                  const isSelected = selectedSet.has(m.id);
                  const isRecommended = recommendedSet.has(m.id);
                  const isHovered = hoveredMeasureId === m.id;
                  const isExpanded = expandedOpsIds.has(m.id);
                  const isCopied = copiedId === m.id;

                  return (
                    <li
                      key={m.id}
                      className="summary-item"
                      onMouseEnter={() => onHoverMeasure(m.id)}
                      onMouseLeave={() => onHoverMeasure(null)}
                      onFocus={() => onHoverMeasure(m.id)}
                      onBlur={(e) => {
                        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                          onHoverMeasure(null);
                        }
                      }}
                      style={{
                        borderColor: isHovered
                          ? "var(--accent)"
                          : isSelected
                            ? "var(--accent-border)"
                            : "var(--border-subtle)",
                        background: isHovered
                          ? "var(--accent-soft)"
                          : isSelected
                            ? "#f8fbff"
                            : "var(--bg-page)",
                        padding: "7px 9px",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
                        <input
                          type="checkbox"
                          id={`measure-chk-${m.id}`}
                          checked={isSelected}
                          onChange={() => onToggleMeasure(m.id)}
                          aria-label={`Включить меру ${m.id} в прогноз`}
                          style={{ marginTop: 3, cursor: "pointer", flexShrink: 0 }}
                        />
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 6,
                              flexWrap: "wrap",
                            }}
                          >
                            <label
                              htmlFor={`measure-chk-${m.id}`}
                              style={{
                                fontWeight: 700,
                                fontSize: 12,
                                color: "var(--text-primary)",
                                cursor: "pointer",
                              }}
                            >
                              <span className="mono" style={{ color: "var(--accent)" }}>
                                {m.id}
                              </span>{" "}
                              {m.title}
                            </label>
                            <div style={{ display: "inline-flex", gap: 4, flexWrap: "wrap" }}>
                              {isRecommended && (
                                <span
                                  className="status-badge badge-accent"
                                  style={{ padding: "1px 5px", fontSize: 10 }}
                                >
                                  План
                                </span>
                              )}
                              <span
                                className="status-badge badge-neutral"
                                style={{ padding: "1px 5px", fontSize: 10 }}
                              >
                                {m.target_node} · ст. {m.ops_cost}
                              </span>
                            </div>
                          </div>

                          <div
                            style={{
                              fontSize: 11,
                              color: "var(--text-secondary)",
                              marginTop: 2,
                            }}
                          >
                            {m.service_risk}
                          </div>

                          {isSelected && (
                            <div
                              style={{
                                marginTop: 6,
                                display: "flex",
                                flexDirection: "column",
                                gap: 5,
                              }}
                            >
                              <div
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  gap: 6,
                                  flexWrap: "wrap",
                                }}
                              >
                                <button
                                  type="button"
                                  className="secondary-btn"
                                  style={{ height: 24, padding: "0 8px", fontSize: 11 }}
                                  onClick={() => {
                                    void handleCopyCommand(m);
                                  }}
                                >
                                  {isCopied ? (
                                    <>
                                      <Check size={12} aria-hidden="true" />
                                      <span>Скопировано</span>
                                    </>
                                  ) : (
                                    <>
                                      <Copy size={12} aria-hidden="true" />
                                      <span>Копировать инструкцию оператора</span>
                                    </>
                                  )}
                                </button>

                                <button
                                  type="button"
                                  className="secondary-btn"
                                  style={{ height: 24, padding: "0 8px", fontSize: 11 }}
                                  aria-expanded={isExpanded}
                                  onClick={() => toggleVerifyRollback(m.id)}
                                >
                                  {isExpanded ? (
                                    <ChevronDown size={12} aria-hidden="true" />
                                  ) : (
                                    <ChevronRight size={12} aria-hidden="true" />
                                  )}
                                  <span>Проверка и откат</span>
                                </button>
                              </div>

                              {isExpanded && (
                                <div
                                  style={{
                                    padding: "6px 8px",
                                    borderRadius: 6,
                                    background: "var(--bg-surface)",
                                    border: "1px solid var(--border-subtle)",
                                    fontSize: 11,
                                    color: "var(--text-secondary)",
                                    display: "flex",
                                    flexDirection: "column",
                                    gap: 4,
                                  }}
                                >
                                  <div>
                                    <strong>Владелец:</strong> {m.owner}
                                  </div>
                                  <div>
                                    <strong>Команда (не исполняется приложением):</strong>
                                    <div
                                      className="mono"
                                      style={{
                                        marginTop: 2,
                                        padding: "3px 6px",
                                        borderRadius: 4,
                                        background: "var(--bg-muted)",
                                        wordBreak: "break-all",
                                      }}
                                    >
                                      {m.command_template}
                                    </div>
                                  </div>
                                  <div>
                                    <strong>Проверка:</strong> {m.verification_step}
                                  </div>
                                  <div>
                                    <strong>Откат:</strong>{" "}
                                    <code className="mono">{m.rollback_command}</code>
                                  </div>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </div>

            {/* Collapsible Rejected Dangerous Measures & Minimality Proof */}
            {(inadmissibleMeasures.length > 0 || plan.proof_table.length > 0) && (
              <section
                aria-label="Отклонённые опасные меры и проверка минимальности"
                style={{
                  border: "1px solid var(--border-color)",
                  borderRadius: 6,
                  background: "var(--bg-page)",
                }}
              >
                <button
                  type="button"
                  onClick={() => setRejectedOpen((v) => !v)}
                  aria-expanded={rejectedOpen}
                  style={{
                    width: "100%",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    padding: "7px 9px",
                    border: "none",
                    background: "transparent",
                    cursor: "pointer",
                    fontFamily: "var(--font-sans)",
                    fontSize: 12,
                    fontWeight: 700,
                    color: "var(--text-primary)",
                    textAlign: "left",
                  }}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                    {rejectedOpen ? (
                      <ChevronDown size={14} aria-hidden="true" />
                    ) : (
                      <ChevronRight size={14} aria-hidden="true" />
                    )}
                    <ShieldAlert size={14} style={{ color: "var(--danger-text)" }} aria-hidden="true" />
                    <span>
                      Отклонённые опасные меры ({inadmissibleMeasures.length}) и проверка
                      минимальности
                    </span>
                  </span>
                </button>

                {rejectedOpen && (
                  <div
                    style={{
                      padding: "0 9px 9px",
                      display: "flex",
                      flexDirection: "column",
                      gap: 8,
                      borderTop: "1px solid var(--border-subtle)",
                    }}
                  >
                    {inadmissibleMeasures.length > 0 && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 5, marginTop: 6 }}>
                        <div style={{ fontSize: 11, fontWeight: 700, color: "var(--danger-text)" }}>
                          Отклонены моделью (нарушают рабочие операции или наблюдаемость):
                        </div>
                        {inadmissibleMeasures.map((bad) => (
                          <div
                            key={bad.id}
                            onMouseEnter={() => onHoverMeasure(bad.id)}
                            onMouseLeave={() => onHoverMeasure(null)}
                            style={{
                              padding: "6px 8px",
                              borderRadius: 6,
                              background: "var(--danger-bg)",
                              border: "1px solid var(--danger-border)",
                              fontSize: 11,
                              color: "var(--text-primary)",
                            }}
                          >
                            <div
                              style={{
                                display: "flex",
                                alignItems: "center",
                                justifyContent: "space-between",
                                gap: 6,
                              }}
                            >
                              <strong>
                                <span className="mono">{bad.id}</span> · {bad.title}
                              </strong>
                              <span
                                className="status-badge badge-danger"
                                style={{ padding: "1px 5px", fontSize: 10 }}
                              >
                                Отклонена
                              </span>
                            </div>
                            <div style={{ color: "var(--danger-text)", marginTop: 2 }}>
                              {bad.breaks_observability
                                ? "Нарушает наблюдаемость стенда (отключает сбор отчётов узла)."
                                : `Ломает обязательные операции: ${bad.breaks_operations.join(", ")}.`}{" "}
                              {bad.service_risk}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}

                    {plan.proof_table.length > 0 && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <div
                          style={{
                            fontSize: 11,
                            fontWeight: 700,
                            color: "var(--text-secondary)",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 4,
                          }}
                        >
                          <ShieldCheck size={12} className="accent-icon" aria-hidden="true" />
                          <span>Таблица проверки меньших вариантов ({plan.proof_table.length}):</span>
                        </div>
                        <div
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            gap: 3,
                            maxHeight: 150,
                            overflowY: "auto",
                          }}
                        >
                          {plan.proof_table.map((row, idx) => (
                            <div
                              key={`${row.measure_ids.join("+")}-${idx}`}
                              style={{
                                display: "flex",
                                alignItems: "center",
                                justifyContent: "space-between",
                                gap: 6,
                                padding: "4px 6px",
                                borderRadius: 4,
                                background: "var(--bg-surface)",
                                border: "1px solid var(--border-subtle)",
                                fontSize: 11,
                              }}
                            >
                              <span className="mono" style={{ fontWeight: 600 }}>
                                {row.measure_ids.join(" + ")}
                              </span>
                              <span style={{ color: "var(--text-secondary)", textAlign: "right" }}>
                                {formatProofReason(row)}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </section>
            )}
          </>
        )}
      </div>
    </aside>
  );
}
