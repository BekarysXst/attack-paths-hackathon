import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  LayoutGrid,
  RefreshCw,
  Route,
  ShieldAlert,
  ShieldCheck,
  Table2,
  UserCheck,
} from "lucide-react";
import { apiClient, ApiError } from "../api/client";
import {
  AttackPath,
  Fact,
  OperationCheckResult,
  OverallVerdict,
  PlanPreviewResponse,
  RemediationMeasureSpec,
  Report,
  Role,
} from "../api/types";
import {
  formatObservedAt,
  PathDetailsCard,
  PathFlowSvg,
} from "../components/PathFlowSvg";
import { PlanPanel } from "../components/PlanPanel";

export interface PathsViewProps {
  report: Report | null;
  role: Role;
  isRefreshing: boolean;
  isStaleByClock: boolean;
  onRecheck: () => void;
}

type PathTab = "confirmed" | "conditional";
type ViewMode = "flow" | "table";

function getVerdictBadgeInfo(
  verdict: OverallVerdict,
  greenAllowed: boolean,
  isStaleByClock: boolean
): { className: string; label: string; isOk: boolean } {
  if (isStaleByClock) {
    return {
      className: "badge-warn",
      label: "Данные устарели (>30 с)",
      isOk: false,
    };
  }
  if (verdict === "no_paths_verified" && greenAllowed) {
    return {
      className: "badge-ok",
      label: "Подтверждено безопасно",
      isOk: true,
    };
  }
  if (
    verdict === "plan_rejected_ops_failed" ||
    verdict === "mgmt_isolation_violated"
  ) {
    return {
      className: "badge-danger",
      label:
        verdict === "mgmt_isolation_violated"
          ? "Нарушена изоляция mgmt"
          : "План не принят",
      isOk: false,
    };
  }
  if (verdict === "incomplete_check") {
    return {
      className: "badge-warn",
      label: "Проверка неполная",
      isOk: false,
    };
  }
  return {
    className: "badge-danger",
    label: "Обнаружены пути",
    isOk: false,
  };
}

function getOpStatusInfo(op: OperationCheckResult): {
  className: string;
  label: string;
} {
  switch (op.status) {
    case "passed":
      return { className: "badge-ok", label: "Работает" };
    case "failed":
      return { className: "badge-danger", label: "Сбой" };
    case "baseline_failed":
      return { className: "badge-danger", label: "Исходный сбой" };
    case "not_run":
      return { className: "badge-neutral", label: "Не проверялась" };
  }
}

function buildKeyOwnerMap(facts: Fact[]): Map<string, Set<string>> {
  const owners = new Map<string, Set<string>>();
  for (const fact of facts) {
    if (fact.fact_type === "ssh_key_identity") {
      const kid = String(fact.attributes.key_id ?? "").trim();
      if (kid) {
        const set = owners.get(fact.node_id) ?? new Set<string>();
        set.add(kid);
        owners.set(fact.node_id, set);
      }
    }
  }
  return owners;
}

function getAffectedPathIdsForMeasure(
  measure: RemediationMeasureSpec | null,
  facts: Fact[],
  paths: AttackPath[]
): Set<string> {
  if (!measure) {
    return new Set();
  }

  const keyOwners = buildKeyOwnerMap(facts);
  const affectedFactIds = new Set<string>();

  for (const effect of measure.effects) {
    for (const fact of facts) {
      const attrs = fact.attributes ?? {};
      switch (effect.kind) {
        case "remove_fact_id": {
          if (effect.fact_id && fact.id === effect.fact_id) {
            affectedFactIds.add(fact.id);
          }
          break;
        }
        case "block_service_in_network": {
          if (
            (fact.fact_type === "open_port" || fact.fact_type === "service") &&
            fact.node_id === effect.node_id
          ) {
            const portMatch = effect.port === null || attrs.port === effect.port;
            const svcMatch =
              effect.service === null ||
              String(attrs.service ?? "").toLowerCase() ===
                effect.service.toLowerCase();
            if (portMatch && svcMatch) {
              if (effect.network === null) {
                affectedFactIds.add(fact.id);
              } else {
                const rawZones = Array.isArray(attrs.zones)
                  ? attrs.zones.map(String)
                  : null;
                if (rawZones && rawZones.length === 1 && rawZones[0] === effect.network) {
                  affectedFactIds.add(fact.id);
                } else if (attrs.zone === effect.network) {
                  affectedFactIds.add(fact.id);
                }
              }
            }
          } else if (
            fact.fact_type === "network_reachability" &&
            (fact.target_node_id ?? String(attrs.target_node ?? "")) === effect.node_id
          ) {
            const portMatch = effect.port === null || attrs.port === effect.port;
            const netMatch =
              effect.network === null || attrs.network === effect.network;
            const svcMatch =
              effect.service === null ||
              String(attrs.service ?? "").toLowerCase() ===
                effect.service.toLowerCase();
            if (portMatch && netMatch && (portMatch || svcMatch)) {
              affectedFactIds.add(fact.id);
            }
          }
          break;
        }
        case "block_node_network": {
          if (
            (fact.fact_type === "open_port" || fact.fact_type === "service") &&
            fact.node_id === effect.node_id &&
            effect.network !== null
          ) {
            const rawZones = Array.isArray(attrs.zones)
              ? attrs.zones.map(String)
              : null;
            if (rawZones && rawZones.length === 1 && rawZones[0] === effect.network) {
              affectedFactIds.add(fact.id);
            } else if (attrs.zone === effect.network) {
              affectedFactIds.add(fact.id);
            }
          } else if (
            fact.fact_type === "network_reachability" &&
            effect.network !== null &&
            attrs.network === effect.network &&
            (fact.node_id === effect.node_id ||
              (fact.target_node_id ?? String(attrs.target_node ?? "")) ===
                effect.node_id)
          ) {
            affectedFactIds.add(fact.id);
          }
          break;
        }
        case "revoke_ssh_key_trust": {
          if (
            fact.fact_type === "ssh_key_trust" &&
            fact.node_id === effect.node_id
          ) {
            const userMatch =
              effect.target_user === null ||
              String(attrs.target_user ?? "").toLowerCase() ===
                effect.target_user.toLowerCase();
            let sourceMatch = true;
            if (effect.source_node_id !== null) {
              const owned = keyOwners.get(effect.source_node_id) ?? new Set();
              const kid = String(attrs.key_id ?? "");
              const comment = String(attrs.key_comment ?? "").toLowerCase();
              const srcLower = effect.source_node_id.toLowerCase();
              sourceMatch =
                owned.has(kid) ||
                comment.includes(`key-${srcLower}`) ||
                kid.toLowerCase().includes(`-${srcLower}`);
            }
            if (userMatch && sourceMatch) {
              affectedFactIds.add(fact.id);
            }
          }
          break;
        }
        case "disable_ssh_password_auth": {
          if (
            (fact.fact_type === "open_port" || fact.fact_type === "service") &&
            fact.node_id === effect.node_id &&
            (String(attrs.service ?? "").toLowerCase() === "ssh" ||
              attrs.port === 22)
          ) {
            affectedFactIds.add(fact.id);
          }
          break;
        }
        case "remove_simulated_vuln": {
          if (
            fact.fact_type === "simulated_vuln" &&
            (effect.node_id === null || fact.node_id === effect.node_id)
          ) {
            const scen = String(fact.scenario_name ?? attrs.scenario_name ?? "");
            if (effect.scenario_name === null || scen === effect.scenario_name) {
              affectedFactIds.add(fact.id);
            }
          }
          break;
        }
        case "revoke_stored_credential": {
          if (
            fact.fact_type === "stored_credential" &&
            (effect.node_id === null || fact.node_id === effect.node_id)
          ) {
            const cid = String(attrs.cred_id ?? fact.id);
            if (effect.cred_id === null || cid === effect.cred_id) {
              affectedFactIds.add(fact.id);
            }
          }
          break;
        }
        case "revoke_password_reuse": {
          if (fact.fact_type === "password_reuse") {
            const gid = String(attrs.group_id ?? fact.id);
            const groupMatch = effect.group_id === null || gid === effect.group_id;
            const nodesAttr = Array.isArray(attrs.nodes)
              ? attrs.nodes.map(String)
              : [];
            const nodeMatch =
              effect.node_id === null ||
              fact.node_id === effect.node_id ||
              fact.target_node_id === effect.node_id ||
              nodesAttr.includes(effect.node_id);
            if (groupMatch && nodeMatch) {
              affectedFactIds.add(fact.id);
            }
          }
          break;
        }
      }
    }
  }

  const highlighted = new Set<string>();
  for (const path of paths) {
    if (path.fact_ids.some((fid) => affectedFactIds.has(fid))) {
      highlighted.add(path.id);
    }
  }
  return highlighted;
}

export function PathsView({
  report,
  role,
  isRefreshing,
  isStaleByClock,
  onRecheck,
}: PathsViewProps) {
  const [activeTab, setActiveTab] = useState<PathTab>("confirmed");
  const [viewMode, setViewMode] = useState<ViewMode>("flow");
  const [selectedPathId, setSelectedPathId] = useState<string | null>(null);

  const [selectedMeasureIds, setSelectedMeasureIds] = useState<string[]>([]);
  const [hoveredMeasureId, setHoveredMeasureId] = useState<string | null>(null);
  const [preview, setPreview] = useState<PlanPreviewResponse | null>(null);
  const [isPreviewLoading, setIsPreviewLoading] = useState<boolean>(false);
  const [previewError, setPreviewError] = useState<string | null>(null);

  const previewSeqRef = useRef<number>(0);

  // Sync selected measures and clear stale preview when snapshot/plan changes
  const snapshotId = report?.snapshot_id ?? null;
  const planId = report?.recommended_plan?.id ?? null;
  const recommendedMeasureIds = report?.recommended_plan?.selected_measure_ids;

  useEffect(() => {
    setSelectedMeasureIds(recommendedMeasureIds ? [...recommendedMeasureIds] : []);
    setPreview(null);
    setPreviewError(null);
    setIsPreviewLoading(false);
    setHoveredMeasureId(null);
    previewSeqRef.current += 1;
  }, [snapshotId, planId]);

  // Preserve selectedPathId across Flow <-> Table switches; clear only if path no longer exists
  useEffect(() => {
    if (!selectedPathId || !report) {
      return;
    }
    const existsInConfirmed = report.confirmed_paths.some((p) => p.id === selectedPathId);
    const existsInConditional = report.conditional_paths.some((p) => p.id === selectedPathId);
    if (!existsInConfirmed && !existsInConditional) {
      setSelectedPathId(null);
    }
  }, [report, selectedPathId]);

  const runPreview = useCallback(
    async (nextMeasureIds: string[]) => {
      if (!report) {
        return;
      }
      const seq = ++previewSeqRef.current;
      setIsPreviewLoading(true);
      setPreviewError(null);

      try {
        const res = await apiClient.previewPlan(
          {
            snapshot_id: report.snapshot_id,
            measure_ids: nextMeasureIds,
            goal_id: report.snapshot.goal_id,
          },
          { role }
        );
        if (previewSeqRef.current === seq) {
          setPreview(res);
        }
      } catch (err) {
        if (previewSeqRef.current === seq) {
          if (err instanceof ApiError) {
            setPreviewError(err.message);
          } else if (err instanceof Error) {
            setPreviewError(err.message);
          } else {
            setPreviewError("Не удалось рассчитать прогноз");
          }
        }
      } finally {
        if (previewSeqRef.current === seq) {
          setIsPreviewLoading(false);
        }
      }
    },
    [report, role]
  );

  const handleToggleMeasure = useCallback(
    (measureId: string) => {
      setSelectedMeasureIds((prev) => {
        const exists = prev.includes(measureId);
        const next = exists
          ? prev.filter((id) => id !== measureId)
          : [...prev, measureId];
        void runPreview(next);
        return next;
      });
    },
    [runPreview]
  );

  const handleResetToRecommended = useCallback(() => {
    const rec = report?.recommended_plan?.selected_measure_ids ?? [];
    setSelectedMeasureIds([...rec]);
    void runPreview(rec);
  }, [report, runPreview]);

  const activePaths = useMemo(() => {
    if (!report) {
      return [];
    }
    return activeTab === "confirmed"
      ? report.confirmed_paths
      : report.conditional_paths;
  }, [report, activeTab]);

  const hoveredMeasure = useMemo(() => {
    if (!hoveredMeasureId || !report) {
      return null;
    }
    return (
      report.catalog_measures.find((m) => m.id === hoveredMeasureId) ?? null
    );
  }, [hoveredMeasureId, report]);

  const highlightedPathIds = useMemo(() => {
    if (!report || !hoveredMeasure) {
      return new Set<string>();
    }
    return getAffectedPathIdsForMeasure(
      hoveredMeasure,
      report.snapshot.facts,
      activePaths
    );
  }, [report, hoveredMeasure, activePaths]);

  const verdictBadge = report
    ? getVerdictBadgeInfo(
        report.summary.verdict,
        report.summary.green_allowed,
        isStaleByClock
      )
    : null;

  const confirmedCountLabel = report
    ? report.summary.count_lower_bound_only
      ? `не менее ${report.summary.found_confirmed_count}`
      : String(report.summary.found_confirmed_count)
    : "0";

  const conditionalCount = report?.summary.found_conditional_count ?? 0;

  const selectedPath =
    activePaths.find((p) => p.id === selectedPathId) ?? null;

  const workingOps = report?.working_operations ?? [];
  const failedOps = workingOps.filter(
    (op) => op.status === "failed" || op.status === "baseline_failed"
  );

  const accessLevelLabel = report
    ? report.snapshot.access_level === "admin"
      ? "Администратор"
      : "Любой доступ"
    : undefined;

  return (
    <>
      {/* Top key conclusion strip */}
      <section className="verdict-strip" aria-label="Ключевой итог">
        <div className="verdict-text-group">
          <h1>
            {report
              ? isStaleByClock
                ? "Данные устарели (>30 с), требуется повторная проверка"
                : report.summary.headline
              : isRefreshing
                ? "Выполняется проверка стенда…"
                : "Снимки стенда ещё не сформированы"}
          </h1>
          <p>
            {report ? (
              isStaleByClock ? (
                <>
                  Зелёный итог снят до получения свежих данных. Предыдущий вывод:{" "}
                  <strong>{report.summary.headline}</strong>.
                </>
              ) : (
                <>
                  {report.summary.subheadline}
                  {report.summary.count_lower_bound_only && (
                    <span>
                      {" "}
                      · <strong>Найдено не менее {report.summary.found_confirmed_count}</strong>
                    </span>
                  )}
                  {report.summary.truncated && (
                    <span>
                      {" "}
                      ·{" "}
                      <strong>
                        Показано {report.summary.shown_confirmed_count} из{" "}
                        {report.summary.found_confirmed_count}
                      </strong>
                    </span>
                  )}
                  {report.summary.verdict === "incomplete_check" &&
                    report.summary.last_complete_at && (
                      <span>
                        {" "}
                        · Последний полный снимок:{" "}
                        {formatObservedAt(report.summary.last_complete_at)}
                      </span>
                    )}
                </>
              )
            ) : (
              "Нажмите «Проверить снова» (в роли Оператора), чтобы собрать отчёты узлов и построить пути."
            )}
          </p>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          {isStaleByClock && (
            <button
              type="button"
              className="secondary-btn"
              onClick={onRecheck}
              disabled={isRefreshing || role === "observer"}
              title={
                role === "observer"
                  ? "Запуск повторной проверки доступен в роли Оператора"
                  : "Повторить проверку стенда"
              }
            >
              <RefreshCw size={13} className={isRefreshing ? "spin" : ""} aria-hidden="true" />
              <span>Повторить проверку</span>
            </button>
          )}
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
      </section>

      {/* Main 2:1 workspace */}
      <div className="paths-layout">
        {/* Left (~2/3): Attack Paths Flow / Table */}
        <section className="panel-card" aria-label="Пути атаки и основания">
          <div className="panel-header" style={{ flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <h2 className="panel-title">
                <Route size={15} className="accent-icon" aria-hidden="true" />
                <span>Пути к цели</span>
                {report && (
                  <span className="mono" style={{ color: "var(--accent)" }}>
                    {report.snapshot.target_node}
                  </span>
                )}
              </h2>

              {/* Separate tabs: Confirmed vs Conditional (never mixed in primary count) */}
              <div
                className="role-switcher"
                role="tablist"
                aria-label="Категория путей"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === "confirmed"}
                  className={`role-btn ${activeTab === "confirmed" ? "role-btn-active" : ""}`}
                  onClick={() => setActiveTab("confirmed")}
                >
                  <span>Подтверждённые ({confirmedCountLabel})</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === "conditional"}
                  className={`role-btn ${activeTab === "conditional" ? "role-btn-active" : ""}`}
                  onClick={() => setActiveTab("conditional")}
                >
                  <span>Условные ({conditionalCount})</span>
                </button>
              </div>
            </div>

            {/* View Switcher: Flow SVG vs Table (preserves selectedPathId) */}
            <div
              className="role-switcher"
              role="group"
              aria-label="Вид отображения путей"
            >
              <button
                type="button"
                className={`role-btn ${viewMode === "flow" ? "role-btn-active" : ""}`}
                aria-pressed={viewMode === "flow"}
                onClick={() => setViewMode("flow")}
              >
                <LayoutGrid size={13} aria-hidden="true" />
                <span>Схема</span>
              </button>
              <button
                type="button"
                className={`role-btn ${viewMode === "table" ? "role-btn-active" : ""}`}
                aria-pressed={viewMode === "table"}
                onClick={() => setViewMode("table")}
              >
                <Table2 size={13} aria-hidden="true" />
                <span>Таблица</span>
              </button>
            </div>
          </div>

          <div className="panel-body">
            {!report ? (
              <div className="empty-state">
                <Route size={28} className="muted-icon" aria-hidden="true" />
                <h2>Нет данных отчёта</h2>
                <p>
                  После первого снимка здесь отобразится схема путей слева направо с
                  метками совместных условий «И» и таблицей оснований.
                </p>
              </div>
            ) : activeTab === "confirmed" &&
              report.confirmed_paths.length === 0 ? (
              <div className="empty-state">
                {report.summary.green_allowed && !isStaleByClock ? (
                  <CheckCircle2 size={28} style={{ color: "var(--ok-text)" }} aria-hidden="true" />
                ) : (
                  <AlertTriangle size={28} style={{ color: "var(--warn-text)" }} aria-hidden="true" />
                )}
                <h2>Подтверждённых путей не найдено</h2>
                <p>
                  {isStaleByClock
                    ? "Данные устарели (>30 с). Выполните повторную проверку для подтверждения."
                    : report.summary.verdict_text ||
                      "В пределах проверенной модели подтверждённых путей до базы нет."}
                </p>
                {conditionalCount > 0 && (
                  <button
                    type="button"
                    className="secondary-btn"
                    onClick={() => setActiveTab("conditional")}
                  >
                    Показать условные пути ({conditionalCount})
                  </button>
                )}
              </div>
            ) : activeTab === "conditional" &&
              report.conditional_paths.length === 0 ? (
              <div className="empty-state">
                <CheckCircle2 size={26} className="accent-icon" aria-hidden="true" />
                <h2>Условных путей нет</h2>
                <p>
                  Условные пути (требующие недостающего подтверждения) не обнаружены и не
                  входят в основной счётчик подтверждённых путей.
                </p>
              </div>
            ) : viewMode === "flow" ? (
              <PathFlowSvg
                paths={activePaths}
                facts={report.snapshot.facts}
                targetNode={report.snapshot.target_node}
                accessLevelLabel={accessLevelLabel}
                selectedPathId={selectedPathId}
                onSelectPath={setSelectedPathId}
                highlightedPathIds={highlightedPathIds}
                highlightLabel={
                  hoveredMeasure
                    ? `${hoveredMeasure.id} — ${hoveredMeasure.title}`
                    : null
                }
              />
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {activeTab === "conditional" && (
                  <div
                    style={{
                      padding: "6px 8px",
                      borderRadius: 6,
                      background: "var(--warn-bg)",
                      border: "1px solid var(--warn-border)",
                      color: "var(--warn-text)",
                      fontSize: 12,
                    }}
                  >
                    Условные пути показаны отдельно и не включаются в основной счётчик
                    подтверждённых путей.
                  </div>
                )}

                <div style={{ overflowX: "auto" }}>
                  <table
                    style={{
                      width: "100%",
                      borderCollapse: "collapse",
                      fontSize: 12,
                    }}
                  >
                    <thead>
                      <tr
                        style={{
                          textAlign: "left",
                          borderBottom: "1px solid var(--border-color)",
                          color: "var(--text-secondary)",
                        }}
                      >
                        <th style={{ padding: "6px 8px", width: 44 }}>№</th>
                        <th style={{ padding: "6px 8px" }}>Маршрут</th>
                        <th style={{ padding: "6px 8px" }}>Признаки</th>
                        <th style={{ padding: "6px 8px", width: 96 }}>Сложность</th>
                        <th style={{ padding: "6px 8px" }}>Основание</th>
                      </tr>
                    </thead>
                    <tbody>
                      {activePaths.map((path, idx) => {
                        const rowNum = path.display_index ?? idx + 1;
                        const isSelected = selectedPathId === path.id;
                        const isHighlighted = highlightedPathIds.has(path.id);
                        const hasJoint = path.required_conditions.some(
                          (c) => c.kind === "and_group" || c.children.length > 1
                        );

                        return (
                          <tr
                            key={path.id}
                            onClick={() =>
                              setSelectedPathId(isSelected ? null : path.id)
                            }
                            style={{
                              cursor: "pointer",
                              background: isHighlighted
                                ? "var(--accent-soft)"
                                : isSelected
                                  ? "#f1f5f9"
                                  : "transparent",
                              borderBottom: "1px solid var(--border-subtle)",
                              outline: isSelected
                                ? "2px solid var(--accent)"
                                : undefined,
                            }}
                          >
                            <td style={{ padding: "7px 8px", fontWeight: 700 }} className="mono">
                              #{rowNum}
                            </td>
                            <td style={{ padding: "7px 8px", fontWeight: 600 }} className="mono">
                              {path.nodes_involved.join(" → ")}
                            </td>
                            <td style={{ padding: "7px 8px" }}>
                              <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                                {hasJoint && (
                                  <span
                                    className="status-badge badge-accent"
                                    style={{ padding: "1px 5px", fontSize: 10 }}
                                  >
                                    И
                                  </span>
                                )}
                                {path.uses_manual_fact && (
                                  <span
                                    className="status-badge badge-warn"
                                    style={{ padding: "1px 5px", fontSize: 10 }}
                                  >
                                    <UserCheck size={10} aria-hidden="true" />
                                    <span>Ручной факт</span>
                                  </span>
                                )}
                                {path.uses_simulation && (
                                  <span
                                    className="status-badge badge-warn"
                                    style={{ padding: "1px 5px", fontSize: 10 }}
                                  >
                                    <FlaskConical size={10} aria-hidden="true" />
                                    <span>Имитация</span>
                                  </span>
                                )}
                                {path.status === "conditional" && (
                                  <span
                                    className="status-badge badge-warn"
                                    style={{ padding: "1px 5px", fontSize: 10 }}
                                  >
                                    Условно
                                  </span>
                                )}
                              </div>
                            </td>
                            <td style={{ padding: "7px 8px" }}>
                              <span className="status-badge badge-accent mono">
                                {path.complexity_score}
                              </span>
                            </td>
                            <td style={{ padding: "7px 8px", color: "var(--text-secondary)" }}>
                              {path.status === "conditional" &&
                              path.missing_confirmations.length > 0
                                ? `Не хватает: ${path.missing_confirmations.join("; ")}`
                                : path.explanation}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {selectedPath && (
                  <PathDetailsCard
                    path={selectedPath}
                    facts={report.snapshot.facts}
                    onClose={() => setSelectedPathId(null)}
                  />
                )}
              </div>
            )}
          </div>
        </section>

        {/* Right (~1/3): Remediation Plan & Forecast */}
        <PlanPanel
          report={report}
          role={role}
          selectedMeasureIds={selectedMeasureIds}
          onToggleMeasure={handleToggleMeasure}
          onResetToRecommended={handleResetToRecommended}
          onHoverMeasure={setHoveredMeasureId}
          hoveredMeasureId={hoveredMeasureId}
          preview={preview}
          isPreviewLoading={isPreviewLoading}
          previewError={previewError}
          isRefreshing={isRefreshing}
          onRecheck={onRecheck}
        />
      </div>

      {/* Bottom compact strip: Mandatory Working Operations */}
      <section className="ops-footer" aria-label="Обязательные рабочие операции">
        <div className="ops-footer-label">
          <Activity size={15} className="accent-icon" aria-hidden="true" />
          <span>Обязательные рабочие операции:</span>
        </div>

        <div className="ops-badges">
          {workingOps.length === 0 ? (
            <span className="status-badge badge-neutral">
              <span>Нет данных о рабочих операциях</span>
            </span>
          ) : (
            workingOps.map((op) => {
              const badge = getOpStatusInfo(op);
              return (
                <span
                  key={op.operation_id}
                  className={`status-badge ${badge.className}`}
                  title={
                    op.recovery_hint
                      ? `${op.details}${op.error ? ` · Ошибка: ${op.error}` : ""} · Восстановление: ${op.recovery_hint}`
                      : op.details
                  }
                >
                  {op.status === "passed" ? (
                    <CheckCircle2 size={13} aria-hidden="true" />
                  ) : op.status === "not_run" ? (
                    <Activity size={13} aria-hidden="true" />
                  ) : (
                    <AlertTriangle size={13} aria-hidden="true" />
                  )}
                  <span>
                    {op.name} (<span className="mono">{op.operation_id}</span>, {op.node_id}):{" "}
                    {badge.label}
                  </span>
                </span>
              );
            })
          )}
        </div>

        {failedOps.length > 0 && (
          <div
            role="alert"
            style={{
              width: "100%",
              padding: "5px 8px",
              borderRadius: 6,
              background: "var(--danger-bg)",
              border: "1px solid var(--danger-border)",
              color: "var(--danger-text)",
              fontSize: 12,
              display: "flex",
              flexDirection: "column",
              gap: 2,
            }}
          >
            {failedOps.map((op) => (
              <div key={`hint-${op.operation_id}`}>
                <strong>
                  Сбой {op.operation_id} ({op.node_id}):
                </strong>{" "}
                {op.error ?? "проверка не пройдена"}.{" "}
                {op.recovery_hint && (
                  <span>
                    <strong>Восстановление:</strong> {op.recovery_hint}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </>
  );
}
