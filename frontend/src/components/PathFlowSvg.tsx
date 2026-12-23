import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  FlaskConical,
  HelpCircle,
  Layers,
  Route,
  UserCheck,
  X,
} from "lucide-react";
import { ActionCostItem, AttackPath, ConditionItem, Fact } from "../api/types";

export interface PathFlowSvgProps {
  paths: AttackPath[];
  facts: Fact[];
  targetNode: string;
  accessLevelLabel?: string;
  selectedPathId: string | null;
  onSelectPath: (pathId: string | null) => void;
  highlightedPathIds: Set<string>;
  highlightLabel?: string | null;
}

export function formatObservedAt(iso: string | null | undefined): string {
  if (!iso) {
    return "время не указано";
  }
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) {
    return "время не указано";
  }
  return new Date(ms).toLocaleTimeString("ru-RU", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function getSourceLabel(source: "auto" | "manual" | "mixed"): string {
  switch (source) {
    case "auto":
      return "auto (отчёт узла)";
    case "manual":
      return "manual (ручной факт)";
    case "mixed":
      return "mixed (авто + ручной)";
  }
}

function getConditionFactMeta(
  cond: ConditionItem,
  factsById: Map<string, Fact>
): Fact[] {
  const seen = new Set<string>();
  const out: Fact[] = [];
  for (const fid of cond.fact_ids) {
    if (seen.has(fid)) {
      continue;
    }
    const f = factsById.get(fid);
    if (f) {
      seen.add(fid);
      out.push(f);
    }
  }
  return out;
}

interface ConditionNodeProps {
  cond: ConditionItem;
  factsById: Map<string, Fact>;
  depth?: number;
}

function ConditionNode({ cond, factsById, depth = 0 }: ConditionNodeProps) {
  const isJoint = cond.kind === "and_group" || cond.children.length > 1;
  const linkedFacts =
    cond.children.length === 0 ? getConditionFactMeta(cond, factsById) : [];

  return (
    <div
      style={{
        marginLeft: depth > 0 ? 14 : 0,
        padding: "6px 8px",
        borderRadius: 6,
        border: `1px solid ${cond.satisfied ? "var(--border-subtle)" : "var(--warn-border)"}`,
        background: cond.satisfied ? "var(--bg-surface)" : "var(--warn-bg)",
        display: "flex",
        flexDirection: "column",
        gap: 4,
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
        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {cond.satisfied ? (
            <CheckCircle2 size={13} style={{ color: "var(--ok-text)", flexShrink: 0 }} aria-hidden="true" />
          ) : (
            <HelpCircle size={13} style={{ color: "var(--warn-text)", flexShrink: 0 }} aria-hidden="true" />
          )}
          {isJoint && (
            <span
              className="status-badge badge-accent"
              style={{ padding: "1px 6px", fontSize: 11 }}
              title="Совместные условия: должны выполняться одновременно"
            >
              И
            </span>
          )}
          <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text-primary)" }}>
            {cond.label}
          </span>
        </div>

        <div style={{ display: "inline-flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
          {cond.is_simulation && (
            <span
              className="status-badge badge-warn"
              style={{ padding: "1px 6px", fontSize: 11 }}
            >
              <FlaskConical size={11} aria-hidden="true" />
              <span>Имитация</span>
            </span>
          )}
          <span
            className={`status-badge ${
              cond.source === "auto" ? "badge-neutral" : "badge-warn"
            }`}
            style={{ padding: "1px 6px", fontSize: 11 }}
          >
            {cond.source === "auto" ? (
              <Cpu size={11} aria-hidden="true" />
            ) : (
              <UserCheck size={11} aria-hidden="true" />
            )}
            <span>{getSourceLabel(cond.source)}</span>
          </span>
        </div>
      </div>

      {!cond.satisfied && cond.missing_reason && (
        <div style={{ fontSize: 11, color: "var(--warn-text)" }}>
          Не хватает подтверждения: {cond.missing_reason}
        </div>
      )}

      {linkedFacts.length > 0 && (
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 2,
            paddingLeft: 18,
            fontSize: 11,
            color: "var(--text-muted)",
          }}
        >
          {linkedFacts.map((fact) => (
            <div
              key={fact.id}
              style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}
            >
              <span className="mono">{fact.id}</span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 3 }}>
                <Clock size={11} aria-hidden="true" />
                <span>Наблюдение: {formatObservedAt(fact.observed_at)}</span>
              </span>
              <span>Источник: {fact.source}</span>
              {fact.source === "manual" && fact.author && (
                <span>Автор: {fact.author}</span>
              )}
              {fact.is_simulation && fact.scenario_name && (
                <span>Сценарий: {fact.scenario_name}</span>
              )}
              {fact.expires_at && (
                <span>Срок до: {formatObservedAt(fact.expires_at)}</span>
              )}
            </div>
          ))}
        </div>
      )}

      {cond.children.length > 0 && (
        <div style={{ display: "flex", flexDirection: "column", gap: 4, marginTop: 2 }}>
          {cond.children.map((child) => (
            <ConditionNode
              key={child.id}
              cond={child}
              factsById={factsById}
              depth={depth + 1}
            />
          ))}
        </div>
      )}
    </div>
  );
}

export interface PathDetailsCardProps {
  path: AttackPath;
  facts: Fact[];
  onClose: () => void;
}

export function PathDetailsCard({ path, facts, onClose }: PathDetailsCardProps) {
  const factsById = new Map<string, Fact>(facts.map((f) => [f.id, f]));
  const pathFacts = path.fact_ids
    .map((id) => factsById.get(id))
    .filter((f): f is Fact => f !== undefined);

  const weightTerms = path.actions.map((a) => String(a.weight));
  const formulaStr =
    weightTerms.length > 0
      ? `${weightTerms.join(" + ")} = ${path.complexity_score}`
      : `${path.complexity_score}`;

  const rowTitle =
    path.status === "conditional"
      ? "Условный путь"
      : `Путь #${path.display_index ?? "—"}`;

  return (
    <section
      aria-label={`Карточка пути ${rowTitle}`}
      style={{
        marginTop: 10,
        border: "1px solid var(--accent-border)",
        borderRadius: 8,
        background: "var(--bg-page)",
        padding: "10px 12px",
        display: "flex",
        flexDirection: "column",
        gap: 10,
      }}
    >
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <strong style={{ fontSize: 14, color: "var(--text-primary)" }}>
            {rowTitle}:{" "}
            <span className="mono">{path.nodes_involved.join(" → ")}</span>
          </strong>
          {path.uses_manual_fact && (
            <span className="status-badge badge-warn">
              <UserCheck size={12} aria-hidden="true" />
              <span>Ручной факт</span>
            </span>
          )}
          {path.uses_simulation && (
            <span className="status-badge badge-warn">
              <FlaskConical size={12} aria-hidden="true" />
              <span>Имитация</span>
            </span>
          )}
          {path.status === "conditional" && (
            <span className="status-badge badge-warn">
              <AlertTriangle size={12} aria-hidden="true" />
              <span>Условно</span>
            </span>
          )}
          <span className="status-badge badge-accent">
            <span>Сложность: {path.complexity_score}</span>
          </span>
        </div>

        <button
          type="button"
          className="secondary-btn"
          onClick={onClose}
          aria-label="Закрыть карточку пути"
        >
          <X size={13} aria-hidden="true" />
          <span>Свернуть</span>
        </button>
      </div>

      <div
        style={{
          padding: "7px 10px",
          borderRadius: 6,
          background: "var(--bg-surface)",
          border: "1px solid var(--border-subtle)",
          fontSize: 13,
          color: "var(--text-primary)",
        }}
      >
        <strong>Объяснение простыми словами:</strong> {path.explanation}
      </div>

      <div className="grid-2col" style={{ alignItems: "start" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <div style={{ fontSize: 12, fontWeight: 700, color: "var(--text-secondary)" }}>
            Основания и источники ({path.required_conditions.length})
          </div>
          {path.required_conditions.map((cond) => (
            <ConditionNode key={cond.id} cond={cond} factsById={factsById} />
          ))}

          {pathFacts.length > 0 && (
            <div
              style={{
                fontSize: 11,
                color: "var(--text-muted)",
                padding: "4px 6px",
                background: "var(--bg-surface)",
                borderRadius: 6,
                border: "1px solid var(--border-subtle)",
              }}
            >
              Всего фактов в пути: <strong>{pathFacts.length}</strong> (авто:{" "}
              {pathFacts.filter((f) => f.source === "auto").length}, ручных:{" "}
              {pathFacts.filter((f) => f.source === "manual").length})
            </div>
          )}
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <div style={{ fontSize: 12, fontWeight: 700, color: "var(--text-secondary)" }}>
            Слагаемые сложности (условные баллы, без вероятностей)
          </div>

          <div
            style={{
              border: "1px solid var(--border-subtle)",
              borderRadius: 6,
              background: "var(--bg-surface)",
              padding: "6px 8px",
              display: "flex",
              flexDirection: "column",
              gap: 6,
            }}
          >
            {path.actions.length === 0 ? (
              <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                Уникальные действия не указаны.
              </span>
            ) : (
              path.actions.map((action: ActionCostItem) => (
                <div
                  key={action.step_key}
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    justifyContent: "space-between",
                    gap: 8,
                    paddingBottom: 5,
                    borderBottom: "1px solid var(--border-subtle)",
                  }}
                >
                  <div>
                    <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text-primary)" }}>
                      {action.title}{" "}
                      <span className="mono" style={{ color: "var(--text-muted)" }}>
                        ({action.from_node} → {action.to_node})
                      </span>
                    </div>
                    <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                      {action.rationale}
                    </div>
                  </div>
                  <span
                    className="status-badge badge-neutral mono"
                    style={{ flexShrink: 0 }}
                  >
                    +{action.weight}
                  </span>
                </div>
              ))
            )}

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                fontSize: 12,
                fontWeight: 700,
                color: "var(--text-primary)",
                paddingTop: 2,
              }}
            >
              <span>Итого сложность (меньше = проще):</span>
              <span className="status-badge badge-accent mono">{formulaStr}</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

function getSharedEdgesSummary(paths: AttackPath[]): {
  sharedStepKeys: Set<string>;
  summaryLabels: string[];
} {
  const stepToPaths = new Map<string, { label: string; indices: number[] }>();

  paths.forEach((path, idx) => {
    const rowNum = path.display_index ?? idx + 1;
    for (const action of path.actions) {
      const existing = stepToPaths.get(action.step_key);
      if (existing) {
        if (!existing.indices.includes(rowNum)) {
          existing.indices.push(rowNum);
        }
      } else {
        stepToPaths.set(action.step_key, {
          label: `${action.from_node} → ${action.to_node}`,
          indices: [rowNum],
        });
      }
    }
  });

  const sharedStepKeys = new Set<string>();
  const summaryLabels: string[] = [];
  for (const [stepKey, info] of stepToPaths.entries()) {
    if (info.indices.length >= 2) {
      sharedStepKeys.add(stepKey);
      summaryLabels.push(
        `${info.label} (пути ${info.indices.map((n) => `#${n}`).join(", ")})`
      );
    }
  }
  return { sharedStepKeys, summaryLabels };
}

function isSegmentJointCondition(
  path: AttackPath,
  segmentIdx: number,
  isLastSegment: boolean
): boolean {
  if (isLastSegment && segmentIdx < path.required_conditions.length) {
    return path.required_conditions
      .slice(segmentIdx)
      .some((cond) => cond.kind === "and_group" || cond.children.length > 1);
  }
  if (segmentIdx < path.required_conditions.length) {
    const cond = path.required_conditions[segmentIdx];
    return cond.kind === "and_group" || cond.children.length > 1;
  }
  return false;
}

function isSegmentShared(
  path: AttackPath,
  fromNode: string,
  toNode: string,
  sharedStepKeys: Set<string>
): boolean {
  return path.actions.some(
    (a) =>
      a.from_node === fromNode &&
      a.to_node === toNode &&
      sharedStepKeys.has(a.step_key)
  );
}

export function PathFlowSvg({
  paths,
  facts,
  targetNode,
  accessLevelLabel,
  selectedPathId,
  onSelectPath,
  highlightedPathIds,
  highlightLabel,
}: PathFlowSvgProps) {
  if (paths.length === 0) {
    return (
      <div className="empty-state">
        <Route size={26} className="muted-icon" aria-hidden="true" />
        <h2>Нет путей в выбранной категории</h2>
        <p>Выберите другую вкладку или запустите повторную проверку стенда.</p>
      </div>
    );
  }

  const { sharedStepKeys, summaryLabels } = getSharedEdgesSummary(paths);
  const selectedPath = paths.find((p) => p.id === selectedPathId) ?? null;
  const hasHighlight = highlightedPathIds.size > 0;

  // Geometry constants tuned for crisp 1366x768 & 1920x1080 projector rendering
  const svgWidth = 860;
  const topPad = 14;
  const rowHeight = 68;
  const rowGap = 8;
  const svgHeight = topPad + paths.length * (rowHeight + rowGap) + 8;

  const targetBoxX = 742;
  const targetBoxW = 108;
  const targetBoxY = topPad;
  const targetBoxH = Math.max(54, paths.length * (rowHeight + rowGap) - rowGap - 4);
  const arrowEndToTargetX = targetBoxX - 4;

  const nodeBoxW = 72;
  const nodeBoxH = 26;
  const leftLaneStart = 66;
  const leftLaneEnd = 690;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      {(summaryLabels.length > 0 || (hasHighlight && highlightLabel)) && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 8,
            flexWrap: "wrap",
            fontSize: 12,
            color: "var(--text-secondary)",
            padding: "4px 8px",
            borderRadius: 6,
            background: hasHighlight ? "var(--accent-soft)" : "var(--bg-muted)",
            border: `1px solid ${hasHighlight ? "var(--accent-border)" : "var(--border-subtle)"}`,
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <Layers size={13} className="accent-icon" aria-hidden="true" />
            {hasHighlight && highlightLabel ? (
              <strong style={{ color: "var(--accent)" }}>
                Мера закрывает подсвеченные пути ({highlightedPathIds.size}): {highlightLabel}
              </strong>
            ) : (
              <span>
                <strong>Общие основания:</strong> {summaryLabels.slice(0, 3).join(" · ")}
              </span>
            )}
          </span>
          <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
            Нажмите на строку пути для раскрытия оснований и баллов
          </span>
        </div>
      )}

      <div style={{ width: "100%", overflowX: "auto" }}>
        <svg
          viewBox={`0 0 ${svgWidth} ${svgHeight}`}
          width="100%"
          style={{ display: "block", minWidth: 640, height: "auto" }}
          role="img"
          aria-label="Схема путей к цели слева направо"
        >
          <defs>
            <marker
              id="arrow-default"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
            </marker>
            <marker
              id="arrow-accent"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#1d4ed8" />
            </marker>
            <marker
              id="arrow-shared"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#334155" />
            </marker>
          </defs>

          {/* Single unified Target node on the right */}
          <g>
            <rect
              x={targetBoxX}
              y={targetBoxY}
              width={targetBoxW}
              height={targetBoxH}
              rx={10}
              fill="#fef2f2"
              stroke="#dc2626"
              strokeWidth={2}
            />
            <text
              x={targetBoxX + targetBoxW / 2}
              y={targetBoxY + targetBoxH / 2 - 14}
              textAnchor="middle"
              fontSize={11}
              fontWeight={700}
              fill="#991b1b"
              fontFamily="var(--font-sans)"
            >
              ОБЩАЯ ЦЕЛЬ
            </text>
            <text
              x={targetBoxX + targetBoxW / 2}
              y={targetBoxY + targetBoxH / 2 + 8}
              textAnchor="middle"
              fontSize={18}
              fontWeight={800}
              fill="#0f172a"
              fontFamily="var(--font-mono)"
            >
              {targetNode}
            </text>
            {accessLevelLabel && (
              <text
                x={targetBoxX + targetBoxW / 2}
                y={targetBoxY + targetBoxH / 2 + 26}
                textAnchor="middle"
                fontSize={10}
                fontWeight={600}
                fill="#7f1d1d"
                fontFamily="var(--font-sans)"
              >
                {accessLevelLabel}
              </text>
            )}
          </g>

          {/* Path rows */}
          {paths.map((path, idx) => {
            const rowY = topPad + idx * (rowHeight + rowGap);
            const flowY = rowY + 22;
            const metaY = rowY + 54;
            const rowNum = path.display_index ?? idx + 1;
            const isSelected = selectedPathId === path.id;
            const isHighlighted = highlightedPathIds.has(path.id);
            const isDimmed = hasHighlight && !isHighlighted;

            const nodes = path.nodes_involved.length > 0 ? path.nodes_involved : [targetNode];
            const prefixNodes =
              nodes.length > 1 && nodes[nodes.length - 1] === targetNode
                ? nodes.slice(0, -1)
                : nodes;

            const count = Math.max(1, prefixNodes.length);
            const usableWidth = leftLaneEnd - leftLaneStart - nodeBoxW;
            const nodePositions = prefixNodes.map((_, nIdx) => {
              if (count === 1) {
                return leftLaneStart + 36;
              }
              const stepSpan = Math.min(185, usableWidth / count);
              return leftLaneStart + nIdx * stepSpan;
            });

            const rowFill = isHighlighted
              ? "#eff6ff"
              : isSelected
                ? "#f8fafc"
                : "#ffffff";
            const rowStroke = isSelected || isHighlighted ? "#1d4ed8" : "#cbd5e1";
            const rowStrokeWidth = isSelected || isHighlighted ? 2 : 1;

            return (
              <g
                key={path.id}
                role="button"
                tabIndex={0}
                aria-pressed={isSelected}
                aria-label={`Путь #${rowNum}: ${nodes.join(" → ")}, сложность ${path.complexity_score}`}
                onClick={() => onSelectPath(isSelected ? null : path.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelectPath(isSelected ? null : path.id);
                  }
                }}
                style={{
                  cursor: "pointer",
                  opacity: isDimmed ? 0.42 : 1,
                  transition: "opacity 140ms ease",
                }}
              >
                {/* Row container */}
                <rect
                  x={4}
                  y={rowY}
                  width={722}
                  height={rowHeight}
                  rx={8}
                  fill={rowFill}
                  stroke={rowStroke}
                  strokeWidth={rowStrokeWidth}
                />

                {/* Permanent row index badge (#1, #2, #3...) */}
                <rect
                  x={12}
                  y={flowY - 13}
                  width={42}
                  height={26}
                  rx={6}
                  fill={isSelected || isHighlighted ? "#1d4ed8" : "#f1f5f9"}
                  stroke={isSelected || isHighlighted ? "#1d4ed8" : "#cbd5e1"}
                />
                <text
                  x={33}
                  y={flowY + 5}
                  textAnchor="middle"
                  fontSize={13}
                  fontWeight={800}
                  fill={isSelected || isHighlighted ? "#ffffff" : "#0f172a"}
                  fontFamily="var(--font-mono)"
                >
                  #{rowNum}
                </text>

                {/* Edges between prefix nodes */}
                {prefixNodes.map((nodeId, nIdx) => {
                  const x1 = nodePositions[nIdx] + nodeBoxW;
                  const nextNodeId =
                    nIdx + 1 < prefixNodes.length ? prefixNodes[nIdx + 1] : targetNode;
                  const x2 =
                    nIdx + 1 < prefixNodes.length
                      ? nodePositions[nIdx + 1] - 4
                      : arrowEndToTargetX;

                  const joint = isSegmentJointCondition(
                    path,
                    nIdx,
                    nIdx === prefixNodes.length - 1
                  );
                  const shared = isSegmentShared(path, nodeId, nextNodeId, sharedStepKeys);
                  const midX = (x1 + x2) / 2;

                  const strokeColor =
                    isHighlighted || isSelected
                      ? "#1d4ed8"
                      : shared
                        ? "#334155"
                        : "#64748b";
                  const marker =
                    isHighlighted || isSelected
                      ? "url(#arrow-accent)"
                      : shared
                        ? "url(#arrow-shared)"
                        : "url(#arrow-default)";

                  return (
                    <g key={`${path.id}-seg-${nIdx}`}>
                      <line
                        x1={x1}
                        y1={flowY}
                        x2={x2}
                        y2={flowY}
                        stroke={strokeColor}
                        strokeWidth={shared || isHighlighted ? 2.4 : 1.75}
                        markerEnd={marker}
                      />
                      {joint && (
                        <g>
                          <rect
                            x={midX - 13}
                            y={flowY - 10}
                            width={26}
                            height={20}
                            rx={10}
                            fill="#eff6ff"
                            stroke="#1d4ed8"
                            strokeWidth={1.2}
                          />
                          <text
                            x={midX}
                            y={flowY + 4}
                            textAnchor="middle"
                            fontSize={11}
                            fontWeight={800}
                            fill="#1d4ed8"
                            fontFamily="var(--font-sans)"
                          >
                            И
                          </text>
                        </g>
                      )}
                    </g>
                  );
                })}

                {/* Prefix node boxes */}
                {prefixNodes.map((nodeId, nIdx) => {
                  const nx = nodePositions[nIdx];
                  const isStart = nIdx === 0;
                  return (
                    <g key={`${path.id}-node-${nIdx}-${nodeId}`}>
                      <rect
                        x={nx}
                        y={flowY - nodeBoxH / 2}
                        width={nodeBoxW}
                        height={nodeBoxH}
                        rx={6}
                        fill={isStart ? "#eff6ff" : "#f8fafc"}
                        stroke={isStart ? "#93c5fd" : "#94a3b8"}
                        strokeWidth={1.4}
                      />
                      <text
                        x={nx + nodeBoxW / 2}
                        y={flowY + 4}
                        textAnchor="middle"
                        fontSize={13}
                        fontWeight={700}
                        fill="#0f172a"
                        fontFamily="var(--font-mono)"
                      >
                        {nodeId}
                      </text>
                    </g>
                  );
                })}

                {/* Bottom metadata rail inside row: explicit badges without overlapping arrows */}
                <g transform={`translate(66, ${metaY})`}>
                  <text
                    x={0}
                    y={0}
                    fontSize={11}
                    fontWeight={700}
                    fill="#1e40af"
                    fontFamily="var(--font-sans)"
                  >
                    Сложность: {path.complexity_score}
                  </text>

                  {path.uses_manual_fact && (
                    <g transform="translate(106, -11)">
                      <rect
                        x={0}
                        y={0}
                        width={92}
                        height={16}
                        rx={4}
                        fill="#fffbeb"
                        stroke="#fde68a"
                      />
                      <text
                        x={46}
                        y={11}
                        textAnchor="middle"
                        fontSize={10}
                        fontWeight={700}
                        fill="#92400e"
                        fontFamily="var(--font-sans)"
                      >
                        Ручной факт
                      </text>
                    </g>
                  )}

                  {path.uses_simulation && (
                    <g transform={`translate(${path.uses_manual_fact ? 204 : 106}, -11)`}>
                      <rect
                        x={0}
                        y={0}
                        width={76}
                        height={16}
                        rx={4}
                        fill="#fffbeb"
                        stroke="#fde68a"
                      />
                      <text
                        x={38}
                        y={11}
                        textAnchor="middle"
                        fontSize={10}
                        fontWeight={700}
                        fill="#92400e"
                        fontFamily="var(--font-sans)"
                      >
                        Имитация
                      </text>
                    </g>
                  )}

                  {path.status === "conditional" && (
                    <g
                      transform={`translate(${
                        106 +
                        (path.uses_manual_fact ? 98 : 0) +
                        (path.uses_simulation ? 82 : 0)
                      }, -11)`}
                    >
                      <rect
                        x={0}
                        y={0}
                        width={68}
                        height={16}
                        rx={4}
                        fill="#fffbeb"
                        stroke="#fde68a"
                      />
                      <text
                        x={34}
                        y={11}
                        textAnchor="middle"
                        fontSize={10}
                        fontWeight={700}
                        fill="#92400e"
                        fontFamily="var(--font-sans)"
                      >
                        Условно
                      </text>
                    </g>
                  )}

                  {isHighlighted && (
                    <g
                      transform={`translate(${
                        106 +
                        (path.uses_manual_fact ? 98 : 0) +
                        (path.uses_simulation ? 82 : 0) +
                        (path.status === "conditional" ? 74 : 0)
                      }, -11)`}
                    >
                      <rect
                        x={0}
                        y={0}
                        width={106}
                        height={16}
                        rx={4}
                        fill="#1d4ed8"
                      />
                      <text
                        x={53}
                        y={11}
                        textAnchor="middle"
                        fontSize={10}
                        fontWeight={700}
                        fill="#ffffff"
                        fontFamily="var(--font-sans)"
                      >
                        Закроет мера
                      </text>
                    </g>
                  )}
                </g>
              </g>
            );
          })}
        </svg>
      </div>

      {selectedPath && (
        <PathDetailsCard
          path={selectedPath}
          facts={facts}
          onClose={() => onSelectPath(null)}
        />
      )}
    </div>
  );
}
