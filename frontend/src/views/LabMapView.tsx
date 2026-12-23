import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
} from "react";
import ReactFlow, {
  applyNodeChanges,
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  getBezierPath,
  Handle,
  MarkerType,
  Position,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
  type OnNodesChange,
  type ReactFlowInstance,
  type XYPosition,
} from "reactflow";
import "reactflow/dist/style.css";
import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  Clock,
  Layers,
  Network,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Target,
  User,
  WifiOff,
} from "lucide-react";
import type {
  GraphEdge,
  GraphNode,
  LabSummaryResponse,
  NetworkSpec,
  NodeCoverage,
  NodeCoverageStatus,
  NodeSpec,
  Report,
} from "../api/types";

export const MAP_POSITIONS_STORAGE_KEY = "attack-paths-map-positions-v1";
const MGMT_CONTROLLER_NODE_ID = "__mgmt_controller__";
const NETWORK_ZONE_PREFIX = "__net_zone__";

const NODE_CARD_WIDTH = 246;
const NODE_CARD_HEIGHT = 148;
const COLUMN_GAP = 320;
const ROW_GAP = 178;
const START_X = 64;
const START_Y = 92;

export interface LabMapViewProps {
  lab: LabSummaryResponse | null;
  report: Report | null;
  isRefreshing: boolean;
  isStaleByClock: boolean;
  onSelectNode?: (nodeId: string) => void;
}

type PositionMap = Record<string, XYPosition>;

type EffectiveCoverageStatus = NodeCoverageStatus | "no_snapshot";

interface NormalizedNodeInfo {
  id: string;
  name: string;
  role: string;
  appNetworks: string[];
  mgmtNetwork: string;
  addresses: Record<string, string>;
  isStart: boolean;
  startLabel: string | null;
  isTarget: boolean;
  coverageStatus: EffectiveCoverageStatus;
  ageSeconds: number | null;
  mgmtIsolationOk: boolean;
  isBoundary: boolean;
  showMgmtLayer: boolean;
  isSelected: boolean;
}

interface NetworkZoneData {
  networkId: string;
  name: string;
  cidr: string;
  align: "left" | "right";
  accentVariant: "primary" | "secondary";
}

interface MgmtControllerData {
  networkName: string;
  cidr: string;
  mgmtIsolationOk: boolean;
  violatingNodeIds: string[];
  hasSnapshot: boolean;
}

interface AttackEdgeData {
  graphEdge: GraphEdge;
  parallelOffset: number;
}

interface MgmtEdgeData {
  label: string;
  isolated: boolean;
  showFullNote: boolean;
}

function loadSavedPositions(): PositionMap {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return {};
    }
    const raw = window.localStorage.getItem(MAP_POSITIONS_STORAGE_KEY);
    if (!raw) {
      return {};
    }
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const clean: PositionMap = {};
    for (const [key, val] of Object.entries(parsed as Record<string, unknown>)) {
      if (val && typeof val === "object") {
        const maybePos = val as { x?: unknown; y?: unknown };
        if (
          typeof maybePos.x === "number" &&
          Number.isFinite(maybePos.x) &&
          typeof maybePos.y === "number" &&
          Number.isFinite(maybePos.y)
        ) {
          clean[key] = { x: maybePos.x, y: maybePos.y };
        }
      }
    }
    return clean;
  } catch {
    return {};
  }
}

function savePositionsToStorage(positions: PositionMap): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return;
    }
    window.localStorage.setItem(MAP_POSITIONS_STORAGE_KEY, JSON.stringify(positions));
  } catch {
    // Ignore storage quota or restricted environment errors
  }
}

function clearPositionsFromStorage(): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return;
    }
    window.localStorage.removeItem(MAP_POSITIONS_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

function getEffectiveCoverageStatus(
  rawStatus: NodeCoverageStatus | null,
  hasReport: boolean,
  isStaleByClock: boolean
): EffectiveCoverageStatus {
  if (!hasReport) {
    return "no_snapshot";
  }
  if (!rawStatus || rawStatus === "missing") {
    return "missing";
  }
  if (rawStatus === "stale" || isStaleByClock) {
    return "stale";
  }
  return "fresh";
}

function getCoverageBadgeMeta(status: EffectiveCoverageStatus): {
  label: string;
  className: string;
  borderColor: string;
} {
  switch (status) {
    case "fresh":
      return {
        label: "Свежий",
        className: "badge-ok",
        borderColor: "var(--ok-border)",
      };
    case "stale":
      return {
        label: "Устарел",
        className: "badge-warn",
        borderColor: "var(--warn-border)",
      };
    case "missing":
      return {
        label: "Недоступен",
        className: "badge-danger",
        borderColor: "var(--danger-border)",
      };
    case "no_snapshot":
      return {
        label: "Нет снимка",
        className: "badge-neutral",
        borderColor: "var(--border-color)",
      };
  }
}

function renderCoverageIcon(status: EffectiveCoverageStatus) {
  switch (status) {
    case "fresh":
      return <CheckCircle2 size={12} aria-hidden="true" />;
    case "stale":
      return <Clock size={12} aria-hidden="true" />;
    case "missing":
      return <WifiOff size={12} aria-hidden="true" />;
    case "no_snapshot":
      return <Clock size={12} aria-hidden="true" />;
  }
}

function StandNodeCard({ data }: NodeProps<NormalizedNodeInfo>) {
  const covMeta = getCoverageBadgeMeta(data.coverageStatus);
  const appIps = data.appNetworks
    .map((netId) => ({ netId, ip: data.addresses[netId] }))
    .filter((entry) => Boolean(entry.ip));
  const mgmtIp = data.addresses[data.mgmtNetwork];
  const isUnavailable = data.coverageStatus === "missing";
  const isStale = data.coverageStatus === "stale";

  const cardBorder = data.isSelected
    ? "2px solid var(--accent)"
    : !data.mgmtIsolationOk
      ? "2px solid var(--danger-text)"
      : isUnavailable
        ? "1.5px solid var(--danger-text)"
        : isStale
          ? "1.5px solid #d97706"
          : data.isBoundary
            ? "1.5px solid var(--accent)"
            : "1px solid var(--border-color)";

  const cardStyle: CSSProperties = {
    width: NODE_CARD_WIDTH,
    minHeight: NODE_CARD_HEIGHT,
    background: isUnavailable ? "#fffafa" : "var(--bg-surface)",
    border: cardBorder,
    borderRadius: 10,
    padding: "9px 11px",
    boxShadow: data.isSelected
      ? "0 0 0 3px rgba(29, 78, 216, 0.16), 0 4px 12px rgba(15, 23, 42, 0.08)"
      : "0 2px 6px rgba(15, 23, 42, 0.06)",
    color: "var(--text-primary)",
    display: "flex",
    flexDirection: "column",
    gap: 6,
    cursor: "grab",
    opacity: isUnavailable ? 0.92 : 1,
  };

  return (
    <div style={cardStyle} data-testid={`lab-node-${data.id}`}>
      <Handle
        type="target"
        position={Position.Left}
        id="target-left"
        style={{
          width: 8,
          height: 8,
          background: "var(--accent)",
          border: "1.5px solid #ffffff",
        }}
      />
      <Handle
        type="source"
        position={Position.Right}
        id="source-right"
        style={{
          width: 8,
          height: 8,
          background: "var(--accent)",
          border: "1.5px solid #ffffff",
        }}
      />
      <Handle
        type="source"
        position={Position.Bottom}
        id="mgmt-source"
        style={{
          width: 7,
          height: 7,
          background: "#64748b",
          border: "1.5px solid #ffffff",
          opacity: data.showMgmtLayer ? 0.9 : 0,
          pointerEvents: "none",
        }}
      />

      <div
        style={{
          display: "flex",
          alignItems: "flex-start",
          justifyContent: "space-between",
          gap: 6,
        }}
      >
        <div style={{ minWidth: 0 }}>
          <div
            style={{
              fontWeight: 700,
              fontSize: 13.5,
              lineHeight: 1.25,
              color: "var(--text-primary)",
              wordBreak: "break-word",
            }}
          >
            {data.name}
          </div>
          <div
            className="mono"
            style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 1 }}
          >
            {data.id}
          </div>
        </div>

        <span
          className={`status-badge ${covMeta.className}`}
          style={{ padding: "2px 6px", fontSize: 11 }}
          title={
            data.ageSeconds !== null
              ? `Возраст отчёта: ${Math.round(data.ageSeconds)} с`
              : covMeta.label
          }
        >
          {renderCoverageIcon(data.coverageStatus)}
          <span>{covMeta.label}</span>
        </span>
      </div>

      <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.3 }}>
        {data.role}
      </div>

      {(data.isStart || data.isTarget || data.isBoundary || !data.mgmtIsolationOk) && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
          {data.isStart && (
            <span
              className="status-badge badge-accent"
              style={{ padding: "1px 6px", fontSize: 11 }}
            >
              <User size={11} aria-hidden="true" />
              <span>Старт: {data.startLabel ?? data.id}</span>
            </span>
          )}
          {data.isTarget && (
            <span
              className="status-badge badge-danger"
              style={{ padding: "1px 6px", fontSize: 11 }}
            >
              <Target size={11} aria-hidden="true" />
              <span>Цель</span>
            </span>
          )}
          {data.isBoundary && (
            <span
              className="status-badge badge-accent"
              style={{ padding: "1px 6px", fontSize: 11 }}
              title={`Узел на границе сетей: ${data.appNetworks.join(", ")}`}
            >
              <ArrowLeftRight size={11} aria-hidden="true" />
              <span>Граница: {data.appNetworks.join(" + ")}</span>
            </span>
          )}
          {!data.mgmtIsolationOk && (
            <span
              className="status-badge badge-danger"
              style={{ padding: "1px 6px", fontSize: 11 }}
            >
              <ShieldAlert size={11} aria-hidden="true" />
              <span>Изоляция mgmt нарушена</span>
            </span>
          )}
        </div>
      )}

      <div
        style={{
          marginTop: "auto",
          paddingTop: 5,
          borderTop: "1px solid var(--border-subtle)",
          display: "flex",
          flexDirection: "column",
          gap: 3,
        }}
      >
        {appIps.length > 0 ? (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
            {appIps.map(({ netId, ip }) => (
              <span
                key={netId}
                className="meta-chip mono"
                style={{ padding: "1px 5px", fontSize: 11 }}
              >
                {netId}: {ip}
              </span>
            ))}
          </div>
        ) : (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
            {data.appNetworks.map((netId) => (
              <span
                key={netId}
                className="meta-chip mono"
                style={{ padding: "1px 5px", fontSize: 11 }}
              >
                {netId}
              </span>
            ))}
          </div>
        )}

        {data.showMgmtLayer && mgmtIp && (
          <div className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
            {data.mgmtNetwork}: {mgmtIp}
          </div>
        )}
      </div>
    </div>
  );
}

function NetworkZoneNode({ data }: NodeProps<NetworkZoneData>) {
  const isPrimary = data.accentVariant === "primary";
  const borderColor = isPrimary
    ? "rgba(29, 78, 216, 0.45)"
    : "rgba(51, 65, 85, 0.45)";
  const bgColor = isPrimary
    ? "rgba(239, 246, 255, 0.42)"
    : "rgba(241, 245, 249, 0.56)";
  const badgeStyle: CSSProperties = isPrimary
    ? {
        background: "#eff6ff",
        color: "#1e40af",
        border: "1px solid #bfdbfe",
      }
    : {
        background: "#f8fafc",
        color: "#1e293b",
        border: "1px solid #cbd5e1",
      };

  return (
    <div
      style={{
        width: "100%",
        height: "100%",
        borderRadius: 14,
        border: `2px dashed ${borderColor}`,
        background: bgColor,
        padding: "10px 14px",
        pointerEvents: "none",
        display: "flex",
        justifyContent: data.align === "right" ? "flex-end" : "flex-start",
        alignItems: "flex-start",
      }}
      data-testid={`network-zone-${data.networkId}`}
    >
      <div
        style={{
          ...badgeStyle,
          borderRadius: 7,
          padding: "3px 9px",
          fontSize: 12,
          fontWeight: 700,
          display: "inline-flex",
          alignItems: "center",
          gap: 6,
          boxShadow: "0 1px 2px rgba(15, 23, 42, 0.05)",
        }}
      >
        <Network size={13} aria-hidden="true" />
        <span>{data.name}</span>
        {data.cidr && (
          <span className="mono" style={{ fontWeight: 600, opacity: 0.9 }}>
            · {data.cidr}
          </span>
        )}
      </div>
    </div>
  );
}

function MgmtControllerNode({ data }: NodeProps<MgmtControllerData>) {
  const border = data.hasSnapshot && !data.mgmtIsolationOk
    ? "2px solid var(--danger-text)"
    : "1.5px dashed #64748b";

  return (
    <div
      style={{
        width: 390,
        background:
          data.hasSnapshot && !data.mgmtIsolationOk
            ? "var(--danger-bg)"
            : "#f8fafc",
        border,
        borderRadius: 10,
        padding: "10px 14px",
        color: "var(--text-primary)",
        boxShadow: "0 2px 6px rgba(15, 23, 42, 0.06)",
        display: "flex",
        flexDirection: "column",
        gap: 5,
      }}
      data-testid="mgmt-controller-node"
    >
      <Handle
        type="target"
        position={Position.Top}
        id="mgmt-target"
        style={{
          width: 8,
          height: 8,
          background: "#64748b",
          border: "1.5px solid #ffffff",
        }}
      />

      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
        }}
      >
        <span
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 6,
            fontWeight: 700,
            fontSize: 13,
          }}
        >
          <Server size={14} className="muted-icon" aria-hidden="true" />
          <span>Узел управления / бэкенд ({data.networkName})</span>
        </span>
        {data.cidr && (
          <span className="meta-chip mono" style={{ fontSize: 11, padding: "1px 6px" }}>
            {data.cidr}
          </span>
        )}
      </div>

      <div style={{ fontSize: 12, color: "var(--text-secondary)", fontWeight: 600 }}>
        Только передача отчётов и управление; не участвует в прикладной модели
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
        {!data.hasSnapshot ? (
          <span className="status-badge badge-neutral" style={{ fontSize: 11 }}>
            <Layers size={11} aria-hidden="true" />
            <span>Ожидает снимок</span>
          </span>
        ) : data.mgmtIsolationOk ? (
          <span className="status-badge badge-ok" style={{ fontSize: 11 }}>
            <ShieldCheck size={11} aria-hidden="true" />
            <span>Изоляция mgmt соблюдена</span>
          </span>
        ) : (
          <span className="status-badge badge-danger" style={{ fontSize: 11 }}>
            <ShieldAlert size={11} aria-hidden="true" />
            <span>
              Нарушена изоляция mgmt
              {data.violatingNodeIds.length > 0
                ? `: ${data.violatingNodeIds.join(", ")}`
                : ""}
            </span>
          </span>
        )}
      </div>
    </div>
  );
}

function AttackPathEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  data,
}: EdgeProps<AttackEdgeData>) {
  const offset = data?.parallelOffset ?? 0;
  const [edgePath, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY: sourceY + offset,
    sourcePosition,
    targetX,
    targetY: targetY + offset,
    targetPosition,
    curvature: 0.25 + Math.abs(offset) * 0.004,
  });

  const ge = data?.graphEdge;
  const isSim = Boolean(ge?.is_simulation);
  const isJoint = Boolean(ge?.is_joint_condition);
  const stroke = isSim ? "#b45309" : "#1d4ed8";

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke,
          strokeWidth: 2.2,
          strokeDasharray: isSim ? "7 4" : undefined,
        }}
      />
      {ge && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY + offset * 0.6}px)`,
              pointerEvents: "all",
              background: "#ffffff",
              border: `1px solid ${isSim ? "var(--warn-border)" : "var(--accent-border)"}`,
              borderRadius: 6,
              padding: "2px 7px",
              fontSize: 11,
              fontWeight: 600,
              color: "var(--text-primary)",
              boxShadow: "0 1px 4px rgba(15, 23, 42, 0.1)",
              display: "inline-flex",
              alignItems: "center",
              gap: 4,
              maxWidth: 240,
              whiteSpace: "nowrap",
              zIndex: 20,
            }}
            className="nodrag nopan"
            title={`${ge.label} (сеть: ${ge.network}, источник: ${ge.source_kind})`}
          >
            {isJoint && (
              <span
                style={{
                  background: "var(--accent)",
                  color: "#ffffff",
                  borderRadius: 4,
                  padding: "0 5px",
                  fontSize: 10.5,
                  fontWeight: 700,
                }}
              >
                И
              </span>
            )}
            {isSim && (
              <span
                style={{
                  background: "var(--warn-bg)",
                  color: "var(--warn-text)",
                  border: "1px solid var(--warn-border)",
                  borderRadius: 4,
                  padding: "0 5px",
                  fontSize: 10.5,
                  fontWeight: 700,
                }}
              >
                Имитация
              </span>
            )}
            <span
              style={{
                overflow: "hidden",
                textOverflow: "ellipsis",
                maxWidth: 165,
              }}
            >
              {ge.label}
            </span>
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

function MgmtServiceEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
}: EdgeProps<MgmtEdgeData>) {
  const [edgePath, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
    curvature: 0.2,
  });

  const isolated = data?.isolated ?? true;

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        style={{
          stroke: isolated ? "#64748b" : "#991b1b",
          strokeWidth: 1.6,
          strokeDasharray: "6 5",
          opacity: 0.85,
        }}
      />
      {data?.showFullNote && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              pointerEvents: "none",
              background: "#f8fafc",
              border: `1px dashed ${isolated ? "#94a3b8" : "var(--danger-border)"}`,
              borderRadius: 6,
              padding: "2px 8px",
              fontSize: 10.5,
              fontWeight: 600,
              color: isolated ? "var(--text-secondary)" : "var(--danger-text)",
              whiteSpace: "nowrap",
              boxShadow: "0 1px 3px rgba(15, 23, 42, 0.06)",
            }}
          >
            {data.label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const NODE_TYPES = {
  standNode: StandNodeCard,
  networkZone: NetworkZoneNode,
  mgmtController: MgmtControllerNode,
};

const EDGE_TYPES = {
  attackPath: AttackPathEdge,
  mgmtService: MgmtServiceEdge,
};

function resolveApplicationNetworks(
  lab: LabSummaryResponse | null,
  standNodes: NormalizedNodeInfo[]
): NetworkSpec[] {
  const fromLab = (lab?.networks ?? []).filter(
    (n) => n.layer === "application" || n.included_in_model
  );
  if (fromLab.length > 0) {
    return fromLab;
  }

  const discoveredIds: string[] = [];
  for (const node of standNodes) {
    for (const netId of node.appNetworks) {
      if (!discoveredIds.includes(netId)) {
        discoveredIds.push(netId);
      }
    }
  }
  return discoveredIds.map((id) => ({
    id,
    name: `Сеть ${id}`,
    cidr: "",
    layer: "application" as const,
    included_in_model: true,
  }));
}

function computeDefaultPositions(
  standNodes: NormalizedNodeInfo[],
  appNetworks: NetworkSpec[]
): PositionMap {
  const netIndexMap = new Map<string, number>();
  appNetworks.forEach((net, idx) => netIndexMap.set(net.id, idx));

  const columnsMap = new Map<number, NormalizedNodeInfo[]>();

  for (const node of standNodes) {
    const indices = node.appNetworks
      .map((netId) => netIndexMap.get(netId))
      .filter((idx): idx is number => idx !== undefined);
    const colKey =
      indices.length === 0
        ? 0
        : Number((indices.reduce((a, b) => a + b, 0) / indices.length).toFixed(2));
    const list = columnsMap.get(colKey) ?? [];
    list.push(node);
    columnsMap.set(colKey, list);
  }

  const sortedColKeys = Array.from(columnsMap.keys()).sort((a, b) => a - b);
  let maxRows = 1;
  for (const colKey of sortedColKeys) {
    const list = columnsMap.get(colKey) ?? [];
    list.sort((a, b) => {
      if (a.isStart !== b.isStart) return a.isStart ? -1 : 1;
      if (a.isTarget !== b.isTarget) return a.isTarget ? 1 : -1;
      return 0;
    });
    if (list.length > maxRows) {
      maxRows = list.length;
    }
  }

  const maxSpanHeight = (maxRows - 1) * ROW_GAP + NODE_CARD_HEIGHT;
  const positions: PositionMap = {};

  sortedColKeys.forEach((colKey, colIdx) => {
    const colNodes = columnsMap.get(colKey) ?? [];
    const colSpanHeight = (colNodes.length - 1) * ROW_GAP + NODE_CARD_HEIGHT;
    const offsetY = Math.max(0, (maxSpanHeight - colSpanHeight) / 2);
    const x = START_X + colIdx * COLUMN_GAP;

    colNodes.forEach((node, rowIdx) => {
      positions[node.id] = {
        x,
        y: Math.round(START_Y + offsetY + rowIdx * ROW_GAP),
      };
    });
  });

  return positions;
}

function buildNetworkZoneNodes(
  standFlowNodes: Node<NormalizedNodeInfo>[],
  appNetworks: NetworkSpec[]
): Node<NetworkZoneData>[] {
  const padX = 28;
  const padTop = 50;
  const padBottom = 24;
  const zones: Node<NetworkZoneData>[] = [];

  appNetworks.forEach((net, idx) => {
    const memberNodes = standFlowNodes.filter((n) =>
      n.data.appNetworks.includes(net.id)
    );
    if (memberNodes.length === 0) {
      return;
    }

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;

    for (const node of memberNodes) {
      minX = Math.min(minX, node.position.x);
      minY = Math.min(minY, node.position.y);
      maxX = Math.max(maxX, node.position.x + NODE_CARD_WIDTH);
      maxY = Math.max(maxY, node.position.y + NODE_CARD_HEIGHT);
    }

    // Offset subsequent zone padding slightly so overlapping borders stay distinct
    const extraPad = idx % 2 === 1 ? 8 : 0;
    const x = Math.round(minX - padX - extraPad);
    const y = Math.round(minY - padTop - extraPad);
    const width = Math.round(maxX - minX + (padX + extraPad) * 2);
    const height = Math.round(maxY - minY + padTop + padBottom + extraPad * 2);

    zones.push({
      id: `${NETWORK_ZONE_PREFIX}${net.id}`,
      type: "networkZone",
      position: { x, y },
      data: {
        networkId: net.id,
        name: net.name,
        cidr: net.cidr,
        align: idx === 0 ? "left" : "right",
        accentVariant: idx % 2 === 0 ? "primary" : "secondary",
      },
      style: {
        width,
        height,
        zIndex: -10,
        pointerEvents: "none",
      },
      draggable: false,
      selectable: false,
      connectable: false,
      deletable: false,
      focusable: false,
      zIndex: -10,
    });
  });

  return zones;
}

function syncNetworkZoneBounds(
  currentNodes: Node[],
  appNetworks: NetworkSpec[]
): Node[] {
  const standNodes = currentNodes.filter(
    (n): n is Node<NormalizedNodeInfo> => n.type === "standNode"
  );
  const mgmtAndOther = currentNodes.filter(
    (n) => n.type !== "networkZone" && n.type !== "standNode"
  );
  const zoneNodes = buildNetworkZoneNodes(standNodes, appNetworks);
  return [...zoneNodes, ...standNodes, ...mgmtAndOther];
}

export function LabMapView({
  lab,
  report,
  isRefreshing,
  isStaleByClock,
  onSelectNode,
}: LabMapViewProps) {
  const [showMgmtLayer, setShowMgmtLayer] = useState<boolean>(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [nodes, setNodes] = useState<Node[]>([]);

  const positionsRef = useRef<PositionMap>(loadSavedPositions());
  const rfInstanceRef = useRef<ReactFlowInstance | null>(null);
  const hasInitialFitRef = useRef<boolean>(false);

  const coverageByNodeId = useMemo(() => {
    const map = new Map<string, NodeCoverage>();
    for (const nc of report?.snapshot.node_coverage ?? []) {
      map.set(nc.node_id, nc);
    }
    return map;
  }, [report]);

  const standNodeInfos = useMemo<NormalizedNodeInfo[]>(() => {
    const labNodesById = new Map<string, NodeSpec>();
    const orderedIds: string[] = [];

    for (const ln of lab?.nodes ?? []) {
      labNodesById.set(ln.id, ln);
      orderedIds.push(ln.id);
    }

    const graphNodesById = new Map<string, GraphNode>();
    for (const gn of report?.graph.nodes ?? []) {
      graphNodesById.set(gn.id, gn);
      if (!labNodesById.has(gn.id)) {
        orderedIds.push(gn.id);
      }
    }

    const startNodeId = report?.snapshot.start_node ?? lab?.start.node_id ?? null;
    const targetNodeId = report?.snapshot.target_node ?? null;
    const hasReport = report !== null;

    return orderedIds.map((id) => {
      const ln = labNodesById.get(id);
      const gn = graphNodesById.get(id);
      const cov = coverageByNodeId.get(id);

      const appNetworks =
        gn && gn.app_networks.length > 0
          ? gn.app_networks
          : (ln?.app_networks ?? []);
      const mgmtNetwork = gn?.mgmt_network ?? ln?.mgmt_network ?? "mgmt";
      const addresses: Record<string, string> = {
        ...(ln?.addresses ?? {}),
        ...(gn?.addresses ?? {}),
      };

      const isStart = Boolean(gn?.is_start || ln?.is_start || startNodeId === id);
      const startLabel = isStart
        ? (lab?.start.label ??
          (report
            ? `${report.snapshot.start_privilege}@${report.snapshot.start_node}`
            : `user@${id}`))
        : null;
      const isTarget = Boolean(
        gn?.is_target ||
          (targetNodeId !== null ? targetNodeId === id : ln?.is_critical_target)
      );

      const rawCoverage = cov?.status ?? gn?.coverage_status ?? null;
      const coverageStatus = getEffectiveCoverageStatus(
        rawCoverage,
        hasReport,
        isStaleByClock
      );

      return {
        id,
        name: ln?.name ?? gn?.label ?? id,
        role: gn?.role ?? ln?.role ?? "Узел стенда",
        appNetworks,
        mgmtNetwork,
        addresses,
        isStart,
        startLabel,
        isTarget,
        coverageStatus,
        ageSeconds: cov?.age_seconds ?? null,
        mgmtIsolationOk: cov?.mgmt_isolation_ok ?? true,
        isBoundary: appNetworks.length > 1,
        showMgmtLayer,
        isSelected: selectedNodeId === id,
      };
    });
  }, [coverageByNodeId, isStaleByClock, lab, report, selectedNodeId, showMgmtLayer]);

  const appNetworks = useMemo(
    () => resolveApplicationNetworks(lab, standNodeInfos),
    [lab, standNodeInfos]
  );

  const mgmtNetworkSpec = useMemo(() => {
    const found = (lab?.networks ?? []).find(
      (n) => n.layer === "management" || !n.included_in_model
    );
    return (
      found ?? {
        id: "mgmt",
        name: "Служебная сеть (mgmt)",
        cidr: "",
        layer: "management" as const,
        included_in_model: false,
      }
    );
  }, [lab]);

  const buildNodesFromCurrentState = useCallback(
    (useSavedPositions: boolean): Node[] => {
      const defaults = computeDefaultPositions(standNodeInfos, appNetworks);

      const standFlowNodes: Node<NormalizedNodeInfo>[] = standNodeInfos.map(
        (info) => {
          const saved = useSavedPositions ? positionsRef.current[info.id] : undefined;
          const position = saved ?? defaults[info.id] ?? { x: START_X, y: START_Y };
          return {
            id: info.id,
            type: "standNode",
            position,
            data: info,
            draggable: true,
            selectable: true,
            connectable: false,
            zIndex: 10,
          };
        }
      );

      const zoneNodes = buildNetworkZoneNodes(standFlowNodes, appNetworks);
      const result: Node[] = [...zoneNodes, ...standFlowNodes];

      if (showMgmtLayer && standFlowNodes.length > 0) {
        let minX = Infinity;
        let maxX = -Infinity;
        let maxY = -Infinity;
        for (const n of standFlowNodes) {
          minX = Math.min(minX, n.position.x);
          maxX = Math.max(maxX, n.position.x + NODE_CARD_WIDTH);
          maxY = Math.max(maxY, n.position.y + NODE_CARD_HEIGHT);
        }

        const defaultMgmtPos: XYPosition = {
          x: Math.round((minX + maxX) / 2 - 195),
          y: Math.round(maxY + 115),
        };
        const savedMgmtPos = useSavedPositions
          ? positionsRef.current[MGMT_CONTROLLER_NODE_ID]
          : undefined;

        const violatingNodeIds = standNodeInfos
          .filter((n) => !n.mgmtIsolationOk)
          .map((n) => n.id);

        const mgmtNode: Node<MgmtControllerData> = {
          id: MGMT_CONTROLLER_NODE_ID,
          type: "mgmtController",
          position: savedMgmtPos ?? defaultMgmtPos,
          data: {
            networkName: mgmtNetworkSpec.name,
            cidr: mgmtNetworkSpec.cidr,
            mgmtIsolationOk: report ? report.snapshot.mgmt_isolation_ok : true,
            violatingNodeIds,
            hasSnapshot: report !== null,
          },
          draggable: true,
          selectable: true,
          connectable: false,
          zIndex: 10,
        };
        result.push(mgmtNode);
      }

      return result;
    },
    [appNetworks, mgmtNetworkSpec, report, showMgmtLayer, standNodeInfos]
  );

  // Sync nodes whenever report/lab/stale/mgmt toggle changes while preserving user coordinates
  useEffect(() => {
    setNodes(buildNodesFromCurrentState(true));
  }, [buildNodesFromCurrentState]);

  // Fit view once nodes arrive (including when lab loads asynchronously)
  useEffect(() => {
    if (!hasInitialFitRef.current && nodes.length > 0 && rfInstanceRef.current) {
      hasInitialFitRef.current = true;
      window.requestAnimationFrame(() => {
        rfInstanceRef.current?.fitView({ padding: 0.14 });
      });
    }
  }, [nodes.length]);

  const handleNodesChange: OnNodesChange = useCallback(
    (changes) => {
      setNodes((prevNodes) => {
        const nextNodes = applyNodeChanges(changes, prevNodes);
        let moved = false;
        let finishedMove = false;

        for (const change of changes) {
          if (change.type === "position" && change.position) {
            const target = nextNodes.find((n) => n.id === change.id);
            if (target && target.type !== "networkZone") {
              positionsRef.current[change.id] = {
                x: change.position.x,
                y: change.position.y,
              };
              moved = true;
              if (change.dragging !== true) {
                finishedMove = true;
              }
            }
          }
        }

        if (finishedMove) {
          savePositionsToStorage(positionsRef.current);
        }

        return moved ? syncNetworkZoneBounds(nextNodes, appNetworks) : nextNodes;
      });
    },
    [appNetworks]
  );

  const handleResetLayout = useCallback(() => {
    positionsRef.current = {};
    clearPositionsFromStorage();
    setNodes(buildNodesFromCurrentState(false));
    window.requestAnimationFrame(() => {
      rfInstanceRef.current?.fitView({ padding: 0.14, duration: 250 });
    });
  }, [buildNodesFromCurrentState]);

  const edges = useMemo<Edge[]>(() => {
    const graphEdges = report?.graph.edges ?? [];
    const nodeIdSet = new Set(standNodeInfos.map((n) => n.id));

    // Group parallel edges between the same node pair to avoid overlapping labels
    const pairCounts = new Map<string, number>();
    for (const ge of graphEdges) {
      if (!nodeIdSet.has(ge.source) || !nodeIdSet.has(ge.target)) continue;
      const key = `${ge.source}__${ge.target}`;
      pairCounts.set(key, (pairCounts.get(key) ?? 0) + 1);
    }

    const pairIndex = new Map<string, number>();
    const resultEdges: Edge[] = [];

    for (const ge of graphEdges) {
      if (!nodeIdSet.has(ge.source) || !nodeIdSet.has(ge.target)) continue;
      const key = `${ge.source}__${ge.target}`;
      const total = pairCounts.get(key) ?? 1;
      const idx = pairIndex.get(key) ?? 0;
      pairIndex.set(key, idx + 1);

      const offset = total > 1 ? (idx - (total - 1) / 2) * 34 : 0;

      resultEdges.push({
        id: `attack-${ge.id}`,
        type: "attackPath",
        source: ge.source,
        target: ge.target,
        sourceHandle: "source-right",
        targetHandle: "target-left",
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: ge.is_simulation ? "#b45309" : "#1d4ed8",
          width: 18,
          height: 18,
        },
        data: {
          graphEdge: ge,
          parallelOffset: offset,
        } satisfies AttackEdgeData,
        zIndex: 15,
      });
    }

    if (showMgmtLayer && standNodeInfos.length > 0) {
      const centerIdx = Math.floor(standNodeInfos.length / 2);
      standNodeInfos.forEach((node, idx) => {
        resultEdges.push({
          id: `mgmt-${node.id}`,
          type: "mgmtService",
          source: node.id,
          target: MGMT_CONTROLLER_NODE_ID,
          sourceHandle: "mgmt-source",
          targetHandle: "mgmt-target",
          data: {
            label: "Только передача отчётов и управление; не участвует в прикладной модели",
            isolated: node.mgmtIsolationOk,
            showFullNote: idx === centerIdx,
          } satisfies MgmtEdgeData,
          zIndex: 5,
        });
      });
    }

    return resultEdges;
  }, [report?.graph.edges, showMgmtLayer, standNodeInfos]);

  // Coverage summary & missing/stale nodes
  const expectedNodesCount =
    report?.snapshot.expected_nodes_count ?? lab?.nodes.length ?? standNodeInfos.length;
  const observedNodesCount = report?.snapshot.observed_nodes_count ?? null;

  const unavailableNodes = useMemo(() => {
    if (!report) return [];
    const missingIds = new Set<string>();
    for (const nc of report.snapshot.node_coverage) {
      if (nc.status === "missing") {
        missingIds.add(nc.node_id);
      }
    }
    for (const info of standNodeInfos) {
      if (info.coverageStatus === "missing") {
        missingIds.add(info.id);
      }
    }
    return standNodeInfos
      .filter((n) => missingIds.has(n.id))
      .map((n) => `${n.name} (${n.id})`);
  }, [report, standNodeInfos]);

  const staleNodesCount = useMemo(() => {
    if (!report) return 0;
    return standNodeInfos.filter((n) => n.coverageStatus === "stale").length;
  }, [report, standNodeInfos]);

  const isCoverageComplete =
    report !== null &&
    observedNodesCount !== null &&
    observedNodesCount >= expectedNodesCount &&
    unavailableNodes.length === 0;

  const mgmtIsolationOk = report ? report.snapshot.mgmt_isolation_ok : true;

  return (
    <section
      className="panel-card"
      aria-label="Карта стенда"
      style={{ flex: 1, minHeight: 0, height: "100%" }}
    >
      <div className="panel-header" style={{ flexWrap: "wrap" }}>
        <h2 className="panel-title">
          <Network size={16} className="accent-icon" aria-hidden="true" />
          <span>Карта стенда и прикладные сети</span>
        </h2>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            flexWrap: "wrap",
          }}
        >
          {/* Coverage pill */}
          {report === null ? (
            <span className="status-badge badge-neutral">
              <Clock size={13} aria-hidden="true" />
              <span>Охват: ожидание снимка (0 из {expectedNodesCount})</span>
            </span>
          ) : isCoverageComplete ? (
            <span className="status-badge badge-ok">
              <CheckCircle2 size={13} aria-hidden="true" />
              <span>
                Охват: {observedNodesCount} из {expectedNodesCount}
              </span>
            </span>
          ) : (
            <span
              className="status-badge badge-warn"
              title={
                unavailableNodes.length > 0
                  ? `Недоступны узлы: ${unavailableNodes.join(", ")}`
                  : undefined
              }
            >
              <AlertTriangle size={13} aria-hidden="true" />
              <span>
                Неполный охват: {observedNodesCount ?? 0} из {expectedNodesCount}
                {unavailableNodes.length > 0
                  ? ` · недоступны: ${unavailableNodes.join(", ")}`
                  : ""}
              </span>
            </span>
          )}

          {report !== null && staleNodesCount > 0 && (
            <span className="status-badge badge-warn">
              <Clock size={13} aria-hidden="true" />
              <span>Устарели данные: {staleNodesCount}</span>
            </span>
          )}

          {/* mgmt isolation indicator */}
          <span
            className={`status-badge ${
              report === null
                ? "badge-neutral"
                : mgmtIsolationOk
                  ? "badge-ok"
                  : "badge-danger"
            }`}
          >
            {mgmtIsolationOk ? (
              <ShieldCheck size={13} aria-hidden="true" />
            ) : (
              <ShieldAlert size={13} aria-hidden="true" />
            )}
            <span>
              {report === null
                ? "Изоляция mgmt: нет снимка"
                : mgmtIsolationOk
                  ? "Изоляция mgmt: соблюдена"
                  : "Нарушена изоляция mgmt"}
            </span>
          </span>

          {/* Toggle mgmt service layer */}
          <label
            className="secondary-btn"
            style={{
              userSelect: "none",
              borderColor: showMgmtLayer ? "var(--accent)" : undefined,
              background: showMgmtLayer ? "var(--accent-soft)" : undefined,
              color: showMgmtLayer ? "var(--accent)" : undefined,
            }}
          >
            <input
              type="checkbox"
              checked={showMgmtLayer}
              onChange={(e) => setShowMgmtLayer(e.target.checked)}
              style={{ margin: 0, accentColor: "var(--accent)" }}
            />
            <Layers size={13} aria-hidden="true" />
            <span>Показать служебную сеть mgmt</span>
          </label>

          {/* Reset layout */}
          <button
            type="button"
            className="secondary-btn"
            onClick={handleResetLayout}
            title="Вернуть расположение узлов к автоматической раскладке"
          >
            <RotateCcw size={13} aria-hidden="true" />
            <span>Сбросить раскладку</span>
          </button>
        </div>
      </div>

      {/* Refresh notice banner (never clears previous graph) */}
      {isRefreshing && (
        <div
          className="refresh-banner"
          role="status"
          aria-live="polite"
          style={{ marginTop: 0, marginBottom: 8, flexShrink: 0 }}
        >
          <RefreshCw size={14} className="spin" aria-hidden="true" />
          <span>
            {report
              ? "На экране предыдущая карта стенда, выполняется обновление снимка…"
              : "Загрузка карты стенда…"}
          </span>
        </div>
      )}

      {/* Prominent warning if mgmt isolation is violated */}
      {report !== null && !mgmtIsolationOk && (
        <div
          className="error-banner"
          role="alert"
          style={{ marginBottom: 8, flexShrink: 0 }}
        >
          <div className="error-banner-msg">
            <ShieldAlert size={16} aria-hidden="true" />
            <span>
              Нарушена изоляция служебной сети mgmt! Узлы не должны использовать mgmt
              для прикладного трафика — стенд не соответствует заявленной конфигурации.
            </span>
          </div>
        </div>
      )}

      {/* Explicit caption when mgmt layer is visible */}
      {showMgmtLayer && (
        <div
          style={{
            marginBottom: 8,
            padding: "5px 10px",
            borderRadius: 6,
            background: "var(--bg-muted)",
            border: "1px dashed var(--border-color)",
            fontSize: 12,
            color: "var(--text-secondary)",
            display: "flex",
            alignItems: "center",
            gap: 6,
            flexShrink: 0,
          }}
        >
          <Layers size={14} className="muted-icon" aria-hidden="true" />
          <span>
            Служебный слой <strong className="mono">{mgmtNetworkSpec.id}</strong>
            {mgmtNetworkSpec.cidr ? ` (${mgmtNetworkSpec.cidr})` : ""}:{" "}
            <strong>
              Только передача отчётов и управление; не участвует в прикладной модели
            </strong>
          </span>
        </div>
      )}

      {/* React Flow canvas */}
      <div
        style={{
          flex: 1,
          minHeight: 400,
          position: "relative",
          border: "1px solid var(--border-subtle)",
          borderRadius: 8,
          background: "#fafcff",
          overflow: "hidden",
        }}
      >
        {standNodeInfos.length === 0 ? (
          <div className="empty-state">
            <Network size={28} className="muted-icon" aria-hidden="true" />
            <h2>Узлы стенда не загружены</h2>
            <p>
              После получения состава стенда здесь отобразятся узлы, границы
              прикладных сетей и подтверждённые рёбра путей атаки.
            </p>
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={NODE_TYPES}
            edgeTypes={EDGE_TYPES}
            onNodesChange={handleNodesChange}
            onNodeClick={(_, node) => {
              if (node.type === "standNode") {
                setSelectedNodeId(node.id);
                onSelectNode?.(node.id);
              }
            }}
            onPaneClick={() => setSelectedNodeId(null)}
            onInit={(instance) => {
              rfInstanceRef.current = instance;
              if (nodes.length > 0 && !hasInitialFitRef.current) {
                hasInitialFitRef.current = true;
                window.requestAnimationFrame(() => {
                  instance.fitView({ padding: 0.14 });
                });
              }
            }}
            fitView
            fitViewOptions={{ padding: 0.14 }}
            minZoom={0.35}
            maxZoom={1.7}
            nodesConnectable={false}
            elementsSelectable
            proOptions={{ hideAttribution: true }}
          >
            <Background gap={20} size={1} color="#e2e8f0" />
            <Controls showInteractive={false} />
          </ReactFlow>
        )}
      </div>

      {/* Compact legend */}
      <div
        style={{
          marginTop: 8,
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
          flexWrap: "wrap",
          fontSize: 12,
          color: "var(--text-secondary)",
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <span>
            <strong style={{ color: "var(--accent)" }}>━━▶</strong> Подтверждённое
            ребро пути
          </span>
          <span>
            <strong style={{ color: "#b45309" }}>╌╌▶</strong> Имитация
          </span>
          <span>
            <span
              className="status-badge badge-accent"
              style={{ padding: "0 5px", fontSize: 11 }}
            >
              И
            </span>{" "}
            Совместное условие
          </span>
          <span>
            <ArrowLeftRight size={12} aria-hidden="true" style={{ verticalAlign: "middle" }} />{" "}
            Узел на границе сетей
          </span>
        </div>
        <div style={{ color: "var(--text-muted)" }}>
          Положение узлов сохраняется при обновлении и в браузере; перетащите узел для
          коррекции.
        </div>
      </div>
    </section>
  );
}

export default LabMapView;
