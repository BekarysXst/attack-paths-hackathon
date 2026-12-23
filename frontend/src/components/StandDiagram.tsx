import { Database, KeyRound, MonitorSmartphone, WifiOff } from "lucide-react";
import { useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { AttackPath, LabSummaryResponse, NodeCoverage, NodeSpec } from "../api/types";
import { buildCarries, buildEdges, buildHops, placeNodes } from "../lib/pathGraph";
import { carriedNoun, pathTitle } from "../lib/words";
import type { NodeNames } from "../lib/words";

const MARK = 30;

interface Box {
  w: number;
  h: number;
}

interface Point {
  x: number;
  y: number;
}

interface StandDiagramProps {
  lab: LabSummaryResponse;
  names: NodeNames;
  paths: AttackPath[];
  selected: AttackPath | null;
  coverage: NodeCoverage[];
  minHeight?: number;
  /** Мелкие карточки и без номеров: для двух схем рядом. */
  compact?: boolean;
  showService?: boolean;
  activeNodeId?: string | null;
  onSelectNode?: (nodeId: string) => void;
}

/** Точка на границе карточки узла по направлению к другой точке. */
function edgePoint(from: Point, toward: Point, gap: number, box: Box): Point {
  const dx = toward.x - from.x;
  const dy = toward.y - from.y;
  const scale = Math.min(
    dx === 0 ? Infinity : (box.w / 2 + gap) / Math.abs(dx),
    dy === 0 ? Infinity : (box.h / 2 + gap) / Math.abs(dy)
  );
  return Number.isFinite(scale) ? { x: from.x + dx * scale, y: from.y + dy * scale } : from;
}

function hits(p: Point, centers: Point[], margin: number, box: Box): boolean {
  return centers.some(
    (c) => Math.abs(c.x - p.x) < box.w / 2 + margin && Math.abs(c.y - p.y) < box.h / 2 + margin
  );
}

interface Curve {
  d: string;
  length: number;
  pointAt: (t: number) => Point;
}

/** Дуга между карточками; bow — прогиб в точках экрана, 0 — прямая. */
function curve(
  from: Point,
  to: Point,
  bow: number,
  startGap: number,
  endGap: number,
  box: Box
): Curve {
  const length = Math.hypot(to.x - from.x, to.y - from.y) || 1;
  const c = {
    x: (from.x + to.x) / 2 - ((to.y - from.y) / length) * bow * 2,
    y: (from.y + to.y) / 2 + ((to.x - from.x) / length) * bow * 2,
  };
  const a = edgePoint(from, bow === 0 ? to : c, startGap, box);
  const b = edgePoint(to, bow === 0 ? from : c, endGap, box);
  return {
    length: Math.hypot(b.x - a.x, b.y - a.y),
    d: `M${a.x} ${a.y} Q${c.x} ${c.y} ${b.x} ${b.y}`,
    pointAt: (t) => ({
      x: (1 - t) ** 2 * a.x + 2 * (1 - t) * t * c.x + t ** 2 * b.x,
      y: (1 - t) ** 2 * a.y + 2 * (1 - t) * t * c.y + t ** 2 * b.y,
    }),
  };
}

/** Прямая, а если на пути стоит чужой узел — наименьший обходящий его прогиб. */
function route(
  from: Point,
  to: Point,
  others: Point[],
  bows: number[],
  endGap: number,
  maxY: number,
  box: Box
): Curve {
  const options = bows.map((bow) => curve(from, to, bow, 2, endGap, box));
  const clear = options.find((option) =>
    Array.from({ length: 19 }, (_, i) => option.pointAt((i + 1) / 20)).every(
      (p) => !hits(p, others, 9, box) && p.y < maxY
    )
  );
  return clear ?? options[0];
}

const STEP_BOWS = [0, 14, -14, 28, -28, 44, -44];
const CARRY_BOWS = [22, -22, 38, -38, 56, -56];

export function StandDiagram({
  lab,
  names,
  paths,
  selected,
  coverage,
  minHeight = 300,
  compact = false,
  showService = false,
  activeNodeId = null,
  onSelectNode,
}: StandDiagramProps) {
  const uid = `arrow${useId().replace(/:/g, "")}`;
  const frame = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<{ w: number; h: number } | null>(null);

  useLayoutEffect(() => {
    const element = frame.current;
    if (!element) {
      return undefined;
    }
    const measure = () => setSize({ w: element.clientWidth, h: element.clientHeight });
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const { cells, columns } = useMemo(
    () =>
      placeNodes(
        lab.nodes.map((n) => ({
          id: n.id,
          networks: n.app_networks,
          isStart: n.is_start,
          isTarget: n.is_critical_target,
        }))
      ),
    [lab.nodes]
  );

  const w = size?.w ?? 0;
  const h = size?.h ?? 0;
  const serviceBand = showService ? 54 : 0;
  const box: Box = compact ? { w: 112, h: 64 } : { w: w < 660 ? 114 : w < 800 ? 134 : 146, h: 70 };
  const side = box.w / 2 + (w < 800 ? 14 : 18);
  const top = 42 + box.h / 2;
  const bottom = h - 16 - box.h / 2 - serviceBand;
  const at = (id: string): Point => {
    const cell = cells.get(id) ?? { column: 0, row: 0.5 };
    return {
      x: side + (columns > 1 ? (cell.column / (columns - 1)) * (w - side * 2) : 0),
      y: top + cell.row * (bottom - top),
    };
  };
  const centers = lab.nodes.map((n) => at(n.id));

  const edges = useMemo(() => buildEdges(paths), [paths]);
  const hops = selected ? buildHops(selected) : [];
  const carries = selected ? buildCarries(selected) : [];
  const onPath = new Set(hops.flatMap((hop) => [hop.from, hop.to, hop.carriedFrom ?? hop.from]));
  const selectedKeys = new Set(hops.map((hop) => `${hop.from}>${hop.to}`));

  const routeOf = (from: string, to: string, bows: number[], endGap: number): Curve =>
    route(
      at(from),
      at(to),
      lab.nodes.filter((n) => n.id !== from && n.id !== to).map((n) => at(n.id)),
      bows,
      endGap,
      bottom + box.h / 2 - 2,
      box
    );
  const hopRoutes = new Map(
    hops.filter((hop) => !hop.local).map((hop) => [hop.number, routeOf(hop.from, hop.to, STEP_BOWS, 7)])
  );
  const carryRoutes = carries.map((carry) => ({
    carry,
    curve: routeOf(carry.from, carry.to, CARRY_BOWS, 6),
  }));

  const marks: { number: number; p: Point }[] = [];
  for (const hop of hops) {
    const line = hopRoutes.get(hop.number);
    const at0 = at(hop.from);
    const candidates = line
      ? // На коротком отрезке номер сдвигаем к началу, чтобы не закрыть стрелку.
        (line.length < 100 ? [0.32, 0.4] : [0.5, 0.4, 0.6, 0.3, 0.7]).map(line.pointAt)
      : [{ x: at0.x + box.w / 2, y: at0.y - box.h / 2 }];
    const free = candidates.find(
      (p) =>
        !hits(p, centers, MARK / 2 - 4, box) &&
        marks.every((m) => Math.hypot(m.p.x - p.x, m.p.y - p.y) > MARK + 4)
    );
    marks.push({ number: hop.number, p: free ?? candidates[0] });
  }

  const zones = lab.networks
    .filter((n) => n.included_in_model)
    .map((net) => {
      const xs = lab.nodes.filter((n) => n.app_networks.includes(net.id)).map((n) => at(n.id).x);
      return xs.length > 0
        ? { net, left: Math.min(...xs) - box.w / 2 - 12, right: Math.max(...xs) + box.w / 2 + 12 }
        : null;
    })
    .filter((z): z is NonNullable<typeof z> => z !== null);

  const label = selected
    ? `Схема стенда. Выделен путь ${pathTitle(selected, names)}: ${hops
        .map((hop) => `шаг ${hop.number}, ${names(hop.from)} — ${names(hop.to)}`)
        .join("; ")}`
    : "Схема стенда: узлы и сети";

  return (
    <div className="diagram" ref={frame} style={{ minHeight: minHeight + serviceBand }}>
      {size && w > 0 && (
        <>
          <svg width={w} height={h} role="img" aria-label={label}>
            <defs>
              {(["main", "faint", "carry"] as const).map((kind) => (
                <marker
                  key={kind}
                  id={`${uid}-${kind}`}
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth={kind === "main" ? 3.8 : 5.5}
                  markerHeight={kind === "main" ? 3.8 : 5.5}
                  orient="auto-start-reverse"
                >
                  <path d="M0 0 L10 5 L0 10 z" className={`arrow-${kind}`} />
                </marker>
              ))}
            </defs>
            {zones.map((zone, i) => (
              <g key={zone.net.id}>
                <rect
                  x={zone.left}
                  y={6}
                  width={zone.right - zone.left}
                  height={h - 12 - serviceBand}
                  rx={10}
                  className={i === 0 ? "zone" : "zone zone-inner"}
                />
                <text
                  x={i === 0 ? zone.left + 12 : zone.right - 12}
                  y={27}
                  textAnchor={i === 0 ? "start" : "end"}
                  className="zone-label"
                >
                  {zone.net.name.replace(/\s*\(.*\)$/, "")}
                </text>
              </g>
            ))}
            {showService && (
              <g>
                {lab.nodes.map((n) => {
                  const p = at(n.id);
                  return (
                    <line
                      key={n.id}
                      x1={p.x + 40}
                      y1={p.y + box.h / 2}
                      x2={p.x + 40}
                      y2={h - serviceBand + 8}
                      className="edge-service"
                    />
                  );
                })}
                <rect x={6} y={h - serviceBand + 8} width={w - 12} height={38} rx={8} className="zone-service" />
                <text x={20} y={h - serviceBand + 32} className="zone-label">
                  Служебная сеть: по ней узлы присылают отчёты, в путях не участвует
                </text>
              </g>
            )}
            {edges
              .filter((edge) => !selectedKeys.has(edge.key))
              .map((edge) => (
                <path
                  key={edge.key}
                  d={routeOf(edge.from, edge.to, STEP_BOWS, 5).d}
                  className="edge-faint"
                  markerEnd={`url(#${uid}-faint)`}
                />
              ))}
            {[...hopRoutes].map(([number, line]) => (
              <path key={number} d={line.d} className="edge-main" markerEnd={`url(#${uid}-main)`} />
            ))}
            {carryRoutes.map(({ carry, curve: line }) => (
              <path key={carry.key} d={line.d} className="edge-carry" markerEnd={`url(#${uid}-carry)`} />
            ))}
          </svg>
          {lab.nodes.map((node) => (
            <NodeCard
              key={node.id}
              node={node}
              point={at(node.id)}
              box={box}
              silent={coverage.some((c) => c.node_id === node.id && c.status !== "fresh")}
              onPath={onPath.has(node.id)}
              active={activeNodeId === node.id}
              onSelect={onSelectNode}
            />
          ))}
          {marks.map((mark) => (
            <span
              key={mark.number}
              className="step-mark step-mark-float"
              style={{ left: mark.p.x, top: mark.p.y }}
              aria-hidden="true"
            >
              {mark.number}
            </span>
          ))}
          {carryRoutes.map(({ carry, curve: line }) => {
            const spot = labelSpot(line, centers, marks.map((m) => m.p), bottom + box.h / 2, box);
            return (
              <span
                key={carry.key}
                className="carry-label"
                style={{ left: spot.x, top: spot.y }}
                aria-hidden="true"
              >
                <KeyRound size={15} />
                {carriedNoun(carry.kind)}
                <b>для шага {carry.hopNumber}</b>
              </span>
            );
          })}
        </>
      )}
    </div>
  );
}

/** Подпись переноса ставим на дугу там, где она не закрывает узлы и номера шагов. */
function labelSpot(line: Curve, nodes: Point[], marks: Point[], maxY: number, box: Box): Point {
  const halfW = 78;
  const halfH = 14;
  const cost = (p: Point): number =>
    nodes.filter(
      (n) => Math.abs(n.x - p.x) < box.w / 2 + halfW && Math.abs(n.y - p.y) < box.h / 2 + halfH
    ).length *
      2 +
    (p.y + halfH > maxY ? 3 : 0) +
    marks.filter((m) => Math.abs(m.x - p.x) < MARK / 2 + halfW && Math.abs(m.y - p.y) < MARK / 2 + halfH)
      .length;
  const spots = [0.5, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74].flatMap((t) => {
    const p = line.pointAt(t);
    return [p, { x: p.x, y: p.y + 24 }, { x: p.x, y: p.y - 24 }];
  });
  return spots.reduce((best, p) => (cost(p) < cost(best) ? p : best), spots[0]);
}

interface NodeCardProps {
  node: NodeSpec;
  point: Point;
  box: Box;
  silent: boolean;
  onPath: boolean;
  active: boolean;
  onSelect?: (nodeId: string) => void;
}

function NodeCard({ node, point, box, silent, onPath, active, onSelect }: NodeCardProps) {
  const className = [
    "node",
    onPath ? "node-on" : "",
    node.is_critical_target ? "node-target" : "",
    silent ? "node-silent" : "",
    active ? "node-active" : "",
  ].join(" ");
  const style = {
    left: point.x - box.w / 2,
    top: point.y - box.h / 2,
    width: box.w,
    height: box.h,
  };
  const body = (
    <>
      <span className="node-name">{node.name}</span>
      <span className="node-meta">
        {silent ? (
          <WifiOff size={15} aria-hidden="true" />
        ) : node.is_critical_target ? (
          <Database size={15} aria-hidden="true" />
        ) : node.is_start ? (
          <MonitorSmartphone size={15} aria-hidden="true" />
        ) : null}
        <span className="mono">{node.id}</span>
        {silent ? " молчит" : node.is_critical_target ? " цель" : node.is_start ? " старт" : ""}
      </span>
    </>
  );
  return onSelect ? (
    <button type="button" className={className} style={style} onClick={() => onSelect(node.id)} aria-pressed={active}>
      {body}
    </button>
  ) : (
    <div className={className} style={style}>
      {body}
    </div>
  );
}
