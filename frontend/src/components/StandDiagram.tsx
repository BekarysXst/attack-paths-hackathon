import { Database, KeyRound, MonitorSmartphone, WifiOff } from "lucide-react";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import type { AttackPath, LabSummaryResponse, NodeCoverage, NodeSpec } from "../api/types";
import { buildCarries, buildEdges, buildHops, placeNodes } from "../lib/pathGraph";
import { carriedNoun, pathTitle } from "../lib/words";
import type { NodeNames } from "../lib/words";

const NODE_W = 146;
const NODE_H = 70;
const MARK = 30;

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
  showService?: boolean;
  activeNodeId?: string | null;
  onSelectNode?: (nodeId: string) => void;
}

/** Точка на границе карточки узла по направлению к другой точке. */
function edgePoint(from: Point, toward: Point, gap: number): Point {
  const dx = toward.x - from.x;
  const dy = toward.y - from.y;
  const scale = Math.min(
    dx === 0 ? Infinity : (NODE_W / 2 + gap) / Math.abs(dx),
    dy === 0 ? Infinity : (NODE_H / 2 + gap) / Math.abs(dy)
  );
  return Number.isFinite(scale) ? { x: from.x + dx * scale, y: from.y + dy * scale } : from;
}

const lerp = (a: Point, b: Point, t: number): Point => ({
  x: a.x + (b.x - a.x) * t,
  y: a.y + (b.y - a.y) * t,
});

function hits(p: Point, centers: Point[], halfW: number, halfH: number): boolean {
  return centers.some(
    (c) => Math.abs(c.x - p.x) < NODE_W / 2 + halfW && Math.abs(c.y - p.y) < NODE_H / 2 + halfH
  );
}

export function StandDiagram({
  lab,
  names,
  paths,
  selected,
  coverage,
  minHeight = 300,
  showService = false,
  activeNodeId = null,
  onSelectNode,
}: StandDiagramProps) {
  const box = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState<{ w: number; h: number } | null>(null);

  useLayoutEffect(() => {
    const element = box.current;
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
  const side = NODE_W / 2 + 18;
  const top = 42 + NODE_H / 2;
  const bottom = h - 16 - NODE_H / 2 - serviceBand;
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

  const marks: { key: string; number: number; p: Point }[] = [];
  for (const hop of hops) {
    const a = at(hop.from);
    const b = at(hop.to);
    if (hop.local) {
      marks.push({ key: `m${hop.number}`, number: hop.number, p: { x: a.x + NODE_W / 2, y: a.y - NODE_H / 2 } });
      continue;
    }
    const start = edgePoint(a, b, 0);
    const end = edgePoint(b, a, 0);
    const spot =
      [0.5, 0.4, 0.6, 0.3, 0.7]
        .map((t) => lerp(start, end, t))
        .find(
          (p) =>
            !hits(p, centers, MARK / 2, MARK / 2) &&
            marks.every((m) => Math.hypot(m.p.x - p.x, m.p.y - p.y) > MARK + 4)
        ) ?? lerp(start, end, 0.5);
    marks.push({ key: `m${hop.number}`, number: hop.number, p: spot });
  }

  const zones = lab.networks
    .filter((n) => n.included_in_model)
    .map((net) => {
      const xs = lab.nodes.filter((n) => n.app_networks.includes(net.id)).map((n) => at(n.id).x);
      return xs.length > 0
        ? { net, left: Math.min(...xs) - NODE_W / 2 - 12, right: Math.max(...xs) + NODE_W / 2 + 12 }
        : null;
    })
    .filter((z): z is NonNullable<typeof z> => z !== null);

  const label = selected
    ? `Схема стенда. Выделен путь ${pathTitle(selected, names)}: ${hops
        .map((hop) => `шаг ${hop.number}, ${names(hop.from)} — ${names(hop.to)}`)
        .join("; ")}`
    : "Схема стенда: узлы и сети";

  return (
    <div className="diagram" ref={box} style={{ minHeight: minHeight + serviceBand }}>
      {size && w > 0 && (
        <>
          <svg width={w} height={h} role="img" aria-label={label}>
            <defs>
              {(["main", "faint", "carry"] as const).map((kind) => (
                <marker
                  key={kind}
                  id={`arrow-${kind}`}
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth={kind === "main" ? 4.5 : 6}
                  markerHeight={kind === "main" ? 4.5 : 6}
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
                      y1={p.y + NODE_H / 2}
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
              .map((edge) => {
                const a = edgePoint(at(edge.from), at(edge.to), 2);
                const b = edgePoint(at(edge.to), at(edge.from), 5);
                return (
                  <line key={edge.key} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="edge-faint" markerEnd="url(#arrow-faint)" />
                );
              })}
            {hops
              .filter((hop) => !hop.local)
              .map((hop) => {
                const a = edgePoint(at(hop.from), at(hop.to), 2);
                const b = edgePoint(at(hop.to), at(hop.from), 7);
                return (
                  <line key={hop.number} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className="edge-main" markerEnd="url(#arrow-main)" />
                );
              })}
            {carries.map((carry) => {
              const c = carryCurve(at(carry.from), at(carry.to));
              return <path key={carry.key} d={c.d} className="edge-carry" markerEnd="url(#arrow-carry)" />;
            })}
          </svg>
          {lab.nodes.map((node) => (
            <NodeCard
              key={node.id}
              node={node}
              point={at(node.id)}
              silent={coverage.some((c) => c.node_id === node.id && c.status !== "fresh")}
              onPath={onPath.has(node.id)}
              active={activeNodeId === node.id}
              onSelect={onSelectNode}
            />
          ))}
          {marks.map((mark) => (
            <span
              key={mark.key}
              className="step-mark step-mark-float"
              style={{ left: mark.p.x, top: mark.p.y }}
              aria-hidden="true"
            >
              {mark.number}
            </span>
          ))}
          {carries.map((carry) => {
            const { mid } = carryCurve(at(carry.from), at(carry.to));
            return (
              <span key={carry.key} className="carry-label" style={{ left: mid.x, top: mid.y }} aria-hidden="true">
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

/** Перенос доступа рисуем дугой, чтобы не слился с обычным шагом между теми же узлами. */
function carryCurve(from: Point, to: Point): { d: string; mid: Point } {
  const a = edgePoint(from, to, 3);
  const b = edgePoint(to, from, 6);
  const length = Math.hypot(b.x - a.x, b.y - a.y) || 1;
  const bow = 36;
  const nx = (-(b.y - a.y) / length) * bow;
  const ny = ((b.x - a.x) / length) * bow;
  const c = { x: (a.x + b.x) / 2 + nx, y: (a.y + b.y) / 2 + ny };
  return {
    d: `M${a.x} ${a.y} Q${c.x} ${c.y} ${b.x} ${b.y}`,
    mid: { x: (a.x + 2 * c.x + b.x) / 4, y: (a.y + 2 * c.y + b.y) / 4 },
  };
}

interface NodeCardProps {
  node: NodeSpec;
  point: Point;
  silent: boolean;
  onPath: boolean;
  active: boolean;
  onSelect?: (nodeId: string) => void;
}

function NodeCard({ node, point, silent, onPath, active, onSelect }: NodeCardProps) {
  const className = [
    "node",
    onPath ? "node-on" : "",
    node.is_critical_target ? "node-target" : "",
    silent ? "node-silent" : "",
    active ? "node-active" : "",
  ].join(" ");
  const style = {
    left: point.x - NODE_W / 2,
    top: point.y - NODE_H / 2,
    width: NODE_W,
    height: NODE_H,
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
