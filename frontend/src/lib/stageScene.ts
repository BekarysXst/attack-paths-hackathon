import type { AttackPath, LabSummaryResponse, NodeCoverage } from "../api/types";
import type { SceneLine, SceneMode, SceneNode, SceneShield } from "../scene/stand3d.js";
import { buildCarries, buildHops, placeNodes } from "./pathGraph";

/** Цвет линии совпадает в списке путей и на сцене. */
const LINE_COLORS = ["#e5372b", "#dd7a00", "#c01f7a", "#5b45e0", "#0b86b0", "#6b7280"];
export const TENTATIVE_COLOR = "#b25e00";
/** Больше линий сцена не покажет разборчиво: остальные пути есть в списке. */
export const MAX_LINES = 7;

export function lineColor(number: number): string {
  return LINE_COLORS[(Math.max(1, number) - 1) % LINE_COLORS.length];
}

export interface ShieldSpec {
  id: string;
  /** Узел, на котором сделана правка. */
  node: string;
}

export interface StageInput {
  paths: AttackPath[];
  selectedId: string | null;
  coverage: NodeCoverage[];
  mode: SceneMode;
  cut?: AttackPath[];
  shields?: ShieldSpec[];
  tentative?: boolean;
  freshIds?: string[];
  numberOf?: (path: AttackPath) => number | string;
  onSelect?: (id: string | null) => void;
  /** Раунд засчитывается, только когда новый путь нарисован. */
  round?: boolean;
}

const PLACES: Record<string, [number, number]> = {
  ws: [-6.3, 0.1],
  web: [-2.3, -3.75],
  dev: [-2.3, 3.1],
  app: [2.5, -3.1],
  bak: [2.5, 3],
  db: [6.7, 0],
};

/** Шесть учебных узлов стоят на привычных местах, для другого набора место считаем. */
export function sceneNodes(lab: LabSummaryResponse): SceneNode[] {
  const known = lab.nodes.every((n) => PLACES[n.id]);
  const { cells, columns } = placeNodes(
    lab.nodes.map((n) => ({
      id: n.id,
      networks: n.app_networks,
      isStart: n.is_start,
      isTarget: n.is_critical_target,
    }))
  );
  return lab.nodes.map((n) => {
    const cell = cells.get(n.id) ?? { column: 0, row: 0.5 };
    const [x, z] = known
      ? PLACES[n.id]
      : [-6.3 + (13 * cell.column) / Math.max(1, columns - 1), -3.6 + 7 * cell.row];
    const role = n.is_start ? ", старт" : n.is_critical_target ? ", цель" : "";
    return { id: n.id, x, z, name: n.name, sub: `${n.id}${role}` };
  });
}

/** Переходы пути. Местные шаги на одном узле линией не рисуются. */
export function pathEdges(path: AttackPath): [string, string][] {
  return buildHops(path)
    .filter((hop) => !hop.local)
    .map((hop) => [hop.from, hop.to]);
}

export function pathNodes(path: AttackPath): string[] {
  return [...new Set(pathEdges(path).flat())];
}

/** Щит стоит там, где правка перекрыла вход на узел; если такого входа не было — на самом узле. */
export function sceneShields(specs: ShieldSpec[], cut: AttackPath[]): SceneShield[] {
  const edges = new Map(cut.flatMap(pathEdges).map((e) => [e.join(">"), e]));
  return specs.flatMap(({ id, node }) => {
    const into = [...edges.values()].filter(([, to]) => to === node);
    return into.length > 0
      ? into.map(([a, b]) => ({ id, a, b }))
      : [{ id, a: node, b: node }];
  });
}

export function sceneLines(input: StageInput): SceneLine[] {
  const numberOf = input.numberOf ?? ((p) => p.display_index ?? input.paths.indexOf(p) + 1);
  const selected = input.paths.find((p) => p.id === input.selectedId);
  const shown = input.paths.slice(0, MAX_LINES);
  if (selected && !shown.includes(selected)) {
    shown[shown.length - 1] = selected;
  }
  const line = (path: AttackPath): SceneLine => {
    const label = numberOf(path);
    return {
      id: path.id,
      edges: pathEdges(path),
      label: String(label),
      color: input.tentative ? TENTATIVE_COLOR : lineColor(typeof label === "number" ? label : 1),
      tentative: input.tentative,
      fresh: input.freshIds?.includes(path.id),
    };
  };
  const live = new Set(input.paths.map((p) => p.id));
  const cut = (input.cut ?? []).filter((p) => !live.has(p.id)).slice(0, MAX_LINES);
  return [...cut.map((p) => ({ ...line(p), cut: true, fresh: false })), ...shown.map(line)];
}

export function sceneCarries(path: AttackPath | null): [string, string][] {
  return path ? buildCarries(path).map((c) => [c.from, c.to]) : [];
}
