import type { ActionCostItem, AttackPath } from "../api/types";

/** Один шаг пути: откуда зашли, куда попали и где взяли доступ, если не там же. */
export interface Hop {
  number: number;
  from: string;
  to: string;
  local: boolean;
  carriedFrom: string | null;
  action: ActionCostItem;
}

export interface Edge {
  key: string;
  from: string;
  to: string;
  pathIds: string[];
}

export interface Carry {
  key: string;
  from: string;
  to: string;
  hopNumber: number;
  kind: ActionCostItem["carried_kind"];
}

/**
 * Рёбра берём только из `from_node`/`to_node` действий. `nodes_involved` — это перечень
 * участников, а не порядок обхода: по нему нарисовалась бы связь, которой нет.
 */
export function buildHops(path: AttackPath): Hop[] {
  return path.actions.map((action, i) => ({
    number: i + 1,
    from: action.from_node,
    to: action.to_node,
    local: action.from_node === action.to_node,
    carriedFrom:
      action.carried_from_node && action.carried_from_node !== action.from_node
        ? action.carried_from_node
        : null,
    action,
  }));
}

export function buildEdges(paths: AttackPath[]): Edge[] {
  const byKey = new Map<string, Edge>();
  for (const path of paths) {
    for (const hop of buildHops(path)) {
      if (hop.local) {
        continue;
      }
      const key = `${hop.from}>${hop.to}`;
      const edge = byKey.get(key) ?? { key, from: hop.from, to: hop.to, pathIds: [] };
      if (!edge.pathIds.includes(path.id)) {
        edge.pathIds.push(path.id);
      }
      byKey.set(key, edge);
    }
  }
  return [...byKey.values()];
}

/** Перенос доступа: ключ взят на одном узле, применён с другого. */
export function buildCarries(path: AttackPath): Carry[] {
  return buildHops(path)
    .filter((hop) => hop.carriedFrom !== null)
    .map((hop) => ({
      key: `${hop.carriedFrom}~${hop.from}#${hop.number}`,
      from: hop.carriedFrom as string,
      to: hop.from,
      hopNumber: hop.number,
      kind: hop.action.carried_kind,
    }));
}

/** Цепочка ли это: каждый шаг начинается там, где закончился предыдущий. */
export function isChain(path: AttackPath): boolean {
  const hops = buildHops(path);
  return hops.every((h, i) => i === 0 || h.from === hops[i - 1].to) && buildCarries(path).length === 0;
}

export interface StandNode {
  id: string;
  networks: string[];
  isStart: boolean;
  isTarget: boolean;
}

export interface Cell {
  column: number;
  /** Доля высоты поля, 0…1. */
  row: number;
}

/**
 * Постоянные места узлов: старт слева, цель справа, между ними — узлы, видимые со
 * старта, затем узлы, стоящие в обеих сетях. Место не зависит от найденных путей.
 */
export function placeNodes(nodes: StandNode[]): { cells: Map<string, Cell>; columns: number } {
  const target = nodes.find((n) => n.isTarget);
  const targetNets = new Set(target?.networks ?? []);
  const columnOf = (n: StandNode): number => {
    if (n.isStart) {
      return 0;
    }
    if (n.isTarget) {
      return 3;
    }
    return n.networks.some((net) => targetNets.has(net)) ? 2 : 1;
  };
  const byColumn = new Map<number, StandNode[]>();
  for (const node of nodes) {
    const column = columnOf(node);
    byColumn.set(column, [...(byColumn.get(column) ?? []), node]);
  }
  const used = [...byColumn.keys()].sort((a, b) => a - b);
  const cells = new Map<string, Cell>();
  used.forEach((column, index) => {
    const items = byColumn.get(column) ?? [];
    items.forEach((node, i) => {
      cells.set(node.id, {
        column: index,
        row: items.length === 1 ? 0.5 : i / (items.length - 1),
      });
    });
  });
  return { cells, columns: used.length };
}
