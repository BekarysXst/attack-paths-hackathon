/** Объёмный макет стенда. Рисует только то, что передали: выводов о безопасности не делает. */
export interface SceneNode {
  id: string;
  x: number;
  z: number;
  name: string;
  sub: string;
}
export interface SceneLine {
  id: string;
  edges: [string, string][];
  color: string;
  label: string;
  /** Перекрытый путь: тонкая серая линия. */
  cut?: boolean;
  /** Новый путь прочерчивается на глазах. */
  fresh?: boolean;
  /** Условный путь: полупрозрачный. */
  tentative?: boolean;
}
export interface SceneShield {
  id: string;
  a: string;
  b: string;
}
export type SceneMode = "open" | "closed" | "warn" | "idle";
export interface SceneState {
  lines: SceneLine[];
  shields: SceneShield[];
  carries: [string, string][];
  mode: SceneMode;
  focus: string | null;
  hot: string[];
  silent: string[];
  decoy: string | null;
  alarm: boolean;
  open: string | null;
  /** Сколько точек слева, справа и сверху заняты панелями. */
  inset: number;
  insetRight: number;
  top: number;
}
export type PickKind = "node" | "line" | "shield" | "decoy" | null;
export interface Stand {
  set(state: SceneState): void;
  /** Проигрывает путь; onStep(-1) — конец. */
  run(lineId: string, onStep: (step: number) => void): boolean;
  stop(): void;
  resize(): void;
  dispose(): void;
}
export function createStand(
  host: HTMLElement,
  options: {
    nodes: SceneNode[];
    onPick: (kind: PickKind, id: string | null) => void;
    onHover?: (kind: PickKind, id: string | null) => void;
    onLost?: () => void;
  }
): Stand;
