import type { AttackPath, Report } from "../api/types";

export interface ReportDiff {
  snapshotId: string;
  appeared: AttackPath[];
  gone: AttackPath[];
}

/** Что появилось и исчезло на экране. Разные цели и уровни доступа не сравниваем. */
export function diffReports(previous: Report | null, next: Report): ReportDiff | null {
  if (
    !previous ||
    previous.snapshot_id === next.snapshot_id ||
    previous.snapshot.goal_id !== next.snapshot.goal_id
  ) {
    return null;
  }
  // Исчезновение путей в неполном снимке ничего не доказывает.
  const complete = next.snapshot.completeness === "complete";
  const before = new Set(previous.confirmed_paths.map((p) => p.id));
  const after = new Set(next.confirmed_paths.map((p) => p.id));
  const appeared = next.confirmed_paths.filter((p) => !before.has(p.id));
  const gone = complete ? previous.confirmed_paths.filter((p) => !after.has(p.id)) : [];
  return appeared.length + gone.length > 0
    ? { snapshotId: next.snapshot_id, appeared, gone }
    : null;
}
