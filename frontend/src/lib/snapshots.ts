import type { SnapshotListItem } from "../api/types";

/**
 * Пара «до / после» по умолчанию: последний полный снимок и ближайший более ранний,
 * где путей было больше. Так экран сразу показывает результат исправления.
 */
export function pickPair(
  items: SnapshotListItem[],
  goalId: string
): { before: string; after: string } | null {
  const usable = items
    .filter((s) => s.goal_id === goalId && s.completeness === "complete")
    .sort((a, b) => Date.parse(b.completed_at) - Date.parse(a.completed_at));
  if (usable.length < 2) {
    return null;
  }
  const [after, ...older] = usable;
  const count = after.found_confirmed_count;
  const differs = (s: SnapshotListItem) =>
    s.found_confirmed_count !== null && s.found_confirmed_count !== count;
  const before =
    older.find((s) => count !== null && (s.found_confirmed_count ?? -1) > count) ??
    older.find(differs) ??
    older[0];
  return { before: before.id, after: after.id };
}
