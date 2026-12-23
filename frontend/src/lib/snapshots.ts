import type { SnapshotListItem } from "../api/types";

/**
 * Пара «до / после» по умолчанию: последний полный снимок и начало последнего снижения.
 * Стенд проверяется после каждой правки, поэтому соседний снимок — лишь середина работы:
 * идём назад, пока путей было не меньше, и берём снимок с наибольшим числом.
 * Снимки без проверки сервисов не берём: по ним нельзя сказать, что правки ничего не сломали.
 */
export function pickPair(
  items: SnapshotListItem[],
  goalId: string
): { before: string; after: string } | null {
  const usable = items
    .filter((s) => s.goal_id === goalId && s.completeness === "complete" && s.operations_checked)
    .sort((a, b) => Date.parse(b.completed_at) - Date.parse(a.completed_at));
  if (usable.length < 2) {
    return null;
  }
  const [after, ...older] = usable;
  const counted = older.filter((s) => s.found_confirmed_count !== null);
  let peak: SnapshotListItem | null = null;
  let level = after.found_confirmed_count;
  for (const item of level === null ? [] : counted) {
    const count = item.found_confirmed_count as number;
    if (count < (level as number)) {
      break;
    }
    if (count > (level as number)) {
      peak = item;
      level = count;
    }
  }
  const differs = counted.find((s) => s.found_confirmed_count !== after.found_confirmed_count);
  return { before: (peak ?? differs ?? older[0]).id, after: after.id };
}
