import type { SnapshotListItem } from "../api/types";

/** Правки, сделанные подряд, разделяет не больше этого времени. */
const SERIES_GAP_MS = 90_000;

/**
 * Пара «до / после» по умолчанию: последний полный снимок и состояние перед серией правок.
 * Стенд проверяется после каждой правки, поэтому соседний снимок — лишь середина работы.
 * Идём назад, пока путей было не меньше. Число может и не меняться: правка закрывает один путь
 * и открывает взгляду скрытый обход. Серия кончается снимком, после которого стенд долго не трогали.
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
  const final = after.found_confirmed_count;
  let start: SnapshotListItem | null = null;
  let level = final ?? 0;
  let newer = after;
  for (const item of final === null ? [] : counted) {
    const count = item.found_confirmed_count as number;
    if (count < level) {
      break;
    }
    if (start !== null || count > level) {
      start = item;
      level = count;
      if (Date.parse(newer.completed_at) - Date.parse(item.completed_at) > SERIES_GAP_MS) {
        break;
      }
    }
    newer = item;
  }
  const differs = counted.find((s) => s.found_confirmed_count !== final);
  return { before: (start ?? differs ?? older[0]).id, after: after.id };
}
