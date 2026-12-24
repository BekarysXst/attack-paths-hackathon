import type { ForesightChange, ForesightKind, ForesightResponse } from "../api/types";
import { countOf, plural } from "./format";

/** Порядок — от самых частых дел администратора к редким. */
export const CHANGE_KINDS: { id: ForesightKind; label: string; group: string }[] = [
  { id: "grant_key", label: "Разрешить вход по SSH-ключу", group: "Доверие новому ключу" },
  { id: "copy_key", label: "Скопировать закрытый ключ на узел", group: "Копия ключа" },
  { id: "same_password", label: "Поставить одинаковый пароль", group: "Одинаковый пароль" },
  { id: "save_access", label: "Сохранить доступ на узле", group: "Сохранённый доступ" },
  { id: "allow_password", label: "Разрешить вход по паролю", group: "Вход по паролю" },
  { id: "open_ssh", label: "Открыть SSH для сети", group: "Открытый SSH" },
  { id: "join_network", label: "Подключить узел к другой сети", group: "Лишняя сеть" },
  { id: "vulnerable_service", label: "Уязвимость в службе (имитация)", group: "Уязвимая служба" },
];

export interface ChangeGroup {
  id: ForesightKind;
  label: string;
  items: ForesightChange[];
}

/** Опасные изменения по видам; виды с самым лёгким путём идут первыми. */
export function openingGroups(foresight: ForesightResponse): ChangeGroup[] {
  const groups = CHANGE_KINDS.map(({ id, group }) => ({
    id,
    label: group,
    items: foresight.items.filter((i) => i.kind === id && i.verdict === "opens"),
  })).filter((g) => g.items.length > 0);
  const easiest = (g: ChangeGroup) => Math.min(...g.items.map((i) => i.easiest_score ?? 99));
  return groups.sort((a, b) => easiest(a) - easiest(b));
}

export function foresightHeadline(foresight: ForesightResponse): string {
  const { opening_count: opening, checked_count: checked } = foresight;
  if (!foresight.reliable) {
    return "Данные неполные, прогноз неточный";
  }
  const changes = `${countOf(opening, "изменение", "изменения", "изменений")} из ${checked}`;
  if (!foresight.closed_now) {
    return `Ещё больше путей ${plural(opening, "откроет", "откроют", "откроют")} ${changes}`;
  }
  return opening === 0
    ? `Ни одно из ${checked} изменений не откроет базу`
    : `Базу снова ${plural(opening, "откроет", "откроют", "откроют")} ${changes}`;
}

export interface Answer {
  tone: "ok" | "warn" | "danger";
  title: string;
  detail: string;
}

export function answerFor(change: ForesightChange, closedNow: boolean): Answer {
  if (change.verdict === "opens") {
    const count = countOf(
      change.new_paths_count,
      closedNow ? "путь" : "новый путь",
      closedNow ? "пути" : "новых пути",
      closedNow ? "путей" : "новых путей"
    );
    return {
      tone: "danger",
      title: `Нельзя: до базы ${plural(change.new_paths_count, "откроется", "откроются", "откроются")} ${count}`,
      detail: `Самый лёгкий: ${change.easiest_route.join(" → ")}.`,
    };
  }
  if (change.verdict === "unclear") {
    return {
      tone: "warn",
      title: "Не уверены: для ответа не хватает данных",
      detail: change.missing.join("; ") || "Ответили не все узлы, поэтому обещать нельзя.",
    };
  }
  return {
    tone: "ok",
    title: "Можно: новых путей до базы не появится",
    detail: "Вывод верен для этого одного изменения и для тех переходов, которые знает модель.",
  };
}
