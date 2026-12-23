import type { LiveState, Report } from "../api/types";
import { countOf, formatTime } from "./format";

export type LinkStatus = "connecting" | "ok" | "lost";

export type FreshnessKind =
  | "connecting"
  | "no_link"
  | "no_report"
  | "checking"
  | "nodes_silent"
  | "changed"
  | "loading_new"
  | "other_goal"
  | "unknown"
  | "current";

export interface Freshness {
  kind: FreshnessKind;
  tone: "ok" | "warn" | "danger" | "neutral";
  title: string;
  detail: string;
  /** Разрешено ли показывать успешный итог: только при подтверждённой актуальности. */
  trusted: boolean;
}

export interface FreshnessInput {
  link: LinkStatus;
  live: LiveState | null | undefined;
  report: Report | null;
  latestSnapshotId: string | null;
  /** Последний снимок стенда, который экран уже обработал. */
  resolvedLatestId?: string | null;
  checking: boolean;
  /** Выбранная цель: отчёт другой цели за ответ не выдаём. */
  goalId?: string;
  nodeName?: (nodeId: string) => string;
}

/**
 * Актуальность экрана — это ответ сервера «узлы на связи, с момента снимка ничего
 * не менялось». Возраст снимка сам по себе ничего не значит.
 */
export function computeFreshness(input: FreshnessInput): Freshness {
  const { link, live, report, latestSnapshotId, checking } = input;
  const nodeName = input.nodeName ?? ((id: string) => id);

  if (link === "connecting") {
    return view("connecting", "neutral", "Подключаемся", "Ждём первый ответ сервера анализа.");
  }
  if (link === "lost") {
    return view(
      "no_link",
      "danger",
      "Нет связи с сервером",
      report
        ? `На экране результат от ${formatTime(report.snapshot.completed_at)}. Обновим сами, когда связь вернётся.`
        : "Подключимся сами, когда сервер ответит."
    );
  }

  const silent = (live?.node_coverage ?? []).filter((n) => n.status !== "fresh");
  const missing = live ? live.expected_nodes_count - live.fresh_nodes_count : 0;
  if (live && missing > 0) {
    const names = silent.map((n) => nodeName(n.node_id)).join(", ");
    return view(
      "nodes_silent",
      "warn",
      `На связи ${live.fresh_nodes_count} из ${live.expected_nodes_count} узлов`,
      names ? `Нет отчёта: ${names}. Вывод пока невозможен.` : "Часть узлов молчит."
    );
  }
  if (!report) {
    return checking
      ? view("checking", "neutral", "Идёт первая проверка", "Собираем отчёты узлов.")
      : view("no_report", "neutral", "Проверок ещё не было", "Запустите проверку стенда.");
  }
  if (checking) {
    return view(
      "checking",
      "neutral",
      "Идёт проверка",
      input.goalId && report.snapshot.goal_id !== input.goalId
        ? "Собираем результат для выбранной цели."
        : `На экране прошлый результат от ${formatTime(report.snapshot.completed_at)}.`
    );
  }
  if (input.goalId && report.snapshot.goal_id !== input.goalId) {
    return input.resolvedLatestId === latestSnapshotId
      ? view("other_goal", "warn", "Для этой цели проверки не было", "Нужна новая проверка.")
      : view("loading_new", "neutral", "Загружаем результат", "Ищем последнюю проверку этой цели.");
  }
  if (!live) {
    return view(
      "unknown",
      "neutral",
      `Снимок от ${formatTime(report.snapshot.completed_at)}`,
      "Сервер не сообщил, менялся ли стенд после него."
    );
  }
  if (live.changed_since_snapshot === true) {
    return view(
      "changed",
      "warn",
      "Стенд изменился",
      live.changes_count > 0
        ? `Замечено: ${countOf(live.changes_count, "изменение", "изменения", "изменений")}. Перепроверяем.`
        : "Перепроверяем."
    );
  }
  const compared = live.compared_snapshot_id ?? latestSnapshotId;
  if (compared !== report.snapshot_id) {
    const pending =
      latestSnapshotId !== null &&
      compared === latestSnapshotId &&
      input.resolvedLatestId !== latestSnapshotId;
    return pending
      ? view(
          "loading_new",
          "neutral",
          "Есть результат новее",
          `На экране результат от ${formatTime(report.snapshot.completed_at)}.`
        )
      : view(
          "unknown",
          "neutral",
          `Снимок от ${formatTime(report.snapshot.completed_at)}`,
          "Потом проверяли другую цель. Нужна новая проверка."
        );
  }
  if (live.changed_since_snapshot === null) {
    return view(
      "unknown",
      "neutral",
      `Снимок от ${formatTime(report.snapshot.completed_at)}`,
      "Сравнить с текущим состоянием пока не с чем."
    );
  }
  return {
    kind: "current",
    tone: "ok",
    title: `Данные актуальны, на связи ${live.fresh_nodes_count} из ${live.expected_nodes_count}`,
    detail: `Проверено в ${formatTime(report.snapshot.completed_at)}. С тех пор стенд не менялся.`,
    trusted: true,
  };
}

function view(
  kind: FreshnessKind,
  tone: Freshness["tone"],
  title: string,
  detail: string
): Freshness {
  return { kind, tone, title, detail, trusted: false };
}
