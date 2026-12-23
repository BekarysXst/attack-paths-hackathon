import type { LabSummaryResponse, Report } from "../api/types";
import type { Freshness } from "./freshness";
import { humanize } from "./words";

export interface VerdictView {
  tone: "ok" | "warn" | "danger";
  eyebrow: string;
  headline: string;
  detail: string;
}

/**
 * Главная фраза экрана. Вывод делает сервер; здесь только слова и одно ограничение:
 * успешный итог виден, пока сервер разрешает его и данные актуальны.
 */
export function describeVerdict(
  report: Report,
  freshness: Freshness,
  lab: LabSummaryResponse | null
): VerdictView {
  const { summary } = report;
  const headline = humanize(summary.headline, lab);
  const detail = humanize(summary.subheadline, lab);
  switch (summary.verdict) {
    case "paths_found":
      return summary.found_confirmed_count > 0
        ? { tone: "danger", eyebrow: "База под угрозой: до неё можно добраться", headline, detail }
        : { tone: "warn", eyebrow: "Не хватает данных для вывода", headline, detail };
    case "no_paths_verified":
      return summary.green_allowed && freshness.trusted
        ? {
            tone: "ok",
            eyebrow: "База закрыта в пределах проверенной модели",
            headline,
            detail,
          }
        : {
            tone: "warn",
            eyebrow: "Успешный итог снят: данные уже не свежие",
            headline: "Нужна новая проверка",
            detail: "Прошлый снимок путей не показал, но подтвердить это сейчас нельзя.",
          };
    case "plan_rejected_ops_failed":
      return { tone: "danger", eyebrow: "Пути закрыты, но сломан рабочий сервис", headline, detail };
    case "baseline_ops_failed":
      return {
        tone: "warn",
        eyebrow: "Сервис не работал ещё до правок: это исходный сбой, а не их следствие",
        headline,
        detail,
      };
    case "mgmt_isolation_violated":
      return { tone: "warn", eyebrow: "Стенд настроен не так, как заявлено", headline, detail };
    case "incomplete_check":
      return { tone: "warn", eyebrow: "Вывод пока невозможен", headline, detail };
  }
}
