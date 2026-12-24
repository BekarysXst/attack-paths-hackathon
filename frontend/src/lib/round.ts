import type { JuryRound, Report } from "../api/types";

export type ActiveRound = JuryRound & { status: "running" | "awaiting_render" };

export function isRoundActive(round: JuryRound | null): round is ActiveRound {
  return round !== null && (round.status === "running" || round.status === "awaiting_render");
}

export interface RoundReading {
  round: JuryRound;
  /** Монотонное время браузера в момент ответа сервера. */
  receivedAt: number;
}

/**
 * Прошедшее время. Итог всегда с сервера; пока раунд идёт — последнее серверное
 * значение плюс время с момента ответа, чтобы цифры шли ровно.
 */
export function roundElapsedMs(reading: RoundReading, monotonicNow: number): number {
  const { round, receivedAt } = reading;
  if (round.duration_ms !== null) {
    return round.duration_ms;
  }
  // До первого изменения и после конца раунда время стоит.
  const ticking = isRoundActive(round) && isCounting(round);
  return (round.elapsed_ms ?? 0) + (ticking ? Math.max(0, monotonicNow - receivedAt) : 0);
}

/** Лимит идёт от изменения стенда, а не от кнопки «Начать раунд». */
export function isCounting(round: JuryRound): boolean {
  return round.change_offset_ms !== null && round.change_offset_ms !== undefined;
}

/** Изменение проверено, подтверждённых новых путей нет: раунд можно закончить с итогом. */
export function isCheckedWithoutPath(round: JuryRound): boolean {
  return round.status === "running" && round.checked_without_path === true;
}

/** Путь ещё может открыться, если человек ответит на вопрос. */
export function waitsForAnswer(round: JuryRound): boolean {
  return (round.open_questions ?? 0) > 0 || (round.new_conditional_path_ids?.length ?? 0) > 0;
}

/** Снимок, который нужно вывести на экран, чтобы закрыть раунд; иначе null. */
export function snapshotToShow(round: JuryRound | null): string | null {
  return round?.status === "awaiting_render" && round.new_path_ids.length > 0
    ? round.detected_snapshot_id
    : null;
}

/** Новые пути раунда, которые есть в загруженном отчёте: только их можно рисовать. */
export function displayablePathIds(round: JuryRound, report: Report | null): string[] {
  if (!report || report.snapshot_id !== round.detected_snapshot_id) {
    return [];
  }
  const present = new Set(report.confirmed_paths.map((p) => p.id));
  return round.new_path_ids.filter((id) => present.has(id));
}

export interface PaintEnvironment {
  isVisible: () => boolean;
  nextFrame: () => Promise<void>;
  /** Какие из путей сейчас действительно видны на экране. */
  visiblePathIds: (candidates: string[]) => string[];
  bringIntoView: () => void;
}

/**
 * Ждём настоящей отрисовки: два кадра после вставки в документ, вкладка видима,
 * элементы попали в окно. Возвращаем ровно те пути, которые видит человек.
 */
export async function waitUntilPainted(
  candidates: string[],
  env: PaintEnvironment,
  isCancelled: () => boolean,
  maxAttempts = 600
): Promise<string[]> {
  for (let attempt = 0; attempt < maxAttempts && !isCancelled(); attempt += 1) {
    await env.nextFrame();
    await env.nextFrame();
    if (isCancelled()) {
      return [];
    }
    if (!env.isVisible()) {
      continue;
    }
    const seen = env.visiblePathIds(candidates);
    if (seen.length > 0) {
      return seen;
    }
    env.bringIntoView();
  }
  return [];
}

export type BaselineDecision = "use_current" | "check_first";

/** Исходный снимок годится, только если он полный и стенд с тех пор не менялся. */
export function decideBaseline(report: Report | null, trusted: boolean): BaselineDecision {
  return report && trusted && report.snapshot.completeness === "complete"
    ? "use_current"
    : "check_first";
}
