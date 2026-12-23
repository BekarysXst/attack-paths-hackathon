/**
 * Live jury round duration formatting (SPEC 8, task E5-1, closes T17).
 *
 * The server measures the round duration in milliseconds (`duration_ms`) and
 * computes the verdict itself (`within_limit`, default limit 120 000 ms).
 * The frontend never recomputes the verdict: on-screen rounding must not
 * change `within_limit`.
 *
 * Limit semantics (SPEC 8): "не более 120 000 мс включительно" — 120 000 ms is
 * still within the limit, 120 001 ms exceeds it.
 */

/** Verdict states mapped strictly from the server-provided `withinLimit`. */
export type RoundVerdict = "within_limit" | "over_limit" | "pending";

/** Fully formatted round duration ready for rendering. */
export type FormattedRoundDuration = {
  /** Integer milliseconds >= 0; NaN / Infinity / negative values become 0. */
  normalizedMs: number;
  /** Duration precise to the millisecond, e.g. `"119.999 с"`. */
  secondsText: string;
  /** Stopwatch format `MM:SS.mmm`, e.g. `"01:59.999"`. */
  clockText: string;
  /** Verdict taken strictly from `withinLimit` (server), never from `durationMs`. */
  verdict: RoundVerdict;
  /** Human-readable verdict label. */
  verdictLabel: string;
  /** Limit expressed in seconds, e.g. `"120 с"`. */
  limitSecondsText: string;
};

/** Default jury round limit: 120 000 ms inclusive (SPEC 8). */
export const DEFAULT_ROUND_LIMIT_MS = 120000;

const VERDICT_LABELS: Record<RoundVerdict, string> = {
  within_limit: "В пределах лимита",
  over_limit: "Превышен лимит",
  pending: "Идёт измерение",
};

function pad(value: number, length: number): string {
  return String(value).padStart(length, "0");
}

/**
 * Format the live round duration for display.
 *
 * @param durationMs  Round duration in milliseconds measured by the server.
 * @param withinLimit Server-computed verdict flag; `null` means measurement is in progress.
 * @param limitMs     Limit in milliseconds, used only for `limitSecondsText` (default 120 000).
 * @returns           Formatted duration ready for rendering.
 */
export function formatRoundDuration(
  durationMs: number,
  withinLimit: boolean | null,
  limitMs: number = DEFAULT_ROUND_LIMIT_MS,
): FormattedRoundDuration {
  // Normalize duration to an integer >= 0. NaN / Infinity / negative -> 0.
  const normalizedMs =
    Number.isFinite(durationMs) && durationMs > 0 ? Math.floor(durationMs) : 0;

  // Millisecond remainder shared by secondsText and clockText (exact integer math).
  const millis = normalizedMs % 1000;
  const totalSeconds = Math.floor(normalizedMs / 1000);

  // secondsText: precise to the millisecond, e.g. "119.999 с", "120.000 с".
  const secondsText = `${totalSeconds}.${pad(millis, 3)} с`;

  // clockText: "MM:SS.mmm", e.g. "01:59.999", "02:00.000". Minutes are total
  // elapsed minutes (not hours), so long rounds keep counting: "61:01.000".
  const minutes = Math.floor(normalizedMs / 60000);
  const seconds = Math.floor((normalizedMs % 60000) / 1000);
  const clockText = `${pad(minutes, 2)}:${pad(seconds, 2)}.${pad(millis, 3)}`;

  // Verdict is taken strictly from withinLimit (server-computed), never from
  // durationMs. null (measurement still running) -> pending.
  const verdict: RoundVerdict =
    withinLimit === true
      ? "within_limit"
      : withinLimit === false
        ? "over_limit"
        : "pending";

  // Limit expressed in seconds, e.g. "120 с"; guard against non-finite/negative.
  const safeLimitMs = Number.isFinite(limitMs) && limitMs > 0 ? Math.floor(limitMs) : 0;
  const limitSecondsText = `${safeLimitMs / 1000} с`;

  return {
    normalizedMs,
    secondsText,
    clockText,
    verdict,
    verdictLabel: VERDICT_LABELS[verdict],
    limitSecondsText,
  };
}
