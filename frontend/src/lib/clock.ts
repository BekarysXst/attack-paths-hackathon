/**
 * Часы сервера. Разницу времени считаем от `server_time`, а между ответами — по
 * монотонному счётчику браузера: сбитые часы ноутбука ничего не портят.
 */
export interface ClockAnchor {
  serverMs: number;
  monotonicMs: number;
}

export function anchorClock(serverTimeIso: string, monotonicMs: number): ClockAnchor | null {
  const serverMs = Date.parse(serverTimeIso);
  return Number.isFinite(serverMs) ? { serverMs, monotonicMs } : null;
}

export function serverNow(anchor: ClockAnchor | null, monotonicMs: number): number | null {
  return anchor ? anchor.serverMs + (monotonicMs - anchor.monotonicMs) : null;
}

export function ageMs(
  iso: string | null | undefined,
  anchor: ClockAnchor | null,
  monotonicMs: number
): number | null {
  const now = serverNow(anchor, monotonicMs);
  const at = iso ? Date.parse(iso) : Number.NaN;
  return now === null || !Number.isFinite(at) ? null : Math.max(0, now - at);
}
