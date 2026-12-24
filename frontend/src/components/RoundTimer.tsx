import { useEffect, useState } from "react";
import { monotonicNow } from "../hooks/useLab";
import { isCheckedWithoutPath, isCounting, isRoundActive, roundElapsedMs, RoundReading } from "../lib/round";

export function clockText(ms: number): string {
  const total = Math.floor(ms / 1000);
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`;
}

/** Обновляется сам десять раз в секунду, не перерисовывая остальной экран. */
function useRoundElapsed(reading: RoundReading): number {
  const [, tick] = useState(0);
  const active = isRoundActive(reading.round);
  useEffect(() => {
    if (!active) {
      return undefined;
    }
    const timer = window.setInterval(() => tick((n) => n + 1), 100);
    return () => window.clearInterval(timer);
  }, [active]);
  return roundElapsedMs(reading, monotonicNow());
}

export function RoundClock({ reading }: { reading: RoundReading }) {
  const elapsed = useRoundElapsed(reading);
  const limit = reading.round.limit_ms;
  const left = limit - elapsed;
  const share = Math.min(1, elapsed / limit);
  const tone = share >= 1 ? "over" : share >= 0.75 ? "late" : "fine";
  return (
    <div className={`round-clock round-clock-${tone}`}>
      <div className="round-digits" role="timer" aria-label="Время раунда">
        {clockText(elapsed)}
        <small>.{Math.floor((elapsed % 1000) / 100)}</small>
      </div>
      <div className="round-bar" aria-hidden="true">
        <span style={{ transform: `scaleX(${share})` }} />
      </div>
      {isRoundActive(reading.round) && (
        <p>
          {!isCounting(reading.round)
            ? `Отсчёт пойдёт, как только стенд изменится. Лимит ${clockText(limit)}`
            : isCheckedWithoutPath(reading.round)
            ? "Все узлы отчитались. Пока раунд не закончен, время идёт"
            : left > 0
            ? `Лимит ${clockText(limit)}, осталось ${clockText(left)}`
            : `Лимит ${clockText(limit)} превышен, отсчёт продолжается`}
        </p>
      )}
    </div>
  );
}

export function RoundStrip({
  reading,
  onOpen,
}: {
  reading: RoundReading;
  onOpen: () => void;
}) {
  const elapsed = useRoundElapsed(reading);
  const seen = reading.round.changes?.length ?? 0;
  return (
    <button type="button" className="round-strip" onClick={onOpen}>
      <strong>Идёт раунд жюри</strong>
      <span className="round-strip-time">{clockText(elapsed)}</span>
      <span>{seen > 0 ? `Замечено изменений: ${seen}` : "Ждём изменения на стенде"}</span>
      <span className="round-strip-link">Открыть</span>
    </button>
  );
}
