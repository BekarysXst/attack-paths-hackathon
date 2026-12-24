import type { ReactNode } from "react";
import type { Tone } from "./ui";

/** Главная карточка экрана: один вывод и одно следующее действие. Число выделяем крупно. */
export function Verdict({
  tone,
  eyebrow,
  headline,
  detail,
  mark,
  children,
}: {
  tone: Tone;
  eyebrow?: ReactNode;
  headline: string;
  detail?: ReactNode;
  /** Вместо крупного числа: таймер, счёт «было и стало». */
  mark?: ReactNode;
  children?: ReactNode;
}) {
  const match = mark ? null : /^(.*?)(\d+)(.*)$/.exec(headline);
  return (
    <section className={`verdict verdict-${tone}`} aria-live="polite">
      {eyebrow && <p className="verdict-eyebrow">{eyebrow}</p>}
      {mark}
      <h1>
        {match ? (
          <>
            {match[1]}
            <span className="verdict-count">
              <span className="big">{match[2]}</span>
              {match[3]}
            </span>
          </>
        ) : (
          headline
        )}
      </h1>
      {detail && <div className="verdict-detail">{detail}</div>}
      {children && <div className="verdict-actions">{children}</div>}
    </section>
  );
}
