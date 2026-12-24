import { Check } from "lucide-react";
import type { ReactNode } from "react";
import type { AttackPath } from "../api/types";
import type { NodeNames } from "../lib/words";
import { lineColor, TENTATIVE_COLOR } from "../lib/stageScene";
import { pathTitle, stepsCount } from "../lib/words";
import { PathSteps } from "./PathSteps";

interface PathListProps {
  paths: AttackPath[];
  names: NodeNames;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  numberOf: (path: AttackPath) => number;
  /** Условные пути: другой цвет и слово. */
  tentative?: boolean;
  /** Закрытые пути: зачёркнуты, не раскрываются. */
  closed?: boolean;
  badge?: (path: AttackPath) => ReactNode;
  extra?: (path: AttackPath) => ReactNode;
  rowProps?: (path: AttackPath) => Record<string, string>;
}

/** Пути строками. Номер и цвет те же, что у линии на сцене; выбранный раскрыт по шагам. */
export function PathList({
  paths,
  names,
  selectedId,
  onSelect,
  numberOf,
  tentative = false,
  closed = false,
  badge,
  extra,
  rowProps,
}: PathListProps) {
  return (
    <ul className={`path-list ${closed ? "path-list-closed" : ""}`}>
      {paths.map((path) => {
        const number = numberOf(path);
        const open = !closed && path.id === selectedId;
        const color = closed ? "#8f89a5" : tentative ? TENTATIVE_COLOR : lineColor(number);
        return (
          <li key={path.id} style={{ "--c": color } as React.CSSProperties}>
            <button
              type="button"
              className="path-row"
              {...rowProps?.(path)}
              disabled={closed}
              aria-expanded={closed ? undefined : open}
              onClick={() => onSelect(open ? null : path.id)}
            >
              <span className="ball" aria-hidden="true">
                {closed ? <Check size={20} strokeWidth={3.4} /> : number}
              </span>
              <span>
                <strong>
                  <span className="visually-hidden">
                    {tentative ? "Условный путь" : "Путь"} {number}.{" "}
                  </span>
                  {pathTitle(path, names)}
                </strong>
                <small>{closed ? "Перекрыт" : stepsCount(path)}</small>
              </span>
              {badge?.(path)}
            </button>
            {open && (
              <div className="path-open">
                <PathSteps path={path} names={names} />
                {extra?.(path)}
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
}
