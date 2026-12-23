import { KeyRound } from "lucide-react";
import type { AttackPath } from "../api/types";
import { buildHops } from "../lib/pathGraph";
import { hopSentence, hopTechnical } from "../lib/words";
import type { NodeNames } from "../lib/words";

/** Шаги пути словами. Перенесённый доступ отмечен значком и фразой «взят на узле …». */
export function PathSteps({ path, names }: { path: AttackPath; names: NodeNames }) {
  return (
    <ol className="steps">
      {buildHops(path).map((hop) => (
        <li key={hop.number} className={hop.carriedFrom ? "step step-carried" : "step"}>
          <span className="step-mark" aria-hidden="true">
            {hop.number}
          </span>
          <span>
            <strong>
              {hop.local ? names(hop.to) : `${names(hop.from)} → ${names(hop.to)}`}
            </strong>
            {hopTechnical(hop) && <span className="mono muted"> {hopTechnical(hop)}</span>}
            <span className="step-how">
              {hop.carriedFrom && <KeyRound size={15} aria-hidden="true" />}
              {hopSentence(hop, names)}
            </span>
          </span>
        </li>
      ))}
    </ol>
  );
}
