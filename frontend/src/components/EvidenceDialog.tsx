import { CheckCircle2, HelpCircle } from "lucide-react";
import type { AttackPath, ConditionItem, Fact, LabSummaryResponse } from "../api/types";
import { countOf, formatTime, shortenIds } from "../lib/format";
import { buildHops } from "../lib/pathGraph";
import { hopSentence, nodeNames, pathTitle } from "../lib/words";
import { Dialog, SourceTag } from "./ui";

interface EvidenceDialogProps {
  path: AttackPath;
  facts: Fact[];
  lab: LabSummaryResponse;
  onClose: () => void;
}

function Condition({ item, facts }: { item: ConditionItem; facts: Map<string, Fact> }) {
  const observed = item.fact_ids
    .map((id) => facts.get(id))
    .filter((f): f is Fact => f !== undefined);
  return (
    <li className="condition">
      {item.satisfied ? (
        <CheckCircle2 size={18} className="tone-icon-ok" aria-label="Выполнено" />
      ) : (
        <HelpCircle size={18} className="tone-icon-warn" aria-label="Не подтверждено" />
      )}
      <div>
        <div>{shortenIds(item.label)}</div>
        <div className="muted condition-meta">
          <SourceTag source={item.source} simulation={item.is_simulation} />
          {observed.length > 0 && <span>в {formatTime(observed[0].observed_at)}</span>}
          {observed[0]?.author && <span>внёс: {observed[0].author}</span>}
          {item.missing_reason && <span>Не хватает: {shortenIds(item.missing_reason)}</span>}
        </div>
      </div>
    </li>
  );
}

export function EvidenceDialog({ path, facts, lab, onClose }: EvidenceDialogProps) {
  const byId = new Map(facts.map((f) => [f.id, f]));
  const names = nodeNames(lab);
  const hops = buildHops(path);
  return (
    <Dialog title={`На чём основан путь: ${pathTitle(path, names)}`} onClose={onClose} wide>
      <p className="lead">
        Путь засчитан, только когда выполнены <strong>все</strong> условия ниже. Убрать любое из
        них — значит закрыть этот путь.
      </p>
      {path.missing_confirmations.length > 0 && (
        <ul className="plain-list">
          {path.missing_confirmations.map((text) => (
            <li key={text}>Не хватает: {shortenIds(text)}</li>
          ))}
        </ul>
      )}
      <div className="evidence">
        {path.required_conditions.map((group, i) => {
          const hop = path.required_conditions.length === hops.length ? hops[i] : undefined;
          return (
            <section key={group.id}>
              <h3>
                {hop
                  ? `Шаг ${hop.number}. ${names(hop.from)} → ${names(hop.to)}: ${hopSentence(hop, names)}`
                  : shortenIds(group.label)}
              </h3>
              <ul className="plain-list">
                {(group.children.length > 0 ? group.children : [group]).map((item) => (
                  <Condition key={item.id} item={item} facts={byId} />
                ))}
              </ul>
            </section>
          );
        })}
      </div>
      <h3>Сложность: {countOf(path.complexity_score, "балл", "балла", "баллов")}</h3>
      <p className="muted">
        Меньше баллов — проще пройти. Это сравнение путей между собой, а не вероятность взлома.
      </p>
      <table className="table">
        <tbody>
          {path.actions.map((a) => (
            <tr key={a.step_key}>
              <td>{a.title}</td>
              <td className="muted">{a.rationale}</td>
              <td className="num">+{a.weight}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Dialog>
  );
}
