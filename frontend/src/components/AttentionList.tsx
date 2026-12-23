import { UserCheck } from "lucide-react";
import { useState } from "react";
import { api, ApiError, describeError } from "../api/client";
import type { AttentionItem, SuggestedFact } from "../api/types";
import { savedAuthor } from "../lib/author";
import { shortenIds } from "../lib/format";
import { Notice } from "./ui";

interface AttentionListProps {
  items: AttentionItem[];
  canOperate: boolean;
  onConfirmed: () => void;
  onRefused: (message: string) => void;
}

/** Агент заметил странность, но ответ знает только человек. Сами мы ничего не подтверждаем. */
export function AttentionList({ items, canOperate, onConfirmed, onRefused }: AttentionListProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string[]>([]);
  const open = items.filter((item) => !done.includes(item.id));
  if (open.length === 0) {
    return items.length > 0 ? (
      <Notice tone="ok" title="Ответ записан как введённый человеком" live="status">
        Модель пересчитывает пути.
      </Notice>
    ) : null;
  }

  const confirm = async (item: AttentionItem, fact: SuggestedFact) => {
    setBusy(true);
    setError(null);
    const isSimulation = fact.fact_type === "simulated_vuln";
    try {
      await api.createFact({
        fact_type: fact.fact_type,
        node_id: fact.node_id,
        target_node_id: fact.target_node_id,
        subject: fact.subject,
        rationale: fact.rationale,
        author: savedAuthor(),
        attributes: fact.attributes,
        is_simulation: isSimulation,
        scenario_name: isSimulation ? String(fact.attributes.scenario_name ?? fact.subject) : null,
      });
      setDone((ids) => [...ids, item.id]);
      onConfirmed();
    } catch (err) {
      if (err instanceof ApiError && err.isForbidden) {
        onRefused(err.message);
      } else {
        setError(describeError(err));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="attention" role="region" aria-label="Нужен ответ человека">
      {open.map((item) => (
        <Notice
          key={item.id}
          tone="warn"
          title={`Нужен ответ человека: ${shortenIds(item.title)}`}
          actions={
            canOperate
              ? item.suggested_facts.map((fact) => (
                  <button
                    key={fact.button_label}
                    type="button"
                    className="btn"
                    disabled={busy}
                    onClick={() => void confirm(item, fact)}
                  >
                    <UserCheck size={17} aria-hidden="true" />
                    {fact.button_label}
                  </button>
                ))
              : undefined
          }
        >
          {shortenIds(item.details)}{" "}
          <span className="muted">
            {canOperate
              ? "Это подтверждает человек: ответ останется в журнале как введённый вручную."
              : "Ответить может оператор."}
          </span>
        </Notice>
      ))}
      {error && (
        <Notice tone="danger" title="Ответ не записан" live="alert">
          {error}
        </Notice>
      )}
    </div>
  );
}
