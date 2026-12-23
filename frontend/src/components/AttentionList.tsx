import { UserCheck } from "lucide-react";
import { useState } from "react";
import { api, ApiError, describeError } from "../api/client";
import type { AttentionItem, SuggestedFact } from "../api/types";
import { savedAuthor } from "../lib/author";
import { countOf, shortenIds } from "../lib/format";
import { Notice } from "./ui";

interface AttentionListProps {
  items: AttentionItem[];
  canOperate: boolean;
  onConfirmed: () => void;
  onRefused: (message: string) => void;
  /** На главном экране — одна строка, чтобы не отодвигать схему и совет. */
  collapsed?: boolean;
}

/** Агент заметил странность, но ответ знает только человек. Сами мы ничего не подтверждаем. */
export function AttentionList({
  items,
  canOperate,
  onConfirmed,
  onRefused,
  collapsed = false,
}: AttentionListProps) {
  const [folded, setFolded] = useState(collapsed);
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

  // Сначала то, на что человек может ответить прямо здесь.
  const [first, ...rest] = [...open].sort(
    (a, b) => Number(b.suggested_facts.length > 0) - Number(a.suggested_facts.length > 0)
  );

  const titleOf = (item: AttentionItem) =>
    `${item.suggested_facts.length > 0 ? "Нужен ответ человека" : "Обратите внимание"}: ${shortenIds(item.title)}`;

  if (folded) {
    return (
      <Notice
        tone="warn"
        title={titleOf(first)}
        actions={
          <button type="button" className="btn" onClick={() => setFolded(false)}>
            {first.suggested_facts.length > 0 && canOperate ? "Ответить" : "Подробнее"}
            {rest.length > 0 && ` (ещё ${rest.length})`}
          </button>
        }
      />
    );
  }

  const view = (item: AttentionItem) => {
    const answerable = item.suggested_facts.length > 0;
    return (
      <Notice
        key={item.id}
        tone="warn"
        title={titleOf(item)}
      >
        <div className="answers">
          {answerable &&
            canOperate &&
            item.suggested_facts.map((fact) => (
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
            ))}
          {answerable && (
            <span className="muted">
              {canOperate
                ? "Это подтверждает человек, агент сам не проверяет."
                : "Ответить может оператор."}
            </span>
          )}
          <details>
            <summary>Подробнее</summary>
            {shortenIds(item.details)}
          </details>
        </div>
      </Notice>
    );
  };

  return (
    <div className="attention" role="region" aria-label="Замечания для человека">
      {view(first)}
      {rest.length > 0 && (
        <details>
          <summary>Ещё {countOf(rest.length, "замечание", "замечания", "замечаний")}</summary>
          <div className="attention">{rest.map(view)}</div>
        </details>
      )}
      {error && (
        <Notice tone="danger" title="Ответ не записан" live="alert">
          {error}
        </Notice>
      )}
    </div>
  );
}
