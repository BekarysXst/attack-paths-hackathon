import { Bot, Pencil, Plus, UserRound, X } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, ApiError, describeError } from "../api/client";
import type { Fact, FactStatus, FactType, ManualFactType } from "../api/types";
import { ManualFactForm } from "../components/ManualFactForm";
import { Empty, Notice, Tag, Tone } from "../components/ui";
import { monotonicNow } from "../hooks/useLab";
import type { LabStore } from "../hooks/useLab";
import { savedAuthor, saveAuthor } from "../lib/author";
import { ageMs } from "../lib/clock";
import { countOf, formatDateTime, formatSpan } from "../lib/format";
import {
  draftFromFact,
  draftToRequest,
  emptyDraft,
  ManualDraft,
  TEMPLATES,
} from "../lib/manualFact";
import { FACT_TYPE_LABELS, factSummary } from "../lib/words";

const STATUS: Record<FactStatus, { text: string; tone: Tone }> = {
  active: { text: "действует", tone: "ok" },
  stale: { text: "устарел", tone: "warn" },
  expired: { text: "срок вышел", tone: "warn" },
  revoked: { text: "отозван", tone: "neutral" },
  superseded: { text: "заменён новым", tone: "neutral" },
};

const REFRESH_MS = 10000;

interface FactsViewProps {
  store: LabStore;
  canOperate: boolean;
  onRefused: (message: string) => void;
}

export function FactsView({ store, canOperate, onRefused }: FactsViewProps) {
  const { lab } = store;
  const [facts, setFacts] = useState<Fact[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draft, setDraft] = useState<ManualDraft | null>(null);
  const [formKey, setFormKey] = useState(0);
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [showOld, setShowOld] = useState(false);

  const load = useCallback(async () => {
    try {
      setFacts((await api.listFacts()).items);
      setLoadError(null);
    } catch (err) {
      setLoadError(describeError(err));
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [load, lab?.latest_snapshot_id]);

  const manual = useMemo(() => (facts ?? []).filter((f) => f.source === "manual"), [facts]);
  const auto = useMemo(() => (facts ?? []).filter((f) => f.source === "auto"), [facts]);
  const live = manual.filter((f) => f.status !== "revoked" && f.status !== "superseded");
  const old = manual.filter((f) => f.status === "revoked" || f.status === "superseded");

  const openForm = (next: ManualDraft) => {
    setDraft(next);
    setFormKey((n) => n + 1);
    setFormError(null);
    setNotice(null);
  };

  const mutate = async (work: () => Promise<unknown>, done: string): Promise<string | null> => {
    setBusy(true);
    try {
      await work();
      setNotice(done);
      await Promise.all([load(), store.refresh()]);
      return null;
    } catch (err) {
      if (err instanceof ApiError && err.isForbidden) {
        onRefused(err.message);
      }
      return describeError(err);
    } finally {
      setBusy(false);
    }
  };

  const submit = async (next: ManualDraft) => {
    saveAuthor(next.author);
    const now = store.serverNowMs() ?? Date.now();
    const error = await mutate(
      () => api.createFact(draftToRequest(next, now, now.toString(36).slice(-4))),
      "Сведения записаны. Стенд перепроверяется, новые пути появятся на вкладке «Пути»."
    );
    setFormError(error);
    if (!error) {
      setDraft(null);
    }
  };

  if (!lab) {
    return <Empty title="Сведения появятся, когда ответит сервер" />;
  }

  return (
    <div className="screen">
      <header className="screen-head">
        <h1>Факты, на которых построены пути</h1>
        <div className="origin-summary">
          <span>
            <Bot size={20} aria-hidden="true" />
            <strong>{auto.length}</strong> собрали агенты на узлах, человек их не правит
          </span>
          <span>
            <UserRound size={20} aria-hidden="true" />
            <strong>{live.length}</strong> внёс человек: агент такого увидеть не может
          </span>
        </div>
      </header>

      {loadError && <Notice tone="danger" title="Факты не загрузились">{loadError}</Notice>}
      {notice && (
        <Notice tone="ok" title={notice} onClose={() => setNotice(null)} live="status" />
      )}

      <section className="panel" aria-label="Введено человеком">
        <div className="section-head">
          <h2>
            <UserRound size={20} aria-hidden="true" /> Введено человеком
          </h2>
          {canOperate ? (
            <div className="templates">
              {TEMPLATES.map((t) => (
                <button
                  key={t.type}
                  type="button"
                  className="btn"
                  title={t.hint}
                  onClick={() => openForm(emptyDraft(t.type, savedAuthor()))}
                >
                  <Plus size={17} aria-hidden="true" />
                  {t.title}
                </button>
              ))}
            </div>
          ) : (
            <p className="muted">Вносить сведения может оператор.</p>
          )}
        </div>
        {draft && (
          <ManualFactForm
            key={formKey}
            initial={draft}
            nodes={lab.nodes}
            busy={busy}
            error={formError}
            onSubmit={(next) => void submit(next)}
            onCancel={() => setDraft(null)}
          />
        )}
        <ul className="manual-facts">
          {live.map((fact) => (
            <ManualRow
              key={fact.id}
              fact={fact}
              canOperate={canOperate}
              busy={busy}
              onEdit={() => openForm(draftFromFact(fact, savedAuthor()))}
              onRevoke={(reason) =>
                mutate(
                  () => api.revokeFact(fact.id, { reason, author: savedAuthor() }),
                  "Сведения отозваны, запись осталась в истории."
                )
              }
            />
          ))}
        </ul>
        {live.length === 0 && facts && <p className="muted">Действующих ручных сведений нет.</p>}
        {old.length > 0 && (
          <button type="button" className="btn btn-quiet" onClick={() => setShowOld((v) => !v)}>
            {showOld ? "Скрыть историю" : `История: ${countOf(old.length, "запись", "записи", "записей")}`}
          </button>
        )}
        {showOld && (
          <ul className="manual-facts">
            {old.map((fact) => (
              <ManualRow key={fact.id} fact={fact} canOperate={false} busy={false} />
            ))}
          </ul>
        )}
      </section>

      <AutoFacts facts={auto} store={store} />
    </div>
  );
}

interface ManualRowProps {
  fact: Fact;
  canOperate: boolean;
  busy: boolean;
  onEdit?: () => void;
  onRevoke?: (reason: string) => Promise<string | null>;
}

function ManualRow({ fact, canOperate, busy, onEdit, onRevoke }: ManualRowProps) {
  const [revoking, setRevoking] = useState(false);
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const status = STATUS[fact.status];
  return (
    <li>
      <div className="manual-fact-main">
        <strong>{FACT_TYPE_LABELS[fact.fact_type]}</strong>
        <span>{factSummary(fact)}</span>
        <span className="muted">
          {fact.rationale}. Внёс: {fact.author ?? "не указан"}, {formatDateTime(fact.observed_at)}
          {fact.expires_at && `. Действует до ${formatDateTime(fact.expires_at)}`}
          {fact.revoke_reason && `. Отозван: ${fact.revoke_reason}`}
        </span>
        {fact.conflict_with_fact_id && (
          <span className="missing">Расходится с тем, что видит агент на узле.</span>
        )}
      </div>
      <Tag tone={status.tone}>{status.text}</Tag>
      {canOperate && !revoking && (
        <div className="row-actions">
          <button type="button" className="btn" onClick={onEdit}>
            <Pencil size={16} aria-hidden="true" />
            Исправить
          </button>
          <button type="button" className="btn" onClick={() => setRevoking(true)}>
            <X size={16} aria-hidden="true" />
            Отозвать
          </button>
        </div>
      )}
      {revoking && (
        <form
          className="revoke"
          onSubmit={(e) => {
            e.preventDefault();
            void onRevoke?.(reason.trim()).then(setError);
          }}
        >
          <label>
            Почему отзываете
            <input
              className="input"
              autoFocus
              value={reason}
              minLength={3}
              maxLength={300}
              required
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <button type="submit" className="btn btn-primary" disabled={busy || reason.trim().length < 3}>
            Отозвать
          </button>
          <button type="button" className="btn" onClick={() => setRevoking(false)}>
            Отмена
          </button>
          {error && (
            <p className="field-error" role="alert">
              {error}
            </p>
          )}
        </form>
      )}
    </li>
  );
}

/** Доступность портов — это сотня строк из 130; показываем её, только если попросили. */
const DEFAULT_TYPE = "main";

function AutoFacts({ facts, store }: { facts: Fact[]; store: LabStore }) {
  const { lab, names, clock } = store;
  const [node, setNode] = useState("");
  const [type, setType] = useState<FactType | typeof DEFAULT_TYPE>(DEFAULT_TYPE);
  const types = [...new Set(facts.map((f) => f.fact_type))].filter(
    (t): t is Exclude<FactType, ManualFactType> => t !== undefined
  );
  const visible = facts
    .filter((f) => !node || f.node_id === node)
    .filter((f) =>
      type === DEFAULT_TYPE
        ? f.fact_type !== "network_reachability" && f.fact_type !== "mgmt_isolation"
        : f.fact_type === type
    );
  return (
    <section className="panel" aria-label="Собрано автоматически">
      <div className="section-head">
        <h2>
          <Bot size={20} aria-hidden="true" /> Собрано автоматически
        </h2>
        <div className="filters">
          <label>
            Узел
            <select className="input" value={node} onChange={(e) => setNode(e.target.value)}>
              <option value="">Все {lab?.nodes.length}</option>
              {lab?.nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.name} ({n.id})
                </option>
              ))}
            </select>
          </label>
          <label>
            Что
            <select
              className="input"
              value={type}
              onChange={(e) => setType(e.target.value as FactType | typeof DEFAULT_TYPE)}
            >
              <option value={DEFAULT_TYPE}>Порты, ключи, учётные записи</option>
              {types.map((t) => (
                <option key={t} value={t}>
                  {FACT_TYPE_LABELS[t]}
                </option>
              ))}
            </select>
          </label>
        </div>
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">Узел</th>
              <th scope="col">Что</th>
              <th scope="col">Подробности</th>
              <th scope="col">Когда видели</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((fact) => {
              const age = ageMs(fact.observed_at, clock, monotonicNow());
              return (
                <tr key={fact.id}>
                  <td>
                    {names(fact.node_id)} <span className="mono muted">{fact.node_id}</span>
                  </td>
                  <td>{FACT_TYPE_LABELS[fact.fact_type]}</td>
                  <td>
                    {factSummary(fact)} {fact.attributes.expected === false && <Tag tone="warn">новая</Tag>}
                  </td>
                  <td>
                    {age === null ? formatDateTime(fact.observed_at) : `${formatSpan(age)} назад`}
                    {fact.status !== "active" && (
                      <Tag tone={STATUS[fact.status].tone}>{STATUS[fact.status].text}</Tag>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {visible.length === 0 && <p className="muted">По этому отбору ничего нет.</p>}
      </div>
    </section>
  );
}
