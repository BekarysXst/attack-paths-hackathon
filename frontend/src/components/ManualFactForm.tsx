import { useState } from "react";
import type { NodeSpec } from "../api/types";
import { DEFAULT_PORT, draftProblem, ManualDraft, TEMPLATES } from "../lib/manualFact";

interface ManualFactFormProps {
  initial: ManualDraft;
  nodes: NodeSpec[];
  busy: boolean;
  error: string | null;
  onSubmit: (draft: ManualDraft) => void;
  onCancel: () => void;
}

export function ManualFactForm({
  initial,
  nodes,
  busy,
  error,
  onSubmit,
  onCancel,
}: ManualFactFormProps) {
  const [draft, setDraft] = useState(initial);
  const [tried, setTried] = useState(false);
  const set = (patch: Partial<ManualDraft>) => setDraft((d) => ({ ...d, ...patch }));
  const problem = draftProblem(draft);
  const template = TEMPLATES.find((t) => t.type === draft.type);
  const nodeOptions = (
    <>
      <option value="">Выберите узел</option>
      {nodes.map((n) => (
        <option key={n.id} value={n.id}>
          {n.name} ({n.id})
        </option>
      ))}
    </>
  );

  return (
    <form
      className="form fact-form"
      onSubmit={(e) => {
        e.preventDefault();
        setTried(true);
        if (!problem) {
          onSubmit(draft);
        }
      }}
    >
      <h3>
        {draft.supersedes ? "Исправить: " : ""}
        {template?.title}
      </h3>
      <p className="muted">{template?.hint}. Сами пароли и ключи вводить нельзя и не нужно.</p>
      <div className="form-row">
        <label>
          {draft.type === "simulated_vuln" ? "Уязвимый узел" : draft.type === "stored_credential" ? "Где лежит" : "Первый узел"}
          <select className="input" autoFocus value={draft.from} onChange={(e) => set({ from: e.target.value })}>
            {nodeOptions}
          </select>
        </label>
        {draft.type !== "simulated_vuln" && (
          <label>
            {draft.type === "stored_credential" ? "Куда пускает" : "Второй узел"}
            <select className="input" value={draft.to} onChange={(e) => set({ to: e.target.value })}>
              {nodeOptions}
            </select>
          </label>
        )}
        {draft.type === "password_reuse" ? (
          <label>
            Учётная запись, если известна
            <input className="input" value={draft.user} maxLength={64} placeholder="например, ops" onChange={(e) => set({ user: e.target.value })} />
          </label>
        ) : (
          <>
            <label>
              Служба
              <select
                className="input"
                value={draft.service}
                onChange={(e) => {
                  const service = e.target.value as ManualDraft["service"];
                  set({ service, port: DEFAULT_PORT[service] });
                }}
              >
                <option value="db">База данных</option>
                <option value="ssh">SSH</option>
                <option value="http">Веб</option>
              </select>
            </label>
            <label className="field-short">
              Порт
              <input className="input" inputMode="numeric" value={draft.port} onChange={(e) => set({ port: e.target.value })} />
            </label>
          </>
        )}
        {draft.type === "simulated_vuln" && (
          <label>
            Название сценария
            <input className="input" value={draft.scenario} maxLength={100} onChange={(e) => set({ scenario: e.target.value })} />
          </label>
        )}
      </div>
      <div className="form-row">
        <label className="field-wide">
          Откуда это известно
          <input className="input" value={draft.rationale} maxLength={500} onChange={(e) => set({ rationale: e.target.value })} />
        </label>
        <label>
          Кто вносит
          <input className="input" value={draft.author} maxLength={100} onChange={(e) => set({ author: e.target.value })} />
        </label>
        <label>
          Действует
          <select className="input" value={draft.lifetimeMinutes} onChange={(e) => set({ lifetimeMinutes: Number(e.target.value) })}>
            <option value={0}>Без срока</option>
            <option value={15}>15 минут</option>
            <option value={60}>1 час</option>
            <option value={480}>8 часов</option>
          </select>
        </label>
      </div>
      <label className="check">
        <input type="checkbox" checked={draft.admin} onChange={(e) => set({ admin: e.target.checked })} />
        <span>Даёт права администратора</span>
      </label>
      {((tried && problem) || error) && (
        <p className="field-error" role="alert">
          {(tried && problem) || error}
        </p>
      )}
      <div className="form-actions">
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? "Записываем…" : draft.supersedes ? "Записать исправление" : "Добавить"}
        </button>
        <button type="button" className="btn" onClick={onCancel}>
          Отмена
        </button>
      </div>
    </form>
  );
}
