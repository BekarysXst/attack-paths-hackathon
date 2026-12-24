import { Play, RefreshCw, RotateCcw, Undo2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { ActionCreateRequest, RemediationMeasureSpec } from "../api/types";
import type { ActionsStore } from "../hooks/useActions";
import { actionState } from "../lib/actions";
import { formatTime } from "../lib/format";
import { measureTitle } from "../lib/words";
import { Dialog, Notice, ToneIcon } from "./ui";

/** Подтверждение перед запуском: человек видит точные команды и соглашается с ними. */
export function RunMeasuresDialog({
  measures,
  snapshotId,
  inPlan,
  actions,
  onClose,
}: {
  measures: RemediationMeasureSpec[];
  snapshotId: string;
  /** Все эти правки есть и в плане по последней проверке. */
  inPlan: boolean;
  actions: ActionsStore;
  onClose: () => void;
}) {
  const [approved, setApproved] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const latest = useRef({ snapshotId, inPlan });
  latest.current = { snapshotId, inPlan };
  const open = useRef(true);
  useEffect(() => {
    open.current = true;
    return () => {
      open.current = false;
    };
  }, []);
  const waiting = measures.filter((m) => m.needs_owner_approval);
  const owners = [...new Set(waiting.map((m) => m.owner))].join(", ");
  return (
    <Dialog title="Выполнить на стенде?" onClose={onClose} wide>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          setError(null);
          void actions
            .start((attempt) => {
              if (!open.current) {
                return "Отменено";
              }
              if (!latest.current.inPlan) {
                return "Стенд изменился, и план теперь другой. Закройте окно и посмотрите новые правки";
              }
              setChecking(attempt > 0);
              return {
                kind: "measure",
                target_ids: measures.map((m) => m.id),
                snapshot_id: latest.current.snapshotId,
                owner_approved: approved,
              };
            })
            .then((message) => {
              if (!open.current) {
                return;
              }
              setChecking(false);
              if (message) {
                setError(message);
              } else {
                onClose();
              }
            });
        }}
      >
        <p>Узлы выполнят {measures.length === 1 ? "эту команду" : "эти команды"} и сразу пришлют новые данные.</p>
        <ul className="run-list">
          {measures.map((measure) => (
            <li key={measure.id}>
              <strong>{measureTitle(measure)}</strong>
              <code>{measure.command_template}</code>
            </li>
          ))}
        </ul>
        {waiting.length > 0 && (
          <label className="check">
            <input type="checkbox" checked={approved} onChange={(e) => setApproved(e.target.checked)} />
            <span>Согласие получено: {owners}</span>
          </label>
        )}
        {checking && (
          <p className="muted" role="status">
            Стенд только что изменился. Дождёмся новой проверки и выполним, это несколько секунд.
          </p>
        )}
        {error && (
          <p className="field-error" role="alert">
            {error}
          </p>
        )}
        <div className="form-actions">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={actions.busy || (waiting.length > 0 && !approved)}
          >
            <Play size={17} aria-hidden="true" />
            Выполнить
          </button>
          <button type="button" className="btn" onClick={onClose}>
            Не выполнять
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/** Что запускали с экрана, чем кончилось и как вернуть назад. */
export function ActionJournal({ actions, canOperate }: { actions: ActionsStore; canOperate: boolean }) {
  const [error, setError] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);
  if (!actions.enabled) {
    return null;
  }
  const items = actions.data?.items ?? [];
  const run = (body: ActionCreateRequest) => {
    setError(null);
    void actions.start(body).then(setError);
  };
  return (
    <section className="panel" aria-label="Команды с экрана">
      <div className="section-head">
        <h2>Что выполнено с экрана</h2>
        {canOperate && (
          <button type="button" className="btn" disabled={actions.busy} onClick={() => setRestoring(true)}>
            <RotateCcw size={17} aria-hidden="true" />
            Вернуть стенд в исходное состояние
          </button>
        )}
      </div>
      {error && <Notice tone="danger" title={error} onClose={() => setError(null)} live="alert" />}
      {items.length === 0 && <p className="muted">Пока ничего.</p>}
      <ul className="journal" aria-live="polite">
        {items.slice(0, 6).map((item) => {
          const state = actionState(item);
          return (
            <li key={item.id}>
              {item.status === "running" ? (
                <RefreshCw size={18} className="spin" aria-hidden="true" />
              ) : (
                <ToneIcon tone={state.tone} />
              )}
              <div>
                <strong>{item.title}</strong>
                <span className="muted">
                  {formatTime(item.created_at)}. {state.text}
                </span>
              </div>
              {canOperate && item.can_undo && (
                <button
                  type="button"
                  className="btn"
                  disabled={actions.busy}
                  aria-label={`Отменить: ${item.title}`}
                  onClick={() => run({ kind: "undo", target_ids: [item.id] })}
                >
                  <Undo2 size={17} aria-hidden="true" />
                  Отменить
                </button>
              )}
            </li>
          );
        })}
      </ul>
      {restoring && (
        <Dialog title="Вернуть стенд в исходное состояние?" onClose={() => setRestoring(false)}>
          <p>
            Узлы уберут готовые слабости и отменят правки из плана. Пути, которые были в начале,
            откроются снова. История проверок и ручные сведения останутся.
          </p>
          <div className="form-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={actions.busy}
              onClick={() => {
                setRestoring(false);
                run({ kind: "restore" });
              }}
            >
              Вернуть
            </button>
            <button type="button" className="btn" onClick={() => setRestoring(false)}>
              Оставить как есть
            </button>
          </div>
        </Dialog>
      )}
    </section>
  );
}

/** Готовые слабости для раунда: те же команды, что у scripts/jury.sh. */
export function WeaknessPanel({ actions }: { actions: ActionsStore }) {
  const [error, setError] = useState<string | null>(null);
  if (!actions.enabled) {
    return null;
  }
  const run = (body: ActionCreateRequest) => {
    setError(null);
    void actions.start(body).then(setError);
  };
  const latest = actions.data?.items[0];
  const failure = latest?.status === "failed" ? latest.message : null;
  return (
    <section className="panel" aria-label="Готовые изменения стенда">
      <h2>Изменить стенд с экрана</h2>
      <p className="muted">
        Готовые примеры. Изменение, сделанное руками на узле, система найдёт так же.
      </p>
      {(error ?? failure) && <Notice tone="danger" title={error ?? failure} live="alert" />}
      <ul className="weaknesses">
        {(actions.data?.weaknesses ?? []).map((item) => {
          const working =
            actions.running !== null &&
            (actions.running.target_ids[0] === item.id ||
              (item.action_id !== null && actions.running.undoes_id === item.action_id));
          return (
            <li key={item.id} data-weakness={item.id}>
              <div>
                <strong>{item.title}</strong>
                <span className="muted">{item.expected}</span>
              </div>
              <button
                type="button"
                className="btn"
                disabled={actions.busy}
                aria-label={`${item.action_id ? "Убрать" : "Внести"}: ${item.title}`}
                onClick={() =>
                  run(
                    item.action_id
                      ? { kind: "undo", target_ids: [item.action_id] }
                      : { kind: "weakness", target_ids: [item.id] }
                  )
                }
              >
                {working && <RefreshCw size={16} className="spin" aria-hidden="true" />}
                {item.action_id ? "Убрать" : "Внести"}
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
