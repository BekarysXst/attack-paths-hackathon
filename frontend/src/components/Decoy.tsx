import { BellRing, Fish, RefreshCw } from "lucide-react";
import { useState } from "react";
import type { DecoyAlarm, ForesightChokepoint } from "../api/types";
import type { ActionsStore } from "../hooks/useActions";
import type { LabStore } from "../hooks/useLab";
import { alarmKey, alarmText, alarmTitle, tryDecoyCommand } from "../lib/decoy";
import { countOf, formatTime } from "../lib/format";
import { Command, Notice } from "./ui";

/** Тревога видна на любой вкладке: приманку без дурного умысла не трогают. */
export function useDecoyAlarms(store: LabStore) {
  const [closed, setClosed] = useState<string[]>([]);
  const alarms = (store.lab?.decoys?.alarms ?? []).filter((a) => !closed.includes(alarmKey(a)));
  return { alarms, close: () => setClosed((ids) => [...ids, ...alarms.map(alarmKey)]) };
}

export function DecoyAlarms({
  store,
  alarms,
  onClose,
}: {
  store: LabStore;
  alarms: DecoyAlarm[];
  onClose: () => void;
}) {
  const [latest, ...rest] = alarms;
  if (!latest) {
    return null;
  }
  return (
    <div className="alarm" role="alert">
      <BellRing size={34} aria-hidden="true" />
      <div>
        <strong>{alarmTitle(latest, store.names)}</strong>
        <span>
          {formatTime(latest.last_at)}. {alarmText(latest, store.names)}
          {rest.length > 0 && ` Ещё ${countOf(rest.length, "тревога", "тревоги", "тревог")}.`}
        </span>
      </div>
      <button
        type="button"
        className="btn"
        onClick={onClose}
      >
        Понятно
      </button>
    </div>
  );
}

/** Место подсказывает прогноз: узел, через который идёт больше всего новых путей. */
export function DecoyPanel({
  store,
  actions,
  canOperate,
  chokepoints,
}: {
  store: LabStore;
  actions: ActionsStore;
  canOperate: boolean;
  chokepoints: ForesightChokepoint[];
}) {
  const [error, setError] = useState<string | null>(null);
  const { lab, names } = store;
  const planted = lab?.decoys?.planted_node_ids ?? [];
  const best = chokepoints.find((c) => !planted.includes(c.node_id));
  if (!lab || (planted.length === 0 && !best)) {
    return null;
  }
  const mayRun = actions.enabled && canOperate;
  const run = (body: Parameters<ActionsStore["start"]>[0]) => {
    setError(null);
    void actions.start(body).then(setError);
  };
  const working = actions.running?.kind === "decoy";
  return (
    <section className="panel decoy" aria-label="Ключ-приманка">
      <h2 className="with-icon">
        <Fish size={20} aria-hidden="true" />
        Ключ-приманка
      </h2>
      <p className="muted">
        Похож на ключ администратора базы, но никуда не пускает. Кто его тронул, тот уже на узле.
      </p>
      {error && <Notice tone="danger" title={error} live="alert" />}
      {planted.map((nodeId) => {
        const command = tryDecoyCommand(nodeId, lab);
        const action = actions.data?.items.find(
          (i) => i.kind === "decoy" && i.can_undo && i.target_ids[0] === nodeId
        );
        return (
          <div key={nodeId} className="decoy-planted">
            <strong>Лежит на узле «{names(nodeId)}»</strong>
            {command && (
              <details>
                <summary>Проверить: попробовать войти этим ключом</summary>
                <Command label="вход ключом-приманкой" text={command} />
              </details>
            )}
            {mayRun && action && (
              <button
                type="button"
                className="btn"
                disabled={actions.busy}
                onClick={() => run({ kind: "undo", target_ids: [action.id] })}
              >
                Убрать приманку
              </button>
            )}
          </div>
        );
      })}
      {planted.length === 0 && best && (
        <>
          <p>
            Лучшее место: «{names(best.node_id)}». Через этот узел идут новые пути от{" "}
            {countOf(best.changes_count, "изменения", "изменений", "изменений")}.
          </p>
          {mayRun && (
            <button
              type="button"
              className="btn"
              disabled={actions.busy}
              onClick={() => run({ kind: "decoy", target_ids: [best.node_id] })}
            >
              {working && <RefreshCw size={16} className="spin" aria-hidden="true" />}
              Положить приманку на {best.node_id}
            </button>
          )}
        </>
      )}
    </section>
  );
}
