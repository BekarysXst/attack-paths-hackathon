import { ArrowRight, ShieldPlus } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { AttackPath, ForesightChange, ForesightKind, ForesightResponse } from "../api/types";
import type { ViewId } from "../App";
import { DecoyPanel } from "../components/Decoy";
import { Dock } from "../components/Dock";
import { PathList } from "../components/PathList";
import { Command, Empty, Notice, ToneIcon } from "../components/ui";
import { Verdict } from "../components/Verdict";
import type { ActionsStore } from "../hooks/useActions";
import type { LabStore } from "../hooks/useLab";
import { useForesight, useForesightPaths } from "../hooks/useForesight";
import { answerFor, CHANGE_KINDS, foresightHeadline, openingGroups } from "../lib/foresight";
import { countOf } from "../lib/format";
import type { ShieldSpec } from "../lib/stageScene";
import { humanize, measuresById } from "../lib/words";
import { OnStage } from "../scene/stage";

interface WhatIfViewProps {
  store: LabStore;
  actions: ActionsStore;
  canOperate: boolean;
  open: (view: ViewId) => void;
}

/** Админ спрашивает до изменения: «можно ли?» Ответ считает та же модель на копии данных. */
export function WhatIfView({ store, actions, canOperate, open }: WhatIfViewProps) {
  const { report } = store;
  const loaded = useForesight(report?.snapshot_id ?? null);
  // Пока считается прогноз для нового снимка, прежний остаётся на экране: список не прыгает.
  const [foresight, setForesight] = useState<ForesightResponse | null>(null);
  useEffect(() => {
    if (loaded.data) {
      setForesight(loaded.data);
    }
  }, [loaded.data]);
  const [chosenId, setChosenId] = useState<string | null>(null);

  if (!report) {
    return <Empty title="Прогноз появится после первой проверки" />;
  }
  if (loaded.error) {
    return <Notice tone="danger" title="Прогноз не посчитан">{loaded.error}</Notice>;
  }
  if (!foresight) {
    return <Empty title="Перебираем изменения по одному" />;
  }

  const shields = (actions.data?.items ?? [])
    .filter((i) => i.kind === "measure" && i.status === "done" && !i.undone)
    .flatMap((i) => i.node_ids.map((node) => ({ id: `${i.id}-${node}`, node })));
  const change =
    foresight.items.find((i) => i.id === chosenId) ?? foresight.items[0] ?? null;
  const tone = !foresight.reliable ? "warn" : foresight.closed_now ? "accent" : "danger";
  return (
    <div className="screen">
      <Verdict
        tone={tone}
        eyebrow="Что если завтра кто-то изменит одну настройку?"
        headline={foresightHeadline(foresight)}
        detail={
          foresight.closed_now
            ? "Мы перебрали изменения по одному на копии данных. На стенде ничего не менялось."
            : "Сейчас база открыта. Сначала закройте известные пути, потом смотрите, что откроет её снова."
        }
      >
        <button
          type="button"
          className="btn btn-light btn-big btn-wide"
          onClick={() => open(foresight.closed_now ? "round" : "plan")}
        >
          {foresight.closed_now ? "Проверить в раунде жюри" : "Закрыть пути"}
          <ArrowRight size={20} aria-hidden="true" />
        </button>
      </Verdict>

      <div className="foresight-grid">
        <div className="stack">
          {change && (
            <Question
              foresight={foresight}
              change={change}
              store={store}
              shields={shields}
              onChoose={setChosenId}
            />
          )}
          <DecoyPanel
            store={store}
            actions={actions}
            canOperate={canOperate}
            chokepoints={foresight.closed_now ? foresight.chokepoints : []}
          />
        </div>
        <div className="stack">
          <Dangerous foresight={foresight} chosen={change?.id ?? null} onChoose={setChosenId} />
          {foresight.strengthening.length > 0 && <Strengthen foresight={foresight} store={store} />}
          <section className="panel">
            <details>
              <summary>Чего этот список не проверяет</summary>
              <p>
                Два изменения сразу, ошибки в коде приложений, права на файлы, задания по
                расписанию и настройки самого Docker. Модель знает переходы пяти видов: сеть, ключ,
                одинаковый пароль, сохранённый доступ, уязвимая служба.
              </p>
            </details>
          </section>
        </div>
      </div>
    </div>
  );
}

function Question({
  foresight,
  change,
  store,
  shields,
  onChoose,
}: {
  foresight: ForesightResponse;
  change: ForesightChange;
  store: LabStore;
  shields: ShieldSpec[];
  onChoose: (id: string) => void;
}) {
  const { lab, names, report } = store;
  const kinds = CHANGE_KINDS.filter((k) => foresight.items.some((i) => i.kind === k.id));
  const options = useMemo(
    () =>
      foresight.items
        .filter((i) => i.kind === change.kind)
        .sort((a, b) => a.title.localeCompare(b.title, "ru")),
    [foresight, change.kind]
  );
  const opens = change.verdict === "opens";
  const paths = useForesightPaths(opens ? foresight.snapshot_id : null, change.id);
  const found = opens ? (paths.data ?? []) : [];
  const [selectedId, setSelectedId] = useState<string | null | undefined>(undefined);
  useEffect(() => setSelectedId(undefined), [change.id]);
  // Сначала показан самый лёгкий путь, дальше выбирает человек.
  const selected =
    selectedId === undefined ? (found[0] ?? null) : (found.find((p) => p.id === selectedId) ?? null);
  const numberOf = (path: AttackPath) => found.indexOf(path) + 1;
  const answer = answerFor(change, foresight.closed_now);
  if (!lab) {
    return null;
  }
  const pickKind = (kind: ForesightKind) => {
    const next = foresight.items.find((i) => i.kind === kind);
    if (next) {
      onChoose(next.id);
    }
  };
  return (
    <section className="panel question" aria-label="Можно ли сделать изменение">
      <h2>Можно ли это сделать?</h2>
      <div className="form question-form">
        <label>
          Что хотите сделать
          <select
            className="input"
            value={change.kind}
            onChange={(e) => pickKind(e.target.value as ForesightKind)}
          >
            {kinds.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label}
              </option>
            ))}
          </select>
        </label>
        <label>
          Где именно
          <select className="input" value={change.id} onChange={(e) => onChoose(e.target.value)}>
            {options.map((o) => (
              <option key={o.id} value={o.id}>
                {humanize(o.title, lab)}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className={`answer answer-${answer.tone}`} role="status">
        <ToneIcon tone={answer.tone} size={30} />
        <div>
          <strong>{answer.title}</strong>
          <span>{humanize(answer.detail, lab)}</span>
        </div>
      </div>
      {paths.error && <Notice tone="danger" title={paths.error} />}
      <OnStage
        paths={found}
        selectedId={selected?.id ?? null}
        freshIds={found.slice(0, 1).map((p) => p.id)}
        numberOf={numberOf}
        onSelect={setSelectedId}
        coverage={lab.live?.node_coverage ?? report?.snapshot.node_coverage ?? []}
        mode={opens ? "open" : change.verdict === "unclear" ? "warn" : foresight.closed_now ? "closed" : "idle"}
        shields={shields}
      />
      <Dock>
        <p className="caption">
          <small>Расчёт, на стенде ничего не менялось</small>
          {opens
            ? "Так нарушитель дойдёт до базы"
            : change.verdict === "unclear"
              ? "Не хватает данных для ответа"
              : "Новых путей к базе это не даёт"}
        </p>
      </Dock>
      {opens && found.length > 0 && (
        <>
          <PathList
            paths={found}
            names={names}
            selectedId={selected?.id ?? null}
            onSelect={setSelectedId}
            numberOf={numberOf}
          />
          {found.length < change.new_paths_count && (
            <p className="muted">
              Показано {found.length} из {change.new_paths_count}.
            </p>
          )}
        </>
      )}
    </section>
  );
}

function Dangerous({
  foresight,
  chosen,
  onChoose,
}: {
  foresight: ForesightResponse;
  chosen: string | null;
  onChoose: (id: string) => void;
}) {
  const groups = openingGroups(foresight);
  return (
    <section className="panel dangerous" aria-label="Опасные изменения">
      <h2>{foresight.closed_now ? "Что откроет базу снова" : "Что добавит новые пути"}</h2>
      {groups.length === 0 && <p className="muted">Таких одиночных изменений не нашлось.</p>}
      {groups.map((group) => (
        <div key={group.id}>
          <h3>
            {group.label} <span className="muted">{group.items.length}</span>
          </h3>
          <ul>
            {group.items.map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  className="danger-item"
                  aria-pressed={item.id === chosen}
                  onClick={() => onChoose(item.id)}
                >
                  {humanize(item.title, null)}
                </button>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}

function Strengthen({ foresight, store }: { foresight: ForesightResponse; store: LabStore }) {
  const measures = store.report ? measuresById(store.report) : new Map();
  return (
    <section className="panel">
      <h2 className="with-icon">
        <ShieldPlus size={20} aria-hidden="true" />
        Сделать запас прочности
      </h2>
      <p className="muted">
        Эти правки не обязательны: база уже закрыта. Они уменьшают число ошибок, которые её откроют.
      </p>
      <ul className="strengthen">
        {foresight.strengthening.slice(0, 3).map((s) => {
          const command = measures.get(s.measure_id)?.command_template;
          return (
            <li key={s.measure_id}>
              <strong>{s.title}</strong>
              <span>
                {foresight.opening_count} → {countOf(s.opening_after, "изменение", "изменения", "изменений")}
              </span>
              {command && (
                <details>
                  <summary>Команда</summary>
                  <Command label={s.title} text={command} />
                </details>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
