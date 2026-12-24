import { ArrowRight, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, describeError } from "../api/client";
import type {
  AttackPath,
  ComparisonResult,
  SnapshotListItem,
} from "../api/types";
import { Dock } from "../components/Dock";
import { PathList } from "../components/PathList";
import { Empty, Notice, Tag, Tone, ToneIcon } from "../components/ui";
import { Verdict } from "../components/Verdict";
import type { ViewId } from "../App";
import type { LabStore } from "../hooks/useLab";
import { countOf, formatDateTime, formatSpan, formatTime } from "../lib/format";
import { pickPair } from "../lib/snapshots";
import { humanize, operationName, operationStatus } from "../lib/words";
import { OnStage } from "../scene/stage";

interface CompareViewProps {
  store: LabStore;
  canOperate: boolean;
  open: (view: ViewId) => void;
}

export function CompareView({ store, canOperate, open }: CompareViewProps) {
  const { lab, goalId } = store;
  const [items, setItems] = useState<SnapshotListItem[] | null>(null);
  const [picked, setPicked] = useState<{ before: string; after: string } | null>(null);
  const [result, setResult] = useState<ComparisonResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const latest = lab?.latest_snapshot_id ?? null;

  // Список нужен только этой вкладке: берём при открытии и при новом снимке.
  useEffect(() => {
    let cancelled = false;
    api.listSnapshots(goalId, 100).then(
      (res) => {
        if (!cancelled) {
          setItems(res.items);
          setError(null);
        }
      },
      (err: unknown) => {
        if (!cancelled) {
          setError(describeError(err));
        }
      }
    );
    return () => {
      cancelled = true;
    };
  }, [goalId, latest]);

  useEffect(() => setPicked(null), [goalId, latest]);

  const pair = useMemo(
    () => picked ?? (items ? pickPair(items, goalId) : null),
    [picked, items, goalId]
  );
  const before = pair?.before;
  const after = pair?.after;

  useEffect(() => {
    if (!before || !after) {
      setResult(null);
      return undefined;
    }
    let cancelled = false;
    api.compareSnapshots(before, after).then(
      (res) => {
        if (!cancelled) {
          setResult(res);
          setError(null);
        }
      },
      (err: unknown) => {
        if (!cancelled) {
          setError(describeError(err));
        }
      }
    );
    return () => {
      cancelled = true;
    };
  }, [before, after]);

  const optionText = useCallback((s: SnapshotListItem) => {
    const count =
      s.completeness !== "complete"
        ? "данные неполные"
        : s.found_confirmed_count === null
          ? "без отчёта"
          : countOf(s.found_confirmed_count, "путь", "пути", "путей");
    return `${formatDateTime(s.completed_at)}, ${count}`;
  }, []);

  return (
    <div className="screen">
      {error && <Notice tone="danger" title="Не удалось сравнить">{error}</Notice>}

      {items && !pair && (
        <div className="panel">
          <Empty title="Сравнивать пока не с чем">
            <p>
              Нужны две полные проверки: до правок и после них. Выполните команды из плана, и новая
              проверка появится здесь сама.
            </p>
          </Empty>
        </div>
      )}

      {result && !result.comparable && (
        <Notice tone="warn" title="Эти две проверки сравнивать нельзя">
          <ul className="bullets">
            {result.refusal_reasons.map((reason) => (
              <li key={reason}>{humanize(reason, lab)}</li>
            ))}
          </ul>
        </Notice>
      )}
      {result?.comparable && (
        <Outcome key={`${before}-${after}`} result={result} store={store} open={open} />
      )}
      {items && pair && (
        <section className="panel pick-pair">
          <h2>Какие проверки сравниваем</h2>
          {(["before", "after"] as const).map((side) => (
            <label key={side}>
              <span>{side === "before" ? "До" : "После"}</span>
              <select
                className="input"
                value={pair[side]}
                onChange={(e) => setPicked({ ...pair, [side]: e.target.value })}
              >
                {items.map((s) => (
                  <option key={s.id} value={s.id}>
                    {optionText(s)}
                  </option>
                ))}
              </select>
            </label>
          ))}
          <p className="muted">Обе проверки настоящие, это не расчёт.</p>
          {canOperate && (
            <button
              type="button"
              className="btn"
              disabled={store.checking}
              onClick={() => void store.runCheck("verification")}
            >
              <RefreshCw size={18} className={store.checking ? "spin" : ""} aria-hidden="true" />
              {store.checking ? "Проверяем стенд…" : "Проверить стенд ещё раз"}
            </button>
          )}
        </section>
      )}

    </div>
  );
}

function Outcome({
  result,
  store,
  open,
}: {
  result: ComparisonResult;
  store: LabStore;
  open: (view: ViewId) => void;
}) {
  const { lab, names } = store;
  const was = result.removed_paths.length + result.persisted_paths.length;
  const now = result.added_paths.length + result.persisted_paths.length;
  const before = [...result.persisted_paths, ...result.removed_paths];
  const after = [...result.persisted_paths, ...result.added_paths];
  const proved = result.verdict === "no_paths_verified";
  const tone: Tone = proved ? "ok" : now > 0 ? "danger" : "warn";
  const span =
    result.before_at && result.after_at
      ? Date.parse(result.after_at) - Date.parse(result.before_at)
      : null;
  const baselineBroken = [...result.before_operations, ...result.after_operations].some(
    (op) => op.status === "baseline_failed"
  );
  const [side, setSide] = useState<"before" | "after">("after");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const paths = side === "before" ? before : after;
  const operations = side === "before" ? result.before_operations : result.after_operations;
  // Номера общие для обеих сторон, чтобы цвет пути не менялся при переключении.
  const order = [...result.persisted_paths, ...result.removed_paths, ...result.added_paths];
  const numberOf = (path: AttackPath) => order.findIndex((p) => p.id === path.id) + 1;
  const pathIds = new Set(paths.map((p) => p.id));
  const select = (id: string | null) => {
    if (id && !pathIds.has(id)) {
      setSide(side === "before" ? "after" : "before");
    }
    setSelectedId(id);
  };
  return (
    <>
      <Verdict
        tone={tone}
        eyebrow={
          <>
            Подтверждённые пути до базы
            {span !== null && span > 0 && `, прошло ${formatSpan(span)}`}
          </>
        }
        mark={
          <div className="outcome-numbers" aria-label={`Путей было ${was}, стало ${now}`}>
            <div>
              <b className="big">{was}</b>
              <span>было в {formatTime(result.before_at)}</span>
            </div>
            <ArrowRight size={34} strokeWidth={3} aria-hidden="true" />
            <div>
              <b className="big">{now}</b>
              <span>стало в {formatTime(result.after_at)}</span>
            </div>
          </div>
        }
        headline={humanize(result.verdict_text, lab)}
      >
        {proved && (
          <button type="button" className="btn btn-light btn-big btn-wide" onClick={() => open("whatif")}>
            Что откроет базу снова?
            <ArrowRight size={20} aria-hidden="true" />
          </button>
        )}
      </Verdict>

      {baselineBroken && (
        <Notice tone="warn" title="Сервис не работал ещё до правок">
          Правки его не ломали, но и подтвердить их безопасность нельзя: сначала верните сервис,
          затем проверьте стенд ещё раз.
        </Notice>
      )}

      <section className="panel changes-panel">
        <h2>Что изменилось</h2>
        {(
          [
            ["Закрыты", "ok", result.removed_paths],
            ["Появились", "danger", result.added_paths],
            ["Остались", "warn", result.persisted_paths],
          ] as const
        ).map(
          ([title, groupTone, group]) =>
            group.length > 0 && (
              <div key={title}>
                <Tag tone={groupTone}>
                  {title}: {group.length}
                </Tag>
                <PathList
                  paths={group}
                  closed={groupTone === "ok"}
                  names={names}
                  selectedId={selectedId}
                  onSelect={select}
                  numberOf={numberOf}
                />
              </div>
            )
        )}
        {was + now === 0 && <p className="muted">Путей не было ни до, ни после.</p>}
        {result.manual_fact_changes.length > 0 && (
          <>
            <h3>Изменения в сведениях от человека</h3>
            <ul className="bullets">
              {result.manual_fact_changes.map((text) => (
                <li key={text}>{humanize(text, lab)}</li>
              ))}
            </ul>
          </>
        )}
      </section>

      <OnStage
        paths={paths}
        selectedId={pathIds.has(selectedId ?? "") ? selectedId : null}
        coverage={[]}
        mode={paths.length > 0 ? "open" : side === "after" && proved ? "closed" : "warn"}
        cut={side === "after" ? result.removed_paths : []}
        numberOf={numberOf}
        onSelect={select}
      />
      <Dock>
        <div className="seg" role="group" aria-label="Какую проверку показать">
          {(["before", "after"] as const).map((id) => (
            <button key={id} type="button" aria-pressed={side === id} onClick={() => setSide(id)}>
              {id === "before" ? "До" : "После"}
            </button>
          ))}
        </div>
        <ul className="services" aria-label="Рабочие сервисы">
          {operations.map((op) => {
            const status = operationStatus(op);
            return (
              <li key={op.operation_id}>
                <ToneIcon tone={status.tone} size={20} />
                <span>
                  {operationName(op.operation_id, lab)} <strong>{status.text}</strong>
                </span>
              </li>
            );
          })}
        </ul>
      </Dock>
    </>
  );
}
