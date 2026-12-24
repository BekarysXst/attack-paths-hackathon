import { ArrowRight, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, describeError } from "../api/client";
import type {
  AttackPath,
  ComparisonResult,
  OperationCheckResult,
  SnapshotListItem,
} from "../api/types";
import { PathSteps } from "../components/PathSteps";
import { StandDiagram } from "../components/StandDiagram";
import { Empty, Notice, Tag, Tone, ToneIcon } from "../components/ui";
import type { ViewId } from "../App";
import type { LabStore } from "../hooks/useLab";
import { countOf, formatDateTime, formatSpan, formatTime } from "../lib/format";
import { pickPair } from "../lib/snapshots";
import { humanize, operationName, operationStatus, pathTitle, stepsCount } from "../lib/words";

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
      <header className="screen-head section-head">
        <div>
          <h1>До и после</h1>
          <p>Сравниваются две настоящие проверки стенда, а не расчёт.</p>
        </div>
        {canOperate && (
          <button
            type="button"
            className="btn"
            disabled={store.checking}
            onClick={() => void store.runCheck("verification")}
          >
            <RefreshCw size={18} className={store.checking ? "spin" : ""} aria-hidden="true" />
            {store.checking ? "Проверяем стенд…" : "Проверить после правок"}
          </button>
        )}
      </header>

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

      {items && pair && (
        <div className="pick-pair">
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
      {result?.comparable && <Outcome result={result} store={store} open={open} />}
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
  return (
    <>
      <section className={`verdict verdict-${tone} outcome`}>
        <div className="outcome-numbers" aria-label={`Путей было ${was}, стало ${now}`}>
          <div>
            <b>{was}</b>
            <span>было в {formatTime(result.before_at)}</span>
          </div>
          <ArrowRight size={40} aria-hidden="true" />
          <div>
            <b>{now}</b>
            <span>стало в {formatTime(result.after_at)}</span>
          </div>
        </div>
        <div className="verdict-text">
          <p className="verdict-eyebrow">
            Подтверждённые пути до базы{span !== null && span > 0 && `, прошло ${formatSpan(span)}`}
          </p>
          <h2>{humanize(result.verdict_text, lab)}</h2>
        </div>
        {proved && (
          <button type="button" className="btn btn-primary btn-big" onClick={() => open("whatif")}>
            Что откроет базу снова?
            <ArrowRight size={20} aria-hidden="true" />
          </button>
        )}
      </section>

      <div className="half-grid">
        <Side title="До" count={was} paths={before} operations={result.before_operations} store={store} />
        <Side title="После" count={now} paths={after} operations={result.after_operations} store={store} />
      </div>
      {baselineBroken && (
        <Notice tone="warn" title="Сервис не работал ещё до правок">
          Правки его не ломали, но и подтвердить их безопасность нельзя: сначала верните сервис,
          затем проверьте стенд ещё раз.
        </Notice>
      )}

        <section className="panel changes-panel">
          <h2>Что изменилось</h2>
          <PathGroup title="Закрыты" tone="ok" paths={result.removed_paths} names={names} />
          <PathGroup title="Появились" tone="danger" paths={result.added_paths} names={names} />
          <PathGroup title="Остались" tone="warn" paths={result.persisted_paths} names={names} />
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
    </>
  );
}

interface SideProps {
  title: string;
  count: number;
  paths: AttackPath[];
  operations: OperationCheckResult[];
  store: LabStore;
}

function Side({ title, count, paths, operations, store }: SideProps) {
  const { lab, names } = store;
  return (
    <section className="panel side" aria-label={title}>
      <div className="side-head">
        <h2>
          {title}: {countOf(count, "путь", "пути", "путей")}
        </h2>
        <ul>
          {operations.map((op) => {
            const status = operationStatus(op);
            return (
              <li key={op.operation_id} className="with-icon">
                <ToneIcon tone={status.tone} />
                {operationName(op.operation_id, lab)} {status.text}
              </li>
            );
          })}
        </ul>
      </div>
      {lab && (
        <StandDiagram
          lab={lab}
          names={names}
          paths={paths}
          selected={null}
          coverage={[]}
          minHeight={236}
          compact
        />
      )}
    </section>
  );
}

function PathGroup({
  title,
  tone,
  paths,
  names,
}: {
  title: string;
  tone: Tone;
  paths: AttackPath[];
  names: LabStore["names"];
}) {
  if (paths.length === 0) {
    return null;
  }
  return (
    <div className="path-group">
      <h3>
        <Tag tone={tone}>
          {title}: {paths.length}
        </Tag>
      </h3>
      {paths.map((path) => (
        <details key={path.id}>
          <summary>
            {pathTitle(path, names)}, {stepsCount(path)}
          </summary>
          <PathSteps path={path} names={names} />
        </details>
      ))}
    </div>
  );
}
