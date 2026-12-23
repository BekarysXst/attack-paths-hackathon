import { ArrowRight, FileSearch, Table2, Waypoints } from "lucide-react";
import { ReactNode, useEffect, useMemo, useState } from "react";
import type { AttackPath, Report } from "../api/types";
import { AttentionList } from "../components/AttentionList";
import { EvidenceDialog } from "../components/EvidenceDialog";
import { PathSteps } from "../components/PathSteps";
import { StandDiagram } from "../components/StandDiagram";
import { Empty, Notice, Tag, ToneIcon } from "../components/ui";
import type { ViewId } from "../App";
import type { LabStore } from "../hooks/useLab";
import { useSoloEffects } from "../hooks/usePreview";
import { countOf, formatDateTime, joinNumbers } from "../lib/format";
import { describeVerdict } from "../lib/verdict";
import { humanize, measureTitle, operationName, operationStatus, pathTitle, stepsCount } from "../lib/words";

interface PathsViewProps {
  store: LabStore;
  canOperate: boolean;
  onRefused: (message: string) => void;
  open: (view: ViewId) => void;
}

export function PathsView({ store, canOperate, onRefused, open }: PathsViewProps) {
  const { lab, report, names, diff, freshness } = store;
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [asTable, setAsTable] = useState(false);
  const [showEvidence, setShowEvidence] = useState(false);
  const [showConditional, setShowConditional] = useState(false);
  const [hoveredMeasure, setHoveredMeasure] = useState<string | null>(null);

  const appeared = useMemo(() => new Set(diff?.appeared.map((p) => p.id) ?? []), [diff]);
  // Новый путь сразу выводим на передний план: это ответ на «что изменилось?».
  useEffect(() => {
    if (diff && diff.appeared.length > 0) {
      setSelectedId(diff.appeared[0].id);
      setShowConditional(false);
    }
  }, [diff]);

  const planIds = report?.recommended_plan?.selected_measure_ids ?? [];
  const effects = useSoloEffects(report?.snapshot_id ?? null, planIds);

  if (!lab || !report) {
    return (
      <Empty title={
          store.link === "lost"
            ? "Сервер анализа не отвечает"
            : lab && !store.checking
              ? freshness.title
              : "Собираем данные стенда"
        }>
        <p>
          {lab && store.link === "ok" && freshness.kind !== "loading_new"
            ? "Узлы пришлют свежие отчёты, и сервер найдёт пути до базы."
            : freshness.detail}
        </p>
        {lab && !report && canOperate && (
          <button
            type="button"
            className="btn btn-primary"
            disabled={store.checking}
            onClick={() => void store.runCheck()}
          >
            Проверить стенд
          </button>
        )}
      </Empty>
    );
  }

  const confirmed = report.confirmed_paths;
  const conditional = report.conditional_paths;
  const conditionalMode = confirmed.length === 0 ? conditional.length > 0 : showConditional;
  const paths = conditionalMode ? conditional : confirmed;
  const selected = paths.find((p) => p.id === selectedId) ?? paths[0] ?? null;
  const verdict = describeVerdict(report, freshness, lab);
  const highlighted = new Set(hoveredMeasure ? (effects.get(hoveredMeasure) ?? []) : []);
  const numberOf = (path: AttackPath) => path.display_index ?? paths.indexOf(path) + 1;

  return (
    <div className="screen">
      <section className={`verdict verdict-${verdict.tone}`} aria-live="polite">
        <ToneIcon tone={verdict.tone} size={40} />
        <div className="verdict-text">
          <p className="verdict-eyebrow">{verdict.eyebrow}</p>
          <h1>{verdict.headline}</h1>
          <p className="verdict-detail">{verdict.detail}</p>
        </div>
        <ul className="services" aria-label="Рабочие сервисы сейчас">
          {report.working_operations.map((op) => {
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
      </section>

      {diff && (
        <Notice
          tone={diff.appeared.length > 0 ? "danger" : "ok"}
          title={[
            diff.appeared.length > 0
              ? `Появилось: ${countOf(diff.appeared.length, "путь", "пути", "путей")}`
              : "",
            diff.gone.length > 0
              ? `Исчезло: ${countOf(diff.gone.length, "путь", "пути", "путей")}`
              : "",
          ]
            .filter(Boolean)
            .join(". ")}
          onClose={store.dismissDiff}
          live="status"
          actions={
            <button type="button" className="btn" onClick={() => open("compare")}>
              Сравнить до и после
            </button>
          }
        />
      )}

      <AttentionList
        items={report.attention_items ?? []}
        canOperate={canOperate}
        onConfirmed={() => void store.refresh()}
        onRefused={onRefused}
        collapsed
      />

      <div className="main-grid">
        <section className={`panel ${conditionalMode ? "tentative" : ""}`} aria-label="Пути до базы">
          {(paths.length > 0 || conditional.length > 0) && (
            <div className="path-bar">
              <div className="path-tabs" role="group" aria-label="Выбор пути">
                {paths.map((path) => (
                  <button
                    key={path.id}
                    type="button"
                    className={`path-tab ${highlighted.has(path.id) ? "path-tab-hit" : ""}`}
                    aria-pressed={path.id === selected?.id}
                    onClick={() => setSelectedId(path.id)}
                  >
                    {conditionalMode ? "Условный путь" : "Путь"} {numberOf(path)}
                    <small>{stepsCount(path)}</small>
                    {appeared.has(path.id) && <Tag tone="danger">новый</Tag>}
                  </button>
                ))}
              </div>
              {confirmed.length > 0 && conditional.length > 0 && (
                <button
                  type="button"
                  className="btn btn-quiet"
                  onClick={() => setShowConditional((v) => !v)}
                >
                  {conditionalMode
                    ? `К подтверждённым (${confirmed.length})`
                    : `Условные (${conditional.length})`}
                </button>
              )}
              {paths.length > 0 && (
                <button
                  type="button"
                  className="btn btn-quiet"
                  onClick={() => setAsTable((v) => !v)}
                >
                  {asTable ? (
                    <Waypoints size={17} aria-hidden="true" />
                  ) : (
                    <Table2 size={17} aria-hidden="true" />
                  )}
                  {asTable ? "Схема" : "Таблица"}
                </button>
              )}
            </div>
          )}

          {asTable && paths.length > 0 ? (
            <PathTable
              paths={paths}
              selectedId={selected?.id ?? null}
              onSelect={setSelectedId}
              store={store}
            />
          ) : (
            <StandDiagram
              lab={lab}
              names={names}
              paths={paths}
              selected={selected}
              coverage={lab.live?.node_coverage ?? report.snapshot.node_coverage}
              minHeight={paths.length > 0 ? 270 : 340}
            />
          )}

          {selected && (
            <div className="path-story">
              <div className="path-story-head">
                <h2>
                  {conditionalMode ? "Условный путь" : "Путь"} {numberOf(selected)}.{" "}
                  {pathTitle(selected, names)}
                </h2>
                {selected.uses_simulation && <Tag tone="warn">имитация</Tag>}
                {selected.uses_manual_fact && <Tag tone="accent">данные от человека</Tag>}
                <button type="button" className="btn btn-quiet" onClick={() => setShowEvidence(true)}>
                  <FileSearch size={17} aria-hidden="true" />
                  На чём основано
                </button>
              </div>
              {conditionalMode && selected.missing_confirmations.length > 0 && (
                <p className="missing">{selected.missing_confirmations.join("; ")}</p>
              )}
              <PathSteps path={selected} names={names} />
            </div>
          )}
        </section>

        <aside className="panel panel-action" aria-label="Что делать">
          <ActionPanel
            report={report}
            store={store}
            effects={effects}
            open={open}
            onHover={setHoveredMeasure}
            hasPaths={confirmed.length > 0}
          />
        </aside>
      </div>

      {showEvidence && selected && (
        <EvidenceDialog
          path={selected}
          facts={report.snapshot.facts}
          lab={lab}
          onClose={() => setShowEvidence(false)}
        />
      )}
    </div>
  );
}

interface ActionPanelProps {
  report: Report;
  store: LabStore;
  effects: Map<string, string[]>;
  open: (view: ViewId) => void;
  onHover: (measureId: string | null) => void;
  hasPaths: boolean;
}

function ActionPanel({ report, store, effects, open, onHover, hasPaths }: ActionPanelProps) {
  const { lab } = store;
  const plan = report.recommended_plan;
  const { summary } = report;

  if (summary.verdict === "incomplete_check") {
    return (
      <Advice title="Сначала верните данные">
        <ul className="plain-list">
          {report.snapshot.missing_reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
        <p>
          Без полного ответа всех {report.snapshot.expected_nodes_count} узлов нельзя сказать ни
          «пути есть все», ни «путей нет». Проверьте, что узел запущен и его агент отправляет отчёты.
        </p>
        {summary.last_complete_at && (
          <p className="muted">
            Последняя полная проверка: {formatDateTime(summary.last_complete_at)}.
          </p>
        )}
      </Advice>
    );
  }

  const broken = report.working_operations.filter(
    (op) => op.status === "failed" || op.status === "baseline_failed"
  );
  if (!hasPaths && broken.length > 0) {
    return (
      <Advice title="Сначала верните сервис">
        {broken.map((op) => (
          <div key={op.operation_id}>
            <h3>{operationName(op.operation_id, lab)}</h3>
            {op.error && <p>{humanize(op.error, lab)}</p>}
            {op.recovery_hint && <p className="muted">{humanize(op.recovery_hint, lab)}</p>}
          </div>
        ))}
      </Advice>
    );
  }

  if (!hasPaths) {
    const unresolved = report.conditional_paths.length > 0;
    return (
      <Advice title={unresolved ? "Подтвердите или опровергните" : "Правки не нужны"}>
        <p>
          {unresolved
            ? "Для вывода не хватает сведений, которых агент не видит. Внесите их на вкладке «Факты»."
            : "Экран сам покажет новый путь, если на стенде что-то изменится."}
        </p>
        <button
          type="button"
          className="btn btn-primary btn-wide"
          onClick={() => open(unresolved ? "facts" : "compare")}
        >
          {unresolved ? "Внести сведения" : "Сравнить до и после"}
          <ArrowRight size={18} aria-hidden="true" />
        </button>
        {!unresolved && (
          <button type="button" className="btn btn-wide" onClick={() => open("round")}>
            Проверить нас: раунд жюри
          </button>
        )}
      </Advice>
    );
  }

  if (!plan || plan.measures.length === 0) {
    return (
      <Advice title="Безопасного плана нет">
        <p>{plan?.conflict_explanation ?? "Сервер не нашёл правок, которые закроют пути."}</p>
        <button type="button" className="btn btn-primary btn-wide" onClick={() => open("plan")}>
          Посмотреть, что рассмотрено
          <ArrowRight size={18} aria-hidden="true" />
        </button>
      </Advice>
    );
  }

  const numbers = new Map(report.confirmed_paths.map((p, i) => [p.id, p.display_index ?? i + 1]));
  const { forecast } = plan;
  return (
    <Advice title="Что сделать">
      <ol className="todo">
        {plan.measures.map((measure, i) => {
          const closes = (effects.get(measure.id) ?? [])
            .map((id) => numbers.get(id))
            .filter((n): n is number => n !== undefined)
            .sort((a, b) => a - b);
          return (
            <li
              key={measure.id}
              className={i === 0 ? "todo-first" : ""}
              onMouseEnter={() => onHover(measure.id)}
              onMouseLeave={() => onHover(null)}
            >
              <span className="todo-order">{i === 0 ? "Сначала" : "Затем"}</span>
              <strong>{measureTitle(measure)}</strong>
              {closes.length > 0 && (
                <span>
                  Закрывает {closes.length === 1 ? "путь" : "пути"} {joinNumbers(closes)}
                </span>
              )}
              {measure.needs_owner_approval && (
                <Tag tone="warn">нужно согласие владельца</Tag>
              )}
            </li>
          );
        })}
      </ol>
      <dl className="forecast">
        <div>
          <dt>Путей по расчёту</dt>
          <dd>
            {forecast.baseline_confirmed_count} → {forecast.predicted_confirmed_count}
          </dd>
        </div>
        <div>
          <dt>Рабочие сервисы</dt>
          <dd>{forecast.ops_safe ? "сохранятся" : "пострадают"}</dd>
        </div>
      </dl>
      <button type="button" className="btn btn-primary btn-wide" onClick={() => open("plan")}>
        Открыть команды и доказательство
        <ArrowRight size={18} aria-hidden="true" />
      </button>
      <p className="muted">Правки пока не применены. Приложение само ничего не меняет.</p>
    </Advice>
  );
}

function Advice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <>
      <h2>{title}</h2>
      {children}
    </>
  );
}

function PathTable({
  paths,
  selectedId,
  onSelect,
  store,
}: {
  paths: AttackPath[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  store: LabStore;
}) {
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Путь</th>
            <th scope="col">Как проходит</th>
            <th scope="col" className="num">Шагов</th>
            <th scope="col" className="num">Сложность</th>
          </tr>
        </thead>
        <tbody>
          {paths.map((path, i) => (
            <tr key={path.id} className={path.id === selectedId ? "row-on" : ""}>
              <td>
                <button type="button" className="link-btn" onClick={() => onSelect(path.id)}>
                  Путь {path.display_index ?? i + 1}
                </button>
              </td>
              <td>{pathTitle(path, store.names)}</td>
              <td className="num">{path.actions.length}</td>
              <td className="num">{path.complexity_score}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
