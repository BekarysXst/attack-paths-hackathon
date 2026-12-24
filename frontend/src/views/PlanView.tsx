import { Ban, Play, RefreshCw, Undo2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api, ApiError, describeError } from "../api/client";
import type { AttackPath, Fact, RemediationMeasureSpec, RemediationPlan, Report } from "../api/types";
import { ActionJournal, RunMeasuresDialog } from "../components/Actions";
import { Dock } from "../components/Dock";
import { PathList } from "../components/PathList";
import { Command, Empty, Notice, Tag, ToneIcon } from "../components/ui";
import { Verdict } from "../components/Verdict";
import type { ViewId } from "../App";
import type { ActionsStore } from "../hooks/useActions";
import type { LabStore } from "../hooks/useLab";
import { usePreview, useSoloEffects } from "../hooks/usePreview";
import { runnableMeasures } from "../lib/actions";
import { savedAuthor } from "../lib/author";
import { countOf, joinNumbers, plural } from "../lib/format";
import { factsToRevoke } from "../lib/planFacts";
import { describeVerdict } from "../lib/verdict";
import {
  humanize,
  manualInstruction,
  measuresById,
  measureTitle,
  operationName,
  pathTitleInline,
  rejectedMeasures,
} from "../lib/words";
import { OnStage } from "../scene/stage";

interface PlanViewProps {
  store: LabStore;
  actions: ActionsStore;
  canOperate: boolean;
  onRefused: (message: string) => void;
  open: (view: ViewId) => void;
}

export function PlanView({ store, actions, canOperate, onRefused, open }: PlanViewProps) {
  const { lab, report } = store;
  const recommended = report?.recommended_plan?.selected_measure_ids ?? [];
  const recommendedKey = recommended.join("|");
  const [toRun, setToRun] = useState<RemediationMeasureSpec[] | null>(null);
  const [chosen, setChosen] = useState<string[] | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  useEffect(() => {
    setChosen(null);
    setSelectedId(null);
  }, [report?.snapshot_id, recommendedKey]);

  const effects = useSoloEffects(report?.snapshot_id ?? null, recommended);
  const preview = usePreview(chosen ? (report?.snapshot_id ?? null) : null, chosen ?? []);

  if (!lab || !report) {
    return <Empty title="План появится после первой проверки" />;
  }
  const plan = report.recommended_plan;
  const numbers = new Map(report.confirmed_paths.map((p, i) => [p.id, p.display_index ?? i + 1]));
  const rejected = rejectedMeasures(report, lab);
  const rejectedIds = new Set(rejected.map((r) => r.measure.id));
  const options = [...measuresById(report).values()].filter((m) => !rejectedIds.has(m.id));
  const current = chosen ?? recommended;
  const runnable = runnableMeasures(plan?.measures ?? []);
  const manualCount = (plan?.measures.length ?? 0) - runnable.length;
  const canRun = actions.enabled && canOperate && !plan?.stale;
  const toggle = (id: string) => {
    setSelectedId(null);
    setChosen(current.includes(id) ? current.filter((x) => x !== id) : [...current, id]);
  };

  // На сцене то же, что в расчёте: щиты выбранных правок и пути, которые при них останутся.
  const known = report.confirmed_paths;
  // Пока расчёта нет или он не удался, показываем известные пути: обещать нечего.
  const counted = !chosen || chosen.length === 0 || preview.data !== null;
  const residual = !chosen
    ? current.length > 0
      ? []
      : known
    : chosen.length === 0
      ? known
      : (preview.data?.residual_paths ?? known);
  const verdict = describeVerdict(report, store.freshness, lab);
  const surfaced = new Set(preview.data?.forecast.newly_introduced_path_ids ?? []);
  const residualIds = new Set(residual.map((p) => p.id));
  const numberOf = (path: AttackPath) =>
    numbers.get(path.id) ?? known.length + 1 + residual.filter((p) => !numbers.has(p.id)).indexOf(path);
  const shields = (counted ? current : []).flatMap((id) => {
    const measure = measuresById(report).get(id);
    return measure ? [{ id, node: measure.target_node }] : [];
  });
  const count = plan?.measures.length ?? 0;

  return (
    <div className="screen">
      <Verdict
        tone={count > 0 ? "accent" : verdict.tone}
        eyebrow={
          report.snapshot.completeness === "complete"
            ? "План исправлений"
            : `Предварительно, данные неполные. ${store.freshness.kind === "nodes_silent" ? store.freshness.detail : ""}`
        }
        headline={
          count > 0
            ? `Базу ${plural(count, "закроет", "закроют", "закроют")} ${countOf(count, "правка", "правки", "правок")}`
            : known.length > 0
              ? "Безопасного плана нет"
              : verdict.tone === "ok"
                ? "Исправлять нечего"
                : "Плана пока нет"
        }
        detail={
          count > 0
            ? "Без вашего решения ничего не выполняется. После правок стенд проверится заново."
            : verdict.tone === "ok"
              ? "Подтверждённых путей до базы нет."
              : `${verdict.eyebrow}. ${verdict.headline}.`
        }
      >
        {actions.enabled && runnable.length > 0 && (
          <div className="run-bar">
            {canOperate ? (
              <button
                type="button"
                className="btn btn-light btn-big btn-wide"
                disabled={!canRun || actions.busy}
                onClick={() => setToRun(runnable)}
              >
                {actions.busy ? (
                  <RefreshCw size={20} className="spin" aria-hidden="true" />
                ) : (
                  <Play size={20} aria-hidden="true" />
                )}
                Выполнить план на стенде
              </button>
            ) : (
              <p>Выполнить план кнопкой может оператор: роль меняется справа вверху.</p>
            )}
            {canOperate && manualCount > 0 && (
              <p>
                {`Кнопка выполнит ${countOf(runnable.length, "правку", "правки", "правок")}, остальное делается вручную.`}
              </p>
            )}
          </div>
        )}
      </Verdict>

      {actions.running && (
        <Notice tone="accent" title={`Выполняется: ${actions.running.title}`} live="status">
          Узлы: {actions.running.node_ids.join(", ")}.
        </Notice>
      )}

      {plan?.stale && (
        <Notice tone="warn" title="План устарел">
          {plan.stale_reason ?? "Исходные данные изменились, дождитесь новой проверки."}
        </Notice>
      )}

        <section aria-label="Рекомендованные правки">
          {plan && plan.measures.length > 0 ? (
            <ol className="measures">
              {plan.measures.map((measure, i) => (
                <MeasureCard
                  key={measure.id}
                  measure={measure}
                  order={i + 1}
                  closes={(effects.get(measure.id) ?? [])
                    .map((id) => numbers.get(id))
                    .filter((n): n is number => n !== undefined)
                    .sort((a, b) => a - b)}
                  store={store}
                  canOperate={canOperate}
                  onRefused={onRefused}
                  onRun={
                    canRun && plan.measures.length > 1 && runnable.includes(measure)
                      ? () => setToRun([measure])
                      : null
                  }
                  byButton={canRun && runnable.includes(measure)}
                  busy={actions.busy}
                />
              ))}
            </ol>
          ) : (
            <div className="panel">
              <Empty
                title={
                  report.confirmed_paths.length === 0
                    ? "Подтверждённых путей нет"
                    : "Плана, который не ломает сервисы, не найдено"
                }
              >
                {plan?.conflict_explanation && <p>{humanize(plan.conflict_explanation, lab)}</p>}
                {report.confirmed_paths.length === 0 && (
                  <button type="button" className="btn btn-primary btn-big" onClick={() => open("compare")}>
                    Сравнить до и после
                  </button>
                )}
              </Empty>
            </div>
          )}
        </section>

      {toRun && (
        <RunMeasuresDialog
          measures={toRun}
          snapshotId={report.snapshot_id}
          inPlan={toRun.every((m) => recommended.includes(m.id))}
          actions={actions}
          onClose={() => setToRun(null)}
        />
      )}

      {report.confirmed_paths.length > 0 && (
        <section id="whatif" className="panel" aria-label="Свой набор правок">
          <div className="section-head">
            <div>
              <h2>А если выбрать другие правки?</h2>
              <p className="muted">
                Отметьте свой набор: сервер пересчитает пути на копии модели. На стенде ничего не
                изменится.
              </p>
            </div>
            {chosen && (
              <button type="button" className="btn" onClick={() => setChosen(null)}>
                <Undo2 size={17} aria-hidden="true" />
                Вернуть рекомендованный
              </button>
            )}
          </div>
          <div className="whatif">
            <fieldset>
              <legend className="visually-hidden">Набор правок</legend>
              {options.map((measure) => (
                <label key={measure.id} className="check">
                  <input
                    type="checkbox"
                    checked={current.includes(measure.id)}
                    onChange={() => toggle(measure.id)}
                  />
                  <span>
                    {measureTitle(measure)}{" "}
                    {recommended.includes(measure.id) && <Tag tone="accent">в плане</Tag>}
                    {measure.needs_owner_approval && <Tag tone="warn">не согласована</Tag>}
                  </span>
                </label>
              ))}
            </fieldset>
            <div className="whatif-result" aria-live="polite">
              {!chosen && (
                <p className="muted">
                  Сейчас отмечен рекомендованный план. Измените набор, чтобы увидеть, что останется.
                </p>
              )}
              {chosen && chosen.length === 0 && <p>Без правок останутся все найденные пути.</p>}
              {preview.error && (
                <Notice tone="danger" title="Сервер не посчитал этот набор">
                  {preview.error}
                </Notice>
              )}
              {chosen && chosen.length > 0 && preview.data && (
                <WhatIf
                  data={preview.data}
                  loading={preview.loading}
                  store={store}
                  numberOf={numberOf}
                  selectedId={selectedId}
                  onSelect={setSelectedId}
                />
              )}
            </div>
          </div>
        </section>
      )}
      {plan && report.confirmed_paths.length > 0 && <Proof plan={plan} report={report} store={store} />}

      {rejected.length > 0 && (
        <section className="panel">
          <h2>Рассмотрели и отклонили</h2>
          <ul className="rejected">
            {rejected.map(({ measure, why }) => (
              <li key={measure.id}>
                <Ban size={18} className="tone-icon-danger" aria-hidden="true" />
                <div>
                  <strong>{measureTitle(measure)}</strong>
                  <span>Нельзя: {why}.</span>
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}
      <ActionJournal actions={actions} canOperate={canOperate} />

      <OnStage
        paths={residual}
        selectedId={selectedId}
        coverage={lab.live?.node_coverage ?? report.snapshot.node_coverage}
        mode={
          residual.length > 0
            ? "open"
            : known.length > 0
              ? "idle"
              : verdict.tone === "ok"
                ? "closed"
                : "warn"
        }
        cut={known.filter((p) => !residualIds.has(p.id))}
        shields={shields}
        freshIds={[...surfaced]}
        numberOf={numberOf}
        onSelect={setSelectedId}
      />
      {known.length > 0 && counted && !preview.loading && !preview.error && (
        <Dock>
          <p className="caption">
            <small>{chosen ? "Расчёт для вашего набора" : "Расчёт, на стенде пока ничего не менялось"}</small>
            {residual.length === 0
              ? "Путей до базы не останется"
              : `Останется ${countOf(preview.data?.forecast.predicted_confirmed_count ?? residual.length, "путь", "пути", "путей")}`}
          </p>
        </Dock>
      )}
    </div>
  );
}

interface WhatIfProps {
  data: NonNullable<ReturnType<typeof usePreview>["data"]>;
  loading: boolean;
  store: LabStore;
  numberOf: (path: AttackPath) => number;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
}

function WhatIf({ data, loading, store, numberOf, selectedId, onSelect }: WhatIfProps) {
  const { lab, names } = store;
  const { forecast } = data;
  const residual = data.residual_paths ?? [];
  const surfaced = new Set(forecast.newly_introduced_path_ids);
  // Раньше скрытые обходы важнее уже известных путей: их человек ещё не видел.
  const ordered = useMemo(
    () => [...residual].sort((a, b) => Number(surfaced.has(b.id)) - Number(surfaced.has(a.id))),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [data]
  );
  const selected: AttackPath | null = ordered[0] ?? null;
  const left = forecast.predicted_confirmed_count;
  const hidden = forecast.newly_introduced_path_ids.length;
  const refusals = [
    ...forecast.breaks_operations.map((id) => `перестанет работать: ${operationName(id, lab)}`),
    ...(forecast.breaks_observability ? ["узел перестанет присылать данные"] : []),
    ...data.rejected_measures.map((r) => humanize(r.reason, lab)),
  ];
  const title =
    left === 0
      ? "По расчёту путей не останется"
      : hidden > 0 && selected
        ? `Останется обход: ${pathTitleInline(selected, names)}`
        : `Останется ${countOf(left, "путь", "пути", "путей")}`;

  return (
    <div className={loading ? "is-loading" : ""}>
      <Notice tone={left === 0 && refusals.length === 0 ? "ok" : "danger"} title={title}>
        {`Было ${forecast.baseline_confirmed_count}, станет ${left}. `}
        {hidden > 0 &&
          `Из них ${countOf(hidden, "обход", "обхода", "обходов")} раньше не было видно за более коротким путём: правки ${plural(hidden, "его", "их", "их")} не создали, а сделали заметными.`}
        {refusals.length > 0 && ` Так делать нельзя: ${refusals.join("; ")}.`}
      </Notice>
      {selected && (
        <>
          <PathList
            paths={ordered}
            names={names}
            selectedId={selectedId}
            onSelect={onSelect}
            numberOf={numberOf}
            badge={(path) => surfaced.has(path.id) && <Tag tone="danger">был скрыт</Tag>}
          />
          {left > ordered.length && (
            <p className="muted">
              Показано {ordered.length} из {left}.
            </p>
          )}
        </>
      )}
    </div>
  );
}

function Proof({ plan, report, store }: { plan: RemediationPlan; report: Report; store: LabStore }) {
  const byId = measuresById(report);
  const checked = plan.checked_subsets_count ?? 0;
  const smaller = plan.proof_table.filter(
    (row) => row.reason === "residual_paths" && row.measure_ids.length < plan.total_measures_count
  );
  const best = smaller.length
    ? Math.min(...smaller.map((row) => row.remaining_paths_count ?? Number.POSITIVE_INFINITY))
    : null;
  const bestRow = smaller.find((row) => row.remaining_paths_count === best);

  const heading: Record<RemediationPlan["optimality_status"], string> = {
    minimal_proven:
      plan.total_measures_count === 1
        ? "Почему хватит одной правки"
        : `Почему меньше ${countOf(plan.total_measures_count, "правки", "правок", "правок")} не хватит`,
    feasible_unproven: "План подходит, но минимальность не доказана",
    infeasible_conflict: "Любой план что-то ломает",
    search_incomplete: "Поиск плана не завершён",
    data_incomplete: "Предварительно: данные неполные",
  };

  return (
    <section className="panel proof">
      <h2>{heading[plan.optimality_status]}</h2>
      {plan.optimality_status === "minimal_proven" ? (
        <>
          <p>
            {checked > 0 && (
              <>
                Сервер проверил на модели{" "}
                <strong>{countOf(checked, "набор", "набора", "наборов")} мер</strong>.{" "}
              </>
            )}
            {plan.total_measures_count === 1
              ? "Без правок путь остаётся, а эта одна закрывает всё."
              : "Ни один набор короче не закрывает все пути."}
          </p>
          {bestRow && best !== null && Number.isFinite(best) && (
            <p>
              Ближайший вариант: «
              {bestRow.measure_ids.map((id) => measureTitle(byId.get(id) ?? fallback(id))).join("» и «")}
              ». После него{" "}
              {best === 1 ? "остаётся 1 путь" : `остаётся ${countOf(best, "путь", "пути", "путей")}`}.
            </p>
          )}
        </>
      ) : plan.optimality_status === "data_incomplete" ? (
        <p>
          План построен по тому, что видно сейчас. Когда ответят все узлы, он может измениться,
          поэтому минимальным мы его не называем.
        </p>
      ) : (
        <p>{plan.conflict_explanation ? humanize(plan.conflict_explanation, store.lab) : plan.optimality_label}</p>
      )}
      {plan.optimality_status === "minimal_proven" && plan.conflict_explanation && (
        <p>{humanize(plan.conflict_explanation, store.lab)}</p>
      )}
      <dl className="forecast">
        <div>
          <dt>Путей по расчёту</dt>
          <dd>
            {plan.forecast.baseline_confirmed_count} → {plan.forecast.predicted_confirmed_count}
          </dd>
        </div>
        <div>
          <dt>Рабочие сервисы</dt>
          <dd>{plan.forecast.ops_safe ? "сохранятся" : "пострадают"}</dd>
        </div>
      </dl>
      <button
        type="button"
        className="btn"
        onClick={() =>
          document.getElementById("whatif")?.scrollIntoView({ block: "start", behavior: "auto" })
        }
      >
        Проверить свой набор правок
      </button>
      {plan.proof_table.length > 0 && (
        <details>
          <summary>
            Показать отклонённые наборы{plan.proof_table_truncated ? " (список сокращён)" : ""}
          </summary>
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Набор</th>
                <th scope="col">Почему не подходит</th>
              </tr>
            </thead>
            <tbody>
              {plan.proof_table.map((row) => (
                <tr key={row.measure_ids.join("+")}>
                  <td className="mono">{row.measure_ids.join(" + ")}</td>
                  <td>
                    {row.reason === "residual_paths"
                      ? `остаётся путей: ${row.remaining_paths_count ?? "?"}`
                      : row.reason === "breaks_operation"
                        ? `ломает: ${row.broken_operations.map((id) => operationName(id, store.lab)).join(", ")}`
                        : "лишает наблюдения за узлом"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </section>
  );
}

const fallback = (id: string) => ({ title: id }) as RemediationMeasureSpec;

function Instruction({ label, text }: { label: string; text: string }) {
  const manual = manualInstruction(text);
  return manual ? (
    <p className="manual-step">
      <Tag tone="warn">делается вручную</Tag> {manual}
    </p>
  ) : (
    <Command label={label} text={text} />
  );
}

/** Второй шаг меры: агент не видит, что доступ убран, поэтому это отмечает человек. */
function RevokeStep({
  fact,
  store,
  canOperate,
  onRefused,
}: {
  fact: Fact;
  store: LabStore;
  canOperate: boolean;
  onRefused: (message: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const revoke = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.revokeFact(fact.id, { reason: "Правка из плана выполнена", author: savedAuthor() });
      await store.refresh();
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
    <Notice tone="accent" title="После команды отметьте, что это сделано">
      <p>
        Агент этого не видит. Сведение внёс человек: «{humanize(fact.subject, store.lab)}». Пока оно
        действует, путь останется на экране.
      </p>
      {canOperate ? (
        <button type="button" className="btn" disabled={busy} onClick={() => void revoke()}>
          {busy ? "Записываем…" : "Сделано, сведение больше не действует"}
        </button>
      ) : (
        <p className="muted">Отметить может оператор.</p>
      )}
      {error && (
        <p className="field-error" role="alert">
          {error}
        </p>
      )}
    </Notice>
  );
}

function MeasureCard({
  measure,
  order,
  closes,
  store,
  canOperate,
  onRefused,
  onRun,
  byButton,
  busy,
}: {
  measure: RemediationMeasureSpec;
  order: number;
  closes: number[];
  store: LabStore;
  canOperate: boolean;
  onRefused: (message: string) => void;
  /** null — отдельно эту правку с экрана не запустить. */
  onRun: (() => void) | null;
  /** Правку выполнит кнопка плана, поэтому команду можно убрать в подробности. */
  byButton: boolean;
  busy: boolean;
}) {
  const breaks = measure.breaks_operations.map((id) => operationName(id, store.lab));
  return (
    <li className="panel measure">
      <header>
        <span className="step-mark step-mark-plan" aria-hidden="true">
          {order}
        </span>
        <div>
          <h2>{measureTitle(measure)}</h2>
          <p>
            {closes.length > 0 && (
              <strong>
                Закрывает {closes.length === 1 ? "путь" : "пути"} {joinNumbers(closes)}.{" "}
              </strong>
            )}
            <span className="with-icon">
              <ToneIcon tone={breaks.length > 0 ? "danger" : "ok"} size={17} />
              {breaks.length > 0
                ? `Перестанет работать: ${breaks.join(", ")}`
                : "Рабочие сервисы не затронет"}
            </span>
          </p>
        </div>
      </header>
      {measure.needs_owner_approval && (
        <Notice tone="warn" title="Владелец ещё не согласовал эту меру">
          Она построена по фактам снимка. Перед выполнением получите согласие: {measure.owner}.
        </Notice>
      )}
      {!byButton && <Instruction label={measureTitle(measure)} text={measure.command_template} />}
      {factsToRevoke(measure, store.report?.snapshot.facts ?? []).map((fact) => (
        <RevokeStep
          key={fact.id}
          fact={fact}
          store={store}
          canOperate={canOperate}
          onRefused={onRefused}
        />
      ))}
      <details>
        <summary>{byButton ? "Команда, риски и откат" : "Риски и откат"}</summary>
        <p>{measure.description}</p>
        {onRun && (
          <button type="button" className="btn" disabled={busy} onClick={onRun}>
            <Play size={17} aria-hidden="true" />
            Только эту правку
          </button>
        )}
        {byButton && <Instruction label={measureTitle(measure)} text={measure.command_template} />}
        <dl className="measure-facts">
          <div>
            <dt>Риск для сервисов</dt>
            <dd>{humanize(measure.service_risk, store.lab)}</dd>
          </div>
          <div>
            <dt>Как убедиться</dt>
            <dd>{humanize(measure.verification_step, store.lab)}</dd>
          </div>
          <div>
            <dt>Кто делает</dt>
            <dd>{measure.owner}</dd>
          </div>
        </dl>
        <h3>Как отменить</h3>
        <Instruction label={`откат: ${measureTitle(measure)}`} text={measure.rollback_command} />
        {measure.preconditions.length > 0 && (
          <>
            <h3>Проверить заранее</h3>
            <ul className="bullets">
              {measure.preconditions.map((text) => (
                <li key={text}>{text}</li>
              ))}
            </ul>
          </>
        )}
      </details>
    </li>
  );
}
