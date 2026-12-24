import { ArrowRight, FileSearch } from "lucide-react";
import { ReactNode, useEffect, useMemo, useState } from "react";
import type { ViewId } from "../App";
import type { AttackPath, Report } from "../api/types";
import { AttentionList } from "../components/AttentionList";
import { Dock } from "../components/Dock";
import { EvidenceDialog } from "../components/EvidenceDialog";
import { PathList } from "../components/PathList";
import { Empty, Notice, Tag, ToneIcon } from "../components/ui";
import { Verdict } from "../components/Verdict";
import type { ActionsStore } from "../hooks/useActions";
import type { LabStore } from "../hooks/useLab";
import { countOf, formatDateTime } from "../lib/format";
import { describeVerdict } from "../lib/verdict";
import { humanize, operationName, operationStatus } from "../lib/words";
import { OnStage } from "../scene/stage";

interface PathsViewProps {
  store: LabStore;
  actions: ActionsStore;
  canOperate: boolean;
  onRefused: (message: string) => void;
  open: (view: ViewId) => void;
}

export function PathsView({ store, actions, canOperate, onRefused, open }: PathsViewProps) {
  const { lab, report, names, diff, freshness } = store;
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [showEvidence, setShowEvidence] = useState(false);
  const [showConditional, setShowConditional] = useState(false);

  const appeared = useMemo(() => new Set(diff?.appeared.map((p) => p.id) ?? []), [diff]);
  // Новый путь сразу выводим на передний план: это ответ на «что изменилось?».
  useEffect(() => {
    if (diff && diff.appeared.length > 0) {
      setSelectedId(diff.appeared[0].id);
      setShowConditional(false);
    }
  }, [diff]);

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
  const selected = paths.find((p) => p.id === selectedId) ?? null;
  const verdict = describeVerdict(report, freshness, lab);
  const numberOf = (path: AttackPath) => path.display_index ?? paths.indexOf(path) + 1;

  const next =
    verdict.tone === "danger" && confirmed.length > 0 ? (
      <button type="button" className="btn btn-light btn-wide btn-big" onClick={() => open("plan")}>
        {(report.recommended_plan?.measures.length ?? 0) > 0 ? "Закрыть пути" : "Что можно сделать"}
        <ArrowRight size={20} aria-hidden="true" />
      </button>
    ) : verdict.tone === "ok" ? (
      <button type="button" className="btn btn-light btn-wide btn-big" onClick={() => open("whatif")}>
        Что откроет базу снова?
        <ArrowRight size={20} aria-hidden="true" />
      </button>
    ) : null;
  // Щиты стоят на узлах, где правки с экрана действуют прямо сейчас.
  const shields =
    confirmed.length === 0
      ? (actions.data?.items ?? [])
          .filter((i) => i.kind === "measure" && i.status === "done" && !i.undone)
          .flatMap((i) => i.node_ids.map((node) => ({ id: `${i.id}-${node}`, node })))
      : [];
  const gone = confirmed.length === 0 ? (diff?.gone ?? []) : [];

  return (
    <div className="screen">
      <Verdict
        tone={verdict.tone}
        eyebrow={verdict.eyebrow}
        headline={verdict.headline}
        detail={verdict.detail}
      >
        {next}
      </Verdict>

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
        >
          <button type="button" className="link-btn" onClick={() => open("compare")}>
            Сравнить до и после
          </button>
        </Notice>
      )}

      <AttentionList
        items={report.attention_items ?? []}
        canOperate={canOperate}
        onConfirmed={() => void store.refresh()}
        onRefused={onRefused}
        collapsed
      />

      {(paths.length > 0 || conditional.length > 0) && (
        <section className="panel" aria-label="Пути до базы">
          <div className="section-head">
            <h2>{conditionalMode ? "Не хватает подтверждения" : "Как можно пройти"}</h2>
            {confirmed.length > 0 && conditional.length > 0 && (
              <button
                type="button"
                className="btn btn-quiet"
                onClick={() => {
                  setShowConditional((v) => !v);
                  setSelectedId(null);
                }}
              >
                {conditionalMode
                  ? `Подтверждённые (${confirmed.length})`
                  : `Условные (${conditional.length})`}
              </button>
            )}
          </div>
          <PathList
            paths={paths}
            names={names}
            selectedId={selected?.id ?? null}
            onSelect={setSelectedId}
            numberOf={numberOf}
            tentative={conditionalMode}
            badge={(path) => appeared.has(path.id) && <Tag tone="danger">новый</Tag>}
            extra={(path) => (
              <>
                {conditionalMode && path.missing_confirmations.length > 0 && (
                  <p className="missing">{path.missing_confirmations.join("; ")}</p>
                )}
                <div className="path-extra">
                  {path.uses_simulation && <Tag tone="warn">имитация</Tag>}
                  {path.uses_manual_fact && <Tag tone="accent">данные от человека</Tag>}
                  <button type="button" className="btn btn-quiet" onClick={() => setShowEvidence(true)}>
                    <FileSearch size={17} aria-hidden="true" />
                    На чём основано
                  </button>
                </div>
              </>
            )}
          />
          {!conditionalMode && report.confirmed_paths.length < report.summary.found_confirmed_count && (
            <p className="muted">
              Показано {report.confirmed_paths.length} из {report.summary.found_confirmed_count}.
            </p>
          )}
        </section>
      )}

      {confirmed.length === 0 && (
        <section className="panel" aria-label="Что делать">
          <ActionPanel report={report} store={store} open={open} />
        </section>
      )}

      <OnStage
        paths={paths}
        selectedId={selected?.id ?? null}
        coverage={lab.live?.node_coverage ?? report.snapshot.node_coverage}
        mode={verdict.tone === "danger" ? "open" : verdict.tone === "ok" ? "closed" : "warn"}
        tentative={conditionalMode}
        freshIds={[...appeared]}
        cut={gone}
        shields={shields}
        numberOf={numberOf}
        onSelect={setSelectedId}
      />
      <Dock>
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
      </Dock>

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
  open: (view: ViewId) => void;
}

/** Подтверждённых путей нет: говорим, что делать дальше и чему верить. */
function ActionPanel({ report, store, open }: ActionPanelProps) {
  const { lab } = store;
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
  if (broken.length > 0) {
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

  const unresolved = report.conditional_paths.length > 0;
  return (
    <Advice title={unresolved ? "Подтвердите или опровергните" : "Правки не нужны"}>
      <p>
        {unresolved
          ? "Для вывода не хватает сведений, которых агент не видит. Внесите их на вкладке «Факты»."
          : "Экран сам покажет новый путь, если на стенде что-то изменится."}
      </p>
      {unresolved ? (
        <button type="button" className="btn btn-primary btn-wide" onClick={() => open("facts")}>
          Внести сведения
          <ArrowRight size={18} aria-hidden="true" />
        </button>
      ) : (
        <button type="button" className="btn btn-wide" onClick={() => open("compare")}>
          Сравнить до и после
        </button>
      )}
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
