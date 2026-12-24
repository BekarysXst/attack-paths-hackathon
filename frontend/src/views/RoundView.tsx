import { Check, Flag, Play, RefreshCw, Square } from "lucide-react";
import { ReactNode, useEffect, useState } from "react";
import type { AttackPath, JuryRound, Report } from "../api/types";
import { WeaknessPanel } from "../components/Actions";
import { AttentionList } from "../components/AttentionList";
import { PathList } from "../components/PathList";
import { RoundClock } from "../components/RoundTimer";
import { Verdict } from "../components/Verdict";
import { Dialog, Empty, Notice, SourceTag, Tone } from "../components/ui";
import type { ActionsStore } from "../hooks/useActions";
import { useRoundForecast } from "../hooks/useForesight";
import type { LabStore } from "../hooks/useLab";
import type { RoundController } from "../hooks/useRoundController";
import { formatRoundDuration } from "../lib/duration";
import { countOf, formatTime, shortenIds } from "../lib/format";
import { decideBaseline, displayablePathIds, isCheckedWithoutPath, isRoundActive, waitsForAnswer } from "../lib/round";
import { describeChanges, humanize } from "../lib/words";
import { OnStage } from "../scene/stage";

interface RoundViewProps {
  store: LabStore;
  actions: ActionsStore;
  controller: RoundController;
  canOperate: boolean;
  onRefused: (message: string) => void;
}

export function RoundView({ store, actions, controller, canOperate, onRefused }: RoundViewProps) {
  const { lab, roundReading } = store;
  const [stopping, setStopping] = useState(false);
  const [concludeError, setConcludeError] = useState<string | null>(null);
  // Кнопка «Внести» ниже таймера: когда путь найден, результат должен быть перед глазами.
  const found = (roundReading?.round.new_path_ids.length ?? 0) > 0;
  useEffect(() => {
    if (found) {
      document.querySelector("main.side")?.scrollTo({ top: 0 });
    }
  }, [found]);
  if (!lab) {
    return <Empty title="Раунд станет доступен, когда ответит сервер" />;
  }
  const round = roundReading?.round ?? null;
  const active = isRoundActive(round);
  const weaknesses = canOperate ? <WeaknessPanel actions={actions} /> : null;
  // Пока пути нет, кнопки нужны под рукой; потом главное место занимает найденный путь.
  const checked = round !== null && isCheckedWithoutPath(round);
  const asking = checked && round !== null && waitsForAnswer(round);
  const conclude = async () => {
    setConcludeError(await controller.stop("Изменение проверено, новых путей нет", true));
  };
  const waiting = round?.status === "running" && round.new_path_ids.length === 0;

  return (
    <div className="screen">
      {controller.error && (
        <Notice tone="danger" title={controller.error} live="alert" />
      )}
      {!roundReading || !round ? (
        <Intro
          controller={controller}
          canOperate={canOperate}
          limitMs={lab.timing.jury_round_limit_ms}
          baselineReady={decideBaseline(store.report, store.freshness.trusted) === "use_current"}
          silent={store.freshness.kind === "nodes_silent" ? store.freshness.detail : null}
        />
      ) : (
        <>
          <section
            className={`verdict round-side verdict-${asking ? "warn" : checked ? "ok" : roundTone(round)}`}
            aria-label="Время раунда"
          >
            <RoundState round={round} checked={checked} />
            <RoundClock reading={roundReading} />
            {!active && <RoundResult round={round} remaining={store.report?.confirmed_paths.length ?? 0} />}
            {checked && canOperate && (
              <button type="button" className="btn btn-light btn-big btn-wide" onClick={() => void conclude()}>
                <Check size={18} aria-hidden="true" />
                {asking ? "Закончить без ответа" : "Закончить раунд с этим итогом"}
              </button>
            )}
            {checked && concludeError && <p role="alert">{concludeError}</p>}
            {active && !checked && canOperate && (
              <button type="button" className="btn btn-light btn-wide" onClick={() => setStopping(true)}>
                <Square size={16} aria-hidden="true" />
                Остановить раунд
              </button>
            )}
            {!active && canOperate && (
              <StartButton controller={controller} label="Начать новый раунд" />
            )}
          </section>
          {active && round.status === "running" && (
            <AttentionList
              items={store.report?.attention_items ?? []}
              canOperate={canOperate}
              onConfirmed={() => void store.refresh()}
              onRefused={onRefused}
            />
          )}
          <RoundPath
            round={round}
            checked={checked}
            report={controller.report}
            store={store}
            controls={waiting ? weaknesses : null}
          />
          <section className="panel">
            <Changes round={round} store={store} />
          </section>
          {!waiting && weaknesses}
        </>
      )}
      {stopping && round && (
        <StopDialog
          onClose={() => setStopping(false)}
          onStop={(reason) => controller.stop(reason)}
        />
      )}
    </div>
  );
}

function StartButton({ controller, label }: { controller: RoundController; label: string }) {
  const busy = controller.preparing !== null;
  return (
    <button
      type="button"
      className="btn btn-light btn-big btn-wide"
      disabled={busy}
      onClick={() => void controller.start()}
    >
      {busy ? (
        <RefreshCw size={20} className="spin" aria-hidden="true" />
      ) : (
        <Play size={20} aria-hidden="true" />
      )}
      {busy ? `${controller.preparing}…` : label}
    </button>
  );
}

function Intro({
  controller,
  canOperate,
  limitMs,
  baselineReady,
  silent,
}: {
  controller: RoundController;
  canOperate: boolean;
  limitMs: number;
  baselineReady: boolean;
  /** Кто из узлов молчит: без всех шести сервер раунд не начнёт. */
  silent: string | null;
}) {
  return (
    <>
      <Verdict
        tone="accent"
        eyebrow={
          <span className="with-icon">
            <Flag size={18} aria-hidden="true" />
            Раунд жюри
          </span>
        }
        headline="Жюри меняет стенд, мы находим новый путь"
        detail={`На поиск есть ${Math.round(limitMs / 1000)} секунд. Отсчёт идёт с изменения стенда и останавливается, когда новый путь появился на этом экране.`}
      >
        <div className="intro">
      {canOperate ? (
        <>
          <StartButton controller={controller} label="Начать раунд" />
          <p>
            {baselineReady
              ? "Исходное состояние свежее, можно начинать."
              : silent
                ? `Раунд начнётся, когда ответят все узлы. ${silent}`
                : "Исходное состояние не свежее: сначала сами снимем новое, это несколько секунд."}
          </p>
        </>
      ) : (
        <p>Раунд запускает оператор. Здесь вы увидите его ход.</p>
      )}
        </div>
      </Verdict>
      <section className="panel">
        <h2>Как это проходит</h2>
        <ol className="intro-steps">
          <li>
            <span className="step-mark step-mark-plan">1</span>
            <span>Нажмите «Начать раунд». Пока стенд не изменился, время стоит.</span>
          </li>
          <li>
            <span className="step-mark step-mark-plan">2</span>
            <span>
              Жюри меняет стенд: кладёт ключ, открывает порт, заводит учётную запись. Готовые
              изменения можно внести кнопкой.
            </span>
          </li>
          <li>
            <span className="step-mark step-mark-plan">3</span>
            <span>
              Изменение и новый путь появятся здесь сами. Если изменение базу не открывает, экран
              скажет и об этом.
            </span>
          </li>
        </ol>
      </section>
    </>
  );
}

function roundTone(round: JuryRound): Tone {
  switch (round.status) {
    case "completed_within_limit":
    case "completed_no_path":
      return "ok";
    case "completed_over_limit":
    case "cancelled":
      return "warn";
    case "failed":
    case "awaiting_render":
      return "danger";
    default:
      return "accent";
  }
}

function RoundState({ round, checked }: { round: JuryRound; checked: boolean }) {
  const states: Record<JuryRound["status"], string> = {
    running: (round.changes?.length ?? 0) > 0 ? "Изменение замечено" : "Ждём изменения на стенде",
    awaiting_render: "Новый путь найден, выводим на экран",
    completed_within_limit: "Новый путь показан вовремя",
    completed_over_limit: "Новый путь показан, но дольше лимита",
    completed_no_path: "Новых путей нет",
    cancelled: "Раунд остановлен без результата",
    failed: "Раунд сорвался",
  };
  return (
    <h1 className="round-state" aria-live="assertive">
      {checked
        ? waitsForAnswer(round)
          ? "Нужен ответ человека"
          : "Проверено: новых путей нет"
        : states[round.status]}
    </h1>
  );
}

function RoundResult({ round, remaining }: { round: JuryRound; remaining: number }) {
  if (round.status === "completed_no_path") {
    return (
      <p>
        {round.verdict_text}.{" "}
        {remaining > 0
          ? `Прежние пути остались: ${remaining}.`
          : "База по-прежнему закрыта."}
      </p>
    );
  }
  if (round.status === "cancelled") {
    return <p>Причина: {round.stop_reason || "не указана"}. В зачёт не идёт.</p>;
  }
  if (round.duration_ms === null) {
    return null;
  }
  const result = formatRoundDuration(round.duration_ms, round.within_limit, round.limit_ms);
  return (
    <p>
      От изменения до показа: <strong>{result.secondsText}</strong> при лимите {result.limitSecondsText}.{" "}
      {result.verdictLabel}.
    </p>
  );
}

function Changes({ round, store }: { round: JuryRound; store: LabStore }) {
  const lines = describeChanges(round.changes ?? [], store.names);
  return (
    <div className="changes" aria-live="polite">
      <h2>Что изменилось на стенде</h2>
      {lines.length === 0 && (
        <p className="muted">
          {isRoundActive(round)
            ? "Пока ничего. Узлы присылают отчёты каждые несколько секунд."
            : "Изменений не записано."}
        </p>
      )}
      <ul className="plain-list">
        {lines.map((line) => (
          <li key={line.key}>
            <strong>
              {line.sentence}
              {line.count > 1 && ` (${line.count})`}
            </strong>
            <span className="muted">{line.details[0]}</span>
            <span>
              <SourceTag source={line.source} />
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function RoundPath({
  round,
  checked,
  report,
  store,
  controls,
}: {
  round: JuryRound;
  checked: boolean;
  report: Report | null;
  store: LabStore;
  controls: ReactNode;
}) {
  const { lab, names } = store;
  const [selectedId, setSelectedId] = useState<string | null | undefined>(undefined);
  if (!lab) {
    return null;
  }
  const ids = new Set(displayablePathIds(round, report));
  const paths: AttackPath[] = (report?.confirmed_paths ?? []).filter((p) => ids.has(p.id));

  if (paths.length === 0) {
    return (
      <>
        <NoPathYet round={round} checked={checked} store={store} />
        {controls}
        <OnStage
          paths={[]}
          selectedId={null}
          coverage={lab.live?.node_coverage ?? []}
          mode="idle"
        />
      </>
    );
  }

  const numberOf = (path: AttackPath) => paths.indexOf(path) + 1;
  // Единственный путь раскрываем сразу; среди нескольких выбирает человек.
  const shownId = selectedId === undefined && paths.length === 1 ? paths[0].id : (selectedId ?? null);
  return (
    <section className="panel new-paths">
      <h2 className="new-path-title">
        {paths.length === 1
          ? "Новый путь до базы"
          : `До базы открылось ${countOf(paths.length, "новый путь", "новых пути", "новых путей")}`}
      </h2>
      <PathList
        paths={paths}
        names={names}
        selectedId={shownId}
        onSelect={setSelectedId}
        numberOf={numberOf}
        rowProps={(path) => ({ "data-round-path-id": path.id })}
      />
      <OnStage
        round
        paths={paths}
        selectedId={shownId}
        coverage={lab.live?.node_coverage ?? []}
        mode="open"
        numberOf={numberOf}
        onSelect={setSelectedId}
      />
      <Foreseen round={round} />
      {round.detected_at && (
        <p className="muted">
          Найден сервером в {formatTime(round.detected_at)}
          {round.shown_at && `, показан на экране в ${formatTime(round.shown_at)}`}.
        </p>
      )}
    </section>
  );
}

/** Список опасных изменений составлен по снимку, сделанному до раунда: подогнать его нельзя. */
function Foreseen({ round }: { round: JuryRound }) {
  const forecast = useRoundForecast(round.id, round.detected_snapshot_id);
  if (!forecast) {
    return null;
  }
  if (!forecast.title) {
    return (
      <p className="muted">
        В прогнозе одиночных изменений такого пути не было. Его нашёл обычный поиск.
      </p>
    );
  }
  return (
    <Notice tone="accent" title="Этот путь был в нашем прогнозе ещё до раунда">
      «{shortenIds(forecast.title)}»: одно из {forecast.opening_count} опасных изменений среди{" "}
      {forecast.checked_count} проверенных.
    </Notice>
  );
}

function NoPathYet({ round, checked, store }: { round: JuryRound; checked: boolean; store: LabStore }) {
  if (round.status === "awaiting_render") {
    return <Notice tone="danger" title="Сервер нашёл новый путь. Загружаем его на экран…" live="status" />;
  }
  if (checked && waitsForAnswer(round)) {
    return (
      <Notice tone="warn" title="Подтверждённых новых путей нет, но остался вопрос" live="status">
        Если ответ «да», нажмите подходящую кнопку выше, и путь появится сам. Если «нет», закончите
        раунд без ответа.
      </Notice>
    );
  }
  if (checked || round.status === "completed_no_path") {
    return (
      <Notice tone="ok" title="Изменение проверено, базу оно не открывает" live="status">
        Чтобы открылся путь, должно сойтись всё сразу: дорога по сети, служба, которая принимает
        вход, и подходящий ключ или пароль. После этого изменения чего-то из этого не хватает.
        {checked && " Можно менять стенд дальше: раунд ещё идёт."}
      </Notice>
    );
  }
  if (!isRoundActive(round)) {
    return <Notice tone="neutral" title="Новых путей в этом раунде не показано" />;
  }
  if ((round.changes?.length ?? 0) === 0) {
    return (
      <Notice tone="accent" title="Стенд пока не изменился">
        Новый путь появится на этой схеме.
      </Notice>
    );
  }
  const conditional = round.new_conditional_path_ids?.length ?? 0;
  const missing = (store.report?.conditional_paths ?? [])
    .filter((p) => round.new_conditional_path_ids?.includes(p.id))
    .flatMap((p) => p.missing_confirmations);
  return (
    <Notice tone="warn" title="Изменение есть, нового пути до базы пока нет" live="status">
      {conditional > 0 ? (
        <>
          Почти готовы: {countOf(conditional, "путь", "пути", "путей")}. Не хватает подтверждения
          {missing.length > 0 && `: ${humanize([...new Set(missing)].join("; "), store.lab)}`}.
        </>
      ) : (
        <>
          Путь засчитывается, когда сходится всё сразу: до службы можно дойти по сети, она
          принимает вход, и у нарушителя есть подходящий ключ или пароль. Сейчас чего-то из этого не
          хватает. Продолжаем следить.
        </>
      )}
    </Notice>
  );
}

function StopDialog({
  onClose,
  onStop,
}: {
  onClose: () => void;
  onStop: (reason: string) => Promise<string | null>;
}) {
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  return (
    <Dialog title="Остановить раунд?" onClose={onClose}>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          void onStop(reason.trim()).then((message) => {
            setError(message);
            if (!message) {
              onClose();
            }
          });
        }}
      >
        <p>Раунд закончится без результата, причина останется в журнале.</p>
        <div className="templates">
          {["Изменение не относится к базе", "Жюри отменило изменение", "Сбой на стенде"].map((text) => (
            <button key={text} type="button" className="btn" onClick={() => setReason(text)}>
              {text}
            </button>
          ))}
        </div>
        <label>
          Причина
          <input
            className="input"
            value={reason}
            autoFocus
            minLength={3}
            maxLength={300}
            required
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        {error && (
          <p className="field-error" role="alert">
            {error}
          </p>
        )}
        <div className="form-actions">
          <button type="submit" className="btn btn-primary" disabled={reason.trim().length < 3}>
            Остановить
          </button>
          <button type="button" className="btn" onClick={onClose}>
            Продолжить раунд
          </button>
        </div>
      </form>
    </Dialog>
  );
}
