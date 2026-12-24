import { Component, ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { DecoyAlarms, useDecoyAlarms } from "./components/Decoy";
import { OperatorCodeDialog } from "./components/OperatorCodeDialog";
import { RoundStrip } from "./components/RoundTimer";
import { Stage } from "./components/Stage";
import { TopBar } from "./components/TopBar";
import { Notice } from "./components/ui";
import { useActions } from "./hooks/useActions";
import { useIdentity } from "./hooks/useIdentity";
import { useLab } from "./hooks/useLab";
import { useRoundController } from "./hooks/useRoundController";
import { isRoundActive } from "./lib/round";
import { CompareView } from "./views/CompareView";
import { FactsView } from "./views/FactsView";
import { MapView } from "./views/MapView";
import { PathsView } from "./views/PathsView";
import { PlanView } from "./views/PlanView";
import { RoundView } from "./views/RoundView";
import { WhatIfView } from "./views/WhatIfView";

const VIEWS = [
  { id: "paths", label: "Пути" },
  { id: "plan", label: "План" },
  { id: "compare", label: "До и после" },
  { id: "whatif", label: "Что если" },
  { id: "round", label: "Раунд жюри" },
  { id: "facts", label: "Факты", detail: true },
  { id: "map", label: "Карта стенда", detail: true },
] as const;

export type ViewId = (typeof VIEWS)[number]["id"];

function viewFromHash(): ViewId {
  const id = window.location.hash.replace(/^#/, "");
  return VIEWS.find((v) => v.id === id)?.id ?? "paths";
}

/** Вкладка живёт в адресе: её можно обновить или открыть сразу на втором экране. */
function useView(): [ViewId, (view: ViewId) => void] {
  const [view, setView] = useState<ViewId>(viewFromHash);
  useEffect(() => {
    const onHash = () => setView(viewFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const open = useCallback((next: ViewId) => {
    window.location.hash = next;
    setView(next);
  }, []);
  return [view, open];
}

export function App() {
  const [view, open] = useView();
  const refusedRef = useRef<(message: string) => void>(() => undefined);
  const onRefused = useCallback((message: string) => refusedRef.current(message), []);
  const store = useLab(onRefused);
  const identity = useIdentity(store.lab);
  refusedRef.current = identity.onRefused;
  const actions = useActions(onRefused, () => void store.refresh());

  const openRound = useCallback(() => open("round"), [open]);
  const controller = useRoundController(
    store,
    identity.canOperate,
    view === "round",
    openRound,
    onRefused
  );
  const main = useRef<HTMLElement>(null);
  useEffect(() => {
    // Скобки нужны: в новых браузерах scrollTo возвращает промис, а не undefined.
    main.current?.scrollTo(0, 0);
  }, [view]);

  const { roundReading } = store;
  const decoy = useDecoyAlarms(store);
  // «Факты» и «Карта» — справочные листы, остальные экраны лежат поверх общей сцены.
  const sheet = view === "facts" || view === "map";
  return (
    <div className="shell" data-view={view}>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); main.current?.focus(); }}>
        К содержимому
      </a>
      <Stage store={store} view={view} hidden={sheet} alarm={decoy.alarms.length > 0} />
      <TopBar store={store} identity={identity}>
        <nav className="tabs" aria-label="Разделы">
          {VIEWS.map((v) => (
            <a
              key={v.id}
              href={`#${v.id}`}
              className={"detail" in v ? "tab-detail" : undefined}
              aria-current={view === v.id ? "page" : undefined}
            >
              {v.label}
            </a>
          ))}
        </nav>
      </TopBar>
      <div className="alerts">
      {roundReading && isRoundActive(roundReading.round) && view !== "round" && (
        <RoundStrip reading={roundReading} store={store} onOpen={openRound} />
      )}
      <DecoyAlarms store={store} alarms={decoy.alarms} onClose={decoy.close} />
      </div>
      <main id="main" ref={main} tabIndex={-1} className={sheet ? "sheet" : "side"}>
        {identity.notice && (
          <Notice tone="warn" title={identity.notice} onClose={identity.clearNotice} live="alert" />
        )}
        {store.problem && (
          <Notice
            tone="danger"
            title={store.problem}
            onClose={() => store.reportProblem(null)}
            live="alert"
          />
        )}
        <ViewBoundary key={view}>
          {view === "paths" && (
            <PathsView store={store} actions={actions} canOperate={identity.canOperate} onRefused={onRefused} open={open} />
          )}
          {view === "plan" && (
            <PlanView
              store={store}
              actions={actions}
              canOperate={identity.canOperate}
              onRefused={onRefused}
              open={open}
            />
          )}
          {view === "compare" && (
            <CompareView store={store} canOperate={identity.canOperate} open={open} />
          )}
          {view === "whatif" && (
            <WhatIfView
              store={store}
              actions={actions}
              canOperate={identity.canOperate}
              open={open}
            />
          )}
          {view === "round" && (
            <RoundView
              store={store}
              actions={actions}
              controller={controller}
              canOperate={identity.canOperate}
              onRefused={onRefused}
            />
          )}
          {view === "facts" && (
            <FactsView store={store} canOperate={identity.canOperate} onRefused={onRefused} />
          )}
          {view === "map" && <MapView store={store} />}
        </ViewBoundary>
      </main>
      {identity.askingCode && <OperatorCodeDialog identity={identity} />}
    </div>
  );
}

/** Ошибка одной вкладки не должна оставить на проекторе пустой экран. */
class ViewBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    return this.state.failed ? (
      <Notice
        tone="danger"
        title="Раздел не удалось показать"
        actions={
          <button type="button" className="btn" onClick={() => this.setState({ failed: false })}>
            Показать ещё раз
          </button>
        }
      >
        Остальные разделы работают.
      </Notice>
    ) : (
      this.props.children
    );
  }
}
