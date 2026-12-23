import { useState } from "react";
import {
  AlertTriangle,
  ClipboardList,
  GitCompare,
  Network,
  Route,
  Timer,
  X,
} from "lucide-react";
import { TopBar } from "./components/TopBar";
import { useLabPolling } from "./hooks/useLabPolling";
import { CompareView } from "./views/CompareView";
import { FactsView } from "./views/FactsView";
import { LabMapView } from "./views/LabMapView";
import { PathsView } from "./views/PathsView";
import { RoundView } from "./views/RoundView";

export type AppViewId = "paths" | "map" | "compare" | "facts" | "round";

interface NavItem {
  id: AppViewId;
  label: string;
}

const NAV_ITEMS: NavItem[] = [
  { id: "paths", label: "Пути" },
  { id: "map", label: "Карта стенда" },
  { id: "compare", label: "До / После" },
  { id: "facts", label: "Факты" },
  { id: "round", label: "Раунд жюри" },
];

function renderNavIcon(id: AppViewId) {
  switch (id) {
    case "paths":
      return <Route size={15} aria-hidden="true" />;
    case "map":
      return <Network size={15} aria-hidden="true" />;
    case "compare":
      return <GitCompare size={15} aria-hidden="true" />;
    case "facts":
      return <ClipboardList size={15} aria-hidden="true" />;
    case "round":
      return <Timer size={15} aria-hidden="true" />;
  }
}

export function App() {
  const [activeView, setActiveView] = useState<AppViewId>("paths");
  const {
    lab,
    report,
    snapshots,
    activeRound,
    selectedGoalId,
    role,
    setRole,
    selectGoal,
    triggerCheck,
    refreshNow,
    isCheckRunning,
    isRefreshingPreviousVisible,
    refreshNotice,
    isStaleByClock,
    snapshotAgeSec,
    nowMs,
    error,
    clearError,
  } = useLabPolling("operator");

  return (
    <div className="app-shell">
      <TopBar
        lab={lab}
        report={report}
        selectedGoalId={selectedGoalId}
        onSelectGoal={selectGoal}
        role={role}
        onChangeRole={setRole}
        onRecheck={() => {
          void triggerCheck();
        }}
        isCheckRunning={isCheckRunning}
        isRefreshingPreviousVisible={isRefreshingPreviousVisible}
        refreshNotice={refreshNotice}
        isStaleByClock={isStaleByClock}
        snapshotAgeSec={snapshotAgeSec}
        activeRound={activeRound}
        nowMs={nowMs}
        onOpenRoundTab={() => setActiveView("round")}
      />

      <nav className="nav-tabs" aria-label="Основные представления">
        <div className="nav-tabs-list" role="tablist">
          {NAV_ITEMS.map((item) => {
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                className={`nav-tab ${isActive ? "nav-tab-active" : ""}`}
                onClick={() => setActiveView(item.id)}
              >
                {renderNavIcon(item.id)}
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        <div className="nav-meta">
          {lab ? (
            <span>
              Правила <strong className="mono">v{lab.rules_version}</strong> ·
              Автоисправление: <strong>отключено</strong>
            </span>
          ) : (
            <span>Ожидание подключения к API /api/v1…</span>
          )}
        </div>
      </nav>

      <main className="main-content">
        {error && (
          <div className="error-banner" role="alert">
            <div className="error-banner-msg">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>{error}</span>
            </div>
            <div className="topbar-controls">
              <button
                type="button"
                className="secondary-btn"
                onClick={() => {
                  void refreshNow();
                }}
              >
                Повторить
              </button>
              <button
                type="button"
                className="secondary-btn"
                onClick={clearError}
                aria-label="Скрыть сообщение об ошибке"
              >
                <X size={13} aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {activeView === "paths" && (
          <PathsView
            report={report}
            role={role}
            isRefreshing={isRefreshingPreviousVisible}
            isStaleByClock={isStaleByClock}
            onRecheck={() => {
              void triggerCheck();
            }}
          />
        )}

        {activeView === "map" && (
          <LabMapView
            lab={lab}
            report={report}
            isRefreshing={isRefreshingPreviousVisible}
            isStaleByClock={isStaleByClock}
            onSelectNode={() => {
              // Keep focus on map; user can inspect facts tab if needed
            }}
          />
        )}

        {activeView === "compare" && (
          <CompareView
            snapshots={snapshots}
            role={role}
            onRefreshSnapshots={() => {
              void refreshNow();
            }}
          />
        )}

        {activeView === "facts" && (
          <FactsView
            lab={lab}
            role={role}
            onFactsChanged={() => {
              void refreshNow();
            }}
          />
        )}

        {activeView === "round" && (
          <RoundView
            lab={lab}
            report={report}
            snapshots={snapshots}
            activeRound={activeRound}
            selectedGoalId={selectedGoalId}
            role={role}
            nowMs={nowMs}
            onTriggerCheck={() => {
              void triggerCheck();
            }}
            onRoundUpdated={() => {
              void refreshNow();
            }}
          />
        )}
      </main>
    </div>
  );
}

export default App;
