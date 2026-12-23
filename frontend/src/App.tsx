import { useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ClipboardList,
  GitCompare,
  Layers,
  Network,
  Route,
  ShieldAlert,
  ShieldCheck,
  Timer,
  Wrench,
  X,
} from "lucide-react";
import { OperationCheckResult, OverallVerdict } from "./api/types";
import { TopBar } from "./components/TopBar";
import { useLabPolling } from "./hooks/useLabPolling";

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

function getVerdictBadge(
  verdict: OverallVerdict,
  greenAllowed: boolean,
  isStaleByClock: boolean
): { className: string; label: string; isOk: boolean } {
  if (isStaleByClock) {
    return {
      className: "badge-warn",
      label: "Данные устарели",
      isOk: false,
    };
  }
  if (verdict === "no_paths_verified" && greenAllowed) {
    return {
      className: "badge-ok",
      label: "Подтверждено безопасно",
      isOk: true,
    };
  }
  if (
    verdict === "plan_rejected_ops_failed" ||
    verdict === "mgmt_isolation_violated"
  ) {
    return {
      className: "badge-danger",
      label:
        verdict === "mgmt_isolation_violated"
          ? "Нарушена изоляция mgmt"
          : "План не принят",
      isOk: false,
    };
  }
  if (verdict === "incomplete_check") {
    return {
      className: "badge-warn",
      label: "Проверка неполная",
      isOk: false,
    };
  }
  return {
    className: "badge-danger",
    label: "Обнаружены пути",
    isOk: false,
  };
}

function getOpBadge(op: OperationCheckResult): {
  className: string;
  label: string;
} {
  switch (op.status) {
    case "passed":
      return { className: "badge-ok", label: "Работает" };
    case "failed":
      return { className: "badge-danger", label: "Сбой" };
    case "baseline_failed":
      return { className: "badge-danger", label: "Исходный сбой" };
    case "not_run":
      return { className: "badge-neutral", label: "Не проверялась" };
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
    isInitialLoading,
    isCheckRunning,
    isRefreshingPreviousVisible,
    refreshNotice,
    isStaleByClock,
    snapshotAgeSec,
    staleAfterSec,
    nowMs,
    error,
    clearError,
  } = useLabPolling("operator");

  const verdictBadge = report
    ? getVerdictBadge(
        report.summary.verdict,
        report.summary.green_allowed,
        isStaleByClock
      )
    : null;

  const workingOps =
    report?.working_operations ??
    (lab?.working_operations ?? []).map((spec) => ({
      operation_id: spec.id,
      name: spec.name,
      node_id: spec.node_id,
      status: "not_run" as const,
      checked_at: null,
      duration_ms: null,
      details: spec.description,
      error: null,
      recovery_hint: spec.recovery_hint,
    }));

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
          <>
            <section className="verdict-strip" aria-label="Ключевой итог">
              <div className="verdict-text-group">
                <h1>
                  {report
                    ? isStaleByClock
                      ? `Снимок устарел (${snapshotAgeSec ?? staleAfterSec} с > ${staleAfterSec} с) — требуется свежая проверка`
                      : report.summary.headline
                    : isInitialLoading
                      ? "Загрузка сводки стенда…"
                      : "Снимки стенда ещё не сформированы"}
                </h1>
                <p>
                  {report
                    ? isStaleByClock
                      ? `Показан предыдущий результат: ${report.summary.headline}. Зелёный итог снят до получения свежих данных.`
                      : report.summary.subheadline
                    : "Нажмите «Проверить снова» (в роли Оператора), чтобы собрать отчёты узлов и построить пути."}
                </p>
              </div>

              {verdictBadge && (
                <span className={`status-badge ${verdictBadge.className}`}>
                  {verdictBadge.isOk ? (
                    <ShieldCheck size={15} aria-hidden="true" />
                  ) : (
                    <ShieldAlert size={15} aria-hidden="true" />
                  )}
                  <span>{verdictBadge.label}</span>
                </span>
              )}
            </section>

            <div className="paths-layout">
              <section className="panel-card" aria-label="Пути атаки и основания">
                <div className="panel-header">
                  <h2 className="panel-title">
                    <Route size={15} className="accent-icon" aria-hidden="true" />
                    <span>Найденные пути к цели</span>
                  </h2>
                  {report && (
                    <span className="status-badge badge-neutral">
                      <span>
                        Подтверждено: <strong className="mono">{report.summary.found_confirmed_count}</strong> · Условно:{" "}
                        <strong className="mono">{report.summary.found_conditional_count}</strong>
                      </span>
                    </span>
                  )}
                </div>

                <div className="panel-body">
                  {!report ? (
                    <div className="empty-state">
                      <Route size={28} className="muted-icon" aria-hidden="true" />
                      <h2>Нет данных отчёта</h2>
                      <p>
                        После первого снимка здесь отобразится схема путей слева направо с
                        метками совместных условий «И» и таблицей оснований.
                      </p>
                    </div>
                  ) : report.confirmed_paths.length === 0 &&
                    report.conditional_paths.length === 0 ? (
                    <div className="empty-state">
                      <CheckCircle2 size={28} className="accent-icon" aria-hidden="true" />
                      <h2>Подтверждённых и условных путей не найдено</h2>
                      <p>
                        {report.summary.verdict_text ||
                          "В пределах проверенной модели пути достижения цели отсутствуют."}
                      </p>
                    </div>
                  ) : (
                    <ul className="summary-list">
                      {report.confirmed_paths.map((path, idx) => (
                        <li key={path.id} className="summary-item">
                          <div className="summary-item-top">
                            <span className="summary-item-title">
                              Путь #{path.display_index ?? idx + 1}:{" "}
                              <span className="mono">
                                {path.nodes_involved.join(" → ")}
                              </span>
                            </span>
                            <div className="topbar-controls">
                              {path.uses_manual_fact && (
                                <span className="status-badge badge-warn">
                                  <span>Ручной факт</span>
                                </span>
                              )}
                              {path.uses_simulation && (
                                <span className="status-badge badge-warn">
                                  <span>Имитация</span>
                                </span>
                              )}
                              <span className="status-badge badge-accent">
                                <span>Сложность: {path.complexity_score}</span>
                              </span>
                            </div>
                          </div>
                          <p className="summary-item-desc">{path.explanation}</p>
                        </li>
                      ))}
                      {report.conditional_paths.map((path, idx) => (
                        <li key={path.id} className="summary-item">
                          <div className="summary-item-top">
                            <span className="summary-item-title">
                              Условный путь #{idx + 1}:{" "}
                              <span className="mono">
                                {path.nodes_involved.join(" → ")}
                              </span>
                            </span>
                            <span className="status-badge badge-warn">
                              <AlertTriangle size={12} aria-hidden="true" />
                              <span>Условно</span>
                            </span>
                          </div>
                          <p className="summary-item-desc">
                            Не хватает подтверждения:{" "}
                            {path.missing_confirmations.join(", ") || path.explanation}
                          </p>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </section>

              <aside className="panel-card" aria-label="Предлагаемый план исправлений">
                <div className="panel-header">
                  <h2 className="panel-title">
                    <Wrench size={15} className="accent-icon" aria-hidden="true" />
                    <span>План исправлений</span>
                  </h2>
                  {report?.recommended_plan && (
                    <span className="status-badge badge-accent">
                      <span>{report.recommended_plan.optimality_label}</span>
                    </span>
                  )}
                </div>

                <div className="panel-body">
                  {!report?.recommended_plan ? (
                    <div className="empty-state">
                      <Wrench size={26} className="muted-icon" aria-hidden="true" />
                      <h2>План ожидает отчёт</h2>
                      <p>
                        Здесь появятся рекомендуемые меры, прогноз на копии модели и команды
                        для ручного применения оператором.
                      </p>
                    </div>
                  ) : (
                    <ul className="summary-list">
                      {report.recommended_plan.conflict_explanation && (
                        <li className="summary-item">
                          <div className="summary-item-top">
                            <span className="summary-item-title">Конфликт ограничений</span>
                            <span className="status-badge badge-danger">
                              <AlertTriangle size={12} aria-hidden="true" />
                              <span>Нет допустимого плана</span>
                            </span>
                          </div>
                          <p className="summary-item-desc">
                            {report.recommended_plan.conflict_explanation}
                          </p>
                        </li>
                      )}
                      {report.recommended_plan.measures.map((m) => (
                        <li key={m.id} className="summary-item">
                          <div className="summary-item-top">
                            <span className="summary-item-title">{m.title}</span>
                            <span className="status-badge badge-neutral">
                              <span>Узел: {m.target_node}</span>
                            </span>
                          </div>
                          <p className="summary-item-desc">{m.description}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </aside>
            </div>

            <section className="ops-footer" aria-label="Рабочие операции стенда">
              <div className="ops-footer-label">
                <Activity size={15} className="accent-icon" aria-hidden="true" />
                <span>Обязательные рабочие операции:</span>
              </div>
              <div className="ops-badges">
                {workingOps.map((op) => {
                  const badge = getOpBadge(op);
                  return (
                    <span
                      key={op.operation_id}
                      className={`status-badge ${badge.className}`}
                      title={op.error ?? op.details}
                    >
                      {op.status === "passed" ? (
                        <CheckCircle2 size={13} aria-hidden="true" />
                      ) : op.status === "not_run" ? (
                        <Activity size={13} aria-hidden="true" />
                      ) : (
                        <AlertTriangle size={13} aria-hidden="true" />
                      )}
                      <span>
                        {op.name} ({op.node_id}): {badge.label}
                      </span>
                    </span>
                  );
                })}
              </div>
            </section>
          </>
        )}

        {activeView === "map" && (
          <section className="panel-card" aria-label="Карта стенда">
            <div className="panel-header">
              <h2 className="panel-title">
                <Network size={16} className="accent-icon" aria-hidden="true" />
                <span>Карта стенда и прикладные сети</span>
              </h2>
              <span className="status-badge badge-neutral">
                <Layers size={13} aria-hidden="true" />
                <span>
                  Слой mgmt:{" "}
                  {report?.snapshot.mgmt_isolation_ok === false
                    ? "нарушена изоляция"
                    : "изолирован (вне модели)"}
                </span>
              </span>
            </div>
            <div className="panel-body">
              <div className="grid-3col">
                {(lab?.nodes ?? []).map((node) => {
                  const cov = report?.snapshot.node_coverage.find(
                    (c) => c.node_id === node.id
                  );
                  const statusClass =
                    !cov || cov.status === "missing"
                      ? "badge-warn"
                      : cov.status === "stale" || isStaleByClock
                        ? "badge-warn"
                        : "badge-ok";
                  const statusLabel = !cov
                    ? "Нет снимка"
                    : cov.status === "missing"
                      ? "Недоступен"
                      : cov.status === "stale" || isStaleByClock
                        ? "Устарел"
                        : "Свежий";
                  return (
                    <div key={node.id} className="kpi-box">
                      <div className="summary-item-top">
                        <span className="summary-item-title">
                          {node.name} (<span className="mono">{node.id}</span>)
                        </span>
                        <span className={`status-badge ${statusClass}`}>
                          <span>{statusLabel}</span>
                        </span>
                      </div>
                      <p className="summary-item-desc">
                        Роль: {node.role} · Сети:{" "}
                        <span className="mono">{node.app_networks.join(", ")}</span>
                      </p>
                    </div>
                  );
                })}
              </div>
            </div>
          </section>
        )}

        {activeView === "compare" && (
          <section className="panel-card" aria-label="Сравнение До и После">
            <div className="panel-header">
              <h2 className="panel-title">
                <GitCompare size={16} className="accent-icon" aria-hidden="true" />
                <span>До / После — история снимков</span>
              </h2>
              <span className="status-badge badge-neutral">
                <span>Снимков в истории: {snapshots.length}</span>
              </span>
            </div>
            <div className="panel-body">
              {snapshots.length === 0 ? (
                <div className="empty-state">
                  <GitCompare size={28} className="muted-icon" aria-hidden="true" />
                  <h2>Снимки для сравнения отсутствуют</h2>
                  <p>
                    Сравнение сопоставимых снимков (одинаковый состав стенда, старт, цель и
                    версия правил) появится после создания снимков.
                  </p>
                </div>
              ) : (
                <ul className="summary-list">
                  {snapshots.map((snap) => (
                    <li key={snap.id} className="summary-item">
                      <div className="summary-item-top">
                        <span className="summary-item-title mono">{snap.id}</span>
                        <span className="status-badge badge-neutral">
                          <span>
                            Цель: {snap.goal_id} · Охват: {snap.observed_nodes_count}/
                            {snap.expected_nodes_count}
                          </span>
                        </span>
                      </div>
                      <p className="summary-item-desc">
                        Завершён: {new Date(snap.completed_at).toLocaleString("ru-RU")} ·
                        Полнота: {snap.completeness} · Версия ручных фактов:{" "}
                        {snap.manual_facts_version}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        )}

        {activeView === "facts" && (
          <section className="panel-card" aria-label="Факты стенда">
            <div className="panel-header">
              <h2 className="panel-title">
                <ClipboardList size={16} className="accent-icon" aria-hidden="true" />
                <span>Факты текущего снимка</span>
              </h2>
              <span className="status-badge badge-neutral">
                <span>
                  Всего в снимке: {report?.snapshot.facts.length ?? 0} · Конфликтов:{" "}
                  {report?.snapshot.fact_conflicts.length ?? 0}
                </span>
              </span>
            </div>
            <div className="panel-body">
              {!report || report.snapshot.facts.length === 0 ? (
                <div className="empty-state">
                  <ClipboardList size={28} className="muted-icon" aria-hidden="true" />
                  <h2>Факты появятся после загрузки снимка</h2>
                  <p>
                    В этом разделе доступны фильтры по узлу, источнику (auto / manual) и
                    актуальности, а также форма ручного факта без секретов.
                  </p>
                </div>
              ) : (
                <ul className="summary-list">
                  {report.snapshot.facts.slice(0, 12).map((fact) => (
                    <li key={fact.id} className="summary-item">
                      <div className="summary-item-top">
                        <span className="summary-item-title">{fact.subject}</span>
                        <div className="topbar-controls">
                          <span
                            className={`status-badge ${
                              fact.source === "auto" ? "badge-accent" : "badge-warn"
                            }`}
                          >
                            <span>{fact.source}</span>
                          </span>
                          {fact.is_simulation && (
                            <span className="status-badge badge-warn">
                              <span>Имитация</span>
                            </span>
                          )}
                        </div>
                      </div>
                      <p className="summary-item-desc">
                        Узел: <span className="mono">{fact.node_id}</span> · Тип:{" "}
                        <span className="mono">{fact.fact_type}</span> · {fact.rationale}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        )}

        {activeView === "round" && (
          <section className="panel-card" aria-label="Раунд жюри">
            <div className="panel-header">
              <h2 className="panel-title">
                <Timer size={16} className="accent-icon" aria-hidden="true" />
                <span>Живой раунд жюри (норматив ≤ 120 с)</span>
              </h2>
              <span className="status-badge badge-neutral">
                <span>
                  {activeRound ? `Раунд ${activeRound.id}` : "Активного раунда нет"}
                </span>
              </span>
            </div>
            <div className="panel-body">
              {!activeRound ? (
                <div className="empty-state">
                  <Timer size={28} className="muted-icon" aria-hidden="true" />
                  <h2>Живой раунд не запущен</h2>
                  <p>
                    Перед началом раунда зафиксируйте полный исходный снимок и убедитесь,
                    что обе обязательные рабочие операции проходят.
                  </p>
                </div>
              ) : (
                <div className="grid-2col">
                  <div className="kpi-box">
                    <div className="kpi-label">Состояние раунда</div>
                    <div className="kpi-value">{activeRound.status}</div>
                  </div>
                  <div className="kpi-box">
                    <div className="kpi-label">Длительность / Вердикт</div>
                    <div className="kpi-value mono">
                      {activeRound.duration_ms !== null
                        ? `${activeRound.duration_ms} мс`
                        : "Идёт отсчёт…"}{" "}
                      ({activeRound.verdict_text || `лимит ${activeRound.limit_ms} мс`})
                    </div>
                  </div>
                </div>
              )}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}

export default App;
