import { RefreshCw, ShieldHalf } from "lucide-react";
import type { CheckRun } from "../api/types";
import type { Identity } from "../hooks/useIdentity";
import type { LabStore } from "../hooks/useLab";
import type { NodeNames } from "../lib/words";
import { isRoundActive } from "../lib/round";
import { ToneIcon } from "./ui";

function checkPhase(check: CheckRun | null, names: NodeNames): string {
  const waiting = check?.waiting_for_nodes ?? [];
  switch (check?.phase) {
    case "waiting_reports":
      return waiting.length > 0
        ? `Ждём свежий отчёт: ${waiting.map(names).join(", ")}`
        : "Ждём свежие отчёты узлов";
    case "operations":
      return "Проверяем рабочие сервисы";
    case "model":
      return "Ищем пути до базы";
    default:
      return "Запускаем проверку";
  }
}

export function TopBar({ store, identity }: { store: LabStore; identity: Identity }) {
  const { lab, freshness, checking, check, names, goalId } = store;
  const roundActive = isRoundActive(store.roundReading?.round ?? null);
  return (
    <header className="topbar">
      <div className="brand">
        <ShieldHalf size={22} aria-hidden="true" />
        <span>Пути атаки в сети</span>
        {lab?.mode === "demo" && <span className="tag tag-warn">Демо-данные</span>}
      </div>

      <div className={`fresh fresh-${freshness.tone}`} role="status">
        {checking ? (
          <RefreshCw size={18} className="spin" aria-hidden="true" />
        ) : (
          <ToneIcon tone={freshness.tone} />
        )}
        <div>
          <strong>{checking ? checkPhase(check, names) : freshness.title}</strong>
          <span>{freshness.detail}</span>
        </div>
      </div>

      <div className="topbar-actions">
        {lab && lab.goals.length > 1 && (
          <label className="goal">
            <span>Цель</span>
            <select
              className="input"
              value={goalId}
              disabled={checking || roundActive}
              onChange={(e) => {
                store.selectGoal(e.target.value);
                if (identity.canOperate) {
                  // Сервер перепроверяет сам только последнюю проверенную цель.
                  void store.runCheck();
                }
              }}
            >
              {lab.goals.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.access_level === "admin" ? "Права администратора базы" : "Любой доступ к базе"}
                </option>
              ))}
            </select>
          </label>
        )}
        <div className="switch" role="group" aria-label="Роль">
          <button
            type="button"
            aria-pressed={!identity.canOperate}
            onClick={identity.becomeObserver}
          >
            Просмотр
          </button>
          <button type="button" aria-pressed={identity.canOperate} onClick={identity.requestOperator}>
            Оператор
          </button>
        </div>
        {identity.canOperate && (
          <button
            type="button"
            className="btn"
            disabled={checking || store.link !== "ok"}
            onClick={() => void store.runCheck()}
          >
            <RefreshCw size={17} aria-hidden="true" />
            Проверить сейчас
          </button>
        )}
      </div>
    </header>
  );
}
