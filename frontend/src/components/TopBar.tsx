import { ChevronDown, RefreshCw } from "lucide-react";
import { ReactNode, useEffect, useRef } from "react";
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

/** Знак: щит, внутри которого идёт путь к красной точке. */
function Logo() {
  return (
    <svg width="36" height="40" viewBox="0 0 38 42" aria-hidden="true">
      <defs>
        <linearGradient id="logo" y2="1" x2=".6">
          <stop stopColor="#9c86ff" />
          <stop offset="1" stopColor="#4a2fd8" />
        </linearGradient>
      </defs>
      <path d="M19 1c6 4 11 5 17 5 1 17-3 28-17 35C5 34 1 23 2 6c6 0 11-1 17-5Z" fill="url(#logo)" />
      <path
        d="M10 25c6 0 4-10 9-10s4 6 9 6"
        fill="none"
        stroke="#fff"
        strokeWidth="3.4"
        strokeLinecap="round"
      />
      <circle cx="10" cy="25" r="3.4" fill="#fff" />
      <circle cx="28" cy="21" r="3.4" fill="#ff5a4c" />
    </svg>
  );
}

interface TopBarProps {
  store: LabStore;
  identity: Identity;
  children: ReactNode;
}

export function TopBar({ store, identity, children }: TopBarProps) {
  const { lab, freshness, checking, check, names, goalId } = store;
  const roundActive = isRoundActive(store.roundReading?.round ?? null);
  const menu = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const close = (event: Event) => {
      const outside = event instanceof KeyboardEvent ? event.key === "Escape" : !menu.current?.contains(event.target as Node);
      if (menu.current?.open && outside) {
        menu.current.open = false;
      }
    };
    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", close);
    return () => {
      document.removeEventListener("pointerdown", close);
      document.removeEventListener("keydown", close);
    };
  }, []);
  return (
    <header className="topbar">
      <div className="brand">
        <Logo />
        <span>Пути атаки в сети</span>
      </div>
      {children}
      <div className="topbar-actions">
        {lab?.mode === "demo" && <span className="tag tag-warn">Демо-данные</span>}
        <details className="fresh-menu" ref={menu}>
          <summary className={`fresh fresh-${freshness.tone}`} title={freshness.title}>
            {checking ? (
              <RefreshCw size={18} className="spin" aria-hidden="true" />
            ) : (
              <ToneIcon tone={freshness.tone} />
            )}
            <strong role="status">
              {checking ? checkPhase(check, names) : freshness.title.replace("Данные актуальны, н", "Н")}
            </strong>
            <ChevronDown size={16} aria-hidden="true" />
          </summary>
          <div className="fresh-body panel">
            <p>
              <strong>{freshness.title}</strong>
            </p>
            <p className="muted">{freshness.detail}</p>
            {lab && lab.goals.length > 1 && (
              <label className="goal">
                <span>Что считаем захватом базы</span>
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
        </details>
        <div className="switch" role="group" aria-label="Роль">
          <button type="button" aria-pressed={!identity.canOperate} onClick={identity.becomeObserver}>
            Просмотр
          </button>
          <button type="button" aria-pressed={identity.canOperate} onClick={identity.requestOperator}>
            Оператор
          </button>
        </div>
      </div>
    </header>
  );
}
