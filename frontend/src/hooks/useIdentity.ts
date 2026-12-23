import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, describeError } from "../api/client";
import type { LabSummaryResponse, Role } from "../api/types";

const CODE_KEY = "attack-paths-operator-code";
const ROLE_KEY = "attack-paths-role";

function readSession(key: string): string | null {
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeSession(key: string, value: string | null): void {
  try {
    if (value === null) {
      window.sessionStorage.removeItem(key);
    } else {
      window.sessionStorage.setItem(key, value);
    }
  } catch {
    // Хранилище закрыто настройками браузера: код просто спросим ещё раз.
  }
}

export interface Identity {
  role: Role;
  canOperate: boolean;
  codeRequired: boolean;
  /** Открыто ли окно ввода кода. */
  askingCode: boolean;
  notice: string | null;
  becomeObserver: () => void;
  requestOperator: () => void;
  submitCode: (code: string) => Promise<string | null>;
  cancelCode: () => void;
  /** Сервер отказал оператору: возвращаемся к просмотру и объясняем почему. */
  onRefused: (message: string) => void;
  clearNotice: () => void;
}

/**
 * Роль на экране. Если стенд требует код, по умолчанию — наблюдатель; иначе оператор.
 * Решает всё равно сервер: здесь только то, что показать и что послать.
 */
export function useIdentity(lab: LabSummaryResponse | null): Identity {
  const [role, setRole] = useState<Role>("observer");
  const [askingCode, setAskingCode] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const settled = useRef(false);
  const codeRequired = lab?.operator_code_required ?? false;

  const apply = useCallback((next: Role, code: string | null) => {
    api.setIdentity(next, code);
    writeSession(ROLE_KEY, next);
    writeSession(CODE_KEY, next === "operator" ? code : null);
    setRole(next);
  }, []);

  useEffect(() => {
    if (!lab || settled.current) {
      return;
    }
    settled.current = true;
    const savedRole = readSession(ROLE_KEY);
    const savedCode = readSession(CODE_KEY);
    if (savedRole === "observer") {
      return;
    }
    if (!codeRequired) {
      apply("operator", null);
    } else if (savedCode) {
      apply("operator", savedCode);
    }
  }, [lab, codeRequired, apply]);

  // Код могли включить на работающем стенде: без кода оператором не остаёмся.
  useEffect(() => {
    if (settled.current && codeRequired && role === "operator" && !readSession(CODE_KEY)) {
      apply("observer", null);
    }
  }, [codeRequired, role, apply]);

  // Код сменили на сервере: /lab отвечает оператору «наблюдатель». Один такой ответ мог
  // уйти ещё до ввода кода, поэтому верим второму подряд.
  const demoted = useRef(0);
  useEffect(() => {
    if (!lab || role !== "operator" || !codeRequired || lab.current_role === "operator") {
      demoted.current = 0;
      return;
    }
    demoted.current += 1;
    if (demoted.current >= 2) {
      demoted.current = 0;
      apply("observer", null);
      setNotice("Код оператора больше не подходит. Включён просмотр, войдите заново.");
    }
  }, [lab, role, codeRequired, apply]);

  const requestOperator = useCallback(() => {
    setNotice(null);
    if (codeRequired) {
      setAskingCode(true);
    } else {
      apply("operator", null);
    }
  }, [codeRequired, apply]);

  const submitCode = useCallback(
    async (code: string): Promise<string | null> => {
      try {
        const answer = await api.getLabAs("operator", code);
        if (answer.current_role !== "operator") {
          return "Сервер не принял этот код.";
        }
        apply("operator", code);
        setAskingCode(false);
        return null;
      } catch (err) {
        return err instanceof ApiError && err.isForbidden
          ? "Код не подошёл. Проверьте и введите ещё раз."
          : describeError(err);
      }
    },
    [apply]
  );

  const onRefused = useCallback(
    (message: string) => {
      if (codeRequired) {
        apply("observer", null);
        setNotice(`Сервер отказал в правах оператора: ${message}. Включён просмотр.`);
      } else {
        setNotice(`Сервер отказал в действии: ${message}.`);
      }
    },
    [codeRequired, apply]
  );

  return {
    role,
    canOperate: role === "operator",
    codeRequired,
    askingCode,
    notice,
    becomeObserver: useCallback(() => apply("observer", null), [apply]),
    requestOperator,
    submitCode,
    cancelCode: useCallback(() => setAskingCode(false), []),
    onRefused,
    clearNotice: useCallback(() => setNotice(null), []),
  };
}
