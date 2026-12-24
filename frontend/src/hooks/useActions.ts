import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, describeError } from "../api/client";
import type { ActionCreateRequest, ActionsResponse, LabAction } from "../api/types";

const RUNNING_POLL_MS = 700;
const IDLE_POLL_MS = 5000;

const PLAN_RETRY_MS = 1000;
const PLAN_RETRIES = 30;

type ActionRequest = ActionCreateRequest | ((attempt: number) => ActionCreateRequest | string);

export interface ActionsStore {
  /** false — сервер не разрешает запуск с экрана: остаются команды для терминала. */
  enabled: boolean;
  data: ActionsResponse | null;
  running: LabAction | null;
  /** Запрос отправлен или команда выполняется: вторую сервер не примет. */
  busy: boolean;
  /**
   * null — принято, иначе причина отказа. Функция вместо запроса нужна для правок плана: сразу после
   * изменения стенда сервер ждёт новую проверку, и запрос повторяется с её снимком. Строка из
   * функции прекращает ожидание.
   */
  start: (request: ActionRequest) => Promise<string | null>;
}

export function useActions(
  onRefused: (message: string) => void,
  onFinished: () => void
): ActionsStore {
  const [data, setData] = useState<ActionsResponse | null>(null);
  const [sending, setSending] = useState(false);
  const running = data?.items.find((item) => item.status === "running") ?? null;
  const runningId = running?.id ?? null;
  const finished = useRef(onFinished);
  finished.current = onFinished;

  const load = useCallback(async () => {
    try {
      setData(await api.listActions());
    } catch {
      // О потере связи уже сообщает верхняя строка экрана; журнал обновится следующим опросом.
    }
  }, []);

  useEffect(() => {
    let stopped = false;
    let timer = 0;
    const loop = async () => {
      await load();
      if (!stopped) {
        timer = window.setTimeout(() => void loop(), runningId ? RUNNING_POLL_MS : IDLE_POLL_MS);
      }
    };
    void loop();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      if (runningId) {
        finished.current();
      }
    };
  }, [load, runningId]);

  const start = useCallback(
    async (request: ActionRequest): Promise<string | null> => {
      setSending(true);
      try {
        for (let attempt = 0; ; attempt += 1) {
          const body = typeof request === "function" ? request(attempt) : request;
          if (typeof body === "string") {
            return body;
          }
          try {
            await api.startAction(body);
            return null;
          } catch (err) {
            const outdated = err instanceof ApiError && err.errorCode === "plan_outdated";
            if (!outdated || typeof request !== "function" || attempt >= PLAN_RETRIES) {
              throw err;
            }
            await new Promise((resolve) => window.setTimeout(resolve, PLAN_RETRY_MS));
          }
        }
      } catch (err) {
        if (err instanceof ApiError && err.isForbidden) {
          onRefused(err.message);
        }
        return describeError(err);
      } finally {
        await load();
        setSending(false);
      }
    },
    [load, onRefused]
  );

  return { enabled: data?.enabled === true, data, running, busy: sending || running !== null, start };
}
