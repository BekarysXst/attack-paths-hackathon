import { useEffect, useState } from "react";
import { api, describeError } from "../api/client";
import type { AttackPath, ForesightResponse, RoundForecastResponse } from "../api/types";

interface Loaded<T> {
  key: string | null;
  data: T | null;
  error: string | null;
}

/** Загрузка по ключу: ответ на прежний ключ никогда не выдаётся за новый. */
function useLoaded<T>(key: string | null, load: () => Promise<T>): Loaded<T> {
  const [state, setState] = useState<Loaded<T>>({ key: null, data: null, error: null });
  useEffect(() => {
    if (!key) {
      return undefined;
    }
    let cancelled = false;
    load().then(
      (data) => !cancelled && setState({ key, data, error: null }),
      (err: unknown) => !cancelled && setState({ key, data: null, error: describeError(err) })
    );
    return () => {
      cancelled = true;
    };
    // load зависит только от key.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return state.key === key ? state : { key, data: null, error: null };
}

/** Все одиночные изменения стенда и ответ модели на каждое. */
export function useForesight(snapshotId: string | null): Loaded<ForesightResponse> {
  return useLoaded(snapshotId, () => api.getForesight(snapshotId ?? ""));
}

/** Пути, которые откроет одно изменение. */
export function useForesightPaths(
  snapshotId: string | null,
  changeId: string | null
): Loaded<AttackPath[]> {
  return useLoaded(snapshotId && changeId ? `${snapshotId}/${changeId}` : null, () =>
    api.getForesightPaths(snapshotId ?? "", changeId ?? "").then((r) => r.paths)
  );
}

/** Был ли показанный путь в списке, составленном до начала раунда. */
export function useRoundForecast(
  roundId: string,
  detectedSnapshotId: string | null
): RoundForecastResponse | null {
  return useLoaded(detectedSnapshotId ? `${roundId}/${detectedSnapshotId}` : null, () =>
    api.getRoundForecast(roundId)
  ).data;
}
