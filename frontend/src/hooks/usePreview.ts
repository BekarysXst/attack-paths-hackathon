import { useEffect, useState } from "react";
import { api, describeError } from "../api/client";
import type { PlanPreviewResponse } from "../api/types";

export interface PreviewState {
  data: PlanPreviewResponse | null;
  loading: boolean;
  error: string | null;
}

/** Прогноз для набора мер. Считает сервер на копии модели, стенд не меняется. */
export function usePreview(snapshotId: string | null, measureIds: string[]): PreviewState {
  const [state, setState] = useState<PreviewState>({ data: null, loading: false, error: null });
  const key = [...measureIds].sort().join("|");
  useEffect(() => {
    if (!snapshotId || !key) {
      setState({ data: null, loading: false, error: null });
      return undefined;
    }
    let cancelled = false;
    setState((prev) => ({ ...prev, loading: true, error: null }));
    api.previewPlan({ snapshot_id: snapshotId, measure_ids: key.split("|") }).then(
      (data) => {
        if (!cancelled) {
          setState({ data, loading: false, error: null });
        }
      },
      (err: unknown) => {
        if (!cancelled) {
          setState({ data: null, loading: false, error: describeError(err) });
        }
      }
    );
    return () => {
      cancelled = true;
    };
  }, [snapshotId, key]);
  return state;
}

/** Что закрывает каждая мера сама по себе — тоже по ответу сервера. */
export function useSoloEffects(
  snapshotId: string | null,
  measureIds: string[]
): Map<string, string[]> {
  const [effects, setEffects] = useState<Map<string, string[]>>(new Map());
  const key = measureIds.join("|");
  useEffect(() => {
    setEffects(new Map());
    if (!snapshotId || !key) {
      return undefined;
    }
    let cancelled = false;
    const ids = key.split("|");
    void Promise.allSettled(
      ids.map((id) => api.previewPlan({ snapshot_id: snapshotId, measure_ids: [id] }))
    ).then((results) => {
      if (cancelled) {
        return;
      }
      const next = new Map<string, string[]>();
      results.forEach((result, i) => {
        if (result.status === "fulfilled") {
          next.set(ids[i], result.value.forecast.eliminated_path_ids);
        }
      });
      setEffects(next);
    });
    return () => {
      cancelled = true;
    };
  }, [snapshotId, key]);
  return effects;
}
