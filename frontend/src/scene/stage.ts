import { useCallback, useEffect, useLayoutEffect, useState, useSyncExternalStore } from "react";
import type { StageInput } from "../lib/stageScene";

/** Сцена одна на всё приложение. Открытый экран сообщает ей, что показать. */
let current: StageInput | null = null;
let signature = "";
const listeners = new Set<() => void>();

function publish(next: StageInput | null) {
  const { onSelect: _handler, numberOf, ...rest } = next ?? ({} as Partial<StageInput>);
  const key = next
    ? JSON.stringify([
        rest.paths?.map((p) => [p.id, numberOf?.(p), p.actions.length]),
        rest.cut?.map((p) => p.id),
        rest.selectedId,
        rest.mode,
        rest.shields,
        rest.tentative,
        rest.freshIds,
        rest.round,
        rest.coverage?.map((c) => [c.node_id, c.status]),
      ])
    : "";
  if (key === signature) {
    // Рисовать нечего, но обработчик выбора должен быть свежим.
    if (current && next) {
      current.onSelect = next.onSelect;
    }
    return;
  }
  signature = key;
  current = next && { ...next };
  listeners.forEach((notify) => notify());
}

export function useStageInput(): StageInput | null {
  return useSyncExternalStore(
    (notify) => {
      listeners.add(notify);
      return () => listeners.delete(notify);
    },
    () => current
  );
}

/** Ставится на экране вместо схемы: сам ничего не рисует. */
export function OnStage(input: StageInput) {
  useLayoutEffect(() => publish(input));
  useLayoutEffect(() => () => publish(null), []);
  return null;
}

/** Место внизу сцены, куда экран выносит главное действие. */
export function useDock(): HTMLElement | null {
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  useEffect(() => setSlot(document.getElementById("dock-slot")), []);
  return slot;
}

/**
 * Плоская схема вместо объёмной сцены. По умолчанию — там, где нет видеокарты: рисовать
 * сцену процессором слишком медленно. Выбор человека важнее и запоминается.
 */
export function useFlat(): [boolean, (flat: boolean, remember?: boolean) => void] {
  const [flat, setFlat] = useState(() => {
    const saved = savedChoice();
    return saved === "flat" || !hasWebGl(saved !== "3d");
  });
  const set = useCallback((value: boolean, remember = false) => {
    setFlat(value);
    if (!remember) {
      return; // сбой видеокарты не должен запоминаться как выбор человека
    }
    try {
      localStorage.setItem("stage", value ? "flat" : "3d");
    } catch {
      // Без хранилища выбор живёт до перезагрузки.
    }
  }, []);
  return [flat, set];
}

function savedChoice(): string | null {
  try {
    return localStorage.getItem("stage");
  } catch {
    return null;
  }
}

/** fast — нужна настоящая видеокарта: Chrome без неё молча рисует процессором. */
function hasWebGl(fast: boolean): boolean {
  try {
    const gl = document.createElement("canvas").getContext("webgl2");
    if (!gl) {
      return false;
    }
    const info = gl.getExtension("WEBGL_debug_renderer_info");
    const renderer = String(gl.getParameter(info?.UNMASKED_RENDERER_WEBGL ?? gl.RENDERER));
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    return !fast || !/swiftshader|llvmpipe|software|basic render/i.test(renderer);
  } catch {
    return false;
  }
}
