import { Box, Play, Square, Waypoints, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { AttackPath } from "../api/types";
import type { LabStore } from "../hooks/useLab";
import { buildHops } from "../lib/pathGraph";
import {
  pathNodes,
  sceneCarries,
  sceneLines,
  sceneNodes,
  sceneShields,
  StageInput,
} from "../lib/stageScene";
import { hopSentence } from "../lib/words";
import { useFlat, useStageInput } from "../scene/stage";
import type { PickKind, Stand } from "../scene/stand3d.js";
import { NodeInfo } from "./NodeInfo";
import { StandDiagram } from "./StandDiagram";

const WIDE = 900;

/** Общая сцена под всеми экранами: макет стенда, карточка узла и проигрывание атаки. */
export function Stage({
  store,
  view,
  hidden,
  alarm,
}: {
  store: LabStore;
  view: string;
  hidden: boolean;
  /** Тревога открыта на экране: сцена мигает красным и уступает ей место сверху. */
  alarm: boolean;
}) {
  const { lab, names } = store;
  const requested = useStageInput();
  const { report } = store;
  // Экран ещё ничего не попросил (загрузка, пустой раздел): показываем стенд без выводов.
  const input = useMemo<StageInput>(
    () =>
      requested ?? {
        paths: [],
        selectedId: null,
        coverage: lab?.live?.node_coverage ?? report?.snapshot.node_coverage ?? [],
        mode: "idle",
      },
    [requested, lab, report]
  );
  const host = useRef<HTMLDivElement>(null);
  const stand = useRef<Stand | null>(null);
  const [ready, setReady] = useState(0);
  const [flat, setFlat] = useFlat();
  const [nodeId, setNodeId] = useState<string | null>(null);
  const [step, setStep] = useState(-1);
  const [width, setWidth] = useState(window.innerWidth);
  const playing = step >= 0;
  const live = useRef({ input, playing });
  live.current = { input, playing };

  const selected = input.paths.find((p) => p.id === input.selectedId) ?? null;
  const layout = lab ? JSON.stringify(sceneNodes(lab)) : null;

  useEffect(() => {
    const onResize = () => setWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  useEffect(() => {
    if (!layout || flat || !host.current) {
      return undefined;
    }
    const element = host.current;
    let gone = false;
    let made: Stand | null = null;
    const onPick = (kind: PickKind, id: string | null) => {
      const now = live.current;
      if (kind === "line") {
        now.input.onSelect?.(now.input.selectedId === id ? null : id);
      } else if (kind === "node" || kind === "decoy") {
        setNodeId((open) => (open === id ? null : id));
      } else if (kind === null) {
        setNodeId(null);
        now.input.onSelect?.(null);
      }
    };
    // Сцена весит больше остального приложения, поэтому грузится отдельным файлом.
    import("../scene/stand3d.js").then(
      ({ createStand }) => {
        if (gone) {
          return;
        }
        try {
          made = createStand(element, { nodes: JSON.parse(layout), onPick, onLost: () => setFlat(true) });
          stand.current = made;
          setReady((n) => n + 1);
        } catch {
          setFlat(true);
        }
      },
      () => setFlat(true)
    );
    return () => {
      gone = true;
      stand.current = null;
      made?.dispose();
    };
  }, [layout, flat, setFlat]);

  const decoy = lab?.decoys?.planted_node_ids[0] ?? null;
  const wide = width > WIDE;
  useEffect(() => {
    const target = stand.current;
    if (!target) {
      return;
    }
    const panel = document.getElementById("main")?.getBoundingClientRect();
    target.set({
      lines: sceneLines(input),
      shields: sceneShields(input.shields ?? [], input.cut ?? []),
      carries: sceneCarries(selected),
      mode: input.mode,
      focus: selected?.id ?? null,
      hot: selected ? pathNodes(selected) : input.mode === "open" ? targets(input.paths) : [],
      silent: input.coverage.filter((c) => c.status !== "fresh").map((c) => c.node_id),
      decoy,
      alarm,
      open: nodeId,
      inset: wide && panel ? panel.right - 30 : 0,
      insetRight: wide && nodeId ? 330 : 0,
      top: !wide ? 0 : alarm ? 190 : 60,
    });
    // Отметка о показе нового пути в раунде уходит только после этого места.
    host.current?.toggleAttribute("data-round-drawing", input.round === true);
  }, [input, selected, decoy, alarm, nodeId, wide, width, ready]);

  useEffect(() => {
    document.body.dataset.mode = hidden ? "idle" : input.mode;
  }, [input.mode, hidden]);

  // Другой путь или экран — прежний показ атаки больше не к месту.
  useEffect(() => {
    stand.current?.stop();
    setStep(-1);
  }, [input.selectedId, view]);
  useEffect(() => setNodeId(null), [view]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !document.querySelector("dialog[open]")) {
        setNodeId(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const play = () => {
    setNodeId(null);
    if (selected && stand.current?.run(selected.id, setStep)) {
      setStep(0);
    }
  };
  const stop = () => {
    stand.current?.stop();
    setStep(-1);
  };

  const node = lab?.nodes.find((n) => n.id === nodeId) ?? null;
  return (
    <div className="stage-wrap" hidden={hidden}>
      <div ref={host} className="stage-host" aria-label="Объёмная схема стенда" />
      {flat && lab && (
        <div className="stage-flat panel" data-round-drawing={input.round ? "" : undefined}>
          <StandDiagram
            lab={lab}
            names={names}
            paths={input.paths}
            selected={selected}
            coverage={input.coverage}
          />
        </div>
      )}
      <div className="dock">
        {playing && selected ? (
          <>
            <Caption path={selected} step={step} store={store} />
            <button type="button" className="btn" onClick={stop}>
              <Square size={15} aria-hidden="true" />
              Стоп
            </button>
          </>
        ) : (
          selected &&
          !flat && (
            <button type="button" className="btn btn-primary btn-big" onClick={play}>
              <Play size={19} aria-hidden="true" />
              Показать атаку
            </button>
          )
        )}
        <div id="dock-slot" hidden={playing} />
      </div>
      <button
        type="button"
        className="btn stage-switch"
        onClick={() => setFlat(!flat, true)}
        title={flat ? "Показать объёмную сцену" : "Показать плоскую схему"}
      >
        {flat ? <Box size={17} aria-hidden="true" /> : <Waypoints size={17} aria-hidden="true" />}
        {flat ? "Объёмно" : "Плоско"}
      </button>
      {node && (
        <aside className="node-card panel" aria-label={`Узел ${node.name}`}>
          <button
            type="button"
            className="icon-btn node-card-close"
            aria-label="Закрыть"
            onClick={() => setNodeId(null)}
          >
            <X size={20} aria-hidden="true" />
          </button>
          <NodeInfo node={node} coverage={input.coverage} store={store} />
        </aside>
      )}
    </div>
  );
}

const targets = (paths: AttackPath[]) => [...new Set(paths.map((p) => p.target_node))];

function Caption({ path, step, store }: { path: AttackPath; step: number; store: LabStore }) {
  const hops = buildHops(path).filter((h) => !h.local);
  const hop = hops[step];
  return (
    <p className="caption" role="status">
      <small>{hop ? `Шаг ${step + 1} из ${hops.length}` : "Конец пути"}</small>
      {hop
        ? `${store.names(hop.to)}: ${hopSentence(hop, store.names)}`
        : `Нарушитель на узле «${store.names(path.target_node)}»`}
    </p>
  );
}
