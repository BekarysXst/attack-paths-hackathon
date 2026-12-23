import {
  decideBaseline,
  displayablePathIds,
  PaintEnvironment,
  roundElapsedMs,
  snapshotToShow,
  waitUntilPainted,
} from "./round";
import { path, report, round } from "./testData";

describe("roundElapsedMs", () => {
  it("между ответами сервера время идёт по монотонным часам", () => {
    const reading = { round: round({ elapsed_ms: 5000 }), receivedAt: 1000 };
    expect(roundElapsedMs(reading, 1400, null)).toBe(5400);
    expect(roundElapsedMs(reading, 900, null)).toBe(5000);
  });

  it("итог берётся только с сервера и дальше не растёт", () => {
    const done = round({ status: "completed_within_limit", duration_ms: 9062, elapsed_ms: 9062 });
    expect(roundElapsedMs({ round: done, receivedAt: 0 }, 50000, null)).toBe(9062);
    const stopped = round({ status: "cancelled", elapsed_ms: 7000 });
    expect(roundElapsedMs({ round: stopped, receivedAt: 0 }, 50000, null)).toBe(7000);
  });

  it("без elapsed_ms считает от начала по часам сервера", () => {
    const old = round({ elapsed_ms: null });
    const now = Date.parse("2026-12-24T12:00:03Z");
    expect(roundElapsedMs({ round: old, receivedAt: 0 }, 0, now)).toBe(3000);
    expect(roundElapsedMs({ round: old, receivedAt: 0 }, 0, null)).toBe(0);
  });
});

describe("что показать в раунде", () => {
  const found = round({
    status: "awaiting_render",
    detected_snapshot_id: "s2",
    new_path_ids: ["n1", "n2", "gone"],
  });

  it("снимок нужен, только когда сервер ждёт показа нового пути", () => {
    expect(snapshotToShow(found)).toBe("s2");
    expect(snapshotToShow(round())).toBeNull();
    expect(snapshotToShow(round({ status: "awaiting_render", detected_snapshot_id: "s2" }))).toBeNull();
    expect(snapshotToShow(null)).toBeNull();
  });

  it("отмечаются лишь новые пути, которые есть в отчёте того самого снимка", () => {
    const paths = [path("old", []), path("n1", []), path("n2", [])];
    expect(displayablePathIds(found, report("s2", paths))).toEqual(["n1", "n2"]);
    expect(displayablePathIds(found, report("s1", paths))).toEqual([]);
    expect(displayablePathIds(found, null)).toEqual([]);
  });
});

describe("waitUntilPainted", () => {
  function screen(extra: Partial<PaintEnvironment> = {}) {
    const log = { frames: 0, scrolled: 0 };
    const env: PaintEnvironment = {
      isVisible: () => true,
      nextFrame: async () => {
        log.frames += 1;
      },
      visiblePathIds: (ids) => ids,
      bringIntoView: () => {
        log.scrolled += 1;
      },
      ...extra,
    };
    return { env, log };
  }

  it("ждёт двух кадров и возвращает ровно видимые пути", async () => {
    const { env, log } = screen({ visiblePathIds: () => ["n2"] });
    expect(await waitUntilPainted(["n1", "n2"], env, () => false)).toEqual(["n2"]);
    expect(log.frames).toBe(2);
  });

  it("в скрытой вкладке показ не засчитывается, пока её не откроют", async () => {
    let checks = 0;
    const { env, log } = screen({ isVisible: () => (checks += 1) > 3 });
    expect(await waitUntilPainted(["n1"], env, () => false)).toEqual(["n1"]);
    expect(log.frames).toBe(8);
  });

  it("путь за краем окна сначала прокручивается в окно", async () => {
    const { env, log } = screen();
    env.visiblePathIds = (ids) => (log.scrolled > 0 ? ids : []);
    expect(await waitUntilPainted(["n1"], env, () => false)).toEqual(["n1"]);
    expect(log.scrolled).toBe(1);
  });

  it("отмена и исчерпание попыток ничего не засчитывают", async () => {
    const { env } = screen({ visiblePathIds: () => [] });
    expect(await waitUntilPainted(["n1"], env, () => true)).toEqual([]);
    expect(await waitUntilPainted(["n1"], env, () => false, 3)).toEqual([]);
  });
});

describe("decideBaseline", () => {
  it("годится только полный снимок, которому ещё можно верить", () => {
    expect(decideBaseline(report("s1", []), true)).toBe("use_current");
    expect(decideBaseline(report("s1", []), false)).toBe("check_first");
    expect(decideBaseline(report("s1", [], { completeness: "incomplete" }), true)).toBe("check_first");
    expect(decideBaseline(null, true)).toBe("check_first");
  });
});
