import {
  decideBaseline,
  displayablePathIds,
  isCheckedWithoutPath,
  PaintEnvironment,
  roundElapsedMs,
  snapshotToShow,
  waitsForAnswer,
  waitUntilPainted,
} from "./round";
import { path, report, round } from "./testData";

describe("roundElapsedMs", () => {
  it("между ответами сервера время идёт по монотонным часам", () => {
    const reading = { round: round({ elapsed_ms: 5000, change_offset_ms: 0 }), receivedAt: 1000 };
    expect(roundElapsedMs(reading, 1400)).toBe(5400);
    expect(roundElapsedMs(reading, 900)).toBe(5000);
  });

  it("итог берётся только с сервера и дальше не растёт", () => {
    const done = round({ status: "completed_within_limit", duration_ms: 9062, elapsed_ms: 9062 });
    expect(roundElapsedMs({ round: done, receivedAt: 0 }, 50000)).toBe(9062);
    const stopped = round({ status: "cancelled", elapsed_ms: 7000 });
    expect(roundElapsedMs({ round: stopped, receivedAt: 0 }, 50000)).toBe(7000);
    const unknown = round({ status: "cancelled", elapsed_ms: null });
    expect(roundElapsedMs({ round: unknown, receivedAt: 0 }, 50000)).toBe(0);
  });

  it("пока стенд не изменился, время стоит", () => {
    expect(roundElapsedMs({ round: round(), receivedAt: 0 }, 90000)).toBe(0);
  });
});

describe("изменение без нового пути", () => {
  it("итог предлагается, только когда сервер всё проверил", () => {
    expect(isCheckedWithoutPath(round({ checked_without_path: true }))).toBe(true);
    expect(isCheckedWithoutPath(round())).toBe(false);
    expect(isCheckedWithoutPath(round({ status: "cancelled", checked_without_path: true }))).toBe(false);
  });

  it("вопрос к человеку и условный путь ждут ответа", () => {
    expect(waitsForAnswer(round())).toBe(false);
    expect(waitsForAnswer(round({ open_questions: 1 }))).toBe(true);
    expect(waitsForAnswer(round({ new_conditional_path_ids: ["c1"] }))).toBe(true);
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
