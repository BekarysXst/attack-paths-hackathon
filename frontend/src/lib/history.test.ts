import type { SnapshotListItem } from "../api/types";
import { diffReports } from "./reportDiff";
import { pickPair } from "./snapshots";
import { path, report } from "./testData";

const ids = (paths: { id: string }[] | undefined) => paths?.map((p) => p.id);

describe("diffReports", () => {
  const before = report("s1", [path("a", []), path("b", [])]);

  it("называет появившиеся и исчезнувшие пути", () => {
    const diff = diffReports(before, report("s2", [path("b", []), path("c", [])]));
    expect(ids(diff?.appeared)).toEqual(["c"]);
    expect(ids(diff?.gone)).toEqual(["a"]);
  });

  it("неполный снимок не доказывает, что путь исчез", () => {
    expect(diffReports(before, report("s2", [], { completeness: "incomplete" }))).toBeNull();
  });

  it("молчит при первом показе, той же проверке и смене цели", () => {
    expect(diffReports(null, before)).toBeNull();
    expect(diffReports(before, before)).toBeNull();
    expect(diffReports(before, report("s2", [], { goal_id: "db_admin" }))).toBeNull();
  });
});

describe("pickPair", () => {
  /** Числа путей от старого снимка к новому. */
  const history = (...counts: (number | null)[]) =>
    counts.map(
      (count, i) =>
        ({
          id: `s${i}`,
          goal_id: "db_any",
          completeness: "complete",
          completed_at: `2026-12-24T10:00:${String(i).padStart(2, "0")}Z`,
          found_confirmed_count: count,
          operations_checked: true,
        }) as unknown as SnapshotListItem
    );

  it("берёт начало снижения, а не промежуточную проверку между правками", () => {
    expect(pickPair(history(3, 1, 0, 0), "db_any")).toEqual({ before: "s0", after: "s3" });
  });

  it("не заходит в более раннюю историю", () => {
    expect(pickPair(history(9, 0, 3, 1, 0), "db_any")).toEqual({ before: "s2", after: "s4" });
  });

  it("правка открыла скрытый обход: берёт исходную сеть, а не середину серии", () => {
    expect(pickPair(history(3, 3, 0), "db_any")).toEqual({ before: "s0", after: "s2" });
  });

  it("не принимает за начало серии то, что было до долгой паузы", () => {
    const items = history(4, 3, 3, 0);
    items[0].completed_at = "2026-12-24T09:49:50Z";
    items[1].completed_at = "2026-12-24T09:50:00Z";
    expect(pickPair(items, "db_any")).toEqual({ before: "s1", after: "s3" });
  });

  it("пропускает снимок раунда, где сервисы ещё не проверены", () => {
    const items = history(3, 4, 0);
    items[1].operations_checked = false;
    expect(pickPair(items, "db_any")).toEqual({ before: "s0", after: "s2" });
  });

  it("если путей стало больше, сравнивает с последним отличием", () => {
    expect(pickPair(history(0, 0, 2), "db_any")).toEqual({ before: "s1", after: "s2" });
  });

  it("без счётчиков берёт соседний снимок, одного снимка мало", () => {
    expect(pickPair(history(null, null), "db_any")).toEqual({ before: "s0", after: "s1" });
    expect(pickPair(history(1), "db_any")).toBeNull();
    expect(pickPair(history(1, 0), "db_admin")).toBeNull();
  });
});
