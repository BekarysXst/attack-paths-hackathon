import { computeFreshness, FreshnessInput } from "./freshness";
import { live, report } from "./testData";

const base: FreshnessInput = {
  link: "ok",
  live: live(),
  report: report("s1", []),
  latestSnapshotId: "s1",
  resolvedLatestId: "s1",
  checking: false,
  goalId: "db_any",
};
const kind = (extra: Partial<FreshnessInput>) => computeFreshness({ ...base, ...extra }).kind;

describe("computeFreshness", () => {
  it("старый снимок актуален, если узлы на связи и ничего не менялось", () => {
    const old = report("s1", [], { completed_at: "2026-12-20T00:00:00Z" });
    const view = computeFreshness({ ...base, report: old });
    expect(view.kind).toBe("current");
    expect(view.trusted).toBe(true);
  });

  it("изменение на стенде снимает доверие даже у минутного снимка", () => {
    const view = computeFreshness({
      ...base,
      live: live({ changed_since_snapshot: true, changes_count: 2 }),
    });
    expect(view.kind).toBe("changed");
    expect(view.trusted).toBe(false);
    expect(view.detail).toContain("2 изменения");
  });

  it("молчащий узел назван по имени, знаменатель всегда 6", () => {
    const view = computeFreshness({
      ...base,
      live: live({
        fresh_nodes_count: 5,
        node_coverage: [{ node_id: "app", status: "stale" }] as never,
      }),
      nodeName: () => "Приложение",
    });
    expect(view.kind).toBe("nodes_silent");
    expect(view.title).toBe("На связи 5 из 6 узлов");
    expect(view.detail).toContain("Приложение");
  });

  it("доверия нет без связи, без сравнения и во время проверки", () => {
    expect(kind({ link: "lost" })).toBe("no_link");
    expect(kind({ link: "connecting" })).toBe("connecting");
    expect(kind({ checking: true })).toBe("checking");
    expect(kind({ report: null })).toBe("no_report");
    expect(kind({ live: null })).toBe("unknown");
    expect(kind({ live: live({ changed_since_snapshot: null }) })).toBe("unknown");
  });

  it("отчёт другой цели не выдаётся за ответ", () => {
    expect(kind({ goalId: "db_admin" })).toBe("other_goal");
    expect(kind({ goalId: "db_admin", resolvedLatestId: null })).toBe("loading_new");
  });

  it("сравнение с другим снимком к отчёту на экране не относится", () => {
    const newer = live({ compared_snapshot_id: "s2" });
    expect(kind({ live: newer, latestSnapshotId: "s2" })).toBe("loading_new");
    expect(kind({ live: newer, latestSnapshotId: "s2", resolvedLatestId: "s2" })).toBe("unknown");
  });
});
