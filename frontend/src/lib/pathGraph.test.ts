import { buildCarries, buildEdges, buildHops, placeNodes } from "./pathGraph";
import { action, path } from "./testData";

/** Ключ взят на dev, применён с app: участники по порядку — ws, dev, app, db. */
const branching = path(
  "p1",
  [
    action("ws", "dev"),
    action("ws", "app"),
    action("app", "db", { carried_from_node: "dev", carried_kind: "ssh_key" }),
  ],
  { nodes_involved: ["ws", "app", "dev", "db"] }
);

describe("buildEdges", () => {
  it("рисует только настоящие переходы, а не соседей по списку участников", () => {
    const keys = buildEdges([branching]).map((e) => e.key);
    expect(keys).toEqual(["ws>dev", "ws>app", "app>db"]);
    expect(keys).not.toContain("dev>db");
  });

  it("общий переход нескольких путей — одна линия", () => {
    const other = path("p2", [action("ws", "app"), action("app", "db")]);
    const edge = buildEdges([branching, other]).find((e) => e.key === "ws>app");
    expect(edge?.pathIds).toEqual(["p1", "p2"]);
  });

  it("действие внутри узла линией не становится", () => {
    const local = path("p3", [action("ws", "db"), action("db", "db")]);
    expect(buildEdges([local])).toHaveLength(1);
    expect(buildHops(local)[1].local).toBe(true);
  });
});

describe("buildCarries", () => {
  it("показывает перенос ключа от места, где он взят, к месту, откуда применён", () => {
    expect(buildCarries(branching)).toEqual([
      { key: "dev~app#3", from: "dev", to: "app", hopNumber: 3, kind: "ssh_key" },
    ]);
  });

  it("переноса нет, если ключ лежал там же, откуда вошли", () => {
    const same = path("p4", [action("app", "db", { carried_from_node: "app" })]);
    expect(buildCarries(same)).toEqual([]);
  });
});

describe("placeNodes", () => {
  it("ставит старт слева, цель справа, узлы двух сетей — перед целью", () => {
    const node = (id: string, networks: string[], isStart = false, isTarget = false) => ({
      id,
      networks,
      isStart,
      isTarget,
    });
    const { cells, columns } = placeNodes([
      node("ws", ["user"], true),
      node("web", ["user"]),
      node("dev", ["user"]),
      node("app", ["user", "core"]),
      node("bak", ["user", "core"]),
      node("db", ["core"], false, true),
    ]);
    expect(columns).toBe(4);
    expect(cells.get("ws")).toEqual({ column: 0, row: 0.5 });
    expect(cells.get("dev")).toEqual({ column: 1, row: 1 });
    expect(cells.get("app")).toEqual({ column: 2, row: 0 });
    expect(cells.get("db")).toEqual({ column: 3, row: 0.5 });
  });
});
