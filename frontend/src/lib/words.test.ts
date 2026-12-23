import type { LabSummaryResponse, Report, RoundChange } from "../api/types";
import { buildHops } from "./pathGraph";
import { action, path } from "./testData";
import {
  describeChanges,
  hopSentence,
  humanize,
  manualInstruction,
  pathTitle,
  rejectedMeasures,
} from "./words";

const NAMES: Record<string, string> = { ws: "Рабочее место", dev: "Среда разработки", app: "Приложение" };
const names = (id: string) => NAMES[id] ?? id;
const lab = {
  working_operations: [{ id: "web_health", name: "Веб" }],
} as unknown as LabSummaryResponse;

describe("слова о пути", () => {
  const branching = path("p", [
    action("ws", "dev"),
    action("ws", "app"),
    action("app", "db", { carried_from_node: "dev", carried_kind: "ssh_key" }),
  ]);

  it("говорит, где взят ключ", () => {
    expect(hopSentence(buildHops(branching)[2], names)).toBe(
      "вход по SSH-ключу; ключ взят на узле «Среда разработки»"
    );
    expect(hopSentence(buildHops(branching)[0], names)).toBe("вход по SSH-ключу");
  });

  it("называет путь по промежуточным узлам", () => {
    expect(pathTitle(branching, names)).toBe("Через «Среда разработки» и «Приложение»");
    expect(pathTitle(path("d", [action("ws", "db")]), names)).toBe("Напрямую");
  });
});

describe("describeChanges", () => {
  const change = (fact_type: string, subject: string): RoundChange =>
    ({ node_id: "app", fact_type, kind: "added", subject, source: "auto" }) as unknown as RoundChange;

  it("простая фраза; доступность по сети — после причины", () => {
    const lines = describeChanges(
      [
        change("network_reachability", "ws -> app:22"),
        change("network_reachability", "web -> app:22"),
        change("ssh_key_identity", "ключ"),
      ],
      names
    );
    expect(lines.map((l) => l.sentence)).toEqual([
      "На узле «Приложение» появился SSH-ключ",
      "На узле «Приложение» появился сетевой доступ",
    ]);
    expect(lines[1].count).toBe(2);
  });
});

describe("слова о мерах", () => {
  it("«# Вручную:» — инструкция, остальное — команда", () => {
    expect(manualInstruction("# Вручную: удалите строку ключа")).toBe("удалите строку ключа");
    expect(manualInstruction("docker exec lab-app true")).toBeNull();
  });

  it("ID операции заменяется именем", () => {
    expect(humanize("Сбой web_health", lab)).toBe("Сбой «Веб-сервис»");
  });

  it("опасные меры показаны отклонёнными, обычные — нет", () => {
    const measure = (id: string, extra: object) => ({
      id,
      title: id,
      breaks_operations: [],
      breaks_observability: false,
      ...extra,
    });
    const rejected = rejectedMeasures(
      {
        catalog_measures: [
          measure("ok", {}),
          measure("stop-db", { breaks_operations: ["web_health"] }),
          measure("blind", { breaks_observability: true }),
        ],
        recommended_plan: null,
      } as unknown as Report,
      lab
    );
    expect(rejected.map((r) => r.measure.id)).toEqual(["stop-db", "blind"]);
    expect(rejected[0].why).toBe("перестанет работать: веб-сервис");
    expect(rejected[1].why).toMatch(/перестанет присылать данные/);
  });
});
