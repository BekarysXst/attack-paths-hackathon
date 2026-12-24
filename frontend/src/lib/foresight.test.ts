import { describe, expect, it } from "vitest";
import type { ForesightChange, ForesightResponse } from "../api/types";
import { answerFor, foresightHeadline, openingGroups } from "./foresight";

function change(extra: Partial<ForesightChange>): ForesightChange {
  return {
    id: "grant_key.bak.ws.ops",
    kind: "grant_key",
    title: "Разрешить вход с ws на bak по SSH-ключу (ops)",
    node_id: "bak",
    other_node_id: "ws",
    verdict: "safe",
    new_paths_count: 0,
    easiest_route: [],
    easiest_score: null,
    missing: [],
    ...extra,
  };
}

function response(extra: Partial<ForesightResponse>): ForesightResponse {
  return {
    snapshot_id: "s",
    goal_id: "db_any",
    closed_now: true,
    reliable: true,
    checked_count: 130,
    opening_count: 13,
    items: [],
    strengthening: [],
    chokepoints: [],
    ...extra,
  };
}

describe("прогноз", () => {
  it("не обещает закрытую базу по неполным данным", () => {
    expect(foresightHeadline(response({ reliable: false, closed_now: false, opening_count: 0 }))).toBe(
      "Данные неполные, прогноз неточный"
    );
  });

  it("согласует числа и глаголы", () => {
    expect(foresightHeadline(response({}))).toBe("Базу снова откроют 13 изменений из 130");
    expect(foresightHeadline(response({ opening_count: 1 }))).toBe(
      "Базу снова откроет 1 изменение из 130"
    );
    expect(foresightHeadline(response({ opening_count: 0 }))).toBe(
      "Ни одно из 130 изменений не откроет базу"
    );
    expect(foresightHeadline(response({ closed_now: false, opening_count: 38 }))).toBe(
      "Ещё больше путей откроют 38 изменений из 130"
    );
  });

  it("отвечает «нельзя», «можно» и «не уверены»", () => {
    const opens = change({ verdict: "opens", new_paths_count: 2, easiest_route: ["ws", "bak", "db"] });
    expect(answerFor(opens, true)).toEqual({
      tone: "danger",
      title: "Нельзя: до базы откроются 2 пути",
      detail: "Самый лёгкий: ws → bak → db.",
    });
    expect(answerFor(opens, false).title).toBe("Нельзя: до базы откроются 2 новых пути");
    expect(answerFor(change({}), true).tone).toBe("ok");
    expect(answerFor(change({ verdict: "unclear" }), true).tone).toBe("warn");
  });

  it("показывает только опасное, лёгкие пути первыми", () => {
    const groups = openingGroups(
      response({
        items: [
          change({ verdict: "opens", easiest_score: 6 }),
          change({ id: "open_ssh.app.user", kind: "open_ssh", verdict: "opens", easiest_score: 4 }),
          change({ id: "copy_key.dev.x", kind: "copy_key" }),
        ],
      })
    );
    expect(groups.map((g) => g.id)).toEqual(["open_ssh", "grant_key"]);
  });
});
