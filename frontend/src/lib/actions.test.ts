import { describe, expect, it } from "vitest";
import type { LabAction, RemediationMeasureSpec } from "../api/types";
import { actionState, runnableMeasures } from "./actions";

const action = (over: Partial<LabAction>) =>
  ({ status: "done", node_ids: ["app"], message: null, undone: false, ...over }) as LabAction;

describe("действия с экрана", () => {
  it("ручную меру кнопкой не запускаем", () => {
    const auto = { command_template: "docker exec lab-app /usr/local/bin/lab-remediate.sh restrict-ssh-user" };
    const manual = { command_template: "# Вручную: удалить сохранённые данные" };
    expect(runnableMeasures([auto, manual] as RemediationMeasureSpec[])).toEqual([auto]);
  });

  it("называет узлы, а при отказе показывает причину", () => {
    expect(actionState(action({ status: "running", node_ids: ["app", "bak"] })).text).toBe(
      "Выполняется на узлах app, bak"
    );
    expect(actionState(action({ undone: true })).tone).toBe("neutral");
    const failed = actionState(action({ status: "failed", message: "Нет ответа от узлов: bak" }));
    expect(failed).toEqual({ tone: "danger", text: "Нет ответа от узлов: bak" });
  });
});
