import type { LabAction, RemediationMeasureSpec } from "../api/types";
import type { Tone } from "../components/ui";
import { manualInstruction } from "./words";

/** Меры с готовой командой. Остальные делают руками по инструкции. */
export function runnableMeasures(measures: RemediationMeasureSpec[]): RemediationMeasureSpec[] {
  return measures.filter((m) => !manualInstruction(m.command_template));
}

export function actionState(action: LabAction): { tone: Tone; text: string } {
  if (action.status === "running") {
    return { tone: "accent", text: `Выполняется на ${nodeList(action)}` };
  }
  if (action.status === "failed") {
    return { tone: "danger", text: action.message ?? "Не выполнено" };
  }
  return action.undone
    ? { tone: "neutral", text: "Выполнено, потом отменено" }
    : { tone: "ok", text: `Выполнено на ${nodeList(action)}` };
}

function nodeList(action: LabAction): string {
  const count = action.node_ids.length;
  return `${count === 1 ? "узле" : "узлах"} ${action.node_ids.join(", ")}`;
}
