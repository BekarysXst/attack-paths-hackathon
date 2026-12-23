import type {
  ActionCostItem,
  AttackPath,
  Fact,
  FactType,
  LabSummaryResponse,
  OperationCheckResult,
  RejectedSubsetCheck,
  RemediationMeasureSpec,
  Report,
  RoundChange,
} from "../api/types";
import { countOf, shortenIds } from "./format";
import { buildHops, Hop } from "./pathGraph";

export type NodeNames = (nodeId: string) => string;

export function nodeNames(lab: LabSummaryResponse | null): NodeNames {
  const map = new Map((lab?.nodes ?? []).map((n) => [n.id, n.name]));
  return (id) => map.get(id) ?? id;
}

const ACTION_WORDS: Record<string, { short: string; long: string }> = {
  ssh_with_trusted_key: { short: "SSH-ключ", long: "вход по SSH-ключу" },
  ssh_admin_with_trusted_key: {
    short: "SSH-ключ администратора",
    long: "вход администратором по SSH-ключу",
  },
  ssh_with_password_reuse: { short: "Тот же пароль", long: "вход с тем же паролем" },
  ssh_with_stored_cred: {
    short: "Сохранённый доступ",
    long: "вход по сохранённым учётным данным",
  },
  service_access_with_stored_cred: {
    short: "Сохранённый доступ",
    long: "подключение по сохранённым учётным данным",
  },
  db_admin_with_stored_cred: {
    short: "Сохранённый доступ администратора",
    long: "подключение администратором по сохранённым учётным данным",
  },
  service_access_open: { short: "Открытая служба", long: "подключение к службе без входа" },
  exploit_simulated_vuln: {
    short: "Учебная уязвимость",
    long: "использование учебной уязвимости (имитация)",
  },
  priv_esc_with_password_reuse: {
    short: "Права администратора",
    long: "получение прав администратора: пароль совпадает",
  },
  priv_esc_simulated_vuln: {
    short: "Права администратора",
    long: "получение прав администратора через учебную уязвимость",
  },
};

export function actionShort(action: ActionCostItem): string {
  return ACTION_WORDS[action.action_id]?.short ?? action.title;
}

export function actionLong(action: ActionCostItem): string {
  return ACTION_WORDS[action.action_id]?.long ?? action.title;
}

export function carriedNoun(kind: ActionCostItem["carried_kind"]): string {
  switch (kind) {
    case "ssh_key":
      return "ключ";
    case "password":
      return "пароль";
    default:
      return "учётные данные";
  }
}

const CARRIED_TAKEN: Record<string, string> = {
  ssh_key: "ключ взят",
  password: "пароль узнали",
  stored_credential: "учётные данные взяты",
};

export function carriedTaken(kind: ActionCostItem["carried_kind"]): string {
  return CARRIED_TAKEN[kind ?? ""] ?? "доступ получен";
}

/** «вход по SSH-ключу; ключ взят на узле «Среда разработки»». */
export function hopSentence(hop: Hop, names: NodeNames): string {
  const base = actionLong(hop.action);
  return hop.carriedFrom
    ? `${base}; ${carriedTaken(hop.action.carried_kind)} на узле «${names(hop.carriedFrom)}»`
    : base;
}

/** Короткое имя пути: чем он отличается от остальных. */
export function pathTitle(path: AttackPath, names: NodeNames): string {
  const hops = buildHops(path).filter((h) => !h.local);
  const through = [
    ...new Set(
      hops
        .flatMap((h) => [h.from, h.to])
        .concat(hops.map((h) => h.carriedFrom).filter((x): x is string => x !== null))
    ),
  ].filter((id) => id !== path.target_node && id !== hops[0]?.from);
  if (through.length === 0) {
    return "Напрямую";
  }
  const quoted = through.map((id) => `«${names(id)}»`);
  const last = quoted.pop();
  return `Через ${quoted.length > 0 ? `${quoted.join(", ")} и ` : ""}${last}`;
}

/** То же для середины фразы: строчная только первая буква, имена узлов не трогаем. */
export function pathTitleInline(path: AttackPath, names: NodeNames): string {
  const title = pathTitle(path, names);
  return title.charAt(0).toLowerCase() + title.slice(1);
}

export function stepsCount(path: AttackPath): string {
  return countOf(path.actions.length, "шаг", "шага", "шагов");
}

export const FACT_TYPE_LABELS: Record<FactType, string> = {
  open_port: "Открытый порт",
  service: "Служба",
  network_reachability: "Сетевой доступ",
  ssh_key_trust: "Доверенный SSH-ключ",
  ssh_key_identity: "SSH-ключ на узле",
  local_account: "Учётная запись",
  password_reuse: "Одинаковый пароль",
  stored_credential: "Сохранённые учётные данные",
  simulated_vuln: "Учебная уязвимость (имитация)",
  mgmt_isolation: "Служебная сеть",
};

const CHANGE_WORDS: Record<FactType, Record<RoundChange["kind"], string>> = {
  open_port: {
    added: "открылся порт",
    removed: "закрылся порт",
    changed: "изменились настройки порта",
  },
  service: { added: "появилась служба", removed: "пропала служба", changed: "изменилась служба" },
  network_reachability: {
    added: "появился сетевой доступ",
    removed: "пропал сетевой доступ",
    changed: "изменился сетевой доступ",
  },
  ssh_key_trust: {
    added: "разрешён вход по новому SSH-ключу",
    removed: "отозван вход по SSH-ключу",
    changed: "изменились правила входа по SSH-ключу",
  },
  ssh_key_identity: {
    added: "появился SSH-ключ",
    removed: "удалён SSH-ключ",
    changed: "изменился SSH-ключ",
  },
  local_account: {
    added: "появилась учётная запись",
    removed: "удалена учётная запись",
    changed: "изменилась учётная запись",
  },
  password_reuse: {
    added: "отмечен одинаковый пароль",
    removed: "отозвана отметка об одинаковом пароле",
    changed: "изменена отметка об одинаковом пароле",
  },
  stored_credential: {
    added: "отмечены сохранённые учётные данные",
    removed: "отозвана отметка о сохранённых учётных данных",
    changed: "изменена отметка о сохранённых учётных данных",
  },
  simulated_vuln: {
    added: "включена учебная уязвимость",
    removed: "убрана учебная уязвимость",
    changed: "изменена учебная уязвимость",
  },
  mgmt_isolation: {
    added: "получены данные о служебной сети",
    removed: "пропали данные о служебной сети",
    changed: "изменилось состояние служебной сети",
  },
};

export interface ChangeLine {
  key: string;
  nodeId: string;
  sentence: string;
  details: string[];
  source: RoundChange["source"];
  count: number;
}

/** Одинаковые по смыслу изменения на одном узле собираем в строку; доступность — в конец. */
export function describeChanges(changes: RoundChange[], names: NodeNames): ChangeLine[] {
  const groups = new Map<string, ChangeLine & { weight: number }>();
  for (const change of changes) {
    const key = `${change.node_id}|${change.fact_type}|${change.kind}`;
    const existing = groups.get(key);
    if (existing) {
      existing.count += 1;
      existing.details.push(shortenIds(change.subject));
      continue;
    }
    groups.set(key, {
      key,
      nodeId: change.node_id,
      sentence: `На узле «${names(change.node_id)}» ${CHANGE_WORDS[change.fact_type]?.[change.kind] ?? "что-то изменилось"}`,
      details: [shortenIds(change.subject)],
      source: change.source,
      count: 1,
      weight: change.fact_type === "network_reachability" ? 1 : 0,
    });
  }
  return [...groups.values()].sort((a, b) => a.weight - b.weight);
}

const OPERATION_SHORT: Record<string, string> = {
  web_health: "Веб-сервис",
  backup_verify: "Резервная копия",
};

export function operationName(id: string, lab: LabSummaryResponse | null): string {
  return OPERATION_SHORT[id] ?? lab?.working_operations.find((o) => o.id === id)?.name ?? id;
}

export function operationStatus(op: OperationCheckResult): {
  text: string;
  tone: "ok" | "danger" | "warn";
} {
  switch (op.status) {
    case "passed":
      return { text: "работает", tone: "ok" };
    case "failed":
      return { text: "не работает", tone: "danger" };
    case "baseline_failed":
      return { text: "не работал ещё до правок", tone: "warn" };
    case "not_run":
      return { text: "не проверялся", tone: "warn" };
  }
}

/** Серверные тексты иногда называют операции их ID; человеку нужны имена. */
export function humanize(text: string, lab: LabSummaryResponse | null): string {
  let out = shortenIds(text);
  for (const op of lab?.working_operations ?? []) {
    out = out.split(op.id).join(`«${operationName(op.id, lab)}»`);
  }
  return out;
}

export function measuresById(report: Report): Map<string, RemediationMeasureSpec> {
  return new Map(
    [...report.catalog_measures, ...(report.recommended_plan?.measures ?? [])].map((m) => [m.id, m])
  );
}

export interface RejectedMeasure {
  measure: RemediationMeasureSpec;
  why: string;
}

/** Меры, которые рассмотрели и отклонили: они ломают сервис или наблюдение. */
export function rejectedMeasures(
  report: Report,
  lab: LabSummaryResponse | null
): RejectedMeasure[] {
  const byId = measuresById(report);
  const reasons = new Map<string, RejectedSubsetCheck>();
  for (const row of report.recommended_plan?.proof_table ?? []) {
    if (row.measure_ids.length === 1 && row.reason !== "residual_paths") {
      reasons.set(row.measure_ids[0], row);
    }
  }
  const out: RejectedMeasure[] = [];
  for (const measure of byId.values()) {
    const row = reasons.get(measure.id);
    const broken = row?.broken_operations.length ? row.broken_operations : measure.breaks_operations;
    const blind = measure.breaks_observability || row?.reason === "breaks_observability";
    if (!row && broken.length === 0 && !blind) {
      continue;
    }
    const parts: string[] = [];
    if (broken.length > 0) {
      parts.push(`перестанет работать: ${broken.map((id) => operationName(id, lab).toLowerCase()).join(", ")}`);
    }
    if (blind) {
      parts.push("узел перестанет присылать данные, и проверить результат будет нечем");
    }
    out.push({ measure, why: parts.join("; ") || "нарушает работу стенда" });
  }
  return out;
}

export function measureTitle(measure: RemediationMeasureSpec): string {
  return shortenIds(measure.title).replace(/\s*\(запрещённая мера\)\s*/i, "").trim();
}

export function factSummary(fact: Fact): string {
  return shortenIds(fact.subject);
}

/** Мелкая техническая подпись шага для тех, кто хочет проверить: сеть и порт. */
export function hopTechnical(hop: Hop): string | null {
  const { network, port } = hop.action;
  if (hop.local || (!network && !port)) {
    return null;
  }
  return `${hop.to}${port ? `:${port}` : ""}`;
}

/** Меры, построенные по факту, иногда описаны словами: это инструкция, а не команда. */
export function manualInstruction(command: string): string | null {
  const match = /^#\s*Вручную:\s*/i.exec(command.trim());
  return match ? command.trim().slice(match[0].length).replace(/^#\s?/gm, "") : null;
}
