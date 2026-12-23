import type { Fact, ManualFactCreateRequest, ManualFactType } from "../api/types";

export interface ManualDraft {
  type: ManualFactType;
  from: string;
  to: string;
  service: "ssh" | "db" | "http";
  port: string;
  user: string;
  admin: boolean;
  scenario: string;
  rationale: string;
  author: string;
  lifetimeMinutes: number;
  /** Исправление создаёт новую запись со ссылкой на прежнюю. */
  supersedes: Fact | null;
}

export const DEFAULT_PORT: Record<ManualDraft["service"], string> = {
  ssh: "22",
  db: "5432",
  http: "8080",
};

export const TEMPLATES: {
  type: ManualFactType;
  title: string;
  hint: string;
  draft: Partial<ManualDraft>;
}[] = [
  {
    type: "password_reuse",
    title: "Одинаковый пароль",
    hint: "На двух узлах у учётной записи один и тот же пароль",
    draft: { service: "ssh", port: "22", rationale: "Известно со слов администратора" },
  },
  {
    type: "stored_credential",
    title: "Сохранённый доступ",
    hint: "На узле лежат готовые учётные данные к другому узлу",
    draft: { service: "db", port: "5432", rationale: "Найдено в настройках приложения" },
  },
  {
    type: "simulated_vuln",
    title: "Учебная уязвимость",
    hint: "Считаем службу уязвимой, без настоящего взлома",
    draft: { service: "http", port: "8080", rationale: "Учебный сценарий для показа" },
  },
];

export function emptyDraft(type: ManualFactType, author: string): ManualDraft {
  return {
    type,
    from: "",
    to: "",
    service: "ssh",
    port: "22",
    user: "",
    admin: false,
    scenario: "SIM-01",
    rationale: "",
    author,
    lifetimeMinutes: 0,
    supersedes: null,
    ...TEMPLATES.find((t) => t.type === type)?.draft,
  };
}

export function draftFromFact(fact: Fact, author: string): ManualDraft {
  const a = fact.attributes;
  const service = a.target_service === "db" || a.target_service === "http" ? a.target_service : "ssh";
  return {
    ...emptyDraft(fact.fact_type as ManualFactType, author),
    from: fact.node_id,
    to: fact.target_node_id ?? "",
    service,
    port: a.target_port !== undefined ? String(a.target_port) : DEFAULT_PORT[service],
    user: typeof a.target_user === "string" ? a.target_user : "",
    admin: a.target_access_level === "admin" || a.grants_access_level === "admin",
    scenario: fact.scenario_name ?? "SIM-01",
    rationale: fact.rationale,
    supersedes: fact,
  };
}

export function draftProblem(draft: ManualDraft): string | null {
  if (!draft.from) {
    return "Выберите узел";
  }
  if (draft.type !== "simulated_vuln" && !draft.to) {
    return "Выберите второй узел";
  }
  if (draft.type !== "simulated_vuln" && draft.to === draft.from) {
    return "Узлы должны различаться";
  }
  const port = Number(draft.port);
  if (draft.type !== "password_reuse" && (!Number.isInteger(port) || port < 1 || port > 65535)) {
    return "Порт — число от 1 до 65535";
  }
  if (draft.type === "simulated_vuln" && !draft.scenario.trim()) {
    return "Назовите учебный сценарий";
  }
  if (draft.rationale.trim().length < 3) {
    return "Напишите, откуда это известно";
  }
  return draft.author.trim() ? null : "Укажите, кто вносит сведения";
}

/** Собираем запрос только из разрешённых атрибутов: ни паролей, ни ключей здесь нет. */
export function draftToRequest(
  draft: ManualDraft,
  serverNowMs: number,
  suffix: string
): ManualFactCreateRequest {
  const level = draft.admin ? "admin" : "any";
  const kept = draft.supersedes?.attributes ?? {};
  const base = {
    fact_type: draft.type,
    node_id: draft.from,
    rationale: draft.rationale.trim(),
    author: draft.author.trim(),
    expires_at:
      draft.lifetimeMinutes > 0
        ? new Date(serverNowMs + draft.lifetimeMinutes * 60000).toISOString()
        : null,
    supersedes_fact_id: draft.supersedes?.id ?? null,
  };
  if (draft.type === "password_reuse") {
    const user = draft.user.trim();
    return {
      ...base,
      target_node_id: draft.to,
      subject: `Одинаковый пароль${user ? ` ${user}` : ""} на ${draft.from} и ${draft.to}`,
      attributes: {
        group_id: String(kept.group_id ?? `grp-${draft.from}-${draft.to}-${suffix}`),
        nodes: [draft.from, draft.to],
        target_service: "ssh",
        target_access_level: level,
        ...(user ? { target_user: user } : {}),
      },
    };
  }
  if (draft.type === "stored_credential") {
    return {
      ...base,
      target_node_id: draft.to,
      subject: `Сохранённый доступ ${draft.from} -> ${draft.to}:${draft.port}`,
      attributes: {
        cred_id: String(kept.cred_id ?? `cred-${draft.from}-${draft.to}-${suffix}`),
        ...(kept.cred_kind !== undefined ? { cred_kind: kept.cred_kind } : {}),
        target_service: draft.service,
        target_port: Number(draft.port),
        target_access_level: level,
      },
    };
  }
  return {
    ...base,
    target_node_id: draft.from,
    subject: `Имитация: уязвимая служба ${draft.from}:${draft.port} (${draft.scenario.trim()})`,
    is_simulation: true,
    scenario_name: draft.scenario.trim(),
    attributes: {
      target_service: draft.service,
      target_port: Number(draft.port),
      grants_access_level: level,
      ...(kept.requires_reachable_from !== undefined
        ? { requires_reachable_from: kept.requires_reachable_from }
        : {}),
    },
  };
}
