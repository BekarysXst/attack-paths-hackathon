import type { ManualFactType } from "../api/types";
import { draftProblem, draftToRequest, emptyDraft, TEMPLATES } from "./manualFact";

/** Белый список сервера (backend/api/fact_policy.py). */
const ALLOWED: Record<ManualFactType, string[]> = {
  password_reuse: ["group_id", "nodes", "target_service", "target_access_level", "target_user", "scope"],
  stored_credential: [
    "cred_id",
    "cred_kind",
    "target_node",
    "target_service",
    "target_port",
    "target_access_level",
    "scope",
  ],
  simulated_vuln: [
    "target_service",
    "target_port",
    "grants_access_level",
    "requires_reachable_from",
    "scope",
  ],
};
const NOW = Date.parse("2026-12-24T12:00:00Z");

describe("ручной факт", () => {
  it.each(TEMPLATES.map((t) => t.type))("шаблон %s: достаточно выбрать узлы", (type) => {
    const draft = { ...emptyDraft(type, "Оператор"), from: "dev", to: "bak", user: "ops" };
    expect(draftProblem(draft)).toBeNull();
    const request = draftToRequest(draft, NOW, "ab12");
    expect(ALLOWED[type]).toEqual(expect.arrayContaining(Object.keys(request.attributes ?? {})));
    expect(JSON.stringify(request)).not.toMatch(/"(password|secret|private_key|hash|token)"/i);
    expect(request.is_simulation ?? false).toBe(type === "simulated_vuln");
  });

  it("срок действия считается от часов сервера", () => {
    const draft = { ...emptyDraft("password_reuse", "Оператор"), from: "dev", to: "bak" };
    expect(draftToRequest({ ...draft, lifetimeMinutes: 60 }, NOW, "x").expires_at).toBe(
      "2026-12-24T13:00:00.000Z"
    );
    expect(draftToRequest(draft, NOW, "x").expires_at).toBeNull();
  });

  it("ошибки объясняются до отправки", () => {
    const draft = emptyDraft("stored_credential", "Оператор");
    expect(draftProblem(draft)).toBe("Выберите узел");
    expect(draftProblem({ ...draft, from: "web", to: "web" })).toBe("Узлы должны различаться");
    expect(draftProblem({ ...draft, from: "web", to: "db", port: "70000" })).toMatch(/Порт/);
    expect(draftProblem({ ...draft, from: "web", to: "db", rationale: "" })).toMatch(/откуда/);
  });
});
