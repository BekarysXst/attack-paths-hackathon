import { describe, expect, it } from "vitest";
import type { Fact, RemediationMeasureSpec } from "../api/types";
import { factsToRevoke } from "./planFacts";

const fact = (over: Partial<Fact>) =>
  ({
    id: "f1",
    fact_type: "stored_credential",
    node_id: "web",
    source: "manual",
    status: "active",
    scenario_name: null,
    attributes: { cred_id: "cred-web-app-ssh" },
    ...over,
  }) as unknown as Fact;
const measure = (effect: object) =>
  ({ effects: [{ node_id: "web", cred_id: null, scenario_name: null, ...effect }] }) as unknown as RemediationMeasureSpec;

describe("factsToRevoke", () => {
  const byCred = measure({ kind: "revoke_stored_credential", cred_id: "cred-web-app-ssh" });

  it("находит сведение, которое закрывает мера", () => {
    expect(factsToRevoke(byCred, [fact({})]).map((f) => f.id)).toEqual(["f1"]);
    const sim = fact({ fact_type: "simulated_vuln", scenario_name: "SIM-WEB-01", attributes: {} });
    expect(factsToRevoke(measure({ kind: "remove_simulated_vuln", scenario_name: "SIM-WEB-01" }), [sim])).toHaveLength(1);
  });

  it("не трогает чужие, уже отозванные и автоматические сведения", () => {
    const others = [
      fact({ node_id: "app" }),
      fact({ status: "revoked" }),
      fact({ source: "auto" }),
      fact({ attributes: { cred_id: "другой" } }),
    ];
    expect(factsToRevoke(byCred, others)).toEqual([]);
    expect(factsToRevoke(measure({ kind: "disable_ssh_password_auth" }), [fact({})])).toEqual([]);
  });
});
