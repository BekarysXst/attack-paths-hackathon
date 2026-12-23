import type { Fact, RemediationMeasureSpec } from "../api/types";

/**
 * Сведения человека, которые мера делает неверными. Агент такого увидеть не может,
 * поэтому после команды их отзывает тоже человек, иначе путь останется на экране.
 */
export function factsToRevoke(measure: RemediationMeasureSpec, facts: Fact[]): Fact[] {
  return facts.filter(
    (fact) =>
      fact.source === "manual" &&
      fact.status === "active" &&
      measure.effects.some((effect) => {
        if (effect.kind === "revoke_stored_credential") {
          return (
            fact.fact_type === "stored_credential" &&
            fact.node_id === effect.node_id &&
            (effect.cred_id === null || effect.cred_id === (fact.attributes.cred_id ?? fact.id))
          );
        }
        if (effect.kind === "remove_simulated_vuln") {
          return (
            fact.fact_type === "simulated_vuln" &&
            fact.node_id === effect.node_id &&
            (effect.scenario_name === null || effect.scenario_name === (fact.scenario_name ?? fact.id))
          );
        }
        return false;
      })
  );
}
