import type { NodeCoverage, NodeSpec } from "../api/types";
import { monotonicNow } from "../hooks/useLab";
import type { LabStore } from "../hooks/useLab";
import { ageMs } from "../lib/clock";
import { countOf, formatSpan } from "../lib/format";
import { buildHops } from "../lib/pathGraph";
import { factSummary } from "../lib/words";
import { Tag, ToneIcon } from "./ui";

/** Всё, что известно об узле. Один и тот же текст на сцене и на карте стенда. */
export function NodeInfo({
  node,
  coverage,
  store,
  service = false,
}: {
  node: NodeSpec;
  coverage: NodeCoverage[];
  store: LabStore;
  service?: boolean;
}) {
  const { lab, report, clock } = store;
  const state = coverage.find((c) => c.node_id === node.id);
  const age = ageMs(state?.last_report_at, clock, monotonicNow());
  const through = (report?.confirmed_paths ?? []).filter((p) =>
    buildHops(p).some((h) => h.from === node.id || h.to === node.id || h.carriedFrom === node.id)
  );
  const facts = (report?.snapshot.facts ?? []).filter(
    (f) =>
      f.node_id === node.id &&
      f.status === "active" &&
      f.fact_type !== "network_reachability" &&
      f.fact_type !== "mgmt_isolation"
  );
  const fresh = state?.status === "fresh";
  return (
    <>
      <h2>
        {node.name} <span className="mono muted">{node.id}</span>
      </h2>
      <p className="with-icon">
        <ToneIcon tone={fresh ? "ok" : "warn"} />
        {fresh ? "На связи" : state?.status === "missing" ? "Ещё не отвечал" : "Молчит"}
        {age !== null && `, отчёт ${formatSpan(age)} назад`}
      </p>
      <p>
        {through.length > 0
          ? `Через узел проходит ${countOf(through.length, "путь", "пути", "путей")} до базы.`
          : "Через узел найденные пути не проходят."}
      </p>
      <h3>Адреса</h3>
      <ul className="plain-list">
        {node.app_networks.map((net) => (
          <li key={net}>
            {lab?.networks.find((n) => n.id === net)?.name.replace(/\s*\(.*\)$/, "") ?? net}:{" "}
            <span className="mono">{node.addresses[net] ?? "нет"}</span>
          </li>
        ))}
        {service && (
          <li>
            Служебная сеть: <span className="mono">{node.addresses[node.mgmt_network] ?? "нет"}</span>
          </li>
        )}
      </ul>
      <h3>Что известно</h3>
      <ul className="plain-list">
        {facts.map((fact) => (
          <li key={fact.id}>
            {factSummary(fact)} {fact.source === "manual" && <Tag tone="accent">от человека</Tag>}
          </li>
        ))}
        {facts.length === 0 && <li className="muted">Свежих фактов нет.</li>}
      </ul>
    </>
  );
}
