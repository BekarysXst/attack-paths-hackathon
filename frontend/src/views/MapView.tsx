import { useState } from "react";
import { StandDiagram } from "../components/StandDiagram";
import { Empty, Tag, ToneIcon } from "../components/ui";
import { monotonicNow } from "../hooks/useLab";
import type { LabStore } from "../hooks/useLab";
import { ageMs } from "../lib/clock";
import { countOf, formatSpan } from "../lib/format";
import { buildHops } from "../lib/pathGraph";
import { factSummary } from "../lib/words";

export function MapView({ store }: { store: LabStore }) {
  const { lab, report, names, clock } = store;
  const [nodeId, setNodeId] = useState<string | null>(null);
  const [service, setService] = useState(false);
  if (!lab) {
    return <Empty title="Карта появится, когда ответит сервер" />;
  }
  const coverage = lab.live?.node_coverage ?? report?.snapshot.node_coverage ?? [];
  const node =
    lab.nodes.find((n) => n.id === nodeId) ??
    lab.nodes.find((n) => n.is_critical_target) ??
    lab.nodes[0];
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
    <div className="screen">
      <header className="screen-head section-head">
        <div>
          <h1>Карта стенда</h1>
          <p>Шесть контейнеров в двух сетях. Выберите узел, чтобы увидеть, что о нём известно.</p>
        </div>
        <label className="check">
          <input type="checkbox" checked={service} onChange={(e) => setService(e.target.checked)} />
          <span>Показать служебную сеть</span>
        </label>
      </header>
      <div className="main-grid">
        <section className="panel">
          <StandDiagram
            lab={lab}
            names={names}
            paths={report?.confirmed_paths ?? []}
            selected={null}
            coverage={coverage}
            minHeight={440}
            showService={service}
            activeNodeId={node.id}
            onSelectNode={setNodeId}
          />
          <p className="muted">Стрелки — шаги найденных путей. Нет стрелки — нет и перехода.</p>
        </section>
        <aside className="panel" aria-live="polite">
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
                {lab.networks.find((n) => n.id === net)?.name.replace(/\s*\(.*\)$/, "") ?? net}:{" "}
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
                {factSummary(fact)}{" "}
                {fact.source === "manual" && <Tag tone="accent">от человека</Tag>}
              </li>
            ))}
            {facts.length === 0 && <li className="muted">Свежих фактов нет.</li>}
          </ul>
        </aside>
      </div>
    </div>
  );
}
