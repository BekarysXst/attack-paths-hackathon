import { useState } from "react";
import { NodeInfo } from "../components/NodeInfo";
import { StandDiagram } from "../components/StandDiagram";
import { Empty } from "../components/ui";
import type { LabStore } from "../hooks/useLab";

export function MapView({ store }: { store: LabStore }) {
  const { lab, report, names } = store;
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
          <NodeInfo node={node} coverage={coverage} store={store} service={service} />
        </aside>
      </div>
    </div>
  );
}
