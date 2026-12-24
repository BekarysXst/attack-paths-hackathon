import type { DecoyAlarm, LabSummaryResponse } from "../api/types";
import type { NodeNames } from "./words";
import { countOf } from "./format";

/** Новая попытка с тем же ключом — снова тревога, даже если прошлую уже закрыли. */
export function alarmKey(alarm: DecoyAlarm): string {
  return `${alarm.id}:${alarm.attempts}`;
}

export function alarmTitle(alarm: DecoyAlarm, names: NodeNames): string {
  return alarm.kind === "copied"
    ? `Тревога: ключ-приманку унесли на узел «${names(alarm.seen_node_id)}»`
    : `Тревога: ключом-приманкой пытаются войти на узел «${names(alarm.seen_node_id)}»`;
}

export function alarmText(alarm: DecoyAlarm, names: NodeNames): string {
  const home = `Ключ лежал на узле «${names(alarm.decoy_node_id)}».`;
  if (alarm.kind === "copied") {
    return `${home} Рабочей причины его копировать нет: на этих узлах посторонний.`;
  }
  const from = alarm.source_node_id
    ? `с узла «${names(alarm.source_node_id)}»`
    : `с адреса ${alarm.source_ip ?? "неизвестно"}`;
  const tries = countOf(alarm.attempts, "попытка", "попытки", "попыток");
  return `${home} Вход ${from} под именем ${alarm.user} отклонён, ${tries}.`;
}

/** Команда, которой жюри само проверит приманку: зайти по ней туда, куда видно с узла. */
export function tryDecoyCommand(nodeId: string, lab: LabSummaryResponse): string | null {
  const node = lab.nodes.find((n) => n.id === nodeId);
  const goal = lab.nodes.find((n) => n.is_critical_target);
  const reachable = [goal, ...lab.nodes.filter((n) => n.id === "bak" || n.id === "dev")];
  for (const target of reachable) {
    const network = node?.app_networks.find((n) => target?.app_networks.includes(n));
    const address = network ? target?.addresses[network] : undefined;
    if (target && target.id !== nodeId && address) {
      return (
        `docker exec -u ops lab-${nodeId} ssh -i /home/ops/.ssh/id_ed25519_db_admin ` +
        `-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@${address}`
      );
    }
  }
  return null;
}
