import { describe, expect, it } from "vitest";
import type { DecoyAlarm, LabSummaryResponse } from "../api/types";
import { alarmKey, alarmText, alarmTitle, tryDecoyCommand } from "./decoy";

const names = (id: string) => id.toUpperCase();

function alarm(extra: Partial<DecoyAlarm> = {}): DecoyAlarm {
  return {
    id: "a1",
    kind: "used",
    decoy_node_id: "app",
    seen_node_id: "db",
    source_node_id: "app",
    source_ip: "172.30.0.14",
    user: "root",
    attempts: 1,
    first_at: "2026-12-24T12:00:00Z",
    last_at: "2026-12-24T12:00:00Z",
    ...extra,
  };
}

const lab = {
  nodes: [
    { id: "ws", app_networks: ["user"], addresses: { user: "10.0.0.1" } },
    { id: "app", app_networks: ["user", "core"], addresses: { user: "10.0.0.4", core: "10.1.0.4" } },
    { id: "bak", app_networks: ["user", "core"], addresses: { user: "10.0.0.5", core: "10.1.0.5" } },
    { id: "db", app_networks: ["core"], addresses: { core: "10.1.0.6" }, is_critical_target: true },
  ],
} as unknown as LabSummaryResponse;

describe("приманка", () => {
  it("говорит, откуда, куда и под каким именем", () => {
    expect(alarmTitle(alarm(), names)).toContain("войти на узел «DB»");
    expect(alarmText(alarm(), names)).toBe(
      "Ключ лежал на узле «APP». Вход с узла «APP» под именем root отклонён, 1 попытка."
    );
    expect(alarmText(alarm({ source_node_id: null }), names)).toContain("с адреса 172.30.0.14");
    expect(alarmTitle(alarm({ kind: "copied", seen_node_id: "ws" }), names)).toContain("унесли");
  });

  it("закрытая тревога возвращается при новой попытке", () => {
    expect(alarmKey(alarm({ attempts: 2 }))).not.toBe(alarmKey(alarm()));
  });

  it("ведёт на базу, а без пути в её сеть — на соседа", () => {
    expect(tryDecoyCommand("app", lab)).toMatch(/lab-app .*root@10\.1\.0\.6$/);
    expect(tryDecoyCommand("ws", lab)).toMatch(/lab-ws .*root@10\.0\.0\.5$/);
  });
});
