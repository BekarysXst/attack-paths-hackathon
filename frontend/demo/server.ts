/**
 * Сервер анализа внутри страницы. Пути, планы и прогнозы не выдуманы: их заранее посчитала
 * настоящая модель (build_data.py). Здесь только состояние стенда, время и переходы.
 */
import type {
  ActionCreateRequest,
  AttackPath,
  CheckRun,
  ComparisonResult,
  DecoyAlarm,
  Fact,
  ForesightResponse,
  JuryRound,
  LabAction,
  LabSummaryResponse,
  ManualFactCreateRequest,
  PlanPreviewResponse,
  Report,
  RoundChange,
} from "../src/api/types";

interface World {
  report: Report;
  previews?: Record<string, PlanPreviewResponse>;
  foresight: { list: ForesightResponse; paths: Record<string, AttackPath[]> };
}

interface Packed {
  lab: LabSummaryResponse;
  pool: unknown[];
  worlds: Record<string, { $: number }>;
}

/** Правки, слабости и отозванные сведения: от них зависит, что найдёт модель. */
interface StandState {
  done: string[];
  weak: string[];
  revoked: string[];
  answered: boolean;
}

const COMMAND_MS = 2000;
const NOTICE_MS = 700;
const CHECKED_MS = 13000;
const REPORT_MS = 1600;
const CHECK_MS = { reports: 1200, operations: 2000, done: 2800 };
const ALARM_MS = 14000;
const ALARM_AFTER_OPEN_MS = 3000;
const TEMP_FACT = "man-temp-password";

const WEAKNESSES: Record<string, { title: string; expected: string; nodes: string[]; foreseen?: string }> = {
  "copy-key": {
    title: "Скопировать закрытый ключ на dev",
    expected: "Появится путь через dev и bak",
    nodes: ["bak", "dev"],
    foreseen: "grant_key.bak.dev.ops",
  },
  "trust-key": {
    title: "Доверить узлу bak ключ рабочего места",
    expected: "Появится короткий путь",
    nodes: ["bak"],
    foreseen: "grant_key.bak.ws.ops",
  },
  "new-account": {
    title: "Создать учётную запись temp на bak",
    expected: "Система спросит, совпадает ли пароль: сама она пароли не читает",
    nodes: ["bak"],
    foreseen: "allow_password.bak",
  },
  "open-key-web": {
    title: "Включить SSH на веб-сервере",
    expected: "Появится вход на web по ключу рабочего места",
    nodes: ["web"],
  },
  "ssh-port": {
    title: "Перенести SSH на app на порт 2222",
    expected: "Новых путей не будет",
    nodes: ["app"],
  },
  "from-limit": {
    title: "Ограничить ключ ws на app одним адресом",
    expected: "Новых путей не будет",
    nodes: ["app"],
  },
};
const WEAK_ORDER = Object.keys(WEAKNESSES);

class Refusal extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message);
  }
}

const iso = (ms: number): string => new Date(ms).toISOString();
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const hex = (): string => Math.random().toString(16).slice(2, 10).padStart(8, "0");

async function unpack(dataUrl: string): Promise<Packed> {
  const binary = atob(dataUrl.slice(dataUrl.indexOf(",") + 1));
  const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  return (await new Response(stream).json()) as Packed;
}

class DemoServer {
  private readonly resolved: unknown[] = [];
  private state: StandState = { done: [], weak: [], revoked: [], answered: false };
  private manual: Fact[];
  private manualVersion = 1;
  private readonly reports = new Map<string, { report: Report; world: World; weak: string[] }>();
  private order: string[] = [];
  private actions: LabAction[] = [];
  private checks = new Map<string, CheckRun>();
  private round: (JuryRound & { active: boolean }) | null = null;
  private noticedAt = 0;
  private planted: string[] = [];
  private alarms: DecoyAlarm[] = [];
  private goal = "db_any";
  private changed = false;
  private queue: { at: number; run: (at: number) => void; tag: string }[] = [];
  private readonly started = Date.now();

  constructor(private readonly packed: Packed) {
    this.manual = clone(
      this.world("db_any").report.snapshot.facts.filter((f) => f.source === "manual")
    ).map((f) => ({ ...f, observed_at: iso(this.started - 5_400_000) }));
    this.publish(this.started - 42_000);
  }

  // ---------------------------------------------------------------- данные модели

  private expand(value: unknown): unknown {
    if (Array.isArray(value)) {
      return value.map((v) => this.expand(v));
    }
    if (value && typeof value === "object") {
      const ref = (value as { $?: number }).$;
      if (ref !== undefined) {
        return (this.resolved[ref] ??= this.expand(this.packed.pool[ref]));
      }
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, this.expand(v)]));
    }
    return value;
  }

  /** Состояние стенда в готовых ответах; редкое сочетание сводим к ближайшему посчитанному. */
  private world(goal: string): World {
    const { done, revoked, answered } = this.state;
    const weak = WEAK_ORDER.filter((w) => this.state.weak.includes(w));
    const catalog = done.filter((m) => m.startsWith("M-"));
    for (const weakest of [weak, weak.slice(0, 2), weak.slice(0, 1), []]) {
      for (const measures of [done, catalog, catalog.filter((m) => m === "M-01" || m === "M-03"), []]) {
        for (const lost of [revoked, []]) {
          const temp = answered && weakest.includes("new-account");
          const key = [
            [...measures].sort().join("+"),
            [...weakest].sort().join("+"),
            [...lost].sort().join("+"),
            temp ? "temp" : "",
            goal,
          ].join("|");
          const found = this.packed.worlds[key];
          if (found) {
            return this.expand(found) as World;
          }
        }
      }
    }
    throw new Refusal(500, "demo", "В макете нет такого состояния");
  }

  // ---------------------------------------------------------------- время

  /** События происходят в свой срок, даже если вкладка спала. */
  tick(): void {
    for (;;) {
      const now = Date.now();
      const next = this.queue.filter((e) => e.at <= now).sort((a, b) => a.at - b.at)[0];
      if (!next) {
        return;
      }
      this.queue.splice(this.queue.indexOf(next), 1);
      next.run(next.at);
    }
  }

  private plan(after: number, tag: string, run: (at: number) => void, from = Date.now()): void {
    this.queue = this.queue.filter((e) => e.tag !== tag);
    this.queue.push({ at: from + after, run, tag });
  }

  private publish(at: number, goal = this.goal): Report {
    const world = this.world(goal);
    const report = clone(world.report);
    const id = `snap-${iso(at).replace(/\D/g, "").slice(0, 14)}-${hex()}`;
    report.snapshot_id = id;
    Object.assign(report.snapshot, {
      id,
      started_at: iso(at - 900),
      completed_at: iso(at),
      manual_facts_version: this.manualVersion,
    });
    report.snapshot.node_coverage.forEach((c, i) => {
      Object.assign(c, { status: "fresh", last_report_at: iso(at - 400 * (i + 1)), age_seconds: 1 });
    });
    for (const fact of report.snapshot.facts) {
      fact.observed_at =
        fact.source === "auto"
          ? iso(at - 1500)
          : (this.manual.find((m) => m.id === fact.id)?.observed_at ?? iso(at));
    }
    for (const op of report.working_operations) {
      op.checked_at = iso(at - 300);
    }
    if (report.recommended_plan) {
      report.recommended_plan.source_snapshot_id = id;
      report.recommended_plan.source_manual_facts_version = this.manualVersion;
    }
    Object.assign(report.summary, { last_complete_snapshot_id: id, last_complete_at: iso(at) });
    this.reports.set(id, { report, world, weak: [...this.state.weak] });
    this.order.unshift(id);
    this.changed = false;
    return report;
  }

  /** Стенд изменился: узлы присылают отчёты, раунд видит изменение, потом готов новый снимок. */
  private standChanged(at: number): void {
    this.changed = true;
    this.plan(NOTICE_MS, "notice", () => this.noticeInRound(), at);
    this.plan(
      REPORT_MS,
      "publish",
      (when) => {
        const round = this.round?.active ? this.round : null;
        const report = this.publish(when, round?.goal_id ?? this.goal);
        if (round) {
          this.noticeInRound();
          this.findNewPaths(round, report, when);
        }
      },
      at
    );
  }

  // ---------------------------------------------------------------- раунд

  private noticeInRound(): void {
    const round = this.round;
    const baseline = round && this.reports.get(round.baseline_snapshot_id)?.report;
    if (!round?.active || !baseline) {
      return;
    }
    round.changes = factChanges(baseline.snapshot.facts, this.world(round.goal_id).report.snapshot.facts);
    const passed = Date.now() - Date.parse(round.started_at);
    round.change_offset_ms = round.changes.length === 0 ? null : (round.change_offset_ms ?? Math.max(0, passed - NOTICE_MS));
    this.noticedAt = passed;
    round.open_questions = this.world(round.goal_id).report.attention_items?.length ?? 0;
    round.changed_fact_ids = round.changes.map((c) => c.fact_id);
    round.data_sources = [...new Set(round.changes.map((c) => c.source))];
  }

  private findNewPaths(round: JuryRound, report: Report, at: number): void {
    const known = new Set(this.reports.get(round.baseline_snapshot_id)?.report.confirmed_paths.map((p) => p.id));
    const fresh = report.confirmed_paths.filter((p) => !known.has(p.id)).map((p) => p.id);
    round.new_conditional_path_ids = report.conditional_paths.map((p) => p.id);
    if (round.status !== "running" || fresh.length === 0) {
      return;
    }
    Object.assign(round, {
      status: "awaiting_render",
      detected_snapshot_id: report.snapshot_id,
      detected_at: iso(at),
      new_path_ids: fresh,
    });
    round.events.push({
      timestamp: iso(at),
      kind: "paths_detected",
      message: `Обнаружено новых путей до цели: ${fresh.length}`,
      snapshot_id: report.snapshot_id,
    });
  }

  /** Как на сервере: лимит идёт от изменения стенда, до него время стоит. */
  private sinceChange(round: JuryRound): number {
    const offset = round.change_offset_ms ?? null;
    return offset === null ? 0 : Math.max(0, Date.now() - Date.parse(round.started_at) - offset);
  }

  private roundView(id: string): JuryRound {
    if (this.round?.id !== id) {
      throw new Refusal(404, "not_found", "Раунд не найден");
    }
    const round = this.round;
    // Как на сервере: через 120 с после изменения без нового пути раунд заканчивается сам.
    if (
      round.active &&
      round.status === "running" &&
      (round.change_offset_ms ?? null) !== null &&
      !round.open_questions &&
      round.new_conditional_path_ids!.length === 0 &&
      this.sinceChange(round) >= round.limit_ms
    ) {
      return this.closeRound(id, { reason: "", conclude: true });
    }
    const { active, ...view } = this.round;
    const passed = Date.now() - Date.parse(view.started_at);
    const checked = view.status === "running" && view.changes!.length > 0 && passed - this.noticedAt > CHECKED_MS;
    return active ? { ...view, elapsed_ms: this.sinceChange(view), checked_without_path: checked } : view;
  }

  private startRound(baseline: string): JuryRound {
    if (this.round?.active) {
      throw new Refusal(409, "conflict", "Раунд уже идёт");
    }
    if (baseline !== this.order[0] || this.changed) {
      throw new Refusal(409, "stale_baseline", "Исходный снимок устарел");
    }
    const now = iso(Date.now());
    const id = `round-${hex()}`;
    this.round = {
      active: true,
      id,
      baseline_snapshot_id: baseline,
      goal_id: this.goal,
      status: "running",
      started_at: now,
      detected_snapshot_id: null,
      detected_at: null,
      shown_at: null,
      duration_ms: null,
      limit_ms: this.packed.lab.timing.jury_round_limit_ms,
      within_limit: null,
      new_path_ids: [],
      new_conditional_path_ids: [],
      changed_fact_ids: [],
      changes: [],
      elapsed_ms: 0,
      stop_reason: null,
      data_sources: [],
      manual_actions: [],
      events: [{ timestamp: now, kind: "round_started", message: "Раунд запущен", snapshot_id: baseline }],
      verdict_text: "",
    };
    return this.roundView(id);
  }

  private closeRound(id: string, how: { shown: string } | { reason: string; conclude?: boolean }): JuryRound {
    if (this.round?.id !== id) {
      throw new Refusal(404, "not_found", "Раунд не найден");
    }
    const round = this.round;
    if (!round.active) {
      throw new Refusal(409, "conflict", "Раунд уже завершён");
    }
    const now = Date.now();
    const ms = this.sinceChange(round);
    round.elapsed_ms = ms;
    if ("reason" in how) {
      Object.assign(
        round,
        how.conclude
          ? { status: "completed_no_path", verdict_text: "Изменение проверено: новых путей до цели нет" }
          : { status: "cancelled", stop_reason: how.reason }
      );
    } else {
      if (how.shown !== round.detected_snapshot_id) {
        throw new Refusal(409, "conflict", "Показанные пути не относятся к этому раунду");
      }
      const within = ms <= round.limit_ms;
      Object.assign(round, {
        status: within ? "completed_within_limit" : "completed_over_limit",
        duration_ms: ms,
        within_limit: within,
        shown_at: iso(now),
        verdict_text: `Результат показан за ${(ms / 1000).toFixed(1).replace(".", ",")} с`,
      });
    }
    round.elapsed_ms = ms;
    round.active = false;
    return this.roundView(id);
  }

  private roundForecast(id: string) {
    const round = this.roundView(id);
    const before = this.reports.get(round.baseline_snapshot_id);
    const after = round.detected_snapshot_id ? this.reports.get(round.detected_snapshot_id) : null;
    const list = before?.world.foresight.list;
    const ids = (after?.weak ?? [])
      .filter((w) => !before?.weak.includes(w))
      .map((w) => WEAKNESSES[w].foreseen);
    const item = list?.items.find((i) => ids.includes(i.id) && i.verdict === "opens");
    return {
      round_id: id,
      checked_count: list?.checked_count ?? 0,
      opening_count: list?.opening_count ?? 0,
      change_id: item?.id ?? null,
      title: item?.title ?? null,
    };
  }

  // ---------------------------------------------------------------- действия

  private startAction(body: ActionCreateRequest): LabAction {
    if (this.actions.some((a) => a.status === "running")) {
      throw new Refusal(409, "conflict", "Предыдущая команда ещё выполняется, подождите несколько секунд");
    }
    const ids = body.target_ids ?? [];
    const undone = body.kind === "undo" ? this.actions.find((a) => a.id === ids[0]) : undefined;
    this.requireAllowedInRound(body, undone);
    const facts = this.describeAction(body, ids, undone);
    const now = Date.now();
    const action: LabAction = {
      id: `act-${hex()}`,
      kind: body.kind,
      target_ids: ids,
      status: "running",
      message: null,
      created_at: iso(now),
      finished_at: null,
      can_undo: false,
      undone: false,
      undoes_id: undone?.id ?? null,
      title: facts.title,
      node_ids: facts.nodes,
    };
    this.actions.unshift(action);
    this.plan(COMMAND_MS, "action", (at) => this.finishAction(action, undone, at));
    return action;
  }

  private requireAllowedInRound(body: ActionCreateRequest, undone?: LabAction): void {
    if (!this.round?.active) {
      return;
    }
    if (body.kind === "restore") {
      throw new Refusal(409, "conflict", "Идёт раунд. Вернуть стенд можно после его завершения");
    }
    if (undone && (undone.kind === "measure" || undone.created_at < this.round.started_at)) {
      throw new Refusal(409, "conflict", "Идёт раунд. Отменить это действие можно после его завершения");
    }
  }

  private describeAction(body: ActionCreateRequest, ids: string[], undone?: LabAction): { title: string; nodes: string[] } {
    switch (body.kind) {
      case "measure": {
        const report = this.reports.get(body.snapshot_id ?? "")?.report;
        const chosen = (report?.catalog_measures ?? []).filter((m) => ids.includes(m.id));
        if (chosen.length === 0) {
          throw new Refusal(409, "conflict", "План устарел, дождитесь новой проверки");
        }
        if (chosen.some((m) => m.needs_owner_approval) && !body.owner_approved) {
          throw new Refusal(409, "conflict", "Сначала получите согласие владельца узла и отметьте это");
        }
        return {
          title: chosen.map((m) => m.title).join("; "),
          nodes: [...new Set(chosen.map((m) => m.target_node))].sort(),
        };
      }
      case "weakness": {
        const weakness = WEAKNESSES[ids[0]];
        if (!weakness || this.state.weak.includes(ids[0])) {
          throw new Refusal(409, "conflict", "Эта слабость уже внесена. Сначала уберите её");
        }
        return weakness;
      }
      case "decoy":
        return { title: `Положить ключ-приманку на узел ${ids[0]}`, nodes: [ids[0]] };
      case "undo":
        if (!undone?.can_undo) {
          throw new Refusal(409, "conflict", "Это действие уже отменено или отменять нечего");
        }
        return { title: `Отмена: ${undone.title}`, nodes: undone.node_ids };
      default:
        return { title: "Вернуть стенд в исходное состояние", nodes: ["app", "bak", "db", "dev", "web"] };
    }
  }

  private finishAction(action: LabAction, undone: LabAction | undefined, at: number): void {
    Object.assign(action, { status: "done", message: "Команды выполнены", finished_at: iso(at) });
    action.can_undo = ["measure", "weakness", "decoy"].includes(action.kind);
    if (action.kind === "restore") {
      for (const other of this.actions.filter((a) => a.can_undo)) {
        Object.assign(other, { can_undo: false, undone: true });
      }
      const seeds = this.state.revoked;
      this.state = { ...this.state, done: [], weak: [], revoked: seeds };
      this.removeDecoys();
      this.standChanged(at);
      return;
    }
    const source = undone ?? action;
    const add = !undone;
    if (undone) {
      Object.assign(undone, { can_undo: false, undone: true });
    }
    if (source.kind === "decoy") {
      this.removeDecoys();
      if (add) {
        const node = source.target_ids[0];
        this.planted = [node];
        this.plan(ALARM_MS, "alarm", (when) => this.raiseAlarm(node, when), at);
      }
      return; // приманка ничего не открывает: пути те же, новый снимок не нужен
    }
    const toggle = (list: string[]) => {
      const rest = list.filter((id) => !source.target_ids.includes(id));
      return add ? [...rest, ...source.target_ids] : rest;
    };
    if (source.kind === "measure") {
      this.state.done = toggle(this.state.done);
    } else {
      this.state.weak = toggle(this.state.weak);
      if (!add) {
        this.state.done = this.state.done.filter((id) => id.startsWith("M-"));
      }
    }
    this.standChanged(at);
  }

  // ---------------------------------------------------------------- приманка

  private removeDecoys(): void {
    this.planted = [];
    this.alarms = [];
    this.queue = this.queue.filter((e) => e.tag !== "alarm");
  }

  tookDecoy(): void {
    const node = this.planted[0];
    if (node && this.alarms.length === 0) {
      this.plan(ALARM_AFTER_OPEN_MS, "alarm", (when) => this.raiseAlarm(node, when));
    }
  }

  private raiseAlarm(node: string, at: number): void {
    const home = this.packed.lab.nodes.find((n) => n.id === node);
    const inCore = home?.app_networks.includes("core") === true;
    this.alarms = [
      {
        id: `alarm-${hex()}`,
        kind: "used",
        decoy_node_id: node,
        seen_node_id: inCore ? "db" : "bak",
        source_node_id: node,
        source_ip: home?.addresses[inCore ? "core" : "user"] ?? null,
        user: "root",
        attempts: 1,
        first_at: iso(at),
        last_at: iso(at),
      },
    ];
  }

  // ---------------------------------------------------------------- ответы

  private lab(operator: boolean): LabSummaryResponse {
    const now = Date.now();
    const latest = this.order[0];
    return {
      ...this.packed.lab,
      schema_version: "1.1.0",
      current_role: operator ? "operator" : "observer",
      latest_snapshot_id: latest,
      latest_complete_snapshot_id: latest,
      active_round_id: this.round?.active ? this.round.id : null,
      operator_code_required: false,
      decoys: { planted_node_ids: this.planted, alarms: this.alarms },
      live: {
        server_time: iso(now),
        fresh_nodes_count: this.packed.lab.nodes.length,
        expected_nodes_count: this.packed.lab.nodes.length,
        node_coverage: this.packed.lab.nodes.map((n, i) => {
          // Узлы шлют отчёт каждые 10 с, каждый в свою секунду.
          const age = Math.floor((now - this.started) / 1000 + i * 1.7) % 10;
          return {
            node_id: n.id,
            status: "fresh",
            last_report_at: iso(now - age * 1000),
            age_seconds: age,
            mgmt_isolation_ok: true,
          };
        }),
        compared_snapshot_id: latest,
        changed_since_snapshot: this.changed,
        changes_count: this.changed ? 1 : 0,
      },
    };
  }

  private report(id: string | null) {
    const found = this.reports.get(id ?? "");
    if (!found) {
      throw new Refusal(404, "not_found", "Снимок не найден");
    }
    return found;
  }

  private preview(id: string, ids: string[]): PlanPreviewResponse {
    const { report, world } = this.report(id);
    const previews = world.previews ?? {};
    const exact = previews[[...ids].sort().join(",")];
    // Набор больше посчитанных: закрывает не меньше, чем лучшая посчитанная его часть.
    const parts = Object.entries(previews)
      .filter(([key]) => key.split(",").every((m) => ids.includes(m)))
      .map(([, value]) => value)
      .sort((a, b) => a.forecast.predicted_confirmed_count - b.forecast.predicted_confirmed_count);
    const found = exact ?? parts[0];
    if (!found) {
      throw new Refusal(400, "bad_request", "Указанная мера отсутствует в каталоге стенда");
    }
    return {
      ...found,
      source_snapshot_id: report.snapshot_id,
      stale: false,
      stale_reason: null,
      selected_measure_ids: ids,
    };
  }

  private compare(beforeId: string | null, afterId: string | null): ComparisonResult {
    const a = this.report(beforeId).report;
    const b = this.report(afterId).report;
    const comparable = a.snapshot.goal_id === b.snapshot.goal_id;
    const without = (from: Report, other: Report) =>
      from.confirmed_paths.filter((p) => !other.confirmed_paths.some((q) => q.id === p.id));
    const manual = (r: Report) => r.snapshot.facts.filter((f) => f.source === "manual");
    const missing = (x: Report, y: Report) =>
      manual(x).filter((f) => !manual(y).some((g) => g.id === f.id));
    return {
      comparable,
      refusal_reasons: comparable
        ? []
        : [`Различаются цели оценки: ${a.snapshot.goal_id} ≠ ${b.snapshot.goal_id}`],
      before_snapshot_id: a.snapshot_id,
      before_at: a.snapshot.completed_at,
      after_snapshot_id: b.snapshot_id,
      after_at: b.snapshot.completed_at,
      goal_id: comparable ? b.snapshot.goal_id : null,
      access_level: comparable ? b.snapshot.access_level : null,
      rules_version: b.snapshot.rules_version,
      weights_version_changed: false,
      added_paths: comparable ? without(b, a) : [],
      removed_paths: comparable ? without(a, b) : [],
      persisted_paths: comparable
        ? b.confirmed_paths.filter((p) => a.confirmed_paths.some((q) => q.id === p.id))
        : [],
      manual_fact_changes: comparable
        ? [
            ...missing(b, a).map((f) => `Добавлен ручной факт ${f.id} (${f.subject})`),
            ...missing(a, b).map((f) => `Удалён или отозван ручной факт ${f.id} (${f.subject})`),
          ]
        : [],
      before_operations: a.working_operations,
      after_operations: b.working_operations,
      verdict: b.summary.verdict,
      verdict_text: b.summary.verdict_text,
    };
  }

  private createFact(body: ManualFactCreateRequest): Fact {
    const now = Date.now();
    const temp = body.fact_type === "password_reuse" && body.attributes?.target_user === "temp";
    const fact: Fact = {
      id: temp ? TEMP_FACT : `man-${hex()}`,
      fact_type: body.fact_type,
      node_id: body.node_id,
      target_node_id: body.target_node_id ?? null,
      subject: body.subject,
      attributes: body.attributes ?? {},
      source: "manual",
      observed_at: iso(now),
      fresh: true,
      status: "active",
      rationale: body.rationale,
      is_simulation: body.is_simulation ?? false,
      scenario_name: body.scenario_name ?? null,
      author: body.author,
      expires_at: body.expires_at ?? null,
      supersedes_fact_id: body.supersedes_fact_id ?? null,
      revoked_at: null,
      revoked_by: null,
      revoke_reason: null,
      conflict_with_fact_id: null,
    };
    this.manual = [
      fact,
      ...this.manual
        .filter((f) => f.id !== fact.id)
        .map((f) => (f.id === body.supersedes_fact_id ? { ...f, status: "superseded" as const } : f)),
    ];
    this.state.answered ||= temp;
    this.manualVersion += 1;
    this.standChanged(now);
    return fact;
  }

  private revokeFact(id: string, body: { reason: string; author: string }): Fact {
    const fact = this.manual.find((f) => f.id === id);
    if (!fact) {
      throw new Refusal(404, "not_found", "Факт не найден");
    }
    const now = Date.now();
    Object.assign(fact, {
      status: "revoked",
      revoked_at: iso(now),
      revoked_by: body.author,
      revoke_reason: body.reason,
    });
    if (id === TEMP_FACT) {
      this.state.answered = false;
    } else if (id.startsWith("seed-")) {
      this.state.revoked = [...this.state.revoked, id];
    }
    this.manualVersion += 1;
    this.standChanged(now);
    return fact;
  }

  private check(id: string): CheckRun {
    const check = this.checks.get(id);
    if (!check) {
      throw new Refusal(404, "not_found", "Проверка не найдена");
    }
    const age = Date.now() - Date.parse(check.started_at);
    if (check.status !== "completed") {
      const waiting = age < CHECK_MS.reports;
      Object.assign(check, {
        status: "running",
        phase: waiting ? "waiting_reports" : age < CHECK_MS.operations ? "operations" : "model",
        waiting_for_nodes: waiting ? ["db"] : [],
      });
      if (age >= CHECK_MS.done) {
        const report = this.publish(Date.now(), check.goal_id);
        this.goal = check.goal_id;
        Object.assign(check, {
          status: "completed",
          phase: "done",
          completed_at: report.snapshot.completed_at,
          duration_ms: age,
          snapshot_id: report.snapshot_id,
          outcome: report.summary.verdict,
          working_operations: report.working_operations,
        });
      }
    }
    return check;
  }

  private createCheck(goal: string): CheckRun {
    const check: CheckRun = {
      id: `chk-${hex()}`,
      idempotency_key: null,
      goal_id: goal,
      status: "pending",
      started_at: iso(Date.now()),
      completed_at: null,
      duration_ms: null,
      snapshot_id: null,
      phase: "waiting_reports",
      waiting_for_nodes: ["app", "db"],
      working_operations: [],
      errors: [],
      outcome: null,
      superseded_by_check_id: null,
    };
    this.checks.set(check.id, check);
    return check;
  }

  handle(method: string, url: URL, headers: Headers, body: never): unknown {
    this.tick();
    const operator = headers.get("X-Role") === "operator" && !!headers.get("X-Operator-Code");
    const parts = url.pathname.replace(/^\/api\/v1\//, "").split("/").map(decodeURIComponent);
    const [section, id, extra] = parts;
    const query = url.searchParams;
    if (method === "POST" && section !== "plans" && !operator) {
      throw new Refusal(403, "forbidden", "Действие доступно только оператору");
    }
    const data = body as Record<string, never>;
    switch (`${method} ${section}${id ? "/*" : ""}${extra ? `/${section === "foresight" ? "*" : extra}` : ""}`) {
      case "GET lab":
        return this.lab(operator);
      case "GET actions":
        return {
          enabled: true,
          items: this.actions.slice(0, 20),
          weaknesses: Object.entries(WEAKNESSES).map(([name, w]) => ({
            id: name,
            title: w.title,
            expected: w.expected,
            action_id:
              this.actions.find((a) => a.kind === "weakness" && a.can_undo && a.target_ids[0] === name)?.id ?? null,
          })),
        };
      case "POST actions":
        return this.startAction(body);
      case "POST checks":
        return this.createCheck(data.goal_id ?? this.goal);
      case "GET checks/*":
        return this.check(id);
      case "GET snapshots":
        return { items: this.snapshots(query.get("goal_id"), Number(query.get("limit") ?? 50)) };
      case "GET reports/*":
        return this.report(id).report;
      case "POST plans/*":
        return this.preview(data.snapshot_id, data.measure_ids ?? []);
      case "GET foresight/*":
        return { ...this.report(id).world.foresight.list, snapshot_id: id };
      case "GET foresight/*/*":
        return { change_id: extra, paths: this.report(id).world.foresight.paths[extra] ?? [] };
      case "GET comparisons":
        return this.compare(query.get("before"), query.get("after"));
      case "GET facts": {
        const now = Date.now();
        const auto = this.world(this.goal)
          .report.snapshot.facts.filter((f) => f.source === "auto")
          .map((f) => ({ ...f, observed_at: iso(now - 4000) }));
        const items = [...this.manual, ...auto];
        return { manual_facts_version: this.manualVersion, total_count: items.length, items };
      }
      case "POST facts":
        return this.createFact(body);
      case "POST facts/*/revoke":
        return this.revokeFact(id, body);
      case "POST rounds":
        return this.startRound(data.baseline_snapshot_id);
      case "GET rounds/*":
        return this.roundView(id);
      case "GET rounds/*/forecast":
        return this.roundForecast(id);
      case "POST rounds/*/shown":
        return this.closeRound(id, { shown: data.snapshot_id });
      case "POST rounds/*/stop":
        return this.closeRound(id, { reason: data.reason, conclude: data.conclude });
      default:
        throw new Refusal(404, "not_found", "Нет такого адреса");
    }
  }

  private snapshots(goal: string | null, limit: number) {
    return this.order
      .map((id) => this.report(id).report)
      .filter((r) => !goal || r.snapshot.goal_id === goal)
      .slice(0, limit)
      .map(({ snapshot: s, summary }) => ({
        id: s.id,
        started_at: s.started_at,
        completed_at: s.completed_at,
        mode: s.mode,
        goal_id: s.goal_id,
        target_node: s.target_node,
        completeness: s.completeness,
        observed_nodes_count: s.observed_nodes_count,
        expected_nodes_count: s.expected_nodes_count,
        mgmt_isolation_ok: s.mgmt_isolation_ok,
        manual_facts_version: s.manual_facts_version,
        facts_count: s.facts.length,
        found_confirmed_count: summary.found_confirmed_count,
        operations_checked: true,
      }));
  }
}

function factChanges(before: Fact[], after: Fact[]): RoundChange[] {
  const old = new Map(before.map((f) => [f.id, f]));
  const now = new Map(after.map((f) => [f.id, f]));
  const line = (f: Fact, kind: RoundChange["kind"]): RoundChange => ({
    kind,
    node_id: f.node_id,
    fact_type: f.fact_type,
    fact_id: f.id,
    subject: f.subject,
    source: f.source,
  });
  return [
    ...after.filter((f) => !old.has(f.id)).map((f) => line(f, "added")),
    ...before.filter((f) => !now.has(f.id)).map((f) => line(f, "removed")),
    ...after
      .filter((f) => {
        const was = old.get(f.id);
        return was && JSON.stringify(was.attributes) !== JSON.stringify(f.attributes);
      })
      .map((f) => line(f, "changed")),
  ];
}

let server: DemoServer | null = null;

/** Приманку «тронули»: тревога придёт через несколько секунд. */
export function someoneTookDecoy(): void {
  server?.tookDecoy();
}

/** Подменяет fetch целиком: наружу из макета не уходит ни один запрос. */
export function installServer(dataUrl: string): void {
  // Код в макете любой, в том числе русскими буквами, а в заголовки браузер пускает только латиницу.
  const set = Headers.prototype.set;
  Headers.prototype.set = function (name, value) {
    set.call(this, name, encodeURIComponent(value));
  };
  const ready = unpack(dataUrl).then((packed) => (server = new DemoServer(packed)));
  window.fetch = async (input, init = {}) => {
    const address = input instanceof Request ? input.url : String(input);
    const url = new URL(address, "http://demo.invalid");
    const reply = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    const ours = await ready;
    await new Promise((done) => setTimeout(done, 40 + Math.random() * 60));
    try {
      const body = typeof init.body === "string" ? JSON.parse(init.body) : {};
      return reply(200, ours.handle(init.method ?? "GET", url, new Headers(init.headers), body as never));
    } catch (err) {
      const refusal = err instanceof Refusal ? err : new Refusal(500, "demo", "Сбой макета");
      return reply(refusal.status, {
        error_code: refusal.code,
        message: refusal.message,
        details: [{ field: null, reason: refusal.message }],
      });
    }
  };
}
