/**
 * Учебный сервер-заглушка для вёрстки: отдаёт /api/v1 по контракту v1.1 без стенда.
 * В сборку не входит.  node dev/mock-server.mjs [порт] [сценарий]
 *
 * Сценарии: base, carry, many, fixed, changed, conditional, incomplete, ops_failed,
 * baseline_failed, data_incomplete, empty. Переключение на ходу:
 *   POST /__mock/scenario/<имя>   POST /__mock/code/<код|off>   POST /__mock/down/<мс>
 *   POST /__mock/round/<new_path|no_path>
 */
import { createReadStream, existsSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const load = (name) => JSON.parse(readFileSync(join(here, "fixtures", name), "utf8"));
const clone = (value) => JSON.parse(JSON.stringify(value));

const PORT = Number(process.argv[2] ?? 8124);
const baseLab = load("lab.json");
const baseReport = load("report.json");
const DEV_KEY = "SHA256:UFB2FbWwZylA3F7gA3hkuZj6NK9yxFNtM1QDtEQgbUs";

let scenario = process.argv[3] ?? "base";
let operatorCode = null;
let downUntil = 0;
let roundMode = "new_path";
let round = null;
let seq = 0;
let manualFacts = baseReport.snapshot.facts.filter((f) => f.source === "manual");
const reports = new Map();
const order = [];
const checks = new Map();

const iso = (ms = Date.now()) => new Date(ms).toISOString();

function action(id, from, to, extra = {}) {
  const known = baseReport.confirmed_paths.flatMap((p) => p.actions).find((a) => a.action_id === id);
  return {
    action_id: id,
    title: known?.title ?? id,
    weight: known?.weight ?? 1,
    rationale: known?.rationale ?? "",
    step_key: `${id}:${from}->${to}`,
    from_node: from,
    to_node: to,
    network: to === "db" ? "core" : "user",
    port: 22,
    carried_kind: null,
    carried_id: null,
    carried_from_node: null,
    ...extra,
  };
}

function path(id, actions, extra = {}) {
  const template = baseReport.confirmed_paths[0];
  const nodes = [...new Set(actions.flatMap((a) => [a.from_node, a.to_node]))];
  return {
    ...clone(template),
    id,
    nodes_involved: nodes,
    actions,
    complexity_score: actions.reduce((sum, a) => sum + a.weight, 0),
    required_conditions: actions.map((a, i) => ({
      id: `and-${id}-${i}`,
      kind: "and_group",
      label: `И: ${a.title.toLowerCase()} ${a.from_node} → ${a.to_node}`,
      fact_ids: [],
      source: "auto",
      is_simulation: false,
      satisfied: true,
      missing_reason: null,
      children: clone(template.required_conditions[0].children),
    })),
    explanation: `Путь (${nodes.join(" → ")})`,
    ...extra,
  };
}

/** Ключ взят на dev, применён с app: перечень узлов по порядку дал бы ложное ребро dev → db. */
const carryPath = () =>
  path(
    "P-CARRY00001",
    [
      action("ssh_with_trusted_key", "ws", "app", { carried_kind: "ssh_key" }),
      action("ssh_with_trusted_key", "ws", "dev", { carried_kind: "ssh_key" }),
      action("ssh_admin_with_trusted_key", "app", "db", {
        carried_kind: "ssh_key",
        carried_id: DEV_KEY,
        carried_from_node: "dev",
      }),
    ],
    { nodes_involved: ["ws", "app", "dev", "db"], uses_manual_fact: false }
  );

const longPath = () =>
  path(
    "P-LONG000001",
    [
      action("exploit_simulated_vuln", "ws", "web"),
      action("ssh_with_trusted_key", "web", "dev", { carried_kind: "ssh_key", carried_from_node: "web" }),
      action("ssh_with_password_reuse", "dev", "bak", { carried_kind: "password", carried_from_node: "dev" }),
      action("ssh_with_trusted_key", "bak", "app", { carried_kind: "ssh_key", carried_from_node: "dev" }),
      action("service_access_with_stored_cred", "app", "db", { carried_kind: "stored_credential", carried_from_node: "app" }),
    ],
    { uses_simulation: true }
  );

const upgraded = (() => {
  const paths = clone(baseReport.confirmed_paths);
  for (const p of paths) {
    for (const a of p.actions) {
      a.network = a.to_node === "db" ? "core" : "user";
      a.port = a.action_id === "service_access_with_stored_cred" ? 5432 : 22;
      a.carried_kind = a.action_id.includes("key") ? "ssh_key" : a.action_id.includes("cred") ? "stored_credential" : null;
      a.carried_from_node = a.carried_kind ? a.from_node : null;
      a.carried_id = null;
    }
  }
  return paths;
})();

const measures = clone(baseReport.catalog_measures).map((m) => ({
  ...m,
  origin: "catalog",
  needs_owner_approval: false,
  addresses_fact_ids: [],
}));
const derived = {
  ...clone(measures[1]),
  id: "D-revoke-dev-key-db",
  title: "Отозвать ключ узла dev у администратора базы",
  description: "Удаляет из authorized_keys администратора на db ключ, который лежит на dev.",
  origin: "derived",
  needs_owner_approval: true,
  command_template: "docker exec lab-db sed -i '/UFB2FbWwZylA3F7g/d' /root/.ssh/authorized_keys",
  verification_step: "В новом снимке нет доверия к этому ключу на db, резервная копия проверяется успешно.",
  rollback_command: "docker exec lab-db cp /root/.ssh/authorized_keys.bak /root/.ssh/authorized_keys",
};

/** Какие пути закрывает мера в заглушке. Настоящий прогноз считает сервер. */
const CLOSES = {
  "M-01": ["P-8F5B8ACF30", "P-9DE2DBA71D", "P-CARRY00001", "P-LONG000001"],
  "M-02": ["P-DBF6124BA0"],
  "M-03": ["P-DBF6124BA0", "P-LONG000001"],
  "M-04": ["P-8F5B8ACF30", "P-CARRY00001"],
  "M-05": ["P-9DE2DBA71D", "P-LONG000001"],
  "M-06": ["P-9DE2DBA71D"],
  "M-07": ["P-DBF6124BA0"],
  "D-revoke-dev-key-db": ["P-CARRY00001"],
};

const ATTENTION = [
  {
    id: "att-new-account-app-deploy",
    kind: "new_account",
    node_id: "app",
    title: "На узле app появилась учётная запись deploy",
    details:
      "Агент видит запись, но не знает её пароля. Если такой же пароль есть на dev, появится новый путь.",
    fact_ids: [],
    suggested_facts: [
      {
        fact_type: "password_reuse",
        node_id: "dev",
        target_node_id: "app",
        subject: "Одинаковый пароль deploy на dev и app",
        rationale: "Подтверждено человеком по наблюдению агента",
        attributes: {
          group_id: "grp-deploy",
          nodes: ["dev", "app"],
          target_service: "ssh",
          target_access_level: "any",
          target_user: "deploy",
        },
        button_label: "Да, пароль такой же, как на dev",
      },
    ],
  },
];

function pathsFor(name) {
  const all = clone(upgraded);
  switch (name) {
    case "carry":
      return [carryPath(), all[0], all[2]];
    case "many":
      return [...all, carryPath(), longPath(), ...[1, 2, 3].map((n) => ({ ...clone(all[1]), id: `P-MANY00000${n}` }))];
    case "fixed":
    case "ops_failed":
    case "round_no_path":
    case "conditional":
      return [];
    case "round_new_path":
      return [carryPath()];
    default:
      return all;
  }
}

function publish(name = scenario, goalId = "db_any", when = Date.now()) {
  seq += 1;
  const report = clone(baseReport);
  const id = `snap-${iso(when).replace(/\D/g, "").slice(0, 14)}-${String(seq).padStart(8, "0")}`;
  const paths = pathsFor(name).map((p, i) => ({ ...p, display_index: i + 1 }));
  const n = paths.length;
  report.snapshot_id = id;
  Object.assign(report.snapshot, {
    id,
    goal_id: goalId,
    access_level: goalId === "db_admin" ? "admin" : "any",
    started_at: iso(when - 1500),
    completed_at: iso(when),
  });
  report.snapshot.facts = [
    ...report.snapshot.facts.filter((f) => f.source === "auto"),
    ...manualFacts.filter((f) => f.status === "active"),
  ];
  for (const op of report.working_operations) {
    op.checked_at = iso(when);
  }
  report.confirmed_paths = paths;
  report.attention_items = [];
  report.catalog_measures = [...measures, ...(name === "carry" ? [derived] : [])];
  const plan = report.recommended_plan;
  const chosen =
    n === 0 ? [] : name === "carry" || name === "round_new_path" ? ["D-revoke-dev-key-db", ...(name === "carry" ? ["M-01", "M-02"] : [])] : ["M-01", "M-02"];
  plan.selected_measure_ids = chosen;
  plan.measures = chosen.map((m) => clone([...measures, derived].find((x) => x.id === m)));
  plan.total_measures_count = chosen.length;
  plan.source_snapshot_id = id;
  plan.checked_subsets_count = 31;
  plan.proof_table_truncated = name === "many";
  plan.forecast = forecast(paths, chosen);
  const words = ["", "1 путь", "2 пути", "3 пути"];
  Object.assign(report.summary, {
    found_confirmed_count: n,
    shown_confirmed_count: n,
    headline: `До базы ${n === 1 ? "ведёт" : "ведут"} ${words[n] ?? `${n} путей`}`,
    subheadline: `${chosen.length} ${chosen.length === 1 ? "правка закроет" : "правки закроют"} все пути по расчёту`,
    last_complete_snapshot_id: id,
    last_complete_at: iso(when),
  });
  const s = report.summary;
  if (n === 0) {
    plan.optimality_status = "minimal_proven";
    Object.assign(s, {
      headline: "Путей до базы не найдено",
      subheadline: "Обязательные рабочие сервисы доступны и подтверждены",
      verdict: "no_paths_verified",
      green_allowed: true,
      green_blocked_reasons: [],
    });
  }
  if (name === "round_no_path" || name === "round_new_path") {
    report.attention_items = clone(ATTENTION);
  }
  if (name === "conditional") {
    report.conditional_paths = [
      { ...clone(upgraded[2]), status: "conditional", display_index: 1, missing_confirmations: ["Не подтверждено, что пароль на dev и bak совпадает"] },
    ];
    Object.assign(s, {
      found_conditional_count: 1,
      shown_conditional_count: 1,
      headline: "До базы найден 1 условный путь",
      subheadline: "Не хватает одного подтверждения",
      verdict: "paths_found",
      green_allowed: false,
    });
  }
  if (name === "ops_failed" || name === "baseline_failed") {
    const status = name === "ops_failed" ? "failed" : "baseline_failed";
    Object.assign(report.working_operations[0], {
      status,
      details: "",
      error: "Нет ответа на контрольный запрос",
      recovery_hint: baseLab.working_operations[0].recovery_hint,
    });
    Object.assign(s, {
      green_allowed: false,
      verdict: name === "ops_failed" ? "plan_rejected_ops_failed" : "baseline_ops_failed",
      headline:
        name === "ops_failed"
          ? "План не принят: нарушена обязательная рабочая операция"
          : "Рабочий сервис не проходил проверку ещё до правок",
      subheadline: "Не пройдены операции: web_health. Восстановите рабочий сервис и повторите проверку.",
    });
  }
  if (name === "incomplete" || name === "data_incomplete") {
    Object.assign(report.snapshot, { completeness: "incomplete", observed_nodes_count: 5, missing_reasons: ["Узел app не прислал свежий отчёт"] });
    Object.assign(report.snapshot.node_coverage.find((c) => c.node_id === "app"), { status: "stale", age_seconds: 74 });
    plan.optimality_status = "data_incomplete";
    plan.optimality_label = "План предварительный: данные неполные";
    plan.checked_subsets_count = 9;
    Object.assign(s, {
      headline: "Проверка неполная: охват 5 из 6 узлов",
      subheadline: "Узел app не прислал свежий отчёт",
      verdict: "incomplete_check",
      green_allowed: false,
    });
  }
  reports.set(id, report);
  order.unshift(id);
  return report;
}

function forecast(paths, ids) {
  const all = paths.map((p) => p.id);
  const closed = all.filter((id) => ids.some((m) => (CLOSES[m] ?? ["P-MANY000001"]).includes(id) || (m === "M-01" && id.startsWith("P-MANY"))));
  const broken = [...new Set(ids.flatMap((m) => [...measures, derived].find((x) => x.id === m)?.breaks_operations ?? []))];
  const blind = ids.includes("M-10-BAD-OBS");
  const eliminated = ids.includes("M-08-BAD-DB") ? all : closed;
  return {
    baseline_confirmed_count: all.length,
    baseline_conditional_count: 0,
    predicted_confirmed_count: all.length - eliminated.length,
    predicted_conditional_count: 0,
    eliminated_path_ids: eliminated,
    remaining_path_ids: all.filter((id) => !eliminated.includes(id)),
    newly_introduced_path_ids: [],
    affected_operations: [],
    breaks_operations: broken,
    breaks_observability: blind,
    all_paths_eliminated: all.length > 0 && eliminated.length === all.length,
    ops_safe: broken.length === 0,
  };
}

function lab() {
  const out = clone(baseLab);
  const latest = order[0] ?? null;
  const silent = scenario === "incomplete" || scenario === "data_incomplete" ? ["app"] : [];
  out.schema_version = "1.1.0";
  out.latest_snapshot_id = latest;
  out.latest_complete_snapshot_id = latest;
  out.active_round_id = round && ["running", "awaiting_render"].includes(round.status) ? round.id : null;
  out.operator_code_required = operatorCode !== null;
  out.live = {
    server_time: iso(),
    fresh_nodes_count: 6 - silent.length,
    expected_nodes_count: 6,
    node_coverage: out.nodes.map((n) => ({
      node_id: n.id,
      status: silent.includes(n.id) ? "stale" : "fresh",
      last_report_at: iso(Date.now() - (silent.includes(n.id) ? 74000 : 4000)),
      age_seconds: silent.includes(n.id) ? 74 : 4,
      mgmt_isolation_ok: true,
    })),
    compared_snapshot_id: latest,
    changed_since_snapshot: latest ? scenario === "changed" : null,
    changes_count: scenario === "changed" ? 2 : 0,
  };
  return out;
}

const ROUND_CHANGES = [
  { kind: "added", node_id: "db", fact_type: "ssh_key_trust", fact_id: "auto-ssh-trust-db-new", subject: `Доверие к SSH-ключу ${DEV_KEY} для root@db`, source: "auto" },
  { kind: "added", node_id: "app", fact_type: "network_reachability", fact_id: "auto-reach-1", subject: "Сетевая доступность app -> db:22 (core): доступно", source: "auto" },
];
const ROUND_CHANGES_NO_PATH = [
  { kind: "added", node_id: "app", fact_type: "local_account", fact_id: "auto-acc-app-deploy", subject: "Учётная запись deploy на app", source: "auto" },
];

function roundView() {
  const elapsed = Date.now() - Date.parse(round.started_at);
  const active = ["running", "awaiting_render"].includes(round.status);
  if (active) {
    round.elapsed_ms = elapsed;
    if (elapsed > 5000) {
      round.changes = roundMode === "new_path" ? ROUND_CHANGES : ROUND_CHANGES_NO_PATH;
      round.changed_fact_ids = round.changes.map((c) => c.fact_id);
      round.data_sources = ["auto"];
    }
    if (elapsed > 9000 && round.status === "running" && !round.published) {
      const report = publish(roundMode === "new_path" ? "round_new_path" : "round_no_path");
      round.published = true;
      if (roundMode === "new_path") {
        Object.assign(round, {
          status: "awaiting_render",
          detected_snapshot_id: report.snapshot_id,
          detected_at: iso(),
          new_path_ids: report.confirmed_paths.map((p) => p.id),
        });
        round.events.push({ timestamp: iso(), kind: "paths_detected", message: "Обнаружено новых путей до цели: 1", snapshot_id: report.snapshot_id });
      }
    }
  }
  const { published: _published, ...view } = round;
  return view;
}

function fail(res, status, code, message, field = null) {
  send(res, status, { error_code: code, message, details: [{ field, reason: message }] });
}

function send(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

async function readBody(req) {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
  }
  return raw ? JSON.parse(raw) : {};
}

const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };

function serveStatic(url, res) {
  const dist = join(here, "..", "dist");
  const file = normalize(join(dist, url === "/" ? "index.html" : url));
  if (!file.startsWith(normalize(dist)) || !existsSync(file)) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { "Content-Type": MIME[extname(file)] ?? "application/octet-stream" });
  createReadStream(file).pipe(res);
}

async function handleApi(req, res, url) {
  const route = `${req.method} ${url.pathname.replace("/api/v1", "")}`;
  const asOperator = req.headers["x-role"] === "operator";
  if (asOperator && operatorCode !== null && req.headers["x-operator-code"] !== operatorCode) {
    return fail(res, 403, "forbidden", "Код оператора не подходит", "X-Operator-Code");
  }
  const mutating = req.method === "POST" && !route.includes("/plans/preview");
  if (mutating && !asOperator) {
    return fail(res, 403, "forbidden", "Действие доступно только оператору", "X-Role");
  }
  const body = req.method === "POST" ? await readBody(req) : {};
  let match;

  if (route === "GET /lab") {
    return send(res, 200, { ...lab(), current_role: asOperator ? "operator" : "observer" });
  }
  if (route === "POST /checks") {
    const check = { id: `chk-${Date.now()}`, idempotency_key: body.idempotency_key ?? null, goal_id: body.goal_id ?? "db_any", status: "pending", started_at: iso(), completed_at: null, duration_ms: null, snapshot_id: null, phase: "waiting_reports", waiting_for_nodes: ["app", "db"], working_operations: [], errors: [], outcome: null, superseded_by_check_id: null };
    checks.set(check.id, check);
    return send(res, 200, check);
  }
  if ((match = /^GET \/checks\/(.+)$/.exec(route))) {
    const check = checks.get(match[1]);
    if (!check) return fail(res, 404, "not_found", "Проверка не найдена");
    const age = Date.now() - Date.parse(check.started_at);
    if (check.status !== "completed") {
      check.status = "running";
      check.phase = age < 2500 ? "waiting_reports" : age < 3500 ? "operations" : "model";
      check.waiting_for_nodes = age < 2500 ? ["db"] : [];
      if (age > 4200) {
        const report = publish(scenario, check.goal_id);
        Object.assign(check, { status: "completed", phase: "done", completed_at: iso(), duration_ms: age, snapshot_id: report.snapshot_id, outcome: report.summary.verdict });
      }
    }
    return send(res, 200, check);
  }
  if (route === "GET /snapshots") {
    const goal = url.searchParams.get("goal_id");
    const items = order
      .map((id) => reports.get(id))
      .filter((r) => !goal || r.snapshot.goal_id === goal)
      .slice(0, Number(url.searchParams.get("limit") ?? 50))
      .map(({ snapshot: s, summary }) => ({ id: s.id, started_at: s.started_at, completed_at: s.completed_at, mode: s.mode, goal_id: s.goal_id, target_node: s.target_node, completeness: s.completeness, observed_nodes_count: s.observed_nodes_count, expected_nodes_count: 6, mgmt_isolation_ok: true, manual_facts_version: s.manual_facts_version, facts_count: s.facts.length, found_confirmed_count: summary.found_confirmed_count }));
    return send(res, 200, { items });
  }
  if ((match = /^GET \/reports\/(.+)$/.exec(route))) {
    const report = reports.get(match[1]);
    return report ? send(res, 200, report) : fail(res, 404, "not_found", "Снимок не найден");
  }
  if (route === "POST /plans/preview") {
    const report = reports.get(body.snapshot_id);
    if (!report) return fail(res, 404, "not_found", "Снимок не найден");
    const f = forecast(report.confirmed_paths, body.measure_ids);
    return send(res, 200, { source_snapshot_id: body.snapshot_id, stale: false, stale_reason: null, selected_measure_ids: body.measure_ids, forecast: f, rejected_measures: [], applied_to_lab: false });
  }
  if (route === "GET /comparisons") {
    const a = reports.get(url.searchParams.get("before"));
    const b = reports.get(url.searchParams.get("after"));
    if (!a || !b) return fail(res, 404, "not_found", "Снимок не найден");
    const has = (r, id) => r.confirmed_paths.some((p) => p.id === id);
    const comparable = a.snapshot.goal_id === b.snapshot.goal_id;
    return send(res, 200, {
      comparable,
      refusal_reasons: comparable ? [] : ["Различаются цели оценки: db_any ≠ db_admin"],
      before_snapshot_id: a.snapshot_id, before_at: a.snapshot.completed_at,
      after_snapshot_id: b.snapshot_id, after_at: b.snapshot.completed_at,
      goal_id: b.snapshot.goal_id, access_level: b.snapshot.access_level, rules_version: "1.0.0", weights_version_changed: false,
      added_paths: comparable ? b.confirmed_paths.filter((p) => !has(a, p.id)) : [],
      removed_paths: comparable ? a.confirmed_paths.filter((p) => !has(b, p.id)) : [],
      persisted_paths: comparable ? b.confirmed_paths.filter((p) => has(a, p.id)) : [],
      manual_fact_changes: [],
      before_operations: a.working_operations, after_operations: b.working_operations,
      verdict: b.summary.verdict, verdict_text: b.summary.green_allowed ? "В пределах проверенной модели путей до базы не найдено. Рабочие сервисы доступны" : b.summary.headline,
    });
  }
  if (route === "GET /facts") {
    const auto = baseReport.snapshot.facts.filter((f) => f.source === "auto").map((f) => ({ ...f, observed_at: iso(Date.now() - 4000) }));
    const items = [...manualFacts, ...auto];
    return send(res, 200, { manual_facts_version: 4, total_count: items.length, items });
  }
  if (route === "POST /facts") {
    const fact = { ...clone(manualFacts[0]), ...body, id: `man-${Date.now()}`, source: "manual", observed_at: iso(), status: "active", expires_at: body.expires_at ?? null };
    manualFacts = [fact, ...manualFacts.map((f) => (f.id === body.supersedes_fact_id ? { ...f, status: "superseded" } : f))];
    return send(res, 200, fact);
  }
  if ((match = /^POST \/facts\/(.+)\/revoke$/.exec(route))) {
    const fact = manualFacts.find((f) => f.id === match[1]);
    if (!fact) return fail(res, 404, "not_found", "Факт не найден");
    Object.assign(fact, { status: "revoked", revoked_at: iso(), revoked_by: body.author, revoke_reason: body.reason });
    return send(res, 200, fact);
  }
  if (route === "POST /rounds") {
    round = { id: `round-${Date.now()}`, baseline_snapshot_id: body.baseline_snapshot_id, goal_id: "db_any", status: "running", started_at: iso(), detected_snapshot_id: null, detected_at: null, shown_at: null, duration_ms: null, limit_ms: 120000, within_limit: null, new_path_ids: [], new_conditional_path_ids: [], changed_fact_ids: [], changes: [], elapsed_ms: 0, stop_reason: null, data_sources: [], manual_actions: [], events: [{ timestamp: iso(), kind: "round_started", message: "Раунд запущен", snapshot_id: body.baseline_snapshot_id }], verdict_text: "" };
    return send(res, 200, roundView());
  }
  if ((match = /^GET \/rounds\/(.+)$/.exec(route))) {
    return round?.id === match[1] ? send(res, 200, roundView()) : fail(res, 404, "not_found", "Раунд не найден");
  }
  if (/^POST \/rounds\/.+\/shown$/.test(route) && round) {
    const missing = body.new_path_ids.filter((id) => !round.new_path_ids.includes(id));
    if (body.snapshot_id !== round.detected_snapshot_id || missing.length) {
      return fail(res, 409, "conflict", "Показанные пути не относятся к этому раунду");
    }
    const ms = Date.now() - Date.parse(round.started_at);
    Object.assign(round, { status: ms <= 120000 ? "completed_within_limit" : "completed_over_limit", duration_ms: ms, elapsed_ms: ms, within_limit: ms <= 120000, shown_at: iso(), verdict_text: `Результат показан за ${ms} мс` });
    round.events.push({ timestamp: iso(), kind: "result_shown", message: round.verdict_text, snapshot_id: body.snapshot_id });
    return send(res, 200, roundView());
  }
  if (/^POST \/rounds\/.+\/stop$/.test(route) && round) {
    round.elapsed_ms = Date.now() - Date.parse(round.started_at);
    Object.assign(round, { status: "cancelled", stop_reason: body.reason });
    return send(res, 200, roundView());
  }
  return fail(res, 404, "not_found", "Нет такого адреса");
}

createServer(async (req, res) => {
  const url = new URL(req.url, "http://mock");
  try {
    const control = /^\/__mock\/(scenario|code|down|round)\/(.+)$/.exec(url.pathname);
    if (control) {
      const [, what, value] = control;
      if (what === "scenario") {
        scenario = value;
        if (value !== "changed") publish(value);
      }
      if (what === "code") operatorCode = value === "off" ? null : value;
      if (what === "down") downUntil = Date.now() + Number(value);
      if (what === "round") roundMode = value;
      return send(res, 200, { ok: true });
    }
    if (!url.pathname.startsWith("/api/")) {
      return serveStatic(url.pathname, res);
    }
    if (Date.now() < downUntil) {
      res.writeHead(502).end("bad gateway");
      return undefined;
    }
    return await handleApi(req, res, url);
  } catch (err) {
    return fail(res, 500, "mock_error", String(err));
  }
}).listen(PORT, "127.0.0.1", () => console.log(`mock on http://127.0.0.1:${PORT} (${scenario})`));

if (scenario !== "empty") {
  if (scenario === "fixed") {
    publish("base", "db_any", Date.now() - 372000);
  }
  publish(scenario);
}
