/**
 * Учебный сервер-заглушка для вёрстки: отдаёт /api/v1 по контракту v1.1 без стенда.
 * В сборку не входит.  node dev/mock-server.mjs [порт] [сценарий]
 *
 * Сценарии: base, carry, bypass, fixed, changed, conditional, incomplete, ops_failed,
 * baseline_failed, empty, alarm. Переключение на ходу:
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
const DEV_KEY = "SHA256:UFB2FbWwZylA3F7gA3hkuZj6NK9yxFNtM1QDtEQgbUs";

let scenario = process.argv[3] ?? "base";
const startedAt = Date.now();
let operatorCode = null;
let downUntil = 0;
let roundMode = "new_path";
let round = null;
let seq = 0;
const reports = new Map();
const order = [];
const checks = new Map();

const iso = (ms = Date.now()) => new Date(ms).toISOString();

/** Отчёты посчитаны настоящей моделью на фактах стенда; заглушка только подменяет время и ID. */
const FIXTURE = {
  base: "base",
  changed: "base",
  incomplete: "base",
  data_incomplete: "base",
  baseline_failed: "fixed",
  carry: "carry",
  bypass: "bypass",
  fixed: "fixed",
  ops_failed: "fixed",
  conditional: "fixed",
  alarm: "fixed",
  round_no_path: "fixed",
  round_new_path: "jury",
};
const fixtures = Object.fromEntries(
  ["base", "carry", "bypass", "fixed", "jury", "admin"].map((name) => [name, load(`${name}.json`)])
);
const previews = load("previews.json");
const foresight = load("foresight.json");
const fixtureOf = new Map();

/** Пример меры, построенной по факту снимка: ещё не согласована владельцем. */
const derived = {
  ...clone(fixtures.base.catalog_measures[1]),
  id: "N-KEY-BAK-1A2B",
  title: "Отозвать ключ узла dev на узле bak",
  description: "Удаляет из authorized_keys пользователя ops на bak ключ, который лежит на dev.",
  target_node: "bak",
  owner: "Администратор резервного копирования",
  origin: "derived",
  needs_owner_approval: true,
  affected_services: ["authorized_keys (ops) на bak"],
  command_template: "# Вручную: удалите строку с ключом SHA256:UFB2FbWwZylA из /home/ops/.ssh/authorized_keys на узле bak",
  verification_step: "В новом снимке нет доверия к этому ключу на bak, backup_verify проходит успешно.",
  rollback_command: "# Вручную: верните удалённую строку в authorized_keys",
};

let manualFacts = clone(fixtures.base.snapshot.facts.filter((f) => f.source === "manual"));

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

function publish(name = scenario, goalId = "db_any", when = Date.now()) {
  seq += 1;
  const fixture = goalId === "db_admin" ? "admin" : (FIXTURE[name] ?? "base");
  const report = clone(fixtures[fixture]);
  const id = `snap-${iso(when).replace(/\D/g, "").slice(0, 14)}-${String(seq).padStart(8, "0")}`;
  fixtureOf.set(id, fixture);
  report.snapshot_id = id;
  Object.assign(report.snapshot, { id, started_at: iso(when - 1500), completed_at: iso(when) });
  for (const c of report.snapshot.node_coverage) {
    c.last_report_at = iso(when - 2000);
  }
  for (const f of report.snapshot.facts) {
    if (f.source === "auto") f.observed_at = iso(when - 2000);
  }
  for (const op of report.working_operations) {
    op.checked_at = iso(when);
  }
  report.attention_items = [];
  report.catalog_measures.push(derived);
  const plan = report.recommended_plan;
  plan.source_snapshot_id = id;
  const s = report.summary;
  Object.assign(s, { last_complete_snapshot_id: id, last_complete_at: iso(when) });
  if (fixture === "jury") {
    plan.selected_measure_ids = [derived.id];
    plan.measures = [derived];
    plan.conflict_explanation = "Мера N-KEY-BAK-1A2B построена по факту снимка и ждёт согласия владельца.";
  }
  if (name === "round_no_path") {
    report.attention_items = clone(ATTENTION);
  }
  if (name === "conditional") {
    report.conditional_paths = [
      {
        ...clone(fixtures.base.confirmed_paths[2]),
        status: "conditional",
        display_index: 1,
        missing_confirmations: ["Не подтверждено, что пароль на dev и bak совпадает"],
      },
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
    const baseline = name === "baseline_failed";
    Object.assign(report.working_operations[0], {
      status: baseline ? "baseline_failed" : "failed",
      details: "",
      error: "Нет ответа на контрольный запрос",
      recovery_hint: baseLab.working_operations[0].recovery_hint,
    });
    Object.assign(s, {
      green_allowed: false,
      verdict: baseline ? "baseline_ops_failed" : "plan_rejected_ops_failed",
      headline: baseline
        ? "Рабочий сервис не проходил проверку ещё до правок"
        : "План не принят: нарушена обязательная рабочая операция",
      subheadline: "Не пройдены операции: web_health. Восстановите рабочий сервис и повторите проверку.",
    });
  }
  if (name === "incomplete" || name === "data_incomplete") {
    Object.assign(report.snapshot, {
      completeness: "incomplete",
      observed_nodes_count: 5,
      missing_reasons: ["Узел app не прислал свежий отчёт"],
    });
    Object.assign(report.snapshot.node_coverage.find((c) => c.node_id === "app"), {
      status: "stale",
      age_seconds: 74,
    });
    plan.optimality_status = "data_incomplete";
    plan.optimality_label = "План предварительный: данные неполные";
    plan.proof_table_truncated = true;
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

/** Готовый ответ настоящего расчёта; для остальных наборов — явная ошибка, а не выдумка. */
function preview(snapshotId, ids) {
  const report = reports.get(snapshotId);
  const key = `${fixtureOf.get(snapshotId)}:${[...ids].sort().join(",")}`;
  const known = previews[key];
  if (known) {
    return { ...known, source_snapshot_id: snapshotId, stale: false, stale_reason: null };
  }
  const all = report.confirmed_paths.map((p) => p.id);
  const cleared = ids.includes(derived.id);
  return {
    source_snapshot_id: snapshotId,
    stale: false,
    stale_reason: null,
    selected_measure_ids: ids,
    rejected_measures: [],
    residual_paths: cleared ? [] : report.confirmed_paths.slice(0, 5),
    applied_to_lab: false,
    forecast: {
      ...clone(report.recommended_plan.forecast),
      baseline_confirmed_count: all.length,
      predicted_confirmed_count: cleared ? 0 : all.length,
      eliminated_path_ids: cleared ? all : [],
      remaining_path_ids: cleared ? [] : all,
      newly_introduced_path_ids: [],
      breaks_operations: [],
      all_paths_eliminated: cleared,
    },
  };
}

function lab() {
  const out = clone(baseLab);
  const latest = order[0] ?? null;
  const silent = scenario === "incomplete" || scenario === "data_incomplete" ? ["app"] : [];
  out.schema_version = "1.1.0";
  out.decoys = scenario === "alarm"
    ? { planted_node_ids: ["app"], alarms: [{ id: "alarm-1", kind: "used", decoy_node_id: "app", seen_node_id: "db", source_node_id: "app", source_ip: "172.30.0.14", user: "root", attempts: 1, first_at: iso(startedAt), last_at: iso(startedAt) }] }
    : { planted_node_ids: [], alarms: [] };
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
  { kind: "added", node_id: "bak", fact_type: "ssh_key_trust", fact_id: "auto-ssh-trust-bak-jury", subject: `Доверие к SSH-ключу ${DEV_KEY} для ops@bak`, source: "auto" },
  { kind: "changed", node_id: "bak", fact_type: "open_port", fact_id: "auto-port-bak-22", subject: "Открытый порт 22/tcp (ssh) на bak", source: "auto" },
];
const ROUND_CHANGES_NO_PATH = [
  { kind: "added", node_id: "app", fact_type: "local_account", fact_id: "auto-acc-app-deploy", subject: "Учётная запись deploy на app", source: "auto" },
];

function roundView() {
  const elapsed = Date.now() - Date.parse(round.started_at);
  const counted = Math.max(0, elapsed - 5000);
  const active = ["running", "awaiting_render"].includes(round.status);
  if (active) {
    round.elapsed_ms = counted;
    if (elapsed > 5000) {
      Object.assign(round, { change_offset_ms: 5000, checked_without_path: roundMode !== "new_path" && elapsed > 19000 });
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
  const codeWrong = operatorCode !== null && req.headers["x-operator-code"] !== operatorCode;
  // Как настоящий сервер: /lab с неверным кодом отвечает «наблюдатель», действия отклоняются.
  if (asOperator && codeWrong && req.method === "POST" && !route.includes("/plans/preview")) {
    return fail(res, 403, "forbidden", "Код оператора не подходит", "X-Operator-Code");
  }
  const mutating = req.method === "POST" && !route.includes("/plans/preview");
  if (mutating && !asOperator) {
    return fail(res, 403, "forbidden", "Действие доступно только оператору", "X-Role");
  }
  const body = req.method === "POST" ? await readBody(req) : {};
  let match;

  if (route === "GET /lab") {
    return send(res, 200, { ...lab(), current_role: asOperator && !codeWrong ? "operator" : "observer" });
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
  if (route === "GET /actions") {
    return send(res, 200, { enabled: true, items: [], weaknesses: [] });
  }
  if (route === "GET /snapshots") {
    const goal = url.searchParams.get("goal_id");
    const items = order
      .map((id) => reports.get(id))
      .filter((r) => !goal || r.snapshot.goal_id === goal)
      .slice(0, Number(url.searchParams.get("limit") ?? 50))
      .map(({ snapshot: s, summary }) => ({ id: s.id, started_at: s.started_at, completed_at: s.completed_at, mode: s.mode, goal_id: s.goal_id, target_node: s.target_node, completeness: s.completeness, observed_nodes_count: s.observed_nodes_count, expected_nodes_count: 6, mgmt_isolation_ok: true, manual_facts_version: s.manual_facts_version, facts_count: s.facts.length, found_confirmed_count: summary.found_confirmed_count, operations_checked: true }));
    return send(res, 200, { items });
  }
  if ((match = /^GET \/reports\/(.+)$/.exec(route))) {
    const report = reports.get(match[1]);
    return report ? send(res, 200, report) : fail(res, 404, "not_found", "Снимок не найден");
  }
  if (route === "POST /plans/preview") {
    const report = reports.get(body.snapshot_id);
    if (!report) return fail(res, 404, "not_found", "Снимок не найден");
    return send(res, 200, preview(body.snapshot_id, body.measure_ids));
  }
  if ((match = /^GET \/foresight\/([^/]+)(?:\/(.+))?$/.exec(route))) {
    const report = reports.get(match[1]);
    if (!report) return fail(res, 404, "not_found", "Снимок не найден");
    const known = report.confirmed_paths.length === 0 ? foresight.fixed : foresight.base;
    if (!match[2]) return send(res, 200, { ...known.list, snapshot_id: match[1] });
    const paths = known.paths[decodeURIComponent(match[2])];
    return paths ? send(res, 200, { change_id: match[2], paths }) : fail(res, 404, "not_found", "Такого изменения нет в списке для этого снимка");
  }
  if (/^GET \/rounds\/.+\/forecast$/.test(route)) {
    const { checked_count, opening_count } = foresight.fixed.list;
    return send(res, 200, { round_id: round?.id, checked_count, opening_count, change_id: "grant_key.bak.dev.ops", title: "Разрешить вход с dev на bak по SSH-ключу (ops)" });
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
    const auto = fixtures.base.snapshot.facts.filter((f) => f.source === "auto").map((f) => ({ ...f, observed_at: iso(Date.now() - 4000) }));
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
    const ms = Date.now() - Date.parse(round.started_at) - round.change_offset_ms;
    Object.assign(round, { status: ms <= 120000 ? "completed_within_limit" : "completed_over_limit", duration_ms: ms, elapsed_ms: ms, within_limit: ms <= 120000, shown_at: iso(), verdict_text: `Результат показан за ${ms} мс` });
    round.events.push({ timestamp: iso(), kind: "result_shown", message: round.verdict_text, snapshot_id: body.snapshot_id });
    return send(res, 200, roundView());
  }
  if (/^POST \/rounds\/.+\/stop$/.test(route) && round) {
    Object.assign(round, body.conclude
      ? { status: "completed_no_path", verdict_text: "Изменение проверено: новых путей до цели нет" }
      : { status: "cancelled", stop_reason: body.reason });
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
