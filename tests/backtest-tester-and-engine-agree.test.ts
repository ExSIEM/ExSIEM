/**
 * The backtest, the rule tester and the production engine give one verdict.
 *
 * WHAT WAS WRONG. Three matchers answered "does this rule match this event?":
 * the engine (realtimePipeline.compileRule), the backtest (server/ruleBacktest.ts)
 * and the in-page tester (client/src/components/RuleTesterDialog.tsx). The
 * backtest handled equals/contains/regex/startsWith and returned TRUE for every
 * other operator, so a `not_contains` exclusion never excluded and gt / exists /
 * in_referenceset passed every row; it matched `startsWith` where the engine
 * spells it `starts_with`; it selected eight columns, so a condition on `user`,
 * `destinationIp`, `action` or a payload field read ""; it ignored groupBy and
 * uniqueField; it divided by the requested day count after replaying only the
 * newest 50,000 rows, and the page never showed `truncated`; the page hard-coded
 * 7 days and could only backtest a SAVED rule. The tester lower-cased every
 * parsed key (so a camelCase picker field never resolved), fell back to the
 * whole message for an absent field, and answered MATCH for `contains ""`,
 * which the engine compiles to never-match.
 *
 * WHAT THIS PINS. One evaluator (server/ruleEvaluator.ts) compiles a rule the
 * way refreshCorrelationRules does and matches with the closure the engine
 * runs. For EVERY operator in the engine's own switch — read from source, so a
 * new operator fails this gate until it is covered — plus a two-condition
 * exclusion, a starts_with, a payload-path field and a column the old backtest
 * never selected, the rows the saved backtest reports, the rows the unsaved-body
 * backtest reports and the tester's per-event verdicts are exactly the rows the
 * engine's own full-scan matcher returns. The threshold window is simulated the
 * way fireIfThresholdMet counts it (per group, distinct field, one fire per
 * window), a truncated replay says so and reports the span it covered, a pasted
 * line resolves a camelCase field through the production parser, and
 * `contains ""` is NO MATCH everywhere.
 *
 * Run: DATABASE_URL=… npx tsx tests/backtest-tester-and-engine-agree.test.ts
 *
 * #StumpIndustriesLLC;)
 */
// The server's own first import (server/index.ts): the process speaks UTC.
// security_logs.timestamp is timestamp WITHOUT time zone and node-postgres reads
// it in the process zone, so a harness left on a local TZ reads every replayed
// row shifted by the UTC offset — under America/New_York section 6 saw 1.79
// covered days for 2 and its per-day check missed by ~26/day. That is the
// harness, not the backtest: production never runs off UTC (bootTimezone.ts).
import "../server/bootTimezone";
import express from "express";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes and the real engine against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();   // the operator matrix
const tenantB = randomUUID();   // the truncated replay
const analystA = randomUUID();
const SET_NAME = `known-scanners-${S}`;
const now = Date.now();
const minutesAgo = (m: number) => new Date(now - m * 60_000);

/** Ten rows chosen so every operator has rows on both sides of its verdict. */
const ROWS = [
  { id: randomUUID(), ts: minutesAgo(50), source: "sshd",    level: "warn",  category: "authentication", message: "Failed password for admin from 10.0.0.5",         sip: "10.0.0.5",   dip: "10.0.1.10", port: 22,   proto: "tcp", action: "deny",  user: "admin",   np: { host: { name: "web01" }, winlog: { event_id: 4625 } } },
  { id: randomUUID(), ts: minutesAgo(48), source: "sshd",    level: "warn",  category: "authentication", message: "Failed password for admin from 10.0.0.5",         sip: "10.0.0.5",   dip: "10.0.1.10", port: 22,   proto: "tcp", action: "deny",  user: "admin",   np: { host: { name: "web01" } } },
  { id: randomUUID(), ts: minutesAgo(46), source: "sshd",    level: "warn",  category: "authentication", message: "Failed password for svc_backup from 10.0.0.5",    sip: "10.0.0.5",   dip: "10.0.1.11", port: 22,   proto: "tcp", action: "deny",  user: "svc_backup", np: { host: { name: "web02" } } },
  { id: randomUUID(), ts: minutesAgo(44), source: "sshd",    level: "info",  category: "authentication", message: "Accepted password for admin from 10.0.0.5",       sip: "10.0.0.5",   dip: "10.0.1.10", port: 22,   proto: "tcp", action: "allow", user: "admin",   np: { host: { name: "web01" } } },
  { id: randomUUID(), ts: minutesAgo(40), source: "fw",      level: "warn",  category: "network",        message: "connection denied to 203.0.113.9",               sip: "10.0.0.9",   dip: "203.0.113.9", port: 443, proto: "tcp", action: "block", user: null,      np: { destination: { port: 443 } } },
  { id: randomUUID(), ts: minutesAgo(30), source: "fw",      level: "info",  category: "network",        message: "connection allowed to 203.0.113.10",             sip: "10.0.0.9",   dip: "203.0.113.10", port: 8443, proto: "tcp", action: "allow", user: null,     np: { destination: { port: 8443 } } },
  { id: randomUUID(), ts: minutesAgo(20), source: "windows", level: "error", category: "authentication", message: "An account failed to log on",                     sip: "192.168.1.7", dip: null,      port: null, proto: null,  action: "login_failed", user: "ADMIN", np: { winlog: { event_id: 4625 }, host: { name: "dc01" } } },
  { id: randomUUID(), ts: minutesAgo(18), source: "windows", level: "info",  category: "authentication", message: "An account was successfully logged on",           sip: "192.168.1.7", dip: null,      port: null, proto: null,  action: "login",  user: "jdoe",   np: { winlog: { event_id: 4624 }, host: { name: "dc01" } } },
  { id: randomUUID(), ts: minutesAgo(10), source: "proxy",   level: "info",  category: "web",            message: "GET /index.html 200 user-agent=curl",            sip: "10.0.0.5",   dip: "198.51.100.3", port: 80, proto: "http", action: null,  user: "admin",   np: { http: { request: { method: "GET" } } } },
  { id: randomUUID(), ts: minutesAgo(5),  source: "proxy",   level: "warn",  category: "web",            message: "denied GET /admin 403",                           sip: "10.0.0.7",   dip: "198.51.100.3", port: 80, proto: "http", action: "deny",  user: "",        np: {} },
];

/** One rule per engine operator, chosen so the matrix splits the rows. */
const OPERATOR_RULES: Record<string, { field: string; value: string }> = {
  contains:            { field: "message",       value: "failed" },
  not_contains:        { field: "message",       value: "failed" },
  equals:              { field: "user",          value: "admin" },
  not_equals:          { field: "user",          value: "admin" },
  starts_with:         { field: "user",          value: "adm" },
  ends_with:           { field: "destinationIp", value: ".10" },
  regex:               { field: "message",       value: "fail(ed|ure)" },
  not_regex:           { field: "message",       value: "fail(ed|ure)" },
  gt:                  { field: "port",          value: "100" },
  lt:                  { field: "port",          value: "100" },
  gte:                 { field: "port",          value: "443" },
  lte:                 { field: "port",          value: "443" },
  in:                  { field: "action",        value: "deny,block" },
  not_in:              { field: "action",        value: "deny,block" },
  contains_any:        { field: "message",       value: "failed,denied" },
  not_contains_any:    { field: "message",       value: "failed,denied" },
  in_referenceset:     { field: "sourceIp",      value: SET_NAME },
  not_in_referenceset: { field: "sourceIp",      value: SET_NAME },
  exists:              { field: "user",          value: "" },
  not_exists:          { field: "user",          value: "" },
};

interface RuleSpec { key: string; id: string; name: string; conditions: any[]; ruleLogic: any; timeWindowMinutes: number }
const specs: RuleSpec[] = [];
const spec = (key: string, conditions: any[], ruleLogic: any = {}, timeWindowMinutes = 5): RuleSpec => {
  const s = { key, id: randomUUID(), name: `${key}-${S}`, conditions, ruleLogic: { conditions, timeWindow: timeWindowMinutes, threshold: 1, ...ruleLogic }, timeWindowMinutes };
  specs.push(s);
  return s;
};

async function cleanup() {
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
  try { await purgeTenant(pool, tenantB); } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json({ limit: "2mb" }));
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    return { status: res.status, body: parsed };
  };

  try {
    // ── The engine's operator list, from its own source ───────────────────
    const pipeline = stripComments(read("server/realtimePipeline.ts"));
    const compileAt = pipeline.indexOf("export function compileRule(");
    const compileEnd = pipeline.indexOf("export const SEARCHABLE_KEY", compileAt);
    const switchSrc = pipeline.slice(compileAt, compileEnd);
    const engineOperators = [...new Set([...switchSrc.matchAll(/case "([a-z_]+)":/g)].map((m) => m[1]))];
    console.log("\n=== 0. every operator the engine compiles has a rule in this matrix ===");
    ok(engineOperators.length >= 20, `the engine's compileRule switch was read from source  [${engineOperators.length} operators]`);
    for (const op of engineOperators) ok(op in OPERATOR_RULES, `operator "${op}" is covered by this gate`);

    // ── Seed ──────────────────────────────────────────────────────────────
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `bt-A-${S}`, `a-${S}@example.test`, tenantB, `bt-B-${S}`, `b-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    for (const r of ROWS) {
      await pool.query(
        `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, destination_ip, port, protocol, action, "user", normalized_payload, raw_payload)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15::jsonb)`,
        [r.id, tenantA, r.ts, r.source, r.level, r.category, r.message, r.sip, r.dip, r.port, r.proto, r.action, r.user, JSON.stringify(r.np), JSON.stringify({ raw: r.message })]);
    }
    // A reference set the in_referenceset operators consult (the engine's
    // cache is loaded from these tables by refreshReferenceSets).
    const { refreshReferenceSets, ensureRulesLoaded, _fullScanMatchIds } = await import("../server/realtimePipeline");
    const { hydrateLogRow } = await import("../server/ruleEvaluator");
    await refreshReferenceSets(); // ensures reference_set_entries exists
    const setId = randomUUID();
    await pool.query(`INSERT INTO referencesets (id, name, category, owner, tenant_id) VALUES ($1,$2,'ip','gate',$3)`, [setId, SET_NAME, tenantA]);
    await pool.query(`INSERT INTO reference_set_entries (reference_set_id, tenant_id, value) VALUES ($1,$2,'10.0.0.5'), ($1,$2,'192.168.1.7')`, [setId, tenantA]);
    await refreshReferenceSets(); // the engine oracle reads the cache; the routes refresh it themselves

    // ── The rule matrix ───────────────────────────────────────────────────
    for (const op of engineOperators) {
      const c = OPERATOR_RULES[op];
      if (c) spec(op, [{ field: c.field, operator: op, value: c.value }]);
    }
    spec("exclusion", [{ field: "message", operator: "contains", value: "failed" }, { field: "user", operator: "not_contains", value: "svc" }]);
    spec("starts-with-user", [{ field: "user", operator: "starts_with", value: "ADM" }]);
    spec("payload-event-id", [{ field: "eventId", operator: "equals", value: "4625" }]);
    spec("payload-hostname", [{ field: "hostname", operator: "contains", value: "web" }]);
    spec("unselected-column", [{ field: "action", operator: "equals", value: "login_failed" }]);
    const thresholdRule = spec("threshold-per-ip", [{ field: "category", operator: "equals", value: "authentication" }], { threshold: 3, groupBy: "sourceIp" }, 15);
    const distinctRule = spec("distinct-users-per-ip", [{ field: "category", operator: "equals", value: "authentication" }], { threshold: 2, groupBy: "sourceIp", uniqueField: "user" }, 15);

    for (const s of specs) {
      await pool.query(
        `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, time_window_minutes, output_severity)
         VALUES ($1,$2,$3,'threshold',true,$4::jsonb,$5::jsonb,$6,'high')`,
        [s.id, tenantA, s.name, JSON.stringify(s.conditions), JSON.stringify(s.ruleLogic), s.timeWindowMinutes]);
    }

    // ── The engine's own verdicts ─────────────────────────────────────────
    const loaded = await ensureRulesLoaded(60_000);
    ok(loaded, "the engine loaded the rules through its production refresh");
    const rowsRes = await pool.query(
      `SELECT id, timestamp, tenant_id, source, level, category, message, source_ip, destination_ip, port, protocol, action, "user", threat_score, normalized_payload, raw_payload
         FROM security_logs WHERE tenant_id = $1 ORDER BY timestamp DESC`, [tenantA]);
    const entries = rowsRes.rows.map(hydrateLogRow);
    const engineMatches = new Map<string, Set<string>>(specs.map((s) => [s.id, new Set<string>()]));
    for (const e of entries) {
      for (const id of _fullScanMatchIds(e)) engineMatches.get(id)?.add(String((e as any).id));
    }
    const nonTrivial = specs.filter((s) => { const n = engineMatches.get(s.id)!.size; return n > 0 && n < ROWS.length; });
    ok(nonTrivial.length >= specs.length - 2,
      `the matrix splits the rows for ${nonTrivial.length}/${specs.length} rules (a rule that matches none or all would prove nothing)`);
    const sameSet = (a: Set<string>, b: Set<string>) => a.size === b.size && [...a].every((x) => b.has(x));

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. the saved-rule backtest reports exactly the rows the engine matches ===");
    for (const s of specs) {
      const r = await api("POST", `/api/siem/correlation-rules/${s.id}/backtest`, { days: 1 });
      const got = new Set<string>(r.body?.matchedLogIds ?? []);
      const want = engineMatches.get(s.id)!;
      ok(r.status === 200 && sameSet(got, want) && r.body.matchingEvents === want.size,
        `${s.key}: backtest matched {${got.size}} == engine {${want.size}}  [${r.status}]`);
    }

    console.log("\n=== 2. the unsaved-body backtest gives the same answer as the saved one ===");
    for (const s of [specs.find((x) => x.key === "not_contains")!, specs.find((x) => x.key === "exclusion")!, specs.find((x) => x.key === "starts-with-user")!, specs.find((x) => x.key === "in_referenceset")!]) {
      const r = await api("POST", `/api/siem/correlation-rules/backtest`, {
        rule: { name: s.name, conditions: s.conditions, ruleLogic: s.ruleLogic, timeWindowMinutes: s.timeWindowMinutes }, days: 1,
      });
      ok(r.status === 200 && sameSet(new Set(r.body?.matchedLogIds ?? []), engineMatches.get(s.id)!) && r.body.ruleId === null,
        `${s.key}: an unsaved body backtests to the engine's rows  [${r.status}, ${r.body?.matchingEvents} matches]`);
    }

    console.log("\n=== 3. the tester's per-event verdicts are the engine's ===");
    {
      const events = entries.map((e: any) => ({ ...e, timestamp: new Date(e.timestamp).toISOString() }));
      for (const s of specs) {
        const r = await api("POST", `/api/siem/correlation-rules/test`, {
          rule: { name: s.name, conditions: s.conditions, ruleLogic: s.ruleLogic, timeWindowMinutes: s.timeWindowMinutes }, events,
        });
        // Results come back in event order; compare each verdict with the engine's.
        const perIndex = (r.body?.results ?? []).map((x: any, i: number) => [String(events[i].id), !!x.matched] as const);
        const want = engineMatches.get(s.id)!;
        const agree = r.status === 200 && perIndex.length === events.length && perIndex.every(([id, m]) => m === want.has(id));
        ok(agree, `${s.key}: tester verdicts agree with the engine on all ${events.length} events  [${r.status}, ${r.body?.matched} matched]`);
      }
    }

    console.log("\n=== 4. a pasted line goes through the production parser, so a camelCase field resolves ===");
    {
      const line = "EventID=4625 TargetUserName=administrator FailureReason=Unknown user name or bad password IpAddress=203.0.113.45";
      const r = await api("POST", `/api/siem/correlation-rules/test`, {
        rule: { name: "t", conditions: [{ field: "eventId", operator: "equals", value: "4625" }, { field: "user", operator: "starts_with", value: "admin" }], ruleLogic: { threshold: 1 } },
        lines: [line, "nothing to see here"],
      });
      ok(r.status === 200 && r.body?.results?.[0]?.matched === true,
        `eventId equals 4625 AND user starts_with admin MATCHES the Windows line  [${r.status}: ${JSON.stringify(r.body?.results?.[0]?.conditions)}]`);
      ok(r.body?.results?.[1]?.matched === false, "…and a line that carries neither does not");
      ok(typeof r.body?.results?.[0]?.parsed?.parserUsed === "string" && r.body.results[0].parsed.columns.user === "administrator",
        `…and the response shows what the parser saw  [parser=${r.body?.results?.[0]?.parsed?.parserUsed}, user=${r.body?.results?.[0]?.parsed?.columns?.user}]`);
      const empty = await api("POST", `/api/siem/correlation-rules/test`, {
        rule: { name: "t", conditions: [{ field: "message", operator: "contains", value: "" }], ruleLogic: { threshold: 1 } }, lines: [line],
      });
      ok(empty.status === 200 && empty.body?.results?.[0]?.matched === false, "contains \"\" is NO MATCH in the tester, as it is in the engine");
      const unknown = await api("POST", `/api/siem/correlation-rules/test`, {
        rule: { name: "t", conditions: [{ field: "message", operator: "startsWith", value: "Event" }], ruleLogic: { threshold: 1 } }, lines: [line],
      });
      ok(unknown.status === 200 && unknown.body?.results?.[0]?.matched === false, "an operator the engine does not know (startsWith) is NO MATCH, not a pass-through");
      const none = await api("POST", `/api/siem/correlation-rules/test`, { rule: { name: "t", conditions: [], ruleLogic: {} }, lines: [line] });
      ok(none.status === 400, `a rule with no conditions is refused, not reported as matching  [${none.status}]`);
    }

    console.log("\n=== 5. the threshold window is simulated the way the engine counts it ===");
    {
      // Authentication rows: 10.0.0.5 has four inside 15 minutes (threshold 3 →
      // one fire, then cooldown); 192.168.1.7 has two (never reaches 3).
      const r = await api("POST", `/api/siem/correlation-rules/${thresholdRule.id}/backtest`, { days: 1 });
      ok(r.status === 200 && r.body.wouldHaveFired === 1 && r.body.firings?.[0]?.groupValue === "10.0.0.5" && r.body.firings[0].count >= 3,
        `threshold 3 per sourceIp in 15m fires once, for 10.0.0.5, inside its window  [fired=${r.body?.wouldHaveFired} ${JSON.stringify(r.body?.firings)}]`);
      ok(r.body.groupBy === "sourceIp" && r.body.threshold === 3 && r.body.timeWindowMinutes === 15, "…and the result states the window, threshold and group it simulated");
      // Distinct users per IP: 10.0.0.5 has admin + svc_backup (2 distinct → fires);
      // 192.168.1.7 has ADMIN + jdoe (2 distinct → fires). Two groups, two fires.
      const d = await api("POST", `/api/siem/correlation-rules/${distinctRule.id}/backtest`, { days: 1 });
      const groups = new Set((d.body?.firings ?? []).map((f: any) => f.groupValue));
      ok(d.status === 200 && d.body.wouldHaveFired === 2 && groups.has("10.0.0.5") && groups.has("192.168.1.7"),
        `threshold 2 DISTINCT users per sourceIp fires once per group that reaches two users  [fired=${d.body?.wouldHaveFired} groups=${[...groups].join(",")}]`);
      ok(r.body.truncated === false && r.body.coveredFrom === r.body.since,
        "an untruncated replay covers the whole requested window");
    }

    console.log("\n=== 6. a truncated replay says so and reports the span it covered ===");
    {
      // The ceiling is RULE_REPLAY_MAX_EVENTS (default 2,000,000). Set it to three
      // pages' worth so the stop is reached by PAGING, not by one query's LIMIT.
      process.env.RULE_REPLAY_MAX_EVENTS = "12000";
      const { backtestMaxLogs, BACKTEST_PAGE } = await import("../server/ruleBacktest");
      const BACKTEST_MAX_LOGS = backtestMaxLogs();
      ok(BACKTEST_MAX_LOGS === 12000 && BACKTEST_MAX_LOGS > 2 * BACKTEST_PAGE, "the ceiling is read from RULE_REPLAY_MAX_EVENTS and spans several pages");
      // BACKTEST_MAX_LOGS + 1 rows spread evenly over the last 2 days in tenant B.
      await pool.query(
        `INSERT INTO security_logs (tenant_id, timestamp, source, level, category, message)
         SELECT $1, NOW() - (g * interval '2 days' / $2), 'gen', 'info', 'general', 'filler event ' || g
           FROM generate_series(0, $2) AS g`, [tenantB, BACKTEST_MAX_LOGS]);
      const ruleB = randomUUID();
      await pool.query(
        `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, time_window_minutes, output_severity)
         VALUES ($1,$2,$3,'threshold',false,$4::jsonb,$5::jsonb,5,'low')`,
        [ruleB, tenantB, `filler-${S}`, JSON.stringify([{ field: "message", operator: "contains", value: "filler" }]), JSON.stringify({ threshold: 1 })]);
      const userB = randomUUID();
      await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Bea','B',$3,'analyst')`, [userB, `bea-${S}@example.test`, tenantB]);
      SESSION = { nativeUserId: userB, loginAt: Date.now() };
      const r = await api("POST", `/api/siem/correlation-rules/${ruleB}/backtest`, { days: 3 });
      ok(r.status === 200 && r.body.truncated === true, `${BACKTEST_MAX_LOGS + 1} rows in a 3-day window: truncated is reported  [${r.status} truncated=${r.body?.truncated}]`);
      ok(r.body.totalEvents === BACKTEST_MAX_LOGS, `…the replay stopped at BACKTEST_MAX_LOGS  [${r.body?.totalEvents}]`);
      ok(r.body.truncatedBy === "events" && r.body.maxEvents === BACKTEST_MAX_LOGS,
        `…and says the event ceiling is what stopped it  [truncatedBy=${r.body?.truncatedBy} maxEvents=${r.body?.maxEvents}]`);
      ok(new Date(r.body.coveredFrom).getTime() > new Date(r.body.since).getTime() && r.body.coveredDays < 3 && r.body.coveredDays > 1.5,
        `…and coveredFrom/coveredDays state the span actually replayed (~2 days of the 3 requested)  [coveredDays=${r.body?.coveredDays}]`);
      ok(Math.abs(r.body.avgMatchesPerDay - r.body.matchingEvents / r.body.coveredDays) < 1,
        "…and the per-day figure divides by the COVERED days, not the requested ones");
      ok(/replay stopped at .* because the 12,000-event ceiling was reached/.test(String(r.body.recommendation)), "…and the recommendation says the window was cut, and why");

      // 6b. Paging reads every row once. 7,000 rows share ONE timestamp — more
      // than a page — and sit among the 12,001 above, so page boundaries fall
      // inside the tie. A cursor on the timestamp alone (or one rounded to a JS
      // Date's milliseconds) skips or repeats the rest of the tie; the match
      // count is then anything but 7,000.
      delete process.env.RULE_REPLAY_MAX_EVENTS;
      await pool.query(
        `INSERT INTO security_logs (tenant_id, timestamp, source, level, category, message)
         SELECT $1, date_trunc('milliseconds', NOW() - interval '1 hour') + interval '417 microseconds', 'gen', 'info', 'general', 'tied needle ' || g
           FROM generate_series(1, 7000) AS g`, [tenantB]);
      const ruleN = randomUUID();
      await pool.query(
        `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, time_window_minutes, output_severity)
         VALUES ($1,$2,$3,'threshold',false,$4::jsonb,$5::jsonb,5,'low')`,
        [ruleN, tenantB, `needle-${S}`, JSON.stringify([{ field: "message", operator: "contains", value: "tied needle" }]), JSON.stringify({ threshold: 1 })]);
      const n = await api("POST", `/api/siem/correlation-rules/${ruleN}/backtest`, { days: 3 });
      ok(n.status === 200 && n.body.truncated === false && n.body.truncatedBy === null,
        `with the default ceiling the same window is replayed whole  [${n.status} truncated=${n.body?.truncated}]`);
      ok(n.body.totalEvents === BACKTEST_MAX_LOGS + 1 + 7000,
        `…every row is read exactly once across ${Math.ceil((BACKTEST_MAX_LOGS + 7001) / BACKTEST_PAGE)} pages  [${n.body?.totalEvents} of ${BACKTEST_MAX_LOGS + 7001}]`);
      ok(n.body.matchingEvents === 7000,
        `…including 7,000 rows that share one microsecond timestamp across page boundaries  [${n.body?.matchingEvents}]`);
      SESSION = { nativeUserId: analystA, loginAt: Date.now() };
    }

    console.log("\n=== 7. the page and the dialog are bound to that contract ===");
    {
      const tester = stripComments(read("client/src/components/RuleTesterDialog.tsx"));
      ok(/apiJson<TestResponse>\("\/api\/siem\/correlation-rules\/test", "POST", \{\s*rule: testableRuleBody\(rule!\),\s*lines:/.test(tester),
        "RuleTesterDialog sends the rule body and the lines to the server dry-run");
      ok(!/case "contains":/.test(tester) && !/function evalCondition/.test(tester) && !/\.toLowerCase\(\)\] = /.test(tester),
        "…and keeps no operator switch or key-lowering parser of its own");
      const page = stripComments(read("client/src/pages/correlation-rules.tsx"));
      ok(/apiJson\(`\/api\/siem\/correlation-rules\/\$\{ruleId\}\/backtest`, "POST", \{ days \}\)/.test(page)
         && /apiJson\(`\/api\/siem\/correlation-rules\/backtest`, "POST", \{ rule: body, days \}\)/.test(page),
        "the page backtests a saved rule by id and an unsaved body by value, over the chosen days");
      ok(/data-testid="select-backtest-days"/.test(page) && /const \[backtestDays, setBacktestDays\] = useState\(7\)/.test(page),
        "…the days are an analyst's choice (default 7), not a constant");
      ok(/data-testid="backtest-truncated"/.test(page) && /backtestResult\.coveredFrom/.test(page) && /backtestResult\.coveredDays/.test(page),
        "…a truncated result is shown with the span it covered");
      ok(/data-testid="btn-backtest-unsaved-rule"/.test(page) && /data-testid="btn-test-unsaved-rule"/.test(page),
        "…and the editor footer can test and backtest the body on screen before it is saved");
      const bt = stripComments(read("server/ruleBacktest.ts"));
      ok(/compileRuleBody\(/.test(bt) && /simulateFirings\(/.test(bt) && !/new RegExp\(/.test(bt) && !/case "equals"/.test(bt),
        "server/ruleBacktest.ts compiles through the evaluator and keeps no matcher of its own");
      const ev = stripComments(read("server/ruleEvaluator.ts"));
      ok(/compiled\.match = compileRule\(compiled\);/.test(ev) && /regex: \(c\?\.operator === "regex" \|\| c\?\.operator === "not_regex"\) \? safeRegex\(/.test(ev),
        "server/ruleEvaluator.ts builds the closure with the engine's compileRule and its safeRegex gate");
    }

    await cleanup();
    const residueA = await tenantResidue(pool, tenantA);
    const residueB = await tenantResidue(pool, tenantB);
    ok(residueA.total === 0 && residueB.total === 0, `cleanup left no residue  [${JSON.stringify({ ...residueA.byTable, ...residueB.byTable })}]`);
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  backtest-tester-and-engine-agree: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
}).finally(() => {
  // The engine's rule refresh timer and reference-set refresher keep the loop alive.
  setTimeout(() => process.exit(process.exitCode ?? 0), 200).unref();
});
