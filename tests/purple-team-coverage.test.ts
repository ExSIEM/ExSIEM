/**
 * Purple-team detection COVERAGE (backlog #171).
 *
 * Backlog #171 tracked "inert" purple-team scenarios: several scenarios'
 * expectedRulePatterns could never score `detected` because NO enabled out-of-box
 * correlation rule actually fires on the scenario's injected telemetry (a genuine
 * detection gap), so coverage was understated. The scoring engine matches a pattern
 * against the fired alert's `title + description`, where:
 *     title       = "Correlation: " + rule.name
 *     description = 'Rule "<name>" triggered by log from <src> (<ip>): <trigger line>'
 * so a pattern is satisfiable iff some rule that CAN fire on the scenario's own logs
 * yields an alert whose name or trigger line contains that pattern.
 *
 * This test has two parts:
 *   PART 1 (no DB): a static SATISFIABILITY pin — every scenario must have at least
 *     one expectedRulePattern that matches text derivable from an enabled rule its
 *     OWN injected logs can fire. This is what stops a future scenario from shipping
 *     inert. It encodes the real firing constraint: injected logs populate only
 *     source/level/category/message, so a threshold>1 rule grouped by an unpopulated
 *     entity (sourceIp/user/host) can never reach count and does NOT fire.
 *   PART 2 (needs DATABASE_URL): drives the REAL correlation evaluator
 *     (fireIfThresholdMet → createAlertFromRule) against live Postgres for the
 *     scenarios whose coverage was closed by the #171 rules, asserting a matching
 *     alert actually lands — and that each new rule's regex survives the engine's
 *     ReDoS shape gate + execution budget (else it compiles to undefined and never
 *     fires).
 *
 * Run:  DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem npx tsx tests/purple-team-coverage.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { OUT_OF_BOX_RULES } from "../server/outOfBoxRules";
import { parseLogLine } from "../server/logParsers";
import { normalizeGroupByField } from "../server/realtimePipeline";
import type { CompiledRule } from "../server/realtimePipeline";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// ── Load the scenario library WITHOUT importing purpleTeamEngine (which pulls in
// the DB module). The SCENARIOS array is pure data literals, so slice + eval it.
function loadScenarios(): any[] {
  const src = readFileSync(join(__dirname, "../server/purpleTeamEngine.ts"), "utf8");
  const start = src.indexOf("const SCENARIOS: PurpleTeamScenario[] = [");
  const arrStart = src.indexOf("= [", start) + 2;
  let depth = 0, i = arrStart, end = -1;
  for (; i < src.length; i++) {
    const ch = src[i];
    if (ch === "[") depth++;
    else if (ch === "]") { depth--; if (depth === 0) { end = i; break; } }
  }
  return (0, eval)("(" + src.slice(arrStart, end + 1) + ")");
}
const SCENARIOS = loadScenarios();

// ── Faithful (engine-mirroring) rule-condition matcher for the static check ──────
function safeRx(pattern: string): RegExp | undefined {
  if (!pattern) return undefined;
  try { return new RegExp(pattern.replace(/^\(\?[imsx]+\)/i, ""), "i"); } catch { return undefined; }
}
function matchCond(cond: any, entry: any): boolean {
  const field = cond.field || "message";
  const raw = entry[field];
  const val = raw == null ? "" : String(raw);
  const cv = cond.value || "";
  switch (cond.operator) {
    case "regex": { const rx = safeRx(cv); return rx ? rx.test(val) : false; }
    case "not_regex": { const rx = safeRx(cv); return rx ? !rx.test(val) : true; }
    case "contains": return val.toLowerCase().includes(cv.toLowerCase());
    case "not_contains": return !val.toLowerCase().includes(cv.toLowerCase());
    case "equals": return val === cv;
    case "not_equals": return val !== cv;
    case "starts_with": return val.toLowerCase().startsWith(cv.toLowerCase());
    case "ends_with": return val.toLowerCase().endsWith(cv.toLowerCase());
    case "contains_any": return cv.split(/[|,]/).some((n: string) => n.trim() && val.toLowerCase().includes(n.trim().toLowerCase()));
    case "in": return new Set(cv.toLowerCase().split(",").map((s: string) => s.trim())).has(val.toLowerCase());
    case "exists": return val !== "";
    case "not_exists": return val === "";
    default: return false;
  }
}
function ruleMatchesLine(rule: any, entry: any): boolean {
  return rule.conditions.every((c: any) => matchCond(c, entry));
}
// Injected purple-team logs populate only source/level/category/message/timestamp.
// A threshold>1 rule grouped by an unpopulated entity can never reach count.
// Which groupBy keys a threshold rule can actually count on. A rule grouped by a
// field that is NULL on every injected row can never reach its threshold, so
// pretending otherwise would let this test claim coverage the engine does not
// have. The set is per-scenario now, because whether sourceIp/user are populated
// depends on what the PARSER extracted from that scenario's templates — which is
// exactly what purpleTeamEngine does at injection time.
const ALWAYS_POPULATED = ["source", "level", "category", "message", ""];

// Returns the alert text ("correlation: <name> ... <trigger line>", lowercased) for
// every enabled out-of-box rule that ACTUALLY fires on this scenario's injected logs.
function firedAlertTexts(sc: any): string[] {
  // Mirrors purpleTeamEngine's injection EXACTLY, parser included. The engine
  // runs each template through parseLogLine and carries the extracted
  // sourceIp/user/action onto the injected row; a harness that skipped that step
  // would be testing a pipeline the product does not have — and would report
  // zero firing rules for every threshold rule grouped per source or per
  // account, which is precisely the class brute-force detection lives in.
  const entries = sc.logTemplates.map((line: string) => {
    let p: any = null;
    try { p = parseLogLine(line); } catch { p = null; }
    return {
      source: "purple-team-simulator", level: "info", category: sc.category,
      message: line,
      sourceIp: p?.sourceIp ?? null, user: p?.user ?? null, action: p?.action ?? null,
    };
  });
  // A group key counts only if the parser actually populated it on these rows.
  const populated = new Set(ALWAYS_POPULATED);
  if (entries.some((e: any) => e.sourceIp)) populated.add("sourceIp");
  if (entries.some((e: any) => e.user)) { populated.add("user"); populated.add("userId"); }

  const texts: string[] = [];
  for (const rule of OUT_OF_BOX_RULES as any[]) {
    if (rule.isEnabled === false) continue;
    const threshold = rule.ruleLogic?.threshold || 1;
    const groupBy = normalizeGroupByField(String(rule.ruleLogic?.groupBy ?? "")) ?? "";
    const matchingLines: string[] = [];
    for (const e of entries) if (ruleMatchesLine(rule, e)) matchingLines.push(e.message);
    if (matchingLines.length === 0) continue;
    const fires = threshold <= 1
      ? true
      : (matchingLines.length >= threshold && populated.has(groupBy));
    if (!fires) continue;
    // The engine's alert carries the rule name (title + description) plus ONE trigger
    // line; be conservative and let any matching line be the trigger.
    for (const line of matchingLines) {
      texts.push(`correlation: ${rule.name} rule "${rule.name}" triggered by log from purple-team-simulator: ${line}`.toLowerCase());
    }
  }
  return texts;
}

// ── PART 1: static satisfiability (no DB) ────────────────────────────────────────
console.log("\n── Part 1: every scenario's expectedRulePatterns are satisfiable by a firing rule ──");
for (const sc of SCENARIOS) {
  const texts = firedAlertTexts(sc);
  const patterns: string[] = sc.expectedRulePatterns.map((p: string) => p.toLowerCase());
  const satisfied = patterns.some((p) => texts.some((t) => t.includes(p)));
  ok(satisfied,
    `${sc.id} (${sc.name}): at least one expectedRulePattern matches an alert a firing out-of-box rule produces ` +
    `(patterns=${JSON.stringify(sc.expectedRulePatterns)}, firing rules=${texts.length})`);
}
// Also assert the pattern list is non-empty for every scenario (a scenario with no
// patterns can never score detected).
for (const sc of SCENARIOS) {
  ok(Array.isArray(sc.expectedRulePatterns) && sc.expectedRulePatterns.length > 0,
    `${sc.id}: has at least one expectedRulePattern`);
}

// ── PART 2: live-Postgres end-to-end proof for the #171 coverage-closure rules ───
// Each entry: the new rule (as seeded), the scenario whose telemetry it must detect,
// and the expectedRulePattern that must appear in the produced alert.
const PROOFS = [
  { scenario: "cred-004", ruleName: "Kerberoasting - RC4 Service Ticket Request (Event 4769)", expectPattern: "kerberoasting" },
  { scenario: "lat-001",  ruleName: "Pass-the-Hash - NTLM Network Logon with Zero Key Length",  expectPattern: "pass-the-hash" },
  { scenario: "priv-002", ruleName: "SUID Binary Privilege Escalation to Root (euid=0)",         expectPattern: "euid=0" },
  { scenario: "exfil-003", ruleName: "Email Exfiltration - Sensitive Attachments to External Personal Account", expectPattern: "email exfil" },
  { scenario: "evade-003", ruleName: "Process Injection via CreateRemoteThread (Sysmon Event 8)", expectPattern: "process injection" },
];

async function runtimeProof() {
  if (!process.env.DATABASE_URL) {
    console.log("\n⚠️  DATABASE_URL not set — skipping Part 2 (live-Postgres end-to-end proof).");
    return;
  }
  console.log("\n── Part 2: new #171 rules fire on real telemetry via the live evaluator ──");
  const pg = (await import("pg")).default;
  const { randomUUID } = await import("crypto");
  const { fireIfThresholdMet, compileRule, withinExecutionBudget } = await import("../server/realtimePipeline");
  const { isSafeRegexShape } = await import("../server/customParserEngine");

  const TENANT = "purple-cov-tenant";
  const c = new pg.Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  await c.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,'Purple Coverage','pc@local') ON CONFLICT (id) DO NOTHING`, [TENANT]);
  await c.query(`INSERT INTO users (id, email, first_name, last_name, is_active) VALUES ('system','system@exsiem.local','ExSIEM','System',false) ON CONFLICT (id) DO NOTHING`);
  await c.query(`DELETE FROM alerts WHERE tenant_id=$1`, [TENANT]);
  await c.query(`DELETE FROM security_logs WHERE tenant_id=$1`, [TENANT]);
  await c.query(`DELETE FROM correlation_rules WHERE tenant_id=$1`, [TENANT]);

  // Build the engine-faithful compiled regex exactly as refreshCorrelationRules does
  // (strip inline flag → shape gate → RegExp("i") → execution budget). If the shape
  // gate or budget rejects it, `regex` is undefined and the rule never fires — so we
  // assert acceptance here too.
  function engineSafeRegex(value: string): RegExp | undefined {
    const cleaned = value.replace(/^\(\?[imsx]+\)/i, "");
    if (!isSafeRegexShape(cleaned)) return undefined;
    let re: RegExp;
    try { re = new RegExp(cleaned, "i"); } catch { return undefined; }
    if (!withinExecutionBudget(re, cleaned)) return undefined;
    return re;
  }

  for (const proof of PROOFS) {
    const seed: any = (OUT_OF_BOX_RULES as any[]).find(r => r.name === proof.ruleName);
    ok(!!seed, `[${proof.scenario}] new rule "${proof.ruleName}" exists in OUT_OF_BOX_RULES`);
    if (!seed) continue;
    const sc = SCENARIOS.find(s => s.id === proof.scenario);

    // Engine-faithful regex compile — proves the rule will actually compile & fire.
    const compiledConds = seed.conditions.map((cond: any) => ({
      field: cond.field || "message",
      operator: cond.operator || "contains",
      value: cond.value || "",
      regex: (cond.operator === "regex" || cond.operator === "not_regex") ? engineSafeRegex(cond.value) : undefined,
    }));
    const regexOk = seed.conditions.every((cond: any, i: number) =>
      !(cond.operator === "regex" || cond.operator === "not_regex") || compiledConds[i].regex !== undefined);
    ok(regexOk, `[${proof.scenario}] rule regex passes ReDoS shape gate + execution budget (will compile & fire)`);

    const ruleId = randomUUID();
    await c.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, is_enabled, conditions, rule_logic, time_window_minutes, output_severity, output_category, alert_title, last_triggered)
       VALUES ($1,$2,$3,$4,true,$5,$6,$7,$8,$9,$10,NULL)`,
      [ruleId, TENANT, seed.name, seed.ruleType, JSON.stringify(seed.conditions), JSON.stringify(seed.ruleLogic),
       seed.timeWindowMinutes, seed.outputSeverity, seed.outputCategory, seed.alertTitle]
    );

    const compiled: CompiledRule = {
      id: ruleId, name: seed.name, tenantId: TENANT, severity: seed.outputSeverity,
      conditions: compiledConds,
      timeWindowMs: (seed.timeWindowMinutes || 5) * 60 * 1000,
      threshold: seed.ruleLogic?.threshold || 1,
      groupByField: seed.ruleLogic?.groupBy ?? null,
      enabled: true,
    } as any;
    compiled.match = compileRule(compiled);

    // Find the scenario's own injected line that the compiled rule matches, insert it
    // as a real security_logs row, and drive the real evaluator on it.
    const triggerLine: string | undefined = sc.logTemplates.find((l: string) =>
      compiled.match!({ source: "purple-team-simulator", level: "info", category: sc.category, message: l } as any,
        { source: "purple-team-simulator", level: "info", category: sc.category, message: l.toLowerCase() } as any));
    ok(!!triggerLine, `[${proof.scenario}] compiled rule matches one of the scenario's OWN injected log lines`);
    if (!triggerLine) continue;

    const logId = randomUUID();
    const now = new Date();
    await c.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip)
       VALUES ($1,$2,$3,'purple-team-simulator','warn',$4,$5,NULL)`,
      [logId, TENANT, now, sc.category, triggerLine]
    );
    const triggerLog: any = {
      id: logId, tenantId: TENANT, timestamp: now, source: "purple-team-simulator",
      level: "warn", category: sc.category, message: triggerLine, sourceIp: null,
    };
    await fireIfThresholdMet(compiled, triggerLog);

    // Read back the alert and reproduce the scoring engine's match: pattern against
    // (title + description).lower, AND attribution by source_log_ids ∩ {logId}.
    const row = (await c.query(
      `SELECT title, description, source_log_ids FROM alerts WHERE correlation_rule_id=$1 LIMIT 1`, [ruleId])).rows[0];
    ok(!!row, `[${proof.scenario}] rule "${seed.name}" produced an alert on the scenario's telemetry`);
    if (row) {
      const text = `${row.title} ${row.description ?? ""}`.toLowerCase();
      ok(text.includes(proof.expectPattern),
        `[${proof.scenario}] alert text contains expectedRulePattern "${proof.expectPattern}"`);
      const attributed = (row.source_log_ids ?? []).includes(logId);
      ok(attributed, `[${proof.scenario}] alert is attributable to the injected log via source_log_ids (scoring evidence)`);
      // And the scenario really DOES declare that pattern.
      ok(sc.expectedRulePatterns.map((p: string) => p.toLowerCase()).includes(proof.expectPattern),
        `[${proof.scenario}] scenario declares expectedRulePattern "${proof.expectPattern}"`);
    }
  }

  // Cleanup
  await c.query(`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id=$1)`, [TENANT]).catch(() => {});
  await c.query(`DELETE FROM alerts WHERE tenant_id=$1`, [TENANT]);
  await c.query(`DELETE FROM offenses WHERE tenant_id=$1`, [TENANT]).catch(() => {});
  await c.query(`DELETE FROM security_logs WHERE tenant_id=$1`, [TENANT]);
  await c.query(`DELETE FROM correlation_rules WHERE tenant_id=$1`, [TENANT]);
  await c.end();
}

runtimeProof()
  .then(() => {
    console.log("\n═══════════════════════════════════════════════════");
    console.log(`  Purple-team coverage: ${passed} passed, ${failed} failed`);
    console.log("═══════════════════════════════════════════════════");
    if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
    console.log("\n✅ All purple-team coverage checks passed!");
    process.exit(0);
  })
  .catch(e => { console.error("crash:", e); process.exit(2); });
