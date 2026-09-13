/**
 * Regression: the demo / full-integration correlation rules ("Credential Dumping
 * - LSASS Access", "Security Tool Disabled", "Persistence - Scheduled Task
 * Created", "Audit Log Cleared", "Large Data Exfiltration") in
 * server/fullIntegrationSeeder.ts used to key on SYNTHETIC `action` values —
 * action="credential_dump" / "security_disabled" / "persistence" / "log_clear",
 * and (for exfil) category=network AND action=allow at threshold 1.
 *
 * NO parser in the product ever emits those synthetic action strings, so the
 * first four rules could NEVER fire on real ingested data — inert decoration.
 * The exfil rule had the opposite problem: action=allow at threshold 1 fires on
 * EVERY permitted connection (false-positive storm).
 *
 * The fix re-authors each to a `message` regex matching the real Windows /
 * network tokens the events actually carry (EventID 4656/5001/4698/1102,
 * lsass access masks, Set-MpPreference, schtasks, wevtutil, NNN MB/GB outbound).
 *
 * Binds directly to the seeder source (buildCorrelationRules) and the real
 * correlation compiler (compileRule + the loader's safeRegex/ReDoS shape gate)
 * and asserts:
 *   1. each rule's conditions carry NO synthetic action value (revert guard),
 *   2. the compiled rule FIRES on a realistic parsed log for that technique,
 *   3. every regex is ACCEPTED by the production ReDoS shape gate (a rejected
 *      regex compiles to `undefined` and the rule silently dies),
 *   4. the exfil rule does NOT fire on a benign allowed connection.
 *
 * Revert any rule to its action-keyed form and (1)+(2) break; author a regex the
 * hot-path gate rejects and (3) breaks.
 *
 * Run:
 *   DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *   SESSION_SECRET=$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))") \
 *   npx tsx tests/correlation-demo-rules-fire-on-real-logs.test.ts
 */
import { randomBytes } from "crypto";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so with static imports the assignment ran too
// late and this gate died on its own import graph with "DATABASE_URL must be
// set" — which is why it was never wired into CI. Dynamic imports run in
// source order.
const { buildCorrelationRules } = await import("../server/fullIntegrationSeeder");
const { compileRule } = await import("../server/realtimePipeline");
const { isSafeRegexShape } = await import("../server/customParserEngine");

process.env.SESSION_SECRET = process.env.SESSION_SECRET || randomBytes(48).toString("hex");




let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// Replica of realtimePipeline.safeRegex (not exported): strip PCRE inline flags,
// run the SAME shape gate the production loader runs, compile with the `i` flag.
// Returns undefined exactly when the production loader would reject the pattern
// (rule silently never fires).
function loaderSafeRegex(pattern: string): RegExp | undefined {
  if (!pattern) return undefined;
  const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
  if (!isSafeRegexShape(cleaned)) return undefined;
  try { return new RegExp(cleaned, "i"); } catch { return undefined; }
}

// Build a compiled rule (the loader's compile step) from a seeded rule object.
function compileSeededRule(rule: any) {
  const conditions = (rule.conditions as any[]) || [];
  const compiled: any = {
    id: rule.id,
    name: rule.name,
    tenantId: rule.tenantId || "",
    severity: rule.outputSeverity || "medium",
    conditions: conditions.map((c: any) => ({
      field: c.field || "message",
      operator: c.operator || "contains",
      value: c.value || "",
      regex: c.operator === "regex" || c.operator === "not_regex" ? loaderSafeRegex(c.value) : undefined,
    })),
  };
  compiled.match = compileRule(compiled);
  return compiled;
}

// Minimal BatchLogEntry-shaped fixture with the normalized columns the engine reads.
function log(fields: Partial<Record<string, any>> & { message: string }) {
  return {
    message: fields.message,
    action: fields.action ?? "",
    category: fields.category ?? "",
    sourceIp: fields.sourceIp ?? "",
    destinationIp: fields.destinationIp ?? "",
    user: fields.user ?? "",
    level: fields.level ?? "info",
    application: fields.application ?? "",
    source: fields.source ?? "",
  } as any;
}

const SYNTHETIC_ACTIONS = new Set(["credential_dump", "security_disabled", "persistence", "log_clear"]);

const rules = buildCorrelationRules("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222");

// ── Every demo rule uses an operator the engine understands, and claims no
// history it never earned. Three rules were written with `operator: "="`, which
// compileRule warns about and compiles to `() => false` — they could not fire
// on the demo logs seeded beside them — while each carried triggerCount and
// lastTriggeredAt, so the rules page showed "triggered 12× · 4 min ago" for a
// rule that had never matched anything.
{
  const ENGINE_OPERATORS = new Set(["contains","contains_any","ends_with","equals","exists","gt","gte","in","in_referenceset","lt","lte","not_contains","not_contains_any","not_equals","not_exists","not_in","not_in_referenceset","not_regex","regex","starts_with"]);
  for (const r of rules as any[]) {
    for (const c of r.conditions ?? []) {
      ok(ENGINE_OPERATORS.has(c.operator),
        `"${r.name}": operator "${c.operator}" on ${c.field} is one the compiled matcher implements (an unknown operator compiles to () => false)`);
    }
    ok((r.triggerCount ?? 0) === 0 && r.lastTriggeredAt == null,
      `"${r.name}" claims no trigger history — the seeder inserts offenses without a ruleId and never runs the correlator over its own logs, so any count here is fabricated`);
  }
}
const byName = (n: string) => {
  const r = rules.find((x: any) => x.name === n);
  if (!r) throw new Error(`seed rule not found: ${n}`);
  return r;
};

// Realistic messages a genuine Windows/network log source produces — the SAME
// tokens the product's parsers surface, NOT the old synthetic action strings.
const cases: Array<{ name: string; realLog: any }> = [
  {
    name: "Credential Dumping - LSASS Access",
    realLog: log({
      message: "A handle to an object was requested. Object Type: Process, Object Name: \\Device\\...\\lsass.exe, Accesses: Read (0x1010), Process Name: C:\\Temp\\m.exe (EventID 4656 Object Access)",
      action: "audit", category: "endpoint",
    }),
  },
  {
    name: "Security Tool Disabled",
    realLog: log({
      message: "Windows Defender real-time protection was disabled via Set-MpPreference -DisableRealtimeMonitoring $true (EventID 5001)",
      action: "config_change", category: "endpoint",
    }),
  },
  {
    name: "Persistence - Scheduled Task Created",
    realLog: log({
      message: "A scheduled task was created (EventID 4698). Task Name: \\Updater. Command: schtasks /create /tn Updater /tr C:\\ProgramData\\x.exe",
      action: "create", category: "endpoint",
    }),
  },
  {
    name: "Audit Log Cleared",
    realLog: log({
      message: "The audit log was cleared (EventID 1102). Subject Account Name: attacker. wevtutil cl Security",
      action: "audit", category: "endpoint",
    }),
  },
  {
    name: "Large Data Exfiltration",
    realLog: log({
      message: "Firewall session end 10.0.0.8 -> 203.0.113.5:443 proto https — 512 MB outbound transferred",
      action: "allow", category: "network",
    }),
  },
];

for (const { name, realLog } of cases) {
  const rule = byName(name);
  const conds = (rule.conditions as any[]) || [];

  // (1) revert guard — no condition may key on a synthetic action value.
  for (const c of conds) {
    if (c.field === "action") {
      ok(!SYNTHETIC_ACTIONS.has(String(c.value).toLowerCase()), `${name}: condition still keys on synthetic action "${c.value}"`);
    }
  }
  // (3) every regex condition must be ACCEPTED by the production gate.
  for (const c of conds) {
    if (c.operator === "regex") {
      ok(loaderSafeRegex(c.value) !== undefined, `${name}: regex rejected by ReDoS shape gate (would silently never fire): ${c.value}`);
    }
  }
  // (2) the compiled rule fires on the realistic log.
  const compiled = compileSeededRule(rule);
  ok(compiled.match(realLog, {}) === true, `${name}: compiled rule did NOT fire on a realistic parsed log`);
}

// (4) exfil must not fire on a benign allowed connection (the old over-broad shape did).
{
  const compiled = compileSeededRule(byName("Large Data Exfiltration"));
  const benign = log({
    message: "Firewall allowed connection tcp 10.0.0.1:5000 -> 8.8.8.8:443 proto https — 2 KB",
    action: "allow", category: "network",
  });
  ok(compiled.match(benign, {}) === false, "Large Data Exfiltration: over-fired on a benign allowed connection");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
