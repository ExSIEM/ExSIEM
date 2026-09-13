/**
 * Regression: the shipped out-of-box correlation rule "Badge Access After Logical
 * Security Alert" (server/outOfBoxRules.ts) was INERT.
 *
 * Its conditions were AND-ed (flat-AND correlator, no message fallback):
 *   { field: "category", operator: "equals", value: "intrusion" }
 *   { field: "message",  operator: "regex",  value: "(?i)(badge.*access.*same.*user|
 *                                                        physical.*access.*concurrent.*cyber|
 *                                                        PACS.*correlat.*SIEM)" }
 * NO log parser emits the category token "intrusion" (verified against every
 * literal + dynamic `category:` assignment in server/logParsers.ts and the Go
 * parsers). The physical-access-control parsers that produce the events this rule
 * targets — parseLenelSyslog / parseGenetecSyslog / parseSoftwareHouseSyslog /
 * parseMilestoneXprotectSyslog / parseBoschVideoSyslog — all emit
 *   category = "security"  and  source = the PACS vendor name ("Lenel" / "Genetec" /
 *   "Software House" / "Milestone XProtect" / ...).
 * The equals is case-sensitive AND reads the raw field, so it could NEVER be true
 * on a real ingested PACS event → the whole rule was dead. The old message regex
 * ("badge access same user", "PACS correlat SIEM") was likewise seeder-only
 * synthetic text no PACS product ever emits.
 *
 * The fix re-authors the two conditions to fire on the physical-access leg of the
 * correlation, matching what the real PACS parsers actually emit:
 *   { field: "source",  operator: "regex", value: "(?i)(Lenel|Genetec|Software House|CCURE|Milestone|Bosch)" }
 *   { field: "message", operator: "regex", value: "(?i)(access\\s+(granted|denied)|badge\\s+(denied|not\\s+authorized|read)|door\\s+(forced|held\\s+open)|anti-?passback|cardholder|invalid\\s+badge)" }
 * Name / severity / MITRE / intent are unchanged.
 *
 * Drives the REAL parser (parseLogLine) and the REAL compiled rule-eval closure
 * (compileRule + buildLowerCache), and proves fails-on-revert (the PRE-FIX
 * conditions do NOT match the same real parsed events).
 *
 * Run:  DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *       SESSION_SECRET=$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))") \
 *       npx tsx tests/outofbox-rules-fire-on-real-logs.test.ts
 */
import { randomBytes } from "crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:u@127.0.0.1:5432/none";

// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so with static imports the assignment ran too
// late and this gate died on its own import graph with "DATABASE_URL must be
// set" — which is why it was never wired into CI. Dynamic imports run in
// source order.
const { parseLogLine } = await import("../server/logParsers");
const { compileRule, buildLowerCache } = await import("../server/realtimePipeline");



let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// Faithful mirror of realtimePipeline.safeRegex core: strip PCRE inline flags,
// compile case-insensitive (the shipped rules use the (?i) prefix).
function mkRegex(v: string): RegExp { return new RegExp(v.replace(/^\(\?[imsx]+\)/i, ""), "i"); }
function compile(conds: Array<{ field: string; operator: string; value: string }>) {
  return compileRule({
    id: "t", name: "t", tenantId: "t", severity: "high",
    conditions: conds.map(c => ({
      field: c.field, operator: c.operator, value: c.value,
      regex: (c.operator === "regex" || c.operator === "not_regex") ? mkRegex(c.value) : undefined,
    })),
    timeWindowMs: 1800000, threshold: 1, groupByField: null, enabled: true,
  } as any);
}

// ── The PRE-FIX (dead) conditions and the POST-FIX (live) conditions ─────────────
const PRE_CATEGORY = { field: "category", operator: "equals", value: "intrusion" };
const PRE_MESSAGE  = { field: "message",  operator: "regex",
  value: "(?i)(badge.*access.*same.*user|physical.*access.*concurrent.*cyber|PACS.*correlat.*SIEM)" };
const FIX_SOURCE   = { field: "source",   operator: "regex",
  value: "(?i)(Lenel|Genetec|Software House|CCURE|Milestone|Bosch)" };
const FIX_MESSAGE  = { field: "message",  operator: "regex",
  value: "(?i)(access\\s+(granted|denied)|badge\\s+(denied|not\\s+authorized|read)|door\\s+(forced|held\\s+open)|anti-?passback|cardholder|invalid\\s+badge)" };

// ── Real representative PACS vendor syslog lines (Lenel / Genetec / Software House) ──
const pacsLines: Array<{ label: string; line: string; expectSource: string }> = [
  { label: "Lenel OnGuard badge access-granted",
    expectSource: "Lenel",
    line: '<134>Nov 12 09:15:22 pacs01 lenel: msg="Access granted cardholder jsmith badge 00457 door DataCenter-A reader DC-A-North"' },
  { label: "Genetec Security Center access-denied",
    expectSource: "Genetec",
    line: '<134>Nov 12 09:16:03 pacs02 genetec: msg="Access denied cardholder jdoe door ServerRoom-3 badge 00981"' },
  { label: "Software House C-CURE door-forced",
    expectSource: "Software House",
    line: '<134>Nov 12 09:17:41 pacs03 software-house CCURE: msg="Door forced open door Cage-3 cardholder unknown"' },
];

for (const t of pacsLines) {
  const log = parseLogLine(t.line) as any;
  const lc = buildLowerCache(log);

  // Parser reality that makes the OLD gate dead: category is "security", NOT "intrusion".
  ok(log.source === t.expectSource, `[${t.label}] source parsed as "${t.expectSource}" (got "${log.source}")`);
  ok(String(log.category) === "security",
     `[${t.label}] category is "security" (got "${log.category}") — never the dead "intrusion"`);
  ok(String(log.category) !== "intrusion",
     `[${t.label}] category is NOT "intrusion" (the dead equals value)`);

  // BEFORE (the bug): category equals "intrusion" AND old message regex → never fires.
  const before = compile([PRE_CATEGORY, PRE_MESSAGE]);
  ok(before(log, lc) === false,
     `[${t.label}] PRE-FIX rule (category equals "intrusion") is INERT on the real PACS event (fails-on-revert)`);
  // Each pre-fix condition independently fails on the real event.
  ok(compile([PRE_CATEGORY])(log, lc) === false,
     `[${t.label}] dead category gate alone does not match`);
  ok(compile([PRE_MESSAGE])(log, lc) === false,
     `[${t.label}] synthetic pre-fix message regex alone does not match`);

  // AFTER (the fix): PACS source regex AND real access-control message regex → fires.
  const after = compile([FIX_SOURCE, FIX_MESSAGE]);
  ok(after(log, lc) === true,
     `[${t.label}] POST-FIX rule FIRES on the real parsed PACS badge/door event`);
}

// Guard: the fixed rule must NOT fire on a benign non-PACS syslog event
// (no over-broadening — source gate keeps it physical-access-scoped).
const benign = parseLogLine('<134>Nov 12 09:20:00 web01 nginx: 10.0.0.9 - - "GET /health HTTP/1.1" 200 12') as any;
ok(compile([FIX_SOURCE, FIX_MESSAGE])(benign, buildLowerCache(benign)) === false,
   "POST-FIX rule does NOT fire on a benign non-PACS event (source-scoped, not over-broad)");

// ── Assert the shipped source-of-truth actually carries the fixed conditions ──
import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const here = dirname(fileURLToPath(import.meta.url));
// Rule definitions live in the server/rules/packNN-*.ts split of outOfBoxRules.ts.
const src = [join(here, "..", "server", "outOfBoxRules.ts"),
  ...readdirSync(join(here, "..", "server", "rules")).filter((f) => /^pack\d+.*\.ts$/.test(f)).sort()
    .map((f) => join(here, "..", "server", "rules", f))]
  .map((p) => readFileSync(p, "utf8")).join("\n");
const ruleBlock = src.slice(src.indexOf('name: "Badge Access After Logical Security Alert"'));
const ruleDef = ruleBlock.slice(0, ruleBlock.indexOf("},\n  {"));
// De-anchored before the vocabulary checks, same as security-regression.test.ts:
// a bulk sweep added leading `\b` to bare short literals across the library
// (`(?i)(\bLenel|\bGenetec…`), and these assertions are about which TOKENS the
// rule keys on, not about anchoring. The file spells the anchor `\\b`, so the
// strip needs both backslashes.
const ruleDefV = ruleDef.replace(/\\\\b/g, "");
ok(!/operator: "equals", value: "intrusion"/.test(ruleDef),
   "shipped rule no longer carries the dead `category equals intrusion` gate");
ok(/field: "source", operator: "regex", value: "\(\?i\)\(Lenel\|Genetec/.test(ruleDefV),
   "shipped rule now gates on the real PACS `source` regex");
ok(/access\\\\s\+\(granted\|denied\)/.test(ruleDefV),
   "shipped rule now matches real access-control message tokens");
// Metadata preserved (same threat / severity / MITRE).
ok(/outputSeverity: "high"/.test(ruleDef), "severity unchanged (high)");
ok(/mitreTechniqueIds: \["T1078"\]/.test(ruleDef), "MITRE technique unchanged (T1078)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
