/** ExSIEM — release regression test. */
/**
 * EXSIEM-110-R07 — two shipped patterns exceeded the 16% budget-headroom
 * target: `Password Policy Discovery` (26% of its literal budget, min-of-15)
 * and `Water Treatment Facility Attack` (17%), measured on the assessor's
 * loaded host. On an idle CI runner the same patterns measure 2–13%, so
 * tests/correlation-regex-execution-budget.test.ts stays green there whether
 * or not they are fixed — the slow host is exactly what it cannot see.
 *
 * This gate makes the slow host reproducible: it times each pattern in a child
 * Node process started with --regexp-interpret-all (V8's regexp bytecode
 * interpreter, no native tier-up), which reproduces the assessor's figures
 * (Password Policy ~55-60%, Water Treatment ~13-17%, Database Bulk Data
 * Extraction ~70%). Each SHIPPED pattern must stay under the same 16% of the
 * same literal budget, there. The pre-fix patterns are timed alongside as a
 * sensitivity control — the gate must see them over the line, or it is not
 * measuring anything.
 *
 * Also checked: positive and near-miss lines for each rewritten rule, and no
 * unbounded `.*` / `.+` left in them.
 *
 * Run: npx tsx tests/r07-two-shipped-patterns-keep-their-headroom-on-a-slow-host.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { spawnSync } from "node:child_process";

const rp = await import("../server/realtimePipeline");
const oob: any = await import("../server/outOfBoxRules");
const { isSafeRegexShape } = await import("../server/customParserEngine");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const HEADROOM = 0.16; // the corpus gate's own threshold
const library: any[] = oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape);
const patternOf = (name: string): string => {
  const r = library.find((x) => x.name === name);
  if (!r) throw new Error(`rule "${name}" is not in the shipped library`);
  return String(r.conditions.find((c: any) => c.operator === "regex")?.value ?? "");
};

/** min-of-N CPU ms for one pattern over its literal battery, in an interpreter-only V8. */
function interpretedCost(pattern: string): number {
  const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
  const inputs = rp.literalDerivedInputs(cleaned);
  const code = `
    const { pattern, inputs } = JSON.parse(require("fs").readFileSync(0, "utf8"));
    const re = new RegExp(pattern, "i");
    let best = Infinity;
    for (let t = 0; t < 9; t++) {
      const c0 = process.cpuUsage();
      for (const i of inputs) re.test(i);
      const c = process.cpuUsage(c0);
      best = Math.min(best, (c.user + c.system) / 1000);
    }
    process.stdout.write(String(best));`;
  const r = spawnSync(process.execPath, ["--regexp-interpret-all", "-e", code], { input: JSON.stringify({ pattern: cleaned, inputs }), encoding: "utf8", timeout: 120_000 });
  const ms = Number(r.stdout);
  if (!Number.isFinite(ms)) throw new Error(`interpreter probe failed: ${r.stderr?.slice(0, 300)}`);
  return ms;
}

const budget = rp.REDOS_LITERAL_BUDGET_MS;
const cases: Array<{ name: string; before: string; positives: string[]; negatives: string[] }> = [
  {
    name: "Password Policy Discovery",
    before: "(?i)(\\bnet\\b.*accounts.*domain.*policy.*enum|Get-ADDefaultDomainPasswordPolicy|password.*policy.*discover.*AD|domain.*lockout.*threshold.*enum|password.*complexity.*discover)",
    positives: [
      "WS-04: net accounts domain policy enum run by cmd.exe under jdoe",
      "PowerShell ScriptBlock: Get-ADDefaultDomainPasswordPolicy -Identity corp.example",
      "recon: password policy discovery against AD by svc_scan",
      "domain lockout threshold enumeration observed from WS-04",
    ],
    negatives: [
      "k8s: kubernetes service accounts domain policy enum completed for namespace prod",
      "helpdesk: user asked about the password policy",
    ],
  },
  {
    name: "Water Treatment Facility Attack",
    before: "(?i)((chlorine|fluoride|caustic|\\bNaOH\\b|hypochlorite|dosing)[^\\n]{0,50}(setpoint|dose|rate|level)[^\\n]{0,60}(unauthori[sz]|outside|exceed|out[\\s_-]?of[\\s_-]?range|unexpected|abnormal|tamper|(?<![.\\d])[1-9]\\d{1,2}(\\.\\d)?\\s?(ppm|mg/L))|(unauthori[sz]ed|out[\\s_-]?of[\\s_-]?range)[^\\n]{0,40}(chlorine|dosing)|(water|treatment|WTP)[^\\n]{0,40}(SCADA|HMI|PLC|control)[^\\n]{0,40}(unauthori[sz]|remote[\\s_-]?session|anomal|tamper|attack)|(TeamViewer|AnyDesk|VNC|RDP)[^\\n]{0,40}(HMI|SCADA|operator))",
    positives: [
      "<134>Aug 19 15:07:00 wtp-scada01 hmi: chlorine setpoint changed from 1.2 to 11.0 ppm by operator station 3",
      "<134>Aug 27 21:11:00 scada01 ignition: chlorine dosing rate changed to 12.0 ppm — outside operating envelope 0.8-1.6",
      "unauthorized change to chlorine dosing pump",
      "WTP SCADA remote session opened from 203.0.113.7",
      "TeamViewer connected to HMI workstation",
    ],
    negatives: [
      "<134>Aug 19 15:07:00 wtp-scada01 hmi: chlorine setpoint changed from 1.2 to 1.99 ppm by operator station 3",
      "chlorine dose adjusted per raw-water turbidity, shift 2",
    ],
  },
  {
    name: "Database Bulk Data Extraction",
    before: "(?i)(SELECT.*FROM|rows.returned|query.result).{0,200}(\\d{5,}\\s*rows|large.result)",
    positives: ["mysqld: Query SELECT id FROM customers returned 500000 rows", "query result: large result set streamed to client"],
    negatives: ["mysqld: Query SELECT id FROM customers returned 12 rows"],
  },
];

for (const c of cases) {
  console.log(`\n=== ${c.name} ===`);
  const now = patternOf(c.name);
  ok(now !== c.before, "the shipped pattern is the rewritten one");
  const re = rp._compileRuleRegexForTests(now);
  ok(!!re, "it passes the runtime shape and execution-budget gates");
  ok(!/(^|[^\\])\.[*+]/.test(now), "no unbounded .* or .+ left in it");
  for (const p of c.positives) ok(!!re && re.test(p), `positive: ${p.slice(0, 90)}`);
  for (const n of c.negatives) ok(!!re && !re.test(n), `near-miss: ${n.slice(0, 90)}`);
  const after = interpretedCost(now);
  ok(after / budget < HEADROOM, `interpreter-only cost ${after.toFixed(2)}ms = ${((100 * after) / budget).toFixed(0)}% of the ${budget}ms literal budget (< ${HEADROOM * 100}%)`);
  if (c.name !== "Database Bulk Data Extraction") {
    // Sensitivity control. Password Policy's pre-fix pattern is far over the
    // line (~55-75%) and must be seen there, or this gate cannot fail. Water
    // Treatment's sat just over it (17% on the assessor's host, 17-24% here),
    // so for it the control is relative: the rewrite must cost clearly less.
    const before = interpretedCost(c.before);
    const pct = ((100 * before) / budget).toFixed(0);
    if (c.name === "Password Policy Discovery") ok(before / budget >= HEADROOM, `sensitivity control: the pre-fix pattern measures ${pct}% here — over the line, as the assessor saw it`);
    else ok(before >= after * 1.5, `sensitivity control: the pre-fix pattern measures ${pct}% here, at least 1.5x the rewrite`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} r07-two-shipped-patterns-keep-their-headroom-on-a-slow-host: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
process.exit(0);
