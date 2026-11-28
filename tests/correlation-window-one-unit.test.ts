/** ExSIEM — release regression test. */
/**
 * The correlation window is one number in one unit (2026-10-12 audit of rule
 * units and semantics).
 *
 * The engine reads time_window_minutes and nothing else. Around it, five readers
 * and writers disagreed:
 *   • the API's top-level `timeWindow` defaulted to 300 (documented as SECONDS in
 *     docs/API.md) and was stored verbatim in the MINUTES column — so a rule
 *     created with only ruleLogic.timeWindow: 10 ran on a five-HOUR window;
 *   • the nested ruleLogic.timeWindow also defaulted to 300, so a top-level 5
 *     stored a nested 300 that the editor then showed and saved back;
 *   • nested timeWindow/threshold were bare z.number(): -5 and 2.5 were accepted;
 *   • the editor and the list card read only ruleLogic.timeWindow, which the
 *     ~1,300 shipped rules never carry (blank → saved as 5) and the integration
 *     seeder wrote in seconds (300 → saved as five hours);
 *   • the presenter mirrored threshold and grouping but not the window.
 *
 * Run: npx tsx tests/correlation-window-one-unit.test.ts   (no DB)
 */
import { randomBytes } from "crypto";
process.env.SESSION_SECRET ||= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { presentCorrelationRule } from "../server/correlationRulePresenter";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. every read mirrors the engine's column into both places a client looks ===");
{
  const shipped = presentCorrelationRule({ id: "r1", timeWindowMinutes: 60, ruleLogic: { threshold: 5, groupBy: "sourceIp" }, conditions: [] });
  ok(shipped.timeWindow === 60 && shipped.ruleLogic.timeWindow === 60 && shipped.timeWindowMinutes === 60,
    `a shipped rule (column 60, no nested copy) presents 60 at the top level AND in ruleLogic (${shipped.timeWindow}/${shipped.ruleLogic.timeWindow})`);
  const seeded = presentCorrelationRule({ id: "r2", timeWindowMinutes: 5, ruleLogic: { timeWindow: 300, threshold: 3 } });
  ok(seeded.timeWindow === 5 && seeded.ruleLogic.timeWindow === 5,
    "a row whose nested copy is in seconds (300) presents the column (5) — the engine's number wins");
  ok(seeded.ruleLogic.threshold === 3, "…and the rest of ruleLogic survives the mirror");
  const legacy = presentCorrelationRule({ id: "r3", timeWindowMinutes: null, ruleLogic: { timeWindow: 15 } });
  ok(legacy.timeWindow === 15 && legacy.timeWindowMinutes === 15, "a null column falls back to the nested value (15)");
  const bare = presentCorrelationRule({ id: "r4", timeWindowMinutes: null, ruleLogic: null });
  ok(bare.timeWindow === 5 && bare.ruleLogic === null, "nothing anywhere → 5, and a null ruleLogic stays null");
}

console.log("\n=== 2. the API schema invents no window and validates the nested one ===");
{
  const ps = read("server/routes/productionSiem.ts");
  const nested = ps.slice(ps.indexOf("const ruleLogicSchema = z.object({"), ps.indexOf("}).passthrough();"));
  ok(/timeWindow: z\.number\(\)\.int\(\)\.min\(1\)\.max\(10080\)\.optional\(\),/.test(nested) && !/\.default\(300\)/.test(nested),
    "ruleLogic.timeWindow: an integer 1–10080 minutes with NO default (the default of 300 landed in the editor as 300 minutes)");
  ok(/threshold: z\.number\(\)\.int\(\)\.min\(1\)\.optional\(\),/.test(nested),
    "ruleLogic.threshold: an integer ≥ 1 (2.5 and -5 were accepted)");
  const top = ps.slice(ps.indexOf("const correlationRuleSchema = z.object({"), ps.indexOf("const correlationRulePatchSchema"));
  ok(/timeWindow: z\.number\(\)\.int\(\)\.min\(1\)\.max\(10080\)\.optional\(\),/.test(top) && !/default\(300\)/.test(top),
    "top-level timeWindow: minutes, no default (300 was documented as seconds and stored as minutes)");
  // The create route's derivation moved to server/correlationRuleCreate.ts, which the route and a
  // content-pack import both call (2026-11-27); the pins follow it there.
  const create = read("server/correlationRuleCreate.ts");
  ok(/const windowMinutes: number = timeWindow \?\? ruleLogic\?\.timeWindow \?\? 5;/.test(create) && /timeWindowMinutes: windowMinutes,/.test(create) && /const prepared = prepareCorrelationRuleInsert\(req\.body\);/.test(ps),
    "create: the column takes the top-level value, else the nested one, else 5 — a nested-only window reaches the engine");
  ok(/timeWindow: windowMinutes \}/.test(create), "…and the stored ruleLogic carries the same number");
  ok(/if \(updateFields\.timeWindowMinutes !== undefined\) base = \{ \.\.\.\(base && typeof base === "object" \? base : \{\}\), timeWindow: updateFields\.timeWindowMinutes \}/.test(ps),
    "PATCH: a changed window is mirrored into the stored ruleLogic, so the next editor save cannot write a stale copy back");
  ok(/\|\| threshold !== undefined \|\| timeWindow !== undefined\) \{/.test(ps), "…including when only the top-level window was sent");
}

console.log("\n=== 3. the editor and the card read the engine's window ===");
{
  const cr = read("client/src/pages/correlation-rules.tsx");
  ok(/timeWindow: rule\.timeWindowMinutes \?\? ruleLogicData\.timeWindow \?\? 5,/.test(cr),
    "openEditor loads the column (shipped rules opened with a blank window that saved back as 5)");
  ok(/const win = Number\(rule\.timeWindowMinutes \?\? rl\.timeWindow\);/.test(cr), "the list card summarises the column");
  ok(/timeWindowMinutes\?: number;/.test(cr), "the client's rule type carries the column");
  const seeder = read("server/fullIntegrationSeeder.ts");
  ok(/ruleLogic: \{ conditions: r\.conditions, timeWindow: Math\.max\(1, Math\.round\(\(r\.timeWindow \?\? 300\) \/ 60\)\), threshold: r\.threshold \}/.test(seeder),
    "the integration seeder writes ruleLogic.timeWindow in minutes, like the column beside it");
}

console.log("\n=== 4. the documents say minutes, and describe the engine that runs ===");
{
  const api = read("docs/API.md");
  ok(/"timeWindow"\?: 1–10080 \(MINUTES/.test(api) && !/\(seconds, default 300\)/.test(api), "docs/API.md: timeWindow is minutes, not '1–86400 (seconds, default 300)'");
  const guide = read("docs/DETECTION_RULES_GUIDE.md");
  ok(!/falls back to case-insensitive `contains`/.test(guide) && /An unknown operator never matches/.test(guide),
    "the rules guide no longer says an unknown operator falls back to contains (the engine fails closed)");
  ok(!/falls back to matching against `message`/.test(guide), "…nor that a missing field falls back to the message");
  ok(/int \(1–10080, \*\*minutes\*\*\)/.test(guide), "…and the field table says minutes");
  const readme = read("README.md");
  ok(/The time window is one number in one unit — minutes — wherever it appears/.test(readme), "README says so on the Correlation Rules row");
}

console.log("\n=== 5. the rest of the rule audit: values, lists, grouping guard, picker ===");
{
  const rp = read("server/realtimePipeline.ts");
  ok(/value: typeof c\.value === "string" \? c\.value : \(c\.value == null \? "" : String\(c\.value\)\),/.test(rp) && /const value = String\(c\.value \?\? ""\);\n    const cLower = value\.toLowerCase\(\);/.test(rp),
    "a numeric condition value (port equals 3389) compiles instead of throwing at .toLowerCase() and silently skipping the rule");
  const inBlock = rp.slice(rp.indexOf('      case "in": {'), rp.indexOf('      case "contains_any": {'));
  ok((inBlock.match(/new Set\(parseAnyList\(value\)\)/g) ?? []).length === 2 && !/split\(","\)/.test(inBlock),
    "in / not_in parse a JSON array as well as a comma list (the Sigma importer stores lists as JSON; splitting on commas excluded nothing)");
  ok(/case "in":\s+return parseAnyList\(cond\.value\)\.includes\(posLower\);/.test(rp) && /case "not_in":\s+return !parseAnyList\(cond\.value\)\.includes\(lower\);/.test(rp),
    "…in the interpreted path too");
  ok(/const parts = parseAnyList\(v\);\n      return parts\.length \? sql`AND lower/.test(rp) && /case "not_in": \{\n      const parts = parseAnyList\(v\);/.test(rp),
    "…and in the threshold SQL");
  const ps = read("server/routes/productionSiem.ts");
  // One in the PATCH route, one in the create derivation (server/correlationRuleCreate.ts).
  ok((`${ps}\n${read("server/correlationRuleCreate.ts")}`.match(/unsupportedRuleRefusal\(d\.conditions\?\.length \? d\.conditions : d\.ruleLogic\?\.conditions, d\.groupBy \?\? d\.ruleLogic\?\.groupBy, d\.uniqueField \?\? d\.ruleLogic\?\.uniqueField\)/g) ?? []).length === 2,
    "the non-scalar grouping guard reads the nested groupBy/uniqueField the editor sends (it checked the top level only, which the editor never sends)");
  const rbo = read("client/src/lib/ruleBuilderOptions.ts");
  ok(/level:\s+\["error", "warn", "info", "debug"\],/.test(rbo) && !/"critical", "error", "warning"/.test(rbo),
    "the level picker suggests only values the store holds (critical/warning/notice were never stored, so those rules never matched)");
  const dc = read("server/detectionCoverage.ts").replace(/^\s*\/\/.*$/gm, ""); // the comment may cite the old wording; the code may not
  ok(/the engine refuses the pattern, the condition never matches, and this rule never fires/.test(dc) && !/still fires — it just stops excluding/.test(dc),
    "the coverage report marks a refused not_regex inert (the engine fails closed on it)");
}

console.log("\n=== 6. behaviour: the production evaluator agrees with the engine on those cases ===");
await (async () => {
  try {
    const { compileRuleBody, matches } = await import("../server/ruleEvaluator");
    const numeric = compileRuleBody({ id: "n", tenantId: "", conditions: [{ field: "port", operator: "equals", value: 3389 as any }], ruleLogic: { threshold: 1 } } as any);
    ok(matches(numeric, { tenantId: "", port: 3389, message: "rdp" } as any) === true, "port equals 3389 (a number from the API) matches a port-3389 event");
    const notIn = compileRuleBody({ id: "l", tenantId: "", conditions: [{ field: "user", operator: "not_in", value: '["svc_a","svc_b"]' }], ruleLogic: { threshold: 1 } } as any);
    ok(matches(notIn, { tenantId: "", user: "svc_a", message: "x" } as any) === false, "user not_in [\"svc_a\",\"svc_b\"] (JSON, as the Sigma importer writes it) excludes svc_a");
    ok(matches(notIn, { tenantId: "", user: "jdoe", message: "x" } as any) === true, "…and admits jdoe");
    const inList = compileRuleBody({ id: "i", tenantId: "", conditions: [{ field: "user", operator: "in", value: "svc_a, svc_b" }], ruleLogic: { threshold: 1 } } as any);
    ok(matches(inList, { tenantId: "", user: "SVC_B", message: "x" } as any) === true, "a comma list still works for `in`, case-insensitively");
  } catch (e: any) {
    ok(false, `the evaluator could not be exercised here: ${e?.message ?? e}`);
  }
})();

console.log(`\n${failed === 0 ? "✅" : "❌"} correlation-window-one-unit: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
