/** ExSIEM — release regression test. */
/**
 * Thirty rules that were sentences are rules on events (twelve, then eighteen more).
 *
 * Each had a pattern like `PSReadline.*history.*suspicious` — words no log
 * source writes, so the rule could fire only if another product had already
 * detected the thing and described it that way. They were rebuilt on the event
 * that actually shows the technique (a Sysmon process creation, a CloudTrail
 * call, a web access record, an EventBridge event).
 *
 * For each rule, from tests/fixtures/rewritten-rules-cases.json:
 *   - the real event fires it, evaluated as the rule tester evaluates a pasted
 *     line (the production parser and the production matcher);
 *   - the NEAREST ordinary event does not — PowerShell appending to its own
 *     history file, an installed AutoHotkey, npm running node-gyp, a search
 *     started rather than exported, a scan with no critical findings.
 * And the engine's regex safety gate accepts every pattern (a refused pattern
 * disables its rule silently at load, which is how four of these first failed).
 *
 *   npx tsx tests/rewritten-rules-fire-on-the-real-event.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));
const cases: { rule: string; fires: string[]; quiet: string[] }[] = JSON.parse(readFileSync(join(here, "fixtures", "rewritten-rules-cases.json"), "utf8"));

const oob: any = await import("../server/outOfBoxRules");
const { isSafeRegexShape } = await import("../server/customParserEngine");
const { compileRuleBody, entryFromRawLine } = await import("../server/ruleEvaluator");
const { safeRegex, buildLowerCache, resolveEntryField } = await import("../server/realtimePipeline");
const library = new Map<string, any>(oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape).map((r: any) => [r.name, r]));

for (const c of cases) {
  console.log(`\n=== ${c.rule} ===`);
  const def = library.get(c.rule);
  ok(!!def, "the rule is in the shipped library");
  if (!def) continue;
  const patterns = def.conditions.filter((x: any) => /regex$/.test(x.operator)).map((x: any) => String(x.value));
  ok(patterns.every((p: string) => safeRegex(p) !== undefined), `the engine accepts its pattern${patterns.length === 1 ? "" : "s"} (${patterns.length})`);
  ok(!/\.\*[a-z ]{3,}\.\*(?:suspicious|malicious|unauthori[sz]ed|anomal|attack|abuse|detected)/i.test(patterns.join(" ")), "no pattern is a sentence about an attack");
  const compiled = compileRuleBody({ name: def.name, conditions: def.conditions, ruleLogic: def.ruleLogic, timeWindowMinutes: def.timeWindowMinutes, severity: def.outputSeverity } as any);
  const hit = (line: string) => { const e = entryFromRawLine(line, "default"); return compiled.match(e as any, buildLowerCache(e as any)); };
  for (const line of c.fires) ok(hit(line), `fires on: ${line.replace(/^<\d+>\w+\s+\d+ [\d:]+ \S+ \S+ /, "").slice(0, 110)}`);
  for (const line of c.quiet) ok(!hit(line), `quiet on: ${line.replace(/^<\d+>\w+\s+\d+ [\d:]+ \S+ \S+ /, "").slice(0, 110)}`);
  // A rule that counts per host or per user counts nothing if that field is
  // empty on the event it matches: every event lands in no group, and the rule
  // never reaches its threshold however many arrive. A fixture cannot see that —
  // the pattern matches — so it is asked here, on the event itself.
  const groupBy = def.ruleLogic?.groupBy;
  if (groupBy) {
    for (const line of c.fires) {
      const key = String(resolveEntryField(entryFromRawLine(line, "default") as any, groupBy) ?? "");
      ok(key.length > 0, `the field it counts by (${groupBy}) has a value on that event  [${key.slice(0, 60) || "empty"}]`);
    }
  }
}

console.log("\n=== the one that counts ===");
{
  const web = library.get("Web Application Brute Force");
  ok(web?.ruleType === "threshold" && web?.ruleLogic?.threshold === 10 && web?.ruleLogic?.groupBy === "sourceIp",
    `Web Application Brute Force counts ten refusals per address — it used to alert on one  [${web?.ruleLogic?.threshold} per ${web?.ruleLogic?.groupBy}]`);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
