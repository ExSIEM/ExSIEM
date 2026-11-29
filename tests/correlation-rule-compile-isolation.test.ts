/**
 * One malformed correlation rule must not disable detection for everyone.
 *
 * Found by booting the server against a live database: the boot log carried
 *   "Failed to refresh correlation rules: conditions.map is not a function"
 * `conditions` is jsonb, so a rule stored as an OBJECT rather than an array
 * made `(rule.conditions as any[]) || []` truthy-but-not-an-array. The `.map`
 * ran inside `rules.map(...)`, so the throw aborted the WHOLE batch; the
 * enclosing catch then left `compiledRules` at its previous value, which is
 * EMPTY at boot. One bad row silently disabled correlation for every tenant.
 *
 * The fix skips and names the bad rule. It deliberately does NOT coerce the
 * value to `[]`: `conditions.every(...)` on an empty array returns true, so a
 * zero-condition rule matches every log line — coercion would trade an outage
 * for a fleet-wide alert storm.
 *
 * Run: npx tsx tests/correlation-rule-compile-isolation.test.ts
 */
import { readFileSync } from "fs";
import { resolve } from "path";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
const src = readFileSync(resolve(process.cwd(), "server/realtimePipeline.ts"), "utf8");

console.log("\n── why coercion is not the fix ──");
{
  // The real matcher is `rule.conditions.every(cond => ...)`.
  ok(/rule\.conditions\.every\(cond => evaluateCondition\(log, cond(, rule\.tenantId)?\)\)/.test(src),
    "the matcher is conditions.every(...), so a rule with no conditions matches everything");
  ok(([] as any[]).every(() => false) === true,
    "…confirmed at runtime: [].every(...) is true, so an empty-conditions rule would fire on every log line");
}

console.log("\n── one bad rule is skipped, not fatal ──");
{
  // The per-rule body is a function now (compileOne), called from a loop that
  // gives the event loop a turn between slices; the isolation is the same try.
  const block = src.slice(src.indexOf("const compileOne = (rule: any)"), src.indexOf("const compileOne = (rule: any)") + 5200);
  ok(/const compileOne = \(rule: any\): CompiledRule\[\] => \{\s*try \{/.test(block) && /const one = compileOne\(page\[i\]\);/.test(src),   // rows are compiled a page at a time now, not gathered first
    "each rule compiles inside its own try, so a throw cannot abort the batch");
  ok(/skipped\.push\(\{ id: String\(rule\?\.id \?\? "unknown"\), reason:/.test(block) && /return \[\];/.test(block),
    "a rule that throws is dropped from the batch and recorded with its id");
  ok(/if \(!Array\.isArray\(rule\.conditions\) \|\| rule\.conditions\.length === 0\) \{/.test(block) &&
     /throw new Error\(`conditions must be a non-empty array/.test(block),
    "a non-array OR empty conditions value is an error, never coerced to a match-everything rule");
  ok(!/const conditions = \(rule\.conditions as any\[\]\) \|\| \[\];/.test(src),
    "the original truthy-but-not-an-array read is gone");
}

console.log("\n── the operator is told which rules are not detecting ──");
{
  ok(/correlation rule\(s\) could not be compiled and are NOT detecting/.test(src),
    "skipped rules are reported at error level, naming them (a rule believed armed is not)");
  const i = src.indexOf("could not be compiled");
  ok(/plog\.error\(/.test(src.slice(Math.max(0, i - 400), i)),
    "…at error level, not debug");
}

console.log(`\nCorrelation-rule compile isolation: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
