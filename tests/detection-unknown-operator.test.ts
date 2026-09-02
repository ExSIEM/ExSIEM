/**
 * Detection-engine correctness — an unrecognized rule operator now fails LOUD and
 * CLOSED instead of silently aliasing to a field-blind `contains`
 * (server/realtimePipeline.ts compileRule).
 *
 * The `default` case of the operator switch pushed
 * `(lc[field] ?? "").includes(cLower)` — reading only the 9 pre-cached fields, so
 * for ANY other field it evaluated `("").includes(x)` === false for every log,
 * silently killing the whole rule with NO log line (unlike safeRegex, which
 * warns). A defender's typo (`not-contains`, `regexp`, `iequals`) therefore
 * produced a rule that never fires and never complains — a silent total
 * false-negative. Fix: warn once at compile time and push `() => false` (fail
 * closed) so the broken rule is visible, not silently mis-evaluating.
 *
 * compileRule is exported and pure over (rule, log, lowerCache); tested here
 * behaviorally end-to-end, plus a source invariant.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { compileRule } = await import("../server/realtimePipeline.ts");

// buildLowerCache pre-lowers 9 standard fields; a rule matcher receives (log, lc).
// Build a minimal lc for the fields we use.
function lc(log: Record<string, any>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of ["message", "source", "action", "level", "category", "user", "hostname", "protocol", "eventType"]) {
    if (log[k] != null) out[k] = String(log[k]).toLowerCase();
  }
  return out;
}
const rule = (conditions: any[]): any => ({ id: "r1", tenantId: "t1", conditions, threshold: 1, timeWindowMs: 60000 });

console.log("\n=== a known operator still matches (baseline) ===");
{
  const m = compileRule(rule([{ field: "message", operator: "contains", value: "mimikatz" }]));
  ok(m({ message: "ran mimikatz.exe" } as any, lc({ message: "ran mimikatz.exe" })) === true, "contains matches");
  ok(m({ message: "benign" } as any, lc({ message: "benign" })) === false, "contains non-match is false");
}

console.log("\n=== an UNKNOWN operator fails closed (never matches), on any field ===");
{
  // Typo'd operators, on a NON-cached field (commandLine) and a cached one (message).
  for (const op of ["not-contains", "regexp", "iequals", "matches", "totally_made_up"]) {
    const mNonCached = compileRule(rule([{ field: "commandLine", operator: op, value: "powershell" }]));
    ok(mNonCached({ commandLine: "powershell -enc ..." } as any, lc({})) === false,
      `unknown op "${op}" on a non-cached field never matches (was: silently false anyway — but now loud)`);
    const mCached = compileRule(rule([{ field: "message", operator: op, value: "powershell" }]));
    ok(mCached({ message: "powershell -enc ..." } as any, lc({ message: "powershell -enc ..." })) === false,
      `unknown op "${op}" on a cached field ALSO never silently matches`);
  }
}

console.log("\n=== an unknown op poisons the whole AND-rule (fail closed), not just its condition ===");
{
  // A 2-condition rule where the first is valid and the second uses a bad operator:
  // the rule must NOT fire on a log the valid condition matches.
  const m = compileRule(rule([
    { field: "message", operator: "contains", value: "login" },
    { field: "message", operator: "regexp", value: "admin" }, // typo: should be "regex"
  ]));
  ok(m({ message: "admin login ok" } as any, lc({ message: "admin login ok" })) === false,
    "the malformed condition fails the whole rule closed (no accidental fire)");
}

console.log("\n=== source invariant: default case warns + fails closed ===");
{
  const src = read("server/realtimePipeline.ts");
  const compileStart = src.indexOf("export function compileRule");
  // Slice to the NEXT exported function, not a fixed byte count: the switch
  // gained operators until the default case sat past the old 9000-char window,
  // so lastIndexOf missed it and both invariants failed against correct source.
  const compileEnd = src.indexOf("export function", compileStart + 1);
  const body = src.slice(compileStart, compileEnd === -1 ? undefined : compileEnd);
  const def = body.slice(body.lastIndexOf("default:"));
  ok(/plog\.warn\(`Correlation rule \$\{r\.id\}: unknown condition operator/.test(def),
    "the default case warns loudly with the rule id + operator");
  ok(/checks\.push\(\(\) => false\)/.test(def), "the default case fails closed (() => false), not a field-blind contains");
  ok(!/checks\.push\(\(_log, lc\) => \(lc\[field\] \?\? ""\)\.includes\(cLower\)\)/.test(def),
    "the old silent field-blind contains fallback (checks.push(...)) is gone");
}

console.log("\n=== source invariant: evaluateCondition default AGREES with compileRule (fails closed) ===");
{
  // The interpreted matcher (evaluateCondition) is the threshold-window recount
  // (fireIfThresholdMet → evaluateRule) and the documented fallback when rule.match
  // is absent. Its unknown-operator `default` case MUST fail closed to agree with
  // compileRule's `() => false`. The old `return lower.includes(condLower)` aliased an
  // unknown op to a field-`contains`, so a rule the compiled matcher treats as inert
  // would still MATCH/COUNT on this path — a compile-vs-evaluate divergence.
  const src = read("server/realtimePipeline.ts");
  const evalStart = src.indexOf("function evaluateCondition");
  // Slice to the next top-level declaration, not a fixed byte count — the
  // function has grown (positive-op resolution for payload/catalog fields) and
  // a fixed window silently cut off the very `default:` this gate pins.
  const evalEnd = src.indexOf("\nfunction ", evalStart);
  const body = src.slice(evalStart, evalEnd === -1 ? evalStart + 12000 : evalEnd);
  const def = body.slice(body.lastIndexOf("default:"), body.indexOf("}", body.lastIndexOf("default:")));
  ok(/default:\s*return false;/.test(def),
    "evaluateCondition default fails closed (return false), matching compileRule");
  ok(!/default:\s*return lower\.includes\(condLower\)/.test(def),
    "the old field-blind contains alias on the interpreted path is gone (no compile-vs-evaluate divergence)");
}

console.log(`\n=== detection-unknown-operator: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ unknown rule operators fail loud + closed; no silent field-blind contains, no accidental AND-rule fire.");
process.exit(0);
