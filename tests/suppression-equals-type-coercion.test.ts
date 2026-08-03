/**
 * Regression: a suppression rule with a NUMERIC or BOOLEAN value silently
 * over-suppressed — dropping the very alerts it was meant to exempt.
 *
 * DEFECT (server/suppressionEngine.ts, matchCondition):
 *
 *     case "equals":     return val === cond.value;
 *     case "notEquals":  return val !== cond.value;
 *
 * `val` is `String(raw)`, but `cond.value` comes straight out of the
 * `suppression_rules.conditions` jsonb column — so a rule authored with a
 * number or boolean (perfectly valid JSON, and the natural way to write
 * `threatScore` / `isActive` conditions) was compared ACROSS TYPES. Every other
 * operator in the switch already normalises with String().
 *
 * Both directions inverted. Measured before the fix:
 *     notEquals 5   vs threatScore=5    → suppressed = TRUE   (must be false)
 *     equals    5   vs threatScore=5    → suppressed = FALSE  (must be true)
 *     notEquals true vs isActive=true   → suppressed = TRUE   (must be false)
 *     equals    true vs isActive=true   → suppressed = FALSE  (must be true)
 *
 * The `notEquals` direction is the dangerous one. A rule meaning "suppress
 * everything EXCEPT threatScore 5" evaluated `"5" !== 5` → true and suppressed
 * the threatScore-5 alerts as well — blanket over-suppression that silently
 * discards real detections with no trace. That is precisely the "blind-all
 * over-suppression footgun" this file's own comments guard against for empty
 * string needles; the type mismatch walked straight past it.
 *
 * Second, smaller defect in the same root cause (compileCondition):
 *     cond._lowerValue = cond.value.toLowerCase();
 * `.toLowerCase` is not a function on a number/boolean, so a single rule using
 * a non-string value on contains/notContains/startsWith/endsWith THREW inside
 * getSuppressionRules' `.map()`. That throw is caught by the surrounding
 * try/catch, which returns [] — silently disabling EVERY suppression rule for
 * the tenant because of one rule.
 *
 * FIX: compare String(val) to String(cond.value) for equals/notEquals, with a
 * null/undefined condition value treated as degenerate → never match (the
 * "fail toward alerting" rule the string operators already follow); and
 * String()-normalise in compileCondition so a non-string value cannot throw.
 *
 * Run:
 *   npx tsx tests/suppression-equals-type-coercion.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { shouldSuppress } from "../server/suppressionEngine";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "suppressionEngine.ts"), "utf8");
const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

// ── 1. Source: the cross-type comparisons are gone ──────────────────────────
ok(!/case "equals":\s*return val === cond\.value;/.test(code),
  "`equals` no longer compares String(raw) against the raw jsonb value");
ok(!/case "notEquals":\s*return val !== cond\.value;/.test(code),
  "`notEquals` no longer compares String(raw) against the raw jsonb value");
ok(/val === String\(cond\.value\)/.test(code), "`equals` compares string to string");
ok(/val !== String\(cond\.value\)/.test(code), "`notEquals` compares string to string");
ok(/case "equals":\s*return cond\.value == null \? false/.test(code),
  "a null/undefined condition value is degenerate for `equals` → never match");
ok(/case "notEquals":\s*return cond\.value == null \? false/.test(code),
  "a null/undefined condition value is degenerate for `notEquals` → never match (cannot blanket-suppress)");
ok(!/cond\._lowerValue = cond\.value\.toLowerCase\(\);/.test(code),
  "compileCondition no longer calls .toLowerCase() directly on a possibly-non-string value");
ok(/cond\._lowerValue = String\(cond\.value \?\? ""\)\.toLowerCase\(\)/.test(code),
  "compileCondition String()-normalises before lowercasing");

// ── 2. Behaviour: drive the REAL shouldSuppress ─────────────────────────────
const rule = (conditions: any[]) => ([{
  id: "r1", tenantId: "t", name: "probe", description: "", conditions,
  suppressDurationMinutes: 0, reason: "", createdBy: "x", hitCount: 0,
  isActive: true, createdAt: new Date(),
} as any]);
const sup = (alert: any, conditions: any[]) => shouldSuppress(alert, rule(conditions)).suppressed;

// The exact inversions measured before the fix.
ok(sup({ threatScore: 5 }, [{ field: "threatScore", operator: "notEquals", value: 5 }]) === false,
  "notEquals 5 does NOT suppress threatScore=5 — the over-suppression that dropped real detections");
ok(sup({ threatScore: 5 }, [{ field: "threatScore", operator: "equals", value: 5 }]) === true,
  "equals 5 DOES suppress threatScore=5 — the rule now actually fires");
ok(sup({ isActive: true }, [{ field: "isActive", operator: "notEquals", value: true }]) === false,
  "notEquals true does NOT suppress isActive=true (boolean)");
ok(sup({ isActive: true }, [{ field: "isActive", operator: "equals", value: true }]) === true,
  "equals true DOES suppress isActive=true (boolean)");

// The complement still behaves — notEquals must still suppress a genuine mismatch.
ok(sup({ threatScore: 9 }, [{ field: "threatScore", operator: "notEquals", value: 5 }]) === true,
  "notEquals 5 still suppresses threatScore=9 (the intended behaviour is preserved)");
ok(sup({ threatScore: 9 }, [{ field: "threatScore", operator: "equals", value: 5 }]) === false,
  "equals 5 does not suppress threatScore=9");

// Numeric-as-string on either side must agree — the whole point of normalising.
ok(sup({ threatScore: "5" }, [{ field: "threatScore", operator: "equals", value: 5 }]) === true,
  "string alert value vs numeric condition value matches");
ok(sup({ threatScore: 5 }, [{ field: "threatScore", operator: "equals", value: "5" }]) === true,
  "numeric alert value vs string condition value matches");

// Strings — the common case — unchanged.
ok(sup({ severity: "high" }, [{ field: "severity", operator: "equals", value: "high" }]) === true,
  "equals on strings still suppresses a match");
ok(sup({ severity: "low" }, [{ field: "severity", operator: "equals", value: "high" }]) === false,
  "equals on strings still does not suppress a non-match");
ok(sup({ severity: "low" }, [{ field: "severity", operator: "notEquals", value: "high" }]) === true,
  "notEquals on strings still suppresses a mismatch");

// Degenerate values must never blanket-suppress ("fail toward alerting").
ok(sup({ severity: "low" }, [{ field: "severity", operator: "equals", value: null }]) === false,
  "a null condition value never suppresses via equals");
ok(sup({ severity: "low" }, [{ field: "severity", operator: "notEquals", value: null }]) === false,
  "a null condition value never suppresses via notEquals — it cannot silence the tenant");
ok(sup({ severity: "low" }, [{ field: "severity", operator: "notEquals", value: undefined }]) === false,
  "an undefined condition value never suppresses via notEquals");

// A non-string value on a string operator must not throw (it disabled every
// rule for the tenant when it did).
let threw = false;
try { sup({ message: "abc 5 def" }, [{ field: "message", operator: "contains", value: 5 }]); }
catch { threw = true; }
ok(!threw, "a numeric value on `contains` does not throw (it used to disable ALL rules for the tenant)");

// The pre-existing safety rails are untouched.
ok(sup({ message: "anything" }, []) === false,
  "a rule with zero conditions still never suppresses");
ok(sup({ message: "anything" }, [{ field: "message", operator: "contains", value: "" }]) === false,
  "an empty `contains` needle still never suppresses");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
