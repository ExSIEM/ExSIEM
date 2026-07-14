/**
 * SOAR execution-engine LOW fix — evaluateConditionExpr now handles a LITERAL
 * left-hand side (the shape produced once resolveConfig interpolates {{...}} into
 * the condition string).
 *
 * A condition step's `config.condition` is {{}}-resolved by resolveConfig BEFORE
 * evaluateConditionExpr sees it. So an author writing "{{alert.count}} > 0"
 * arrives as "5 > 0". evaluateConditionExpr treated the LHS strictly as a context
 * path: "5" resolves to undefined, `bothNum` is false, and the whole condition
 * evaluated FALSE — silently killing the trueAction / escalate branch for every
 * interpolated-literal condition.
 *
 * Fix: when the LHS path resolves to nothing, fall back to the token as a literal
 * (mirroring how the RHS is already treated). A genuinely-missing field stays a
 * non-matching literal, so "field absent" never becomes a false match.
 *
 * evaluateConditionExpr is exported and pure — tested here behaviorally end-to-end.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { evaluateConditionExpr } = await import("../server/soarEngine.ts");
const ctx = {
  severity: "high",
  triggerData: { count: 3, status: "active", ip: "10.0.0.1" },
  lateral_movement_hosts: { count: 2 },
  enabled: false,
  zero: 0,
};

console.log("\n=== path LHS (unchanged behavior) ===");
{
  ok(evaluateConditionExpr("lateral_movement_hosts.count > 0", ctx) === true, "path.count > 0 → true");
  ok(evaluateConditionExpr("lateral_movement_hosts.count > 5", ctx) === false, "path.count > 5 → false");
  ok(evaluateConditionExpr("count >= 3", ctx) === true, "path resolves via triggerData → true");
  ok(evaluateConditionExpr("severity == high", ctx) === true, "string path equality → true");
  ok(evaluateConditionExpr("status == active", ctx) === true, "triggerData string path equality → true");
}

console.log("\n=== LITERAL LHS (the fix — interpolated conditions) ===");
{
  // What resolveConfig produces from "{{alert.count}} > 0" etc.
  ok(evaluateConditionExpr("5 > 0", ctx) === true, "literal 5 > 0 → true (was false: '5' was treated as a path)");
  ok(evaluateConditionExpr("0 > 0", ctx) === false, "literal 0 > 0 → false");
  ok(evaluateConditionExpr("10 >= 10", ctx) === true, "literal 10 >= 10 → true");
  ok(evaluateConditionExpr("2 < 5", ctx) === true, "literal 2 < 5 → true");
  ok(evaluateConditionExpr("active == active", ctx) === true, "literal string equality → true");
  ok(evaluateConditionExpr("active == blocked", ctx) === false, "literal string inequality → false");
  ok(evaluateConditionExpr("attacker contains tack", ctx) === true, "literal contains → true");
}

console.log("\n=== genuinely-missing field never becomes a false match ===");
{
  ok(evaluateConditionExpr("missing_field > 0", ctx) === false, "absent numeric path → false (literal 'missing_field' is NaN)");
  ok(evaluateConditionExpr("missing_field == active", ctx) === false, "absent path == value → false (name ≠ value)");
  ok(evaluateConditionExpr("missing.nested.path < 100", ctx) === false, "absent nested path → false");
}

console.log("\n=== falsy real values are preserved (?? not ||) ===");
{
  // enabled=false and zero=0 are REAL values, not missing — must not fall back to literal.
  ok(evaluateConditionExpr("zero == 0", ctx) === true, "a real 0 path value compares as 0, not the literal 'zero'");
  ok(evaluateConditionExpr("zero < 1", ctx) === true, "real 0 < 1 → true");
  ok(evaluateConditionExpr("enabled == false", ctx) === true, "a real false path value compares as false");
}

console.log("\n=== defensive: unparseable expressions ===");
{
  ok(evaluateConditionExpr("", ctx) === false, "empty string → false");
  ok(evaluateConditionExpr("no operator here", ctx) === false, "no operator → false");
  ok(evaluateConditionExpr("__proto__ == x", ctx) === false, "prototype key never resolves → false");
}

console.log(`\n=== soar-condition-expr: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ condition DSL handles interpolated literals and real falsy values; missing fields never false-match.");
process.exit(0);
