/**
 * Suppression-engine operator contract.
 *
 * The suppression rule builder was expanded (2.697.0) from 4 operators
 * (equals/contains/regex/startsWith) to the full set the UI now offers
 * (notEquals, notContains, endsWith, in, notIn, gt/lt/gte/lte, exists,
 * notExists). This pins each operator's behaviour AND the critical
 * "fail toward alerting" safety rule: a degenerate empty value must NEVER
 * blanket-suppress (which would silence a tenant's entire alert stream).
 *
 * Stub env lets the engine import without a real DB.
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

// Dynamic import AFTER the env stub above: a static import is hoisted and would
// run server/db.ts (which requires DATABASE_URL) before the stub takes effect.
const { shouldSuppress } = await import("../server/suppressionEngine");

function rule(conditions: any[]): any {
  return {
    id: "r1", name: "t", description: "", tenantId: "default", conditions,
    suppressDurationMinutes: 0, reason: "", createdBy: "test", hitCount: 0,
    isActive: true, createdAt: new Date(),
  };
}

const alert = {
  message: "Failed password for root",
  sourceIp: "10.0.0.5",
  category: "auth",
  level: "error",
  threatScore: 80,
  user: "root",
};

let pass = 0, fail = 0;
function check(name: string, conds: any[], expected: boolean) {
  const { suppressed } = shouldSuppress(alert, [rule(conds)]);
  if (suppressed === expected) { pass++; }
  else { fail++; console.log(`  ❌ ${name} → got ${suppressed}, expected ${expected}`); }
}

// ── Positive matches ──
check("equals",     [{ field: "sourceIp", operator: "equals", value: "10.0.0.5" }], true);
check("notEquals",  [{ field: "sourceIp", operator: "notEquals", value: "1.1.1.1" }], true);
check("contains",   [{ field: "message", operator: "contains", value: "Failed" }], true);
check("notContains",[{ field: "message", operator: "notContains", value: "success" }], true);
check("startsWith", [{ field: "message", operator: "startsWith", value: "Failed" }], true);
check("endsWith",   [{ field: "message", operator: "endsWith", value: "root" }], true);
check("regex",      [{ field: "message", operator: "regex", value: "Failed.*root" }], true);
check("in",         [{ field: "level", operator: "in", value: "warn, error, info" }], true);
check("notIn",      [{ field: "level", operator: "notIn", value: "warn, info" }], true);
check("gt",         [{ field: "threatScore", operator: "gt", value: "50" }], true);
check("gte",        [{ field: "threatScore", operator: "gte", value: "80" }], true);
check("lt",         [{ field: "threatScore", operator: "lt", value: "90" }], true);
check("lte",        [{ field: "threatScore", operator: "lte", value: "80" }], true);
check("exists",     [{ field: "user", operator: "exists", value: "" }], true);
check("notExists",  [{ field: "hostname", operator: "notExists", value: "" }], true);
// AND semantics across conditions
check("two-conditions-all-match",
  [{ field: "sourceIp", operator: "equals", value: "10.0.0.5" }, { field: "level", operator: "equals", value: "error" }], true);

// ── Non-matches ──
check("equals-miss",   [{ field: "sourceIp", operator: "equals", value: "9.9.9.9" }], false);
check("notEquals-miss",[{ field: "sourceIp", operator: "notEquals", value: "10.0.0.5" }], false);
check("gt-miss",       [{ field: "threatScore", operator: "gt", value: "90" }], false);
check("exists-miss",   [{ field: "hostname", operator: "exists", value: "" }], false);
check("notExists-miss",[{ field: "user", operator: "notExists", value: "" }], false);
check("endsWith-miss", [{ field: "message", operator: "endsWith", value: "banana" }], false);
check("two-conditions-one-miss",
  [{ field: "sourceIp", operator: "equals", value: "10.0.0.5" }, { field: "level", operator: "equals", value: "info" }], false);

// ── SAFETY: an empty value must NEVER blanket-suppress (fail toward alerting) ──
check("empty-contains",    [{ field: "message", operator: "contains", value: "" }], false);
check("empty-notContains", [{ field: "message", operator: "notContains", value: "" }], false);
check("empty-startsWith",  [{ field: "message", operator: "startsWith", value: "" }], false);
check("empty-endsWith",    [{ field: "message", operator: "endsWith", value: "" }], false);
check("empty-in",          [{ field: "level", operator: "in", value: "" }], false);
check("empty-notIn",       [{ field: "level", operator: "notIn", value: "" }], false);
check("empty-regex",       [{ field: "message", operator: "regex", value: "" }], false);
// Unknown operator fails closed (never suppresses).
check("unknown-op",        [{ field: "message", operator: "bogus", value: "x" }], false);

console.log(`\nsuppression operator contract: ${pass} passed, ${fail} failed`);
if (fail > 0) process.exit(1);
console.log("✅ all suppression operator invariants hold");
