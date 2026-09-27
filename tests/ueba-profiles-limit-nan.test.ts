/**
 * UEBA user-profiles list endpoint must not let a non-numeric ?limit poison the
 * SQL LIMIT binding (server/routes/ueba.ts GET /api/ueba/user-profiles | /api/ueba/profiles).
 *
 * The limit computation was:
 *   Math.min(Math.max(parseInt(req.query.limit || "500", 10), 1), 2000)
 * The "|| 500" fallback lives on the value BEFORE parseInt, so it only fires when the
 * param is missing/empty. For a present-but-non-numeric value like ?limit=abc the
 * expression is parseInt("abc", 10) -> NaN, and Math.max(NaN,1)/Math.min(NaN,2000)
 * -> NaN. That NaN flows straight into storage.getUebaUserProfiles(... limit ...) ->
 * Drizzle .limit(NaN) -> Postgres "invalid input syntax for type bigint: NaN" -> a
 * 500 on what is really a malformed request. The sibling offset line already guards
 * with "|| 0"; the fix adds the matching "|| 500" NaN fallback on limit.
 *
 * This test extracts the REAL limit expression from source and evaluates it against
 * hostile inputs, so reverting the source line reproduces the NaN.
 *
 * Pure - no DB, no import of the server. Run: npx tsx tests/ueba-profiles-limit-nan.test.ts
 */
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

function main() {
  // The route corpus: the handler moved to server/routes/ueba.ts in the split.
  const src = readRouteSource();

  // Locate the ueba user-profiles handler and pull the `const limit = ...;` line
  // that sits just above the storage.getUebaUserProfiles(...) call.
  const anchor = src.indexOf('storage.getUebaUserProfiles(tenantId, riskLevel, limit, offset, search)');
  ok(anchor > 0, "found the ueba user-profiles handler (paginated getUebaUserProfiles call)");
  const before = src.slice(Math.max(0, anchor - 600), anchor);
  const m = before.match(/const\s+limit\s*=\s*(Math\.min[\s\S]*?);/);
  ok(!!m, "extracted the `const limit = Math.min(...)` expression from source");
  if (!m) {
    console.log("  Could not extract limit expression; aborting.");
    process.exit(1);
  }
  const expr = m[1].replace(/\s+as\s+string/g, ""); // strip TS type assertion for JS eval

  // Evaluate the extracted expression against a fake req. `parseInt`/`Math` are the
  // real globals; only req.query.limit varies.
  function evalLimit(rawLimit: any): number {
    const req: any = { query: { limit: rawLimit } };
    // eslint-disable-next-line no-new-func
    const fn = new Function("req", "return (" + expr + ");");
    return fn(req);
  }

  // The poison case: a present-but-non-numeric value must NOT yield NaN.
  const poison = ["abc", "null", "undefined", "%20", "NaN", "1,000"];
  for (const p of poison) {
    const v = evalLimit(p);
    ok(Number.isFinite(v), "?limit=" + JSON.stringify(p) + " -> finite (" + v + "), not NaN");
    ok(v >= 1 && v <= 2000, "?limit=" + JSON.stringify(p) + " -> within [1,2000] (" + v + ")");
  }

  // Legitimate values still behave.
  ok(evalLimit(undefined) === 500, "missing limit -> default 500");
  ok(evalLimit("") === 500, "empty limit -> default 500");
  ok(evalLimit("50") === 50, "limit=50 -> 50");
  ok(evalLimit("999999") === 2000, "limit=999999 -> clamped to 2000");
  ok(evalLimit("0") === 500, "limit=0 -> falls back to 500 (0 is not a useful page size)");
  ok(evalLimit("-5") === 1, "limit=-5 -> clamped up to 1");

  // Source-invariant: the NaN fallback must be present on the limit line.
  ok(/parseInt\(req\.query\.limit as string \|\| "500", 10\) \|\| 500/.test(src),
    "limit line carries the `|| 500` NaN fallback (mirrors the offset `|| 0`)");

  console.log("");
  console.log("  UEBA profiles limit NaN guard: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - non-numeric ?limit no longer poisons the SQL LIMIT binding.");
  process.exit(0);
}

main();
