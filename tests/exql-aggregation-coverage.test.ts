/**
 * Long-range aggregation coverage honesty (unified hot+cold query planner).
 *
 * ExQL SQL aggregations (`stats count [by ...]`) run on Postgres only — the
 * hot/warm tier. The row-query path fans out to the historical tier (ClickHouse
 * / cold Parquet), but the aggregation path does not, so a `stats count` over a
 * range older than warm-retention silently undercounts by everything already
 * tiered out. Until mergeable-partial aggregation fan-out lands, the planner must
 * at least be HONEST: attach a coverage warning when the range crosses the
 * boundary. This pins that pure decision.
 *
 * A stub DATABASE_URL lets exqlEngine import without connecting.
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { longRangeCoverageWarning } = await import("../server/exqlEngine.ts");

  const DAY = 86_400_000;
  const now = 1_700_000_000_000; // fixed reference "now"
  const boundary = 7; // warm retention days

  console.log("\n=== within the warm-retention boundary → no warning ===");
  ok(longRangeCoverageWarning(now - 1 * DAY, now, boundary) === null, "1d range → no warning");
  ok(longRangeCoverageWarning(now - 6 * DAY, now, boundary) === null, "6d range (< 7d) → no warning");
  ok(longRangeCoverageWarning(now - 7 * DAY, now, boundary) === null, "exactly 7d → no warning (boundary inclusive)");

  console.log("\n=== crossing the boundary → honest warning ===");
  const w = longRangeCoverageWarning(now - 30 * DAY, now, boundary);
  ok(typeof w === "string" && w!.length > 0, "30d range (> 7d) → warning present");
  ok(/hot\/warm tier/i.test(w!) && /undercount/i.test(w!), "warning explains the hot-only undercount");
  ok(/~7d/.test(w!), "warning names the boundary");
  ok(longRangeCoverageWarning(now - 8 * DAY, now, boundary) !== null, "8d range (just past 7d) → warning");

  console.log("\n=== no time bound → no warning (can't be long-range without a start) ===");
  ok(longRangeCoverageWarning(null, now, boundary) === null, "null since → no warning");
  ok(longRangeCoverageWarning(undefined, now, boundary) === null, "undefined since → no warning");

  console.log("\n=== boundary scales with configured retention ===");
  ok(longRangeCoverageWarning(now - 20 * DAY, now, 30) === null, "20d range under a 30d boundary → no warning");
  ok(longRangeCoverageWarning(now - 40 * DAY, now, 30) !== null, "40d range over a 30d boundary → warning");

  console.log(`\n=== exql-aggregation-coverage: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Long-range aggregations are labeled partial instead of silently undercounting.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
