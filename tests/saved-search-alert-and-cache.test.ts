/**
 * Saved-search alerting-threshold coercion + cache-preservation (this round).
 *
 * DEFECT 1 — alertMinResults string coercion (routes.ts POST/PATCH).
 *   The alert threshold ("fire when the scheduled search returns >= N rows") was
 *   gated with `Number.isFinite(alertMinResults)` on the RAW body value. But
 *   Number.isFinite does NOT coerce, so a string threshold ("100") — which arrives
 *   via application/x-www-form-urlencoded (express.urlencoded is enabled) or any
 *   client that serialises the number as a string — returned false and the value
 *   silently fell back to 1. Effect: a search meant to alert only at >=100 results
 *   instead alerts on the FIRST matching row (alert-storm) and the analyst's
 *   configured threshold is silently discarded. coerceAlertMinResults() mirrors the
 *   hunt-workbench sibling (coerceAlertThreshold) — Number(v) first.
 *
 * DEFECT 2 — runSavedSearch clobbered the last-good materialised cache on a FAILED
 *   run. executeExQL returns a graceful { success:false, totalCount:0, rows:[] }
 *   (it does NOT throw) on a transient failure; runSavedSearch wrote
 *   cachedRows/cachedTotalCount/cachedAt unconditionally, so a failed refresh
 *   replaced a good pinned result with an empty set stamped cachedAt=now, and the
 *   /cached endpoint then served `cached:true` with 0 rows — silently blanking a
 *   dashboard. The cache columns must only be overwritten on a SUCCESSFUL run.
 *
 * Behavioral, live Postgres. A query > 4000 chars is rejected by executeExQL with
 * success:false WITHOUT touching any log table, giving a deterministic failed run.
 *
 * Usage: npx tsx tests/saved-search-alert-and-cache.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "x".repeat(64);
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { coerceAlertMinResults, createSavedSearch, deleteSavedSearch, runSavedSearch, ensureCacheColumns } =
    await import("../server/savedSearches.ts");
  const { db } = await import("../server/db.ts");
  const { savedSearches } = await import("../shared/schema.ts");
  const { eq, sql } = await import("drizzle-orm");

  console.log("\n=== DEFECT 1: coerceAlertMinResults (string/number/float all coerce) ===");
  ok(coerceAlertMinResults(100) === 100, "number 100 → 100");
  ok(coerceAlertMinResults("100") === 100, "STRING \"100\" → 100 (was 1 under Number.isFinite — the bug)");
  ok(coerceAlertMinResults("5") === 5, "string \"5\" → 5");
  ok(coerceAlertMinResults(5.9) === 5, "float 5.9 → floored 5");
  ok(coerceAlertMinResults(0) === 1, "0 → clamped up to 1");
  ok(coerceAlertMinResults(-3) === 1, "negative → clamped up to 1");
  ok(coerceAlertMinResults("abc") === 1, "non-numeric string → 1");
  ok(coerceAlertMinResults(undefined) === 1, "undefined → 1");
  ok(coerceAlertMinResults(10 ** 9) === 100_000, "huge → clamped to 100000");

  console.log("\n=== DEFECT 2: a FAILED run must not clobber the last-good cache ===");
  await ensureCacheColumns();
  const TENANT = "default";
  const created = await createSavedSearch({
    tenantId: TENANT,
    name: `__test_cache_preserve_${Date.now()}`,
    query: "logs | head 1",
    isEnabled: true,
    alertOnResults: false,
    alertSeverity: "medium",
    alertMinResults: 1,
    tags: [],
  } as any);

  try {
    // Seed a KNOWN-GOOD materialised cache directly.
    const goodRows = [{ marker: "keep-me", n: 1 }];
    const seededAt = new Date(Date.now() - 60_000); // a minute ago
    await db.update(savedSearches).set({
      cachedRows: goodRows as any,
      cachedTotalCount: 1,
      cachedAt: seededAt,
      // Point the query at a >4000-char string so runSavedSearch's executeExQL
      // returns success:false deterministically (no log data needed).
      query: "a".repeat(5000),
    } as any).where(eq(savedSearches.id, created.id));

    const beforeRunCountRow = await db.select({ rc: savedSearches.runCount })
      .from(savedSearches).where(eq(savedSearches.id, created.id)).limit(1);
    const beforeRunCount = Number(beforeRunCountRow[0]?.rc ?? 0);

    // Execute — this is the FAILED run.
    await runSavedSearch(created.id, TENANT);

    const [after] = await db.select({
      cachedRows: (savedSearches as any).cachedRows,
      cachedTotalCount: (savedSearches as any).cachedTotalCount,
      cachedAt: (savedSearches as any).cachedAt,
      lastRunAt: savedSearches.lastRunAt,
      runCount: savedSearches.runCount,
    }).from(savedSearches).where(eq(savedSearches.id, created.id)).limit(1);

    const rows = Array.isArray(after.cachedRows) ? after.cachedRows as any[] : [];
    ok(rows.length === 1 && rows[0]?.marker === "keep-me",
      "the good cached rows are PRESERVED across the failed run (was clobbered to [] pre-fix)");
    ok(Number(after.cachedTotalCount) === 1,
      "cachedTotalCount preserved (was overwritten to 0 pre-fix)");
    ok(after.cachedAt != null && new Date(after.cachedAt as any).getTime() === seededAt.getTime(),
      "cachedAt is UNCHANGED — a failed run does not re-stamp the cache as fresh");
    // The run still happened: stats update even on failure.
    ok(after.lastRunAt != null, "lastRunAt WAS updated (the failed run is still recorded)");
    ok(Number(after.runCount) === beforeRunCount + 1, "runCount incremented on the failed run");
  } finally {
    await deleteSavedSearch(created.id, TENANT);
  }

  console.log(`\n=== saved-search-alert-and-cache: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
