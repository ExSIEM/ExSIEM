/** ExSIEM — release regression test. */
/**
 * EXQL-BLADE-003 — `count by`/`stats ... by` on a per-source ALIAS field
 * (one a source's AND where-loop resolves, but that has no entry in
 * FIELD_TO_DB_COL and is not a literal Drizzle column) silently returned
 * `{success:true, totalCount:0}` — indistinguishable from an honest "no
 * matching rows" — instead of saying the field couldn't be grouped by.
 *
 * `executeAggregation()` resolves a GROUP BY / aggregate-function column via
 * `fieldSqlExpr()` -> `dbColName()` -> `FIELD_TO_DB_COL`, which has no
 * per-source alias table: a field like `severity` (iocs' alias for
 * `threatLevel`) or `type` (assets' alias for `assetType`) is not in that
 * map, so the raw grouped query fails with a Postgres "column does not
 * exist" error. There's already a two-level try/catch fallback (a
 * count-only retry, then a bare empty result) so this never crashes the
 * request — but before this fix, the final fallback returned
 * `{success:true, rows:[], totalCount:0}` with no explanation, even though
 * the seeded data has matching rows under the real column name. Confirmed
 * live before the fix:
 *   iocs | count by severity   (2 seeded IOCs, one low one critical)
 *   -> {success:true, totalCount:0}            — looked like "no data"
 *   iocs | where severity = critical           (the same alias, AND path)
 *   -> {success:true, totalCount:1}            — the alias clearly resolves
 *
 * THE FIX: the double-failure fallback in executeAggregation now adds a
 * `warnings` entry naming the field that couldn't be resolved, using the
 * pre-existing `ExQLResult.warnings?: string[]` field — turning a silent,
 * ambiguous zero into an honest "this aggregation couldn't run" signal.
 * A LEGITIMATE zero-row aggregation (a real column, genuinely no matches)
 * must NOT carry this warning — that's still just "no data."
 *
 * Requires DATABASE_URL. Run:
 *   npx tsx tests/exql-blade-003-aggregation-alias-warning.test.ts
 */
process.env.NODE_ENV ||= "test";

import { db } from "../server/db";
import { eq } from "drizzle-orm";
import { randomUUID } from "crypto";
import { iocEntries, networkAssets, tenants } from "../shared/schema";
import { executeExQL } from "../server/exqlEngine";

const TENANT = randomUUID();

let pass = 0, fail = 0;
const fails: string[] = [];
function ok(cond: any, msg: string, detail = "") {
  if (cond) { pass++; } else { fail++; fails.push(`${msg}${detail ? ` — ${detail}` : ""}`); console.log("  ✗ FAIL: " + msg + (detail ? ` — ${detail}` : "")); }
}

async function seed() {
  await db.insert(tenants).values({ id: TENANT, name: "exql-blade-003-" + TENANT.slice(0, 8), contactEmail: "x@test" }).onConflictDoNothing();

  // Two rows, distinguishable only via the alias field (threatLevel/severity),
  // never zero under the real column — a false "0" here can only come from
  // the group-by field failing to resolve, not from a lack of data.
  await db.insert(iocEntries).values([
    { tenantId: TENANT, value: "9.9.9.9", type: "ip", threatLevel: "low", source: "blade003" },
    { tenantId: TENANT, value: "evil.biz", type: "domain", threatLevel: "critical", source: "blade003" },
  ]);
  await db.insert(networkAssets).values([
    { tenantId: TENANT, name: "blade003-asset-a", assetType: "server", criticality: "high" },
    { tenantId: TENANT, name: "blade003-asset-b", assetType: "workstation", criticality: "low" },
  ]);
}

async function cleanup() {
  await db.delete(iocEntries).where(eq(iocEntries.tenantId, TENANT));
  await db.delete(networkAssets).where(eq(networkAssets.tenantId, TENANT));
  await db.delete(tenants).where(eq(tenants.id, TENANT));
}

async function main() {
  await seed();
  try {
    console.log("\n=== grouping by a per-source ALIAS field (no FIELD_TO_DB_COL entry, not a literal column) warns instead of silently reading as 'no data' ===");
    {
      // Sanity: the alias resolves fine on the AND (where) path — this isn't
      // "severity is unsupported," it's specifically a GROUP BY gap.
      const whereForm = await executeExQL("iocs | where severity = critical", TENANT);
      ok(whereForm.success === true && whereForm.totalCount === 1, "iocs: severity alias still resolves on the AND where path", `totalCount=${whereForm.totalCount}`);

      const r = await executeExQL("iocs | count by severity", TENANT);
      ok(r.success === true, "iocs: count by severity (alias) does not crash or fail the request");
      ok(Array.isArray((r as any).warnings) && (r as any).warnings.length > 0, "iocs: count by severity carries a warning explaining the field couldn't be resolved", JSON.stringify((r as any).warnings));
      ok((r as any).warnings?.some((w: string) => /severity/.test(w) && /could not/i.test(w)), "iocs: the warning names the unresolved field", JSON.stringify((r as any).warnings));
    }
    {
      const r = await executeExQL("assets | count by type", TENANT);
      ok(r.success === true, "assets: count by type (alias for assetType) does not crash or fail the request");
      ok(Array.isArray((r as any).warnings) && (r as any).warnings.length > 0, "assets: count by type carries a warning explaining the field couldn't be resolved", JSON.stringify((r as any).warnings));
    }

    console.log("\n=== grouping by the REAL literal column name carries no such warning, whether or not there are matches ===");
    {
      const r = await executeExQL("iocs | count by type", TENANT);
      ok(r.success === true && r.totalCount === 2, "iocs: count by the literal `type` column groups correctly (2 distinct types)", `totalCount=${r.totalCount}`);
      ok(!(r as any).warnings || (r as any).warnings.length === 0, "iocs: a successful literal-column aggregation carries no spurious warning", JSON.stringify((r as any).warnings));
    }
    {
      const r = await executeExQL("assets | count by assetType", TENANT);
      ok(r.success === true && r.totalCount === 2, "assets: count by the literal `assetType` column groups correctly", `totalCount=${r.totalCount}`);
      ok(!(r as any).warnings || (r as any).warnings.length === 0, "assets: a successful literal-column aggregation carries no spurious warning", JSON.stringify((r as any).warnings));
    }
    {
      // A genuine zero-match aggregation on a real column is still an honest
      // "no data," not "couldn't resolve the field" — must not be conflated.
      const r = await executeExQL("iocs where type = nonexistent-type-xyz | count by type", TENANT);
      ok(r.success === true && r.totalCount === 0, "iocs: a legitimate zero-row aggregation on a literal column still returns 0", `totalCount=${r.totalCount}`);
      ok(!(r as any).warnings || (r as any).warnings.length === 0, "iocs: a legitimate zero-row aggregation carries no 'could not resolve' warning", JSON.stringify((r as any).warnings));
    }
  } finally {
    await cleanup();
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail > 0) { console.log("\nFAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("ALL PASS");
}

main().catch((e) => { console.error(e); process.exit(1); });
