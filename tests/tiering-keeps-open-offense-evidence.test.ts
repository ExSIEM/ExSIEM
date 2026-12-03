/** ExSIEM — release regression test. */
/**
 * The warm→cold tiering export must not take the evidence of a still-open
 * offense out of PostgreSQL.
 *
 * At warmRetentionDays (7 by default) the export writes a batch of warm rows to
 * a cold object and hard-deletes them: `DELETE FROM security_logs WHERE id IN
 * (…)` with no exclusion. log_offense_mapping.log_id cascades, so every mapping
 * of an offense still under investigation went with the rows and
 * getLogsByOffense returned nothing — while the retention engine, which runs at
 * logRetentionDays (90), had been careful to keep exactly those rows.
 *
 * Tiering now applies the retention engine's own definition
 * (server/lib/openOffenseEvidence.ts) to what it SELECTS for export, so export
 * and delete agree: an excluded row is neither exported nor deleted, and a row
 * that becomes evidence between the select and the delete aborts the cutover
 * (rolled back, re-exported next cycle) rather than being half-moved.
 *
 * Drives the real runTieringCycle against the database.
 *
 * Run:  DATABASE_URL=... npx tsx tests/tiering-keeps-open-offense-evidence.test.ts
 */
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = "tiering-open-offense-tenant";
const DAY = 86_400_000;

async function main() {
  if (!process.env.DATABASE_URL) {
    // Fails closed: a green exit here would claim a check that never ran (tests/db-gates-fail-closed.test.ts).
    console.error("DATABASE_URL must be set — this gate drives the real engine against a migrated database.");
    process.exit(1);
  }
  const COLD = mkdtempSync(join(tmpdir(), "tier-offense-cold-"));
  process.env.COLD_STORAGE_PATH = COLD;
  process.env.COLD_EXPORT_DIR = COLD;

  const { db } = await import("../server/db.ts");
  const { runTieringCycle } = await import("../server/storageTieringEngine.ts");
  const { storage } = await import("../server/storage.ts");
  const rows = async (q: any) => { const r: any = await db.execute(q); return (r.rows ?? r) as any[]; };

  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T).catch(() => {});
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'TierOffense','to@local') ON CONFLICT (id) DO NOTHING`);
  // Tenant policy: warm for 7 days, cold kept for a year (so this cycle stops at cold), no auto-delete.
  await db.execute(sql`INSERT INTO retention_policies (tenant_id, name, warm_retention_days, cold_retention_days, frozen_retention_days, auto_delete_enabled)
    VALUES (${T}, 'tier-offense', 7, 365, 0, false)`);

  const ts = new Date(Date.now() - 30 * DAY);
  const ids = { open: `${T}-open`, investigating: `${T}-inv`, closed: `${T}-closed`, plain: `${T}-plain` };
  for (const [k, id] of Object.entries(ids)) {
    await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, level, source, category, message, storage_tier)
      VALUES (${id}, ${T}, ${ts}, 'info', 'tier-gate', 'test', ${`evidence ${k}`}, 'warm')`);
  }
  const off = async (id: string, status: string) => {
    await db.execute(sql`INSERT INTO offenses (id, tenant_id, title, description, category, source, status, severity)
      VALUES (${id}, ${T}, ${id}, ${id}, 'test', 'tier-gate', ${status}, 'high')`);
  };
  await off(`${T}-off-open`, "open");
  await off(`${T}-off-inv`, "investigating");
  await off(`${T}-off-closed`, "closed");
  await db.execute(sql`INSERT INTO log_offense_mapping (log_id, offense_id) VALUES
    (${ids.open}, ${`${T}-off-open`}), (${ids.investigating}, ${`${T}-off-inv`}), (${ids.closed}, ${`${T}-off-closed`})`);

  await runTieringCycle();

  const left = (await rows(sql`SELECT id FROM security_logs WHERE tenant_id=${T}`)).map((r) => r.id).sort();
  ok(left.includes(ids.open) && left.includes(ids.investigating), `rows that are evidence of an open/investigating offense stay in PostgreSQL (left: ${JSON.stringify(left)})`);
  ok(!left.includes(ids.closed) && !left.includes(ids.plain), "a closed offense's row and an unmapped row are tiered out as before");
  const evidence = await storage.getLogsByOffense(`${T}-off-open`);
  ok(Array.isArray(evidence) && evidence.some((l: any) => l.id === ids.open), "getLogsByOffense still returns the open offense's evidence");
  ok((await rows(sql`SELECT 1 FROM log_offense_mapping WHERE offense_id=${`${T}-off-inv`}`)).length === 1, "…and the investigating offense keeps its mapping");

  const refs = await rows(sql`SELECT object_key, row_count FROM log_object_references WHERE tenant_id=${T}`);
  ok(refs.length === 1 && Number(refs[0].row_count) === 2, `one cold object of exactly the 2 tiered rows (${JSON.stringify(refs)})`);
  const exported = refs[0] ? gunzipSync(readFileSync(join(COLD, refs[0].object_key))).toString("utf8").split("\n").map((l) => JSON.parse(l).id).sort() : [];
  ok(JSON.stringify(exported) === JSON.stringify([ids.closed, ids.plain].sort()),
    `export and delete agree — the kept rows are not ALSO in the cold object (exported: ${JSON.stringify(exported)})`);

  // Close the offense: its evidence tiers out on the next cycle like any other row.
  await db.execute(sql`UPDATE offenses SET status='closed' WHERE id IN (${`${T}-off-open`}, ${`${T}-off-inv`})`);
  await runTieringCycle();
  const after = await rows(sql`SELECT id FROM security_logs WHERE tenant_id=${T}`);
  ok(after.length === 0, `once the offenses close, their rows tier out (${after.length} left)`);

  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  rmSync(COLD, { recursive: true, force: true });

  console.log(`\n=== tiering-keeps-open-offense-evidence: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ Warm→cold tiering keeps the evidence of a still-open offense in PostgreSQL.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
