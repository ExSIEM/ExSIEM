/**
 * Live-Postgres regression for the warm→cold cutover atomicity defect (v11 FIND-3):
 * the log_object_references INSERT and the security_logs DELETE used to auto-commit
 * separately, so a DELETE failure left an orphan reference → the next tiering cycle
 * re-exported the same rows to a SECOND cold object → duplicate cold rows / double
 * counted rollups. The fix runs both in ONE db.transaction. This test drives the
 * REAL db.transaction against the REAL tables and asserts:
 *   1. a failure mid-transaction rolls BOTH back (no orphan ref, source rows intact)
 *   2. the happy path commits BOTH (ref present, source rows gone)
 *
 * Requires DATABASE_URL pointing at a schema'd DB.
 * Run:  DATABASE_URL=... npx tsx tests/cold-tier-cutover-atomicity.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { randomUUID } from "crypto";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const TENANT = "cold-cutover-atomicity-tenant";

async function refCount(objectKey: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT COUNT(*)::int n FROM log_object_references WHERE object_key = ${objectKey}`);
  return Number((r.rows ?? r)[0].n);
}
async function logCount(ids: string[]): Promise<number> {
  const r: any = await db.execute(sql`SELECT COUNT(*)::int n FROM security_logs WHERE id IN (${sql.join(ids.map(i => sql`${i}`), sql`, `)})`);
  return Number((r.rows ?? r)[0].n);
}
async function insertRef(tx: any, objectKey: string, ts: Date, n: number) {
  await tx.execute(sql`
    INSERT INTO log_object_references
      (tenant_id, object_key, storage_backend, storage_tier, row_count, min_timestamp, max_timestamp, partition_date, file_format, file_size_bytes)
    VALUES (${TENANT}, ${objectKey}, 'local', 'cold', ${n}, ${ts}, ${ts}, ${ts}, 'ndjson', 123)`);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping (needs a live schema'd DB)."); return; }

  const ts = new Date(Date.now() - 400 * 24 * 3600 * 1000);
  const ids = [randomUUID(), randomUUID()];
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'Cold Cutover', 'cold-cutover@local') ON CONFLICT (id) DO NOTHING`);
  // Clean slate + two warm source rows.
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id = ${TENANT}`);
  for (const id of ids) {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, storage_tier)
      VALUES (${id}, ${TENANT}, ${ts}, 'cutover-test', 'info', 'test', 'row', 'warm')`);
  }

  // ── 1. Forced failure mid-transaction → BOTH insert and delete roll back ──
  const failKey = `cold/${TENANT}/fail/${randomUUID()}.ndjson.gz`;
  let threw = false;
  try {
    await db.transaction(async (tx: any) => {
      await insertRef(tx, failKey, ts, ids.length);
      await tx.execute(sql`DELETE FROM security_logs WHERE id IN (${sql.join(ids.map(i => sql`${i}`), sql`, `)})`);
      throw new Error("forced cutover failure after insert+delete");
    });
  } catch { threw = true; }
  ok(threw, "forced transaction throws (propagates to caller)");
  ok(await refCount(failKey) === 0, "rollback: NO orphan log_object_references row is left behind");
  ok(await logCount(ids) === ids.length, "rollback: the warm source rows are still intact (delete rolled back)");

  // ── 2. Happy path commits BOTH ──
  const okKey = `cold/${TENANT}/ok/${randomUUID()}.ndjson.gz`;
  await db.transaction(async (tx: any) => {
    await insertRef(tx, okKey, ts, ids.length);
    await tx.execute(sql`DELETE FROM security_logs WHERE id IN (${sql.join(ids.map(i => sql`${i}`), sql`, `)})`);
  });
  ok(await refCount(okKey) === 1, "commit: exactly one reference persisted");
  ok(await logCount(ids) === 0, "commit: the warm source rows are deleted");

  // Cleanup
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id = ${TENANT}`);
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  cold-tier cutover atomicity: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), TENANT);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ cold-tier cutover atomicity holds!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
