/**
 * Live-Postgres regression for a storage_tier=NULL accounting blind-spot in
 * getStorageTierStats (server/storageTieringEngine.ts) — the SAME NULL-invisibility
 * class as the original CRITICAL storage_tier lifecycle bug, resurfacing in the
 * cost/size accounting path the storage dashboard reports.
 *
 * The whole lifecycle treats a NULL storage_tier as HOT: the schema default is
 * 'hot', ingest (COPY + unnest, server/storage.ts) writes 'hot' explicitly, and
 * transitionHotToWarm moves rows WHERE storage_tier = 'hot' OR storage_tier IS NULL.
 * But getStorageTierStats counted the hot tier with `= 'hot'` only, so a NULL-tier
 * row (legacy/batch residue the engine deliberately defends against) was counted in
 * NEITHER hot nor warm — invisible in the dashboard's tier stats, under-reporting hot
 * volume and skewing any capacity/cost projection built on those counts.
 *
 * This drives the REAL getStorageTierStats against the REAL table and asserts the
 * NULL-tier row is counted as hot. Fails when the fix is reverted to `= 'hot'`.
 *
 * Requires DATABASE_URL pointing at a schema'd DB.
 * Run:  DATABASE_URL=... npx tsx tests/storage-tier-stats-null-accounting.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { randomUUID } from "crypto";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { getStorageTierStats } from "../server/storageTieringEngine";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) { passed++; console.log("  ✓ " + msg); } else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const TENANT = "tier-stats-null-accounting-tenant";

async function seed(id: string, tier: string | null, ageHours: number) {
  const ts = new Date(Date.now() - ageHours * 3600 * 1000);
  if (tier === null) {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, storage_tier)
      VALUES (${id}, ${TENANT}, ${ts}, 'null-acct', 'info', 'test', 'row', NULL)`);
  } else {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, storage_tier)
      VALUES (${id}, ${TENANT}, ${ts}, 'null-acct', 'info', 'test', 'row', ${tier})`);
  }
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping (needs a live schema'd DB)."); return; }

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'Null Acct', 'null-acct@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);

  // 2 explicit hot, 1 warm, 3 NULL-tier (semantically hot). No cold/frozen refs.
  await seed(randomUUID(), "hot", 1);
  await seed(randomUUID(), "hot", 2);
  await seed(randomUUID(), "warm", 100);
  await seed(randomUUID(), null, 1);
  await seed(randomUUID(), null, 3);
  await seed(randomUUID(), null, 5);

  const stats = await getStorageTierStats(TENANT);
  console.log("  stats:", JSON.stringify({ hot: stats.hot.count, warm: stats.warm.count }));

  const totalPg = Number((await db.execute(sql`SELECT count(*)::int n FROM security_logs WHERE tenant_id = ${TENANT}`) as any).rows?.[0]?.n
    ?? (await db.execute(sql`SELECT count(*)::int n FROM security_logs WHERE tenant_id = ${TENANT}`) as any)[0]?.n);

  // The core assertion: NULL-tier rows are counted as hot (3 NULL + 2 hot = 5).
  ok(stats.hot.count === 5, `hot count includes NULL-tier rows (expected 5 hot: 2 explicit + 3 NULL, got ${stats.hot.count})`);
  ok(stats.warm.count === 1, `warm count is exactly the warm row (got ${stats.warm.count})`);
  // No PG row is invisible: every security_logs row lands in hot or warm.
  ok(stats.hot.count + stats.warm.count === 6, `every PG row is accounted (hot+warm = 6, got ${stats.hot.count + stats.warm.count})`);
  ok(stats.hot.count + stats.warm.count === totalPg, `stats hot+warm equals actual PG row count (${totalPg})`);

  // Cleanup
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);

  console.log(`\n${passed} passed, ${failed} failed`);
  if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), TENANT);
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
