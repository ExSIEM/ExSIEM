/**
 * Two ways rows quietly fell out of the storage lifecycle and nothing said so.
 *
 * 1. ORPHAN LOGS (tenant_id IS NULL)
 *    security_logs.tenant_id is nullable, and EVERY stage of the lifecycle is
 *    keyed by tenant: runTieringCycle iterates `SELECT id FROM tenants` and each
 *    transition filters `WHERE tenant_id = $1`; the retention engine does the
 *    same. A NULL-tenant row therefore matched no tenant's iteration — never
 *    moved hot→warm, never exported to cold, never purged, and never returned by
 *    a tenant-scoped search. Measured against a live cluster before the fix:
 *    with a 1h-hot/1d-warm policy and three full cycles, an identical
 *    tenant-owned row left PostgreSQL while the NULL-tenant twin was still
 *    sitting in the hot tier. Immortal and invisible — it holds uncompressed
 *    hot-tier storage for the life of the install and appears in no query that
 *    would reveal it. Same NULL-invisibility class the engine already handles
 *    for storage_tier; tenant_id was never given the same treatment.
 *
 * 2. SILENT TENANT-CAP TRUNCATION
 *    The cycle fetched tenants with a bare `.limit(5000)`. server/sweepCoverage.ts
 *    exists precisely for this failure — its header quotes this call site — and
 *    the retention engine was converted to takeCapped while the tiering engine
 *    was missed. Tiering is the ONLY thing that moves logs out of the hot tier
 *    and (past warm) out of PostgreSQL, so a tenant past the cap does not just
 *    miss a housekeeping pass: its hot tier grows without bound, silently.
 *
 * Requires DATABASE_URL pointing at a schema'd DB.
 * Run:  DATABASE_URL=... npx tsx tests/orphan-logs-and-tiering-sweep-coverage.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
// MUST precede the storageTieringEngine import: TENANT_SWEEP_CAP is resolved at
// module load, so setting this later would leave the engine on the 5000 default
// and the cap half of this test could never provoke a gap. 100 is the floor the
// engine clamps to, which keeps the number of probe tenants manageable.
const CAP = 100;
process.env.RETENTION_TENANT_CAP = String(CAP);

import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { runTieringCycle } from "../server/storageTieringEngine";
import { getSweepCoverageGaps, _resetSweepCoverage } from "../server/sweepCoverage";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}
async function q(s: any) { const r: any = await db.execute(s); return (r.rows ?? r); }

const OWNER = "orphan-probe-tenant";
const ORPHAN_ID = "orphan-null-tenant-row";
const OWNED_ID = "orphan-owned-twin-row";

async function main() {
  if (!process.env.DATABASE_URL) {
    console.log("WARN  DATABASE_URL not set — skipping (needs a live schema'd DB).");
    return;
  }

  // ── 1. Orphan rows re-enter the lifecycle ─────────────────────────────────
  console.log("\n=== orphan (tenant_id IS NULL) logs ===");
  await q(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${OWNER},'Orphan','o@local') ON CONFLICT (id) DO NOTHING`);
  await q(sql`DELETE FROM security_logs WHERE id IN (${ORPHAN_ID},${OWNED_ID})`);
  await q(sql`DELETE FROM retention_policies WHERE tenant_id=${OWNER}`);

  // Two identical rows, 400 days old — one owned, one orphaned.
  const OLD = new Date(Date.now() - 400 * 24 * 3600 * 1000);
  for (const [id, tenant] of [[ORPHAN_ID, null], [OWNED_ID, OWNER]] as const) {
    await q(sql`
      INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,created_at)
      VALUES (${id},${OLD},'probe','info','lifecycle probe','test',${tenant},'hot',${OLD})`);
  }
  await q(sql`
    INSERT INTO retention_policies (tenant_id,name,hot_retention_hours,warm_retention_days,cold_retention_days,frozen_retention_days)
    VALUES (${OWNER},'orphan-probe',1,1,3650,0)`);

  const before = await q(sql`SELECT count(*)::int n FROM security_logs WHERE tenant_id IS NULL AND id=${ORPHAN_ID}`);
  ok(Number((before as any[])[0].n) === 1, "seeded a NULL-tenant row");

  for (let i = 0; i < 3; i++) await runTieringCycle();

  const stuck = await q(sql`SELECT id FROM security_logs WHERE id IN (${ORPHAN_ID},${OWNED_ID})`);
  const stuckIds = (stuck as any[]).map(r => r.id);
  ok(!stuckIds.includes(OWNED_ID), "the tenant-owned row left the hot tier (control)");
  ok(
    !stuckIds.includes(ORPHAN_ID),
    `the orphan row ALSO left the hot tier — it is no longer immortal (still present: ${JSON.stringify(stuckIds)})`,
  );
  const orphansLeft = await q(sql`SELECT count(*)::int n FROM security_logs WHERE tenant_id IS NULL`);
  ok(Number((orphansLeft as any[])[0].n) === 0, "no security_logs row is left without a tenant");

  // Adoption must target the DEFAULT tenant specifically, never "whichever
  // tenant came first". The tenant list the cycle works from is capped, so on a
  // fleet past the cap the default may be absent from it — and falling back to
  // an arbitrary entry would move unattributed logs into a real CUSTOMER's
  // tenant, where that customer would then see them. An unowned row is a
  // storage-and-visibility bug; a row adopted into someone else's tenant is a
  // tenant-isolation breach, which is strictly worse. Probed with a YOUNG orphan
  // so adoption can be observed on its own, without the row tiering out of PG in
  // the same cycle and taking the evidence with it.
  const YOUNG_ID = "orphan-young-row";
  await q(sql`DELETE FROM security_logs WHERE id=${YOUNG_ID}`);
  await q(sql`
    INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,created_at)
    VALUES (${YOUNG_ID},NOW(),'probe','info','young orphan','test',NULL,'hot',NOW())`);
  await runTieringCycle();
  const [younger] = (await q(sql`SELECT tenant_id FROM security_logs WHERE id=${YOUNG_ID}`)) as any[];
  ok(younger?.tenant_id === "default", `the orphan was adopted into "default" (got ${JSON.stringify(younger?.tenant_id)})`);
  ok(younger?.tenant_id !== OWNER, "the orphan was NOT adopted into the unrelated probe tenant");
  await q(sql`DELETE FROM security_logs WHERE id=${YOUNG_ID}`);

  // ── 2. The tenant sweep reports its own truncation ────────────────────────
  console.log("\n=== tiering tenant-cap coverage signal ===");
  const existing = Number((await q(sql`SELECT count(*)::int n FROM tenants`) as any[])[0].n);
  const need = CAP + 5 - existing;
  const made: string[] = [];
  for (let i = 0; i < Math.max(0, need); i++) {
    const id = `sweep-cap-probe-${i}`;
    made.push(id);
    await q(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${id},${"cap" + i},'c@local') ON CONFLICT (id) DO NOTHING`);
  }
  const total = Number((await q(sql`SELECT count(*)::int n FROM tenants`) as any[])[0].n);
  ok(total > CAP, `tenant count (${total}) exceeds the cap under test (${CAP})`);

  _resetSweepCoverage();
  await runTieringCycle();
  const gaps = getSweepCoverageGaps();
  const tieringGap = gaps.find(g => g.sweep === "tiering:tenants");
  ok(
    !!tieringGap,
    `the tiering sweep reported a coverage gap instead of truncating silently (gaps: ${JSON.stringify(gaps.map(g => g.sweep))})`,
  );

  // Cleanup
  for (const id of made) await q(sql`DELETE FROM tenants WHERE id=${id}`);
  await q(sql`DELETE FROM security_logs WHERE id IN (${ORPHAN_ID},${OWNED_ID})`);
  await q(sql`DELETE FROM retention_policies WHERE tenant_id=${OWNER}`);
  await q(sql`DELETE FROM log_object_references WHERE tenant_id=${OWNER}`);
  await q(sql`DELETE FROM tenants WHERE id=${OWNER}`);


  console.log(`\n${passed} passed, ${failed} failed`);
  if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
