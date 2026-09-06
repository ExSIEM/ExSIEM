/**
 * createBladeOffense must not fork duplicate BLADE offenses under concurrency.
 *
 * `createBladeOffense(anomaly, triage, tenantId, alertId?)` (server/uebaEngine.ts)
 * is a check-then-act find-or-create with NO transaction and NO advisory lock:
 *
 *     const existing = await db.execute(SELECT id FROM offenses
 *       WHERE tenant_id=X AND source='blade_engine' AND title=T
 *         AND status IN ('open','investigating') AND last_updated >= NOW()-24h);
 *     if (existing.rows.length) { ...reuse... return; }
 *     await db.insert(offenses).values({ title: T, source: 'blade_engine', ... });
 *
 * The UEBA engine runs a 5-minute cycle on the cluster LEADER, but the leader
 * gate has an acknowledged split-brain window (server/index.ts): during a
 * leader handoff / flap a demoted ex-leader and the newly-elected leader BOTH
 * run the UEBA cycle, and overlapping anomaly batches surface the same
 * behavior → the same offense title. Both cycles SELECT no offense and both
 * INSERT: two duplicate BLADE offenses for one behavior. There is NO unique
 * index on offenses(title) to stop it — this is the exact sibling of the
 * realtimePipeline offense find-or-create race that was already guarded.
 *
 * Fix: serialize the find-or-create per (tenant, title) with a transaction +
 * pg_advisory_xact_lock, re-checking existence inside the lock, so exactly one
 * concurrent caller creates the offense. Different titles still parallelize.
 *
 * DB-dependent (real Postgres). Run:
 *   DATABASE_URL=... npx tsx tests/blade-offense-find-or-create-race.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "dev-secret-exsiem-fix-loop";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { tenants, offenses, users } from "@shared/schema";
import { createBladeOffense } from "../server/uebaEngine";
import { eq, and, sql } from "drizzle-orm";
import { randomUUID } from "crypto";

// BLADE offenses are authored by the "system" actor (offenses.created_by FK →
// users.id). Ensure that row exists so the INSERT is not rejected by the FK.
async function ensureSystemUser() {
  await db.insert(users)
    .values({ id: "system", email: "system@exsiem.local", role: "admin" } as any)
    .onConflictDoNothing();
}

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function seedTenant(): Promise<string> {
  const tenantId = randomUUID();
  await db.insert(tenants).values({ id: tenantId, name: "blade-race-t", contactEmail: "r@r.io" });
  return tenantId;
}

/**
 * Delete a test tenant and everything hanging off it.
 *
 * This used to delete `offenses` then `tenants`, which throws: creating an
 * offense through the BLADE path also writes a CASE, its ACTIVITY rows and SOAR
 * PLAYBOOKS, each carrying a tenant_id foreign key. Teardown failed on
 * `case_activities_tenant_id_fkey` and took the whole file down AFTER every
 * assertion had already passed — so the file read as a failure while the
 * behaviour it guards was fine, and it is not wired into CI, so nothing said so.
 *
 * Naming the child tables by hand is what failed; the list grows. Referencing
 * tables are discovered live from pg_constraint instead — the same approach
 * tools/cleanup-test-tenants.cjs documents and for the same reason. Looping
 * until stable handles FK chains BETWEEN those children (case_activities → cases).
 *
 * A leaked tenant is not inert: seedOutOfBoxRules() tops every tenant in the
 * table up to the full out-of-box pack on each boot, so leaks multiply
 * correlation_rules and slow the engine.
 */
async function cleanup(tenantId: string) {
  const rows: any = await db.execute(sql`
    SELECT DISTINCT c.conrelid::regclass::text AS child
    FROM pg_constraint c
    WHERE c.contype = 'f' AND c.confrelid = 'tenants'::regclass`);
  const children: string[] = ((rows as any).rows ?? rows).map((r: any) => r.child);

  // Children can reference each other, so a single pass can still hit an FK.
  // Repeat until a full pass deletes cleanly, then remove the tenant itself.
  for (let pass = 0; pass < 5; pass++) {
    let blocked = false;
    for (const child of children) {
      try {
        await db.execute(sql.raw(`DELETE FROM ${child} WHERE tenant_id = '${tenantId.replace(/'/g, "''")}'`));
      } catch { blocked = true; }
    }
    if (!blocked) break;
  }
  await db.delete(tenants).where(eq(tenants.id, tenantId));
}

function anomalyFor(entityId: string) {
  // No relatedLogIds → skips the cross-engine shared-log attach and evidence
  // mapping, isolating the title-based find-or-create that races.
  return {
    detectorName: "impossible_travel",
    entityId,
    severity: "critical" as const,
    mitreTactic: "TA0001",
    mitreTechniqueId: "T1078",
    mitreTechniqueName: "Valid Accounts",
    baselineDeviation: 4.2,
    description: "Behavioral anomaly for concurrency test",
    relatedLogIds: [],
  };
}

async function run() {
  console.log("createBladeOffense find-or-create concurrency");
  await ensureSystemUser();
  const N = 12;
  const ITER = 5;
  let raceFree = true;
  for (let it = 0; it < ITER; it++) {
    const tenantId = await seedTenant();
    const entityId = `user-${randomUUID().slice(0, 8)}`;
    // Every concurrent call resolves to the SAME offense title.
    const title = `BLADE: impossible travel — ${entityId}`;
    try {
      await Promise.all(
        Array.from({ length: N }, () =>
          createBladeOffense(anomalyFor(entityId), null, tenantId).catch(() => {}),
        ),
      );
      const rows = await db
        .select({ id: offenses.id })
        .from(offenses)
        .where(and(eq(offenses.tenantId, tenantId), eq(offenses.title, title)));
      if (rows.length !== 1) {
        raceFree = false;
        console.log(`    iter ${it}: ${rows.length} BLADE offenses for one behavior (expected 1)`);
      }
    } finally {
      await cleanup(tenantId);
    }
  }
  ok(raceFree, `${N} concurrent createBladeOffense x ${ITER} iters -> exactly one offense per (tenant,title)`);

  // Independent behaviors (distinct titles) must still each create their offense —
  // the per-(tenant,title) lock must not serialize unrelated anomalies away.
  {
    const tenantId = await seedTenant();
    try {
      const ids = Array.from({ length: 6 }, () => `user-${randomUUID().slice(0, 8)}`);
      await Promise.all(ids.map((eid) => createBladeOffense(anomalyFor(eid), null, tenantId).catch(() => {})));
      const rows = await db.select({ id: offenses.id }).from(offenses).where(eq(offenses.tenantId, tenantId));
      ok(rows.length === 6, `6 distinct behaviors -> 6 offenses (independent titles still parallelize), got ${rows.length}`);
    } finally {
      await cleanup(tenantId);
    }
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

run().catch((e) => { console.error(e); process.exit(1); });
