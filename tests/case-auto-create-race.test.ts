/**
 * autoCreateCaseForOffense must not fork duplicate cases under concurrency.
 *
 * `autoCreateCaseForOffense(offenseId, tenantId, severity)` (server/caseRoutes.ts)
 * is a classic check-then-act with NO transaction and NO advisory lock:
 *
 *     const existing = await db.select().from(cases).where(offenseId = X).limit(1);
 *     if (existing.length) return;           // already have a case
 *     await db.insert(cases).values({...});   // else INSERT a brand-new case
 *
 * It is fired (best-effort, un-awaited) from BOTH the offense-create route and the
 * offense-PATCH escalation route (server/routes.ts). Two concurrent escalations of
 * the same offense to high/critical — two analysts, a double-click, a client retry,
 * or create racing an immediate escalate — both SELECT no existing case and both
 * take the INSERT branch: two duplicate cases for one offense. There is NO unique
 * index on cases.offense_id to stop it.
 *
 * Fix: serialize the find-or-create per (tenant, offense) with a transaction +
 * pg_advisory_xact_lock, re-checking existence inside the lock, so exactly one
 * concurrent caller creates the case.
 *
 * DB-dependent (real Postgres). Run:
 *   DATABASE_URL=... npx tsx tests/case-auto-create-race.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "dev-secret-exsiem-fix-loop";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("autoCreateCaseForOffense concurrency")) process.exit(0);
// Dynamic, after the guard: a static import is hoisted above it and this file
// died on "DATABASE_URL must be set" before the guard could ever run.
const { db } = await import("../server/db");
const { tenants, offenses } = await import("@shared/schema");
const { cases, autoCreateCaseForOffense } = await import("../server/caseRoutes");
const { eq, sql } = await import("drizzle-orm");
import { randomUUID } from "crypto";

// NOTE: this test used to CREATE TABLE IF NOT EXISTS cases itself before calling
// autoCreateCaseForOffense — which hid, in the one live test of that function,
// that nothing in the product created the table on a fresh install. The
// product owns that now (ensureCaseTables); see
// tests/case-tables-created-before-first-offense.test.ts.

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function seed(): Promise<{ tenantId: string; offenseId: string }> {
  const tenantId = randomUUID();
  const offenseId = randomUUID();
  await db.insert(tenants).values({ id: tenantId, name: "case-race-t", contactEmail: "r@r.io" });
  await db.insert(offenses).values({
    id: offenseId,
    tenantId,
    title: "Critical intrusion",
    description: "seed offense",
    severity: "critical",
    status: "open",
    category: "intrusion",
    source: "test",
  } as any);
  return { tenantId, offenseId };
}

async function cleanup(tenantId: string, offenseId: string) {
  await db.delete(cases).where(eq(cases.offenseId, offenseId));
  await db.delete(offenses).where(eq(offenses.tenantId, tenantId));
  await db.delete(tenants).where(eq(tenants.id, tenantId));
}

async function run() {
  console.log("auto-create-case-for-offense concurrency");
  const N = 12;
  const ITER = 5;
  let raceFree = true;
  for (let it = 0; it < ITER; it++) {
    const { tenantId, offenseId } = await seed();
    try {
      await Promise.all(
        Array.from({ length: N }, () =>
          autoCreateCaseForOffense(offenseId, tenantId, "critical").catch(() => {}),
        ),
      );
      const rows = await db.select({ id: cases.id }).from(cases).where(eq(cases.offenseId, offenseId));
      if (rows.length !== 1) {
        raceFree = false;
        console.log(`    iter ${it}: ${rows.length} cases for one offense (expected 1)`);
      }
    } finally {
      await cleanup(tenantId, offenseId);
    }
  }
  ok(raceFree, `${N} concurrent auto-creations x ${ITER} iters -> exactly one case per offense (no fork)`);

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

run().catch((e) => { console.error(e); process.exit(1); });
