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

import { db } from "../server/db";
import { tenants, offenses } from "@shared/schema";
import { cases, autoCreateCaseForOffense } from "../server/caseRoutes";
import { eq, sql } from "drizzle-orm";
import { randomUUID } from "crypto";

async function ensureCasesTable() {
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS cases (
      id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id VARCHAR REFERENCES tenants(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'open',
      priority TEXT NOT NULL DEFAULT 'medium',
      severity TEXT NOT NULL DEFAULT 'medium',
      category TEXT,
      disposition TEXT,
      assigned_to VARCHAR,
      offense_id VARCHAR REFERENCES offenses(id),
      tags JSONB DEFAULT '[]',
      sla_deadline TIMESTAMP,
      sla_breached BOOLEAN DEFAULT false,
      resolution_notes TEXT,
      closed_at TIMESTAMP,
      closed_by VARCHAR,
      evidence_count INTEGER DEFAULT 0,
      activity_count INTEGER DEFAULT 0,
      created_by VARCHAR,
      created_at TIMESTAMP DEFAULT NOW(),
      updated_at TIMESTAMP DEFAULT NOW()
    )
  `);
}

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
  await ensureCasesTable();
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
