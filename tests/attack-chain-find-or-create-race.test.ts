/**
 * Attack-chain find-or-create must not fork duplicate chains under concurrency.
 *
 * `analyzeAttackChains(tenantId)` (server/attackChainPredictor.ts) does a classic
 * check-then-act with NO transaction and NO advisory lock:
 *
 *     const [existing] = await db.select()...   // SELECT active chain sharing an alert
 *     if (existing) { await db.update(...) }      // merge + UPDATE
 *     else          { await db.insert(...) }      // INSERT a brand-new chain (randomUUID)
 *
 * This function is reachable BOTH from the 5-minute background scheduler AND on
 * demand via `POST /api/attack-chains/analyze` (requireAnalyst). Two concurrent
 * triggers for the same tenant — two analysts, a double-click, or a manual run
 * racing the scheduler — both fetch the same alerts, both find NO existing chain,
 * and both take the else branch: two duplicate "active" chains for one intrusion.
 * (When a chain already exists, both read the same row and both UPDATE — a lost
 * update that erases one merge's alertIds/tactics.) No unique constraint stops it.
 *
 * The sibling engine causalityEngine.ts already guards the identical pattern with
 * `pg_advisory_xact_lock(hashtext(tenantId || ':' || chainName))` inside a
 * transaction; attackChainPredictor was never given the same protection.
 *
 * Fix: serialize the find-or-create per (tenant, sourceIp-group) with a
 * transaction + pg_advisory_xact_lock so exactly one concurrent caller creates or
 * merges a chain for a given entity.
 *
 * DB-dependent (real Postgres). Run:
 *   DATABASE_URL=... npx tsx tests/attack-chain-find-or-create-race.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "dev-secret-exsiem-fix-loop";
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { alerts, tenants } from "@shared/schema";
import { attackChains, analyzeAttackChains, ensureAttackChainsTable } from "../server/attackChainPredictor";
import { eq, and } from "drizzle-orm";
import { randomUUID } from "crypto";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function seedTenant(): Promise<string> {
  const tenantId = randomUUID();
  await db.insert(tenants).values({ id: tenantId, name: "race-t", contactEmail: "r@r.io" });
  const ip = "203.0.113.77";
  const now = new Date();
  // 3 alerts, same sourceIp + same hour bucket, distinct MITRE tactics -> one group,
  // >=2 alerts, non-empty observedTactics: satisfies analyzeAttackChains' filters.
  const techs = [["T1595"], ["T1190"], ["T1059"]];
  for (let i = 0; i < techs.length; i++) {
    await db.insert(alerts).values({
      id: randomUUID(),
      tenantId,
      title: `Recon then exploit ${i}`,
      severity: "high",
      category: "intrusion",
      status: "new",
      mitreTechniqueIds: techs[i],
      iocs: { ips: [ip] },
      createdAt: now,
      updatedAt: now,
    } as any);
  }
  return tenantId;
}

async function cleanup(tenantId: string) {
  await db.delete(attackChains).where(eq(attackChains.tenantId, tenantId));
  await db.delete(tenants).where(eq(tenants.id, tenantId));
}

async function run() {
  console.log("attack-chain find-or-create concurrency");
  await ensureAttackChainsTable();
  const N = 12;
  let raceFree = true;
  // Several iterations: interleaving is nondeterministic, so one clean pass is not
  // proof. The unguarded code forks a duplicate on the large majority of runs.
  const ITER = 5;
  for (let it = 0; it < ITER; it++) {
    const tenantId = await seedTenant();
    try {
      await Promise.all(
        Array.from({ length: N }, () =>
          analyzeAttackChains(tenantId).catch(() => {}),
        ),
      );
      const chains = await db
        .select()
        .from(attackChains)
        .where(and(eq(attackChains.tenantId, tenantId), eq(attackChains.status, "active")));
      if (chains.length !== 1) {
        raceFree = false;
        console.log(`    iter ${it}: ${chains.length} active chains (expected 1)`);
      }
    } finally {
      await cleanup(tenantId);
    }
  }
  ok(raceFree, `${N} concurrent analyses x ${ITER} iters -> exactly one active chain per tenant (no fork)`);

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

run().catch((e) => { console.error(e); process.exit(1); });
