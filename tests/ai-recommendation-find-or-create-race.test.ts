/**
 * generateRecommendations must not fork duplicate improvement recommendations
 * under concurrency.
 *
 * `upsertRecommendation(...)` (server/aiFeedbackService.ts) is a find-or-create
 * dedup: only insert a pending recommendation for a (tenant, type, taskType,
 * model) combo if one doesn't already exist. It was a check-then-act with NO
 * transaction and NO advisory lock:
 *
 *     const existing = await db.select(... ai_improvement_recommendations
 *       WHERE tenant=X AND type=T AND task_type=K AND model IS NULL
 *         AND status IN ('pending','approved'));
 *     if (existing.length) return;
 *     await db.insert(ai_improvement_recommendations).values({...});
 *
 * submitFeedback() fires generateRecommendations(tenantId) UN-AWAITED, so two
 * analysts POSTing feedback for the same tenant concurrently (or one analyst
 * double-submitting, or a retry) run generateRecommendations concurrently. Both
 * evaluate the same aggregate, both SELECT no existing recommendation for the
 * combo, and both INSERT: duplicate pending recommendations for one signal.
 * There is NO unique index on ai_improvement_recommendations (only a PK on id)
 * to stop it.
 *
 * Fix: serialize the find-or-create per-combo with a transaction +
 * pg_advisory_xact_lock(hashtext(key)), re-checking existence inside the lock,
 * so exactly one concurrent caller creates the recommendation. Distinct combos
 * still parallelize.
 *
 * DB-dependent (real Postgres). Run:
 *   DATABASE_URL=... SESSION_SECRET=<hi-entropy> npx tsx tests/ai-recommendation-find-or-create-race.test.ts
 */
process.env.SESSION_SECRET =
  process.env.SESSION_SECRET ||
  _randomBytes(48).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import {
  tenants,
  aiInferenceEvents,
  aiFeedbackEvents,
  aiImprovementRecommendations,
} from "@shared/schema";
import { generateRecommendations } from "../server/aiFeedbackService";
import { eq } from "drizzle-orm";
import { randomUUID } from "crypto";


// `require` is not defined in an ES module: this line threw at import time, so
// this suite had never actually run once.
import { randomBytes as _randomBytes } from "node:crypto";
let passed = 0,
  failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) {
    passed++;
    console.log(`  ✓ ${msg}`);
  } else {
    failed++;
    console.log(`  ✗ FAIL: ${msg}`);
  }
}

async function seedTenant(): Promise<string> {
  const tenantId = randomUUID();
  await db
    .insert(tenants)
    .values({ id: tenantId, name: "ai-rec-race-t", contactEmail: "r@r.io" });
  return tenantId;
}

async function cleanup(tenantId: string) {
  await db
    .delete(aiImprovementRecommendations)
    .where(eq(aiImprovementRecommendations.tenantId, tenantId));
  await db
    .delete(aiFeedbackEvents)
    .where(eq(aiFeedbackEvents.tenantId, tenantId));
  await db
    .delete(aiInferenceEvents)
    .where(eq(aiInferenceEvents.tenantId, tenantId));
  await db.delete(tenants).where(eq(tenants.id, tenantId));
}

// Seed enough (inference, feedback) rows to trip exactly ONE detector:
// checkHighIncorrectRate — >30% 'incorrect' for a (taskType, selectedModel)
// combo with >=10 feedback events. rating='incorrect' and falsePositive/
// falseNegative=false keep the OTHER detectors from firing, so the tenant
// should end with exactly one recommendation combo.
async function seedSignal(tenantId: string) {
  const taskType = "threat_analysis_high";
  const model = "small-model-v1";
  const COUNT = 12;
  for (let i = 0; i < COUNT; i++) {
    const [ev] = await db
      .insert(aiInferenceEvents)
      .values({
        tenantId,
        taskType,
        selectedModel: model,
        escalated: false,
        valid: true,
      } as any)
      .returning();
    await db.insert(aiFeedbackEvents).values({
      inferenceEventId: ev.id,
      tenantId,
      analystId: `analyst-${i}`,
      rating: "incorrect",
      falsePositive: false,
      falseNegative: false,
    } as any);
  }
}

async function run() {
  console.log("generateRecommendations find-or-create concurrency");
  const N = 12;
  const ITER = 5;
  let raceFree = true;
  let sawSignal = true;

  for (let it = 0; it < ITER; it++) {
    const tenantId = await seedTenant();
    try {
      await seedSignal(tenantId);
      // Concurrent, un-awaited generateRecommendations firings (the real
      // submitFeedback fire-and-forget path) all evaluate the same aggregate.
      await Promise.all(
        Array.from({ length: N }, () =>
          generateRecommendations(tenantId).catch(() => {}),
        ),
      );
      const rows = await db
        .select({ id: aiImprovementRecommendations.id })
        .from(aiImprovementRecommendations)
        .where(eq(aiImprovementRecommendations.tenantId, tenantId));
      if (rows.length < 1) sawSignal = false;
      if (rows.length !== 1) {
        raceFree = false;
        console.log(
          `    iter ${it}: ${rows.length} recommendations for one signal (expected 1)`,
        );
      }
    } finally {
      await cleanup(tenantId);
    }
  }

  ok(
    sawSignal,
    "the seeded signal produced a recommendation (detector actually fired)",
  );
  ok(
    raceFree,
    `${N} concurrent generateRecommendations x ${ITER} iters -> exactly one recommendation per combo`,
  );

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}

run().catch((e) => {
  console.error(e);
  process.exit(1);
});
