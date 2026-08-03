/**
 * SOC-gamification all-time-metrics TOCTOU regression (needs a real Postgres).
 *
 * getOrCreateAllTimeRecord() used a check-then-insert (SELECT … if-missing INSERT)
 * with NO unique key and NO ON CONFLICT. Under concurrency — two parallel
 * POST /api/soc-metrics/record calls for the same analyst (the bulk-triage UI, or
 * two cluster workers) — both callers saw "no row" and both INSERTed, producing
 * DUPLICATE all-time rows. That fragmented the analyst's score across the copies and
 * defeated the /record handler's SELECT … FOR UPDATE (which locks whichever
 * duplicate id it happened to read, so the two writers never serialize).
 *
 * Fix: a unique index on (tenant_id, user_id, period_type) [+ (tenant,user,achievement)
 * for achievements], getOrCreate now inserts ON CONFLICT DO NOTHING then re-selects,
 * and ensureTables() consolidates any pre-existing duplicates before adding the index.
 *
 * This test drives the REAL exported functions against a live DB:
 *   - 25 concurrent getOrCreateAllTimeRecord() → exactly ONE row, all callers agree on id.
 *   - the unique indexes exist and a raw duplicate INSERT is rejected.
 *   - the dedup SQL collapses pre-existing duplicates to the most-progressed row.
 *   - the achievement award ON CONFLICT keeps one row per (tenant,user,achievement).
 * Reproduces on revert: without the index the concurrent path yields >1 row (assertion
 * fails); with the index but the old bare insert the loser throws a unique violation.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/soc-gamification-metrics-race.test.ts
 */
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (a real DB)."); process.exit(2); }
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = _randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { randomUUID } from "crypto";


// `require` is not defined in an ES module: this line threw at import time, so
// this suite had never actually run once.
import { randomBytes as _randomBytes } from "node:crypto";
let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; console.log("  ❌", m); } };

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const gam = await import("../server/socGamificationRoutes");

  await gam.ensureTables(); // creates tables + dedup + the unique indexes

  const T = "gam-race-tenant-" + randomUUID().slice(0, 8);
  const U = "gam-race-user-" + randomUUID().slice(0, 8);
  await db.execute(sql`
    INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${"Gam Race Test"}, ${"gam@test.local"})
    ON CONFLICT (id) DO NOTHING
  `);

  async function cleanup() {
    await db.execute(sql`DELETE FROM soc_achievements WHERE tenant_id = ${T}`).catch(() => {});
    await db.execute(sql`DELETE FROM soc_analyst_metrics WHERE tenant_id = ${T}`).catch(() => {});
    await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`).catch(() => {});
  }
  const countRows = async (): Promise<number> => {
    const r: any = await db.execute(sql`
      SELECT COUNT(*)::int AS n FROM soc_analyst_metrics
      WHERE tenant_id = ${T} AND user_id = ${U} AND period_type = 'all_time'
    `);
    return Number((r.rows ?? r)[0].n);
  };

  try {
    // ── 1. Concurrency: 25 parallel getOrCreate → exactly ONE row ──────────────
    const N = 25;
    const results = await Promise.all(Array.from({ length: N }, () => gam.getOrCreateAllTimeRecord(U, T)));
    const ids = new Set(results.map((r: any) => r?.id));
    ok((await countRows()) === 1, `${N} concurrent getOrCreateAllTimeRecord() created exactly ONE all-time row`);
    ok(ids.size === 1 && !ids.has(undefined), `all ${N} callers converged on the same canonical row id`);

    // ── 2. The unique indexes exist and enforce ────────────────────────────────
    const idx: any = await db.execute(sql`
      SELECT indexname FROM pg_indexes
      WHERE indexname IN ('soc_analyst_metrics_tenant_user_period_uniq','soc_achievements_tenant_user_achievement_uniq')
    `);
    const idxNames = new Set((idx.rows ?? idx).map((r: any) => r.indexname));
    ok(idxNames.has("soc_analyst_metrics_tenant_user_period_uniq"), "unique index on soc_analyst_metrics (tenant,user,period) exists");
    ok(idxNames.has("soc_achievements_tenant_user_achievement_uniq"), "unique index on soc_achievements (tenant,user,achievement) exists");

    let rawDupRejected = false;
    try {
      await db.execute(sql`
        INSERT INTO soc_analyst_metrics (id, tenant_id, user_id, period_start, period_end, period_type)
        VALUES (${randomUUID()}, ${T}, ${U}, now(), now(), 'all_time')
      `);
    } catch { rawDupRejected = true; }
    ok(rawDupRejected, "a raw duplicate INSERT (no ON CONFLICT) is rejected by the unique index");

    // ── 3. The dedup SQL collapses pre-existing duplicates to the top row ──────
    // Simulate the pre-fix corrupt state: drop the index, insert 3 duplicate rows
    // with different scores, run the exact ensureTables dedup, assert one survives.
    await db.execute(sql`DROP INDEX IF EXISTS soc_analyst_metrics_tenant_user_period_uniq`);
    await db.execute(sql`DELETE FROM soc_analyst_metrics WHERE tenant_id = ${T}`);
    for (const score of [10, 99, 42]) {
      await db.execute(sql`
        INSERT INTO soc_analyst_metrics (id, tenant_id, user_id, period_start, period_end, period_type, score, updated_at)
        VALUES (${randomUUID()}, ${T}, ${U}, now(), now(), 'all_time', ${score}, now())
      `);
    }
    ok((await countRows()) === 3, "seeded 3 pre-existing duplicate all-time rows (simulating the pre-fix corruption)");
    await gam.ensureTables(); // runs the dedup + re-creates the unique index
    ok((await countRows()) === 1, "ensureTables() dedup collapsed the duplicates to a single row");
    const survivor: any = await db.execute(sql`
      SELECT score FROM soc_analyst_metrics WHERE tenant_id = ${T} AND user_id = ${U} AND period_type = 'all_time'
    `);
    ok(Number((survivor.rows ?? survivor)[0].score) === 99, "dedup kept the most-progressed row (highest score = 99)");

    // ── 4. Achievement award ON CONFLICT keeps one row per (tenant,user,badge) ──
    for (let i = 0; i < 3; i++) {
      await db.insert(gam.socAchievements).values({
        id: randomUUID(), tenantId: T, userId: U,
        achievementId: "first_blood", achievementName: "First Blood", description: "d", iconEmoji: "🩸",
      } as any).onConflictDoNothing({
        target: [gam.socAchievements.tenantId, gam.socAchievements.userId, gam.socAchievements.achievementId],
      });
    }
    const ach: any = await db.execute(sql`
      SELECT COUNT(*)::int AS n FROM soc_achievements WHERE tenant_id = ${T} AND user_id = ${U} AND achievement_id = 'first_blood'
    `);
    ok(Number((ach.rows ?? ach)[0].n) === 1, "3 repeat awards of the same achievement persist exactly ONE row");
  } finally {
    await cleanup();
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  SOC-gamification metrics-race guard: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ getOrCreateAllTimeRecord is race-safe — one canonical all-time row per analyst.");
  process.exit(0); // imported server modules keep pools/timers open; exit explicitly
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
