/**
 * AI-pipeline isolation & accounting invariants (Lane C — budget/cache/output).
 *
 * Two properties the AI cost/answer layer must never lose:
 *
 *  1. AiCacheService keys every entry by (tenant, query, contextType, contextId,
 *     model). Two tenants asking the IDENTICAL question must get DISTINCT cache
 *     keys — otherwise tenant B is served tenant A's AI answer (cross-tenant
 *     leak). Same for distinct prompts and distinct models under one tenant
 *     (a collision there would serve a stale/wrong answer). This exercises the
 *     REAL AiCacheService against a hash-only store (mirroring ai_query_cache's
 *     GLOBALLY-UNIQUE query_hash), so the ONLY thing preventing a cross-tenant
 *     hit is the tenant being folded into the hash. Drop the tenant from the
 *     hash and property 1 fails.
 *
 *  2. aiTokenBudget is the monthly cost ceiling that gates every model call.
 *     recordUsage must accumulate exactly and per-tenant; isOverBudget must flip
 *     true at/over the limit and stay false for unlimited (limit 0) or a
 *     different tenant; raising the limit must clear the over state. This runs
 *     the REAL functions against live Postgres.
 *
 * Live-PG: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem
 * Usage:   DATABASE_URL=... npx tsx tests/ai-cache-budget-isolation.test.ts
 */
import crypto from "crypto";

// A real, high-entropy secret before any server module loads (literal "test" is
// rejected by the harness). Never a product credential — ephemeral per run.
process.env.SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET !== "test"
    ? process.env.SESSION_SECRET
    : crypto.randomBytes(32).toString("hex");
import { requireLiveDb } from "./_require-live-db";
// Wholly live: there is no source-pin half to run without a database. A
// placeholder URL here only turned "no database" into ECONNREFUSED; the
// contract is requireLiveDb — CI without one FAILS, a laptop is told it is a
// partial run, and this file exits before importing anything that connects.
if (!requireLiveDb("AI cache budget isolation")) process.exit(0);
// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so the assignment ran too late and this test
// died on its own import graph with "DATABASE_URL must be set" — it was never
// runnable as written and never wired into CI. Dynamic imports run in order.
const { AiCacheService } = await import("../server/aiCacheService");
const {
  isOverBudget,
  recordUsage,
  setMonthlyBudget,
  getBudgetStatus,
  currentPeriod,
} = await import("../server/aiTokenBudget");
const { db } = await import("../server/db");




import { sql } from "drizzle-orm";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── Property 1: AiCacheService key isolation ───────────────────────────────────
//
// Hash-only store: keyed by queryHash ALONE (mirrors ai_query_cache's UNIQUE
// query_hash). If AiCacheService ever stopped folding the tenant into the hash,
// tenant B's lookup would collide with tenant A's stored entry — a leak.
async function cacheKeyIsolation() {
  console.log("\n=== AiCacheService key isolation (cross-tenant / prompt / model) ===");

  const store = new Map<string, any>();
  const fakeStorage: any = {
    async getCachedAiQuery(queryHash: string, _tenantId?: string) {
      return store.get(queryHash) ?? null;
    },
    async createCachedAiQuery(cache: any) {
      // Emulate the DB's global UNIQUE(query_hash): last write wins on collision.
      const row = { id: crypto.randomUUID(), hitCount: 1, ...cache };
      store.set(cache.queryHash, row);
      return row;
    },
    async deleteCachedAiQuery(id: string) {
      for (const [k, v] of store) if (v.id === id) store.delete(k);
    },
    async updateCacheHit(_id: string) { /* no-op */ },
  };

  const svc = new AiCacheService(fakeStorage);
  const Q = "Analyze this offense for remediation recommendations.";
  const A = "tenant-A-secret-answer";

  // Tenant A caches its answer.
  await svc.cacheResponse(Q, A, "offense", "off-1", "gpt-4o", "tenant-A", "user-A", 10, 100, 0.01);
  ok(store.size === 1, "one entry stored for tenant A");

  // Tenant B asks the IDENTICAL question with the same context/model.
  const bHit = await svc.getCachedResponse(Q, "offense", "off-1", "gpt-4o", "tenant-B");
  ok(bHit === null, "tenant B gets a MISS for tenant A's identical query (no cross-tenant leak)");

  // Tenant A re-asks the identical question → hit with its own answer.
  const aHit = await svc.getCachedResponse(Q, "offense", "off-1", "gpt-4o", "tenant-A");
  ok(aHit != null && aHit.response === A, "tenant A gets a HIT for its own identical query");

  // Same tenant, DIFFERENT prompt → distinct key (miss), so no cross-prompt bleed.
  const diffPrompt = await svc.getCachedResponse(Q + " (containment)", "offense", "off-1", "gpt-4o", "tenant-A");
  ok(diffPrompt === null, "same tenant, different prompt → MISS (no cross-prompt collision)");

  // Same tenant/prompt, DIFFERENT model → distinct key (miss), so a stale prior
  // model's answer isn't served after a model switch.
  const diffModel = await svc.getCachedResponse(Q, "offense", "off-1", "claude-sonnet-4-6", "tenant-A");
  ok(diffModel === null, "same tenant/prompt, different model → MISS (no stale-model hit)");

  // Same tenant/prompt/model, DIFFERENT context id → distinct key (miss).
  const diffCtx = await svc.getCachedResponse(Q, "offense", "off-2", "gpt-4o", "tenant-A");
  ok(diffCtx === null, "same tenant/prompt/model, different contextId → MISS");
}

// ── Property 2: token-budget accounting & over-cap denial ──────────────────────
async function budgetAccounting() {
  console.log("\n=== aiTokenBudget accounting & over-cap enforcement (live PG) ===");

  const period = currentPeriod();
  const tA = `test-budget-A-${crypto.randomBytes(4).toString("hex")}`;
  const tB = `test-budget-B-${crypto.randomBytes(4).toString("hex")}`;

  try {
    // Clean slate for these ephemeral tenants.
    await db.execute(sql`DELETE FROM ai_token_usage WHERE tenant_id IN (${tA}, ${tB})`).catch(() => {});
    await db.execute(sql`DELETE FROM ai_token_budget WHERE tenant_id IN (${tA}, ${tB})`).catch(() => {});

    // No limit set → never over budget, regardless of usage.
    await recordUsage(tA, 5000);
    ok((await isOverBudget(tA)) === false, "unlimited tenant (no limit set) is never over budget");
    let st = await getBudgetStatus(tA);
    ok(st.used === 5000, `usage accumulated exactly (used=${st.used}, expected 5000)`);

    // Set a 10k limit; 5k used so far → under.
    await setMonthlyBudget(tA, 10000);
    ok((await isOverBudget(tA)) === false, "5000/10000 used → under budget");

    // Add 4999 → 9999/10000 → still under (strict: over only at >= limit).
    await recordUsage(tA, 4999);
    st = await getBudgetStatus(tA);
    ok(st.used === 9999, `accumulation is exact across calls (used=${st.used}, expected 9999)`);
    ok((await isOverBudget(tA)) === false, "9999/10000 → still under budget");

    // Cross the cap: +1 → 10000/10000 → over (used >= limit).
    await recordUsage(tA, 1);
    ok((await isOverBudget(tA)) === true, "10000/10000 → OVER budget (call must be denied)");

    // A DIFFERENT tenant with no usage/limit is unaffected by tenant A's overage.
    ok((await isOverBudget(tB)) === false, "a different tenant is NOT over budget (per-tenant isolation)");

    // Raising the limit clears the over state.
    await setMonthlyBudget(tA, 20000);
    ok((await isOverBudget(tA)) === false, "raising the limit to 20000 clears the over-budget state");
    st = await getBudgetStatus(tA);
    ok(st.limit === 20000 && st.used === 10000 && st.remaining === 10000,
      `status reflects raised limit (limit=${st.limit} used=${st.used} remaining=${st.remaining})`);

    // Usage was recorded against the current period only.
    const r: any = await db.execute(
      sql`SELECT total_tokens FROM ai_token_usage WHERE tenant_id = ${tA} AND period = ${period}`,
    );
    ok(Number((r.rows ?? [])[0]?.total_tokens) === 10000, "usage is booked to the current period bucket");
  } finally {
    await db.execute(sql`DELETE FROM ai_token_usage WHERE tenant_id IN (${tA}, ${tB})`).catch(() => {});
    await db.execute(sql`DELETE FROM ai_token_budget WHERE tenant_id IN (${tA}, ${tB})`).catch(() => {});
  }
}

(async () => {
  await cacheKeyIsolation();
  await budgetAccounting();
  console.log(`\n=== ai-cache-budget-isolation: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("AI cache is tenant/prompt/model-isolated; token budget accounts exactly and denies at cap.");
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
