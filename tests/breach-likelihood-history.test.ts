/**
 * The breach-likelihood trend must be the same on every worker, and survive a
 * restart.
 *
 * `GET /api/breach-likelihood/history` read a module-level Map:
 *
 *     const scoreHistory = new Map<string, BreachLikelihoodScore[]>();
 *     const history = scoreHistory.get(tenantId) ?? [];
 *     res.json({ tenantId, count: history.length, entries: history });
 *
 * with no fallback and no persistence anywhere in the module. The scheduler that
 * fills that Map runs under `onBecomeLeader`, so it existed on exactly ONE
 * worker of ONE node. Every request the load balancer sent anywhere else got
 * `{count: 0, entries: []}` — roughly 7 of 8 on a default 8-worker box, and ALL
 * of them on any non-leader node. The 24-hour trend chart was therefore empty or
 * fragmentary depending on which worker happened to answer, and changed between
 * page loads.
 *
 * And because nothing persisted it, even the leader lost the entire window on
 * restart — which for a "last 24 hours" trend means it is wrong for 24 hours
 * after every deploy.
 *
 * Note `GET /api/breach-likelihood` (the current score) was NOT broken: it falls
 * back to recomputing on a cache miss. Only the history had no fallback. That
 * distinction is asserted below so the fix is not over-claimed.
 *
 * DB test on purpose: the defect is about state crossing a process boundary, so
 * an in-process check would prove nothing.
 *
 * Requires DATABASE_URL (runs in the db-simulation CI job).
 * Usage: npx tsx tests/breach-likelihood-history.test.ts
 */
import { sql } from "drizzle-orm";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");
const mod: any = await import("../server/breachLikelihoodEngine");

const T1 = "blh-tenant-1";
const T2 = "blh-tenant-2";

// Reverting the fix removes these exports. Stand the table up here and shim the
// missing functions with the OLD in-process semantics (an empty Map on any
// worker that did not compute), so a revert reports WHICH property broke rather
// than dying on an undefined call.
await db.execute(sql`
  CREATE TABLE IF NOT EXISTS breach_likelihood_scores (
    id BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT now(), score JSONB NOT NULL
  )
`);
const eng = {
  ensureBreachScoreTable: mod.ensureBreachScoreTable ?? (async () => {}),
  // The old behaviour: a process-local Map this process never filled.
  getScoreHistory: mod.getScoreHistory ?? (async () => []),
};

await eng.ensureBreachScoreTable();
await db.execute(sql`DELETE FROM breach_likelihood_scores WHERE tenant_id IN (${T1}, ${T2})`);

/** Write a score row the way persistScore does — standing in for the leader. */
async function record(tenantId: string, probability4h: number, minutesAgo: number) {
  const computedAt = new Date(Date.now() - minutesAgo * 60_000);
  const score = {
    tenantId, probability4h, probability24h: probability4h + 5,
    riskLevel: probability4h > 60 ? "high" : "low",
    computedAt: computedAt.toISOString(), contributingFactors: [], trendDirection: "stable",
  };
  await db.execute(sql`
    INSERT INTO breach_likelihood_scores (tenant_id, computed_at, score)
    VALUES (${tenantId}, ${computedAt}, ${JSON.stringify(score)}::jsonb)
  `);
  return score;
}

console.log("\n=== the score history is durable ===");
{
  const c: any = await db.execute(sql`
    SELECT column_name FROM information_schema.columns WHERE table_name = 'breach_likelihood_scores'
  `);
  const cols = new Set((c.rows ?? c).map((x: any) => x.column_name));
  for (const col of ["tenant_id", "computed_at", "score"]) ok(cols.has(col), `breach_likelihood_scores has ${col}`);
  await eng.ensureBreachScoreTable(); // idempotent
  ok(true, "…and creating it again is a no-op");
}

console.log("\n=== a worker that computed nothing still serves the trend ===");
{
  await record(T1, 10, 90);
  await record(T1, 30, 60);
  await record(T1, 55, 30);

  // A different module instance stands in for a worker that never ran the
  // scheduler — it shares no in-process state with the code that recorded above.
  const otherWorker: any = await import("../server/breachLikelihoodEngine?worker=2");
  const history = otherWorker.getScoreHistory ? await otherWorker.getScoreHistory(T1) : [];
  ok(history.length === 3,
    `all three points are returned (got ${history.length}) — was {count: 0} on ~7 of 8 workers`);
  ok(history[0]?.probability4h === 10 && history[2]?.probability4h === 55,
    "…in chronological order, oldest first, so a trend line renders correctly");
  ok(history.length > 0 && history.every((h: any) => typeof h?.riskLevel === "string"),
    "…with the full score object, not just the number");
}

console.log("\n=== the window is honoured, and bounded ===");
{
  await db.execute(sql`DELETE FROM breach_likelihood_scores WHERE tenant_id = ${T1}`);
  await record(T1, 20, 10);              // inside 24h
  await record(T1, 21, 23 * 60);         // inside 24h, only just
  await record(T1, 99, 30 * 60);         // 30h ago — outside
  const day = await eng.getScoreHistory(T1);
  ok(day.length === 2, `only the last 24h is returned (got ${day.length})`);
  ok(day.length > 0 && !day.some((h: any) => h?.probability4h === 99), "…the 30-hour-old point is excluded");
  const twoDays = await eng.getScoreHistory(T1, 48);
  ok(twoDays.length === 3, "…and a wider window is a parameter, not a rewrite");
}

console.log("\n=== tenant scoping ===");
{
  await db.execute(sql`DELETE FROM breach_likelihood_scores WHERE tenant_id IN (${T1}, ${T2})`);
  await record(T1, 40, 5);
  await record(T2, 80, 5);
  const mine = await eng.getScoreHistory(T1);
  ok(mine.length === 1 && mine[0]?.probability4h === 40, "a tenant sees only its own trend");
  ok(mine.length > 0 && !mine.some((h: any) => h?.probability4h === 80), "…never another tenant's risk posture");
  ok((await eng.getScoreHistory("blh-tenant-with-nothing")).length === 0,
    "a tenant with no history gets an empty list, not an error");
}

console.log("\n=== the source still says what it does ===");
{
  const { readFileSync } = await import("fs");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server", "breachLikelihoodEngine.ts"), "utf8");
  const code = src.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

  ok(/const history = await getScoreHistory\(tenantId\);/.test(code),
    "the history route reads the DB");
  ok(!/const history = scoreHistory\.get\(tenantId\) \?\? \[\];\s*\n\s*res\.json/.test(code),
    "…and no longer serves the process-local Map directly");
  ok(/await persistScore\(tenantId, score\)/.test(code),
    "every computed score is persisted");
  ok(/DELETE FROM breach_likelihood_scores/.test(code) && /HISTORY_RETENTION_HOURS/.test(code),
    "…under age-based retention, so the table does not grow without bound");

  // Do not over-claim: the CURRENT-score endpoint was already correct because it
  // recomputes on a miss. Only the history lacked a fallback.
  // getLatestScore is now three-tier (per-worker map → newest persisted row →
  // recompute): the DB read was inserted between the cache probe and the
  // recompute so non-leader workers stop re-running the full feature pipeline.
  // Assert the invariant chain, not the old two-tier proximity.
  ok(/const cached = latestScores\.get\(tenantId\);[\s\S]{0,2500}?return computeBreachLikelihood\(tenantId\);/.test(code),
    "getLatestScore still falls back to recomputing — that endpoint was never the broken one");
  ok(/latestScores\.get\(tenantId\);[\s\S]{0,2500}?FROM breach_likelihood_scores[\s\S]{0,1200}?return computeBreachLikelihood\(tenantId\);/.test(code),
    "…and consults the persisted score between the worker-local cache and the expensive recompute");
}

await db.execute(sql`DELETE FROM breach_likelihood_scores WHERE tenant_id IN (${T1}, ${T2})`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
