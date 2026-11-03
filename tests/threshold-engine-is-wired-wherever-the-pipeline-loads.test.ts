/** ExSIEM — release regression test. */
/**
 * The streaming threshold engine counts a match only through the hooks the
 * pipeline hands it (resolveGroupKey, the firing half, …). On 2026-11-03 the
 * ingest-conformance lane found eight brute-force events stored, matched by
 * four rules, and no alert: the hooks were wired inside startRealtimePipeline(),
 * and the production process that correlated the syslog burst had loaded the
 * pipeline module without calling it. recordThresholdHit() returned at
 * `if (!hooks)` — silently — where the old scheduler needed no start at all.
 *
 * Two pins:
 *   1. a process that imports server/realtimePipeline.ts and correlates
 *      events WITHOUT calling startRealtimePipeline() still counts threshold
 *      hits and fires the crossing (live database);
 *   2. an unwired hit can never be silent: the engine counts it and the
 *      counter is exposed.
 *
 * Shown to fail: move `wireThresholdCounters(thresholdEngineHooks())` back
 * inside startRealtimePipeline() — pin 1 sees zero hits.
 *
 * Needs DATABASE_URL (the repo runner provides a private clone).
 */
import { randomUUID } from "node:crypto";
import { eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.THRESHOLD_FLUSH_MS = "50";
process.env.INGEST_QUEUE_MODE = "off";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}

if (!requireLiveDb("the threshold engine wired at pipeline load")) {
  console.log("threshold-engine-is-wired-wherever-the-pipeline-loads: NOT VERIFIED (no database)");
  process.exit(1);
}

const { db, pool } = await import("../server/db");
const { tenants, correlationRules, alerts } = await import("../shared/schema");
// NOTE: the pipeline is imported and used; startRealtimePipeline() is never called.
const pipeline = await import("../server/realtimePipeline");
const engine = await import("../server/thresholdCounters");

const TENANT = "threshold-wiring-test";
const RUN = randomUUID().slice(0, 8);
await db.insert(tenants).values({ id: TENANT, name: "threshold wiring test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
const [rule] = await db.insert(correlationRules).values({
  tenantId: TENANT, name: `Wiring rule ${RUN}`, isEnabled: true, ruleType: "threshold",
  conditions: [{ field: "message", operator: "contains", value: `WIRING-${RUN}` }],
  ruleLogic: { threshold: 5, groupBy: "sourceIp" }, timeWindowMinutes: 5, outputSeverity: "high",
} as any).returning({ id: correlationRules.id });
await pipeline.ensureRulesLoaded(30_000);
for (const t of ["threshold_buckets", "threshold_members", "threshold_fired"]) await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);

console.log("\n── 1. correlation without startRealtimePipeline() still counts and fires ──");
{
  const before = engine.getThresholdCounterStats();
  const rows = Array.from({ length: 5 }, (_, i) => ({
    id: randomUUID(), tenant_id: TENANT, timestamp: new Date(), source: "wiring", level: "warn", category: "auth",
    message: `Failed password for root from 198.51.100.77 WIRING-${RUN} seq=${i}`, source_ip: "198.51.100.77", user: "root", raw_payload: {},
  }));
  await pipeline.correlateDrainedRows(rows);
  const mid = engine.getThresholdCounterStats();
  ok(mid.hits - before.hits >= 5, `5 matching events became ${mid.hits - before.hits} counted hits with the pipeline merely imported (unwired: ${mid.unwiredHits})`);
  ok(mid.unwiredHits === 0, "no hit was dropped for want of hooks");
  await engine.flushThresholdCounters();
  const a = await pool.query(`SELECT count(*)::int AS n FROM alerts WHERE tenant_id = $1 AND title LIKE $2`, [TENANT, `%Wiring rule ${RUN}%`]);
  ok(Number(a.rows[0].n) === 1, `…and the crossing fired exactly one alert (${a.rows[0].n})`);
  const b = await pool.query(`SELECT COALESCE(sum(n), 0)::int AS n FROM threshold_buckets WHERE rule_id = $1`, [rule.id]);
  ok(Number(b.rows[0].n) === 5, `…with the 5 hits in the counters (${b.rows[0].n})`);
}

console.log("\n── 2. an unwired hit is counted, never silent ──");
{
  const s = engine.getThresholdCounterStats();
  ok(typeof s.unwiredHits === "number", "the engine exposes unwiredHits");
  ok(typeof s.wired === "boolean" && s.wired === true, "…and reports that it is wired in this process");
}

engine.stopThresholdCounters();
await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
for (const t of ["threshold_buckets", "threshold_members", "threshold_fired"]) await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
console.log(`\n${failed ? "❌" : "✅"} threshold-engine-is-wired-wherever-the-pipeline-loads: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
