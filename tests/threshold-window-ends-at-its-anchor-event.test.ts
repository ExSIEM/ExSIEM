/** ExSIEM — release regression test. */
/**
 * A threshold window ends at the event that anchors it. The streaming engine
 * (server/thresholdCounters.ts) summed every bucket from the window's start
 * with NO upper bound, so a late or replayed event counted everything stamped
 * after it too: two events stamped 09:50/09:51 arriving after live
 * 10:00–10:03 traffic fired a "5 in 5 minutes" rule that no real 5-minute
 * window supports. The recount path (evtEnd) and the backtest
 * (simulateFirings in server/ruleEvaluator.ts) never did.
 *
 * Driven through the REAL pipeline (correlateDrainedRows → recordThresholdHit
 * → flush → alert row) against the database, and every case is compared with
 * simulateFirings over the same events in event-time order — the firings a
 * real window supports:
 *
 *   1. count rule: live 10:00–10:03 (4 events), then late 09:50/09:51 → no alert
 *   2. distinct rule: a member seen at 10:02 and again late at 09:51 still
 *      counts for the 09:51 window (threshold_members keeps one row per
 *      member per bucket, not the member's latest bucket) → alert
 *   3. distinct rule: members seen only after the late event's window do not
 *      count for it → no alert
 *   4. a late burst and a live event in ONE flush: each event-time bucket is
 *      checked as its own window, so the late burst still fires, and its
 *      evidence carries no event from after its anchor
 *   5. threshold_members' key includes the bucket (an old-shape table is widened at start)
 *
 * Shown to fail: dropping `AND b.bucket <= u.we` fires case 1; dropping
 * `AND m.bucket <= u.we` fires case 3; storing a member's latest bucket only
 * (the old GREATEST upsert) loses case 2; one check per key per flush loses case 4.
 *
 * Needs DATABASE_URL.
 */
import { randomUUID } from "node:crypto";
import { eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.THRESHOLD_FLUSH_MS = process.env.THRESHOLD_FLUSH_MS ?? "100";
process.env.INGEST_QUEUE_MODE = "off";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}

if (!requireLiveDb("the threshold window upper bound")) {
  console.log("threshold-window-ends-at-its-anchor-event: NOT VERIFIED (no database)");
  process.exit(1);
}

const { db, pool } = await import("../server/db");
const { tenants, correlationRules, alerts } = await import("../shared/schema");
const pipeline = await import("../server/realtimePipeline");
const engine = await import("../server/thresholdCounters");
const { compileRuleBody, simulateFirings } = await import("../server/ruleEvaluator");

const TENANT = "threshold-anchor-test";
const RUN = randomUUID().slice(0, 8);
const WINDOW_MIN = 5;

await db.insert(tenants).values({ id: TENANT, name: "threshold anchor test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));

const countBody = {
  name: `Anchor count rule ${RUN}`, description: "5 matching events from one source IP in 5 minutes", isEnabled: true, ruleType: "threshold",
  conditions: [{ field: "message", operator: "contains", value: `ANCHOR-COUNT-${RUN}` }],
  ruleLogic: { threshold: 5, groupBy: "sourceIp" }, timeWindowMinutes: WINDOW_MIN, outputSeverity: "high",
};
const distinctBody = {
  name: `Anchor distinct rule ${RUN}`, description: "3 distinct users from one source IP in 5 minutes", isEnabled: true, ruleType: "threshold",
  conditions: [{ field: "message", operator: "contains", value: `ANCHOR-DISTINCT-${RUN}` }],
  ruleLogic: { threshold: 3, groupBy: "sourceIp", uniqueField: "user" }, timeWindowMinutes: WINDOW_MIN, outputSeverity: "medium",
};
await db.insert(correlationRules).values({ tenantId: TENANT, ...countBody } as any);
await db.insert(correlationRules).values({ tenantId: TENANT, ...distinctBody } as any);

await pipeline.ensureRulesLoaded(30_000);
engine.startThresholdCounters(pipeline.thresholdEngineHooks());
await engine.ensureThresholdCounterTables();
for (const t of ["threshold_buckets", "threshold_members", "threshold_fired"]) await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]);

// "09:50" is 40 minutes ago, aligned 1 s into a 10 s bucket; T(m) is 09:50 + m minutes.
const BASE = Math.floor((Date.now() - 40 * 60_000) / 10_000) * 10_000 + 1_000;
const T = (min: number) => BASE + min * 60_000;

function row(message: string, sourceIp: string, atMs: number, user = "ops") {
  return { id: randomUUID(), tenant_id: TENANT, timestamp: new Date(atMs), source: "anchor-test", level: "warn", category: "auth", message, source_ip: sourceIp, user, raw_payload: {} };
}
async function feed(rows: any[]): Promise<void> {
  await pipeline.correlateDrainedRows(rows);
  await engine.flushThresholdCounters();
}
async function alertsFor(ruleName: string, ip: string): Promise<Array<{ sourceLogIds: string[] }>> {
  const r = await pool.query(`SELECT a.source_log_ids FROM alerts a WHERE a.tenant_id = $1 AND a.title LIKE $2 AND a::text LIKE $3`, [TENANT, `%${ruleName}%`, `%${ip}%`]);
  return r.rows.map((x: any) => ({ sourceLogIds: x.source_log_ids ?? [] }));
}
/** The firings real windows support: simulateFirings over the same events in event-time order. */
function realWindowFirings(body: any, rows: any[]): number {
  const compiled = compileRuleBody({ ...body, id: "sim", tenantId: TENANT } as any) as any;
  const asc = [...rows].sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime())
    .map((r) => ({ id: r.id, tenantId: TENANT, timestamp: r.timestamp, message: r.message, sourceIp: r.source_ip, user: r.user }) as any);
  return simulateFirings(compiled, asc).length;
}

console.log("\n── 1. count rule: late 09:50/09:51 after live 10:00–10:03 ──");
{
  const ip = "198.51.100.61";
  const live = [10, 11, 12, 13].map((m) => row(`fail ANCHOR-COUNT-${RUN} live ${m}`, ip, T(m)));
  const late = [0, 1].map((m) => row(`fail ANCHOR-COUNT-${RUN} late ${m}`, ip, T(m)));
  await feed(live);
  await feed(late);
  const expected = realWindowFirings(countBody, [...live, ...late]);
  const got = (await alertsFor(countBody.name, ip)).length;
  ok(expected === 0, `simulateFirings: no 5-minute window holds 5 events (${expected} firings)`);
  ok(got === expected, `the streaming engine agrees: ${got} alert(s) — the late pair's window does not count the 4 events after it`);
}

console.log("\n── 2. distinct rule: a member seen at 10:02 and again at 09:51 counts for the 09:51 window ──");
{
  const ip = "198.51.100.62";
  const live = [row(`login ANCHOR-DISTINCT-${RUN} live`, ip, T(12), "u1")];
  const late = [row(`login ANCHOR-DISTINCT-${RUN} a`, ip, T(0), "u2"), row(`login ANCHOR-DISTINCT-${RUN} b`, ip, T(1), "u3"), row(`login ANCHOR-DISTINCT-${RUN} c`, ip, T(1) + 2_000, "u1")];
  await feed(live);
  await feed(late);
  const expected = realWindowFirings(distinctBody, [...live, ...late]);
  const got = (await alertsFor(distinctBody.name, ip)).length;
  ok(expected === 1, `simulateFirings: the 09:46–09:51 window holds u1, u2, u3 (${expected} firing)`);
  ok(got === expected, `the streaming engine agrees: ${got} alert(s)`);
  const rows = await pool.query(`SELECT count(*)::int AS n FROM threshold_members WHERE tenant_id = $1 AND group_key = $2 AND member = 'u1'`, [TENANT, ip]);
  ok(Number(rows.rows[0].n) === 2, `u1 is kept once per bucket it was seen in (${rows.rows[0].n} rows), not only at its latest`);
}

console.log("\n── 3. distinct rule: members seen only after the late event do not count for its window ──");
{
  const ip = "198.51.100.63";
  const live = [row(`login ANCHOR-DISTINCT-${RUN} l1`, ip, T(12), "u1"), row(`login ANCHOR-DISTINCT-${RUN} l2`, ip, T(13), "u2")];
  const late = [row(`login ANCHOR-DISTINCT-${RUN} late`, ip, T(1), "u3")];
  await feed(live);
  await feed(late);
  const expected = realWindowFirings(distinctBody, [...live, ...late]);
  const got = (await alertsFor(distinctBody.name, ip)).length;
  ok(expected === 0, `simulateFirings: no window holds 3 distinct users (${expected} firings)`);
  ok(got === expected, `the streaming engine agrees: ${got} alert(s)`);
}

console.log("\n── 4. a late burst and a live event in ONE flush ──");
{
  const ip = "198.51.100.64";
  const liveRow = row(`fail ANCHOR-COUNT-${RUN} live`, ip, T(13));
  const burst = [0, 1, 2, 3, 4].map((i) => row(`fail ANCHOR-COUNT-${RUN} burst ${i}`, ip, T(0) + i * 1_000));
  await feed([...burst, liveRow]);
  const expected = realWindowFirings(countBody, [...burst, liveRow]);
  const a = await alertsFor(countBody.name, ip);
  ok(expected === 1, `simulateFirings: the 09:50 burst is 5 in one window (${expected} firing)`);
  ok(a.length === expected, `the streaming engine agrees: ${a.length} alert(s) — the burst's bucket is checked as its own window`);
  const ev = new Set(a[0]?.sourceLogIds ?? []);
  ok(burst.every((r) => ev.has(r.id)) && !ev.has(liveRow.id), `the evidence is the burst (${ev.size} ids) and not the 10:03 event after its anchor`);
}

console.log("\n── 5. threshold_members is keyed per bucket ──");
{
  const pk = await pool.query(`SELECT i.indnatts::int AS n FROM pg_index i WHERE i.indrelid = to_regclass('threshold_members') AND i.indisprimary`);
  ok(Number(pk.rows[0]?.n) === 5, `threshold_members' primary key has 5 columns, bucket included (${pk.rows[0]?.n})`);
}

engine.stopThresholdCounters();
await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
for (const t of ["threshold_buckets", "threshold_members", "threshold_fired"]) await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]);
await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${TENANT}`).catch(() => undefined);
console.log(`\n${failed ? "❌" : "✅"} threshold-window-ends-at-its-anchor-event: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
