/** ExSIEM — release regression test. */
/**
 * The streaming threshold engine (server/thresholdCounters.ts) evaluates
 * threshold rules from event-time bucket counters in PostgreSQL instead of a
 * per-key waiter that re-reads security_logs. This file drives the REAL
 * pipeline path — correlateDrainedRows → processFlushBatch → recordThresholdHit
 * → flush → fireThresholdGroup → an alert row — against a live database and
 * pins the semantics the recount had:
 *
 *   1. a count rule fires on the Nth matching event in the window, once;
 *      the alert carries the contributing log ids; more events inside the
 *      window do not fire again (cooldown)
 *   2. a uniqueField rule counts DISTINCT members, not events
 *   3. a burst of many distinct group keys — the traffic that filled the
 *      waiter cap on 2026-11-01 — fires every key, with nothing lost or
 *      deferred, from one flush
 *   4. hits recorded by ANOTHER PROCESS against the same database count
 *      toward the same key (a cluster's nodes share one count)
 *   5. the retention sweep removes buckets older than every loaded window
 *
 * Shown to fail: run with THRESHOLD_ENGINE=waiters — the recount path never
 * counts events that are not in security_logs, and under
 * THRESHOLD_WAITERS_PER_TENANT_MAX=10 THRESHOLD_DEFERRED_MAX=0 the burst is
 * refused outright (droppedTotal > 0).
 *
 * Needs DATABASE_URL (the repo runner provides a private clone).
 */
import { randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { eq, sql } from "drizzle-orm";
import { requireLiveDb } from "./_require-live-db";

process.env.THRESHOLD_FLUSH_MS = process.env.THRESHOLD_FLUSH_MS ?? "100";
process.env.INGEST_QUEUE_MODE = "off";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

if (!requireLiveDb("the streaming threshold engine")) {
  console.log("streaming-threshold-engine: NOT VERIFIED (no database)");
  process.exit(1);
}

const { db, pool } = await import("../server/db");
const { tenants, correlationRules, alerts } = await import("../shared/schema");
const pipeline = await import("../server/realtimePipeline");
const engine = await import("../server/thresholdCounters");

const TENANT = "streaming-threshold-test";
const RUN = randomUUID().slice(0, 8);
const WINDOW_MIN = 5;
const WINDOW_MS = WINDOW_MIN * 60_000;

await db.insert(tenants).values({ id: TENANT, name: "streaming threshold test", slug: TENANT, contactEmail: "test@example.com" } as any).onConflictDoNothing();
await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));

const [ruleA] = await db.insert(correlationRules).values({
  tenantId: TENANT, name: `Streaming count rule ${RUN}`, description: "5 matching events from one source IP in 5 minutes",
  isEnabled: true, ruleType: "threshold",
  conditions: [{ field: "message", operator: "contains", value: `STREAM-COUNT-${RUN}` }],
  ruleLogic: { threshold: 5, groupBy: "sourceIp" },
  timeWindowMinutes: WINDOW_MIN, outputSeverity: "high",
} as any).returning({ id: correlationRules.id });
const [ruleB] = await db.insert(correlationRules).values({
  tenantId: TENANT, name: `Streaming distinct rule ${RUN}`, description: "3 distinct users from one source IP in 5 minutes",
  isEnabled: true, ruleType: "threshold",
  conditions: [{ field: "message", operator: "contains", value: `STREAM-DISTINCT-${RUN}` }],
  ruleLogic: { threshold: 3, groupBy: "sourceIp", uniqueField: "user" },
  timeWindowMinutes: WINDOW_MIN, outputSeverity: "medium",
} as any).returning({ id: correlationRules.id });

await pipeline.ensureRulesLoaded(30_000);
engine.startThresholdCounters(pipeline.thresholdEngineHooks());
await engine.ensureThresholdCounterTables();
for (const t of ["threshold_buckets", "threshold_members", "threshold_fired"]) {
  await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]);
}

function row(message: string, sourceIp: string, user = "ops", atMs = Date.now()) {
  return {
    id: randomUUID(), tenant_id: TENANT, timestamp: new Date(atMs), source: "stream-test", level: "warn", category: "auth",
    message, source_ip: sourceIp, user, raw_payload: {},
  };
}
async function feed(rows: any[]): Promise<void> {
  for (let i = 0; i < rows.length; i += 1000) await pipeline.correlateDrainedRows(rows.slice(i, i + 1000));
  await engine.flushThresholdCounters();
}
async function alertsFor(ruleName: string): Promise<Array<{ id: string; sourceLogIds: string[] | null }>> {
  const r = await pool.query(`SELECT id, source_log_ids FROM alerts WHERE tenant_id = $1 AND title LIKE $2`, [TENANT, `%${ruleName}%`]);
  return r.rows.map((x: any) => ({ id: x.id, sourceLogIds: x.source_log_ids }));
}

console.log("\n── 0. the rules are loaded and the engine is on ──");
{
  const probe = { tenantId: TENANT, message: `x STREAM-COUNT-${RUN} x`, sourceIp: "10.1.1.1", timestamp: new Date() } as any;
  ok(pipeline._fullScanMatchIds(probe).has(ruleA.id), "the count rule compiled and matches its literal");
  ok(engine.streamingThresholdsEnabled(), `THRESHOLD_ENGINE is streaming (${engine.THRESHOLD_ENGINE})`);
  ok(engine.getThresholdCounterStats().tablesReady, "the counter tables exist (created under the DDL lock at start)");
}

console.log("\n── 1. a count rule fires on the Nth event, once, with its contributing ids ──");
{
  const ip = "198.51.100.10";
  const ids: string[] = [];
  const four = Array.from({ length: 4 }, (_, i) => { const r = row(`auth failure STREAM-COUNT-${RUN} seq=${i}`, ip); ids.push(r.id); return r; });
  await feed(four);
  ok((await alertsFor(`Streaming count rule ${RUN}`)).length === 0, "4 of 5 matching events: no alert");
  const fifth = row(`auth failure STREAM-COUNT-${RUN} seq=4`, ip); ids.push(fifth.id);
  await feed([fifth]);
  const a1 = await alertsFor(`Streaming count rule ${RUN}`);
  ok(a1.length === 1, `the 5th event fires exactly one alert (${a1.length})`);
  const got = new Set(a1[0]?.sourceLogIds ?? []);
  ok(ids.every((id) => got.has(id)), `…carrying all 5 contributing log ids (${got.size} stored)`);
  await feed([row(`auth failure STREAM-COUNT-${RUN} seq=5`, ip), row(`auth failure STREAM-COUNT-${RUN} seq=6`, ip)]);
  ok((await alertsFor(`Streaming count rule ${RUN}`)).length === 1, "two more events inside the window do not fire again (cluster-wide cooldown)");
  const other = await alertsFor(`Streaming distinct rule ${RUN}`);
  ok(other.length === 0, "the distinct rule, whose literal never appeared, did not fire");
  const st = engine.getThresholdCounterStats();
  ok(st.flushErrors === 0 && st.lostTotal === 0, `no flush error and nothing lost (${st.flushes} flushes, ${st.checks} checks)`);
}

console.log("\n── 2. a uniqueField rule counts distinct members ──");
{
  const ip = "198.51.100.20";
  await feed([0, 1, 2].map((i) => row(`login STREAM-DISTINCT-${RUN} n=${i}`, ip, "same-user")));
  ok((await alertsFor(`Streaming distinct rule ${RUN}`)).length === 0, "3 events from ONE user: no alert (threshold is 3 distinct users)");
  await feed([row(`login STREAM-DISTINCT-${RUN} n=3`, ip, "second-user")]);
  ok((await alertsFor(`Streaming distinct rule ${RUN}`)).length === 0, "2 distinct users: no alert");
  await feed([row(`login STREAM-DISTINCT-${RUN} n=4`, ip, "third-user")]);
  ok((await alertsFor(`Streaming distinct rule ${RUN}`)).length === 1, "the 3rd distinct user fires the alert");
}

console.log("\n── 3. a burst of many distinct keys fires every key, nothing lost ──");
{
  const KEYS = 600;
  const rows: any[] = [];
  for (let k = 0; k < KEYS; k++) {
    const ip = `10.9.${Math.floor(k / 250)}.${k % 250}`;
    for (let i = 0; i < 5; i++) rows.push(row(`burst STREAM-COUNT-${RUN} k=${k} i=${i}`, ip));
  }
  const before = (await alertsFor(`Streaming count rule ${RUN}`)).length;
  const t0 = Date.now();
  await feed(rows);
  const elapsed = Date.now() - t0;
  const after = (await alertsFor(`Streaming count rule ${RUN}`)).length;
  ok(after - before === KEYS, `${KEYS} keys × 5 events in one burst → ${after - before} new alerts in ${elapsed} ms`);
  const st = engine.getThresholdCounterStats();
  const sched = pipeline.getThresholdSchedulerStats();
  ok(st.lostTotal === 0 && st.flushErrors === 0, `the engine lost nothing (lost ${st.lostTotal}, flush errors ${st.flushErrors})`);
  ok(sched.droppedTotal === 0 && sched.deferredTotal === 0, `the waiter scheduler saw none of it (dropped ${sched.droppedTotal}, deferred ${sched.deferredTotal})`);
}

console.log("\n── 4. hits from another process count toward the same key ──");
{
  const ip = "203.0.113.9";
  const here = dirname(fileURLToPath(import.meta.url));
  // tsx's real entry file, resolved through the package — NOT node_modules/.bin/tsx.
  // Under pnpm that .bin entry is a POSIX shell shim, and `node <shim>` dies on its
  // first line of shell ("SyntaxError: missing ) after argument list"), so this
  // section crashed before the child ever touched the database. Same fix as
  // tests/egress-proxy.test.ts; the package entry is the same file on npm and pnpm.
  const tsxCli = createRequire(import.meta.url).resolve("tsx/cli");
  const out = execFileSync(process.execPath, [tsxCli, join(here, "fixtures", "streaming-threshold-child.ts"), ruleA.id, TENANT, ip, "3", "5", String(WINDOW_MS)],
    { env: process.env, encoding: "utf8", timeout: 120_000 }).trim().split("\n").pop() ?? "{}";
  const child = JSON.parse(out);
  ok(child.buckets === 1 && child.fired === 0 && child.lost === 0, `the other process wrote 3 hits for ${ip} and, at 3 of 5, fired nothing (${out})`);
  await feed([row(`auth failure STREAM-COUNT-${RUN} x1`, ip), row(`auth failure STREAM-COUNT-${RUN} x2`, ip)]);
  const a = await pool.query(`SELECT count(*)::int AS n FROM alerts WHERE tenant_id = $1 AND title LIKE $2 AND source_log_ids IS NOT NULL`, [TENANT, `%Streaming count rule ${RUN}%`]);
  const sum = await pool.query(`SELECT COALESCE(sum(n), 0)::int AS n FROM threshold_buckets WHERE rule_id = $1 AND tenant_id = $2 AND group_key = $3`, [ruleA.id, TENANT, ip]);
  ok(Number(sum.rows[0].n) === 5, `the shared count for ${ip} is 5 (3 from the other process + 2 here)`);
  const fired = await pool.query(`SELECT 1 FROM threshold_fired WHERE rule_id = $1 AND tenant_id = $2 AND group_key = $3`, [ruleA.id, TENANT, ip]);
  ok((fired.rowCount ?? 0) === 1 && Number(a.rows[0].n) >= 1, "…and this process fired the alert for it");
}

console.log("\n── 5. the retention sweep removes buckets older than every loaded window ──");
{
  await pool.query(`INSERT INTO threshold_buckets (rule_id, tenant_id, group_key, bucket, n) VALUES ($1, $2, 'stale', now() - interval '2 days', 1)`, [ruleA.id, TENANT]);
  await pool.query(`INSERT INTO threshold_members (rule_id, tenant_id, group_key, member, bucket) VALUES ($1, $2, 'stale', 'm', now() - interval '2 days')`, [ruleB.id, TENANT]);
  const swept = await engine.sweepThresholdCounters(true);
  const left = await pool.query(`SELECT count(*)::int AS n FROM threshold_buckets WHERE tenant_id = $1 AND group_key = 'stale'`, [TENANT]);
  const leftM = await pool.query(`SELECT count(*)::int AS n FROM threshold_members WHERE tenant_id = $1 AND group_key = 'stale'`, [TENANT]);
  ok(swept >= 2 && Number(left.rows[0].n) === 0 && Number(leftM.rows[0].n) === 0, `the sweep removed the 2-day-old bucket and member (${swept} rows)`);
  const live = await pool.query(`SELECT count(*)::int AS n FROM threshold_buckets WHERE rule_id = $1 AND tenant_id = $2`, [ruleA.id, TENANT]);
  ok(Number(live.rows[0].n) > 0, "…and kept this window's buckets");
}

// cleanup
engine.stopThresholdCounters();
await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
for (const t of ["threshold_buckets", "threshold_members", "threshold_fired"]) await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]);
await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
await sleep(50);
console.log(`\n${failed ? "❌" : "✅"} streaming-threshold-engine: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
