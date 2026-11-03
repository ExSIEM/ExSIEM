/**
 * ExSIEM threshold-burst bench — many distinct group keys cross a threshold
 * rule at once, through the real pipeline, against a live database.
 *
 *   DATABASE_URL=… npx tsx tools/bench-threshold-burst.ts [keys=1000] [perKey=5] [eps=0]
 *   THRESHOLD_ENGINE=waiters DATABASE_URL=… npx tsx tools/bench-threshold-burst.ts 1000
 *
 * What it measures: a rule "perKey matching events from one source IP in
 * 5 minutes"; `keys` distinct IPs each send exactly perKey events (so every
 * key must fire exactly once); events are written to security_logs and
 * correlated the way drained rows are. Reported: feed time, time until every
 * key's alert exists, alerts present at 10 s and 30 s, keys lost (no alert
 * within the deadline), per-alert latency (alert created_at minus the key's
 * last event) p50 / p95 / max, and the engine's own counters — for the
 * streaming engine its flushes and max lag, for the waiter scheduler its
 * dropped / deferred counts, which are its detection-completeness SLO.
 *
 * This is the traffic shape that filled the waiter scheduler on 2026-11-01
 * (1,000 distinct users at 480 events/s). `eps` paces the feed; 0 feeds as
 * fast as the pipeline accepts.
 */
import { randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";

process.env.INGEST_QUEUE_MODE = "off";
const KEYS = Math.max(1, parseInt(process.argv[2] ?? "1000", 10) || 1000);
const PER_KEY = Math.max(2, parseInt(process.argv[3] ?? "5", 10) || 5);
const EPS = Math.max(0, parseInt(process.argv[4] ?? "0", 10) || 0);
const DEADLINE_MS = Math.max(30_000, parseInt(process.env.BENCH_DEADLINE_MS ?? "180000", 10) || 180_000);
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL is required"); process.exit(2); }

const { db, pool } = await import("../server/db");
const { tenants, correlationRules, alerts, securityLogs } = await import("../shared/schema");
const pipeline = await import("../server/realtimePipeline");
const engine = await import("../server/thresholdCounters");

const TENANT = "bench-threshold-burst";
const RUN = randomUUID().slice(0, 8);
const RULE_NAME = `Threshold burst bench ${RUN}`;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const pct = (xs: number[], p: number) => { if (!xs.length) return 0; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };

await db.insert(tenants).values({ id: TENANT, name: "threshold burst bench", slug: TENANT, contactEmail: "bench@example.com" } as any).onConflictDoNothing();
async function cleanup() {
  await db.delete(alerts).where(eq(alerts.tenantId, TENANT));
  await db.delete(securityLogs).where(eq(securityLogs.tenantId, TENANT));
  await db.delete(correlationRules).where(eq(correlationRules.tenantId, TENANT));
  for (const t of ["threshold_buckets", "threshold_members", "threshold_fired"]) await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
}
await cleanup();
const [rule] = await db.insert(correlationRules).values({
  tenantId: TENANT, name: RULE_NAME, description: `${PER_KEY} matching events from one source IP in 5 minutes`,
  isEnabled: true, ruleType: "threshold",
  conditions: [{ field: "message", operator: "contains", value: `BENCH-THRESH-${RUN}` }],
  ruleLogic: { threshold: PER_KEY, groupBy: "sourceIp" }, timeWindowMinutes: 5, outputSeverity: "high",
} as any).returning({ id: correlationRules.id });
await pipeline.ensureRulesLoaded(30_000);
const streaming = engine.streamingThresholdsEnabled();
if (streaming) { engine.startThresholdCounters(pipeline.thresholdEngineHooks()); await engine.ensureThresholdCounterTables(); }

console.log("═══════════════════════════════════════════════════════════════");
console.log("  ExSIEM threshold burst — many keys cross one rule at once");
console.log("═══════════════════════════════════════════════════════════════");
console.log(`  engine: ${engine.THRESHOLD_ENGINE}   keys: ${KEYS.toLocaleString()}   events/key: ${PER_KEY}   total: ${(KEYS * PER_KEY).toLocaleString()}   pace: ${EPS ? `${EPS} events/s` : "unpaced"}`);
console.log(`  host cores: ${(await import("node:os")).cpus().length}   rule: ${rule.id}`);

// ── feed ──
const keyOfId = new Map<string, string>();
const lastEventMs = new Map<string, number>();
const rows: any[] = [];
const baseMs = Date.now();
for (let k = 0; k < KEYS; k++) {
  const ip = `10.${40 + Math.floor(k / 65536)}.${Math.floor(k / 256) % 256}.${k % 256}`;
  for (let i = 0; i < PER_KEY; i++) {
    const id = randomUUID();
    keyOfId.set(id, ip);
    rows.push({ id, tenantId: TENANT, timestamp: new Date(baseMs), source: "bench", level: "warn", category: "auth",
      message: `auth failure for user${k} from ${ip} BENCH-THRESH-${RUN} seq=${i}`, sourceIp: ip, user: `user${k}`, rawPayload: {} });
  }
}
const BATCH = 500;
const feedStart = Date.now();
for (let i = 0; i < rows.length; i += BATCH) {
  const batch = rows.slice(i, i + BATCH);
  const stamp = new Date();
  for (const r of batch) { r.timestamp = stamp; lastEventMs.set(r.sourceIp, stamp.getTime()); }
  await db.insert(securityLogs).values(batch as any);
  await pipeline.correlateDrainedRows(batch.map((r) => ({
    id: r.id, tenant_id: r.tenantId, timestamp: r.timestamp, source: r.source, level: r.level, category: r.category,
    message: r.message, source_ip: r.sourceIp, user: r.user, raw_payload: r.rawPayload,
  })));
  if (EPS > 0) {
    const due = feedStart + ((i + batch.length) / EPS) * 1000;
    const wait = due - Date.now();
    if (wait > 0) await sleep(wait);
  }
}
const feedMs = Date.now() - feedStart;
if (streaming) await engine.flushThresholdCounters();
console.log(`  fed ${rows.length.toLocaleString()} events in ${(feedMs / 1000).toFixed(2)} s (${Math.round(rows.length / (feedMs / 1000)).toLocaleString()} events/s)`);

// ── wait for every key's alert ──
async function alertCount(): Promise<number> {
  const r = await pool.query(`SELECT count(*)::int AS n FROM alerts WHERE tenant_id = $1 AND title LIKE $2`, [TENANT, `%${RULE_NAME}%`]);
  return Number(r.rows[0].n);
}
let at10 = -1, at30 = -1, doneMs = -1, n = 0;
const waitStart = Date.now();
while (Date.now() - waitStart < DEADLINE_MS) {
  n = await alertCount();
  const t = Date.now() - waitStart;
  if (at10 < 0 && t >= 10_000) at10 = n;
  if (at30 < 0 && t >= 30_000) at30 = n;
  if (n >= KEYS) { doneMs = t; break; }
  await sleep(250);
}
if (at10 < 0) at10 = n; if (at30 < 0) at30 = n;

// ── per-alert latency: created_at minus the key's last event ──
const lat: number[] = [];
const res = await pool.query(`SELECT created_at, source_log_ids FROM alerts WHERE tenant_id = $1 AND title LIKE $2`, [TENANT, `%${RULE_NAME}%`]);
let unmapped = 0;
for (const a of res.rows as Array<{ created_at: Date; source_log_ids: string[] | null }>) {
  const key = (a.source_log_ids ?? []).map((id) => keyOfId.get(id)).find(Boolean);
  const last = key ? lastEventMs.get(key) : undefined;
  if (!last) { unmapped++; continue; }
  lat.push(new Date(a.created_at).getTime() - last);
}
const sched = pipeline.getThresholdSchedulerStats();
const eng = engine.getThresholdCounterStats();
const lost = Math.max(0, KEYS - n);

console.log("───────────────────────────────────────────────────────────────");
console.log(`  alerts after 10 s / 30 s : ${at10.toLocaleString()} / ${at30.toLocaleString()}  of ${KEYS.toLocaleString()}`);
console.log(`  every key fired after    : ${doneMs >= 0 ? `${(doneMs / 1000).toFixed(2)} s from the end of the feed` : `NOT within ${DEADLINE_MS / 1000} s — ${lost.toLocaleString()} key(s) never fired`}`);
console.log(`  alert latency (alert created − key's last event): p50 ${pct(lat, 0.5)} ms  p95 ${pct(lat, 0.95)} ms  max ${Math.max(0, ...lat)} ms  (${lat.length} alerts${unmapped ? `, ${unmapped} without contributing ids` : ""})`);
if (streaming) {
  console.log(`  streaming engine         : ${eng.flushes} flushes, ${eng.checks} key checks, ${eng.fired} fired, max flush lag ${eng.maxLagMs} ms, lost ${eng.lostTotal}, flush errors ${eng.flushErrors}${eng.lastError ? ` (${eng.lastError})` : ""}`);
} else {
  console.log(`  waiter scheduler         : dropped ${sched.droppedTotal} (DETECTION LOST), deferred ${sched.deferredTotal}, redriven ${sched.redrivenTotal}, expired ${sched.expiredTotal}, still waiting ${sched.waiting}, still deferred ${sched.deferredPending}`);
}
console.log(`  keys lost                : ${lost.toLocaleString()}${lost ? "  ❌" : "  ✅"}`);
console.log(JSON.stringify({ engine: engine.THRESHOLD_ENGINE, keys: KEYS, perKey: PER_KEY, eps: EPS, feedMs, feedEps: Math.round(rows.length / (feedMs / 1000)), alertsAt10s: at10, alertsAt30s: at30, doneMs, lost, latencyP50: pct(lat, 0.5), latencyP95: pct(lat, 0.95), latencyMax: Math.max(0, ...lat), scheduler: { dropped: sched.droppedTotal, deferred: sched.deferredTotal, expired: sched.expiredTotal }, streaming: streaming ? { flushes: eng.flushes, maxLagMs: eng.maxLagMs, lost: eng.lostTotal } : null }));

engine.stopThresholdCounters();
await cleanup();
await db.execute((await import("drizzle-orm")).sql`DELETE FROM tenants WHERE id = ${TENANT}`);
process.exit(lost ? 1 : 0);
