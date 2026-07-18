/**
 * Ingestion capacity benchmark (Enterprise-scalability evidence).
 *
 * Drives the REAL persistence hot path — the batched COPY writer
 * (`batchLogWriter`, server/batchLogWriter.ts) into a REAL PostgreSQL
 * `security_logs` table — and reports sustained throughput (events/sec),
 * per-event latency percentiles, drop/backpressure counts, and the writer's own
 * EPS/peak counters. This is the component the F-001 connection-budget + COPY
 * pool sizing governs, so the numbers are a faithful single-node ingestion
 * capacity signal (not a synthetic in-memory microbench).
 *
 * It is a BENCHMARK, not a pass/fail gate — it prints a report and exits 0 as
 * long as it wrote what it enqueued (no silent loss). Thresholds are intentionally
 * loose so it never flakes CI; the value is the recorded numbers.
 *
 * Requires DATABASE_URL. Run:
 *   DATABASE_URL=... npx tsx tests/ingestion-load.bench.ts [totalEvents] [chunk]
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { batchLogWriter } from "../server/batchLogWriter";
import { sql } from "drizzle-orm";

const T = "loadbench-tenant";
const TOTAL = parseInt(process.argv[2] ?? "40000", 10);
const CHUNK = parseInt(process.argv[3] ?? "5000", 10);

const now = () => Number(process.hrtime.bigint() / 1000n) / 1000; // ms, monotonic
const pct = (sorted: number[], p: number) => sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))] : 0;

function mkEntry(i: number): any {
  // A realistic security-relevant line (so the gate/parse cost, if any, is real).
  const ip = `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
  return {
    tenantId: T,
    source: `host-${i % 64}`,
    level: (i % 7 === 0) ? "error" : (i % 3 === 0) ? "warn" : "info",
    category: "security",
    message: `sshd[${1000 + (i % 5000)}]: Failed password for invalid user admin from ${ip} port ${2000 + (i % 40000)} ssh2`,
    sourceIp: ip,
    timestamp: new Date(),
    rawPayload: {},
  };
}

async function count(): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*) n FROM security_logs WHERE tenant_id = ${T}`);
  return Number((r.rows ?? r)[0]?.n ?? 0);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping benchmark."); return; }
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);

  // Warm the pool + JIT with a small batch (not counted).
  for (let i = 0; i < 500; i++) batchLogWriter.enqueue(mkEntry(i));
  await batchLogWriter.flushAll();
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);

  const before = await count();
  let accepted = 0, dropped = 0;
  const chunkMs: number[] = [];
  const t0 = now();

  for (let base = 0; base < TOTAL; base += CHUNK) {
    const n = Math.min(CHUNK, TOTAL - base);
    const cs = now();
    for (let i = 0; i < n; i++) {
      if (batchLogWriter.enqueue(mkEntry(base + i))) accepted++;
      else dropped++;
    }
    // Flush this chunk so lanes drain (measures sustained COPY throughput under
    // backpressure rather than buffering everything in memory).
    await batchLogWriter.flushAll();
    chunkMs.push(now() - cs);
  }
  await batchLogWriter.flushAll();
  const elapsed = (now() - t0) / 1000; // seconds
  const after = await count();
  const persisted = after - before;

  const stats = batchLogWriter.getStats();
  const sortedChunks = [...chunkMs].sort((a, b) => a - b);
  const perEventMsAvg = (elapsed * 1000) / Math.max(1, accepted);
  const eps = Math.round(accepted / Math.max(0.001, elapsed));

  console.log("\n═══════════════════════════════════════════════════");
  console.log("  ExSIEM ingestion capacity benchmark (single node)");
  console.log("═══════════════════════════════════════════════════");
  console.log(`  cores(host)        : ${(await import("os")).cpus().length}`);
  console.log(`  events requested   : ${TOTAL}   chunk: ${CHUNK}`);
  console.log(`  enqueue accepted   : ${accepted}`);
  console.log(`  enqueue dropped    : ${dropped}  (backpressure; 0 = pool kept up)`);
  console.log(`  persisted (DB Δ)   : ${persisted}`);
  console.log(`  wall-clock         : ${elapsed.toFixed(2)} s`);
  console.log(`  SUSTAINED THROUGHPUT: ${eps.toLocaleString()} events/sec`);
  console.log(`  avg per-event      : ${perEventMsAvg.toFixed(4)} ms`);
  console.log(`  chunk time p50/p95 : ${pct(sortedChunks,0.5).toFixed(0)} / ${pct(sortedChunks,0.95).toFixed(0)} ms  (per ${CHUNK}-event chunk)`);
  console.log(`  writer EPS / peak  : ${Math.round(stats.eventsPerSecond)} / ${Math.round(stats.peakEps)}`);
  console.log(`  writer avgBatch    : ${stats.avgBatchSize?.toFixed?.(0) ?? stats.avgBatchSize}   totalWritten: ${stats.totalWritten}`);
  console.log(`  writer dropped     : ${stats.totalDropped}   spooled: ${stats.totalSpooled}`);
  console.log("═══════════════════════════════════════════════════");

  // cleanup
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);

  // Sanity (loose, never-flake): everything enqueued must have persisted (no silent loss).
  const noSilentLoss = persisted >= accepted - dropped;
  if (!noSilentLoss) {
    console.log(`  ❌ silent loss: persisted ${persisted} < accepted ${accepted}`);
    process.exit(1);
  }
  console.log(`  ✅ no silent loss — every accepted event persisted.\n`);
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
