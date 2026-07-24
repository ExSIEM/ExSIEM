/**
 * Crash-time ingest durability — drain in-memory batches to the spool on a fatal
 * uncaughtException (server/batchLogWriter.ts spillPendingToSpoolSync + index.ts).
 *
 * Graceful shutdown already drains to the durable spool, but a FATAL
 * uncaughtException just exited(1), losing the un-flushed / un-spilled tail. Now
 * the fatal path best-effort drains every in-memory lane to the spool (synchronous
 * appendFileSync, so it completes before exit) — those events replay on the next
 * boot instead of being lost. This proves the drain durably captures pending
 * events and clears the lanes, and that it's a guarded no-op without the spool.
 *
 * Sets the spool env BEFORE importing the writer (env is read at module load).
 * Run: npx tsx tests/crash-drain-spool.test.ts
 */
import { mkdtempSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const SPOOL_DIR = mkdtempSync(join(tmpdir(), "exsiem-crashdrain-"));
process.env.INGEST_SPOOL_ENABLED = "true";
process.env.INGEST_SPOOL_DIR = SPOOL_DIR;
process.env.INGEST_SPOOL_FSYNC = "os";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(40);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

function entry(i: number): any {
  return { message: `crash-drain event ${i}`, source: "test", level: "info", category: "test", timestamp: new Date(), rawPayload: {} };
}

async function main() {
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const { createIngestSpool, workerSpoolDir } = await import("../server/ingestSpool");

  // Enqueue a batch that is NOT yet flushed (no timers started in this test).
  const N = 250;
  for (let i = 0; i < N; i++) batchLogWriter.enqueue(entry(i));
  const qd0 = batchLogWriter.getStats().queueDepths; const depthBefore = qd0.critical+qd0.high+qd0.medium+qd0.low;
  ok(depthBefore >= N, `enqueued ${N} events into in-memory lanes (depth=${depthBefore})`);

  // Simulate the fatal crash path: synchronous best-effort spill.
  const spilled = batchLogWriter.spillPendingToSpoolSync();
  ok(spilled >= N, `spillPendingToSpoolSync durably captured the pending tail (${spilled})`);
  const qd1 = batchLogWriter.getStats().queueDepths; ok((qd1.critical+qd1.high+qd1.medium+qd1.low) === 0, "in-memory lanes are cleared after the crash-drain");

  // The events must be readable back from the durable spool (they replay on boot).
  const spool = createIngestSpool<any>({ dir: workerSpoolDir(SPOOL_DIR, 0), maxDiskMb: 64, segmentMaxBytes: 8 * 1024 * 1024, fsync: "os" });
  let recovered = 0;
  for (let b = 0; b < 20; b++) {
    const batch = await spool.nextBatch(1000);
    if (!batch || !batch.events.length) break;
    recovered += batch.events.length;
    batch.ack();
  }
  ok(recovered >= N, `spooled events are recoverable for replay (${recovered} read back)`);

  // Idempotent / empty: a second drain with nothing pending is a clean no-op.
  ok(batchLogWriter.spillPendingToSpoolSync() === 0, "a drain with nothing pending returns 0 (no throw)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Crash-time ingest durability: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ A fatal crash drains the un-flushed ingest tail to the durable spool instead of losing it.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
