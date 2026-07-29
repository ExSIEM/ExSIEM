/**
 * Crash-time ingest durability under LOAD — the crash-drain must not lose a large
 * in-memory lane (server/batchLogWriter.ts spillPendingToSpoolSync).
 *
 * Regression for a data-loss defect: spillPendingToSpoolSync drained each lane
 * with `pending.push(...lane.buffer.splice(0))`. A spread of a large array throws
 * `RangeError: Maximum call stack size exceeded` above ~130k args — but splice(0)
 * had ALREADY emptied the lane. The RangeError was swallowed by the method's outer
 * try→`return 0`, so on a fatal crash with a saturated lane EVERY drained event was
 * silently lost — the exact opposite of the crash-drain's purpose. Lanes routinely
 * hold ≥130k events under load (medium=250k, low=500k, FAST_LANE up to 800k), which
 * is precisely the "crash under load" case this path exists for.
 *
 * This enqueues MORE than the spread threshold into a single lane, runs the real
 * crash-drain, and asserts the events are durably spooled (recoverable for replay)
 * and the lanes are cleared. On the reverted (push-spread) code the drain returns 0,
 * loses everything, and this test fails.
 *
 * Sets the spool env BEFORE importing the writer (env is read at module load).
 * Run: npx tsx tests/crash-drain-spool-large-lane.test.ts
 */
import { mkdtempSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const SPOOL_DIR = mkdtempSync(join(tmpdir(), "exsiem-crashdrain-large-"));
process.env.INGEST_SPOOL_ENABLED = "true";
process.env.INGEST_SPOOL_DIR = SPOOL_DIR;
process.env.INGEST_SPOOL_FSYNC = "os";
// Big segments so the whole tail lands and reads back without disk-cap eviction.
process.env.INGEST_SPOOL_SEGMENT_MB = "256";
process.env.INGEST_SPOOL_MAX_DISK_MB = "4096";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://t:t@localhost:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(40);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

// Small, cheap-to-serialize entries. "info" level routes to the medium lane, so all
// N land in one lane — the array that gets spread in the reverted code.
function entry(i: number): any {
  return { message: `x${i}`, source: "t", level: "info", category: "t", timestamp: new Date(), rawPayload: {} };
}

async function main() {
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const { createIngestSpool, workerSpoolDir } = await import("../server/ingestSpool");

  // Above the ~130k spread-throw threshold; medium lane maxSize is 250k so it fits
  // in one lane without hitting capacity/spill during enqueue.
  const N = 200_000;
  for (let i = 0; i < N; i++) batchLogWriter.enqueue(entry(i));
  const qd0 = batchLogWriter.getStats().queueDepths;
  const depthBefore = qd0.critical + qd0.high + qd0.medium + qd0.low;
  ok(depthBefore >= N, `enqueued ${N} events into a single in-memory lane (depth=${depthBefore})`);

  // Simulate the fatal crash path. Must NOT throw and must capture the tail.
  const spilled = batchLogWriter.spillPendingToSpoolSync();
  ok(spilled >= N, `spillPendingToSpoolSync durably captured the large tail (${spilled}) — reverted code returns 0 here`);

  const qd1 = batchLogWriter.getStats().queueDepths;
  ok((qd1.critical + qd1.high + qd1.medium + qd1.low) === 0, "in-memory lanes are cleared after the crash-drain");

  // The events must be readable back from the durable spool (they replay on boot).
  const spool = createIngestSpool<any>({ dir: workerSpoolDir(SPOOL_DIR, 0), maxDiskMb: 4096, segmentMaxBytes: 256 * 1024 * 1024, fsync: "os" });
  let recovered = 0;
  for (let b = 0; b < 500; b++) {
    const batch = await spool.nextBatch(5000);
    if (!batch || !batch.events.length) break;
    recovered += batch.events.length;
    batch.ack();
  }
  ok(recovered >= N, `all ${N} events recoverable for replay from the spool (${recovered} read back)`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Crash-drain (large lane): ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ A fatal crash under load drains a saturated lane to the spool instead of losing it.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
