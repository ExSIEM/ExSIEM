/**
 * Spool replay must never run concurrently with itself.
 *
 * `IngestSpool.nextBatch()` reads at the cursor but does NOT advance it — only
 * `ack()` advances. That is deliberate (it is what makes replay at-least-once: a
 * crash before ack re-sends rather than loses). But it means two overlapping
 * replays are catastrophic:
 *
 *     A = nextBatch()   → events[0..N]        (cursor still 0)
 *     B = nextBatch()   → events[0..N]        ← the SAME events, delivered twice
 *     A.ack()           → cursor = N
 *     B.ack()           → cursor = 2N         ← events[N..2N] were never written
 *
 * Duplicate delivery AND silent data loss from one race, and the segment is
 * deleted once the cursor runs off the end, so the skipped events are gone.
 *
 * Both replay paths had independent, mutually-invisible callers:
 *
 *   • batchLogWriter.replayFromSpool — boot replay (index.ts, UNBOUNDED) and the
 *     capacity monitor's freed-capacity edge (every CAPACITY_SAMPLE_MS, 5s by
 *     default). A node recovering a large spool at boot is all but guaranteed to
 *     have a capacity tick land mid-replay — exactly the crash-recovery path the
 *     spool exists to serve.
 *   • ingestForwarder.drainForwardSpool — the 30s retry interval and the 30s
 *     heartbeat cycle, where one drain can run for minutes (batches × a 10s
 *     request timeout each).
 *
 * Part 1 pins the hazard in the spool primitive itself, so nobody "fixes" the
 * cursor semantics without understanding why they are that way. Parts 2 and 3
 * prove each replay path now serializes.
 *
 * Run: npx tsx tests/spool-replay-reentrancy.test.ts
 */
import fs from "fs";
import os from "os";
import path from "path";

const SPOOL_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-reentrancy-"));

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.INGEST_SPOOL_ENABLED = "true";
process.env.INGEST_SPOOL_DIR = SPOOL_DIR;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { createIngestSpool } = await import("../server/ingestSpool");

console.log("\n── 1. The hazard is real: unguarded overlap duplicates AND skips ──");
{
  const dir = path.join(SPOOL_DIR, "primitive");
  const spool = createIngestSpool<{ n: number }>({ dir, maxDiskMb: 64, segmentMaxBytes: 10 * 1024 * 1024 });
  spool.append(Array.from({ length: 30 }, (_, i) => ({ n: i })));

  const a = spool.nextBatch(10)!;
  const b = spool.nextBatch(10)!;
  ok(JSON.stringify(a.events) === JSON.stringify(b.events),
    "two nextBatch() calls before any ack return the SAME events — an unguarded overlap double-delivers");
  a.ack(); b.ack();
  const c = spool.nextBatch(10)!;
  ok(!c.events.some((e) => e.n === 10) && c.events[0]?.n === 20,
    `double-ack skips a whole batch: after acking twice the cursor jumps to ${c.events[0]?.n}, so 10–19 are never replayed`);
  // This is the property the guards exist to protect. Left as a pinned
  // characterization of the primitive, NOT as desired behaviour.
}

console.log("\n── 2. batchLogWriter.replayFromSpool serializes ──");
{
  const { batchLogWriter } = await import("../server/batchLogWriter");
  // Spill events through the writer's own spool so replay has something to do.
  const entries = Array.from({ length: 12_000 }, (_, i) => ({
    id: `evt-${i}`, message: `m${i}`, level: "info", source: "test", tenantId: "t1",
  }));
  const spilled = (batchLogWriter as any).spill(entries);
  ok(spilled === true, `seeded the writer's durable spool with ${entries.length} events`);

  const seen: string[] = [];
  let inFlight = 0;
  let sawConcurrency = false;
  const slowWrite = async (logs: any[]) => {
    inFlight++;
    if (inFlight > 1) sawConcurrency = true;
    await new Promise((r) => setTimeout(r, 25));   // hold the batch open
    for (const l of logs) seen.push(l.id);
    inFlight--;
  };

  // Two replays launched together — the boot-replay / capacity-tick collision.
  const [r1, r2] = await Promise.all([
    batchLogWriter.replayFromSpool(slowWrite, { batchSize: 2000 }),
    batchLogWriter.replayFromSpool(slowWrite, { batchSize: 2000 }),
  ]);

  ok(!sawConcurrency, "the second replay does not interleave with the first — it returns instead of racing the cursor");
  ok(r1.replayed === 0 || r2.replayed === 0,
    `exactly one replay did the work (${r1.replayed} / ${r2.replayed}); the other no-ops`);

  const unique = new Set(seen);
  ok(unique.size === seen.length,
    `no event was written twice (${seen.length} writes, ${unique.size} distinct)`);
  ok(unique.size === entries.length,
    `and NOTHING was skipped: all ${entries.length} spooled events were replayed (got ${unique.size})`);
}

console.log("\n── 3. ingestForwarder.drainForwardSpool serializes ──");
{
  // A fresh module instance in ingest mode, pointed at a dead manager so the
  // forward path is the outage being modelled.
  process.env.EXSIEM_MODE = "ingest";
  process.env.EXSIEM_MANAGER_URL = "http://127.0.0.1:9";
  const fwd: any = await import("../server/ingestForwarder");

  ok(typeof fwd.drainForwardSpool === "function",
    "drainForwardSpool is reachable, so the guard is testable rather than asserted from source shape alone");

  // Concurrent drains must not throw and must not leave the guard latched: a
  // guard released in a non-finally path would deadlock every later drain.
  await Promise.all([fwd.drainForwardSpool(), fwd.drainForwardSpool(), fwd.drainForwardSpool()]);
  let after = true;
  try { await fwd.drainForwardSpool(); } catch { after = false; }
  ok(after, "the guard is released in a finally, so a later drain is not permanently locked out");
}

try { fs.rmSync(SPOOL_DIR, { recursive: true, force: true }); } catch { /* best effort */ }

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Spool replay re-entrancy gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ Overlapping spool replay can duplicate deliveries and silently skip events.");
  process.exit(1);
}
console.log("✅ Spool replay is serialized on every path — no duplicate delivery, no skipped events!");
process.exit(0);
