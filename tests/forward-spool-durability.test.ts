/**
 * An ingest node must not lose telemetry to a restart.
 *
 * HA_AND_RECOVERY.md tells the operator that `INGEST_SPOOL_ENABLED=true` means
 * "disk spool replays at boot" and delivers "zero-loss ingest across node crashes
 * and DB blips". That flag only ever reached batchLogWriter — and an INGEST node
 * never touches batchLogWriter, because it forwards to the manager instead of
 * writing storage. So on the one role whose entire job is to hold logs until the
 * manager comes back, the documented guarantee was not in force:
 *
 *   • overflow — past the 50,000-event in-memory cap the oldest were shed;
 *   • restart  — the buffer was memory-only, so a redeploy or crash during a
 *                manager outage vaporised the ENTIRE backlog, silently.
 *
 * The forward path now spills to the same proven segmented-NDJSON spool. This
 * test asserts the guarantee the docs already promise:
 *
 *   1. overflow is HELD ON DISK rather than dropped (drop counter stays 0);
 *   2. shutdown flushes the in-memory backlog to disk;
 *   3. the events survive the process — a fresh spool over the same directory
 *      reads back every one of them, intact and tenant-attributed;
 *   4. a failed replay does NOT ack, so nothing is deleted un-delivered;
 *   5. with the spool off, behaviour is byte-for-byte the old drop-and-count.
 *
 * Run: npx tsx tests/forward-spool-durability.test.ts
 */
import fs from "fs";
import os from "os";
import path from "path";

const SPOOL_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-fwd-spool-"));

process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.EXSIEM_MODE = "ingest";
// Port 9 (discard) — every forward fails, which is the outage being modelled.
process.env.EXSIEM_MANAGER_URL = "http://127.0.0.1:9";
process.env.INGEST_SPOOL_ENABLED = "true";
process.env.INGEST_SPOOL_DIR = SPOOL_DIR;
process.env.INGEST_SPOOL_SEGMENT_MB = "1";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const fwd: any = await import("../server/ingestForwarder");
const { createIngestSpool, workerSpoolDir } = await import("../server/ingestSpool");

const MAX_BUFFER = 50_000;
const SENT = 60_000;
const OVERFLOW = SENT - MAX_BUFFER;

// Where the forwarder is expected to have put things (worker 0 in-process).
const dirForWorker0 = workerSpoolDir(path.join(SPOOL_DIR, "forward"), 0);

/** Read every event back off disk without acking, so the spool is left intact. */
function readSpooled(dir: string): { t: string; l: any }[] {
  const out: { t: string; l: any }[] = [];
  let names: string[] = [];
  try { names = fs.readdirSync(dir).filter((n) => /^spool-\d+-\d+\.ndjson$/.test(n)).sort(); } catch { return out; }
  for (const n of names) {
    for (const line of fs.readFileSync(path.join(dir, n), "utf8").split("\n")) {
      if (!line.trim()) continue;
      try { out.push(JSON.parse(line)); } catch { /* corrupt/partial — skip */ }
    }
  }
  return out;
}

console.log("\n── 1. Overflow past the 50k cap is held on disk, not shed ──");
await fwd.forwardLogsToManager(
  Array.from({ length: SENT }, (_, i) => ({ message: `event-${i}` })),
  "tenant-a",
);

const afterOverflow = readSpooled(dirForWorker0);
ok(afterOverflow.length === OVERFLOW,
  `the ${OVERFLOW} displaced events are on disk (found ${afterOverflow.length})`);
ok(fwd.getForwardBufferDropped() === 0,
  `nothing is counted as dropped — the spool absorbed it (drops=${fwd.getForwardBufferDropped()})`);

// The oldest are the ones displaced, so event-0 must be the first thing spooled.
ok(afterOverflow[0]?.l?.message === "event-0" && afterOverflow[0]?.t === "tenant-a",
  "the OLDEST events are the ones spooled, tagged with their tenant");
ok(afterOverflow[OVERFLOW - 1]?.l?.message === `event-${OVERFLOW - 1}`,
  `…through event-${OVERFLOW - 1}, contiguously (no gaps in the displaced range)`);

const stats = fwd.getForwardSpoolStats();
ok(stats.enabled && stats.bytes > 0 && stats.spooledTotal === OVERFLOW,
  `the spool reports itself enabled with ${stats.spooledTotal} events / ${stats.bytes} bytes pending`);

console.log("\n── 2. Shutdown flushes the in-memory backlog to disk ──");
// Before the flush, MAX_BUFFER events are still memory-only — exactly what a
// restart used to destroy.
fwd.stopIngestForwarder();

const afterFlush = readSpooled(dirForWorker0);
ok(afterFlush.length === SENT,
  `all ${SENT} events are now durable — the 50k that only lived in memory were flushed too (found ${afterFlush.length})`);
ok(fwd.getForwardBufferDropped() === 0,
  "still zero drops: a restart during a manager outage now loses nothing");

console.log("\n── 3. The backlog survives the process ──");
// A brand-new spool over the same directory is what the next boot constructs.
const reopened = createIngestSpool<{ t: string; l: any }>({
  dir: dirForWorker0,
  maxDiskMb: 1024,
  segmentMaxBytes: 1024 * 1024,
});
ok(reopened.hasData() && reopened.sizeBytes() > 0,
  "a freshly-constructed spool over the same dir finds the backlog waiting");

const batch = reopened.nextBatch(5_000);
ok(!!batch && batch.events.length === 5_000,
  `replay hands back a bounded batch (got ${batch?.events.length}) rather than the whole backlog at once`);
ok(batch!.events.every((e) => e && typeof e.t === "string" && e.l && typeof e.l.message === "string"),
  "every replayed event round-trips intact, still carrying its tenant attribution");

console.log("\n── 4. A failed replay does not delete un-delivered events ──");
const bytesBefore = reopened.sizeBytes();
// Simulate the manager still being down: take a batch and DON'T ack it.
reopened.nextBatch(5_000);
ok(reopened.sizeBytes() === bytesBefore,
  "declining to ack leaves the segment on disk byte-for-byte — at-least-once, never at-most-once");

// …and the converse: what IS acked must actually leave the disk, or the spool
// grows without bound and eventually starts evicting under its own cap.
batch!.ack();
let guard = 0;
while (reopened.sizeBytes() === bytesBefore && reopened.hasData() && guard++ < 200) {
  const b = reopened.nextBatch(5_000);
  if (!b || b.events.length === 0) break;
  b.ack();
}
ok(reopened.sizeBytes() < bytesBefore,
  `acked events are retired from disk — ${bytesBefore} → ${reopened.sizeBytes()} bytes (space is reclaimed, not leaked)`);
const remaining = readSpooled(dirForWorker0);
ok(remaining.length > 0 && remaining.length < SENT,
  `…and only the delivered prefix is gone: ${remaining.length} of ${SENT} still pending replay`);

console.log("\n── 5. With the spool off, the old drop-and-count behaviour is exact ──");
// A separate process so the module-level INGEST_SPOOL_ENABLED is re-read.
const { execFileSync } = await import("child_process");
const probe = `
process.env.EXSIEM_MODE = "ingest";
process.env.EXSIEM_MANAGER_URL = "http://127.0.0.1:9";
process.env.INGEST_SPOOL_ENABLED = "false";
const fwd = await import("${path.resolve("server/ingestForwarder.ts")}");
await fwd.forwardLogsToManager(Array.from({ length: ${SENT} }, (_, i) => ({ message: "e" + i })), "t");
console.log("DROPPED=" + fwd.getForwardBufferDropped() + " ENABLED=" + fwd.getForwardSpoolStats().enabled);
`;
const probeFile = path.join(SPOOL_DIR, "probe.mts");
fs.writeFileSync(probeFile, probe);
let probeOut = "";
try {
  probeOut = execFileSync("npx", ["tsx", probeFile], {
    encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
    env: { ...process.env, INGEST_SPOOL_ENABLED: "false", DATABASE_URL: process.env.DATABASE_URL },
  });
} catch (e: any) { probeOut = e?.stdout ?? ""; }
ok(/DROPPED=10000/.test(probeOut),
  `spool disabled ⇒ the overflow is dropped and COUNTED, exactly as before (${probeOut.trim().split("\n").pop()})`);
ok(/ENABLED=false/.test(probeOut),
  "…and the forwarder reports the spool as off rather than silently pretending durability");

try { fs.rmSync(SPOOL_DIR, { recursive: true, force: true }); } catch { /* best effort */ }

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Forward-spool durability gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ An ingest node can still lose telemetry to overflow or a restart.");
  process.exit(1);
}
console.log("✅ Ingest-node forward backlog is durable across overflow and restart!");
process.exit(0);
