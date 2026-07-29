/**
 * Disk-full on a spool WRITE must degrade cleanly — append() is a TOTAL function.
 *
 * The durable ingest spool is the zero-drop safety net: when a log can't reach the
 * DB right now, batchLogWriter.spill() appends it to an on-disk NDJSON segment
 * instead of dropping it. spill()'s own contract is "returns false ONLY when the
 * spool is off or the append itself failed" — a false, never an exception — because
 * its callers rely on that:
 *   - enqueue() (the ingest hot path): `if (spill([entry])) return true; totalDropped++`
 *   - drainAllToSpool():               `if (spill(batch)) …; else lane.buffer = batch`  (keep in heap)
 *
 * But ingestSpool.append() wrote to disk with fs.appendFileSync / openSync+fsync
 * WITHOUT a try/catch. On a physically full or read-only disk (ENOSPC/EROFS/
 * EDQUOT/EACCES) the write THROWS, the throw escapes append() → spill(), and in
 * enqueueMany()'s per-entry loop it aborts the whole batch mid-flight — turning a
 * graceful, counted disk-full into a crash in the ingest pipeline. The module
 * docstring promises the opposite: "at the cap, whole oldest segments are dropped
 * (the ONLY sanctioned loss … counted + surfaced)" — i.e. append never throws.
 *
 * FIX (server/ingestSpool.ts): wrap the mkdir/write in try/catch; on a write
 * failure report appended:0 (nothing durably accepted) WITHOUT throwing and
 * WITHOUT counting a `dropped` (the caller still holds the events and decides).
 *
 * This test injects ENOSPC at the fs write layer and asserts:
 *   1. the real batchLogWriter.spill() returns false (does NOT throw) under ENOSPC,
 *   2. ingestSpool.append() itself never throws and reports appended:0/dropped:0,
 *   3. events written BEFORE the disk failure are intact and fully replayable,
 *   4. the failure leaks no phantom empty segment,
 *   5. once the disk recovers, append works again and every earlier + later event
 *      replays with zero loss and zero duplication.
 *
 * DB-free: the fault is an injected fs error; no Postgres is touched.
 * Usage: npx tsx tests/spool-disk-full-append-total.test.ts
 */
process.env.INGEST_SPOOL_ENABLED = "true";
process.env.DATABASE_URL = "postgresql://t:t@127.0.0.1:1/exsiem_no_db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import fs from "fs";
import os from "os";
import path from "path";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const realAppendFileSync = fs.appendFileSync;
const realOpenSync = fs.openSync;
function enospcOn() {
  const boom = () => { const e: any = new Error("ENOSPC: no space left on device, write"); e.code = "ENOSPC"; throw e; };
  (fs as any).appendFileSync = boom;
  (fs as any).openSync = boom; // covers the fsync:"always" write path too
}
function enospcOff() {
  (fs as any).appendFileSync = realAppendFileSync;
  (fs as any).openSync = realOpenSync;
}

function threw(fn: () => unknown): boolean { try { fn(); return false; } catch { return true; } }

async function main() {
  const { createIngestSpool } = await import("../server/ingestSpool.ts");

  // ── 1. end-to-end: the real batchLogWriter.spill() under a full disk ──────────
  console.log("\n=== batchLogWriter.spill() returns false (not throw) on a full spool disk ===");
  const bwDir = fs.mkdtempSync(path.join(os.tmpdir(), "spool-bw-"));
  process.env.INGEST_SPOOL_DIR = bwDir;
  const { batchLogWriter } = await import("../server/batchLogWriter.ts");
  const spill = (entries: any[]): boolean => (batchLogWriter as any).spill(entries);

  ok(spill([{ timestamp: new Date(), source: "t", message: "warm the spool" }]) === true,
     "spill() durably holds an entry when the disk is healthy (returns true)");

  enospcOn();
  let spillResult: unknown = "THREW";
  const spillThrew = threw(() => { spillResult = spill([{ timestamp: new Date(), source: "t", message: "disk is full now" }]); });
  enospcOff();
  ok(!spillThrew, "spill() does NOT throw when the underlying spool write fails (ENOSPC)");
  ok(spillResult === false, "spill() returns false on write failure — the signal enqueue()/drainAllToSpool() require");

  // ── 2..5. drive the real ingestSpool directly ────────────────────────────────
  console.log("\n=== ingestSpool.append() is total: no throw, no false drop-count, no data loss ===");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "spool-df-"));
  const spool = createIngestSpool<any>({ dir, maxDiskMb: 50 });

  // Write real events first — these must survive the later disk failure untouched.
  const before = Array.from({ length: 5 }, (_, i) => ({ n: i, tag: "before-disk-full" }));
  const r0 = spool.append(before);
  ok(r0.appended === 5 && r0.dropped === 0, "healthy append durably accepts all 5 events");
  const segsBefore = spool.segmentCount();

  // Now the disk fills — every write throws ENOSPC.
  enospcOn();
  let appendResult: any = null;
  const appendThrew = threw(() => { appendResult = spool.append([{ n: 99, tag: "during-disk-full" }]); });
  enospcOff();

  ok(!appendThrew, "append() does NOT throw on a write failure — it is a total function");
  ok(appendResult && appendResult.appended === 0,
     "append() reports appended:0 on write failure (nothing durably accepted)");
  ok(appendResult && appendResult.dropped === 0,
     "the un-writable NEW events are NOT counted as `dropped` — the caller still holds them (no false loss stat)");
  ok(spool.segmentCount() === segsBefore,
     "a failed append leaks no phantom empty segment (segment count unchanged)");

  // The 5 earlier events must still be fully replayable — the failure corrupted nothing.
  const drained: any[] = [];
  for (let b = spool.nextBatch(1000); b; b = spool.nextBatch(1000)) { drained.push(...b.events); b.ack(); }
  ok(drained.length === 5 && drained.every((e) => e.tag === "before-disk-full"),
     "the 5 pre-failure events replay intact — the write failure lost/corrupted none of them");
  ok(!spool.hasData(), "spool is empty after a clean drain (all acked segments removed)");

  // ── recovery: disk frees, append works again, zero loss across the outage ─────
  console.log("\n=== recovery: after the disk frees, append resumes with zero loss / zero dup ===");
  const spool2 = createIngestSpool<any>({ dir, maxDiskMb: 50 });
  spool2.append([{ n: 1, tag: "pre-outage" }]);
  enospcOn();
  spool2.append([{ n: 2, tag: "during-outage-A" }]); // silently unheld (caller keeps it)
  spool2.append([{ n: 3, tag: "during-outage-B" }]);
  enospcOff();
  // The caller retries the events it kept once the disk recovers.
  const rec = spool2.append([{ n: 2, tag: "during-outage-A" }, { n: 3, tag: "during-outage-B" }, { n: 4, tag: "post-outage" }]);
  ok(rec.appended === 3 && rec.dropped === 0, "append resumes normally once the disk frees");

  const out: any[] = [];
  for (let b = spool2.nextBatch(1000); b; b = spool2.nextBatch(1000)) { out.push(...b.events); b.ack(); }
  const tags = out.map((e) => e.tag).sort();
  ok(out.length === 4, "exactly the 4 durably-accepted events replay — no duplication of the retried pair");
  ok(JSON.stringify(tags) === JSON.stringify(["during-outage-A", "during-outage-B", "post-outage", "pre-outage"]),
     "every event the caller re-offered after recovery is present — zero loss across the outage");

  fs.rmSync(bwDir, { recursive: true, force: true });
  fs.rmSync(dir, { recursive: true, force: true });

  console.log(`\n=== spool-disk-full-append-total: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("A full spool disk now degrades to a counted, graceful non-accept — no crash, no silent corruption.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
