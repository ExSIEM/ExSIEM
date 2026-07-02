/**
 * Agent Durable Disk Queue (spool) Tests
 *
 * Exercises agent/exsiem-spool.js — the on-disk NDJSON journal the endpoint
 * agent spills undeliverable log batches into — without any network or
 * server:
 *  - NDJSON segment append format + hasData/sizeBytes accounting
 *  - Oldest-first replay with batch-size limits
 *  - Ack semantics (segment file deleted only after every event is acked;
 *    an un-acked batch is re-served)
 *  - Segment rotation at the size cap (trim = whole-file delete)
 *  - Disk bound enforcement with oldest-first eviction + drop counting
 *  - Corrupt/partial line tolerance (skip, don't crash)
 *  - Exit-persist + startup-load round trip (new spool instance, same dir)
 *  - queueMaxDiskMb=0 disables appends; live cap shrink evicts immediately
 *
 * The agent itself autostarts on require (and exits without EXSIEM_URL), so
 * the spool logic lives in its own zero-dependency module for testability.
 */

import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const { createSpool } = requireCjs("../agent/exsiem-spool.js");

// ── Test framework ────────────────────────────────────────────────────────────

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else       { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const tempDirs: string[] = [];
function tempSpoolDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-spool-test-"));
  tempDirs.push(dir);
  return path.join(dir, "agent-spool"); // spool creates its own subdir lazily
}
function cleanup() {
  for (const dir of tempDirs) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  }
}

function makeEvent(i: number, pad = 40) {
  return { message: `event-${i} ${"x".repeat(pad)}`, source: "test", i };
}

function segmentFiles(dir: string): string[] {
  try { return fs.readdirSync(dir).filter((f) => /^spool-\d+-\d+\.ndjson$/.test(f)).sort(); } catch { return []; }
}

// Drain everything a spool holds (acking every batch), returning the events.
function drainAll(spool: any, batchSize = 100): any[] {
  const out: any[] = [];
  for (let guard = 0; guard < 10_000; guard++) {
    const next = spool.nextBatch(batchSize);
    if (!next) return out;
    out.push(...next.events);
    next.ack();
  }
  throw new Error("drainAll: spool never emptied");
}

// ── Section 1: disabled spool (queueMaxDiskMb = 0) ────────────────────────────

function testDisabled() {
  section("Disabled spool (maxDiskMb = 0)");
  const dir = tempSpoolDir();
  const spool = createSpool({ dir, maxDiskMb: 0 });

  assertEq(spool.enabled(), false, "enabled() is false with a 0 cap");
  assertEq(spool.append([makeEvent(1)]), { appended: 0, dropped: 0 }, "append() is a no-op when disabled");
  assert(!fs.existsSync(dir), "no spool directory is created when disabled");
  assertEq(spool.nextBatch(10), null, "nextBatch() returns null on an empty disabled spool");
  assertEq(spool.hasData(), false, "hasData() is false");
}

// ── Section 2: append format + accounting ─────────────────────────────────────

function testAppendFormat() {
  section("Append: NDJSON segment format + accounting");
  const dir = tempSpoolDir();
  const spool = createSpool({ dir, maxDiskMb: 50 });
  const events = [makeEvent(0), makeEvent(1), makeEvent(2)];

  assertEq(spool.append(events), { appended: 3, dropped: 0 }, "append() reports 3 appended, 0 dropped");
  assertEq(spool.hasData(), true, "hasData() true after append");
  assertEq(spool.segmentCount(), 1, "one segment for a small batch");

  const files = segmentFiles(dir);
  assertEq(files.length, 1, "exactly one spool-<ts>-<seq>.ndjson file on disk");
  const lines = fs.readFileSync(path.join(dir, files[0]), "utf8").split("\n").filter((l) => l.trim());
  assertEq(lines.length, 3, "one NDJSON line per event");
  assertEq(JSON.parse(lines[1]), events[1], "lines round-trip through JSON.parse");
  assertEq(spool.sizeBytes(), fs.statSync(path.join(dir, files[0])).size, "sizeBytes() matches on-disk size");
}

// ── Section 3: replay, batch limits, ack semantics ────────────────────────────

function testReplayAndAck() {
  section("Replay: oldest-first, batch limit, ack-then-delete");
  const dir = tempSpoolDir();
  const spool = createSpool({ dir, maxDiskMb: 50 });
  const events = [0, 1, 2].map((i) => makeEvent(i));
  spool.append(events);

  const first = spool.nextBatch(2);
  assertEq(first.events.map((e: any) => e.i), [0, 1], "nextBatch(2) returns the 2 oldest events");

  // Delivery "failed" — no ack. Same events must come back.
  const retry = spool.nextBatch(2);
  assertEq(retry.events.map((e: any) => e.i), [0, 1], "un-acked batch is re-served on the next call");
  retry.ack();

  assertEq(segmentFiles(dir).length, 1, "segment file survives a partial ack (events still pending)");

  const rest = spool.nextBatch(2);
  assertEq(rest.events.map((e: any) => e.i), [2], "replay resumes after the acked events");
  rest.ack();
  rest.ack(); // idempotent — must not corrupt state

  assertEq(segmentFiles(dir).length, 0, "segment file deleted only after all its events were acked");
  assertEq(spool.nextBatch(2), null, "nextBatch() null once drained");
  assertEq(spool.hasData(), false, "hasData() false once drained");
}

// ── Section 4: segment rotation + interleaved append during replay ────────────

function testRotation() {
  section("Segment rotation (cap per file, trim = whole-file delete)");
  const dir = tempSpoolDir();
  const spool = createSpool({ dir, maxDiskMb: 50, segmentMaxBytes: 300 });

  for (let i = 0; i < 12; i++) spool.append([makeEvent(i)]);
  assert(spool.segmentCount() > 1, `small segment cap produces multiple segments (got ${spool.segmentCount()})`);
  const oversized = segmentFiles(dir).filter((f) => fs.statSync(path.join(dir, f)).size > 300);
  assertEq(oversized.length, 0, "no segment grows past the per-segment cap");

  // Appends that arrive while the oldest segment is mid-replay must land in
  // a NEW segment and be replayed after it.
  const mid = spool.nextBatch(1);
  spool.append([makeEvent(100)]);
  mid.ack();
  const drained = drainAll(spool);
  assertEq(drained[drained.length - 1].i, 100, "append during replay lands after the older backlog");
  assertEq(drained.map((e: any) => e.i), [...Array.from({ length: 11 }, (_, k) => k + 1), 100], "replay preserves oldest-first order across segments");
}

// ── Section 5: disk bound — oldest-first eviction, drop counting ──────────────

function testBoundEviction() {
  section("Disk bound: oldest segments evicted first, drops counted");
  const dir = tempSpoolDir();
  // ~2 KB total cap, ~500 B segments → eviction granularity of a few events
  const spool = createSpool({ dir, maxDiskMb: 2048 / (1024 * 1024), segmentMaxBytes: 500 });

  const TOTAL = 100;
  let dropped = 0;
  for (let i = 0; i < TOTAL; i++) dropped += spool.append([makeEvent(i)]).dropped;

  assert(dropped > 0, `overflowing the cap drops events (dropped ${dropped})`);
  assert(spool.sizeBytes() <= 2048, `total spool size stays under the cap (${spool.sizeBytes()} B)`);

  const remaining = drainAll(spool);
  assertEq(remaining.length + dropped, TOTAL, "dropped + remaining accounts for every appended event");
  assertEq(remaining[remaining.length - 1].i, TOTAL - 1, "newest event survives eviction");
  assertEq(remaining.map((e: any) => e.i), Array.from({ length: remaining.length }, (_, k) => TOTAL - remaining.length + k),
    "surviving events are exactly the newest contiguous tail (oldest dropped first)");
}

// ── Section 6: corrupt / partial line tolerance ───────────────────────────────

function testCorruptLines() {
  section("Corrupt/partial lines are skipped, not fatal");
  const dir = tempSpoolDir();
  fs.mkdirSync(dir, { recursive: true });
  const good1 = makeEvent(1);
  const good2 = makeEvent(2);
  // Simulates a crash mid-write: garbage, a truncated JSON line, blank lines.
  fs.writeFileSync(path.join(dir, "spool-1000000000000-000000.ndjson"),
    `${JSON.stringify(good1)}\n{{{ not json at all\n\n${JSON.stringify(good2)}\n{"message":"truncat`, "utf8");
  // A segment with nothing salvageable at all.
  fs.writeFileSync(path.join(dir, "spool-1000000000001-000000.ndjson"), "complete garbage\n\x00\x01\x02\n", "utf8");

  const spool = createSpool({ dir, maxDiskMb: 50 });
  assertEq(spool.hasData(), true, "pre-existing segments are discovered at startup");
  const drained = drainAll(spool);
  assertEq(drained, [good1, good2], "only the valid lines are replayed, in order");
  assertEq(segmentFiles(dir).length, 0, "corrupt-only segment is deleted rather than looped on");
  assertEq(spool.nextBatch(10), null, "spool is cleanly empty afterwards");
}

// ── Section 7: exit-persist + startup-load round trip ─────────────────────────

function testPersistRoundTrip() {
  section("Exit-persist + startup-load round trip");
  const dir = tempSpoolDir();
  const queue = Array.from({ length: 250 }, (_, i) => makeEvent(i));

  // "Shutdown": the agent appends its in-memory queue, process ends.
  const before = createSpool({ dir, maxDiskMb: 50 });
  assertEq(before.append(queue).appended, 250, "shutdown persist appends the whole in-memory queue");

  // "Startup": a brand-new spool instance over the same directory.
  const after = createSpool({ dir, maxDiskMb: 50 });
  assertEq(after.hasData(), true, "new instance sees the persisted backlog");
  const batch = after.nextBatch(100);
  assertEq(batch.events.length, 100, "replay respects the batch-size limit");
  batch.ack();
  const rest = drainAll(after, 100);
  assertEq(100 + rest.length, 250, "every persisted event is replayed exactly once");
  assertEq(rest[rest.length - 1], queue[249], "events survive the round trip byte-for-byte");
  assertEq(after.hasData(), false, "spool empty after full replay");
}

// ── Section 8: live cap changes (central config push) ─────────────────────────

function testSetMaxDiskMb() {
  section("setMaxDiskMb: live cap shrink + disable");
  const dir = tempSpoolDir();
  const spool = createSpool({ dir, maxDiskMb: 50, segmentMaxBytes: 500 });
  for (let i = 0; i < 50; i++) spool.append([makeEvent(i)]);
  const beforeBytes = spool.sizeBytes();

  const dropped = spool.setMaxDiskMb(1024 / (1024 * 1024)); // shrink to ~1 KB
  assert(dropped > 0, `shrinking the cap evicts oldest events immediately (dropped ${dropped})`);
  assert(spool.sizeBytes() <= 1024 && spool.sizeBytes() < beforeBytes, "spool trimmed under the new cap");

  spool.setMaxDiskMb(0);
  assertEq(spool.enabled(), false, "cap of 0 disables new appends");
  assertEq(spool.append([makeEvent(999)]).appended, 0, "appends refused while disabled");
  assert(drainAll(spool).length > 0, "already-spooled events remain replayable after disabling");
}

// ── Runner ────────────────────────────────────────────────────────────────────

function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Agent Durable Disk Queue (spool) Tests");
  console.log("═══════════════════════════════════════════════════════════════");

  try {
    testDisabled();
    testAppendFormat();
    testReplayAndAck();
    testRotation();
    testBoundEviction();
    testCorruptLines();
    testPersistRoundTrip();
    testSetMaxDiskMb();
  } catch (err: any) {
    console.error(`\n💥 Test crashed: ${err.message}`);
    console.error(err.stack);
    cleanup();
    process.exit(2);
  }

  cleanup();

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");

  if (failures.length > 0) {
    console.log("\nFailed assertions:");
    failures.forEach((f) => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ All agent disk-queue tests passed!");
  process.exit(0);
}

main();
