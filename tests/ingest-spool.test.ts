/**
 * Server-side durable ingest spool (server/ingestSpool.ts) — the zero-drop
 * safety net. Proves the guarantees that make "no log ever dropped for
 * performance" true: durable append, oldest-first at-least-once replay,
 * survival across a simulated process restart, corrupt-line tolerance, and that
 * the ONLY loss is a bounded-disk eviction that is counted (never silent).
 *
 * Pure fs — runs without a DB. Uses a temp dir.
 */
import { mkdtempSync, rmSync, writeFileSync, readdirSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { createIngestSpool, workerSpoolDir } from "../server/ingestSpool";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, name: string) { if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); } else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); } }
function eq(got: any, exp: any, name: string) { const o = JSON.stringify(got) === JSON.stringify(exp); if (!o) process.stdout.write(`     got ${JSON.stringify(got)} expected ${JSON.stringify(exp)}\n`); ok(o, name); }
function section(n: string) { console.log(`\n── ${n} ──`); }

const root = mkdtempSync(join(tmpdir(), "exsiem-ingestspool-"));
type Ev = { id: string; msg: string };
const ev = (id: string): Ev => ({ id, msg: `event-${id}` });

// ── Append + basic accounting ────────────────────────────────────────────────
section("append + accounting");
{
  const dir = join(root, "a");
  const s = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  ok(s.enabled(), "enabled with a positive cap");
  ok(!s.hasData(), "empty at start");
  const r = s.append([ev("1"), ev("2"), ev("3")]);
  eq(r, { appended: 3, dropped: 0, unserializable: 0, consumed: 3 },
     "append 3 → appended 3, dropped 0, nothing unserializable, whole input consumed");
  ok(s.hasData(), "hasData after append");
  ok(s.sizeBytes() > 0, "sizeBytes > 0");
}

// ── Oldest-first, at-least-once replay ───────────────────────────────────────
section("at-least-once replay");
{
  const dir = join(root, "b");
  const s = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  s.append([ev("1"), ev("2")]);
  const b1 = s.nextBatch(10)!;
  eq(b1.events.map((e) => e.id), ["1", "2"], "first batch returns all events");
  // Do NOT ack → the same events must come back (delivery failed).
  const b2 = s.nextBatch(10)!;
  eq(b2.events.map((e) => e.id), ["1", "2"], "un-acked batch is redelivered (no loss)");
  b2.ack();
  ok(!s.hasData(), "acked segment removed → spool empty");
  eq(s.nextBatch(10), null, "empty spool returns null");
}

// ── Survives a simulated restart (a new spool over the same dir replays) ─────
section("durability across restart");
{
  const dir = join(root, "c");
  const s1 = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  s1.append([ev("1"), ev("2"), ev("3")]);
  // Simulate a crash BEFORE replay: drop the in-memory instance, make a new one.
  const s2 = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  ok(s2.hasData(), "fresh instance sees the spooled data on disk");
  const b = s2.nextBatch(10)!;
  eq(b.events.map((e) => e.id), ["1", "2", "3"], "all 3 recovered after restart");
  b.ack();
  ok(!s2.hasData(), "drained after ack");
}

// ── Partial ack: crash mid-replay re-sends the unacked remainder ─────────────
section("partial ack");
{
  const dir = join(root, "d");
  const s = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  s.append([ev("1"), ev("2"), ev("3"), ev("4")]);
  const b1 = s.nextBatch(2)!;      // first 2
  eq(b1.events.map((e) => e.id), ["1", "2"], "batch of 2");
  b1.ack();
  const b2 = s.nextBatch(2)!;      // next 2
  eq(b2.events.map((e) => e.id), ["3", "4"], "remaining 2 after partial ack");
  b2.ack();
  ok(!s.hasData(), "fully drained");
}

// ── Corrupt/partial lines are skipped, never fatal ───────────────────────────
section("corrupt-line tolerance");
{
  const dir = join(root, "e");
  const s = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  s.append([ev("1"), ev("2")]);
  // Append a torn line (as a crash mid-write would leave) to the segment file.
  const seg = readdirSync(dir).find((n) => n.startsWith("spool-"))!;
  writeFileSync(join(dir, seg), '{"id":"3","msg":"ok"}\n{"id":"4",tr', { flag: "a" });
  const s2 = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  const b = s2.nextBatch(10)!;
  eq(b.events.map((e) => e.id), ["1", "2", "3"], "valid lines recovered, torn line skipped");
  b.ack();
}

// ── Bounded disk: the ONLY loss, and it is counted ───────────────────────────
section("disk bound (only sanctioned loss, counted)");
{
  const dir = join(root, "f");
  // Tiny caps so a few appends overflow: 1 KB segments, 2 KB disk.
  const s = createIngestSpool<Ev>({ dir, maxDiskMb: 2 / 1024, segmentMaxBytes: 1024 });
  let totalDropped = 0;
  for (let i = 0; i < 200; i++) {
    const big = { id: String(i), msg: "x".repeat(200) };
    totalDropped += s.append([big]).dropped;
  }
  ok(totalDropped > 0, "over-cap appends drop whole oldest segments (counted, not silent)");
  ok(s.sizeBytes() <= 2 * 1024 + 1024, "on-disk size stays within the cap (+1 segment slack)");
}

// ── Cap of 0 disables appends but keeps existing data replayable ─────────────
section("cap semantics");
{
  const dir = join(root, "g");
  const s = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  s.append([ev("1")]);
  s.setMaxDiskMb(0);
  ok(!s.enabled(), "cap 0 → disabled");
  eq(s.append([ev("2")]), { appended: 0, dropped: 0, unserializable: 0, consumed: 0 },
     "append is a no-op when disabled (and consumes nothing, so the caller keeps the event)");
  const b = s.nextBatch(10)!;
  eq(b.events.map((e) => e.id), ["1"], "already-spooled data still replayable when disabled");
}

// ── fsync=always path works (durability knob) ────────────────────────────────
section("fsync=always");
{
  const dir = join(root, "h");
  const s = createIngestSpool<Ev>({ dir, maxDiskMb: 50, fsync: "always" });
  eq(s.append([ev("1"), ev("2")]), { appended: 2, dropped: 0, unserializable: 0, consumed: 2 },
     "fsync=always append works");
  const s2 = createIngestSpool<Ev>({ dir, maxDiskMb: 50 });
  eq(s2.nextBatch(10)!.events.map((e) => e.id), ["1", "2"], "fsync=always data recovered after restart");
}

// ── workerSpoolDir keeps per-worker dirs separate ────────────────────────────
section("workerSpoolDir");
{
  ok(workerSpoolDir("/base", 0).endsWith("w0"), "worker 0 → /base/w0");
  ok(workerSpoolDir("/base", 3).endsWith("w3"), "worker 3 → /base/w3");
  ok(workerSpoolDir("/base", -1).endsWith("w0"), "negative clamps to w0");
}

rmSync(root, { recursive: true, force: true });

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Ingest spool: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
console.log("\n✅ Durable, at-least-once, restart-safe — the only loss is a counted disk-bound eviction.");
