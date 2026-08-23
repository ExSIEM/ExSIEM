/**
 * The durable spool's promises are "nothing valid is ever lost" and "segments
 * capped in size". Both were true only for the easy inputs.
 *
 * PARTIAL SERIALIZATION REPORTED AS WHOLE-BATCH DURABILITY. append() skipped any
 * event JSON.stringify could not represent and returned `appended: lines.length,
 * dropped: 0` — so the skipped events were not merely lost, they were not
 * counted. Measured against the shipped code: a 3-event batch
 * [serializable, BigInt, serializable] returned {appended: 2, dropped: 0} and
 * replayed IDs [1, 3]. batchLogWriter.spill() then collapsed that to `true`
 * whenever appended > 0, and its callers — enqueue(), drainAllToSpool() on the
 * fatal-exception path — read `true` as "the whole batch is durable" and cleared
 * their buffers. The sibling forward-spool path already checked
 * `appended < overflow.length` and counted the difference, so the intended
 * accounting model existed in the same codebase.
 *
 * SEGMENT CAP NOT ENFORCED FOR AN OVERSIZED APPEND. append() serialized the whole
 * array into one chunk, rolled to a new segment once if it would not fit, and
 * then wrote the entire chunk without splitting. Measured: segmentMaxBytes=256
 * with ten ~90-byte events produced ONE 980-byte segment. That matters twice
 * over — the disk bound is enforced by deleting WHOLE segments, and replay
 * readFileSync()s a segment entirely into memory before slicing events out of
 * it, so an unbounded segment is an unbounded read on the shutdown path.
 *
 * There is also a caller-side trap the count alone cannot fix: `appended` is not
 * an input prefix, because skipped events are removed before the write. So
 * `buf.slice(appended)` — what flushBufferToSpool did — keeps an event that WAS
 * spooled and discards the one that was not. append() now reports `consumed`,
 * the input prefix it finished with.
 *
 * Behavioural: a real spool on a real temp directory.
 *
 * Usage: npx tsx tests/ingest-spool-accounting.test.ts
 */
import { mkdtempSync, readdirSync, statSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const { createIngestSpool } = await import("../server/ingestSpool");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

function withSpool<T>(opts: any, fn: (s: any, dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "spool-gate-"));
  try { return fn(createIngestSpool({ dir, ...opts }) as any, dir); }
  finally { rmSync(dir, { recursive: true, force: true }); }
}
const drain = (s: any): any[] => {
  const out: any[] = [];
  let b;
  while ((b = s.nextBatch(1000))) { out.push(...b.events); b.ack(); }
  return out;
};

console.log("\n1. An unserializable event is counted, not silently skipped (EX63-009)");
withSpool({ maxDiskBytes: 1 << 20 }, (s) => {
  const batch = [{ id: 1 }, { id: 2, bad: BigInt(1) }, { id: 3 }];
  const r = s.append(batch as any);
  ok(r.appended === 2, `two events were written [${r.appended}]`);
  ok(r.unserializable === 1, `and the one that could not be is REPORTED [${r.unserializable}] (it returned dropped:0 and no other signal)`);
  ok(r.dropped === 0, "…distinct from `dropped`, which means the disk cap evicted old segments");
  ok(r.consumed === 3, `the whole input is accounted for [${r.consumed}/3]`);
  ok(r.appended + r.unserializable === batch.length, "appended + unserializable === the input length");
  const got = drain(s).map((e: any) => e.id);
  ok(JSON.stringify(got) === JSON.stringify([1, 3]), `and exactly the written events replay [${got}]`);
});

console.log("\n2. `consumed` is an INPUT prefix, so a caller can re-buffer correctly");
withSpool({ maxDiskBytes: 1 << 20 }, (s) => {
  // The trap: with the bad event in the MIDDLE, `appended` (2) points at input
  // index 2 — the third event — which was already written.
  const batch = [{ id: 1 }, { id: 2, bad: BigInt(1) }, { id: 3 }];
  const r = s.append(batch as any);
  ok(r.consumed === batch.length,
    "a fully-written call consumes the whole input, so nothing is re-buffered");
  ok(batch.slice(r.consumed).length === 0, "…and slice(consumed) is empty");
  const wouldReQueue = batch.slice(r.appended);
  ok((wouldReQueue[0] as any)?.id === 3,
    "slice(appended) would have re-queued event 3 — which was already spooled — while losing event 2. That is why the prefix exists.");
});

console.log("\n3. Every event unserializable: accounted for, not an infinite retry");
withSpool({ maxDiskBytes: 1 << 20 }, (s) => {
  const r = s.append([{ a: BigInt(1) }, { b: BigInt(2) }] as any);
  ok(r.appended === 0 && r.unserializable === 2, `nothing written, both counted [${r.appended}/${r.unserializable}]`);
  ok(r.consumed === 2, "…and the input is fully consumed, so a caller does not retry them forever");
});

console.log("\n3b. A failed write resolves nothing — the caller keeps the whole batch");
{
  // A disk that cannot be written (ENOSPC/EROFS, or here ENOTDIR) must not be
  // reported as a partial loss: those events are still in the caller's buffer
  // and will be re-attempted, so counting them as unserializable now would count
  // the same loss again on the next try.
  const { writeFileSync, mkdtempSync: mk, rmSync: rm } = await import("fs");
  const base = mk(join(tmpdir(), "spool-gate-enospc-"));
  try {
    const blocked = join(base, "spool");
    writeFileSync(blocked, "not a directory");        // mkdirSync(dir) → ENOTDIR
    const s: any = createIngestSpool({ dir: blocked, maxDiskBytes: 1 << 20 });
    const batch = [{ id: 1 }, { id: 2, bad: BigInt(1) }, { id: 3 }];
    const r = s.append(batch as any);
    ok(r.appended === 0, `nothing was written [${r.appended}]`);
    ok(r.consumed === 0, "…so nothing is consumed and the caller retries everything");
    ok(r.unserializable === 0,
      `…and no loss is reported for events the caller still holds [${r.unserializable}]`);
    ok(batch.slice(r.consumed).length === batch.length, "…slice(consumed) returns the whole batch");
  } finally { rm(base, { recursive: true, force: true }); }
}

console.log("\n4. Segments honour segmentMaxBytes for an oversized append (EX63-010)");
withSpool({ maxDiskBytes: 1 << 20, segmentMaxBytes: 256 }, (s, dir) => {
  const n = 10;
  const r = s.append(Array.from({ length: n }, (_, i) => ({ id: i, pad: "x".repeat(80) })));
  ok(r.appended === n, `all ${n} events were written [${r.appended}]`);
  const sizes = readdirSync(dir).map((f) => statSync(join(dir, f)).size);
  ok(sizes.length > 1, `the append was split across segments [${sizes.length}] (it produced exactly one 980-byte file)`);
  const over = sizes.filter((b) => b > 256);
  ok(over.length === 0, `no segment exceeds the cap [sizes ${JSON.stringify(sizes)}]`);
  const got = drain(s).map((e: any) => e.id);
  ok(got.length === n, `every event replays [${got.length}/${n}]`);
  ok(JSON.stringify(got) === JSON.stringify([...Array(n).keys()]), "…oldest-first, in order");
});

console.log("\n5. A single event larger than the cap is stored, not split or dropped");
withSpool({ maxDiskBytes: 1 << 20, segmentMaxBytes: 128 }, (s, dir) => {
  const r = s.append([{ id: "huge", pad: "y".repeat(1000) }]);
  ok(r.appended === 1, "the oversized event is accepted (dropping a valid event is not a sanctioned loss)");
  ok(readdirSync(dir).length === 1, "…in a segment of its own");
  const got = drain(s);
  ok(got.length === 1 && (got[0] as any).id === "huge", "…and it replays intact (splitting it would corrupt the NDJSON)");
});

console.log("\n6. A mixed batch keeps its segments capped AND its accounting exact");
withSpool({ maxDiskBytes: 1 << 20, segmentMaxBytes: 256 }, (s, dir) => {
  const batch: any[] = [];
  for (let i = 0; i < 12; i++) batch.push(i % 4 === 3 ? { id: i, bad: BigInt(i) } : { id: i, pad: "z".repeat(70) });
  const bad = batch.filter((e) => typeof e.bad === "bigint").length;
  const r = s.append(batch);
  ok(r.unserializable === bad, `all ${bad} unserializable events are counted [${r.unserializable}]`);
  ok(r.appended === batch.length - bad, `and the rest are written [${r.appended}]`);
  ok(readdirSync(dir).every((f) => statSync(join(dir, f)).size <= 256), "…with every segment still under the cap");
  const got = drain(s).map((e: any) => e.id);
  ok(got.length === r.appended, `replay returns exactly what was written [${got.length}]`);
  ok(got.every((id: number, k: number) => k === 0 || id > got[k - 1]), "…still in order");
});

console.log("\n7. Callers no longer report a partial spill as durable");
{
  const strip = (p: string) =>
    readFileSync(new URL("../" + p, import.meta.url), "utf8")
      .split("\n").filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l)).join("\n");
  const writer = strip("server/batchLogWriter.ts");
  ok(!/if \(appended > 0\) \{ this\.stats\.totalSpooled \+= appended; return true; \}/.test(writer),
    "batchLogWriter.spill no longer returns true merely because SOMETHING was appended");
  ok(/return appended === entries\.length;/.test(writer),
    "…it returns true only when the whole batch reached the disk");
  ok(/spoolDroppedUnserializable/.test(writer), "…and the loss has a counter of its own");

  const fwd = strip("server/ingestForwarder.ts");
  ok(/buf\.slice\(consumed\)/.test(fwd) && !/buf\.slice\(appended\)/.test(fwd),
    "flushBufferToSpool re-buffers by the input prefix, not by the written count");
  ok(/unserializable > 0\) noteForwardDrop/.test(fwd),
    "…and counts unserializable events against the tenant's drop total");
}

console.log(`\n${failed === 0 ? "PASS" : "FAIL"}: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
