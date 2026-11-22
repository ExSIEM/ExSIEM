/** ExSIEM — release regression test. */
/**
 * The spool is where an event waits when it cannot be written to its
 * destination right now. Whatever happens to the disk underneath, an event the
 * spool accepted must still be there when the disk recovers.
 *
 * Security review of 2.1405.0 (2026-11-21) reproduced four ways that was not
 * true, on the server spool (server/ingestSpool.ts) and the agent's
 * (agent/exsiem-spool.js):
 *   P4  one failed READ of a valid segment → the segment was deleted
 *   P5  a SHORT WRITE (fsync=always) → reported complete; later events gone
 *   P8  a failed DELETE of an acknowledged segment → forgotten in accounting,
 *       then replayed after a restart
 *   P9  (agent) one batch larger than the cap → the whole spool evicted
 *
 * Each fault is injected by making one `fs` call fail (or come up short) for
 * a real segment in a real temporary directory.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { createIngestSpool } from "../server/ingestSpool";

const requireCjs = createRequire(import.meta.url);
const { createSpool: createAgentSpool } = requireCjs("../agent/exsiem-spool.js");

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "spool-io-"));
const ev = (i: number) => ({ id: `e${i}`, msg: `event ${i}` });
const segs = (dir: string) => { try { return fs.readdirSync(dir).filter((n) => /^spool-.*\.ndjson$/.test(n)); } catch { return []; } };
const ids = (b: any) => (b?.events ?? []).map((e: any) => e.id).join(",");
const eio = () => Object.assign(new Error("EIO: i/o error"), { code: "EIO" });

/** Make one fs function misbehave while `during` runs, then put it back. */
function withFault<T>(name: keyof typeof fs, impl: (orig: any) => any, during: () => T): T {
  const orig = (fs as any)[name];
  (fs as any)[name] = impl(orig);
  try { return during(); } finally { (fs as any)[name] = orig; }
}

type Make = (dir: string, opts?: Record<string, unknown>) => any;
const IMPLS: Array<{ name: string; make: Make; server: boolean }> = [
  { name: "server spool", server: true, make: (dir, o = {}) => createIngestSpool({ dir, maxDiskMb: 50, ...o }) },
  { name: "agent spool", server: false, make: (dir, o = {}) => createAgentSpool({ dir, maxDiskMb: 50, ...o }) },
];

for (const { name, make, server } of IMPLS) {
  console.log(`\n=== ${name} ===`);

  console.log("  P4 — a read that fails once");
  {
    const dir = tmp(); const s = make(dir);
    s.append([ev(1), ev(2)]);
    const during = withFault("readFileSync", (orig) => (p: any, ...a: any[]) => { if (String(p).includes("spool-")) throw eio(); return orig(p, ...a); }, () => s.nextBatch(10));
    ok(during === null, "while the segment cannot be read, there is nothing to replay yet");
    ok(segs(dir).length === 1, `…and the segment is still on disk (${segs(dir).length} file)`);
    ok(s.hasData() === true, "…and the spool still says it holds data");
    ok(s.health?.().unreadableSegments === 1 && /EIO/.test(String(s.health?.().lastError ?? "")), "…and reports one unreadable segment and why");
    const again = make(dir);                          // "restarting"
    ok(ids(again.nextBatch(10)) === "e1,e2", `after a restart, with the disk readable again, both events replay (${ids(make(dir).nextBatch(10))})`);
    // Same process: once the backoff passes, it is retried without a restart.
    const b = withFault("readFileSync", (orig) => orig, () => { s.retryNow?.(); return s.nextBatch(10); });
    ok(ids(b) === "e1,e2", "…and in the same process, once it is retried");
    fs.rmSync(dir, { recursive: true, force: true });
  }
  {
    // One bad segment must not block the ones behind it.
    const dir = tmp(); const s = make(dir, { segmentMaxBytes: 40 });
    s.append([ev(1)]); s.append([ev(2)]);
    const first = segs(dir).sort()[0];
    const b = withFault("readFileSync", (orig) => (p: any, ...a: any[]) => { if (String(p).endsWith(first)) throw eio(); return orig(p, ...a); }, () => s.nextBatch(10));
    ok(ids(b) === "e2", `an unreadable oldest segment does not hold up the next one (${ids(b)})`);
    fs.rmSync(dir, { recursive: true, force: true });
  }
  {
    // A segment that is really gone is simply gone.
    const dir = tmp(); const s = make(dir);
    s.append([ev(1)]);
    for (const f of segs(dir)) fs.unlinkSync(path.join(dir, f));
    ok(s.nextBatch(10) === null && s.hasData() === false, "a segment that has vanished (ENOENT) is dropped from the view — that is not an error to retry");
    fs.rmSync(dir, { recursive: true, force: true });
  }

  console.log("  P8 — a delete that fails");
  {
    const dir = tmp(); const s = make(dir);
    s.append([ev(1), ev(2)]);
    const sizeBefore = s.sizeBytes();
    const b = s.nextBatch(10);
    withFault("unlinkSync", () => () => { throw Object.assign(new Error("EPERM: operation not permitted"), { code: "EPERM" }); },
      () => withFault("truncateSync", () => () => { throw Object.assign(new Error("EPERM"), { code: "EPERM" }); }, () => b.ack()));
    ok(segs(dir).length === 1, "the acknowledged segment could not be deleted and is still on disk");
    ok(s.sizeBytes() === sizeBefore, `its bytes are still counted (${s.sizeBytes()} of ${sizeBefore}) — the disk use is not hidden`);
    ok(s.health?.().undeletedSegments === 1 && /EPERM/.test(String(s.health?.().lastError ?? "")), "the spool reports one segment it could not delete, and why");
    ok(s.nextBatch(10) === null, "it is not replayed again in this process");
    ok(segs(dir).length === 0 && s.health?.().undeletedSegments === 0, `…and that next operation retried the delete, which now succeeds (${segs(dir).length} files left)`);
    s.append([ev(3)]);
    ok(ids(make(dir).nextBatch(10)) === "e3", "after a restart only the event that was never delivered replays");
    fs.rmSync(dir, { recursive: true, force: true });
  }
  {
    // unlink fails but the file can be emptied: nothing replays after a restart.
    const dir = tmp(); const s = make(dir);
    s.append([ev(1)]);
    const b = s.nextBatch(10);
    withFault("unlinkSync", () => () => { throw Object.assign(new Error("EPERM"), { code: "EPERM" }); }, () => b.ack());
    ok(make(dir).nextBatch(10) === null, "if the file cannot be removed it is emptied, so a restart does not replay what was delivered");
    fs.rmSync(dir, { recursive: true, force: true });
  }
  {
    // A delete that keeps failing must not turn the disk bound into "evict everything".
    const dir = tmp(); const s = make(dir, { segmentMaxBytes: 40, maxDiskMb: 0.0001 }); // ~105 bytes
    s.append([ev(1)]); s.append([ev(2)]);
    const r = withFault("unlinkSync", () => () => { throw Object.assign(new Error("EROFS"), { code: "EROFS" }); },
      () => withFault("truncateSync", () => () => { throw Object.assign(new Error("EROFS"), { code: "EROFS" }); }, () => s.append([ev(3), ev(4), ev(5)])));
    ok(typeof r.dropped === "number" && r.dropped <= 5, `enforcing the bound while deletes fail terminates and does not count phantom drops (dropped ${r.dropped})`);
    fs.rmSync(dir, { recursive: true, force: true });
  }

  if (server) {
    console.log("  P5 — a short write (fsync=always)");
    const dir = tmp(); const s = make(dir, { fsync: "always" });
    const three = [{ id: "a" }, { id: "b" }, { id: "c" }];
    let calls = 0;
    const r = withFault("writeSync", (orig) => (fd: number, buf: any, ...a: any[]) => {
      calls++;
      if (calls === 1) { const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf)); return orig(fd, b, 0, 9); }   // 9 bytes of the batch, as in the review
      return orig(fd, buf, ...a);
    }, () => s.append(three));
    ok(r.appended === 3 && r.consumed === 3, `the batch is reported as written (${r.appended} appended)`);
    ok(ids(make(dir).nextBatch(10)) === "a,b,c", `…and all three events are really on disk (${ids(make(dir).nextBatch(10))}) — the writer carried on after the short write`);
    ok(calls >= 2, `the remaining bytes took a second write (${calls} writes)`);
    fs.rmSync(dir, { recursive: true, force: true });

    const dir2 = tmp(); const s2 = make(dir2, { fsync: "always" });
    s2.append([{ id: "kept" }]);
    let n = 0;
    const r2 = withFault("writeSync", (orig) => (fd: number, buf: any) => {
      n++;
      if (n === 1) { const b = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf)); return orig(fd, b, 0, 5); }
      throw Object.assign(new Error("ENOSPC: no space left"), { code: "ENOSPC" });
    }, () => s2.append(three));
    ok(r2.appended === 0 && r2.consumed === 0, `a short write followed by a failed retry acknowledges nothing (${r2.appended} appended, ${r2.consumed} consumed) — the caller still holds the batch`);
    ok(ids(make(dir2).nextBatch(10)) === "kept", `…and leaves no torn half-record behind the events already there (${ids(make(dir2).nextBatch(10))})`);
    fs.rmSync(dir2, { recursive: true, force: true });
  } else {
    console.log("  P9 — one batch larger than the cap");
    const dir = tmp(); const s = make(dir, { maxDiskMb: 0.001, segmentMaxBytes: 256 });   // ~1 KiB
    s.append([{ id: "old", pad: "x".repeat(40) }]);
    const big = Array.from({ length: 15 }, (_, i) => ({ id: `n${i}`, pad: "x".repeat(60) }));
    const r = s.append(big);
    const kept: string[] = []; const again = make(dir);
    for (let b = again.nextBatch(100); b; b = again.nextBatch(100)) { kept.push(...b.events.map((e: any) => e.id)); b.ack(); }
    ok(s.sizeBytes() > 0 && kept.length > 0, `the spool is not emptied by one large batch (${s.sizeBytes()} bytes, ${kept.length} events kept; it was 0 and 0)`);
    ok(kept.includes("n14"), `what is kept is the NEWEST of the batch (${kept.join(",")})`);
    ok(r.dropped + kept.length === 16, `every event is either kept or counted as dropped (${r.dropped} dropped + ${kept.length} kept of 16)`);
    ok(segs(dir).length === 0 || fs.readdirSync(dir).every((f) => fs.statSync(path.join(dir, f)).size <= 256 + 80), "no segment is written larger than the segment cap (plus one event)");
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

console.log(`\n=== spool-survives-io-failures: ${passed} passed, ${failed} failed ===`);
process.exit(failed ? 1 : 0);
