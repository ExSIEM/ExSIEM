/** ExSIEM — release regression test. */
/**
 * What the spool holds is fsynced on a timer by default, so a power cut costs
 * at most that interval of spooled events.
 *
 * WHY. The spool is where events wait when the database cannot take them. Its
 * fsync policy had two settings: `always` (fsync every append — safe, slow) and
 * `os`, the default, which never fsynced at all. With `os` a power cut lost
 * whatever the kernel had not yet written back on its own schedule: tens of
 * seconds of events a sender had been told were accepted. The journal beside it
 * was already bounded (a segment is fsynced when it rolls, every quarter to half
 * second); the spool was the gap.
 *
 * The default is now `interval`: segments appended to since the last pass are
 * fsynced together once a second (INGEST_SPOOL_FSYNC_MS). `os` and `always` are
 * still there for whoever wants them.
 *
 * WHAT THIS MEASURES. Real fsync calls, counted by wrapping fs.fsyncSync — the
 * spool imports the same `fs` object — against a real spool directory:
 *   · `interval` does not fsync inside append, and does within its period;
 *   · it fsyncs a segment once per pass however many appends it took, and does
 *     nothing when nothing was appended;
 *   · `os` never fsyncs, `always` fsyncs every append (both unchanged);
 *   · an unset or misspelt INGEST_SPOOL_FSYNC means `interval`.
 * It cannot cut the power. That fsync makes bytes durable is the kernel's
 * promise, not something a test here can observe.
 *
 * Run: npx tsx tests/the-spool-reaches-the-disk-on-a-timer.test.ts   (no database)
 */
import fs from "node:fs";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createIngestSpool, fsyncPolicyFromEnv, fsyncIntervalFromEnv } from "../server/ingestSpool";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let fsyncs = 0;
const realFsync = fs.fsyncSync;
fs.fsyncSync = ((fd: number) => { fsyncs++; return realFsync(fd); }) as typeof fs.fsyncSync;

const base = mkdtempSync(join(tmpdir(), "exsiem-spool-fsync-"));
const events = (n: number, tag: string) => Array.from({ length: n }, (_, i) => ({ id: `${tag}-${i}`, message: `event ${tag} ${i}` }));

try {
  console.log("\n=== the default policy ===");
  ok(fsyncPolicyFromEnv(undefined) === "interval", "INGEST_SPOOL_FSYNC unset means interval");
  ok(fsyncPolicyFromEnv("sometimes") === "interval", "…and so does a value that is not a policy");
  ok(fsyncPolicyFromEnv("always") === "always" && fsyncPolicyFromEnv("os") === "os", "always and os are still selectable");
  ok(fsyncIntervalFromEnv(undefined) === 1000, "the period defaults to one second");
  ok(fsyncIntervalFromEnv("5") === 100 && fsyncIntervalFromEnv("999999") === 60_000, "…and is held between 100 ms and a minute");

  console.log("\n=== interval: fsynced on the timer, not in the append ===");
  {
    const spool = createIngestSpool({ dir: join(base, "interval"), maxDiskMb: 50, fsync: "interval", fsyncIntervalMs: 150 });
    fsyncs = 0;
    const r1 = spool.append(events(100, "a"));
    const r2 = spool.append(events(100, "b"));
    const r3 = spool.append(events(100, "c"));
    ok(r1.appended + r2.appended + r3.appended === 300, "300 events are spooled in three appends");
    ok(fsyncs === 0, `no fsync happened inside the appends  [${fsyncs}]`);
    await sleep(450);
    const afterFirst = fsyncs;
    // One segment file, plus its directory because the file was new.
    ok(spool.syncStats().files === 1, `the timer fsynced the one segment once, not once per append  [${spool.syncStats().files} file fsyncs]`);
    ok(afterFirst >= 1 && afterFirst <= 2, `…in at most two calls: the file and its directory  [${afterFirst}]`);
    await sleep(450);
    ok(fsyncs === afterFirst, `with nothing appended since, later passes fsync nothing  [${fsyncs} = ${afterFirst}]`);
    spool.append(events(10, "d"));
    await sleep(450);
    ok(spool.syncStats().files === 2, `a later append is picked up by the next pass  [${spool.syncStats().files} file fsyncs]`);
    spool.append(events(10, "e"));
    const before = fsyncs;
    spool.sync();
    ok(fsyncs === before + 1, "sync() runs the pass at once — what a clean stop calls");
    ok(spool.syncStats().errors === 0, "no pass failed");
  }

  console.log("\n=== os and always keep their meaning ===");
  {
    const os = createIngestSpool({ dir: join(base, "os"), maxDiskMb: 50, fsync: "os" });
    fsyncs = 0;
    os.append(events(50, "o"));
    await sleep(350);
    ok(fsyncs === 0 && os.syncStats().passes === 0, `os never fsyncs  [${fsyncs}]`);

    const always = createIngestSpool({ dir: join(base, "always"), maxDiskMb: 50, fsync: "always" });
    fsyncs = 0;
    always.append(events(50, "x"));
    always.append(events(50, "y"));
    ok(fsyncs === 2, `always fsyncs every append, inside the append  [${fsyncs}]`);
  }

  console.log("\n=== the three callers use the default ===");
  {
    const { readFileSync } = await import("node:fs");
    const root = join(import.meta.dirname, "..");
    for (const f of ["server/batchLogWriter.ts", "server/ingestForwarder.ts"]) {
      const src = readFileSync(join(root, f), "utf8");
      ok(/fsyncPolicyFromEnv\(\)/.test(src) && /fsyncIntervalMs: fsyncIntervalFromEnv\(\)/.test(src), `${f} takes its policy and period from the environment through the shared reader`);
      ok(!/INGEST_SPOOL_FSYNC === "always" \? "always" : "os"/.test(src), `…and no longer falls back to os`);
    }
  }
} finally {
  fs.fsyncSync = realFsync;
  rmSync(base, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
