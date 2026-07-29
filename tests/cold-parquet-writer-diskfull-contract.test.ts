/**
 * Cold-tier parquet WRITER — disk-full write must throw catchably, never crash.
 *
 * Round 4, Lane A fault-injection: `writeParquet` (server/parquetColdWriter.ts)
 * serialises a warm→cold batch to a Parquet file, and storageTieringEngine's
 * `_transitionWarmToColdLocked` calls it inside a per-tenant try/catch. That
 * caller relies on a CATCHABLE THROW when the write fails: on a throw it rolls
 * back, deletes the orphan tmp file, and leaves the warm source rows in Postgres
 * for the next cycle. A COMPLETE, permanent silent-loss (the batch's rows are
 * hard-deleted from PG right after a "successful" export) is only avoided if the
 * failure is observable to that try/catch.
 *
 * The bug: @dsnp/parquetjs issues writes it never awaits — `ParquetWriter`'s
 * constructor fires `writeHeader()` and `writeBloomFilters()`/`writeIndex()`
 * fire `writeSection()` — each an `oswrite` promise (`stream.write(buf, cb)`).
 * When the disk is full (ENOSPC), a pipe breaks (EPIPE), or a quota trips
 * (EDQUOT), the write callback errors and those un-awaited promises REJECT with
 * no handler. That unhandled rejection escapes writeParquet's own try/catch and
 * (via the process-level unhandledRejection/uncaughtException handler) crashes
 * the tiering worker — bypassing the caller's per-tenant guard entirely.
 *
 * The fix routes parquetjs through a CapturingFileSink that never surfaces a
 * write error to parquetjs's un-awaited promises; the swallowed error is
 * re-thrown by writeParquet AFTER close(). So: a catchable throw, NO unhandled
 * rejection, and the on-disk file is discarded by the caller.
 *
 * We simulate a permanently-write-erroring device with /dev/full (every write
 * returns ENOSPC). We register an unhandledRejection listener purely to COUNT +
 * absorb the escape (without it the reverted/buggy build would abort the test
 * process): with the fix the count stays 0; reverting the fix makes it >= 1 and
 * this test FAILS.
 *
 * Run: npx tsx tests/cold-parquet-writer-diskfull-contract.test.ts   (no DB)
 */
import { existsSync } from "fs";
import { mkdtempSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

let pass = 0, fail = 0; const fails: string[] = [];
const ok = (c: boolean, m: string, d = "") => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m + (d ? " — " + d : "")); console.log("  ✗ FAIL: " + m + (d ? " — " + d : "")); }
};

// Count any unhandled rejection that escapes writeParquet (the crash vector).
let escapedRejections = 0;
const onUnhandled = () => { escapedRejections++; };
process.on("unhandledRejection", onUnhandled);

const scratch = mkdtempSync(join(tmpdir(), "exsiem-pq-diskfull-"));

function makeRows(n: number) {
  return Array.from({ length: n }, (_, i) => ({
    id: `id-${i}`,
    timestamp: new Date(Date.now() - i * 1000),
    tenantId: "t1",
    source: "src" + (i % 4),
    level: "info",
    category: "general",
    message: "the quick brown fox jumps over the lazy dog ".repeat(2) + i,
    sourceIp: "10.0.0." + (i % 250),
    port: 443,
    threatScore: i % 100,
  }));
}

async function main() {
  const { writeParquet } = await import("../server/parquetColdWriter.ts");
  const { ParquetReader } = await import("@dsnp/parquetjs");

  // ── 1. Success path is unchanged: every row lands in a valid, readable file ──
  {
    const out = join(scratch, "ok.parquet");
    const N = 777;
    const res = await writeParquet(makeRows(N) as any, { outputPath: out });
    ok(res.rowCount === N, "success: result.rowCount equals the input row count", `got ${res.rowCount}`);
    const reader = await ParquetReader.openFile(out);
    const cur = reader.getCursor();
    let count = 0; while (await cur.next()) count++;
    await reader.close();
    ok(count === N, "success: every row is durably present in the readable parquet", `read ${count}`);
  }

  // ── 2. Disk-full path: throw catchably, WITHOUT an escaping unhandled rejection.
  if (!existsSync("/dev/full")) {
    console.log("  (skip) /dev/full not present — cannot simulate ENOSPC on this host");
  } else {
    escapedRejections = 0;
    let threw = false;
    let threwCode: string | undefined;
    try {
      await writeParquet(makeRows(3000) as any, { outputPath: "/dev/full" });
    } catch (e: any) {
      threw = true;
      threwCode = e?.code;
    }
    // Let any un-awaited internal rejection surface (reported on a later tick).
    await new Promise((r) => setTimeout(r, 300));

    ok(threw, "disk-full: writeParquet REJECTS (the caller can catch it)", `threw=${threw}`);
    ok(
      threwCode === "ENOSPC",
      "disk-full: the thrown error carries the real ENOSPC write failure",
      `code=${threwCode}`,
    );
    ok(
      escapedRejections === 0,
      "disk-full: NO unhandled rejection escapes (would crash the tiering worker, bypassing its per-tenant try/catch)",
      `escaped=${escapedRejections}`,
    );
  }
}

main()
  .catch((e) => { console.error(e); fail++; fails.push("threw: " + (e?.message ?? String(e))); })
  .finally(() => {
    process.off("unhandledRejection", onUnhandled);
    rmSync(scratch, { recursive: true, force: true });
    console.log(`\n${pass} passed, ${fail} failed`);
    if (fail > 0) { console.log("FAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
    console.log("ALL PASS");
  });
