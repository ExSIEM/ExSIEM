/**
 * Cold-tier parquet reader — worker-pool path must count failed files.
 *
 * Round 399, Lane B fault: a cold parquet object that is present-but-unreadable
 * (corrupt footer / truncated body / worker crash) must be surfaced as a FAILED
 * file so coldTierQuery folds it into `filesFailed` and marks the answer PARTIAL.
 * The in-process reader path (searchParquetFiles, concurrency>=1) already does
 * this via `opts.failures.count++`. The worker_threads pool path
 * (searchViaWorkerPool, engaged when filePaths.length >= COLD_WORKER_THRESHOLD
 * or opts.useWorkerPool=true) previously logged the worker error but returned
 * an empty row set WITHOUT incrementing opts.failures — so an operator who
 * lowered COLD_WORKER_THRESHOLD silently lost the failed-file signal: a corrupt
 * cold parquet dropped its rows and the partial answer looked COMPLETE
 * (filesFailed under-reported). This is the exact silent-partial-data-loss the
 * in-process path was hardened against.
 *
 * Drives the REAL reader over a real valid parquet + a corrupt file, on BOTH
 * paths, and asserts (a) the good file's rows are still returned and (b) the
 * corrupt file is counted in opts.failures.
 *
 * Run: npx tsx tests/cold-parquet-worker-failure-accounting.test.ts   (no DB)
 */
import { mkdtempSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

let pass = 0, fail = 0; const fails: string[] = [];
const ok = (c: boolean, m: string, d = "") => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m + (d ? " — " + d : "")); console.log("  ✗ FAIL: " + m + (d ? " — " + d : "")); }
};

const scratch = mkdtempSync(join(tmpdir(), "exsiem-cold-worker-fail-"));

async function main() {
  const { writeParquet } = await import("../server/parquetColdWriter.ts");
  const { searchParquetFiles } = await import("../server/parquetColdReader.ts");

  // A real, valid parquet with 5 rows for tenant t1.
  const good = join(scratch, "good.parquet");
  await writeParquet(
    Array.from({ length: 5 }, (_, i) => ({
      id: `g-${i}`,
      timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000),
      tenantId: "t1", source: "srcA", level: "info", message: `row ${i}`,
    })),
    { outputPath: good, compression: "SNAPPY" },
  );

  // A present-but-unreadable "parquet": no PAR1 magic → ParquetReader.openFile
  // throws → the reader must count it as a FAILED file, not an empty one.
  const corrupt = join(scratch, "corrupt.parquet");
  writeFileSync(corrupt, Buffer.from("not a parquet file — corrupt footer/truncated body"));

  const q = { tenantId: "t1", limit: 100 } as any;
  const files = [good, corrupt];

  // ── Control: in-process path already accounts for the failure ───────────────
  {
    const failures = { count: 0 };
    const rows = await searchParquetFiles(files, q, { concurrency: 2, useWorkerPool: false, failures });
    ok(rows.length === 5, "in-process path: the 5 good rows are still returned", `got ${rows.length}`);
    ok(failures.count === 1, "in-process path: the corrupt file is counted in opts.failures", `count=${failures.count}`);
  }

  // ── Under test: worker-pool path must ALSO account for the failure ──────────
  {
    const failures = { count: 0 };
    const rows = await searchParquetFiles(files, q, { concurrency: 2, useWorkerPool: true, failures });
    ok(rows.length === 5, "worker-pool path: the 5 good rows are still returned (not dropped as complete)", `got ${rows.length}`);
    ok(
      failures.count === 1,
      "worker-pool path: the corrupt file is counted in opts.failures (else filesFailed under-reports → partial answer looks complete)",
      `count=${failures.count}`,
    );
  }
}

main()
  .catch((e) => { console.error(e); fail++; fails.push("threw: " + (e?.message ?? String(e))); })
  .finally(() => {
    rmSync(scratch, { recursive: true, force: true });
    console.log(`\n${pass} passed, ${fail} failed`);
    if (fail > 0) { console.log("FAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
    console.log("ALL PASS");
  });
