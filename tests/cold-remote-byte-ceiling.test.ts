/**
 * Cold-tier read-path audit fixes F-005 + F-006.
 *
 *  - F-005 (memory safety): remote cold objects were buffered COMPLETELY with
 *    no per-object byte ceiling — COLD_REMOTE_MAX_FILES capped object COUNT
 *    only, so one malformed/oversized/compromised object could OOM a search
 *    worker (tenant-triggerable availability). Now: a per-object ceiling
 *    (COLD_REMOTE_MAX_OBJECT_BYTES, default 256 MB) checked BEFORE buffering
 *    (ref-row size in coldTierQuery; S3 Content-Length + streamed count and
 *    GCS metadata in logStorageService), plus a per-query TOTAL transfer
 *    budget (COLD_REMOTE_MAX_TOTAL_BYTES, default 2 GB). Over-cap objects are
 *    surfaced through the existing remoteFilesFailed / remoteTruncated
 *    plumbing so partial results stay honest.
 *  - F-006 (result correctness): concurrent parquet decoding appended rows to
 *    one shared array in COMPLETION order, so a limit-bounded search returned
 *    a different top-N set run to run. Now results are collected per
 *    source-file ordinal and assembled in the caller's file priority order,
 *    with the limit applied after assembly — identical to serial execution,
 *    while decode stays concurrent.
 *
 * The S3 byte cap is exercised end-to-end against a local HTTP object store;
 * the parquet determinism fix end-to-end against real parquet files. The
 * DB-bound coldTierQuery wiring and the GCS metadata check are pinned with
 * source invariants (house style — see cold-tier-remote-read.test.ts).
 *
 * Run: npx tsx tests/cold-remote-byte-ceiling.test.ts   (no DB required)
 */
// Must be set BEFORE the module under test is imported: the ceiling is read
// into a module-level constant at import time.
process.env.COLD_REMOTE_MAX_OBJECT_BYTES = "4096";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { createServer } from "node:http";
import type { Socket } from "node:net";
import { mkdtempSync, readFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");
const scratch = mkdtempSync(join(tmpdir(), "exsiem-bytecap-"));

let pass = 0, fail = 0; const fails: string[] = [];
const ok = (c: boolean, m: string, d = "") => { if (c) { pass++; console.log("  ✓ " + m); } else { fail++; fails.push(m + (d ? " — " + d : "")); console.log("  ✗ FAIL: " + m + (d ? " — " + d : "")); } };

async function rejects(p: Promise<any>): Promise<Error | null> {
  try { await p; return null; } catch (e: any) { return e; }
}

// ── F-005: S3 per-object byte ceiling (behavioral, local object store) ────────
async function testS3ByteCap() {
  console.log("\n=== F-005: S3 read enforces COLD_REMOTE_MAX_OBJECT_BYTES ===");
  const { LogStorageService } = await import("../server/logStorageService.ts");
  const service: any = new (LogStorageService as any)({} as any);

  const sockets = new Set<Socket>();
  const server = createServer((req, res) => {
    res.on("error", () => {});
    if (req.url?.includes("declared-big")) {
      // Honest Content-Length far above the 4096-byte cap. The reader must
      // reject on the header alone — before buffering a single body byte.
      res.writeHead(200, { "Content-Length": "999999999" });
      res.write("x"); // never ends — an aborted client is the only way out
    } else if (req.url?.includes("chunked-big")) {
      // No Content-Length (chunked). The streamed byte count must trip the cap.
      res.writeHead(200);
      const chunk = Buffer.alloc(8192, 0x61);
      for (let i = 0; i < 16; i++) res.write(chunk);
      res.end();
    } else {
      res.writeHead(200, { "Content-Length": "10" });
      res.end("0123456789");
    }
  });
  server.on("connection", (s) => { sockets.add(s); s.on("close", () => sockets.delete(s)); });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as any).port;
  const bucket: any = {
    name: "cold", bucketName: "coldbucket", storageBackend: "s3",
    bucketRegion: "us-east-1", awsAccessKeyId: "test-ak", awsSecretAccessKey: "test-sk",
    customEndpoint: `http://127.0.0.1:${port}`,
  };

  const e1 = await rejects(service.readFromS3Bucket(bucket, "cold/declared-big.parquet"));
  ok(!!e1 && /COLD_REMOTE_MAX_OBJECT_BYTES/.test(e1.message),
    "an object whose Content-Length exceeds the cap is rejected before buffering", e1?.message ?? "resolved");
  ok(!!e1 && /refusing to buffer/.test(e1?.message ?? ""),
    "the declared-size rejection happens at the header precheck (not mid-stream)");

  const e2 = await rejects(service.readFromS3Bucket(bucket, "cold/chunked-big.parquet"));
  ok(!!e2 && /COLD_REMOTE_MAX_OBJECT_BYTES/.test(e2.message),
    "a chunked response with no Content-Length is capped on ACTUAL streamed bytes", e2?.message ?? "resolved");
  ok(!!e2 && /mid-download — aborted/.test(e2?.message ?? ""),
    "the over-cap stream is aborted mid-download, not buffered to completion");

  const buf = await service.readFromS3Bucket(bucket, "cold/small-ok.parquet");
  ok(Buffer.isBuffer(buf) && buf.toString() === "0123456789",
    "an under-cap object still round-trips byte-for-byte");

  for (const s of sockets) s.destroy();
  await new Promise<void>((r) => server.close(() => r()));
}

// ── F-006: concurrent parquet decode returns a deterministic, serial-order result ─
async function testDeterministicParquet() {
  console.log("\n=== F-006: searchParquetFiles result is deterministic (query order, not completion order) ===");
  const { writeParquet } = await import("../server/parquetColdWriter.ts");
  const { searchParquetFiles } = await import("../server/parquetColdReader.ts");

  // file0 is deliberately much LARGER (slower to decode) than the later files:
  // under the old shared-racing-counter code the small late files typically
  // finished first and consumed the limit ahead of file0.
  const mkRows = (fileTag: string, n: number) => Array.from({ length: n }, (_, i) => ({
    id: `${fileTag}-${String(i).padStart(5, "0")}`,
    timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000),
    tenantId: "t1", source: "srcA", sourceIp: "10.0.0.1",
    level: "info", message: `row ${i} of ${fileTag}`,
  }));
  const files: string[] = [];
  const sizes = [2000, 40, 40, 40];
  for (let f = 0; f < sizes.length; f++) {
    const p = join(scratch, `file${f}.parquet`);
    await writeParquet(mkRows(`f${f}`, sizes[f]), { outputPath: p, compression: "SNAPPY" });
    files.push(p);
  }

  const q = { tenantId: "t1", limit: 100 } as any;
  const serial = await searchParquetFiles(files, q, { concurrency: 1 });
  const ids = (rows: any[]) => rows.map((r) => r.id).join(",");

  ok(serial.length === 100 && serial.every((r: any) => String(r.id).startsWith("f0-")),
    "serial baseline: a limit of 100 is filled entirely from the first (highest-priority) file");

  let stable = true, matchesSerial = true;
  for (let run = 0; run < 5; run++) {
    const conc = await searchParquetFiles(files, q, { concurrency: 4 });
    if (ids(conc) !== ids(serial)) matchesSerial = false;
    const again = await searchParquetFiles(files, q, { concurrency: 4 });
    if (ids(conc) !== ids(again)) stable = false;
  }
  ok(matchesSerial, "concurrency=4 returns EXACTLY the serial result (same rows, same order) on every run");
  ok(stable, "repeated concurrent runs are identical to each other (no completion-order race)");

  // A limit that spans files must take files in caller order: all of f0, all
  // of f1, then the first 10 rows of f2 — and nothing from f3.
  const spanning = await searchParquetFiles(files, { tenantId: "t1", limit: 2050 } as any, { concurrency: 4 });
  const tally: Record<string, number> = {};
  for (const r of spanning as any[]) tally[String(r.id).slice(0, 2)] = (tally[String(r.id).slice(0, 2)] ?? 0) + 1;
  ok(spanning.length === 2050 && tally["f0"] === 2000 && tally["f1"] === 40 && tally["f2"] === 10 && !tally["f3"],
    `a limit spanning files takes them strictly in priority order (got ${JSON.stringify(tally)})`);
  ok(ids(spanning as any[]) === ids(await searchParquetFiles(files, { tenantId: "t1", limit: 2050 } as any, { concurrency: 1 })),
    "the spanning result equals serial execution row-for-row");
}

// ── Source invariants: wiring that needs a DB / GCS to exercise live ──────────
function testSourceInvariants() {
  console.log("\n=== source invariants: byte-cap wiring (coldTierQuery / logStorageService / exqlEngine) ===");
  const ct = read("server/coldTierQuery.ts");
  ok(/COLD_REMOTE_MAX_OBJECT_BYTES/.test(ct) && /268_435_456/.test(ct),
    "coldTierQuery: per-object ceiling is env-tunable (COLD_REMOTE_MAX_OBJECT_BYTES) with a 256 MB default");
  ok(/COLD_REMOTE_MAX_TOTAL_BYTES/.test(ct) && /2_147_483_648/.test(ct),
    "coldTierQuery: per-query transfer budget is env-tunable (COLD_REMOTE_MAX_TOTAL_BYTES) with a 2 GB default");
  // The ref-row size precheck must run BEFORE the download, and an over-cap
  // object must surface as a FAILED remote read (honest partial results).
  const sizeIdx = ct.indexOf("knownSize > REMOTE_MAX_OBJECT_BYTES");
  const fetchIdx = ct.indexOf("await service.getRawObject");
  ok(sizeIdx > 0 && fetchIdx > 0 && sizeIdx < fetchIdx,
    "coldTierQuery: the per-object size check runs BEFORE the remote fetch (over-cap object is never downloaded)");
  ok(/knownSize > REMOTE_MAX_OBJECT_BYTES\) \{[\s\S]{0,400}?remoteFailed\+\+; continue;/.test(ct),
    "coldTierQuery: an over-ceiling object counts as a FAILED remote read (remoteFilesFailed), not a silent skip");
  ok(/remoteBytesFetched >= REMOTE_MAX_TOTAL_BYTES\) \{ remoteSkippedOverCap\+\+; continue; \}/.test(ct),
    "coldTierQuery: crossing the total-byte budget stops further remote fetches and marks the answer PARTIAL (remoteTruncated)");

  const ls = read("server/logStorageService.ts");
  ok(/bufferResponseCapped\(response, objectKey\)/.test(ls) && !/if \(!response\.ok\) throw new Error\(`S3 GET failed: \$\{response\.status\}`\);\s*return Buffer\.from\(await response\.arrayBuffer\(\)\);/.test(ls),
    "logStorageService: the S3 read buffers through the byte-capped helper, never a bare arrayBuffer()");
  ok(/content-length/.test(ls) && /mid-download — aborted/.test(ls),
    "logStorageService: the cap checks declared Content-Length first AND enforces on streamed bytes");
  // GCS: the metadata size check must precede file.download() in BOTH readers
  // (bucket-based and config-based).
  const gcsChecks = ls.split("file.getMetadata()").length - 1;
  const capBeforeDownload = /getMetadata\(\);[\s\S]{0,400}?REMOTE_MAX_OBJECT_BYTES[\s\S]{0,400}?file\.download\(\)/.test(ls);
  ok(gcsChecks >= 2 && capBeforeDownload,
    "logStorageService: both GCS readers check metadata size BEFORE download");

  const exql = read("server/exqlEngine.ts");
  ok(/COLD_REMOTE_MAX_TOTAL_BYTES/.test(exql),
    "exqlEngine: the queryPlan truncation warning names the byte budget too, not just the file cap");

  console.log("\n=== source invariants: deterministic parquet assembly ===");
  const pr = read("server/parquetColdReader.ts");
  ok(!/const results: ColdRow\[\] = \[\];/.test(pr) && !/limit - results\.length/.test(pr),
    "parquetColdReader: the shared completion-order results array (racing counter) is gone");
  ok((pr.match(/assembleInFileOrder\(perFile, limit\)/g) ?? []).length >= 2,
    "parquetColdReader: BOTH the in-process and worker-pool paths assemble per-file results in caller order");
  ok(/completedPrefixRows/.test(pr) && /CONTIGUOUS/.test(pr),
    "parquetColdReader: the early stop only fires on a contiguous completed prefix (cannot change the result vs serial)");
}

async function main() {
  await testS3ByteCap();
  await testDeterministicParquet();
  testSourceInvariants();
}

main().then(() => {
  console.log(`\ncold-remote-byte-ceiling: ${pass} passed, ${fail} failed`);
  try { rmSync(scratch, { recursive: true, force: true }); } catch {}
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); try { rmSync(scratch, { recursive: true, force: true }); } catch {}; process.exit(1); });
