/** ExSIEM — release regression test. */
/**
 * OPS-03 / OPS-04 — an eligible cold object that is not (fully) read must make
 * the cold answer incomplete. Never a silent short read.
 *
 * OPS-03: a reference marked encrypted but missing its IV/auth tag, and a local
 *   key rejected by the path-traversal guard, were skipped with a log line and
 *   counted nowhere: eligible=1, rows=0, filesFailed=0, remoteFilesFailed=0.
 * OPS-04: a malformed NDJSON record was dropped with no signal, and an object
 *   declared gzip whose leading magic was damaged was read as plain text (every
 *   line unparseable → zero rows, no failure).
 *
 * Drives the real searchColdTier body (server/coldTierQuery.ts) with its DB and
 * reader imports stubbed and real files in a temp cold directory.
 *
 * Run: npx tsx tests/ops-cold-read-completeness.test.ts
 */
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { loadModule } from "./_ops-vm-load";
import * as localStoragePath from "../server/lib/localStoragePath";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const coldDir = mkdtempSync(join(tmpdir(), "ops-cold-"));
const T = "tenant-ops";
const sqlTag: any = (s: TemplateStringsArray, ...v: any[]) => ({ s, v });
const orm = { sql: sqlTag, eq: (...x: any[]) => x, and: (...x: any[]) => x, asc: (x: any) => x, desc: (x: any) => x, gte: (...x: any[]) => x, lte: (...x: any[]) => x, inArray: (...x: any[]) => x };

function coldWith(refs: any[]) {
  const db = {
    execute: async () => ({ rows: [] }),
    select: () => ({ from: () => ({ where: () => ({ orderBy: () => ({ limit: async () => refs }) }) }) }),
  };
  return loadModule("server/coldTierQuery.ts", {
    "./db": { db },
    "@shared/schema": { logObjectReferences: {} },
    "drizzle-orm": orm,
    "./parquetColdReader": { FAST_COLUMNS: [], searchParquetFiles: async () => [] },
    "./messageBloom": { probeBloom: () => "unknown" },
    "./lib/keywordText": { coldRowHasKeywords: () => true },
    // The real tenant-area check; every ref here has bucketId null, so the
    // reader uses the cold-storage root and never consults it.
    "./lib/localStoragePath": localStoragePath,
  }, "", { NODE_ENV: "test", COLD_STORAGE_PATH: coldDir });
}

const row = (m: string) => JSON.stringify({ tenantId: T, timestamp: "2026-01-01T00:00:00Z", message: m });
const ref = (over: any) => ({ id: over.objectKey, tenantId: T, storageBackend: "local", bucketId: null, fileFormat: "ndjson", compressionFormat: "gzip", ...over });

try {
  console.log("\n── OPS-03: unreadable encrypted / traversal-rejected refs count as failed ──");
  {
    const cold = coldWith([ref({ objectKey: "cold/enc.ndjson.gz", encryptionAlgorithm: "aes-256-gcm", encryptionIv: null, encryptionAuthTag: null })]);
    const r = await cold.searchColdTier({ tenantId: T });
    ok(r.filesEligible === 1 && r.rows.length === 0 && r.filesFailed === 1,
      `local encrypted ref without IV/tag → filesFailed=1 (got eligible=${r.filesEligible} rows=${r.rows.length} filesFailed=${r.filesFailed})`);
  }
  {
    const cold = coldWith([ref({ objectKey: "cold/enc-remote.ndjson.gz", storageBackend: "s3", encryptionAlgorithm: "aes-256-gcm", encryptionIv: "00", encryptionAuthTag: null })]);
    const r = await cold.searchColdTier({ tenantId: T });
    ok(r.remoteFilesFailed === 1 && (r.filesFailed ?? 0) === 0, `remote encrypted ref without tag → remoteFilesFailed=1 in its own tier (got remote=${r.remoteFilesFailed} local=${r.filesFailed})`);
  }
  {
    const cold = coldWith([ref({ objectKey: "../../etc/passwd" })]);
    const r = await cold.searchColdTier({ tenantId: T });
    ok(r.filesFailed === 1, `traversal-rejected key → filesFailed=1, not silently empty (got ${r.filesFailed})`);
  }

  console.log("\n── OPS-04: malformed records and damaged gzip are reported ──");
  mkdirSync(join(coldDir, "cold"), { recursive: true });
  writeFileSync(join(coldDir, "cold", "mixed.ndjson.gz"), gzipSync(`{bad-json}\n${row("valid")}\n`));
  {
    const cold = coldWith([ref({ objectKey: "cold/mixed.ndjson.gz" })]);
    const r = await cold.searchColdTier({ tenantId: T });
    ok(r.rows.length === 1, "the readable row is still returned");
    ok(r.recordsMalformed === 1 && r.filesFailed === 1,
      `one malformed record → recordsMalformed=1 and the object counts as not fully read (got malformed=${r.recordsMalformed} filesFailed=${r.filesFailed})`);
  }
  {
    const gz = gzipSync(`${row("a")}\n${row("b")}\n`);
    gz[0] = 0x00; // damaged leading magic
    writeFileSync(join(coldDir, "cold", "damaged.ndjson.gz"), gz);
    const cold = coldWith([ref({ objectKey: "cold/damaged.ndjson.gz" })]);
    const r = await cold.searchColdTier({ tenantId: T });
    ok(r.filesFailed === 1 && r.rows.length === 0, `declared-gzip object with damaged magic → filesFailed=1 (got filesFailed=${r.filesFailed} rows=${r.rows.length})`);
  }
  {
    writeFileSync(join(coldDir, "cold", "plain.ndjson"), `${row("p1")}\n${row("p2")}\n`);
    const cold = coldWith([ref({ objectKey: "cold/plain.ndjson", compressionFormat: "none" })]);
    const r = await cold.searchColdTier({ tenantId: T });
    ok(r.rows.length === 2 && (r.filesFailed ?? 0) === 0 && (r.recordsMalformed ?? 0) === 0,
      `explicitly plain NDJSON remains readable and complete (rows=${r.rows.length} filesFailed=${r.filesFailed})`);
  }
} finally {
  rmSync(coldDir, { recursive: true, force: true });
}

console.log(`\nOPS cold read completeness: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
