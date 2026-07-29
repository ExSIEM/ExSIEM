/**
 * Fault injection: LOCAL cold-object read failures must be surfaced, not swallowed.
 *
 * Defect (silent partial result): searchColdTier resolved every LOCAL ref and, on
 *   - a missing on-disk blob (ref exists, file gone: disk failure / bad restore),
 *   - a corrupt/truncated gzip body,
 *   - a local encrypted blob that fails to decrypt (wrong IV / bad GCM tag),
 * fell through a bare `continue` that returned FEWER rows with `truncated=false`
 * and NO failure counter. The whole remote-failure plumbing exists
 * (remoteFilesFailed, surfaced as a query-plan WARNING) but had no LOCAL
 * counterpart — so a long-range investigation over locally-tiered cold data that
 * lost/corrupted an object presented a PARTIAL answer as COMPLETE. That is exactly
 * the anti-forensics failure mode the cold tier is supposed to make impossible.
 *
 * Fix: coldTierQuery now counts these as `filesFailed` (mirroring
 * remoteFilesFailed), and exqlEngine surfaces it in the query plan.
 *
 * This test injects both faults against a LIVE Postgres and asserts filesFailed
 * reflects them. It FAILS when the fix is reverted (filesFailed === 0 while a
 * whole object's rows silently vanished).
 *
 * Run: DATABASE_URL=… npx tsx tests/cold-local-read-failure-accounting.test.ts
 */
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { gzipSync } from "node:zlib";
import { randomUUID } from "crypto";

const scratch = mkdtempSync(join(tmpdir(), "exsiem-coldfail-"));
process.env.COLD_STORAGE_PATH = scratch;
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://exsiem:exsiem@localhost:5432/exsiem";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-at-least-32-chars-long-aaaa";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);
process.env.EXSIEM_OFFLINE = "true";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string, detail = "") => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg + (detail ? ` — ${detail}` : "")); console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
};

// One local gzip-NDJSON cold object with `n` rows for `tenant`, in [t0, t0+n min).
function makeNdjsonGz(tenant: string, t0: number, n: number): Buffer {
  const lines: string[] = [];
  for (let i = 0; i < n; i++) {
    lines.push(JSON.stringify({
      id: randomUUID(),
      timestamp: new Date(t0 + i * 60_000).toISOString(),
      tenantId: tenant,
      source: "host-1",
      level: "info",
      category: "general",
      message: `event ${i}`,
    }));
  }
  return gzipSync(Buffer.from(lines.join("\n") + "\n"));
}

async function main() {
  const { db } = await import("../server/db.ts");
  const { logObjectReferences, tenants } = await import("@shared/schema");
  const { searchColdTier } = await import("../server/coldTierQuery.ts");
  const { eq, sql } = await import("drizzle-orm");

  const tenantId = `t-coldfail-${randomUUID().slice(0, 8)}`;
  const t0 = Date.parse("2020-01-01T00:00:00Z"); // well outside any warm window
  const start = new Date(t0 - 3_600_000);
  const end = new Date(t0 + 30 * 24 * 3_600_000);

  // A tenant row is required by the FK on log_object_references.tenant_id.
  try {
    await db.insert(tenants).values({ id: tenantId, name: "coldfail-test", contactEmail: `${tenantId}@test.local` } as any).onConflictDoNothing();
  } catch (e: any) {
    console.log(`\n[skip] could not seed tenant (${e?.message ?? e}) — is Postgres reachable + bootstrapped? DATABASE_URL=${process.env.DATABASE_URL}`);
    process.exit(0);
  }

  // Object A: valid, 3 rows, written to disk.
  // Object B: corrupt gzip body (gzip magic present, payload garbage).
  // Object C: reference exists but the on-disk blob is MISSING (never written).
  const keyA = `cold/${tenantId}/2020-01-01/valid-${randomUUID().slice(0, 6)}.ndjson.gz`;
  const keyB = `cold/${tenantId}/2020-01-01/corrupt-${randomUUID().slice(0, 6)}.ndjson.gz`;
  const keyC = `cold/${tenantId}/2020-01-01/missing-${randomUUID().slice(0, 6)}.ndjson.gz`;

  const blobA = makeNdjsonGz(tenantId, t0, 3);
  mkdirSync(dirname(join(scratch, keyA)), { recursive: true });
  writeFileSync(join(scratch, keyA), blobA);
  // Corrupt: real gzip magic bytes (0x1f 0x8b) so the reader takes the gunzip
  // path, then garbage so gunzip throws (truncated/bit-rotted object).
  writeFileSync(join(scratch, keyB), Buffer.concat([Buffer.from([0x1f, 0x8b, 0x08, 0x00]), Buffer.from("not-a-real-gzip-stream")]));
  // keyC: intentionally NOT written to disk.

  const baseRef = (objectKey: string, rows: number, sizeBytes: number) => ({
    tenantId, objectKey,
    storageBackend: "local", bucketName: "local", bucketId: null,
    fileFormat: "ndjson", compressionFormat: "gzip", fileSizeBytes: sizeBytes,
    rowCount: rows, isEncrypted: false,
    partitionDate: new Date(t0), minTimestamp: new Date(t0), maxTimestamp: new Date(t0 + 3 * 60_000),
    storageTier: "cold",
  });

  await db.insert(logObjectReferences).values([
    baseRef(keyA, 3, blobA.length),
    baseRef(keyB, 3, 26),
    baseRef(keyC, 3, blobA.length),
  ] as any);

  try {
    // ── Fault 1: corrupt + missing object alongside a valid one ──────────────
    console.log("\n=== injected: 1 valid + 1 corrupt-gzip + 1 missing local cold object ===");
    const res = await searchColdTier({ tenantId, startTime: start, endTime: end, limit: 10_000 });
    console.log(`    rows=${res.rows.length} filesEligible=${res.filesEligible} filesScanned=${res.filesScanned} filesFailed=${res.filesFailed} truncated=${res.truncated}`);

    ok(res.rows.length === 3, "only the valid object's rows come back", `got ${res.rows.length}`);
    ok(res.filesEligible === 3, "all three refs were eligible (selected from the index)", `got ${res.filesEligible}`);
    ok((res.filesFailed ?? 0) === 2,
      "both unreadable local objects (corrupt + missing) are counted in filesFailed",
      `got ${res.filesFailed}`);
    // The load-bearing assertion: a partial answer must NOT look complete.
    ok((res.filesFailed ?? 0) > 0 && res.rows.length < 3 * 3,
      "a short read over failed local objects is surfaced, not silently presented as complete");

    // ── Control: with only the valid object, filesFailed stays 0 ─────────────
    console.log("\n=== control: delete the two broken refs, only the valid object remains ===");
    await db.delete(logObjectReferences).where(sql`${logObjectReferences.objectKey} IN (${keyB}, ${keyC})`);
    const clean = await searchColdTier({ tenantId, startTime: start, endTime: end, limit: 10_000 });
    console.log(`    rows=${clean.rows.length} filesFailed=${clean.filesFailed}`);
    ok(clean.rows.length === 3, "valid-only search returns all rows", `got ${clean.rows.length}`);
    ok((clean.filesFailed ?? 0) === 0, "a healthy read reports zero failed files", `got ${clean.filesFailed}`);
  } finally {
    // Cleanup: refs (+cascade), tenant, scratch dir.
    await db.delete(logObjectReferences).where(eq(logObjectReferences.tenantId, tenantId)).catch(() => {});
    await db.delete(tenants).where(eq(tenants.id, tenantId)).catch(() => {});
    rmSync(scratch, { recursive: true, force: true });
  }

  console.log(`\n${failed === 0 ? "PASS" : "FAIL"}: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("Failures:\n - " + fails.join("\n - ")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
