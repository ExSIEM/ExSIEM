/**
 * Cross-format ordering in the cold tier: a limit-truncated read must honor the
 * newest/oldest PARTITION order across BOTH cold formats (parquet + gzip-NDJSON),
 * not read every parquet object before any ndjson object.
 *
 * Defect (wrong cold result): searchColdTier resolved candidate objects in the
 * correct partition order (step 1 ORDER BY partitionDate asc/desc), then split
 * them into a parquet[] list and an ndjson[] list and read ALL parquet BEFORE any
 * ndjson. On a cold tier migrated ndjson→parquet — legacy ndjson in the OLDEST
 * partitions, parquet in the newest — an `order:"oldest"` read (what an ExQL
 * `tail N` issues) filled its row `limit` from the NEWEST parquet rows and never
 * opened the genuinely-oldest ndjson objects. `tail` silently returned `head`:
 * the oldest events vanished with `truncated=true` but the WRONG rows.
 *
 * Fix: coldTierQuery walks the resolved objects in one partition-ordered list,
 * batching each contiguous same-format run, so a limit stays anchored to the
 * correct END of a mixed-format tier.
 *
 * This test writes a real older-ndjson + newer-parquet pair (and the mirror:
 * older-parquet + newer-ndjson) against a LIVE Postgres and asserts the
 * limit-truncated read returns rows from the intended end. It FAILS when the fix
 * is reverted (the read returns the opposite-end rows).
 *
 * Run: DATABASE_URL=… npx tsx tests/cold-mixed-format-ordering.test.ts
 */
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { gzipSync } from "node:zlib";
import { randomUUID } from "crypto";

const scratch = mkdtempSync(join(tmpdir(), "exsiem-xfmt-"));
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

function makeNdjsonGz(tenant: string, t0: number, n: number, tag: string): Buffer {
  const lines: string[] = [];
  for (let i = 0; i < n; i++) {
    lines.push(JSON.stringify({
      id: `${tag}-${i}`, timestamp: new Date(t0 + i * 60_000).toISOString(),
      tenantId: tenant, source: "host-1", level: "info", category: "general", message: `${tag} event ${i}`,
    }));
  }
  return gzipSync(Buffer.from(lines.join("\n") + "\n"));
}

async function main() {
  const { db } = await import("../server/db.ts");
  const { logObjectReferences, tenants } = await import("@shared/schema");
  const { searchColdTier } = await import("../server/coldTierQuery.ts");
  const { writeParquet } = await import("../server/parquetColdWriter.ts");
  const { eq } = await import("drizzle-orm");

  const tenantId = `t-xfmt-${randomUUID().slice(0, 8)}`;
  const tOld = Date.parse("2020-01-01T00:00:00Z"); // cold — far outside any warm window
  const tNew = Date.parse("2020-06-01T00:00:00Z");
  const start = new Date(tOld - 3_600_000);
  const end = new Date(tNew + 30 * 24 * 3_600_000);

  try {
    await db.insert(tenants).values({ id: tenantId, name: "xfmt-test", contactEmail: `${tenantId}@test.local` } as any).onConflictDoNothing();
  } catch (e: any) {
    console.log(`\n[skip] could not seed tenant (${e?.message ?? e}) — is Postgres reachable? DATABASE_URL=${process.env.DATABASE_URL}`);
    process.exit(0);
  }

  const mkRef = (objectKey: string, fmt: string, comp: string, tMin: number, tMax: number, sz: number) => ({
    tenantId, objectKey, storageBackend: "local", bucketName: "local", bucketId: null,
    fileFormat: fmt, compressionFormat: comp, fileSizeBytes: sz, rowCount: 5, isEncrypted: false,
    partitionDate: new Date(tMin), minTimestamp: new Date(tMin), maxTimestamp: new Date(tMax), storageTier: "cold",
  });
  const writeNd = async (key: string, t0: number, tag: string) => {
    const blob = makeNdjsonGz(tenantId, t0, 5, tag);
    mkdirSync(dirname(join(scratch, key)), { recursive: true });
    writeFileSync(join(scratch, key), blob);
    return blob.length;
  };
  const writePq = async (key: string, t0: number, tag: string) => {
    const rows = Array.from({ length: 5 }, (_, i) => ({
      id: `${tag}-${i}`, timestamp: new Date(t0 + i * 60_000), tenantId,
      source: "host-1", level: "info", category: "general", message: `${tag} event ${i}`,
    }));
    mkdirSync(dirname(join(scratch, key)), { recursive: true });
    await writeParquet(rows, { outputPath: join(scratch, key), compression: "SNAPPY" });
  };

  try {
    // ── Scenario A: OLDER ndjson + NEWER parquet (the ndjson→parquet migration) ──
    // `order:"oldest"` (ExQL tail) must return the OLDEST rows — the ndjson ones.
    console.log("\n=== mixed tier: OLDER ndjson + NEWER parquet, order=oldest limit=3 ===");
    const keyNdA = `cold/${tenantId}/2020-01-01/old-${randomUUID().slice(0, 6)}.ndjson.gz`;
    const keyPqA = `cold/${tenantId}/2020-06-01/new-${randomUUID().slice(0, 6)}.parquet`;
    const szNdA = await writeNd(keyNdA, tOld, "ndjOLD");
    await writePq(keyPqA, tNew, "pqNEW");
    await db.insert(logObjectReferences).values([
      mkRef(keyNdA, "ndjson", "gzip", tOld, tOld + 5 * 60_000, szNdA),
      mkRef(keyPqA, "parquet", "brotli", tNew, tNew + 5 * 60_000, 2000),
    ] as any);

    const oldest = await searchColdTier({ tenantId, startTime: start, endTime: end, limit: 3, order: "oldest" });
    const idsOldest = oldest.rows.map((r: any) => r.id);
    console.log(`    ids=${JSON.stringify(idsOldest)} truncated=${oldest.truncated}`);
    ok(idsOldest.length === 3, "oldest-first returns exactly the row limit", `got ${idsOldest.length}`);
    ok(idsOldest.every((id: string) => id.startsWith("ndjOLD")),
      "order=oldest returns the genuinely-oldest (ndjson) rows, not the newer parquet ones",
      `got ${JSON.stringify(idsOldest)}`);

    // Sanity: an UNCAPPED read still returns all 10 rows regardless of format order.
    const all = await searchColdTier({ tenantId, startTime: start, endTime: end, limit: 10_000, order: "oldest" });
    ok(all.rows.length === 10, "an uncapped mixed-format read returns every row from both formats", `got ${all.rows.length}`);

    await db.delete(logObjectReferences).where(eq(logObjectReferences.tenantId, tenantId));

    // ── Scenario B (mirror): OLDER parquet + NEWER ndjson, order=newest ──────────
    // `order:"newest"` (ExQL head) must return the NEWEST rows — the ndjson ones.
    console.log("\n=== mixed tier: OLDER parquet + NEWER ndjson, order=newest limit=3 ===");
    const keyPqB = `cold/${tenantId}/2020-01-01/old-${randomUUID().slice(0, 6)}.parquet`;
    const keyNdB = `cold/${tenantId}/2020-06-01/new-${randomUUID().slice(0, 6)}.ndjson.gz`;
    await writePq(keyPqB, tOld, "pqOLD");
    const szNdB = await writeNd(keyNdB, tNew, "ndjNEW");
    await db.insert(logObjectReferences).values([
      mkRef(keyPqB, "parquet", "brotli", tOld, tOld + 5 * 60_000, 2000),
      mkRef(keyNdB, "ndjson", "gzip", tNew, tNew + 5 * 60_000, szNdB),
    ] as any);

    const newest = await searchColdTier({ tenantId, startTime: start, endTime: end, limit: 3, order: "newest" });
    const idsNewest = newest.rows.map((r: any) => r.id);
    console.log(`    ids=${JSON.stringify(idsNewest)} truncated=${newest.truncated}`);
    ok(idsNewest.length === 3, "newest-first returns exactly the row limit", `got ${idsNewest.length}`);
    ok(idsNewest.every((id: string) => id.startsWith("ndjNEW")),
      "order=newest returns the genuinely-newest (ndjson) rows, not the older parquet ones",
      `got ${JSON.stringify(idsNewest)}`);
  } finally {
    await db.delete(logObjectReferences).where(eq(logObjectReferences.tenantId, tenantId)).catch(() => {});
    await db.delete(tenants).where(eq(tenants.id, tenantId)).catch(() => {});
    rmSync(scratch, { recursive: true, force: true });
  }

  console.log(`\n${failed === 0 ? "PASS" : "FAIL"}: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("Failures:\n - " + fails.join("\n - ")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
