/**
 * Candidate-file cap must be SURFACED, not silent.
 *
 * Defect (silent partial result): searchColdTier selects candidate cold objects
 * from log_object_references with `.limit(maxFiles)` (default 1000). When MORE
 * eligible objects match the tenant+time+filter predicate than the cap allows,
 * the ones past the cap were never opened — yet the result carried NO truncation
 * signal (filesEligible was the post-cap count, truncated meant only "row limit
 * hit"). So a query spanning >maxFiles cold objects silently read a subset and
 * reported as COMPLETE. The sibling read-error case is already surfaced via
 * `filesFailed`; the file-count cap was the gap.
 *
 * Fix: coldTierQuery fetches maxFiles+1, sets `filesTruncated=true` when the cap
 * bit, drops the overflow, and reports `filesTruncatedCount` (eligible-but-unread
 * objects) — mirroring how `filesFailed` / `remoteTruncated` are surfaced.
 *
 * This test drives the REAL reader with >maxFiles crafted local cold objects
 * (small maxFiles override) against a LIVE Postgres and asserts:
 *   - filesTruncated flips true and the count is exact,
 *   - rows from the DROPPED (over-cap) objects are ABSENT,
 *   - the exact-maxFiles boundary does NOT false-positive,
 *   - a healthy under-cap read reports filesTruncated=false.
 * It FAILS when the fix is reverted (filesTruncated undefined/false while whole
 * objects' rows silently vanished).
 *
 * Run: DATABASE_URL=… npx tsx tests/cold-files-truncated-signalling.test.ts
 */
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { gzipSync } from "node:zlib";
import { randomUUID } from "crypto";

const scratch = mkdtempSync(join(tmpdir(), "exsiem-coldtrunc-"));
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

// One local gzip-NDJSON cold object with a single row for `tenant` at time `t`.
// The row's `message` embeds a unique marker so we can tell which OBJECT a
// returned row came from (proving over-cap objects contributed nothing).
function makeNdjsonGz(tenant: string, t: number, marker: string): Buffer {
  const line = JSON.stringify({
    id: randomUUID(),
    timestamp: new Date(t).toISOString(),
    tenantId: tenant,
    source: "host-1",
    level: "info",
    category: "general",
    message: marker,
  });
  return gzipSync(Buffer.from(line + "\n"));
}

async function main() {
  const { db } = await import("../server/db.ts");
  const { logObjectReferences, tenants } = await import("@shared/schema");
  const { searchColdTier } = await import("../server/coldTierQuery.ts");
  const { eq } = await import("drizzle-orm");

  const tenantId = `t-coldtrunc-${randomUUID().slice(0, 8)}`;
  const t0 = Date.parse("2020-01-01T00:00:00Z"); // well outside any warm window
  const start = new Date(t0 - 3_600_000);
  const end = new Date(t0 + 30 * 24 * 3_600_000);

  try {
    await db.insert(tenants).values({ id: tenantId, name: "coldtrunc-test", contactEmail: `${tenantId}@test.local` } as any).onConflictDoNothing();
  } catch (e: any) {
    console.log(`\n[skip] could not seed tenant (${e?.message ?? e}) — is Postgres reachable + bootstrapped? DATABASE_URL=${process.env.DATABASE_URL}`);
    process.exit(0);
  }

  // Create N distinct single-row cold objects, each on its OWN partition day and
  // its own maxTimestamp so newest-first ordering (the default) is deterministic:
  // object i is `i` days after t0 → object N-1 is the newest. With maxFiles=K,
  // the reader opens the K newest (markers N-1 .. N-K) and drops the rest.
  const N = 5;
  const refRows: any[] = [];
  const markerAtIdx: string[] = [];
  for (let i = 0; i < N; i++) {
    const marker = `OBJECT_MARKER_${i}_${randomUUID().slice(0, 6)}`;
    markerAtIdx.push(marker);
    const ti = t0 + i * 24 * 3_600_000; // i days after t0
    const day = new Date(ti);
    const key = `cold/${tenantId}/obj-${i}-${randomUUID().slice(0, 6)}.ndjson.gz`;
    const blob = makeNdjsonGz(tenantId, ti, marker);
    mkdirSync(dirname(join(scratch, key)), { recursive: true });
    writeFileSync(join(scratch, key), blob);
    refRows.push({
      tenantId, objectKey: key,
      storageBackend: "local", bucketName: "local", bucketId: null,
      fileFormat: "ndjson", compressionFormat: "gzip", fileSizeBytes: blob.length,
      rowCount: 1, isEncrypted: false,
      partitionDate: day, minTimestamp: day, maxTimestamp: day,
      storageTier: "cold",
    });
  }
  await db.insert(logObjectReferences).values(refRows as any);

  try {
    // ── Cap BELOW the eligible count: truncation must be surfaced ────────────
    const K = 2;
    console.log(`\n=== ${N} eligible cold objects, maxFiles=${K} (cap bites) ===`);
    const res = await searchColdTier({ tenantId, startTime: start, endTime: end, limit: 10_000, maxFiles: K });
    const markers = new Set(res.rows.map((r: any) => r.message));
    console.log(`    rows=${res.rows.length} filesEligible=${res.filesEligible} filesScanned=${res.filesScanned} filesTruncated=${res.filesTruncated} filesTruncatedCount=${res.filesTruncatedCount} truncated=${res.truncated}`);

    ok(res.filesTruncated === true, "filesTruncated flips true when the maxFiles cap drops candidates", `got ${res.filesTruncated}`);
    ok(res.filesTruncatedCount === N - K, "filesTruncatedCount = eligible − maxFiles (exact unread count)", `got ${res.filesTruncatedCount}, expected ${N - K}`);
    ok(res.rows.length === K, "only maxFiles objects were opened → maxFiles rows", `got ${res.rows.length}`);
    ok(res.filesScanned === K, "filesScanned equals the cap, not the full eligible set", `got ${res.filesScanned}`);

    // The load-bearing correctness assertion: rows come ONLY from the newest K
    // objects (markers N-1, N-2). Rows from any DROPPED object must be absent —
    // proving the signal is honest about what was actually read.
    const expectedKept = new Set([markerAtIdx[N - 1], markerAtIdx[N - 2]]);
    const droppedMarkers = markerAtIdx.slice(0, N - K); // 0..N-K-1
    ok([...markers].every((m) => expectedKept.has(m as string)),
      "returned rows come only from the opened (newest maxFiles) objects",
      `markers=${[...markers].join(",")}`);
    ok(droppedMarkers.every((m) => !markers.has(m)),
      "NO row from a dropped over-cap object leaked into the result",
      `dropped=${droppedMarkers.join(",")}`);

    // ── Cap EXACTLY at the eligible count: must NOT false-positive ───────────
    console.log(`\n=== maxFiles=${N} (exactly the eligible count — boundary) ===`);
    const exact = await searchColdTier({ tenantId, startTime: start, endTime: end, limit: 10_000, maxFiles: N });
    console.log(`    rows=${exact.rows.length} filesTruncated=${exact.filesTruncated} filesTruncatedCount=${exact.filesTruncatedCount}`);
    ok(exact.filesTruncated === false, "exactly-maxFiles eligible does NOT report truncation (off-by-one guard)", `got ${exact.filesTruncated}`);
    ok(exact.rows.length === N, "all objects opened at the boundary", `got ${exact.rows.length}`);
    ok((exact.filesTruncatedCount ?? 0) === 0, "boundary reports zero unread objects", `got ${exact.filesTruncatedCount}`);

    // ── Cap ABOVE the eligible count: healthy read stays quiet ───────────────
    console.log(`\n=== maxFiles=${N + 10} (cap above eligible — healthy) ===`);
    const healthy = await searchColdTier({ tenantId, startTime: start, endTime: end, limit: 10_000, maxFiles: N + 10 });
    console.log(`    rows=${healthy.rows.length} filesTruncated=${healthy.filesTruncated}`);
    ok(healthy.filesTruncated === false, "under-cap read reports filesTruncated=false", `got ${healthy.filesTruncated}`);
    ok(healthy.rows.length === N, "under-cap read returns every object's rows", `got ${healthy.rows.length}`);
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
