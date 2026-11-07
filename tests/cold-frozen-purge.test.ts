/**
 * Cold→Frozen must MOVE, not copy — the cold source is reclaimed.
 *
 * When a tenant has a separate frozen bucket, transitionColdToFrozen copies the
 * object from the cold bucket to the frozen bucket (same key) and repoints the
 * reference row at the frozen bucket. It never deleted the cold-bucket source, so
 * the cold copy was orphaned — no reference row pointed at it, and every purge /
 * retention / GDPR-erasure path iterates references by their CURRENT bucket. The
 * cold bytes therefore physically survived forever, making a right-to-erasure /
 * retention attestation false.
 *
 * The transition now deletes the cold source AFTER repointing the reference
 * (crash-safe: a crash in between leaks the cold copy rather than orphaning the
 * reference), guarded so a cold/frozen misconfig sharing one physical store can't
 * delete the just-written frozen copy. This pins the real local-backend delete,
 * the same-store guard, and the transition wiring. DB-free.
 *
 * Usage: npx tsx tests/cold-frozen-purge.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { mkdtempSync, writeFileSync, existsSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
async function threw(fn: () => Promise<unknown>): Promise<boolean> {
  try { await fn(); return false; } catch { return true; }
}

async function main() {
  const { deleteFromBucket, samePhysicalStore } = await import("../server/storageTieringEngine.ts");

  console.log("\n=== deleteFromBucket physically removes a local object ===");
  // Inside its tenant's storage area (<COLD_STORAGE_PATH>/tenants/<tenant>),
  // not /tmp: the delete refuses any other directory (server/lib/localStoragePath.ts).
  const coldRoot = mkdtempSync(join(dirname(fileURLToPath(import.meta.url)), "..", ".cold-frozen-purge-"));
  process.env.COLD_STORAGE_PATH = coldRoot;
  const coldDir = join(coldRoot, "tenants", "tenant-a", "cold");
  const key = "cold/tenant-a/2026-07/batch-1.ndjson.gz";
  const full = join(coldDir, key);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, "ciphertext-bytes");
  ok(existsSync(full), "cold source object exists before the transition");

  const coldBucket = { id: "c1", storageBackend: "local", tenantId: "tenant-a", basePath: coldDir };
  await deleteFromBucket(coldBucket, key);
  ok(!existsSync(full), "deleteFromBucket removes the cold-bucket source bytes");

  // Idempotent: deleting an already-absent object does not throw.
  ok(!(await threw(() => deleteFromBucket(coldBucket, key))), "deleting an already-absent object is a no-op (idempotent), not an error");

  // Path traversal is refused.
  ok(await threw(() => deleteFromBucket(coldBucket, "../../etc/passwd")), "a path-traversal objectKey is rejected");

  console.log("\n=== samePhysicalStore guards a shared cold/frozen location ===");
  const frozenElsewhere = { id: "f1", storageBackend: "local", basePath: mkdtempSync(join(tmpdir(), "exsiem-frozen-")) };
  ok(samePhysicalStore(coldBucket, coldBucket) === true, "identical local basePath → same store (delete must be skipped)");
  ok(samePhysicalStore(coldBucket, frozenElsewhere) === false, "different local basePath → distinct store (safe to delete cold source)");
  ok(samePhysicalStore({ storageBackend: "s3", bucketName: "b", customEndpoint: "", region: "us" },
                       { storageBackend: "s3", bucketName: "b", customEndpoint: "", region: "us" }) === true,
     "same remote bucketName/endpoint/region → same store");
  ok(samePhysicalStore({ storageBackend: "s3", bucketName: "cold" },
                       { storageBackend: "s3", bucketName: "frozen" }) === false,
     "different remote bucketName → distinct store");
  ok(samePhysicalStore({ storageBackend: "local", basePath: coldDir },
                       { storageBackend: "s3", bucketName: "x" }) === false,
     "different backend → distinct store");

  console.log("\n=== transitionColdToFrozen reclaims the cold source (source-invariant) ===");
  const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server", "storageTieringEngine.ts"), "utf8");
  const fn = src.slice(src.indexOf("async function transitionColdToFrozen"), src.indexOf("async function purgeFrozenData"));
  ok(/deleteFromBucket\(coldBucket!?, finalKey\)/.test(fn), "the transition deletes the cold source (deleteFromBucket(coldBucket, finalKey))");
  ok(/!samePhysicalStore\(coldBucket!?, frozenBucket!?\)/.test(fn), "the delete is guarded by the same-physical-store check");
  // The delete must come AFTER the reference is repointed (crash-safety ordering).
  const repointIdx = fn.indexOf("bucketId: frozenBucket");
  const deleteIdx = fn.indexOf("deleteFromBucket(coldBucket");
  ok(repointIdx > 0 && deleteIdx > repointIdx, "the cold-source delete runs AFTER the reference is repointed to frozen (crash-safe)");

  rmSync(coldRoot, { recursive: true, force: true });
  console.log(`\n=== cold-frozen-purge: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Cold→Frozen now MOVES the object — purged/erased data no longer survives in cold storage.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
