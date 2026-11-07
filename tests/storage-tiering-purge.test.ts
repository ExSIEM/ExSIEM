/**
 * Tier-3 defect fix — cold/frozen REMOTE purge + remote read.
 *
 * Before: the tiering engine could only physically delete LOCAL objects; remote
 * (S3/GCS/MinIO) frozen objects were skipped and their reference retained forever
 * — data never erased at retention expiry (a GDPR/PCI right-to-erasure violation).
 * Remote READ threw "not implemented", so a cold/frozen object on a remote bucket
 * could be written but never read back.
 *
 * Now logStorageService exposes symmetric getRawObject / deleteRawObject across
 * all backends, and the tiering engine erases remote bytes before dropping the DB
 * reference (truthful destruction) and reads remote bytes through the service.
 *
 * This exercises the LOCAL backend end-to-end through the public API (no network),
 * proves idempotency + traversal guards, and locks in the remote wiring invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

import { readFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
async function throwsAsync(fn: () => Promise<any>): Promise<boolean> {
  try { await fn(); return false; } catch { return true; }
}

const { LogStorageService } = await import("../server/logStorageService.ts");
const svc = new (LogStorageService as any)({} as any);

// A local bucket's directory must lie inside its tenant's storage area,
// <COLD_STORAGE_PATH>/tenants/<tenant> (server/lib/localStoragePath.ts), and
// never under /tmp — checked every time it is used, so this one is built there.
const coldRoot = mkdtempSync(join(__dirname, "..", ".tiering-purge-"));
process.env.COLD_STORAGE_PATH = coldRoot;
const dir = join(coldRoot, "tenants", "tenantA", "frozen-bucket");
mkdirSync(dir, { recursive: true });
const localBucket = { storageBackend: "local", tenantId: "tenantA", basePath: dir } as any;

console.log("\n=== local backend: put → get → delete round-trip ===");
{
  const key = "frozen/tenantA/2020-01/obj-1.ndjson.gz";
  const payload = Buffer.from("hello-cold-storage");

  await svc.putRawObject(localBucket, key, payload);
  ok(existsSync(join(dir, key)), "putRawObject writes the object under basePath");

  const got = await svc.getRawObject(localBucket, key);
  ok(Buffer.isBuffer(got) && got.equals(payload), "getRawObject reads the exact bytes back");

  await svc.deleteRawObject(localBucket, key);
  ok(!existsSync(join(dir, key)), "deleteRawObject physically erases the object");

  // Idempotent: a second delete of an already-gone object must NOT throw (so a
  // half-completed purge can be retried to completion).
  let reDeleteThrew = false;
  try { await svc.deleteRawObject(localBucket, key); } catch { reDeleteThrew = true; }
  ok(!reDeleteThrew, "re-deleting an already-absent object is a no-op (idempotent erase)");

  // Read after delete must fail (the bytes are truly gone, not attested-only).
  ok(await throwsAsync(() => svc.getRawObject(localBucket, key)), "getRawObject after delete throws (bytes really gone)");
}

console.log("\n=== objectKey validation (shared guard) ===");
{
  ok(await throwsAsync(() => svc.getRawObject(localBucket, "../escape")), "getRawObject rejects '..' traversal");
  ok(await throwsAsync(() => svc.deleteRawObject(localBucket, "/abs/path")), "deleteRawObject rejects absolute key");
  ok(await throwsAsync(() => svc.deleteRawObject(localBucket, "")), "deleteRawObject rejects empty key");
  ok(await throwsAsync(() => svc.getRawObject(localBucket, "a/../../b")), "getRawObject rejects embedded traversal");
}

console.log("\n=== logStorageService: all-backend delete routing ===");
{
  const src = read("server/logStorageService.ts");
  ok(/async deleteRawObject\(bucket: LogStorageBucket, objectKey: string\)/.test(src), "public deleteRawObject exists");
  ok(/async getRawObject\(bucket: LogStorageBucket, objectKey: string\)/.test(src), "public getRawObject exists");
  for (const m of ["deleteFromGCSBucket", "deleteFromS3Bucket", "deleteFromMinioBucket", "deleteFromLocalBucket"]) {
    ok(new RegExp(`private async ${m}\\(`).test(src), `per-backend delete: ${m} implemented`);
  }
  // The router dispatches to each backend.
  const router = src.slice(src.indexOf("private async deleteFromBucket("), src.indexOf("private async deleteFromLocalBucket("));
  for (const b of ["gcs", "s3", "minio", "local"]) {
    ok(new RegExp(`case "${b}":`).test(router), `deleteFromBucket routes the ${b} backend`);
  }
  ok(/method: "DELETE"/.test(src), "S3 delete uses HTTP DELETE");
  ok(/payloadHash = sha256\(""\); \/\/ empty body for DELETE/.test(src), "S3 delete signs an empty-body payload hash");
  ok(/response\.status !== 404/.test(src), "S3 delete treats 404 as already-gone (idempotent)");
  ok(/e\?\.code !== "ENOENT"/.test(src), "local delete treats ENOENT as already-gone (idempotent)");

  // The config-based deleteArchivedLogs path had the same gap: s3/minio fell
  // through to the LOCAL deleter/reader, so remote archived bytes were never
  // erased and minio objects could not be read back.
  const delFromStorage = src.slice(src.indexOf("private async deleteFromStorage("), src.indexOf("private async deleteFromS3("));
  ok(/case "s3":/.test(delFromStorage), "deleteFromStorage now handles s3 (was gcs+local only → never erased s3/minio)");
  ok(/case "minio":/.test(delFromStorage), "deleteFromStorage now handles minio");
  const readFromStorage = src.slice(src.indexOf("private async readFromStorage("), src.indexOf("private async readFromLocal(config"));
  ok(/case "minio":/.test(readFromStorage), "readFromStorage now handles minio (was falling through to local read)");
}

console.log("\n=== storageTieringEngine: remote purge + read wired (no false attestation) ===");
{
  const eng = read("server/storageTieringEngine.ts");
  ok(/service\.deleteRawObject\(bucket, obj\.objectKey/.test(eng), "frozen purge erases remote bytes via deleteRawObject");
  ok(/reference retained for retry/.test(eng), "a failed remote erase retains the reference for retry (never fakes destruction)");
  ok(/if \(!bytesGone\) continue;/.test(eng), "the DB reference is dropped ONLY after bytes are confirmed gone");
  ok(!/remote backend '.*' delete not implemented/.test(eng), "the old 'delete not implemented' skip is gone");
  ok(/service\.getRawObject\(bucket, objectKey\)/.test(eng), "remote read routes through getRawObject (no longer 'not implemented')");
  ok(!/not implemented in tiering engine/.test(eng), "the old 'read not implemented' throw is gone");
}

console.log("\n=== the purge must DRAIN, not nibble (deletion cannot lose a race to ingest) ===");
{
  // The warm→cold export creates objects at up to BATCH_SIZE (5000) rows each in
  // a loop that runs until the warm window is empty — creation is unbounded. The
  // purge was a single `.limit(50)` per tenant per HOURLY cycle: ~250k rows/hour,
  // so any tenant above ~70 EPS accumulated expired objects faster than they
  // could ever be erased. This is the audited byte-deletion path behind
  // logRetentionDays and GDPR/PCI erasure, and the retention engine reported the
  // capped number as the enforcement RESULT, so nothing revealed the shortfall.
  const eng = read("server/storageTieringEngine.ts");
  const code = eng.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const purgeFn = code.slice(
    code.indexOf("export async function purgeObjectReferencesOlderThan"),
    code.indexOf("async function purgeExpiredObjectPage"),
  );
  ok(purgeFn.length > 0, "purgeObjectReferencesOlderThan is still locatable — these assertions must move with a rename, not pass on an empty string");
  ok(/while \(true\)/.test(purgeFn) || /while \(/.test(purgeFn),
    "the purge drains in a loop rather than erasing one fixed page per cycle");
  ok(!/\.limit\(50\)/.test(purgeFn),
    "…and no hard-coded 50-object ceiling survives: at hourly cadence that is ~250k rows/hour against unbounded object creation");
  ok(/TIER_PURGE_MAX_OBJECTS/.test(purgeFn) && /TIER_PURGE_MAX_MS/.test(purgeFn),
    "the drain is still BOUNDED — by an object budget and a wall-clock budget, so one tenant cannot monopolise the cycle");
  ok(/budgetExhausted/.test(purgeFn) && /tlog\.warn\(/.test(purgeFn) && /remaining/.test(purgeFn),
    "an exhausted budget is LOGGED with how much is still past retention — a purge that stopped early must never look like a purge that finished");
  // Oldest-first is the invariant; a tiebreaker after it does not weaken that,
  // it only orders WITHIN equal timestamps. Pinning the exact call broke on the
  // tiebreaker that made the offset paging sound.
  ok(/orderBy\(asc\(logObjectReferences\.maxTimestamp\)/.test(purgeFn),
    "…and it erases OLDEST-first, so if the budget does run out the data that has been past retention longest is the data that went");
  ok(/orderBy\(asc\(logObjectReferences\.maxTimestamp\), asc\(logObjectReferences\.id\)\)/.test(purgeFn),
    "…with a TOTAL order: the stuckOffset arithmetic assumes successive SELECTs agree on relative order, and ORDER BY on a non-unique key promises nothing for ties");
  ok(/\.offset\(stuckOffset\)/.test(purgeFn) && /stuckOffset \+= /.test(purgeFn),
    "objects whose bytes could not be erased are skipped past, not re-selected forever — they keep their reference by design (never fake destruction), so a plain re-SELECT would spin on the same page and the drain would never progress");

  // Same starvation shape one function up: unbounded creation, 50 moves per hour.
  const moveFn = code.slice(
    code.indexOf("async function transitionColdToFrozen("),
    code.indexOf("async function transitionColdToFrozenPage("),
  );
  ok(moveFn.length > 0 && !/\.limit\(50\)/.test(moveFn),
    "cold→frozen has no hard-coded 50-object ceiling either — the '6mo cold → frozen' lifecycle the engine advertises at startup never completed for a busy tenant");
  ok(/TIER_MOVE_MAX_OBJECTS/.test(moveFn) && /budgetExhausted/.test(moveFn),
    "…and it too is a bounded drain whose exhausted budget is logged (a smaller budget than the purge's — this one COPIES bytes between buckets)");
}

rmSync(coldRoot, { recursive: true, force: true });

console.log(`\n=== storage-tiering-purge: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Cold/frozen data is physically erased across all backends — no attested-but-undeleted PII.");
process.exit(0);
