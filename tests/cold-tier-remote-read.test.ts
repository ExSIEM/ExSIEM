/**
 * Cold-tier remote-backend reads (backlog #178).
 *
 * `searchColdTier` resolved every candidate ref to a LOCAL path and skipped any
 * ref whose bucket used S3/GCS/MinIO with a `remote read not wired ... yet`
 * warning. For an install that tiers cold data to object storage — the normal
 * production posture — that meant every investigation read of the cold window
 * returned ZERO rows from those objects: a complete, silent data loss that
 * surfaced as "no results" rather than an error.
 *
 * Remote refs are now downloaded through the same `LogStorageService.getRawObject`
 * the tiering engine already uses for re-hydration, staged into the existing
 * per-query tmp lifecycle, and handed to the same decoders.
 *
 * Verified here: the tmp-staging helper (including its traversal-shaped-key
 * defense, since an objectKey is remote-controlled data), plus the wiring of
 * every element of the fix. The live S3/GCS round-trip needs real object storage
 * and a DB, so it is not exercised in this unit test — see the CHANGELOG note.
 *
 * Run: npx tsx tests/cold-tier-remote-read.test.ts   (no DB required)
 */
import { mkdtempSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
const scratch = mkdtempSync(join(tmpdir(), "exsiem-coldremote-"));
process.env.COLD_STORAGE_PATH = scratch;
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync, existsSync, rmSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join as pjoin } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let pass = 0, fail = 0; const fails: string[] = [];
const ok = (c: boolean, m: string, d = "") => { if (c) { pass++; console.log("  ✓ " + m); } else { fail++; fails.push(m + (d ? " — " + d : "")); console.log("  ✗ FAIL: " + m + (d ? " — " + d : "")); } };

async function main() {
  const { writeQueryTmp } = await import("../server/coldTierQuery.ts");

  console.log("\n=== tmp staging: remote bytes become a readable path, then get wiped ===");
  const dirs: string[] = [];
  const payload = Buffer.from("hello-cold-tier");
  const p1 = await writeQueryTmp(dirs, "tenant-a/2026/01/02/part-0001.parquet", payload);
  ok(existsSync(p1), "staged object exists on disk");
  ok(readFileSync(p1).equals(payload), "staged bytes round-trip unchanged");
  ok(p1.endsWith("part-0001.parquet"), `keeps the object's basename (${p1.split("/").pop()})`);
  ok(dirs.length === 1, "the tmp dir is registered for the caller's finally-teardown");

  // An objectKey is remote-controlled metadata, so a traversal-shaped key must
  // not escape the tmp dir.
  const p2 = await writeQueryTmp(dirs, "../../../../etc/passwd", Buffer.from("x"));
  ok(p2.endsWith("/passwd") && p2.startsWith(dirs[1]),
    `traversal-shaped key is basename-only, stays inside its tmp dir (${p2})`);
  ok(!p2.includes(".."), "no '..' survives into the staged path");
  const p3 = await writeQueryTmp(dirs, "trailing/slash/", Buffer.from("y"));
  ok(existsSync(p3), `an objectKey with no basename still yields a file (${p3.split("/").pop()})`);
  ok(new Set(dirs).size === dirs.length, "each staged object gets its own tmp dir (no collisions)");

  for (const d of dirs) rmSync(d, { recursive: true, force: true });

  console.log("\n=== wiring: remote refs are read, not skipped ===");
  const src = readFileSync(pjoin(__dirname, "../server/coldTierQuery.ts"), "utf8");
  ok(!/remote read not wired in coldTierQuery yet/.test(src),
    "the 'remote read not wired yet' skip is gone");
  ok(!/skipping non-local backend ref/.test(src), "non-local refs are no longer skipped outright");
  ok(/getRawObject\(bucket, \(ref as any\)\.objectKey\)/.test(src),
    "remote bytes come from LogStorageService.getRawObject (the same path the tiering engine uses)");
  ok(/resolveBucketRow/.test(src) && /const bucketCache = new Map<string, \{ v: any \| null; at: number \}>/.test(src),
    "the bucket cache holds the full row (backend/endpoint/credentials), not just basePath");
  // The cache must EXPIRE (including negative entries): a forever-cache kept
  // using rotated-away credentials and never noticed a since-created bucket row.
  ok(/BUCKET_CACHE_TTL_MS/.test(src) && /Date\.now\(\) - hit\.at < BUCKET_CACHE_TTL_MS/.test(src),
    "bucket rows (and negative lookups) are re-read after a TTL, not cached for process lifetime");

  console.log("\n=== wiring: cost + honesty guards ===");
  // Bloom pruning must happen BEFORE the download, or a pruned remote object
  // still costs a network round-trip.
  const bloomIdx = src.indexOf("verdict === \"miss\"");
  const fetchIdx = src.indexOf("await service.getRawObject");
  ok(bloomIdx > 0 && fetchIdx > 0 && bloomIdx < fetchIdx,
    "bloom prune runs BEFORE the remote fetch (a pruned object is never downloaded)");
  ok(/COLD_REMOTE_MAX_FILES/.test(src), "a per-query remote-object cap is configurable");
  ok(/results are PARTIAL/.test(src), "hitting the cap is logged loudly, never silently truncated");
  ok(/remoteTruncated/.test(src) && /remoteFilesFailed/.test(src),
    "partial/failed remote reads are reported on the result, not swallowed");
  // A failed remote object must not be indistinguishable from an empty one.
  ok(/remote cold read failed for ref/.test(src), "a failed remote fetch is logged with its ref + key");
  // Byte accounting: transfer volume is separate so the staged tmp copy isn't double-counted.
  ok(/remoteBytesFetched \+= remoteBytes/.test(src) && !/bytesRead \+= remoteBytes/.test(src),
    "remote transfer bytes are tracked separately from decoder bytesRead (no double count)");

  console.log("\n=== wiring: encryption still applies to remote objects ===");
  ok(/const ciphertext = remoteBytes \?\? await fs\.readFile/.test(src),
    "an encrypted REMOTE object is decrypted from its downloaded bytes (not re-read from a local path)");
  ok(/writeQueryTmp\(tmpDecryptDirs/.test(src),
    "decrypted + downloaded blobs share the per-query tmp lifecycle (wiped in finally)");
}

main().then(() => {
  console.log(`\ncold-tier-remote-read: ${pass} passed, ${fail} failed`);
  try { rmSync(scratch, { recursive: true, force: true }); } catch {}
  if (fail) { for (const f of fails) console.log("  ✗ " + f); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
