/** ExSIEM — release regression test. */
/**
 * Deleting a storage bucket must not orphan the archived objects that live in it,
 * and the retention purge must not report an orphan as erased.
 *
 * `log_object_references.bucket_id` is ON DELETE SET NULL. DELETE
 * /api/storage/buckets/:id used to delete the row with no reference check, so
 * every cold/frozen object in the bucket lost its location. The purge then
 * looked for those objects in the fallback COLD_EXPORT_DIR, got ENOENT, counted
 * that as "already erased", deleted the references and reported the rows purged
 * — while the real files stayed in the deleted bucket's directory, referenced by
 * nothing.
 *
 * Drives the real storage layer (storage.deleteLogStorageBucket) and the real
 * purge (purgeObjectReferencesOlderThan) against the database.
 *
 * Run:  DATABASE_URL=... npx tsx tests/bucket-delete-keeps-archived-objects-reachable.test.ts
 */
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = "bucket-delete-orphan-tenant";
const DAY = 86_400_000;

async function main() {
  if (!process.env.DATABASE_URL) {
    // Fails closed: a green exit here would claim a check that never ran (tests/db-gates-fail-closed.test.ts).
    console.error("DATABASE_URL must be set — this gate drives the real engine against a migrated database.");
    process.exit(1);
  }
  // Blank base_path buckets resolve to the cold root; set before the engine loads.
  const COLD = mkdtempSync(join(tmpdir(), "bucket-del-cold-"));
  process.env.COLD_STORAGE_PATH = COLD;
  process.env.COLD_EXPORT_DIR = COLD;

  const { db } = await import("../server/db.ts");
  const { storage } = await import("../server/storage.ts");
  const { purgeObjectReferencesOlderThan } = await import("../server/storageTieringEngine.ts");
  const rows = async (q: any) => { const r: any = await db.execute(q); return (r.rows ?? r) as any[]; };

  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'BucketDel','bd@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T}`);
  await db.execute(sql`DELETE FROM log_storage_buckets WHERE tenant_id=${T}`);

  const old = new Date(Date.now() - 400 * DAY);
  const addRef = async (key: string, bucketId: string | null, bucketName: string, tier = "frozen") => {
    await db.execute(sql`
      INSERT INTO log_object_references
        (tenant_id, object_key, storage_tier, storage_backend, bucket_name, bucket_id, row_count,
         min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes)
      VALUES (${T}, ${key}, ${tier}, 'local', ${bucketName}, ${bucketId}, 7, ${old}, ${old}, ${old}, 'ndjson', 'gzip', 1)`);
  };
  const newBucket = async (name: string): Promise<string> => {
    const [b] = await rows(sql`INSERT INTO log_storage_buckets (tenant_id, name, storage_backend, bucket_name, role, base_path)
      VALUES (${T}, ${name}, 'local', ${name}, 'cold', '') RETURNING id`);
    return b.id;
  };

  console.log("\n=== a bucket that archived objects live in cannot be deleted ===");
  const B = await newBucket("archive-b");
  await addRef(`cold/${T}/in-b-1.ndjson.gz`, B, "archive-b", "cold");
  await addRef(`cold/${T}/in-b-2.ndjson.gz`, B, "archive-b", "frozen");
  let err: any = null;
  try { await storage.deleteLogStorageBucket(B); } catch (e) { err = e; }
  ok(err?.code === "EXSIEM_BUCKET_IN_USE", `deleting a bucket with 2 object references is refused (${err?.code ?? "no error — the bucket was deleted"})`);
  ok(err?.objectCount === 2 && err?.byTier?.cold === 1 && err?.byTier?.frozen === 1, "the refusal names how many objects, per tier");
  ok(/2 archived log object/.test(String(err?.message)), "…and says so in the message the UI shows");
  ok((await rows(sql`SELECT 1 FROM log_storage_buckets WHERE id=${B}`)).length === 1, "the bucket row is still there");
  ok((await rows(sql`SELECT 1 FROM log_object_references WHERE bucket_id=${B}`)).length === 2, "both references still point at it");

  await db.execute(sql`DELETE FROM log_object_references WHERE bucket_id=${B}`);
  err = null;
  try { await storage.deleteLogStorageBucket(B); } catch (e) { err = e; }
  ok(!err && (await rows(sql`SELECT 1 FROM log_storage_buckets WHERE id=${B}`)).length === 0, "an empty bucket deletes normally");

  console.log("\n=== the route answers 409, not 500 ===");
  const routes = readFileSync(new URL("../server/routes.ts", import.meta.url), "utf8");
  const start = routes.indexOf(`app.delete("/api/storage/buckets/:id"`);
  const handler = routes.slice(start, routes.indexOf("app.post(", start));
  ok(start > 0 && /EXSIEM_BUCKET_IN_USE[^\n]*status\(409\)/.test(handler), "DELETE /api/storage/buckets/:id maps the refusal to 409 with the message");

  console.log("\n=== the purge never counts an orphan's absence from the fallback dir as erasure ===");
  // An object orphaned BEFORE this fix: its bucket row was deleted directly, so
  // bucket_id went NULL and only the bucket's name is left.
  const G = await newBucket("gone-bucket");
  await addRef(`frozen/${T}/orphan.ndjson.gz`, G, "gone-bucket");
  await db.execute(sql`DELETE FROM log_storage_buckets WHERE id=${G}`);
  const [orphan] = await rows(sql`SELECT bucket_id, bucket_name FROM log_object_references WHERE object_key=${`frozen/${T}/orphan.ndjson.gz`}`);
  ok(orphan && orphan.bucket_id === null && orphan.bucket_name === "gone-bucket", "precondition: the orphan's bucket_id was SET NULL by the old delete");
  // An object exported with NO bucket at all: bytes in COLD_EXPORT_DIR, already absent.
  await addRef(`frozen/${T}/no-bucket.ndjson.gz`, null, "local");

  const purged = await purgeObjectReferencesOlderThan(T, new Date(Date.now() - 90 * DAY), ["frozen"]);
  ok(purged === 7, `only the no-bucket object is reported erased (${purged} rows; 14 means the orphan was counted too)`);
  const left = (await rows(sql`SELECT object_key FROM log_object_references WHERE tenant_id=${T}`)).map((r) => r.object_key);
  ok(left.length === 1 && left[0].endsWith("orphan.ndjson.gz"), `the orphan's reference is retained (left: ${JSON.stringify(left)})`);

  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T}`);
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  rmSync(COLD, { recursive: true, force: true });

  console.log(`\n=== bucket-delete-keeps-archived-objects-reachable: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ A bucket with archived objects cannot be deleted, and an orphan is never reported purged.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
