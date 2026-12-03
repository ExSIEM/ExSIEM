/** ExSIEM — release regression test. */
/**
 * Tiering writes to the bucket marked Primary, and moves an object to frozen
 * from the bucket the object actually lives in.
 *
 * getColdBucket / getFrozenBucket took `role = 'cold' LIMIT 1` with no isPrimary
 * filter and no ORDER BY, while logStorageService.getBucketForTier (and the
 * Storage Settings page's "Primary" badge) prefer the primary. With two cold
 * buckets the export went to whichever row the heap returned first. And
 * cold→frozen read every object from "the tenant's cold bucket" — so an object
 * written before the primary changed, or before any bucket existed, was read
 * from a bucket it is not in, failed, and stayed cold forever.
 *
 * The non-primary buckets here point at a directory outside the tenant's
 * storage area, which the engine refuses at use: picking one makes the export
 * (or the read) fail, so a wrong choice is visible, not silently equivalent.
 * Drives the real runTieringCycle against the database.
 *
 * Run:  DATABASE_URL=... npx tsx tests/tiering-uses-the-primary-bucket.test.ts
 */
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { gzipSync } from "node:zlib";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = "tiering-primary-bucket-tenant";
const DAY = 86_400_000;

async function main() {
  if (!process.env.DATABASE_URL) {
    // Fails closed: a green exit here would claim a check that never ran (tests/db-gates-fail-closed.test.ts).
    console.error("DATABASE_URL must be set — this gate drives the real engine against a migrated database.");
    process.exit(1);
  }
  const COLD = mkdtempSync(join(tmpdir(), "tier-primary-cold-"));
  process.env.COLD_STORAGE_PATH = COLD;
  process.env.COLD_EXPORT_DIR = COLD;

  const { db } = await import("../server/db.ts");
  const { runTieringCycle } = await import("../server/storageTieringEngine.ts");
  const { pickBucketForRole } = await import("../server/lib/bucketSelection.ts");
  const rows = async (q: any) => { const r: any = await db.execute(q); return (r.rows ?? r) as any[]; };

  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T).catch(() => {});
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'TierPrimary','tp@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO retention_policies (tenant_id, name, warm_retention_days, cold_retention_days, frozen_retention_days, auto_delete_enabled)
    VALUES (${T}, 'tier-primary', 7, 365, 3650, false)`);

  // Non-primary FIRST (so a heap-order LIMIT 1 returns it), primary second.
  const bucket = async (name: string, role: string, primary: boolean, basePath: string): Promise<string> => {
    const [b] = await rows(sql`INSERT INTO log_storage_buckets (tenant_id, name, storage_backend, bucket_name, role, is_primary, base_path, encryption_enabled)
      VALUES (${T}, ${name}, 'local', ${name}, ${role}, ${primary}, ${basePath}, false) RETURNING id`);
    return b.id;
  };
  const refused = "/srv/exsiem-not-this-tenants-area";
  const coldOther = await bucket("cold-other", "cold", false, refused);
  const coldPrimary = await bucket("cold-primary", "cold", true, "");
  const frozenOther = await bucket("frozen-other", "frozen", false, refused);
  const frozenPrimary = await bucket("frozen-primary", "frozen", true, "");

  console.log("\n=== the selection rule is the one getBucketForTier uses ===");
  ok(pickBucketForRole([{ id: "a", role: "cold", isPrimary: false }, { id: "b", role: "cold", isPrimary: true }], "cold")?.id === "b", "primary wins over order");
  ok(pickBucketForRole([{ id: "a", role: "cold", isPrimary: false }, { id: "b", role: "cold", isPrimary: false }], "cold")?.id === "a", "no primary → first in the given (newest-first) order");
  ok(pickBucketForRole([{ id: "a", role: "hot", isPrimary: true }], "cold") === null, "no bucket of the role → null");

  console.log("\n=== warm→cold writes to the primary cold bucket ===");
  const ts = new Date(Date.now() - 30 * DAY);
  for (let i = 0; i < 3; i++) {
    await db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, level, source, category, message, storage_tier)
      VALUES (${`${T}-${i}`}, ${T}, ${ts}, 'info', 'tier-gate', 'test', 'x', 'warm')`);
  }
  await runTieringCycle();
  const [ref] = await rows(sql`SELECT id, bucket_id, object_key, storage_tier FROM log_object_references WHERE tenant_id=${T}`);
  ok(ref?.bucket_id === coldPrimary, `the cold object references the PRIMARY cold bucket (${ref?.bucket_id === coldOther ? "the non-primary one" : ref?.bucket_id ?? "no object written"})`);
  ok((await rows(sql`SELECT 1 FROM security_logs WHERE tenant_id=${T}`)).length === 0, "the rows left PostgreSQL (the export succeeded)");

  console.log("\n=== cold→frozen reads where the object is, writes to the primary frozen bucket ===");
  // An object exported before any bucket existed: bytes in the cold export dir.
  const legacyKey = `cold/${T}/2025-01-01/legacy.ndjson.gz`;
  mkdirSync(dirname(join(COLD, legacyKey)), { recursive: true });
  writeFileSync(join(COLD, legacyKey), gzipSync(Buffer.from(JSON.stringify({ id: "legacy-1" }))));
  await db.execute(sql`INSERT INTO log_object_references
      (tenant_id, object_key, storage_tier, storage_backend, bucket_name, bucket_id, row_count,
       min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes)
    VALUES (${T}, ${legacyKey}, 'cold', 'local', 'local', NULL, 1, ${ts}, ${ts}, ${ts}, 'ndjson', 'gzip', 1)`);
  // Make the cold window short so both objects move, and point the tenant's
  // primary cold bucket somewhere unusable: the legacy object does NOT live there.
  await db.execute(sql`UPDATE retention_policies SET cold_retention_days = 1 WHERE tenant_id=${T}`);
  await db.execute(sql`UPDATE log_storage_buckets SET is_primary = false WHERE id=${coldPrimary}`);
  await db.execute(sql`UPDATE log_storage_buckets SET is_primary = true WHERE id=${coldOther}`);
  await runTieringCycle();

  const after = await rows(sql`SELECT object_key, storage_tier, bucket_id FROM log_object_references WHERE tenant_id=${T} ORDER BY object_key`);
  const exported = after.find((r) => r.object_key === ref?.object_key);
  const legacy = after.find((r) => r.object_key === legacyKey);
  ok(exported?.storage_tier === "frozen" && exported?.bucket_id === frozenPrimary,
    `the exported object moved to the PRIMARY frozen bucket (${exported?.storage_tier}, ${exported?.bucket_id === frozenOther ? "non-primary frozen" : exported?.bucket_id})`);
  ok(legacy?.storage_tier === "frozen" && legacy?.bucket_id === frozenPrimary,
    `an object written with no bucket was read from the cold export dir and moved (${legacy?.storage_tier}, ${legacy?.bucket_id})`);
  ok(existsSync(join(COLD, legacyKey)), "its bytes are at the frozen bucket's location (same directory here, so not deleted as a source)");

  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  rmSync(COLD, { recursive: true, force: true });

  console.log(`\n=== tiering-uses-the-primary-bucket: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ Tiering honours the primary bucket and reads each object from where it lives.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
