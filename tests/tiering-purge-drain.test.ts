/**
 * The retention purge must DRAIN its backlog, not nibble at it.
 *
 * `purgeObjectReferencesOlderThan` is the audited byte-deletion path behind
 * `logRetentionDays` enforcement and GDPR/PCI right-to-erasure. It used to take
 * a single `.limit(50)` page per tenant per HOURLY cycle.
 *
 * The other side of that arithmetic is unbounded: the warm→cold export writes
 * objects of up to BATCH_SIZE (5000) rows each in a loop that runs until the
 * warm window is empty. So a tenant sustaining more than ~70 events/sec created
 * expired objects faster than 50/hour could ever erase them, the backlog grew
 * without bound, and the retention engine reported the CAPPED number as the
 * enforcement result — so the operator saw a purge that looked like it worked.
 *
 * A structural assertion (the loop exists) is not enough here; this is the
 * behavioural one. It seeds a backlog well past any single page and asserts the
 * table is actually empty afterwards.
 *
 * Local-backend objects with no bucketId resolve under COLD_EXPORT_DIR; the file
 * is absent, `unlink` returns ENOENT, and the engine treats already-absent bytes
 * as gone (idempotent erase). That exercises the real code path with no
 * filesystem setup.
 *
 * Run:  DATABASE_URL=... npx tsx tests/tiering-purge-drain.test.ts
 */
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = "tiering-purge-drain-tenant";
const DAY = 86_400_000;

async function main() {
  if (!process.env.DATABASE_URL) {
    console.log("WARN  DATABASE_URL not set — skipping (needs a live schema'd DB).");
    return;
  }
  const { db } = await import("../server/db.ts");
  const { purgeObjectReferencesOlderThan } = await import("../server/storageTieringEngine.ts");

  const expiredCount = async (): Promise<number> => {
    const r: any = await db.execute(sql`SELECT count(*)::int AS c FROM log_object_references WHERE tenant_id=${T}`);
    return Number((r.rows ?? r)[0].c);
  };

  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'PurgeDrain','pd@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T}`);

  // 137 expired objects: comfortably past the old 50-object page, and not a
  // multiple of it — a page-boundary bug would show as a remainder, not a clean
  // zero.
  const N = 137;
  const ROWS_PER_OBJ = 11;
  const old = new Date(Date.now() - 400 * DAY);
  for (let i = 0; i < N; i++) {
    await db.execute(sql`
      INSERT INTO log_object_references
        (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count,
         min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes)
      VALUES (${T}, ${`frozen/${T}/absent-${i}.ndjson.gz`}, 'frozen', 'local', 'local', ${ROWS_PER_OBJ},
              ${old}, ${old}, ${old}, 'ndjson', 'gzip', 1)`);
  }
  // One object still INSIDE the retention window — the drain must not touch it.
  const recent = new Date(Date.now() - 1 * DAY);
  await db.execute(sql`
    INSERT INTO log_object_references
      (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count,
       min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes)
    VALUES (${T}, ${`frozen/${T}/keep-me.ndjson.gz`}, 'frozen', 'local', 'local', ${ROWS_PER_OBJ},
            ${recent}, ${recent}, ${recent}, 'ndjson', 'gzip', 1)`);

  ok(await expiredCount() === N + 1, `seeded ${N} expired objects + 1 in-window object`);

  const cutoff = new Date(Date.now() - 90 * DAY);
  const purgedRows = await purgeObjectReferencesOlderThan(T, cutoff, ["frozen"]);

  // The load-bearing assertion. Under the old single-page purge this returns
  // 50*11 = 550 and leaves 87 expired objects behind, cycle after cycle.
  ok(purgedRows === N * ROWS_PER_OBJ,
    `ONE call erased the whole backlog: ${purgedRows} rows (expected ${N * ROWS_PER_OBJ}) — a single 50-object page would have returned ${50 * ROWS_PER_OBJ}`);

  const left = await expiredCount();
  ok(left === 1, `exactly the in-window object survives (${left} reference(s) left)`);

  const r: any = await db.execute(sql`SELECT object_key FROM log_object_references WHERE tenant_id=${T}`);
  ok((r.rows ?? r)[0]?.object_key?.includes("keep-me"),
    "…and it is the RIGHT one: the drain is still gated on maxTimestamp < cutoff, so nothing inside the retention window was erased");

  // Idempotent: a second pass over an empty backlog erases nothing and does not spin.
  const second = await purgeObjectReferencesOlderThan(T, cutoff, ["frozen"]);
  ok(second === 0, "a second call over a drained backlog erases nothing (terminates rather than looping on the in-window row)");

  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T}`);

  console.log(`\n=== tiering-purge-drain: ${passed} passed, ${failed} failed ===`);
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ The retention purge drains its backlog in one cycle — deletion cannot lose a race to ingest.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
