/**
 * The retention drain pages by OFFSET over a table it is deleting from. That is
 * only sound if the sort order is total.
 *
 * Both drains (`purgeObjectReferencesOlderThan`, `transitionColdToFrozen`) order
 * by a timestamp alone. Objects whose bytes cannot be erased keep their
 * reference on purpose, so the loop skips past them with a growing offset —
 * `stuckOffset += page.length - deleted`. That arithmetic assumes the rows the
 * next SELECT returns are in the same relative order as the last one.
 *
 * `ORDER BY maxTimestamp` gives no such guarantee when values tie, and ties are
 * ordinary here: a low-volume tenant's exports, or any two objects whose newest
 * row lands in the same millisecond. With ties the offset can step over an
 * object that was never processed, deferring it to a later cycle — which is a
 * miniature of the starvation 2.846.0 existed to fix.
 *
 * IMPORTANT, so this file is not read as more than it is: the tie-saturated
 * drain below passes BOTH before and after the tiebreaker was added. On
 * PostgreSQL 16 with the plan this data produces, the order happens to be
 * stable. So this is not a reproduction of a bug — it is a regression guard on
 * a property the SQL contract does not promise, plus the reason the tiebreaker
 * is cheap insurance rather than a fix for an observed failure.
 *
 * The spool-replay assertions further down ARE a real gap and do fail on revert.
 *
 * Run:  DATABASE_URL=... npx tsx tests/tiering-drain-tie-ordering.test.ts
 */
import { sql } from "drizzle-orm";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const T = "tiering-tie-order-tenant";
const DAY = 86_400_000;

async function main() {
  if (!process.env.DATABASE_URL) {
    console.log("WARN  DATABASE_URL not set — skipping (needs a live schema'd DB).");
    return;
  }
  const { db } = await import("../server/db.ts");
  const { purgeObjectReferencesOlderThan } = await import("../server/storageTieringEngine.ts");

  const count = async (where = ""): Promise<number> => {
    const r: any = await db.execute(sql.raw(
      `SELECT count(*)::int AS c FROM log_object_references WHERE tenant_id = '${T}' ${where}`));
    return Number((r.rows ?? r)[0].c);
  };

  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'TieOrder','tie@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T}`);

  // EVERY object shares one maxTimestamp — the sort key is entirely tied, which
  // is the condition the offset arithmetic is unsound under.
  const same = new Date(Date.now() - 400 * DAY);
  const DELETABLE = 100;   // local backend, file absent → ENOENT counts as erased
  const STUCK = 20;        // remote backend with NO bucketId → reference retained by design

  for (let i = 0; i < DELETABLE; i++) {
    await db.execute(sql`
      INSERT INTO log_object_references
        (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count,
         min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes)
      VALUES (${T}, ${`frozen/${T}/gone-${i}.ndjson.gz`}, 'frozen', 'local', 'local', 1,
              ${same}, ${same}, ${same}, 'ndjson', 'gzip', 1)`);
  }
  for (let i = 0; i < STUCK; i++) {
    await db.execute(sql`
      INSERT INTO log_object_references
        (tenant_id, object_key, storage_tier, storage_backend, bucket_name, bucket_id, row_count,
         min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes)
      VALUES (${T}, ${`frozen/${T}/stuck-${i}.ndjson.gz`}, 'frozen', 's3', 'remote', NULL, 1,
              ${same}, ${same}, ${same}, 'ndjson', 'gzip', 1)`);
  }

  ok(await count() === DELETABLE + STUCK, `seeded ${DELETABLE} deletable + ${STUCK} undeletable objects, ALL sharing one max_timestamp`);

  const cutoff = new Date(Date.now() - 90 * DAY);
  await purgeObjectReferencesOlderThan(T, cutoff, ["frozen"]);

  const left = await count();
  const leftStuck = await count("AND object_key LIKE '%stuck-%'");
  const leftDeletable = await count("AND object_key LIKE '%gone-%'");

  ok(leftDeletable === 0,
    `every deletable object was reached in ONE pass (${leftDeletable} left). With a tied sort key and offset paging, an object the offset stepped over is not erased this cycle — the starvation 2.846.0 fixed, in miniature`);
  ok(leftStuck === STUCK,
    `all ${STUCK} undeletable references are retained (${leftStuck}) — the drain never fakes destruction, and skipping past them is the point of the offset`);
  ok(left === STUCK, "…and nothing else survives");

  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T}`);

  console.log("\n=== the ordering is total by construction, not by the planner's habits ===");
  const { readFileSync } = await import("fs");
  const eng = readFileSync(new URL("../server/storageTieringEngine.ts", import.meta.url), "utf8");
  const engCode = eng.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok((engCode.match(/asc\(logObjectReferences\.id\)/g) || []).length === 2,
    "BOTH drains tie-break on id — the stuckOffset arithmetic assumes successive SELECTs agree on relative order, and ORDER BY on a non-unique key does not guarantee that");

  console.log("\n=== a PERMANENT ClickHouse loss must be counted, not just logged ===");
  // The spool replay writes Postgres first and treats ClickHouse as best-effort
  // — deliberately, since throwing would replay the same batch forever and the
  // spool is finite. So the cursor advances and those events are absent from the
  // raw store of record FOR GOOD. It also calls insertLogs directly rather than
  // through flush(), so it never reached the counter in the flush catch: the one
  // unrecoverable ClickHouse path in the product was the one unmetered one.
  const { batchLogWriter } = await import("../server/batchLogWriter.ts");
  // Optional-call and a numeric fallback, so the UNFIXED code fails these
  // assertions cleanly instead of throwing on a missing method at the third one
  // and hiding the rest — a negative control that crashes proves less than one
  // that fails.
  const dropped = (): number => Number((batchLogWriter.getStats() as any).clickhouseSpoolReplayDropped ?? -1);
  const record = (n: number) => (batchLogWriter as any).recordSpoolReplayClickHouseLoss?.(n);
  const before = dropped();
  ok(before >= 0, "the writer exposes a spool-replay drop counter");
  record(7);
  ok(dropped() === before + 7,
    "…and recording a loss moves it by the number of EVENTS, not batches — a 5000-event batch is not one drop");
  const afterSeven = dropped();
  record(0);
  record(-3);
  ok(dropped() === afterSeven,
    "…and a zero or negative count is ignored rather than corrupting the series");

  // The spool replay lives in batchLogWriter.ts (it moved out of index.ts when
  // the writer absorbed the replay loop); the batch variable there is chLogs.
  // Match the invariant — the ClickHouse catch records the loss by event count
  // — wherever the replay is implemented, not a historical spelling of it.
  const writerSrc = readFileSync(new URL("../server/batchLogWriter.ts", import.meta.url), "utf8");
  ok(/recordSpoolReplayClickHouseLoss\(\w+\.length\)/.test(writerSrc),
    "the spool replay's ClickHouse catch actually calls it — the counter existing is not the fix, wiring it is");
  ok(/PERMANENTLY absent from the ClickHouse tier/.test(writerSrc),
    "…and the log line says the loss is permanent, which distinguishes it from the flush path's recoverable fallback");

  const met = readFileSync(new URL("../server/routes/metrics.ts", import.meta.url), "utf8");
  ok(/exsiem_clickhouse_spool_replay_dropped_total/.test(met),
    "it is published as its OWN series — folding it into the recoverable-failure counter would report a permanent loss at the severity of a retry");

  console.log(`\ntiering-drain-tie-ordering: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("✅ The drain reaches every deletable object even when the sort key is entirely tied.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
