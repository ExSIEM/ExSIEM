/** ExSIEM — release regression test. */
/**
 * Two nodes booting together both create the ingest queue's runtime tables with
 * CREATE TABLE IF NOT EXISTS. PostgreSQL does not make that safe between
 * sessions: the loser of the catalog race is answered
 *
 *   duplicate key value violates unique constraint "pg_type_typname_nsp_index"
 *
 * (SQLSTATE 23505), not a skip. The 2026-11-01 four-node drill
 * (tools/bench-cluster.ts 4) hit it on node0 and node2, and because
 * startIngestQueueDrain's only handling was `.catch(log)`, those two nodes never
 * started their drain loop — for the life of the process, with one error line
 * each and nothing else wrong anywhere.
 *
 * Two properties now hold, and this file pins both:
 *
 *   1. The queue's DDL runs in one transaction under a transaction-scoped
 *      advisory lock (INGEST_QUEUE_DDL_LOCK, server/ingestQueue.ts). Against the
 *      live database: while another session holds that lock, init does not
 *      complete; when it lets go, init completes and every table exists.
 *   2. A failed init is retried on a schedule until it succeeds or the drain is
 *      stopped, and the loop starts once it does. Driven through a fake pool
 *      whose first transaction fails the way the race fails.
 *
 * Shown to fail: with the pg_advisory_xact_lock line removed from
 * runSerializedDdl, check 1 completes while the lock is held; with the retry
 * replaced by the old `.catch(log)`, check 2 never sees the drain start.
 *
 * Needs DATABASE_URL (the repo runner provides a private clone; the tables this
 * file drops and recreates are the queue's own runtime tables).
 */
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";

process.env.INGEST_QUEUE_MODE = "pg";
// Once the loop starts it must not get to run a drain cycle inside this test.
process.env.INGEST_QUEUE_DRAIN_MS = "60000";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

if (!requireLiveDb("drain table init under the queue's DDL lock")) {
  console.log("drain-table-init-is-serialized-and-retried: NOT VERIFIED (no database)");
  process.exit(1);
}

const { startIngestQueueDrain, stopIngestQueueDrain, getIngestQueueDrainStats, initIngestQueueTables } =
  await import("../server/ingestQueueDrain");
const { INGEST_QUEUE_DDL_LOCK } = await import("../server/ingestQueue");

const RUNTIME_TABLES = ["ingest_queue", "ingest_queue_dead", "correlation_outbox", "correlation_outbox_dead"];
const admin = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });

console.log("\n── 1. The DDL runs under the queue's advisory lock (live database) ──");
{
  await admin.query(`DROP TABLE IF EXISTS ${RUNTIME_TABLES.slice().reverse().join(", ")} CASCADE`);
  const holder = await admin.connect();
  await holder.query("BEGIN");
  await holder.query("SELECT pg_advisory_xact_lock(hashtext($1))", [INGEST_QUEUE_DDL_LOCK]);

  let settled: "no" | "ok" | "err" = "no";
  let initErr: unknown;
  const init = initIngestQueueTables().then(() => { settled = "ok"; }, (e) => { settled = "err"; initErr = e; });
  await sleep(1500);
  ok(settled === "no", "while another session holds the queue's DDL lock, table init waits (not complete after 1.5 s)");

  await holder.query("COMMIT");
  holder.release();
  await init;
  ok(settled === "ok", `once the lock is released, init completes${initErr ? ` (failed: ${(initErr as any)?.message})` : ""}`);

  const { rows } = await admin.query(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ANY($1::text[]) ORDER BY 1",
    [RUNTIME_TABLES],
  );
  ok(rows.length === RUNTIME_TABLES.length, `…and all ${RUNTIME_TABLES.length} runtime tables exist (${rows.map((r: any) => r.table_name).join(", ")})`);

  let second: unknown = null;
  await initIngestQueueTables().catch((e) => { second = e; });
  ok(second === null, "a second init over existing tables is a no-op, not an error");
}

console.log("\n── 2. A failed init is retried and the loop starts once it succeeds (fake pool) ──");
function fakePool(failFirstTransactions: number) {
  const calls: string[] = [];
  let transactions = 0;
  const pool = {
    connect: async () => {
      const mine = ++transactions;
      return {
        query: async (q: string) => {
          calls.push(q);
          if (mine <= failFirstTransactions && /^\s*CREATE TABLE IF NOT EXISTS ingest_queue_dead/.test(q)) {
            const err: any = new Error('duplicate key value violates unique constraint "pg_type_typname_nsp_index"');
            err.code = "23505";
            throw err;
          }
          // The queue/security_logs compatibility check (OPS-25) reads the
          // catalog; answer with two identical column lists.
          if (/FROM pg_attribute/.test(q)) return { rows: [{ name: "id", type: "character varying", default_expr: null }] };
          return { rows: [] };
        },
        release: () => undefined,
      };
    },
  };
  return { calls, pool };
}
{
  const f1 = fakePool(1);
  startIngestQueueDrain({ pool: f1.pool, initRetryMs: [25] });
  let st = getIngestQueueDrainStats();
  const t0 = Date.now();
  while (!st.started && Date.now() - t0 < 3000) { await sleep(5); st = getIngestQueueDrainStats(); }
  stopIngestQueueDrain();
  ok(st.initAttempts === 2, `the first init failed with 23505 and a second attempt ran (${st.initAttempts} attempt(s))`);
  ok(st.started, "…and the drain loop started once init succeeded — the node drains instead of logging once and giving up");
  const locks = f1.calls.filter((q) => /pg_advisory_xact_lock/.test(q)).length;
  ok(locks >= 2 && f1.calls.includes("ROLLBACK") && f1.calls.includes("COMMIT"),
    `each attempt was one transaction under the lock (${locks} lock takes); the failed one rolled back, the good one committed`);
  ok(!f1.calls.some((q) => /CREATE TABLE IF NOT EXISTS ingest_queue\s*\(/.test(q)),
    "the queue table itself was not recreated — ensureIngestQueueTable remembers it is ready");

  const f2 = fakePool(Infinity);
  startIngestQueueDrain({ pool: f2.pool, initRetryMs: [20] });
  await sleep(70);
  const before = getIngestQueueDrainStats();
  ok(before.initAttempts >= 2 && !before.started,
    `an init that keeps failing keeps retrying (${before.initAttempts} attempts in 70 ms) and the loop never starts`);
  stopIngestQueueDrain();
  const atStop = getIngestQueueDrainStats().initAttempts;
  await sleep(80);
  const after = getIngestQueueDrainStats();
  ok(!after.initRetryPending && after.initAttempts === atStop,
    "stopIngestQueueDrain cancels the pending retry — no attempt runs after stop");
}

await admin.end();
console.log(`\n${failed ? "❌" : "✅"} drain-table-init-is-serialized-and-retried: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
