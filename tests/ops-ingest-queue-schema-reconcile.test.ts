/** ExSIEM — release regression test. */
/**
 * OPS-25 — the durable ingest queue stays column-compatible with security_logs.
 *
 * ingest_queue is created `LIKE security_logs` once and drained positionally
 * (`INSERT INTO security_logs SELECT * FROM claimed`). A column security_logs
 * gained later never reached the queue, and a dropped/retyped/reordered column
 * misaligns every moved row. Readiness only checked that the table existed.
 *
 * Live: needs DATABASE_URL on a scratch database with the ExSIEM schema pushed.
 * It alters security_logs (adds and removes one column of its own) and
 * recreates the runtime queue tables.
 *
 * Run: DATABASE_URL=... npx tsx tests/ops-ingest-queue-schema-reconcile.test.ts
 */
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ||= "ops-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ||= "ops-gate-key-0123456789abcdefghijklmnopqrstuv";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

if (!requireLiveDb("OPS-25 ingest queue schema reconcile")) process.exit(1);
const drain: any = await import("../server/ingestQueueDrain");
const admin = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const COL = "ops_gate_added_col";
const cols = async (t: string) => (await admin.query(
  `SELECT attname FROM pg_attribute WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum`, [t])).rows.map((r: any) => r.attname);

try {
  await admin.query(`ALTER TABLE security_logs DROP COLUMN IF EXISTS ${COL}`);
  await admin.query(`DROP TABLE IF EXISTS ingest_queue_dead, ingest_queue CASCADE`);
  await admin.query(`CREATE TABLE ingest_queue (LIKE security_logs INCLUDING DEFAULTS)`);

  console.log("\n── a column security_logs gains later reaches the queue ──");
  await admin.query(`ALTER TABLE security_logs ADD COLUMN ${COL} text DEFAULT 'x'`);
  await drain.initIngestQueueTables();
  const q = await cols("ingest_queue");
  const l = await cols("security_logs");
  ok(q.includes(COL) && q.join(",") === l.join(","), `ingest_queue now has ${COL}, in security_logs' column order`);
  ok((await cols("ingest_queue_dead")).includes(COL), "…and so does ingest_queue_dead");

  console.log("\n── an incompatible queue holding rows is not drained into the wrong columns ──");
  await admin.query(`ALTER TABLE security_logs DROP COLUMN ${COL}`);
  await admin.query(`INSERT INTO ingest_queue (id, source, level, message, category) VALUES ('ops-q-1', 's', 'info', 'm', 'c')`);
  let err: any = null;
  try { await drain.reconcileIngestQueueSchema(); } catch (e) { err = e; }
  ok(err?.name === "IngestQueueSchemaError", `reconcile refuses (got ${err?.name ?? "no error"})`);
  ok(Number((await admin.query(`SELECT count(*) FROM ingest_queue`)).rows[0].count) === 1, "…and the queued row is still there");

  console.log("\n── an empty incompatible queue is recreated LIKE security_logs ──");
  await admin.query(`DELETE FROM ingest_queue`);
  const r = await drain.reconcileIngestQueueSchema();
  ok(r.recreated === true && (await cols("ingest_queue")).join(",") === (await cols("security_logs")).join(","), "the empty queue matches security_logs again");

  console.log("\n── the dead-letter move is by column name ──");
  ok(/jsonb_populate_record\(NULL::ingest_queue_dead/.test(drain.DEAD_MOVE_SQL), "DEAD_MOVE_SQL maps columns by name, not position");
} finally {
  await admin.query(`ALTER TABLE security_logs DROP COLUMN IF EXISTS ${COL}`).catch(() => {});
  await admin.query(`DROP TABLE IF EXISTS ingest_queue_dead, ingest_queue CASCADE`).catch(() => {});
  await admin.end();
}

console.log(`\nOPS ingest queue schema reconcile: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
