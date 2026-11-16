/** ExSIEM — release regression test. */
/**
 * The high-throughput staging table is write-ahead logged: a log accepted into
 * it survives a database crash.
 *
 * WHERE THIS CAME FROM. SYSLOG_STAGING_TABLE=true sends batch ingest to
 * security_logs_staging — no indexes, so COPY is fast — and a background drain
 * moves the rows into security_logs. The table was created UNLOGGED, and
 * PostgreSQL empties an unlogged table during crash recovery, so every row
 * accepted and not yet drained was lost if the database went down. The docs
 * said so and called it a trade. A SIEM does not make that trade (2026-11-16).
 *
 * The table is now LOGGED. Keeping the write-ahead log costs part of the
 * speed-up and not most of it: 100,000 rows, PG 16, 2 cores, median of five —
 * 240 ms unlogged, 468 ms logged, 9,512 ms straight into the indexed table.
 *
 * Verified by hand, not here (CI cannot kill its database): with rows in
 * staging, PostgreSQL stopped with `-m immediate` and restarted — the logged
 * table kept every row, an unlogged one came back empty.
 *
 * WHAT IT HOLDS (against the real database).
 *   1. Nothing creates the staging table UNLOGGED.
 *   2. The mode creates it logged; with the mode off it is not created.
 *   3. An existing UNLOGGED staging table — any upgraded install — is made
 *      logged, and keeps its rows.
 *   4. Batch ingest writes to staging only in staging mode AND once the table
 *      is known to be logged. If it cannot be made so, the batch goes straight
 *      to security_logs: slower, nothing lost.
 *   5. Rows left in staging by an earlier run are moved into security_logs
 *      when the mode is off, instead of sitting where nothing reads them.
 *
 * Run: npx tsx --env-file=.env tests/staging-table-survives-a-crash.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
delete process.env.SYSLOG_STAGING_TABLE; // the flusher reads it at import: off, as on a default install

const { pool } = await import("../server/db");
const { storage } = await import("../server/storage");
const { ensureDurableStagingTable, stagingWritesAllowed, _resetStagingDurabilityForTest } = await import("../server/lib/stagingDurability");
const { drainLeftoverStaging } = await import("../server/stagingFlusher");

let passed = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};
const one = async (q: string, params: unknown[] = []) => (await pool.query(q, params)).rows[0];
const persistence = async () => (await one(`SELECT c.relkind k, c.relpersistence p FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relname = 'security_logs_staging' AND n.nspname = current_schema()`)) ?? null;
const dropStaging = async () => { await pool.query(`DROP VIEW IF EXISTS security_logs_staging`).catch(() => {}); await pool.query(`DROP TABLE IF EXISTS security_logs_staging`); _resetStagingDurabilityForTest(); };

const TENANT = `stg-${randomUUID().slice(0, 8)}`;
const MARK = `staging-durability ${TENANT}`;
await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1::text, $1::text, 'stg@example.invalid') ON CONFLICT (id) DO NOTHING`, [TENANT]);
const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ id: randomUUID(), timestamp: new Date(), source: "stg-test", level: "info", message: `${MARK} #${i}`, category: "general", tenantId: TENANT }));
const inMain = async () => Number((await one(`SELECT count(*) n FROM security_logs WHERE tenant_id = $1`, [TENANT])).n);
const inStaging = async () => Number((await one(`SELECT count(*) n FROM security_logs_staging WHERE tenant_id = $1`, [TENANT])).n);

try {
  // 1 — the source
  const offenders: string[] = [];
  const walk = (dir: string) => { for (const e of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
    const rel = path.join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== "node_modules") walk(rel); continue; }
    if (!/\.(ts|mjs|js|sql|sh)$/.test(e.name)) continue;
    if (/CREATE\s+UNLOGGED\s+TABLE[^;`]*security_logs_staging/i.test(fs.readFileSync(path.join(ROOT, rel), "utf8"))) offenders.push(rel);
  } };
  for (const d of ["server", "tools", "scripts", "shared", "migrations"]) if (fs.existsSync(path.join(ROOT, d))) walk(d);
  check("nothing in server, tools, scripts, shared or migrations creates the staging table UNLOGGED", offenders.length === 0, offenders.join(", "));

  // 2 — created logged, and only when the mode asks
  await dropStaging();
  check("mode off, no table: none is created", (await ensureDurableStagingTable(false)) === "absent" && (await persistence()) === null);
  const created = await ensureDurableStagingTable(true);
  const p2 = await persistence();
  check("mode on: the table is created write-ahead logged", created === "created" && p2?.k === "r" && p2?.p === "p", `${created} ${JSON.stringify(p2)}`);
  check("asked again, it is left as it is", (await ensureDurableStagingTable(true)) === "already-durable");

  // 3 — an upgraded install
  await dropStaging();
  await pool.query(`CREATE UNLOGGED TABLE security_logs_staging (LIKE security_logs)`);
  await pool.query(`INSERT INTO security_logs_staging (id, timestamp, source, level, message, category, tenant_id, storage_tier, created_at) SELECT gen_random_uuid()::text, now(), 'stg-test', 'info', $2 || ' old #' || g, 'general', $1, 'hot', now() FROM generate_series(1, 3) g`, [TENANT, MARK]);
  check("(an unlogged staging table with three accepted rows is in place)", (await persistence())?.p === "u" && (await inStaging()) === 3);
  const upgraded = await ensureDurableStagingTable(false);
  check("an existing unlogged staging table is made logged, even with the mode off", upgraded === "made-durable" && (await persistence())?.p === "p", `${upgraded} ${JSON.stringify(await persistence())}`);
  check("…and keeps its rows", (await inStaging()) === 3, String(await inStaging()));

  // 5 — leftovers are carried into security_logs when the mode is off
  const before5 = await inMain();
  const moved = await drainLeftoverStaging();
  check("rows left in staging are moved into security_logs when the mode is off", moved >= 3 && (await inStaging()) === 0 && (await inMain()) === before5 + 3, `moved ${moved}, staging ${await inStaging()}, main ${await inMain()}`);
  check("with nothing left, the leftover drain moves nothing", (await drainLeftoverStaging()) === 0);

  // 4 — where a batch goes
  _resetStagingDurabilityForTest();
  check("mode off: staging writes are not allowed", (await stagingWritesAllowed()) === false);
  const m0 = await inMain();
  await storage.createSecurityLogBatch(rows(4) as any);
  check("mode off: a batch goes straight to security_logs", (await inMain()) === m0 + 4 && (await inStaging()) === 0, `main ${await inMain()} staging ${await inStaging()}`);

  process.env.SYSLOG_STAGING_TABLE = "true";
  await dropStaging();
  check("mode on, table not yet there: the first question creates it logged and allows staging", (await stagingWritesAllowed()) === true && (await persistence())?.p === "p");
  const m1 = await inMain();
  await storage.createSecurityLogBatch(rows(5) as any);
  check("mode on, table logged: a batch lands in staging", (await inStaging()) === 5 && (await inMain()) === m1, `main ${await inMain()} staging ${await inStaging()}`);
  await pool.query(`DELETE FROM security_logs_staging WHERE tenant_id = $1`, [TENANT]);

  // …and when the name cannot be made a logged table (here: something else answers to it)
  await dropStaging();
  await pool.query(`CREATE VIEW security_logs_staging AS SELECT * FROM security_logs WHERE false`);
  const refused = await ensureDurableStagingTable(true);
  check("when the staging table cannot be made a logged table, that is reported as failed", refused === "failed", refused);
  check("…and staging writes are refused", (await stagingWritesAllowed()) === false);
  const m2 = await inMain();
  await storage.createSecurityLogBatch(rows(6) as any);
  check("…so the batch goes straight to security_logs, and every row is there", (await inMain()) === m2 + 6, `main ${await inMain()} (expected ${m2 + 6})`);
} finally {
  delete process.env.SYSLOG_STAGING_TABLE;
  await dropStaging().catch(() => {});
  await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => {});
}

console.log(`\n${failed === 0 ? "✅" : "❌"} staging-table-survives-a-crash: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
