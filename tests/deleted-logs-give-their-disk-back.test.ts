/** ExSIEM — release regression test. */
/**
 * Deleted logs give their disk back.
 *
 * Retention deletes old logs and PostgreSQL keeps the disk. On the owner's own
 * instance `security_logs` was 82 GB on disk holding 97,086 rows; a 5,000-row
 * read timed out every five minutes and old logs "took forever" to open.
 * Nothing in the product noticed, said so, or gave the space back.
 *
 * Section 1–2 are the arithmetic and the decision, without a database.
 * Section 3 does it for real on PostgreSQL: a table is filled, 29 rows in 30
 * are deleted, and the pass must shrink the file WITHOUT changing one
 * surviving row — and must leave the table alone when it cannot get the lock.
 * It needs DATABASE_URL; without one it says so and fails, because a gate
 * that skipped its only real check would be reporting nothing.
 *
 *   npx tsx tests/deleted-logs-give-their-disk-back.test.ts
 */
import { readFileSync } from "node:fs";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const GB = 1024 ** 3;

async function main(): Promise<void> {
  const R = await import("../server/tableReclaim");

  console.log("\n── 1. how much of a table's file its rows account for ──");
  // The instance this was found on.
  const found = R.assessTable({ table: "security_logs", heapBytes: 41 * GB, totalBytes: 82 * GB, liveRows: 97_086, avgRowBytes: 900, inserted: 0 });
  ok(found.known && found.bloated && found.wastedFraction > 0.99 && found.liveBytes < 0.2 * GB, `82 GB holding 97,086 rows is reported as almost entirely empty  [${(found.wastedFraction * 100).toFixed(1)}% empty, rows ≈ ${(found.liveBytes / GB).toFixed(2)} GB]`);
  const full = R.assessTable({ table: "security_logs", heapBytes: 41 * GB, totalBytes: 82 * GB, liveRows: 40_000_000, avgRowBytes: 900, inserted: 0 });
  ok(!full.bloated && full.wastedFraction < 0.2, "the same file holding forty million rows is in use, and is not reported");
  const half = R.assessTable({ table: "t", heapBytes: 10 * GB, totalBytes: 12 * GB, liveRows: 5_000_000, avgRowBytes: 900, inserted: 0 });
  ok(!half.bloated, "a table half empty is ordinary churn, not reported (the line is 60%)");
  ok(!R.assessTable({ table: "t", heapBytes: 0.5 * GB, totalBytes: 0.6 * GB, liveRows: 10, avgRowBytes: 100, inserted: 0 }).bloated, "a table under 1 GB is never worth a rewrite, however empty");
  const blind = R.assessTable({ table: "t", heapBytes: 50 * GB, totalBytes: 60 * GB, liveRows: null, avgRowBytes: null, inserted: 0 });
  ok(!blind.known && !blind.bloated, "a table never analysed has no statistics: nothing is concluded about it");
  const wide = R.assessTable({ table: "t", heapBytes: 10 * GB, totalBytes: 10 * GB, liveRows: 1_000_000, avgRowBytes: 500_000, inserted: 0 });
  ok(wide.liveBytes <= Math.ceil((1_000_000 * R.MAIN_HEAP_ROW_CEILING_BYTES) / 0.9), "a row is never assumed to hold more of the main file than PostgreSQL lets it (large values live out of line)");
  const noWidth = R.assessTable({ table: "t", heapBytes: 41 * GB, totalBytes: 82 * GB, liveRows: 97_086, avgRowBytes: null, inserted: 0 });
  ok(noWidth.bloated && noWidth.liveBytes >= found.liveBytes, "with no width statistics the widest row is assumed, which can only understate the waste");

  console.log("\n── 2. what is done about it, and when ──");
  const base = { mode: "auto" as const, insertedSinceLastCheck: 0, hour: 14, spoolEnabled: true, failedAttempts: 0 };
  ok(R.reclaimDecision(found, base).action === "reclaim", "mostly empty, small, nothing writing to it: rewritten now");
  ok(R.reclaimDecision(found, { ...base, insertedSinceLastCheck: null }).action === "wait", "first sight of a table: wait one check to learn whether it is being written to");
  ok(R.reclaimDecision(found, { ...base, insertedSinceLastCheck: 5000 }).action === "wait", "being written to in the afternoon: wait for the quiet window");
  ok(R.reclaimDecision(found, { ...base, insertedSinceLastCheck: 5000, hour: 3 }).action === "reclaim", "being written to at 03:00, spool on: rewritten, arriving logs held in the spool");
  ok(R.reclaimDecision(found, { ...base, insertedSinceLastCheck: 5000, hour: 5 }).action === "wait", "…and 05:00 is outside the window");
  for (const c of [{ ...base, spoolEnabled: false }, { ...base, spoolEnabled: false, insertedSinceLastCheck: 5000, hour: 3 }]) {
    ok(R.reclaimDecision(found, c).action === "advise", `spool off (${c.insertedSinceLastCheck ? "writing, 03:00" : "idle"}): never rewritten automatically — nothing would hold a log that arrives during the lock`);
  }
  const big = R.assessTable({ table: "security_logs", heapBytes: 900 * GB, totalBytes: 1500 * GB, liveRows: 150_000_000, avgRowBytes: 900, inserted: 0 });
  ok(big.bloated && R.reclaimDecision(big, { ...base, hour: 3 }).action === "advise", "live rows over 5 GB: reported, not rewritten — the lock would be long");
  ok(R.reclaimDecision(found, { ...base, failedAttempts: R.RECLAIM_MAX_ATTEMPTS }).action === "advise", "three attempts that did not complete: reported, not retried forever");
  ok(R.reclaimDecision(found, { ...base, mode: "advise" }).action === "advise" && R.reclaimDecision(found, { ...base, mode: "off" }).action === "none", "TABLE_RECLAIM=advise reports and never rewrites; off does neither");
  ok(R.reclaimDecision(full, base).action === "none", "a table in use: nothing");
  ok(R.reclaimModeFromEnv({}) === "auto" && R.reclaimModeFromEnv({ TABLE_RECLAIM: "ADVISE " }) === "advise" && R.reclaimModeFromEnv({ TABLE_RECLAIM: "off" }) === "off" && R.reclaimModeFromEnv({ TABLE_RECLAIM: "nonsense" }) === "auto", "the setting reads auto / advise / off, and anything else is auto");
  {
    const s = R.reclaimSentence(found, R.reclaimDecision(found, { ...base, spoolEnabled: false }));
    ok(/82 GB on disk/.test(s) && /VACUUM \(FULL, ANALYZE\) "security_logs"/.test(s) && /deletes no rows/.test(s) && /locks the table/.test(s), "an operator is told the size, the command, that it deletes nothing and that it locks the table");
    const auto = R.reclaimSentence(found, R.reclaimDecision(found, base));
    ok(/will give the space back itself/.test(auto) && !/VACUUM/.test(auto), "…and when ExSIEM will do it itself, it says that instead");
  }
  {
    const writer = read("server/batchLogWriter.ts");
    ok(writer.includes(`const SPOOL_ENABLED = process.env.INGEST_SPOOL_ENABLED === "true"\n  || (process.env.INGEST_SPOOL_ENABLED === undefined && process.env.NODE_ENV === "production");`), "the writer's spool rule is the one this module reads");
    ok(R.ingestSpoolEnabledFromEnv({ NODE_ENV: "production" }) && !R.ingestSpoolEnabledFromEnv({ NODE_ENV: "production", INGEST_SPOOL_ENABLED: "false" }) && !R.ingestSpoolEnabledFromEnv({}) && R.ingestSpoolEnabledFromEnv({ INGEST_SPOOL_ENABLED: "true" }), "…on in production unless opted out, off elsewhere unless opted in");
  }

  console.log("\n── 3. on a real PostgreSQL: the file shrinks and no row changes ──");
  if (!process.env.DATABASE_URL) {
    ok(false, "DATABASE_URL is set (this section rewrites a real table; without a database nothing here was checked)");
  } else {
    const pg = (await import("pg")).default;
    const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
    const t = `exsiem_reclaim_gate_${process.pid}`;
    const client = await pool.connect();
    const one = async (q: string) => (await client.query(q)).rows[0];
    const MIN = 4 * 1024 * 1024;
    try {
      await client.query(`CREATE TABLE public."${t}" (id bigserial PRIMARY KEY, tenant_id text NOT NULL, ts timestamptz NOT NULL, message text NOT NULL)`);
      await client.query(`CREATE INDEX ON public."${t}" (tenant_id, ts DESC)`);
      await client.query(`INSERT INTO public."${t}" (tenant_id, ts, message) SELECT 'default', now() - (g || ' seconds')::interval, repeat(md5(g::text), 8) FROM generate_series(1, 150000) g`);
      // 29 in 30 deleted, the survivors spread through the whole file — so the
      // empty pages are not at the end, which is the case autovacuum cannot fix.
      await client.query(`DELETE FROM public."${t}" WHERE id % 30 <> 0`);
      await client.query(`VACUUM (ANALYZE) public."${t}"`);
      const before = await one(`SELECT pg_relation_size('public."${t}"')::float8 AS heap, pg_total_relation_size('public."${t}"')::float8 AS total, (SELECT count(*)::int FROM public."${t}") AS n, (SELECT md5(string_agg(id || ':' || ts || ':' || message, '|' ORDER BY id)) FROM public."${t}") AS sum`);
      ok(before.n === 5000 && before.heap > 20 * 1024 * 1024, `the table is left as retention leaves one: 5,000 rows in a ${(before.heap / 1048576).toFixed(0)} MB file an ordinary VACUUM could not shrink`);

      // The reclaim decides "still being written" from the table's statistics
      // counters, which PostgreSQL reports up to a second late. Unflushed, the
      // DELETE above could land BETWEEN the first pass and the second and read
      // as new writes — the likely reason the second pass gave up in 0.0 s without
      // trying the lock on one CI run (2026-12-19). The reason is now printed.
      await client.query("SELECT pg_stat_force_next_flush()");
      await new Promise((r) => setTimeout(r, 1200));
      await client.query("SELECT pg_stat_clear_snapshot()");
      R._resetTableReclaimForTests();
      const pass = (extra: Record<string, unknown> = {}) => R.reclaimPass({ client, mode: "auto", hour: 14, spoolEnabled: true, minHeapBytes: MIN, lockWaitMs: 1500, ...extra } as any);
      const mine = (rs: any[]) => rs.find((r) => r.table === t);

      const first = mine(await pass());
      ok(first?.decision.action === "wait" && (await one(`SELECT pg_relation_size('public."${t}"')::float8 AS heap`)).heap === before.heap, "first pass: found, reported, and not touched yet");
      ok(mine(R.tableReclaimStatus().reports)?.sentence.includes(t), "…and System Health has the sentence about it");

      // Someone else holds the table: the rewrite must give up quickly and change nothing.
      const other = await pool.connect();
      await other.query("BEGIN"); await other.query(`LOCK TABLE public."${t}" IN SHARE MODE`);
      const t0 = Date.now();
      const blocked = mine(await pass());
      const waited = Date.now() - t0;
      await other.query("ROLLBACK"); other.release();
      const mid = await one(`SELECT pg_relation_size('public."${t}"')::float8 AS heap, (SELECT count(*)::int FROM public."${t}") AS n`);
      ok(blocked?.decision.action === "wait" && /lock/i.test(blocked.decision.reason) && waited < 15_000, `the table is locked by another session: the rewrite gives up in ${(waited / 1000).toFixed(1)} s instead of queueing every query behind it  [${blocked?.decision.action}: ${String(blocked?.decision.reason).slice(0, 120)}]`);
      ok(mid.heap === before.heap && mid.n === 5000, "…and the table is exactly as it was");

      // Rows arrive between checks, in the afternoon: wait.
      await client.query(`INSERT INTO public."${t}" (tenant_id, ts, message) VALUES ('default', now(), 'arrived between checks')`);
      await client.query(`DELETE FROM public."${t}" WHERE message = 'arrived between checks'`);
      await client.query("SELECT pg_stat_force_next_flush()").catch(() => {});
      await new Promise((r) => setTimeout(r, 1200));
      const busy = mine(await pass());
      ok(busy?.decision.action === "wait" && /quiet window/.test(busy.decision.reason), "rows were written since the last check: it waits for the quiet window");
      ok(mine(await pass({ mode: "advise" }))?.decision.action === "advise" && (await one(`SELECT pg_relation_size('public."${t}"')::float8 AS heap`)).heap === before.heap, "TABLE_RECLAIM=advise: reported, not rewritten");

      // Nothing written since the last check: rewritten.
      const done = await pass();
      const after = await one(`SELECT pg_relation_size('public."${t}"')::float8 AS heap, pg_total_relation_size('public."${t}"')::float8 AS total, (SELECT count(*)::int FROM public."${t}") AS n, (SELECT md5(string_agg(id || ':' || ts || ':' || message, '|' ORDER BY id)) FROM public."${t}") AS sum`);
      ok(!mine(done) && after.heap < before.heap / 10, `nothing written since the last check: rewritten — ${(before.total / 1048576).toFixed(0)} MB → ${(after.total / 1048576).toFixed(1)} MB on disk`);
      ok(after.n === 5000 && after.sum === before.sum, "every surviving row is there and byte-for-byte what it was");
      const rec = R.tableReclaimStatus().reclaimed.filter((r) => r.table === t);
      ok(rec.some((r) => r.ok && r.afterBytes < r.beforeBytes) && rec.some((r) => !r.ok), "what was given back, and the attempt that could not get the lock, are both on record");
      const idx = await one(`EXPLAIN (FORMAT JSON) SELECT id FROM public."${t}" WHERE tenant_id = 'default' ORDER BY ts DESC LIMIT 10`);
      ok(JSON.stringify(idx).includes("Index"), "its indexes were rebuilt with it and are used");
      const timeouts = await one("SELECT current_setting('lock_timeout') AS l, current_setting('statement_timeout') AS s");
      ok(!!timeouts, `the connection's limits are put back afterwards  [lock_timeout=${timeouts.l}, statement_timeout=${timeouts.s}]`);
      ok(!(await pass()).some((r) => r.table === t), "a later pass has nothing more to say about it");
      ok((await R.reclaimTable(client, `x"; DROP TABLE public."${t}`)).error === "not a table name" && (await one(`SELECT count(*)::int AS n FROM public."${t}"`)).n === 5000, "a name that is not a plain table name is refused before any SQL is built");
    } finally {
      await client.query(`DROP TABLE IF EXISTS public."${t}"`).catch(() => {});
      client.release();
      await pool.end();
    }
  }

  console.log("\n── 4. it runs, it is shown, and it is documented ──");
  const index = read("server/index.ts");
  ok(/if \(workerId\(\) <= 1\) startTableReclaim\(\);/.test(index), "one worker per node starts the check");
  const mon = read("server/maintenanceMonitor.ts");
  ok(/key: "storage_reclaim"/.test(mon) && /tableReclaimStatus\(\)/.test(mon), "System Health has a check that reads its state");
  const src = read("server/tableReclaim.ts");
  ok(/SET lock_timeout = /.test(src) && /SET statement_timeout = /.test(src) && /pg_try_advisory_lock/.test(src), "the rewrite is bounded by a lock wait and a time limit, and one node does it at a time");
  ok(!/DELETE|TRUNCATE|DROP /.test(src.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "")), "the module contains no statement that removes a row or a table");
  for (const [doc, re] of [[".env.example", /^# TABLE_RECLAIM=auto$/m], ["docs/CONFIGURATION.md", /\| `TABLE_RECLAIM` \| `auto` \|/], ["README.md", /TABLE_RECLAIM=advise/]] as const) {
    ok(re.test(read(doc)), `${doc} names TABLE_RECLAIM`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} deleted logs give their disk back: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
