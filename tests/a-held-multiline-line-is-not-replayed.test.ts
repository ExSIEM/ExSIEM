/** ExSIEM — release regression test. */
/**
 * A line the multi-line joiner is holding is not replayed by the journal.
 *
 * A source with multi-line joining on holds its last line until the next one
 * arrives or its flush timer runs (flushMs), in case more of the event is still
 * coming. The line is in the write-ahead journal, not yet done. The journal's
 * retry takes any segment with an undone line older than SYSLOG_JOURNAL_RETRY_MS
 * and replays it — unless a batch has the line in hand. A held line was in
 * nobody's hand: with flushMs longer than the retry interval it was replayed,
 * held again, and stored once per replay. Found 2026-12-28 on a database where
 * a loopback Log Source carried `{multiline: {enabled, flushMs: 10000}}`: the
 * last line of a 300-line stream was stored three times, and four separate
 * gates failed on "once each".
 *
 * The real listener, joiner, journal and writer, with flushMs 6 s and a 1 s
 * retry. Needs DATABASE_URL (a migrated database).
 *
 *   npx tsx tests/a-held-multiline-line-is-not-replayed.test.ts
 */
import net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { freePort } from "./_free-port";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (a migrated database)"); process.exit(2); }
const port = await freePort();
const base = mkdtempSync(join(tmpdir(), "exsiem-mlheld-"));
Object.assign(process.env, {
  SYSLOG_PORT: String(port), SYSLOG_TCP_PORT: String(port), INGEST_SPOOL_ENABLED: "true", INGEST_SPOOL_DIR: join(base, "spool"),
  SYSLOG_JOURNAL_RETRY_MS: "1000", EXSIEM_LOG_DIR: join(base, "logs"), EXSIEM_OFFLINE: "true", LOG_LEVEL: "error",
});

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const run = Date.now().toString(36);
const WANT = { multiline: { enabled: true, flushMs: 6000 } };
// The loopback source: this test's own row — or, on a database that already has
// one, that row with its configuration lent to the test and put back afterwards.
const had = (await pool.query(`SELECT id, parser_config, is_enabled FROM log_ingestion_sources WHERE source_ip = '127.0.0.1'`)).rows;
let made: string | null = null;
if (had.length) await pool.query(`UPDATE log_ingestion_sources SET parser_config = $1, is_enabled = true WHERE source_ip = '127.0.0.1'`, [JSON.stringify(WANT)]);
else {
  const tenant = (await pool.query(`SELECT id FROM tenants ORDER BY (id = 'default') DESC, created_at LIMIT 1`)).rows[0]?.id;
  made = (await pool.query(`INSERT INTO log_ingestion_sources (tenant_id, name, source_type, source_ip, parser_config, is_enabled) VALUES ($1,$2,'syslog','127.0.0.1',$3,true) RETURNING id`,
    [tenant, `mlheld-${run}`, JSON.stringify(WANT)])).rows[0].id;
}

try {
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const sys = await import("../server/syslogServer");
  const { refreshSourceConfigs, lookupSourceConfig } = await import("../server/sourceConfigCache");
  await refreshSourceConfigs();
  const cfg = lookupSourceConfig("127.0.0.1");
  ok(!!cfg?.multiline?.enabled && cfg.multiline.flushMs === 6000, "the loopback source joins multi-line events and holds its last line for 6 s");
  batchLogWriter.start();
  sys.startSyslogServer();
  for (let i = 0; i < 100 && sys.getSyslogListenerState().down.length > 0; i++) await sleep(100);

  const N = 12;
  const stamp = new Date().toUTCString().slice(5, 25).replace(/^(\d+) (\w+) \d+/, "$2 $1");
  const lines = Array.from({ length: N }, (_, i) => `<38>${stamp} bastion sshd[${5100 + i}]: Failed password for invalid user mlheld-${run}-u${i} from 198.51.100.${20 + i} port ${41000 + i} ssh2`);
  await new Promise<void>((res) => {
    const s = net.createConnection({ host: "127.0.0.1", port }, () => s.end(lines.join("\n") + "\n", () => res()));
    s.once("error", () => res());
  });
  const sentAt = Date.now();

  const count = async () => (await pool.query(`SELECT message, count(*)::int AS n FROM security_logs WHERE message LIKE $1 GROUP BY message`, [`%mlheld-${run}-u%`])).rows as Array<{ message: string; n: number }>;
  const per = (rows: Array<{ message: string; n: number }>) => Array.from({ length: N }, (_, i) => rows.filter((r) => r.message.includes(`mlheld-${run}-u${i} `)).reduce((a, r) => a + r.n, 0));
  // At least 3 s in (longer than three retry intervals) and still inside the
  // 6 s hold: every line but the last is stored and the last is still held.
  // The first eleven are waited for, not sampled once at exactly 3 s — on a
  // loaded CI runner their first write has landed later than that (run
  // 52713748417: [0,…,0] at 3 s, all stored once shortly after).
  await sleep(3000);
  let mid = per(await count());
  while (Date.now() - sentAt < 5500 && !mid.slice(0, N - 1).every((n) => n === 1)) { await sleep(200); mid = per(await count()); }
  const midAt = Date.now() - sentAt;
  ok(mid.slice(0, N - 1).every((n) => n === 1) && mid[N - 1] === 0 && midAt < 6000, `3 s in, every line but the last is stored and the last is still held  [${mid.join(",")} at ${(midAt / 1000).toFixed(1)} s]`);
  ok(sys.syslogDropStats.journalReplayed === 0, `the journal's retry has run and has not taken the held line  [${sys.syslogDropStats.journalReplayed} replayed]`);
  // Past the flush, and several retries after it.
  const t0 = Date.now();
  let each = per(await count());
  while (Date.now() - t0 < 30_000 && each[N - 1] === 0) { await sleep(500); each = per(await count()); }
  await sleep(5000);
  each = per(await count());
  ok(each.every((n) => n >= 1), `when its timer runs the held line is stored  [${each.join(",")}]`);
  ok(each.every((n) => n === 1), `and every line is stored once — the held one was stored once per replay  [${each.join(",")}]`);
  ok(sys.syslogDropStats.journalReplayed === 0, `nothing was replayed at all  [${sys.syslogDropStats.journalReplayed}]`);
  const st = sys.getSyslogJournalStats();
  ok(!!st && st.appended >= N && st.done >= N, `and every journaled line is done  [${st?.done} of ${st?.appended}]`);
} finally {
  if (made) await pool.query(`DELETE FROM log_ingestion_sources WHERE id = $1`, [made]).catch(() => {});
  for (const r of had) await pool.query(`UPDATE log_ingestion_sources SET parser_config = $1, is_enabled = $2 WHERE id = $3`, [r.parser_config == null ? null : JSON.stringify(r.parser_config), r.is_enabled, r.id]).catch(() => {});
  await pool.query(`DELETE FROM security_logs WHERE message LIKE $1`, [`%mlheld-${run}-u%`]).catch(() => {});
  await pool.end();
  try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
}
console.log(`\n${failed === 0 ? "✅" : "❌"} a-held-multiline-line-is-not-replayed: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
