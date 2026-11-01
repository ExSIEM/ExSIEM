/**
 * A drained log must never be stored-but-never-detected-on.
 *
 * INGEST_QUEUE_MODE=pg moves rows ingest_queue → security_logs in one atomic
 * CTE and then runs detection over the rows it moved. The move commits FIRST;
 * detection is a call that can fail — a DB blip in the window recount, a rule
 * that throws, a crash between the commit and the call — and when it did the
 * lane logged one line and moved on:
 *
 *     try { await correlateDrainedRows(movedRows); }
 *     catch (err) { dlog.error(`… correlation error: …`); }
 *
 * The log stayed in security_logs, searchable, while its alert, offense and
 * SOAR run were never going to happen. No retry, no dead letter, no counter:
 * a SIEM that would swear it had seen the event and had silently skipped
 * detecting on it. (M-11.)
 *
 * The fix is an outbox written in the SAME statement as the move (a record
 * that only exists after the commit can go missing with the commit), settled
 * on success, backed off on failure, swept with bounded retries and
 * dead-lettered with the reason. No database here: a fake client records
 * every query so each of those steps is asserted on the SQL the module
 * actually issues.
 *
 * Run: npx tsx tests/correlation-outbox.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const drain: any = await import("../server/ingestQueueDrain");

// ── A pg client that records queries and answers from a script ──────────────
type Call = { sql: string; params: any[] };
function fakeClient(answer: (sql: string, params: any[]) => any) {
  const calls: Call[] = [];
  return {
    calls,
    query: async (sql: string, params: any[] = []) => {
      calls.push({ sql, params });
      const r = answer(sql, params);
      if (r instanceof Error) throw r;
      return r ?? { rows: [], rowCount: 0 };
    },
  };
}
const norm = (s: string) => s.replace(/\s+/g, " ").trim();
const movedRows = [
  { id: "log-a", tenant_id: "t1", message: "a", timestamp: "2026-09-20T00:00:00Z" },
  { id: "log-b", tenant_id: "t1", message: "b", timestamp: "2026-09-20T00:00:01Z" },
  { id: "log-c", tenant_id: "t2", message: "c", timestamp: "2026-09-20T00:00:02Z" },
];

console.log("\n── 1. The outbox row commits with the log, in the same statement ──");
{
  const sql = norm(drain.DRAIN_SQL);
  const del = sql.indexOf("DELETE FROM ingest_queue");
  const ins = sql.indexOf("INSERT INTO security_logs");
  const box = sql.indexOf("INSERT INTO correlation_outbox (log_id, tenant_id, next_attempt_at)");
  ok(del >= 0 && ins > del && box > ins, "DRAIN_SQL: DELETE ingest_queue → INSERT security_logs → INSERT correlation_outbox, one CTE chain");
  ok(/ins_outbox AS \( INSERT INTO correlation_outbox \(log_id, tenant_id, next_attempt_at\) SELECT id, tenant_id, now\(\) \+ \(\$2::float8 \* interval '1 millisecond'\) FROM claimed ON CONFLICT \(log_id\) DO NOTHING RETURNING 1 \)/.test(sql),
    "…the outbox insert selects every CLAIMED id (idempotent on log_id, so redelivery cannot double-enqueue), LEASED to this lane: inserted due immediately, the sweeper claimed rows the lane was still correlating inline");
  ok(/\(SELECT count\(\*\) FROM ins_outbox\)::int AS outbox_count/.test(sql), "…and the statement reports how many were enqueued");
  ok(!/;\s*WITH/.test(sql) && sql.split("WITH claimed").length === 2, "…in ONE statement — not a second query that a crash could skip");

  const poison = norm(drain.POISON_MOVE_SQL);
  ok(/DELETE FROM ingest_queue WHERE ctid = \$1 RETURNING \*/.test(poison) && /INSERT INTO security_logs SELECT \* FROM claimed ON CONFLICT \(id\) DO NOTHING/.test(poison) && /INSERT INTO correlation_outbox \(log_id, tenant_id, next_attempt_at\) SELECT id, tenant_id, now\(\) \+ \(\$2::float8 \* interval '1 millisecond'\) FROM claimed ON CONFLICT \(log_id\) DO NOTHING/.test(poison),
    "the poison-row (one-at-a-time) move enqueues the outbox row too — those rows were never correlated at all before");

  const ddl = (drain.OUTBOX_DDL as string[]).map(norm).join("\n");
  ok(/CREATE TABLE IF NOT EXISTS correlation_outbox \( log_id TEXT PRIMARY KEY, tenant_id TEXT, enqueued_at TIMESTAMPTZ NOT NULL DEFAULT now\(\), attempts INT NOT NULL DEFAULT 0, next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now\(\), last_error TEXT \)/.test(ddl),
    "correlation_outbox(log_id PK, tenant_id, enqueued_at, attempts, next_attempt_at, last_error) is created IF NOT EXISTS, like ingest_queue_dead beside it");
  ok(/CREATE TABLE IF NOT EXISTS correlation_outbox_dead \([^)]*dead_reason TEXT/.test(ddl), "…and a dead-letter table that keeps the reason");
  ok(/CREATE INDEX IF NOT EXISTS correlation_outbox_due_idx ON correlation_outbox \(next_attempt_at\)/.test(ddl), "…with an index on next_attempt_at so the sweeper's due-scan is not a table scan");
}

console.log("\n── 2. Success pays the debt: the moved ids are deleted from the outbox ──");
{
  drain._setCorrelatorForTests(async () => { /* detection ran fine */ });
  let drains = 0;
  const c = fakeClient((sql) => {
    if (sql === drain.DRAIN_SQL) {
      return ++drains === 1
        ? { rows: [{ claimed_count: 3, inserted_count: 3, outbox_count: 3, moved_rows: movedRows }] }
        : { rows: [{ claimed_count: 0, inserted_count: 0, outbox_count: 0, moved_rows: null }] };
    }
    return { rows: [], rowCount: 3 };
  });
  const moved = await drain.drainLaneWith(c, 0, Date.now() + 5_000);
  ok(moved === 3, `the lane reports the 3 claimed rows (got ${moved})`);
  const settle = c.calls.find((k) => /DELETE FROM correlation_outbox WHERE log_id = ANY\(\$1::text\[\]\)/.test(k.sql));
  ok(!!settle, "after correlation succeeds the lane DELETEs the outbox rows");
  ok(!!settle && JSON.stringify(settle.params[0]) === JSON.stringify(["log-a", "log-b", "log-c"]), "…for exactly the ids it moved");
  ok(!c.calls.some((k) => /attempts = attempts \+ 1/.test(k.sql)), "…and records no failure");
  ok(!c.calls.some((k) => k.sql === "BEGIN"), "…and never entered the poison pass (a correlation failure must not look like a bad row)");
  const drainCall = c.calls.find((k) => k.sql === drain.DRAIN_SQL);
  ok(drainCall?.params?.[1] === 120_000, `the lane passes the sweep lease (120 s) with the drain, so the rows it is about to correlate are not due for any sweeper (got ${JSON.stringify(drainCall?.params)})`);
}

console.log("\n── 3. Failure keeps the debt: attempts+1, the error, exponential backoff ──");
{
  drain._resetCorrelationOutboxStatsForTests();
  drain._setCorrelatorForTests(async () => { throw new Error("window recount: connection terminated"); });
  let drains = 0;
  const c = fakeClient((sql) => {
    if (sql === drain.DRAIN_SQL) {
      return ++drains === 1
        ? { rows: [{ claimed_count: 3, inserted_count: 3, outbox_count: 3, moved_rows: movedRows }] }
        : { rows: [{ claimed_count: 0, inserted_count: 0, outbox_count: 0, moved_rows: null }] };
    }
    return { rows: [], rowCount: 3 };
  });
  const moved = await drain.drainLaneWith(c, 0, Date.now() + 5_000);
  ok(moved === 3, "the lane still completes the move (the queue must keep draining)");
  const fail = c.calls.find((k) => /UPDATE correlation_outbox/.test(k.sql));
  ok(!!fail && /attempts\s*=\s*attempts \+ 1/.test(fail.sql), "the outbox rows get attempts = attempts + 1");
  ok(!!fail && /last_error\s*=\s*\$2/.test(fail.sql) && /connection terminated/.test(String(fail.params[1])), "…the error text");
  ok(!!fail && /next_attempt_at = now\(\) \+ \(LEAST\(\$3::float8, \$4::float8 \* power\(2::float8, attempts::float8\)\) \* interval '1 millisecond'\)/.test(norm(fail.sql)),
    "…and next_attempt_at = now() + min(cap, base × 2^attempts) — exponential backoff computed per row");
  ok(!!fail && fail.params[4 - 1] === 5_000 && fail.params[3 - 1] === 600_000, `…base 5 s, cap 10 min (got base ${fail?.params[3]}, cap ${fail?.params[2]})`);
  ok(!!fail && JSON.stringify(fail.params[0]) === JSON.stringify(["log-a", "log-b", "log-c"]), "…for exactly the ids it moved");
  ok(!c.calls.some((k) => /DELETE FROM correlation_outbox/.test(k.sql)), "…and nothing is deleted: the debt stands");
  const st = drain.getCorrelationOutboxStats();
  ok(st.failedTotal === 3, `the failure is counted (failedTotal ${st.failedTotal})`);
  ok(drain.getIngestQueueDrainStats().correlationOutbox?.failedTotal === 3, "…and the outbox stats ride the drain's exported stats");
}

console.log("\n── 4. The sweeper: retry due rows, void orphans, dead-letter the exhausted ──");
{
  drain._resetCorrelationOutboxStatsForTests();
  const runs: any[][] = [];
  drain._setCorrelatorForTests(async (rows: any[]) => { runs.push(rows); });
  const due = [
    { log_id: "log-x", tenant_id: "t1", attempts: 10, last_error: "rule threw", enqueued_at: "2026-09-20T00:00:00Z" }, // exhausted (max 10)
    { log_id: "log-y", tenant_id: "t1", attempts: 2,  last_error: "blip",       enqueued_at: "2026-09-20T00:00:00Z" }, // retry, log present
    { log_id: "log-z", tenant_id: "t2", attempts: 1,  last_error: "blip",       enqueued_at: "2026-09-20T00:00:00Z" }, // retry, log gone (retention)
  ];
  const c = fakeClient((sql, params) => {
    if (/UPDATE correlation_outbox o SET next_attempt_at/.test(norm(sql))) return { rows: due };
    if (/SELECT \* FROM security_logs WHERE id = ANY/.test(sql)) return { rows: [{ id: "log-y", tenant_id: "t1", message: "y" }] };
    if (/count\(\*\) FROM correlation_outbox\)/.test(sql)) return { rows: [{ pending: 7, dead: 2, oldest_ms: 1234.5 }] };
    return { rows: [], rowCount: (params?.[0]?.length ?? 0) };
  });
  const r = await drain.sweepCorrelationOutbox(c, { force: true });
  const claim = c.calls[0];
  ok(/FOR UPDATE SKIP LOCKED/.test(claim.sql) && /LIMIT \$1/.test(claim.sql) && /next_attempt_at <= now\(\)/.test(claim.sql) && claim.params[0] === 500,
    "the sweeper claims DUE rows in a bounded batch (500) with SKIP LOCKED, so N nodes never retry the same rows at once");
  ok(/SET next_attempt_at = now\(\) \+ \(\$2::float8 \* interval '1 millisecond'\)/.test(norm(claim.sql)) && claim.params[1] === 120_000,
    "…under a 120 s lease (a sweeper that dies mid-batch just lets its rows come due again)");
  const dead = c.calls.find((k) => /INSERT INTO correlation_outbox_dead/.test(k.sql));
  ok(!!dead && JSON.stringify(dead.params[0]) === JSON.stringify(["log-x"]) && /exceeded 10 correlation attempts/.test(dead.params[1]),
    "the row at 10 attempts is moved to correlation_outbox_dead with the reason");
  ok(!!dead && /WITH moved AS \(DELETE FROM correlation_outbox WHERE log_id = ANY\(\$1::text\[\]\) RETURNING \*\)/.test(norm(dead.sql)) && /SELECT log_id, tenant_id, enqueued_at, attempts, last_error, \$2 FROM moved/.test(norm(dead.sql)),
    "…moved atomically (delete-and-insert in one statement), keeping its attempts and last error");
  const reread = c.calls.find((k) => /SELECT \* FROM security_logs WHERE id = ANY/.test(k.sql));
  ok(!!reread && JSON.stringify(reread.params[0]) === JSON.stringify(["log-y", "log-z"]), "the retryable rows are re-read from security_logs by id (the exhausted one is not)");
  ok(runs.length === 1 && runs[0].length === 1 && runs[0][0].id === "log-y", "…and the ones still present go through the same correlation entry point the drain uses");
  const deletes = c.calls.filter((k) => /^DELETE FROM correlation_outbox WHERE log_id = ANY/.test(norm(k.sql))).map((k) => JSON.stringify(k.params[0]));
  ok(deletes.includes(JSON.stringify(["log-z"])), "a row whose log is gone (retention) is voided — nothing is left to detect on");
  ok(deletes.includes(JSON.stringify(["log-y"])), "a row whose retry succeeded is deleted");
  ok(r.claimed === 3 && r.dead === 1 && r.orphaned === 1 && r.succeeded === 1 && r.failed === 0, `the sweep reports claimed 3 / dead 1 / orphaned 1 / succeeded 1 (got ${JSON.stringify(r)})`);
  const st = drain.getCorrelationOutboxStats();
  ok(st.retriedTotal === 1 && st.deadTotal === 1 && st.orphanedTotal === 1, `counters: retriedTotal ${st.retriedTotal}, deadTotal ${st.deadTotal}, orphanedTotal ${st.orphanedTotal}`);
  ok(st.pending === 7 && st.dead === 2 && Math.round(st.oldestPendingAgeMs) === 1235 && st.sampledAt > 0, "the table gauges (pending / dead / oldestPendingAgeMs) are refreshed from the sweep's snapshot");
  ok(st.maxAttempts === 10, "INGEST_CORRELATION_MAX_ATTEMPTS defaults to 10");

  // A sweep whose retry fails records the failure with backoff, like the lane does.
  drain._setCorrelatorForTests(async () => { throw new Error("still down"); });
  const c2 = fakeClient((sql) => {
    if (/UPDATE correlation_outbox o SET next_attempt_at/.test(norm(sql))) return { rows: [due[1]] };
    if (/SELECT \* FROM security_logs WHERE id = ANY/.test(sql)) return { rows: [{ id: "log-y", tenant_id: "t1", message: "y" }] };
    if (/count\(\*\) FROM correlation_outbox\)/.test(sql)) return { rows: [{ pending: 1, dead: 3, oldest_ms: 0 }] };
    return { rows: [] };
  });
  const r2 = await drain.sweepCorrelationOutbox(c2, { force: true });
  const bump = c2.calls.find((k) => /attempts = attempts \+ 1/.test(norm(k.sql)));
  ok(r2.failed === 1 && !!bump && /still down/.test(String(bump.params[1])) && JSON.stringify(bump.params[0]) === JSON.stringify(["log-y"]),
    "a failed retry bumps attempts with the new error and backoff — it will be dead-lettered once it reaches the cap");
  ok(!c2.calls.some((k) => /^DELETE FROM correlation_outbox/.test(norm(k.sql))), "…and is not deleted");
  const r3 = await drain.sweepCorrelationOutbox(c2);
  ok(r3.claimed === 0 && c2.calls.filter((k) => /UPDATE correlation_outbox o SET next_attempt_at/.test(norm(k.sql))).length === 1,
    "an unforced sweep inside the 5 s min-gap is a no-op — the drain's idle path cannot turn into a 500 ms poll of the outbox");
}

console.log("\n── 5. Wiring: DDL at start, sweeper on a timer and on the idle path ──");
{
  const { readFileSync } = await import("fs");
  const { dirname, join } = await import("path");
  const { fileURLToPath } = await import("url");
  const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "server", "ingestQueueDrain.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/await runSerializedDdl\(\[DEAD_TABLE_DDL, \.\.\.OUTBOX_DDL\], pool\);/.test(code) && /initIngestQueueTables\(pool\)\s*\.then\(/.test(code),
    "startIngestQueueDrain creates the outbox tables (under the queue's DDL lock) before the first drain");
  ok(/_sweepTimer = setInterval\(\(\) => \{ void sweepCorrelationOutbox\(\); \}, CORRELATION_SWEEP_MS\);\s*_sweepTimer\.unref\?\.\(\);/.test(code), "the sweeper runs on its own unref'd interval");
  ok(/void sweepCorrelationOutbox\(copyPool, \{ force: true \}\);/.test(code), "…with a forced run at start, so debt left by a crash is picked up at boot");
  ok(/else \{\s*void sweepCorrelationOutbox\(\);\s*_timer = setTimeout\(tick, FLUSH_MS\);/.test(code), "…and from the drain's idle path");
  ok(/if \(_sweepTimer\) \{ clearInterval\(_sweepTimer\); _sweepTimer = null; \}/.test(code), "stopIngestQueueDrain clears it");
  ok(/client\.query\(POISON_MOVE_SQL, \[ctid, CORRELATION_SWEEP_LEASE_MS\]\)/.test(code) && /client\.query\(DRAIN_SQL, \[BATCH_MAX, CORRELATION_SWEEP_LEASE_MS\]\)/.test(code),
    "both moves hand the lease to the statement — the poison pass too, whose rows are correlated inline just the same");
  ok(/await correlateMovedRows\(client, laneId, movedRows\);/.test(code) && !/catch \(err: any\) \{ dlog\.error\(`\[IngestQueueDrain\] lane \$\{laneId\} correlation error: /.test(code),
    "the lane's old log-and-forget catch is gone; correlation goes through the settling wrapper");
  const cfg = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "docs", "CONFIGURATION.md"), "utf8");
  ok(/`INGEST_CORRELATION_MAX_ATTEMPTS` \(default `10`\)/.test(cfg) && /correlation_outbox_dead/.test(cfg), "docs/CONFIGURATION.md documents INGEST_CORRELATION_MAX_ATTEMPTS and the dead-letter table");
}

drain._setCorrelatorForTests(null);

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Correlation outbox gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");

if (failed > 0) {
  console.log("❌ A queue-drained log can still be stored and never detected on.");
  process.exit(1);
}
console.log("✅ Correlation owed by a drained row is recorded with the row, retried with backoff and dead-lettered with the reason.");
process.exit(0);
