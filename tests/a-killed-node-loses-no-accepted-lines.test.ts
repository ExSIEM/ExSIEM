/** ExSIEM — release regression test. */
/**
 * A node that is killed outright loses none of the lines it had accepted.
 *
 * WHY. A syslog line ExSIEM has accepted is in memory until it is stored: in
 * the accept buffer, in the parser pool, in the writer's lane waiting for the
 * next insert. A clean stop drains all of that. A SIGKILL — or the kernel's
 * out-of-memory killer, or a crash that skips the handlers — does not, and
 * syslog has no retry: the sender was told nothing and believes the line
 * delivered. Those lines were simply gone.
 *
 * Now every accepted line is written to a journal first, and every entry
 * queued for storage to another (server/ingestJournal.ts); what a dead process
 * left there is replayed by the next start.
 *
 * WHAT IS PINNED, against a real built server, a real database and real kills:
 *   1. entries waiting in the writer's lanes: the database is made to block
 *      (a table lock), 200 lines are accepted, the node is SIGKILLed with
 *      every one of them unstored, and the next start stores all 200 — once
 *      each;
 *   2. lines still in the accept buffer: the node is made to hold lines for
 *      seconds before parsing them, is SIGKILLed with 200 in hand, and the
 *      next start stores all 200;
 *   3. the control: the same kill with the journal switched off loses them —
 *      which is what every node did before, and why the two above mean
 *      something;
 *   4. a clean stop still leaves nothing behind in the journal.
 *
 * The lines are ordinary info lines with no security keyword: that they are
 * stored at all also shows the gate keeping what it is given.
 *
 * Not covered: a power cut (INGEST_SPOOL_FSYNC=always is for that), and lines
 * accepted in the same event-loop turn as the kill.
 *
 * Run: npx tsx --env-file=.env tests/a-killed-node-loses-no-accepted-lines.test.ts
 *      (needs dist/index.js — `npm run build` — and the database)
 */
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { freePort } from "./_free-port";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const root = join(import.meta.dirname, "..");
const run = Date.now().toString(36);

if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(2); }
if (!existsSync(join(root, "dist/index.js"))) { console.error("dist/index.js is missing — run `npm run build` first"); process.exit(2); }

const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const q = async (text: string, params: any[] = []) => (await sqlPool.query(text, params)).rows;
const stored = async (marker: string) => Number((await q(`SELECT count(DISTINCT message)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} %`]))[0].n);
const storedRows = async (marker: string) => Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} %`]))[0].n);

const children: ChildProcess[] = [];
function boot(port: number, spool: string, extra: Record<string, string> = {}): ChildProcess {
  const c = spawn(process.execPath, ["dist/index.js"], {
    cwd: root, stdio: "ignore", detached: true,
    env: { ...process.env, NODE_ENV: "production", PORT: String(port), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "1",
           BEATS_ENABLED: "false", NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX), SYSLOG_PORT: String(SYSLOG),
           INGEST_SPOOL_DIR: spool, ...extra },
  });
  children.push(c);
  return c;
}
const killNode = (c: ChildProcess, sig: NodeJS.Signals = "SIGKILL") => { try { process.kill(-c.pid!, sig); } catch { /* gone */ } };
const gone = (c: ChildProcess) => new Promise<void>((r) => { if (c.exitCode !== null || c.signalCode !== null) r(); else c.once("exit", () => r()); });
const healthy = async (port: number) => { try { return (await fetch(`http://127.0.0.1:${port}/api/health`, { signal: AbortSignal.timeout(3000) })).ok; } catch { return false; } };
async function until(fn: () => Promise<boolean> | boolean, ms: number, every = 500): Promise<number> {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (await fn()) return Date.now() - t0; await sleep(every); }
  return -1;
}
const listening = (port: number) => new Promise<boolean>((res) => {
  const s = createConnection({ host: "127.0.0.1", port });
  s.once("connect", () => { s.destroy(); res(true); });
  s.once("error", () => res(false));
});
/** Send lines over one TCP connection and close it; resolves once the server has had time to read them. */
async function send(port: number, marker: string, count: number): Promise<number> {
  await until(() => listening(port), 60_000, 300);
  return new Promise<number>((res) => {
    const s = createConnection({ host: "127.0.0.1", port });
    let sent = 0;
    s.once("error", () => res(sent));
    s.once("connect", () => {
      for (let i = 0; i < count; i++) { s.write(`<14>${new Date().toISOString()} kill-host batchd[311]: ${marker} worker finished batch ${i}\n`); sent++; }
      s.end(() => res(sent));
    });
  });
}
/** Bytes under a directory, recursively. */
function bytesUnder(d: string): number {
  if (!existsSync(d)) return 0;
  let n = 0;
  for (const e of readdirSync(d, { withFileTypes: true })) { const f = join(d, e.name); n += e.isDirectory() ? bytesUnder(f) : statSync(f).size; }
  return n;
}
/**
 * How many of this marker's lines the journal under a directory holds. A kill
 * is a claim about lines the node ACCEPTED: one whose bytes are still in the
 * socket was never accepted, and a byte threshold let CI kill with 152 of 200
 * journaled (18,434 bytes against 24,290 for all of them), then report the 48
 * the node never read as lost.
 */
function journaledLines(d: string, marker: string): number {
  if (!existsSync(d)) return 0;
  let n = 0;
  for (const e of readdirSync(d, { withFileTypes: true })) {
    const f = join(d, e.name);
    if (e.isDirectory()) { n += journaledLines(f, marker); continue; }
    n += readFileSync(f, "latin1").split(`${marker} worker finished batch `).length - 1;
  }
  return n;
}
const waitStored = async (marker: string, want: number, ms = 90_000) => { await until(async () => (await stored(marker)) >= want, ms, 1000); return stored(marker); };
// Past the start-up hold, shown by a line going all the way through. A line
// that arrives while the hold is on is processed the moment the hold ends, not
// SYSLOG_DRAIN_MS later — and the hold can end after /api/health and
// /api/readiness both answer. Sections 2 and 3 count on the drain delay to
// keep lines unparsed until the kill, and sent as soon as the node answered:
// when the hold ended inside the 2.5 s before the kill the lines were stored,
// and the control read "200/200 stored" (CI run 46089253969; two runs in
// four here). One probe line stored means the hold is over and the drain
// timer is idle again, so the lines that follow get the full delay.
const pastTheHold = async (marker: string) => { await send(SYSLOG, marker, 1); return (await waitStored(marker, 1, 60_000)) >= 1; };

const base = mkdtempSync(join(tmpdir(), "exsiem-kill-"));
// Every listener gets a port the kernel says is unused, so a second copy of the
// suite beside this one cannot collide with it.
const PORT = await freePort();
const SYSLOG = await freePort();
const NETFLOW = await freePort();
const IPFIX = await freePort();
const N = 200;
let restoreSource: () => Promise<void> = async () => {};

try {
  console.log(`\n=== 1. killed with ${N} entries waiting in the writer's lanes ===`);
  {
    const spool = join(base, "lanes");
    const m = `kill-${run}-lanes`;
    const node = boot(PORT, spool);
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "the node is up");
    // Make every insert wait: nothing accepted from here on can be stored.
    const lock = new pg.Client({ connectionString: process.env.DATABASE_URL });
    await lock.connect();
    await lock.query("BEGIN");
    await lock.query("LOCK TABLE security_logs IN ACCESS EXCLUSIVE MODE");
    const sent = await send(SYSLOG, m, N);
    // Accepted, parsed and queued — the journal shows them — and not one stored.
    const journaled = await until(() => bytesUnder(join(spool, "journal")) > N * 100, 30_000, 250);
    ok(sent === N && journaled >= 0, `${N} lines are accepted and journaled while the database blocks  [sent ${sent}, journal ${bytesUnder(join(spool, "journal"))} bytes]`);
    // The lines are the writer's now, so the accept journal lets go of them — once
    // its segment rolls, a quarter second on. A kill INSIDE that quarter second
    // replays them from both journals and stores each twice: that is the
    // at-least-once window the journal documents, and CI landed in it (400 rows
    // for 200 lines). "Once each" below is a claim about a kill outside it, so
    // the test waits for the hand-over to be on disk instead of racing it.
    const handedOver = await until(() => bytesUnder(join(spool, "syslog-journal")) === 0, 10_000, 100);
    ok(handedOver >= 0, `the accept journal has let go of them — they are in the writer's journal only  [${bytesUnder(join(spool, "syslog-journal"))} bytes left, after ${handedOver} ms]`);
    killNode(node); await gone(node);
    // The dead node's INSERT is still queued behind the lock inside PostgreSQL: a
    // backend waiting on a lock does not notice its client is gone, and would run
    // the insert the moment the lock is released — storing the lines a second
    // time beside the replay. A killed node's half-sent statement is not what
    // this section is about, so those backends are ended before the lock is.
    const orphans = await lock.query(
      `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
        WHERE datname = current_database() AND pid <> pg_backend_pid() AND wait_event_type = 'Lock' AND query ILIKE '%security_logs%'`);
    await sleep(500);
    await lock.query("ROLLBACK"); await lock.end();
    ok((await stored(m)) === 0, `the node is SIGKILLed with none of them stored  [${orphans.rowCount} statement(s) it left waiting were ended]`);

    const again = boot(PORT, spool);
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a new node starts on the same spool directory");
    const n = await waitStored(m, N);
    ok(n === N, `it stores all ${N} lines the dead node had accepted  [${n}/${N}]`);
    await sleep(3000);
    ok((await storedRows(m)) === N, `…once each  [${await storedRows(m)} rows]`);

    console.log("\n=== 4. a clean stop leaves nothing in the journal ===");
    const m4 = `kill-${run}-clean`;
    await send(SYSLOG, m4, 50);
    ok((await waitStored(m4, 50)) === 50, "50 more lines are stored");
    killNode(again, "SIGTERM"); await gone(again);
    const left = bytesUnder(join(spool, "journal")) + bytesUnder(join(spool, "syslog-journal"));
    ok(left === 0, `after SIGTERM both journals are empty  [${left} bytes]`);
  }

  console.log(`\n=== 2. killed with ${N} lines still in the accept buffer ===`);
  {
    const spool = join(base, "accept");
    const m = `kill-${run}-accept`;
    // Lines are held 20 s before they are parsed: the kill lands long before.
    const node = boot(PORT, spool, { SYSLOG_DRAIN_MS: "20000" });
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a node that holds accepted lines for 20 s is up");
    ok(await pastTheHold(`kill-${run}-accept-probe`), "…and past its start-up hold (a probe line sent first has been stored)");
    const sent = await send(SYSLOG, m, N);
    const journaled = await until(() => journaledLines(join(spool, "syslog-journal"), m) >= N, 15_000, 200);
    ok(sent === N && journaled >= 0, `${N} lines are accepted and journaled, unparsed  [${journaledLines(join(spool, "syslog-journal"), m)} in the journal, ${bytesUnder(join(spool, "syslog-journal"))} bytes]`);
    killNode(node); await gone(node);
    ok((await stored(m)) === 0, "the node is SIGKILLed with none of them stored");
    const again = boot(PORT, spool);
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a new node starts on the same spool directory");
    const n = await waitStored(m, N);
    ok(n === N, `it stores all ${N} lines the dead node had only just accepted  [${n}/${N}]`);
    await sleep(2000);
    ok((await storedRows(m)) === N, `…once each  [${await storedRows(m)} rows]`);
    killNode(again, "SIGTERM"); await gone(again);
  }

  console.log("\n=== 3. control: the same kill without the journal ===");
  {
    const spool = join(base, "control");
    const m = `kill-${run}-control`;
    const node = boot(PORT, spool, { SYSLOG_DRAIN_MS: "20000", INGEST_JOURNAL: "off" });
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a node with INGEST_JOURNAL=off is up");
    ok(await pastTheHold(`kill-${run}-control-probe`), "…and past its start-up hold");
    const sent = await send(SYSLOG, m, N);
    await sleep(2500);
    killNode(node); await gone(node);
    const again = boot(PORT, spool, { INGEST_JOURNAL: "off" });
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a new node starts");
    await sleep(15_000);
    const n = await stored(m);
    ok(sent === N && n === 0, `the ${N} accepted lines are gone — this is what a kill cost before  [${n}/${N} stored]`);
    killNode(again, "SIGTERM"); await gone(again);
  }

  console.log("\n=== 5. killed while a multi-line event is still being assembled ===");
  {
    // With multi-line joining on, the last event of a batch is HELD in memory
    // until its next line or a timer says it is complete. Its journal entries
    // used to be closed as soon as the batch returned — so a kill in that window
    // lost an accepted event the journal no longer had.
    const spool = join(base, "multiline");
    const m = `kill-${run}-ml`;
    const node = boot(PORT, spool);
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "the node is up");
    await send(SYSLOG, `${m}-prime`, 1);                      // creates the Log Sources row for this sender
    await waitStored(`${m}-prime`, 1);
    const before = await q(`SELECT id, parser_config FROM log_ingestion_sources WHERE source_ip = '127.0.0.1' AND is_enabled`);
    ok(before.length >= 1, "this sender has a Log Sources row");
    restoreSource = async () => { for (const r of before) await q(`UPDATE log_ingestion_sources SET parser_config = $2 WHERE id = $1`, [r.id, r.parser_config === null ? null : JSON.stringify(r.parser_config)]); };
    await q(`UPDATE log_ingestion_sources SET parser_config = $1 WHERE source_ip = '127.0.0.1' AND is_enabled`, [JSON.stringify({ multiline: { enabled: true, flushMs: 10000 } })]);
    killNode(node, "SIGTERM"); await gone(node);

    const joiner = boot(PORT, spool);
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a node that joins this sender's lines is up");
    await send(SYSLOG, `${m}-warm`, 1);                       // first lookup loads the source's settings
    await sleep(4000);
    const sendEvent = async (lines: string[]) => {
      await until(() => listening(SYSLOG), 60_000, 300);
      await new Promise<void>((res) => {
        const s = createConnection({ host: "127.0.0.1", port: SYSLOG });
        s.once("error", () => res());
        s.once("connect", () => { s.write(`<14>${new Date().toISOString()} kill-host app[9]: ${lines[0]}\n${lines.slice(1).join("\n")}\n`); s.end(() => res()); });
      });
    };
    // First, no kill at all: the source sends one event and goes quiet. The joiner's
    // timer releases it — and it used to go straight back into the joiner, forever.
    const quiet = [`${m}-quiet A request failed`, `${m}-quiet B     at handler (app.js:10)`, `${m}-quiet C     at next (router.js:88)`];
    await sendEvent(quiet);
    const oneRow = async () => Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE raw_payload::text LIKE $1 AND raw_payload::text LIKE $2`, [`%${quiet[0]}%`, `%${m}-quiet C%`]))[0].n);
    const qStored = await until(async () => (await oneRow()) >= 1, 40_000, 1000);
    ok(qStored >= 0, `an event whose source then goes quiet is stored when the joiner's timer releases it, as one row  [${await oneRow()} row, after ${qStored} ms]`);

    const parts = [`${m} A unhandled exception in worker`, `${m} B java.lang.IllegalStateException: boom`, `${m} C     at com.acme.Worker.run(Worker.java:42)`, `${m} D Caused by: java.io.IOException`];
    await sendEvent(parts);
    await sleep(3000);                                        // accepted, parsed as far as the joiner, and held
    const has = async (frag: string) => Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1 OR raw_payload::text LIKE $1`, [`%${frag.slice(0, frag.indexOf(" ", m.length + 1) + 4)}%`]))[0].n);
    const heldNow = (await Promise.all(parts.map(has))).every((n) => n === 0);
    ok(heldNow, "three seconds on, the four-line event is still held in memory and not stored");
    killNode(joiner); await gone(joiner);

    const again = boot(PORT, spool);
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a new node starts on the same spool directory");
    const all = await until(async () => (await Promise.all(parts.map(has))).every((n) => n >= 1), 90_000, 1500);
    const counts = await Promise.all(parts.map(has));
    ok(all >= 0, `every line of the event the dead node was holding is stored  [${counts.join(", ")}]`);
    killNode(again, "SIGTERM"); await gone(again);
    await restoreSource(); restoreSource = async () => {};
  }

  console.log(`\n=== 6. the fast lane, journaled because it was asked to be ===`);
  {
    const spool = join(base, "fast");
    const m = `kill-${run}-fast`;
    const env = { SYSLOG_FAST_LANE: "true", INGEST_JOURNAL: "on", SYSLOG_DRAIN_MS: "20000" };
    const node = boot(PORT, spool, env);
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a fast-lane node with INGEST_JOURNAL=on is up");
    const sent = await send(SYSLOG, m, N);
    const journaled = await until(() => journaledLines(join(spool, "syslog-journal"), m) >= N, 15_000, 200);
    ok(sent === N && journaled >= 0, `${N} lines are accepted and journaled  [${journaledLines(join(spool, "syslog-journal"), m)} in the journal, ${bytesUnder(join(spool, "syslog-journal"))} bytes]`);
    killNode(node); await gone(node);
    const again = boot(PORT, spool, { SYSLOG_FAST_LANE: "true", INGEST_JOURNAL: "on" });
    ok((await until(() => healthy(PORT), 120_000)) >= 0, "a new fast-lane node starts on the same spool directory");
    const n = await waitStored(m, N);
    ok(n === N, `it stores all ${N} lines the dead node had accepted  [${n}/${N}]`);
    killNode(again, "SIGTERM"); await gone(again);
  }
} finally {
  await restoreSource().catch(() => {});
  for (const c of children) killNode(c);
  await sqlPool.end().catch(() => {});
  rmSync(base, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
