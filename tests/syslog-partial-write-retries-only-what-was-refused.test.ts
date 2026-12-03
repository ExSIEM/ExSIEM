/** ExSIEM — release regression test. */
/**
 * When the batch writer refuses SOME rows of a syslog batch, only those lines
 * come back — and they are stored when they do.
 *
 * The listener set `ctl.retry` whenever `enqueueMany` reported any drop, which
 * left every journal entry of the batch open, so the WHOLE batch was replayed:
 *
 *   · rows that had landed were written again, under new random ids, so the
 *     writer's ON CONFLICT (id) could not collapse them — a duplicate per row;
 *   · a refused row's gate verdict had opened a dedup window that nothing
 *     closed, so on the replay the gate discarded it as a "duplicate" of
 *     itself — the row the retry existed for was lost.
 *
 * The HTTP receivers fixed the same pair as ING-18 / ING-01. This runs the real
 * listener, gate, journal and batch writer. The writer refuses rows the way it
 * does with a full lane and no room to spool: the lanes are capped at three
 * rows and `spill` (the spool write) reports failure, for the first batch only.
 * Then the writer starts, the journal's retry runs, and every line must be in
 * security_logs exactly once. Needs DATABASE_URL (a migrated database).
 *
 * Run: npx tsx tests/syslog-partial-write-retries-only-what-was-refused.test.ts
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
const base = mkdtempSync(join(tmpdir(), "exsiem-partial-"));
Object.assign(process.env, {
  SYSLOG_PORT: String(port), SYSLOG_TCP_PORT: String(port), INGEST_SPOOL_ENABLED: "true", INGEST_SPOOL_DIR: join(base, "spool"),
  SYSLOG_JOURNAL_RETRY_MS: "1000", EXSIEM_LOG_DIR: join(base, "logs"), EXSIEM_OFFLINE: "true", LOG_LEVEL: "error",
});

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const { batchLogWriter } = await import("../server/batchLogWriter");
const sys = await import("../server/syslogServer");

// The writer refuses: lanes hold three rows, and nothing can be spooled.
const w = batchLogWriter as any;
const caps: Record<string, number> = {};
for (const [name, lane] of Object.entries<any>(w.lanes)) { caps[name] = lane.maxSize; lane.maxSize = 3; }
const realSpill = w.spill;
w.spill = () => false;

sys.startSyslogServer();
for (let i = 0; i < 100 && sys.getSyslogListenerState().down.length > 0; i++) await sleep(100);

const run = Date.now().toString(36);
const N = 8;
// Failed logins, every line distinct. Two kinds, alternating: `invalid user`
// scores high, so the gate opens no dedup window and a replay stores it again;
// a known user scores lower and is a kind the rules count, so the gate opens a
// record-keyed window that, left open, makes the replay discard the line.
const stamp = new Date().toUTCString().slice(5, 25).replace(/^(\d+) (\w+) \d+/, "$2 $1");
const lines = Array.from({ length: N }, (_, i) =>
  `<38>${stamp} bastion sshd[${4100 + i}]: Failed password for ${i % 2 ? "" : "invalid user "}part-${run}-u${i} from 198.51.100.${10 + i} port ${40000 + i} ssh2`);
await new Promise<void>((res) => {
  const s = net.createConnection({ host: "127.0.0.1", port }, () => s.end(lines.join("\n") + "\n", () => res()));
  s.once("error", () => res());
});

// Wait for the batch to be gated and handed to the writer.
const t0 = Date.now();
while (Date.now() - t0 < 30_000 && sys.syslogDropStats.batchWriterDropped === 0) await sleep(100);
const refused = sys.syslogDropStats.batchWriterDropped;
ok(refused > 0 && refused < N, `the writer took some rows and refused the rest  [${refused} of ${N} refused]`);

// The writer recovers: room in the lanes, the spool works, the flush runs.
for (const [name, lane] of Object.entries<any>(w.lanes)) lane.maxSize = caps[name];
w.spill = realSpill;
batchLogWriter.start();

const count = async () => (await pool.query(
  `SELECT message, count(*)::int AS n FROM security_logs WHERE message LIKE $1 GROUP BY message`, [`%part-${run}-u%`])).rows as Array<{ message: string; n: number }>;
const total = (rows: Array<{ n: number }>) => rows.reduce((a, r) => a + r.n, 0);
const t1 = Date.now();
let rows = await count();
while (Date.now() - t1 < 60_000 && (rows.length < N || total(rows) < N)) { await sleep(500); rows = await count(); }
// Give a whole-batch replay time to show itself, then look again.
await sleep(4000);
rows = await count();
const each = Array.from({ length: N }, (_, i) => rows.filter((r) => r.message.includes(`part-${run}-u${i} `)).reduce((a, r) => a + r.n, 0));
ok(each.every((n) => n >= 1), `every line is stored, the refused ones included  [per line: ${each.join(",")}]`);
ok(each.every((n) => n <= 1), `no line is stored twice  [per line: ${each.join(",")}]`);
const replayed = sys.syslogDropStats.journalReplayed;
ok(replayed === refused, `the journal replayed the refused lines and only those  [${replayed} replayed, ${refused} refused, ${N} sent]`);

await pool.query(`DELETE FROM security_logs WHERE message LIKE $1`, [`%part-${run}-u%`]);
await pool.end();
try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
