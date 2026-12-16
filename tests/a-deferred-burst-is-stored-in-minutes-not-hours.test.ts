/** ExSIEM — release regression test. */
/**
 * Lines deferred over a source's rate cap are stored within minutes, not hours.
 *
 * WHY. A source over its ceiling (5,000 lines a second by default) has the
 * overage kept in the journal and retried — that part is pinned by
 * a-burst-over-the-source-rate-is-held-not-dropped, which runs with the retry
 * turned down to 2 s. At the DEFAULT, measured on a real server: 8,000 lines a
 * second for thirty seconds left 97,000 lines deferred. The retry handed all
 * 97,000 back in one second; 5,000 passed the cap and 92,000 were deferred
 * again; and each such round doubled the wait, to ten minutes. 5,000 lines
 * were stored per round. Nothing was lost and nothing arrived: a thirty-second
 * burst was still trickling in hours later, and a source that stayed busy
 * never caught up.
 *
 * Deferred lines are now fed back at half the source's ceiling
 * (server/syslogServer.ts feedReplayed), so one retry round stores them.
 *
 * WHAT IS PINNED, against a real built server and database, AT THE DEFAULT
 * retry interval: 60,000 lines from one source in one burst — twelve times
 * the cap — are all stored, once each, within 200 seconds. Before the fix the
 * same run had about 15,000 of them by then.
 *
 * Run: npx tsx --env-file=.env tests/a-deferred-burst-is-stored-in-minutes-not-hours.test.ts
 *      (needs dist/index.js — `npm run build` — and the database)
 */
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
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

console.log("\n── 1. the pace deferred lines are fed back at ──");
{
  const src = readFileSync(join(root, "server/syslogServer.ts"), "utf8");
  const m = src.match(/export function replayFeedLines\(limit: number\): number \{\n\s*return ([^\n]+);\n\}/);
  ok(!!m, "replayFeedLines is one expression this gate can evaluate");
  const HOLD_FEED_LINES = Number(src.match(/const HOLD_FEED_LINES = (\d+);/)?.[1]), HOLD_FEED_MS = Number(src.match(/const HOLD_FEED_MS = (\d+);/)?.[1]);
  const f = m ? (new Function("limit", "HOLD_FEED_LINES", `return ${m[1]};`) as (l: number, h: number) => number) : () => NaN;
  const perSecond = (limit: number) => f(limit, HOLD_FEED_LINES) * (1000 / HOLD_FEED_MS);
  ok(perSecond(5000) === 2500, `a source capped at 5,000 a second gets its backlog back at 2,500 a second — half, so backlog and live traffic fit under the cap together  [${perSecond(5000)}]`);
  ok(perSecond(50_000) === 25_000 && perSecond(100) >= 1000, "a higher cap drains faster; a very low one still drains at the hold's own rate");
  ok(perSecond(0) > 0, "a source with no cap of its own (deferred by queue depth) is paced too");
  ok(/if \(_held\) addToAccBuf\(lines, ip\); else feedReplayed\(lines, ip\);/.test(src), "a replayed journal file goes to the paced feed (and to the hold while the rules are still loading)");
  ok(/Math\.min\(q\.feed \?\? HOLD_FEED_LINES, q\.lines\.length\)/.test(src), "the feed takes each source's own pace");
  ok(/if \(!_held && _heldQueue\.length === 0\) for \(const f of journal\.takeStale\(/.test(src), "the retry takes no segment while paced lines are still waiting, so none is replayed twice");
}

const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const q = async (text: string, params: any[] = []) => (await sqlPool.query(text, params)).rows;
const distinct = async (marker: string) => Number((await q(`SELECT count(DISTINCT message)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} c%`]))[0].n);
const rows = async (marker: string) => Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} c%`]))[0].n);

const children: ChildProcess[] = [];
const killNode = (c: ChildProcess, sig: NodeJS.Signals = "SIGKILL") => { try { process.kill(-c.pid!, sig); } catch { /* gone */ } };
const gone = (c: ChildProcess) => new Promise<void>((r) => { if (c.exitCode !== null || c.signalCode !== null) r(); else c.once("exit", () => r()); });
async function until(fn: () => Promise<boolean> | boolean, ms: number, every = 500): Promise<number> {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (await fn()) return Date.now() - t0; await sleep(every); }
  return -1;
}
const answers = async (url: string) => { try { return (await fetch(url, { signal: AbortSignal.timeout(3000) })).ok; } catch { return false; } };
const listening = (port: number) => new Promise<boolean>((res) => {
  const s = createConnection({ host: "127.0.0.1", port });
  s.once("connect", () => { s.destroy(); res(true); });
  s.once("error", () => res(false));
});
async function send(port: number, marker: string, count: number): Promise<number> {
  await until(() => listening(port), 60_000, 300);
  return new Promise<number>((res) => {
    const s = createConnection({ host: "127.0.0.1", port });
    let sent = 0;
    s.once("error", () => res(sent));
    s.once("connect", () => {
      for (let i = 0; i < count; i++) { s.write(`<14>${new Date().toISOString()} burst-host batchd[311]: ${marker} worker finished batch ${i}\n`); sent++; }
      s.end(() => res(sent));
    });
  });
}

const base = mkdtempSync(join(tmpdir(), "exsiem-deferred-"));
const PORT = await freePort(), SYSLOG = await freePort(), NETFLOW = await freePort(), IPFIX = await freePort();
const PER = 5000, CONNS = 12, N = PER * CONNS, WITHIN_MS = 200_000;

console.log("\n── 2. 60,000 lines in one burst, at the default retry interval ──");
try {
  const m = `deferred-${run}`;
  // SYSLOG_JOURNAL_RETRY_MS is deliberately NOT set: the default is what stalled.
  const env: Record<string, string | undefined> = { ...process.env, NODE_ENV: "production", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "1",
    BEATS_ENABLED: "false", NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX), SYSLOG_PORT: String(SYSLOG), INGEST_SPOOL_DIR: join(base, "spool") };
  delete env.SYSLOG_JOURNAL_RETRY_MS;
  const node = spawn(process.execPath, ["dist/index.js"], { cwd: root, stdio: "ignore", detached: true, env: env as NodeJS.ProcessEnv });
  children.push(node);
  await until(() => answers(`http://127.0.0.1:${PORT}/api/health`), 120_000);
  // Past the start-up hold: lines sent before the rules are loaded are fed
  // steadily afterwards, which is not the burst this test is about.
  await until(() => answers(`http://127.0.0.1:${PORT}/api/readiness`), 100_000);
  await sleep(1500);
  const t0 = Date.now();
  const sent = (await Promise.all(Array.from({ length: CONNS }, (_, k) => send(SYSLOG, `${m} c${k}`, PER)))).reduce((x, y) => x + y, 0);
  ok(sent === N, `${N.toLocaleString()} lines sent by one source in ${((Date.now() - t0) / 1000).toFixed(1)} s — twelve times its 5,000-a-second cap`);
  await sleep(10_000);
  const early = await distinct(m);
  console.log(`  - ten seconds on, ${early.toLocaleString()} are stored; the rest are over the cap and wait in the journal`);
  const took = await until(async () => (await distinct(m)) >= sent, WITHIN_MS - 10_000, 3000);
  const have = await distinct(m);
  ok(took >= 0 && have === N, `all ${N.toLocaleString()} are stored within ${WITHIN_MS / 1000} s of the burst  [${have.toLocaleString()}/${N.toLocaleString()}${took >= 0 ? ` after ${Math.round((took + 10_000) / 1000)} s` : ` when time ran out`}]`);
  await sleep(5000);
  const r = await rows(m);
  ok(r === have, `…each of them once  [${r.toLocaleString()} rows for ${have.toLocaleString()} lines]`);
  killNode(node, "SIGTERM"); await gone(node);
} finally {
  for (const c of children) killNode(c);
  await sqlPool.end().catch(() => {});
  rmSync(base, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a deferred burst is stored in minutes, not hours: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
