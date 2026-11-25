/** ExSIEM — release regression test. */
/**
 * A burst over a source's rate cap is held and stored, not dropped.
 *
 * WHY. Every syslog source has a ceiling — 5,000 lines in one second by
 * default (log_sources.burst_limit). Lines over it were cut off the batch and
 * counted in a statistic nobody was shown. A firewall that logs 20,000 lines
 * in one busy second kept 5,000 of them. The same held for a batch the node
 * could not process at that moment: shed because the parser queue was deep,
 * the tenant lookup failing, the parser pool erroring — counted, discarded.
 *
 * Accepted lines are journaled now (server/ingestJournal.ts). A line over the
 * cap, or in a batch that could not be processed, is simply not marked done:
 * it stays in the journal and comes back when the retry runs. The cap smooths
 * a burst; it no longer deletes its tail.
 *
 * WHAT IS PINNED, against a real built server and database:
 *   1. 20,000 lines sent by one source inside a second are ALL stored, once
 *      each, within a minute;
 *   2. the control: with the journal off (how every node behaved before), the
 *      same burst keeps only what fits under the cap.
 *
 * Run: npx tsx --env-file=.env tests/a-burst-over-the-source-rate-is-held-not-dropped.test.ts
 *      (needs dist/index.js — `npm run build` — and the database)
 */
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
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
const stored = async (marker: string) => Number((await q(`SELECT count(DISTINCT message)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} c%`]))[0].n);
const storedRows = async (marker: string) => Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} c%`]))[0].n);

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

const base = mkdtempSync(join(tmpdir(), "exsiem-burst-"));
// Every listener gets a port the kernel says is unused, so a second copy of the
// suite beside this one cannot collide with it.
const PORT = await freePort();
const SYSLOG = await freePort();
const NETFLOW = await freePort();
const IPFIX = await freePort();
const PER = 5000, CONNS = 4, N = PER * CONNS;

async function burst(name: string, env: Record<string, string>, per = PER, conns = CONNS): Promise<{ sent: number; distinct: number; rows: number }> {
  const m = `burst-${run}-${name}`;
  // The retry runs every 2 s here instead of every minute, so the test is not a slow one.
  const node = boot(PORT, join(base, name), { SYSLOG_JOURNAL_RETRY_MS: "2000", ...env });
  await until(() => healthy(PORT), 120_000);
  // …and past the start-up hold. The syslog port opens before the rule library
  // is loaded and keeps what arrives until it is; lines sent then are fed to
  // the pipeline at a steady rate afterwards, which is not the burst this test
  // is about. /api/readiness answers 200 once the rules are loaded.
  await until(async () => { try { return (await fetch(`http://127.0.0.1:${PORT}/api/readiness`, { signal: AbortSignal.timeout(3000) })).ok; } catch { return false; } }, 100_000);
  await sleep(1500);
  const sent = (await Promise.all(Array.from({ length: conns }, (_, k) => send(SYSLOG, `${m} c${k}`, per)))).reduce((x, y) => x + y, 0);
  await until(async () => (await stored(m)) >= sent, 90_000, 2000);
  await sleep(4000);
  const out = { sent, distinct: await stored(m), rows: await storedRows(m) };
  killNode(node, "SIGTERM"); await gone(node);
  return out;
}

try {
  console.log(`\n=== 1. ${N.toLocaleString()} lines from one source inside a second ===`);
  const on = await burst("held", {});
  ok(on.sent === N && on.distinct === N, `all ${N.toLocaleString()} are stored — four times the source's 5,000-a-second cap  [${on.distinct}/${on.sent}]`);
  ok(on.rows === N, `…once each  [${on.rows} rows]`);

  console.log("\n=== 2. control: the same burst with the journal off ===");
  const off = await burst("dropped", { INGEST_JOURNAL: "off" });
  ok(off.sent === N && off.distinct < N && off.distinct >= PER, `only what fits under the cap is kept — this is what the burst cost before  [${off.distinct}/${off.sent}]`);

  // The tenant's own events-per-second cap dropped its tail the same way: counted
  // as "batch writer dropped", and gone. 3,000 lines is under the source's cap, so
  // only the tenant cap (set to 500 a second here) is in play.
  const T = 3000;
  console.log(`\n=== 3. ${T.toLocaleString()} lines against a tenant cap of 500 a second ===`);
  const capped = await burst("tenant-held", { SYSLOG_TENANT_EPS_LIMIT: "500" }, T, 1);
  ok(capped.sent === T && capped.distinct === T, `all ${T.toLocaleString()} are stored — the cap paced them, it did not delete them  [${capped.distinct}/${capped.sent}]`);
  ok(capped.rows === T, `…once each  [${capped.rows} rows]`);

  console.log("\n=== 4. control: the same lines with the journal off ===");
  const cappedOff = await burst("tenant-dropped", { SYSLOG_TENANT_EPS_LIMIT: "500", INGEST_JOURNAL: "off" }, T, 1);
  ok(cappedOff.sent === T && cappedOff.distinct < T, `the tail over the cap is gone — this is what the tenant cap cost before  [${cappedOff.distinct}/${cappedOff.sent}]`);
} finally {
  for (const c of children) killNode(c);
  await sqlPool.end().catch(() => {});
  rmSync(base, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
