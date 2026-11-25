/** ExSIEM — release regression test. */
/**
 * A restart does not discard the logs that arrive while the rule library loads.
 *
 * WHY. The syslog listeners stayed closed at start until every tenant's rule
 * library was seeded and loaded (F-001: nothing may be stored without having
 * been correlated). Measured on this tree, the API answered 7 seconds after
 * start and the syslog port 70 seconds after. A UDP sender has no retry and is
 * never told, so every restart — and every upgrade, which is a restart whose
 * rule library has usually changed — threw away up to a minute of logs while
 * the updater printed "healthy".
 *
 * The listeners open at once now, HOLDING what they accept: lines are
 * journaled and kept, and nothing is processed until the rules are loaded.
 * Both properties stand — nothing stored uncorrelated, nothing discarded.
 *
 * WHAT IS PINNED, against a real built server and database. The rule library
 * is kept from loading by a tenant that has not been seeded and a seed lock
 * this test holds, so the wait is the full minute and not a matter of timing:
 *
 *   1. while the rules are still loading, the UDP port is bound and a TCP
 *      sender connects;
 *   2. 300 UDP and 300 TCP lines sent then are NOT stored yet (F-001 holds);
 *   3. once the wait ends, all 600 are stored, once each;
 *   4. a node killed (SIGKILL) while holding 200 lines stores them after it
 *      is started again — a held line is a journaled line;
 *   5. a node STOPPED (SIGTERM, twice) while holding 200 lines exits by itself
 *      instead of being killed by the signal, and stores them once each after
 *      it is started again.
 *
 * Not covered: the seconds between the old process stopping and the new one
 * binding. Nothing is listening then; closing that needs the socket to outlive
 * the process, which this change does not do.
 *
 * Run: npx tsx --env-file=.env tests/the-syslog-port-is-open-while-the-rules-load.test.ts
 *      (needs dist/index.js — `npm run build` — and the database)
 */
import { spawn, type ChildProcess } from "node:child_process";
import { createSocket } from "node:dgram";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import pg from "pg";
import { freePort } from "./_free-port";
import { purgeTenant } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const root = join(import.meta.dirname, "..");
const run = Date.now().toString(36);

if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(2); }
if (!existsSync(join(root, "dist/index.js"))) { console.error("dist/index.js is missing — run `npm run build` first"); process.exit(2); }

const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const q = async (text: string, params: any[] = []) => (await sqlPool.query(text, params)).rows;
const distinct = async (marker: string) => Number((await q(`SELECT count(DISTINCT message)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} %`]))[0].n);
const rows = async (marker: string) => Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} %`]))[0].n);

const PORT = await freePort();
const SYSLOG = await freePort();
const NETFLOW = await freePort();
const IPFIX = await freePort();
const base = mkdtempSync(join(tmpdir(), "exsiem-hold-"));

const children: ChildProcess[] = [];
function boot(spool: string): ChildProcess {
  const c = spawn(process.execPath, ["dist/index.js"], {
    cwd: root, stdio: "ignore", detached: true,
    env: { ...process.env, NODE_ENV: "production", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "1",
           BEATS_ENABLED: "false", NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX), SYSLOG_PORT: String(SYSLOG),
           INGEST_SPOOL_DIR: spool, SYSLOG_JOURNAL_RETRY_MS: "2000" },
  });
  children.push(c);
  return c;
}
const killNode = (c: ChildProcess, sig: NodeJS.Signals = "SIGKILL") => { try { process.kill(-c.pid!, sig); } catch { /* gone */ } };
const gone = (c: ChildProcess) => new Promise<void>((r) => { if (c.exitCode !== null || c.signalCode !== null) r(); else c.once("exit", () => r()); });
const healthy = async () => { try { return (await fetch(`http://127.0.0.1:${PORT}/api/health`, { signal: AbortSignal.timeout(3000) })).ok; } catch { return false; } };
async function until(fn: () => Promise<boolean> | boolean, ms: number, every = 300): Promise<number> {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (await fn()) return Date.now() - t0; await sleep(every); }
  return -1;
}
/** Is a UDP socket bound to this port? Read from the kernel's own table, so nothing has to be sent to find out. */
const udpBound = (port: number): boolean => {
  const hex = port.toString(16).toUpperCase().padStart(4, "0");
  return readFileSync("/proc/net/udp", "utf8").split("\n").some((l) => new RegExp(`^\\s*\\d+: [0-9A-F]+:${hex} `).test(l));
};
const tcpConnects = () => new Promise<boolean>((res) => {
  const s = createConnection({ host: "127.0.0.1", port: SYSLOG });
  s.once("connect", () => { s.destroy(); res(true); });
  s.once("error", () => res(false));
});
const line = (marker: string, i: number) => `<14>${new Date().toISOString()} hold-host batchd[311]: ${marker} worker finished batch ${i}`;
async function sendUdp(marker: string, count: number): Promise<void> {
  const s = createSocket("udp4");
  for (let i = 0; i < count; i++) {
    await new Promise<void>((r) => s.send(line(marker, i), SYSLOG, "127.0.0.1", () => r()));
    if (i % 50 === 49) await sleep(20);   // loopback has a receive buffer too
  }
  s.close();
}
const sendTcp = (marker: string, count: number) => new Promise<number>((res) => {
  const s = createConnection({ host: "127.0.0.1", port: SYSLOG });
  let sent = 0;
  s.once("error", () => res(sent));
  s.once("connect", () => {
    for (let i = 0; i < count; i++) { s.write(line(marker, i) + "\n"); sent++; }
    s.end(() => res(sent));
  });
});

// A tenant the seeder has not reached, and the seeder's own lock held here, so
// the rule library cannot be reported loaded until the lock is let go.
const tenant = randomUUID();
const SEED_LOCK = 15204669;
const lockClient = new pg.Client({ connectionString: process.env.DATABASE_URL });
await lockClient.connect();
let locked = false;
const lock = async () => { await lockClient.query("SELECT pg_advisory_lock($1)", [SEED_LOCK]); locked = true; };
const unlock = async () => { if (locked) { await lockClient.query("SELECT pg_advisory_unlock($1)", [SEED_LOCK]); locked = false; } };

try {
  await q(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `hold-${run}`, `hold-${run}@example.test`]);
  await lock();

  console.log("\n=== 1. while the rule library is still loading ===");
  const U = `hold-${run}-udp`, T = `hold-${run}-tcp`;
  let node = boot(join(base, "a"));
  const t0 = Date.now();
  const boundIn = await until(() => udpBound(SYSLOG), 45_000, 200);
  ok(boundIn >= 0, `the UDP syslog port is bound  [${boundIn < 0 ? "not within 45 s" : (boundIn / 1000).toFixed(1) + " s after start"}]`);
  // UDP is bound at the top of the process now (server/syslogEarlyIntake.ts),
  // a second or so before the listener that also opens TCP — so the TCP port
  // is waited for, not assumed to be there the moment UDP is.
  const tcpIn = await until(tcpConnects, 45_000, 200);
  ok(tcpIn >= 0, `a TCP sender connects  [${tcpIn < 0 ? "not within 45 s" : ((Date.now() - t0) / 1000).toFixed(1) + " s after start"}]`);
  await sendUdp(U, 300);
  const tcpSent = await sendTcp(T, 300);
  ok(tcpSent === 300, `300 lines go out over UDP and 300 over TCP  [tcp ${tcpSent}]`);

  console.log("\n=== 2. they are not processed yet ===");
  await sleep(6000);
  const early = (await rows(U)) + (await rows(T));
  ok(early === 0 && Date.now() - t0 < 50_000, `none of the 600 is stored while the rules load — nothing is stored uncorrelated  [${early} rows, ${((Date.now() - t0) / 1000).toFixed(0)} s in]`);

  console.log("\n=== 3. when the wait ends ===");
  await unlock();
  const took = await until(async () => (await distinct(U)) + (await distinct(T)) >= 600, 150_000, 1500);
  await sleep(5000);
  const dU = await distinct(U), dT = await distinct(T);
  ok(dU === 300 && dT === 300, `all 600 are stored  [udp ${dU}/300, tcp ${dT}/300${took >= 0 ? `, ${((Date.now() - t0) / 1000).toFixed(0)} s after start` : ""}]`);
  ok((await rows(U)) === 300 && (await rows(T)) === 300, `…once each  [${await rows(U)} + ${await rows(T)} rows]`);
  ok(await healthy(), "and the node is healthy");
  killNode(node, "SIGTERM"); await gone(node);

  console.log("\n=== 4. killed while holding ===");
  const K = `hold-${run}-kill`;
  await q(`DELETE FROM tenant_content_seed WHERE tenant_id = $1`, [tenant]);   // unsettled again
  await lock();
  node = boot(join(base, "b"));
  ok((await until(() => udpBound(SYSLOG), 45_000, 200)) >= 0, "the port is bound again");
  await sendUdp(K, 200);
  await sleep(2500);
  ok((await rows(K)) === 0, "200 lines are held, none stored");
  killNode(node, "SIGKILL"); await gone(node);
  await unlock();
  node = boot(join(base, "b"));
  await until(async () => (await distinct(K)) >= 200, 150_000, 1500);
  await sleep(3000);
  const dK = await distinct(K);
  ok(dK === 200, `started again, all 200 are stored — a held line is a journaled line  [${dK}/200]`);
  killNode(node, "SIGTERM"); await gone(node);

  console.log("\n=== 5. stopped (SIGTERM) while holding ===");
  // The stop handler used to be installed only after the wait for the rules,
  // so a stop during the wait took the default action: the process was killed.
  const S = `hold-${run}-stop`;
  await q(`DELETE FROM tenant_content_seed WHERE tenant_id = $1`, [tenant]);
  await lock();
  node = boot(join(base, "c"));
  ok((await until(() => udpBound(SYSLOG), 45_000, 200)) >= 0, "the port is bound again");
  await sendUdp(S, 200);
  await sleep(2500);
  ok((await rows(S)) === 0, "200 lines are held, none stored");
  killNode(node, "SIGTERM"); await sleep(40); killNode(node, "SIGTERM");   // twice, as in production
  await gone(node);
  ok(node.signalCode === null && node.exitCode === 0, `the process stops itself — it is not killed by the signal  [exit ${node.exitCode}, signal ${node.signalCode}]`);
  await unlock();
  node = boot(join(base, "c"));
  await until(async () => (await distinct(S)) >= 200, 150_000, 1500);
  await sleep(3000);
  const dS = await distinct(S);
  ok(dS === 200 && (await rows(S)) === 200, `started again, all 200 are stored, once each  [${dS}/200, ${await rows(S)} rows]`);
  killNode(node, "SIGTERM"); await gone(node);
} finally {
  for (const c of children) killNode(c);
  await unlock().catch(() => {});
  await lockClient.end().catch(() => {});
  await q(`DELETE FROM security_logs WHERE message LIKE $1`, [`%hold-${run}-%`]).catch(() => {});
  await purgeTenant(sqlPool, tenant).catch(() => {});
  await sqlPool.end().catch(() => {});
  rmSync(base, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
