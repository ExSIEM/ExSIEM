/** ExSIEM — release regression test. */
/**
 * An ingest listener that could not bind is tried again, and the node says so
 * while it is closed.
 *
 * WHY. Found by reading every place the server gives up on something:
 *
 *   syslog TCP / UDP  a failed bind was one log line. The listener stayed
 *                     closed until the process was restarted, and nothing in
 *                     health or metrics showed it: the node was "healthy" and
 *                     accepting nothing.
 *   Beats             EADDRINUSE logged "Beats ingest is DISABLED" and stayed
 *                     that way until a restart.
 *   NetFlow / IPFIX   retried, but only for EADDRINUSE and only until the wait
 *                     reached 30 s — about a minute and a half — and the
 *                     replacement socket was not the one stop() closed.
 *
 * WHAT IS PINNED, against a real built server:
 *   - started while another process holds all five ports, the server comes up
 *     and reports `exsiem_syslog_listeners_down 2`;
 *   - once the ports are free, every listener opens without a restart: a line
 *     sent over UDP and one over TCP are stored, Beats accepts a connection,
 *     both flow ports are bound;
 *   - the metric returns to 0.
 *
 * Not covered: a listener that fails AFTER it has been open (no way was found
 * to make the kernel take a bound socket away), and anything above one process.
 *
 * Run: npx tsx --env-file=.env tests/a-listener-that-could-not-bind-is-tried-again.test.ts
 *      (needs dist/index.js — `npm run build` — and the database)
 */
import { spawn } from "node:child_process";
import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createConnection, createServer, type Server } from "node:net";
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

const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const stored = async (marker: string) => Number((await sqlPool.query(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker}%`])).rows[0].n);

const base = mkdtempSync(join(tmpdir(), "exsiem-bind-"));
const PORT = await freePort(), SYSLOG = await freePort(), BEATS = await freePort(), NETFLOW = await freePort(), IPFIX = await freePort();
const TOKEN = `t-${run}`;

// Hold a port the way an unrelated program does: no SO_REUSEPORT, so a second
// bind fails with EADDRINUSE even when the second asks for it.
const holdTcp = (port: number) => new Promise<Server>((res, rej) => { const s = createServer(); s.once("error", rej); s.listen({ port, host: "0.0.0.0", exclusive: true }, () => res(s)); });
const holdUdp = (port: number) => new Promise<UdpSocket>((res, rej) => { const s = createSocket({ type: "udp4", reuseAddr: false }); s.once("error", rej); s.bind(port, "0.0.0.0", () => res(s)); });
const udpSocketsOn = (port: number): number => {
  const hex = port.toString(16).toUpperCase().padStart(4, "0");
  return readFileSync("/proc/net/udp", "utf8").split("\n").filter((l) => new RegExp(`^\\s*\\d+: [0-9A-F]+:${hex} `).test(l)).length;
};
const tcpConnects = (port: number) => new Promise<boolean>((res) => {
  const c = createConnection({ host: "127.0.0.1", port });
  const done = (v: boolean) => { c.destroy(); res(v); };
  c.once("connect", () => done(true)); c.once("error", () => done(false)); c.setTimeout(1500, () => done(false));
});
const metric = async (name: string): Promise<number | null> => {
  try {
    const r = await fetch(`http://127.0.0.1:${PORT}/metrics`, { headers: { authorization: `Bearer ${TOKEN}` }, signal: AbortSignal.timeout(3000) });
    const m = new RegExp(`^${name} (\\d+)$`, "m").exec(await r.text());
    return m ? Number(m[1]) : null;
  } catch { return null; }
};
const until = async (fn: () => Promise<boolean> | boolean, ms: number, step = 250) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if (await fn()) return Date.now() - t0; await sleep(step); } return -1; };

const held = { tcp: await holdTcp(SYSLOG), udp: await holdUdp(SYSLOG), beats: await holdTcp(BEATS), nf: await holdUdp(NETFLOW), ipfix: await holdUdp(IPFIX) };
const node = spawn(process.execPath, ["--import", "./dist/syslog-early.js", "dist/index.js"], {
  cwd: root, stdio: "ignore", detached: true,
  env: { ...process.env, NODE_ENV: "production", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "1",
         SYSLOG_PORT: String(SYSLOG), BEATS_ENABLED: "true", BEATS_PORT: String(BEATS), NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX),
         SYSLOG_LISTEN_RETRY_MS: "500", BEATS_LISTEN_RETRY_MS: "500", METRICS_ENABLED: "true", METRICS_TOKEN: TOKEN,
         INGEST_SPOOL_DIR: join(base, "spool"), EXSIEM_LOG_DIR: join(base, "logs") },
});

try {
  console.log("\n1. started while every ingest port is taken");
  const ready = await until(async () => { try { return (await fetch(`http://127.0.0.1:${PORT}/api/readiness`, { signal: AbortSignal.timeout(2000) })).ok; } catch { return false; } }, 180_000, 500);
  ok(ready >= 0, "the server comes up anyway");
  ok((await until(async () => (await metric("exsiem_syslog_listeners_down")) === 2, 30_000)) >= 0, `it reports both syslog listeners as not open  [exsiem_syslog_listeners_down ${await metric("exsiem_syslog_listeners_down")}]`);
  ok(udpSocketsOn(SYSLOG) === 1 && udpSocketsOn(NETFLOW) === 1 && udpSocketsOn(IPFIX) === 1, "and has bound none of the UDP ports — only the holder is there");

  console.log("\n2. the ports become free");
  await Promise.all([new Promise((r) => held.tcp.close(r)), new Promise((r) => held.beats.close(r)), new Promise<void>((r) => held.udp.close(() => r())), new Promise<void>((r) => held.nf.close(() => r())), new Promise<void>((r) => held.ipfix.close(() => r()))]);
  const tcpIn = await until(() => tcpConnects(SYSLOG), 60_000);
  ok(tcpIn >= 0, `syslog TCP opens without a restart  [${tcpIn} ms]`);
  const udpIn = await until(() => udpSocketsOn(SYSLOG) >= 1, 60_000);
  ok(udpIn >= 0, `syslog UDP opens  [${udpIn} ms]`);
  const beatsIn = await until(() => tcpConnects(BEATS), 60_000);
  ok(beatsIn >= 0, `Beats opens — it used to stay closed until the process was restarted  [${beatsIn} ms]`);
  const flowIn = await until(() => udpSocketsOn(NETFLOW) === 1 && udpSocketsOn(IPFIX) === 1, 60_000);
  ok(flowIn >= 0, `NetFlow and IPFIX open  [${flowIn} ms]`);
  ok((await until(async () => (await metric("exsiem_syslog_listeners_down")) === 0, 30_000)) >= 0, `the node reports the syslog listeners open again  [exsiem_syslog_listeners_down ${await metric("exsiem_syslog_listeners_down")}]`);

  console.log("\n3. and they work");
  const U = `bind-${run}-udp`, T = `bind-${run}-tcp`;
  const c = createSocket("udp4");
  for (let i = 0; i < 5; i++) await new Promise((r) => c.send(`<14>${new Date().toISOString()} bind-host app[1]: ${U} ${i} end`, SYSLOG, "127.0.0.1", () => r(null)));
  c.close();
  await new Promise<void>((res) => { const s = createConnection({ host: "127.0.0.1", port: SYSLOG }, () => { s.end(Array.from({ length: 5 }, (_, i) => `<14>${new Date().toISOString()} bind-host app[1]: ${T} ${i} end\n`).join(""), () => res()); }); s.once("error", () => res()); });
  await until(async () => (await stored(U)) >= 5 && (await stored(T)) >= 5, 150_000, 1500);
  ok((await stored(U)) === 5, `lines sent over UDP are stored  [${await stored(U)}/5]`);
  ok((await stored(T)) === 5, `lines sent over TCP are stored  [${await stored(T)}/5]`);
  await sqlPool.query(`DELETE FROM security_logs WHERE message LIKE $1`, [`%bind-${run}-%`]);
} finally {
  try { process.kill(-node.pid!, "SIGTERM"); } catch { /* gone */ }
  await sleep(3000);
  try { process.kill(-node.pid!, "SIGKILL"); } catch { /* gone */ }
  for (const h of Object.values(held)) { try { h.close(); } catch { /* closed */ } }
  await sqlPool.end();
  try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
}
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
