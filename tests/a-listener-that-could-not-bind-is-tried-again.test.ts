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
 *   - the same with two workers, where the listeners are in one worker and the
 *     question is answered by another;
 *   - each closed listener is named in the metrics
 *     (`exsiem_ingest_listener_down{listener="beats"} 1`);
 *   - a syslog listener that CLOSES after it has been open is reported and
 *     opened again (closed from inside its own process: nothing was found that
 *     makes the kernel take a bound socket away).
 *
 * Not covered: Beats and the flow collectors reopen after an unexpected close
 * by the same code path as syslog, but only syslog's is exercised.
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
const metricText = async (PORT: number): Promise<string> => {
  try {
    const r = await fetch(`http://127.0.0.1:${PORT}/metrics`, { headers: { authorization: `Bearer ${TOKEN}` }, signal: AbortSignal.timeout(3000) });
    return await r.text();
  } catch { return ""; }
};
const until = async (fn: () => Promise<boolean> | boolean, ms: number, step = 250) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if (await fn()) return Date.now() - t0; await sleep(step); } return -1; };

async function startedWithEveryPortTaken(workers: number): Promise<void> {
  const label = workers > 1 ? `${workers} workers — ` : "";
  const PORT = await freePort(), SYSLOG = await freePort(), BEATS = await freePort(), NETFLOW = await freePort(), IPFIX = await freePort();
  let text = "";
  const refresh = async () => { text = await metricText(PORT); };
  const metric = (name: string): number | null => { const m = new RegExp(`^${name} (\\d+)$`, "m").exec(text); return m ? Number(m[1]) : null; };
  const held = { tcp: await holdTcp(SYSLOG), udp: await holdUdp(SYSLOG), beats: await holdTcp(BEATS), nf: await holdUdp(NETFLOW), ipfix: await holdUdp(IPFIX) };
  const node = spawn(process.execPath, ["--import", "./dist/syslog-early.js", "dist/index.js"], {
    cwd: root, stdio: "ignore", detached: true,
    env: { ...process.env, NODE_ENV: "production", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: String(workers),
           SYSLOG_PORT: String(SYSLOG), BEATS_ENABLED: "true", BEATS_PORT: String(BEATS), NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX),
           SYSLOG_LISTEN_RETRY_MS: "500", BEATS_LISTEN_RETRY_MS: "500", METRICS_ENABLED: "true", METRICS_TOKEN: TOKEN,
           INGEST_SPOOL_DIR: join(base, `spool-${workers}`), EXSIEM_LOG_DIR: join(base, `logs-${workers}`) },
  });

  try {
    console.log(`\n${label}1. started while every ingest port is taken`);
    const ready = await until(async () => { try { return (await fetch(`http://127.0.0.1:${PORT}/api/readiness`, { signal: AbortSignal.timeout(2000) })).ok; } catch { return false; } }, 180_000, 500);
    ok(ready >= 0, "the server comes up anyway");
    ok((await until(async () => metric("exsiem_syslog_listeners_down") === 2 || (await refresh(), false), 30_000)) >= 0, `it reports both syslog listeners as not open  [exsiem_syslog_listeners_down ${metric("exsiem_syslog_listeners_down")}]`);
    // Waited for, not read once: the syslog listeners are tried before the
    // server is ready, Beats and the flow collectors a moment after it, and
    // this read the list as soon as the first two showed — on a slow runner,
    // before the other three had been tried at all (CI run 46093591719:
    // "[syslog-udp, syslog-tcp]").
    const namedNow = () => ["syslog-udp", "syslog-tcp", "beats", "netflow", "ipfix"].filter((l) => text.includes(`exsiem_ingest_listener_down{listener="${l}"} 1`));
    await until(async () => namedNow().length === 5 || (await refresh(), false), 30_000);
    const named = namedNow();
    ok(named.length === 5, `…and names every listener that is closed, from whichever worker answers  [${named.join(", ")}]`);
    ok(metric("exsiem_background_job_stalls_total") === 0, "no background job is reported stuck");
    ok(udpSocketsOn(SYSLOG) === 1 && udpSocketsOn(NETFLOW) === 1 && udpSocketsOn(IPFIX) === 1, "and has bound none of the UDP ports — only the holder is there");

    console.log(`\n${label}2. the ports become free`);
    await Promise.all([new Promise((r) => held.tcp.close(r)), new Promise((r) => held.beats.close(r)), new Promise<void>((r) => held.udp.close(() => r())), new Promise<void>((r) => held.nf.close(() => r())), new Promise<void>((r) => held.ipfix.close(() => r()))]);
    const tcpIn = await until(() => tcpConnects(SYSLOG), 60_000);
    ok(tcpIn >= 0, `syslog TCP opens without a restart  [${tcpIn} ms]`);
    const udpIn = await until(() => udpSocketsOn(SYSLOG) >= 1, 60_000);
    ok(udpIn >= 0, `syslog UDP opens  [${udpIn} ms]`);
    const beatsIn = await until(() => tcpConnects(BEATS), 60_000);
    ok(beatsIn >= 0, `Beats opens — it used to stay closed until the process was restarted  [${beatsIn} ms]`);
    const flowIn = await until(() => udpSocketsOn(NETFLOW) === 1 && udpSocketsOn(IPFIX) === 1, 60_000);
    ok(flowIn >= 0, `NetFlow and IPFIX open  [${flowIn} ms]`);
    ok((await until(async () => { await refresh(); return metric("exsiem_syslog_listeners_down") === 0 && !text.includes("exsiem_ingest_listener_down{"); }, 30_000)) >= 0, `the node reports every listener open again  [exsiem_syslog_listeners_down ${metric("exsiem_syslog_listeners_down")}]`);

    console.log(`\n${label}3. and they work`);
    const U = `bind-${run}-w${workers}-udp`, T = `bind-${run}-w${workers}-tcp`;
    const c = createSocket("udp4");
    for (let i = 0; i < 5; i++) await new Promise((r) => c.send(`<14>${new Date().toISOString()} bind-host app[1]: ${U} ${i} end`, SYSLOG, "127.0.0.1", () => r(null)));
    c.close();
    await new Promise<void>((res) => { const s = createConnection({ host: "127.0.0.1", port: SYSLOG }, () => { s.end(Array.from({ length: 5 }, (_, i) => `<14>${new Date().toISOString()} bind-host app[1]: ${T} ${i} end\n`).join(""), () => res()); }); s.once("error", () => res()); });
    await until(async () => (await stored(U)) >= 5 && (await stored(T)) >= 5, 150_000, 1500);
    ok((await stored(U)) === 5, `lines sent over UDP are stored  [${await stored(U)}/5]`);
    ok((await stored(T)) === 5, `lines sent over TCP are stored  [${await stored(T)}/5]`);
    await sqlPool.query(`DELETE FROM security_logs WHERE message LIKE $1`, [`%bind-${run}-w${workers}-%`]);
  } finally {
    try { process.kill(-node.pid!, "SIGTERM"); } catch { /* gone */ }
    await sleep(3000);
    try { process.kill(-node.pid!, "SIGKILL"); } catch { /* gone */ }
    for (const h of Object.values(held)) { try { h.close(); } catch { /* closed */ } }
  }
}

// ── A listener that closes after it has been open ────────────────────────────
// Nothing was found that makes the kernel take a bound socket away, so the
// listener is closed from inside its own process: the script below keeps the
// server and the socket that syslogServer creates, and closes them under it.
async function aListenerThatClosesIsReopened(): Promise<void> {
  console.log("\n4. a syslog listener that closes while it is in use");
  const port = await freePort();
  const script = `
    import net from "node:net";
    import dgram from "node:dgram";
    const made = { tcp: [], udp: [] };
    const mkTcp = net.createServer, mkUdp = dgram.createSocket;
    net.createServer = (...a) => { const s = mkTcp(...a); made.tcp.push(s); return s; };
    dgram.createSocket = (...a) => { const s = mkUdp(...a); made.udp.push(s); return s; };
    const sys = await import(${JSON.stringify(join(root, "server/syslogServer.ts"))});
    const wait = async (fn, ms) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if (fn()) return true; await new Promise((r) => setTimeout(r, 50)); } return false; };
    sys.startSyslogServer();
    const up = await wait(() => sys.getSyslogListenerState().down.length === 0, 15000);
    const before = { tcp: made.tcp.length, udp: made.udp.length };
    made.tcp[made.tcp.length - 1].close();
    made.udp[made.udp.length - 1].close();
    const noticed = await wait(() => sys.getSyslogListenerState().down.length === 2, 5000);
    const back = await wait(() => sys.getSyslogListenerState().down.length === 0, 15000);
    const st = sys.getSyslogListenerState();
    console.log("RESULT " + JSON.stringify({ up, noticed, back, newTcp: made.tcp.length - before.tcp, newUdp: made.udp.length - before.udp, tcpRecoveries: st.tcp.recoveries, udpRecoveries: st.udp.recoveries }));
    process.exit(0);
  `;
  const out = await new Promise<string>((res) => {
    const c = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
      cwd: root, stdio: ["ignore", "pipe", "inherit"],
      env: { ...process.env, SYSLOG_PORT: String(port), SYSLOG_TCP_PORT: String(port), SYSLOG_LISTEN_RETRY_MS: "200", INGEST_SPOOL_ENABLED: "true", INGEST_SPOOL_DIR: join(base, "close-spool"),
             EXSIEM_OFFLINE: "true", LOG_LEVEL: "error", EXSIEM_LOG_DIR: join(base, "close-logs") },
    });
    let buf = ""; c.stdout!.on("data", (d) => { buf += d; });
    const t = setTimeout(() => { try { c.kill("SIGKILL"); } catch { /* gone */ } }, 90_000);
    c.once("exit", () => { clearTimeout(t); res(buf); });
  });
  const m = /RESULT (\{.*\})/.exec(out);
  const r = m ? JSON.parse(m[1]) : null;
  ok(!!r && r.up, "both listeners open");
  ok(!!r && r.noticed, "closed under the server, both are reported as not open");
  ok(!!r && r.back && r.newTcp === 1 && r.newUdp === 1, `each is opened again on a new socket  [${r ? `${r.newTcp} new TCP, ${r.newUdp} new UDP` : "no result"}]`);
  ok(!!r && r.tcpRecoveries === 1 && r.udpRecoveries === 1, "and each recovery is counted");
}

const base = mkdtempSync(join(tmpdir(), "exsiem-bind-"));
const TOKEN = `t-${run}`;
const part = (p: string) => !process.env.BIND_GATE_PARTS || process.env.BIND_GATE_PARTS.split(",").includes(p);
if (part("1")) await startedWithEveryPortTaken(1);
if (part("2")) await startedWithEveryPortTaken(2);
if (part("close")) await aListenerThatClosesIsReopened();

await sqlPool.end();
try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
