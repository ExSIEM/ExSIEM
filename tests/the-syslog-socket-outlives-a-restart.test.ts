/** ExSIEM — release regression test. */
/**
 * The UDP syslog socket outlives the process, so a restart refuses nothing.
 *
 * WHY. tests/a-restart-refuses-only-what-no-process-could-read.test.ts leaves
 * one gap open and says so: between the old process exiting and node starting
 * in the new one, no process has the port, and a UDP sender is told nothing.
 * Measured there at 185 lines a second: 17 to 50 lines a restart, more when the
 * supervisor waits before starting again.
 *
 * Under systemd the server now gives its bound socket to the service manager
 * to keep (`FDSTORE=1` through systemd-notify; the unit sets
 * FileDescriptorStoreMax= and NotifyAccess=all). systemd keeps the store while
 * the unit restarts and passes the descriptors to the next process
 * (LISTEN_FDS / LISTEN_PID / LISTEN_FDNAMES), which reads that socket instead
 * of binding one.
 *
 * WHAT IS PINNED.
 *
 *   1. Which descriptors are ours: only those named for us, only in the
 *      process LISTEN_PID names.
 *   2. Against a real built server, with this test standing in for systemd's
 *      side of the protocol (it holds the socket without reading it and passes
 *      it as descriptor 3): a stream sent across SIGTERM → exit → a second of
 *      nothing → start has NO line missing and none stored twice; the kernel
 *      shows the same one socket on the port the whole time.
 *      The control: the same restart without the kept socket loses lines —
 *      so the first half is not passing by luck.
 *   3. A fresh start hands its socket over: the real systemd-notify delivers
 *      FDSTORE=1, the name, and a descriptor for the socket bound to the syslog
 *      port to a stand-in notification socket.
 *   4. A kept socket this process will not read is not left in the port's
 *      group: bound to another port than the one configured, or with the early
 *      intake off, it is closed and FDSTOREREMOVE=1 is sent — and lines sent
 *      to the configured port are all stored.
 *      With two workers: the worker reading the kept socket is killed, and the
 *      primary takes the socket out of the store.
 *   5. The unit asks for the store, and the reader of a stored socket going
 *      away outside a stop removes it (read from source).
 *
 * NOT COVERED HERE: systemd itself. That it keeps the store across
 * `systemctl restart` and passes it back is checked on real Ubuntu hosts by
 * tests/ubuntu-installed-host.test.sh (installer-ubuntu.yml). What waits in the
 * socket is bounded by its receive buffer; past that the kernel discards.
 *
 * Run: npx tsx --env-file=.env tests/the-syslog-socket-outlives-a-restart.test.ts
 *      (needs dist/ — `npm run build` — and the database; part 3 and 4 need
 *      python3 and a systemd-notify that can send a descriptor, 254 or later)
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import dgram, { createSocket } from "node:dgram";
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { freePort } from "./_free-port";
import { requireLiveDb } from "./_require-live-db";
import { inheritedSyslogFds, SYSLOG_FD_NAME } from "../server/syslogEarlyIntake";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const root = join(import.meta.dirname, "..");
const run = Date.now().toString(36);
const part = (p: string) => !process.env.SOCKET_GATE_PARTS || process.env.SOCKET_GATE_PARTS.split(",").includes(p);
const done = (code?: number): never => { console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`); process.exit(code ?? (failed === 0 ? 0 : 1)); };

// ── 1. Which descriptors are ours ────────────────────────────────────────────
console.log("\n1. the descriptors the service manager passed");
{
  const env = (o: Record<string, string>) => o as NodeJS.ProcessEnv;
  ok(JSON.stringify(inheritedSyslogFds(env({ LISTEN_PID: "100", LISTEN_FDS: "1", LISTEN_FDNAMES: SYSLOG_FD_NAME }), 100)) === "[3]", "one descriptor under our name is descriptor 3");
  ok(inheritedSyslogFds(env({ LISTEN_PID: "100", LISTEN_FDS: "1", LISTEN_FDNAMES: SYSLOG_FD_NAME }), 101).length === 0, "a process LISTEN_PID does not name has none — a forked worker inherits the variables, not the descriptors");
  ok(JSON.stringify(inheritedSyslogFds(env({ LISTEN_PID: "7", LISTEN_FDS: "3", LISTEN_FDNAMES: `other:${SYSLOG_FD_NAME}:stored` }), 7)) === "[4]", "it is found by name among others");
  ok(inheritedSyslogFds(env({ LISTEN_PID: "7", LISTEN_FDS: "2", LISTEN_FDNAMES: "a:b" }), 7).length === 0, "descriptors under other names are not taken");
  ok(inheritedSyslogFds(env({ LISTEN_PID: "7", LISTEN_FDNAMES: SYSLOG_FD_NAME }), 7).length === 0 && inheritedSyslogFds(env({}), 7).length === 0, "no count, no descriptors");
}

// ── 5. Source ────────────────────────────────────────────────────────────────
console.log("\n5. the unit, and the rule that a stored socket always has a reader");
{
  const unit = /cat > \/etc\/systemd\/system\/exsiem\.service <<EOF\n([\s\S]*?)\nEOF/.exec(readFileSync(join(root, "install.sh"), "utf8"))?.[1] ?? "";
  ok(/^FileDescriptorStoreMax=[1-9]/m.test(unit), "the service unit has a file-descriptor store");
  ok(/^NotifyAccess=all$/m.test(unit), "…and accepts the notification from the helper that sends the descriptor");
  ok(!/^FileDescriptorStorePreserve=yes/m.test(unit), "…kept across a restart only: a stopped service holds no socket");
  const early = readFileSync(join(root, "server/syslogEarlyIntake.ts"), "utf8");
  const srv = readFileSync(join(root, "server/syslogServer.ts"), "utf8");
  ok(/worker\.once\("exit", \(\) => \{ if \(!stopSignalled\) forgetStoredSyslogSocket\(\); \}\)/.test(early), "cluster: the worker that reads it exiting outside a stop removes it from the store");
  ok((srv.match(/if \(early\) forgetStoredSyslogSocket\(\)/g) ?? []).length === 2, "one process: the listener replacing that socket (an error, an unexpected close) removes it");
  ok(/s\.on\("close", \(\) => \{ if \(udpAdopted === s && !_stopping\) \{ udpAdopted = null; forgetStoredSyslogSocket\(\); \} \}\)/.test(srv) && /if \(!_stopping\) forgetStoredSyslogSocket\(\);/.test(srv),
    "a worker: the adopted socket closing, or being turned away, removes it");
}

if (!requireLiveDb("the syslog socket across a real restart")) done();
if (!existsSync(join(root, "dist/index.js")) || !existsSync(join(root, "dist/syslog-early.js"))) { console.error("dist/ is missing — run `npm run build` first"); process.exit(2); }

const base = mkdtempSync(join(tmpdir(), "exsiem-fdstore-"));
const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const q = async (text: string, params: any[] = []) => (await sqlPool.query(text, params)).rows;

/** The kernel's own table: inode of each UDP socket bound to the port. */
const socketsOn = (port: number): number[] => {
  const hex = port.toString(16).toUpperCase().padStart(4, "0");
  const out: number[] = [];
  for (const l of readFileSync("/proc/net/udp", "utf8").split("\n")) {
    if (!new RegExp(`^\\s*\\d+: [0-9A-F]+:${hex} `).test(l)) continue;
    const cols = l.trim().split(/\s+/);
    out.push(Number(cols[cols.length - 4]));
  }
  return out;
};
const handleOf = (s: dgram.Socket): any => { for (const k of Object.getOwnPropertySymbols(s)) { const h = (s as any)[k]?.handle; if (h && typeof h.fd === "number") return h; } return null; };

/** What systemd does with a stored socket: holds it open, never reads it. */
async function keptSocket(port: number): Promise<{ sock: dgram.Socket; fd: number; port: number }> {
  const sock = createSocket({ type: "udp4", reuseAddr: true, reusePort: true } as any);
  await new Promise<void>((r) => sock.bind(port, "0.0.0.0", () => r()));
  try { sock.setRecvBufferSize(8 * 1024 * 1024); } catch { /* the default will do for this stream */ }
  const h = handleOf(sock);
  h.recvStop();
  return { sock, fd: h.fd, port };
}

const everyLogUnder = (dir: string): string => existsSync(dir) ? readdirSync(dir).map((f) => { try { return readFileSync(join(dir, f), "utf8"); } catch { return ""; } }).join("\n") : "";
interface Node { proc: ChildProcess; logFile: string }
async function ports() { return { PORT: await freePort(), SYSLOG: await freePort(), NETFLOW: await freePort(), IPFIX: await freePort() }; }
type Ports = Awaited<ReturnType<typeof ports>>;

/**
 * Start the built server the way the unit does — `sh -c '… exec node …'` — with
 * the descriptors and variables systemd would give it.
 */
function boot(name: string, p: Ports, o: { fd?: number; fdName?: string; env?: Record<string, string>; spool?: string } = {}): Node {
  const logFile = join(base, `${name}.log`);
  mkdirSync(join(base, `${name}-logs`), { recursive: true });
  const log = openSync(logFile, "a");
  const passed = o.fd !== undefined;
  const proc = spawn("/bin/sh", ["-c", `${passed ? "LISTEN_PID=$$ " : ""}exec "$0" --import ./dist/syslog-early.js dist/index.js`, process.execPath], {
    cwd: root, stdio: passed ? ["ignore", log, log, o.fd!] : ["ignore", log, log], detached: true,
    env: { ...process.env, NODE_ENV: "production", PORT: String(p.PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "1", BEATS_ENABLED: "false",
           NETFLOW_PORT: String(p.NETFLOW), IPFIX_PORT: String(p.IPFIX), SYSLOG_PORT: String(p.SYSLOG), SYSLOG_JOURNAL_RETRY_MS: "2000",
           INGEST_SPOOL_DIR: join(base, `${o.spool ?? name}-spool`), EXSIEM_LOG_DIR: join(base, `${name}-logs`),
           NOTIFY_SOCKET: "", LISTEN_PID: "", LISTEN_FDS: "", LISTEN_FDNAMES: "",
           ...(passed ? { LISTEN_FDS: "1", LISTEN_FDNAMES: o.fdName ?? SYSLOG_FD_NAME } : {}), ...(o.env ?? {}) },
  });
  return { proc, logFile };
}
const stop = async (n: Node) => {
  if (n.proc.exitCode !== null || n.proc.signalCode !== null) return;
  try { process.kill(-n.proc.pid!, "SIGTERM"); } catch { /* gone */ }
  await Promise.race([new Promise<void>((r) => n.proc.once("exit", () => r())), sleep(45_000)]);
  try { process.kill(-n.proc.pid!, "SIGKILL"); } catch { /* gone */ }
};
const waitReady = async (p: Ports) => {
  for (let i = 0; i < 360; i++) { try { if ((await fetch(`http://127.0.0.1:${p.PORT}/api/readiness`, { signal: AbortSignal.timeout(2000) })).ok) return true; } catch { /* not yet */ } await sleep(500); }
  return false;
};
const line = (marker: string, what: string) => `<14>1 ${new Date().toISOString()} fdstore-host app 1 - - ${marker} ${what} end`;
/** Wait for a line sent AFTER everything else to be stored: a count that has stopped moving proves nothing while a new process is still holding. */
async function settled(p: Ports, marker: string): Promise<boolean> {
  const c = createSocket("udp4");
  let seen = false;
  for (let i = 0; i < 150 && !seen; i++) {
    if (i % 5 === 0) c.send(line(marker, `sentinel ${i}`), p.SYSLOG, "127.0.0.1");
    await sleep(2000);
    seen = Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} sentinel %`]))[0].n) > 0;
  }
  c.close();
  let last = -1, still = 0;
  for (let i = 0; i < 60 && still < 3; i++) { const n = Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} seq %`]))[0].n); still = n === last ? still + 1 : 0; last = n; await sleep(2000); }
  return seen;
}
const seqsStored = async (marker: string) => {
  const rows = await q(`SELECT message FROM security_logs WHERE message LIKE $1`, [`%${marker} seq %`]);
  return { rows: rows.length, have: new Set<number>(rows.map((r: any) => Number(/seq (\d+) end/.exec(r.message)![1]))) };
};
const cleanup = async (marker: string) => { await q(`DELETE FROM security_logs WHERE message LIKE $1`, [`%${marker} %`]).catch(() => {}); };

/** A stream across SIGTERM → exit → one second with no process → start. */
async function acrossARestart(name: string, kept: boolean, workers = 1): Promise<{ sent: number; lost: number; rows: number; distinct: number; inodesSeen: Set<number>; looksWithNone: number; looks: number; newLog: string }> {
  const p = await ports();
  const marker = `${run}-${name}`;
  const holder = kept ? await keptSocket(p.SYSLOG) : null;
  // One spool for both processes, as on a real host: the second replays what the first journaled while stopping.
  const opts = { ...(holder ? { fd: holder.fd } : {}), spool: name, env: { CLUSTER_WORKERS: String(workers) } };
  const node = boot(`${name}-1`, p, opts);
  let second: Node | null = null;
  const inodesSeen = new Set<number>();
  let looks = 0, looksWithNone = 0;
  try {
    if (!(await waitReady(p))) throw new Error("the node did not become ready");
    await sleep(2500);
    const sock = createSocket("udp4");
    const sentAt: number[] = [];
    let sending = true;
    const sender = (async () => { while (sending) { const i = sentAt.length; sentAt.push(Date.now()); sock.send(line(marker, `seq ${i}`), p.SYSLOG, "127.0.0.1"); await sleep(5); } })();
    let watching = true;
    const watcher = (async () => { while (watching) { const s = socketsOn(p.SYSLOG); looks++; if (s.length === 0) looksWithNone++; for (const i of s) inodesSeen.add(i); await sleep(10); } })();
    await sleep(3000);
    const tTerm = Date.now();
    process.kill(-node.proc.pid!, "SIGTERM");
    await new Promise<void>((r) => { if (node.proc.exitCode !== null || node.proc.signalCode !== null) r(); else node.proc.once("exit", () => r()); });
    const tExit = Date.now();
    await sleep(1000);                       // nothing is running: a supervisor's pause before it starts again
    const tStart = Date.now();
    second = boot(`${name}-2`, p, opts);
    await sleep(4000);
    sending = false; await sender; watching = false; await watcher;
    sock.close();
    if (!(await waitReady(p))) throw new Error("the node did not become ready again");
    if (!(await settled(p, marker))) throw new Error("a line sent after the stream was never stored");
    const { rows, have } = await seqsStored(marker);
    let lost = 0;
    const lostAt: number[] = [];
    for (let i = 0; i < sentAt.length; i++) if (!have.has(i)) { lost++; lostAt.push(sentAt[i] - tTerm); }
    if (lost > 0) console.log(`    missing lines were sent ${Math.min(...lostAt)} to ${Math.max(...lostAt)} ms after the stop signal (exit at ${tExit - tTerm}, started again at ${tStart - tTerm})`);
    if (process.env.SOCKET_GATE_KEEP) { const { cpSync } = await import("node:fs"); cpSync(base, process.env.SOCKET_GATE_KEEP, { recursive: true }); }
    return { sent: sentAt.length, lost, rows, distinct: have.size, inodesSeen, looksWithNone, looks, newLog: readFileSync(second.logFile, "utf8") + everyLogUnder(join(base, `${name}-2-logs`)) };
  } finally {
    await stop(node); if (second) await stop(second);
    holder?.sock.close();
    await cleanup(marker);
  }
}

// ── 2. The restart ───────────────────────────────────────────────────────────
if (part("2")) {
  console.log("\n2. a stream across a restart, the socket kept by the supervisor");
  try {
    const r = await acrossARestart("kept", true);
    console.log(`    sent ${r.sent}, stored ${r.distinct}, missing ${r.lost}; rows ${r.rows}; sockets seen on the port: ${r.inodesSeen.size}; looks with none: ${r.looksWithNone} of ${r.looks}`);
    ok(r.sent > 1200, `the stream ran the whole time (${r.sent} lines)`);
    ok(r.lost === 0, `no line is missing — including those sent while no process existed (${r.lost} missing)`);
    ok(r.rows === r.distinct, `nothing is stored twice (${r.rows} rows for ${r.distinct} lines)`);
    ok(r.looksWithNone === 0 && r.inodesSeen.size === 1, `the kernel shows one socket on the port from first to last — never none, never a second (${r.inodesSeen.size} seen, ${r.looksWithNone} looks without one)`);
    ok(/reading the UDP socket the last process read/.test(r.newLog), "the new process says it is reading the socket that was kept");
  } catch (e: any) { ok(false, `the restart with a kept socket ran (${e?.message ?? e})`); }
}
if (part("2w")) {
  console.log("\n   the same with two workers, each of which also binds a socket of its own");
  try {
    const r = await acrossARestart("kept2w", true, 2);
    console.log(`    sent ${r.sent}, stored ${r.distinct}, missing ${r.lost}; rows ${r.rows}; sockets seen on the port: ${r.inodesSeen.size}; looks with none: ${r.looksWithNone} of ${r.looks}`);
    ok(r.lost === 0, `no line is missing (${r.lost} missing)`);
    ok(r.rows === r.distinct, `nothing is stored twice (${r.rows} rows for ${r.distinct} lines)`);
    ok(r.looksWithNone === 0, `there was a socket on the port at every look (${r.looksWithNone} without one)`);
  } catch (e: any) { ok(false, `the two-worker restart with a kept socket ran (${e?.message ?? e})`); }
}
if (part("control")) {
  console.log("\n   control: the same restart with no kept socket");
  try {
    const r = await acrossARestart("plain", false);
    console.log(`    sent ${r.sent}, stored ${r.distinct}, missing ${r.lost}; looks with no socket on the port: ${r.looksWithNone} of ${r.looks}`);
    ok(r.lost > 0 && r.looksWithNone > 0, `lines are lost while the port is closed (${r.lost} missing) — the gap the kept socket closes`);
  } catch (e: any) { ok(false, `the control restart ran (${e?.message ?? e})`); }
}

// ── 3, 4. The notification ───────────────────────────────────────────────────
const canNotify = spawnSync("systemd-notify", ["--help"], { encoding: "utf8" }).stdout?.includes("--fd=") === true && spawnSync("python3", ["--version"]).status === 0;
// CI sets SOCKET_GATE_REQUIRE_NOTIFY=1: there, parts 3 and 4 not running is a failure, not a note.
if (!canNotify && process.env.SOCKET_GATE_REQUIRE_NOTIFY === "1") ok(false, "python3 and a systemd-notify that can send a descriptor are here (required by SOCKET_GATE_REQUIRE_NOTIFY=1)");
/** A stand-in for systemd's notification socket: writes one line per message with what came with it. */
function notifyReceiver(dir: string): { path: string; out: string; proc: ChildProcess } {
  mkdirSync(dir, { recursive: true });
  const path = join(dir, "notify.sock"), out = join(dir, "notify.out"), script = join(dir, "recv.py");
  writeFileSync(out, "");
  writeFileSync(script, `
import socket, array, sys, json
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(sys.argv[1])
while True:
    msg, anc, flags, addr = s.recvmsg(4096, socket.CMSG_SPACE(4 * 4))
    ports = []
    for lvl, typ, data in anc:
        if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            a = array.array('i'); a.frombytes(data[:len(data) - (len(data) % a.itemsize)])
            for fd in a:
                try: ports.append(socket.socket(fileno=fd).getsockname()[1])
                except Exception as e: ports.append(-1)
    open(sys.argv[2], 'a').write(json.dumps({"msg": msg.decode(errors='replace'), "ports": ports}) + "\\n")
`);
  const proc = spawn("python3", [script, path, out], { stdio: "ignore" });
  return { path, out, proc };
}
const received = (out: string): { msg: string; ports: number[] }[] => readFileSync(out, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
const waitFor = async (f: () => boolean, ms: number) => { const until = Date.now() + ms; while (Date.now() < until) { if (f()) return true; await sleep(250); } return f(); };

if (part("3")) {
  console.log("\n3. a fresh start hands its socket to the service manager");
  if (!canNotify) console.log("  - not checked here: needs python3 and a systemd-notify that can send a descriptor (systemd 254 or later)");
  else {
    const p = await ports();
    const rx = notifyReceiver(join(base, "n3"));
    await waitFor(() => existsSync(rx.path), 5000);
    const node = boot("notify", p, { env: { NOTIFY_SOCKET: rx.path } });
    try {
      const got = await waitFor(() => received(rx.out).some((m) => /FDSTORE=1/.test(m.msg)), 30_000);
      const m = received(rx.out).find((x) => /FDSTORE=1/.test(x.msg));
      ok(got, "FDSTORE=1 is sent");
      ok(!!m && new RegExp(`FDNAME=${SYSLOG_FD_NAME}`).test(m.msg), `…under the name the next process looks for (${m?.msg.replace(/\n/g, " ")})`);
      ok(!!m && m.ports.length === 1 && m.ports[0] === p.SYSLOG, `…with one descriptor: the socket bound to the syslog port (${m ? m.ports.join(",") : "none"} vs ${p.SYSLOG})`);
      ok(!received(rx.out).some((x) => /FDSTOREREMOVE/.test(x.msg)), "and nothing is taken out of the store on an ordinary start");
    } finally { await stop(node); rx.proc.kill(); }
    const off = notifyReceiver(join(base, "n3off"));
    await waitFor(() => existsSync(off.path), 5000);
    const p2 = await ports();
    const node2 = boot("notify-off", p2, { env: { NOTIFY_SOCKET: off.path, SYSLOG_FD_STORE: "off" } });
    try {
      ok(await waitReady(p2), "with SYSLOG_FD_STORE=off the node starts");
      ok(!received(off.out).some((x) => /FDSTORE=1/.test(x.msg)), "…and hands nothing over");
    } finally { await stop(node2); off.proc.kill(); }
  }
}

if (part("4")) {
  console.log("\n4. a kept socket this process will not read does not stay in the port's group");
  if (!canNotify) console.log("  - not checked here: needs python3 and a systemd-notify that can send a descriptor (systemd 254 or later)");
  else {
    for (const [tag, what, env, wrongPort] of [
      ["port", "kept on another port than the one configured", {}, true],
      ["early", "the early intake is off", { SYSLOG_EARLY_INTAKE: "off" }, false],
      ["off", "the store is turned off", { SYSLOG_FD_STORE: "off" }, false],
    ] as const) {
      const p = await ports();
      const marker = `${run}-p4${tag}`;
      const rx = notifyReceiver(join(base, `n4-${tag}`));
      await waitFor(() => existsSync(rx.path), 5000);
      const holder = await keptSocket(wrongPort ? await freePort() : p.SYSLOG);
      const node = boot(`stale-${tag}`, p, { fd: holder.fd, env: { NOTIFY_SOCKET: rx.path, ...env } });
      try {
        ok(await waitReady(p), `${what}: the node starts`);
        ok(await waitFor(() => received(rx.out).some((m) => /FDSTOREREMOVE=1/.test(m.msg) && new RegExp(`FDNAME=${SYSLOG_FD_NAME}`).test(m.msg)), 20_000), "…it is taken out of the store");
        // The stand-in closes its copy when told to, as systemd does.
        holder.sock.close();
        await sleep(500);
        const c = createSocket("udp4");
        for (let i = 0; i < 300; i++) { c.send(line(marker, `seq ${i}`), p.SYSLOG, "127.0.0.1"); await sleep(3); }
        c.close();
        await settled(p, marker);
        const { have } = await seqsStored(marker);
        ok(have.size === 300, `…and every line sent to the configured port is stored (${have.size} of 300)`);
        // The process itself must not still hold the kept socket open.
        const mine = socketsOn(p.SYSLOG).length, other = wrongPort ? socketsOn(holder.port).length : 0;
        ok(mine === 1 && other === 0, `…on the one socket the listener bound, the kept one closed by everyone (${mine} on the port${wrongPort ? `, ${other} on the other` : ""})`);
      } catch (e: any) { ok(false, `${what}: ran (${e?.message ?? e})`); }
      finally { await stop(node); try { holder.sock.close(); } catch { /* closed above */ } rx.proc.kill(); await cleanup(marker); }
    }
  }
}

if (part("4w")) {
  console.log("\n   two workers: the worker reading the kept socket is killed");
  if (!canNotify) console.log("  - not checked here: needs python3 and a systemd-notify that can send a descriptor (systemd 254 or later)");
  else {
    const p = await ports();
    const marker = `${run}-p4w`;
    const rx = notifyReceiver(join(base, "n4-w"));
    await waitFor(() => existsSync(rx.path), 5000);
    const holder = await keptSocket(p.SYSLOG);
    const inode = socketsOn(p.SYSLOG)[0];
    const node = boot("stale-w", p, { fd: holder.fd, env: { NOTIFY_SOCKET: rx.path, CLUSTER_WORKERS: "2" } });
    const holds = (pid: number): boolean => { try { return readdirSync(`/proc/${pid}/fd`).some((fd) => { try { return readlinkSync(`/proc/${pid}/fd/${fd}`) === `socket:[${inode}]`; } catch { return false; } }); } catch { return false; } };
    try {
      ok(await waitReady(p), "the node starts");
      let reader = 0;
      await waitFor(() => {
        const kids = readFileSync(`/proc/${node.proc.pid}/task/${node.proc.pid}/children`, "utf8").trim().split(/\s+/).filter(Boolean).map(Number);
        reader = kids.find((k) => holds(k)) ?? 0;
        return reader > 0 && !holds(node.proc.pid!);
      }, 30_000);
      ok(reader > 0, "a worker is reading the kept socket, and the primary has let go of it");
      ok(!received(rx.out).some((m) => /FDSTOREREMOVE/.test(m.msg)), "nothing has been taken out of the store while it has a reader");
      if (reader > 0) process.kill(reader, "SIGKILL");
      ok(await waitFor(() => received(rx.out).some((m) => /FDSTOREREMOVE=1/.test(m.msg) && new RegExp(`FDNAME=${SYSLOG_FD_NAME}`).test(m.msg)), 20_000), "killed, its socket is taken out of the store — nobody is left to read it");
      holder.sock.close();                   // as systemd does when told to
      await sleep(8000);                     // the replacement worker starts and binds its own
      const c = createSocket("udp4");
      for (let i = 0; i < 300; i++) { c.send(line(marker, `seq ${i}`), p.SYSLOG, "127.0.0.1"); await sleep(3); }
      c.close();
      await settled(p, marker);
      const { have } = await seqsStored(marker);
      ok(have.size === 300, `…and every line sent afterwards is stored (${have.size} of 300)`);
      ok(!socketsOn(p.SYSLOG).includes(inode), "the kept socket is gone from the port");
    } catch (e: any) { ok(false, `ran (${e?.message ?? e})`); }
    finally { await stop(node); try { holder.sock.close(); } catch { /* closed above */ } rx.proc.kill(); await cleanup(marker); }
  }
}

await sqlPool.end();
try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
done();
