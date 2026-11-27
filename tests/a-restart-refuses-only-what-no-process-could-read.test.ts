/** ExSIEM — release regression test. */
/**
 * A restart loses a UDP syslog line only while no process exists to read it.
 *
 * WHY. Measured on this tree before the change, streaming 185 lines a second
 * at a node across `SIGTERM → exit → start`:
 *
 *   one process   1,042 of 2,306 lines lost, a 5.6 s window
 *   two workers   1,419 of 2,952 lines lost, a 7.6 s window — and in another
 *                 run every line of the 2.6 s BEFORE the signal as well
 *
 * A UDP sender has no retry and is told nothing. Three separate causes:
 *
 *   1. The stop closed the UDP socket FIRST and then spent its time draining
 *      and flushing. Everything sent meanwhile was refused by the kernel.
 *   2. The port was bound only after the process had loaded, checked the
 *      schema, forked a worker and started it.
 *   3. A worker is signalled twice on an ordinary stop — by systemd or
 *      `docker stop` (the whole group) and by the primary forwarding it — and
 *      handled SIGTERM with once(). The second took Node's default action and
 *      killed the worker mid-flush.
 *
 * And one that the fixes above uncovered, once a worker survived its stop:
 *
 *   4. The stop destroyed the parser pool under batches that were still
 *      running. Their lines stayed journaled, which loses nothing — but a
 *      journal segment is replayed whole, so every line that shared a segment
 *      with one of them was stored again by the next start: 245 to 433 lines
 *      in four of four runs whose stop took longer than a second. The stop
 *      waits for running batches now, and a clean stop cuts each partly-done
 *      segment down to what is not done (tests/ingest-journal.test.ts, 3c).
 *
 * WHAT IS PINNED.
 *
 *   A. In process, no timing involved: datagrams that arrive AFTER the stop
 *      has finished draining are accepted, counted and on disk in the line
 *      journal, where the next start replays them.
 *   B. Against a real built server with two workers, a stream sent across a
 *      restart in which the group is signalled twice:
 *        - both workers finish their stop;
 *        - no line sent before the signal is missing;
 *        - every missing line was sent while no process had the port;
 *        - nothing is stored twice;
 *        - the port is first bound by the PRIMARY, before any worker exists,
 *          and that same kernel socket — never closed — is the one a worker
 *          reads afterwards.
 *   C. The same with one process: the socket bound first is the socket the
 *      listener uses.
 *   D. A two-worker node signalled 5, 7.5, 10 and 12.5 s into its start has
 *      stopped within 15 s each time. (A stop during start-up is also pinned,
 *      deterministically, by section 5 of
 *      tests/the-syslog-port-is-open-while-the-rules-load.test.ts.)
 *
 *   E. The port is bound before the server's dependencies are read: the build
 *      produces dist/syslog-early.js (node built-ins only), `npm start`, the
 *      image and the service unit preload it, and the unit's command line —
 *      run for real — starts plainly when the file is not there.
 *
 * NOT COVERED, because it is not fixed: between the old process exiting and
 * node itself starting in the new one (tens of milliseconds here, plus
 * whatever the supervisor waits before starting it) nothing has the port, and
 * what is sent then is lost — in THIS test, which starts the server with no
 * supervisor keeping its socket. With one (systemd's file-descriptor store)
 * that gap is closed: tests/the-syslog-socket-outlives-a-restart.test.ts.
 *
 * Run: npx tsx --env-file=.env tests/a-restart-refuses-only-what-no-process-could-read.test.ts
 *      (needs dist/index.js — `npm run build` — and the database)
 */
import { spawn, type ChildProcess } from "node:child_process";
import { createSocket } from "node:dgram";
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, readlinkSync, rmSync } from "node:fs";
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

const base = mkdtempSync(join(tmpdir(), "exsiem-restart-"));
const filesUnder = (dir: string): string[] => existsSync(dir)
  ? readdirSync(dir, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? filesUnder(join(dir, e.name)) : [join(dir, e.name)])
  : [];

/** RESTART_GATE_PARTS=a,b,c,d,e runs some of the parts — for showing one red at a time. CI runs all five. */
const part = (p: string) => !process.env.RESTART_GATE_PARTS || process.env.RESTART_GATE_PARTS.split(",").includes(p);

// ── A. What arrives after the stop is journaled ──────────────────────────────
console.log("\nA. a datagram that arrives while the process is stopping");
if (part("a")) {
  // Its own process: the syslog module reads its settings when it is loaded.
  const port = await freePort();
  const spool = join(base, "a-spool");
  const script = `
    const { createSocket } = await import("node:dgram");
    const s = await import(${JSON.stringify(join(root, "server/syslogServer.ts"))});
    s.startSyslogServer();
    await new Promise((r) => setTimeout(r, 400));
    await s.stopSyslogServer();
    const c = createSocket("udp4");
    for (let i = 0; i < 50; i++) await new Promise((r) => c.send("<14>Jan  1 00:00:00 stop-host app[1]: ${run}-late line " + i + " end", ${port}, "127.0.0.1", () => r()));
    c.close();
    await new Promise((r) => setTimeout(r, 200));
    const during = s.getSyslogStopStats();
    await s.closeSyslogIntake();
    console.log("RESULT " + JSON.stringify(during));
    process.exit(0);
  `;
  const out = await new Promise<string>((res) => {
    const c = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
      cwd: root, stdio: ["ignore", "pipe", "inherit"],
      env: { ...process.env, SYSLOG_PORT: String(port), SYSLOG_TCP_PORT: String(port), INGEST_SPOOL_ENABLED: "true", INGEST_SPOOL_DIR: spool,
             EXSIEM_OFFLINE: "true", LOG_LEVEL: "error", EXSIEM_LOG_DIR: join(base, "a-logs") },
    });
    let buf = ""; c.stdout!.on("data", (d) => { buf += d; });
    const t = setTimeout(() => { try { c.kill("SIGKILL"); } catch { /* gone */ } }, 90_000);
    c.once("exit", () => { clearTimeout(t); res(buf); });
  });
  const m = /RESULT (\{.*\})/.exec(out);
  const st = m ? JSON.parse(m[1]) : null;
  ok(!!st && st.stopping === true, "the stop had begun when they were sent");
  ok(!!st && st.keptForNextStart === 50, `all 50 were accepted and journaled (${st ? st.keptForNextStart : "no result"})`);
  ok(!!st && st.notKept === 0, "none was turned away");
  const onDisk = new Set<number>();
  for (const f of filesUnder(join(spool, "syslog-journal"))) {
    for (const hit of readFileSync(f, "utf8").matchAll(new RegExp(`${run}-late line (\\d+) end`, "g"))) onDisk.add(Number(hit[1]));
  }
  ok(onDisk.size === 50, `all 50 are in the journal on disk after the process has gone, for the next start to replay (${onDisk.size})`);
}

// ── B, C. A stream across a real restart ─────────────────────────────────────
const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const q = async (text: string, params: any[] = []) => (await sqlPool.query(text, params)).rows;

/** The kernel's own table: inode of each UDP socket bound to the port. */
const socketsOn = (port: number): number[] => {
  const hex = port.toString(16).toUpperCase().padStart(4, "0");
  const out: number[] = [];
  for (const l of readFileSync("/proc/net/udp", "utf8").split("\n")) {
    if (!new RegExp(`^\\s*\\d+: [0-9A-F]+:${hex} `).test(l)) continue;
    const cols = l.trim().split(/\s+/);
    out.push(Number(cols[cols.length - 4]));   // … uid timeout INODE ref pointer drops
  }
  return out;
};
/** Does this process hold a descriptor for that socket? */
const holds = (pid: number, inode: number): boolean => {
  try { return readdirSync(`/proc/${pid}/fd`).some((fd) => { try { return readlinkSync(`/proc/${pid}/fd/${fd}`) === `socket:[${inode}]`; } catch { return false; } }); }
  catch { return false; }
};

// A process that stopped itself: the full stop, or — still waiting for its rule
// library — the short one that keeps what it accepted for the next start.
const STOPPED = /All engines stopped — exiting|received while still starting/g;

async function acrossARestart(workers: number): Promise<void> {
  const PORT = await freePort(), SYSLOG = await freePort(), NETFLOW = await freePort(), IPFIX = await freePort();
  const spool = join(base, `spool-${workers}`);
  const logFile = join(base, `server-${workers}.log`);
  const marker = `${run}-w${workers}`;
  mkdirSync(join(base, `logs-${workers}`), { recursive: true });
  const boot = (): ChildProcess => {
    const fd = openSync(logFile, "a");
    // Started the way the service unit, the image and `npm start` start it.
    return spawn(process.execPath, ["--import", "./dist/syslog-early.js", "dist/index.js"], {
      cwd: root, stdio: ["ignore", fd, fd], detached: true,
      env: { ...process.env, NODE_ENV: "production", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: String(workers),
             BEATS_ENABLED: "false", NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX), SYSLOG_PORT: String(SYSLOG),
             // A source over its rate is held, not dropped, and comes back on the
             // journal's retry — a minute by default, which this test cannot wait.
             INGEST_SPOOL_DIR: spool, EXSIEM_LOG_DIR: join(base, `logs-${workers}`), SYSLOG_JOURNAL_RETRY_MS: "2000" },
    });
  };
  const ready = async () => { try { return (await fetch(`http://127.0.0.1:${PORT}/api/readiness`, { signal: AbortSignal.timeout(2000) })).ok; } catch { return false; } };
  const waitReady = async () => { for (let i = 0; i < 360; i++) { if (await ready()) return true; await sleep(500); } return false; };
  const stored = async () => Number((await q(`SELECT count(DISTINCT message)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} seq %`]))[0].n);

  let node = boot();
  const failedBefore = failed;
  try {
    // The first socket on the port, and who has it.
    let firstInode = 0, firstHolderIsPrimary = false;
    for (let i = 0; i < 3000 && !firstInode; i++) {
      const s = socketsOn(SYSLOG);
      if (s.length) { firstInode = s[0]; firstHolderIsPrimary = holds(node.pid!, firstInode); } else await sleep(10);
    }
    ok(firstInode > 0 && firstHolderIsPrimary, "the port is first bound by the process that starts first");
    ok(await waitReady(), "the node becomes ready");
    await sleep(2500);
    const after = socketsOn(SYSLOG);
    ok(after.includes(firstInode), "the socket bound first is still bound once the node is ready — it was handed on, not closed and reopened");
    if (workers > 1) {
      ok(!holds(node.pid!, firstInode), "the primary has let go of it");
      const workerPids = readFileSync(`/proc/${node.pid}/task/${node.pid}/children`, "utf8").trim().split(/\s+/).filter(Boolean).map(Number);
      ok(workerPids.some((p) => holds(p, firstInode)), "and a worker reads it");
    } else {
      ok(after.length === 1, "and it is the only one: the listener uses it instead of binding a second");
    }

    // The stream.
    const sock = createSocket("udp4");
    const sentAt: number[] = [];
    let sending = true;
    const sender = (async () => {
      while (sending) {
        const i = sentAt.length; sentAt.push(Date.now());
        sock.send(`<14>${new Date().toISOString()} restart-host app[1]: ${marker} seq ${i} end`, SYSLOG, "127.0.0.1");
        await sleep(5);
      }
    })();
    await sleep(3000);
    const stopsBefore = (readFileSync(logFile, "utf8").match(STOPPED) ?? []).length;
    const tTerm = Date.now();
    process.kill(-node.pid!, "SIGTERM");
    // The second signal every worker gets in production: the group is
    // signalled, and the primary forwards the signal as well.
    await sleep(60);
    try { process.kill(-node.pid!, "SIGTERM"); } catch { /* already gone */ }
    await new Promise<void>((r) => { if (node.exitCode !== null || node.signalCode !== null) r(); else node.once("exit", () => r()); });
    const tExit = Date.now();
    const stops = (readFileSync(logFile, "utf8").match(STOPPED) ?? []).length - stopsBefore;
    ok(stops === workers, `every process that was stopping finished its stop, signalled twice (${stops} of ${workers})`);

    node = boot();
    let tBound = 0;
    const tStart = Date.now();
    for (let i = 0; i < 3000 && !tBound; i++) { if (socketsOn(SYSLOG).length) tBound = Date.now(); else await sleep(5); }
    ok(tBound > 0, "the new process binds the port");
    // The preloaded file binds before the bundle's dependencies are read. Without
    // it the bind waits for them: 1.1 to 1.5 s here. Node itself starts in ~50 ms.
    ok(tBound - tStart < 700, `…before it has loaded the server's dependencies  [${tBound - tStart} ms after it was started]`);
    await sleep(4000);
    sending = false; await sender; await sleep(300);
    ok(await waitReady(), "the node becomes ready again");

    // The new process HOLDS what it accepts until its rule library is loaded,
    // and an ingest worker can be holding long after the API worker answers
    // ready. A count that has stopped moving therefore proves nothing on its
    // own — so a last line is sent behind the stream, and the wait is for that
    // line to be stored. Held lines are fed in order, at a measured pace.
    let sentinel = false;
    for (let i = 0; i < 150 && !sentinel; i++) {
      if (i % 5 === 0) sock.send(`<14>${new Date().toISOString()} restart-host app[1]: ${marker} sentinel ${i} end`, SYSLOG, "127.0.0.1");
      await sleep(2000);
      sentinel = Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} sentinel %`]))[0].n) > 0;
    }
    sock.close();
    ok(sentinel, "a line sent after the stream is stored — the new process is processing, not still holding");
    let last = -1, still = 0;
    for (let i = 0; i < 90 && still < 4; i++) { const n = await stored(); still = n === last ? still + 1 : 0; last = n; await sleep(2000); }
    const have = new Set<number>((await q(`SELECT message FROM security_logs WHERE message LIKE $1`, [`%${marker} seq %`])).map((r: any) => Number(/seq (\d+) end/.exec(r.message)![1])));
    const total = Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} seq %`]))[0].n);
    const lost: number[] = [];
    for (let i = 0; i < sentAt.length; i++) if (!have.has(i)) lost.push(i);
    const beforeSignal = lost.filter((i) => sentAt[i] < tTerm - 50).length;
    // "No process had the port" is from the old one's last moments (a worker
    // has exited and the primary notices within a quarter second; the process
    // then tears down) to the new one's bind.
    const outside = lost.filter((i) => sentAt[i] < tExit - 700 || sentAt[i] > tBound + 150).length;
    console.log(`    sent ${sentAt.length}, stored ${have.size}, missing ${lost.length}; stop took ${tExit - tTerm} ms, port closed for about ${tBound - tExit} ms`);
    if (lost.length > 0) {
      // Where a missing line is says what kind of miss it is. On disk in the
      // journal or the spool, it was accepted and is waiting to be processed
      // again (a shed batch, a source over its rate): late, not lost. Nowhere,
      // it was never read by any process — or was read and let go.
      const onDisk = new Set<number>();
      for (const f of filesUnder(spool)) {
        let text = ""; try { text = readFileSync(f, "utf8"); } catch { continue; }
        for (const hit of text.matchAll(new RegExp(`${marker} seq (\\d+) end`, "g"))) onDisk.add(Number(hit[1]));
      }
      const waiting = lost.filter((i) => onDisk.has(i));
      const rel = (xs: number[]) => xs.length ? `${Math.min(...xs.map((i) => sentAt[i] - tTerm))} to ${Math.max(...xs.map((i) => sentAt[i] - tTerm))} ms from the signal` : "none";
      console.log(`    of the ${lost.length} missing: ${waiting.length} are on disk under the spool, waiting (sent ${rel(waiting)}); ${lost.length - waiting.length} are nowhere (sent ${rel(lost.filter((i) => !onDisk.has(i)))})`);
    }
    ok(sentAt.length > 1200, `the stream ran the whole time (${sentAt.length} lines)`);
    ok(beforeSignal === 0, `no line sent before the stop signal is missing (${beforeSignal})`);
    ok(outside === 0, `every missing line was sent while no process had the port (${outside} were not)`);
    ok(lost.length < sentAt.length / 2, "and most of the stream is there");
    ok(total === have.size, `nothing is stored twice (${total} rows for ${have.size} lines)`);
    if (total !== have.size) {
      const twice = (await q(`SELECT message FROM security_logs WHERE message LIKE $1 GROUP BY message HAVING count(*) > 1`, [`%${marker} seq %`])).map((r: any) => Number(/seq (\d+) end/.exec(r.message)![1])).sort((a, b) => a - b);
      for (const r of await q(`SELECT substring(message from 'seq [0-9]+') AS s, count(*)::int AS n, (extract(epoch from min(created_at)) * 1000)::bigint AS a, (extract(epoch from max(created_at)) * 1000)::bigint AS b FROM security_logs WHERE message LIKE $1 GROUP BY 1 HAVING count(*) > 1 ORDER BY min(created_at) LIMIT 12`, [`%${marker} seq %`])) {
        console.log(`    ${r.s}: ${r.n} rows, written ${Number(r.a) - tTerm} to ${Number(r.b) - tTerm} ms after the signal`);
      }
      for (const r of await q(`SELECT n, count(*)::int AS lines FROM (SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1 GROUP BY message) x GROUP BY n ORDER BY n`, [`%${marker} seq %`])) console.log(`    ${r.lines} line(s) stored ${r.n} time(s)`);
      console.log(`    stored twice: ${twice.length} line(s), sent ${sentAt[twice[0]] - tTerm} to ${sentAt[twice[twice.length - 1]] - tTerm} ms after the signal (exit at ${tExit - tTerm}, bound at ${tBound - tTerm})`);
    }
    if (failed > failedBefore && process.env.RESTART_GATE_KEEP_LOG) {
      const { copyFileSync } = await import("node:fs");
      copyFileSync(logFile, process.env.RESTART_GATE_KEEP_LOG);
    }
    if (failed > failedBefore) {
      // Say what the node itself reported, so a failure here can be read without re-running it.
      for (const f of [logFile, ...filesUnder(join(base, `logs-${workers}`)).filter((n) => /ExSIEM(-error[^/]*)?\.log$|ExSIEM\.error$/.test(n))]) {
        for (const l of readFileSync(f, "utf8").split("\n")) if (/\[Syslog\]|\[Cluster\]|spill|spool|journal|replay|SHUTDOWN|exited|did not finish|uncaught|unhandled|SIGTERM|engines stopped|Worker \d/i.test(l) && !/callAIForAnalysis|CLAMPED|Piscina/.test(l)) console.log(`    log: ${l.slice(0, 320)}`);
      }
    }
  } finally {
    try { process.kill(-node.pid!, "SIGTERM"); } catch { /* gone */ }
    await sleep(2500);
    try { process.kill(-node.pid!, "SIGKILL"); } catch { /* gone */ }
    await q(`DELETE FROM security_logs WHERE message LIKE $1 OR message LIKE $2`, [`%${marker} seq %`, `%${marker} sentinel %`]).catch(() => {});
  }
}

console.log("\nB. two workers, a stream across a restart");
if (part("b")) await acrossARestart(2);
console.log("\nC. one process, the same");
if (part("c")) await acrossARestart(1);

// ── D. A stop is obeyed whenever it arrives ──────────────────────────────────
// The stop signal has one listener for the life of the process. When the
// start-up listener was removed and the full one added in its place, a signal
// that arrived during the synchronous end of start-up was discarded with the
// handle that had caught it: the worker ignored the whole stop and ran on
// until the primary gave up on it 35 s later.
console.log("\nD. a stop signalled at different points of the start");
if (part("d")) {
  const src = readFileSync(join(root, "server/index.ts"), "utf8");
  ok(!/process\.(removeListener|off|removeAllListeners)\(\s*["']SIG(TERM|INT)["']/.test(src), "index.ts never removes a stop-signal listener");
  ok((src.match(/process\.on\("SIGTERM"/g) ?? []).length === 1 && !/process\.once\("SIG(TERM|INT)"/.test(src), "…and installs exactly one, for good");
  for (const delay of [5000, 7500, 10_000, 12_500]) {
    const PORT = await freePort(), SYSLOG = await freePort(), NETFLOW = await freePort(), IPFIX = await freePort();
    const node = spawn(process.execPath, ["dist/index.js"], {
      cwd: root, stdio: "ignore", detached: true,
      env: { ...process.env, NODE_ENV: "production", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "2", BEATS_ENABLED: "false",
             NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX), SYSLOG_PORT: String(SYSLOG), INGEST_SPOOL_DIR: join(base, `d-${delay}`), EXSIEM_LOG_DIR: join(base, `d-logs-${delay}`) },
    });
    await sleep(delay);
    const t0 = Date.now();
    process.kill(-node.pid!, "SIGTERM");
    await sleep(60);
    try { process.kill(-node.pid!, "SIGTERM"); } catch { /* already gone */ }
    const left = await Promise.race([
      new Promise<number>((r) => { if (node.exitCode !== null || node.signalCode !== null) r(Date.now() - t0); else node.once("exit", () => r(Date.now() - t0)); }),
      sleep(15_000).then(() => -1),
    ]);
    ok(left >= 0, `signalled ${delay / 1000} s after start, every process has stopped ${left < 0 ? "— NOT within 15 s" : `${left} ms later`}`);
    try { process.kill(-node.pid!, "SIGKILL"); } catch { /* gone */ }
    await sleep(500);
  }
}

// ── E. Every way the server is started preloads the early socket ─────────────
console.log("\nE. how the server is started");
if (part("e")) {
  ok(existsSync(join(root, "dist/syslog-early.js")), "the build produces dist/syslog-early.js");
  const early = readFileSync(join(root, "dist/syslog-early.js"), "utf8");
  const imports = [...early.matchAll(/^import .* from "([^"]+)";?$/gm)].map((m) => m[1]);
  ok(imports.length > 0 && imports.every((m) => m.startsWith("node:")), `…and it imports nothing but node built-ins — anything else would be read before the bind  [${imports.join(", ")}]`);
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  ok(/--import \.\/dist\/syslog-early\.js dist\/index\.js/.test(pkg.scripts.start), "`npm start` preloads it");
  ok(/CMD \["node", "--import", "\.\/dist\/syslog-early\.js", "dist\/index\.js"\]/.test(readFileSync(join(root, "Dockerfile"), "utf8")), "the image preloads it");

  // The service unit's own command line, run for real with a stand-in for node.
  const unit = /^ExecStart=\/bin\/sh -c '(.*)'$/m.exec(readFileSync(join(root, "install.sh"), "utf8"));
  ok(!!unit, "install.sh writes a unit whose start line can be read");
  // The unit is written from an unquoted heredoc: a backtick in it, even in a
  // comment, is run as a command when the installer writes the file.
  const installer = readFileSync(join(root, "install.sh"), "utf8");
  const from = installer.indexOf("cat > /etc/systemd/system/exsiem.service <<EOF");
  const unitText = installer.slice(from, installer.indexOf("\nEOF\n", from));
  ok(from > 0 && unitText.includes("ExecStart=") && !/(?<!\\)`/.test(unitText), "…and the unit's text holds no unescaped backtick");
  if (unit) {
    const { execFileSync, spawnSync } = await import("node:child_process");
    const { writeFileSync, chmodSync } = await import("node:fs");
    const dir = join(base, "unit"); mkdirSync(join(dir, "dist"), { recursive: true });
    const fake = join(dir, "node"); writeFileSync(fake, '#!/bin/sh\necho "ARGS $* PID $$"\n'); chmodSync(fake, 0o755);
    writeFileSync(join(dir, "dist/index.js"), "");
    const script = unit[1].replaceAll("${node_bin}", fake);
    ok(!/[$%]/.test(script), "…and nothing in it is left for systemd to expand");
    const without = execFileSync("/bin/sh", ["-c", script], { cwd: dir, encoding: "utf8" }).trim();
    ok(/^ARGS dist\/index\.js PID/.test(without), `a dist/ without the file still starts, plainly  [${without.replace(/ PID.*/, "")}]`);
    writeFileSync(join(dir, "dist/syslog-early.js"), "");
    const withIt = spawnSync("/bin/sh", ["-c", `echo SH $$; ${script}`], { cwd: dir, encoding: "utf8" }).stdout.trim().split("\n");
    ok(/^ARGS --import \.\/dist\/syslog-early\.js dist\/index\.js PID/.test(withIt[1] ?? ""), `with the file it is preloaded  [${(withIt[1] ?? "").replace(/ PID.*/, "")}]`);
    ok(withIt[0].replace("SH ", "") === (withIt[1] ?? "").replace(/.* PID /, ""), "…and node replaces the shell, so it is the unit's main process and receives its signals");
  }
}

await sqlPool.end();
try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
