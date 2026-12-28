/** ExSIEM — release regression test. */
/**
 * A syslog line the port has received outlives the process that read it.
 *
 * EXSIEM-SYSLOG-122-01 (syslog restart investigation, 2026-12-28). The process
 * that opens the UDP port first read datagrams into its own memory until a
 * listener took them. Stopped before that, it exited with them: 585 received
 * lines in the investigation's run, none journaled — and keeping the socket
 * across the restart did not help, because they had already been read off it.
 * A worker that went away part-way through the hand-over took its unsent lines
 * with it too.
 *
 * Now every early datagram is also appended to a file in the turn it arrives;
 * the file holds exactly what no listener has acknowledged; and the next
 * listener replays what a previous process left (server/syslogEarlyIntake.ts,
 * server/syslogEarlyLeftovers.ts).
 *
 * Also here, because the same investigation led to it: the syslog port can no
 * longer be bound by a second socket that takes its traffic.
 *
 * Real processes, real UDP on loopback, real files. The live restart of a built
 * server is section F of tests/a-restart-refuses-only-what-no-process-could-read.test.ts.
 *
 *   npx tsx tests/an-early-line-outlives-the-process-that-read-it.test.ts   (no database)
 */
import { spawn, type ChildProcess } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { freePort } from "./_free-port";
import { adoptEarlyLeftovers, claimEarlyLeftovers, readEarlyFile } from "../server/syslogEarlyLeftovers";
import { flowPortClash } from "../server/lib/listenerPorts";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const root = path.join(import.meta.dirname, "..");
const base = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-early-"));
const fixture = path.join(root, "tests", "fixtures", "early-intake-node.ts");
const procs: ChildProcess[] = [];

interface Node { child: ChildProcess; port: number; spool: string; file: string; ask: (cmd: string, type: string) => Promise<any>; wait: (type: string, ms?: number) => Promise<any>; gone: Promise<void> }
async function start(name: string): Promise<Node> {
  const port = await freePort();
  const spool = path.join(base, name);
  const child = spawn(process.execPath, ["--import", "tsx", fixture], {
    cwd: root, stdio: ["pipe", "pipe", "inherit"],
    env: { ...process.env, NODE_ENV: "production", SYSLOG_PORT: String(port), INGEST_SPOOL_DIR: spool, SYSLOG_FD_STORE: "off", NOTIFY_SOCKET: "" },
  });
  procs.push(child);
  const seen: any[] = [], waiters: Array<{ type: string; done: (v: any) => void }> = [];
  let buf = "";
  child.stdout!.on("data", (d) => {
    buf += String(d);
    for (;;) {
      const nl = buf.indexOf("\n"); if (nl < 0) break;
      let msg: any; try { msg = JSON.parse(buf.slice(0, nl)); } catch { msg = null; } buf = buf.slice(nl + 1);
      if (!msg) continue;
      const i = waiters.findIndex((w) => w.type === msg.type);
      if (i >= 0) waiters.splice(i, 1)[0].done(msg); else seen.push(msg);
    }
  });
  const wait = (type: string, ms = 20_000) => new Promise<any>((resolve, reject) => {
    const i = seen.findIndex((m) => m.type === type);
    if (i >= 0) return resolve(seen.splice(i, 1)[0]);
    const t = setTimeout(() => reject(new Error(`${name}: no "${type}" within ${ms} ms`)), ms);
    waiters.push({ type, done: (v) => { clearTimeout(t); resolve(v); } });
  });
  const ask = (cmd: string, type: string) => { child.stdin!.write(cmd + "\n"); return wait(type); };
  const gone = new Promise<void>((r) => child.once("exit", () => r()));
  const ready = await wait("ready", 30_000);
  return { child, port, spool, file: ready.file, ask, wait, gone };
}
/** Send n numbered lines and wait until the node has read them all. */
async function send(n: Node, count: number, tag: string): Promise<number> {
  const s = dgram.createSocket("udp4");
  for (let i = 0; i < count; i++) {
    await new Promise<void>((r) => s.send(`<14>early ${tag} seq ${i} end`, n.port, "127.0.0.1", () => r()));
    if (i % 100 === 99) await sleep(2);
  }
  let got = 0;
  for (let i = 0; i < 100; i++) { got = (await n.ask("stats", "stats")).received; if (got >= count) break; await sleep(50); }
  s.close();
  return got;
}
const linesIn = (file: string): string[] => { const r = readEarlyFile(file); return r.ok ? r.lines.map((l) => l.d) : []; };
const earlyFiles = (spool: string): string[] => { const d = path.join(spool, "syslog-early", "local"); return fs.existsSync(d) ? fs.readdirSync(d).map((f) => path.join(d, f)) : []; };
const seqs = (ls: string[]) => new Set(ls.map((d) => Number(/seq (\d+) end/.exec(d)?.[1])));

try {
  console.log("\n1. Killed before any listener existed");
  {
    const n = await start("killed");
    const got = await send(n, 300, "k");
    ok(got === 300, `300 lines were sent and read by the process (${got})`);
    n.child.kill("SIGKILL"); await n.gone;
    const files = earlyFiles(n.spool);
    ok(files.length === 1 && files[0] === n.file, "its early file is on disk");
    ok(seqs(linesIn(files[0] ?? "")).size === 300, `and holds all 300 — written in the turn each arrived, not at exit  [${linesIn(files[0] ?? "").length}]`);
    // The next listener replays it, and deletes it only when the lines are its own.
    const opts = { root: path.join(n.spool, "syslog-early"), own: path.join(n.spool, "syslog-early", "local"), live: null, leaseMs: 60_000 };
    const refused = adoptEarlyLeftovers(opts, () => false);
    ok(refused.kept === 1 && refused.files === 0 && earlyFiles(n.spool).length === 1 && earlyFiles(n.spool)[0] === n.file, "a listener whose journal did not take the lines leaves the file, under its own name, to be tried again");
    const fed: string[] = [];
    const r = adoptEarlyLeftovers(opts, (lines) => { fed.push(...lines.map((l) => l.d)); return true; });
    ok(r.files === 1 && r.lines === 300 && seqs(fed).size === 300 && earlyFiles(n.spool).length === 0, "one that did replays all 300, and the file goes");
  }

  console.log("\n2. Stopped before any listener existed");
  {
    const n = await start("stopped");
    const got = await send(n, 250, "s");
    const t0 = Date.now();
    n.child.kill("SIGTERM"); await n.gone;
    ok(Date.now() - t0 < 5_000, `the stop is obeyed — it was swallowed when nothing else was listening for it yet  [${Date.now() - t0} ms]`);
    ok(got === 250 && seqs(linesIn(n.file)).size === 250, `all 250 lines are on disk for the next start  [${linesIn(n.file).length}]`);
  }

  console.log("\n3. One process: the listener takes the lines");
  {
    const n = await start("single");
    await send(n, 120, "o");
    const taken = await n.ask("take", "taken");
    ok(taken.lines === 120 && seqs(linesIn(n.file)).size === 120, "taken, and not yet journaled: the file still holds all 120");
    const st = await n.ask("stats", "stats");
    ok(st.unacknowledged === 120 && st.waiting === 0, `the intake reports them as handed over and not acknowledged  [${st.unacknowledged}]`);
    await n.ask("stored", "stored");
    ok(!fs.existsSync(n.file) && (await n.ask("stats", "stats")).unacknowledged === 0, "once the listener says they are in its journal, the file goes");
    n.child.kill("SIGKILL"); await n.gone;
  }

  console.log("\n4. Workers: a listener that goes away part-way through the hand-over");
  {
    const n = await start("cluster");
    const got = await send(n, 5_000, "c");
    ok(got >= 4_500, `about 5,000 lines were read by the primary (${got})`);
    await n.ask("fork 1", "worker-report").then((w) => ok(w.socket && w.acked === 1 && w.chunks === 2, `the first worker got the socket, acknowledged one chunk of 2,000, and exited on the second  [chunks ${w.chunks}, acked ${w.acked}]`));
    await n.wait("worker-exit");
    await sleep(300);
    const st = await n.ask("stats", "stats");
    ok(st.waiting === got - 2_000 && st.unacknowledged === 0, `the ${got - 2_000} lines it did not acknowledge are back with the primary — they were dropped with the worker  [waiting ${st.waiting}]`);
    const onDisk = seqs(linesIn(n.file));
    ok(onDisk.size === got - 2_000 && !onDisk.has(0) && !onDisk.has(1_999) && onDisk.has(2_000), `and the file holds exactly those: not the 2,000 acknowledged, all of the rest  [${onDisk.size}]`);
    const w2 = await n.ask("fork all", "worker-report");
    ok(w2.lines === got - 2_000 && !w2.socket && /seq 2000 end/.test(w2.first), `the next listener to announce itself is sent them, in order  [${w2.lines} from "${w2.first}"]`);
    await sleep(300);
    const end = await n.ask("stats", "stats");
    ok(end.waiting === 0 && end.unacknowledged === 0 && !fs.existsSync(n.file), "acknowledged in full: nothing is owed and the file is gone");
    n.child.kill("SIGKILL"); await n.gone;
  }

  console.log("\n5. Whose leftover file a listener may take");
  {
    const rootDir = path.join(base, "claims", "syslog-early"), own = path.join(rootDir, "local"), other = path.join(rootDir, "node-b");
    fs.mkdirSync(own, { recursive: true }); fs.mkdirSync(other, { recursive: true });
    const put = (dir: string, name: string, ageMs = 0) => { const f = path.join(dir, name); fs.writeFileSync(f, `{"ip":"10.0.0.1","d":"x"}\n`); const t = new Date(Date.now() - ageMs); fs.utimesSync(f, t, t); return f; };
    const live = put(own, "early-1-10-aaaaaa.ndjson");
    put(own, "early-2-11-bbbbbb.ndjson");
    put(other, "early-3-12-cccccc.ndjson");
    put(other, "early-4-13-dddddd.ndjson", 120_000);
    put(own, "early-5-14-eeeeee.ndjson.claim-99999", 0);
    put(own, "early-6-15-ffffff.ndjson.claim-99999", 120_000);
    put(own, "notes.txt");
    const got = claimEarlyLeftovers({ root: rootDir, own, live, leaseMs: 60_000, pid: 4242 }).map((f) => path.basename(f)).sort();
    ok(JSON.stringify(got) === JSON.stringify(["early-2-11-bbbbbb.ndjson.claim-4242", "early-4-13-dddddd.ndjson.claim-4242", "early-6-15-ffffff.ndjson.claim-4242"]),
      `its own instance's file at once; another instance's, and a dead listener's claim, only after a lease; never the file its own primary is writing  [${got.join(", ")}]`);
    ok(claimEarlyLeftovers({ root: rootDir, own, live, leaseMs: 60_000, pid: 4242 }).length === 0, "a second pass takes nothing more: each file is replayed by one listener");
    // A file that cannot be read is put back, not deleted.
    const bad = path.join(own, "early-7-16-gggggg.ndjson"); fs.mkdirSync(bad);
    const r = adoptEarlyLeftovers({ root: rootDir, own, live, leaseMs: 60_000, pid: 5555 }, () => true);
    ok(r.kept === 1 && fs.existsSync(bad), "an early file that cannot be read is kept and put back under its own name");
    const torn = readEarlyFile(put(own, "early-8-17-hhhhhh.ndjson"));
    fs.appendFileSync(path.join(own, "early-8-17-hhhhhh.ndjson"), `{"ip":"10.0.0.1","d":"cut of`);
    const again = readEarlyFile(path.join(own, "early-8-17-hhhhhh.ndjson"));
    ok(torn.ok && torn.torn === 0 && again.ok && again.lines.length === 1 && again.torn === 1, "a line torn by a kill is counted, and the whole lines before it are read");
  }

  console.log("\n6. The syslog port cannot be taken by a second socket");
  {
    const n = await start("port");
    const tryBind = (opts: object) => new Promise<string>((res) => { const s = dgram.createSocket({ type: "udp4", ...opts } as any); s.once("error", (e: any) => { try { s.close(); } catch { /* */ } res(e.code); }); s.bind(n.port, "0.0.0.0", () => { s.close(); res("bound"); }); });
    const reuse = await tryBind({ reuseAddr: true });
    ok(reuse === "EADDRINUSE", `a socket that sets only reuseAddr is refused the port — it was given it, and then every datagram  [${reuse}]`);
    ok((await tryBind({})) === "EADDRINUSE", "so is a plain one");
    ok((await tryBind({ reusePort: true })) === "bound", "this service's own next socket (reusePort, same user) still shares it: a worker, or the next process");
    const got = await send(n, 50, "p");
    ok(got === 50, `and the port still reads what it is sent (${got} of 50)`);
    n.child.kill("SIGKILL"); await n.gone;
    for (const f of ["server/syslogEarlyIntake.ts", "server/syslogServer.ts", "server/netflowCollector.ts"]) {
      const code = fs.readFileSync(path.join(root, f), "utf8").split("\n").filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n");
      ok(!/createSocket\(\{[^}]*reuseAddr:\s*true/.test(code), `${f} opens no UDP socket with reuseAddr`);
    }
    ok(JSON.stringify(flowPortClash({ netflow: 5514, ipfix: 4739, syslog: 5514, syslogEnabled: true }).map((c) => c.which)) === `["netflow"]`, "a NetFlow port equal to the syslog port is not opened");
    ok(JSON.stringify(flowPortClash({ netflow: 2055, ipfix: 2055, syslog: 5514, syslogEnabled: true }).map((c) => c.which)) === `["ipfix"]`, "nor an IPFIX port equal to the NetFlow port");
    ok(flowPortClash({ netflow: 2055, ipfix: 4739, syslog: 5514, syslogEnabled: true }).length === 0 && flowPortClash({ netflow: 5514, ipfix: 4739, syslog: 5514, syslogEnabled: false }).length === 0, "distinct ports — or syslog switched off — clash with nothing");
  }
  console.log("\n7. Stopped while the event loop was busy: what the kernel holds is read before the process leaves");
  {
    // A starting server loads its modules without returning to the event loop,
    // so lines sent in that time sit in the socket's queue in the kernel. CI
    // lost five of them on 2026-12-28: the server's stop-while-starting exited
    // in the turn the signal arrived in. Here the loop is held for 600 ms, 200
    // lines are sent in the first 300 of it, and the stop arrives while it is
    // still held — every one of them was sent to an open port before the signal.
    const sentDuringBlock = async (how: string): Promise<{ read: number; onDisk: number }> => {
      const n = await start(`busy-${how}`);
      await n.ask(`stopper ${how}`, "stopper");
      n.child.stdin!.write("block 600\n");
      await n.wait("blocking");
      const s = dgram.createSocket("udp4");
      for (let i = 0; i < 200; i++) { await new Promise<void>((r) => s.send(`<14>early busy seq ${i} end`, n.port, "127.0.0.1", () => r())); if (i % 20 === 19) await sleep(25); }
      n.child.kill("SIGTERM");
      await n.gone; s.close();
      const files = earlyFiles(n.spool);
      return { read: files.length, onDisk: seqs(files.flatMap(linesIn)).size };
    };
    const drained = await sentDuringBlock("drain");
    ok(drained.onDisk === 200, `a stop that reads the socket until it is quiet leaves all 200 on disk for the next start  [${drained.onDisk}]`);
    const now = await sentDuringBlock("now");
    ok(now.onDisk < 200, `…and one that leaves in the turn the signal arrives in does not: the measurement this guards  [${now.onDisk} of 200]`);
    const index = fs.readFileSync(path.join(root, "server", "index.ts"), "utf8").replace(/\/\/[^\n]*/g, "");
    const stop = /const stopWhileStarting = \(signal: NodeJS\.Signals\) => \{([\s\S]*?)\n  \};/.exec(index)?.[1] ?? "";
    ok(/drainEarlyIntake\(\)/.test(stop) && stop.indexOf("drainEarlyIntake()") < stop.indexOf("process.exit(0)") && !/^\s*process\.exit\(0\);\s*$/m.test(stop.split("drainEarlyIntake()")[0]),
      "the server's stop-while-starting reads the socket before it exits");
    ok(/stopSyslogServerKeepingEverything\(\)/.test(stop.split("drainEarlyIntake()")[1] ?? ""), "…and only then puts what was accepted on disk");
  }

} catch (e: any) {
  failed++; console.log(`  ✗ FAIL: ${e?.stack ?? e}`);
} finally {
  for (const p of procs) { try { p.kill("SIGKILL"); } catch { /* gone */ } }
  fs.rmSync(base, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} an-early-line-outlives-the-process-that-read-it: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
