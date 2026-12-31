/** ExSIEM — release regression test. */
/**
 * The agent keeps every event it accepted: through a stop while the server is
 * not answering, a disk that fills mid-write, and an upgrade marker the disk
 * cut short — and says what is still waiting. Five defects an independent test
 * of the Linux agent reproduced (EXSIEM-LA-001 … 005), each run here:
 *
 *   1. The REAL agent process, stopped (SIGTERM) while the server has read a
 *      batch and is holding its answer. flushQueue had taken the batch out of
 *      the queue; shutdown waited 4 s, the request's own timeout was 10 s, the
 *      process exited 0 and the batch was in neither the queue nor the spool.
 *      Now shutdown ends the request and the batch is on disk.
 *   2. A spool append the disk cuts short (17 bytes, then ENOSPC). The partial
 *      line stayed; the NEXT event — reported accepted — continued the same
 *      line and was skipped on replay. Now the segment is cut back to its last
 *      whole record (or sealed), and both accepted events replay.
 *   3. A rollback marker written short (15 of 189 bytes) replaced the valid
 *      one, and a runtime that then failed to load was not rolled back. Now a
 *      short write leaves the old marker, and a marker that is there but
 *      unreadable falls back to the one this boot read.
 *   4. Spooled events waited for the live queue to EMPTY; a busy source kept
 *      them on disk indefinitely. Now one spooled batch is replayed every
 *      LIVE_BATCHES_PER_SPOOL_REPLAY live batches.
 *   5. The console's "Deliver the queue now" answered ok with a refused,
 *      retained spool, and when it did nothing because a delivery was running.
 *
 * 2–5 run the shipped modules/functions (cut from agent/exsiem-agent.js by
 * name) against real temporary files or stand-in delivery.
 *
 * @needs-seconds 120
 *
 *   npx tsx tests/the-agent-keeps-every-event-it-accepted.test.ts
 */
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import fs, { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { RUNTIME_JS } from "../server/agentInstaller";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const AGENT = join(ROOT, "agent");
const require_ = createRequire(import.meta.url);
const src = readFileSync(join(AGENT, "exsiem-agent.js"), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; failures.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The text of `function name(...) {...}` (or `async function`), by brace matching. */
function cut(name: string): string {
  const m = new RegExp(`(?:async )?function ${name}\\(`).exec(src);
  if (!m) throw new Error(`no function ${name} in exsiem-agent.js`);
  let i = src.indexOf("{", src.indexOf(")", m.index)), depth = 0;
  for (; i < src.length; i++) {
    const ch = src[i];
    if (ch === "{") depth++;
    else if (ch === "}") { depth--; if (depth === 0) break; }
    else if (ch === "/" && src[i + 1] === "/") { i = src.indexOf("\n", i); }
    else if (ch === "/" && src[i + 1] === "*") { i = src.indexOf("*/", i) + 1; }
    else if (ch === "\"" || ch === "'" || ch === "`") { const q = ch; for (i++; i < src.length && src[i] !== q; i++) if (src[i] === "\\") i++; }
  }
  return src.slice(m.index, i + 1);
}
const spooledEvents = (dir: string): any[] => {
  const d = join(dir, "agent-spool");
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((n) => n.endsWith(".ndjson")).sort().flatMap((n) =>
    readFileSync(join(d, n), "utf8").split("\n").filter((l) => l.trim()).map((l) => { try { return JSON.parse(l); } catch { return { corrupt: l }; } }));
};

console.log("\n1. the real agent, stopped while the server holds a batch unanswered");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-held-batch-"));
  for (const n of RUNTIME_JS) copyFileSync(join(AGENT, n), join(dir, n));
  let held: any[] | null = null;
  const heldSockets: any[] = [];
  const srv = createServer((req, res) => {
    let body = ""; req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const url = req.url ?? "";
      if (url.startsWith("/api/agents/logs") && !held) {
        // Read it all, keep nothing, answer nothing: the batch is acknowledged by no one.
        try { held = JSON.parse(body); } catch { held = []; }
        heldSockets.push(res);
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(url.startsWith("/api/agents/register") ? { agentId: "held-1", status: "registered" } : url.startsWith("/api/agents/config") ? { config: {} } : { ok: true }));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as any).port;
  const child = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir,
    env: { ...process.env, HTTP_PROXY: "", HTTPS_PROXY: "", NO_PROXY: "", http_proxy: "", https_proxy: "", no_proxy: "",
      EXSIEM_URL: `http://127.0.0.1:${port}`, EXSIEM_API_KEY: "exs_testonlykey_notasecret", EXSIEM_AGENT_NAME: "held-batch",
      HEARTBEAT_INTERVAL: "2", ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false",
      ENABLE_NETWORK_MONITOR: "false", ENABLE_REMOTE_UPGRADE: "false", ENABLE_LOCAL_CONSOLE: "false" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = ""; child.stdout.on("data", (d) => { out += d; }); child.stderr.on("data", (d) => { out += d; });
  const exited = new Promise<{ code: number | null; signal: string | null }>((r) => child.on("exit", (code, signal) => r({ code, signal })));
  try {
    for (let i = 0; i < 300 && !held; i++) await sleep(100);
    ok(held && held.length > 0, `the server read a batch and is holding its answer (${held?.length ?? 0} events)`);
    await sleep(300);
    const t0 = Date.now();
    child.kill("SIGTERM");
    const exit = await Promise.race([exited, sleep(20_000).then(() => null)]);
    const took = Date.now() - t0;
    ok(exit && exit.code === 0, `the agent stops cleanly (${exit ? `exit ${exit.code}${exit.signal ? ` ${exit.signal}` : ""}` : "still running after 20 s"}, ${took} ms)`);
    ok(took < 9000, `…without waiting out the request's 10 s timeout (${took} ms)`);
    const onDisk = spooledEvents(dir);
    const key = (e: any) => `${e.timestamp}|${e.source}|${e.message}`;
    const kept = new Set(onDisk.map(key));
    const lost = (held ?? []).filter((e) => !kept.has(key(e)));
    ok(held && lost.length === 0, `every event of the unanswered batch is in the disk spool (${(held?.length ?? 0) - lost.length} of ${held?.length ?? 0}; ${onDisk.length} spooled in all)${lost.length ? ` — lost e.g. ${String(lost[0]?.message).slice(0, 80)}` : ""}`);
    ok(!onDisk.some((e) => e.corrupt), "…in whole records");
  } finally {
    try { child.kill("SIGKILL"); } catch { /* gone */ }
    for (const r of heldSockets) { try { r.destroy(); } catch { /* gone */ } }
    await new Promise<void>((r) => { srv.closeAllConnections?.(); srv.close(() => r()); });
    rmSync(dir, { recursive: true, force: true });
    if (failed) console.log(out.split("\n").slice(-12).map((l) => `     [agent] ${l}`).join("\n"));
  }
}

console.log("\n2. a spool append the disk cuts short does not take the next event with it");
for (const truncateWorks of [true, false]) {
  const { createSpool } = require_("../agent/exsiem-spool.js");
  const dir = mkdtempSync(join(tmpdir(), "exsiem-spool-short-"));
  const spool = createSpool({ dir, maxDiskMb: 5 });
  const ev = (id: string) => ({ id, message: `event ${id}`, pad: "x".repeat(60) });
  spool.append([ev("seed")]);
  const realWrite = fs.writeSync, realTrunc = fs.ftruncateSync;
  let thrown: any = null;
  (fs as any).writeSync = (fd: number, buf: any, off?: any, len?: any) => {
    (fs as any).writeSync = realWrite;
    realWrite(fd, buf, off ?? 0, Math.min(17, len ?? buf.length));   // 17 bytes reach the disk…
    throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });   // …then it is full
  };
  if (!truncateWorks) (fs as any).ftruncateSync = () => { throw Object.assign(new Error("EIO: i/o error, ftruncate"), { code: "EIO" }); };
  try { spool.append([ev("cut-short")]); } catch (e) { thrown = e; } finally { (fs as any).writeSync = realWrite; (fs as any).ftruncateSync = realTrunc; }
  const label = truncateWorks ? "cut back to its last whole record" : "sealed when it cannot be cut back";
  ok(thrown?.code === "ENOSPC", `[${label}] the failed append is reported to its caller, not swallowed (${thrown?.code})`);
  const next = spool.append([ev("next")]);
  ok(next.appended === 1, `[${label}] the next event is accepted once the disk has room`);
  const physical = readdirSync(dir).reduce((n, f) => n + fs.statSync(join(dir, f)).size, 0);
  ok(spool.sizeBytes() === physical, `[${label}] the spool's size is the files' size (${spool.sizeBytes()} = ${physical})`);
  const replay = (s: any) => { const ids: string[] = []; for (let b = s.nextBatch(50); b; b = s.nextBatch(50)) { ids.push(...b.events.map((e: any) => e.id)); b.ack(); } return ids; };
  const fresh = replay(createSpool({ dir, maxDiskMb: 5 }));
  ok(fresh.includes("seed") && fresh.includes("next"), `[${label}] both accepted events replay — a new process reads: ${fresh.join(", ")}`);
  ok(!fresh.includes("cut-short"), `[${label}] …and the one that was refused is not half-delivered`);
  rmSync(dir, { recursive: true, force: true });
}

console.log("\n3. a rollback marker the disk cuts short does not disarm the rollback");
{
  const { bootGuard } = require_("../agent/exsiem-boot.js");
  const bootSrc = () => readFileSync(join(AGENT, "exsiem-boot.js"), "utf8");
  const MARKER = "agent-upgrade.marker", BACKUP = "agent-upgrade-backup";
  ok(bootSrc().includes(`"${MARKER}"`) && bootSrc().includes(`"${BACKUP}"`), "the guard's marker and backup names are the ones staged here");
  for (const mode of ["short write", "marker damaged after this boot read it"] as const) {
    const dir = mkdtempSync(join(tmpdir(), "exsiem-boot-short-"));
    const backupDir = join(dir, BACKUP);
    mkdirSync(backupDir, { recursive: true });
    writeFileSync(join(dir, "exsiem-agent.js"), "throw new Error('upgraded runtime cannot load');");
    writeFileSync(join(dir, "exsiem-sca.js"), "module.exports = 'new';");
    writeFileSync(join(backupDir, "exsiem-agent.js"), "module.exports = 'old runtime';");
    writeFileSync(join(backupDir, "exsiem-sca.js"), "module.exports = 'old';");
    const marker = { fromVersion: "1.29.6", toVersion: "1.29.7", files: ["exsiem-agent.js", "exsiem-sca.js"], bootAttempts: 0, startedAt: "2026-12-31T00:00:00.000Z", note: "x".repeat(40) };
    writeFileSync(join(dir, MARKER), JSON.stringify(marker));
    const realWrite = fs.writeSync;
    let shorted = 0, loads = 0, result: any = null, err: any = null;
    const logs: string[] = [];
    // The marker reaches the disk 15 bytes at a time, twice; then the disk takes nothing.
    if (mode === "short write") (fs as any).writeSync = (fd: number, buf: any, off?: any, len?: any) => { shorted++; return shorted > 2 ? 0 : realWrite(fd, buf, off ?? 0, Math.min(15, len ?? buf.length)); };
    try {
      result = bootGuard({ installDir: dir, workDir: dir, log: (m: string) => logs.push(m), clearRuntimeCache: () => {},
        loadRuntime: () => {
          (fs as any).writeSync = realWrite;
          loads++;
          if (mode !== "short write" && loads === 1) writeFileSync(join(dir, MARKER), "{\"fromVersion\":");   // what an older bootstrap's short write left
          if (readFileSync(join(dir, "exsiem-agent.js"), "utf8").includes("throw new Error")) throw new Error("upgraded runtime cannot load");
        } });
    } catch (e) { err = e; } finally { (fs as any).writeSync = realWrite; }
    if (mode === "short write") {
      ok(shorted > 0, `[${mode}] the marker write was cut short (${shorted} partial writes)`);
      ok(logs.some((l) => /could not record this boot/.test(l)), `[${mode}] the failed write is logged, and the valid marker is still the one on disk (${logs[0]?.slice(0, 100)})`);
      ok(!existsSync(join(dir, `${MARKER}.tmp`)), `[${mode}] no half-written marker is left beside it`);
    }
    ok(result?.status === "rolled-back" && readFileSync(join(dir, "exsiem-agent.js"), "utf8").includes("old runtime") && readFileSync(join(dir, "exsiem-sca.js"), "utf8").includes("old"),
      `[${mode}] the runtime that failed to load is rolled back, both files restored, and the old runtime loads (${result?.status ?? err?.message}; ${loads} loads)`);
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log("\n3b. the self-updater's service-unit and plist rewrites are whole or not at all");
{
  // The same ignored write count sat in front of two renames over a live
  // systemd unit / launchd plist (agent/exsiem-selfupdate.js).
  const { writeWhole } = require_("../agent/exsiem-selfupdate.js");
  const chunks: string[] = [];
  const dribble = { writeSync: (_fd: number, buf: Buffer, off: number, len: number) => { const n = Math.min(7, len); chunks.push(buf.subarray(off, off + n).toString()); return n; } };
  writeWhole(dribble, 3, "[Service]\nExecStart=/usr/bin/node /opt/exsiem-agent/exsiem-boot.js\n");
  ok(chunks.length > 5 && chunks.join("") === "[Service]\nExecStart=/usr/bin/node /opt/exsiem-agent/exsiem-boot.js\n", `a disk that takes 7 bytes at a time still gets the whole file (${chunks.length} writes)`);
  let threw = "";
  try { writeWhole({ writeSync: () => 0 }, 3, "[Service]"); } catch (e: any) { threw = e.message; }
  ok(/short write \(0 of 9 bytes\)/.test(threw), `a disk that takes nothing is an error, before the rename (${threw})`);
  const su = readFileSync(join(AGENT, "exsiem-selfupdate.js"), "utf8");
  ok(!/fs\.writeSync\(fd, (text|content)\); fs\.fsyncSync/.test(su) && (su.match(/try \{ writeWhole\(fs, fd, /g) ?? []).length === 2, "both rewrites use it");
}

/** flushQueue and its helpers, run against stand-in delivery and a stand-in spool. */
function delivery(opts: { spoolBatches?: number; replayFails?: boolean; refill?: number } = {}) {
  const order: string[] = [];
  let spoolLeft = opts.spoolBatches ?? 0, refills = opts.refill ?? 0;
  const ctx: any = {
    logQueue: [], urgentHead: 0, flushInProgress: false, inFlightBatch: null, shuttingDown: false,
    BATCH_SIZE: 100, MAX_SPOOL_BATCHES_PER_FLUSH: 3, lastSpoolReplayError: null, lastSpoolHealthError: null, spoolMode: false,
    config: { url: "http://stand-in" }, stats: { totalSent: 0, totalDropped: 0, lastError: null },
    delivery: { n: 0, sumMs: 0, maxMs: 0 }, debugSwitch: { on: () => false },
    reportEventLoss: () => {}, spoolFailedBatch: () => true, isUrgentEvent: () => false, queueMetaEvent: () => {}, console: { log() {}, error() {} },
    logSpool: {
      enabled: () => true, hasData: () => spoolLeft > 0, sizeBytes: () => spoolLeft * 1024, segmentCount: () => spoolLeft,
      health: () => ({ lastError: null, unreadableSegments: 0, undeletedSegments: 0, undeletedBytes: 0 }),
      nextBatch: () => (spoolLeft > 0 ? { events: [{ spooled: true }], ack: () => { spoolLeft--; } } : null),
    },
    sendWithRetry: async (_u: string, _m: string, batch: any[]) => {
      if (batch[0]?.spooled) { order.push("disk"); if (opts.replayFails) throw new Error("HTTP 503 (stand-in)"); return; }
      order.push("live");
      if (refills > 0) { refills--; for (let i = 0; i < 100; i++) ctx.logQueue.push({ live: true }); }   // the source keeps writing
    },
  };
  vm.createContext(ctx);
  const constant = (n: string) => (new RegExp(`^const ${n} = [^;]+;`, "m").exec(src) ?? [""])[0];
  vm.runInContext(`${constant("LIVE_BATCHES_PER_SPOOL_REPLAY")}\n${cut("flushQueue")}\n${cut("replaySpoolBatch")}\n${cut("drainSpool")}\n${cut("consoleFlushAction")}\n` +
    "this.flushQueue = flushQueue; this.consoleFlushAction = consoleFlushAction; this.LIVE = LIVE_BATCHES_PER_SPOOL_REPLAY;", ctx);
  return { ctx, order, spoolLeft: () => spoolLeft };
}

console.log("\n4. spooled events get a turn however busy the live queue is");
{
  const h = delivery({ spoolBatches: 1, refill: 40 });
  for (let i = 0; i < 100; i++) h.ctx.logQueue.push({ live: true });
  await h.ctx.flushQueue();
  const firstDisk = h.order.indexOf("disk");
  ok(h.ctx.LIVE >= 1 && h.ctx.LIVE <= 20, `the bound is declared (one spooled batch per ${h.ctx.LIVE} live batches)`);
  ok(firstDisk === h.ctx.LIVE, `with the live queue refilled 40 times, the spooled batch is replayed after ${firstDisk} live batches — not after all ${h.order.filter((o) => o === "live").length}`);
  ok(h.spoolLeft() === 0 && h.ctx.logQueue.length === 0, "…and everything is delivered");
  const quiet = delivery({ spoolBatches: 1 });
  for (let i = 0; i < 100; i++) quiet.ctx.logQueue.push({ live: true });
  await quiet.ctx.flushQueue();
  ok(quiet.order.join() === "live,disk", `a queue that empties still replays right after it (${quiet.order.join(", ")})`);
}

console.log("\n5. \"Deliver the queue now\" says what is still waiting");
{
  const refused = delivery({ spoolBatches: 1, replayFails: true });
  const r = await refused.ctx.consoleFlushAction();
  ok(r.ok === false && /still waiting on disk/.test(r.detail) && /replay failed: HTTP 503/.test(r.detail), `a spool the server refused is not "ok" (${JSON.stringify(r)})`);
  const empty = delivery();
  const e = await empty.ctx.consoleFlushAction();
  ok(e.ok === true && /spool 0 KB/.test(e.detail), `nothing waiting anywhere is ok (${e.detail})`);
  const drained = delivery({ spoolBatches: 2 });
  for (let i = 0; i < 30; i++) drained.ctx.logQueue.push({ live: true });
  const d = await drained.ctx.consoleFlushAction();
  ok(d.ok === true && /30 queued before, 0 after/.test(d.detail), `a queue and a spool that both deliver are ok (${d.detail})`);
  const busy = delivery();
  busy.ctx.flushInProgress = true;
  busy.ctx.logQueue.push({ live: true });
  const b = await busy.ctx.consoleFlushAction();
  ok(b.ok === false && /already running/.test(b.detail), `a press while a delivery is running does not claim to have delivered (${b.detail})`);
}

console.log(`\n${failed ? "❌" : "✅"} the agent keeps every event it accepted: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);
