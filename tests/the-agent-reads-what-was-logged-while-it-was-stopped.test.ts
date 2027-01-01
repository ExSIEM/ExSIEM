/** ExSIEM — release regression test. */
/**
 * The agent reads what was logged while it was stopped, and watches a log
 * file that did not exist yet when it started.
 *
 * The file tail began at the END of every file on each start and kept no
 * record of where it had read to. Everything written to a tailed log while
 * the agent was down — a restart, an upgrade, a reboot, someone stopping the
 * service — was never collected. A configured path that did not exist at
 * start was reported once ("not found") and never looked at again.
 *
 * Run with the REAL agent process against a stand-in server:
 *   1. first sight of a file: its existing history is not shipped; a line
 *      written after start is.
 *   2. a line written while the agent is stopped is delivered after restart,
 *      and nothing already delivered is sent again.
 *   3. a file rotated while the agent is stopped: the new file is read from
 *      its first line.
 *   4. a configured path that appears after start is tailed from its first line.
 *   6. a server that accepts connections and never answers: collection starts
 *      anyway, and what is collected meanwhile is spooled.
 * Then the offset rules themselves (agent/exsiem-tailstate.js), including the
 * catch-up limit.
 *
 * @needs-seconds 360
 *
 *   npx tsx tests/the-agent-reads-what-was-logged-while-it-was-stopped.test.ts
 */
import { spawn, type ChildProcess } from "node:child_process";
import { appendFileSync, copyFileSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { RUNTIME_JS } from "../server/agentInstaller";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const AGENT = join(ROOT, "agent");
const require_ = createRequire(import.meta.url);
let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; failures.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ── the stand-in server: keeps every log message it is sent
const received: string[] = [];
const srv = createServer((req, res) => {
  let body = ""; req.on("data", (c) => { body += c; });
  req.on("end", () => {
    const url = req.url ?? "";
    if (url.startsWith("/api/agents/logs")) { try { for (const e of JSON.parse(body)) received.push(String(e.message)); } catch { /* not ours */ } }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(url.startsWith("/api/agents/register") ? { agentId: "tail-1", status: "registered" } : url.startsWith("/api/agents/config") ? { config: {} } : { ok: true }));
  });
});
await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
const port = (srv.address() as any).port;

const dir = mkdtempSync(join(tmpdir(), "exsiem-tail-agent-"));
for (const n of RUNTIME_JS) copyFileSync(join(AGENT, n), join(dir, n));
const logs = mkdtempSync(join(tmpdir(), "exsiem-tail-logs-"));
const appLog = join(logs, "app.log"), lateLog = join(logs, "created-later.log");

let child: ChildProcess | null = null, out = "";
function start() {
  out = "";
  child = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir,
    env: { ...process.env, HTTP_PROXY: "", HTTPS_PROXY: "", NO_PROXY: "", http_proxy: "", https_proxy: "", no_proxy: "",
      EXSIEM_URL: `http://127.0.0.1:${port}`, EXSIEM_API_KEY: "exs_testonlykey_notasecret", EXSIEM_AGENT_NAME: "tail-probe",
      LOG_SOURCES: JSON.stringify([appLog, lateLog]), AGENT_INTERVAL: "2", HEARTBEAT_INTERVAL: "2",
      ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false",
      ENABLE_NETWORK_MONITOR: "false", ENABLE_REMOTE_UPGRADE: "false", ENABLE_LOCAL_CONSOLE: "false" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout!.on("data", (d) => { out += d; }); child.stderr!.on("data", (d) => { out += d; });
}
async function stop() {
  const c = child!; child = null;
  const gone = new Promise<void>((r) => c.on("exit", () => r()));
  c.kill("SIGTERM");
  await Promise.race([gone, sleep(20_000)]);
  try { c.kill("SIGKILL"); } catch { /* gone */ }
}
const until = async (cond: () => boolean, ms: number) => { const t0 = Date.now(); while (!cond() && Date.now() - t0 < ms) await sleep(200); return cond(); };
const count = (needle: string) => received.filter((m) => m.includes(needle)).length;
const watching = () => out.includes(`[tail] Watching: ${appLog}`);

try {
  console.log("\n1. first sight of a file");
  writeFileSync(appLog, "HISTORY-7c1 an old line from before the agent was installed\n");
  start();
  ok(await until(watching, 30_000), "the agent tails the configured file");
  appendFileSync(appLog, "LIVE-A-4e2 written while the agent runs\n");
  ok(await until(() => count("LIVE-A-4e2") > 0, 30_000), "a line written while it runs is delivered");
  ok(count("HISTORY-7c1") === 0, "the file's history from before first sight is not shipped");

  console.log("\n2. a line written while the agent is stopped");
  await stop();
  ok(existsSync(join(dir, "agent-tail-state.json")) && JSON.parse(readFileSync(join(dir, "agent-tail-state.json"), "utf8")).files?.[appLog]?.position > 0,
    "on stop the agent has recorded where it read to (agent-tail-state.json)");
  appendFileSync(appLog, "STOPPED-B-9a5 written while the agent was not running\n");
  start();
  ok(await until(() => count("STOPPED-B-9a5") > 0, 40_000), `it is delivered after the restart (${count("STOPPED-B-9a5")} received)`);
  ok(/written while the agent was stopped/.test(out), "…and the agent's log says it caught up");
  await sleep(5000);
  ok(count("LIVE-A-4e2") === 1 && count("STOPPED-B-9a5") === 1 && count("HISTORY-7c1") === 0, `nothing already delivered is sent again (A ${count("LIVE-A-4e2")}, B ${count("STOPPED-B-9a5")}, history ${count("HISTORY-7c1")})`);

  console.log("\n4. a configured path that did not exist at start");   // while this run is up
  ok(/created-later\.log — it will be watched as soon as it exists/.test(out), "the missing path is said to be waited for");
  writeFileSync(lateLog, "LATE-C-2d8 first line of a log that appeared after the agent started\n");
  ok(await until(() => count("LATE-C-2d8") > 0, 45_000), `the file is tailed once it exists, from its first line (${count("LATE-C-2d8")} received)`);

  console.log("\n3. a file rotated while the agent is stopped");
  await stop();
  renameSync(appLog, `${appLog}.1`);
  writeFileSync(appLog, "ROTATED-D-6f3 first line of the new file\n");
  start();
  ok(await until(() => count("ROTATED-D-6f3") > 0, 40_000), `the new file is read from its first line (${count("ROTATED-D-6f3")} received)`);
  await sleep(4000);
  ok(count("LIVE-A-4e2") === 1 && count("LATE-C-2d8") === 1, "…and neither the old file nor the other tail is sent again");
  await stop();
} finally {
  if (child) { try { (child as ChildProcess).kill("SIGKILL"); } catch { /* gone */ } }
  await new Promise<void>((r) => { (srv as any).closeAllConnections?.(); srv.close(() => r()); });
  if (failed) console.log(out.split("\n").filter((l) => /tail|watch/i.test(l)).slice(-12).map((l) => `     [agent] ${l}`).join("\n"));
  rmSync(dir, { recursive: true, force: true }); rmSync(logs, { recursive: true, force: true });
}

console.log("\n6. a server that does not answer at start does not hold up collection");
{
  // Startup asked the server six things in a row, each with its own retries,
  // BEFORE it tailed anything. Against a server that accepts the connection
  // and says nothing, that was minutes with no log being read.
  const { createServer: tcp } = await import("node:net");
  const sockets: any[] = [];
  const mute = tcp((s) => { sockets.push(s); s.on("error", () => {}); });
  await new Promise<void>((r) => mute.listen(0, "127.0.0.1", () => r()));
  const dir2 = mkdtempSync(join(tmpdir(), "exsiem-tail-mute-"));
  for (const n of RUNTIME_JS) copyFileSync(join(AGENT, n), join(dir2, n));
  const log2 = join(dir2, "service.log");
  writeFileSync(log2, "old line\n");
  let out2 = "";
  const c = spawn(process.execPath, ["exsiem-agent.js"], {
    cwd: dir2,
    env: { ...process.env, HTTP_PROXY: "", HTTPS_PROXY: "", NO_PROXY: "", http_proxy: "", https_proxy: "", no_proxy: "",
      EXSIEM_URL: `http://127.0.0.1:${(mute.address() as any).port}`, EXSIEM_API_KEY: "exs_testonlykey_notasecret", EXSIEM_AGENT_NAME: "mute-probe",
      LOG_SOURCES: JSON.stringify([log2]), AGENT_INTERVAL: "2", HEARTBEAT_INTERVAL: "2",
      ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false",
      ENABLE_NETWORK_MONITOR: "false", ENABLE_REMOTE_UPGRADE: "false", ENABLE_LOCAL_CONSOLE: "false" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  c.stdout!.on("data", (d) => { out2 += d; }); c.stderr!.on("data", (d) => { out2 += d; });
  const gone = new Promise<void>((r) => c.on("exit", () => r()));
  try {
    const t0 = Date.now();
    const began = await until(() => out2.includes(`[tail] Watching: ${log2}`), 45_000);
    ok(began, `the agent is tailing its log ${Math.round((Date.now() - t0) / 1000)} s after start, with the server silent throughout`);
    ok(/the server has not answered — starting collection without it/.test(out2), "…and says which step it stopped waiting for");
    appendFileSync(log2, "MUTE-E-5b7 written while the server was not answering\n");
    await sleep(4000);
    c.kill("SIGTERM");
    await Promise.race([gone, sleep(25_000)]);
    const spoolDir = join(dir2, "agent-spool");
    const spooled = existsSync(spoolDir) ? (await import("node:fs")).readdirSync(spoolDir).map((n) => readFileSync(join(spoolDir, n), "utf8")).join("") : "";
    ok(spooled.includes("MUTE-E-5b7"), "the line written meanwhile was collected and is in the disk spool for when the server returns");
  } finally {
    try { c.kill("SIGKILL"); } catch { /* gone */ }
    for (const s2 of sockets) { try { s2.destroy(); } catch { /* gone */ } }
    await new Promise<void>((r) => mute.close(() => r()));
    if (failed) console.log(out2.split("\n").filter((l) => /tail|agent\]|queue/i.test(l)).slice(-10).map((l) => `     [agent] ${l}`).join("\n"));
    rmSync(dir2, { recursive: true, force: true });
  }
}

console.log("\n5. the offset rules");
{
  const { resumeAt, createTailState } = require_("../agent/exsiem-tailstate.js");
  const eq = (got: any, want: any, m: string) => ok(JSON.stringify(got) === JSON.stringify(want), `${m} (${JSON.stringify(got)})`);
  eq(resumeAt(undefined, { ino: 7, size: 900 }), { position: 900, skipped: 0, reason: "first-sight" }, "never seen: from the end");
  eq(resumeAt(undefined, { ino: 7, size: 900 }, { fromStart: true }), { position: 0, skipped: 0, reason: "appeared" }, "appeared while waited for: from the start");
  eq(resumeAt({ ino: "7", position: 400 }, { ino: 7, size: 900 }), { position: 400, skipped: 0, reason: "resumed" }, "same inode, longer file: from the saved offset");
  eq(resumeAt({ ino: "7", position: 400 }, { ino: 8, size: 900 }), { position: 0, skipped: 0, reason: "replaced-while-stopped" }, "another inode: the current file from its start");
  eq(resumeAt({ ino: "7", position: 400 }, { ino: 7, size: 100 }), { position: 0, skipped: 0, reason: "replaced-while-stopped" }, "same inode but shorter (truncated): from its start");
  eq(resumeAt({ ino: "7", position: 100 }, { ino: 7, size: 5100 }, { maxCatchUpBytes: 1000 }), { position: 4100, skipped: 4000, reason: "resumed" }, "further behind than the limit: that far from the end, and the skipped bytes are counted");
  const store: Record<string, string> = {};
  let writes = 0;
  const mk = (now: number) => createTailState({ file: "/s/t.json", now: () => now, write: (f: string, t: string) => { writes++; store[f] = t; },
    fs: { readFileSync: (f: string) => { if (!(f in store)) throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }); return store[f]; } } });
  const a = mk(1000);
  a.set("/var/log/x", 7, 400); a.save(); a.save(); a.set("/var/log/x", 7, 400); a.save();
  ok(writes === 1, `offsets are written only when one changed (${writes} write for 3 saves)`);
  eq(mk(2000).get("/var/log/x"), { ino: "7", position: 400, at: 1000 }, "a new process reads them back");
  ok(mk(1000 + 31 * 24 * 3600 * 1000).get("/var/log/x") === undefined, "a file not tailed for a month is forgotten");
  const failing = createTailState({ file: "/s/u.json", write: () => { throw new Error("ENOSPC"); }, fs: { readFileSync: () => { throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }); } } });
  failing.set("/var/log/x", 7, 1);
  ok(failing.save() === false, "a save that fails is reported, not thrown into the tail loop");
}

console.log(`\n${failed ? "❌" : "✅"} the agent reads what was logged while it was stopped: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);
