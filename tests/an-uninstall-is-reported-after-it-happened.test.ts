/** ExSIEM — release regression test. */
/**
 * An uninstall is reported after it happened, and a failed one leaves an
 * agent that works.
 *
 * The Linux agent answered an uninstall with "completed" as soon as its
 * cleanup was SCHEDULED — before the service was stopped or a file removed.
 * The server deletes the endpoint's record on that word. The cleanup then ran
 * every step whatever the one before it did and exited 0:
 *   - a service that would not stop, or a `dpkg --purge` that failed, was
 *     followed by deleting the runtime and the unit anyway, leaving half an
 *     agent dpkg still listed, on an endpoint the console no longer showed;
 *   - a removal that failed left the agent "decommissioning" on the server,
 *     where every log it sent was refused from then on;
 *   - with active response and remote upgrade both switched off, the agent
 *     never read the action queue at all, so an uninstall — always permitted
 *     — could never arrive;
 *   - the package's prerm warned and carried on when the service would not
 *     stop, so dpkg removed the files of a running agent.
 *
 *   1. the cleanup script, executed with stand-in commands: the verified
 *      outcome is what its reporter sends; a service that will not stop, a
 *      purge that fails and a directory that will not go each report "failed",
 *      remove nothing further and start the service again.
 *   2. the REAL agent, uninstalled by a stand-in server, with both action
 *      switches off: no result until the files are gone, then one verified
 *      "completed"; and "failed" when the directory cannot be removed.
 *   3. the package's prerm refuses while the service is still running.
 *   4. the server returns an agent whose removal failed to service.
 *   5. remove_persistence's crontab rewrite: published by rename after a last
 *      check; a save or replacement that lands meanwhile, a link, and a full
 *      disk all leave the crontab as it was.
 *
 * @needs-seconds 240
 *
 *   npx tsx tests/an-uninstall-is-reported-after-it-happened.test.ts
 */
import { spawn, spawnSync, execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { RUNTIME_JS, RUNTIME_POLICY, generateInstaller } from "../server/agentInstaller";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const AGENT = join(ROOT, "agent");
const require_ = createRequire(import.meta.url);
const hostfiles = require_("../agent/exsiem-hostfiles.js");
let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; failures.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const until = async (cond: () => boolean, ms: number) => { const t0 = Date.now(); while (!cond() && Date.now() - t0 < ms) await sleep(150); return cond(); };
const lines = (p: string) => (existsSync(p) ? readFileSync(p, "utf8").split("\n").filter(Boolean) : []);

if (process.platform === "win32") { console.log("⚠️  POSIX shell scripts and the Linux removal path — not run on Windows."); process.exit(0); }

/** Stand-in commands that log their arguments. `rm` keeps whatever else is on PATH behind it. */
function standIns(bin: string, log: string, extra: Record<string, string> = {}) {
  mkdirSync(bin, { recursive: true });
  const scripts: Record<string, string> = {
    systemctl: `echo "systemctl $*" >> ${JSON.stringify(log)}; case "$1" in is-active) exit 3 ;; esac`,
    "dpkg-query": `exit 1`,
    dpkg: `echo "dpkg $*" >> ${JSON.stringify(log)}`,
    ...extra,
  };
  for (const [name, body] of Object.entries(scripts)) { writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`); chmodSync(join(bin, name), 0o755); }
  return `${bin}:${process.env.PATH}`;
}
/** An rm that leaves `keep` alone and hands everything else to the rm behind it on PATH. */
const rmThatLeaves = (bin: string, keep: string) =>
  `for a in "$@"; do if [ "$a" = ${JSON.stringify(keep)} ]; then exit 0; fi; done\nPATH=$(printf '%s' "$PATH" | sed "s|^${bin}:||"); exec rm "$@"`;

// ── 1. the cleanup script ─────────────────────────────────────────────────────
console.log("\n1. the cleanup script, executed");
type Case = { name: string; extra?: (bin: string, dir: string, log: string) => Record<string, string>; expect: "completed" | "failed"; says?: RegExp; kept: boolean; restarted?: boolean };
const cases: Case[] = [
  { name: "everything works", expect: "completed", kept: false },
  { name: "the service will not stop", expect: "failed", says: /still running: systemctl could not stop it/, kept: true, restarted: true,
    extra: (_b, _d, log) => ({ systemctl: `echo "systemctl $*" >> ${JSON.stringify(log)}; case "$1" in is-active) exit 0 ;; esac` }) },
  { name: "dpkg cannot purge the package", expect: "failed", says: /dpkg could not purge the exsiem-agent package \(dpkg: error: dpkg frontend lock was locked by another process/, kept: true, restarted: true,
    extra: (_b, _d, log) => ({ "dpkg-query": "exit 0", dpkg: `echo "dpkg $*" >> ${JSON.stringify(log)}; echo "dpkg: error: dpkg frontend lock was locked by another process with pid 812" >&2; exit 2` }) },
  { name: "the install directory cannot be removed", expect: "failed", says: /the install directory .* could not be removed/, kept: true,
    extra: (bin, dir) => ({ rm: rmThatLeaves(bin, dir) }) },
];
for (const c of cases) {
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-uninst-"));
  const dir = join(tmp, "opt-exsiem-agent"); mkdirSync(dir);
  writeFileSync(join(dir, "exsiem-agent.js"), "// agent");
  const unitPath = join(tmp, "exsiem-agent.service"); writeFileSync(unitPath, "[Unit]");
  const consolePath = join(tmp, "exsiem-console"); writeFileSync(consolePath, `#!/bin/sh\nexec node ${dir}/exsiem-console.js "$@"\n`);
  const work = join(tmp, "work"); mkdirSync(work);
  writeFileSync(join(work, "spec.json"), JSON.stringify({ actionId: "act-7", dir }));
  const log = join(tmp, "calls.log"), sent = join(tmp, "sent.json"), goFile = join(dir, ".uninstall-go"), bin = join(tmp, "bin");
  // The reporter: the shipped reportRemovalOutcome, with a send that records what it was given and what was on disk then.
  const reporter = join(tmp, "reporter.cjs");
  writeFileSync(reporter, `const fs=require("fs");const h=require(${JSON.stringify(join(AGENT, "exsiem-hostfiles.js"))});
h.reportRemovalOutcome({workDir:process.env.EXSIEM_FINISH_UNINSTALL,retryEveryMs:50,send:async(id,status,message)=>{fs.writeFileSync(${JSON.stringify(sent)},JSON.stringify({id,status,message,dirThen:fs.existsSync(${JSON.stringify(dir)}),unitThen:fs.existsSync(${JSON.stringify(unitPath)})}));}}).then(()=>process.exit(0));`);
  const PATH = standIns(bin, log, c.extra ? c.extra(bin, dir, log) : {});
  const script = hostfiles.linuxRemovalScript({ dir, goFile, unitPath, consolePath, waitSeconds: 0, workDir: work, reporter: [process.execPath, reporter], systemdMarker: tmp });
  if (c === cases[0]) ok(spawnSync("sh", ["-n", "-c", script]).status === 0, "the cleanup with its reporter is valid sh");
  const run = spawnSync("/bin/sh", ["-c", script], { env: { ...process.env, PATH }, timeout: 60_000, encoding: "utf8" });
  const got = existsSync(sent) ? JSON.parse(readFileSync(sent, "utf8")) : null;
  const calls = lines(log);
  ok(got?.id === "act-7" && got?.status === c.expect, `[${c.name}] the reporter sends "${c.expect}" for the action (${got ? `${got.status}: ${String(got.message).slice(0, 150)}` : `nothing sent; exit ${run.status} ${run.stderr.slice(0, 200)}`})`);
  if (c.expect === "completed") {
    ok(got?.dirThen === false && got?.unitThen === false, `[${c.name}] …and only after the directory and the unit file were gone`);
    ok(run.status === 0 && !existsSync(dir) && !existsSync(unitPath) && !existsSync(consolePath), `[${c.name}] the cleanup exits 0 with nothing left`);
  } else {
    ok(c.says!.test(String(got?.message)), `[${c.name}] …saying why`);
    ok(run.status !== 0, `[${c.name}] the cleanup exits non-zero (${run.status})`);
    ok(existsSync(join(dir, "exsiem-agent.js")) === c.kept, `[${c.name}] the agent's files are ${c.kept ? "left in place" : "removed"}`);
    if (c.restarted) {
      ok(existsSync(unitPath) && !calls.some((l) => l === "systemctl daemon-reload"), `[${c.name}] the unit file is left too — nothing further was removed`);
      ok(calls.includes("systemctl enable exsiem-agent") && calls.includes("systemctl restart exsiem-agent") && /its service was started again/.test(String(got?.message)),
        `[${c.name}] the service is enabled and started again, and the report says so (${calls.filter((l) => /enable|restart/.test(l)).join(" | ")})`);
    }
  }
  ok(!existsSync(work), `[${c.name}] the cleanup's working directory is removed`);
  rmSync(tmp, { recursive: true, force: true });
}
{
  // A cleanup that never says how it ended is reported as failed, not left unsaid.
  const work = mkdtempSync(join(tmpdir(), "exsiem-uninst-silent-"));
  writeFileSync(join(work, "spec.json"), JSON.stringify({ actionId: "act-8", dir: "/opt/exsiem-agent" }));
  let clock = 0; const sentNow: any[] = []; let tries = 0;
  const out = await hostfiles.reportRemovalOutcome({ workDir: work, now: () => clock, sleep: async (ms: number) => { clock += ms; }, outcomeWaitMs: 5000, deliverForMs: 60_000, retryEveryMs: 1000,
    send: async (id: string, status: string, message: string) => { if (++tries < 3) throw new Error("connect ECONNREFUSED"); sentNow.push({ id, status, message }); } });
  ok(out.status === "failed" && /did not say how it ended/.test(out.message) && existsSync(join(work, "ready")), `a cleanup that never writes an outcome is reported as failed (${out.message.slice(0, 90)}…)`);
  ok(out.delivered && tries === 3 && sentNow.length === 1, `a report the server could not take is sent again until it is taken (${tries} attempts)`);
  let finalTries = 0;
  writeFileSync(join(work, "outcome"), "completed\nall gone\n");
  const refused = await hostfiles.reportRemovalOutcome({ workDir: work, now: () => clock, sleep: async (ms: number) => { clock += ms; }, retryEveryMs: 1000,
    send: async () => { finalTries++; throw Object.assign(new Error("HTTP 404: Action not found"), { final: true }); } });
  ok(refused.delivered === false && finalTries === 1, "a report the server refuses outright is not repeated");
  rmSync(work, { recursive: true, force: true });
}

// ── 2. the real agent ─────────────────────────────────────────────────────────
console.log("\n2. the real agent, uninstalled by its server");
if (process.platform !== "linux") console.log("  ⚠️  the Linux removal path — skipped on this platform.");
else for (const variant of ["removed", "directory cannot be removed"] as const) {
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-uninst-agent-"));
  const dir = join(tmp, "opt-exsiem-agent"); mkdirSync(dir);
  for (const n of RUNTIME_JS) copyFileSync(join(AGENT, n), join(dir, n));
  // The copy's two host paths are moved into the fixture: this run must never
  // touch a real /etc/systemd/system/exsiem-agent.service or /usr/local/bin.
  const unitPath = join(tmp, "exsiem-agent.service"), consolePath = join(tmp, "exsiem-console");
  const hf = join(dir, "exsiem-hostfiles.js");
  const src = readFileSync(hf, "utf8");
  const moved = src.replace('const UNIT_PATH = "/etc/systemd/system/exsiem-agent.service";', `const UNIT_PATH = ${JSON.stringify(unitPath)};`)
    .replace('const CONSOLE_PATH = "/usr/local/bin/exsiem-console";', `const CONSOLE_PATH = ${JSON.stringify(consolePath)};`);
  if (moved === src || moved.includes('"/etc/systemd/system/exsiem-agent.service"') || moved.includes('"/usr/local/bin/exsiem-console"')) { ok(false, "the fixture could not relocate the host paths — not running the agent"); continue; }
  writeFileSync(hf, moved);
  writeFileSync(unitPath, "[Unit]"); writeFileSync(consolePath, `#!/bin/sh\nexec node ${dir}/exsiem-console.js "$@"\n`);
  const log = join(tmp, "calls.log"), bin = join(tmp, "bin");
  const PATH = standIns(bin, log, variant === "removed" ? {} : { rm: rmThatLeaves(bin, dir) });

  const results: any[] = []; let served = 0, polls = 0;
  const srv = createServer((req, res) => {
    let body = ""; req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const url = req.url ?? ""; let answer: any = { ok: true };
      if (url.startsWith("/api/agents/register")) answer = { agentId: "un-1", status: "registered" };
      else if (url.startsWith("/api/agents/config")) answer = { config: {} };
      else if (url.startsWith("/api/agents/actions/pending")) { polls++; answer = { actions: served++ === 0 ? [{ id: "act-uninstall-1", actionType: "uninstall_agent", params: {}, reason: "test", ttlSecs: 300, createdAt: new Date().toISOString() }] : [] }; }
      else if (/^\/api\/agents\/actions\/[^/]+\/result/.test(url)) { try { results.push({ ...JSON.parse(body), url, dirThen: existsSync(dir), unitThen: existsSync(unitPath) }); } catch { /* not ours */ } }
      res.writeHead(200, { "Content-Type": "application/json" }); res.end(JSON.stringify(answer));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const env: Record<string, string | undefined> = { ...process.env, PATH, HTTP_PROXY: "", HTTPS_PROXY: "", NO_PROXY: "", http_proxy: "", https_proxy: "", no_proxy: "",
    EXSIEM_URL: `http://127.0.0.1:${(srv.address() as any).port}`, EXSIEM_API_KEY: "exs_testonlykey_notasecret", EXSIEM_AGENT_NAME: "uninstall-probe",
    ACTION_POLL_SECS: "10", AGENT_INTERVAL: "2", HEARTBEAT_INTERVAL: "2",
    // BOTH action switches off: an uninstall must still arrive.
    ENABLE_ACTIVE_RESPONSE: "false", ENABLE_REMOTE_UPGRADE: "false",
    ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false", ENABLE_NETWORK_MONITOR: "false", ENABLE_LOCAL_CONSOLE: "false", ENABLE_WATCHDOG: "false" };
  delete env.INVOCATION_ID;   // not a systemd service: the detached path, with nothing of this host's systemd involved
  let out = "";
  const child = spawn(process.execPath, ["exsiem-agent.js"], { cwd: dir, env: env as any, stdio: ["ignore", "pipe", "pipe"] });
  child.stdout!.on("data", (d) => { out += d; }); child.stderr!.on("data", (d) => { out += d; });
  let exited = false; child.on("exit", () => { exited = true; });
  try {
    ok(await until(() => polls > 0, 60_000), `[${variant}] with active response and remote upgrade both off, the agent still reads its action queue`);
    ok(await until(() => results.length > 0, 90_000), `[${variant}] a result for the uninstall arrives (${results.length})`);
    await sleep(1500);
    const r = results[0];
    if (variant === "removed") {
      ok(results.length === 1 && r?.status === "completed" && r?.result?.verified === true && /act-uninstall-1/.test(r?.url ?? ""), `[${variant}] one result, "completed", from the cleanup's own check (${r?.status}: ${String(r?.result?.message).slice(0, 140)})`);
      ok(r?.dirThen === false && r?.unitThen === false, `[${variant}] when the server was told, the install directory and the unit file were already gone`);
      ok(!existsSync(dir) && !existsSync(unitPath) && !existsSync(consolePath), `[${variant}] nothing of the agent is left`);
    } else {
      ok(results.length === 1 && r?.status === "failed" && /NOT fully removed.*could not be removed/.test(String(r?.result?.message)), `[${variant}] the one result is "failed" and says what is left (${r?.status}: ${String(r?.result?.message).slice(0, 160)})`);
      ok(existsSync(join(dir, "exsiem-agent.js")), `[${variant}] (the directory is indeed still there)`);
    }
    ok(await until(() => exited, 20_000), `[${variant}] the agent process has ended`);
  } finally {
    try { child.kill("SIGKILL"); } catch { /* gone */ }
    await new Promise<void>((r) => { (srv as any).closeAllConnections?.(); srv.close(() => r()); });
    if (failed) console.log(out.split("\n").filter((l) => /uninstall|active-response|removal/i.test(l)).slice(-8).map((l) => `     [agent] ${l.slice(0, 220)}`).join("\n"));
    await sleep(500);
    rmSync(tmp, { recursive: true, force: true });
  }
}

// ── 3. the package's prerm ────────────────────────────────────────────────────
console.log("\n3. the package is not removed from under a running service");
if (spawnSync("sh", ["-c", "command -v dpkg-deb && command -v tar"]).status !== 0) console.log("  ⚠️  dpkg-deb/tar not available — skipped.");
else {
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-prerm-"));
  const files: any[] = [];
  for (const name of [...RUNTIME_JS, RUNTIME_POLICY]) { const p = join(AGENT, name); if (existsSync(p)) files.push({ name, content: readFileSync(p) }); }
  const built = generateInstaller("debian", { agentName: "prerm-probe", apiKey: "ak_test_" + "d".repeat(32), baseUrl: "https://siem.example.test" } as any, files);
  const deb = join(tmp, "agent.deb"); writeFileSync(deb, built.body as any);
  const ctl = join(tmp, "ctl"); execFileSync("dpkg-deb", ["-e", deb, ctl]);
  const marker = join(tmp, "sd"); mkdirSync(marker);
  const prerm = (active: boolean) => {
    const log = join(tmp, `calls-${active}.log`);
    const PATH = standIns(join(tmp, `bin-${active}`), log, { systemctl: `echo "systemctl $*" >> ${JSON.stringify(log)}; case "$1" in is-active) exit ${active ? 0 : 3} ;; disable) exit ${active ? 1 : 0} ;; esac` });
    return spawnSync("sh", [join(ctl, "prerm"), "remove"], { env: { ...process.env, PATH, EXSIEM_SYSTEMD_MARKER_DIR: marker }, encoding: "utf8" });
  };
  const stuck = prerm(true), stopped = prerm(false);
  ok(stuck.status !== 0 && /still running, so the package is NOT being removed/.test(stuck.stderr), `prerm fails when the service is still running, so dpkg keeps the package (exit ${stuck.status})`);
  ok(stopped.status === 0, `…and passes once the service has stopped (exit ${stopped.status})`);
  rmSync(tmp, { recursive: true, force: true });
}

// ── 4. the server and the agent's own branch ─────────────────────────────────
console.log("\n4. what the server does with the answer");
{
  const routes = readRouteSource();
  ok(/action\.actionType === "uninstall_agent" && status === "failed" && \(agent as any\)\.status === "decommissioning"\) \{\s*try \{\s*await storage\.updateAgent\(agent\.id, \{ status: "active" \}/.test(routes),
    "a failed uninstall returns a decommissioning agent to service (source; not run against a live server here)");
  ok(/action\.actionType === "uninstall_agent" && status === "completed"\) \{\s*try \{\s*await deleteAgentRecord\(agent\.id\)/.test(routes), "the record is still deleted on \"completed\" — which now means a checked removal");
  const agent = readFileSync(join(AGENT, "exsiem-agent.js"), "utf8");
  ok(/if \(scheduled && scheduled\.reports\) outcome\.reportedByCleanup = true;/.test(agent) && /if \(!outcome\.reportedByCleanup\) try \{\s*await sendWithRetry\(/.test(agent),
    "the agent does not send a result of its own when the cleanup reports");
  ok(!/if \(shuttingDown \|\| \(!config\.enableActiveResponse && !config\.enableRemoteUpgrade\)\) return;/.test(agent), "the action queue is read whatever the two switches say");
}

// ── 5. the crontab rewrite (remove_persistence) ──────────────────────────────
console.log("\n5. an edited crontab is put in place whole, or not at all");
{
  // The rewrite compared the file, then wrote over it in place: a save landing
  // between the two was overwritten, and a crash mid-write truncated the crontab.
  const nodeFs = await import("node:fs");
  const { removePersistence } = require_("../agent/exsiem-persist-remove.js");
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-cron-"));
  const file = join(tmp, "crontab-user");
  const text = "0 1 * * * /usr/bin/housekeeping\n* * * * * /tmp/evil\n0 3 * * * /usr/bin/backup\n";
  const rec = () => [{ surface: "cron", id: "cron|x|1", path: file, command: "* * * * * /tmp/evil" }];
  const run = (fs: any) => removePersistence({ surface: "cron", id: "cron|x|1" }, { fs, installDir: join(tmp, "agent"), exec: () => ({ stdout: "", code: 0 }), enumerate: rec });
  const reset = () => { rmSync(file, { force: true }); writeFileSync(file, text); chmodSync(file, 0o640); };

  reset();
  const inoBefore = nodeFs.statSync(file).ino;
  const r = run(nodeFs);
  const after = readFileSync(file, "utf8"), st = nodeFs.statSync(file);
  ok(r.status === "completed" && !after.includes("/tmp/evil") && after.includes("housekeeping") && after.includes("backup"), `the entry is removed and the other jobs stay (${r.result.message})`);
  ok(st.ino !== inoBefore && (st.mode & 0o777) === 0o640, `the file was replaced by rename, with the mode it had (${(st.mode & 0o777).toString(8)})`);
  ok(nodeFs.readdirSync(tmp).filter((n) => n.startsWith(".")).length === 0, "no temporary file is left beside it");

  // Something saves the crontab after the removal's last comparison used to happen: at the final look.
  reset();
  let looks = 0;
  const savedMeanwhile = { ...nodeFs, lstatSync: (p: any, ...a: any[]) => { if (p === file && ++looks === 2) nodeFs.appendFileSync(file, "30 4 * * * /usr/bin/new-job\n"); return (nodeFs.lstatSync as any)(p, ...a); } };
  const raced = run(savedMeanwhile);
  ok(raced.status === "failed" && /changed by something else/.test(raced.result.message) && readFileSync(file, "utf8") === text + "30 4 * * * /usr/bin/new-job\n",
    `a save that lands during the rewrite is kept, not overwritten (${raced.result.message.slice(0, 110)})`);

  // `crontab -e` replaces the file (a new inode) with the same text: still not ours to overwrite.
  reset();
  looks = 0;
  const replacedMeanwhile = { ...nodeFs, lstatSync: (p: any, ...a: any[]) => { if (p === file && ++looks === 2) { nodeFs.writeFileSync(file + ".new", text); nodeFs.renameSync(file + ".new", file); } return (nodeFs.lstatSync as any)(p, ...a); } };
  const swapped = run(replacedMeanwhile);
  ok(swapped.status === "failed" && /replaced by something else/.test(swapped.result.message) && readFileSync(file, "utf8") === text, `a crontab replaced during the rewrite is left alone (${swapped.result.message.slice(0, 110)})`);

  // A link is never rewritten: the rename would replace the link, a write would go through it.
  reset();
  const link = join(tmp, "crontab-link"); nodeFs.symlinkSync(file, link);
  const viaLink = removePersistence({ surface: "cron", id: "cron|x|1" }, { fs: nodeFs, installDir: join(tmp, "agent"), exec: () => ({ stdout: "", code: 0 }), enumerate: () => [{ ...rec()[0], path: link }] });
  ok(viaLink.status === "failed" && /symbolic link/.test(viaLink.result.message) && readFileSync(file, "utf8") === text && nodeFs.lstatSync(link).isSymbolicLink(), `a crontab path that is a symbolic link is refused (${viaLink.result.message.slice(0, 110)})`);

  // The disk fills while the new text is written: the crontab is untouched.
  reset();
  const full = { ...nodeFs, writeSync: (fd: number, buf: Buffer, off: number, len: number) => { if (len > 10) return (nodeFs.writeSync as any)(fd, buf, off, 10); throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" }); } };
  const starved = run(full);
  ok(starved.status === "failed" && /could not be written/.test(starved.result.message) && readFileSync(file, "utf8") === text && nodeFs.readdirSync(tmp).filter((n) => n.startsWith(".")).length === 0,
    `a disk that fills mid-write leaves the whole crontab and no temporary file (${starved.result.message.slice(0, 110)})`);
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${failed ? "❌" : "✅"} an uninstall is reported after it happened: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);
