/** ExSIEM — release regression test. */
/**
 * Agents installed before the stable bootstrap existed, and the single-file
 * ExSIEMAgent.exe, get its rollback guard too (2.1402.0 AGT-07, round 2).
 *
 * WHAT WAS WRONG. 2.1403.0 added agent/exsiem-boot.js, which rolls back an
 * upgraded runtime that cannot even load, and made every installer's service
 * run it. But a self-upgrade never ships the bootstrap (on purpose: it is not
 * in the signed manifest), so an agent installed earlier kept a unit running
 * exsiem-agent.js directly — unguarded — until someone reinstalled it. And the
 * single executable had no loader at all.
 *
 * WHAT THIS PINS.
 *   1. The runtime pins the bootstrap's sha256 (BOOTSTRAP_SHA256, in a signed
 *      file) and the pin matches agent/exsiem-boot.js.
 *   2. adoptBootstrap() on a systemd install that runs exsiem-agent.js:
 *      downloads the bootstrap, refuses one whose hash is not the pin, rewrites
 *      the ONE ExecStart line (rest of the unit unchanged), and keeps the edit
 *      only if systemd then reports the bootstrap — otherwise the original unit
 *      is written back. Every precondition it refuses on leaves the unit
 *      byte-identical. The result passes `systemd-analyze verify` when that
 *      tool is present.
 *   3. The adopted ExecStart, run for real, rolls back a broken upgrade.
 *   4. The agent calls it after the confirm step, only with no upgrade in flight.
 *   5. ExSIEMAgent.exe: run() goes through bootGuard. The real SEA entry is
 *      bundled with esbuild (agent replaced by a stub that throws while
 *      loading) and run with --run: an armed marker makes it restore the
 *      backed-up executable and exit 75. The restore renames a running image
 *      aside when it cannot be overwritten.
 */
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, copyFileSync, readdirSync } from "fs";
import * as nodeFs from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { spawnSync } from "child_process";
import { createHash } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const update = require("../agent/exsiem-selfupdate.js");
const boot = require("../agent/exsiem-boot.js");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = mkdtempSync(join(tmpdir(), "exsiem-agt07-"));
const NODE = process.execPath;
const BOOT_SRC = join(ROOT, "agent/exsiem-boot.js");

async function main() {
  console.log("\n1. the runtime pins the bootstrap it may install");
  ok(update.BOOTSTRAP_SHA256 === sha(readFileSync(BOOT_SRC)), `BOOTSTRAP_SHA256 is sha256(agent/exsiem-boot.js) (${update.BOOTSTRAP_SHA256.slice(0, 12)}…)`);
  ok(update.KNOWN_BOOTSTRAP_SHA256[0] === update.BOOTSTRAP_SHA256, "the current bootstrap is the first known one");

  console.log("\n2. adoptBootstrap on a systemd install that predates the bootstrap");
  const plainNode = /^\/[A-Za-z0-9_./+-]+$/.test(NODE);
  if (!plainNode) console.log(`  - node path ${NODE} needs quoting; scenarios use it anyway and expect refusal`);

  type Sys = { reloadStatus?: number; overrideAfterReload?: string | null; showStatus?: number };
  function setup(name: string, unitExec?: string) {
    const dir = join(T, name);
    const install = join(dir, "opt/exsiem-agent");
    const unitDir = join(dir, "etc/systemd/system");
    mkdirSync(install, { recursive: true });
    mkdirSync(unitDir, { recursive: true });
    const unit = join(unitDir, "exsiem-agent.service");
    const text = [
      "[Unit]", "Description=ExSIEM Endpoint Agent", "After=network.target", "",
      "[Service]", "Type=simple", `WorkingDirectory=${install}`,
      unitExec ?? `ExecStart=${NODE} ${join(install, "exsiem-agent.js")}`,
      "Restart=always", "RestartSec=10", "", "[Install]", "WantedBy=multi-user.target", "",
    ].join("\n");
    writeFileSync(unit, text);
    return { dir, install, unitDir, unit, text };
  }
  // A systemctl that answers from the unit file, as systemd would after a reload.
  function fakeExec(s: ReturnType<typeof setup>, sys: Sys = {}, calls: string[] = []) {
    let loaded = readFileSync(s.unit, "utf8");
    let reloads = 0;
    return (cmd: string, args: string[]) => {
      calls.push([cmd, ...args].join(" "));
      if (cmd === "systemctl" && args[0] === "show") {
        if (sys.showStatus) return { status: sys.showStatus, stdout: "", stderr: "" };
        const line = loaded.split("\n").find((l) => /^\s*ExecStart\s*=/.test(l)) || "";
        let v = line.replace(/^\s*ExecStart\s*=\s*/, "").trim();
        if (reloads > 0 && sys.overrideAfterReload !== undefined && sys.overrideAfterReload !== null) v = sys.overrideAfterReload;
        const argv = v.split(/\s+/);
        return { status: 0, stdout: `FragmentPath=${s.unit}\nExecStart={ path=${argv[0]} ; argv[]=${v} ; ignore_errors=no ; start_time=[n/a] }\nDropInPaths=\n`, stderr: "" };
      }
      if (cmd === "systemctl" && args[0] === "daemon-reload") {
        if (sys.reloadStatus) return { status: sys.reloadStatus, stdout: "", stderr: "failed" };
        loaded = readFileSync(s.unit, "utf8"); reloads++;
        return { status: 0, stdout: "", stderr: "" };
      }
      return spawnSync(cmd, args, { encoding: "utf8", timeout: 20000 });
    };
  }
  const dl = (src = BOOT_SRC) => async (_name: string, dest: string) => { copyFileSync(src, dest); };
  const base = (s: ReturnType<typeof setup>, over: Record<string, unknown> = {}) => ({
    platform: "linux", isSea: false, mainFile: join(s.install, "exsiem-agent.js"),
    env: { INVOCATION_ID: "abc" }, cgroup: "0::/system.slice/exsiem-agent.service\n",
    installDir: s.install, unitDir: s.unitDir, download: dl(), pendingUpgrade: () => false, ...over,
  });

  // Happy path.
  const h = setup("happy");
  const events: any[] = [];
  const r = await update.adoptBootstrap({ ...base(h), exec: fakeExec(h), emit: (m: string, l: string, md: any) => events.push({ m, l, md }) });
  const after = readFileSync(h.unit, "utf8");
  const bootPath = join(h.install, "exsiem-boot.js");
  if (plainNode) {
    ok(r.status === "adopted" && r.downloaded === true, `adopted (${JSON.stringify(r)})`);
    ok(existsSync(bootPath) && sha(readFileSync(bootPath)) === update.BOOTSTRAP_SHA256, "the verified bootstrap is installed beside the runtime");
    ok(!readdirSync(h.install).some((f) => /adopt-/.test(f)) && !readdirSync(h.unitDir).some((f) => /adopt-/.test(f)), "no staging leftovers");
    const execs = after.split("\n").filter((l) => /^\s*ExecStart\s*=/.test(l));
    ok(execs.length === 1 && execs[0] === `ExecStart=${NODE} ${bootPath}`, `exactly one ExecStart, now the bootstrap (${execs.join(" | ")})`);
    const stripped = after.split("\n").filter((l) => !/^# exsiem-boot\.js adopted/.test(l)).join("\n");
    ok(stripped === h.text.replace(`ExecStart=${NODE} ${join(h.install, "exsiem-agent.js")}`, `ExecStart=${NODE} ${bootPath}`), "every other line of the unit is unchanged");
    ok(events.some((e) => e.md && e.md.event === "bootstrap-adopted"), "a bootstrap-adopted event is emitted");
    const sda = spawnSync("systemd-analyze", ["--version"], { encoding: "utf8" });
    if (sda.status === 0) {
      const v = spawnSync("systemd-analyze", ["verify", "--man=no", h.unit], { encoding: "utf8", env: { ...process.env, SYSTEMD_UNIT_PATH: `${h.unitDir}:` } });
      ok(v.status === 0, `systemd-analyze verify accepts the rewritten unit${v.status === 0 ? "" : `: ${v.stderr}`}`);
    } else console.log("  - systemd-analyze not present: the rewritten unit was not parsed by systemd here");
    const again = await update.adoptBootstrap({ ...base(h, { mainFile: bootPath }), exec: fakeExec(h) });
    ok(again.status === "already-bootstrapped", "an agent started through the bootstrap is left alone");

    // 3. The adopted ExecStart guards a broken upgrade, for real.
    console.log("\n3. the adopted unit's command rolls back an upgrade that cannot load");
    writeFileSync(join(h.install, "exsiem-agent.js"), "throw new Error('signed but broken');\n");
    mkdirSync(join(h.install, "agent-upgrade-backup"), { recursive: true });
    writeFileSync(join(h.install, "agent-upgrade-backup/exsiem-agent.js"), "require('fs').writeFileSync('ran-good','1');\n");
    writeFileSync(join(h.install, "agent-upgrade.marker"), JSON.stringify({ fromVersion: "1.0.0", toVersion: "2.0.0", files: ["exsiem-agent.js"], attempts: 0 }));
    const [cmd, ...args] = execs[0].replace(/^ExecStart=/, "").split(" ");
    const run = spawnSync(cmd, args, { cwd: h.install, encoding: "utf8", timeout: 20000 });
    ok(run.status === 0 && existsSync(join(h.install, "ran-good")) && !existsSync(join(h.install, "agent-upgrade.marker")), `rolled back and ran the restored runtime (exit ${run.status}; ${run.stderr.trim().slice(0, 200)})`);
  } else {
    ok(r.status === "refused" && after === h.text, "a node path that needs quoting is refused, unit untouched");
  }

  // Refusals leave the unit byte-identical.
  const untouched = async (name: string, why: string, over: Record<string, unknown>, sys: Sys = {}, unitExec?: string, pre?: (s: ReturnType<typeof setup>) => void, want = "refused") => {
    const s = setup(name, unitExec);
    if (pre) pre(s);
    const res = await update.adoptBootstrap({ ...base(s, over), exec: fakeExec(s, sys) });
    const same = readFileSync(s.unit, "utf8") === s.text;
    const bootNow = existsSync(join(s.install, "exsiem-boot.js"));
    // A reverted edit keeps the verified bootstrap file (unused, and found
    // again on the next try); every refusal before that writes none.
    const noBoot = !pre && want !== "failed-reverted";
    ok(res.status === want && same && (noBoot ? !bootNow : true), `${why}: ${res.status}${res.reason ? ` (${String(res.reason).slice(0, 110)})` : ""}, unit unchanged${noBoot ? ", no bootstrap written" : ""}`);
  };
  const tampered = join(T, "tampered-boot.js");
  writeFileSync(tampered, readFileSync(BOOT_SRC, "utf8") + "\n// one extra line\n");
  await untouched("tampered", "a downloaded bootstrap that is not the pinned one", { download: dl(tampered) });
  await untouched("dlfail", "a failed download", { download: async () => { throw new Error("HTTP 404"); } });
  await untouched("unknown", "an unrecognised exsiem-boot.js already present", {}, {}, undefined, (s) => writeFileSync(join(s.install, "exsiem-boot.js"), "module.exports={}\n"));
  await untouched("extraargs", "an ExecStart with extra arguments", {}, {}, `ExecStart=${NODE} /x/opt/exsiem-agent/exsiem-agent.js --flag`);
  await untouched("override", "systemd still reports the old command after the edit (a drop-in overrides it)", {}, { overrideAfterReload: `${NODE} ${"/somewhere/exsiem-agent.js"}` }, undefined, undefined, plainNode ? "failed-reverted" : "refused");
  await untouched("reloadfail", "daemon-reload fails", {}, { reloadStatus: 1 }, undefined, undefined, plainNode ? "failed-reverted" : "refused");
  await untouched("showfail", "systemctl show fails", {}, { showStatus: 1 });
  await untouched("nosystemd", "not started by systemd", { env: {} }, {}, undefined, undefined, "not-applicable");
  await untouched("othercg", "running in another unit", { cgroup: "0::/user.slice/user-1000.slice/session-2.scope\n" }, {}, undefined, undefined, "not-applicable");
  await untouched("pending", "an upgrade still unconfirmed", { pendingUpgrade: () => true }, {}, undefined, undefined, "not-applicable");
  await untouched("sea", "the single executable", { isSea: true }, {}, undefined, undefined, "not-applicable");
  // launchd and the Windows task have their own adapters, gated in
  // tests/agents-installed-agents-adopt-the-bootstrap-on-every-platform.test.ts;
  // here: a Mac with no launchd job for the agent changes nothing.
  await untouched("darwin", "macOS with no com.exsiem.agent launchd job", { platform: "darwin" }, {}, undefined, undefined, "not-applicable");
  {
    const s = setup("spacey");
    const spaced = join(s.dir, "opt/exsiem agent");
    mkdirSync(spaced, { recursive: true });
    const text = s.text.split(s.install).join(spaced);
    writeFileSync(s.unit, text);
    const res = await update.adoptBootstrap({ ...base(s, { installDir: spaced, mainFile: join(spaced, "exsiem-agent.js") }), exec: fakeExec(s) });
    ok(res.status === "refused" && readFileSync(s.unit, "utf8") === text, `an install path that would need quoting: ${res.status}, unit unchanged`);
  }

  console.log("\n4. the agent adopts it after the confirm step, with no upgrade in flight");
  {
    const agent = read("agent/exsiem-agent.js");
    const at = agent.indexOf("adoptBootstrap({");
    const confirmAt = agent.indexOf("confirmUpgradeResult = selfUpdate.confirmUpgrade()");
    ok(at > confirmAt && confirmAt > 0, "adoptBootstrap runs after confirmUpgrade");
    const guard = agent.slice(agent.lastIndexOf("\n  if (", at), at);
    ok(/if \(!\(selfUpdate\.hasPendingUpgrade && selfUpdate\.hasPendingUpgrade\(\)\)\)/.test(guard), "only when no upgrade is pending");
    const call = agent.slice(at, agent.indexOf("}).catch(", at));
    ok(/mainFile: require\.main && require\.main\.filename/.test(call) && /env: process\.env/.test(call) && /isSea: IS_SEA/.test(call) && /\/proc\/self\/cgroup/.test(guard + call), "it passes the real entry file, environment, SEA flag and cgroup");
  }

  console.log("\n5. ExSIEMAgent.exe compiles the guard in");
  {
    const sea = read("agent/exsiem-agent-sea.js");
    const runFn = sea.slice(sea.indexOf("function run() {"), sea.indexOf("\n}\n", sea.indexOf("function run() {")));
    ok(/const \{ bootGuard \} = require\("\.\/exsiem-boot\.js"\);/.test(runFn) && /loadRuntime: \(\) => require\("\.\/exsiem-agent\.js"\)/.test(runFn), "run() loads the agent through bootGuard");
    ok(/displaceRunning: true/.test(runFn) && /reloadInProcess: false/.test(runFn) && /process\.exit\(75\)/.test(runFn), "displacing the running image, and exiting 75 instead of reloading in-process");
    ok(!/^\s*require\("\.\/exsiem-agent\.js"\);/m.test(runFn), "the agent is no longer required unguarded");
    ok(/for \(const name of \["exsiem-agent-sea\.js", BOOTSTRAP_JS, \.\.\.\[\.\.\.RUNTIME_JS\]\.sort\(\)\]\)/.test(read("server/agentExe.ts")), "the executable's source fingerprint covers the bootstrap");

    // Bundle the real SEA entry, the agent swapped for a stub.
    let esbuild: any = null;
    try { esbuild = require("esbuild"); } catch { /* absent */ }
    if (!esbuild) {
      console.log("  - esbuild not installed: the bundled run was not exercised");
    } else {
      const W = join(T, "sea");
      mkdirSync(W, { recursive: true });
      const bundleFor = async (stubBody: string, out: string) => {
        const stub = join(W, `stub-${out}.js`);
        writeFileSync(stub, stubBody);
        await esbuild.build({
          entryPoints: [join(ROOT, "agent/exsiem-agent-sea.js")], bundle: true, platform: "node", format: "cjs", target: "node22",
          outfile: join(W, out), logLevel: "silent",
          plugins: [{ name: "stub-agent", setup(b: any) { b.onResolve({ filter: /^\.\/exsiem-agent\.js$/ }, () => ({ path: stub })); } }],
        });
        return join(W, out);
      };
      const broken = await bundleFor("throw new Error('agent throws while loading');\n", "broken.cjs");
      const goodB = await bundleFor("require('fs').writeFileSync(require('path').join(process.cwd(),'agent-loaded'),'1');\n", "good.cjs");
      ok(/function bootGuard\(/.test(readFileSync(broken, "utf8")), "the bundle carries bootGuard");

      const inst = join(W, "install");
      const fresh = () => { rmSync(inst, { recursive: true, force: true }); mkdirSync(join(inst, "agent-upgrade-backup"), { recursive: true }); };
      fresh();
      writeFileSync(join(inst, "ExSIEMAgent.exe"), "NEW");
      writeFileSync(join(inst, "agent-upgrade-backup/ExSIEMAgent.exe"), "OLD");
      writeFileSync(join(inst, "agent-upgrade.marker"), JSON.stringify({ fromVersion: "1.0.0", toVersion: "2.0.0", files: ["ExSIEMAgent.exe"], attempts: 0 }));
      const env = { ...process.env, EXSIEM_INSTALL_DIR: inst };
      const r1 = spawnSync(NODE, [broken, "--run"], { cwd: inst, env, encoding: "utf8", timeout: 30000 });
      ok(r1.status === 75 && readFileSync(join(inst, "ExSIEMAgent.exe"), "utf8") === "OLD" && !existsSync(join(inst, "agent-upgrade.marker")),
        `an upgraded executable whose agent throws while loading: backup restored, marker cleared, exit 75 (exit ${r1.status}; ${(r1.stderr || "").trim().split("\n").slice(-1)[0]})`);

      fresh();
      writeFileSync(join(inst, "ExSIEMAgent.exe"), "NEW");
      writeFileSync(join(inst, "agent-upgrade-backup/ExSIEMAgent.exe"), "OLD");
      writeFileSync(join(inst, "agent-upgrade.marker"), JSON.stringify({ fromVersion: "1.0.0", toVersion: "2.0.0", files: ["ExSIEMAgent.exe"], attempts: 0, bootAttempts: 3 }));
      const r2 = spawnSync(NODE, [goodB, "--run"], { cwd: inst, env, encoding: "utf8", timeout: 30000 });
      ok(r2.status === 75 && readFileSync(join(inst, "ExSIEMAgent.exe"), "utf8") === "OLD" && !existsSync(join(inst, "agent-loaded")),
        `a fourth unconfirmed boot restores before loading the agent and exits 75 (exit ${r2.status})`);

      fresh();
      writeFileSync(join(inst, "ExSIEMAgent.exe"), "CUR");
      const r3 = spawnSync(NODE, [goodB, "--run"], { cwd: inst, env, encoding: "utf8", timeout: 30000 });
      ok(r3.status === 0 && existsSync(join(inst, "agent-loaded")) && readFileSync(join(inst, "ExSIEMAgent.exe"), "utf8") === "CUR", `no upgrade in flight: the agent loads as before (exit ${r3.status})`);

      fresh();
      const r4 = spawnSync(NODE, [broken, "--run"], { cwd: inst, env, encoding: "utf8", timeout: 30000 });
      ok(r4.status !== 0 && r4.status !== 75 && /agent throws while loading/.test(r4.stderr), `a load failure with no upgrade in flight still fails loudly (exit ${r4.status})`);
    }

    // Windows refuses to overwrite a running image: the restore renames it aside.
    const W2 = join(T, "displace");
    mkdirSync(join(W2, "agent-upgrade-backup"), { recursive: true });
    writeFileSync(join(W2, "ExSIEMAgent.exe"), "NEW");
    writeFileSync(join(W2, "agent-upgrade-backup/ExSIEMAgent.exe"), "OLD");
    writeFileSync(join(W2, "agent-upgrade.marker"), JSON.stringify({ fromVersion: "1", toVersion: "2", files: ["ExSIEMAgent.exe"] }));
    const running = join(W2, "ExSIEMAgent.exe");
    const winFs = {
      ...nodeFs,
      renameSync: (a: string, b: string) => { if (b === running && existsSync(running)) { const e: any = new Error("EPERM: operation not permitted"); e.code = "EPERM"; throw e; } return nodeFs.renameSync(a, b); },
      writeFileSync: (p: any, d: any, o?: any) => { if (p === running) { const e: any = new Error("EBUSY: resource busy"); e.code = "EBUSY"; throw e; } return nodeFs.writeFileSync(p, d, o); },
    };
    const res = boot.bootGuard({ installDir: W2, workDir: W2, fs: winFs, log: () => {}, loadRuntime: () => { throw new Error("broken"); }, displaceRunning: true, reloadInProcess: false });
    const aside = readdirSync(W2).filter((f) => /^ExSIEMAgent\.exe\.old-\d+$/.test(f));
    ok(res.status === "rolled-back-restart" && readFileSync(running, "utf8") === "OLD" && aside.length === 1 && readFileSync(join(W2, aside[0]), "utf8") === "NEW",
      `a running image that cannot be overwritten is renamed aside and the backup moved into its name (${res.status}, aside ${aside.join(",")})`);
    const W3 = join(T, "nodisplace");
    mkdirSync(join(W3, "agent-upgrade-backup"), { recursive: true });
    writeFileSync(join(W3, "ExSIEMAgent.exe"), "NEW");
    writeFileSync(join(W3, "agent-upgrade-backup/ExSIEMAgent.exe"), "OLD");
    writeFileSync(join(W3, "agent-upgrade.marker"), JSON.stringify({ fromVersion: "1", toVersion: "2", files: ["ExSIEMAgent.exe"] }));
    const running3 = join(W3, "ExSIEMAgent.exe");
    const winFs3 = { ...winFs, renameSync: (a: string, b: string) => { if (b === running3 && existsSync(running3)) { const e: any = new Error("EPERM"); throw e; } return nodeFs.renameSync(a, b); }, writeFileSync: (p: any, d: any, o?: any) => { if (p === running3) throw new Error("EBUSY"); return nodeFs.writeFileSync(p, d, o); } };
    let threw = false;
    try { boot.bootGuard({ installDir: W3, workDir: W3, fs: winFs3, log: () => {}, loadRuntime: () => { throw new Error("broken"); } }); } catch { threw = true; }
    ok(threw && existsSync(join(W3, "agent-upgrade.marker")), "without displaceRunning (the script bootstrap) the same restore fails and keeps the marker armed — the option is what makes the executable's rollback possible");
  }
}

main().catch((e) => { failed++; console.log(`  ✗ FAIL: threw ${e && e.stack}`); }).finally(() => {
  rmSync(T, { recursive: true, force: true });
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
});
