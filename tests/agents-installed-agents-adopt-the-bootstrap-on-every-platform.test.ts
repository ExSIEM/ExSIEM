/** ExSIEM — release regression test. */
/**
 * macOS (launchd) and Windows (scheduled task: PowerShell installer and MSI)
 * agents installed before the stable bootstrap existed adopt it too; Docker is
 * shown not to need it (2.1402.0 AGT-07, round 3).
 *
 * WHAT WAS WRONG. Round 2 taught an upgraded runtime to adopt
 * agent/exsiem-boot.js on a Linux systemd install that still ran
 * exsiem-agent.js directly. A launchd plist or the "\ExSIEM Agent" scheduled
 * task written by an installer from before 2.1403.0 kept running the runtime
 * unguarded until someone reinstalled. And the MSI's task passed its script
 * path to node.exe UNQUOTED, although the MSI only installs under Program
 * Files — a path with a space — so node was handed `C:\Program` as its script.
 *
 * WHAT THIS PINS (no macOS or Windows here: launchctl, plutil and
 * powershell.exe are test doubles ON PATH, run through spawnSync exactly as
 * the agent runs them — tests/fixtures/bootstrap-adoption/):
 *   1. launchd: adoptBootstrap() on the plist the macOS installer wrote
 *      (taken from the real generator, as it was before 2.1403.0) downloads
 *      the bootstrap, keeps it only at the pinned sha256, rewrites the ONE
 *      ProgramArguments string (every other byte, the owner and the mode
 *      kept), plutil-checks the staged file before it replaces the plist, and
 *      asks plutil and `launchctl print` again — otherwise the original bytes
 *      go back. It NEVER asks launchctl for anything but `print` (bootout /
 *      bootstrap would stop this agent). Every refusal leaves the plist
 *      byte-identical. The adopted command, run for real, rolls back a broken
 *      upgrade. xmllint parses the result when present.
 *   2. Windows: on the PowerShell installer's task and the MSI's (bare and
 *      quoted argument) it changes only the one action's Arguments, to the
 *      quoted bootstrap path, keeps the exported task XML beside the agent,
 *      and reads the task back; a Set that fails, is ignored, or changes
 *      anything else is undone — the argument put back, then the exported
 *      XML re-registered — and checked. The programs are module constants;
 *      paths travel as $env: data. With pwsh available (PWSH=<path> or pwsh
 *      on PATH) the REAL program text runs in PowerShell over mock
 *      ScheduledTasks cmdlets and is AST-parsed; without it an emulator runs.
 *   3. The MSI's task argument is quoted.
 *   4. Docker: nothing to adopt — the compose file runs exsiem-boot.js, and
 *      inside a container adoptBootstrap does nothing and runs nothing.
 *   5. The agent hands adoptBootstrap its node, its pid, and an exec that
 *      passes the PowerShell data as environment.
 */
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, copyFileSync, readdirSync, statSync, chmodSync, symlinkSync } from "fs";
import * as nodeFs from "fs";
import { tmpdir } from "os";
import { join, dirname, win32 } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { spawnSync } from "child_process";
import { createHash } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const update = require("../agent/exsiem-selfupdate.js");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const notExercised = (what: string) => console.log(`  - NOT EXERCISED: ${what}`);

const T = mkdtempSync(join(tmpdir(), "exsiem-agt07p-"));
const NODE = process.execPath;
const BOOT_SRC = join(ROOT, "agent/exsiem-boot.js");
const FIX = join(ROOT, "tests/fixtures/bootstrap-adoption");

// The doubles, on PATH under the names the agent runs.
const BIN = join(T, "bin");
mkdirSync(BIN, { recursive: true });
for (const [name, file] of [["launchctl", "fake-launchctl.cjs"], ["plutil", "fake-plutil.cjs"], ["powershell.exe", "fake-powershell.cjs"]]) {
  writeFileSync(join(BIN, name), `#!/bin/sh\nexec "${NODE}" "${join(FIX, file)}" "$@"\n`);
  chmodSync(join(BIN, name), 0o755);
}

// A PowerShell to run the real program text in, if there is one.
function findPwsh(): string | null {
  for (const c of [process.env.PWSH, "pwsh"].filter(Boolean) as string[]) {
    const r = spawnSync(c, ["-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()"], { encoding: "utf8", timeout: 60000 });
    if (r.status === 0) return c;
  }
  return null;
}
const PWSH = findPwsh();

type Calls = Array<{ cmd: string; argv: string[]; script?: string; data?: Record<string, string> }>;
const readCalls = (f: string): Calls => (existsSync(f) ? readFileSync(f, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);

function execWith(extraEnv: Record<string, string>) {
  // The agent's own exec, with the doubles first on PATH: opts.env is merged
  // into the environment, exactly as agent/exsiem-agent.js does it.
  return (cmd: string, args: string[], opts?: { env?: Record<string, string> }) =>
    spawnSync(cmd, args, {
      encoding: "utf8", timeout: 90000,
      env: { ...process.env, PATH: `${BIN}:${process.env.PATH}`, ...extraEnv, ...(opts && opts.env ? opts.env : {}) },
    });
}
const dl = (src = BOOT_SRC) => async (_name: string, dest: string) => { copyFileSync(src, dest); };
const tampered = join(T, "tampered-boot.js");
writeFileSync(tampered, readFileSync(BOOT_SRC, "utf8") + "\n// one extra line\n");

/** The adopted command, run for real against an upgrade that cannot load. */
function rollsBack(install: string, cmd: string, args: string[]): { ok: boolean; detail: string } {
  writeFileSync(join(install, "exsiem-agent.js"), "throw new Error('signed but broken');\n");
  mkdirSync(join(install, "agent-upgrade-backup"), { recursive: true });
  writeFileSync(join(install, "agent-upgrade-backup/exsiem-agent.js"), "require('fs').writeFileSync('ran-good','1');\n");
  writeFileSync(join(install, "agent-upgrade.marker"), JSON.stringify({ fromVersion: "1.0.0", toVersion: "2.0.0", files: ["exsiem-agent.js"], attempts: 0 }));
  const run = spawnSync(cmd, args, { cwd: install, encoding: "utf8", timeout: 20000 });
  return {
    ok: run.status === 0 && existsSync(join(install, "ran-good")) && !existsSync(join(install, "agent-upgrade.marker")),
    detail: `exit ${run.status}; ${String(run.stderr || "").trim().slice(0, 160)}`,
  };
}

async function main() {
  const { generateInstaller, RUNTIME_JS } = await import("../server/agentInstaller");
  const opts = { agentName: "mac-host-1", apiKey: "KEY-ABC-123", baseUrl: "https://siem.example.com" };
  const runtimeFiles = RUNTIME_JS.map((name: string) => ({ name, content: Buffer.from("x") }));

  // ─────────────────────────────────────────────────────────── 1. launchd
  console.log("\n1. macOS: the launchd plist an installer from before 2.1403.0 wrote");
  const mac = generateInstaller("macos", opts as any, runtimeFiles as any).body.toString("utf8");
  const heredoc = /cat > "\$PLIST" <<EOF\n([\s\S]*?)\nEOF\n/.exec(mac);
  ok(!!heredoc && /<string>\$INSTALL_DIR\/exsiem-boot\.js<\/string>/.test(heredoc[1]), "the current macOS installer's plist runs exsiem-boot.js (2.1403.0 on)");
  // e84ee8a changed exactly this string; before it, the plist named the runtime.
  const legacyPlistTemplate = heredoc ? heredoc[1].replace("<string>$INSTALL_DIR/exsiem-boot.js</string>", "<string>$INSTALL_DIR/exsiem-agent.js</string>") : "";
  const PID = 4242;

  type MacOpts = { plistText?: (t: string) => string; loaded?: ((install: string) => Record<string, unknown>) | null; pathAfterEdit?: string; printFails?: boolean; lintFails?: boolean };
  function macSetup(name: string, o: MacOpts = {}) {
    const dir = join(T, name);
    const install = join(dir, "opt/exsiem-agent");
    const ld = join(dir, "Library/LaunchDaemons");
    mkdirSync(install, { recursive: true });
    mkdirSync(ld, { recursive: true });
    const plist = join(ld, "com.exsiem.agent.plist");
    let text = legacyPlistTemplate.replace(/\$NODE_BIN/g, NODE).replace(/\$INSTALL_DIR/g, install) + "\n";
    if (o.plistText) text = o.plistText(text);
    writeFileSync(plist, text);
    chmodSync(plist, 0o644);
    const state = join(dir, "launchd.json");
    const loaded = o.loaded === null ? null : { label: "com.exsiem.agent", path: plist, arguments: [NODE, join(install, "exsiem-agent.js")], pid: PID, workingDirectory: install, ...(o.loaded ? o.loaded(install) : {}) };
    writeFileSync(state, JSON.stringify({ loaded, printFails: !!o.printFails, pathAfterEdit: o.pathAfterEdit }));
    const calls = join(dir, "calls.jsonl");
    const exec = execWith({ EXSIEM_FAKE_LAUNCHD: state, EXSIEM_FAKE_CALLS: calls, EXSIEM_FAKE_PLUTIL_LINT_FAILS: o.lintFails ? "1" : "0" });
    return { dir, install, ld, plist, text, state, calls, exec };
  }
  const macBase = (s: ReturnType<typeof macSetup>, over: Record<string, unknown> = {}) => ({
    platform: "darwin", isSea: false, mainFile: join(s.install, "exsiem-agent.js"), env: {}, installDir: s.install,
    launchDaemonsDir: s.ld, pid: PID, execPath: NODE, exec: s.exec, download: dl(), pendingUpgrade: () => false, ...over,
  });
  const NEVER = ["bootout", "bootstrap", "load", "unload", "kickstart", "kill", "stop", "start", "remove", "submit", "enable", "disable"];
  const launchctlOnlyPrinted = (calls: Calls) => calls.filter((c) => c.cmd === "launchctl").every((c) => c.argv[0] === "print" && !NEVER.includes(c.argv[0]));

  {
    const s = macSetup("mac-happy");
    const st0 = statSync(s.plist);
    const events: any[] = [];
    const r = await update.adoptBootstrap({ ...macBase(s), emit: (m: string, l: string, md: any) => events.push({ m, l, md }) });
    const after = readFileSync(s.plist, "utf8");
    const bootPath = join(s.install, "exsiem-boot.js");
    ok(r.status === "adopted" && r.downloaded === true && r.takesEffect === "next-load", `adopted (${JSON.stringify(r)})`);
    ok(existsSync(bootPath) && sha(readFileSync(bootPath)) === update.BOOTSTRAP_SHA256, "the verified bootstrap is installed beside the runtime");
    const commentRe = /^[ \t]*<!-- exsiem-boot\.js adopted by the agent \(AGT-07\); was: .* -->\n/m;
    ok(commentRe.test(after) && after.includes(`was: ${NODE} ${join(s.install, "exsiem-agent.js")}`), "a comment above ProgramArguments records the old command");
    ok(after.replace(commentRe, "") === s.text.replace(`<string>${join(s.install, "exsiem-agent.js")}</string>`, `<string>${bootPath}</string>`),
      "every other byte of the plist is unchanged");
    const st1 = statSync(s.plist);
    ok((st1.mode & 0o777) === (st0.mode & 0o777) && st1.uid === st0.uid && st1.gid === st0.gid, `owner and mode kept (${(st1.mode & 0o777).toString(8)})`);
    ok(!readdirSync(s.ld).some((f) => /adopt-/.test(f)) && !readdirSync(s.install).some((f) => /adopt-/.test(f)), "no staging leftovers");
    const pj = JSON.parse(execWith({})("plutil", ["-convert", "json", "-o", "-", s.plist]).stdout);
    ok(JSON.stringify(pj.ProgramArguments) === JSON.stringify([NODE, bootPath]) && pj.Label === "com.exsiem.agent" && pj.KeepAlive === true && pj.RunAtLoad === true && pj.WorkingDirectory === s.install,
      "plutil reads ProgramArguments = [node, exsiem-boot.js], the rest as the installer wrote it");
    const xl = spawnSync("xmllint", ["--noout", s.plist], { encoding: "utf8" });
    if (xl.error) notExercised("xmllint is not installed — the rewritten plist was parsed by the plutil double only");
    else ok(xl.status === 0, `xmllint parses the rewritten plist${xl.status === 0 ? "" : `: ${xl.stderr}`}`);
    const calls = readCalls(s.calls);
    ok(launchctlOnlyPrinted(calls) && calls.some((c) => c.cmd === "launchctl"), `launchctl was only ever asked to print (${calls.filter((c) => c.cmd === "launchctl").map((c) => c.argv[0]).join(", ")}) — the job is never reloaded, so the agent never restarts`);
    ok(calls.some((c) => c.cmd === "plutil" && c.argv[0] === "-lint" && /\.adopt-\d+$/.test(c.argv[1])), "the staged plist was linted BEFORE it replaced the original");
    ok(events.some((e) => e.md && e.md.event === "bootstrap-adopted" && e.md.takesEffect === "next-load"), "a bootstrap-adopted event says it takes effect at the job's next load");

    const again = await update.adoptBootstrap(macBase(s));
    ok(again.status === "adopted-pending-load" && readFileSync(s.plist, "utf8") === after, `restarted before launchd reloads the job: ${again.status}, nothing changes`);
    const booted = await update.adoptBootstrap(macBase(s, { mainFile: bootPath }));
    ok(booted.status === "already-bootstrapped", "an agent started through the bootstrap is left alone");

    const run = rollsBack(s.install, pj.ProgramArguments[0], pj.ProgramArguments.slice(1));
    ok(run.ok, `the adopted ProgramArguments, run for real, roll back an upgrade that cannot load (${run.detail})`);
  }

  // Refusals: the plist byte-identical, no bootstrap written.
  const macUntouched = async (name: string, why: string, over: Record<string, unknown>, o: MacOpts = {}, want = "refused", pre?: (s: ReturnType<typeof macSetup>) => void) => {
    const s = macSetup(name, o);
    if (pre) pre(s);
    const before = readFileSync(s.plist);
    const res = await update.adoptBootstrap({ ...macBase(s, over) });
    const same = Buffer.compare(readFileSync(s.plist), before) === 0;
    // A refusal after the bootstrap was verified (the lint) keeps the file —
    // unused, and found again next time; every refusal before it writes none.
    const noBoot = !pre && !o.lintFails ? !existsSync(join(s.install, "exsiem-boot.js")) : true;
    const calls = readCalls(s.calls);
    ok(res.status === want && same && noBoot && launchctlOnlyPrinted(calls) && !readdirSync(s.ld).some((f) => /adopt-/.test(f)),
      `${why}: ${res.status}${res.reason ? ` (${String(res.reason).slice(0, 110)})` : ""}; plist byte-identical`);
    return res;
  };
  await macUntouched("mac-tampered", "a downloaded bootstrap that is not the pinned one", { download: dl(tampered) });
  await macUntouched("mac-dlfail", "a failed download", { download: async () => { throw new Error("HTTP 404"); } });
  await macUntouched("mac-unknown", "an unrecognised exsiem-boot.js already present", {}, {}, "refused", (s) => writeFileSync(join(s.install, "exsiem-boot.js"), "module.exports={}\n"));
  await macUntouched("mac-extrakey", "a plist with a key the installer never wrote", {}, { plistText: (t) => t.replace("<key>RunAtLoad</key>", "<key>EnvironmentVariables</key><dict><key>X</key><string>1</string></dict>\n  <key>RunAtLoad</key>") });
  await macUntouched("mac-extraarg", "ProgramArguments with an extra argument", {}, {
    plistText: (t) => t.replace("</string></array>", "</string><string>--flag</string></array>"),
    loaded: (install) => ({ arguments: [NODE, join(install, "exsiem-agent.js"), "--flag"] }),
  });
  await macUntouched("mac-otherpath", "launchd loaded the job from another plist", {}, { loaded: () => ({ path: "/Library/LaunchAgents/com.exsiem.agent.plist" }) });
  await macUntouched("mac-otherpid", "this process is not the launchd job", {}, { loaded: () => ({ pid: PID + 1 }) }, "not-applicable");
  await macUntouched("mac-noprint", "launchd has no such job (launchctl print fails)", {}, { printFails: true }, "not-applicable");
  await macUntouched("mac-lint", "plutil -lint refuses the staged plist", {}, { lintFails: true });
  await macUntouched("mac-pending", "an upgrade still unconfirmed", { pendingUpgrade: () => true }, {}, "not-applicable");
  await macUntouched("mac-sea", "the single executable", { isSea: true }, {}, "not-applicable");
  await macUntouched("mac-binary", "a plist that is not the installer's XML text (plutil cannot read it)", {}, { plistText: () => "bplist00\u0000\u0001" });
  // The edit landed, but launchd no longer reports the job loaded from this
  // file: the original bytes go back.
  {
    const s = macSetup("mac-drift", { pathAfterEdit: "/elsewhere/com.exsiem.agent.plist" });
    const before = readFileSync(s.plist);
    const events: any[] = [];
    const res = await update.adoptBootstrap({ ...macBase(s), emit: (m: string, l: string, md: any) => events.push(md) });
    ok(res.status === "failed-reverted" && Buffer.compare(readFileSync(s.plist), before) === 0 && (statSync(s.plist).mode & 0o777) === 0o644,
      `launchctl print disagrees after the edit: ${res.status}, original bytes and mode back (${String(res.reason).slice(0, 90)})`);
    ok(events.some((e) => e && e.event === "bootstrap-adoption-reverted"), "…and a bootstrap-adoption-reverted event says so");
  }
  // …and when even writing it back fails, it says so loudly.
  {
    const s = macSetup("mac-revertfail", { pathAfterEdit: "/elsewhere/com.exsiem.agent.plist" });
    let renames = 0;
    const brokenFs = { ...nodeFs, renameSync: (a: string, b: string) => { if (b === s.plist && ++renames > 1) throw new Error("EIO"); return nodeFs.renameSync(a, b); } };
    const events: any[] = [];
    const res = await update.adoptBootstrap({ ...macBase(s), fs: brokenFs, emit: (m: string, l: string, md: any) => events.push({ l, md }) });
    ok(res.status === "revert-failed" && events.some((e) => e.l === "error" && e.md.event === "bootstrap-adoption-revert-failed"),
      `a restore that cannot be written: ${res.status}, error event bootstrap-adoption-revert-failed`);
  }

  // ─────────────────────────────────────────────────────────── 2. Windows
  console.log(`\n2. Windows: the "\\ExSIEM Agent" task the PowerShell installer and the MSI registered (${PWSH ? `real PowerShell: ${PWSH}` : "emulated: no pwsh here"})`);
  if (!PWSH) notExercised("the PowerShell program text was not executed (set PWSH=<path> or put pwsh on PATH); the emulator ran the same scenarios");
  const W = win32;
  type Knobs = Partial<Record<"describeFails" | "setFails" | "setIgnored" | "setClobbers" | "restoreArgsFails" | "registerFails", boolean>>;
  type WinOpts = { kind?: "ps1" | "msi-bare" | "msi-quoted"; dirName?: string; task?: (t: any, install: string) => void; knobs?: Knobs };
  function winSetup(name: string, o: WinOpts = {}) {
    const dir = join(T, name);
    const install = join(dir, o.dirName || "ExSIEM-Agent");
    mkdirSync(install, { recursive: true });
    // The task's node.exe: for the MSI the private copy under the install dir
    // (a link to this node, so the probe can run it); for the script installer
    // a node found elsewhere.
    let exe = NODE;
    if (o.kind && o.kind.startsWith("msi")) {
      mkdirSync(join(install, "node"), { recursive: true });
      exe = join(install, "node", "node.exe");
      symlinkSync(NODE, exe);
    }
    const rt = W.join(install, "exsiem-agent.js");
    const task: any = {
      name: "ExSIEM Agent", taskPath: "\\", state: "Running", userId: "SYSTEM", logonType: "ServiceAccount", runLevel: "Highest",
      triggers: ["MSFT_TaskBootTrigger"],
      actions: [{ type: "MSFT_TaskExecAction", execute: exe, arguments: o.kind === "msi-quoted" ? `"${rt}"` : rt, workingDirectory: install }],
    };
    if (o.task) o.task(task, install);
    const state = join(dir, "task.json");
    writeFileSync(state, JSON.stringify({ task, knobs: o.knobs || {} }, null, 2));
    const calls = join(dir, "calls.jsonl");
    const exec = execWith({ EXSIEM_FAKE_TASK: state, EXSIEM_FAKE_CALLS: calls, ...(PWSH ? { EXSIEM_FAKE_PWSH: PWSH } : {}) });
    return { dir, install, exe, rt, task, state, calls, exec };
  }
  const winBase = (s: ReturnType<typeof winSetup>, over: Record<string, unknown> = {}) => ({
    platform: "win32", isSea: false, mainFile: join(s.install, "exsiem-agent.js"), env: {}, installDir: s.install,
    execPath: s.exe, pid: 777, exec: s.exec, download: dl(), pendingUpgrade: () => false, ...over,
  });
  const taskNow = (s: ReturnType<typeof winSetup>) => JSON.parse(readFileSync(s.state, "utf8")).task;
  const CONSTANTS = [update.PS_TASK_DESCRIBE, update.PS_TASK_SET_ARGUMENTS, update.PS_TASK_REGISTER_XML];
  const onlyConstants = (calls: Calls) => calls.filter((c) => c.cmd === "powershell").every((c) => CONSTANTS.includes(c.script));

  for (const kind of ["ps1", "msi-bare", "msi-quoted"] as const) {
    const s = winSetup(`win-${kind}`, { kind });
    const before = JSON.stringify(s.task);
    const events: any[] = [];
    const r = await update.adoptBootstrap({ ...winBase(s), emit: (m: string, l: string, md: any) => events.push(md) });
    const t = taskNow(s);
    const bootArg = `"${W.join(s.install, "exsiem-boot.js")}"`;
    const expect = JSON.parse(before); expect.actions[0].arguments = bootArg;
    ok(r.status === "adopted" && r.downloaded === true, `${kind}: adopted (${r.status}${r.reason ? `: ${r.reason}` : ""})`);
    ok(JSON.stringify(t) === JSON.stringify(expect), `${kind}: only the action's Arguments changed, to the quoted bootstrap path (${t.actions[0].arguments})`);
    ok(existsSync(join(s.install, "exsiem-boot.js")) && sha(readFileSync(join(s.install, "exsiem-boot.js"))) === update.BOOTSTRAP_SHA256, `${kind}: the verified bootstrap is installed`);
    const bak = join(s.install, update.TASK_BACKUP_NAME);
    ok(existsSync(bak) && readFileSync(bak, "utf8").includes("<Task ") && readFileSync(bak, "utf8").includes("exsiem-agent.js"), `${kind}: the task as it was is kept, exported, at ${update.TASK_BACKUP_NAME}`);
    const calls = readCalls(s.calls);
    const progs = calls.filter((c) => c.cmd === "powershell").map((c) => String(c.script).split("\n")[0]);
    ok(onlyConstants(calls) && progs.join(",") === "# exsiem-task:describe,# exsiem-task:set-arguments,# exsiem-task:describe",
      `${kind}: described, set once, described again — nothing started, stopped or re-registered (${progs.join(" → ")})`);
    ok(calls.every((c) => c.cmd !== "powershell" || (c.argv.includes("-NoProfile") && !String(c.script).includes(s.install))),
      `${kind}: no path is in any program text — it travels as $env: data`);
    ok(events.some((e) => e && e.event === "bootstrap-adopted"), `${kind}: a bootstrap-adopted event`);
    const again = await update.adoptBootstrap(winBase(s));
    ok(again.status === "adopted-pending-restart" && JSON.stringify(taskNow(s)) === JSON.stringify(expect), `${kind}: before the task restarts: ${again.status}, nothing changes`);
    if (kind === "ps1") {
      // What Task Scheduler will run: node, then the quoted argument as one argv entry.
      const argvOfTask = [t.actions[0].execute, t.actions[0].arguments.replace(/^"|"$/g, "").split("\\").join("/")];
      const run = rollsBack(s.install, argvOfTask[0], [argvOfTask[1]]);
      ok(run.ok, `${kind}: the adopted action, run for real, rolls back an upgrade that cannot load (${run.detail})`);
    }
  }

  // A hostile-but-legal directory: still only the constants, still adopted.
  {
    const s = winSetup("win-hostile", { kind: "msi-quoted", dirName: "ExSIEM'; Write-Output EXSIEM_PROBE; #" });
    const r = await update.adoptBootstrap(winBase(s));
    const calls = readCalls(s.calls);
    ok(r.status === "adopted" && onlyConstants(calls) && calls.filter((c) => c.cmd === "powershell").every((c) => !String(c.script).includes("EXSIEM_PROBE")),
      `a directory carrying PowerShell syntax: ${r.status}; every program run was a module constant`);
    ok(taskNow(s).actions[0].arguments === `"${W.join(s.install, "exsiem-boot.js")}"`, "…and the path reached the task whole, as data");
  }

  // Refusals: the task unchanged, no bootstrap written.
  const winUntouched = async (name: string, why: string, over: Record<string, unknown>, o: WinOpts = {}, want = "refused", pre?: (s: ReturnType<typeof winSetup>) => void) => {
    const s = winSetup(name, o);
    if (pre) pre(s);
    const before = readFileSync(s.state, "utf8");
    const res = await update.adoptBootstrap(winBase(s, over));
    const same = JSON.stringify(taskNow(s)) === JSON.stringify(JSON.parse(before).task);
    const noBoot = !pre ? !existsSync(join(s.install, "exsiem-boot.js")) : true;
    const calls = readCalls(s.calls);
    const sets = calls.filter((c) => c.cmd === "powershell" && c.script !== update.PS_TASK_DESCRIBE).length;
    ok(res.status === want && same && noBoot && sets === 0, `${why}: ${res.status}${res.reason ? ` (${String(res.reason).slice(0, 110)})` : ""}; task unchanged`);
  };
  await winUntouched("win-tampered", "a downloaded bootstrap that is not the pinned one", { download: dl(tampered) });
  await winUntouched("win-dlfail", "a failed download", { download: async () => { throw new Error("HTTP 404"); } });
  await winUntouched("win-unknown", "an unrecognised exsiem-boot.js already present", {}, {}, "refused", (s) => writeFileSync(join(s.install, "exsiem-boot.js"), "module.exports={}\n"));
  await winUntouched("win-twoactions", "a task with a second action", {}, { task: (t) => t.actions.push({ ...t.actions[0], arguments: "x" }) });
  await winUntouched("win-othernode", "a task that runs another node.exe", {}, { task: (t) => { t.actions[0].execute = "C:\\other\\node.exe"; } }, "not-applicable");
  await winUntouched("win-user", "a task that does not run as SYSTEM", {}, { task: (t) => { t.userId = "CORP\\svc-agent"; } });
  await winUntouched("win-folder", "a task in another folder", {}, { task: (t) => { t.taskPath = "\\Vendor\\"; } }, "not-applicable");
  await winUntouched("win-wd", "a task that starts elsewhere", {}, { task: (t) => { t.actions[0].workingDirectory = "C:\\Temp"; } });
  await winUntouched("win-flag", "an argument with an extra flag", {}, { task: (t, i) => { t.actions[0].arguments = `${W.join(i, "exsiem-agent.js")} --debug`; } });
  await winUntouched("win-space", "an unquoted argument with a space (it could not have started this agent)", {}, { kind: "msi-bare", dirName: "ExSIEM Agent" });
  await winUntouched("win-ready", "a task that is not running (this process is not its run)", {}, { task: (t) => { t.state = "Ready"; } }, "not-applicable");
  await winUntouched("win-nodescribe", "the task cannot be read", {}, { knobs: { describeFails: true } }, "not-applicable");
  await winUntouched("win-pending", "an upgrade still unconfirmed", { pendingUpgrade: () => true }, {}, "not-applicable");
  await winUntouched("win-sea", "the single executable (it compiles the guard in)", { isSea: true }, {}, "not-applicable");

  // The edit does not take, or takes too much: undone, and checked.
  const winReverted = async (name: string, why: string, knobs: Knobs, want = "failed-reverted", progsWant?: string) => {
    const s = winSetup(name, { kind: "ps1", knobs });
    const before = JSON.stringify(s.task);
    const events: any[] = [];
    const res = await update.adoptBootstrap({ ...winBase(s), emit: (m: string, l: string, md: any) => events.push({ l, md }) });
    const progs = readCalls(s.calls).filter((c) => c.cmd === "powershell").map((c) => String(c.script).split("\n")[0].replace("# exsiem-task:", "")).join(" → ");
    const same = JSON.stringify(taskNow(s)) === before;
    const ev = want === "failed-reverted" ? "bootstrap-adoption-reverted" : "bootstrap-adoption-revert-failed";
    ok(res.status === want && (want === "failed-reverted" ? same : true) && events.some((e) => e.md && e.md.event === ev) && (!progsWant || progs === progsWant),
      `${why}: ${res.status}${want === "failed-reverted" ? ", task exactly as before" : ""} (${progs})`);
  };
  await winReverted("win-setfail", "Set-ScheduledTask fails", { setFails: true }, "failed-reverted", "describe → set-arguments → describe");
  await winReverted("win-setignored", "Set-ScheduledTask succeeds but changes nothing", { setIgnored: true }, "failed-reverted", "describe → set-arguments → describe");
  await winReverted("win-clobber", "the edit also changes the working directory; the argument restore is not enough", { setClobbers: true }, "failed-reverted",
    "describe → set-arguments → describe → set-arguments → describe → register-xml → describe");
  await winReverted("win-restorefails", "the argument restore fails: the exported XML is re-registered", { setClobbers: true, restoreArgsFails: true }, "failed-reverted");
  await winReverted("win-nothingworks", "nothing restores it", { setClobbers: true, restoreArgsFails: true, registerFails: true }, "revert-failed");

  // The programs themselves, to PowerShell's own parser.
  if (PWSH) {
    for (const [name, text] of [["describe", update.PS_TASK_DESCRIBE], ["set-arguments", update.PS_TASK_SET_ARGUMENTS], ["register-xml", update.PS_TASK_REGISTER_XML]] as const) {
      const r = spawnSync(PWSH, ["-NoProfile", "-NonInteractive", "-Command",
        "$t = $null; $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$t, [ref]$e); $e.Count"], { input: text, encoding: "utf8", timeout: 60000 });
      ok(r.status === 0 && r.stdout.trim() === "0", `PowerShell parses the ${name} program with no errors (${r.stdout.trim() || r.stderr.trim()})`);
    }
  } else notExercised("the PowerShell AST parse of the three programs (no pwsh)");
  notExercised("Windows PowerShell 5.1 and the real ScheduledTasks module (Set-ScheduledTask -InputObject on a SYSTEM task, Register-ScheduledTask -Xml) — no Windows host");

  // ─────────────────────────────────────────────────────────── 3. MSI quoting
  console.log("\n3. the MSI's task argument is quoted (its install dir is always under Program Files)");
  {
    const msi = require("../packaging/msi/msi-configure.js");
    const plan = msi.registerTaskPlan("C:\\Program Files\\ExSIEM Agent");
    ok(/^".*exsiem-agent\.js"$/.test(plan.data.EXSIEM_PS_ARG), `an MSI without the bootstrap staged: ${plan.data.EXSIEM_PS_ARG}`);
    const staged = join(T, "msi-staged");
    mkdirSync(staged, { recursive: true });
    writeFileSync(join(staged, "exsiem-boot.js"), "");
    const plan2 = msi.registerTaskPlan(staged);
    ok(plan2.data.EXSIEM_PS_ARG === `"${join(staged, "exsiem-boot.js")}"`, `an MSI that ships the bootstrap: ${plan2.data.EXSIEM_PS_ARG}`);
    ok(msi.checkWindowsInstallDir('C:\\Program Files\\ExSIEM" --x "', { ProgramFiles: "C:\\Program Files" }).ok === false, "…and a directory carrying a quote, which could break out of it, is refused before it gets there");
  }

  // ─────────────────────────────────────────────────────────── 4. Docker
  console.log("\n4. Docker: nothing to adopt");
  {
    const compose = generateInstaller("docker", opts as any, runtimeFiles as any).body.toString("utf8");
    ok(/&& node exsiem-boot\.js"\s*$/m.test(compose) && /wget -qO \/app\/exsiem-boot\.js /.test(compose), "the generated compose fetches exsiem-boot.js and runs it (2.1403.0 on)");
    const execd: string[] = [];
    const r = await update.adoptBootstrap({ platform: "linux", isSea: false, mainFile: "/app/exsiem-agent.js", env: {}, cgroup: "0::/\n", installDir: "/app",
      exec: (c: string) => { execd.push(c); return { status: 1 }; }, download: async () => { execd.push("download"); } });
    ok(r.status === "not-applicable" && execd.length === 0, `an old compose's container (node exsiem-agent.js, no systemd): ${r.status} — nothing run, nothing downloaded`);
  }

  // ─────────────────────────────────────────────────────────── 5. wiring
  console.log("\n5. the agent hands adoptBootstrap what the new platforms need");
  {
    const agent = read("agent/exsiem-agent.js");
    const at = agent.indexOf("adoptBootstrap({");
    const call = agent.slice(at, agent.indexOf("}).catch(", at));
    ok(/execPath: process\.execPath/.test(call) && /pid: process\.pid/.test(call), "its node (execPath) and pid");
    ok(/exec: \(cmd, args, opts\) =>/.test(call) && /env: opts && opts\.env \? \{ \.\.\.process\.env, \.\.\.opts\.env \} : process\.env/.test(call),
      "an exec that passes the PowerShell data as environment");
  }
}

main().catch((e) => { failed++; console.log(`  ✗ FAIL: threw ${e && e.stack}`); }).finally(() => {
  rmSync(T, { recursive: true, force: true });
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
});
