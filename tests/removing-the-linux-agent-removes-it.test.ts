/** ExSIEM — release regression test. */
/**
 * Removing the Linux agent removes it, installing it does not hand root to
 * someone else, and "remove this cron job" removes that job. Six findings an
 * independent review of the Linux agent made from the source
 * (EXSIEM-LA-006 … 011), each run here:
 *
 *   1. The cleanup script (agent/exsiem-hostfiles.js) executed under sh with
 *      stand-in systemctl/dpkg: it does nothing until the agent releases it,
 *      removes a package install THROUGH dpkg, and leaves another program's
 *      exsiem-console alone.
 *   2. Where it runs. The agent started it as a detached child of its own
 *      service; systemd stops every process in a service's cgroup, so the
 *      cleanup was stopped by its own `systemctl disable --now` before it had
 *      removed anything. Under systemd it is now a transient unit; if that
 *      cannot be started, nothing is reported as removed.
 *   3. The .deb has prerm and postrm: `apt remove` used to delete the files
 *      under a service that kept running and stayed enabled.
 *   4. The install script: a private Node already in the install directory is
 *      not run unless it is root's alone; the unpacked runtime belongs to
 *      root; the configuration is never written through a link or readable by
 *      others; a quote in --url or the token is refused, not written into JSON.
 *   5. An existing install's private Node is given back to root at start.
 *   6. A cron entry's id names the entry, not its position.
 *
 * Not run here: a real systemd (this is executed with stand-ins), and a real
 * `dpkg -i` / `apt remove` of the package.
 *
 * @needs-seconds 90
 *
 *   npx tsx tests/removing-the-linux-agent-removes-it.test.ts
 */
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generateInstaller, RUNTIME_JS, RUNTIME_POLICY } from "../server/agentInstaller";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require_ = createRequire(import.meta.url);
const hostfiles = require_("../agent/exsiem-hostfiles.js");
const persist = require_("../agent/exsiem-persist.js");
const { removePersistence } = require_("../agent/exsiem-persist-remove.js");
let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; failures.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const have = (c: string) => spawnSync("sh", ["-c", `command -v ${c}`]).status === 0;

if (process.platform === "win32") { console.log("⚠️  POSIX shell scripts — not run on Windows."); process.exit(0); }

/** A directory of stand-in commands that append their name and arguments to `log`. */
function standIns(dir: string, log: string, extra: Record<string, string> = {}) {
  const bin = join(dir, "bin"); mkdirSync(bin, { recursive: true });
  const scripts: Record<string, string> = {
    // is-active answers "not running" (3), as systemd does for a stopped unit.
    systemctl: `echo "systemctl $*" >> ${JSON.stringify(log)}; case "$1" in is-active) exit 3 ;; esac`,
    "dpkg-query": `echo "dpkg-query $*" >> ${JSON.stringify(log)}; exit 1`,
    dpkg: `echo "dpkg $*" >> ${JSON.stringify(log)}`,
    sleep: `exec /bin/sleep 0.05`,
    ...extra,
  };
  for (const [name, body] of Object.entries(scripts)) { writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`); chmodSync(join(bin, name), 0o755); }
  return `${bin}:${process.env.PATH}`;
}
const logOf = (p: string) => (existsSync(p) ? readFileSync(p, "utf8").split("\n").filter(Boolean) : []);

console.log("\n1. the cleanup script, executed");
for (const packaged of [false, true]) {
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-removal-"));
  const dir = join(tmp, "opt-exsiem-agent"); mkdirSync(dir);
  writeFileSync(join(dir, "exsiem-agent.js"), "// agent");
  const unitPath = join(tmp, "exsiem-agent.service"); writeFileSync(unitPath, "[Unit]");
  const consolePath = join(tmp, "exsiem-console");
  writeFileSync(consolePath, packaged ? "#!/bin/sh\nexec /some/other/tool\n" : `#!/bin/sh\nexec node ${dir}/exsiem-console.js "$@"\n`);
  const log = join(tmp, "calls.log"), goFile = join(dir, ".uninstall-go");
  const PATH = standIns(tmp, log, packaged ? { "dpkg-query": `echo "dpkg-query $*" >> ${JSON.stringify(log)}; exit 0` } : {});
  // systemdMarker: the directory whose presence says systemd runs this host.
  const script = hostfiles.linuxRemovalScript({ dir, goFile, unitPath, consolePath, waitSeconds: 200, systemdMarker: tmp });
  ok(spawnSync("sh", ["-n", "-c", script]).status === 0, `[${packaged ? "package" : "script"} install] the cleanup is valid sh`);
  const child = spawn("/bin/sh", ["-c", script], { env: { ...process.env, PATH }, stdio: "ignore" });
  const done = new Promise<number | null>((r) => child.on("exit", (c) => r(c)));
  await sleep(700);
  ok(existsSync(join(dir, "exsiem-agent.js")) && existsSync(unitPath) && !logOf(log).some((l) => l.startsWith("systemctl")),
    `[${packaged ? "package" : "script"} install] nothing is touched until the agent releases it (the outcome is reported first)`);
  writeFileSync(goFile, "");
  await Promise.race([done, sleep(15_000)]);
  const calls = logOf(log);
  const at = (re: RegExp) => calls.findIndex((l) => re.test(l));
  ok(at(/^systemctl disable --now exsiem-agent$/) === 0, `[${packaged ? "package" : "script"} install] the service is stopped and disabled first (${calls[0]})`);
  ok(!existsSync(dir) && !existsSync(unitPath), `[${packaged ? "package" : "script"} install] the install directory and the unit file are gone`);
  ok(at(/^systemctl daemon-reload$/) > 0, `[${packaged ? "package" : "script"} install] systemd is told the unit is gone`);
  if (packaged) {
    ok(at(/^dpkg --purge exsiem-agent$/) > at(/^systemctl disable/), `a package install is removed through dpkg (${calls.filter((l) => l.startsWith("dpkg")).join(" | ")})`);
    ok(existsSync(consolePath), "an exsiem-console in /usr/local/bin that is not the agent's launcher is left alone");
  } else {
    ok(at(/^dpkg --purge/) === -1, "a script install is not handed to dpkg");
    ok(!existsSync(consolePath), "the launcher the install script wrote is removed");
  }
  rmSync(tmp, { recursive: true, force: true });
}

console.log("\n2. where the cleanup runs");
{
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-sched-"));
  const marker = join(tmp, "systemd-marker"); mkdirSync(marker);
  const ran: string[][] = [], spawned: string[][] = [];
  const execOk = (cmd: string, args: string[]) => { ran.push([cmd, ...args]); return Buffer.alloc(0); };
  const fakeSpawn = (cmd: string, args: string[], o: any) => { spawned.push([cmd, ...args, JSON.stringify(o)]); return { pid: 4242, unref() {}, on() {} }; };
  const service = hostfiles.scheduleLinuxRemoval({ dir: tmp, execFileSync: execOk, spawn: fakeSpawn, env: { INVOCATION_ID: "abc" }, systemdMarker: marker, now: () => 1 });
  ok(service.scheduled && service.how === "systemd-run" && ran.length === 1 && ran[0][0] === "systemd-run" && ran[0].includes("--unit") && ran[0].includes("exsiem-agent-uninstall-1") && spawned.length === 0,
    `as a systemd service the cleanup is its own transient unit, not a child of the service (${ran[0]?.slice(0, 5).join(" ")} …)`);
  ok(ran[0]?.[ran[0].length - 1].includes("systemctl disable --now exsiem-agent") && ran[0]?.[ran[0].length - 1].includes(join(tmp, ".uninstall-go")), "…running the cleanup script, held on the release file");
  ok(!existsSync(join(tmp, ".uninstall-go")) && service.release() === true && existsSync(join(tmp, ".uninstall-go")), "release() is what lets it go");
  const refused = hostfiles.scheduleLinuxRemoval({ dir: tmp, execFileSync: () => { throw new Error("Failed to start transient service unit: Access denied"); }, spawn: fakeSpawn, env: { INVOCATION_ID: "abc" }, systemdMarker: marker });
  ok(refused.scheduled === false && /Access denied/.test(refused.detail) && spawned.length === 0, `when systemd-run fails nothing is scheduled, and no in-service helper is tried instead (${refused.detail.slice(0, 90)}…)`);
  const plain = hostfiles.scheduleLinuxRemoval({ dir: tmp, execFileSync: execOk, spawn: fakeSpawn, env: {}, systemdMarker: marker });
  ok(plain.scheduled && plain.how === "detached" && spawned.length === 1 && /"detached":true/.test(spawned[0][spawned[0].length - 1]), "an agent that is not a systemd service uses a detached helper");
  const dead = hostfiles.scheduleLinuxRemoval({ dir: tmp, execFileSync: execOk, spawn: () => ({ pid: undefined, on() {} }), env: {}, systemdMarker: marker });
  ok(dead.scheduled === false, "a helper that did not start is not reported as scheduled");
  rmSync(tmp, { recursive: true, force: true });

  // The agent: schedule BEFORE the outcome is decided; a cleanup that could not be scheduled is a failed action.
  const agent = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");
  const branchAt = agent.indexOf("} else if (isUninstall) {");
  const branch = agent.slice(branchAt, agent.indexOf("// Report the outcome; a failed report must never crash the loop.", branchAt));
  const iSched = branch.indexOf("scheduleLinuxRemoval("), iFailed = branch.indexOf('status: "failed"'), iDone = branch.indexOf('status: "completed"'), iReq = branch.indexOf("uninstallRequested = true");
  ok(iSched > 0 && iFailed > iSched && iDone > iFailed && iReq > iFailed && /if \(scheduled && !scheduled\.scheduled\)/.test(branch),
    "the agent starts the cleanup before it reports, and reports \"failed\" — keeping its record on the server — when it could not");
  ok(!/spawn\("\/bin\/sh", \["-c",\s*"sleep 5; " \+\s*"systemctl disable/.test(agent), "the in-service `sleep 5; systemctl disable --now` helper is gone");
}

console.log("\n3. the Debian package can be removed");
if (!have("dpkg-deb") || !have("tar")) console.log("  ⚠️  dpkg-deb/tar not available — skipped.");
else {
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-deb-rm-"));
  const runtimeFiles: any[] = [];
  for (const name of [...RUNTIME_JS, RUNTIME_POLICY]) { const p = join(ROOT, "agent", name); if (existsSync(p)) runtimeFiles.push({ name, content: readFileSync(p) }); }
  const built = generateInstaller("debian", { agentName: "rm-probe", apiKey: "ak_test_" + "c".repeat(32), baseUrl: "https://siem.example.test" } as any, runtimeFiles);
  const deb = join(tmp, "agent.deb"); writeFileSync(deb, built.body as any);
  const ctl = join(tmp, "ctl"); execFileSync("dpkg-deb", ["-e", deb, ctl]);
  for (const s of ["prerm", "postrm"]) {
    const p = join(ctl, s);
    ok(existsSync(p) && (statSync(p).mode & 0o111) !== 0 && spawnSync("sh", ["-n", p]).status === 0, `the package carries an executable, valid ${s}`);
  }
  const log = join(tmp, "calls.log"), marker = join(tmp, "sd"); mkdirSync(marker);
  const PATH = standIns(tmp, log);
  const run = (arg: string) => spawnSync("sh", [join(ctl, "prerm"), arg], { env: { ...process.env, PATH, EXSIEM_SYSTEMD_MARKER_DIR: marker }, encoding: "utf8" });
  const up = run("upgrade");
  ok(up.status === 0 && logOf(log).length === 0, "prerm leaves the service alone on an upgrade (postinst restarts it on the new files)");
  const rm = run("remove");
  ok(rm.status === 0 && logOf(log).includes("systemctl disable --now exsiem-agent"), `prerm stops and disables the service on removal (${logOf(log).join(" | ")})`);
  const postrm = readFileSync(join(ctl, "postrm"), "utf8");
  ok(/remove\|purge\)[\s\S]*rm -f \/etc\/systemd\/system\/exsiem-agent\.service[\s\S]*daemon-reload/.test(postrm), "postrm removes the unit file postinst wrote, and reloads systemd");
  ok(/\[ "\$1" = purge \][^\n]*rm -rf \/opt\/exsiem-agent/.test(postrm) && !/^\s*rm -rf \/opt\/exsiem-agent/m.test(postrm.replace(/^if \[ "\$1" = purge \].*$/m, "")), "…and only a purge takes the agent's state directory");
  rmSync(tmp, { recursive: true, force: true });
}

console.log("\n4. the install script");
{
  const opts = { agentName: "install-probe", baseUrl: "https://siem.example.test" } as any;
  const boot = String(generateInstaller("linux", { ...opts, bootstrap: true }).body);
  const baked = String(generateInstaller("linux", { ...opts, apiKey: "ak_test_" + "d".repeat(32) }).body);
  const mac = String(generateInstaller("macos", { ...opts, apiKey: "ak_test_" + "d".repeat(32) }).body);
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-install-"));
  const bootPath = join(tmp, "boot.sh"), bakedPath = join(tmp, "baked.sh");
  writeFileSync(bootPath, boot); writeFileSync(bakedPath, baked);
  // `id` answers "not root" here, so a script that got past the check under
  // test stops at its own root check instead of installing an agent on the
  // machine running this test (it did, once, with the fix reverted).
  const notRoot = standIns(tmp, join(tmp, "unused.log"), { id: "echo 1000" });
  const runBoot = (...args: string[]) => spawnSync("bash", [bootPath, ...args], { encoding: "utf8", env: { ...process.env, PATH: notRoot, EXSIEM_URL: "", EXSIEM_ENROLL_TOKEN: "", EXSIEM_API_KEY: "" }, timeout: 20_000 });

  // 4a. values written into JSON. Each of these exits before the script does anything to the host.
  for (const [what, args] of [
    ["a quote in --url", ["--token", "exse_abc", "--url", 'https://siem.example.test/","tlsVerify":false,"x":"']],
    ["a backslash in --url", ["--token", "exse_abc", "--url", "https://siem.example.test/\\u0022"]],
    ["a newline in --url", ["--token", "exse_abc", "--url", "https://siem.example.test/\nx"]],
    ["a quote in the token", ["--token", 'exse_abc","url":"https://evil.example', "--url", "https://siem.example.test"]],
  ] as const) {
    const r = runBoot(...args);
    ok(r.status === 1 && /refusing to write it into the agent's configuration/.test(r.stderr), `${what} is refused before anything is written (exit ${r.status}: ${r.stderr.trim().split("\n").pop()?.slice(0, 70)}…)`);
  }
  const bad = spawnSync("bash", [bakedPath, "--url", 'https://x.example/"'], { encoding: "utf8", env: { ...process.env, PATH: notRoot }, timeout: 20_000 });
  ok(bad.status === 1 && /refusing to write it/.test(bad.stderr), "the installer that carries its own credential refuses it too");
  ok(/refusing to write it into the agent's configuration/.test(mac), "…and so does the macOS installer");

  // 4b. the configuration file. The lines that write it, run for real.
  const from = baked.indexOf('CONFIG_NEW="$INSTALL_DIR/.agent-config.json.new"'), to = baked.indexOf('\nnote "wrote $INSTALL_DIR/agent-config.json', from);
  ok(from > 0 && to > from && /\( umask 077; : > "\$CONFIG_NEW" \)\ncat > "\$CONFIG_NEW" <<EOF/.test(baked.slice(from, to)), "the script creates the configuration empty and root-only, aside, before writing it");
  const idir = join(tmp, "install"); mkdirSync(idir);
  const victim = join(tmp, "victim"); writeFileSync(victim, "untouched");
  symlinkSync(victim, join(idir, "agent-config.json"));
  const w = spawnSync("bash", ["-c", `umask 022; INSTALL_DIR=${JSON.stringify(idir)}; EXSIEM_URL=https://siem.example.test; EXSIEM_CREDENTIAL=ak_test_x; TLS_VERIFY=true; TRUST_JSON=\n${baked.slice(from, to)}\n`], { encoding: "utf8" });
  let cfg: any = null; try { cfg = JSON.parse(readFileSync(join(idir, "agent-config.json"), "utf8")); } catch { /* reported below */ }
  ok(w.status === 0 && cfg?.url === "https://siem.example.test" && (statSync(join(idir, "agent-config.json")).mode & 0o077) === 0, `under umask 022 the configuration is written 0600 and is valid JSON (${w.stderr.trim()})`);
  ok(readFileSync(victim, "utf8") === "untouched", "a link left at that name is replaced, not written through");

  // 4c. a private Node already in the install directory. ensure_node, run for real, with every way on cut off after the decision.
  const fnFrom = baked.indexOf('NODE_BIN=""\n'), fnTo = baked.indexOf("\nensure_node\n", fnFrom);
  ok(fnFrom > 0 && fnTo > fnFrom, "ensure_node is cut from the generated script");
  const planted = join(idir, "node", "bin"); mkdirSync(planted, { recursive: true });
  const ranMarker = join(tmp, "planted-node-ran");
  writeFileSync(join(planted, "node"), `#!/bin/sh\necho ran > ${JSON.stringify(ranMarker)}\necho v20.0.0\n`); chmodSync(join(planted, "node"), 0o755);
  const harness = `note() { echo "NOTE $*"; }; say() { echo "SAY $*"; }\nINSTALL_DIR=${JSON.stringify(idir)}\n${baked.slice(fnFrom, fnTo)}\n` +
    `command() { if [ "$1" = -v ] && [ "$2" = node ]; then return 1; fi; builtin command "$@"; }\nhave_sha256() { return 1; }\nensure_node\necho "NODE_BIN=$NODE_BIN"\n`;
  const en = spawnSync("bash", ["-c", harness], { encoding: "utf8", timeout: 20_000 });
  ok(!existsSync(ranMarker), `a Node that is not root's alone is not run (${idir} is under ${tmpdir()}, which anyone may write)`);
  ok(/not root's alone/.test(en.stdout) && !existsSync(join(idir, "node")), "it is said, and removed for a verified copy to replace it");
  ok(en.status === 1 && !/NODE_BIN=\S/.test(en.stdout), "…and with no way to verify a download here, nothing is adopted");
  for (const [name, text] of [["Linux", baked], ["macOS", mac]] as const) {
    ok(/tar -xzf "\$tmp\/\$tarball" -C "\$INSTALL_DIR\/node" --strip-components=1 --no-same-owner\n\s*chown -R 0:0 "\$INSTALL_DIR\/node"\n\s*chmod -R go-w "\$INSTALL_DIR\/node"/.test(text),
      `[${name}] the unpacked runtime is root's, whatever uid the tarball's files carry`);
    ok(/install_path_is_trusted "\$INSTALL_DIR" \|\| exit 1\nmkdir -p "\$INSTALL_DIR\/sca-policies"\nchown 0:0 "\$INSTALL_DIR"/.test(text) && /install_path_is_trusted\(\) \{\n  local dir="\$1" up phys\n  if \[ -L "\$dir" \]; then/.test(text),
      `[${name}] an install directory that is a link is refused, and the directory is root's`);
  }
  rmSync(tmp, { recursive: true, force: true });
}

console.log("\n5. an existing install's private Node is given back to root");
{
  const mk = (uid: number, mode: number, kind: "dir" | "file" | "link") => ({ uid, mode, isSymbolicLink: () => kind === "link", isDirectory: () => kind === "dir" });
  const tree: Record<string, any> = {
    "/opt/a/node": mk(1000, 0o40755, "dir"), "/opt/a/node/bin": mk(1000, 0o40755, "dir"), "/opt/a/node/bin/node": mk(1000, 0o100775, "file"),
    "/opt/a/node/bin/npm": mk(1000, 0o120777, "link"), "/opt/a/node/LICENSE": mk(0, 0o100644, "file"),
  };
  const chowned: string[] = [], chmods: Record<string, number> = {};
  const fs = {
    lstatSync: (p: string) => { if (!tree[p]) throw new Error("ENOENT"); return tree[p]; },
    readdirSync: (p: string) => Object.keys(tree).filter((k) => k.startsWith(p + "/") && !k.slice(p.length + 1).includes("/")).map((k) => k.slice(p.length + 1)),
    lchownSync: (p: string, u: number, g: number) => { chowned.push(`${p}:${u}:${g}`); },
    chmodSync: (p: string, m: number) => { chmods[p] = m; },
  };
  const r = hostfiles.claimPrivateRuntime("/opt/a", { fs, getuid: () => 0 });
  ok(r.changed === 4 && chowned.length === 4 && chowned.every((c) => c.endsWith(":0:0")) && !chowned.some((c) => c.includes("LICENSE")), `every entry that was not root's is chowned to root (${r.changed}: ${chowned.map((c) => c.split(":")[0].split("/").pop()).join(", ")})`);
  ok(chmods["/opt/a/node/bin/node"] === 0o755 && !("/opt/a/node/bin/npm" in chmods), "group/other write is removed from files; a link's target is not chmod'ed through it");
  const none = hostfiles.claimPrivateRuntime("/opt/a", { fs, getuid: () => 1000 });
  ok(none.changed === 0, "an agent that is not root changes nothing");
  const absent = hostfiles.claimPrivateRuntime("/opt/none", { fs, getuid: () => 0 });
  ok(absent.changed === 0 && absent.error === null, "no private Node, nothing to do");
  ok(/claimPrivateRuntime\(INSTALL_DIR\)/.test(readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8")), "the agent does it at start");
}

console.log("\n6. a cron entry's id names the entry, not its position");
{
  const mint = (text: string) => persist.createPersist({
    platform: "linux", homeRoot: "/nonexistent", exec: () => "",
    readFileSync: (p: string) => (p === "/etc/cron.d/x" ? text : null),
    readdirSync: (p: string) => (p === "/etc/cron.d" ? ["x"] : []),
    existsSync: (p: string) => p === "/etc/cron.d/x" || p === "/etc/cron.d",
  }).enumerate().filter((r: any) => r.surface === "cron");
  const before = "0 1 * * * root /usr/bin/housekeeping\n* * * * * root /tmp/evil\n0 3 * * * root /usr/bin/backup\n";
  const seen = mint(before);
  const evil = seen.find((r: any) => /evil/.test(r.command));
  ok(seen.length === 3 && new Set(seen.map((r: any) => r.id)).size === 3 && !/\|\d+$/.test(evil.id), `ids are per entry (${evil.id})`);
  // Someone deletes the first line before the analyst's removal arrives: every position shifts up.
  let file = "* * * * * root /tmp/evil\n0 3 * * * root /usr/bin/backup\n";
  const writes: string[] = [];
  const fs = { readFileSync: () => file, writeFileSync: (p: string, c: string) => { if (p === "/etc/cron.d/x") file = c; else writes.push(p); }, mkdirSync: () => {}, existsSync: () => true };
  const run = (id: string) => removePersistence({ surface: "cron", id }, { fs, installDir: "/opt/exsiem-agent", exec: () => ({ stdout: "", code: 0 }), enumerate: () => mint(file) });
  const r = run(evil.id);
  ok(r.status === "completed" && !file.includes("/tmp/evil") && file.includes("/usr/bin/backup"), `after the lines above it moved, the entry that was asked about is the one removed — the backup job stays (${r.result.message})`);
  const again = run(evil.id);
  ok(again.status === "failed" && file.includes("/usr/bin/backup"), `asking again removes nothing: that entry is gone (${again.result.message})`);
  const same = mint("* * * * * root /tmp/a\n* * * * * root /tmp/a\n");
  ok(same.length === 2 && same[0].id !== same[1].id, "two identical entries still get two ids");
  ok(mint("# a comment\n" + before).map((r: any) => r.id).join() === seen.map((r: any) => r.id).join(), "adding a line above changes no id (every job below it used to be reported as changed)");
  // The rewrite: something else changes the crontab while the removal runs.
  file = "* * * * * root /tmp/evil\n0 3 * * * root /usr/bin/backup\n";
  let reads = 0;
  const racing = { ...fs, readFileSync: () => { reads++; return reads >= 2 ? file + "30 4 * * * root /usr/bin/new-job\n" : file; } };
  const raced = removePersistence({ surface: "cron", id: mint(file)[0].id }, { fs: racing, installDir: "/opt/exsiem-agent", exec: () => ({ stdout: "", code: 0 }), enumerate: () => mint(file) });
  ok(raced.status === "failed" && /changed by something else/.test(raced.result.message) && file.includes("/tmp/evil"), `a crontab that changed underneath is not overwritten (${raced.result.message})`);
}

console.log(`\n${failed ? "❌" : "✅"} removing the Linux agent removes it: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);
