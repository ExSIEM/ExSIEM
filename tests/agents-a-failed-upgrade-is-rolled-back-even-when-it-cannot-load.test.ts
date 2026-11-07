/** ExSIEM — release regression test. */
/**
 * A self-upgrade that fails is rolled back — when the swap fails part-way,
 * and when the upgraded runtime cannot even load (2.1402.0 audit AGT-06,
 * AGT-07).
 *
 * WHAT WAS WRONG.
 *   AGT-06  check() swapped files one by one; an EACCES on the second file
 *           (after a verified, signed stage) was caught, emitted and returned:
 *           first file new, second old, marker armed, no restart — a mixed
 *           install kept running until some later boot reached the guard.
 *   AGT-07  The rollback guard (selfUpdate.onStartup) lives inside the
 *           runtime it guards, behind ~45 top-level requires. A signed
 *           runtime with a syntax error, or one that requires a file the
 *           manifest did not ship, never reaches it: no boot is counted,
 *           nothing is rolled back, and the service manager restarts the same
 *           broken runtime forever.
 *
 * WHAT THIS PINS.
 *   1. A part-way swap failure restores every swapped file at once and clears
 *      the marker; a restore that ALSO fails keeps the marker armed, says so,
 *      and requests a restart.
 *   2. agent/exsiem-boot.js — run for real, in a child process — counts a boot
 *      before loading the runtime, restores the backup when the runtime
 *      throws while loading and then runs the restored one in-process, and
 *      restores before loading after MAX_BOOT_ATTEMPTS unconfirmed boots. A
 *      load failure with no upgrade in flight exits non-zero, as before.
 *   3. The bootstrap is outside the upgrade: not in RUNTIME_JS (the signed
 *      manifest), refused by the updater if a manifest names it, served for
 *      download, and what every source-built installer's service runs.
 */
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, copyFileSync } from "fs";
import * as nodeFs from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { spawnSync } from "child_process";
import { createHash, generateKeyPairSync, sign } from "crypto";
import { gunzipSync } from "zlib";
import { RUNTIME_JS, INSTALLED_JS, BOOTSTRAP_JS, RUNTIME_POLICIES, generateInstaller, type InstallerOs } from "../server/agentInstaller";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const update = require("../agent/exsiem-selfupdate.js");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = mkdtempSync(join(tmpdir(), "exsiem-agents-upgrade-"));

function signedManifest(names: string[], content: string) {
  const digest = createHash("sha256").update(content).digest("hex");
  const manifest: any = { version: "2.0.0", files: names.map((name) => ({ name, sha256: digest })) };
  const pair = generateKeyPairSync("ed25519");
  const pin = pair.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  manifest.signatureEd25519 = sign(null, Buffer.from(update.canonicalManifest(manifest.version, manifest.files)), pair.privateKey).toString("base64");
  return { manifest, pin };
}

/** fs whose rename/write of any path in `blocked` throws EACCES (the assessor's probe). */
function failingFs(blocked: Set<string>) {
  const boom = () => { throw Object.assign(new Error("injected destination failure"), { code: "EACCES" }); };
  return new Proxy(nodeFs as any, {
    get(target, key) {
      if (key === "renameSync") return (a: string, b: string) => (blocked.has(a) || blocked.has(b) ? boom() : nodeFs.renameSync(a, b));
      if (key === "writeFileSync") return (a: any, ...rest: any[]) => (blocked.has(a) ? boom() : (nodeFs.writeFileSync as any)(a, ...rest));
      return target[key];
    },
  });
}

async function swapCase(name: string) {
  const base = join(T, name);
  const install = join(base, "install");
  mkdirSync(install, { recursive: true });
  for (const f of ["a.js", "b.js"]) writeFileSync(join(install, f), "// old\n");
  const next = "// new\n";
  const { manifest, pin } = signedManifest(["a.js", "b.js"], next);
  const blocked = new Set<string>([join(install, "b.js")]);
  const events: any[] = [];
  let restarts = 0;
  const marker = join(base, "marker");
  const fsx = failingFs(blocked);
  const u = update.createSelfUpdate({
    fs: fsx, currentVersion: "1.0.0", installDir: install, stagingDir: join(base, "stage"), backupDir: join(base, "backup"), markerPath: marker,
    enabled: true, serverSigningKey: pin, fetchManifest: async () => manifest,
    downloadFile: async (_: string, dest: string) => writeFileSync(dest, next),
    restart: () => { restarts++; }, emit: (e: any) => events.push(e),
  });
  const result = await u.check();
  return { result, install, marker, events, restarts, base };
}

try {
  console.log("\n1. AGT-06: a swap that fails part-way is restored at once");
  {
    const c = await swapCase("swap");
    ok(c.result.status === "error" && c.result.restored === true, `check() reports the failure and the restore (${JSON.stringify(c.result)})`);
    ok(readFileSync(join(c.install, "a.js"), "utf8") === "// old\n", "the file swapped before the failure is the OLD one again");
    ok(readFileSync(join(c.install, "b.js"), "utf8") === "// old\n", "the file that failed is untouched");
    ok(!existsSync(c.marker), "the marker is cleared: nothing is left half-applied for a later boot to find");
    ok(c.restarts === 0, "no restart: the running version is consistent and unchanged");
    ok(c.events.some((e) => e.metadata && e.metadata.event === "swap-failed-restored"), "the SIEM is told (event swap-failed-restored)");
  }
  {
    // The restore fails too: once the swap of b.js has failed, the backup of a.js can be neither moved nor read back.
    const base = join(T, "restore-fails");
    const install = join(base, "install");
    mkdirSync(install, { recursive: true });
    for (const f of ["a.js", "b.js"]) writeFileSync(join(install, f), "// old\n");
    const { manifest, pin } = signedManifest(["a.js", "b.js"], "// new\n");
    const bInstall = join(install, "b.js");
    const backupA = join(base, "backup", "a.js");
    let swapFailed = false;
    const boom = () => { throw Object.assign(new Error("injected"), { code: "EACCES" }); };
    const fsx = new Proxy(nodeFs as any, {
      get(target, key) {
        if (key === "renameSync") return (a: string, b: string) => {
          if (a === bInstall || b === bInstall) { swapFailed = true; boom(); }
          if (swapFailed && a === backupA) boom();
          return nodeFs.renameSync(a, b);
        };
        if (key === "writeFileSync") return (p: any, ...r: any[]) => (p === bInstall ? boom() : (nodeFs.writeFileSync as any)(p, ...r));
        if (key === "readFileSync") return (p: any, ...r: any[]) => (swapFailed && p === backupA ? boom() : (nodeFs.readFileSync as any)(p, ...r));
        return target[key];
      },
    });
    const events: any[] = [];
    let restarts = 0;
    const marker = join(base, "marker");
    const u = update.createSelfUpdate({
      fs: fsx, currentVersion: "1.0.0", installDir: install, stagingDir: join(base, "stage"), backupDir: join(base, "backup"), markerPath: marker,
      enabled: true, serverSigningKey: pin, fetchManifest: async () => manifest,
      downloadFile: async (_: string, dest: string) => writeFileSync(dest, "// new\n"),
      restart: () => { restarts++; }, emit: (e: any) => events.push(e),
    });
    const r = await u.check();
    ok(r.status === "error" && r.restored === false, `a restore that fails is reported as such (${JSON.stringify({ status: r.status, restored: r.restored })})`);
    ok(existsSync(marker), "the marker stays ARMED so the bootstrap retries the restore on the next start");
    ok(existsSync(backupA), "the backup is kept for that retry");
    ok(restarts === 1, "a restart is requested so that retry happens now");
    ok(events.some((e) => e.metadata && e.metadata.event === "rollback-failed"), "the SIEM is told (event rollback-failed)");
  }

  console.log("\n2. AGT-07: the bootstrap rolls back a runtime that cannot load");
  const BOOT = join(ROOT, "agent", "exsiem-boot.js");
  function bootFixture(name: string, newRuntime: string, opts: { marker?: boolean; bootAttempts?: number } = {}) {
    const dir = join(T, name);
    mkdirSync(join(dir, "agent-upgrade-backup"), { recursive: true });
    copyFileSync(BOOT, join(dir, "exsiem-boot.js"));
    writeFileSync(join(dir, "exsiem-agent.js"), newRuntime);
    writeFileSync(join(dir, "exsiem-helper.js"), "module.exports = 'new helper';\n");
    writeFileSync(join(dir, "agent-upgrade-backup", "exsiem-agent.js"), "const h = require('./exsiem-helper.js'); require('fs').writeFileSync(require('path').join(process.cwd(), 'ran.txt'), 'old runtime with ' + h);\n");
    writeFileSync(join(dir, "agent-upgrade-backup", "exsiem-helper.js"), "module.exports = 'old helper';\n");
    if (opts.marker !== false) {
      writeFileSync(join(dir, "agent-upgrade.marker"), JSON.stringify({ fromVersion: "1.0.0", toVersion: "2.0.0", files: ["exsiem-agent.js", "exsiem-helper.js"], attempts: 0, ...(opts.bootAttempts ? { bootAttempts: opts.bootAttempts } : {}) }));
    }
    return dir;
  }
  const runBoot = (dir: string) => spawnSync(process.execPath, [join(dir, "exsiem-boot.js")], { cwd: dir, encoding: "utf8", timeout: 15000 });
  const marker = (dir: string) => existsSync(join(dir, "agent-upgrade.marker")) ? JSON.parse(readFileSync(join(dir, "agent-upgrade.marker"), "utf8")) : null;
  {
    const dir = bootFixture("syntax", "const h = require('./exsiem-helper.js');\nthis is not javascript (\n");
    const r = runBoot(dir);
    ok(r.status === 0, `a runtime with a syntax error: the bootstrap exits cleanly after recovering (exit ${r.status}; ${r.stderr.trim().split("\n").pop()})`);
    ok(existsSync(join(dir, "ran.txt")) && readFileSync(join(dir, "ran.txt"), "utf8") === "old runtime with old helper",
      "the RESTORED runtime ran in the same process — with the restored helper, not the cached new one");
    ok(!marker(dir), "the marker is cleared");
    ok(/ROLLED BACK/.test(r.stderr), "and the bootstrap says what it did");
  }
  {
    const dir = bootFixture("missing-dep", "require('./exsiem-not-shipped.js');\n");
    const r = runBoot(dir);
    ok(r.status === 0 && readFileSync(join(dir, "ran.txt"), "utf8").startsWith("old runtime"), "a runtime requiring a file the manifest did not ship is rolled back");
  }
  {
    // Loads fine, never confirms (as if it crashes later): boots are counted before load.
    const dir = bootFixture("never-confirms", "require('fs').writeFileSync(require('path').join(process.cwd(), 'ran.txt'), 'new runtime');\n");
    for (let i = 1; i <= 3; i++) {
      const r = runBoot(dir);
      ok(r.status === 0 && marker(dir)?.bootAttempts === i && readFileSync(join(dir, "ran.txt"), "utf8") === "new runtime", `boot ${i}: counted (bootAttempts=${marker(dir)?.bootAttempts}) before the new runtime loads`);
    }
    const r = runBoot(dir);
    ok(r.status === 0 && !marker(dir) && readFileSync(join(dir, "ran.txt"), "utf8").startsWith("old runtime"), "boot 4: restored BEFORE loading, and the old runtime runs");
  }
  {
    const dir = bootFixture("no-upgrade", "throw new Error('broken for its own reasons');\n", { marker: false });
    const r = runBoot(dir);
    ok(r.status === 1 && /broken for its own reasons/.test(r.stderr), "no upgrade in flight: the load failure exits non-zero with its own error, nothing restored");
    ok(readFileSync(join(dir, "exsiem-agent.js"), "utf8").includes("broken for its own reasons"), "and nothing was touched");
  }

  console.log("\n3. the bootstrap is outside every upgrade, and is what the services run");
  {
    ok(!RUNTIME_JS.includes(BOOTSTRAP_JS) && INSTALLED_JS.includes(BOOTSTRAP_JS) && BOOTSTRAP_JS === "exsiem-boot.js", "not in RUNTIME_JS (the signed manifest), in INSTALLED_JS (what installers fetch)");
    const { manifest, pin } = signedManifest(["exsiem-boot.js"], "// replaced bootstrap\n");
    const base = join(T, "refuse");
    mkdirSync(join(base, "install"), { recursive: true });
    const u = update.createSelfUpdate({
      currentVersion: "1.0.0", installDir: join(base, "install"), stagingDir: join(base, "stage"), backupDir: join(base, "backup"), markerPath: join(base, "marker"),
      enabled: true, serverSigningKey: pin, fetchManifest: async () => manifest, downloadFile: async (_: string, d: string) => writeFileSync(d, "// replaced bootstrap\n"),
    });
    const r = await u.check({ dryRun: true });
    ok(r.status === "verify-failed" && r.reason === "bad-entry", `a signed manifest naming exsiem-boot.js is refused (${r.status}/${r.reason})`);
    ok(!existsSync(join(base, "install", "exsiem-boot.js")), "and nothing was written");

    const routes = readFileSync(join(ROOT, "server/routes.ts"), "utf8");
    ok(/AGENT_DOWNLOADABLES = new Set<string>\(\[[\s\S]{0,200}\.\.\.INSTALLED_JS/.test(routes), "the download allow-list serves the bootstrap");
    ok((routes.match(/\[\.\.\.INSTALLED_JS, \.\.\.RUNTIME_POLICIES\]/g) || []).length >= 2, "both .deb builders embed it");

    const runtimeFiles = [...INSTALLED_JS, ...RUNTIME_POLICIES].map((name) => ({ name, content: readFileSync(join(ROOT, "agent", name)) }));
    const OPTS = { agentName: "boot-probe", apiKey: "exs_testonlykey_notasecret", baseUrl: "https://siem.test" };
    const expect: Array<[InstallerOs, RegExp]> = [
      ["linux", /ExecStart=\$NODE_BIN \$INSTALL_DIR\/exsiem-boot\.js/],
      ["macos", /<string>\$INSTALL_DIR\/exsiem-boot\.js<\/string>/],
      ["windows-ps1", /New-ScheduledTaskAction -Execute \$nodePath -Argument "\$InstallDir\\exsiem-boot\.js"/],
      ["docker", /&& node exsiem-boot\.js"/],
    ];
    for (const [os, re] of expect) {
      const body = generateInstaller(os, OPTS, runtimeFiles as any).body.toString("utf8");
      ok(re.test(body), `${os}: the service runs exsiem-boot.js`);
      ok(body.includes("exsiem-boot.js") && !/(ExecStart=|<string>|-Argument |&& node )[^\n]*exsiem-agent\.js/.test(body), `${os}: and never the runtime directly`);
    }
    // A .deb is an ar archive of gzipped tars; tar keeps member contents verbatim, so the
    // unpacked control + data streams can be searched directly.
    const deb = generateInstaller("debian", OPTS, runtimeFiles as any).body;
    const members: Buffer[] = [];
    for (let at = 8; at + 60 <= deb.length;) {
      const size = parseInt(deb.subarray(at + 48, at + 58).toString("ascii").trim(), 10);
      const name = deb.subarray(at, at + 16).toString("ascii").trim();
      const body = deb.subarray(at + 60, at + 60 + size);
      members.push(name.endsWith(".gz") || name.endsWith(".gz/") ? gunzipSync(body) : body);
      at += 60 + size + (size % 2);
    }
    const unpacked = Buffer.concat(members);
    ok(unpacked.includes(Buffer.from("ExecStart=/usr/bin/node /opt/exsiem-agent/exsiem-boot.js")), "debian: the unit runs exsiem-boot.js");
    ok(unpacked.includes(readFileSync(BOOT)), "debian: and the package carries it");
    const msi = readFileSync(join(ROOT, "packaging/msi/msi-configure.js"), "utf8");
    ok(/EXSIEM_PS_ARG: fs\.existsSync\(path\.join\(installDir, "exsiem-boot\.js"\)\)/.test(msi), "the MSI's task runs the bootstrap when the MSI ships it");
    // ...and the MSI build actually ships it: an uncommented Copy-Item into
    // staging/ (msi-configure.js only falls back to the runtime when it is absent).
    const msiWf = readFileSync(join(ROOT, ".github/workflows/agent-msi.yml"), "utf8")
      .split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
    ok(/Copy-Item\s+"agent\/exsiem-boot\.js"\s+"staging\/"/.test(msiWf), "the MSI build stages agent/exsiem-boot.js");
    ok(/Test-Path\s+"agent\/exsiem-boot\.js"\)\)\s*\{\s*throw/.test(msiWf), "and fails the build when it is missing");
  }
} finally {
  rmSync(T, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
