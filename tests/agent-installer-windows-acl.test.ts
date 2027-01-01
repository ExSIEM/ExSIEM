/**
 * Windows agent installer: the install dir must be locked down BEFORE anything
 * is written into it.
 *
 * `buildWindowsPs1` installs to `C:\ExSIEM-Agent` and registers a scheduled task
 * that runs `node.exe C:\ExSIEM-Agent\exsiem-agent.js` as **SYSTEM** at startup —
 * but it called no `icacls` and no `Set-Acl` anywhere. A directory created
 * directly under `C:\` inherits the drive-root DACL, which grants
 * `BUILTIN\Users:(OI)(CI)(RX)` **and** `BUILTIN\Users:(CI)(AD)` (create-folders),
 * with `CREATOR OWNER:(OI)(CI)(IO)(F)` inherited on top.
 *
 * So a STANDARD USER can create `C:\ExSIEM-Agent` before an admin ever runs the
 * installer, becoming CREATOR OWNER with inherited Full Control. The elevated
 * installer then populates that user-owned folder and points a SYSTEM scheduled
 * task at it. The attacker overwrites `exsiem-agent.js` — or `node\node.exe`,
 * which `Ensure-Node` adopts with no verification whenever it already exists
 * (`if (Test-Path $localNode) { return $localNode }`) — and gets SYSTEM.
 *
 * Even without the pre-creation trick, the inherited `Users:(OI)(CI)(RX)` left
 * `agent-config.json` — which holds the enrollment `apiKey` — readable by every
 * local user. The asymmetry is the proof this file is meant to be secret: the
 * Linux, macOS and .deb generators all `chmod 600` that exact same file. Only
 * the Windows path had no equivalent.
 *
 * Asserts on the ACTUAL generated PowerShell, including ORDERING — a hardening
 * step that runs after the first write is not a hardening step.
 *
 * SINCE 2.1339.0 it also covers the SINGLE-EXECUTABLE installer, which had
 * none of these controls while taking EXSIEM_INSTALL_DIR and registering what
 * it put there as a SYSTEM task. The pure half of that fix — the directory
 * policy, and a path that can no longer become PowerShell — is in
 * tests/windows-installer-boundary.test.ts; the last section here is the half
 * only Windows can answer, and it runs on the windows lane of
 * .github/workflows/platform-gates.yml: a real junction, a real low-privilege
 * owner, a real DACL read back with icacls, the ACL on the file the task
 * actually launches, and a real task registered from a directory whose name
 * carries an apostrophe.
 *
 * Usage: npx tsx tests/agent-installer-windows-acl.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { generateInstaller } = await import("../server/agentInstaller");

const opts = { agentName: "win-host-01", apiKey: "ak_secret_enrollment_key", baseUrl: "https://siem.example" } as any;
const ps1 = generateInstaller("windows-ps1", opts, []).body.toString();

console.log("\n=== the install dir is secured, with an explicit inheritance-free DACL ===");
ok(/function Initialize-SecureInstallDir\(\$path\)/.test(ps1),
  "Initialize-SecureInstallDir is defined");
ok(/^Initialize-SecureInstallDir \$InstallDir$/m.test(ps1),
  "…and is actually called on $InstallDir");
ok(/icacls \$path \/inheritance:r/.test(ps1),
  "icacls breaks inheritance (/inheritance:r) — the drive-root DACL is what grants Users");
ok(/\/grant:r/.test(ps1),
  "/grant:r REPLACES the existing grants rather than adding to them");

console.log("\n=== the DACL names well-known SIDs, not localized account names ===");
ok(/\$sysSid\s*=\s*"S-1-5-18"/.test(ps1), "SYSTEM is referenced by SID S-1-5-18");
ok(/\$adminSid\s*=\s*"S-1-5-32-544"/.test(ps1), "Administrators is referenced by SID S-1-5-32-544");
// The account running the installer gets an explicit ACE of its own when it
// creates the directory (materialised from CREATOR OWNER), and /inheritance:r
// leaves it: the first Windows lane run read a third principal back. The
// installer strips its own SID, unless it is SYSTEM or the Administrators group.
const stripAt = ps1.indexOf('icacls $path /remove:g ("*" + $installerSid)');
ok(stripAt > ps1.indexOf("icacls $path /inheritance:r") && /\$installerSid -ne \$sysSid -and \$installerSid -ne \$adminSid/.test(ps1),
  "after the grants the installer removes its own SID from the directory DACL, never SYSTEM or Administrators");
ok(/\("\*" \+ \$sysSid \+ ":\(OI\)\(CI\)F"\)/.test(ps1) && /\("\*" \+ \$adminSid \+ ":\(OI\)\(CI\)F"\)/.test(ps1),
  "both grants use the icacls *SID form (works on non-English Windows)");
ok(!/grant[^\n]*"(BUILTIN\\\\)?Administrators:/.test(ps1) && !/grant[^\n]*"SYSTEM:/.test(ps1),
  "no grant uses a localized account NAME (would silently fail on a non-English install)");

console.log("\n=== nobody but SYSTEM and Administrators is granted anything ===");
const grants = ps1.match(/\/grant:r([^\n]*)/g) || [];
ok(grants.length === 1, `exactly one grant statement (found ${grants.length})`);
ok(!/Users|Everyone|Authenticated|INTERACTIVE|S-1-1-0|S-1-5-11|S-1-5-32-545/.test(grants.join("")),
  "the grant does not mention Users / Everyone / Authenticated Users / INTERACTIVE");

console.log("\n=== a pre-created, unprivileged-owned directory is REFUSED ===");
ok(/\(Get-Acl \$path\)\.Owner/.test(ps1), "the existing directory's owner is read");
ok(/Translate\(\[System\.Security\.Principal\.SecurityIdentifier\]\)/.test(ps1),
  "the owner is translated to a SID before comparison (names are localized/spoofable)");
ok(/throw "\$path already exists and is owned by/.test(ps1),
  "an untrusted owner THROWS — the installer refuses to adopt the directory");
ok(/WindowsIdentity\]::GetCurrent\(\)\)\.User\.Value/.test(ps1),
  "the elevated operator's own SID is trusted, so a normal re-run/upgrade is not blocked");
ok(/Get-LocalGroupMember -SID \$adminSid/.test(ps1),
  "any member of the local Administrators group is trusted too (avoids false positives)");
ok(/\$LASTEXITCODE -ne 0[\s\S]{0,60}throw "Failed to secure/.test(ps1),
  "an icacls failure is fatal — the installer never proceeds with an unsecured directory");

console.log("\n=== a junction is refused, and the DACL is READ BACK, not merely applied ===");
// The two gaps the 2.1339.0 audit's H-02 exposed in this routine's neighbours,
// closed here as well: C:\ExSIEM-Agent sits directly under the drive root, and
// the same inherited Users:(CI)(AD) that lets a standard user pre-create it as
// a DIRECTORY lets them create it as a JUNCTION — which needs no ownership of
// the target at all. And an icacls that exits 0 having left a Users ACE behind
// is indistinguishable from one that worked unless somebody looks.
{
  const iReparse = ps1.indexOf("is a reparse point");
  const iOwner = ps1.indexOf("$owner = (Get-Acl $path).Owner");
  const iNew = ps1.indexOf("New-Item -ItemType Directory -Force -Path $path");
  const iGrant = ps1.indexOf("icacls $path /inheritance:r");
  const iRead = ps1.indexOf("$aces = @(& icacls $path");
  ok(iReparse > 0, "a reparse point on the way to the install directory is refused");
  ok(/System\.IO\.FileAttributes\]::ReparsePoint/.test(ps1),
    "…by the ReparsePoint attribute, which covers a junction as well as a symbolic link");
  ok(/Split-Path -Parent \$probe/.test(ps1),
    "…walking every PARENT, because a junction above the leaf redirects the whole subtree");
  ok(iReparse > 0 && iOwner > iReparse && iNew > iReparse,
    `…before the owner is read and before the directory is created (${iReparse}, ${iOwner}, ${iNew})`);
  ok(iRead > 0 && iRead > iGrant, `the DACL is read back AFTER it is applied (${iGrant}, ${iRead})`);
  ok(/reported no access-control entries at all after hardening/.test(ps1),
    "…an empty read-back is fatal, not 'nothing to object to'");
  ok(/is still accessible to[\s\S]{0,140}after hardening/.test(ps1),
    "…a surviving Users / Everyone ACE is fatal");
  ok(/still carries an INHERITED entry/.test(ps1),
    "…and so is an inherited one: icacls returning 0 is not the same as /inheritance:r having taken");
  ok(/StartsWith\(\$path, \[System\.StringComparison\]::OrdinalIgnoreCase\)/.test(ps1),
    "…with the path icacls prefixes stripped first, or a directory under C:\\Users would fail its own correct DACL");
}

console.log("\n=== ORDERING: hardening precedes every write into the install dir ===");
const iHarden = ps1.indexOf("\nInitialize-SecureInstallDir $InstallDir");
ok(iHarden > 0, "located the hardening call");
const writes: Array<[string, number]> = [
  ["$nodePath = Ensure-Node", ps1.indexOf("$nodePath = Ensure-Node")],
  ["New-Item … sca-policies", ps1.indexOf('New-Item -ItemType Directory -Force -Path "$InstallDir\\sca-policies"')],
  ["Invoke-WebRequest -OutFile into $InstallDir", ps1.indexOf('-OutFile "$InstallDir\\$f"')],
  // Written BOM-less via [IO.File]::WriteAllText (Windows PowerShell 5.1's
  // Set-Content -Encoding UTF8 emitted a BOM the agent's JSON.parse refused).
  ["WriteAllText agent-config.json", ps1.indexOf('[System.IO.File]::WriteAllText("$InstallDir\\agent-config.json"')],
  ["Register-ScheduledTask", ps1.indexOf("Register-ScheduledTask")],
];
for (const [label, idx] of writes) {
  ok(idx > 0, `located: ${label}`);
  ok(idx > iHarden, `hardening runs BEFORE ${label}`);
}

console.log("\n=== cross-OS parity: the config file holding the apiKey is protected everywhere ===");
const linux = generateInstaller("linux", opts, []).body.toString();
const macos = generateInstaller("macos", opts, []).body.toString();
// Written aside as $CONFIG_NEW, 0600 from its first byte, then renamed into place.
ok(/\( umask 077; : > "\$CONFIG_NEW" \)[\s\S]*?chmod 600 "\$CONFIG_NEW"[\s\S]*?mv -f "\$CONFIG_NEW" "\$INSTALL_DIR\/agent-config\.json"/.test(linux),
  "linux still chmod 600s agent-config.json (unchanged)");
ok(/\( umask 077; : > "\$CONFIG_NEW" \)[\s\S]*?chmod 600 "\$CONFIG_NEW"[\s\S]*?mv -f "\$CONFIG_NEW" "\$INSTALL_DIR\/agent-config\.json"/.test(macos),
  "macos still chmod 600s agent-config.json (unchanged)");
ok(ps1.includes(opts.apiKey), "the Windows script does embed the apiKey (so its ACL is what protects it)");
ok(/Inherits the SYSTEM\+Administrators-only DACL/.test(ps1),
  "the Windows config write documents that it relies on the directory DACL for the same protection");

console.log("\n=== the other generators are untouched ===");
for (const os of ["linux", "macos", "docker", "debian"] as const) {
  const out = generateInstaller(os, opts, []);
  ok(out.body.length > 0 && !out.body.toString().includes("Initialize-SecureInstallDir"),
    `${os} installer still generates and gained no Windows-only code`);
}

console.log("\n=== the DACL, applied to a real directory and read back with icacls (Windows lane) ===");
{
  // Everything above reads the script. This runs the function the script
  // defines, exactly as generated, against a directory on a real Windows
  // filesystem, and asks icacls what it left behind — on the windows lane of
  // .github/workflows/platform-gates.yml, where icacls exists.
  const { onlyOn, powershell, icaclsEntries, onlySystemAndAdministrators } = await import("./_platform");
  if (onlyOn("win32", "Initialize-SecureInstallDir applied to a real directory")) {
    const { existsSync, rmSync, writeFileSync } = await import("fs");
    const { tmpdir } = await import("os");
    const { join } = await import("path");

    // The function as written, brace-balanced out of the generated script.
    const start = ps1.indexOf("function Initialize-SecureInstallDir");
    let depth = 0, end = -1;
    for (let i = ps1.indexOf("{", start); start >= 0 && i < ps1.length; i++) {
      if (ps1[i] === "{") depth++;
      else if (ps1[i] === "}" && --depth === 0) { end = i + 1; break; }
    }
    const fn = start >= 0 && end > start ? ps1.slice(start, end) : "";
    ok(fn.length > 0, "the function was extracted from the generated script as written");

    const dir = join(tmpdir(), `exsiem-acl-gate-${process.pid}`);
    rmSync(dir, { recursive: true, force: true });
    const first = powershell(`${fn}\nInitialize-SecureInstallDir '${dir}'\n"secured"`);
    ok(first.ok && /secured/.test(first.out),
      `Initialize-SecureInstallDir creates and secures a fresh directory — ${first.ok ? "ok" : (first.err || first.out).split("\n")[0]}`);
    const aces = existsSync(dir) ? icaclsEntries(dir) : [];
    ok(aces.length === 2, `icacls shows exactly two ACEs (${aces.join(" | ") || "none"})`);
    ok(onlySystemAndAdministrators(aces), "…SYSTEM and Administrators, nobody else");
    ok(aces.every((a) => /\(OI\)\(CI\)/.test(a) && /\(F\)$/.test(a)),
      "…full control, inherited by everything created inside");
    ok(!aces.some((a) => /\(I\)/.test(a)), "…and none inherited from the drive root: /inheritance:r really cut them");

    const again = powershell(`${fn}\nInitialize-SecureInstallDir '${dir}'\n"again"`);
    ok(again.ok && /again/.test(again.out),
      `a re-run over the directory it created is accepted — the elevated operator owns it (${again.ok ? "ok" : (again.err || again.out).split("\n")[0]})`);

    const cfg = join(dir, "agent-config.json");
    let wrote = false;
    try { writeFileSync(cfg, "{}"); wrote = true; }
    catch (e) { ok(false, `this process, an administrator, can write into the secured directory — ${(e as Error).message}`); }
    if (wrote) {
      const fileAces = icaclsEntries(cfg);
      ok(onlySystemAndAdministrators(fileAces),
        `a config written inside is readable by SYSTEM and Administrators only (${fileAces.join(" | ")})`);
    }
    try { rmSync(dir, { recursive: true, force: true }); } catch { console.log(`  note: could not remove ${dir}`); }
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// The SINGLE-EXECUTABLE installer's boundary, on a real Windows filesystem.
//
// The rules above are the PowerShell installer's, and they had been in place
// for a release while agent/exsiem-agent-sea.js — which takes EXSIEM_INSTALL_DIR
// and registers what it puts there as a SYSTEM task — applied none of them.
// tests/windows-installer-boundary.test.ts pins the pure half of the fix (the
// policy, and a path that can no longer become PowerShell). This is the half
// only Windows can answer: a real junction, a real owner, a real DACL read back
// with icacls, and a real scheduled task registered from a directory whose name
// carries an apostrophe.
// ─────────────────────────────────────────────────────────────────────────────
console.log("\n=== the executable installer's install directory, on a real Windows filesystem (Windows lane) ===");
{
  const { onlyOn, powershell, icaclsEntries, onlySystemAndAdministrators } = await import("./_platform");
  if (onlyOn("win32", "the SEA installer's junction / owner / DACL / apostrophe checks")) {
    const { createRequire } = await import("module");
    const { execFileSync } = await import("child_process");
    const { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync } = await import("fs");
    const { tmpdir } = await import("os");
    const { join } = await import("path");

    const req = createRequire(import.meta.url);
    const sea = req(join(import.meta.dirname, "..", "agent", "exsiem-agent-sea.js"));
    const work = mkdtempSync(join(tmpdir(), "exsiem-sea-boundary-"));
    const SYS32 = join(String(process.env.SystemRoot || "C:\\Windows"), "System32");

    /** The production transport, driven straight: a constant script, data in the environment. */
    const runPs = (script: string, data: Record<string, string>) => {
      try {
        return { ok: true, out: String(execFileSync("powershell.exe", sea.powerShellArgs(script),
          { encoding: "utf8", windowsHide: true, env: { ...process.env, ...data } }) ?? "").trim(), err: "" };
      } catch (e) {
        const x = e as { stdout?: string; stderr?: string; message?: string };
        return { ok: false, out: String(x.stdout ?? "").trim(), err: String(x.stderr || x.message || "").trim() };
      }
    };
    const threwFrom = (fn: () => unknown): string => {
      try { fn(); return ""; } catch (e) { return String((e as Error).message); }
    };

    try {
      // ── the policy, against this host's real environment ─────────────────
      // A temporary directory is not Program Files, and the installer must say
      // so unless the documented hatch is set. Everything below then sets it,
      // which is the only reason these cases can use a temp directory at all.
      const tmpTarget = join(work, "installed");
      const refused = threwFrom(() => sea.installDirFor({
        ...process.env, EXSIEM_INSTALL_DIR: tmpTarget, EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "",
      }));
      ok(/not inside a protected Program Files/.test(refused),
        `a temp directory is refused on this real host without the hatch — ${refused.split("\n")[0] || "IT WAS ACCEPTED"}`);
      ok(sea.installDirFor({ ...process.env, EXSIEM_INSTALL_DIR: tmpTarget, EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "1" }) === tmpTarget,
        "…and accepted, canonicalised, with EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR=1");
      const pf = String(process.env.ProgramFiles || "");
      ok(pf.length > 0 && sea.installDirFor({ ...process.env, EXSIEM_INSTALL_DIR: join(pf, "ExSIEM Agent") }) === join(pf, "ExSIEM Agent"),
        `…while this host's own ${pf}\\ExSIEM Agent needs no hatch`);

      // ── a fresh directory: created, hardened, and READ BACK ──────────────
      const fresh = join(work, "fresh install");
      const entries = sea.prepareInstallDir(fresh) as string[];
      ok(existsSync(fresh), "prepareInstallDir creates the directory when it is not there");
      ok(entries.length === 2, `…and reads exactly two ACEs back with icacls (${entries.join(" | ") || "none"})`);
      ok(onlySystemAndAdministrators(entries), "…SYSTEM and Administrators, nobody else");
      ok(entries.every((a) => /\(OI\)\(CI\)/.test(a)),
        "…(OI)(CI), so everything created inside inherits them — the executable the task launches above all");
      ok(!entries.some((a) => /\(I\)/.test(a)), "…and none inherited: /inheritance:r really cut the parent's DACL");
      ok(JSON.stringify(icaclsEntries(fresh)) === JSON.stringify(entries),
        "…the ACEs it reported are the ones icacls prints, not a claim about what it applied");

      // THE FILE THE SYSTEM TASK LAUNCHES. This is the object the whole
      // exercise is about: a user-writable ExSIEMAgent.exe under a SYSTEM task
      // is SYSTEM for whoever can replace it.
      const launched = join(fresh, "ExSIEMAgent.exe");
      copyFileSync(join(SYS32, "whoami.exe"), launched);
      const launchedAces = icaclsEntries(launched);
      ok(onlySystemAndAdministrators(launchedAces),
        `the task-launched executable inherits SYSTEM+Administrators only (${launchedAces.join(" | ")})`);
      ok(!launchedAces.some((a) => /Users|Everyone|Authenticated/i.test(a)),
        "…with no Users, Everyone or Authenticated Users entry to replace it through");

      const again = sea.prepareInstallDir(fresh) as string[];
      ok(onlySystemAndAdministrators(again),
        "a re-run over its own directory is accepted — an upgrade must not be blocked by the check that protects the first install");

      // ── a directory a LOW-PRIVILEGE account got to first ─────────────────
      // Ownership is handed to BUILTIN\Users, which is what an unprivileged
      // pre-creation under a Users-writable parent leaves behind. The real
      // Get-Acl / Translate path has to read that back and refuse.
      const squatted = join(work, "squatted");
      mkdirSync(squatted, { recursive: true });
      let setOwner = true;
      try { execFileSync("icacls.exe", [squatted, "/setowner", "*S-1-5-32-545"], { stdio: "ignore", windowsHide: true }); }
      catch { setOwner = false; }
      ok(setOwner, "icacls /setowner handed the directory to BUILTIN\\Users (this process can take ownership)");
      if (setOwner) {
        const seen = runPs(sea.PS_INSPECT_DIR, { EXSIEM_PS_DIR: squatted });
        ok(seen.ok && /owner=S-1-5-32-545/.test(seen.out),
          `the production inspect script reads the real owner SID back — ${seen.ok ? seen.out : seen.err}`);
        const verdict = sea.installDirOwnerVerdict(seen.out);
        ok(!verdict.ok && /not SYSTEM, an administrator, or you/.test(String(verdict.reason)),
          `…and the trust rule refuses it — ${String(verdict.reason).slice(0, 100)}`);
        const threw = threwFrom(() => sea.prepareInstallDir(squatted));
        ok(/already exists and/.test(threw) && /not SYSTEM, an administrator, or you/.test(threw),
          `…and prepareInstallDir refuses to adopt it, before any write — ${threw.split("\n")[0] || "IT DID NOT THROW"}`);
        ok(!existsSync(join(squatted, "agent-config.json")), "…leaving nothing behind in it");
      }

      // ── a JUNCTION, the redirection that needs no ownership at all ───────
      const realTarget = join(work, "junction target");
      mkdirSync(realTarget, { recursive: true });
      const link = join(work, "linked");
      const madeLink = runPs(
        "New-Item -ItemType Junction -Path $env:EXSIEM_T_LINK -Target $env:EXSIEM_T_TARGET | Out-Null; 'linked'",
        { EXSIEM_T_LINK: link, EXSIEM_T_TARGET: realTarget });
      ok(madeLink.ok && /linked/.test(madeLink.out), `a real junction was created — ${madeLink.ok ? "ok" : madeLink.err}`);
      if (madeLink.ok) {
        ok(String(sea.reparsePointOn(link)).toLowerCase().includes(link.toLowerCase()),
          "reparsePointOn finds the junction itself");
        const threw = threwFrom(() => sea.prepareInstallDir(link));
        ok(/reparse point/.test(threw), `…and the install is refused — ${threw.split("\n")[0] || "IT DID NOT THROW"}`);

        // …and one ABOVE the install directory, the shape that actually
        // redirects a fixed install path.
        const below = join(link, "ExSIEM Agent");
        ok(String(sea.reparsePointOn(below)).toLowerCase().includes(link.toLowerCase()),
          "a junction on a PARENT is found too — it redirects the whole subtree");
        const threw2 = threwFrom(() => sea.prepareInstallDir(below));
        ok(/reparse point/.test(threw2), `…and that install is refused as well — ${threw2.split("\n")[0] || "IT DID NOT THROW"}`);
        ok(!existsSync(join(realTarget, "ExSIEM Agent")), "…having created nothing inside the junction's target");
      }

      // ── an APOSTROPHE in the install directory, through the REAL registration ──
      // The audit's own path shape, using only characters Windows allows in a
      // directory NAME (a colon is not one, so the payload writes a RELATIVE
      // marker file). Under the template this replaced, registering the task
      // would have created that file.
      const marker = "exsiem-injection-marker.txt";
      const hostile = join(work, `ExSIEM'; New-Item -Path ${marker} -ItemType File -Force; #`);
      sea.prepareInstallDir(hostile);
      copyFileSync(join(SYS32, "whoami.exe"), join(hostile, "ExSIEMAgent.exe"));
      const regError = threwFrom(() => sea.registerTask(hostile));
      ok(regError === "", `the task registers from a directory whose name contains an apostrophe — ${regError.split("\n")[0] || "registered"}`);
      const task = powershell("$t = Get-ScheduledTask -TaskName 'ExSIEM Agent' -ErrorAction Stop; " +
        "\"$($t.Actions[0].Execute)|$($t.Actions[0].WorkingDirectory)|$($t.Actions[0].Arguments)\"");
      const [exec, wd, args] = String(task.out).split("|");
      ok(exec === join(hostile, "ExSIEMAgent.exe"),
        `…and Task Scheduler holds the path WHOLE, apostrophe and all (${exec})`);
      ok(wd === hostile, `…including the working directory (${wd})`);
      ok(String(args ?? "").trim() === "--run", `…with --run and nothing appended (${args})`);
      for (const where of [process.cwd(), work, hostile, tmpdir()]) {
        ok(!existsSync(join(where, marker)), `the injected command did NOT run: no ${marker} in ${where}`);
      }
      // Belt and braces: what PowerShell actually received carries no path.
      const plan = sea.registerTaskPlan(hostile);
      ok(plan.script === sea.PS_REGISTER_TASK && !plan.script.includes("New-Item"),
        "…because the program PowerShell received is the module constant, with no part of the path in it");
    } finally {
      try { execFileSync("schtasks.exe", ["/Delete", "/TN", "ExSIEM Agent", "/F"], { stdio: "ignore", windowsHide: true }); }
      catch { /* not registered */ }
      try { rmSync(work, { recursive: true, force: true }); } catch { console.log(`  note: could not remove ${work}`); }
      try { rmSync(join(process.cwd(), "exsiem-injection-marker.txt"), { force: true }); } catch { /* never created */ }
    }
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
