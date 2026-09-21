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
ok(/chmod 600 "\$INSTALL_DIR\/agent-config\.json"/.test(linux),
  "linux still chmod 600s agent-config.json (unchanged)");
ok(/chmod 600 "\$INSTALL_DIR\/agent-config\.json"/.test(macos),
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

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
