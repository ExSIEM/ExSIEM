/** ExSIEM — release regression test. */
/**
 * A Windows agent lists the software of users who are not signed in, read
 * from a COPY of their hive — never the live file.
 *
 * ef645fcd made the agent read the per-user uninstall keys of every LOADED
 * user hive (Registry::HKEY_USERS\*\…\Uninstall): the Chrome, Zoom, Slack or
 * VS Code a user installed for themselves. A user who is signed out has no
 * hive loaded — it is C:\Users\<name>\NTUSER.DAT, on disk — so their software
 * was not listed. Worse, it was listed while they were signed in and then not
 * listed once they signed out, in a list called whole, so its findings were
 * resolved as if the software had been uninstalled.
 *
 * Loading the live NTUSER.DAT with `reg load` is what some inventory tools do,
 * and a user who signs in while it is loaded can get a temporary profile. The
 * agent instead (WINDOWS_PROFILE_HIVES_SCRIPT, agent/exsiem-inventory.js), for
 * each profile in ProfileList whose SID is not loaded: copies NTUSER.DAT (and
 * its .LOG1/.LOG2) into a private directory, loads the COPY as
 * HKU\ExSIEM_<sid>, reads its Uninstall key, unloads it after [gc]::Collect(),
 * and deletes the copy — each step in try/finally, inside a time limit. The
 * list is whole only when every such profile was read (or has no hive file);
 * a profile that could not be copied, loaded or read, or was not reached in
 * time, makes it partial, so its earlier-listed software keeps its findings.
 *
 * Proven here:
 *   1. the script RUN in PowerShell with every command it uses stood in by a
 *      PowerShell function (functions take precedence over cmdlets and over
 *      reg.exe/icacls.exe), recording what it did;
 *   2. the agent's Windows branch through the real collector with a stand-in
 *      powershell.exe on PATH: merged, and whole or partial by the rule above;
 *   3. a signed-out user's program keeps its finding across sign-out, a failed
 *      read, and resolves only when a whole read shows it gone;
 *   4. docs and CI.
 * Not exercised: a real Windows registry, reg.exe, icacls.exe or Windows
 * PowerShell 5.1 — the script ran in PowerShell 7.4.6 on Linux against
 * stand-ins.
 *
 * Run: npx tsx tests/windows-agents-list-software-of-users-who-are-signed-out.test.ts
 *      (section 1 needs PowerShell: pwsh, powershell, or PWSH=<path>)
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.NVD_STORE_ENABLED = "false";
delete process.env.NVD_MATCHING_ENABLED;
delete process.env.EXSIEM_OFFLINE;

import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync, mkdtempSync, writeFileSync, chmodSync, rmSync, existsSync } from "fs";
import { tmpdir } from "os";
import { execFileSync } from "child_process";
import { createRequire } from "module";
import { runSoftwareScan, type VulnFindingStore } from "../server/vulnScanner";
import { clearNvdCache, type NvdFetchLike } from "../server/nvdFeed";
import { clearVulnerabilityAlertCache } from "../server/vulnerabilityAlerts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const require = createRequire(import.meta.url);
const inv = require(join(ROOT, "agent/exsiem-inventory.js"));
const IN_CI = !!process.env.CI;

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function notVerified(what: string) {
  if (IN_CI) ok(false, `${what} — CI must provide the tool; a missing tool is a broken job, not a pass`);
  else console.log(`  NOT VERIFIED: ${what}`);
}

const script: string = inv.WINDOWS_PROFILE_HIVES_SCRIPT;
const ALICE = "S-1-5-21-1111-2222-3333-1001", BOB = "S-1-5-21-1111-2222-3333-1002", CAROL = "S-1-5-21-1111-2222-3333-1003",
  DAVE = "S-1-5-21-1111-2222-3333-1004", ERIN = "S-1-5-21-1111-2222-3333-1005", FRANK = "S-1-5-21-1111-2222-3333-1006",
  GINA = "S-1-5-21-1111-2222-3333-1007", HENRY = "S-1-12-1-1234567890-1234567890-1234567890-1234567890";

// ───────────────────────── 1. the script, run in PowerShell
console.log("\n1. the signed-out-profile script, run in PowerShell against stand-ins");
{
  ok(/'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\\*'/.test(script) && /'Registry::HKEY_USERS'/.test(script),
    "it reads ProfileList and what HKEY_USERS has loaded");
  ok(/'\^S-1-\(\?:5-21\|12-1\)-\\d\+-\\d\+-\\d\+-\\d\+\$'/.test(script), "…user profiles only: local and domain (S-1-5-21-…) and Entra ID (S-1-12-1-…) SIDs");
  ok(/\$null = reg load \('HKU\\' \+ \$mount\) \$copy 2>&1/.test(script) && !/reg load[^\n]*\$hive/.test(script) && /\$mount = 'ExSIEM_' \+ \$sid/.test(script),
    "reg load is given the COPY, under a private name (HKU\\ExSIEM_<sid>) — never the live hive");
  ok(/\[gc\]::Collect\(\); \[gc\]::WaitForPendingFinalizers\(\)\n\s*\$null = reg unload \('HKU\\' \+ \$mount\)/.test(script),
    "PowerShell's handles are released ([gc]::Collect()) before each reg unload");
  const limit = Number((script.match(/\$deadline = \(Get-Date\)\.AddSeconds\((\d+)\)/) || [])[1]);
  ok(limit > 0 && limit * 1000 < 60000, `the time is bounded: no profile is started after ${limit} s, inside the agent's 60 s limit on the listing`);
  ok(/^\[Console\]::OutputEncoding = New-Object System\.Text\.UTF8Encoding \$false$/m.test(script), "the output is UTF-8");
  ok(!/\?\?|\?\.|\s\?\s[^:]+\s:\s|-Parallel|\)\s*&&|\)\s*\|\||-AsHashtable/.test(script), "Windows PowerShell 5.1 syntax: no ??, ?., ternary, -Parallel or pipeline chains");
  ok(!/\$home\b/i.test(script), "no assignment to $HOME (read-only in PowerShell)");

  const candidates = [process.env.PWSH, process.platform === "win32" ? "powershell.exe" : null, "pwsh"].filter(Boolean) as string[];
  const shell = candidates.find((c) => { try { execFileSync(c, ["-NoProfile", "-Command", "1"], { stdio: "ignore" }); return true; } catch { return false; } });
  if (!shell) {
    notVerified("the signed-out-profile script in PowerShell (no pwsh/powershell; set PWSH=<path>)");
  } else {
    const errors = execFileSync(shell, ["-NoProfile", "-NonInteractive", "-Command",
      "$t = $null; $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$t, [ref]$e); $e.Count"],
      { input: script, encoding: "utf8" }).trim();
    ok(errors === "0", `the script parses (${errors} parse errors)`);

    // Every command the script uses, stood in by a function that records what
    // it was asked. $global:hku is HKEY_USERS; reg load/unload change it.
    type Opts = { profiles?: string; loaded?: string[]; icaclsFails?: boolean; lateAfter?: number; unloadFailures?: number; leftovers?: boolean };
    const run = (o: Opts = {}) => {
      const loaded = o.loaded ?? [".DEFAULT", "S-1-5-18", BOB, `${BOB}_Classes`];
      const stub = `
$global:calls = New-Object System.Collections.ArrayList
$global:hku = @{}
foreach ($k in @(${loaded.map((k) => `'${k}'`).join(", ")}${o.leftovers ? ", 'ExSIEM_S-1-5-21-9-9-9-500'" : ""})) { $global:hku[$k] = 1 }
$global:unloadFailures = ${o.unloadFailures ?? 0}
$global:dates = 0
$env:SystemDrive = 'C:'
function Log($m) { [void]$global:calls.Add([string]$m) }
function Get-Date { $global:dates++; $t = [datetime]'2024-11-05T12:00:00'; if (${o.lateAfter ?? -1} -ge 0 -and $global:dates -gt ${o.lateAfter ?? 0}) { $t = $t.AddHours(1) }; $t }
function Get-ChildItem { param($Path, $LiteralPath, [switch]$Directory, $Filter)
  if ($Path -eq 'Registry::HKEY_USERS') { foreach ($k in @($global:hku.Keys)) { [pscustomobject]@{ PSChildName = $k } } }
  elseif ($Directory) { Log "list $LiteralPath $Filter"; ${o.leftovers ? "[pscustomobject]@{ FullName = $LiteralPath + 'exsiem-hive-0123abcd' }" : ""} }
}
function Get-ItemProperty { param($Path, $ErrorAction)
  if ($Path -like '*ProfileList*') {
${o.profiles ?? `    [pscustomobject]@{ PSChildName = 'S-1-5-18'; ProfileImagePath = 'C:\\Windows\\system32\\config\\systemprofile' }
    [pscustomobject]@{ PSChildName = '${ALICE}'; ProfileImagePath = 'C:\\Users\\alice' }
    [pscustomobject]@{ PSChildName = '${BOB}'; ProfileImagePath = 'C:\\Users\\bob' }
    [pscustomobject]@{ PSChildName = '${CAROL}'; ProfileImagePath = 'C:\\Users\\carol' }
    [pscustomobject]@{ PSChildName = '${DAVE}'; ProfileImagePath = 'C:\\Users\\dave' }
    [pscustomobject]@{ PSChildName = '${ERIN}'; ProfileImagePath = 'C:\\Users\\erin' }
    [pscustomobject]@{ PSChildName = '${FRANK}'; ProfileImagePath = 'C:\\Users\\frank' }
    [pscustomobject]@{ PSChildName = '${GINA}'; ProfileImagePath = '%SystemDrive%\\Users\\gina' }
    [pscustomobject]@{ PSChildName = '${HENRY}'; ProfileImagePath = 'C:\\Users\\henry' }
    [pscustomobject]@{ PSChildName = 'S-1-5-21-1111-2222-3333-1009.bak'; ProfileImagePath = 'C:\\Users\\old' }`}
  }
  elseif ($Path -like 'Registry::HKEY_USERS\\ExSIEM_${ALICE}\\*') {
    Log "read $Path"
    [pscustomobject]@{ DisplayName = 'Zoom Workplace'; DisplayVersion = '6.2.5 (47909)' }
    [pscustomobject]@{ DisplayName = 'Hidden Helper'; DisplayVersion = '1.0'; SystemComponent = 1 }
  }
  elseif ($Path -like 'Registry::HKEY_USERS\\ExSIEM_${GINA}\\*') { Log "read $Path"; [pscustomobject]@{ DisplayName = 'Résumé Builder'; DisplayVersion = $null } }
  elseif ($Path -like 'Registry::HKEY_USERS\\ExSIEM_${HENRY}\\*') { Log "read $Path"; [pscustomobject]@{ DisplayName = 'Slack'; DisplayVersion = '4.41.105' } }
  elseif ($Path -like 'Registry::HKEY_USERS\\ExSIEM_${ERIN}\\*') { Log "read-fails $Path"; throw 'the hive is corrupt' }
  else { Log "read-other $Path" }
}
function Test-Path { param($LiteralPath, $Path, $PathType)
  $p = [string]$LiteralPath
  if ($p -like 'Registry::HKEY_USERS\\*') {
    $name = $p.Substring('Registry::HKEY_USERS\\'.Length)
    if ($name -like '*\\*') { return $global:hku.ContainsKey($name.Split('\\')[0]) }
    return $global:hku.ContainsKey($name)
  }
  if ($p -like '*\\frank\\*') { return $false }
  if ($p -like '*.LOG1') { return ($p -like '*\\alice\\*') }
  if ($p -like '*.LOG2') { return $false }
  return $true
}
function New-Item { param($ItemType, $Path, [switch]$Force, $ErrorAction) Log "mkdir $Path" }
function Copy-Item { param($LiteralPath, $Destination, [switch]$Force, $ErrorAction)
  if ($LiteralPath -like '*\\carol\\*') { Log "copy-fails $LiteralPath"; throw 'The process cannot access the file because it is being used by another process.' }
  Log "copy $LiteralPath -> $Destination"
}
function Remove-Item { param($LiteralPath, [switch]$Recurse, [switch]$Force) Log "rm $LiteralPath" }
function icacls { Log ("icacls " + ($args -join ' ')); $global:LASTEXITCODE = ${o.icaclsFails ? 5 : 0} }
function reg {
  Log ("reg " + ($args -join ' '))
  $name = ([string]$args[1]).Substring(4)
  if ($args[0] -eq 'load') {
    if ([string]$args[2] -like '*${DAVE}*') { $global:LASTEXITCODE = 1; return 'ERROR: The process cannot access the file because it is being used by another process.' }
    $global:hku[$name] = 1; $global:LASTEXITCODE = 0; return 'The operation completed successfully.'
  }
  if ($args[0] -eq 'unload') {
    if ($name -notlike 'ExSIEM_S-1-5-21-9-9-9-*' -and $global:unloadFailures -gt 0) { $global:unloadFailures--; $global:LASTEXITCODE = 1; return 'ERROR: Access is denied.' }
    $global:hku.Remove($name); $global:LASTEXITCODE = 0; return 'The operation completed successfully.'
  }
}
`;
      const trailer = "\n'<<CALLS>>'\n$global:calls\n'<<HKU>>'\n(@($global:hku.Keys) | Sort-Object) -join ','\n";
      let out: string;
      try { out = execFileSync(shell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", inv.encodePowerShell(stub + script + trailer)], { encoding: "utf8" }); }
      catch (e: any) { out = String(e.stdout ?? ""); }
      const [jsonPart, rest = ""] = out.split("<<CALLS>>");
      const [callsPart, hkuPart = ""] = rest.split("<<HKU>>");
      const result = inv.parseProfileHives(jsonPart.trim());
      return { raw: jsonPart.trim(), result, calls: callsPart.split(/\r?\n/).map((l) => l.trim()).filter(Boolean), hku: hkuPart.trim().split(",").filter(Boolean) };
    };
    const status = (r: any, sid: string) => r.result?.profiles.find((p: any) => p.sid === sid)?.status;
    const callsFor = (r: any, sid: string) => r.calls.filter((c: string) => c.includes(sid));

    const r = run({ leftovers: true });
    const names = (r.result?.packages ?? []).map((p: any) => p.name);
    ok(names.includes("Zoom Workplace") && names.includes("Slack") && names.includes("Résumé Builder"),
      `the per-user software of the signed-out users is listed — Entra ID's too — and a non-ASCII name arrives intact (${names.join(" | ")})`);
    ok(!names.includes("Hidden Helper") && names.length === 3, "…leaving out what Windows hides, as the uninstall listing does");
    ok(r.result?.packages.find((p: any) => p.name === "Résumé Builder")?.version === null && r.result?.packages.find((p: any) => p.name === "Zoom Workplace")?.version === "6.2.5 (47909)",
      "a program without a version keeps its row (version null)");
    const icacls = r.calls.find((c: string) => c.startsWith("icacls "));
    const base = icacls?.split(" ")[1] ?? "<none>";
    ok(/exsiem-hive-[0-9a-f]{32}$/.test(base) && /\/inheritance:r \/grant:r \*S-1-5-18:\(OI\)\(CI\)F \*S-1-5-32-544:\(OI\)\(CI\)F$/.test(icacls ?? "")
      && r.calls.indexOf(`mkdir ${base}`) < r.calls.indexOf(icacls!) && r.calls.indexOf(icacls!) < r.calls.findIndex((c: string) => c.startsWith("copy ")),
      `the copies go into a new private directory — inheritance removed, SYSTEM and Administrators only, by SID — made before anything is copied (${icacls})`);
    const a = callsFor(r, ALICE);
    const aCopy = `${base}\\${ALICE}\\NTUSER.DAT`;
    ok(a.includes(`copy C:\\Users\\alice\\NTUSER.DAT -> ${aCopy}`) && a.includes(`copy C:\\Users\\alice\\NTUSER.DAT.LOG1 -> ${base}\\${ALICE}\\NTUSER.DAT.LOG1`) && !a.some((c: string) => /LOG2/.test(c)),
      `a signed-out user's NTUSER.DAT is COPIED, with its transaction log where there is one (${a.filter((c: string) => c.startsWith("copy")).join("; ")})`);
    ok(a.includes(`reg load HKU\\ExSIEM_${ALICE} ${aCopy}`), "…the copy is loaded under a private name, HKU\\ExSIEM_<sid>");
    const loads = r.calls.filter((c: string) => c.startsWith("reg load "));
    const liveHives = ["alice", "carol", "dave", "erin", "frank", "gina", "henry"].map((u) => `C:\\Users\\${u}\\NTUSER.DAT`.toLowerCase());
    ok(loads.length === 5 && loads.every((c: string) => c.split(" ")[3].startsWith(`${base}\\`) && !liveHives.includes(c.split(" ")[3].toLowerCase())),
      `the live NTUSER.DAT is never passed to reg load — every load is a copy in the private directory (${loads.length} loads)`);
    ok(a.indexOf(`read Registry::HKEY_USERS\\ExSIEM_${ALICE}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*`) > a.indexOf(`reg load HKU\\ExSIEM_${ALICE} ${aCopy}`)
      && a.indexOf(`reg unload HKU\\ExSIEM_${ALICE}`) > a.indexOf(`read Registry::HKEY_USERS\\ExSIEM_${ALICE}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*`)
      && a.indexOf(`rm ${base}\\${ALICE}`) > a.indexOf(`reg unload HKU\\ExSIEM_${ALICE}`),
      "…its Uninstall key is read, then it is unloaded, then the copy is deleted");
    ok(status(r, ALICE) === "read" && status(r, GINA) === "read" && status(r, HENRY) === "read", "each such profile is reported read");
    ok(callsFor(r, "gina").some((c: string) => c === `copy C:\\Users\\gina\\NTUSER.DAT -> ${base}\\${GINA}\\NTUSER.DAT`), "a ProfileImagePath written with %SystemDrive% is expanded");
    ok(callsFor(r, BOB).length === 0 && callsFor(r, "bob").length === 0 && !r.result?.profiles.some((p: any) => p.sid === BOB),
      "a signed-in user (SID loaded under HKEY_USERS) is not copied or loaded — the uninstall listing reads their hive");
    ok(!r.calls.some((c: string) => !c.startsWith("icacls ") && /S-1-5-18|1009\.bak|systemprofile|Users\\old/.test(c)), "SYSTEM's profile and a .bak profile entry are not user profiles");
    ok(status(r, CAROL) === "failed" && !r.calls.some((c: string) => c.startsWith("reg load") && c.includes(CAROL)) && r.calls.includes(`rm ${base}\\${CAROL}`),
      "a hive that cannot be copied is skipped as failed — nothing loaded, its directory deleted");
    ok(r.calls.findIndex((c: string) => c.includes(`copy-fails`)) < r.calls.findIndex((c: string) => c.includes(`copy C:\\Users\\gina`)), "…and the listing goes on to the next profile");
    ok(status(r, DAVE) === "failed" && !r.calls.some((c: string) => c === `reg unload HKU\\ExSIEM_${DAVE}`) && r.calls.includes(`rm ${base}\\${DAVE}`),
      "a copy reg load refuses is failed, nothing is left loaded, and the copy is deleted");
    ok(status(r, ERIN) === "failed" && r.calls.includes(`reg unload HKU\\ExSIEM_${ERIN}`) && r.calls.indexOf(`rm ${base}\\${ERIN}`) > r.calls.indexOf(`reg unload HKU\\ExSIEM_${ERIN}`),
      "a hive whose read throws is still unloaded, then its copy deleted (finally)");
    ok(status(r, FRANK) === "no-hive" && callsFor(r, "frank").every((c: string) => !c.startsWith("copy")), "a profile without an NTUSER.DAT has nothing to read (no-hive), and nothing is copied");
    ok(r.calls[0] === "reg unload HKU\\ExSIEM_S-1-5-21-9-9-9-500" && r.calls.some((c: string) => c.endsWith("exsiem-hive-0123abcd") && c.startsWith("rm ")),
      "what a run killed at its time limit left behind — a loaded copy, a copy directory — is unloaded and deleted first");
    ok(JSON.stringify([...r.hku].sort()) === JSON.stringify([".DEFAULT", "S-1-5-18", BOB, `${BOB}_Classes`].sort()), `nothing is left loaded under HKEY_USERS (${r.hku.join(", ")})`);
    ok(r.calls[r.calls.length - 1] === `rm ${base}`, "the private directory is deleted last");

    const noAcl = run({ icaclsFails: true });
    ok(!noAcl.calls.some((c: string) => c.startsWith("copy ") || c.startsWith("reg load")) && [ALICE, CAROL, GINA, HENRY].every((s) => status(noAcl, s) === "failed"),
      "when the directory cannot be made private, no hive is copied at all, and every signed-out profile is failed");

    const late = run({ lateAfter: 1 });
    ok(status(late, ALICE) === "not-reached" && !late.calls.some((c: string) => c.startsWith("copy ")) && late.result?.profiles.length === 7,
      "past the time limit, no further profile is started — each is reported not reached");
    const later = run({ lateAfter: 2 });
    ok(status(later, ALICE) === "read" && status(later, GINA) === "not-reached", "…the ones started before it are read");

    const sticky = run({ unloadFailures: 2, profiles: `    [pscustomobject]@{ PSChildName = '${ALICE}'; ProfileImagePath = 'C:\\Users\\alice' }` });
    ok(status(sticky, ALICE) === "read" && sticky.calls.filter((c: string) => c === `reg unload HKU\\ExSIEM_${ALICE}`).length === 3 && sticky.hku.every((k: string) => !k.startsWith("ExSIEM_")),
      "an unload refused while handles close is retried, and the hive is unloaded");
    const stuck = run({ unloadFailures: 99, profiles: `    [pscustomobject]@{ PSChildName = '${ALICE}'; ProfileImagePath = 'C:\\Users\\alice' }` });
    ok(status(stuck, ALICE) === "failed", "a copy that cannot be unloaded is failed (the next run unloads it first)");

    const allIn = run({ profiles: `    [pscustomobject]@{ PSChildName = '${BOB}'; ProfileImagePath = 'C:\\Users\\bob' }` });
    ok(allIn.result?.profiles.length === 0 && allIn.result?.packages.length === 0 && !allIn.calls.some((c: string) => c.startsWith("mkdir") || c.startsWith("icacls")),
      `every user signed in: nothing to copy, no directory made (${allIn.raw})`);

    let bare: string;
    try { bare = execFileSync(shell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", inv.encodePowerShell(script)], { encoding: "utf8" }); } catch (e: any) { bare = e.stdout ?? ""; }
    if (process.platform !== "win32") {
      const parsed = inv.parseProfileHives(bare);
      ok(parsed && parsed.profiles.length === 0 && parsed.packages.length === 0 && !/error|exception/i.test(bare), `with no registry at all the script prints an empty result, no error text (${bare.trim()})`);
    }
  }
}

// ───────────────────────── 2. the agent's Windows branch
console.log("\n2. the collector: the signed-out users' software merged, whole only when every profile was read");
{
  const p = inv.parseProfileHives('{"profiles":{"sid":"S-1-5-21-1-2-3-1001","status":"read"},"programs":{"Name":"Slack","Version":""}}');
  ok(p && p.profiles.length === 1 && p.packages.length === 1 && p.packages[0].version === null, "a single profile or program written as an object, not a list, is read; an empty version is null");
  ok(inv.parseProfileHives("") === null && inv.parseProfileHives("not json") === null && inv.parseProfileHives('{"profiles":[') === null, "no output, or output that is not the result, is no result");
  ok(inv.profileHivesWhole({ profiles: [{ sid: "a", status: "read" }, { sid: "b", status: "no-hive" }], packages: [] }) === true
    && inv.profileHivesWhole({ profiles: [], packages: [] }) === true
    && inv.profileHivesWhole({ profiles: [{ sid: "a", status: "read" }, { sid: "b", status: "failed" }], packages: [] }) === false
    && inv.profileHivesWhole({ profiles: [{ sid: "a", status: "not-reached" }], packages: [] }) === false
    && inv.profileHivesWhole({ profiles: [{ sid: "a", status: "something new" }], packages: [] }) === false
    && inv.profileHivesWhole(null) === false,
    "the rule: whole when every signed-out profile was read or has no hive; a failed, unreached or unknown status, or no result, is partial");

  const fakeBin = mkdtempSync(join(tmpdir(), "exsiem-fake-ps-hives-"));
  const realPath = process.env.PATH;
  try {
    if (process.platform === "win32") {
      ok(true, "(the stand-in powershell.exe is a POSIX script; this section runs on Linux and macOS CI)");
    } else {
      const UNINSTALL = inv.encodePowerShell(inv.WINDOWS_UNINSTALL_SCRIPT);
      const HIVES = inv.encodePowerShell(script);
      // The Store and MSIX listing, the fourth run (tests/windows-agents-list-store-and-msix-apps.test.ts).
      const APPX = inv.encodePowerShell(inv.WINDOWS_APPX_SCRIPT);
      const argsFile = join(fakeBin, "encoded.txt");
      writeFileSync(join(fakeBin, "powershell.exe"), `#!/bin/sh
case "$*" in
  *Get-Package*) printf '"Name","Version"\\r\\n"Google Chrome","130.0.6723.92"\\r\\n' ;;
  *-EncodedCommand*)
    for a in "$@"; do last="$a"; done
    if [ "$last" = "${UNINSTALL}" ]; then
      printf 'uninstall\\n' >> "${argsFile}"
      printf '"Name","Version"\\r\\n"Google Chrome","130.0.6723.92"\\r\\n"7-Zip 23.01","23.01"\\r\\n' ;
      [ "$FAKE_SIGNED_IN" = "vscode" ] && printf '"Microsoft Visual Studio Code (User)","1.95.1"\\r\\n' ;
      exit 0
    fi
    if [ "$last" = "${HIVES}" ]; then
      printf 'hives\\n' >> "${argsFile}"
      case "$FAKE_HIVES" in
        all-signed-in) printf '{"profiles":[],"programs":[]}\\r\\n' ;;
        vscode) printf '{"profiles":[{"sid":"S-1-5-21-1-2-3-1001","status":"read"},{"sid":"S-1-5-21-1-2-3-1006","status":"no-hive"}],"programs":[{"Name":"Microsoft Visual Studio Code (User)","Version":"1.95.1"},{"Name":"Slack","Version":"4.41.105"}]}\\r\\n' ;;
        gone) printf '{"profiles":[{"sid":"S-1-5-21-1-2-3-1001","status":"read"}],"programs":[{"Name":"Slack","Version":"4.41.105"}]}\\r\\n' ;;
        failed) printf '{"profiles":[{"sid":"S-1-5-21-1-2-3-1001","status":"failed"},{"sid":"S-1-5-21-1-2-3-1007","status":"read"}],"programs":[{"Name":"Slack","Version":"4.41.105"}]}\\r\\n' ;;
        not-reached) printf '{"profiles":[{"sid":"S-1-5-21-1-2-3-1007","status":"read"},{"sid":"S-1-5-21-1-2-3-1001","status":"not-reached"}],"programs":[{"Name":"Slack","Version":"4.41.105"}]}\\r\\n' ;;
        garbage) printf 'reg : ERROR: Access is denied.\\r\\n' ;;
        hang) printf '{"profiles":[],"programs":[]}'; sleep 10 ;;
      esac
      exit 0
    fi
    if [ "$last" = "${APPX}" ]; then
      printf 'appx\\n' >> "${argsFile}"
      printf '{"status":"read","packages":[]}\\r\\n'; exit 0
    fi
    printf 'unknown script\\n' >> "${argsFile}" ;;
esac
`);
      chmodSync(join(fakeBin, "powershell.exe"), 0o755);
      process.env.PATH = `${fakeBin}:${realPath}`;
      const collect = (hives: string, signedIn = "", timeoutMs = 5000) => {
        process.env.FAKE_HIVES = hives; process.env.FAKE_SIGNED_IN = signedIn;
        rmSync(argsFile, { force: true });
        const pk = inv.collectPackagesDetailed({ platform: "win32", timeoutMs });
        return { ...pk, scripts: existsSync(argsFile) ? readFileSync(argsFile, "utf8").trim().split("\n") : [] };
      };
      const whole = collect("vscode");
      const names = whole.packages.map((x: any) => x.name);
      ok(names.includes("Microsoft Visual Studio Code (User)") && names.includes("Slack") && names.includes("Google Chrome") && names.includes("7-Zip 23.01"),
        `the signed-out users' software is merged with Get-Package's and the uninstall listing's (${names.join(" | ")})`);
      ok(names.filter((n: string) => n === "Google Chrome").length === 1, "…each program once");
      ok(whole.complete === true, "every signed-out profile read (or without a hive): the list is whole");
      ok(JSON.stringify(whole.scripts) === JSON.stringify(["uninstall", "hives", "appx"]), `the scripts are passed as -EncodedCommand byte for byte, the Store listing's last (${whole.scripts.join(", ")})`);
      ok(collect("all-signed-in").complete === true, "every user signed in (nothing to copy): whole");
      const failedRun = collect("failed");
      ok(failedRun.complete === false && failedRun.packages.some((x: any) => x.name === "Slack"), "a profile that could not be read makes the list partial — and the profiles that were read are still listed");
      ok(collect("not-reached").complete === false, "a profile not reached inside the time limit makes it partial");
      ok(collect("garbage").complete === false, "output that is not the script's result makes it partial");
      const t0 = Date.now();
      ok(collect("hang", "", 400).complete === false && Date.now() - t0 < 8000, "a run cut off at its time limit makes it partial, even when what it printed parses, and is not waited for");

      // 3. the consequence, through the software scan.
      console.log("\n3. a signed-out user's program keeps its finding until a whole read shows it gone");
      const nvd: NvdFetchLike = async (url) => {
        const vscode = /visual_studio_code/.test(decodeURIComponent(url));
        return { ok: true, status: 200, json: async () => (vscode ? { vulnerabilities: [{ cve: {
          id: "CVE-2026-7001", descriptions: [{ lang: "en", value: "VS Code" }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.8 } }] },
          configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:microsoft:visual_studio_code:*:*:*:*:*:*:*:*", versionEndExcluding: "1.96.0" }] }] }],
        } }] } : { vulnerabilities: [] }) } as any;
      };
      const rows: any[] = [];
      const store: VulnFindingStore = {
        async getVulnerabilityFindings(t, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status) && (!f.source || r.source === f.source)) as any; },
        async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
        async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
        async createAlert(a: any) { return a; },
      };
      const day = async (hives: string, signedIn = "") => {
        const pk = collect(hives, signedIn);
        clearNvdCache(); clearVulnerabilityAlertCache();
        await runSoftwareScan({ tenantId: "t", hostname: "laptop-07", operatingSystem: "Windows_NT 10.0.22631", packages: pk.packages, packagesComplete: pk.complete }, store, nvd);
        return rows.find((r) => r.vulnId === "CVE-2026-7001")?.status;
      };
      ok(await day("all-signed-in", "vscode") === "active", "signed in: the per-user VS Code 1.95.1 is listed from HKEY_USERS and becomes a finding");
      ok(await day("vscode") === "active", "signed out: read from the copy of the hive, it is still listed, and its finding stays open");
      ok(await day("failed") === "active", "the hive could not be read this time: the list is partial and the finding is not resolved");
      ok(await day("gone") === "resolved", "a whole read that no longer shows it: resolved — the user removed it");
    }
  } finally {
    process.env.PATH = realPath;
    delete process.env.FAKE_HIVES; delete process.env.FAKE_SIGNED_IN;
    rmSync(fakeBin, { recursive: true, force: true });
  }
}

// ───────────────────────── 4. docs and CI
console.log("\n4. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  const agentDoc = flat("agent/README.md");
  ok(/NTUSER\.DAT/.test(agentDoc) && /copy/i.test(agentDoc) && /never the live file/.test(agentDoc) && /HKU\\ExSIEM_<sid>/.test(agentDoc),
    "agent/README.md says a signed-out user's hive is read from a copy, loaded under a private name — never the live file");
  ok(/temporary profile/.test(agentDoc), "…and why (a user signing in while their own hive is loaded can get a temporary profile)");
  ok(/whole only when every signed-out profile was read/.test(agentDoc) && /keeps its findings/.test(agentDoc), "…the completeness rule");
  ok(!/A user who is not signed in has no hive loaded; their per-user software is listed the next time/.test(agentDoc), "…and no longer says a signed-out user is not listed");
  ok(/whether or not they are signed in/.test(flat("README.md")) && /\(agent\/README\.md#asset-inventory\)/.test(read("README.md")),
    "README says a user's own software is listed whether or not they are signed in, and points at agent/README.md");
  ok(/^### Asset Inventory$/m.test(read("agent/README.md")), "…whose Asset Inventory heading is the anchor it points at");
  ok(/npx tsx tests\/windows-agents-list-software-of-users-who-are-signed-out\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
