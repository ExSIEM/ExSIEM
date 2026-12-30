/**
 * ExSIEM asset inventory collector.
 *
 * Native OS commands only (dpkg/rpm, ss/netstat, /etc/passwd, apt/yum,
 * iptables/firewalld/netsh) and the files snapd and Flatpak write — no bundled
 * binaries, no npm dependencies, so
 * this ships alongside exsiem-agent.js with nothing extra to install.
 * Every collector degrades to an empty/neutral result rather than throwing
 * when the underlying command isn't available.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const os = require("os");
const zlib = require("zlib");
const { execSync, execFileSync, execFile } = require("child_process");
const deps = require("./exsiem-deps");

const PLATFORM = process.platform;

// execSync's own output limit is 1 MiB, and past it the command's output is cut
// off and thrown away. A Mac with a couple of thousand applications produces
// more than that from system_profiler -json: the JSON no longer parsed and the
// inventory fell back to pkgutil, which has no versions — so nothing on the Mac
// could be matched, and its existing findings were resolved as if fixed. A host
// inventory is a few megabytes at most; 64 MiB is a ceiling, not a target.
const EXEC_MAX_BUFFER = 64 * 1024 * 1024;

// A command's output, and whether it is the WHOLE output. A command killed at
// its timeout (ETIMEDOUT/SIGTERM) or over the buffer (ENOBUFS) still hands back
// what it printed so far — the first rows of a package list, with no sign that
// the rest is missing. The server resolves a finding when a COMPLETE inventory
// no longer lists the package, so a list cut off at row 400 closed the findings
// of everything after it, on software still installed. A plain non-zero exit
// is not a cut: yum check-update exits 100 when it finds updates.
function wasCut(e) {
  return !!(e && (e.signal || e.code === "ETIMEDOUT" || e.code === "ENOBUFS"));
}

function runCollector(cmd, timeout = 5000) {
  try {
    return { out: execSync(cmd, { encoding: "utf8", timeout, maxBuffer: EXEC_MAX_BUFFER }), complete: true };
  } catch (e) {
    // Some tools (yum check-update, grep, etc.) exit non-zero on a
    // meaningful "found something" result — still use whatever stdout
    // they produced before treating this as a hard failure.
    return { out: (e && typeof e.stdout === "string") ? e.stdout : "", complete: !wasCut(e) };
  }
}

/** runProgram without blocking: the agent keeps sending while a slow search runs. */
function runProgramAsync(file, args, timeout) {
  return new Promise((resolve) => {
    try {
      execFile(file, args, { encoding: "utf8", timeout, maxBuffer: EXEC_MAX_BUFFER, windowsHide: true }, (e, stdout) => {
        resolve({ out: typeof stdout === "string" ? stdout : "", complete: !wasCut(e) });
      });
    } catch {
      resolve({ out: "", complete: true });
    }
  });
}

/** runCollector without a shell: the timeout kills the program itself, not a cmd.exe in front of it. */
function runProgram(file, args, timeout) {
  try {
    return { out: execFileSync(file, args, { encoding: "utf8", timeout, maxBuffer: EXEC_MAX_BUFFER, stdio: ["ignore", "pipe", "ignore"], windowsHide: true }), complete: true };
  } catch (e) {
    return { out: (e && typeof e.stdout === "string") ? e.stdout : "", complete: !wasCut(e) };
  }
}

function safeExec(cmd, timeout = 5000) {
  return runCollector(cmd, timeout).out;
}

// The route records at most this many packages (server/routes.ts
// INVENTORY_PACKAGE_CAP); a collector that stops here says the list is partial.
const PACKAGE_CAP = 6000;
// How long a package listing may take. rpm on a slow disk and Get-Package on a
// host with many MSI products take tens of seconds; the old 5 s and 15 s cut
// both off, and the list that came back looked whole.
const PACKAGE_LIST_TIMEOUT_MS = 60000;

// ── Package-list parsers (pure: recorded tool output → [{name, version, …}]) ──
//
// The server matches OS packages against OSV.dev, and OSV keys a distribution's
// advisories on the SOURCE package: Debian's and Ubuntu's trackers name
// "openssl", "glibc" and "util-linux", never the binaries libssl3, libc6 and
// bsdutils that dpkg actually lists. An inventory of binary names therefore
// matched only the packages whose binary happens to share the source's name —
// on the repository's own build host that is 115 of 686 — and the rest of the
// estate looked assessed while nothing had assessed it. Each parser reports the
// source package next to the binary, with the source's own version where it
// differs (bsdutils 1:2.39.3-9ubuntu6.5 is built from util-linux
// 2.39.3-9ubuntu6.5; cpp 4:13.2.0-7ubuntu1 from gcc-defaults 1.214ubuntu1),
// because that pair is what the advisory's fixed version is written against.
//
// rpm needs the epoch as well: Rocky, AlmaLinux and Red Hat advisories write
// "1:3.0.7-24.el9", and an installed "3.0.7-25.el9" reported without its epoch
// compares as 0:3.0.7-25 < 1:3.0.7-24 — patched hosts stayed vulnerable forever.

/** dpkg-query output: "want flag status<TAB>Package<TAB>Version<TAB>source:Package<TAB>source:Version". */
function parseDpkgPackages(text) {
  const out = [];
  for (const raw of String(text || "").split(/\r?\n/)) {
    const parts = raw.split("\t");
    if (parts.length < 3) continue;
    // ${Status} is three words; only "installed" is on the disk. A package that
    // was removed but not purged is "deinstall ok config-files" and still has a
    // version, and reporting it filed findings against software that was gone.
    if (parts[0].trim().split(/\s+/).pop() !== "installed") continue;
    const name = parts[1].trim();
    if (!name) continue;
    const version = parts[2].trim() || null;
    const pkg = { name, version };
    const source = (parts[3] || "").trim();
    const sourceVersion = (parts[4] || "").trim();
    if (source && source !== name) pkg.source = source;
    if (sourceVersion && sourceVersion !== version) pkg.sourceVersion = sourceVersion;
    out.push(pkg);
  }
  return out;
}

/** rpm -qa output: "NAME<TAB>[EPOCH:]VERSION-RELEASE<TAB>SOURCERPM". */
function parseRpmPackages(text) {
  const out = [];
  for (const raw of String(text || "").split(/\r?\n/)) {
    const parts = raw.split("\t");
    const name = (parts[0] || "").trim();
    if (!name) continue;
    const pkg = { name, version: (parts[1] || "").trim() || null };
    // "openssl-3.0.7-24.el9.src.rpm" → "openssl". Pseudo-packages (gpg-pubkey)
    // report "(none)".
    const srpm = (parts[2] || "").trim();
    const m = srpm.match(/^(.+)-[^-]+-[^-]+\.src\.rpm$/);
    if (m && m[1] !== name) pkg.source = m[1];
    out.push(pkg);
  }
  return out;
}

/** Alpine's installed database (/lib/apk/db/installed): P: name, V: version, o: origin. */
function parseApkInstalled(text) {
  const out = [];
  let cur = null;
  const flush = () => {
    if (cur && cur.name) {
      const pkg = { name: cur.name, version: cur.version || null };
      if (cur.origin && cur.origin !== cur.name) pkg.source = cur.origin;
      out.push(pkg);
    }
    cur = null;
  };
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) { flush(); continue; }
    if (!cur) cur = { name: "", version: "", origin: "" };
    if (line.startsWith("P:")) cur.name = line.slice(2).trim();
    else if (line.startsWith("V:")) cur.version = line.slice(2).trim();
    else if (line.startsWith("o:")) cur.origin = line.slice(2).trim();
  }
  flush();
  return out;
}

/**
 * Get-Package | ConvertTo-Csv output. PowerShell ends every line with CRLF, and
 * a parser that split on "\n" alone left a "\r" on each line so the anchored
 * `"…","…"$` never matched: a Windows host reported at most its LAST package
 * (the only line with nothing after it), and the NVD software scan then saw an
 * inventory of one.
 */
function parseGetPackageCsv(text) {
  const out = [];
  const unquote = (s) => s.replace(/""/g, '"').trim();
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#TYPE") || /^"Name","Version"$/i.test(line)) continue;
    // Windows PowerShell writes a $null Version as nothing at all — `"Name",` —
    // not as "". Such a row was dropped, so the program vanished from the
    // inventory and its findings were resolved as if it had been uninstalled.
    const m = line.match(/^"((?:[^"]|"")*)",(?:"((?:[^"]|"")*)")?$/);
    if (!m) continue;
    const name = unquote(m[1]);
    if (!name) continue;
    out.push({ name, version: m[2] === undefined ? null : (unquote(m[2]) || null) });
  }
  return out;
}

// Windows software installed for ONE user is invisible to Get-Package here:
// the agent runs as SYSTEM, and Get-Package's Programs provider reads the
// current user's hive — SYSTEM's own. A Chrome, Zoom, Slack, Teams or VS Code
// a user installed for themselves (the default for each of those without an
// administrator) lives under that user's HKEY_USERS\<SID> and was never
// listed, so never assessed. This reads the uninstall keys every inventory tool
// reads: the machine's, in both registry views, and every LOADED user hive. A
// user who is not signed in has no hive loaded; WINDOWS_PROFILE_HIVES_SCRIPT
// reads theirs from a copy. Entries Windows itself hides (SystemComponent),
// updates to another product (ParentKeyName, ReleaseType) are left out. Output
// is UTF-8 — Windows PowerShell otherwise writes the OEM code page, and a
// non-ASCII name arrived mangled. Windows PowerShell 5.1 syntax only.
const WINDOWS_UNINSTALL_SCRIPT = [
  "$ErrorActionPreference = 'SilentlyContinue'",
  "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false",
  "$paths = @(",
  "  'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',",
  "  'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',",
  "  'Registry::HKEY_USERS\\*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'",
  ")",
  "Get-ItemProperty -Path $paths |",
  "  Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName -and -not $_.ReleaseType } |",
  "  Select-Object @{Name='Name';Expression={[string]$_.DisplayName}}, @{Name='Version';Expression={[string]$_.DisplayVersion}} |",
  "  ConvertTo-Csv -NoTypeInformation",
].join("\n");

// The per-user software of users who are NOT signed in. Their hive is not
// loaded — it is the file C:\Users\<name>\NTUSER.DAT — so the listing above
// cannot see it, and a program listed while its user was signed in vanished
// once they signed out, in a list called whole: its findings were resolved as
// if it had been uninstalled. Loading the live file with `reg load` is what some
// inventory tools do, and a user who signs in while it is loaded can get a
// temporary profile. So, for each user profile in ProfileList (local and domain
// S-1-5-21-…, Entra ID S-1-12-1-…) whose SID is not loaded under HKEY_USERS:
// copy NTUSER.DAT and its .LOG1/.LOG2 into a new directory only SYSTEM and
// Administrators can open (a hive is its user's data), `reg load` the COPY as
// HKU\ExSIEM_<sid>, read its Uninstall key, `reg unload` it after
// [gc]::Collect() releases PowerShell's handles, and delete the copy — each
// step in try/finally, so a failure leaves nothing loaded and the next profile
// is still read. SYSTEM holds the backup and restore privileges reg load needs.
// No profile is started after 40 seconds (the agent stops the whole run at its
// listing limit); a run killed there cannot reach its finally blocks, so each
// run first unloads and deletes what an earlier one left. It prints
// {profiles:[{sid, status}], programs:[{Name, Version}]}, status being read,
// no-hive, failed or not-reached. Windows PowerShell 5.1 syntax only; paths are
// joined as strings (Join-Path needs the drive to exist where it runs).
const WINDOWS_PROFILE_HIVES_SCRIPT = [
  "$ErrorActionPreference = 'SilentlyContinue'",
  "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false",
  "$deadline = (Get-Date).AddSeconds(40)",
  "$uninstall = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall'",
  "$profiles = New-Object System.Collections.ArrayList",
  "$programs = New-Object System.Collections.ArrayList",
  "$tempRoot = [System.IO.Path]::GetTempPath()",
  "# A run killed at its time limit cannot reach its finally blocks: unload and delete what it left.",
  "foreach ($k in @(Get-ChildItem -Path 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -like 'ExSIEM_*' })) {",
  "  [gc]::Collect(); [gc]::WaitForPendingFinalizers()",
  "  $null = reg unload ('HKU\\' + $k.PSChildName) 2>&1",
  "}",
  "foreach ($d in @(Get-ChildItem -LiteralPath $tempRoot -Directory -Filter 'exsiem-hive-*')) { Remove-Item -LiteralPath $d.FullName -Recurse -Force }",
  "$loaded = @{}",
  "foreach ($k in @(Get-ChildItem -Path 'Registry::HKEY_USERS')) { $loaded[[string]$k.PSChildName] = $true }",
  "$found = @(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\*' |",
  "  Where-Object { $_.PSChildName -match '^S-1-(?:5-21|12-1)-\\d+-\\d+-\\d+-\\d+$' -and $_.ProfileImagePath -and -not $loaded.ContainsKey([string]$_.PSChildName) })",
  "$base = $null",
  "if ($found.Count -gt 0) {",
  "  $base = $tempRoot + 'exsiem-hive-' + [guid]::NewGuid().ToString('N')",
  "  try {",
  "    New-Item -ItemType Directory -Path $base -Force -ErrorAction Stop | Out-Null",
  "    # SYSTEM and Administrators only, by SID (account names are localised).",
  "    $null = icacls $base /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1",
  "    if ($LASTEXITCODE -ne 0) { throw 'icacls failed' }",
  "  } catch { Remove-Item -LiteralPath $base -Recurse -Force; $base = $null }",
  "}",
  "foreach ($p in $found) {",
  "  $sid = [string]$p.PSChildName",
  "  $profileDir = [Environment]::ExpandEnvironmentVariables([string]$p.ProfileImagePath)",
  "  $hive = $profileDir.TrimEnd('\\') + '\\NTUSER.DAT'",
  "  if (-not (Test-Path -LiteralPath $hive -PathType Leaf)) { [void]$profiles.Add([pscustomobject]@{ sid = $sid; status = 'no-hive' }); continue }",
  "  if ($null -eq $base) { [void]$profiles.Add([pscustomobject]@{ sid = $sid; status = 'failed' }); continue }",
  "  if ((Get-Date) -gt $deadline) { [void]$profiles.Add([pscustomobject]@{ sid = $sid; status = 'not-reached' }); continue }",
  "  $mount = 'ExSIEM_' + $sid",
  "  $dir = $base + '\\' + $sid",
  "  $copy = $dir + '\\NTUSER.DAT'",
  "  $status = 'failed'",
  "  $attempted = $false",
  "  $rows = @()",
  "  try {",
  "    New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null",
  "    Copy-Item -LiteralPath $hive -Destination $copy -Force -ErrorAction Stop",
  "    foreach ($log in @('NTUSER.DAT.LOG1', 'NTUSER.DAT.LOG2')) {",
  "      $src = $profileDir.TrimEnd('\\') + '\\' + $log",
  "      if (Test-Path -LiteralPath $src -PathType Leaf) { Copy-Item -LiteralPath $src -Destination ($dir + '\\' + $log) -Force -ErrorAction Stop }",
  "    }",
  "    $attempted = $true",
  "    $null = reg load ('HKU\\' + $mount) $copy 2>&1",
  "    if ($LASTEXITCODE -ne 0) { throw ('reg load exited ' + $LASTEXITCODE) }",
  "    $key = 'Registry::HKEY_USERS\\' + $mount + '\\' + $uninstall",
  "    if (Test-Path -LiteralPath $key) { $rows = @(Get-ItemProperty -Path ($key + '\\*') -ErrorAction Stop) }",
  "    foreach ($r in $rows) {",
  "      if ($r.DisplayName -and -not $r.SystemComponent -and -not $r.ParentKeyName -and -not $r.ReleaseType) {",
  "        [void]$programs.Add([pscustomobject]@{ Name = [string]$r.DisplayName; Version = [string]$r.DisplayVersion })",
  "      }",
  "    }",
  "    $status = 'read'",
  "  } catch {",
  "    $status = 'failed'",
  "  } finally {",
  "    $rows = $null; $r = $null",
  "    if ($attempted -and (Test-Path -LiteralPath ('Registry::HKEY_USERS\\' + $mount))) {",
  "      $unloaded = $false",
  "      for ($i = 0; $i -lt 5 -and -not $unloaded; $i++) {",
  "        [gc]::Collect(); [gc]::WaitForPendingFinalizers()",
  "        $null = reg unload ('HKU\\' + $mount) 2>&1",
  "        if ($LASTEXITCODE -eq 0) { $unloaded = $true } else { Start-Sleep -Milliseconds 400 }",
  "      }",
  "      if (-not $unloaded) { $status = 'failed' }",
  "    }",
  "    Remove-Item -LiteralPath $dir -Recurse -Force",
  "  }",
  "  [void]$profiles.Add([pscustomobject]@{ sid = $sid; status = $status })",
  "}",
  "if ($null -ne $base) { Remove-Item -LiteralPath $base -Recurse -Force }",
  "@{ profiles = @($profiles); programs = @($programs) } | ConvertTo-Json -Depth 4 -Compress",
].join("\n");

/**
 * WINDOWS_PROFILE_HIVES_SCRIPT's output → { profiles: [{sid, status}],
 * packages: [{name, version}] }, or null when it is not that result. Pure.
 * Tolerates a single profile or program written as an object (ConvertTo-Json
 * unwraps a one-element list in some positions).
 */
function parseProfileHives(text) {
  let s = String(text || "").trim();
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  let o;
  try { o = JSON.parse(s); } catch { return null; }
  if (!o || typeof o !== "object" || Array.isArray(o)) return null;
  const list = (v) => (Array.isArray(v) ? v : v && typeof v === "object" ? [v] : []);
  const profiles = list(o.profiles).map((p) => ({ sid: String((p && p.sid) || ""), status: String((p && p.status) || "") }));
  const packages = [];
  for (const p of list(o.programs)) {
    const name = p && typeof p.Name === "string" ? p.Name.trim() : "";
    if (!name) continue;
    packages.push({ name, version: typeof p.Version === "string" && p.Version.trim() ? p.Version.trim() : null });
  }
  return { profiles, packages };
}

/**
 * Whether the signed-out users' software was read whole: every profile read,
 * or without a hive file to read. A profile that could not be copied, loaded or
 * read, one not reached inside the time limit, a status this agent does not
 * know, or no result at all is partial — that user's software, listed by an
 * earlier inventory, is not an uninstalled one.
 */
function profileHivesWhole(result) {
  return !!result && result.profiles.every((p) => p.status === "read" || p.status === "no-hive");
}

// The Store and MSIX apps. A packaged app is in neither the uninstall
// registry nor Get-Package: the new Microsoft Teams (MSIX only), the Store's
// Python, Windows Terminal, PowerShell 7 from the Store, WhatsApp, Spotify …
// were never listed, so never assessed. Get-AppxPackage -AllUsers lists every
// user's packages (it needs an administrator; the agent runs as SYSTEM). Left
// out: frameworks and resource packages (parts of other packages, not
// programs), bundles, and the inbox system apps (SignatureKind System, serviced
// by Windows Update — the windows-update scan's). The status starts as
// "failed" and becomes "read" only when the listing returned without an error:
// one per-user registration that could not be read, a denied -AllUsers, or a
// cmdlet that cannot be loaded is not "no Store apps". "absent" only when the
// Appx module is missing AND the AppX Deployment Service does not exist — no
// packaged app can be installed there at all. It prints {status, packages:
// [{Name, Version}]} — the package's identity name ("MSTeams",
// "PythonSoftwareFoundation.Python.3.12") and version. UTF-8; Windows
// PowerShell 5.1 syntax only.
const WINDOWS_APPX_SCRIPT = [
  "$ErrorActionPreference = 'SilentlyContinue'",
  "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false",
  "$status = 'failed'",
  "$rows = New-Object System.Collections.ArrayList",
  "if (Get-Command -Name Get-AppxPackage -ErrorAction SilentlyContinue) {",
  "  $failures = $null",
  "  $found = @()",
  "  try {",
  "    $found = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue -ErrorVariable failures)",
  "    if (@($failures).Count -eq 0) { $status = 'read' }",
  "  } catch { $found = @() }",
  "  foreach ($p in $found) {",
  "    if (-not $p.Name -or $p.IsFramework -or $p.IsResourcePackage -or $p.IsBundle) { continue }",
  "    if ([string]$p.SignatureKind -eq 'System') { continue }",
  "    [void]$rows.Add([pscustomobject]@{ Name = [string]$p.Name; Version = [string]$p.Version })",
  "  }",
  "} elseif (-not (Get-Service -Name AppXSvc -ErrorAction SilentlyContinue)) {",
  "  $status = 'absent'",
  "}",
  "@{ status = $status; packages = @($rows) } | ConvertTo-Json -Depth 3 -Compress",
].join("\n");

/**
 * WINDOWS_APPX_SCRIPT's output → { status, packages: [{name, version, manager:
 * "msix"}] }, each package once, or null when it is not that result. Pure.
 * Tolerates a single package written as an object (ConvertTo-Json unwraps a
 * one-element list in some positions) and a byte-order mark.
 */
function parseAppxPackages(text) {
  let s = String(text || "").trim();
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
  let o;
  try { o = JSON.parse(s); } catch { return null; }
  if (!o || typeof o !== "object" || Array.isArray(o) || typeof o.status !== "string") return null;
  const list = Array.isArray(o.packages) ? o.packages : o.packages && typeof o.packages === "object" ? [o.packages] : [];
  const seen = new Set();
  const packages = [];
  for (const p of list) {
    const name = p && typeof p.Name === "string" ? p.Name.trim() : "";
    if (!name) continue;
    const version = typeof p.Version === "string" && p.Version.trim() ? p.Version.trim() : null;
    const key = `${name.toLowerCase()}\u0000${version || ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    packages.push({ name, version, manager: "msix" });
  }
  return { status: o.status, packages };
}

/** Whether the Store and MSIX listing is whole: read, or no MSIX on the host at all. No result, or any other status, is partial. */
function appxListingWhole(result) {
  return !!result && (result.status === "read" || result.status === "absent");
}

/** A script for powershell.exe -EncodedCommand: UTF-16LE, base64 — no quoting can break it. */
function encodePowerShell(script) {
  return Buffer.from(String(script), "utf16le").toString("base64");
}

/** Lists of {name, version} merged, each program once (case-insensitive name, same version). */
function mergeInstalledSoftware(...lists) {
  const seen = new Set();
  const out = [];
  for (const list of lists) {
    for (const p of Array.isArray(list) ? list : []) {
      if (!p || !p.name) continue;
      const key = `${String(p.name).trim().toLowerCase()}\u0000${p.version || ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(p);
    }
  }
  return out;
}

/**
 * The installed packages, and whether the list is the whole of them. `complete`
 * is false when a listing command was cut off (runCollector), the Mac fell back
 * to pkgutil's versionless identifiers, a package manager's own files could not
 * be read (Homebrew's Cellar, a Linux host's snaps or Flatpaks), or the list
 * reached PACKAGE_CAP — the server then records what the list shows and
 * resolves nothing from it. An entry from outside the OS package database
 * carries `manager` (homebrew, macports, snap, flatpak, msix); one without it
 * is the OS package database's (dpkg, rpm, apk) or an installed application's.
 * A Windows list is also partial when the Store and MSIX listing was not read.
 * opts.timeoutMs overrides PACKAGE_LIST_TIMEOUT_MS (the gates use a short one).
 */
function collectPackagesDetailed(opts = {}) {
  const timeout = opts.timeoutMs > 0 ? opts.timeoutMs : PACKAGE_LIST_TIMEOUT_MS;
  const platform = opts.platform || PLATFORM;
  const capped = (list, complete) => (list.length > PACKAGE_CAP
    ? { packages: list.slice(0, PACKAGE_CAP), complete: false }
    : { packages: list, complete });
  if (platform === "linux") {
    // The snaps and Flatpaks installed outside the OS package database
    // (collectLinuxAppPackages) are listed after its packages; either read in
    // part makes the whole list partial.
    const apps = collectLinuxAppPackages(opts);
    const withApps = (list, complete) => capped([...list, ...apps.packages], complete && apps.complete);
    // \t and \n are dpkg-query's own escapes; an unknown virtual field prints
    // empty rather than failing, so a dpkg too old for ${source:Package} still
    // reports name and version.
    let run = runCollector("dpkg-query -W -f='${Status}\\t${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\n' 2>/dev/null", timeout);
    if (run.out.trim()) return withApps(parseDpkgPackages(run.out), run.complete);
    // %|EPOCH?{…}| prints the epoch only when the package has one, so the
    // version reads exactly as the advisory writes it.
    run = runCollector("rpm -qa --qf '%{NAME}\\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\n' 2>/dev/null", timeout);
    if (run.out.trim()) return withApps(parseRpmPackages(run.out), run.complete);
    // Alpine: no dpkg, no rpm. apk's database is a plain text file, which is
    // what every scanner reads (no apk invocation needed).
    try {
      if (fs.existsSync("/lib/apk/db/installed")) return withApps(parseApkInstalled(fs.readFileSync("/lib/apk/db/installed", "utf8")), true);
    } catch { /* unreadable: report nothing rather than guess */ }
    return withApps([], true);
  }
  if (platform === "darwin") {
    // Installed APPLICATIONS with their versions. `pkgutil --pkgs` lists bundle
    // identifiers and no version at all, which is unmatchable: a vulnerability
    // feed keys on product AND version, so an inventory without versions can
    // only ever say "Chrome is installed", never "this Chrome is vulnerable".
    // Homebrew's formulae and MacPorts' ports are listed beside them
    // (collectMacPackageManagers); either list read in part makes the whole partial.
    const managed = collectMacPackageManagers({ timeout, homebrewPrefixes: opts.homebrewPrefixes, portPath: opts.portPath });
    const run = runCollector("system_profiler -json SPApplicationsDataType 2>/dev/null", timeout);
    if (run.out.trim()) {
      try {
        const parsed = JSON.parse(run.out);
        const apps = Array.isArray(parsed && parsed.SPApplicationsDataType) ? parsed.SPApplicationsDataType : [];
        const out = [];
        for (const app of apps) {
          const name = app && typeof app._name === "string" ? app._name.trim() : "";
          if (!name) continue;
          const version = typeof app.version === "string" && app.version.trim() ? app.version.trim() : null;
          out.push({ name, version });
        }
        if (out.length > 0) return capped([...out, ...managed.packages], run.complete && managed.complete);
      } catch {
        // Fall through to the identifier list rather than reporting nothing.
      }
    }
    // Identifiers without versions: a list of what is installed, never a
    // statement that any of it is patched.
    const pkgs = safeExec("pkgutil --pkgs 2>/dev/null");
    return capped([...(pkgs.trim() ? pkgs.trim().split("\n").map((name) => ({ name, version: null })) : []), ...managed.packages], false);
  }
  if (platform === "win32") {
    const run = runProgram(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", "Get-Package | Select-Object Name,Version | ConvertTo-Csv -NoTypeInformation"],
      timeout,
    );
    // The uninstall registry of the machine AND of every signed-in user
    // (WINDOWS_UNINSTALL_SCRIPT). A listing that came back empty or cut off is
    // partial: the machine's own keys are never empty on Windows, and a
    // per-user program missing from one inventory is not an uninstalled one.
    const reg = runProgram(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(WINDOWS_UNINSTALL_SCRIPT)],
      timeout,
    );
    const registry = parseGetPackageCsv(reg.out);
    // The users who are signed out, read from copies of their hives
    // (WINDOWS_PROFILE_HIVES_SCRIPT). Its own run, so a slow or failing copy
    // cannot cut off the listing above. Whole only when every such profile was
    // read (profileHivesWhole); a run cut off at its limit is not trusted.
    const hivesRun = runProgram(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(WINDOWS_PROFILE_HIVES_SCRIPT)],
      timeout,
    );
    const hives = hivesRun.complete ? parseProfileHives(hivesRun.out) : null;
    // The Store and MSIX apps (WINDOWS_APPX_SCRIPT), which neither listing
    // above holds. Its own run, like the hives', so a slow Get-AppxPackage
    // cannot cut the others off; whole only when the script says it read the
    // list (appxListingWhole), and never when cut off at its limit.
    const appxRun = runProgram(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(WINDOWS_APPX_SCRIPT)],
      timeout,
    );
    const appx = appxRun.complete ? parseAppxPackages(appxRun.out) : null;
    return capped(
      [...mergeInstalledSoftware(parseGetPackageCsv(run.out), registry, hives ? hives.packages : []), ...(appx ? appx.packages : [])],
      run.complete && reg.complete && registry.length > 0 && profileHivesWhole(hives) && appxListingWhole(appx),
    );
  }
  return { packages: [], complete: true };
}

function collectPackages() {
  return collectPackagesDetailed().packages;
}

// ── Homebrew and MacPorts (macOS) ────────────────────────────────────────────
//
// A Mac's applications were inventoried and its package managers were not: the
// curl, openssl@3, python@3.12, node or postgresql@16 a developer installed with
// Homebrew or MacPorts — software NVD files CVEs against all year — was never
// listed, so never assessed.

// Homebrew's prefixes: Apple silicon, then Intel (both can be present — the
// second under Rosetta).
const HOMEBREW_PREFIXES = ["/opt/homebrew", "/usr/local"];
// MacPorts' default prefix. launchd starts the agent with PATH=/usr/bin:/bin:…,
// which does not reach /opt/local/bin, so the program is named in full.
const MACPORTS_PORT = "/opt/local/bin/port";

/** Keg directories in version order, oldest first: "3.12.9" before "3.12.10". */
function byKegVersion(a, b) {
  const A = String(a).split(/[._-]/); const B = String(b).split(/[._-]/);
  for (let i = 0; i < Math.max(A.length, B.length); i++) {
    const x = parseInt(A[i] || "0", 10); const y = parseInt(B[i] || "0", 10);
    if ((x || 0) !== (y || 0)) return (x || 0) - (y || 0);
  }
  return String(a).localeCompare(String(b));
}

/**
 * A keg directory's name as the release it holds. "8.10.1_1" → "8.10.1":
 * Homebrew's "_N" is a rebuild of the same upstream release, and read as part
 * of the version an 8.10.1_1 sat ABOVE an "8.10.1" inclusive bound. A build
 * from the repository's tip ("HEAD-abc1234") is no release: no version.
 */
function homebrewKegVersion(dir) {
  const v = String(dir || "").trim();
  if (!v || /^HEAD(?:[-_]|$)/i.test(v)) return null;
  return v.replace(/_\d+$/, "") || null;
}

/**
 * Homebrew's formulae, read from its Cellar: <prefix>/Cellar/<formula>/<version>/.
 * `brew` refuses to run as root and the agent runs as root under launchd, so
 * the directory Homebrew installs into is what is read.
 *
 * Every keg on disk is listed, not only the linked one (<prefix>/opt/<formula>):
 * `brew upgrade` leaves the old keg in place until `brew cleanup` runs — which
 * HOMEBREW_NO_INSTALL_CLEANUP skips, and a pinned formula keeps — and an old
 * keg is still runnable by its path and loadable by whatever was built against
 * it. A vulnerable copy on disk is reported; the linked one is never hidden.
 *
 * Casks (<prefix>/Caskroom) are NOT read. A cask that installs an application
 * puts it in /Applications, where system_profiler already lists it with the
 * bundle's own version — what NVD's ranges are written against — while the
 * Caskroom's directory is Homebrew's token for it ("5.17.5.24604", "latest",
 * "1.2.3,456"): the same application a second time under another spelling of
 * its version, i.e. two "installs" of one app.
 *
 * A Cellar that does not exist means Homebrew is not installed under that
 * prefix. One that exists and cannot be read — or a formula directory that
 * cannot — makes the list partial: a directory read that failed is not
 * "nothing installed".
 */
function readHomebrewCellar(prefixes = HOMEBREW_PREFIXES) {
  const packages = [];
  let complete = true;
  const isEntry = (d) => !d.name.startsWith(".") && (d.isDirectory() || d.isSymbolicLink());
  for (const prefix of prefixes) {
    const cellar = `${prefix}/Cellar`;
    let formulae;
    try { formulae = fs.readdirSync(cellar, { withFileTypes: true }); }
    catch (e) { if (!(e && (e.code === "ENOENT" || e.code === "ENOTDIR"))) complete = false; continue; }
    for (const f of formulae.filter(isEntry).sort((a, b) => a.name.localeCompare(b.name))) {
      let kegs;
      try { kegs = fs.readdirSync(`${cellar}/${f.name}`, { withFileTypes: true }); }
      catch (e) { if (!(e && e.code === "ENOTDIR")) complete = false; continue; }
      for (const keg of kegs.filter(isEntry).map((k) => k.name).sort(byKegVersion)) {
        packages.push({ name: f.name, version: homebrewKegVersion(keg), manager: "homebrew" });
      }
    }
  }
  return { packages, complete };
}

/**
 * `port -q installed` output: "  curl @8.10.1_0+ssl (active)". Only a port's
 * ACTIVE version is in the prefix: MacPorts keeps an inactive one as a
 * compressed archive under ${prefix}/var/macports/software, where nothing of it
 * can run. "@8.10.1_0+ssl" is the version, the port revision (_0) and the
 * variants (+ssl); the version is "8.10.1".
 */
function parsePortInstalled(text) {
  const out = [];
  for (const raw of String(text || "").split(/\r?\n/)) {
    const m = raw.match(/^\s*(\S+)\s+@(\S+)(.*)$/);
    if (!m || !/\(active\)/.test(m[3])) continue;
    const version = m[2].replace(/\+.*$/, "").replace(/_\d+$/, "");
    out.push({ name: m[1], version: version || null, manager: "macports" });
  }
  return out;
}

/**
 * MacPorts' active ports. `port` answers as root (brew does not). MacPorts not
 * installed: nothing, complete. A listing cut off at its time limit, or one
 * that failed, hands back what it printed and makes the list partial.
 */
function readMacPorts(portPath = MACPORTS_PORT, timeout = PACKAGE_LIST_TIMEOUT_MS) {
  if (!fs.existsSync(portPath)) return { packages: [], complete: true };
  try {
    const out = execFileSync(portPath, ["-q", "installed"], { encoding: "utf8", timeout, maxBuffer: EXEC_MAX_BUFFER, stdio: ["ignore", "pipe", "ignore"] });
    return { packages: parsePortInstalled(out), complete: true };
  } catch (e) {
    return { packages: parsePortInstalled(e && typeof e.stdout === "string" ? e.stdout : ""), complete: false };
  }
}

/** Homebrew's and MacPorts' packages together, and whether both lists are whole. */
function collectMacPackageManagers(opts = {}) {
  const brew = readHomebrewCellar(opts.homebrewPrefixes || HOMEBREW_PREFIXES);
  const ports = readMacPorts(opts.portPath || MACPORTS_PORT, opts.timeout);
  return { packages: [...brew.packages, ...ports.packages], complete: brew.complete && ports.complete };
}

// ── Snaps and Flatpaks (Linux) ───────────────────────────────────────────────
//
// On Ubuntu 22.04 and later Firefox and Chromium are snaps — dpkg holds only a
// transitional "firefox 1:1snap1-0ubuntu…" package — Thunderbird is one on
// 24.04, certbot's own install is one, and Flatpak is how Fedora, Mint and the
// Steam Deck install desktop applications. None of it is in dpkg, rpm or apk,
// so a Linux desktop's browser, the most attacked program on it, was never
// listed and never assessed. Both are read from the files their daemons write,
// not by running `snap` or `flatpak`: no daemon, PATH or output format to
// depend on, and the agent (root) can read every user's installation.

// Where snapd mounts snaps: /snap on Debian and Ubuntu, /var/lib/snapd/snap on
// Fedora, Arch and openSUSE (where a /snap, if any, is a symlink to it).
const SNAP_MOUNT_DIRS = ["/snap", "/var/lib/snapd/snap"];
// Flatpak's system installation, and the parents of the home directories whose
// per-user installation (~/.local/share/flatpak) is read beside it.
const FLATPAK_SYSTEM_DIR = "/var/lib/flatpak";
const HOME_PARENTS = ["/home"];
const EXTRA_HOMES = ["/root"];
// A Flatpak's AppStream file is a few kilobytes; one in a user's home is the
// user's to write, so it is read only as a regular file of bounded size (never
// a FIFO or /dev/zero), and decompressed with a bound (never a gzip bomb).
const APPSTREAM_MAX_BYTES = 4 * 1024 * 1024;

const isAbsent = (e) => !!(e && (e.code === "ENOENT" || e.code === "ENOTDIR"));
const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
const isDirEntry = (d) => !d.name.startsWith(".") && (d.isDirectory() || d.isSymbolicLink());

/** snap.yaml's top-level name, version and type (unquoted, quoted, or with a trailing comment). Pure. */
function parseSnapYaml(text) {
  const out = {};
  for (const raw of String(text || "").split(/\r?\n/)) {
    const m = raw.match(/^(name|version|type):[ \t]*(.*?)[ \t]*$/);
    if (!m || out[m[1]] !== undefined) continue;
    const single = m[2].match(/^'((?:[^']|'')*)'\s*(?:#.*)?$/);
    const double = m[2].match(/^"((?:[^"\\]|\\.)*)"\s*(?:#.*)?$/);
    out[m[1]] = (single ? single[1].replace(/''/g, "'") : double ? double[1].replace(/\\(.)/g, "$1") : m[2].replace(/\s+#.*$/, "")).trim();
  }
  return out;
}

/**
 * The installed snaps, from what snapd writes: <mount>/<name>/current, the
 * symlink to the active revision, and <mount>/<name>/current/meta/snap.yaml,
 * whose `version:` is what `snap list` shows. Only the ACTIVE revision is
 * listed: snapd keeps the previous ones mounted for `snap revert`, but every
 * command a snap provides runs its current revision, and nothing outside the
 * snap links against an older one. A snap without `current` (disabled with
 * `snap disable`, or halfway through an install or removal) has no active
 * revision and is not listed. The name is the directory's — a parallel
 * install's instance name ("firefox_esr") is what `snap refresh` takes.
 *
 * No mount directory: snapd is not installed, and that is nothing, complete.
 * One that exists and cannot be read, or a `current` whose snap.yaml cannot be
 * read (its squashfs not mounted yet), makes the list partial — a read that
 * failed is not "nothing installed"; such a snap is listed without a version.
 */
function readSnaps(mountDirs = SNAP_MOUNT_DIRS) {
  const packages = [];
  let complete = true;
  const seen = new Set();
  for (const mount of mountDirs) {
    let real;
    let snaps;
    try {
      real = fs.realpathSync(mount);
      if (seen.has(real)) continue;
      seen.add(real);
      snaps = fs.readdirSync(real, { withFileTypes: true });
    } catch (e) { if (!isAbsent(e)) complete = false; continue; }
    for (const d of snaps.filter(isDirEntry).sort(byName)) {
      const current = `${real}/${d.name}/current`;
      try { fs.lstatSync(current); } catch (e) { if (!isAbsent(e)) complete = false; continue; }
      let meta;
      try { meta = parseSnapYaml(fs.readFileSync(`${current}/meta/snap.yaml`, "utf8")); } catch {
        complete = false;
        packages.push({ name: d.name, version: null, manager: "snap" });
        continue;
      }
      packages.push({ name: d.name, version: meta.version || null, manager: "snap" });
    }
  }
  return { packages, complete };
}

/**
 * The Flatpak installations to read: the system one and each user's
 * (~/.local/share/flatpak, for every home under /home and for /root). A /home
 * that cannot be listed makes the list partial. A home that is not mounted when
 * the agent runs (an automounted or network home) is not seen at all.
 */
function flatpakInstallations(systemDir = FLATPAK_SYSTEM_DIR, homeParents = HOME_PARENTS, extraHomes = EXTRA_HOMES) {
  const dirs = [systemDir];
  let complete = true;
  const homes = [];
  for (const parent of homeParents) {
    try {
      for (const d of fs.readdirSync(parent, { withFileTypes: true }).filter(isDirEntry).sort(byName)) homes.push(`${parent}/${d.name}`);
    } catch (e) { if (!isAbsent(e)) complete = false; }
  }
  for (const home of [...homes, ...extraHomes]) dirs.push(`${home}/.local/share/flatpak`);
  return { dirs, complete };
}

const XML_ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };

/** A malformed AppStream document: the app's version is not known, and the inventory says so (complete:false). */
class AppStreamError extends Error {}

/** A character XML 1.0 allows (the Char production): a numeric reference to anything else is malformed, not a character. */
const isXmlChar = (cp) => cp === 0x9 || cp === 0xA || cp === 0xD || (cp >= 0x20 && cp <= 0xD7FF)
  || (cp >= 0xE000 && cp <= 0xFFFD) || (cp >= 0x10000 && cp <= 0x10FFFF);

const decodeXml = (s) => String(s).replace(/&(#x[0-9a-f]{1,8}|#\d{1,10}|amp|lt|gt|quot|apos);/gi, (all, e) => {
  if (e[0] !== "#") return XML_ENTITIES[e.toLowerCase()] || all;
  const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
  if (!isXmlChar(cp)) throw new AppStreamError(`character reference ${all} is not an XML character`);
  return String.fromCodePoint(cp);
});

// Bounds on one document, beside APPSTREAM_MAX_BYTES: a real per-app AppStream
// file holds one component (a composed catalogue a few hundred), a few levels deep.
const APPSTREAM_MAX_COMPONENTS = 4096;
const APPSTREAM_MAX_DEPTH = 64;
// Tags read per document. A real per-app file has a few hundred; this bounds
// the pass to tens of milliseconds whatever the 4 MiB holds.
const APPSTREAM_MAX_TAGS = 50000;
// Elements whose <id> names ANOTHER component, never the one they sit in.
const APPSTREAM_FOREIGN_ID = new Set(["provides", "requires", "recommends", "suggests", "supports", "extends", "replaces"]);
const XML_NAME_END = /[\s/>]/;

/** One start/end tag at `lt` (the '<'): {end, name, closing, selfClosing, attrs}. One pass, quote-aware; no backtracking. */
function readXmlTag(xml, lt) {
  let i = lt + 1;
  const closing = xml[i] === "/";
  if (closing) i++;
  const nameStart = i;
  while (i < xml.length && !XML_NAME_END.test(xml[i])) i++;
  const name = xml.slice(nameStart, i);
  const attrs = {};
  for (;;) {
    while (i < xml.length && /\s/.test(xml[i])) i++;
    if (i >= xml.length) throw new AppStreamError(`<${name}> is never closed`);
    if (xml[i] === ">") return { end: i + 1, name, closing, selfClosing: false, attrs };
    if (xml[i] === "/" && xml[i + 1] === ">") return { end: i + 2, name, closing, selfClosing: true, attrs };
    const keyStart = i;
    while (i < xml.length && !/[\s=/>]/.test(xml[i])) i++;
    const key = xml.slice(keyStart, i);
    if (!key) throw new AppStreamError(`a malformed attribute in <${name}>`);
    while (i < xml.length && /\s/.test(xml[i])) i++;
    if (xml[i] !== "=") { attrs[key] = ""; continue; }
    i++;
    while (i < xml.length && /\s/.test(xml[i])) i++;
    const q = xml[i];
    if (q !== '"' && q !== "'") throw new AppStreamError(`an unquoted attribute in <${name}>`);
    const close = xml.indexOf(q, i + 1);
    if (close < 0) throw new AppStreamError(`an unterminated attribute in <${name}>`);
    attrs[key] = xml.slice(i + 1, close);
    i = close + 1;
  }
}

/**
 * An AppStream document's version for one application, chosen the way
 * Flatpak chooses what `flatpak list` shows (common/flatpak-appdata.c): the
 * component whose own <id> is the app's (or "<id>.desktop", the legacy form),
 * and of its releases the one with the newest timestamp or date. A release
 * with neither is not chosen; no such release is no version. Pure.
 *
 * One forward pass over the document — every '<' is visited once and every
 * tag is read once — so the time it takes grows with the file's length and
 * nothing else. (It used to match whole components with a lazy regex, which
 * re-scanned the rest of the file from every unclosed "<component>": 176 KB of
 * them held the agent's event loop for seconds.) A document that is not
 * well-formed enough to read — an unclosed tag, a character reference to no
 * character, more components or nesting than any real file has — throws
 * AppStreamError; readFlatpakVersion reports that app's version as unknown.
 */
function appstreamVersion(xml, appId) {
  xml = String(xml || "");
  const stack = [];
  let components = 0;
  let tags = 0;
  let comp = null; // { depth, foreign, id, idText, inId, best, bestTs }
  let pos = 0;
  for (;;) {
    const lt = xml.indexOf("<", pos);
    if (comp && comp.inId) comp.idText += xml.slice(pos, lt < 0 ? xml.length : lt);
    if (lt < 0) return null; // the end, without the app's component closed
    if (xml.startsWith("<!--", lt)) {
      const end = xml.indexOf("-->", lt + 4);
      if (end < 0) throw new AppStreamError("an unterminated comment");
      pos = end + 3; continue;
    }
    if (xml.startsWith("<![CDATA[", lt)) {
      const end = xml.indexOf("]]>", lt + 9);
      if (end < 0) throw new AppStreamError("an unterminated CDATA section");
      if (comp && comp.inId) comp.idText += xml.slice(lt + 9, end).replace(/&/g, "&amp;");
      pos = end + 3; continue;
    }
    if (xml[lt + 1] === "?" || xml[lt + 1] === "!") {
      const end = xml.indexOf(">", lt + 2);
      if (end < 0) throw new AppStreamError("an unterminated declaration");
      pos = end + 1; continue;
    }
    if (++tags > APPSTREAM_MAX_TAGS) throw new AppStreamError(`more than ${APPSTREAM_MAX_TAGS} tags`);
    const tag = readXmlTag(xml, lt);
    pos = tag.end;
    if (tag.closing) {
      // Close back to the matching open element (a stray close is ignored, as the old matcher did).
      const at = stack.lastIndexOf(tag.name);
      if (at < 0) continue;
      stack.length = at;
      if (comp) {
        if (comp.inId && tag.name === "id") { comp.inId = false; if (comp.id === null) comp.id = decodeXml(comp.idText).trim(); }
        if (comp.foreign > stack.length) comp.foreign = 0;
        if (stack.length <= comp.depth) {
          const done = comp; comp = null;
          if (done.id === appId || done.id === `${appId}.desktop`) return done.best || null;
        }
      }
      continue;
    }
    if (tag.name === "component") {
      if (++components > APPSTREAM_MAX_COMPONENTS) throw new AppStreamError(`more than ${APPSTREAM_MAX_COMPONENTS} components`);
      // A component inside a component (not AppStream) restarts the search at the inner one.
      if (!tag.selfClosing) comp = { depth: stack.length, foreign: 0, id: null, idText: "", inId: false, best: null, bestTs: 0 };
    } else if (comp) {
      if (tag.name === "release") {
        const a = tag.attrs;
        const version = a.version !== undefined ? decodeXml(a.version) : "";
        if (version) {
          const ts = a.timestamp !== undefined ? Number(decodeXml(a.timestamp)) : a.date !== undefined ? Date.parse(decodeXml(a.date)) / 1000 : 0;
          if (Number.isFinite(ts) && ts > comp.bestTs) { comp.bestTs = ts; comp.best = version.trim(); }
        }
      } else if (tag.name === "id" && !tag.selfClosing && !comp.foreign && comp.id === null) {
        comp.inId = true; comp.idText = "";
      } else if (APPSTREAM_FOREIGN_ID.has(tag.name) && !tag.selfClosing && !comp.foreign) {
        comp.foreign = stack.length + 1;
      } else if (comp.inId) {
        comp.inId = false; // <id> holding markup is not an id
      }
    }
    if (!tag.selfClosing) {
      if (stack.length >= APPSTREAM_MAX_DEPTH) throw new AppStreamError(`elements nested more than ${APPSTREAM_MAX_DEPTH} deep`);
      stack.push(tag.name);
    }
  }
}

/**
 * One deployed Flatpak's version, from its AppStream data: first what Flatpak
 * itself reads — the composed files/share/app-info/xmls/<id>.xml.gz — then the
 * newer composer's files/share/swcatalog/xml/<id>.xml.gz, then the app's own
 * metainfo/appdata file. A file that is absent is passed over; one that exists
 * and cannot be read (not a regular file, over its size bound, corrupt) makes
 * the list partial. None that names a version: listed without one.
 */
function readFlatpakVersion(deployDir, appId) {
  const candidates = [
    `files/share/app-info/xmls/${appId}.xml.gz`, `files/share/swcatalog/xml/${appId}.xml.gz`,
    `files/share/metainfo/${appId}.metainfo.xml`, `files/share/metainfo/${appId}.appdata.xml`,
    `files/share/appdata/${appId}.appdata.xml`, `files/share/appdata/${appId}.metainfo.xml`,
  ];
  for (const rel of candidates) {
    const file = `${deployDir}/${rel}`;
    let xml;
    try {
      const st = fs.statSync(file);
      if (!st.isFile() || st.size > APPSTREAM_MAX_BYTES) return { version: null, complete: false };
      const buf = fs.readFileSync(file);
      xml = rel.endsWith(".gz") ? zlib.gunzipSync(buf, { maxOutputLength: APPSTREAM_MAX_BYTES }).toString("utf8") : buf.toString("utf8");
    } catch (e) {
      if (isAbsent(e)) continue;
      return { version: null, complete: false };
    }
    let version;
    try { version = appstreamVersion(xml, appId); } catch {
      // A document that cannot be read (AppStreamError) is a version not known — said, never guessed.
      return { version: null, complete: false };
    }
    if (version) return { version, complete: true };
  }
  return { version: null, complete: true };
}

/**
 * The installed Flatpak applications of every installation:
 * <installation>/app/<app-id>/<arch>/<branch>/active, the deployment Flatpak
 * runs, as `flatpak list --app` lists them — every installed branch, each
 * entry named by its application ID ("org.mozilla.firefox"). Runtimes
 * (<installation>/runtime) are platforms shared by applications, not
 * applications, and are not listed. An installation that does not exist is
 * nothing; one that exists and cannot be read — or an application directory
 * that cannot — makes the list partial.
 */
function readFlatpaks(installations) {
  const packages = [];
  let complete = true;
  const seen = new Set();
  const listed = new Set();
  const entries = (dir) => fs.readdirSync(dir, { withFileTypes: true }).filter(isDirEntry).sort(byName);
  for (const installation of installations) {
    let appRoot;
    let ids;
    try {
      appRoot = fs.realpathSync(`${installation}/app`);
      if (seen.has(appRoot)) continue;
      seen.add(appRoot);
      ids = entries(appRoot);
    } catch (e) { if (!isAbsent(e)) complete = false; continue; }
    for (const id of ids) {
      if (packages.length >= PACKAGE_CAP) return { packages, complete: false };
      try {
        for (const arch of entries(`${appRoot}/${id.name}`).filter((d) => d.name !== "current")) {
          for (const branch of entries(`${appRoot}/${id.name}/${arch.name}`)) {
            const active = `${appRoot}/${id.name}/${arch.name}/${branch.name}/active`;
            try { fs.lstatSync(active); } catch (e) { if (!isAbsent(e)) complete = false; continue; }
            const read = readFlatpakVersion(active, id.name);
            if (!read.complete) complete = false;
            // One version of an app in two installations (the system's and a user's) is one entry.
            if (listed.has(`${id.name}\u0000${read.version}`)) continue;
            listed.add(`${id.name}\u0000${read.version}`);
            packages.push({ name: id.name, version: read.version, manager: "flatpak" });
          }
        }
      } catch (e) { if (!isAbsent(e)) complete = false; }
    }
  }
  return { packages, complete };
}

/**
 * A Linux host's snaps and Flatpaks together, each entry carrying where it
 * came from (manager "snap" | "flatpak"), and whether every read was whole.
 * opts.snapMountDirs, opts.flatpakSystemDir, opts.homeParents and
 * opts.extraHomes point it elsewhere (the gates use stand-in trees).
 */
function collectLinuxAppPackages(opts = {}) {
  const snaps = readSnaps(opts.snapMountDirs || SNAP_MOUNT_DIRS);
  const places = flatpakInstallations(opts.flatpakSystemDir || FLATPAK_SYSTEM_DIR, opts.homeParents || HOME_PARENTS, opts.extraHomes || EXTRA_HOMES);
  const flatpaks = readFlatpaks(places.dirs);
  return { packages: [...snaps.packages, ...flatpaks.packages], complete: snaps.complete && places.complete && flatpaks.complete };
}

function collectListeningPorts() {
  if (PLATFORM === "win32") {
    const out = safeExec("netstat -ano -p TCP", 8000);
    const ports = [];
    for (const line of out.split("\n")) {
      if (!/LISTENING/i.test(line)) continue;
      const parts = line.trim().split(/\s+/);
      const addr = parts[1] || "";
      const port = addr.includes(":") ? parseInt(addr.split(":").pop(), 10) : null;
      if (port) ports.push({ port, protocol: "tcp" });
    }
    return dedupePorts(ports);
  }

  // The first two forms already restrict to listening sockets (-l). The third
  // does NOT: `netstat -an` prints ESTABLISHED connections too, and the old
  // parser took the first "port-like" number on every line — so an outbound
  // connection's ephemeral local port was reported as a listening port. An
  // inventory that invents open ports is worse than one that reports none.
  let out = safeExec("ss -tulnp 2>/dev/null");
  let listenOnly = true;
  if (!out.trim()) out = safeExec("netstat -tulnp 2>/dev/null");
  if (!out.trim()) { out = safeExec("netstat -an 2>/dev/null"); listenOnly = false; }

  const ports = [];
  for (const rawLine of out.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const protocol = /^udp/i.test(line) ? "udp" : "tcp";
    // In the unfiltered fallback a TCP row counts only when it is LISTEN. UDP
    // is connectionless and has no state column, so "bound but not connected"
    // is what listening means — and that shows in the FOREIGN address column
    // being a wildcard. Keying on the foreign column rather than the local one
    // matters: a syslog receiver bound to one interface (10.0.0.5:514) is
    // listening just as much as one on 0.0.0.0, and testing the local address
    // for a wildcard would have silently dropped it.
    if (!listenOnly) {
      if (protocol === "tcp") {
        if (!/\bLISTEN(ING)?\b/i.test(line)) continue;
      } else if (!/\s(\*:\*|\*\.\*|0\.0\.0\.0:\*|\[?::\]?:\*)(\s|$)/i.test(line)) {
        continue;
      }
    }
    // Read the LOCAL address column, never the remote peer's.
    const m = line.match(/[.:](\d+)\s/);
    if (!m) continue;
    ports.push({ port: parseInt(m[1], 10), protocol });
  }
  return dedupePorts(ports);
}

function dedupePorts(ports) {
  const seen = new Set();
  return ports.filter((p) => {
    const key = `${p.protocol}:${p.port}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function collectUsers() {
  if (PLATFORM === "win32") {
    const userOut = safeExec("net user", 8000);
    const names = new Set();
    for (const line of userOut.split("\n")) {
      if (/command completed|user accounts|^-+$/i.test(line.trim()) || !line.trim()) continue;
      line.trim().split(/\s{2,}/).forEach((n) => { if (n) names.add(n.trim()); });
    }
    const adminOut = safeExec("net localgroup administrators", 8000);
    const admins = new Set(
      adminOut.split("\n")
        .map((l) => l.trim())
        .filter((l) => l && !/command completed|alias name|comment|members|^-+$/i.test(l)),
    );
    return Array.from(names).map((name) => ({ name, isAdmin: admins.has(name) }));
  }

  try {
    // Every account, including the service accounts whose shell is nologin.
    // Those used to be filtered out entirely, which is backwards for an audit:
    // an unexpected nologin account, or a service account that has quietly been
    // given a real shell, is exactly what a reviewer is looking for. They are
    // reported with canLogin:false rather than omitted.
    const passwd = fs.readFileSync("/etc/passwd", "utf8");
    const users = passwd.trim().split("\n")
      .map((line) => {
        const parts = line.split(":");
        return { name: parts[0], uid: parseInt(parts[2], 10), shell: parts[6] || "" };
      })
      .filter((u) => u.name);

    // Both groups, not the first that exists: a host can carry `sudo` and
    // `wheel` at once (RHEL-derived images with a Debian-style group added),
    // and short-circuiting on `sudo` hid every wheel member from the audit.
    const sudoers = new Set();
    for (const group of ["sudo", "wheel", "admin"]) {
      const members = safeExec(`getent group ${group} 2>/dev/null`).trim().split(":")[3];
      if (members) members.split(",").forEach((u) => { if (u.trim()) sudoers.add(u.trim()); });
    }

    return users.map((u) => ({
      name: u.name,
      uid: u.uid,
      shell: u.shell || null,
      canLogin: !/(nologin|\/false)$/.test(u.shell),
      isAdmin: u.uid === 0 || sudoers.has(u.name),
    }));
  } catch {
    return [];
  }
}

// Windows KB / update posture. OSV has no Windows-OS ecosystem, so nothing
// here is matched against OSV. We report installed hotfix KBs, the OS build,
// and — when the Windows Update Agent can be queried — the list of *missing*
// (pending) updates. The server records each missing update as a finding and
// maps its KB to the CVEs it fixes through Microsoft's monthly security-release
// feed (server/msrcFeed.ts); the agent itself claims nothing about CVEs.
function normalizeKb(kb) {
  if (!kb) return null;
  const first = String(kb).split(",")[0].trim();
  if (!first) return null;
  return /^KB/i.test(first) ? first.toUpperCase() : `KB${first}`;
}

// The host's FULL build (major.minor.build.UBR) and the facts that name its
// product in Microsoft's security releases. The Windows Update Agent offers a
// host that is behind only the latest cumulative update, whose own month lists
// only that month's CVEs; the server attaches every CVE fixed in a build newer
// than this one (server/msrcFeed.ts). [System.Environment]::OSVersion cannot
// say: its revision is 0 on Windows 10 and 11. The UBR — the patch level, the
// number after the dot in "OS Build 22631.4317" — is in the registry. A host on
// ARM64 is told apart by the machine's PROCESSOR_ARCHITECTURE, Server Core by
// InstallationType. Any failure prints {} and the server keeps each update's
// own month's CVEs: never "fully patched". Windows PowerShell 5.1 syntax only.
const WINDOWS_BUILD_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false",
  "try {",
  "  $cv = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'",
  "  $arch = ''",
  "  try { $arch = [string](Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment').PROCESSOR_ARCHITECTURE } catch { $arch = '' }",
  "  $build = [string]$cv.CurrentBuildNumber",
  "  if (-not $build) { $build = [string]$cv.CurrentBuild }",
  "  $display = [string]$cv.DisplayVersion",
  "  if (-not $display) { $display = [string]$cv.ReleaseId }",
  "  [pscustomobject]@{",
  "    major = $cv.CurrentMajorVersionNumber; minor = $cv.CurrentMinorVersionNumber; build = $build; ubr = $cv.UBR;",
  "    displayVersion = $display; installationType = [string]$cv.InstallationType; productName = [string]$cv.ProductName; architecture = $arch",
  "  } | ConvertTo-Json -Compress",
  "} catch { '{}' }",
].join("\n");

/**
 * WINDOWS_BUILD_SCRIPT's output → { build: "10.0.22631.4317", displayVersion,
 * installationType, productName, architecture }, or null when the registry
 * did not give all four numbers of the build. Pure.
 */
function parseWindowsBuildReport(text) {
  let o;
  try { o = JSON.parse(String(text || "").replace(/^\uFEFF/, "").trim()); } catch { return null; }
  if (!o || typeof o !== "object") return null;
  const int = (v) => (typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : null);
  const major = int(o.major), minor = int(o.minor), ubr = int(o.ubr);
  const build = /^\d{1,6}$/.test(String(o.build ?? "")) ? Number(o.build) : null;
  if (major === null || minor === null || ubr === null || build === null) return null;
  const str = (v) => (typeof v === "string" && v.trim() ? v.trim().slice(0, 120) : null);
  return {
    build: `${major}.${minor}.${build}.${ubr}`,
    displayVersion: str(o.displayVersion),
    installationType: str(o.installationType),
    productName: str(o.productName),
    architecture: str(o.architecture),
  };
}

function collectWindowsPatchStatus(opts = {}) {
  const hotfixOut = safeExec(
    'powershell -NoProfile -Command "Get-HotFix | Select-Object -ExpandProperty HotFixID"',
    15000,
  );
  const installedKbs = hotfixOut.trim().split(/\r?\n/).map((l) => l.trim()).filter((l) => /^KB/i.test(l));

  const buildOut = safeExec(
    'powershell -NoProfile -Command "[System.Environment]::OSVersion.Version.ToString()"',
    8000,
  );
  const osBuild = buildOut.trim().split(/\r?\n/)[0] || null;
  // The full build from the registry (WINDOWS_BUILD_SCRIPT); null when it
  // could not be read whole — a run cut off at its limit is not parsed.
  const buildRun = runProgram(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(WINDOWS_BUILD_SCRIPT)],
    opts.buildTimeoutMs > 0 ? opts.buildTimeoutMs : 15000,
  );
  const windowsBuild = buildRun.complete ? parseWindowsBuildReport(buildRun.out) : null;

  // Pending/missing updates via the Windows Update Agent (WINDOWS_UPDATE_SEARCH_SCRIPT).
  // On ANY failure pendingAvailable is false and the server creates or resolves
  // no pending-update finding from it — a search that did not run is not a
  // clean bill of health. The agent's own loop uses the asynchronous twin.
  const search = parseWindowsUpdateSearch(runProgram(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(WINDOWS_UPDATE_SEARCH_SCRIPT)],
    opts.searchTimeoutMs > 0 ? opts.searchTimeoutMs : 90000,
  ));
  const pending = search.pending;
  const pendingAvailable = search.pendingAvailable;

  return {
    packageManager: "windows-update",
    upgradable: pending.map((u) => u.kb || u.title).filter(Boolean),
    pending,
    pendingAvailable,
    installedKbs,
    recentlyInstalled: installedKbs.slice(0, 50),
    osBuild,
    windowsBuild,
    ...searchFacts(search),
  };
}

// The Windows Update Agent search, as an administrator's own tools run it:
// - Microsoft Update when it is registered (so SQL Server, Office MSI and
//   Exchange updates are offered too), the host's WSUS when policy names one
//   (reported, so a server on WSUS is recognisable), else Windows Update.
// - Software updates only: drivers are not vulnerabilities, and Defender's
//   definition updates (classification e0789628-…, matched by id because
//   category names are localised) arrive several times a day.
// - Output is UTF-8, so a localised update title arrives whole.
// - Reboot pending and the last successful install are reported alongside.
// - A failure prints {available:false, error:"0x… message"}: the HRESULT says
//   why (0x8024401C WSUS timeout, 0x80072EE2 no network, …).
// Windows PowerShell 5.1 syntax only.
const WINDOWS_UPDATE_SEARCH_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false",
  "$out = [ordered]@{ available = $false }",
  "try {",
  "  $wsus = $null",
  "  try {",
  "    $pol = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate'",
  "    $au = Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU'",
  "    if ($au.UseWUServer -eq 1 -and $pol.WUServer) { $wsus = [string]$pol.WUServer }",
  "  } catch { $wsus = $null }",
  "  $out.wsus = $wsus",
  "  try { $out.rebootRequired = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch { }",
  "  try {",
  "    $d = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate",
  "    if ($d) { $out.lastInstalled = ([datetime]$d).ToUniversalTime().ToString('o') }",
  "  } catch { }",
  "  $session = New-Object -ComObject Microsoft.Update.Session",
  "  $session.ClientApplicationID = 'ExSIEM Agent'",
  "  $searcher = $session.CreateUpdateSearcher()",
  "  $service = 'windows-update'",
  "  if ($wsus) { $service = 'wsus' } else {",
  "    try {",
  "      $mu = @((New-Object -ComObject Microsoft.Update.ServiceManager).Services | Where-Object { $_.ServiceID -eq '7971f918-a847-4430-9279-4a52d1efe18d' })",
  "      if ($mu.Count -gt 0) { $searcher.ServerSelection = 3; $searcher.ServiceID = '7971f918-a847-4430-9279-4a52d1efe18d'; $service = 'microsoft-update' }",
  "    } catch { $service = 'windows-update' }",
  "  }",
  "  $out.service = $service",
  "  $result = $searcher.Search(\"IsInstalled=0 and IsHidden=0 and Type='Software'\")",
  "  $list = New-Object System.Collections.ArrayList",
  "  foreach ($u in $result.Updates) {",
  "    $cats = @($u.Categories)",
  "    if (@($cats | Where-Object { [string]$_.CategoryID -eq 'e0789628-ce08-4437-be74-2495b842f43b' }).Count -gt 0) { continue }",
  "    $released = $null",
  "    try { if ($u.LastDeploymentChangeTime) { $released = ([datetime]$u.LastDeploymentChangeTime).ToString('yyyy-MM-dd') } } catch { }",
  "    $null = $list.Add([pscustomobject]@{ kb = (@($u.KBArticleIDs) -join ','); title = [string]$u.Title; severity = [string]$u.MsrcSeverity; classification = ((@($cats | ForEach-Object { [string]$_.Name })) -join '; '); released = $released })",
  "  }",
  "  $out.updates = @($list)",
  "  $out.available = $true",
  "} catch {",
  "  $out.available = $false",
  "  $out.error = ('0x{0:X8} {1}' -f $_.Exception.HResult, [string]$_.Exception.Message).Trim()",
  "}",
  "$out | ConvertTo-Json -Depth 4 -Compress",
].join("\n");

/**
 * The search script's run ({out, complete}) → { pendingAvailable, pending,
 * service, wsus, rebootRequired, lastInstalled, searchError }. A run cut off
 * at its limit, or output that does not parse, is not a search that completed.
 * Pure.
 */
function parseWindowsUpdateSearch(run) {
  const none = (error) => ({ pendingAvailable: false, pending: [], service: null, wsus: null, rebootRequired: null, lastInstalled: null, searchError: error });
  if (!run || run.complete === false) return none("the search did not finish within its time limit");
  let o;
  try { o = JSON.parse(String(run.out || "").replace(/^\uFEFF/, "").trim()); } catch { return none("the search printed no result"); }
  if (!o || typeof o !== "object") return none("the search printed no result");
  const str = (v, n = 300) => (typeof v === "string" && v.trim() ? v.trim().slice(0, n) : null);
  const facts = {
    service: ["wsus", "microsoft-update", "windows-update"].includes(o.service) ? o.service : null,
    wsus: str(o.wsus, 200),
    rebootRequired: typeof o.rebootRequired === "boolean" ? o.rebootRequired : null,
    lastInstalled: str(o.lastInstalled, 40),
  };
  if (o.available !== true) return { ...none(str(o.error) || "Windows Update could not be searched"), ...facts };
  const list = Array.isArray(o.updates) ? o.updates : (o.updates ? [o.updates] : []);
  const pending = list.map((u) => ({
    kb: normalizeKb(u && u.kb),
    title: str(u && u.title),
    severity: str(u && u.severity, 40),
    classification: str(u && u.classification),
    released: str(u && u.released, 10),
  })).filter((u) => u.title || u.kb);
  return { pendingAvailable: true, pending, ...facts, searchError: null };
}

/** The search's facts the patch status carries besides the pending list. */
function searchFacts(search) {
  return { updateService: search.service, wsusServer: search.wsus, rebootRequired: search.rebootRequired, lastInstalled: search.lastInstalled, searchError: search.searchError };
}

/**
 * collectWindowsPatchStatus without blocking the agent: each PowerShell run is
 * asynchronous, and the search may take as long as a first online scan does
 * (opts.searchTimeoutMs, default 10 minutes).
 */
async function collectWindowsPatchStatusAsync(opts = {}) {
  const ps = (script, ms) => runProgramAsync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShell(script)], ms);
  const hot = await ps("Get-HotFix | Select-Object -ExpandProperty HotFixID", 30000);
  const installedKbs = hot.out.trim().split(/\r?\n/).map((l) => l.trim()).filter((l) => /^KB/i.test(l));
  const buildRun = await ps(WINDOWS_BUILD_SCRIPT, opts.buildTimeoutMs > 0 ? opts.buildTimeoutMs : 15000);
  const windowsBuild = buildRun.complete ? parseWindowsBuildReport(buildRun.out) : null;
  const search = parseWindowsUpdateSearch(await ps(WINDOWS_UPDATE_SEARCH_SCRIPT, opts.searchTimeoutMs > 0 ? opts.searchTimeoutMs : 600000));
  return {
    packageManager: "windows-update",
    upgradable: search.pending.map((u) => u.kb || u.title).filter(Boolean),
    pending: search.pending,
    pendingAvailable: search.pendingAvailable,
    installedKbs,
    recentlyInstalled: installedKbs.slice(0, 50),
    osBuild: windowsBuild ? windowsBuild.build : null,
    windowsBuild,
    ...searchFacts(search),
  };
}

function collectPatchStatus() {
  if (PLATFORM === "win32") {
    return collectWindowsPatchStatus();
  }

  let out = safeExec("apt list --upgradable 2>/dev/null | tail -n +2");
  if (out.trim()) {
    return { packageManager: "apt", upgradable: out.trim().split("\n").map((l) => l.split("/")[0]).filter(Boolean) };
  }

  out = safeExec("dnf check-update -q 2>/dev/null") || safeExec("yum check-update -q 2>/dev/null");
  if (out.trim()) {
    return {
      packageManager: "dnf/yum",
      upgradable: out.trim().split("\n").filter(Boolean).map((l) => l.split(/\s+/)[0]).filter((n) => n && !n.startsWith("Obsoleting")),
    };
  }

  return { packageManager: "unknown", upgradable: [] };
}

function collectFirewallStatus() {
  if (PLATFORM === "win32") {
    const out = safeExec("netsh advfirewall show allprofiles state", 8000);
    return { backend: "windows-firewall", active: /State\s+ON/i.test(out) };
  }

  let out = safeExec("firewall-cmd --state 2>/dev/null");
  if (out.trim()) return { backend: "firewalld", active: out.trim() === "running" };

  out = safeExec("ufw status 2>/dev/null");
  if (out.trim()) return { backend: "ufw", active: /Status:\s*active/i.test(out) };

  out = safeExec("iptables -L -n 2>/dev/null");
  if (out.trim()) {
    const hasFilteringRules = /Chain (INPUT|FORWARD|OUTPUT)/.test(out) && /DROP|REJECT/.test(out);
    return { backend: "iptables", active: hasFilteringRules };
  }

  return { backend: "unknown", active: null };
}

// Application-dependency (SCA) collection — off unless the agent enables it
// and passes roots. Delegates to exsiem-deps.js; never throws.
function collectDependencies(opts) {
  try {
    return deps.collectDependencies(opts || {});
  } catch (e) {
    // A walk that threw finished nothing: truncated, so nothing reads as removed or fixed.
    return { dependencies: [], truncated: true, incompleteEcosystems: [], stats: { error: e && e.message ? e.message : String(e) }, warnings: [String(e && e.message ? e.message : e)], lockfiles: [] };
  }
}

// Describe the OS for the server-side vuln scanners. On Linux, os.type() is just
// "Linux" with no distro, so mapOsToEcosystem() can't pick an OSV ecosystem — read
// /etc/os-release PRETTY_NAME (e.g. "Ubuntu 22.04.3 LTS") so CVE correlation works.
// Falls back to os.type()+os.release() on any error or non-Linux platform.
function osDescription() {
  const fallback = `${os.type()} ${os.release()}`;
  if (os.platform() === "darwin") {
    // os.type()/os.release() say "Darwin 23.2.0" — the kernel, not the product.
    // Nobody can tell from that which macOS a host runs or whether it is
    // current, so report what sw_vers says, with the kernel after it as Linux
    // hosts do: "macOS 14.2.1 (23C71) Darwin 23.2.0".
    const name = safeExec("sw_vers -productName 2>/dev/null").trim();
    const version = safeExec("sw_vers -productVersion 2>/dev/null").trim();
    const build = safeExec("sw_vers -buildVersion 2>/dev/null").trim();
    return describeMacOs(name, version, build, os.release()) || fallback;
  }
  if (os.platform() !== "linux") return fallback;
  try {
    const rel = fs.readFileSync("/etc/os-release", "utf8");
    const m = rel.match(/^PRETTY_NAME="?([^"\n]+)"?/m);
    if (m && m[1]) return `${m[1]} ${os.release()}`;
  } catch { /* fall through */ }
  return fallback;
}

/**
 * "macOS 14.2.1 (23C71) Darwin 23.2.0" from sw_vers's answers and the kernel
 * release; null when sw_vers gave no version. Pure. The product name is always
 * written "macOS" (older releases call themselves "Mac OS X"), which is the
 * word the server's scanners look for.
 */
function describeMacOs(_productName, productVersion, buildVersion, kernelRelease) {
  const version = String(productVersion || "").trim();
  if (!/^\d+(\.\d+)*$/.test(version)) return null;
  const name = "macOS";
  const build = String(buildVersion || "").trim();
  const kernel = String(kernelRelease || "").trim();
  return `${name} ${version}${/^[0-9A-Za-z]+$/.test(build) ? ` (${build})` : ""}${kernel ? ` Darwin ${kernel}` : ""}`;
}

function collectInventory() {
  return { ...inventoryWithoutPatches(), patches: collectPatchStatus() };
}

/** collectInventory, with the Windows Update search run without blocking the agent. */
async function collectInventoryAsync(opts = {}) {
  const base = inventoryWithoutPatches();
  base.patches = PLATFORM === "win32" ? await collectWindowsPatchStatusAsync(opts) : collectPatchStatus();
  return base;
}

function inventoryWithoutPatches() {
  const pk = collectPackagesDetailed();
  return {
    hostname: os.hostname(),
    operatingSystem: osDescription(),
    packages: pk.packages,
    // false: the list is part of what is installed (collectPackagesDetailed),
    // and the server resolves nothing from it.
    packagesComplete: pk.complete,
    ports: collectListeningPorts(),
    users: collectUsers(),
    firewall: collectFirewallStatus(),
  };
}

module.exports = {
  collectInventory,
  collectInventoryAsync,
  collectWindowsPatchStatusAsync,
  WINDOWS_UPDATE_SEARCH_SCRIPT,
  parseWindowsUpdateSearch,
  collectPackages,
  collectPackagesDetailed,
  runCollector,
  WINDOWS_UNINSTALL_SCRIPT,
  WINDOWS_PROFILE_HIVES_SCRIPT,
  parseProfileHives,
  profileHivesWhole,
  WINDOWS_APPX_SCRIPT,
  parseAppxPackages,
  appxListingWhole,
  WINDOWS_BUILD_SCRIPT,
  parseWindowsBuildReport,
  collectWindowsPatchStatus,
  encodePowerShell,
  mergeInstalledSoftware,
  collectListeningPorts,
  collectUsers,
  collectPatchStatus,
  collectFirewallStatus,
  collectDependencies,
  // Pure parsers, exported so the gates can feed them recorded tool output.
  parseDpkgPackages,
  parseRpmPackages,
  parseApkInstalled,
  parseGetPackageCsv,
  describeMacOs,
  // macOS package managers (the gates point them at stand-in directories and a stand-in port).
  readHomebrewCellar,
  homebrewKegVersion,
  parsePortInstalled,
  readMacPorts,
  collectMacPackageManagers,
  // Linux snaps and Flatpaks (the gates point them at stand-in trees).
  parseSnapYaml,
  readSnaps,
  flatpakInstallations,
  appstreamVersion,
  AppStreamError,
  APPSTREAM_LIMITS: { maxComponents: APPSTREAM_MAX_COMPONENTS, maxDepth: APPSTREAM_MAX_DEPTH, maxTags: APPSTREAM_MAX_TAGS },
  readFlatpakVersion,
  readFlatpaks,
  collectLinuxAppPackages,
  // The command runner every collector uses, so a gate can check its output limit.
  safeExec,
};
