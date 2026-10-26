/** ExSIEM — release regression test. */
/**
 * A Windows agent lists the software installed for each signed-in user, not
 * only the software installed for the machine.
 *
 * Found by the Windows audit of the agent's vulnerability path. The agent runs
 * as SYSTEM (packaging/msi/msi-configure.js), and Get-Package's Programs
 * provider reads the machine's uninstall keys plus the CURRENT user's — which
 * under SYSTEM is SYSTEM's own hive. Chrome, Zoom, Slack, Teams, VS Code and
 * Discord each install per user by default when the user is not an
 * administrator, under HKEY_USERS\<SID>, and none of it was ever listed, so
 * none of it was ever assessed — on the machines where users install their own
 * software, the exposure an attacker reaches first.
 *
 * The agent now also reads the uninstall keys every inventory tool reads — the
 * machine's in both registry views, and every loaded user hive — through
 * WINDOWS_UNINSTALL_SCRIPT (agent/exsiem-inventory.js), run as
 * -EncodedCommand, UTF-8, Windows PowerShell 5.1 syntax. Proven here:
 *   1. the script itself, RUN in PowerShell against a registry stood in by a
 *      Get-ItemProperty that answers per path: what it lists and leaves out;
 *   2. the agent's Windows branch, through the real collector with a stand-in
 *      powershell.exe on PATH: merged with Get-Package, each program once, and
 *      partial when the registry listing is empty or cut off;
 *   3. a per-user VS Code reaching a finding through the software scan;
 *   4. docs and CI.
 * Not exercised: a real Windows registry. A user who is not signed in has no
 * hive loaded; their software is read from a copy of their hive, gated by
 * tests/windows-agents-list-software-of-users-who-are-signed-out.test.ts.
 *
 * Run: npx tsx tests/windows-agents-list-software-installed-for-each-user.test.ts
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

const script: string = inv.WINDOWS_UNINSTALL_SCRIPT;

// ───────────────────────── 1. the script, run in PowerShell
console.log("\n1. the uninstall-registry script, run in PowerShell");
{
  ok(/'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\\*'/.test(script)
    && /'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\\*'/.test(script)
    && /'Registry::HKEY_USERS\\\*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\\*'/.test(script),
    "it reads the machine's uninstall keys in both registry views AND every loaded user hive (HKEY_USERS\\*)");
  // Pinned as text: PowerShell 7 writes UTF-8 to a pipe already, so the run
  // below cannot tell; Windows PowerShell 5.1 writes the OEM code page without it.
  ok(/^\[Console\]::OutputEncoding = New-Object System\.Text\.UTF8Encoding \$false$/m.test(script),
    "the script switches its output to UTF-8 (no BOM) before writing anything");
  // Windows PowerShell 5.1 is what powershell.exe is; none of 7's syntax.
  ok(!/\?\?|\?\.|\s\?\s[^:]+\s:\s|-Parallel|\)\s*&&|\)\s*\|\|/.test(script), "Windows PowerShell 5.1 syntax: no ??, ?., ternary, -Parallel or pipeline chains");

  const candidates = [process.env.PWSH, process.platform === "win32" ? "powershell.exe" : null, "pwsh"].filter(Boolean) as string[];
  const shell = candidates.find((c) => { try { execFileSync(c, ["-NoProfile", "-Command", "1"], { stdio: "ignore" }); return true; } catch { return false; } });
  if (!shell) {
    notVerified("the uninstall-registry script in PowerShell (no pwsh/powershell; set PWSH=<path>)");
  } else {
    // Functions take precedence over cmdlets: this Get-ItemProperty answers
    // each path the script asks for with entries shaped like that hive's.
    const registry = `function Get-ItemProperty { param($Path)
  foreach ($p in $Path) {
    if ($p -like 'HKLM:*WOW6432Node*') { [pscustomobject]@{DisplayName='7-Zip 23.01'; DisplayVersion='23.01'} }
    elseif ($p -like 'HKLM:*') {
      [pscustomobject]@{DisplayName='Google Chrome'; DisplayVersion='130.0.6723.92'}
      [pscustomobject]@{DisplayName='Hidden Component'; DisplayVersion='1.0'; SystemComponent=1}
      [pscustomobject]@{DisplayName='Update for Microsoft Office'; DisplayVersion='1'; ParentKeyName='Office16'}
      [pscustomobject]@{DisplayName='Security Update KB5005'; ReleaseType='Security Update'}
      [pscustomobject]@{DisplayVersion='9.9'}
    }
    elseif ($p -like 'Registry::HKEY_USERS\\*') {
      [pscustomobject]@{DisplayName='Zoom Workplace'; DisplayVersion='6.2.5 (47909)'}
      [pscustomobject]@{DisplayName='Microsoft Visual Studio Code (User)'; DisplayVersion='1.95.1'}
      [pscustomobject]@{DisplayName='Résumé Builder'; DisplayVersion=$null}
    }
  }
}
`;
    const out = execFileSync(shell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", inv.encodePowerShell(registry + script)], { encoding: "utf8" });
    const rows = inv.parseGetPackageCsv(out);
    const names = rows.map((r: any) => r.name);
    ok(names.includes("Microsoft Visual Studio Code (User)") && names.includes("Zoom Workplace"),
      `the per-user programs (HKEY_USERS) are listed (${names.join(" | ")})`);
    ok(names.includes("Google Chrome") && names.includes("7-Zip 23.01"), "…with the machine's, from both registry views");
    ok(!names.includes("Hidden Component") && !names.some((n: string) => /Update for|KB5005/.test(n)) && rows.length === 5,
      "entries Windows hides (SystemComponent), updates to another product (ParentKeyName) and Windows updates (ReleaseType) are left out, and so is a nameless key");
    ok(names.includes("Résumé Builder"), "a non-ASCII name arrives intact: the output is UTF-8, not the OEM code page");
    ok(rows.find((r: any) => r.name === "Résumé Builder")?.version === null && rows.find((r: any) => r.name === "Zoom Workplace")?.version === "6.2.5 (47909)",
      "a program without a version keeps its row (version null); a version is passed through as written");
    let bare: string;
    try { bare = execFileSync(shell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", inv.encodePowerShell(script)], { encoding: "utf8" }); } catch (e: any) { bare = e.stdout ?? ""; }
    if (process.platform !== "win32") {
      ok(inv.parseGetPackageCsv(bare).length === 0 && !/error|exception/i.test(bare),
        "with no registry at all the script prints nothing (no error text read as a program) — and the agent then calls the list partial (section 2)");
    }
  }
}

// ───────────────────────── 2. the agent's Windows branch, through the real collector
console.log("\n2. the agent's Windows branch: merged, each program once, partial when the registry listing is not whole");
const fakeBin = mkdtempSync(join(tmpdir(), "exsiem-fake-ps-"));
const realPath = process.env.PATH;
try {
  if (process.platform === "win32") {
    ok(true, "(the stand-in powershell.exe is a POSIX script; this section runs on Linux and macOS CI)");
  } else {
    const argsFile = join(fakeBin, "args.txt");
    // A stand-in powershell.exe: Get-Package answers one list, the encoded
    // registry script another; FAKE_PS_MODE decides what the registry does.
    // The signed-out users' script (WINDOWS_PROFILE_HIVES_SCRIPT, its own gate:
    // tests/windows-agents-list-software-of-users-who-are-signed-out.test.ts)
    // is the other -EncodedCommand; here every user is signed in.
    writeFileSync(join(fakeBin, "powershell.exe"), `#!/bin/sh
case "$*" in
  *Get-Package*)
    [ "$FAKE_PS_MODE" = "pkg-hangs" ] && { printf '"Name","Version"\\r\\n"Google Chrome","130.0.6723.92"\\r\\n'; sleep 10; }
    printf '"Name","Version"\\r\\n"Google Chrome","130.0.6723.92"\\r\\n"PSReadLine","2.0.0"\\r\\n"Zoom","5.17.11"\\r\\n' ;;
  *-EncodedCommand*)
    for a in "$@"; do last="$a"; done; printf '%s\\n' "$last" >> "${argsFile}"
    [ "$last" = "${inv.encodePowerShell(inv.WINDOWS_PROFILE_HIVES_SCRIPT)}" ] && { printf '{"profiles":[],"programs":[]}\\r\\n'; exit 0; }
    # The Store and MSIX listing: its own gate (tests/windows-agents-list-store-and-msix-apps.test.ts).
    [ "$last" = "${inv.encodePowerShell(inv.WINDOWS_APPX_SCRIPT)}" ] && { printf '{"status":"read","packages":[]}\\r\\n'; exit 0; }
    case "$FAKE_PS_MODE" in
      reg-empty) exit 1 ;;
      reg-hangs) printf '"Name","Version"\\r\\n"Google Chrome","130.0.6723.92"\\r\\n'; sleep 10 ;;
      *) printf '"Name","Version"\\r\\n"GOOGLE CHROME","130.0.6723.92"\\r\\n"Microsoft Visual Studio Code (User)","1.95.1"\\r\\n"Zoom","6.2.5"\\r\\n' ;;
    esac ;;
esac
`);
    chmodSync(join(fakeBin, "powershell.exe"), 0o755);
    process.env.PATH = `${fakeBin}:${realPath}`;
    const run = (mode: string, timeoutMs = 5000) => { process.env.FAKE_PS_MODE = mode; return inv.collectPackagesDetailed({ platform: "win32", timeoutMs }); };

    const both = run("ok");
    const names = both.packages.map((p: any) => p.name);
    ok(names.includes("Microsoft Visual Studio Code (User)") && names.includes("PSReadLine"), `Get-Package's list and the registry's are merged (${names.join(" | ")})`);
    ok(names.filter((n: string) => n.toLowerCase() === "google chrome").length === 1, "…a program both list is listed once (the name compared without case)");
    ok(both.packages.filter((p: any) => p.name === "Zoom").map((p: any) => p.version).sort().join() === "5.17.11,6.2.5",
      "…and one program at two versions — a machine-wide Zoom and a user's own — stays two, each assessed");
    ok(both.complete === true, "both listings whole: the list is complete");
    const encoded = existsSync(argsFile) ? readFileSync(argsFile, "utf8").split("\n").filter(Boolean) : [];
    ok(encoded.some((e) => Buffer.from(e, "base64").toString("utf16le") === script), "the registry script is passed as -EncodedCommand (UTF-16LE base64), byte for byte");

    const empty = run("reg-empty");
    ok(empty.complete === false && empty.packages.some((p: any) => p.name === "Google Chrome"),
      "a registry listing that returned nothing makes the list partial (the machine's keys are never empty), keeping Get-Package's rows");
    const t0 = Date.now();
    const hung = run("reg-hangs", 400);
    ok(hung.complete === false && Date.now() - t0 < 5000, "a registry listing cut off at its time limit makes the list partial, and is not waited for");
    const pkgHung = run("pkg-hangs", 400);
    ok(pkgHung.complete === false, "…as does a Get-Package cut off at its limit");
  }
} finally {
  process.env.PATH = realPath;
  delete process.env.FAKE_PS_MODE;
  rmSync(fakeBin, { recursive: true, force: true });
}

// ───────────────────────── 3. a per-user program reaches a finding
console.log("\n3. a per-user VS Code is assessed like any other program");
{
  const merged = inv.mergeInstalledSoftware(
    [{ name: "Google Chrome", version: "130.0.6723.92" }],
    [{ name: "google chrome", version: "130.0.6723.92" }, { name: "Microsoft Visual Studio Code (User)", version: "1.95.1" }],
  );
  ok(merged.length === 2, "mergeInstalledSoftware: each program once");
  const nvd: NvdFetchLike = async (url) => {
    const vscode = /visual_studio_code/.test(decodeURIComponent(url));
    return { ok: true, status: 200, json: async () => (vscode ? { vulnerabilities: [{ cve: {
      id: "CVE-2026-7001", descriptions: [{ lang: "en", value: "VS Code" }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.8 } }] },
      configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:microsoft:visual_studio_code:*:*:*:*:*:*:*:*", versionEndExcluding: "1.96.0" }] }] }],
    } }] } : { vulnerabilities: [] }) } as any;
  };
  const rows: any[] = [];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(t, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status)) as any; },
    async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
    async createAlert(a: any) { return a; },
  };
  clearNvdCache(); clearVulnerabilityAlertCache();
  await runSoftwareScan({ tenantId: "t", hostname: "laptop-07", operatingSystem: "Windows_NT 10.0.22631", packages: merged }, store, nvd);
  ok(rows.length === 1 && rows[0].vulnId === "CVE-2026-7001" && rows[0].packageVersion === "1.95.1",
    `the per-user VS Code 1.95.1 becomes a finding (${rows.map((r) => `${r.vulnId} ${r.packageName} ${r.packageVersion}`).join("; ") || "none"})`);
}

// ───────────────────────── 4. docs and CI
console.log("\n4. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/installed for a single user/i.test(flat("README.md")), "README says Windows agents list software installed for a single user");
  // Until the signed-out users' hives were read (from a copy), this pinned the
  // limit "a user who is not signed in is not listed"; that is now the other
  // gate's to pin, the other way round.
  ok(/HKEY_USERS\\<SID>\\…\\Uninstall/.test(read("agent/README.md")), "agent/README.md says where it is read from");
  ok(/npx tsx tests\/windows-agents-list-software-installed-for-each-user\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
