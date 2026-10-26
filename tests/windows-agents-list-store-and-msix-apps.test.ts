/** ExSIEM — release regression test. */
/**
 * A Windows agent lists the Store and MSIX apps — which neither the uninstall
 * registry nor Get-Package holds — and the server matches the one whose CPE
 * and version are certain (the Store's Python), naming the package to update.
 *
 * Found: installed software on Windows was the uninstall registry (HKLM in
 * both views, HKEY_USERS, signed-out users' hives) merged with Get-Package.
 * A packaged app is in neither: the new Microsoft Teams (MSTeams, MSIX only),
 * the Store's Python, Windows Terminal, PowerShell 7 from the Store, WhatsApp,
 * Spotify … were never listed, so never assessed.
 *
 * Now: WINDOWS_APPX_SCRIPT (agent/exsiem-inventory.js) runs
 * `Get-AppxPackage -AllUsers` as -EncodedCommand in its own PowerShell run,
 * UTF-8, Windows PowerShell 5.1 syntax; frameworks, resource packages, bundles
 * and inbox system apps (SignatureKind System) are left out; its status is
 * "read" only for a listing that returned without an error, "absent" only
 * where the AppX Deployment Service does not exist; anything else makes the
 * package list partial. Entries carry manager "msix". The server
 * (server/nvdFeed.ts MSIX_PACKAGES) matches only the Store's Python, its
 * package version translated by CPython's own scheme (3.12.2032.0 → 3.12.7).
 *
 * Proven here: the script RUN in PowerShell with a stand-in Get-AppxPackage
 * (Get-AppxPackage does not exist off Windows) returning objects shaped as
 * Windows PowerShell's; the agent's Windows branch with a stand-in
 * powershell.exe; the matcher and the scan; docs and CI.
 * Not exercised: a real Windows, a real Get-AppxPackage, NVD itself.
 *
 * Run: npx tsx tests/windows-agents-list-store-and-msix-apps.test.ts
 *      (section 1 needs PowerShell: pwsh, powershell, or PWSH=<path>)
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.NVD_STORE_ENABLED = "false";
process.env.NVD_API_KEY = "gate-key";               // the fake NVD's pace: 0.6 s between requests, not 6 s
delete process.env.NVD_MATCHING_ENABLED;
delete process.env.EXSIEM_OFFLINE;

import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync, mkdtempSync, writeFileSync, chmodSync, rmSync, existsSync } from "fs";
import { tmpdir } from "os";
import { execFileSync } from "child_process";
import { createRequire } from "module";
import { MSIX_PACKAGES, curatedProducts, matchInstalledSoftware, productKeyOf, storePythonRelease, targetFor, clearNvdCache, type NvdFetchLike } from "../server/nvdFeed";
import { runSoftwareScan, type VulnFindingStore } from "../server/vulnScanner";
import { clearVulnerabilityAlertCache } from "../server/vulnerabilityAlerts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const inv = createRequire(import.meta.url)("../agent/exsiem-inventory.js");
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
const script: string = inv.WINDOWS_APPX_SCRIPT;

// Packages as Windows PowerShell 5.1's Get-AppxPackage -AllUsers returns them (AppxPackage
// objects: every property it has, PackageUserInformation per user).
const pkg = (name: string, version: string, o: Record<string, string> = {}) => {
  const publisher = o.publisher ?? "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
  const publisherId = o.publisherId ?? "8wekyb3d8bbwe";
  const arch = o.arch ?? "X64";
  const full = `${name}_${version}_${arch.toLowerCase()}_${o.resourceId ?? ""}_${publisherId}`;
  return `[pscustomobject]@{ Name='${name}'; Publisher='${publisher}'; Architecture='${arch}'; ResourceId='${o.resourceId ?? ""}'; Version='${version}'; ` +
    `PackageFullName='${full}'; InstallLocation='C:\\Program Files\\WindowsApps\\${full}'; IsFramework=$${o.framework === "1" ? "true" : "false"}; ` +
    `PackageFamilyName='${name}_${publisherId}'; PublisherId='${publisherId}'; PackageUserInformation=@('S-1-5-21-3623811015-3361044348-30300820-1013 [alice]: Installed'); ` +
    `IsResourcePackage=$${o.resource === "1" ? "true" : "false"}; IsBundle=$${o.bundle === "1" ? "true" : "false"}; IsDevelopmentMode=$false; NonRemovable=$false; ` +
    `IsPartiallyStaged=$false; SignatureKind='${o.signature ?? "Store"}'; Status='Ok' }`;
};
const INSTALLED = [
  pkg("MSTeams", "24243.1309.3132.617"),
  pkg("PythonSoftwareFoundation.Python.3.12", "3.12.2032.0", { publisher: "CN=4975D53F-AA7E-49A5-8B49-EA4FDC1BB66B", publisherId: "qbz5n2kfra8p0" }),
  pkg("Microsoft.WindowsTerminal", "1.21.2911.0"),
  pkg("Microsoft.PowerShell", "7.4.6.0"),
  pkg("5319275A.WhatsAppDesktop", "2.2440.9.0", { publisher: "CN=24803D75-212C-471A-BC57-9EF86AB91435", publisherId: "cv1g1gvanyjgm" }),
  pkg("Mozilla.Firefox", "131.0.3.0", { publisher: "CN=082E9164-EE6C-4EC8-B62C-441FAE7BEFA1", publisherId: "n80bbvh6b1yt2" }),
  pkg("Contoso.LineOfBusiness", "2.4.0.0", { publisher: "CN=Contoso IT", publisherId: "abcd1234efgh5", signature: "Developer" }),
  // Not programs: frameworks, a resource pack, a bundle, inbox system apps.
  pkg("Microsoft.VCLibs.140.00.UWPDesktop", "14.0.33728.0", { framework: "1" }),
  pkg("Microsoft.UI.Xaml.2.8", "8.2310.30001.0", { framework: "1" }),
  pkg("Microsoft.WindowsTerminal", "1.21.2911.0", { resource: "1", resourceId: "split.scale-125" }),
  pkg("SpotifyAB.SpotifyMusic", "1.248.361.0", { bundle: "1", publisherId: "zpdnekdrzrea0" }),
  pkg("Microsoft.Windows.ShellExperienceHost", "10.0.22621.4111", { signature: "System", publisherId: "cw5n1h2txyewy" }),
  pkg("Microsoft.AAD.BrokerPlugin", "1000.22621.1.0", { signature: "System", publisherId: "cw5n1h2txyewy" }),
];
const stub = (mode: string) => {
  const appx = mode === "no-cmdlet-service" || mode === "no-cmdlet-no-service" ? "" : `function Get-AppxPackage { [CmdletBinding()] param([switch]$AllUsers, [string]$Name)
  if (-not $AllUsers) { throw 'the stand-in answers only -AllUsers: the agent lists every user, not SYSTEM' }
  ${mode === "denied" ? "throw [System.UnauthorizedAccessException]::new('Access is denied.')" : ""}
  ${mode === "service-down" ? "$PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new([System.Exception]::new('Deployment failed with HRESULT: 0x80073D02'), 'AppxFail', 'NotSpecified', $null))" : ""}
  ${(mode === "one" ? INSTALLED.slice(1, 2) : mode === "empty" ? [] : INSTALLED).join("\n  ")}
  ${mode === "one-user-unreadable" ? "Write-Error 'Element not found. (Exception from HRESULT: 0x80070490)'" : ""}
}
`;
  const svc = mode === "no-cmdlet-service" ? "function Get-Service { [CmdletBinding()] param($Name) [pscustomobject]@{ Name = 'AppXSvc'; Status = 'Stopped' } }\n"
    : mode === "no-cmdlet-no-service" ? "function Get-Service { [CmdletBinding()] param($Name) }\n" : "";
  return appx + svc;
};

// ───────────────────────── 1. the script, run in PowerShell
console.log("\n1. the Store and MSIX listing, run in PowerShell with a stand-in Get-AppxPackage");
const outputs: Record<string, string> = {};
{
  ok(/Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue -ErrorVariable failures/.test(script), "it asks for every user's packages (-AllUsers), keeping per-package errors");
  ok(/^\[Console\]::OutputEncoding = New-Object System\.Text\.UTF8Encoding \$false$/m.test(script), "the script switches its output to UTF-8 (no BOM) before writing anything — pinned as text: PowerShell 7 writes UTF-8 to a pipe already");
  ok(!/\?\?|\?\.|\s\?\s[^:]+\s:\s|-Parallel|\)\s*&&|\)\s*\|\||Import-Module Appx -UseWindowsPowerShell/.test(script), "Windows PowerShell 5.1 syntax: no ??, ?., ternary, -Parallel, pipeline chains");
  ok(/^\$status = 'failed'$/m.test(script), "the status starts as failed: only a listing that returned cleanly is \"read\"");

  const candidates = [process.env.PWSH, process.platform === "win32" ? "powershell.exe" : null, "pwsh"].filter(Boolean) as string[];
  const shell = candidates.find((c) => { try { execFileSync(c, ["-NoProfile", "-Command", "1"], { stdio: "ignore" }); return true; } catch { return false; } });
  if (!shell) {
    notVerified("the Store and MSIX script in PowerShell (no pwsh/powershell; set PWSH=<path>)");
  } else {
    for (const mode of ["ok", "one", "empty", "one-user-unreadable", "denied", "service-down", "no-cmdlet-service", "no-cmdlet-no-service"]) {
      try { outputs[mode] = execFileSync(shell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", inv.encodePowerShell(stub(mode) + script)], { encoding: "utf8" }); }
      catch (e: any) { outputs[mode] = `exit ${e.status}: ${e.stdout ?? ""}`; }
    }
    const r = inv.parseAppxPackages(outputs.ok);
    const names = (r?.packages ?? []).map((p: any) => `${p.name}@${p.version}`);
    ok(r?.status === "read" && names.join(" ") === "MSTeams@24243.1309.3132.617 PythonSoftwareFoundation.Python.3.12@3.12.2032.0 Microsoft.WindowsTerminal@1.21.2911.0 Microsoft.PowerShell@7.4.6.0 5319275A.WhatsAppDesktop@2.2440.9.0 Mozilla.Firefox@131.0.3.0 Contoso.LineOfBusiness@2.4.0.0",
      `every user's Store and MSIX apps, by identity name and version, sideloaded ones included (${r?.status}: ${names.join(" ")})`);
    ok(!names.some((n: string) => /VCLibs|UI\.Xaml/.test(n)), "frameworks are left out (parts of other packages, not programs)");
    ok(names.filter((n: string) => n.startsWith("Microsoft.WindowsTerminal@")).length === 1 && !names.some((n: string) => n.startsWith("SpotifyAB.")),
      "a resource package and a bundle are not a second install");
    ok(!names.some((n: string) => /ShellExperienceHost|AAD\.BrokerPlugin/.test(n)), "inbox system apps (SignatureKind System, serviced by Windows Update) are left out");
    ok(r?.packages.every((p: any) => p.manager === "msix"), "each entry carries manager \"msix\"");
    const one = inv.parseAppxPackages(outputs.one);
    ok(one?.status === "read" && one.packages.length === 1 && one.packages[0].name === "PythonSoftwareFoundation.Python.3.12", "one package is still a list of one");
    ok(inv.parseAppxPackages(outputs.empty)?.status === "read" && inv.parseAppxPackages(outputs.empty)?.packages.length === 0, "no Store apps at all (a server): read, and empty");
    const unreadable = inv.parseAppxPackages(outputs["one-user-unreadable"]);
    ok(unreadable?.status === "failed" && unreadable.packages.length === 7, `one registration that could not be read: failed — with the packages that were (${outputs["one-user-unreadable"].trim().slice(0, 60)})`);
    ok(inv.parseAppxPackages(outputs.denied)?.status === "failed", `-AllUsers denied (not an administrator): failed (${outputs.denied.trim().slice(0, 60)})`);
    ok(inv.parseAppxPackages(outputs["service-down"])?.status === "failed", "the deployment service failing: failed");
    ok(inv.parseAppxPackages(outputs["no-cmdlet-service"])?.status === "failed", "no Get-AppxPackage where the AppX Deployment Service exists: failed (the module did not load), not \"no apps\"");
    ok(inv.parseAppxPackages(outputs["no-cmdlet-no-service"])?.status === "absent", "no Get-AppxPackage and no AppX Deployment Service: absent — no packaged app can be installed there");
  }
  ok(inv.parseAppxPackages('\ufeff{"status":"read","packages":{"Name":"MSTeams","Version":"24243.1309.3132.617"}}')?.packages[0]?.name === "MSTeams",
    "Windows PowerShell's single object for a one-element list, and a byte-order mark, are read");
  ok(inv.parseAppxPackages("Get-AppxPackage : Access is denied.") === null && inv.parseAppxPackages('{"packages":[]}') === null, "output that is not the script's result is no result");
  ok(inv.appxListingWhole({ status: "read", packages: [] }) && inv.appxListingWhole({ status: "absent", packages: [] })
    && !inv.appxListingWhole({ status: "failed", packages: [] }) && !inv.appxListingWhole({ status: "something new", packages: [] }) && !inv.appxListingWhole(null),
    "the rule: whole when read, or when there is no MSIX at all; failed, an unknown status or no result is partial");
}

// ───────────────────────── 2. the agent's Windows branch
console.log("\n2. the agent's Windows branch: the Store and MSIX apps beside the registry's, partial when that listing is not whole");
const fakeBin = mkdtempSync(join(tmpdir(), "exsiem-fake-ps-appx-"));
const realPath = process.env.PATH;
let collected: { packages: any[]; complete: boolean } = { packages: [], complete: false };
try {
  if (process.platform === "win32") {
    ok(true, "(the stand-in powershell.exe is a POSIX script; this section runs on Linux and macOS CI)");
  } else {
    const UNINSTALL = inv.encodePowerShell(inv.WINDOWS_UNINSTALL_SCRIPT);
    const HIVES = inv.encodePowerShell(inv.WINDOWS_PROFILE_HIVES_SCRIPT);
    const APPX = inv.encodePowerShell(script);
    const argsFile = join(fakeBin, "encoded.txt");
    const appxOut = (outputs.ok || '{"status":"read","packages":[{"Name":"MSTeams","Version":"24243.1309.3132.617"},{"Name":"PythonSoftwareFoundation.Python.3.12","Version":"3.12.2032.0"}]}').trim().replace(/'/g, "");
    writeFileSync(join(fakeBin, "powershell.exe"), `#!/bin/sh
case "$*" in
  *Get-Package*) printf '"Name","Version"\\r\\n"Google Chrome","130.0.6723.92"\\r\\n' ;;
  *-EncodedCommand*)
    for a in "$@"; do last="$a"; done
    if [ "$last" = "${UNINSTALL}" ]; then printf 'uninstall\\n' >> "${argsFile}"; printf '"Name","Version"\\r\\n"Google Chrome","130.0.6723.92"\\r\\n"7-Zip 23.01 (x64)","23.01"\\r\\n'; exit 0; fi
    if [ "$last" = "${HIVES}" ]; then printf 'hives\\n' >> "${argsFile}"; printf '{"profiles":[],"programs":[]}\\r\\n'; exit 0; fi
    if [ "$last" = "${APPX}" ]; then
      printf 'appx\\n' >> "${argsFile}"
      case "$FAKE_APPX" in
        read) printf '%s\\r\\n' '${appxOut}' ;;
        failed) printf '{"status":"failed","packages":[{"Name":"MSTeams","Version":"24243.1309.3132.617"}]}\\r\\n' ;;
        absent) printf '{"status":"absent","packages":[]}\\r\\n' ;;
        garbage) printf 'Get-AppxPackage : Access is denied.\\r\\n' ;;
        hang) printf '{"status":"read","packages":[]}'; sleep 10 ;;
      esac
      exit 0
    fi
    printf 'unknown script\\n' >> "${argsFile}" ;;
esac
`);
    chmodSync(join(fakeBin, "powershell.exe"), 0o755);
    process.env.PATH = `${fakeBin}:${realPath}`;
    const collect = (mode: string, timeoutMs = 5000) => {
      process.env.FAKE_APPX = mode; rmSync(argsFile, { force: true });
      const pk = inv.collectPackagesDetailed({ platform: "win32", timeoutMs });
      return { ...pk, scripts: existsSync(argsFile) ? readFileSync(argsFile, "utf8").trim().split("\n") : [] };
    };
    const whole = collect("read");
    collected = whole;
    const listed = whole.packages.map((p: any) => `${p.manager ?? "app"}:${p.name}`);
    ok(listed.includes("app:Google Chrome") && listed.includes("msix:MSTeams") && listed.includes("msix:PythonSoftwareFoundation.Python.3.12"),
      `the Store and MSIX apps are listed beside Get-Package's and the registry's (${listed.join(" | ")})`);
    ok(whole.complete === true, "every listing whole: complete");
    ok(JSON.stringify(whole.scripts) === JSON.stringify(["uninstall", "hives", "appx"]), `the Store listing is its own run, passed as -EncodedCommand byte for byte (${whole.scripts.join(", ")})`);
    const failedRun = collect("failed");
    ok(failedRun.complete === false && failedRun.packages.some((p: any) => p.name === "MSTeams"), "a listing that came back failed makes the list partial — the packages it did read are still listed");
    ok(collect("garbage").complete === false, "output that is not the script's result makes it partial");
    const t0 = Date.now();
    ok(collect("hang", 400).complete === false && Date.now() - t0 < 8000, "a listing cut off at its time limit makes it partial, even when what it printed parses, and is not waited for");
    ok(collect("absent").complete === true, "a Windows without MSIX at all: whole");
  }
} finally {
  process.env.PATH = realPath;
  delete process.env.FAKE_APPX;
  rmSync(fakeBin, { recursive: true, force: true });
}

// ───────────────────────── 3. the matcher: a Store app by its identity name
console.log("\n3. a Store or MSIX app is matched by its identity name, only where CPE and version are certain");
{
  const t = (name: string, version: string) => {
    const x = targetFor({ name, version, origin: "msix" });
    return x ? `${x.cpes.map(productKeyOf).join("+")} | ${x.label} | ${x.version}${x.unassessable ? " | undecided" : ""}` : null;
  };
  ok(t("PythonSoftwareFoundation.Python.3.12", "3.12.2032.0") === "python:python | Python (MSIX PythonSoftwareFoundation.Python.3.12) | 3.12.7",
    `the Store's Python 3.12 at package version 3.12.2032.0 is CPython 3.12.7, python:python, named for the package (${t("PythonSoftwareFoundation.Python.3.12", "3.12.2032.0")})`);
  const py = (v: string, id = "PythonSoftwareFoundation.Python.3.12") => storePythonRelease(id.match(MSIX_PACKAGES[0].name)!, v);
  ok(py("3.12.240.0") === "3.12.0" && py("3.12.2288.0") === "3.12.8" && py("3.11.2544.0", "PythonSoftwareFoundation.Python.3.11") === "3.11.9" && py("3.13.2288.0", "PythonSoftwareFoundation.Python.3.13") === "3.13.8",
    "CPython's scheme: micro << 8 | level << 4 | serial (240 = 3.x.0, 2288 = .8, 2544 = .9)");
  ok(t("PythonSoftwareFoundation.Python.3.13", "3.13.194.0") === " | Python (MSIX PythonSoftwareFoundation.Python.3.13) | 3.13.194.0 | undecided"
    && t("PythonSoftwareFoundation.Python.3.12", "3.11.2032.0")?.endsWith("undecided") && t("PythonSoftwareFoundation.Python.3.12", "3.12.7.0")?.endsWith("undecided"),
    "a release candidate (0xC2), a version of another X.Y, and one not in the scheme are recognised and decided by nothing");
  ok(targetFor({ name: "PythonSoftwareFoundation.Python.3.12", version: "", origin: "msix" })?.version === "", "…and one without a version is versionless (its findings stand)");
  ok(["MSTeams", "Microsoft.WindowsTerminal", "Microsoft.PowerShell", "Mozilla.Firefox", "Mozilla.MozillaFirefox", "5319275A.WhatsAppDesktop", "SpotifyAB.SpotifyMusic",
    "PythonSoftwareFoundation.PythonManager", "PythonSoftwareFoundation.Python.3.12.Extra"].every((n) => t(n, "1.0.0.0") === null),
    "the new Teams, Firefox's MSIX (one identity for release and ESR), Terminal, PowerShell, WhatsApp, Spotify, the Python install manager: matched to nothing");
  ok(targetFor({ name: "Slack", version: "4.41.105.0" })?.label === "Slack" && t("Slack", "4.41.105.0") === null,
    "an identity name with origin msix never reaches the display-name map: a package whose identity spells a display-name key (\"Slack\") is still matched only through MSIX_PACKAGES");

  const doc = { vulnerabilities: [{ cve: { id: "CVE-2024-12254", descriptions: [], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5 } }] },
    configurations: [{ nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", versionStartIncluding: "3.12.0", versionEndExcluding: "3.12.9" }] }] }] } }] };
  const nvd: NvdFetchLike = async () => ({ ok: true, status: 200, json: async () => doc } as any);
  clearNvdCache();
  const two = (await matchInstalledSoftware([{ name: "Python", version: "3.12.7" }, { name: "PythonSoftwareFoundation.Python.3.12", version: "3.12.2032.0", origin: "msix" }], nvd, { platform: "windows", sleep: async () => {} }))
    .matches.map((m) => `${m.cveId} ${m.packageName} ${m.installedVersion}`).sort();
  ok(JSON.stringify(two) === JSON.stringify(["CVE-2024-12254 Python (MSIX PythonSoftwareFoundation.Python.3.12) 3.12.7", "CVE-2024-12254 Python 3.12.7"]),
    `a Store Python beside a python.org one at the same version: two installs, two findings — a Store app carries no application listing of its own (${JSON.stringify(two)})`);
}

// ───────────────────────── 4. the collector's output, through runSoftwareScan
console.log("\n4. what the collector listed, through runSoftwareScan on a Windows host");
{
  const docs: Record<string, any> = {
    "a:python:python": { vulnerabilities: [{ cve: { id: "CVE-2024-12254", descriptions: [{ lang: "en", value: "asyncio memory" }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5 } }] },
      configurations: [{ nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", versionStartIncluding: "3.12.0", versionEndExcluding: "3.12.9" }] }] }] } }] },
  };
  const asked: string[] = [];
  const nvd: NvdFetchLike = async (url) => {
    const k = decodeURIComponent(new URL(url).searchParams.get("virtualMatchString") ?? "").split(":").slice(2, 5).join(":");
    asked.push(k);
    return { ok: true, status: 200, json: async () => docs[k] ?? { vulnerabilities: [] } } as any;
  };
  const rows: any[] = [];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(_t, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status) && (!f.source || r.source === f.source)) as any; },
    async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
    async createAlert(a: any) { return a; },
  };
  const WIN = "Windows_NT 10.0.22631";
  const scan = async (packages: any[], complete = true) => {
    asked.length = 0; clearNvdCache(); clearVulnerabilityAlertCache();
    return runSoftwareScan({ tenantId: "t", hostname: "laptop-09", operatingSystem: WIN, packages: JSON.parse(JSON.stringify(packages)), packagesComplete: complete }, store, nvd);
  };
  const active = () => rows.filter((r) => r.status === "active").map((r) => `${r.vulnId} ${r.packageName} ${r.packageVersion}`).sort();
  await scan(collected.packages, collected.complete);
  ok(active().includes("CVE-2024-12254 Python (MSIX PythonSoftwareFoundation.Python.3.12) 3.12.7"),
    `the Store's Python 3.12.7 becomes a finding named for its package (${JSON.stringify(active())})`);
  ok(!asked.includes("a:microsoft:teams") && !asked.includes("a:mozilla:firefox"), `the new Teams is not looked up as microsoft:teams, nor Firefox's MSIX as Firefox (${asked.join(",")})`);
  const before = rows.length;
  await scan(collected.packages, collected.complete);
  ok(rows.length === before, "the next inventory, unchanged: no finding duplicated (the name is stable)");
  const missing = collected.packages.filter((p: any) => p.manager !== "msix");
  await scan(missing, false);
  ok(active().includes("CVE-2024-12254 Python (MSIX PythonSoftwareFoundation.Python.3.12) 3.12.7"), "a partial list (the Store listing failed) without the Store Python resolves nothing");
  const updated = collected.packages.map((p: any) => (p.name === "PythonSoftwareFoundation.Python.3.12" ? { ...p, version: "3.12.2544.0" } : p));
  await scan(updated, true);
  ok(!active().some((a) => a.includes("MSIX PythonSoftwareFoundation.Python.3.12")), "updated from the Store to 3.12.9 (3.12.2544.0): resolved");
}

// ───────────────────────── 5. the store
console.log("\n5. the store holds what a Store app is matched as");
{
  ok(MSIX_PACKAGES.every((m) => curatedProducts().map(productKeyOf).includes(productKeyOf(m.product))), "python:python is held and refreshed by the store");
  (MSIX_PACKAGES as any[]).push({ name: /^Contoso\.Probe$/, product: { vendor: "exsiem-gate", product: "msix-probe", label: "Probe" }, release: () => null });
  const withProbe = curatedProducts().map(productKeyOf);
  (MSIX_PACKAGES as any[]).pop();
  ok(withProbe.includes("exsiem-gate:msix-probe"), "curatedProducts reads MSIX_PACKAGES itself: a package mapped to a new CPE is in the store's product set");
}

// ───────────────────────── 6. docs and CI
console.log("\n6. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/It includes the Store and MSIX apps too/.test(flat("README.md")), "README says the Windows inventory includes the Store and MSIX apps");
  const agentDoc = flat("agent/README.md");
  ok(/`Get-AppxPackage -AllUsers`/.test(agentDoc) && /`SignatureKind` `System`/.test(agentDoc) && /Frameworks and resource packages/.test(agentDoc) && /`manager: "msix"`/.test(agentDoc) && /AppX Deployment Service/.test(agentDoc),
    "agent/README.md: Get-AppxPackage -AllUsers, what is left out, the manager field, partial vs absent");
  const conf = flat("docs/CONFIGURATION.md");
  ok(/A Windows host's Store and MSIX apps/.test(conf) && /`python:python`/.test(conf) && /`3\.12\.2032\.0` for Python 3\.12\.7/.test(conf) && /Python \(MSIX PythonSoftwareFoundation\.Python\.3\.12\)/.test(conf) && /`MSTeams`/.test(conf),
    "docs/CONFIGURATION.md: matched by identity name, the Store Python's version scheme, the finding's name, what is not matched and why");
  ok(/npx tsx tests\/windows-agents-list-store-and-msix-apps\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
