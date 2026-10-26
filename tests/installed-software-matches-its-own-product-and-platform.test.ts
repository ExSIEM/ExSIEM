/** ExSIEM — release regression test. */
/**
 * Installed software on Windows and macOS is matched to its own product, its
 * own version and its own platform — not to whatever shares its name.
 *
 * Found by the Windows and macOS audits of the software (NVD) scan, each
 * reproduced against NVD 2.0-shaped documents before fixing:
 *
 *   1. "Microsoft Edge Update" — the updater present on nearly every Windows
 *      10/11 host, version 1.3.x — lost "update" to the name cleaner, became
 *      microsoft:edge_chromium, and sat below every Edge fix: every Edge CVE,
 *      on a patched Edge, never resolving. Updaters, maintenance services,
 *      reference packs and Windows updates carry a product's name and are not
 *      the product.
 *   2. Firefox ESR lost "esr" and was matched as rapid-release Firefox: a
 *      patched ESR 115.16.1 was critical for every CVE fixed in 116 and later.
 *      ESR is its own CPE (mozilla:firefox_esr).
 *   3. The .NET Framework's targeting pack (4.8.1) prefix-matched microsoft:.net
 *      — .NET 5 and later — and sat below every end-only range.
 *   4. Versions as display names write them: "5.17.5 (24604)" read OLDER than
 *      the 5.17.5 fix; "Version 3.0" read newer than everything; "10.0.0" read
 *      older than "10.0.0-rc1".
 *   5. NVD's configurations were flattened: the AND of an application with the
 *      platform it runs on ("Chrome on Android") and a CPE's target_sw
 *      (zoom … :android:) were both ignored, so a Windows Zoom carried
 *      Android-only CVEs.
 *   6. Common display names the map missed: "Microsoft Visual Studio Code
 *      (User)", "KeePass Password Safe 2.55", "Opera Stable 113…", "MySQL
 *      Server 8.0", "PostgreSQL 15", "Mozilla Thunderbird (x64 en-US)", and the
 *      Mac's "Brave Browser" and "iTerm".
 *
 * Every CPE added is one NVD already uses for that product; none was guessed —
 * a wrong vendor:product would read "recognised" and match nothing.
 *
 * Run: npx tsx tests/installed-software-matches-its-own-product-and-platform.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.NVD_STORE_ENABLED = "false";
delete process.env.NVD_MATCHING_ENABLED;
delete process.env.EXSIEM_OFFLINE;

import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync } from "fs";
import {
  cpeFor, compareVersions, cleanVersion, matchesForVersion, productForInstall, hostPlatformOf, clearNvdCache, isComponentNotProduct,
  type NvdFetchLike,
} from "../server/nvdFeed";
import { runSoftwareScan, type VulnFindingStore } from "../server/vulnScanner";
import { clearVulnerabilityAlertCache } from "../server/vulnerabilityAlerts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const key = (name: string) => { const p = cpeFor(name); return p ? `${p.vendor}:${p.product}` : null; };

// A CVE in NVD 2.0's shape. `nodes` is the configuration's node list.
const cve = (id: string, nodes: any[], operator?: "AND") => ({ cve: {
  id, descriptions: [{ lang: "en", value: id }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.8 } }] },
  configurations: [{ ...(operator ? { operator } : {}), nodes }],
} });
const app = (criteria: string, range: Record<string, string>) => ({ operator: "OR", negate: false, cpeMatch: [{ vulnerable: true, criteria, ...range }] });
const runsOn = (...os: string[]) => ({ operator: "OR", negate: false, cpeMatch: os.map((criteria) => ({ vulnerable: false, criteria })) });

// ───────────────────────── 1. what a name is
console.log("\n1. a name is matched to its own product, or to nothing");
{
  ok(key("Microsoft Edge Update") === null, `"Microsoft Edge Update" (the updater, 1.3.x) is not Microsoft Edge (${key("Microsoft Edge Update")})`);
  ok(key("Microsoft Edge") === "microsoft:edge_chromium", "…Microsoft Edge itself still is");
  ok(key("Google Update Helper") === null && key("Adobe Acrobat Update Service") === null && key("Mozilla Maintenance Service") === null,
    "updaters and maintenance services are not their products");
  ok(key("Security Update for Microsoft Office 2016 (KB5002623) 64-Bit Edition") === null, "…nor is a Windows/Office update");
  ok(key("Microsoft .NET Framework 4.8.1 Targeting Pack") === null && key("Microsoft .NET Framework 4.8 SDK") === null,
    "the .NET Framework is not microsoft:.net (.NET 5 and later)");
  ok(key("Microsoft .NET Targeting Pack - 6.0.25 (x64)") === null,
    "a .NET targeting pack (reference assemblies, left behind by an SDK) is not the runtime it targets");
  ok(key("Microsoft .NET Runtime - 8.0.8 (x64)") === "microsoft:.net", "…the .NET runtime still is");
  ok(key("Mozilla Firefox ESR (x64 en-US)") === "mozilla:firefox_esr" && key("Mozilla Firefox 115.16.1 ESR (x64 en-US)") === "mozilla:firefox_esr",
    `Firefox ESR is mozilla:firefox_esr (${key("Mozilla Firefox ESR (x64 en-US)")})`);
  ok(key("Mozilla Firefox (x64 en-US)") === "mozilla:firefox", "…rapid-release Firefox is still mozilla:firefox");
  const fx = cpeFor("Firefox")!;
  ok(productForInstall(fx, "115.16.1esr").product === "firefox_esr" && productForInstall(fx, "131.0").product === "firefox",
    "a Mac's \"Firefox\" is ESR when its version says so");
  ok(isComponentNotProduct("Microsoft Edge Update") && isComponentNotProduct("Zoom Updater") && !isComponentNotProduct("Java 8 Update 381") && !isComponentNotProduct("Google Chrome"),
    "\"Java 8 Update 381\" is Java, not an updater: there Update is followed by its number");
  for (const [name, want] of [
    ["Microsoft Visual Studio Code", "microsoft:visual_studio_code"], ["Microsoft Visual Studio Code (User)", "microsoft:visual_studio_code"],
    ["KeePass Password Safe 2.55", "keepass:keepass"], ["Opera Stable 113.0.5230.47", "opera:opera_browser"],
    ["MySQL Server 8.0", "oracle:mysql"], ["PostgreSQL 15", "postgresql:postgresql"], ["1Password 7", "1password:1password"],
    ["Mozilla Thunderbird (x64 en-US)", "mozilla:thunderbird"], ["Brave Browser", "brave:brave"], ["iTerm", "iterm2:iterm2"],
  ] as const) ok(key(name) === want, `"${name}" → ${want} (${key(name)})`);
  ok(key("Python Launcher") === null && key("Contoso Payroll 15") === null, "…and the map still does not guess (Python Launcher, an unknown product with a number)");
}

// ───────────────────────── 2. versions as display names write them
console.log("\n2. versions");
{
  ok(cleanVersion("5.17.5 (24604)") === "5.17.5" && compareVersions("5.17.5 (24604)", "5.17.5") === 0,
    "a build number in parentheses is not part of the version: a patched 5.17.5 (24604) is AT the 5.17.5 fix");
  ok(compareVersions("5.17.4 (24000)", "5.17.5") < 0, "…and an older one is still older");
  ok(compareVersions("Version 3.0", "3.1") < 0 && compareVersions("Version 3.0", "2.9") > 0,
    "leading text is not part of the version (\"Version 3.0\" used to compare newer than everything)");
  ok(compareVersions("10.0.0", "10.0.0-rc1") > 0 && compareVersions("10.0.0-rc1", "10.0.0-rc2") < 0 && compareVersions("10.0.0-rc1", "9.9") > 0,
    "a pre-release after a hyphen is older than its release, and ordered among its peers");
  ok(compareVersions("115.16.1esr", "115.16.1") === 0, "the ESR marker is not part of the number");
  ok(compareVersions("118.0.5993.88", "118.0.5993.117") < 0 && compareVersions("1.0rc1", "1.0") < 0 && compareVersions("1.1.1w", "1.1.1v") > 0,
    "dotted numbers, an in-segment suffix and letter releases compare as before");
}

// ───────────────────────── 3. configurations: platform and target_sw
console.log("\n3. a CVE for another platform's build is not this host's");
{
  const zoom = cpeFor("Zoom")!;
  const doc = { vulnerabilities: [
    cve("CVE-ANDROID-TSW", [app(`cpe:2.3:a:${zoom.vendor}:${zoom.product}:*:*:*:*:*:android:*:*`, { versionEndExcluding: "6.0.0" })]),
    cve("CVE-WINDOWS-TSW", [app(`cpe:2.3:a:${zoom.vendor}:${zoom.product}:*:*:*:*:*:windows:*:*`, { versionEndExcluding: "6.0.0" })]),
    cve("CVE-MAC-TSW", [app(`cpe:2.3:a:${zoom.vendor}:${zoom.product}:*:*:*:*:*:macos:*:*`, { versionEndExcluding: "6.0.0" })]),
    cve("CVE-ANY", [app(`cpe:2.3:a:${zoom.vendor}:${zoom.product}:*:*:*:*:*:*:*:*`, { versionEndExcluding: "6.0.0" })]),
    cve("CVE-AND-ANDROID", [app(`cpe:2.3:a:${zoom.vendor}:${zoom.product}:*:*:*:*:*:*:*:*`, { versionEndExcluding: "6.0.0" }), runsOn("cpe:2.3:o:google:android:-:*:*:*:*:*:*:*")], "AND"),
    cve("CVE-AND-MAC", [app(`cpe:2.3:a:${zoom.vendor}:${zoom.product}:*:*:*:*:*:*:*:*`, { versionEndExcluding: "6.0.0" }), runsOn("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*")], "AND"),
    cve("CVE-AND-DESKTOP", [app(`cpe:2.3:a:${zoom.vendor}:${zoom.product}:*:*:*:*:*:*:*:*`, { versionEndExcluding: "6.0.0" }),
      runsOn("cpe:2.3:o:apple:mac_os_x:-:*:*:*:*:*:*:*", "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*", "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*")], "AND"),
    cve("CVE-AND-APP", [app(`cpe:2.3:a:${zoom.vendor}:${zoom.product}:*:*:*:*:*:*:*:*`, { versionEndExcluding: "6.0.0" }), runsOn("cpe:2.3:a:microsoft:outlook:-:*:*:*:*:*:*:*")], "AND"),
  ] };
  const ids = (platform: any) => matchesForVersion(doc, zoom, "5.17.11 (34827)", platform).map((m) => m.cveId).sort().join(",");
  ok(ids("windows") === "CVE-AND-APP,CVE-AND-DESKTOP,CVE-ANY,CVE-WINDOWS-TSW",
    `a Windows host: its own target_sw, any platform, an AND with Windows among the desktops, an AND it cannot decide — never Android's or the Mac's (${ids("windows")})`);
  ok(ids("macos") === "CVE-AND-APP,CVE-AND-DESKTOP,CVE-AND-MAC,CVE-ANY,CVE-MAC-TSW", `a Mac: macos / mac_os_x, not Windows or Android (${ids("macos")})`);
  ok(ids(null).split(",").length === 8, "an unknown platform filters nothing (the old behaviour)");
  // A Linux host is "linux" since its snaps and Flatpaks are matched here
  // (tests/linux-snaps-and-flatpaks-are-inventoried-and-matched-against-nvd.test.ts).
  ok(hostPlatformOf("Windows_NT 10.0.22631") === "windows" && hostPlatformOf("macOS 14.2.1 (23C71) Darwin 23.2.0") === "macos" && hostPlatformOf("Ubuntu 24.04") === "linux" && hostPlatformOf("FreeBSD 14.0-RELEASE") === null,
    "the platform is read from the agent's OS string");
}

// ───────────────────────── 4. through the scan, the audits' reproductions
console.log("\n4. through runSoftwareScan: the audits' reproductions");
{
  const docs: Record<string, any> = {
    "microsoft:edge_chromium": { vulnerabilities: [cve("CVE-2024-43577", [app("cpe:2.3:a:microsoft:edge_chromium:*:*:*:*:*:*:*:*", { versionEndExcluding: "129.0.2792.79" })])] },
    "mozilla:firefox": { vulnerabilities: [cve("CVE-2024-9680", [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", { versionEndExcluding: "131.0.2" })])] },
    "mozilla:firefox_esr": { vulnerabilities: [cve("CVE-2024-9680", [app("cpe:2.3:a:mozilla:firefox_esr:*:*:*:*:*:*:*:*", { versionEndExcluding: "115.16.1" })])] },
  };
  const asked: string[] = [];
  const nvd: NvdFetchLike = async (url) => {
    const m = url.match(/cpe%3A2\.3%3Aa%3A([^%]+)%3A([^&%]+)/);
    const k = m ? `${decodeURIComponent(m[1])}:${decodeURIComponent(m[2])}` : "";
    asked.push(k);
    return { ok: true, status: 200, json: async () => docs[k] ?? { vulnerabilities: [] } } as any;
  };
  const rows: any[] = [];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(t, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status)) as any; },
    async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
    async createAlert(a: any) { return a; },
  };
  clearNvdCache(); clearVulnerabilityAlertCache();
  await runSoftwareScan({ tenantId: "t", hostname: "win-11", operatingSystem: "Windows_NT 10.0.22631", packages: [
    { name: "Microsoft Edge", version: "130.0.2849.80" }, { name: "Microsoft Edge Update", version: "1.3.195.31" },
    { name: "Mozilla Firefox ESR (x64 en-US)", version: "115.16.1" },
  ] }, store, nvd);
  ok(rows.length === 0, `a patched Edge with its updater and a patched Firefox ESR: no findings (${rows.map((r) => `${r.vulnId} ${r.packageName} ${r.packageVersion}`).join("; ") || "none"})`);
  ok(asked.includes("mozilla:firefox_esr") && !asked.includes("mozilla:firefox"), "…the ESR was looked up as firefox_esr, never as rapid-release Firefox");

  rows.length = 0; clearNvdCache(); clearVulnerabilityAlertCache();
  await runSoftwareScan({ tenantId: "t", hostname: "win-12", operatingSystem: "Windows_NT 10.0.22631", packages: [
    { name: "Mozilla Firefox ESR (x64 en-US)", version: "115.15.0" },
  ] }, store, nvd);
  ok(rows.length === 1 && rows[0].vulnId === "CVE-2024-9680" && rows[0].packageName === "Mozilla Firefox ESR",
    "an unpatched ESR is still found, against the ESR's own fix");
  // A Mac's ESR is "Firefox": only its version says which branch it is.
  rows.length = 0; asked.length = 0; clearNvdCache(); clearVulnerabilityAlertCache();
  await runSoftwareScan({ tenantId: "t", hostname: "mac-esr", operatingSystem: "macOS 14.2.1 (23C71) Darwin 23.2.0", packages: [
    { name: "Firefox", version: "115.16.1esr" },
  ] }, store, nvd);
  ok(rows.length === 0 && asked.includes("mozilla:firefox_esr") && !asked.includes("mozilla:firefox"),
    `a Mac's patched "Firefox" 115.16.1esr is looked up as ESR and has no finding (${rows.map((r) => r.vulnId).join(",") || "none"}; asked ${asked.join(",")})`);

  ok(/platform: isWindowsOrMac \? hostPlatformOf\(os\) : "linux"/.test(read("server/vulnScanner.ts")), "the scan hands the host's platform to the matcher (a snap or Flatpak runs on Linux)");
}

// ───────────────────────── 5. docs and CI
console.log("\n5. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/matched against NVD by its own product, version and platform/.test(flat("README.md")) && /#installed-software-on-windows-and-macos-nvd/.test(read("README.md")),
    "README says software is matched by its own product, version and platform, and points at the reference");
  const conf = flat("docs/CONFIGURATION.md");
  ok(/The product, version and platform have to be this one's/.test(conf) && /mozilla:firefox_esr/.test(conf) && /target_sw/.test(conf) && /Microsoft Edge Update/.test(conf),
    "docs/CONFIGURATION.md states the rule: updaters, ESR, versions, other platforms");
  ok(read("docs/CONFIGURATION.md").includes("## Installed software on Windows and macOS (NVD)"), "…under the heading README links to");
  const ci = read(".github/workflows/ci.yml");
  ok(/npx tsx tests\/installed-software-matches-its-own-product-and-platform\.test\.ts/.test(ci), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
