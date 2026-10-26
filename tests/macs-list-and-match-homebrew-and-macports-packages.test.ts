/** ExSIEM — release regression test. */
/**
 * A Mac's Homebrew formulae and MacPorts ports are inventoried and matched
 * against NVD, and each finding names the package manager and package to
 * update.
 *
 * Found by the macOS audit of the agent's vulnerability path: the darwin
 * inventory listed system_profiler's applications and nothing else, so the
 * curl, openssl@3, python@3.12, node or postgresql@16 a developer installed
 * with Homebrew or MacPorts — software NVD files CVEs against all year — was
 * never listed, so never assessed.
 *
 * Now (agent/exsiem-inventory.js): Homebrew is read from its Cellar (brew
 * refuses to run as root; the agent runs as root under launchd) under both
 * prefixes, every keg on disk, revision suffix dropped, HEAD builds without a
 * version, casks not read (their applications are system_profiler's);
 * MacPorts' ACTIVE ports from `/opt/local/bin/port -q installed`; a Cellar or
 * formula directory that cannot be read, or a port listing cut off or failed,
 * makes the list partial. Each entry carries manager "homebrew"/"macports".
 * And (server/nvdFeed.ts): a package is matched by its package name through a
 * map of its own (PACKAGE_MANAGER_CPE), the version suffix in the name dropped;
 * the finding is named "<Product> (Homebrew <formula>)"; the same product at
 * the same version from an application and a package manager is one finding.
 *
 * CPEs: those the brief named with their NVD vendor:product (haxx:curl,
 * openssl:openssl, git-scm:git, nodejs:node.js, python:python, f5:nginx,
 * postgresql:postgresql, redis:redis, php:php, ruby-lang:ruby, golang:go,
 * gnu:wget, sqlite:sqlite, xmlsoft:libxml2) and existing entries of the
 * display-name map (oracle:mysql, nmap:nmap, wireshark:wireshark,
 * openvpn:openvpn, apache:tomcat). NVD is not reachable from the environment
 * the gate was written in; every document here is shaped like NVD 2.0's.
 *
 * Run: npx tsx tests/macs-list-and-match-homebrew-and-macports-packages.test.ts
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
import { tmpdir } from "os";
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync, symlinkSync } from "fs";
import { createRequire } from "module";
import {
  PACKAGE_MANAGER_CPE, curatedProducts, matchInstalledSoftware, packageManagerBase, productKeyOf, targetFor, clearNvdCache, type NvdFetchLike,
} from "../server/nvdFeed";
import { runSoftwareScan, type VulnFindingStore } from "../server/vulnScanner";
import { clearVulnerabilityAlertCache } from "../server/vulnerabilityAlerts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const inv = createRequire(import.meta.url)("../agent/exsiem-inventory.js");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const list = (pk: any[]) => pk.map((p) => `${p.manager ?? "app"}:${p.name}@${p.version}`).join(" ");

// ── a stand-in Mac: two Homebrew prefixes, a port, system_profiler and pkgutil on PATH
const tmp = mkdtempSync(join(tmpdir(), "exsiem-mac-pm-"));
const bin = join(tmp, "bin"); mkdirSync(bin);
const script = (p: string, body: string) => { writeFileSync(p, `#!/bin/sh\n${body}\n`); chmodSync(p, 0o755); };
const silicon = join(tmp, "opt-homebrew"); const intel = join(tmp, "usr-local");
const keg = (prefix: string, formula: string, version: string) => mkdirSync(join(prefix, "Cellar", formula, version), { recursive: true });
keg(silicon, "python@3.12", "3.12.1"); keg(silicon, "python@3.12", "3.12.10"); keg(silicon, "python@3.12", "3.12.9");
keg(silicon, "openssl@3", "3.3.2_1"); keg(silicon, "curl", "8.10.1"); keg(silicon, "git", "HEAD-abc1234"); keg(silicon, "docker", "27.3.1");
writeFileSync(join(silicon, "Cellar", ".DS_Store"), "");
mkdirSync(join(silicon, "Caskroom", "firefox", "131.0"), { recursive: true });   // a cask: system_profiler's to list
mkdirSync(intel, { recursive: true });                                             // an Intel prefix without Homebrew
const port = join(tmp, "port");
script(port, [
  'case "$FAKE_PORT" in',
  '  hang) echo "  curl @8.10.1_0+ssl (active)"; sleep 10 ;;',
  '  fail) echo "Error: port registry is locked" >&2; exit 1 ;;',
  '  *) printf "  curl @8.9.0_0+ssl\\n  curl @8.10.1_0+ssl (active)\\n  python312 @3.12.7_0+lto+optimizations (active)\\n  libxml2 @2.13.4_0 (active)\\n" ;;',
  "esac",
].join("\n"));
const apps = join(tmp, "apps.json");
writeFileSync(apps, JSON.stringify({ SPApplicationsDataType: [
  { _name: "Python", version: "3.12.1", path: `${silicon}/Cellar/python@3.12/3.12.1/Frameworks/Python.framework/Versions/3.12/Resources/Python.app` },
  { _name: "Firefox", version: "131.0", path: "/Applications/Firefox.app" },
] }));
script(join(bin, "system_profiler"), `[ "$FAKE_SP" = fail ] && exit 1; cat "${apps}"`);
script(join(bin, "pkgutil"), 'echo com.apple.pkg.Core; echo org.python.Python.PythonFramework-3.11');
const realPath = process.env.PATH;
const collect = (portMode = "", timeoutMs = 5000, prefixes = [silicon, intel]) => {
  process.env.FAKE_PORT = portMode;
  return inv.collectPackagesDetailed({ platform: "darwin", timeoutMs, homebrewPrefixes: prefixes, portPath: port });
};

try {
  // ───────────────────────── 1. the pure readers
  console.log("\n1. a keg's directory and a port's line, as releases");
  ok(inv.homebrewKegVersion("8.10.1_1") === "8.10.1" && inv.homebrewKegVersion("3.12.1") === "3.12.1" && inv.homebrewKegVersion("1.1.1w") === "1.1.1w",
    "a keg's revision suffix is not the release (8.10.1_1 → 8.10.1)");
  ok(inv.homebrewKegVersion("HEAD-abc1234") === null && inv.homebrewKegVersion("HEAD") === null, "a HEAD build carries no version");
  const ports = inv.parsePortInstalled("The following ports are currently installed:\n  curl @8.9.0_0+ssl\n  curl @8.10.1_0+ssl (active)\n  python312 @3.12.7_0+lto+optimizations (active)\n");
  ok(list(ports) === "macports:curl@8.10.1 macports:python312@3.12.7", `only active ports, version without revision or variants (${list(ports)})`);

  // ───────────────────────── 2. Homebrew's Cellar
  console.log("\n2. Homebrew is read from its Cellar, every keg, under both prefixes");
  const brew = inv.readHomebrewCellar([silicon, intel]);
  ok(list(brew.packages) === "homebrew:curl@8.10.1 homebrew:docker@27.3.1 homebrew:git@null homebrew:openssl@3@3.3.2 homebrew:python@3.12@3.12.1 homebrew:python@3.12@3.12.9 homebrew:python@3.12@3.12.10",
    `every keg on disk, oldest first, revision dropped, HEAD versionless, no dotfile, no cask (${list(brew.packages)})`);
  ok(brew.complete === true, "a prefix without a Cellar is no Homebrew there, not a failed read");
  const loopy = join(tmp, "loop-prefix"); mkdirSync(loopy); symlinkSync(join(loopy, "Cellar"), join(loopy, "Cellar"));
  const cut = inv.readHomebrewCellar([loopy, silicon]);
  ok(cut.complete === false && cut.packages.length === brew.packages.length, `a Cellar that exists and cannot be read makes the list partial, the other prefix still listed (${cut.complete}, ${cut.packages.length})`);
  const half = join(tmp, "half-prefix"); keg(half, "curl", "8.10.1"); symlinkSync(join(half, "Cellar", "broken"), join(half, "Cellar", "broken"));
  const halfRead = inv.readHomebrewCellar([half]);
  ok(halfRead.complete === false && list(halfRead.packages) === "homebrew:curl@8.10.1", `…and so does a formula directory that cannot be read (${halfRead.complete}, ${list(halfRead.packages)})`);

  // ───────────────────────── 3. MacPorts
  console.log("\n3. MacPorts' active ports, by the port program named in full");
  process.env.FAKE_PORT = "";
  const mp = inv.readMacPorts(port, 5000);
  ok(mp.complete === true && list(mp.packages) === "macports:curl@8.10.1 macports:python312@3.12.7 macports:libxml2@2.13.4", `active ports, complete (${list(mp.packages)})`);
  process.env.FAKE_PORT = "hang";
  const t0 = Date.now(); const slow = inv.readMacPorts(port, 500);
  ok(slow.complete === false && list(slow.packages) === "macports:curl@8.10.1" && Date.now() - t0 < 5000, `a listing cut off at its limit: what it printed, partial (${slow.complete}, ${list(slow.packages)})`);
  process.env.FAKE_PORT = "fail";
  ok(inv.readMacPorts(port, 5000).complete === false, "a listing that failed is partial, not \"no ports\"");
  ok(inv.readMacPorts(join(tmp, "no-such-port"), 5000).complete === true, "no MacPorts: nothing, complete");
  const src = read("agent/exsiem-inventory.js");
  ok(/const MACPORTS_PORT = "\/opt\/local\/bin\/port";/.test(src) && /const HOMEBREW_PREFIXES = \["\/opt\/homebrew", "\/usr\/local"\];/.test(src),
    "the real paths: /opt/local/bin/port (launchd's PATH does not reach it), /opt/homebrew and /usr/local");

  // ───────────────────────── 4. the darwin inventory
  console.log("\n4. the darwin inventory lists them beside the applications");
  process.env.PATH = `${bin}:${realPath}`;
  process.env.FAKE_SP = "";
  const whole = collect();
  ok(whole.complete === true && whole.packages.some((p: any) => p.name === "Firefox" && !p.manager)
    && whole.packages.some((p: any) => p.manager === "homebrew" && p.name === "openssl@3") && whole.packages.some((p: any) => p.manager === "macports" && p.name === "python312"),
    `applications, formulae and ports together, complete (${whole.packages.length} entries)`);
  const partialPort = collect("hang", 500);
  ok(partialPort.complete === false && partialPort.packages.some((p: any) => p.name === "Firefox"), "a port listing cut off makes the whole inventory partial");
  const loopInv = collect("", 5000, [loopy]);
  ok(loopInv.complete === false, "an unreadable Cellar makes the whole inventory partial");
  process.env.FAKE_SP = "fail";
  const fallback = collect();
  ok(fallback.complete === false && fallback.packages.some((p: any) => p.name === "com.apple.pkg.Core" && p.version === null) && fallback.packages.some((p: any) => p.manager === "homebrew"),
    "system_profiler unreadable: pkgutil's identifiers, still partial, and the package managers' lists beside them");
  process.env.FAKE_SP = "";
  process.env.PATH = realPath;

  // ───────────────────────── 5. the server: a package is matched by its package name
  console.log("\n5. a package is matched by its package name, and named for where it is patched");
  const pm = (origin: "homebrew" | "macports", name: string) => { const t = targetFor({ name, version: "1.0", origin }); return t ? `${t.cpes.map(productKeyOf).join("+")} | ${t.label}` : null; };
  for (const [origin, name, want] of [
    ["homebrew", "curl", "haxx:curl | curl (Homebrew curl)"], ["homebrew", "openssl@3", "openssl:openssl | OpenSSL (Homebrew openssl@3)"],
    ["homebrew", "openssl@1.1", "openssl:openssl | OpenSSL (Homebrew openssl@1.1)"], ["homebrew", "python@3.12", "python:python | Python (Homebrew python@3.12)"],
    ["homebrew", "node", "nodejs:node.js | Node.js (Homebrew node)"], ["homebrew", "postgresql@16", "postgresql:postgresql | PostgreSQL (Homebrew postgresql@16)"],
    ["homebrew", "git", "git-scm:git | Git (Homebrew git)"], ["homebrew", "nginx", "f5:nginx | nginx (Homebrew nginx)"], ["homebrew", "redis", "redis:redis | Redis (Homebrew redis)"],
    ["homebrew", "php", "php:php | PHP (Homebrew php)"], ["homebrew", "ruby", "ruby-lang:ruby | Ruby (Homebrew ruby)"], ["homebrew", "go", "golang:go | Go (Homebrew go)"],
    ["homebrew", "wget", "gnu:wget | GNU Wget (Homebrew wget)"], ["homebrew", "sqlite", "sqlite:sqlite | SQLite (Homebrew sqlite)"], ["homebrew", "libxml2", "xmlsoft:libxml2 | libxml2 (Homebrew libxml2)"],
    ["macports", "curl", "haxx:curl | curl (MacPorts curl)"], ["macports", "python312", "python:python | Python (MacPorts python312)"],
    ["macports", "nodejs22", "nodejs:node.js | Node.js (MacPorts nodejs22)"], ["macports", "php83", "php:php | PHP (MacPorts php83)"],
    ["macports", "openssl3", "openssl:openssl | OpenSSL (MacPorts openssl3)"], ["macports", "sqlite3", "sqlite:sqlite | SQLite (MacPorts sqlite3)"],
    ["macports", "libxml2", "xmlsoft:libxml2 | libxml2 (MacPorts libxml2)"],
  ] as const) ok(pm(origin, name) === want, `${origin} ${name} → ${want} (${pm(origin, name)})`);
  ok(["python-tk@3.12", "docker", "git-lfs", "python-setuptools", "zoom"].every((n) => pm("homebrew", n) === null) && ["php83-openssl", "py312-requests", "postgresql16-server"].every((n) => pm("macports", n) === null),
    "an extension is not its base, Homebrew's docker (the CLI) is not Docker Desktop, and no display name reaches a package");
  ok(packageManagerBase("macports", "libxml2") === "libxml2" && packageManagerBase("homebrew", "libxml2") === "libxml2", "…a digit that is part of the name (libxml2) stays");
  ok(Object.values(PACKAGE_MANAGER_CPE).every((p) => p && p.vendor && p.product && p.label), "every package-manager entry names a CPE");
  ok(targetFor({ name: "python@3.12", version: "3.12.1" })?.label === "Python", "an application listing's name never takes a package manager's label");

  // ───────────────────────── 6. one install listed twice, and two installs
  console.log("\n6. the same install listed twice is one finding; two versions are two");
  const docs: Record<string, any> = {
    "a:python:python": { vulnerabilities: [{ cve: { id: "CVE-2024-12718", descriptions: [], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5 } }] }, configurations: [{ nodes: [{ operator: "OR", cpeMatch: [
      { vulnerable: true, criteria: "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", versionStartIncluding: "3.11.0", versionEndExcluding: "3.12.11" }] }] }] } }] },
    "a:haxx:curl": { vulnerabilities: [{ cve: { id: "CVE-2024-9681", descriptions: [], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 6.5 } }] }, configurations: [{ nodes: [{ operator: "OR", cpeMatch: [
      { vulnerable: true, criteria: "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*", versionStartIncluding: "7.74.0", versionEndExcluding: "8.11.0" }] }] }] } }] },
    "a:openssl:openssl": { vulnerabilities: [{ cve: { id: "CVE-2024-9143", descriptions: [], metrics: { cvssMetricV31: [{ cvssData: { baseScore: 4.3 } }] }, configurations: [{ nodes: [{ operator: "OR", cpeMatch: [
      { vulnerable: true, criteria: "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", versionStartIncluding: "3.3.0", versionEndExcluding: "3.3.3" }] }] }] } }] },
  };
  const asked: string[] = [];
  const nvd: NvdFetchLike = async (url) => {
    const k = decodeURIComponent(new URL(url).searchParams.get("virtualMatchString") ?? "").split(":").slice(2, 5).join(":");
    asked.push(k);
    return { ok: true, status: 200, json: async () => docs[k] ?? { vulnerabilities: [] } } as any;
  };
  const named = async (sw: any[]) => { clearNvdCache(); return (await matchInstalledSoftware(sw, nvd, { platform: "macos", sleep: async () => {} })).matches.map((m) => `${m.cveId} ${m.packageName} ${m.installedVersion}`).sort(); };
  const same = await named([{ name: "Python", version: "3.12.1" }, { name: "python@3.12", version: "3.12.1", origin: "homebrew" }]);
  ok(JSON.stringify(same) === JSON.stringify(["CVE-2024-12718 Python (Homebrew python@3.12) 3.12.1"]),
    `Homebrew's python@3.12 and the Python.app it carries, both 3.12.1: one finding, under Homebrew's name (${JSON.stringify(same)})`);
  const two = await named([{ name: "Python", version: "3.11.4" }, { name: "python@3.12", version: "3.12.1", origin: "homebrew" }]);
  ok(JSON.stringify(two) === JSON.stringify(["CVE-2024-12718 Python (Homebrew python@3.12) 3.12.1", "CVE-2024-12718 Python 3.11.4"]),
    `a python.org Python 3.11.4 beside Homebrew's 3.12.1: two installs, two findings (${JSON.stringify(two)})`);
  const kegs = await named([{ name: "python@3.12", version: "3.12.1", origin: "homebrew" }, { name: "python@3.12", version: "3.12.9", origin: "homebrew" }]);
  ok(kegs.length === 2 && kegs.every((k) => k.includes("Python (Homebrew python@3.12)")), "two kegs of one formula: both are matched, under the formula's one name (the scan keeps one finding per CVE)");

  // ───────────────────────── 7. the collector's own output, through runSoftwareScan
  console.log("\n7. what the collector listed, through runSoftwareScan on a Mac");
  const rows: any[] = [];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(_t, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status)) as any; },
    async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
    async createAlert(a: any) { return a; },
  };
  const MAC = "macOS 14.2.1 (23C71) Darwin 23.2.0";
  const scan = async (pk: { packages: any[]; complete: boolean }) => {
    asked.length = 0; clearNvdCache(); clearVulnerabilityAlertCache();
    // As the route hands them over: the agent's package objects, verbatim.
    return runSoftwareScan({ tenantId: "t", hostname: "dev-mac", operatingSystem: MAC, packages: JSON.parse(JSON.stringify(pk.packages)), packagesComplete: pk.complete }, store, nvd);
  };
  const active = () => rows.filter((r) => r.status === "active").map((r) => `${r.vulnId} ${r.packageName} ${r.packageVersion}`).sort();
  await scan(whole);
  ok(JSON.stringify(active()) === JSON.stringify([
    "CVE-2024-12718 Python (Homebrew python@3.12) 3.12.1", "CVE-2024-12718 Python (MacPorts python312) 3.12.7",
    "CVE-2024-9143 OpenSSL (Homebrew openssl@3) 3.3.2", "CVE-2024-9681 curl (Homebrew curl) 8.10.1", "CVE-2024-9681 curl (MacPorts curl) 8.10.1",
  ]), `the stand-in Mac: Homebrew's and MacPorts' packages found, each named for where it is patched, the Python.app not a second copy (${JSON.stringify(active())})`);
  ok(asked.includes("a:haxx:curl") && asked.includes("a:openssl:openssl") && !asked.includes("a:docker:docker_desktop"), "…Homebrew's docker CLI is not looked up as Docker Desktop");
  const before = rows.length;
  await scan(whole);
  ok(rows.length === before && active().length === 5, "the next inventory, unchanged: the same findings, none duplicated (the names are stable)");
  const upgraded = { packages: whole.packages.map((p: any) => (p.manager === "homebrew" && p.name === "curl" ? { ...p, version: "8.11.0" } : p)), complete: true };
  await scan(upgraded);
  ok(!active().includes("CVE-2024-9681 curl (Homebrew curl) 8.10.1") && active().includes("CVE-2024-9681 curl (MacPorts curl) 8.10.1"),
    "`brew upgrade curl` to 8.11.0 resolves Homebrew's curl finding; MacPorts' curl, still 8.10.1, keeps its own");
  const partial = { packages: upgraded.packages.filter((p: any) => p.manager !== "macports"), complete: false };
  await scan(partial);
  ok(active().includes("CVE-2024-9681 curl (MacPorts curl) 8.10.1"), "a partial inventory (the port listing cut off) resolves nothing: MacPorts' curl finding stays");

  ok(["gnu:wget", "sqlite:sqlite", "xmlsoft:libxml2"].every((k) => curatedProducts().map(productKeyOf).includes(k)), "the store and its refresher hold gnu:wget, sqlite:sqlite, xmlsoft:libxml2");
  const agentSrc = read("agent/exsiem-agent.js");
  // (the union also names a Linux host's "snap" and "flatpak" since those are inventoried)
  ok(/packages: data\.packages,/.test(agentSrc) && /manager\?: "homebrew" \| "macports" \|[^;\n]* null;/.test(read("server/vulnScanner.ts")),
    "the agent sends its package objects as they are (manager included), and the scan reads manager");

  // ───────────────────────── 8. docs and CI
  console.log("\n8. docs and CI");
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/A Mac's Homebrew formulae and MacPorts ports are inventoried and matched too, and each finding names the formula or port to update/.test(flat("README.md"))
    && /\(agent\/README\.md#asset-inventory\)/.test(read("README.md")), "README says so, and points at the agent's Asset Inventory");
  const agentReadme = flat("agent/README.md");
  ok(/read from its Cellar/.test(agentReadme) && /\*\*every keg on disk\*\*, not only the linked one/.test(agentReadme) && /Casks/.test(agentReadme) && /\/opt\/local\/bin\/port -q installed/.test(agentReadme) && /\*\*active\*\*/.test(agentReadme) && /manager: "homebrew"/.test(agentReadme),
    "agent/README.md's Asset Inventory: the Cellar, every keg, casks not, port by its full path, active ports, the manager field, partial reads");
  const conf = flat("docs/CONFIGURATION.md");
  ok(/A Mac's Homebrew and MacPorts packages/.test(conf) && /\*\*package name\*\*/.test(conf) && /OpenSSL \(Homebrew openssl@3\)/.test(conf) && /`gnu:wget`/.test(conf) && /one install and one finding/.test(conf),
    "docs/CONFIGURATION.md: matched by package name, the CPEs, the finding's name, one install listed twice");
  ok(/npx tsx tests\/macs-list-and-match-homebrew-and-macports-packages\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
} finally {
  process.env.PATH = realPath;
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
