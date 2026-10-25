/** ExSIEM — release regression test. */
/**
 * A Mac's own macOS release is matched against NVD, not only its applications.
 *
 * Found by the macOS audit of the software (NVD) scan: the agent has sent the
 * release since describeMacOs ("macOS 14.2.1 (23C71) Darwin 23.2.0"), and the
 * scan never matched it. NVD files macOS CVEs under operating-system CPEs —
 * cpe:2.3:o:apple:macos (11 and later), cpe:2.3:o:apple:mac_os_x (10.x) — and
 * the matcher hardcoded part "a" twice: in the request (virtualMatchString)
 * and in the prefix an entry had to start with. So the OS was neither asked for
 * nor recognisable in an answer, and a Mac three releases behind read as
 * carrying only its applications' CVEs.
 *
 * Now: the scan adds the host's release as an entry of its own (macOsInstall),
 * the request and the matcher take the product's part (cpeBase), and the store
 * and its refresher hold and refresh the two OS products under their
 * `vendor:product` keys. Nothing is resolved from an OS string with no release
 * in it, from a release older than 10, or from an entry NVD writes for one
 * security-update level of a release ("10.15.7:security_update_2021-004_
 * catalina"), which the OS string cannot decide. Windows is not added: its OS
 * is assessed by its updates, through MSRC.
 *
 * Every NVD document here is shaped like NVD 2.0's (NVD is not reachable from
 * the environment the gate was written in).
 *
 * Run: npx tsx tests/a-macs-own-macos-release-is-matched-against-nvd.test.ts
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
import { readFileSync } from "fs";
import { createRequire } from "module";
import {
  MACOS, MAC_OS_X, OS_PRODUCTS, assessVersion, cpeFor, curatedProducts, fetchProductFromNetwork, macOsVersionOf, macOsInstall,
  productKeyOf, targetFor, clearNvdCache, type NvdFetchLike,
} from "../server/nvdFeed";
import { createMemoryNvdStore, refreshNvdStore, validateNvdProductDoc, exportFileName } from "../server/nvdStore";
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

const cve = (id: string, cpeMatch: any[], score = 7.5) => ({ cve: {
  id, descriptions: [{ lang: "en", value: id }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: score } }] },
  configurations: [{ nodes: [{ operator: "OR", negate: false, cpeMatch }] }],
} });
const hit = (criteria: string, range: Record<string, string> = {}) => ({ vulnerable: true, criteria, ...range });

const SONOMA = "macOS 14.2.1 (23C71) Darwin 23.2.0";
const CATALINA = "macOS 10.15.7 (19H2026) Darwin 19.6.0";

// ───────────────────────── 1. the release, read from the agent's OS string
console.log("\n1. the release is read from the agent's OS string, and only from a release");
{
  ok(macOsVersionOf(SONOMA) === "14.2.1", `"${SONOMA}" → 14.2.1 (${macOsVersionOf(SONOMA)})`);
  const described = inv.describeMacOs("macOS", "15.1", "24B83", "24.1.0");
  ok(macOsVersionOf(described) === "15.1", `the agent's own describeMacOs output reads back: "${described}" → ${macOsVersionOf(described)}`);
  ok(macOsVersionOf("Darwin 23.2.0") === null, "a kernel release alone (\"Darwin 23.2.0\": sw_vers unreadable) is not a macOS release");
  ok(macOsVersionOf("Windows_NT 10.0.22631") === null && macOsVersionOf(null) === null, "…nor is a Windows string, or nothing");
  ok(macOsInstall(SONOMA).origin === "os" && macOsInstall(SONOMA).version === "14.2.1" && macOsInstall("Darwin 23.2.0").version === null,
    "macOsInstall: the host's release as an entry of its own, versionless when the string names none");
}

// ───────────────────────── 2. which CPE a release is
console.log("\n2. macOS 11 and later is apple:macos, 10.x apple:mac_os_x — operating systems, part o");
{
  const t14 = targetFor(macOsInstall(SONOMA))!;
  ok(t14.cpes.length === 1 && t14.cpes[0] === MACOS && MACOS.part === "o" && t14.label === "macOS", `14.2.1 → cpe:2.3:o:apple:macos, named macOS (${JSON.stringify(t14.cpes)})`);
  const t10 = targetFor(macOsInstall(CATALINA))!;
  ok(t10.cpes.length === 1 && t10.cpes[0] === MAC_OS_X && MAC_OS_X.part === "o", "10.15.7 → cpe:2.3:o:apple:mac_os_x");
  const old = targetFor({ name: "macOS", version: "9.2", origin: "os" })!;
  ok(old.cpes.length === 0 && old.unassessable === true, "a release older than 10 has no CPE: matched to nothing, its findings kept (unassessable)");
  const none = targetFor(macOsInstall("Darwin 23.2.0"))!;
  ok(none.cpes.length === 0 && none.version === "", "no release: a versionless entry");
  ok(cpeFor("macOS") === null && targetFor({ name: "macOS", version: "14.2.1" }) === null,
    "an APPLICATION named \"macOS\" is not the OS — only the scan's own entry (origin os) is");
}

// ───────────────────────── 3. NVD's entries for the OS
console.log("\n3. the matcher reads part o, and an entry for one security-update level is undecided");
{
  const doc = { vulnerabilities: [
    cve("CVE-2024-44243", [hit("cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*", { versionStartIncluding: "14.0", versionEndExcluding: "14.7.2" })]),
    cve("CVE-APP-PART", [hit("cpe:2.3:a:apple:macos:*:*:*:*:*:*:*:*", { versionEndExcluding: "99" })]),
    cve("CVE-RUNS-ON", [{ vulnerable: false, criteria: "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*" }]),
  ] };
  const a = assessVersion(doc, MACOS, "14.2.1", "macos", targetFor(macOsInstall(SONOMA))!.rules);
  ok(a.findings.map((f) => f.cveId).join(",") === "CVE-2024-44243" && a.findings[0].fixedIn === "14.7.2",
    `14.2.1 is inside 14.0–14.7.2: found, fixed in 14.7.2 — and an a-part entry or a running-on platform is not the OS (${a.findings.map((f) => f.cveId)})`);
  ok(assessVersion(doc, MACOS, "14.7.2", "macos", { scheme: "os" }).findings.length === 0, "…and 14.7.2 is not");

  const catalina = { vulnerabilities: [
    cve("CVE-2021-30860", [
      hit("cpe:2.3:o:apple:mac_os_x:10.15.7:-:*:*:*:*:*:*"),
      hit("cpe:2.3:o:apple:mac_os_x:10.15.7:security_update_2021-001_catalina:*:*:*:*:*:*"),
      hit("cpe:2.3:o:apple:mac_os_x:10.15.7:security_update_2021-004_catalina:*:*:*:*:*:*"),
    ]),
    cve("CVE-2020-9934", [hit("cpe:2.3:o:apple:mac_os_x:*:*:*:*:*:*:*:*", { versionStartIncluding: "10.15", versionEndExcluding: "10.15.6" })]),
    cve("CVE-EXACT-ANY", [hit("cpe:2.3:o:apple:mac_os_x:10.15.7:*:*:*:*:*:*:*")]),
  ] };
  const at7 = assessVersion(catalina, MAC_OS_X, "10.15.7", "macos", { scheme: "os" });
  ok(!at7.findings.some((f) => f.cveId === "CVE-2021-30860") && at7.undecided.includes("CVE-2021-30860"),
    `10.15.7 against entries for its security-update levels: no finding (the host may carry the fixing update), undecided (${JSON.stringify(at7)})`);
  ok(at7.findings.map((f) => f.cveId).join(",") === "CVE-EXACT-ANY", "…an exact release with any update level still matches by the release; the range below 10.15.6 does not");
  const at5 = assessVersion(catalina, MAC_OS_X, "10.15.5", "macos", { scheme: "os" });
  ok(at5.findings.map((f) => f.cveId).join(",") === "CVE-2020-9934" && at5.undecided.length === 0,
    "10.15.5: the range decides (found), and entries for another release are not this one's (not undecided)");
  // An application's entries are read as before: its update field is not a security-update level.
  const appDoc = { vulnerabilities: [cve("CVE-APP-EXACT", [hit("cpe:2.3:a:google:chrome:118.0.5993.88:beta:*:*:*:*:*:*")])] };
  ok(assessVersion(appDoc, cpeFor("Google Chrome")!, "118.0.5993.88").findings.length === 1, "an application's exact entry is decided by its version, as before");
}

// ───────────────────────── 4. asked for as an OS, held and refreshed by the store
console.log("\n4. NVD is asked for cpe:2.3:o:…, and the store and its refresher hold the OS products");
{
  const urls: string[] = [];
  const fetchFn: NvdFetchLike = async (url) => { urls.push(decodeURIComponent(url)); return { ok: true, status: 200, json: async () => ({ totalResults: 0, vulnerabilities: [] }) } as any; };
  clearNvdCache();
  await fetchProductFromNetwork(MACOS, fetchFn, () => 1, async () => {});
  await fetchProductFromNetwork(cpeFor("Google Chrome")!, fetchFn, () => 1, async () => {});
  ok(/virtualMatchString=cpe:2\.3:o:apple:macos&/.test(urls[0] ?? ""), `macOS is asked for as an operating system (${urls[0]})`);
  ok(/virtualMatchString=cpe:2\.3:a:google:chrome&/.test(urls[1] ?? ""), "…an application still as an application");

  const keys = curatedProducts().map(productKeyOf);
  ok(keys.includes("apple:macos") && keys.includes("apple:mac_os_x"), "the curated set — what the store may hold and the refresher walks — includes both OS products");
  const parts = new Map<string, Set<string>>();
  for (const p of curatedProducts()) { const k = productKeyOf(p); if (!parts.has(k)) parts.set(k, new Set()); parts.get(k)!.add(p.part ?? "a"); }
  ok(new Set(keys).size === keys.length && [...parts.values()].every((s) => s.size === 1), "each `vendor:product` key names one product of one part (no OS shares a key with an application)");
  ok(OS_PRODUCTS.every((p) => validateNvdProductDoc({ productKey: productKeyOf(p), fetchedAt: "2026-10-01T00:00:00Z", doc: { vulnerabilities: [] } }, Date.parse("2026-10-02T00:00:00Z")).ok),
    "an export file for either OS product imports");
  ok(exportFileName("apple:macos") !== exportFileName("apple:mac_os_x"), "…and the two are written to different files");

  urls.length = 0; clearNvdCache();
  const store = createMemoryNvdStore();
  delete process.env.NVD_STORE_ENABLED;            // the refresher runs only with a store
  const rep = await refreshNvdStore({ products: ["apple:macos", "apple:mac_os_x"], store, fetchFn, now: () => Date.parse("2026-10-02T00:00:00Z"), sleep: async () => {} });
  process.env.NVD_STORE_ENABLED = "false";
  ok(rep.refreshedKeys.sort().join(",") === "apple:mac_os_x,apple:macos" && rep.ignored.length === 0, `the refresher refreshes them (${JSON.stringify(rep.refreshedKeys)}, ignored ${JSON.stringify(rep.ignored)})`);
  ok(urls.length === 2 && urls.every((u) => /virtualMatchString=cpe:2\.3:o:apple:mac/.test(u)), "…asking NVD for each as an operating system");
  ok((await store.get("apple:macos")) !== null, "…and stores the row under apple:macos");
}

// ───────────────────────── 5. through runSoftwareScan
console.log("\n5. through runSoftwareScan: the Mac's release is found, resolved, and kept when it cannot be decided");
{
  const docs: Record<string, any> = {
    "o:apple:macos": { vulnerabilities: [cve("CVE-2024-44243", [hit("cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*", { versionStartIncluding: "14.0", versionEndExcluding: "14.7.2" })], 5.5)] },
    "o:apple:mac_os_x": { vulnerabilities: [
      cve("CVE-2021-30860", [hit("cpe:2.3:o:apple:mac_os_x:10.15.7:security_update_2021-004_catalina:*:*:*:*:*:*")]),
      cve("CVE-2020-9934", [hit("cpe:2.3:o:apple:mac_os_x:*:*:*:*:*:*:*:*", { versionStartIncluding: "10.15", versionEndExcluding: "10.15.6" })]),
    ] },
    "a:google:chrome": { vulnerabilities: [cve("CVE-2024-7971", [hit("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", { versionEndExcluding: "128.0.6613.84" })], 8.8)] },
  };
  const asked: string[] = [];
  const nvd: NvdFetchLike = async (url) => {
    const vms = decodeURIComponent(new URL(url).searchParams.get("virtualMatchString") ?? "").split(":");
    const k = vms.slice(2, 5).join(":");
    asked.push(k);
    return { ok: true, status: 200, json: async () => docs[k] ?? { vulnerabilities: [] } } as any;
  };
  const rows: any[] = [];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(_t, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status)) as any; },
    async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
    async createAlert(a: any) { return a; },
  };
  const fresh = () => { asked.length = 0; clearNvdCache(); clearVulnerabilityAlertCache(); };
  const of = (host: string, vulnId: string) => rows.find((r) => r.hostname === host && r.vulnId === vulnId);
  const chrome = [{ name: "Google Chrome", version: "128.0.6613.84" }];

  fresh();
  const n = await runSoftwareScan({ tenantId: "t", hostname: "mac-14", operatingSystem: SONOMA, packages: chrome, packagesComplete: true }, store, nvd);
  const f = of("mac-14", "CVE-2024-44243");
  ok(n === 1 && f?.packageName === "macOS" && f?.packageVersion === "14.2.1" && f?.fixedIn === "14.7.2" && f?.status === "active",
    `a Sonoma 14.2.1 Mac carries the macOS CVE fixed in 14.7.2, named "macOS" (${n}; ${JSON.stringify(f && { p: f.packageName, v: f.packageVersion, fix: f.fixedIn })})`);
  ok(asked.includes("o:apple:macos") && asked.includes("a:google:chrome"), `…asked for as an OS, beside its applications (${asked.join(", ")})`);

  fresh();
  await runSoftwareScan({ tenantId: "t", hostname: "mac-14", operatingSystem: "macOS 14.7.2 (23H311) Darwin 23.6.0", packages: chrome, packagesComplete: true }, store, nvd);
  ok(of("mac-14", "CVE-2024-44243")?.status === "resolved", "updated to 14.7.2: the finding resolves");

  // The same Mac, reported by an agent that could not read sw_vers.
  const prior = of("mac-14", "CVE-2024-44243") ?? (rows.push({ id: "p14", tenantId: "t", hostname: "mac-14", vulnId: "CVE-2024-44243", packageName: "macOS", source: "nvd" }), rows[rows.length - 1]);
  prior.status = "active";
  fresh();
  await runSoftwareScan({ tenantId: "t", hostname: "mac-14", operatingSystem: "Darwin 23.6.0", packages: chrome, packagesComplete: true }, store, nvd);
  ok(of("mac-14", "CVE-2024-44243")?.status === "active" && !asked.includes("o:apple:macos"),
    "an OS string with no release (\"Darwin 23.6.0\"): the OS is not asked for, and its finding is not resolved");

  // Catalina: one CVE decided by a range, one by security-update level only.
  fresh();
  rows.push({ id: "pre", tenantId: "t", hostname: "mac-10", vulnId: "CVE-2021-30860", packageName: "macOS", status: "active", source: "nvd" });
  await runSoftwareScan({ tenantId: "t", hostname: "mac-10", operatingSystem: CATALINA, packages: chrome, packagesComplete: true }, store, nvd);
  ok(asked.includes("o:apple:mac_os_x") && !asked.includes("o:apple:macos"), "a 10.15.7 Mac is asked for as apple:mac_os_x");
  ok(of("mac-10", "CVE-2021-30860")?.status === "active",
    "10.15.7 against an entry for its security-update level: the existing finding is NOT resolved (the scan cannot tell which update is installed)");
  ok(rows.filter((r) => r.hostname === "mac-10").length === 1, "…and nothing new is raised from it");

  fresh();
  await runSoftwareScan({ tenantId: "t", hostname: "mac-10b", operatingSystem: "macOS 10.15.5 (19F101) Darwin 19.5.0", packages: chrome, packagesComplete: true }, store, nvd);
  ok(of("mac-10b", "CVE-2020-9934")?.packageName === "macOS", "10.15.5 is found by the range that decides it");

  // Windows: the OS is MSRC's, never NVD's here.
  fresh();
  await runSoftwareScan({ tenantId: "t", hostname: "win-11", operatingSystem: "Windows_NT 10.0.22631", packages: chrome, packagesComplete: true }, store, nvd);
  ok(!asked.some((k) => k.startsWith("o:")), `a Windows host's OS is not added (${asked.join(", ")})`);

  // A pkgutil-only Mac still assesses nothing — the OS included.
  fresh();
  const none = await runSoftwareScan({ tenantId: "t", hostname: "mac-pkgutil", operatingSystem: SONOMA, packages: [{ name: "com.google.Chrome", version: null }] as any }, store, nvd);
  ok(none === null && asked.length === 0, "a Mac inventory without versions (pkgutil) still assesses nothing, its OS included");

  const src = read("server/vulnScanner.ts");
  ok(/if \(hostPlatformOf\(os\) === "macos"\) software\.push\(macOsInstall\(os\)\);/.test(src), "runSoftwareScan adds the Mac's release, and only a Mac's");
}

// ───────────────────────── 6. docs and CI
console.log("\n6. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/A Mac's own macOS release is matched as well/.test(flat("README.md")) && /docs\/CONFIGURATION\.md#what-each-install-is-matched-as/.test(read("README.md")),
    "README says a Mac's macOS release is matched, and points at the reference");
  const conf = flat("docs/CONFIGURATION.md");
  ok(read("docs/CONFIGURATION.md").includes("### What each install is matched as"), "docs/CONFIGURATION.md has the section README links to");
  ok(/cpe:2\.3:o:apple:macos/.test(conf) && /cpe:2\.3:o:apple:mac_os_x/.test(conf) && /security update/.test(conf) && /Darwin 23\.2\.0/.test(conf) && /MSRC/.test(conf),
    "…naming both CPEs, the security-update case, the release-less OS string and Windows' MSRC");
  ok(/matches the \*\*macOS release\*\* itself/.test(flat("agent/README.md")), "agent/README.md's Asset Inventory says the OS string is what the release is matched from");
  ok(/npx tsx tests\/a-macs-own-macos-release-is-matched-against-nvd\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
