/** ExSIEM — release regression test. */
/**
 * Zoom Workplace and Docker Desktop are matched against NVD under every CPE
 * NVD files them under, and a plug-in or add-in is not the product it extends.
 *
 * Found by the Windows and macOS audits of the software (NVD) scan, reproduced
 * against the tree before the fix: "Zoom Workplace (64-bit)" — Zoom's client
 * since 6.0 — and the Mac's "zoom.us" matched nothing; "Zoom" reached only
 * zoom:zoom, while NVD files the current client as zoom:workplace_desktop
 * (with target_sw per platform) and older CVEs as zoom:meetings. Docker
 * Desktop reached only docker:docker_desktop, while NVD files it under
 * docker:desktop too (CVE-2024-6222, CVE-2022-38730), and the Mac's "Docker"
 * application matched nothing. And "Microsoft Teams Meeting Add-in for
 * Microsoft Office" — an Office add-in with a 1.x version of its own —
 * reached microsoft:teams.
 *
 * Now each product is read under all of its CPEs (ALSO_FILED_UNDER), a CVE
 * under more than one is one finding, findings keep their names, the store
 * holds the new CPEs, and plug-ins and add-ins are matched to nothing.
 *
 * The CPEs rest on evidence gathered by web search of NVD's CPE dictionary and
 * CVE records (NVD is not reachable from the environment the gate was written
 * in): cpe:2.3:a:zoom:workplace_desktop:<v>:*:*:*:*:<windows|macos|linux>:*:*,
 * e.g. CVE-2025-30670 (…:windows, versionEndExcluding 6.3.10); older Zoom CVEs
 * under zoom:meetings and zoom:zoom; Docker Desktop under docker:desktop
 * (CVE-2024-6222, versionEndExcluding 4.29.0; docker:desktop:…:windows for
 * CVE-2022-38730) and docker:docker_desktop (CVE-2023-0628). Every document
 * here is shaped like NVD 2.0's; the ranges not named above are illustrative.
 *
 * Run: npx tsx tests/zoom-and-docker-desktop-are-matched-under-every-cpe-nvd-uses.test.ts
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
import { cpeFor, curatedProducts, matchInstalledSoftware, productKeyOf, targetFor, clearNvdCache, type NvdFetchLike } from "../server/nvdFeed";
import { nvdStoreRefreshMaxProducts } from "../server/nvdStore";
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
const cve = (id: string, cpeMatch: any[], score = 7.3) => ({ cve: {
  id, descriptions: [{ lang: "en", value: id }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: score } }] },
  configurations: [{ nodes: [{ operator: "OR", negate: false, cpeMatch }] }],
} });
const hit = (criteria: string, range: Record<string, string> = {}) => ({ vulnerable: true, criteria, ...range });
const cpes = (name: string, version = "1.0") => targetFor({ name, version })?.cpes.map(productKeyOf).join("+") ?? null;

const docs: Record<string, any> = {
  "a:zoom:workplace_desktop": { vulnerabilities: [
    cve("CVE-2025-30670", [hit("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:windows:*:*", { versionEndExcluding: "6.3.10" })]),
    cve("CVE-WORKPLACE-MAC", [hit("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:macos:*:*", { versionEndExcluding: "6.4.0" })]),
  ] },
  "a:zoom:meetings": { vulnerabilities: [cve("CVE-MEETINGS-5X", [hit("cpe:2.3:a:zoom:meetings:*:*:*:*:*:windows:*:*", { versionEndExcluding: "5.17.0" })])] },
  "a:zoom:zoom": { vulnerabilities: [cve("CVE-ZOOM-OLD", [hit("cpe:2.3:a:zoom:zoom:*:*:*:*:*:*:*:*", { versionEndExcluding: "5.0.0" })])] },
  "a:docker:desktop": { vulnerabilities: [
    cve("CVE-2024-6222", [hit("cpe:2.3:a:docker:desktop:*:*:*:*:*:*:*:*", { versionEndExcluding: "4.29.0" })]),
    cve("CVE-2022-38730", [hit("cpe:2.3:a:docker:desktop:*:*:*:*:*:windows:*:*", { versionEndExcluding: "4.6.0" })]),
  ] },
  "a:docker:docker_desktop": { vulnerabilities: [
    cve("CVE-2023-0628", [hit("cpe:2.3:a:docker:docker_desktop:*:*:*:*:*:*:*:*", { versionEndExcluding: "4.17.0" })]),
    cve("CVE-2024-6222", [hit("cpe:2.3:a:docker:docker_desktop:*:*:*:*:*:*:*:*", { versionEndExcluding: "4.29.0" })]),
  ] },
};
const asked: string[] = [];
const nvd: NvdFetchLike = async (url) => {
  const k = decodeURIComponent(new URL(url).searchParams.get("virtualMatchString") ?? "").split(":").slice(2, 5).join(":");
  asked.push(k);
  return { ok: true, status: 200, json: async () => docs[k] ?? { vulnerabilities: [] } } as any;
};

// ───────────────────────── 1. names, and every CPE each is read under
console.log("\n1. every name reaches its product, read under every CPE NVD files it under");
{
  const ZOOM = "zoom:zoom+zoom:workplace_desktop+zoom:meetings";
  for (const name of ["Zoom Workplace (64-bit)", "Zoom(64bit)", "Zoom", "zoom.us"]) ok(cpes(name) === ZOOM, `"${name}" → ${ZOOM} (${cpes(name)})`);
  for (const name of ["Docker Desktop", "Docker"]) ok(cpes(name) === "docker:docker_desktop+docker:desktop", `"${name}" → docker:docker_desktop+docker:desktop (${cpes(name)})`);
  ok(targetFor({ name: "Zoom Workplace (64-bit)", version: "6.3.5" })?.label === "Zoom" && targetFor({ name: "Docker", version: "4.28.0" })?.label === "Docker Desktop",
    "findings keep their names: Zoom, Docker Desktop");
  ok(cpeFor("Zoom Rooms") === null && cpeFor("Docker Toolbox") === null, "Zoom Rooms and Docker Toolbox are other products");
}

// ───────────────────────── 2. plug-ins and add-ins
console.log("\n2. a plug-in or add-in is not the product it extends");
{
  ok(cpeFor("Microsoft Teams Meeting Add-in for Microsoft Office") === null, `the Teams add-in for Office is not Teams (${JSON.stringify(cpeFor("Microsoft Teams Meeting Add-in for Microsoft Office"))})`);
  ok(cpeFor("Zoom Plugin for Microsoft Outlook") === null && cpeFor("Zoom Workplace Plugin for Outlook") === null && cpeFor("Zoom Outlook Plug-in") === null,
    "Zoom's Outlook plug-ins are not Zoom");
  ok(cpeFor("Microsoft Teams")?.product === "teams" && cpeFor("Zoom Workplace (64-bit)")?.vendor === "zoom", "…Teams and Zoom themselves still are");
}

// ───────────────────────── 3. the matcher
console.log("\n3. a CVE under more than one CPE is one match; target_sw keeps each platform's own");
{
  clearNvdCache();
  const win = await matchInstalledSoftware([{ name: "Docker Desktop", version: "4.28.0" }, { name: "Zoom Workplace (64-bit)", version: "6.3.5 (59112)" }], nvd, { platform: "windows", sleep: async () => {} });
  const by = (label: string) => win.matches.filter((m) => m.packageName === label).map((m) => m.cveId).sort().join(",");
  ok(by("Docker Desktop") === "CVE-2024-6222" && win.matches.filter((m) => m.cveId === "CVE-2024-6222").length === 1,
    `Docker Desktop 4.28.0: CVE-2024-6222, filed under both CPEs, is one match (${by("Docker Desktop")}; ${win.matches.filter((m) => m.cveId === "CVE-2024-6222").length})`);
  ok(by("Zoom") === "CVE-2025-30670", `Zoom Workplace 6.3.5 on Windows: the workplace_desktop CVE for Windows, not the Mac's (${by("Zoom")})`);
  clearNvdCache();
  const mac = await matchInstalledSoftware([{ name: "Docker", version: "4.5.0" }, { name: "zoom.us", version: "5.16.10 (26186)" }], nvd, { platform: "macos", sleep: async () => {} });
  const mby = (label: string) => mac.matches.filter((m) => m.packageName === label).map((m) => m.cveId).sort().join(",");
  ok(mby("Docker Desktop") === "CVE-2023-0628,CVE-2024-6222", `a Mac's Docker 4.5.0: from both CPEs, but not the Windows-only CVE-2022-38730 (${mby("Docker Desktop")})`);
  ok(mby("Zoom") === "CVE-WORKPLACE-MAC", `a Mac's zoom.us 5.16.10: the Mac's workplace_desktop CVE; the Windows-only meetings CVE stays off it (${mby("Zoom")})`);
}

// ───────────────────────── 4. through runSoftwareScan
console.log("\n4. through runSoftwareScan: found under the new CPEs, reconciled under the old names");
{
  const rows: any[] = [];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(_t, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status)) as any; },
    async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
    async createAlert(a: any) { return a; },
  };
  const scan = async (packages: any[]) => {
    asked.length = 0; clearNvdCache(); clearVulnerabilityAlertCache();
    return runSoftwareScan({ tenantId: "t", hostname: "win-dev", operatingSystem: "Windows_NT 10.0.22631", packages, packagesComplete: true }, store, nvd);
  };
  const active = () => rows.filter((r) => r.status === "active").map((r) => `${r.vulnId} ${r.packageName}`).sort();
  rows.push({ id: "old", tenantId: "t", hostname: "win-dev", vulnId: "CVE-2023-0628", packageName: "Docker Desktop", status: "active", source: "nvd" });
  await scan([{ name: "Docker Desktop", version: "4.5.0" }, { name: "Zoom Workplace (64-bit)", version: "6.3.5 (59112)" }]);
  ok(JSON.stringify(active()) === JSON.stringify(["CVE-2022-38730 Docker Desktop", "CVE-2023-0628 Docker Desktop", "CVE-2024-6222 Docker Desktop", "CVE-2025-30670 Zoom"]),
    `Docker Desktop 4.5.0 and Zoom Workplace 6.3.5 on Windows: each CVE once, from whichever CPE files it (${JSON.stringify(active())})`);
  ok(rows.filter((r) => r.vulnId === "CVE-2023-0628").length === 1, "…the existing Docker Desktop finding is updated, not doubled");
  ok(["a:zoom:zoom", "a:zoom:workplace_desktop", "a:zoom:meetings", "a:docker:docker_desktop", "a:docker:desktop"].every((k) => asked.includes(k)) && asked.length === 5,
    `…each CPE read once (${asked.join(", ")})`);
  await scan([{ name: "Docker Desktop", version: "4.29.0" }, { name: "Zoom Workplace (64-bit)", version: "6.3.10 (60000)" }]);
  ok(active().length === 0, "updated to 4.29.0 and 6.3.10: every finding resolves");
}

// ───────────────────────── 5. the store, and what the reference says it holds
console.log("\n5. the store holds the new CPEs, and the reference's count is the store's");
{
  const keys = curatedProducts().map(productKeyOf);
  ok(["zoom:workplace_desktop", "zoom:meetings", "docker:desktop"].every((k) => keys.includes(k)), "the store and its refresher hold zoom:workplace_desktop, zoom:meetings, docker:desktop");
  const conf = read("docs/CONFIGURATION.md").replace(/\s+/g, " ");
  const words: Record<string, number> = { forty: 40, fifty: 50, sixty: 60, seventy: 70, eighty: 80, ninety: 90 };
  const said = [...conf.matchAll(/about (forty|fifty|sixty|seventy|eighty|ninety) products(?:[^.|]*?(one|two|three|four) runs?)?/g)];
  const runs: Record<string, number> = { one: 1, two: 2, three: 3, four: 4 };
  const n = keys.length;
  ok(said.length >= 2 && said.every((m) => words[m[1]] === Math.round(n / 10) * 10),
    `docs/CONFIGURATION.md says "about ${said.map((m) => m[1]).join("/")} products"; the store holds ${n}`);
  ok(said.filter((m) => m[2]).every((m) => runs[m[2]] === Math.ceil(n / nvdStoreRefreshMaxProducts())),
    `…and fills in ${Math.ceil(n / nvdStoreRefreshMaxProducts())} run(s) of ${nvdStoreRefreshMaxProducts()} (${said.filter((m) => m[2]).map((m) => m[2]).join("/")})`);
}

// ───────────────────────── 6. docs and CI
console.log("\n6. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/Zoom Workplace and Docker Desktop under every CPE NVD files them under/.test(flat("README.md")) && /#what-each-install-is-matched-as/.test(read("README.md")),
    "README says Zoom Workplace and Docker Desktop are matched under every CPE, and points at the reference");
  const conf = flat("docs/CONFIGURATION.md");
  ok(/Zoom and Docker Desktop, under every CPE NVD uses/.test(conf) && /zoom:workplace_desktop/.test(conf) && /zoom:meetings/.test(conf) && /docker:desktop/.test(conf) && /docker:docker_desktop/.test(conf) && /add-in/.test(conf),
    "docs/CONFIGURATION.md names every CPE read, and the plug-in / add-in rule");
  ok(/npx tsx tests\/zoom-and-docker-desktop-are-matched-under-every-cpe-nvd-uses\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
