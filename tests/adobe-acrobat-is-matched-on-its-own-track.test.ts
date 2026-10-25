/** ExSIEM — release regression test. */
/**
 * Adobe Acrobat and Reader are matched against NVD on their own track —
 * Continuous or Classic — not against the other track's CPE.
 *
 * Found by the Windows and macOS audits of the software (NVD) scan, reproduced
 * against the tree before the fix: "Adobe Acrobat (64-bit)", "Adobe Acrobat
 * DC (64-bit)" and the Mac's "Adobe Acrobat" all reached adobe:acrobat, and
 * "Adobe Acrobat Reader - 64-bit" and the Mac's "Adobe Acrobat Reader" reached
 * adobe:acrobat_reader. In NVD those are the CLASSIC track's CPEs; the
 * Continuous track — what nearly every install is (builds 2xxxx, 24.003.20180)
 * — is adobe:acrobat_dc / adobe:acrobat_reader_dc with sw_edition
 * "continuous". So a Continuous 24.x Acrobat was never matched. And the
 * tracks' numbers overlap: a Classic 20.005.30636 sits inside the Continuous
 * range 15.008.20082–25.001.20531, so a Classic install read against
 * Continuous entries would be filed with every one of them.
 *
 * Now the build's third segment decides the track (adobeTrackOf: 2xxxx
 * Continuous, 3xxxx Classic, before the tracks "legacy"), the install is read
 * against that track's CPE only, and only entries for its sw_edition (or for
 * none) apply. Findings keep their names.
 *
 * The CPEs rest on evidence gathered by web search of CVE records (NVD is not
 * reachable from the environment the gate was written in): Continuous is
 * cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:continuous:*:*:* and acrobat_reader_dc
 * … continuous — e.g. versionStartIncluding 15.008.20082, versionEndExcluding
 * 25.001.20531 (CVE-2025-43573); adobe:acrobat carries the Classic ranges.
 * Every document here is shaped like NVD 2.0's; none is a live response.
 *
 * Run: npx tsx tests/adobe-acrobat-is-matched-on-its-own-track.test.ts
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
import { adobeTrackOf, assessVersion, curatedProducts, productKeyOf, targetFor, clearNvdCache, type NvdFetchLike } from "../server/nvdFeed";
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
const cve = (id: string, cpeMatch: any[], score = 7.8) => ({ cve: {
  id, descriptions: [{ lang: "en", value: id }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: score } }] },
  configurations: [{ nodes: [{ operator: "OR", negate: false, cpeMatch }] }],
} });
const hit = (criteria: string, range: Record<string, string> = {}) => ({ vulnerable: true, criteria, ...range });
const describe = (name: string, version: string) => { const t = targetFor({ name, version }); return t ? `${t.label} ${t.cpes.map(productKeyOf).join("+")} ${JSON.stringify(t.rules?.editions ?? null)}${t.unassessable ? " unassessable" : ""}` : "null"; };

// CVE-2025-43573's shape: Continuous under the _dc CPEs, Classic under the base ones.
const CONTINUOUS = { versionStartIncluding: "15.008.20082", versionEndExcluding: "25.001.20531" };
const docs: Record<string, any> = {
  "a:adobe:acrobat_dc": { vulnerabilities: [
    cve("CVE-2025-43573", [hit("cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:continuous:*:*:*", CONTINUOUS)]),
    // An entry for the other track's edition whose range spans this one's builds.
    cve("CVE-DC-CLASSIC-EDITION", [hit("cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:classic:*:*:*", { versionStartIncluding: "15.006.30060", versionEndExcluding: "99" })]),
  ] },
  "a:adobe:acrobat": { vulnerabilities: [
    cve("CVE-2025-43573", [
      hit("cpe:2.3:a:adobe:acrobat:*:*:*:*:classic:*:*:*", { versionStartIncluding: "20.001.30002", versionEndExcluding: "20.005.30774" }),
      hit("cpe:2.3:a:adobe:acrobat:*:*:*:*:classic:*:*:*", { versionStartIncluding: "24.001.30001", versionEndExcluding: "24.001.30235" }),
    ]),
    cve("CVE-BASE-CONTINUOUS-EDITION", [hit("cpe:2.3:a:adobe:acrobat:*:*:*:*:continuous:*:*:*", CONTINUOUS)]),
    cve("CVE-2017-XI", [hit("cpe:2.3:a:adobe:acrobat:*:*:*:*:*:*:*:*", { versionStartIncluding: "11.0.0", versionEndIncluding: "11.0.23" })]),
  ] },
  "a:adobe:acrobat_reader_dc": { vulnerabilities: [cve("CVE-2025-43573", [hit("cpe:2.3:a:adobe:acrobat_reader_dc:*:*:*:*:continuous:*:*:*", CONTINUOUS)])] },
  "a:adobe:acrobat_reader": { vulnerabilities: [cve("CVE-2025-43573", [hit("cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:classic:*:*:*", { versionStartIncluding: "20.001.30002", versionEndExcluding: "20.005.30774" })])] },
};
const DC = { vendor: "adobe", product: "acrobat_dc", label: "Adobe Acrobat" };
const BASE = { vendor: "adobe", product: "acrobat", label: "Adobe Acrobat" };
const found = (doc: any, product: any, name: string, version: string) =>
  assessVersion(doc, product, version, "windows", targetFor({ name, version })?.rules).findings.map((f) => f.cveId).sort().join(",");

// ───────────────────────── 1. the track a build is on
console.log("\n1. the build's third segment says the track");
{
  ok(adobeTrackOf("24.003.20180") === "continuous" && adobeTrackOf("15.008.20082") === "continuous" && adobeTrackOf("25.001.20531") === "continuous", "2xxxx is Continuous");
  ok(adobeTrackOf("20.005.30636") === "classic" && adobeTrackOf("24.001.30187") === "classic" && adobeTrackOf("17.011.30207") === "classic", "3xxxx is Classic");
  ok(adobeTrackOf("11.0.23") === "legacy" && adobeTrackOf("24.003") === null && adobeTrackOf("") === null, "Acrobat XI is from before the tracks; \"24.003\" is on none");
}

// ───────────────────────── 2. names, routed by build
console.log("\n2. every name reaches its track's CPE, by build");
{
  for (const [name, version, want] of [
    ["Adobe Acrobat (64-bit)", "24.003.20180", `Adobe Acrobat adobe:acrobat_dc ["continuous"]`],
    ["Adobe Acrobat (64-bit)", "20.005.30636", `Adobe Acrobat adobe:acrobat ["classic"]`],
    ["Adobe Acrobat DC (64-bit)", "24.002.20991", `Adobe Acrobat adobe:acrobat_dc ["continuous"]`],
    ["Adobe Acrobat", "24.003.20180", `Adobe Acrobat adobe:acrobat_dc ["continuous"]`],
    ["Adobe Acrobat Reader DC", "24.003.20180", `Adobe Acrobat Reader adobe:acrobat_reader_dc ["continuous"]`],
    ["Adobe Acrobat Reader - 64-bit", "24.003.20180", `Adobe Acrobat Reader adobe:acrobat_reader_dc ["continuous"]`],
    ["Adobe Acrobat Reader", "24.003.20180", `Adobe Acrobat Reader adobe:acrobat_reader_dc ["continuous"]`],
    ["Adobe Acrobat Reader", "20.005.30636", `Adobe Acrobat Reader adobe:acrobat_reader ["classic"]`],
    ["Adobe Acrobat XI Pro", "11.0.23", "Adobe Acrobat adobe:acrobat null"],
    ["Adobe Acrobat (64-bit)", "24.003", "Adobe Acrobat  null unassessable"],
  ] as const) ok(describe(name, version) === want, `"${name}" ${version} → ${want} (${describe(name, version)})`);
  ok(describe("Adobe Acrobat Update Service", "1.0") === "null", "the updater is still nothing");
}

// ───────────────────────── 3. only the track's entries apply
console.log("\n3. a build is matched against its own track's entries only");
{
  ok(found(docs["a:adobe:acrobat_dc"], DC, "Adobe Acrobat (64-bit)", "24.003.20180") === "CVE-2025-43573",
    "Continuous 24.003.20180 is inside the continuous range — and an acrobat_dc entry for the Classic edition does not reach it");
  ok(found(docs["a:adobe:acrobat_dc"], DC, "Adobe Acrobat (64-bit)", "25.001.20531") === "", "…25.001.20531, the fix, is not");
  ok(found(docs["a:adobe:acrobat"], BASE, "Adobe Acrobat (64-bit)", "20.005.30636") === "CVE-2025-43573",
    "Classic 20.005.30636 by its own classic range — and an acrobat entry for the Continuous edition does not reach it");
  ok(assessVersion(docs["a:adobe:acrobat_dc"], DC, "20.005.30636", "windows").findings.some((f) => f.cveId === "CVE-2025-43573"),
    "(the overlap is real: with no track, a Classic 20.005.30636 falls inside the Continuous range)");
  ok(found(docs["a:adobe:acrobat"], BASE, "Adobe Acrobat XI Pro", "11.0.23") === "CVE-2017-XI", "Acrobat XI is matched against the original CPE's own entries");
}

// ───────────────────────── 4. through runSoftwareScan
console.log("\n4. through runSoftwareScan: a Continuous install is found, asked for as acrobat_dc, under the name its findings always had");
{
  const asked: string[] = [];
  const nvd: NvdFetchLike = async (url) => {
    const k = decodeURIComponent(new URL(url).searchParams.get("virtualMatchString") ?? "").split(":").slice(2, 5).join(":");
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
  const scan = async (host: string, os: string, packages: any[]) => {
    asked.length = 0; clearNvdCache(); clearVulnerabilityAlertCache();
    return runSoftwareScan({ tenantId: "t", hostname: host, operatingSystem: os, packages, packagesComplete: true }, store, nvd);
  };
  const on = (host: string) => rows.filter((r) => r.hostname === host && r.status === "active").map((r) => `${r.vulnId} ${r.packageName} ${r.packageVersion} fix ${r.fixedIn}`).sort();
  const WIN = "Windows_NT 10.0.22631";

  // An existing finding under the name findings have always had reconciles, not duplicates.
  rows.push({ id: "old", tenantId: "t", hostname: "win-acro", vulnId: "CVE-2025-43573", packageName: "Adobe Acrobat", packageVersion: "24.002.20991", status: "active", source: "nvd" });
  await scan("win-acro", WIN, [{ name: "Adobe Acrobat (64-bit)", version: "24.003.20180" }, { name: "Adobe Acrobat Reader - 64-bit", version: "24.003.20180" }]);
  ok(JSON.stringify(on("win-acro")) === JSON.stringify([
    "CVE-2025-43573 Adobe Acrobat 24.003.20180 fix 25.001.20531", "CVE-2025-43573 Adobe Acrobat Reader 24.003.20180 fix 25.001.20531",
  ]), `Continuous Acrobat and Reader 24.003.20180: each carries the CVE fixed in 25.001.20531 (${JSON.stringify(on("win-acro"))})`);
  ok(rows.filter((r) => r.hostname === "win-acro" && r.packageName === "Adobe Acrobat").length === 1 && rows.find((r) => r.id === "old")?.packageVersion === "24.003.20180",
    "…the existing \"Adobe Acrobat\" finding is the one updated, not a second copy");
  ok(asked.includes("a:adobe:acrobat_dc") && asked.includes("a:adobe:acrobat_reader_dc") && !asked.includes("a:adobe:acrobat") && !asked.includes("a:adobe:acrobat_reader"),
    `…asked for as the Continuous CPEs only (${asked.join(", ")})`);

  await scan("win-classic", WIN, [{ name: "Adobe Acrobat (64-bit)", version: "20.005.30636" }]);
  ok(JSON.stringify(on("win-classic")) === JSON.stringify(["CVE-2025-43573 Adobe Acrobat 20.005.30636 fix 20.005.30774"]) && asked.join(",") === "a:adobe:acrobat",
    `Classic 2020 20.005.30636: found by its own range (fix 20.005.30774), asked for as adobe:acrobat only (${JSON.stringify(on("win-classic"))}; ${asked.join(", ")})`);

  await scan("mac-reader", "macOS 14.2.1 (23C71) Darwin 23.2.0", [{ name: "Adobe Acrobat Reader", version: "24.003.20180" }]);
  ok(on("mac-reader").some((r) => r.startsWith("CVE-2025-43573 Adobe Acrobat Reader 24.003.20180")), "a Mac's \"Adobe Acrobat Reader\" 24.003.20180 is found on the Continuous track");

  await scan("win-acro", WIN, [{ name: "Adobe Acrobat (64-bit)", version: "24.003" }, { name: "Adobe Acrobat Reader - 64-bit", version: "25.001.20531" }]);
  ok(on("win-acro").join(",") === "CVE-2025-43573 Adobe Acrobat 24.003.20180 fix 25.001.20531",
    `a build on no track keeps its finding; Reader updated to the fix resolves (${JSON.stringify(on("win-acro"))})`);

  ok(curatedProducts().map(productKeyOf).includes("adobe:acrobat_dc"), "the store and its refresher hold adobe:acrobat_dc");
}

// ───────────────────────── 5. docs and CI
console.log("\n5. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/Adobe Acrobat and Reader on their own track, Continuous or Classic/.test(flat("README.md")) && /#what-each-install-is-matched-as/.test(read("README.md")),
    "README says Acrobat and Reader are matched on their own track, and points at the reference");
  const conf = flat("docs/CONFIGURATION.md");
  ok(/Adobe Acrobat and Reader, on their own track/.test(conf) && /adobe:acrobat_dc/.test(conf) && /`sw_edition` `continuous`/.test(conf) && /`sw_edition` `classic`/.test(conf) && /20\.005\.30636/.test(conf),
    "docs/CONFIGURATION.md: both tracks' CPEs and editions, the build that decides, the overlap");
  ok(/npx tsx tests\/adobe-acrobat-is-matched-on-its-own-track\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
