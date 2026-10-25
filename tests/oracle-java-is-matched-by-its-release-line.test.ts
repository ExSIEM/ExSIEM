/** ExSIEM — release regression test. */
/**
 * Oracle Java is matched against NVD by its release line and update.
 *
 * Found by the Windows audit of the software (NVD) scan, reproduced against
 * the tree before the fix: none of Windows' names for Oracle Java matched
 * anything. "Java 8 Update 381", "Java 8 Update 381 (64-bit)", "Java(TM) SE
 * Development Kit 17.0.9 (64-bit)" and "Java SE Development Kit 8 Update 381
 * (64-bit)" all came back null from cpeFor — the cleaner drops "Update" and
 * leaves "java 8 381", which no key matched (the map's "java 8 update" key
 * could never be reached). And had they matched, "8.0.3810.9" — Oracle's
 * DisplayVersion, the update ×10 then the build — sits above every "1.8.0"
 * NVD names, and NVD's Java entries are exact releases ("jdk:1.8.0:update391",
 * "jdk:17.0.9") that Oracle's Critical Patch Updates publish as the LAST
 * affected release of each line, so equality would have found only an install
 * at exactly that release.
 *
 * Now: the names are recognised (ORACLE_JAVA_NAME), the install is read as its
 * release (javaReleaseOf: 8.0.3810.9 → 1.8.0_381, 17.0.9.0 → 17.0.9),
 * matched against oracle:jre AND oracle:jdk, with an exact entry an inclusive
 * upper bound within its line; the Enterprise Performance Pack is another
 * build; findings name the line ("Oracle Java 8").
 *
 * The CPEs rest on evidence gathered by web search of NVD's CPE dictionary and
 * CVE records (NVD is not reachable from the environment the gate was written
 * in): cpe:2.3:a:oracle:jre:1.8.0:update351 and the older update_212 form;
 * CVE-2024-20945 and CVE-2024-21210 list oracle:jdk 1.8.0 update391, 11.0.21,
 * 17.0.9, 21.0.1 (and jre); an enterprise_performance_pack sw_edition exists.
 * Every document here is shaped like NVD 2.0's; none is a live response.
 *
 * Run: npx tsx tests/oracle-java-is-matched-by-its-release-line.test.ts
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
import {
  assessVersion, cpeFor, curatedProducts, isComponentNotProduct, javaReleaseOf, productKeyOf, targetFor, clearNvdCache, type NvdFetchLike,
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
const cve = (id: string, cpeMatch: any[], score = 7.4) => ({ cve: {
  id, descriptions: [{ lang: "en", value: id }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: score } }] },
  configurations: [{ nodes: [{ operator: "OR", negate: false, cpeMatch }] }],
} });
const hit = (criteria: string, range: Record<string, string> = {}) => ({ vulnerable: true, criteria, ...range });
const JRE = { vendor: "oracle", product: "jre", label: "Oracle Java" };
const JDK = { vendor: "oracle", product: "jdk", label: "Oracle Java" };
// The rules a real Java install is matched with — not a copy of them.
const JAVA = targetFor({ name: "Java 8 Update 381", version: "8.0.3810.9" })?.rules ?? {};
const ids = (doc: any, product: any, version: string) => assessVersion(doc, product, version, "windows", JAVA).findings.map((f) => f.cveId).join(",");

// ───────────────────────── 1. the names
console.log("\n1. Windows' names for Oracle Java are Oracle Java");
{
  for (const [name, version, label] of [
    ["Java 8 Update 381", "8.0.3810.9", "Oracle Java 8"], ["Java 8 Update 381 (64-bit)", "8.0.3810.9", "Oracle Java 8"],
    ["Java(TM) SE Development Kit 17.0.9 (64-bit)", "17.0.9.0", "Oracle Java 17"], ["Java SE Development Kit 8 Update 381 (64-bit)", "8.0.3810.9", "Oracle Java 8"],
    ["Java 7 Update 80", "7.0.800", "Oracle Java 7"],
  ] as const) {
    const t = targetFor({ name, version });
    ok(cpeFor(name)?.product === "jre" && t?.label === label && t.cpes.map(productKeyOf).join(",") === "oracle:jre,oracle:jdk",
      `"${name}" ${version} → ${label}, read against oracle:jre and oracle:jdk (${JSON.stringify(t && { label: t.label, cpes: t.cpes.map(productKeyOf) })})`);
  }
  ok(!isComponentNotProduct("Java 8 Update 381") && cpeFor("Java Auto Updater") === null && cpeFor("Java Update Scheduler") === null,
    "an updater is not Java, and \"Java 8 Update 381\" is not an updater");
  ok(["Eclipse Temurin JDK with Hotspot 17.0.9+9 (x64)", "Microsoft Build of OpenJDK with Hotspot 17.0.9+8 (x64)", "Amazon Corretto 17", "JavaFX Scene Builder 2.0"]
    .every((n) => cpeFor(n)?.vendor !== "oracle"), "other vendors' OpenJDK builds, and a Java-named tool, are not Oracle Java");
}

// ───────────────────────── 2. the install's release
console.log("\n2. an install is read as its release");
{
  const r = (name: string, version: string) => javaReleaseOf(name, version)?.text ?? null;
  ok(r("", "8.0.3810.9") === "1.8.0_381" && r("", "8.0.4010.10") === "1.8.0_401" && r("", "7.0.800") === "1.7.0_80",
    "Oracle's MSI DisplayVersion: the third segment is the update ×10 (8.0.3810.9 → 8u381, 8.0.4010.10 → 8u401, 7.0.800 → 7u80)");
  ok(r("", "1.8.0_381") === "1.8.0_381" && r("", "17.0.9.0") === "17.0.9" && r("", "11.0.21.0") === "11.0.21" && r("", "21.0.1.0") === "21.0.1",
    "java -version's form, and a modern release without its fourth segment");
  ok(r("Java 8 Update 381", "") === "1.8.0_381" && r("Java(TM) SE Development Kit 17.0.9 (64-bit)", "") === "17.0.9",
    "with no DisplayVersion, the name says the release");
  ok(r("Java 8 Update 371", "8.0.3810.9") === "1.8.0_381", "…and the DisplayVersion is preferred to the name");
  ok(targetFor({ name: "Java 8 Update 381", version: "8.0.3810.9" })?.version === "1.8.0_381", "the finding records the release as Java writes it (1.8.0_381), not 8.0.3810.9");
}

// ───────────────────────── 3. an exact entry is an upper bound within its line
console.log("\n3. Oracle's last-affected release is an inclusive upper bound within its line");
{
  const cpu = { vulnerabilities: [cve("CVE-2024-20945", [
    hit("cpe:2.3:a:oracle:jdk:1.8.0:update391:*:*:*:*:*:*"), hit("cpe:2.3:a:oracle:jdk:11.0.21:*:*:*:*:*:*:*"),
    hit("cpe:2.3:a:oracle:jdk:17.0.9:*:*:*:*:*:*:*"), hit("cpe:2.3:a:oracle:jdk:21.0.1:*:*:*:*:*:*:*"),
  ])] };
  ok(ids(cpu, JDK, "1.8.0_381") === "CVE-2024-20945" && ids(cpu, JDK, "1.8.0_391") === "CVE-2024-20945" && ids(cpu, JDK, "1.8.0_401") === "",
    "8u381 and 8u391 are affected by an entry for 8u391; 8u401 is not");
  ok(ids(cpu, JDK, "17.0.5") === "CVE-2024-20945" && ids(cpu, JDK, "17.0.9") === "CVE-2024-20945" && ids(cpu, JDK, "17.0.10") === "",
    "17.0.5 and 17.0.9 are affected by an entry for 17.0.9; 17.0.10 is not");
  ok(ids(cpu, JDK, "11.0.21") === "CVE-2024-20945" && ids(cpu, JDK, "21.0.2") === "" && ids(cpu, JDK, "22.0.1") === "",
    "11.0.21 affected; 21.0.2 past its line's bound; a line the advisory does not name is not affected");
  const only8 = { vulnerabilities: [cve("CVE-ONLY-8", [hit("cpe:2.3:a:oracle:jre:1.8.0:update391:*:*:*:*:*:*")])] };
  const only17 = { vulnerabilities: [cve("CVE-ONLY-17", [hit("cpe:2.3:a:oracle:jre:17.0.9:*:*:*:*:*:*:*")])] };
  ok(ids(only8, JRE, "17.0.5") === "" && ids(only17, JRE, "1.8.0_381") === "", "a line's bound never reaches another line (17 vs an 8 entry, 8 vs a 17 entry)");
  const forms = { vulnerabilities: [
    cve("CVE-2019-2602", [hit("cpe:2.3:a:oracle:jre:1.8.0:update_212:*:*:*:*:*:*")]),
    cve("CVE-EVERY-8", [hit("cpe:2.3:a:oracle:jre:1.8.0:*:*:*:*:*:*:*")]),
    cve("CVE-GA-ONLY", [hit("cpe:2.3:a:oracle:jre:1.8.0:-:*:*:*:*:*:*")]),
    cve("CVE-2006-0614", [hit("cpe:2.3:a:oracle:jre:1.4.2_10:*:*:*:*:*:*:*")]),
  ] };
  ok(ids(forms, JRE, "1.8.0_202") === "CVE-2019-2602,CVE-EVERY-8" && ids(forms, JRE, "1.8.0_221") === "CVE-EVERY-8",
    "NVD's older update_212 form reads the same; \"1.8.0:*\" is every update of 8; \"1.8.0:-\" is 8's first release only; a 1.4.2_10 entry is another line");
  ok(assessVersion(forms, JRE, "1.8.0_221", "windows", JAVA).undecided.length === 0, "…and another line's entry is not an undecided one");
  const odd = { vulnerabilities: [cve("CVE-ODD", [hit("cpe:2.3:a:oracle:jre:1.8.0:gold:*:*:*:*:*:*")])] };
  ok(assessVersion(odd, JRE, "1.8.0_381", "windows", JAVA).undecided.join(",") === "CVE-ODD", "an entry of this line at an update level that cannot be read is undecided, not clean");
  const epp = { vulnerabilities: [cve("CVE-EPP", [hit("cpe:2.3:a:oracle:jdk:1.8.0:update391:*:*:enterprise_performance_pack:*:*:*")])] };
  ok(ids(epp, JDK, "1.8.0_381") === "" && Array.isArray(JAVA.editions) && JAVA.editions.length === 0,
    `an entry for the Enterprise Performance Pack (sw_edition) is not an ordinary install's: a Java install admits no specific edition (${JSON.stringify(JAVA)})`);
  const ranged = { vulnerabilities: [cve("CVE-RANGE", [hit("cpe:2.3:a:oracle:jdk:*:*:*:*:*:*:*:*", { versionStartIncluding: "17.0.0", versionEndExcluding: "17.0.10" })])] };
  ok(ids(ranged, JDK, "17.0.9") === "CVE-RANGE" && ids(ranged, JDK, "17.0.10") === "", "a range is still decided by its bounds");
}

// ───────────────────────── 4. through runSoftwareScan
console.log("\n4. through runSoftwareScan: two lines are two findings, an update within a line keeps its finding until fixed");
{
  const docs: Record<string, any> = {
    "a:oracle:jre": { vulnerabilities: [cve("CVE-2024-20945", [hit("cpe:2.3:a:oracle:jre:1.8.0:update391:*:*:*:*:*:*")])] },
    "a:oracle:jdk": { vulnerabilities: [
      cve("CVE-2024-20945", [hit("cpe:2.3:a:oracle:jdk:1.8.0:update391:*:*:*:*:*:*"), hit("cpe:2.3:a:oracle:jdk:17.0.9:*:*:*:*:*:*:*")]),
      cve("CVE-2024-21210", [hit("cpe:2.3:a:oracle:jdk:1.8.0:update421:*:*:*:*:*:*")], 3.7),
    ] },
  };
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
  const scan = async (packages: any[]) => {
    asked.length = 0; clearNvdCache(); clearVulnerabilityAlertCache();
    return runSoftwareScan({ tenantId: "t", hostname: "win-java", operatingSystem: "Windows_NT 10.0.22631", packages, packagesComplete: true }, store, nvd);
  };
  const active = () => rows.filter((r) => r.status === "active").map((r) => `${r.vulnId} ${r.packageName} ${r.packageVersion}`).sort();

  await scan([{ name: "Java 8 Update 381 (64-bit)", version: "8.0.3810.9" }, { name: "Java(TM) SE Development Kit 17.0.9 (64-bit)", version: "17.0.9.0" }]);
  ok(asked.includes("a:oracle:jre") && asked.includes("a:oracle:jdk") && asked.length === 2, `both oracle:jre and oracle:jdk are read, once each (${asked.join(", ")})`);
  ok(JSON.stringify(active()) === JSON.stringify([
    "CVE-2024-20945 Oracle Java 17 17.0.9", "CVE-2024-20945 Oracle Java 8 1.8.0_381", "CVE-2024-21210 Oracle Java 8 1.8.0_381",
  ]), `Java 8u381 and JDK 17.0.9: a CVE listed under both CPEs is one finding per line, a JDK-only CVE reaches the JRE install (${JSON.stringify(active())})`);

  await scan([{ name: "Java 8 Update 391 (64-bit)", version: "8.0.3910.13" }, { name: "Java(TM) SE Development Kit 17.0.10 (64-bit)", version: "17.0.10.0" }]);
  ok(JSON.stringify(active()) === JSON.stringify(["CVE-2024-20945 Oracle Java 8 1.8.0_391", "CVE-2024-21210 Oracle Java 8 1.8.0_391"]),
    `8u391 is still affected (same finding, version updated); 17.0.10 resolves Java 17's (${JSON.stringify(active())})`);

  await scan([{ name: "Java 8 Update 431 (64-bit)", version: "8.0.4310.11" }]);
  ok(active().length === 0, "8u431: every Java finding resolves");

  const keys = curatedProducts().map(productKeyOf);
  ok(keys.includes("oracle:jre") && keys.includes("oracle:jdk"), "the store and its refresher hold oracle:jdk beside oracle:jre");
}

// ───────────────────────── 5. docs and CI
console.log("\n5. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/Oracle Java by its release line and update/.test(flat("README.md")) && /#what-each-install-is-matched-as/.test(read("README.md")), "README says Oracle Java is matched by its release line, and points at the reference");
  const conf = flat("docs/CONFIGURATION.md");
  ok(/Oracle Java, by its release line/.test(conf) && /8\.0\.3810\.9/.test(conf) && /oracle:jdk/.test(conf) && /upper bound \*\*within its line\*\*/.test(conf) && /enterprise_performance_pack/.test(conf),
    "docs/CONFIGURATION.md: the names, the DisplayVersion, jre and jdk, the upper bound within a line, the Performance Pack");
  ok(/npx tsx tests\/oracle-java-is-matched-by-its-release-line\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
