/**
 * Installed software on Windows and macOS is finally matched, and only when it
 * is really a match.
 *
 * Both platforms had been inventoried for a long time — Windows through
 * Get-Package, macOS through its installed applications — and neither was ever
 * matched against anything. OSV has no ecosystem keyed on "Google Chrome
 * 118.0.5993.88", so runAssetScan returned null for those hosts and the
 * software list sat in the asset record doing nothing. A Windows estate's real
 * exposure — an old Chrome, a 7-Zip from 2019, a TeamViewer nobody updated —
 * was invisible.
 *
 * NVD keys on CPE, and turning a display name into a CPE is where a matcher
 * either earns its keep or produces noise. Proven here with no network:
 *   1. names normalise past architecture, edition, language and embedded
 *      versions, and a name the curated map does not cover returns NULL — it is
 *      counted as unmatched, never guessed at;
 *   2. version comparison and NVD's range semantics, including the "all
 *      versions" case and the fix version;
 *   3. a CVE is recorded only when the INSTALLED version is in an affected
 *      range, and only for the product's own CPE;
 *   4. the scan: findings created, refreshed and resolved, with a truncated
 *      product list never resolving anything;
 *   5. hosts with an OSV ecosystem are left to runAssetScan, and "nothing
 *      assessed" is null rather than zero;
 *   6. the wiring: both routes, the caches, the rate limit, docs and CI.
 *
 * Run:  npx tsx tests/nvd-software-matching.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
delete process.env.EXSIEM_OFFLINE;
delete process.env.NVD_MATCHING_ENABLED;
delete process.env.NVD_API_KEY;
// This gate feeds fixture documents through the network path. With the
// persistent store on (the default) those documents would be written to
// nvd_product_cache of whatever DATABASE_URL points at and served as real NVD
// data afterwards. tests/nvd-store.test.ts covers the store.
process.env.NVD_STORE_ENABLED = "false";

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CPE_MAP, clearNvdCache, compareVersions, cpeFor, matchInstalledSoftware, matchesForVersion,
  normalizeProductName, nvdMinRequestGapMs, versionInMatch, type NvdFetchLike,
} from "../server/nvdFeed";
import { runSoftwareScan, type VulnFindingStore } from "../server/vulnScanner";
import { clearVulnerabilityAlertCache } from "../server/vulnerabilityAlerts";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: any, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

/** An NVD 2.0 response for one product. */
function nvdDoc(entries: Array<{ id: string; score?: number; start?: string; endEx?: string; endIn?: string; exact?: string; vendor?: string; product?: string; vulnerable?: boolean }>) {
  return {
    vulnerabilities: entries.map((e) => ({
      cve: {
        id: e.id,
        descriptions: [{ lang: "en", value: `${e.id} description` }, { lang: "fr", value: "non" }],
        metrics: e.score == null ? {} : { cvssMetricV31: [{ cvssData: { baseScore: e.score, vectorString: "CVSS:3.1/AV:N" } }] },
        configurations: [{ nodes: [{ cpeMatch: [{
          vulnerable: e.vulnerable !== false,
          criteria: `cpe:2.3:a:${e.vendor ?? "google"}:${e.product ?? "chrome"}:${e.exact ?? "*"}:*:*:*:*:*:*:*`,
          ...(e.start ? { versionStartIncluding: e.start } : {}),
          ...(e.endEx ? { versionEndExcluding: e.endEx } : {}),
          ...(e.endIn ? { versionEndIncluding: e.endIn } : {}),
        }] }] }],
      },
    })),
  };
}

async function main() {
  section("1. a display name becomes a CPE, or it becomes nothing");
  {
    eq(normalizeProductName("Google Chrome (64-bit)"), "google chrome", "architecture is stripped");
    // ESR is KEPT — it is its own product (tests/installed-software-matches-its-own-product-and-platform.test.ts).
    eq(normalizeProductName("Mozilla Firefox ESR 115.3.1 (x64 en-GB)"), "mozilla firefox esr", "version, architecture and language are stripped, the ESR branch is not");
    eq(normalizeProductName("7-Zip 22.01 (x64)"), "7-zip", "the version and architecture go, and the hyphen STAYS — CPE calls it 7-zip, and collapsing it to \"7 zip\" is what stopped it matching");
    eq(normalizeProductName("  VLC media player  "), "vlc media player", "whitespace collapses");
    eq(normalizeProductName(""), "", "an empty name stays empty");
    eq(normalizeProductName(null), "", "…and so does a missing one");

    eq(cpeFor("Google Chrome")?.product, "chrome", "Chrome maps");
    eq(cpeFor("Google Chrome (64-bit)")?.vendor, "google", "…with its vendor");
    eq(cpeFor("Mozilla Firefox ESR 115.3.1")?.product, "firefox_esr", "Firefox ESR reaches Firefox ESR (mozilla:firefox_esr), not rapid-release Firefox");
    eq(cpeFor("7-Zip 22.01")?.product, "7-zip", "7-Zip maps");
    eq(cpeFor("Adobe Acrobat Reader DC")?.product, "acrobat_reader_dc",
      "the longest matching key wins, so Reader DC does not become plain Acrobat");
    eq(cpeFor("TeamViewer")?.vendor, "teamviewer", "remote-access software is covered");
    eq(cpeFor("Google Chrome Beta")?.product, "chrome", "a trailing qualifier still reaches the product");

    for (const unknown of ["Contoso Payroll Client", "Acme Widget Toolbar", "Some Internal Tool 3.2", "Python Launcher"]) {
      eq(cpeFor(unknown), null, `nothing is invented for ${JSON.stringify(unknown)}`);
    }
    ok(cpeFor("Launcher for Python") === null,
      "a name is never matched by its SUFFIX — that is what turns an unrelated tool into a CVE against Python");
    ok(Object.keys(CPE_MAP).length >= 50, `the curated map covers the endpoint-relevant estate (${Object.keys(CPE_MAP).length} entries)`);
  }

  section("2. versions compare, and NVD's ranges mean what they say");
  {
    ok(compareVersions("1.2.3", "1.2.4") < 0, "1.2.3 < 1.2.4");
    ok(compareVersions("1.10.0", "1.9.0") > 0, "1.10 > 1.9 — numeric, not lexical, which is the classic bug");
    eq(compareVersions("1.2", "1.2.0"), 0, "a missing segment is zero");
    ok(compareVersions("118.0.5993.88", "118.0.5993.117") < 0, "a four-part Chrome version compares correctly");
    ok(compareVersions("2.0", "2.0rc1") > 0, "a release is newer than its release candidate");
    eq(compareVersions("v1.2.3", "1.2.3"), 0, "a leading v is ignored");

    eq(versionInMatch("100.0", { versionEndExcluding: "101.0" }), true, "below the fix version is affected");
    eq(versionInMatch("101.0", { versionEndExcluding: "101.0" }), false, "…and the fix version itself is not");
    eq(versionInMatch("101.0", { versionEndIncluding: "101.0" }), true, "an inclusive end includes it");
    eq(versionInMatch("99.0", { versionStartIncluding: "100.0", versionEndExcluding: "101.0" }), false, "below the start is not affected");
    eq(versionInMatch("100.5", { versionStartIncluding: "100.0", versionEndExcluding: "101.0" }), true, "inside the range is");
    eq(versionInMatch("100.0", { versionStartExcluding: "100.0" }), false, "an exclusive start excludes it");
    eq(versionInMatch("1.2.3", { criteria: "cpe:2.3:a:v:p:1.2.3:*:*:*:*:*:*:*" }), true, "an exact criteria version matches itself");
    eq(versionInMatch("1.2.4", { criteria: "cpe:2.3:a:v:p:1.2.3:*:*:*:*:*:*:*" }), false, "…and nothing else");
    eq(versionInMatch("9.9.9", { criteria: "cpe:2.3:a:v:p:*:*:*:*:*:*:*:*" }), true,
      "a wildcard version means every version is affected — an unsupported product with no fixed release");
    eq(versionInMatch("", { versionEndExcluding: "2.0" }), false, "no version means no claim");
  }

  section("3. a CVE is recorded only for this product, at this version");
  {
    const chrome = { vendor: "google", product: "chrome", label: "Google Chrome" };
    const doc = nvdDoc([
      { id: "CVE-2026-1000", score: 9.8, endEx: "118.0.5993.117" },
      { id: "CVE-2026-1001", score: 5.4, endEx: "100.0" },
      { id: "CVE-2026-1002", score: 7.1, endEx: "999.0", vendor: "mozilla", product: "firefox" },
      { id: "CVE-2026-1003", score: 8.0, endEx: "999.0", vulnerable: false },
    ]);
    const hits = matchesForVersion(doc, chrome, "118.0.5993.88");
    eq(hits.length, 1, "only the CVE whose range contains the installed version is recorded");
    eq(hits[0].cveId, "CVE-2026-1000", "…that one");
    eq(hits[0].severity, "critical", "9.8 is critical");
    eq(hits[0].cvssScore, 9.8, "…with its score");
    eq(hits[0].fixedIn, "118.0.5993.117", "…and the version the fix lands in");
    ok(/description/.test(hits[0].summary), "…and the English description");
    eq(matchesForVersion(doc, chrome, "200.0").length, 0, "a newer install matches nothing");
    eq(matchesForVersion(doc, { vendor: "mozilla", product: "firefox", label: "Firefox" }, "50.0")[0]?.cveId, "CVE-2026-1002",
      "another product's CVE belongs to that product, not this one");
    eq(matchesForVersion({}, chrome, "1.0").length, 0, "an empty document yields nothing");
    eq(matchesForVersion(null, chrome, "1.0").length, 0, "…and so does junk");

    const scored = matchesForVersion(nvdDoc([
      { id: "CVE-A", score: 4.0, endEx: "999" }, { id: "CVE-B", score: 9.1, endEx: "999" },
    ]), chrome, "1.0");
    eq(scored[0].cveId, "CVE-B", "the worst is listed first");
  }

  section("4. the scan records, refreshes and resolves — but never on a truncated run");
  {
    function makeStore(seed: any[] = []) {
      const rows: any[] = seed.map((r) => ({ ...r }));
      const alerts: any[] = [];
      let n = 0;
      const store: VulnFindingStore = {
        async getVulnerabilityFindings(tenantId, f: any = {}) {
          return rows.filter((r) => r.tenantId === tenantId && (!f.hostname || r.hostname === f.hostname)
            && (!f.status || r.status === f.status) && (!f.source || r.source === f.source)) as any;
        },
        async createVulnerabilityFinding(d: any) { const row = { id: `f-${++n}`, firstSeen: new Date(), lastSeen: new Date(), ...d }; rows.push(row); return row; },
        async updateVulnerabilityFinding(id, d) { const row = rows.find((r) => r.id === id); Object.assign(row, d); return row; },
        async createAlert(a: any) { alerts.push(a); return a; },
      };
      return { store, rows, alerts };
    }
    const fetchFor = (docs: Record<string, any>): NvdFetchLike => async (url) => {
      const m = url.match(/cpe%3A2\.3%3Aa%3A([^%]+)%3A([^&]+)/);
      const key = m ? `${decodeURIComponent(m[1])}:${decodeURIComponent(m[2])}` : "";
      return { ok: true, status: 200, json: async () => docs[key] ?? { vulnerabilities: [] } } as any;
    };
    const docs = { "google:chrome": nvdDoc([{ id: "CVE-2026-1000", score: 9.8, endEx: "118.0.5993.117" }]) };

    clearNvdCache(); clearVulnerabilityAlertCache();
    {
      const { store, rows, alerts } = makeStore();
      const n = await runSoftwareScan({
        tenantId: "t1", assetId: "a1", hostname: "win-01", agentId: "ag-1",
        operatingSystem: "Windows_NT 10.0.20348",
        packages: [
          { name: "Google Chrome", version: "118.0.5993.88" },
          { name: "Contoso Payroll Client", version: "2.1" },
          { name: "7-Zip", version: "" },
        ],
      }, store, fetchFor(docs));
      eq(n, 1, "the vulnerable Chrome becomes one finding");
      const f = rows.find((r) => r.vulnId === "CVE-2026-1000");
      eq(f.source, "nvd", "…tagged with the feed that found it");
      eq(f.packageName, "Google Chrome", "…naming the product as an operator knows it");
      eq(f.packageVersion, "118.0.5993.88", "…and the version actually installed");
      eq(f.fixedIn, "118.0.5993.117", "…with the version to deploy");
      eq(f.severity, "critical", "…at NVD's severity");
      eq(alerts.length, 1, "…and it alerts, like any other new critical");

      // Same inventory again: refreshed, not duplicated.
      const again = await runSoftwareScan({
        tenantId: "t1", assetId: "a1", hostname: "win-01", agentId: "ag-1",
        operatingSystem: "Windows_NT 10.0.20348",
        packages: [{ name: "Google Chrome", version: "118.0.5993.88" }],
      }, store, fetchFor(docs));
      eq(again, 1, "a re-scan still reports one");
      eq(rows.filter((r) => r.vulnId === "CVE-2026-1000").length, 1, "…without creating a second row");

      // Chrome updated: the finding resolves.
      const fixed = await runSoftwareScan({
        tenantId: "t1", assetId: "a1", hostname: "win-01", agentId: "ag-1",
        operatingSystem: "Windows_NT 10.0.20348",
        packages: [{ name: "Google Chrome", version: "120.0.0.1" }],
      }, store, fetchFor(docs));
      eq(fixed, 0, "an updated Chrome has no findings");
      eq(rows.find((r) => r.vulnId === "CVE-2026-1000").status, "resolved", "…and the old one is resolved, not left open");
    }

    // macOS applications are matched the same way.
    clearNvdCache(); clearVulnerabilityAlertCache();
    {
      const { store, rows } = makeStore();
      const n = await runSoftwareScan({
        tenantId: "t1", hostname: "mac-01", operatingSystem: "Darwin 23.1.0",
        packages: [{ name: "Google Chrome", version: "118.0.5993.88" }],
      }, store, fetchFor(docs));
      eq(n, 1, "a macOS host is assessed too");
      eq(rows[0].hostname, "mac-01", "…for its own host");
    }

    // A Linux host is runAssetScan's job; this must not double-report.
    clearNvdCache();
    {
      const { store } = makeStore();
      let called = false;
      const spy: NvdFetchLike = async (u) => { called = true; return fetchFor(docs)(u); };
      const n = await runSoftwareScan({
        tenantId: "t1", hostname: "web-01", operatingSystem: "Ubuntu 22.04.3 LTS",
        packages: [{ name: "openssl", version: "3.0.2" }],
      }, store, spy);
      eq(n, null, "a host with an OSV ecosystem returns null — not assessed HERE, and not zero findings");
      eq(called, false, "…and NVD is never asked");
    }

    // Nothing to assess is null, not a clean bill of health.
    clearNvdCache();
    {
      const { store } = makeStore();
      eq(await runSoftwareScan({ tenantId: "t1", hostname: "win-02", operatingSystem: "Windows_NT 10.0", packages: [] }, store, fetchFor(docs)),
        null, "an empty inventory is null");
      process.env.NVD_MATCHING_ENABLED = "false";
      eq(await runSoftwareScan({ tenantId: "t1", hostname: "win-03", operatingSystem: "Windows_NT 10.0", packages: [{ name: "Google Chrome", version: "1.0" }] }, store, fetchFor(docs)),
        null, "matching turned off is null — the host was not assessed, so nothing may be resolved");
      delete process.env.NVD_MATCHING_ENABLED;
    }

    // An unreachable feed does not resolve anything either.
    clearNvdCache();
    {
      const seeded = [{ id: "old", tenantId: "t1", hostname: "win-04", status: "active", source: "nvd", vulnId: "CVE-2026-1000",
        packageName: "Google Chrome", packageVersion: "118.0.5993.88", packageEcosystem: "nvd", severity: "critical",
        cvssScore: 9.8, summary: "", fixedIn: null, cveIds: ["CVE-2026-1000"], assetId: null, agentId: null, firstSeen: new Date(), lastSeen: new Date() }];
      const { store, rows } = makeStore(seeded);
      const down: NvdFetchLike = async () => ({ ok: false, status: 503, json: async () => ({}) } as any);
      const n = await runSoftwareScan({ tenantId: "t1", hostname: "win-04", operatingSystem: "Windows_NT 10.0",
        packages: [{ name: "Google Chrome", version: "118.0.5993.88" }] }, store, down);
      eq(n, 0, "a feed that answers 503 finds nothing this run");
      eq(rows[0].status, "active", "…and the existing finding stays open: an unreachable feed is not evidence the host was fixed");
    }
  }

  section("5. the feed is bounded: cache, rate limit, offline");
  {
    clearNvdCache();
    let calls = 0;
    const counting: NvdFetchLike = async () => { calls++; return { ok: true, status: 200, json: async () => nvdDoc([]) } as any; };
    const sw = [{ name: "Google Chrome", version: "1.0" }, { name: "Google Chrome (64-bit)", version: "2.0" }];
    await matchInstalledSoftware(sw, counting, { now: () => 1_000_000, sleep: async () => {} });
    eq(calls, 1, "two installs of one product are one request");
    await matchInstalledSoftware(sw, counting, { now: () => 1_000_100, sleep: async () => {} });
    eq(calls, 1, "…and a second scan inside the cache window makes none");

    const r = await matchInstalledSoftware([
      { name: "Google Chrome", version: "1.0" }, { name: "Contoso Thing", version: "1.0" }, { name: "7-Zip", version: "" },
    ], counting, { now: () => 1_000_200, sleep: async () => {} });
    eq(r.recognised, 2, "the counts are reported: recognised");
    eq(r.unrecognised, 1, "…unrecognised, so an operator knows the map's reach");
    eq(r.versionless, 1, "…and versionless, which cannot be matched by any feed");

    ok(nvdMinRequestGapMs() >= 6000, "without an API key the gap respects NVD's 5-per-30-seconds limit");
    process.env.NVD_API_KEY = "x";
    ok(nvdMinRequestGapMs() <= 600, "…and a key raises the rate");
    delete process.env.NVD_API_KEY;

    clearNvdCache();
    process.env.EXSIEM_OFFLINE = "true";
    let offlineCalls = 0;
    const off = await matchInstalledSoftware([{ name: "Google Chrome", version: "1.0" }],
      async () => { offlineCalls++; return { ok: true, status: 200, json: async () => ({}) } as any; }, { now: () => 1, sleep: async () => {} });
    eq(offlineCalls, 0, "EXSIEM_OFFLINE makes no request");
    eq(off.skipped, true, "…and says the scan was skipped rather than clean");
    delete process.env.EXSIEM_OFFLINE;
    clearNvdCache();
  }

  section("5b. NVD is read page by page, so a product's newest CVEs are seen");
  {
    // NVD lists a product's CVEs oldest first and pages them. A fetch that took
    // one page of 200 and stopped saw only Chrome's first years, whose ranges no
    // current install falls in, and the products the map exists for came back clean.
    clearNvdCache();
    const urls: string[] = [];
    const pageA = nvdDoc([{ id: "CVE-2009-0001", score: 5.0, endEx: "4.0" }]);     // the product's first years
    const pageB = nvdDoc([{ id: "CVE-2026-0001", score: 9.8, endEx: "130.0" }]);   // now
    const paged: NvdFetchLike = async (url) => {
      urls.push(url);
      const start = Number(new URL(url).searchParams.get("startIndex") ?? "0");
      const page = start === 0 ? pageA : pageB;
      return { ok: true, status: 200, json: async () => ({ ...page, totalResults: 2, resultsPerPage: 1, startIndex: start }) } as any;
    };
    const r = await matchInstalledSoftware([{ name: "Google Chrome", version: "118.0.5993.88" }], paged, { now: () => 5_000_000, sleep: async () => {} });
    eq(urls.length, 2, "a product with more CVEs than one page holds is asked for the next page");
    ok(/startIndex=0/.test(urls[0]) && /startIndex=1/.test(urls[1] ?? ""), `…by startIndex: ${urls.map((u) => new URL(u).searchParams.get("startIndex")).join(", ")}`);
    ok(urls.every((u) => /resultsPerPage=2000/.test(u)), "…at NVD's maximum page size, so the walk is short");
    eq(r.matches.length, 1, "the CVE on the second page is matched");
    eq(r.matches[0]?.cveId, "CVE-2026-0001", "…and it is the current one, not the 2009 entry the first page holds");
    eq(r.incomplete, false, "a fully paged product is complete");

    clearNvdCache();
    const single: string[] = [];
    await matchInstalledSoftware([{ name: "Google Chrome", version: "1.0" }],
      async (u) => { single.push(u); return { ok: true, status: 200, json: async () => nvdDoc([]) } as any; }, { now: () => 6_000_000, sleep: async () => {} });
    eq(single.length, 1, "a document that fits in one page makes one request");

    clearNvdCache();
    const flaky: NvdFetchLike = async (url) => {
      const start = Number(new URL(url).searchParams.get("startIndex") ?? "0");
      if (start > 0) return { ok: false, status: 503, json: async () => ({}) } as any;
      return { ok: true, status: 200, json: async () => ({ ...pageA, totalResults: 2 }) } as any;
    };
    const f = await matchInstalledSoftware([{ name: "Google Chrome", version: "1.0" }], flaky, { now: () => 7_000_000, sleep: async () => {} });
    eq(f.incomplete, true, "a page that could not be read makes the scan incomplete — half a product is not cached as the whole, and nothing is resolved off it");
  }

  section("6. wiring: both scan paths, the agent's macOS inventory, docs and CI");
  {
    const routes = readRouteSource();
    ok(/runSoftwareScan\(\{/.test(routes), "the routes run it");
    eq((routes.match(/runSoftwareScan\(\{/g) ?? []).length, 2, "…on both paths: agent inventory and the on-demand rescan");
    ok(/softwareFindings/.test(routes), "…and the rescan response reports its result separately");

    const scanner = readFileSync(join(ROOT, "server/vulnScanner.ts"), "utf8");
    // Its snaps and Flatpaks are matched here since they are in no distribution's advisories
    // (tests/linux-snaps-and-flatpaks-are-inventoried-and-matched-against-nvd.test.ts).
    ok(/const assessed = isWindowsOrMac \? packages : packages\.filter\(isOutsideTheDistribution\);/.test(scanner),
      "a host with an OSV ecosystem is left to runAssetScan — only what it installed outside the distribution is matched here");
    // (…&& a complete inventory: tests/vulnerability-scans-resolve-only-what-they-assessed.test.ts)
    ok(/if \(!scan\.truncated && !scan\.incomplete(?: && input\.packagesComplete !== false)?\) \{/.test(scanner),
      "nothing is resolved on a truncated or incomplete scan — a product never queried, or a feed that could not be read, is not evidence a host was fixed");

    const inv = readFileSync(join(ROOT, "agent/exsiem-inventory.js"), "utf8");
    ok(/SPApplicationsDataType/.test(inv), "the agent collects macOS applications");
    ok(/pkgutil --pkgs/.test(inv), "…falling back to the identifier list rather than reporting nothing");
    ok(/only ever say "Chrome is installed", never "this Chrome is vulnerable"/.test(inv),
      "…and the comment says why a version-less inventory was unmatchable");

    const conf = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
    ok(/NVD_API_KEY/.test(conf) && /NVD_MATCHING_ENABLED/.test(conf), "the reference documents the settings");
    ok(/curated/.test(conf), "…and that the product map is curated rather than guessed");
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    ok(/NVD/.test(readme), "README describes it");
    const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
    ok(/npx tsx tests\/nvd-software-matching\.test\.ts/.test(ci), "CI runs this gate");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  NVD software matching: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ installed software is matched, and only when it is really a match");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
