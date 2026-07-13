/**
 * Vulnerability scanner (OSV CVE correlation) unit tests
 *
 * Exercises server/vulnScanner.ts with NO live network and NO database:
 *
 *   - mapOsToEcosystem: OS string → OSV ecosystem mapping (and honest nulls
 *     for Windows/macOS, which have no OSV distro ecosystem)
 *   - parseCvssBaseScore: CVSS v3.0/3.1 vector → base score math
 *   - scanPackages: querybatch + vuln-detail flow against an injected mock
 *     fetch (match with fix, match without fix, no match, API failure)
 *   - runAssetScan: reconcile logic against a mock storage object (new
 *     finding created, existing finding refreshed, stale finding resolved)
 *
 * Run:  npx tsx tests/vuln-scanner.test.ts
 */

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import {
  mapOsToEcosystem,
  parseCvssBaseScore,
  severityFromScore,
  scanPackages,
  runAssetScan,
  clearVulnCaches,
  type FetchLike,
  type VulnFindingStore,
} from "../server/vulnScanner";

let passed = 0;
let failed = 0;
const failures: string[] = [];

function ok(cond: any, msg: string): void {
  if (cond) { passed++; }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function eq(actual: any, expected: any, msg: string): void {
  ok(actual === expected, `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

// ── Mock fetch helpers ───────────────────────────────────────────────────────

function jsonResponse(body: any, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

// OSV fixtures: openssl 3.0.2 has two advisories (one with a fix, one
// without); bash 5.1 is clean.
const FIXTURE_VULNS: Record<string, any> = {
  "USN-9999-1": {
    id: "USN-9999-1",
    summary: "openssl remote code execution",
    aliases: ["CVE-2024-11111", "CVE-2024-22222"],
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    affected: [{
      package: { ecosystem: "Ubuntu:22.04", name: "openssl" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "3.0.2-0ubuntu1.12" }] }],
    }],
  },
  "CVE-2024-33333": {
    id: "CVE-2024-33333",
    summary: "openssl timing side channel",
    aliases: [],
    // No CVSS vector — falls back to the distro's own label.
    database_specific: { severity: "Moderate" },
    affected: [{
      package: { ecosystem: "Ubuntu", name: "openssl" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }], // no fix published
    }],
  },
};

function makeOsvMockFetch(): { fetchFn: FetchLike; calls: string[] } {
  const calls: string[] = [];
  const fetchFn: FetchLike = async (url: string, init?: any) => {
    calls.push(url);
    if (url.endsWith("/v1/querybatch")) {
      const body = JSON.parse(init.body);
      const results = body.queries.map((q: any) =>
        q.package.name === "openssl"
          ? { vulns: [{ id: "USN-9999-1", modified: "2024-01-01T00:00:00Z" }, { id: "CVE-2024-33333", modified: "2024-01-01T00:00:00Z" }] }
          : {});
      return jsonResponse({ results });
    }
    const m = url.match(/\/v1\/vulns\/(.+)$/);
    if (m) {
      const vuln = FIXTURE_VULNS[decodeURIComponent(m[1])];
      return vuln ? jsonResponse(vuln) : jsonResponse({ code: 5, message: "not found" }, 404);
    }
    throw new Error(`unexpected url: ${url}`);
  };
  return { fetchFn, calls };
}

const failingFetch: FetchLike = async () => { throw new Error("ECONNREFUSED (simulated)"); };

// ── Mock storage ─────────────────────────────────────────────────────────────

function makeMockStorage(seed: any[] = []) {
  const rows: any[] = seed.map((r) => ({ ...r }));
  let nextId = 1000;
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(tenantId, filters) {
      return rows.filter((r) =>
        r.tenantId === tenantId &&
        (!filters?.hostname || r.hostname === filters.hostname) &&
        (!filters?.status || r.status === filters.status) &&
        (!filters?.severity || r.severity === filters.severity)) as any;
    },
    async createVulnerabilityFinding(finding) {
      const row = { id: `f-${nextId++}`, firstSeen: new Date(), lastSeen: new Date(), ...finding };
      rows.push(row);
      return row as any;
    },
    async updateVulnerabilityFinding(id, data) {
      const row = rows.find((r) => r.id === id);
      if (!row) throw new Error(`no finding ${id}`);
      Object.assign(row, data);
      return row as any;
    },
  };
  return { store, rows };
}

// ── Tests ────────────────────────────────────────────────────────────────────

async function main() {
  section("mapOsToEcosystem");
  eq(mapOsToEcosystem("Ubuntu 22.04.3 LTS"), "Ubuntu:22.04", "Ubuntu with point release");
  eq(mapOsToEcosystem("Ubuntu 24.04 LTS"), "Ubuntu:24.04", "Ubuntu LTS");
  eq(mapOsToEcosystem("Debian GNU/Linux 12 (bookworm)"), "Debian:12", "Debian bookworm");
  eq(mapOsToEcosystem("Alpine Linux v3.18.4"), "Alpine:v3.18", "Alpine with v prefix");
  eq(mapOsToEcosystem("Alpine Linux 3.19"), "Alpine:v3.19", "Alpine without v prefix");
  eq(mapOsToEcosystem("Rocky Linux 9.2 (Blue Onyx)"), "Rocky Linux:9", "Rocky Linux major release");
  eq(mapOsToEcosystem("AlmaLinux 8.8 (Sapphire Caracal)"), "AlmaLinux:8", "AlmaLinux major release");
  eq(mapOsToEcosystem("openSUSE Leap 15.5"), "openSUSE", "openSUSE");
  eq(mapOsToEcosystem("SUSE Linux Enterprise Server 15 SP5"), "SUSE", "SUSE enterprise");
  eq(mapOsToEcosystem("Microsoft Windows Server 2022"), null, "Windows is skipped (no OSV ecosystem)");
  eq(mapOsToEcosystem("Windows 11 Pro"), null, "Windows 11 is skipped");
  eq(mapOsToEcosystem("macOS 14.1 (Sonoma)"), null, "macOS is skipped (no OSV ecosystem)");
  eq(mapOsToEcosystem("Darwin 23.1.0"), null, "Darwin is skipped");
  eq(mapOsToEcosystem("FreeBSD 14.0"), null, "unknown OS returns null");
  eq(mapOsToEcosystem(""), null, "empty string returns null");
  eq(mapOsToEcosystem(null as any), null, "null returns null");

  section("parseCvssBaseScore (CVSS v3 base score math)");
  eq(parseCvssBaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8, "network RCE vector → 9.8");
  eq(parseCvssBaseScore("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8, "local privesc vector (v3.0) → 7.8");
  eq(parseCvssBaseScore("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"), 5.9, "network MITM vector → 5.9");
  // Scope-changed vector. Its score DIFFERS by spec version (this is the whole point of the
  // Round-77 v3.1 modified-impact fix): v3.1 uses (ISC×0.9731−0.02)^13 → raw 9.976 → Roundup 10.0;
  // v3.0 uses (ISC−0.02)^15 → raw 9.890 → Roundup 9.9. The formula reproduces the known-official
  // 9.8 / 10.0 / 7.8 / 5.9 and the scope-changed PR:H = 9.1, so 10.0 is the correct v3.1 value.
  eq(parseCvssBaseScore("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"), 10, "scope-changed vector (v3.1) → 10.0");
  eq(parseCvssBaseScore("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"), 9.9, "same scope-changed vector (v3.0 exponent) → 9.9");
  eq(parseCvssBaseScore("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H"), 9.1, "scope-changed PR:H vector → 9.1 (official)");
  eq(parseCvssBaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0, "no-impact vector → 0");
  eq(parseCvssBaseScore("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"), null, "CVSS v2 vector rejected");
  eq(parseCvssBaseScore("CVSS:3.1/AV:N/AC:L"), null, "incomplete vector rejected");
  eq(parseCvssBaseScore(""), null, "empty vector rejected");
  eq(parseCvssBaseScore(null), null, "null vector rejected");

  section("severityFromScore");
  eq(severityFromScore(9.8), "critical", "9.8 → critical");
  eq(severityFromScore(9.0), "critical", "9.0 boundary → critical");
  eq(severityFromScore(7.5), "high", "7.5 → high");
  eq(severityFromScore(5.9), "medium", "5.9 → medium");
  eq(severityFromScore(2.1), "low", "2.1 → low");
  eq(severityFromScore(0), "unknown", "0 → unknown");
  eq(severityFromScore(null), "unknown", "null → unknown");

  section("scanPackages: matches, fix extraction, no-match");
  clearVulnCaches();
  {
    const { fetchFn } = makeOsvMockFetch();
    const matches = await scanPackages("Ubuntu:22.04", [
      { name: "openssl", version: "3.0.2-0ubuntu1.10" },
      { name: "bash", version: "5.1-6ubuntu1" },
      { name: "no-version-pkg", version: null }, // unversioned — must be skipped
    ], fetchFn);

    eq(matches.length, 2, "two advisories matched for openssl, none for bash");

    const withFix = matches.find((m) => m.vulnId === "USN-9999-1");
    ok(!!withFix, "USN-9999-1 present in matches");
    if (withFix) {
      eq(withFix.packageName, "openssl", "match carries package name");
      eq(withFix.packageVersion, "3.0.2-0ubuntu1.10", "match carries installed version");
      eq(withFix.cvssScore, 9.8, "CVSS vector parsed to 9.8");
      eq(withFix.severity, "critical", "9.8 → critical severity");
      eq(withFix.fixedIn, "3.0.2-0ubuntu1.12", "first fixed event extracted");
      eq(withFix.summary, "openssl remote code execution", "summary extracted");
      ok(withFix.cveIds.length === 2 && withFix.cveIds.includes("CVE-2024-11111") && withFix.cveIds.includes("CVE-2024-22222"),
        "CVE aliases extracted from aliases[]");
    }

    const noFix = matches.find((m) => m.vulnId === "CVE-2024-33333");
    ok(!!noFix, "CVE-2024-33333 present in matches");
    if (noFix) {
      eq(noFix.fixedIn, null, "advisory without fixed event → fixedIn null");
      eq(noFix.severity, "medium", "database_specific 'Moderate' fallback → medium");
      eq(noFix.cvssScore, null, "no CVSS vector → cvssScore null");
      ok(noFix.cveIds.includes("CVE-2024-33333"), "CVE-style OSV id counted as a CVE id");
    }

    ok(!matches.some((m) => m.packageName === "bash"), "clean package produced no findings");
  }

  section("scanPackages: 24h TTL cache");
  {
    clearVulnCaches();
    const { fetchFn, calls } = makeOsvMockFetch();
    await scanPackages("Ubuntu:22.04", [{ name: "openssl", version: "3.0.2-0ubuntu1.10" }], fetchFn);
    const callsAfterFirst = calls.length;
    ok(callsAfterFirst > 0, "first scan hits the OSV API");
    await scanPackages("Ubuntu:22.04", [{ name: "openssl", version: "3.0.2-0ubuntu1.10" }], fetchFn);
    eq(calls.length, callsAfterFirst, "second identical scan is fully served from cache");
  }

  section("scanPackages: incomplete scan → null (never resolves findings), never throws");
  {
    clearVulnCaches();
    // A network failure is NOT a clean scan — it must return null so callers
    // leave existing findings untouched (a failed scan is not a clean bill of health).
    const matches = await scanPackages("Ubuntu:22.04", [{ name: "openssl", version: "3.0.2" }], failingFetch);
    eq(matches, null, "network failure yields null (scan did not complete)");

    const http500: FetchLike = async (url: string) =>
      url.endsWith("/v1/querybatch") ? jsonResponse({ error: "boom" }, 500) : jsonResponse({}, 500);
    clearVulnCaches();
    const matches2 = await scanPackages("Ubuntu:22.04", [{ name: "openssl", version: "3.0.2" }], http500);
    eq(matches2, null, "HTTP 500 from querybatch yields null (scan did not complete)");

    // Empty/unversioned inventory can't assess anything → null, not "clean".
    eq(await scanPackages("Ubuntu:22.04", [], failingFetch), null, "empty package list yields null (no scan)");
  }

  section("runAssetScan: reconcile — create, refresh, resolve");
  {
    clearVulnCaches();
    // Seeded state: one finding that will still match (gets refreshed) and
    // one stale finding whose package was since removed (gets resolved).
    const oldSeen = new Date("2026-01-01T00:00:00Z");
    const { store, rows } = makeMockStorage([
      {
        id: "seed-still-vulnerable", tenantId: "t1", hostname: "web-01", status: "active",
        vulnId: "USN-9999-1", packageName: "openssl", packageVersion: "3.0.2-0ubuntu1.9",
        severity: "high", cvssScore: 8.1, summary: "old summary", fixedIn: null,
        cveIds: ["CVE-2024-11111"], assetId: null, agentId: null, source: "osv",
        firstSeen: oldSeen, lastSeen: oldSeen,
      },
      {
        id: "seed-stale", tenantId: "t1", hostname: "web-01", status: "active",
        vulnId: "USN-0001-1", packageName: "removed-pkg", packageVersion: "1.0",
        severity: "low", cvssScore: 3.1, summary: "gone", fixedIn: "1.1",
        cveIds: [], assetId: null, agentId: null, source: "osv",
        firstSeen: oldSeen, lastSeen: oldSeen,
      },
    ]);

    const { fetchFn } = makeOsvMockFetch();
    const count = await runAssetScan({
      tenantId: "t1",
      assetId: "asset-1",
      hostname: "web-01",
      agentId: "agent-1",
      operatingSystem: "Ubuntu 22.04.3 LTS",
      packages: [{ name: "openssl", version: "3.0.2-0ubuntu1.10" }, { name: "bash", version: "5.1" }],
    }, store, fetchFn);

    eq(count, 2, "runAssetScan reports 2 active matches");

    const refreshed = rows.find((r) => r.id === "seed-still-vulnerable");
    eq(refreshed.status, "active", "still-matching finding stays active");
    ok(refreshed.lastSeen > oldSeen, "still-matching finding lastSeen refreshed");
    eq(refreshed.packageVersion, "3.0.2-0ubuntu1.10", "refreshed finding picks up new installed version");
    eq(refreshed.cvssScore, 9.8, "refreshed finding picks up latest CVSS score");
    eq(refreshed.fixedIn, "3.0.2-0ubuntu1.12", "refreshed finding picks up published fix");
    eq(refreshed.assetId, "asset-1", "refreshed finding linked to asset");

    const stale = rows.find((r) => r.id === "seed-stale");
    eq(stale.status, "resolved", "no-longer-matching finding flipped to resolved");

    const created = rows.find((r) => r.vulnId === "CVE-2024-33333");
    ok(!!created, "newly matched advisory inserted as a finding");
    if (created) {
      eq(created.status, "active", "new finding is active");
      eq(created.tenantId, "t1", "new finding carries tenantId");
      eq(created.hostname, "web-01", "new finding carries hostname");
      eq(created.assetId, "asset-1", "new finding carries assetId");
      eq(created.agentId, "agent-1", "new finding carries agentId");
      eq(created.source, "osv", "new finding source is osv");
      eq(created.severity, "medium", "new finding severity from distro label");
    }

    eq(rows.length, 3, "no duplicate rows created");
  }

  section("runAssetScan: unmappable OS is skipped without touching findings");
  {
    const oldSeen = new Date("2026-01-01T00:00:00Z");
    const { store, rows } = makeMockStorage([{
      id: "win-finding", tenantId: "t1", hostname: "win-01", status: "active",
      vulnId: "CVE-2020-1", packageName: "thing", packageVersion: "1",
      severity: "high", cvssScore: 7, summary: null, fixedIn: null,
      cveIds: [], assetId: null, agentId: null, source: "osv",
      firstSeen: oldSeen, lastSeen: oldSeen,
    }]);
    const count = await runAssetScan({
      tenantId: "t1", hostname: "win-01", operatingSystem: "Microsoft Windows Server 2022",
      packages: [{ name: "7-Zip 23.01 (x64 edition)", version: "23.01.00.0" }],
    }, store, failingFetch);
    eq(count, 0, "Windows host returns 0 matches");
    eq(rows[0].status, "active", "existing findings untouched when no scan ran");
  }

  // ── Summary ────────────────────────────────────────────────────────────────
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failures.length > 0) {
    console.log("\nFailures:");
    failures.forEach((f) => console.log(`  ❌ ${f}`));
    process.exit(1);
  }
  console.log("\n✅ Vulnerability scanner logic verified");
}

main().catch((err) => { console.error("crash:", err); process.exit(2); });
