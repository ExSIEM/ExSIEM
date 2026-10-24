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

// Hermetic: every scan here answers from the fixture OSV below. A manager's
// database can hold a real OSV mirror, which the scanner consults first and
// which would then answer instead of the fixtures.
process.env.OSV_MIRROR_ENABLED = "false";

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

  section("mapOsToEcosystem: the release number must follow the product name");
  {
    eq(mapOsToEcosystem("Debian GNU/Linux 12 (bookworm) 6.1.0-18-amd64"), "Debian:12", "a numbered Debian release with the kernel appended (the agent's actual string)");
    eq(mapOsToEcosystem("Debian GNU/Linux trixie/sid 6.12.0-1-amd64"), "Debian", "a codename-only testing box is the base ecosystem, not Debian:6 read off the kernel");
    eq(mapOsToEcosystem("Debian GNU/Linux bookworm/sid 6.1.0-18-amd64"), "Debian", "…same for a bookworm/sid string");
    eq(mapOsToEcosystem("Ubuntu 22.04.3 LTS 5.15.0-91-generic"), "Ubuntu:22.04", "Ubuntu with the kernel appended is unchanged");
  }

  section("scanPackages: the fix version comes from the host's OWN release");
  {
    // A USN lists every release it covers, oldest first, each with its own fix.
    const multi = {
      id: "USN-7777-1", summary: "openssl vulnerabilities", aliases: [],
      affected: [
        { package: { ecosystem: "Ubuntu:20.04:LTS", name: "openssl" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.1.1f-1ubuntu2.20" }] }] },
        { package: { ecosystem: "Ubuntu:22.04:LTS", name: "openssl" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "3.0.2-0ubuntu1.12" }] }] },
        { package: { ecosystem: "Ubuntu:24.04:LTS", name: "openssl" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }] },
      ],
    };
    const fetchFn: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) return jsonResponse({ results: JSON.parse(init.body).queries.map(() => ({ vulns: [{ id: "USN-7777-1" }] })) });
      return jsonResponse(multi);
    };
    clearVulnCaches();
    const jammy = await scanPackages("Ubuntu:22.04", [{ name: "openssl", version: "3.0.2-0ubuntu1.10" }], fetchFn);
    eq(jammy?.[0]?.fixedIn, "3.0.2-0ubuntu1.12", "a 22.04 host is told 22.04's fix, not focal's 1.1.1 build listed first");
    clearVulnCaches();
    const noble = await scanPackages("Ubuntu:24.04", [{ name: "openssl", version: "3.0.13-0ubuntu3" }], fetchFn);
    eq(noble?.[0]?.fixedIn, null, "a release the advisory lists WITHOUT a fix gets null — not another release's version");
    clearVulnCaches();
    const focal = await scanPackages("Ubuntu:20.04", [{ name: "openssl", version: "1.1.1f-1ubuntu2.19" }], fetchFn);
    eq(focal?.[0]?.fixedIn, "1.1.1f-1ubuntu2.20", "…and 20.04 gets its own");
    clearVulnCaches();
    const base = await scanPackages("Ubuntu", [{ name: "openssl", version: "1.1.1f-1ubuntu2.19" }], fetchFn);
    eq(base?.[0]?.fixedIn, "1.1.1f-1ubuntu2.20", "a query with no release keeps the base-name fallback");
  }

  section("scanPackages: binaries are queried as their SOURCE package, once");
  {
    clearVulnCaches();
    const bodies: any[] = [];
    const fetchFn: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) {
        const b = JSON.parse(init.body);
        bodies.push(b);
        return jsonResponse({ results: b.queries.map((q: any) => (q.package.name === "openssl" ? { vulns: [{ id: "USN-9999-1" }] } : {})) });
      }
      const m = url.match(/\/v1\/vulns\/(.+)$/);
      const vuln = m ? FIXTURE_VULNS[decodeURIComponent(m[1])] : null;
      return vuln ? jsonResponse(vuln) : jsonResponse({}, 404);
    };
    // What agent/exsiem-inventory.js reports for a jammy host: the binary, and
    // the source it was built from when that differs.
    const matches = await scanPackages("Ubuntu:22.04", [
      { name: "libssl3", version: "3.0.2-0ubuntu1.10", source: "openssl" },
      { name: "openssl", version: "3.0.2-0ubuntu1.10" },
      { name: "libssl-dev", version: "3.0.2-0ubuntu1.10", source: "openssl" },
      { name: "bsdutils", version: "1:2.39.3-9ubuntu6.5", source: "util-linux", sourceVersion: "2.39.3-9ubuntu6.5" },
      { name: "libc6", version: "2.35-0ubuntu3.6", source: "glibc" },
    ], fetchFn);
    const queries = bodies.flatMap((b) => b.queries).map((q: any) => `${q.package.name}@${q.version}`);
    ok(queries.includes("openssl@3.0.2-0ubuntu1.10"), `openssl's binaries are asked about as openssl: ${queries.join(" ")}`);
    eq(queries.filter((q) => q.startsWith("openssl@")).length, 1, "…once, not once per binary");
    ok(!queries.some((q) => /^(libssl3|libssl-dev|bsdutils|libc6)@/.test(q)), "no binary name reaches OSV — the advisories are not keyed on them, so it could only ever come back clean");
    ok(queries.includes("util-linux@2.39.3-9ubuntu6.5"), "the source's own version is sent when it differs (bsdutils carries an epoch util-linux does not)");
    ok(queries.includes("glibc@2.35-0ubuntu3.6"), "…and the binary's version when the source shares it");
    eq(matches?.length, 1, "three openssl binaries with one advisory are one match");
    eq(matches?.[0]?.packageName, "openssl", "…naming the source package, as the advisory does");
    eq(matches?.[0]?.packageVersion, "3.0.2-0ubuntu1.10", "…at the version that was queried");
  }

  section("runAssetScan: an incomplete scan records what it confirmed and resolves nothing");
  {
    clearVulnCaches();
    const oldSeen = new Date("2026-01-01T00:00:00Z");
    const { store, rows } = makeMockStorage([{
      id: "seed-stale", tenantId: "t1", hostname: "web-02", status: "active",
      vulnId: "USN-0001-1", packageName: "removed-pkg", packageVersion: "1.0",
      severity: "low", cvssScore: null, summary: null, fixedIn: null,
      cveIds: [], assetId: null, agentId: null, source: "osv", firstSeen: oldSeen, lastSeen: oldSeen,
    }]);
    // Two hits on openssl; the detail of one cannot be read this time.
    const fetchFn: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) return jsonResponse({ results: JSON.parse(init.body).queries.map(() => ({ vulns: [{ id: "USN-9999-1" }, { id: "CVE-2024-33333" }] })) });
      if (/USN-9999-1$/.test(url)) return jsonResponse(FIXTURE_VULNS["USN-9999-1"]);
      return jsonResponse({}, 503);
    };
    const input = { tenantId: "t1", hostname: "web-02", operatingSystem: "Ubuntu 22.04.3 LTS", packages: [{ name: "openssl", version: "3.0.2-0ubuntu1.10" }] };
    const n = await runAssetScan(input, store, fetchFn);
    eq(n, 1, "the advisory whose detail was read is counted");
    ok(rows.some((r) => r.vulnId === "USN-9999-1" && r.hostname === "web-02" && r.status === "active"),
      "…and RECORDED — an OSV hiccup on one advisory does not hide the ones that were confirmed");
    eq(rows.find((r) => r.id === "seed-stale")!.status, "active", "…while the stale finding stays open: the scan was incomplete, so its absence proves nothing");
    eq(await scanPackages("Ubuntu:22.04", input.packages, fetchFn), null, "scanPackages still reports that same scan as not complete");
  }

  section("runAssetScan: more advisories than one scan may read is a partial scan, not an empty one");
  {
    clearVulnCaches();
    const ids = Array.from({ length: 1_050 }, (_, i) => `CVE-2026-${10_000 + i}`);
    let detailFetches = 0;
    const fetchFn: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) return jsonResponse({ results: JSON.parse(init.body).queries.map(() => ({ vulns: ids.map((id) => ({ id })) })) });
      detailFetches++;
      const id = decodeURIComponent(url.split("/").pop()!);
      return jsonResponse({ id, summary: id, aliases: [], severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        affected: [{ package: { ecosystem: "Ubuntu:22.04:LTS", name: "vim" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }] }] });
    };
    const { store, rows } = makeMockStorage();
    const input = { tenantId: "t1", hostname: "web-03", operatingSystem: "Ubuntu 22.04.3 LTS", packages: [{ name: "vim", version: "2:8.2.3995-1ubuntu2" }] };
    const n = await runAssetScan(input, store, fetchFn);
    eq(detailFetches, 1000, "one scan reads at most its cap of advisory details");
    eq(n, 1000, "…and every one it read is a finding");
    eq(rows.length, 1000, "…recorded, where the old cap threw the whole scan away and recorded nothing for the hosts with the most to report");
    const again = await runAssetScan(input, store, fetchFn);
    eq(again, 1050, "the next scan reads the rest (the first thousand are cached) and completes");
    eq(rows.length, 1050, "…without duplicating what the first recorded");
  }

  section("runAssetScan: two scans of one host in flight do not duplicate a finding");
  {
    clearVulnCaches();
    const { store, rows } = makeMockStorage();
    const read = store.getVulnerabilityFindings.bind(store);
    const create = store.createVulnerabilityFinding.bind(store);
    // A real read and a real insert each go to the database and yield to the
    // event loop; so must the mock, or the race cannot happen: with only the
    // read delayed, the first scan's inserts drain as microtasks before the
    // second scan's read timer fires, and the test passes on the broken code.
    const tick = () => new Promise<void>((r) => setTimeout(r, 5));
    store.getVulnerabilityFindings = async (t, f) => { await tick(); return read(t, f); };
    store.createVulnerabilityFinding = async (d) => { await tick(); return create(d); };
    const { fetchFn } = makeOsvMockFetch();
    const input = { tenantId: "t1", hostname: "web-04", operatingSystem: "Ubuntu 22.04.3 LTS", packages: [{ name: "openssl", version: "3.0.2-0ubuntu1.10" }] };
    await Promise.all([runAssetScan(input, store, fetchFn), runAssetScan(input, store, fetchFn)]);
    eq(rows.filter((r) => r.vulnId === "USN-9999-1").length, 1, "an agent retry landing while the first scan runs does not insert the finding twice");
    eq(rows.filter((r) => r.status === "active").length, 2, "…both advisories, once each");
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
