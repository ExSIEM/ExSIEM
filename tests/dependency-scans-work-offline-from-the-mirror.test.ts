/** ExSIEM — release regression test. */
/**
 * An agent's application dependencies are assessed from the manager's own OSV
 * mirror, with no network — npm, PyPI, Maven, Go, RubyGems, Packagist,
 * crates.io and NuGet.
 *
 * Found by running the real agent against a planted app (lodash 4.17.15,
 * minimist 1.2.5, PyYAML 5.3, jinja2 2.11.2, …) on a manager that cannot reach
 * api.osv.dev: every dependency was reported, none was assessed, and the scan
 * logged "0 active finding(s)". The mirror had downloaded npm and PyPI and
 * answered neither:
 *   1. it would only answer an ecosystem it could ORDER (dpkg, rpm, apk);
 *   2. it stored only ECOSYSTEM ranges, and npm, Go and crates.io type theirs
 *      SEMVER — the npm archive was stored as next to nothing;
 *   3. it dropped an entry's version list when the entry had ranges (right for
 *      a distribution, whose list restates its ranges), and PyPI, Maven,
 *      RubyGems, NuGet and Packagist list versions OSV enumerated from the
 *      REGISTRY, which their ranges do not always cover — 27 % of PyPI's
 *      range entries have no list, and thousands of listed versions sit
 *      outside their own ranges;
 *   4. names were compared as written: a lockfile's "PyYAML" never met the
 *      advisory filed as "pyyaml";
 *   5. auto mode mirrored the releases hosts RUN and never the ecosystems their
 *      dependency scans report.
 * Now: orderings for each (server/osvAppVersion.ts; tests/osv-app-version.test.ts
 * checks them against each ecosystem's own implementation), both ranges and
 * lists kept for application ecosystems and read as "listed OR inside a range",
 * names canonical, those archives re-read once (trimRevisionFor), and auto mode
 * mirrors what the fleet's dependency scans report.
 *
 * Records are OSV's own, verbatim (tests/fixtures/osv-app-records.json).
 * Section 4 needs PostgreSQL (ci.yml's http-integration job) and refuses to run
 * against a database that holds a real npm or PyPI mirror.
 *
 * Run: npx tsx tests/dependency-scans-work-offline-from-the-mirror.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
const HAVE_DB = !!process.env.DATABASE_URL;
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";

import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync } from "fs";
import { sql } from "drizzle-orm";
import type { AffectedRow } from "../server/osvMirrorStore";
import { schemeForEcosystem, versionInRanges } from "../server/osvVersion";
// After the environment above: these load server/db.ts, which needs DATABASE_URL set.
const { trimAdvisory, trimRevisionFor } = await import("../server/osvMirrorStore");
const { advisoriesAffecting, decideMirrorUse } = await import("../server/osvMirrorLookup");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const RECORDS: Record<string, any> = JSON.parse(read("tests/fixtures/osv-app-records.json")).records;
const ARCHIVES = ["npm", "PyPI", "Maven", "Go", "RubyGems", "Packagist", "crates.io", "NuGet"];
const trimmed = (id: string) => trimAdvisory(RECORDS[id], ARCHIVES, String(RECORDS[id].affected[0].package.ecosystem))!;
const rowsOf = (id: string): AffectedRow[] => {
  const t = trimmed(id);
  return t.affected.map((e) => ({ archive: t.archive, advisoryId: t.id, ecosystem: e.ecosystem, packageName: e.packageName, ranges: e.ranges, versions: e.versions }));
};
const hits = (eco: string, name: string, version: string, ...ids: string[]) =>
  advisoriesAffecting(schemeForEcosystem(eco)!, eco, { name, version }, ids.flatMap(rowsOf));

// ───────────────────────── 1. what the mirror keeps
console.log("\n1. the mirror keeps what an application advisory says");
{
  const lodash = trimmed("GHSA-p6mc-m468-83gw");
  ok(lodash && lodash.affected.some((e) => e.packageName === "lodash" && e.ranges.some((r) => r.type === "SEMVER")),
    "an npm advisory's SEMVER ranges are kept (they were dropped, and the npm archive stored next to nothing)");
  const pyyaml = trimmed("GHSA-8q59-q68h-6hv4");
  const e = pyyaml.affected.find((x) => x.packageName === "pyyaml")!;
  ok(e && e.ranges.length > 0 && Array.isArray(e.versions) && e.versions.length >= 20,
    `a PyPI entry keeps its ranges AND its registry version list (${e?.versions?.length} versions; the list was dropped whenever ranges existed)`);
  ok(trimmed("GHSA-5crp-9r3c-p9vr").affected.some((x) => x.packageName === "newtonsoft.json"), "names are stored in canonical form (NuGet without case)");
  const distro = trimAdvisory({ id: "DSA-0001-1", modified: "2026-01-01T00:00:00Z", affected: [{ package: { ecosystem: "Debian:12", name: "curl" },
    ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "7.88.1-10" }] }, { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.0" }] }],
    versions: ["7.88.1-9", "7.88.1-8"] }] }, ["Debian"], "Debian")!;
  ok(distro.affected[0].versions === null && distro.affected[0].ranges.length === 1 && distro.affected[0].ranges[0].type === "ECOSYSTEM" && distro.affected[0].packageName === "curl",
    "a distribution entry is trimmed exactly as before: its list dropped, only ECOSYSTEM ranges, its name as written");
  ok(trimRevisionFor("npm") === 3 && trimRevisionFor("PyPI") === 3 && trimRevisionFor("Ubuntu") === 2 && trimRevisionFor("Debian") === 2,
    "application archives are re-read once under the new rules; a distribution archive is not (Ubuntu's 770 MB stays put)");
  ok(/retrim = !!state && \(state\.trimRevision \?\? 0\) < trimRevisionFor\(archive\)/.test(read("server/osvMirrorSync.ts"))
    && (read("server/osvMirrorSync.ts").match(/trimRevision: trimRevisionFor\(archive\)/g) ?? []).length === 2,
    "the sync and the import both decide and record by archive");
}

// ───────────────────────── 2. what a lookup answers, on OSV's own records
console.log("\n2. a lockfile's packages, looked up in OSV's own records");
{
  ok(hits("npm", "lodash", "4.17.15", "GHSA-p6mc-m468-83gw").length === 1 && hits("npm", "lodash", "4.17.19", "GHSA-p6mc-m468-83gw").length === 0
    && hits("npm", "lodash", "3.6.0", "GHSA-p6mc-m468-83gw").length === 0, "npm lodash: 4.17.15 affected, 4.17.19 (the fix) and 3.6.0 (before it) not — CVE-2020-8203");
  ok(hits("npm", "minimist", "1.2.5", "GHSA-xvch-5gv4-984h").length === 1 && hits("npm", "minimist", "1.2.6", "GHSA-xvch-5gv4-984h").length === 0, "npm minimist 1.2.5 affected, 1.2.6 not — CVE-2021-44906");
  ok(hits("npm", "@babel/traverse", "7.22.0", "GHSA-67hx-6x53-jw92").length === 1 && hits("npm", "@babel/traverse", "8.0.0-alpha.3", "GHSA-67hx-6x53-jw92").length === 1
    && hits("npm", "@babel/traverse", "8.0.0-alpha.4", "GHSA-67hx-6x53-jw92").length === 0, "npm @babel/traverse: 7.22.0 and 8.0.0-alpha.3 affected, alpha.4 not (pre-releases by SemVer)");
  ok(hits("PyPI", "PyYAML", "5.3", "GHSA-8q59-q68h-6hv4").length === 1 && hits("PyPI", "PyYAML", "5.4", "GHSA-8q59-q68h-6hv4").length === 0,
    "PyPI \"PyYAML\" 5.3 finds the advisory filed as \"pyyaml\"; 5.4 does not — CVE-2020-14343");
  ok(hits("PyPI", "Django", "3.2.0", "GHSA-2gwj-7jmv-h26r").length === 1 && hits("PyPI", "Django", "3.2.13", "GHSA-2gwj-7jmv-h26r").length === 0,
    "PyPI Django 3.2.0 (the registry writes 3.2) affected, 3.2.13 not — CVE-2022-28346");
  const pysec = RECORDS["PYSEC-2012-7"].affected[0];
  const listedOutside = (pysec.versions as string[]).find((v) => !versionInRanges("pep440", v, pysec.ranges));
  ok(!!listedOutside && hits("PyPI", "django", listedOutside!, "PYSEC-2012-7").length === 1,
    `a version OSV LISTS outside its own ranges (${listedOutside}) still matches: listed or inside a range`);
  ok(hits("PyPI", "django", `${listedOutside}.0`, "PYSEC-2012-7").length === 1,
    `…and "listed" means equal in PyPI's order: a lockfile's ${listedOutside}.0 is the listed ${listedOutside}`);
  ok(hits("npm", "minimist", "latest", "GHSA-xvch-5gv4-984h").length === 0 && hits("PyPI", "jinja2", "not-a-version", "GHSA-g3rq-g295-4j3m").length === 0,
    "a version the ordering cannot read (\"latest\") is never placed inside a range — not even one from \"introduced: 0\"");
  ok(hits("PyPI", "jinja2", "2.11.2", "GHSA-g3rq-g295-4j3m").length === 1 && hits("PyPI", "requests", "2.25.0", "GHSA-9wx4-h78v-vm56").length === 1,
    "PyPI jinja2 2.11.2 (CVE-2020-28493) and requests 2.25.0 (CVE-2024-35195) affected");
  const log4j = RECORDS["GHSA-jfh8-c2jp-5v3q"].affected[0].package.name as string;
  ok(hits("Maven", log4j, "2.14.1", "GHSA-jfh8-c2jp-5v3q").length === 1 && hits("Maven", log4j, "2.15.0", "GHSA-jfh8-c2jp-5v3q").length === 0
    && hits("Maven", log4j, "2.0-rc1", "GHSA-jfh8-c2jp-5v3q").length === 1, `Maven ${log4j}: 2.14.1 and 2.0-rc1 affected, 2.15.0 not — Log4Shell`);
  ok(hits("RubyGems", "nokogiri", "1.10.10-x86_64-linux", "GHSA-vr8q-g5c7-m54m").length === 1 && hits("RubyGems", "nokogiri", "1.11.0", "GHSA-vr8q-g5c7-m54m").length === 0,
    "RubyGems nokogiri: a Gemfile.lock platform build 1.10.10-x86_64-linux affected, 1.11.0 not");
  ok(hits("NuGet", "newtonsoft.json", "12.0.3", "GHSA-5crp-9r3c-p9vr").length === 1 && hits("NuGet", "Newtonsoft.Json", "13.0.1", "GHSA-5crp-9r3c-p9vr").length === 0,
    "NuGet Newtonsoft.Json 12.0.3 affected (any case), 13.0.1 not");
  ok(hits("Packagist", "league/flysystem", "v1.1.3", "GHSA-9f46-5r25-5wfm").length === 1 && hits("Packagist", "League/Flysystem", "1.1.4", "GHSA-9f46-5r25-5wfm").length === 0,
    "Packagist league/flysystem: composer.lock's v1.1.3 affected, 1.1.4 not");
  ok(hits("Go", "golang.org/x/net", "v0.0.0-20220801000000-aaaaaaaaaaaa", "GO-2022-0969").length === 1 && hits("Go", "stdlib", "1.18.5", "GO-2022-0969").length === 1
    && hits("Go", "stdlib", "1.18.6", "GO-2022-0969").length === 0, "Go: a pseudo-version of golang.org/x/net and stdlib 1.18.5 affected, 1.18.6 not");
  ok(hits("crates.io", "hyper", "0.14.9", "RUSTSEC-2021-0078").length === 1 && hits("crates.io", "hyper", "0.14.10", "RUSTSEC-2021-0078").length === 0, "crates.io hyper 0.14.9 affected, 0.14.10 not");

  const synced = [{ archive: "npm", syncedAt: new Date(), prefixes: ["npm"] }];
  const cfg = { enabled: true, maxAgeHours: 72, offline: false };
  const use = decideMirrorUse(cfg, synced, "npm", new Date());
  ok(use.use === true && (use as any).scheme === "semver", "the mirror may now answer npm once its archive has synced (it declined: \"no version ordering is implemented\")");
  ok(decideMirrorUse(cfg, [], "PyPI", new Date()).use === false && decideMirrorUse(cfg, [{ archive: "Hex", syncedAt: new Date(), prefixes: ["Hex"] }], "Hex", new Date()).use === false,
    "…and still declines an archive not synced yet, and an ecosystem with no ordering (Hex): those ask online");
}

// ───────────────────────── 3. the scanner reads a fixed version under the canonical name
console.log("\n3. the scanner names the fix for a canonical-name match");
{
  const src = read("server/vulnScanner.ts");
  ok(/const pkgLower = canonicalPackageName\(ecosystem, packageName\)\.toLowerCase\(\);/.test(src) && /canonicalPackageName\(ecosystem, affName\)\.toLowerCase\(\) !== pkgLower/.test(src),
    "extractFixedIn compares names canonically (a \"PyYAML\" finding gets the fix filed under \"pyyaml\")");
}

// ───────────────────────── 4. end to end, against PostgreSQL, with no network
console.log("\n4. runDependencyScan with no network, answered from the mirror (PostgreSQL)");
if (!HAVE_DB) {
  console.log("  (no DATABASE_URL: run in ci.yml's http-integration job, which has PostgreSQL)");
} else {
  const store = await import("../server/osvMirrorStore");
  const { clearMirrorStateMemo } = await import("../server/osvMirrorLookup");
  const { runDependencyScan, clearVulnCaches } = await import("../server/vulnScanner");
  const { fleetEcosystemsFromDb } = await import("../server/osvMirrorSync");
  const { db } = await import("../server/db");
  await store.ensureOsvMirrorSchema();
  const prior: any = await db.execute(sql`SELECT archive, advisory_count FROM osv_mirror_state WHERE archive IN ('npm', 'PyPI') AND advisory_count > 0`);
  if ((prior.rows ?? []).length > 0) {
    ok(!process.env.CI, `this database holds a real ${(prior.rows ?? []).map((r: any) => r.archive).join("/")} mirror — section 4 runs against a test database (CI's is empty)`);
  } else {
    const ids = ["GHSA-p6mc-m468-83gw", "GHSA-xvch-5gv4-984h", "GHSA-67hx-6x53-jw92", "GHSA-hrpp-h998-j3pp", "GHSA-8q59-q68h-6hv4", "GHSA-g3rq-g295-4j3m"];
    const tag = `gate-${Date.now().toString(36)}`;
    try {
      for (const archive of ["npm", "PyPI"]) {
        const recs = ids.map((id) => trimAdvisory(RECORDS[id], [archive], archive)).filter(Boolean) as any[];
        await store.applyAdvisoryBatch(archive, recs, []);
        await store.writeMirrorState(archive, { syncedAt: new Date(), prefixes: [archive], mode: "full", trimRevision: 3, lastError: null } as any);
      }
      clearMirrorStateMemo(); clearVulnCaches();
      process.env.OSV_MIRROR_ENABLED = "true";
      const asked: string[] = [];
      const offline = async (url: string) => { asked.push(url); throw new Error("no network in this test"); };
      const rows: any[] = [];
      const findings = {
        async getVulnerabilityFindings(t: string, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status) && (!f.source || r.source === f.source)) as any; },
        async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
        async updateVulnerabilityFinding(id: string, d: any) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
        async createAlert(a: any) { return a; },
      };
      const deps = [
        { name: "lodash", version: "4.17.15", ecosystem: "npm" }, { name: "minimist", version: "1.2.5", ecosystem: "npm" },
        { name: "@babel/traverse", version: "7.22.0", ecosystem: "npm" }, { name: "left-pad", version: "1.3.0", ecosystem: "npm" },
        { name: "qs", version: "6.7.0", ecosystem: "npm" },
        { name: "PyYAML", version: "5.3", ecosystem: "PyPI" }, { name: "Jinja2", version: "2.11.2", ecosystem: "PyPI" },
      ];
      await runDependencyScan({ tenantId: "t", hostname: tag, dependencies: deps, walkComplete: true }, findings as any, offline as any);
      const byPkg = (n: string) => rows.filter((r) => r.packageName === n);
      ok(asked.length === 0, `no network was asked (${asked.length} request(s))`);
      ok(byPkg("lodash").some((r) => r.cveIds?.includes("CVE-2020-8203") && r.fixedIn === "4.17.19") && byPkg("minimist").some((r) => r.cveIds?.includes("CVE-2021-44906")),
        `npm findings from the mirror, with CVE and fix (${rows.map((r) => `${r.packageName} ${r.vulnId}`).join(", ")})`);
      ok(byPkg("PyYAML").some((r) => r.cveIds?.includes("CVE-2020-14343") && r.fixedIn === "5.4") && byPkg("Jinja2").some((r) => r.cveIds?.includes("CVE-2020-28493")),
        "PyPI findings under the lockfile's own names (PyYAML, Jinja2), with the fix found under the canonical one");
      ok(byPkg("left-pad").length === 0 && rows.every((r) => r.source === "osv-dep" && r.status === "active"), "a package with no advisory has no finding; all are osv-dep and active");
      ok(byPkg("qs")[0]?.fixedIn === "6.7.3",
        `the fix is the one in the installed version's own line: qs 6.7.0 → 6.7.3, not the advisory's first fix 6.10.3 (got ${byPkg("qs")[0]?.fixedIn})`);
      const before = rows.length;
      await runDependencyScan({ tenantId: "t", hostname: tag, walkComplete: true, dependencies: [
        { name: "lodash", version: "4.17.21", ecosystem: "npm" }, { name: "minimist", version: "1.2.8", ecosystem: "npm" }, { name: "@babel/traverse", version: "7.23.2", ecosystem: "npm" },
        { name: "qs", version: "6.7.3", ecosystem: "npm" },
        { name: "PyYAML", version: "6.0.1", ecosystem: "PyPI" }, { name: "Jinja2", version: "3.1.6", ecosystem: "PyPI" },
      ] }, findings as any, offline as any);
      ok(rows.length === before && rows.every((r) => r.status === "resolved") && asked.length === 0,
        "the same app upgraded: every finding resolves, offline — a COMPLETE answer from the mirror counts");

      // auto mode: the ecosystems the fleet's dependency scans report.
      await db.execute(sql`INSERT INTO network_assets (name, asset_type, hostname, status, metadata) VALUES (${tag}, 'endpoint', ${tag}, 'active', ${JSON.stringify({ dependencies: [{ name: "x", version: "1", ecosystem: "RubyGems" }, { name: "y", version: "1", ecosystem: "NotAnEcosystem" }] })}::jsonb)`);
      const fleet = await fleetEcosystemsFromDb();
      ok(fleet.includes("RubyGems") && !fleet.includes("NotAnEcosystem"), `auto mode mirrors the dependency ecosystems the fleet reports (${fleet.join(", ")}), and only real ones`);
    } finally {
      for (const archive of ["npm", "PyPI"]) {
        await db.execute(sql`DELETE FROM osv_mirror_affected WHERE archive = ${archive}`);
        await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${archive}`);
        await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${archive}`);
      }
      await db.execute(sql`DELETE FROM network_assets WHERE hostname = ${tag}`);
    }
  }
}

// ───────────────────────── 5. docs and CI
console.log("\n5. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/application dependencies \(npm, PyPI[^)]*\) are checked from the same mirror/i.test(flat("README.md")), "README: application dependencies are checked from the same mirror");
  const conf = flat("docs/CONFIGURATION.md");
  ok(/### Application dependencies from the mirror/.test(read("docs/CONFIGURATION.md")) && /listed or inside a range/i.test(conf) && /PEP 503/.test(conf) && /219 MB/.test(conf),
    "docs/CONFIGURATION.md: the ecosystems, the rule, the names and the sizes");
  ok(/answered from the manager's own OSV mirror/i.test(flat("agent/README.md")), "agent/README.md: the dependency scan is answered from the mirror");
  const ci = read(".github/workflows/ci.yml");
  ok(/npx tsx tests\/dependency-scans-work-offline-from-the-mirror\.test\.ts/.test(ci) && /npx tsx tests\/osv-app-version\.test\.ts/.test(ci), "ci.yml runs this gate and the ordering gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed > 0 ? 1 : 0);
