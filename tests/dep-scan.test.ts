/**
 * Application-dependency (SCA) + Windows missing-update scanning tests.
 *
 * Two layers, no live network and no database:
 *
 *   1. agent/exsiem-deps.js lockfile parsers + the bounded walker
 *      (cap/truncation, malformed-file safety, node_modules pruning) against
 *      inline fixtures and a temp directory tree.
 *   2. server/vulnScanner.ts runDependencyScan (per-ecosystem grouping,
 *      source/packageEcosystem tagging), reconcile-namespace isolation
 *      (an OS-package scan must NOT resolve an app-dependency finding), and
 *      runWindowsUpdateScan (missing-update findings; honest skip when the
 *      Windows Update scan didn't actually run).
 *
 * Run:  npx tsx tests/dep-scan.test.ts
 */

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { createRequire } from "module";

import {
  runDependencyScan,
  runWindowsUpdateScan,
  runAssetScan,
  clearVulnCaches,
  type FetchLike,
  type VulnFindingStore,
} from "../server/vulnScanner";

const requireCjs = createRequire(import.meta.url);
const deps = requireCjs("../agent/exsiem-deps.js");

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

function hasDep(list: any[], name: string, version: string, ecosystem: string): boolean {
  return list.some((d) => d.name === name && d.version === version && d.ecosystem === ecosystem);
}

// ── Mock storage (supports the `source` filter used for namespace isolation) ──
function makeMockStorage(seed: any[] = []) {
  const rows: any[] = seed.map((r) => ({ ...r }));
  let nextId = 2000;
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(tenantId, filters) {
      return rows.filter((r) =>
        r.tenantId === tenantId &&
        (!filters?.hostname || r.hostname === filters.hostname) &&
        (!filters?.status || r.status === filters.status) &&
        (!filters?.severity || r.severity === filters.severity) &&
        (!filters?.source || r.source === filters.source)) as any;
    },
    async createVulnerabilityFinding(finding) {
      const row = { id: `d-${nextId++}`, firstSeen: new Date(), lastSeen: new Date(), ...finding };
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

function jsonResponse(body: any, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

// ── Tests ────────────────────────────────────────────────────────────────────
async function main() {
  // ============================ PARSERS ====================================
  section("npm package-lock.json — lockfileVersion 2/3 packages{}");
  {
    const fixture = JSON.stringify({
      name: "app", lockfileVersion: 3,
      packages: {
        "": { name: "app", version: "1.0.0" },
        "node_modules/lodash": { version: "4.17.11" },
        "node_modules/express": { version: "4.18.2" },
        "node_modules/express/node_modules/debug": { version: "2.6.9" },
        "node_modules/@scope/util": { version: "0.3.1" },
        "node_modules/linked": { link: true, resolved: "../linked" },
      },
    });
    const out = deps.parseNpmLock(fixture);
    ok(hasDep(out, "lodash", "4.17.11", "npm"), "lodash parsed from packages{}");
    ok(hasDep(out, "debug", "2.6.9", "npm"), "nested node_modules name resolved to last segment");
    ok(hasDep(out, "@scope/util", "0.3.1", "npm"), "scoped package name preserved");
    ok(!out.some((d: any) => d.name === "app"), "project root '' entry excluded");
    ok(!out.some((d: any) => d.name === "linked"), "link:true entry excluded");
  }

  section("npm package-lock.json — lockfileVersion 1 dependencies{}");
  {
    const fixture = JSON.stringify({
      name: "app", lockfileVersion: 1,
      dependencies: {
        lodash: { version: "4.17.11" },
        express: { version: "4.18.2", dependencies: { debug: { version: "2.6.9" } } },
        gitdep: { version: "git+https://github.com/x/y.git#abc" },
      },
    });
    const out = deps.parseNpmLock(fixture);
    ok(hasDep(out, "lodash", "4.17.11", "npm"), "v1 top-level dep parsed");
    ok(hasDep(out, "debug", "2.6.9", "npm"), "v1 nested dep parsed recursively");
    ok(!out.some((d: any) => d.name === "gitdep"), "non-plain (git url) version skipped");
  }

  section("yarn.lock");
  {
    const fixture = [
      '# yarn lockfile v1', '',
      'lodash@^4.17.11:', '  version "4.17.21"', '',
      '"@scope/pkg@^1.0.0", "@scope/pkg@^1.2.0":', '  version "1.2.3"', '',
    ].join("\n");
    const out = deps.parseYarnLock(fixture);
    ok(hasDep(out, "lodash", "4.17.21", "npm"), "yarn resolved version parsed");
    ok(hasDep(out, "@scope/pkg", "1.2.3", "npm"), "yarn scoped multi-descriptor parsed");
  }

  section("pnpm-lock.yaml (best-effort)");
  {
    const fixture = [
      "lockfileVersion: '6.0'", "packages:",
      "  /lodash@4.17.21:", "    resolution: {integrity: sha}",
      "  /@scope/name@1.2.3:", "    resolution: {integrity: sha}",
      "  /old-style/2.0.0:", "    resolution: {integrity: sha}",
    ].join("\n");
    const out = deps.parsePnpmLock(fixture);
    ok(hasDep(out, "lodash", "4.17.21", "npm"), "pnpm /name@version parsed");
    ok(hasDep(out, "@scope/name", "1.2.3", "npm"), "pnpm scoped parsed");
    ok(hasDep(out, "old-style", "2.0.0", "npm"), "pnpm legacy /name/version parsed");
  }

  section("requirements.txt (pinned == only)");
  {
    const fixture = [
      "# comment", "Flask==2.0.1", "requests == 2.28.1", "Django[argon2]==4.1",
      "numpy>=1.20", "unpinned-pkg", "-r other.txt", "-e .", "git+https://x/y",
    ].join("\n");
    const out = deps.parseRequirementsTxt(fixture);
    ok(hasDep(out, "flask", "2.0.1", "PyPI"), "pinned dep parsed + name normalized");
    ok(hasDep(out, "requests", "2.28.1", "PyPI"), "spaces around == tolerated");
    ok(hasDep(out, "django", "4.1", "PyPI"), "extras stripped");
    ok(!out.some((d: any) => d.name === "numpy"), ">= (unpinned) skipped");
    ok(!out.some((d: any) => d.name === "unpinned-pkg"), "bare name skipped");
    eq(out.length, 3, "only the three pinned deps returned");
  }

  section("poetry.lock / Cargo.lock ([[package]] TOML)");
  {
    const poetry = [
      "[[package]]", 'name = "Flask"', 'version = "2.0.1"', 'description = "x"', "",
      "[[package]]", 'name = "requests"', 'version = "2.28.1"',
    ].join("\n");
    const pout = deps.parsePoetryLock(poetry);
    ok(hasDep(pout, "flask", "2.0.1", "PyPI"), "poetry name normalized to PyPI canonical");
    ok(hasDep(pout, "requests", "2.28.1", "PyPI"), "poetry second package parsed");

    const cargo = [
      "[[package]]", 'name = "serde"', 'version = "1.0.152"', "", "[[package]]", 'name = "tokio"', 'version = "1.24.1"',
    ].join("\n");
    const cout = deps.parseCargoLock(cargo);
    ok(hasDep(cout, "serde", "1.0.152", "crates.io"), "cargo serde parsed (name not normalized)");
    ok(hasDep(cout, "tokio", "1.24.1", "crates.io"), "cargo tokio parsed");
  }

  section("Pipfile.lock");
  {
    const fixture = JSON.stringify({
      default: { flask: { version: "==2.0.1" }, requests: { version: "==2.28.1" } },
      develop: { pytest: { version: "==7.2.0" }, unpinned: { version: "*" } },
    });
    const out = deps.parsePipfileLock(fixture);
    ok(hasDep(out, "flask", "2.0.1", "PyPI"), "Pipfile default dep parsed");
    ok(hasDep(out, "pytest", "7.2.0", "PyPI"), "Pipfile develop dep parsed");
    ok(!out.some((d: any) => d.name === "unpinned"), "Pipfile '*' version skipped");
  }

  section("Gemfile.lock");
  {
    const fixture = [
      "GEM", "  remote: https://rubygems.org/", "  specs:",
      "    actionpack (6.1.4.1)", "      actionview (= 6.1.4.1)", "      rack (~> 2.0)",
      "    nokogiri (1.13.6-x86_64-linux)",
      "", "PLATFORMS", "  ruby", "", "DEPENDENCIES", "  rails",
    ].join("\n");
    const out = deps.parseGemfileLock(fixture);
    ok(hasDep(out, "actionpack", "6.1.4.1", "RubyGems"), "gem spec parsed (4-space indent)");
    ok(hasDep(out, "nokogiri", "1.13.6", "RubyGems"), "platform suffix stripped from version");
    ok(!out.some((d: any) => d.name === "actionview"), "6-space dependency constraint line skipped");
    ok(!out.some((d: any) => d.name === "rack"), "constraint (~> 2.0) line skipped");
  }

  section("composer.lock");
  {
    const fixture = JSON.stringify({
      packages: [{ name: "monolog/monolog", version: "2.8.0" }, { name: "symfony/console", version: "v6.0.19" }],
      "packages-dev": [{ name: "phpunit/phpunit", version: "9.5.28" }],
    });
    const out = deps.parseComposerLock(fixture);
    ok(hasDep(out, "monolog/monolog", "2.8.0", "Packagist"), "composer package parsed");
    ok(hasDep(out, "symfony/console", "6.0.19", "Packagist"), "leading v stripped from version");
    ok(hasDep(out, "phpunit/phpunit", "9.5.28", "Packagist"), "packages-dev parsed");
  }

  section("go.mod / go.sum");
  {
    const gomod = [
      "module example.com/app", "", "go 1.20", "",
      "require (", "  github.com/gin-gonic/gin v1.8.1", "  golang.org/x/crypto v0.5.0 // indirect", ")",
      "", "require github.com/pkg/errors v0.9.1",
    ].join("\n");
    const mout = deps.parseGoMod(gomod);
    ok(hasDep(mout, "github.com/gin-gonic/gin", "1.8.1", "Go"), "go.mod require-block dep parsed, v stripped");
    ok(hasDep(mout, "golang.org/x/crypto", "0.5.0", "Go"), "go.mod indirect dep parsed");
    ok(hasDep(mout, "github.com/pkg/errors", "0.9.1", "Go"), "go.mod single-line require parsed");

    const gosum = [
      "github.com/gin-gonic/gin v1.8.1 h1:abc=",
      "github.com/gin-gonic/gin v1.8.1/go.mod h1:def=",
    ].join("\n");
    const sout = deps.parseGoSum(gosum);
    ok(hasDep(sout, "github.com/gin-gonic/gin", "1.8.1", "Go"), "go.sum module parsed, /go.mod suffix stripped");
    eq(sout.length, 1, "go.sum h1 + /go.mod rows collapse to one dep");
  }

  section("gradle.lockfile / packages.lock.json (.NET)");
  {
    const gradle = [
      "# This is a Gradle generated file for dependency locking.", "empty=",
      "com.google.guava:guava:31.1-jre=compileClasspath,runtimeClasspath",
      "org.slf4j:slf4j-api:1.7.36=runtimeClasspath",
    ].join("\n");
    const grout = deps.parseGradleLockfile(gradle);
    ok(hasDep(grout, "com.google.guava:guava", "31.1-jre", "Maven"), "gradle coord → group:artifact + version");
    ok(hasDep(grout, "org.slf4j:slf4j-api", "1.7.36", "Maven"), "gradle second dep parsed");

    const nuget = JSON.stringify({
      version: 1,
      dependencies: { "net6.0": { "Newtonsoft.Json": { type: "Direct", resolved: "13.0.1" }, "Serilog": { type: "Transitive", resolved: "2.12.0" } } },
    });
    const nout = deps.parseDotnetPackagesLock(nuget);
    ok(hasDep(nout, "Newtonsoft.Json", "13.0.1", "NuGet"), "nuget resolved version parsed");
    ok(hasDep(nout, "Serilog", "2.12.0", "NuGet"), "nuget transitive dep parsed");
  }

  // ==================== WALKER: cap / malformed / pruning ====================
  section("collectDependencies: dedup, cap/truncation, node_modules pruning, malformed-skip");
  {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-deps-test-"));
    // Root lockfile with several deps.
    fs.writeFileSync(path.join(tmp, "package-lock.json"), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "root" },
        "node_modules/a": { version: "1.0.0" },
        "node_modules/b": { version: "2.0.0" },
        "node_modules/c": { version: "3.0.0" },
      },
    }));
    // A nested project (should be walked).
    const sub = path.join(tmp, "services", "api");
    fs.mkdirSync(sub, { recursive: true });
    fs.writeFileSync(path.join(sub, "requirements.txt"), "flask==2.0.1\n");
    // node_modules copy that must be pruned (would double-count "a").
    const nm = path.join(tmp, "node_modules", "a");
    fs.mkdirSync(nm, { recursive: true });
    fs.writeFileSync(path.join(nm, "package-lock.json"), JSON.stringify({
      lockfileVersion: 3, packages: { "node_modules/should-not-appear": { version: "9.9.9" } },
    }));
    // Malformed lockfile — must warn, not throw.
    fs.writeFileSync(path.join(tmp, "composer.lock"), "{ this is not json ");

    const full = deps.collectDependencies({ roots: [tmp], maxDeps: 5000, timeBudgetMs: 5000 });
    ok(!full.dependencies.some((d: any) => d.name === "should-not-appear"), "node_modules lockfile pruned (not double-counted)");
    ok(hasDep(full.dependencies, "flask", "2.0.1", "PyPI"), "nested requirements.txt discovered");
    ok(hasDep(full.dependencies, "a", "1.0.0", "npm"), "root npm dep discovered");
    ok(full.warnings.some((w: string) => /composer\.lock/.test(w)), "malformed composer.lock produced a warning");
    ok(full.stats.filesParsed >= 2, "walker parsed multiple lockfiles");

    // Cap + truncation.
    const capped = deps.collectDependencies({ roots: [tmp], maxDeps: 2, timeBudgetMs: 5000 });
    eq(capped.dependencies.length, 2, "maxDeps cap enforced");
    eq(capped.truncated, true, "truncated flag set when cap hit");

    // Nonexistent root — no throw, empty result.
    const none = deps.collectDependencies({ roots: [path.join(tmp, "does-not-exist")], timeBudgetMs: 5000 });
    eq(none.dependencies.length, 0, "nonexistent root yields empty result, no throw");

    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // ==================== runDependencyScan: grouping ==========================
  section("runDependencyScan: per-ecosystem grouping, source/packageEcosystem tagging");
  {
    clearVulnCaches();
    const ecosystemsQueried: string[] = [];
    const fetchFn: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) {
        const body = JSON.parse(init.body);
        ecosystemsQueried.push(body.queries[0].package.ecosystem);
        const results = body.queries.map((q: any) =>
          (q.package.ecosystem === "npm" && q.package.name === "lodash")
            ? { vulns: [{ id: "GHSA-npm-lodash", modified: "2024-01-01T00:00:00Z" }] }
            : {});
        return jsonResponse({ results });
      }
      const m = url.match(/\/v1\/vulns\/(.+)$/);
      if (m && decodeURIComponent(m[1]) === "GHSA-npm-lodash") {
        return jsonResponse({
          id: "GHSA-npm-lodash", summary: "Prototype pollution in lodash",
          aliases: ["CVE-2019-10744"],
          severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
          affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.17.12" }] }] }],
        });
      }
      return jsonResponse({ code: 5 }, 404);
    };

    const { store, rows } = makeMockStorage();
    const count = await runDependencyScan({
      tenantId: "t1", assetId: "a1", hostname: "web-01", agentId: "agent-1",
      dependencies: [
        { name: "lodash", version: "4.17.11", ecosystem: "npm" },
        { name: "flask", version: "1.0", ecosystem: "PyPI" },
        { name: "express", version: "4.18.2", ecosystem: "npm" },
      ],
    }, store, fetchFn);

    eq(count, 1, "one active app-dependency finding (lodash)");
    ok(ecosystemsQueried.includes("npm") && ecosystemsQueried.includes("PyPI"), "OSV queried once per distinct ecosystem");
    eq(ecosystemsQueried.filter((e) => e === "npm").length, 1, "npm queried in a single grouped batch");
    eq(ecosystemsQueried.filter((e) => e === "PyPI").length, 1, "PyPI queried in a single grouped batch");

    const created = rows.find((r) => r.vulnId === "GHSA-npm-lodash");
    ok(!!created, "lodash finding created");
    if (created) {
      eq(created.source, "osv-dep", "app-dependency finding tagged source osv-dep");
      eq(created.packageEcosystem, "npm", "finding carries packageEcosystem npm");
      eq(created.packageName, "lodash", "finding carries package name");
      eq(created.severity, "critical", "CVSS 9.8 → critical");
      eq(created.fixedIn, "4.17.12", "fixedIn extracted for the ecosystem");
      ok(Array.isArray(created.cveIds) && created.cveIds.includes("CVE-2019-10744"), "CVE alias extracted");
    }
    ok(!rows.some((r) => r.packageName === "flask"), "clean PyPI dependency produced no finding");
  }

  // ==================== Reconcile namespace isolation ========================
  section("reconcile namespaces: OS scan does not resolve app-dep findings (and vice-versa)");
  {
    clearVulnCaches();
    const oldSeen = new Date("2026-01-01T00:00:00Z");
    const { store, rows } = makeMockStorage([
      { id: "os-1", tenantId: "t1", hostname: "web-01", status: "active", source: "osv",
        vulnId: "USN-1", packageName: "openssl", packageVersion: "3.0.2", packageEcosystem: "Ubuntu:22.04",
        severity: "high", cvssScore: 7, summary: null, fixedIn: null, cveIds: [], assetId: null, agentId: null,
        firstSeen: oldSeen, lastSeen: oldSeen },
      { id: "dep-1", tenantId: "t1", hostname: "web-01", status: "active", source: "osv-dep",
        vulnId: "GHSA-x", packageName: "lodash", packageVersion: "4.17.11", packageEcosystem: "npm",
        severity: "critical", cvssScore: 9.8, summary: null, fixedIn: null, cveIds: [], assetId: null, agentId: null,
        firstSeen: oldSeen, lastSeen: oldSeen },
    ]);

    // OS scan that matches NOTHING (empty OSV) must NOT touch the osv-dep row.
    const emptyFetch: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) {
        const body = JSON.parse(init.body);
        return jsonResponse({ results: body.queries.map(() => ({})) });
      }
      return jsonResponse({ code: 5 }, 404);
    };
    await runAssetScan({
      tenantId: "t1", assetId: "a1", hostname: "web-01", operatingSystem: "Ubuntu 22.04.3 LTS",
      packages: [{ name: "openssl", version: "3.0.2" }],
    }, store, emptyFetch);

    eq(rows.find((r) => r.id === "dep-1")!.status, "active", "app-dep finding stays active after OS scan");
    eq(rows.find((r) => r.id === "os-1")!.status, "resolved", "OS finding (no longer matched) resolved by OS scan");

    // Now a dependency scan that matches nothing resolves the app-dep finding
    // but must leave the (already-resolved) OS finding alone.
    await runDependencyScan({
      tenantId: "t1", assetId: "a1", hostname: "web-01",
      dependencies: [{ name: "lodash", version: "4.17.11", ecosystem: "npm" }],
    }, store, emptyFetch);
    eq(rows.find((r) => r.id === "dep-1")!.status, "resolved", "dep scan resolves its own namespace's stale finding");
  }

  // ==================== runWindowsUpdateScan =================================
  // The Windows scan maps KBs to CVEs through MSRC (tests/msrc-kb-cve-enrichment.test.ts
  // covers that); here the feed is a 404 so this file never touches the network.
  const noMsrc = async () => ({ ok: false, status: 404, json: async () => ({}) });
  section("runWindowsUpdateScan: missing-update findings + honest skip");
  {
    const { store, rows } = makeMockStorage();
    const count = await runWindowsUpdateScan({
      tenantId: "t1", assetId: "a1", hostname: "win-01", agentId: "agent-1",
      operatingSystem: "Microsoft Windows Server 2022",
      patches: { packageManager: "windows-update", pendingAvailable: true, pending: [
        { kb: "5001234", title: "2024-01 Cumulative Update", severity: "Critical", classification: "Security Updates" },
        { kb: null, title: "Malicious Software Removal Tool", severity: null, classification: "Update Rollups" },
      ] },
    }, store, { msrcFetch: noMsrc });

    eq(count, 2, "two missing-update findings emitted");
    const kbFinding = rows.find((r) => r.vulnId === "KB5001234");
    ok(!!kbFinding, "KB-numbered finding created with normalized id");
    if (kbFinding) {
      eq(kbFinding.source, "windows-update", "finding tagged source windows-update");
      eq(kbFinding.packageEcosystem, "windows-update", "finding tagged ecosystem windows-update");
      eq(kbFinding.severity, "critical", "MsrcSeverity Critical → critical");
      ok(/Security Updates/.test(kbFinding.summary), "classification folded into summary");
    }
    const noKb = rows.find((r) => /^WUA-/.test(r.vulnId));
    ok(!!noKb, "update without a KB gets a title-derived id");
    if (noKb) eq(noKb.severity, "unknown", "missing MsrcSeverity → unknown (no fabricated severity)");
  }

  section("runWindowsUpdateScan: honest skip when scan did not run / non-Windows");
  {
    const oldSeen = new Date("2026-01-01T00:00:00Z");
    const { store, rows } = makeMockStorage([{
      id: "wu-1", tenantId: "t1", hostname: "win-01", status: "active", source: "windows-update",
      vulnId: "KB5000000", packageName: "windows-update", packageVersion: null, packageEcosystem: "windows-update",
      severity: "high", cvssScore: null, summary: "x", fixedIn: null, cveIds: [], assetId: null, agentId: null,
      firstSeen: oldSeen, lastSeen: oldSeen,
    }]);

    const skip = await runWindowsUpdateScan({
      tenantId: "t1", hostname: "win-01", operatingSystem: "Microsoft Windows Server 2022",
      patches: { packageManager: "windows-update", pendingAvailable: false },
    }, store, { msrcFetch: noMsrc });
    eq(skip, 0, "pendingAvailable:false → no scan, returns 0");
    eq(rows.find((r) => r.id === "wu-1")!.status, "active", "existing finding untouched when scan did not run");

    const nonWin = await runWindowsUpdateScan({
      tenantId: "t1", hostname: "web-01", operatingSystem: "Ubuntu 22.04.3 LTS",
      patches: { pendingAvailable: true, pending: [{ kb: "5001234", title: "x" }] },
    }, store, { msrcFetch: noMsrc });
    eq(nonWin, 0, "non-Windows OS is ignored by the missing-update scan");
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
  console.log("\n✅ Dependency + Windows-update scanning verified");
}

main().catch((err) => { console.error("crash:", err); process.exit(2); });
