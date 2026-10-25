/** ExSIEM — release regression test. */
/**
 * The application-dependency scan resolves a finding only when the walk that
 * produced the list actually finished — and it reads every package a pnpm
 * lockfile carries.
 *
 * WHAT WAS WRONG.
 *   1. The agent's lockfile walk (agent/exsiem-deps.js) stops at its directory,
 *      file, dependency and time budgets and says `truncated` — and the agent
 *      never sent that. The server resolved every finding in each ecosystem it
 *      was sent, so a walk that ran out of budget in two home directories' npm
 *      caches, before it reached /srv, closed lodash findings for an app still
 *      running there.
 *   2. NOT changed, deliberately: an ecosystem absent from the list is never
 *      evidence, even from a walk that finished (security-regression invariant
 *      328) — otherwise an agent could clear its own findings by sending an
 *      empty or junk list. So a removed app's findings stay open until resolved
 *      by hand; this gate pins that, too.
 *   3. pnpm lockfiles: v9 writes scoped names quoted ('@scope/name@1.0.0':) and
 *      v5/v6 append a peer suffix after the version (_react@18, (@babel/core@7));
 *      the parser rejected both, losing 477 of the 1,190 packages in this
 *      repository's own pnpm-lock.yaml — every scoped one.
 *   4. The walk read lockfiles that describe nothing deployed: Go's module cache
 *      and installed gems' own source trees.
 */
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { runDependencyScan, clearVulnCaches, dependencyWalkComplete, type VulnFindingStore, type FetchLike } from "../server/vulnScanner";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const require = createRequire(import.meta.url);
const deps = require("../agent/exsiem-deps.js");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

function store(seed: any[]) {
  const rows = seed.map((r) => ({ ...r }));
  const s: VulnFindingStore = {
    async getVulnerabilityFindings(tenantId, f) {
      return rows.filter((r) => r.tenantId === tenantId && (!f?.hostname || r.hostname === f.hostname)
        && (!f?.status || r.status === f.status) && (!f?.source || r.source === f.source)) as any;
    },
    async createVulnerabilityFinding(x) { const row = { id: `n-${rows.length}`, ...x }; rows.push(row); return row as any; },
    async updateVulnerabilityFinding(id, data) { const row = rows.find((r) => r.id === id)!; Object.assign(row, data); return row as any; },
  };
  return { s, rows };
}
const seen = new Date("2026-01-01T00:00:00Z");
const lodashFinding = () => ({
  id: "dep-lodash", tenantId: "t1", hostname: "web-01", status: "active", source: "osv-dep",
  vulnId: "GHSA-p6mc-m468-83gw", packageName: "lodash", packageVersion: "4.17.15", packageEcosystem: "npm",
  severity: "high", cvssScore: 7.4, summary: null, fixedIn: "4.17.19", cveIds: ["CVE-2020-8203"], assetId: null, agentId: null, firstSeen: seen, lastSeen: seen,
});
const res = (body: any) => ({ ok: true, status: 200, json: async () => body });
// OSV that knows lodash < 4.17.19 is affected; everything else clean.
const osv: FetchLike = async (url: string, init?: any) => {
  if (url.endsWith("/v1/querybatch")) {
    const body = JSON.parse(init.body);
    return res({ results: body.queries.map((q: any) => (q.package.name === "lodash" && q.version === "4.17.15") ? { vulns: [{ id: "GHSA-p6mc-m468-83gw" }] } : {}) });
  }
  if (/\/v1\/vulns\/GHSA-p6mc-m468-83gw$/.test(url)) {
    return res({ id: "GHSA-p6mc-m468-83gw", aliases: ["CVE-2020-8203"], summary: "Prototype Pollution in lodash",
      affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.19" }] }] }] });
  }
  return { ok: false, status: 404, json: async () => ({}) };
};
const base = { tenantId: "t1", assetId: null, hostname: "web-01", agentId: "a1" };

// ───────────────────────── 1. the server honours the walk
console.log("\n1. a finding is resolved only by a walk that finished");
{
  clearVulnCaches();
  let t = store([lodashFinding()]);
  await runDependencyScan({ ...base, dependencies: [{ name: "express", version: "4.18.2", ecosystem: "npm" }], walkComplete: false }, t.s, osv);
  ok(t.rows[0].status === "active", "a CUT-SHORT walk that did not list lodash leaves its finding active (the walk may never have reached it)");

  t = store([lodashFinding()]);
  await runDependencyScan({ ...base, dependencies: [{ name: "lodash", version: "4.17.21", ecosystem: "npm" }], walkComplete: false }, t.s, osv);
  ok(t.rows[0].status === "active", "…even when it saw a patched lodash elsewhere: partial evidence resolves nothing");

  t = store([lodashFinding()]);
  await runDependencyScan({ ...base, dependencies: [{ name: "lodash", version: "4.17.21", ecosystem: "npm" }], walkComplete: true }, t.s, osv);
  ok(t.rows[0].status === "resolved", "a FINISHED walk that lists lodash 4.17.21 resolves the 4.17.15 finding");

  t = store([lodashFinding()]);
  await runDependencyScan({ ...base, dependencies: [], walkComplete: true }, t.s, osv);
  ok(t.rows[0].status === "active", "an EMPTY list resolves nothing, even from a finished walk (invariant 328: an agent could otherwise clear its own findings)");

  t = store([lodashFinding()]);
  await runDependencyScan({ ...base, dependencies: [{ name: "django", version: "5.1.4", ecosystem: "PyPI" }], walkComplete: true }, t.s, osv);
  ok(t.rows[0].status === "active", "…nor does a list with no npm in it resolve an npm finding");

  t = store([lodashFinding()]);
  await runDependencyScan({ ...base, dependencies: [{ name: "lodash", version: "4.17.15", ecosystem: "npm" }], walkComplete: true }, t.s, osv);
  ok(t.rows[0].status === "active" && t.rows.length === 1, "a finished walk that still lists lodash 4.17.15 keeps the finding active, not duplicated");

  t = store([lodashFinding()]);
  await runDependencyScan({ ...base, dependencies: [{ name: "django", version: "5.1.4", ecosystem: "PyPI" }] }, t.s, osv);
  ok(t.rows[0].status === "active", "an agent that does not say (walkComplete undefined) keeps the old rule: only ecosystems in the list are reconciled");
}

// ───────────────────────── 2. the route and the agent
console.log("\n2. the agent sends whether its walk finished, and the route acts on it");
{
  const agent = read("agent/exsiem-agent.js");
  ok(/dependencyScan: config\.enableDepScan \? \{ truncated: !!depResult\.truncated[^}]*\} : undefined,/.test(agent),
    "the agent's inventory carries dependencyScan.truncated when the dependency scan is on");
  const routes = read("server/routes.ts");
  const at = routes.indexOf('app.post("/api/agents/inventory"');
  const route = routes.slice(at, at + 9000);
  ok(/const \{[^}]*dependencyScan[^}]*\} = req\.body/.test(route), "POST /api/agents/inventory reads dependencyScan");
  const two = [{}, {}];
  ok(dependencyWalkComplete({ truncated: false }, two, 2) === true, "a walk the agent finished, all of it accepted: complete");
  ok(dependencyWalkComplete({ truncated: true }, two, 2) === false, "a walk the agent cut short: not complete");
  ok(dependencyWalkComplete({ truncated: false }, two, 1) === false, "a list the route had to filter or cap: not complete");
  ok(dependencyWalkComplete(undefined, two, 2) === undefined && dependencyWalkComplete({}, two, 2) === undefined, "an agent that said nothing about its walk: undefined (the old rule)");
  // The snapshot records the answer (the on-demand rescan reads it back:
  // tests/vulnerability-scans-resolve-only-what-they-assessed.test.ts), and
  // the scan is handed the recorded answer.
  ok(/dependencies: depList, dependenciesComplete: dependencyWalkComplete\(dependencyScan, dependencies, depList\.length\),/.test(route),
    "…the route records it on the inventory snapshot");
  ok(/if \(depList\.length > 0 \|\| removedDependencyEcosystems\(dependencyScan\)\.length > 0\) \{[^\n]*\s*runDependencyScan\(\{[\s\S]{0,200}walkComplete: metadata\.dependenciesComplete,/.test(route),
    "…and passes it to the scan, which it runs for an empty list only with the agent's removal report (tests/a-removed-apps-dependency-findings-close.test.ts) — an empty list alone is never evidence");
}

// ───────────────────────── 3. the walker says when it stopped, and skips caches
console.log("\n3. the walker: why it stopped, and what it does not read");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-walk-"));
  try {
    const app = join(dir, "srv", "shop");
    mkdirSync(app, { recursive: true });
    writeFileSync(join(app, "requirements.txt"), "django==4.2.1\n");
    for (let i = 0; i < 30; i++) mkdirSync(join(dir, "home", `cache-${i}`), { recursive: true });
    const cut = deps.collectDependencies({ roots: [join(dir, "home"), join(dir, "srv")], maxDirs: 10, timeBudgetMs: 10_000 });
    ok(cut.truncated === true && cut.warnings.some((w: string) => /stopped at 10 directories/.test(w)),
      `a walk that runs out of directories says so (truncated, "${cut.warnings[0] ?? ""}")`);
    ok(!cut.dependencies.some((d: any) => d.name === "django"), "…and indeed never reached /srv/shop — which is why the server must not resolve");

    // Go module cache and an installed gem's source tree: lockfiles of nothing deployed.
    const gomod = join(dir, "u", "go", "pkg", "mod", "golang.org", "x", "net@v0.10.0");
    mkdirSync(gomod, { recursive: true });
    writeFileSync(join(gomod, "go.mod"), "module golang.org/x/net\n\ngo 1.17\n\nrequire golang.org/x/text v0.9.0\n");
    const gem = join(dir, "u", "ruby", "gems", "3.2.0", "gems", "rbs-2.8.2");
    mkdirSync(gem, { recursive: true });
    writeFileSync(join(gem, "Gemfile.lock"), "GEM\n  remote: https://rubygems.org/\n  specs:\n    rexml (3.2.5)\n\nPLATFORMS\n  ruby\n");
    const realApp = join(dir, "u", "app");
    mkdirSync(realApp, { recursive: true });
    writeFileSync(join(realApp, "Gemfile.lock"), "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n");
    const walked = deps.collectDependencies({ roots: [join(dir, "u")], timeBudgetMs: 10_000 });
    ok(!walked.dependencies.some((d: any) => d.name === "golang.org/x/text"), "Go's module cache (pkg/mod) is not read as a deployed app");
    ok(!walked.dependencies.some((d: any) => d.name === "rexml"), "an installed gem's own Gemfile.lock (its development pins) is not read");
    ok(walked.dependencies.some((d: any) => d.name === "rack" && d.version === "2.2.3"), "…while an app's Gemfile.lock beside them still is");
    ok(walked.truncated === false, "a walk that finished says so");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ───────────────────────── 4. pnpm, all three layouts
console.log("\n4. pnpm lockfiles: every package, in every layout");
{
  const v9 = deps.parsePnpmLock(read("pnpm-lock.yaml"));
  const scoped = v9.filter((d: any) => d.name.startsWith("@"));
  ok(scoped.length >= 400 && v9.some((d: any) => d.name === "@anthropic-ai/sdk"),
    `this repository's own v9 lockfile: ${v9.length} packages, ${scoped.length} scoped (they are written quoted: '@scope/name@1.0.0':)`);
  ok(new Set(v9.map((d: any) => `${d.name}@${d.version}`)).size === v9.length, "…each name@version once, though v9 lists it under packages: and snapshots:");
  const v6 = deps.parsePnpmLock("packages:\n\n  /@babel/plugin-syntax-jsx@7.23.3(@babel/core@7.23.6):\n    resolution: {integrity: sha512-x}\n");
  ok(v6.length === 1 && v6[0].name === "@babel/plugin-syntax-jsx" && v6[0].version === "7.23.3", "v6: a peer suffix in brackets after the version is not part of it");
  const v5 = deps.parsePnpmLock("packages:\n  /react-dom/18.2.0_react@18.2.0:\n    dev: false\n");
  ok(v5.length === 1 && v5[0].name === "react-dom" && v5[0].version === "18.2.0", "v5: neither is an underscore peer suffix");
  const noise = deps.parsePnpmLock("overrides:\n  uuid@<11.1.1: ^11.1.1\n  '@types/request>form-data': ^2.5.6\nimporters:\n  .:\n    dependencies:\n      '@aws-sdk/client-s3':\n        specifier: 3.1110.0\n        version: 3.1110.0\n");
  ok(noise.length === 0, "override and importer lines are not read as packages");
}

// ───────────────────────── 5. CI
console.log("\n5. CI");
ok(/run: npx tsx tests\/dependency-scan-trusts-only-a-finished-walk\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) {
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
