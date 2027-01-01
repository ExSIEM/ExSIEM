/** ExSIEM — release regression test. */
/**
 * The dependency walk (agent/exsiem-deps.js) never reports a partial read as
 * a complete one, and never blocks on a special file (2.1402.0 audit
 * AGT-01, AGT-04, AGT-05).
 *
 * WHAT WAS WRONG.
 *   AGT-01  A Java archive the walk could not open (corrupt, not a zip, a
 *           damaged nested jar, an unreadable pom.properties) only bumped
 *           stats.archivesSkipped; the walk still said truncated:false, and
 *           the server resolved every active Maven finding the partial list
 *           did not repeat — a log4j finding closed because its jar was
 *           unreadable. Same for a malformed or oversized lockfile.
 *   AGT-04  The depth bound silently skipped every directory below it and the
 *           walk still said truncated:false.
 *   AGT-05  Python METADATA was opened with openSync(file, "r"): a FIFO named
 *           METADATA blocked the agent forever, past every time budget.
 *
 * WHAT THIS PINS.
 *   1. An unreadable archive (and a malformed / oversized lockfile) marks its
 *      ecosystem incomplete; the agent sends it as dependencyScan.incomplete;
 *      the route and the rescan path pass it; runDependencyScan resolves none
 *      of that ecosystem's findings, and does not read it as removed.
 *   2. A directory left below the depth bound makes the walk truncated.
 *   3. A FIFO METADATA / package.json / lockfile is passed over at once (run in
 *      a child with a hard kill, so a regression fails instead of hanging).
 */
// This file hands the scanner its own stand-in for the advisory service and
// expects its answers to be used. A shell that has EXSIEM_OFFLINE=true set (an
// air-gapped install's environment, or a suite-wide fixture) makes the scanner
// keep findings instead of asking — correct behaviour, and it turned the
// "a complete walk resolves the finding" control red for a reason that has
// nothing to do with the walk. The setting is this test's to choose.
delete process.env.EXSIEM_OFFLINE;
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { spawnSync, execFileSync } from "child_process";
import { runDependencyScan, clearVulnCaches, incompleteDependencyEcosystems, type VulnFindingStore, type FetchLike } from "../server/vulnScanner";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const require = createRequire(import.meta.url);
const deps = require("../agent/exsiem-deps.js");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = mkdtempSync(join(tmpdir(), "exsiem-agents-deps-"));
const put = (rel: string, text: string) => { const p = join(T, rel); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, text); return p; };

try {
  console.log("\n1. AGT-01: an unreadable Java archive leaves Maven incomplete");
  {
    put("maven/gradle.lockfile", "org.example:safe:1.0.0=runtimeClasspath\n");
    put("maven/broken.jar", "# deliberately not a zip archive\n");
    const r = deps.collectDependencies({ roots: [join(T, "maven")], timeBudgetMs: 5000 });
    ok(r.stats.archivesSkipped === 1, "the corrupt jar is counted as skipped");
    ok(Array.isArray(r.incompleteEcosystems) && r.incompleteEcosystems.includes("Maven"), `Maven is reported incomplete (got ${JSON.stringify(r.incompleteEcosystems)})`);
    ok(r.dependencies.some((d: any) => d.name === "org.example:safe"), "what WAS read is still listed");

    put("clean/gradle.lockfile", "org.example:safe:1.0.0=runtimeClasspath\n");
    const clean = deps.collectDependencies({ roots: [join(T, "clean")], timeBudgetMs: 5000 });
    ok(clean.truncated === false && clean.incompleteEcosystems.length === 0, "a walk that read everything reports nothing incomplete");

    put("badlock/package-lock.json", "{ this is not json");
    const bad = deps.collectDependencies({ roots: [join(T, "badlock")], timeBudgetMs: 5000 });
    ok(bad.incompleteEcosystems.includes("npm"), "a malformed lockfile leaves its ecosystem incomplete");
  }

  console.log("\n2. AGT-01: the server resolves nothing in an ecosystem the agent read only in part");
  {
    clearVulnCaches();
    const seen = new Date("2026-01-01T00:00:00Z");
    const rows: any[] = [{
      id: "f-log4j", tenantId: "t1", hostname: "app-01", status: "active", source: "osv-dep",
      vulnId: "GHSA-jfh8-c2jp-5v3q", packageName: "org.apache.logging.log4j:log4j-core", packageVersion: "2.14.1", packageEcosystem: "Maven",
      severity: "critical", cvssScore: 10, summary: null, fixedIn: "2.15.0", cveIds: ["CVE-2021-44228"], assetId: null, agentId: null, firstSeen: seen, lastSeen: seen,
    }];
    const store: VulnFindingStore = {
      async getVulnerabilityFindings(tenantId, f) {
        return rows.filter((r) => r.tenantId === tenantId && (!f?.hostname || r.hostname === f.hostname)
          && (!f?.status || r.status === f.status) && (!f?.source || r.source === f.source)) as any;
      },
      async createVulnerabilityFinding(x) { const row = { id: `n-${rows.length}`, ...x }; rows.push(row); return row as any; },
      async updateVulnerabilityFinding(id, data) { const row = rows.find((r) => r.id === id)!; Object.assign(row, data); return row as any; },
    };
    const clean: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) return { ok: true, status: 200, json: async () => ({ results: JSON.parse(init.body).queries.map(() => ({})) }) } as any;
      return { ok: false, status: 404, json: async () => ({}) } as any;
    };
    const base = { tenantId: "t1", assetId: null, hostname: "app-01", agentId: "a1", dependencies: [{ name: "org.example:safe", version: "1.0.0", ecosystem: "Maven" }], walkComplete: true };
    await runDependencyScan({ ...base, incompleteEcosystems: ["Maven"], removedEcosystems: ["Maven"] }, store, clean);
    ok(rows[0].status === "active", "the log4j finding stays active when Maven was read only in part (and is not read as removed)");
    clearVulnCaches();
    await runDependencyScan({ ...base }, store, clean);
    ok(rows[0].status === "resolved", "control: the same list from a walk that read every archive resolves it");

    ok(JSON.stringify(incompleteDependencyEcosystems({ truncated: false, incomplete: ["Maven", "junk", 7] })) === '["Maven"]', "the claim is filtered to real ecosystems");
    ok(incompleteDependencyEcosystems({ truncated: false }).length === 0, "an agent that sends no claim claims nothing");
  }

  console.log("\n3. AGT-01: the agent, the route and the rescan path carry the claim");
  {
    const agent = read("agent/exsiem-agent.js");
    ok(/dependencyScan:\s*config\.enableDepScan\s*\?\s*\{[^}]*incomplete:\s*depResult\.incompleteEcosystems/.test(agent), "the agent sends dependencyScan.incomplete");
    const routes = read("server/routes.ts");
    ok(/dependenciesIncompleteEcosystems:\s*incompleteDependencyEcosystems\(dependencyScan\)/.test(routes), "the inventory route records the claim in the asset metadata");
    ok(/incompleteEcosystems:\s*metadata\.dependenciesIncompleteEcosystems/.test(routes), "the inventory route passes it to runDependencyScan");
    ok(/incompleteEcosystems:\s*Array\.isArray\(meta\?\.dependenciesIncompleteEcosystems\)/.test(routes), "the rescan path passes the recorded claim");
    const inv = read("agent/exsiem-inventory.js");
    ok(/catch \(e\) \{\s*\/\/[^\n]*\n\s*return \{ dependencies: \[\], truncated: true/.test(inv), "a dependency walk that threw is reported truncated, not finished");
  }

  console.log("\n4. AGT-04: a directory below the depth bound makes the walk truncated");
  {
    put("depth/gradle.lockfile", "org.example:visible:1.0.0=runtimeClasspath\n");
    put("depth/a/b/gradle.lockfile", "org.example:hidden:1.0.0=runtimeClasspath\n");
    const r = deps.collectDependencies({ roots: [join(T, "depth")], maxDepth: 1, timeBudgetMs: 5000 });
    ok(r.truncated === true, "maxDepth with unread directories below it → truncated:true");
    ok(r.warnings.some((w: string) => /stopped at depth 1/.test(w)), "and says why");
    const all = deps.collectDependencies({ roots: [join(T, "depth")], maxDepth: 4, timeBudgetMs: 5000 });
    ok(all.truncated === false && all.dependencies.length === 2, "control: a bound the tree fits inside is a finished walk");
  }

  console.log("\n5. AGT-05: a FIFO is passed over, not opened for a blocking read");
  {
    const fifo = join(T, "py/site-packages/fifo_pkg-1.0.dist-info/METADATA");
    mkdirSync(dirname(fifo), { recursive: true });
    execFileSync("mkfifo", [fifo]);
    execFileSync("mkfifo", [join(T, "py/package-lock.json")]);
    mkdirSync(join(T, "py/node_modules/fifo-npm"), { recursive: true });
    execFileSync("mkfifo", [join(T, "py/node_modules/fifo-npm/package.json")]);
    const code = `const d=require(${JSON.stringify(join(ROOT, "agent/exsiem-deps.js"))});` +
      `process.stdout.write(JSON.stringify(d.collectDependencies({roots:[${JSON.stringify(join(T, "py"))}],timeBudgetMs:200})));`;
    const t0 = Date.now();
    const child = spawnSync(process.execPath, ["-e", code], { encoding: "utf8", timeout: 5000, killSignal: "SIGKILL" });
    ok(!child.error && child.status === 0, `the walk finishes (${child.error ? child.error.message : `exit ${child.status}`}, ${Date.now() - t0} ms)`);
    let r: any = null;
    try { r = JSON.parse(child.stdout); } catch { /* reported below */ }
    ok(r && r.dependencies.some((d: any) => d.name === "fifo-pkg" && d.version === "1.0"), "the dist-info is still identified by its directory name");
    const src = read("agent/exsiem-deps.js");
    ok(/function withRegularFile[\s\S]{0,200}SAFE_OPEN_FLAGS[\s\S]{0,200}fstatSync\(fd\)[\s\S]{0,80}isFile\(\)/.test(src), "readers open O_NONBLOCK|O_NOFOLLOW and check fstat before reading");
    ok(!/fs\.openSync\(file, "r"\)/.test(src), "no blocking openSync(file, \"r\") remains");
  }
} finally {
  rmSync(T, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
