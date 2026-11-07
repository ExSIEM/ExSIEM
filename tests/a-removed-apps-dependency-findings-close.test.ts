/** ExSIEM — release regression test. */
/**
 * A removed app's dependency findings close — on the agent's positive evidence
 * that its lockfiles are gone, never on the absence of an ecosystem from a list.
 *
 * The dependency scan resolves a finding when the ecosystem's packages are
 * listed again without it. An ecosystem ABSENT from the list resolves nothing,
 * and must not (security-regression invariant 328): an empty or junk list from
 * a broken or compromised agent would otherwise clear every finding it has. So
 * an app deleted from a host — the only Python app, say — left its PyPI
 * findings open forever, to be closed by hand.
 *
 * Now the agent remembers the lockfiles of its last finished walk the server
 * received (agent-deps-state.json) and, on the next finished walk, looks each
 * missing one up again by its exact path: an ecosystem whose EVERY lockfile the
 * filesystem says does not exist (ENOENT) is reported removed, with the paths.
 * The server resolves that ecosystem's findings on that claim alone, from a
 * finished walk, for an ecosystem absent from the list. Everything else keeps
 * the old rule: a lockfile still present but unreadable, a walk cut short, a
 * first walk with nothing to compare, an ecosystem still listed, a claim for an
 * ecosystem that is not one.
 *
 * Run: npx tsx tests/a-removed-apps-dependency-findings-close.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync, mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import { createRequire } from "module";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const require = createRequire(import.meta.url);
const deps = require(join(ROOT, "agent/exsiem-deps.js"));
const { runDependencyScan, removedDependencyEcosystems, clearVulnCaches } = await import("../server/vulnScanner");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ───────────────────────── 1. the walker records every lockfile it passes
console.log("\n1. the walk records each lockfile it passes, parsed or not");
const work = mkdtempSync(join(tmpdir(), "exsiem-removed-"));
try {
  const web = join(work, "web"), api = join(work, "api"), go = join(work, "svc");
  for (const d of [web, api, go]) mkdirSync(d, { recursive: true });
  writeFileSync(join(web, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.15" } } }));
  writeFileSync(join(api, "requirements.txt"), "PyYAML==5.3\njinja2==2.11.2\n");
  writeFileSync(join(go, "go.mod"), "module x\n\nrequire golang.org/x/net v0.0.0-20220801000000-aaaaaaaaaaaa\n");
  writeFileSync(join(go, "go.sum"), "golang.org/x/net v0.0.0-20220801000000-aaaaaaaaaaaa h1:x=\n");
  writeFileSync(join(web, "yarn.lock"), "this is not a yarn lockfile {{{");
  const first = deps.collectDependencies({ roots: [work] });
  const rec = (eco: string) => first.lockfiles.filter((l: any) => l.ecosystem === eco).map((l: any) => l.path).sort();
  ok(first.truncated === false && rec("npm").length === 2 && rec("PyPI")[0] === join(api, "requirements.txt") && rec("Go").length === 2,
    `every lockfile is recorded with its ecosystem — the unparseable yarn.lock and the go.sum the walk skips for go.mod included (${first.lockfiles.length})`);

  // ───────────────────────── 2. what counts as removed
  console.log("\n2. an ecosystem is removed only when every lockfile of it is gone from disk");
  const state = join(work, "agent-deps-state.json");
  // A missing or damaged state file must read as "nothing to compare", never throw into the inventory.
  const safeRead = (p: string): unknown => { try { return deps.readDepsState(p); } catch { return "threw"; } };
  const none = safeRead(state);
  ok(Array.isArray(none) && none.length === 0, `no state yet: nothing to compare, nothing removed (${JSON.stringify(none)})`);
  ok(deps.removedEcosystems([], first.lockfiles).length === 0, "a first walk reports nothing removed");
  ok(deps.writeDepsState(state, first.lockfiles) && deps.readDepsState(state).length === first.lockfiles.length, "a finished walk's lockfiles are saved and read back");
  rmSync(api, { recursive: true, force: true });
  const second = deps.collectDependencies({ roots: [work] });
  const removed = deps.removedEcosystems(deps.readDepsState(state), second.lockfiles);
  ok(removed.length === 1 && removed[0].ecosystem === "PyPI" && removed[0].lockfiles[0] === join(api, "requirements.txt"),
    `the Python app deleted: PyPI removed, with the path that is gone (${JSON.stringify(removed)})`);
  ok(!removed.some((r: any) => r.ecosystem === "npm" || r.ecosystem === "Go"), "…npm and Go, still on disk, are not");
  const eacces = (p: string) => { const e: any = new Error("denied"); e.code = p.endsWith("requirements.txt") ? "EACCES" : "ENOENT"; throw e; };
  ok(deps.removedEcosystems(deps.readDepsState(state), second.lockfiles, eacces).length === 0, "a lockfile that cannot be looked at (EACCES) is not a removed one");
  const twoPython = [...first.lockfiles, { path: join(work, "other", "poetry.lock"), ecosystem: "PyPI" }];
  ok(deps.removedEcosystems(twoPython, second.lockfiles, (p: string) => { if (p.includes("other")) return {}; const e: any = new Error("x"); e.code = "ENOENT"; throw e; }).length === 0,
    "one of two PyPI lockfiles still there: PyPI is not removed");
  ok(deps.removedEcosystems(first.lockfiles, first.lockfiles).length === 0, "an ecosystem that still has a lockfile is never reported removed");
  writeFileSync(state, "{not json");
  const damaged = safeRead(state);
  ok(Array.isArray(damaged) && damaged.length === 0, `a damaged state file reads as nothing to compare (${JSON.stringify(damaged)})`);

  const agent = read("agent/exsiem-agent.js");
  ok(/if \(!depResult\.truncated\) removedApps = depsLib\.removedEcosystems\(depsLib\.readDepsState\(DEPS_STATE_PATH\), depResult\.lockfiles\);/.test(agent),
    "the agent compares only a FINISHED walk with the last finished walk");
  // AGT-01..05 added `incomplete` after `removed`; the removal report is still pinned.
  ok(/dependencyScan: config\.enableDepScan \? \{ truncated: !!depResult\.truncated, removed: removedApps(?:, [^}]*)? \} : undefined,/.test(agent), "…sends the removal report");
  const send = agent.indexOf('await sendWithRetry(`${config.url}/api/agents/inventory`');
  const save = agent.indexOf("depsLib.writeDepsState(DEPS_STATE_PATH, depResult.lockfiles)");
  ok(send > 0 && save > send && /if \(config\.enableDepScan && !depResult\.truncated\) depsLib\.writeDepsState/.test(agent),
    "…and saves the walk only AFTER the server received it (a walk saved but undelivered would hide the removal)");
  ok(/"exsiem-deps\.js"/.test(read("server/agentInstaller.ts")), "exsiem-deps.js ships with the agent");
} finally {
  rmSync(work, { recursive: true, force: true });
}

// ───────────────────────── 3. the server resolves on the claim, and on nothing less
console.log("\n3. the server: the claim resolves a removed app's findings; nothing else does");
{
  const finding = (id: string, eco: string, pkg: string) => ({ id, tenantId: "t", hostname: "h", status: "active", source: "osv-dep", vulnId: `GHSA-${id}`,
    packageName: pkg, packageEcosystem: eco, packageVersion: "1.0", cveIds: [] });
  const makeStore = () => {
    const rows = [finding("py1", "PyPI", "pyyaml"), finding("py2", "PyPI", "jinja2"), finding("js1", "npm", "lodash")];
    return { rows, store: {
      async getVulnerabilityFindings(_t: string, f: any = {}) { return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status) && (!f.source || r.source === f.source)) as any; },
      async createVulnerabilityFinding(d: any) { rows.push(d); return d; },
      async updateVulnerabilityFinding(id: string, d: any) { const r = rows.find((x) => x.id === id)!; Object.assign(r, d); return r; },
      async createAlert(a: any) { return a; },
    } };
  };
  const never = async () => { throw new Error("no network"); };
  const status = (rows: any[], id: string) => rows.find((r) => r.id === id)?.status;
  const run = async (input: any) => { clearVulnCaches(); const s = makeStore(); await runDependencyScan({ tenantId: "t", hostname: "h", ...input }, s.store as any, never as any); return s.rows; };

  let rows = await run({ dependencies: [], walkComplete: true, removedEcosystems: ["PyPI"] });
  ok(status(rows, "py1") === "resolved" && status(rows, "py2") === "resolved", "a finished walk reporting PyPI removed resolves the PyPI findings");
  ok(status(rows, "js1") === "active", "…and nothing of npm's, which it did not report removed (an absent ecosystem is still no evidence)");
  rows = await run({ dependencies: [], walkComplete: true });
  ok(["py1", "py2", "js1"].every((id) => status(rows, id) === "active"), "the same empty list WITHOUT the claim resolves nothing (invariant 328)");
  rows = await run({ dependencies: [], walkComplete: false, removedEcosystems: ["PyPI"] });
  ok(status(rows, "py1") === "active", "a claim from a walk cut short resolves nothing");
  rows = await run({ dependencies: [], removedEcosystems: ["PyPI"] });
  ok(status(rows, "py1") === "active", "…nor one from an agent that does not say whether its walk finished");
  rows = await run({ dependencies: [{ name: "PyYAML", version: "6.0.1", ecosystem: "PyPI" }], walkComplete: true, removedEcosystems: ["PyPI"] });
  ok(status(rows, "py2") === "active", "a claim for an ecosystem the list still has is ignored: the ordinary reconcile decides (and here OSV could not be read)");

  ok(removedDependencyEcosystems({ truncated: false, removed: [{ ecosystem: "PyPI", lockfiles: ["/srv/api/requirements.txt"] }] }).join() === "PyPI", "the route reads a well-formed claim");
  ok(removedDependencyEcosystems({ truncated: true, removed: [{ ecosystem: "PyPI", lockfiles: ["/x"] }] }).length === 0, "…not from a walk cut short");
  ok(removedDependencyEcosystems({ removed: [{ ecosystem: "PyPI", lockfiles: ["/x"] }] }).length === 0, "…not when the agent does not say the walk finished");
  ok(removedDependencyEcosystems({ truncated: false, removed: [{ ecosystem: "PyPI", lockfiles: [] }, { ecosystem: "Debian", lockfiles: ["/x"] }, { ecosystem: "npm" }] }).length === 0,
    "…not without the paths, not for something that is not a dependency ecosystem");

  const routes = readRouteSource();
  ok(/if \(depList\.length > 0 \|\| removedDependencyEcosystems\(dependencyScan\)\.length > 0\) \{/.test(routes),
    "the route runs the scan for an empty list only when it carries a removal report");
  ok(/walkComplete: metadata\.dependenciesComplete, removedEcosystems: removedDependencyEcosystems\(dependencyScan\),/.test(routes), "…and passes the claim");
  const vs = read("server/vulnScanner.ts");
  ok(/const scannedEcos = new Set\(byEcosystem\.keys\(\)\);/.test(vs) && /if \(!scannedEcos\.has\(feco\) \|\| incompleteEcos\.has\(feco\)\) continue;/.test(vs),
    "invariant 328's own guards are unchanged");
}

// ───────────────────────── 4. docs and CI
console.log("\n4. docs and CI");
{
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/agent-deps-state\.json/.test(read("agent/README.md")) && /every lockfile[^.]*gone from disk/i.test(flat("agent/README.md")), "agent/README.md: the rule and the state file");
  ok(/removed app/i.test(flat("README.md")), "README: a removed app's findings close");
  ok(/npx tsx tests\/a-removed-apps-dependency-findings-close\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
