/** ExSIEM — release regression test. */
/**
 * Packages INSTALLED without a lockfile are scanned: virtualenvs and other
 * site-packages / dist-packages, node_modules with no lockfile beside it, and
 * global npm prefixes.
 *
 * WHAT WAS WRONG. The agent's dependency walk (agent/exsiem-deps.js) read
 * lockfiles only, and pruned site-packages, venv/.venv/env and node_modules so
 * as not to double-count what a lockfile lists. Whole classes of deployed code
 * were invisible: an app pip-installed into a virtualenv from unpinned
 * requirements (Django>=3) or none; packages pip-installed system-wide
 * (/usr/local/lib/python3.X/dist-packages) or per user (~/.local); global npm
 * packages (/usr/lib/node_modules, /usr/local/lib/node_modules, an nvm prefix);
 * a Node app deployed with node_modules and no lockfile. What is installed is
 * what runs.
 *
 * THE RULES THIS PINS (agent/exsiem-deps.js, "Installed trees"), on real
 * directory trees built in a temp dir and the real walk:
 *   PyPI  every site-packages / dist-packages the walk reaches: *.dist-info's
 *         METADATA (Name:/Version: headers authoritative, the entry's name only
 *         a fallback), *.egg-info/PKG-INFO, an *.egg-info file; PEP 503 names.
 *         Never one dpkg or rpm owns (/usr/lib/python3/dist-packages,
 *         /usr/lib64/python3*\/site-packages) — the OS-package scan has those.
 *   npm   node_modules/<pkg> and @scope/<pkg> package.json, nested node_modules
 *         too, where no npm lockfile sits beside the node_modules; beside one,
 *         the lockfile stays the source.
 *   One project, two sources: the virtualenv's version, not the lockfile's pin.
 *   Symlinks are never followed. Every tree read is removal evidence: a
 *   deleted virtualenv closes its findings, one uninstalled package resolves
 *   alone. The walk's caps bound the readers, and a cut-short walk says so.
 *
 * Run: npx tsx tests/packages-installed-without-a-lockfile-are-scanned.test.ts
 */
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync, existsSync, readdirSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { runDependencyScan, clearVulnCaches, type VulnFindingStore, type FetchLike } from "../server/vulnScanner";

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

const T = mkdtempSync(join(tmpdir(), "exsiem-installed-"));
const W = (rel: string, text = "") => { const p = join(T, rel); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, text); return p; };
const D = (rel: string) => { const p = join(T, rel); mkdirSync(p, { recursive: true }); return p; };
// A METADATA / PKG-INFO: headers, a blank line, then a long description that carries header-looking lines.
const meta = (name: string, version: string) => `Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\nSummary: x\nRequires-Dist: other (>=1)\n\nLong description.\nName: not-a-header\nVersion: 9.9.9\n`;
const pkg = (name: string, version: string) => JSON.stringify({ name, version, description: "x" });
const has = (list: any[], eco: string, name: string, version: string) => list.some((d) => d.ecosystem === eco && d.name === name && d.version === version);
const named = (list: any[], eco: string, name: string) => list.filter((d) => d.ecosystem === eco && d.name === name).map((d) => d.version).sort();
const evidence = (r: any, eco: string) => r.lockfiles.filter((l: any) => l.ecosystem === eco).map((l: any) => l.path);

try {
  // ───────────────────────── the host
  // /srv/shop: an app pip-installed into .venv, its requirements mostly unpinned.
  const SHOP = "srv/shop", SP = `${SHOP}/.venv/lib/python3.11/site-packages`;
  W(`${SHOP}/.venv/pyvenv.cfg`, "home = /usr/bin\ninclude-system-site-packages = false\n");
  W(`${SHOP}/requirements.txt`, "Django>=3\nrequests==2.20.0\nPyYAML==5.3\nflask==2.0.1\n");
  W(`${SP}/Django-3.2.dist-info/METADATA`, meta("Django", "3.2"));
  W(`${SP}/PyYAML-5.3.dist-info/METADATA`, meta("PyYAML", "5.3"));
  W(`${SP}/requests-2.25.0.dist-info/METADATA`, meta("requests", "2.25.0"));
  W(`${SP}/zope.interface-5.4.0.dist-info/METADATA`, meta("zope.interface", "5.4.0"));
  W(`${SP}/typing_extensions-4.0.0.dist-info/METADATA`, meta("typing_extensions", "4.0.0"));
  W(`${SP}/urllib3-0.0.0.dist-info/METADATA`, meta("urllib3", "1.26.4"));     // the record, not the directory name
  W(`${SP}/simplejson-3.17.0.dist-info/RECORD`);                              // no METADATA: the entry name is all there is
  W(`${SP}/MarkupSafe-1.1.1-py3.11.egg-info/PKG-INFO`, meta("MarkupSafe", "1.1.1"));
  W(`${SP}/pycrypto-2.6.1-py3.11.egg-info`, meta("pycrypto", "2.6.1"));       // a legacy egg-info FILE
  W(`${SP}/django/__init__.py`);
  W(`${SP}/django/conf/requirements.txt`, "evil-pin==6.6.6\n");               // a file inside an installed package is not an app's
  W(`${SHOP}/.tox/py311/lib/python3.11/site-packages/pytest-6.0.0.dist-info/METADATA`, meta("pytest", "6.0.0"));
  // A Windows-layout venv (venv\Lib\site-packages) beside its own pins.
  W("apps/winapp/venv/pyvenv.cfg", "home = C:\\Python311\n");
  W("apps/winapp/venv/Lib/site-packages/Flask-2.0.1.dist-info/METADATA", meta("Flask", "2.0.1"));
  W("apps/winapp/requirements.txt", "flask==1.0\n");
  // A venv named env, a user's ~/.local, conda (its environment, not its package cache).
  W("opt/tool/env/pyvenv.cfg", "home = /usr/bin\n");
  W("opt/tool/env/lib/python3.12/site-packages/black-22.1.0.dist-info/METADATA", meta("black", "22.1.0"));
  W("home/u/.local/lib/python3.11/site-packages/cryptography-3.2.dist-info/METADATA", meta("cryptography", "3.2"));
  W("opt/miniconda3/lib/python3.11/site-packages/conda-23.1.0.dist-info/METADATA", meta("conda", "23.1.0"));
  W("opt/miniconda3/pkgs/requests-2.0.0-py_0/lib/python3.11/site-packages/requests-2.0.0.dist-info/METADATA", meta("requests", "2.0.0"));
  // System-wide pip (Debian's /usr/local/lib/python3.X/dist-packages), two Pythons; one symlinked name.
  W("usr/local/lib/python3.11/dist-packages/certifi-2020.4.5.1.dist-info/METADATA", meta("certifi", "2020.4.5.1"));
  W("usr/local/lib/python3.12/dist-packages/idna-2.8.dist-info/METADATA", meta("idna", "2.8"));
  symlinkSync(join(T, "usr/local/lib/python3.12"), join(T, "usr/local/lib/python3"));

  // /srv/web: a Node app deployed with node_modules and no lockfile.
  const NM = "srv/web/node_modules";
  W("srv/web/package.json", JSON.stringify({ name: "web", version: "1.0.0", dependencies: { lodash: "^4" } }));
  W(`${NM}/lodash/package.json`, pkg("lodash", "4.17.15"));
  W(`${NM}/@babel/traverse/package.json`, pkg("@babel/traverse", "7.22.0"));
  W(`${NM}/express/package.json`, pkg("express", "4.17.1"));
  W(`${NM}/express/node_modules/qs/package.json`, pkg("qs", "6.7.0"));
  W(`${NM}/express/node_modules/@types/node/package.json`, pkg("@types/node", "14.0.0"));
  W(`${NM}/express/package-lock.json`, JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/evil-lock": { version: "6.6.6" } } }));
  W(`${NM}/my-alias/package.json`, pkg("minimist", "1.2.5"));                 // npm i my-alias@npm:minimist@1.2.5
  W(`${NM}/.cache/thing/package.json`, pkg("cached-thing", "1.0.0"));
  W(`${NM}/.package-lock.json`, JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/hidden-lock": { version: "1.0.0" } } }));
  W(`${NM}/no-manifest/index.js`);
  // Symlinks: npm link, a workspace, a loop — none followed.
  W("elsewhere/outside-pkg/package.json", pkg("outside-pkg", "1.0.0"));
  W("elsewhere/scope/linked-scoped/package.json", pkg("@linked/linked-scoped", "1.0.0"));
  W("srv/web/packages/shared/package.json", pkg("@app/shared", "0.0.1"));
  D(`${NM}/.bin`);
  symlinkSync(join(T, "elsewhere/outside-pkg"), join(T, NM, "outside"));
  symlinkSync(join(T, "elsewhere/scope"), join(T, NM, "@linked"));
  D(`${NM}/@app`);
  symlinkSync(join(T, "srv/web/packages/shared"), join(T, NM, "@app/shared"));
  symlinkSync(join(T, "srv/web"), join(T, NM, "loop"));                      // node_modules/loop/node_modules/loop/…
  symlinkSync(join(T, NM), join(T, NM, "lodash/node_modules"));               // a nested node_modules that is a link back up
  // Projects whose lockfile is the source: node_modules beside it is not read.
  W("srv/locked/package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.21" } } }));
  W("srv/locked/node_modules/lodash/package.json", pkg("lodash", "4.17.20"));
  W("srv/locked/node_modules/only-installed/package.json", pkg("only-installed", "1.0.0"));
  W("srv/yarnapp/yarn.lock", 'left-pad@^1.3.0:\n  version "1.3.0"\n');
  W("srv/yarnapp/node_modules/yarn-only/package.json", pkg("yarn-only", "1.0.0"));
  // Global npm: a prefix that IS a node_modules (/usr/local/lib/node_modules), and an nvm one under a home.
  const GP = "usr/local/lib/node_modules";
  W(`${GP}/npm/package.json`, pkg("npm", "10.2.0"));
  W(`${GP}/npm/node_modules/semver/package.json`, pkg("semver", "7.5.1"));
  W(`${GP}/npm/node_modules/@npmcli/arborist/package.json`, pkg("@npmcli/arborist", "7.2.0"));
  W(`${GP}/corepack/package.json`, pkg("corepack", "0.20.0"));
  W("home/u/.nvm/versions/node/v18.0.0/lib/node_modules/pm2/package.json", pkg("pm2", "5.1.0"));

  const roots = ["srv", "apps", "opt", "home", "usr/local/lib/python3*/dist-packages", GP].map((r) => join(T, r));
  const walk = deps.collectDependencies({ roots, timeBudgetMs: 30_000 });
  const L = walk.dependencies;

  // ───────────────────────── 1. Python
  console.log("\n1. Python: every site directory the walk reaches, read by its own records");
  ok(walk.truncated === false, `the walk finished (${L.length} dependencies, ${walk.stats.installedTrees} installed trees, ${walk.stats.dirsScanned} dirs)`);
  ok(has(L, "PyPI", "django", "3.2") && has(L, "PyPI", "requests", "2.25.0"),
    "a virtualenv's packages are reported: django 3.2 (its requirements say only Django>=3), requests 2.25.0");
  ok(has(L, "PyPI", "urllib3", "1.26.4") && !named(L, "PyPI", "urllib3").includes("0.0.0"), "METADATA's Version: is the record, not the directory name (urllib3 1.26.4)");
  ok(!L.some((d: any) => d.version === "9.9.9" || d.name === "not-a-header"), "…and only its header block: the description after the blank line is not read");
  ok(has(L, "PyPI", "simplejson", "3.17.0"), "a dist-info without METADATA falls back to its name (simplejson 3.17.0)");
  ok(has(L, "PyPI", "pyyaml", "5.3") && has(L, "PyPI", "zope-interface", "5.4.0") && has(L, "PyPI", "typing-extensions", "4.0.0") && !L.some((d: any) => d.name === "PyYAML"),
    "names in PEP 503 canonical form: PyYAML → pyyaml, zope.interface → zope-interface, typing_extensions → typing-extensions");
  ok(has(L, "PyPI", "markupsafe", "1.1.1") && has(L, "PyPI", "pycrypto", "2.6.1"), "legacy installs: an *.egg-info directory's PKG-INFO and an *.egg-info file");
  ok(!L.some((d: any) => d.name === "evil-pin"), "an installed package's own files are not walked as an app (a requirements.txt inside site-packages/django)");
  ok(has(L, "PyPI", "flask", "2.0.1") && has(L, "PyPI", "black", "22.1.0"), "a Windows-layout venv (venv\\Lib\\site-packages) and a venv named env are read");
  ok(has(L, "PyPI", "cryptography", "3.2"), "a user's ~/.local/lib/python3.X/site-packages is read");
  ok(has(L, "PyPI", "certifi", "2020.4.5.1") && has(L, "PyPI", "idna", "2.8"),
    "system-wide pip: /usr/local/lib/python3*/dist-packages, one root per Python that exists");
  ok(evidence(walk, "PyPI").filter((p: string) => p.includes("dist-packages")).length === 2,
    "…the python3 symlink to python3.12 is not a third root (a linked directory is not walked twice)");
  ok(has(L, "PyPI", "conda", "23.1.0") && !has(L, "PyPI", "requests", "2.0.0"), "conda's environment is read; its package cache (miniconda3/pkgs) is not");
  ok(!L.some((d: any) => d.name === "pytest"), "test-runner environments (.tox) are still pruned");

  // Distro-owned: the OS-package scan covers them.
  ok(["/usr/lib/python3/dist-packages", "/usr/lib/python3.12/dist-packages", "/usr/lib64/python3.12/site-packages", "/usr/lib/python3.12/site-packages", "/usr/share/pyshared/site-packages"]
    .every((p) => deps.isOsOwnedSiteDir(p)) && !deps.isOsOwnedSiteDir("/usr/local/lib/python3.11/dist-packages") && !deps.isOsOwnedSiteDir("/root/.local/lib/python3.11/site-packages"),
  "dpkg's and rpm's site directories are the OS package manager's; /usr/local and ~/.local are pip's");
  const distro = "/usr/lib/python3/dist-packages";
  if (existsSync(distro) && readdirSync(distro).some((n) => /\.(dist|egg)-info$/.test(n))) {
    const os = deps.collectDependencies({ roots: [distro, "/usr/lib/python3"], timeBudgetMs: 30_000 });
    ok(os.dependencies.length === 0 && evidence(os, "PyPI").length === 0,
      `this host's real ${distro} (${readdirSync(distro).filter((n) => /\.(dist|egg)-info$/.test(n)).length} distributions) is not read, as a root or under one: ${os.dependencies.length} reported`);
  } else {
    console.log(`  · ${distro} has no distributions on this host; the path check above covers it`);
  }

  // ───────────────────────── 2. npm
  console.log("\n2. npm: node_modules with no lockfile beside it, and global prefixes");
  ok(has(L, "npm", "lodash", "4.17.15") && has(L, "npm", "express", "4.17.1"), "a lockfile-less app's node_modules is read (lodash 4.17.15, express 4.17.1)");
  ok(has(L, "npm", "@babel/traverse", "7.22.0"), "…its scoped packages (node_modules/@babel/traverse)");
  ok(has(L, "npm", "qs", "6.7.0") && has(L, "npm", "@types/node", "14.0.0"), "…and nested node_modules: a transitive copy is code that runs (express/node_modules/qs, …/@types/node)");
  ok(has(L, "npm", "minimist", "1.2.5") && !L.some((d: any) => d.name === "my-alias"), "a package is reported by its package.json name (an alias folder installs minimist)");
  ok(!L.some((d: any) => ["cached-thing", "hidden-lock", "evil-lock"].includes(d.name)),
    "dot entries (.cache, .package-lock.json) and a lockfile shipped inside a package are not read");
  ok(!L.some((d: any) => ["outside-pkg", "@linked/linked-scoped", "@app/shared", "web"].includes(d.name)),
    "symlinks are not followed: npm link out of the tree, a symlinked scope, a workspace package, a link back to the app itself");
  ok(named(L, "npm", "lodash").join() === "4.17.15,4.17.21" && !walk.warnings.some((w: string) => /nested deeper/.test(w)),
    `…and a link loop (node_modules/loop → the app, lodash/node_modules → node_modules) neither loops nor is read twice: lodash ${named(L, "npm", "lodash").join(", ")}`);
  ok(has(L, "npm", "lodash", "4.17.21") && !has(L, "npm", "lodash", "4.17.20") && !L.some((d: any) => d.name === "only-installed"),
    "beside a package-lock.json the lockfile is the source and node_modules is not read (lodash 4.17.21 only)");
  ok(has(L, "npm", "left-pad", "1.3.0") && !L.some((d: any) => d.name === "yarn-only"), "…the same beside a yarn.lock (left-pad from the lockfile, nothing from node_modules)");
  ok(has(L, "npm", "npm", "10.2.0") && has(L, "npm", "semver", "7.5.1") && has(L, "npm", "@npmcli/arborist", "7.2.0") && has(L, "npm", "corepack", "0.20.0"),
    "a global prefix given as a root (/usr/local/lib/node_modules): npm itself, its bundled dependencies, corepack");
  ok(has(L, "npm", "pm2", "5.1.0"), "an nvm prefix under a home directory (~/.nvm/versions/node/*/lib/node_modules)");

  // ───────────────────────── 3. one project, two sources
  console.log("\n3. a lockfile and the installed tree of the same project: the installed version");
  ok(has(L, "PyPI", "requests", "2.25.0") && !has(L, "PyPI", "requests", "2.20.0"),
    "requirements.txt pins requests==2.20.0, the project's .venv holds 2.25.0: only 2.25.0 is reported");
  ok(!has(L, "PyPI", "flask", "1.0") && has(L, "PyPI", "flask", "2.0.1"), "…the same for a Windows-layout venv (flask==1.0 pinned, 2.0.1 installed)");
  ok(L.filter((d: any) => d.ecosystem === "PyPI" && d.name === "pyyaml").length === 1, "a package at the same version in both is reported once");
  ok(walk.stats.pinsSuperseded === 2, `the walk counts the pins it dropped (${walk.stats.pinsSuperseded})`);
  const seenKeys = L.map((d: any) => `${d.ecosystem}|${d.name}|${d.version}`);
  ok(new Set(seenKeys).size === seenKeys.length, "no package is reported twice at one version");

  // ───────────────────────── 4. evidence: a deleted venv closes, an uninstalled package resolves alone
  console.log("\n4. every tree read is evidence; a deleted virtualenv is a removed app");
  ok(evidence(walk, "PyPI").includes(join(T, SP)) && evidence(walk, "npm").includes(join(T, NM)) && evidence(walk, "npm").includes(join(T, GP)),
    "the walk records each site-packages and node_modules it read, with its ecosystem");
  ok(!evidence(walk, "npm").includes(join(T, "srv/locked/node_modules")) && !evidence(walk, "npm").some((p: string) => p.includes("express/node_modules")),
    "…not a node_modules it did not read, nor each nested one (the top of the tree is the evidence)");

  const R = mkdtempSync(join(tmpdir(), "exsiem-installed-rm-"));
  try {
    const rsp = join(R, "srv/app/.venv/lib/python3.11/site-packages");
    mkdirSync(join(rsp, "Django-3.2.dist-info"), { recursive: true });
    mkdirSync(join(rsp, "PyYAML-5.3.dist-info"), { recursive: true });
    writeFileSync(join(R, "srv/app/.venv/pyvenv.cfg"), "home = /usr/bin\n");
    writeFileSync(join(rsp, "Django-3.2.dist-info/METADATA"), meta("Django", "3.2"));
    writeFileSync(join(rsp, "PyYAML-5.3.dist-info/METADATA"), meta("PyYAML", "5.3"));
    mkdirSync(join(R, "srv/web/node_modules/lodash"), { recursive: true });
    writeFileSync(join(R, "srv/web/node_modules/lodash/package.json"), pkg("lodash", "4.17.15"));
    const state = join(R, "agent-deps-state.json");
    const w1 = deps.collectDependencies({ roots: [join(R, "srv")] });
    deps.writeDepsState(state, w1.lockfiles);
    rmSync(join(rsp, "PyYAML-5.3.dist-info"), { recursive: true });            // pip uninstall pyyaml
    const w2 = deps.collectDependencies({ roots: [join(R, "srv")] });
    ok(!has(w2.dependencies, "PyPI", "pyyaml", "5.3") && has(w2.dependencies, "PyPI", "django", "3.2") && evidence(w2, "PyPI").includes(rsp)
      && deps.removedEcosystems(deps.readDepsState(state), w2.lockfiles).length === 0,
    "one package uninstalled: the venv is still evidence, PyPI is still listed, nothing is reported removed");
    deps.writeDepsState(state, w2.lockfiles);
    rmSync(join(R, "srv/app/.venv"), { recursive: true });                       // the venv deleted
    const w3 = deps.collectDependencies({ roots: [join(R, "srv")] });
    const removed = deps.removedEcosystems(deps.readDepsState(state), w3.lockfiles);
    ok(w3.truncated === false && removed.length === 1 && removed[0].ecosystem === "PyPI" && removed[0].lockfiles.join() === rsp,
      `the venv deleted: PyPI removed, naming the site-packages that is gone (${JSON.stringify(removed.map((r: any) => r.ecosystem))})`);

    // The server, through the same path a lockfile's packages take (runDependencyScan → OSV).
    const VULN: Record<string, { id: string; cve: string; fixed: string; type: string }> = {
      "PyPI|django|3.2": { id: "GHSA-django", cve: "CVE-2021-31542", fixed: "3.2.1", type: "ECOSYSTEM" },
      "PyPI|pyyaml|5.3": { id: "GHSA-pyyaml", cve: "CVE-2020-14343", fixed: "5.4", type: "ECOSYSTEM" },
      "npm|lodash|4.17.15": { id: "GHSA-lodash", cve: "CVE-2020-8203", fixed: "4.17.19", type: "SEMVER" },
    };
    const res = (body: any) => ({ ok: true, status: 200, json: async () => body });
    const osv: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) {
        const body = JSON.parse(init.body);
        return res({ results: body.queries.map((q: any) => { const v = VULN[`${q.package.ecosystem}|${String(q.package.name).toLowerCase()}|${q.version}`]; return v ? { vulns: [{ id: v.id }] } : {}; }) }) as any;
      }
      const m = url.match(/\/v1\/vulns\/(.+)$/);
      const hit = m && Object.entries(VULN).find(([, v]) => v.id === decodeURIComponent(m[1]));
      if (hit) {
        const [key, v] = hit; const [eco, name] = key.split("|");
        return res({ id: v.id, aliases: [v.cve], summary: `${name} advisory`, affected: [{ package: { ecosystem: eco, name }, ranges: [{ type: v.type, events: [{ introduced: "0" }, { fixed: v.fixed }] }] }] }) as any;
      }
      return { ok: false, status: 404, json: async () => ({}) } as any;
    };
    const rows: any[] = [];
    const store: VulnFindingStore = {
      async getVulnerabilityFindings(tenantId, f) { return rows.filter((r) => r.tenantId === tenantId && (!f?.hostname || r.hostname === f.hostname) && (!f?.status || r.status === f.status) && (!f?.source || r.source === f.source)) as any; },
      async createVulnerabilityFinding(x) { const row = { id: `f-${rows.length}`, ...x }; rows.push(row); return row as any; },
      async updateVulnerabilityFinding(id, data) { const row = rows.find((r) => r.id === id)!; Object.assign(row, data); return row as any; },
    };
    const base = { tenantId: "t1", assetId: null, hostname: "web-01", agentId: "a1" };
    const st = (pkgName: string) => rows.filter((r) => r.packageName === pkgName).map((r) => r.status).join();
    clearVulnCaches();
    await runDependencyScan({ ...base, dependencies: w1.dependencies, walkComplete: true }, store, osv);
    ok(st("django") === "active" && st("pyyaml") === "active" && st("lodash") === "active" && rows.find((r) => r.packageName === "pyyaml")?.cveIds?.includes("CVE-2020-14343"),
      `the server assesses installed packages like locked ones: ${rows.length} findings (django, pyyaml, lodash), with their CVEs`);
    clearVulnCaches();
    await runDependencyScan({ ...base, dependencies: w2.dependencies, walkComplete: true }, store, osv);
    ok(st("pyyaml") === "resolved" && st("django") === "active" && st("lodash") === "active", "pyyaml uninstalled from a venv still on disk: just its finding resolves");
    clearVulnCaches();
    await runDependencyScan({ ...base, dependencies: w3.dependencies, walkComplete: true, removedEcosystems: removed.map((r: any) => r.ecosystem) }, store, osv);
    ok(st("django") === "resolved" && st("lodash") === "active", "the venv deleted: its PyPI findings close on the next full walk; the npm ones stay");
  } finally {
    rmSync(R, { recursive: true, force: true });
  }

  // ───────────────────────── 5. bounds
  console.log("\n5. the walk's caps bound the readers, and a cut-short walk says so");
  const B = mkdtempSync(join(tmpdir(), "exsiem-installed-big-"));
  try {
    const bsp = join(B, "srv/ds/.venv/lib/python3.11/site-packages");
    mkdirSync(bsp, { recursive: true });
    writeFileSync(join(B, "srv/ds/.venv/pyvenv.cfg"), "home = /usr/bin\n");
    for (let i = 0; i < 400; i++) { mkdirSync(join(bsp, `pkg${i}-1.0.${i}.dist-info`), { recursive: true }); writeFileSync(join(bsp, `pkg${i}-1.0.${i}.dist-info/METADATA`), meta(`pkg${i}`, `1.0.${i}`)); }
    const bnm = join(B, "srv/node/node_modules");
    for (let i = 0; i < 1500; i++) {
      const dir = i % 5 === 0 ? join(bnm, `@s${i % 40}`, `p${i}`) : i % 7 === 0 ? join(bnm, `m${i - 1}`, "node_modules", `n${i}`) : join(bnm, `m${i}`);
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "package.json"), pkg(i % 5 === 0 ? `@s${i % 40}/p${i}` : i % 7 === 0 ? `n${i}` : `m${i}`, `1.0.${i}`));
    }
    const t0 = Date.now();
    const big = deps.collectDependencies({ roots: [join(B, "srv")] });
    ok(big.truncated === false && big.dependencies.length === 1900,
      `a 400-package data-science venv and a 1,500-package node_modules fit the default caps: ${big.dependencies.length} packages, ${big.stats.dirsScanned} dirs, ${Date.now() - t0} ms`);
    const capped = deps.collectDependencies({ roots: [join(B, "srv")], maxDeps: 100 });
    ok(capped.truncated === true && capped.dependencies.length === 100 && capped.warnings.some((w: string) => /stopped at 100 dependencies/.test(w)), "the dependency cap stops a reader mid-tree, and says so");
    ok(capped.stats.installedPackages <= 101, `…and the reader stops READING there, not just adding (${capped.stats.installedPackages} package records read of 1,900)`);
    let clock = 0;
    const slow = deps.collectDependencies({ roots: [join(B, "srv")], timeBudgetMs: 300, now: () => (clock += 1) });
    // Both trees hold at least 400 packages: a budget honoured only between directories reads a whole one first.
    ok(slow.truncated === true && slow.dependencies.length < 400 && slow.warnings.includes("dependency walk hit time budget"),
      `the time budget stops a reader mid-tree (${slow.dependencies.length} of 1,900 read, fewer than either tree holds), and says so`);
    const C = join(B, "scopes/node_modules");
    for (let i = 0; i < 30; i++) { mkdirSync(join(C, `@s${i}`, "p"), { recursive: true }); writeFileSync(join(C, `@s${i}`, "p/package.json"), pkg(`@s${i}/p`, "1.0.0")); }
    const dirs = deps.collectDependencies({ roots: [C], maxDirs: 10 });
    ok(dirs.truncated === true && dirs.stats.dirsScanned <= 10 && dirs.dependencies.length < 30 && dirs.warnings.some((w: string) => /stopped at 10 directories/.test(w)),
      `the directory cap counts a reader's directories too (${dirs.stats.dirsScanned} read, ${dirs.dependencies.length} of 30 packages)`);
    let chain = join(B, "deep/node_modules");
    for (let i = 0; i < 6; i++) { chain = join(chain, `d${i}`); mkdirSync(chain, { recursive: true }); writeFileSync(join(chain, "package.json"), pkg(`d${i}`, "1.0.0")); chain = join(chain, "node_modules"); }
    const deep = deps.collectDependencies({ roots: [join(B, "deep")], maxDepth: 3 });
    ok(deep.truncated === true && deep.warnings.some((w: string) => /nested deeper than 3 levels/.test(w)), "node_modules nested past the depth cap: the walk is cut short and says so");
  } finally {
    rmSync(B, { recursive: true, force: true });
  }

  // ───────────────────────── 6. the default roots
  console.log("\n6. the default roots reach the system-wide installs, and only pip's");
  const lin = deps.defaultRoots("linux"), mac = deps.defaultRoots("darwin"), win = deps.defaultRoots("win32");
  ok(["/usr/local/lib/python3*/dist-packages", "/usr/local/lib/python3*/site-packages", "/usr/local/lib/node_modules", "/usr/lib/node_modules", "/root/.local"].every((r) => lin.includes(r))
    && ["/var/www", "/opt", "/srv", "/home"].every((r) => lin.includes(r)), "Linux: sudo pip (dist-packages on Debian, site-packages elsewhere), global npm, root's ~/.local — beside the app roots");
  ok(!lin.concat(mac, win).some((r: string) => (/python|-packages/i.test(r) && deps.isOsOwnedSiteDir(r)) || r === "/usr/lib" || r === "/usr" || /^\/usr\/lib(64)?\/python/.test(r)),
    "…and never a Python directory dpkg or rpm owns (/usr/lib/node_modules is npm's global prefix for a /usr node, and is read)");
  ok(mac.includes("/usr/local/lib/python3*/site-packages") && mac.includes("/Library/Frameworks/Python.framework/Versions/*/lib/python3*/site-packages") && mac.includes("/usr/local/lib/node_modules"),
    "macOS: Homebrew (Intel) and python.org Pythons, global npm (Apple silicon Homebrew is under /opt)");
  ok(win.includes("C:\\Program Files\\Python3*\\Lib\\site-packages") && win.includes("C:\\Program Files\\nodejs\\node_modules") && win.includes("C:\\Users"),
    "Windows: all-users Python and Node's own node_modules; per-user AppData under C:\\Users");
  ok(deps.expandRoots([join(T, "usr/local/lib/python3*/dist-packages"), "/no/such/python3*/x"], "linux").join() === ["python3.11", "python3.12"].map((p) => join(T, "usr/local/lib", p, "dist-packages")).join(),
    "a * in a root matches the directories that exist, and only directories (python3.11, python3.12 — not the python3 link)");

  // ───────────────────────── 7. docs and CI
  console.log("\n7. docs and CI");
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  const agentReadme = flat("agent/README.md");
  ok(/installed[^.]*without a lockfile/i.test(agentReadme) && /METADATA/.test(agentReadme) && /\/usr\/lib\/python3\/dist-packages/.test(agentReadme)
    && /node_modules[^.]*no npm lockfile/i.test(agentReadme) && /installed version is (the one )?reported/i.test(agentReadme),
  "agent/README.md: what is read (METADATA, node_modules with no lockfile), what is not (/usr/lib/python3/dist-packages), and which version wins");
  ok(/installed with no lockfile/i.test(flat("README.md")) && /dist-packages/.test(flat("README.md")) && /global npm/i.test(flat("README.md")), "README: the scan reads what is installed with no lockfile");
  ok(/npx tsx tests\/packages-installed-without-a-lockfile-are-scanned\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
} finally {
  rmSync(T, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) {
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
