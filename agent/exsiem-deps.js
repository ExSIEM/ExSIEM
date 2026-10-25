/**
 * ExSIEM application-dependency (SCA) collector.
 *
 * Walks a bounded set of filesystem roots looking for *lockfiles* — the
 * resolved, pinned dependency manifests that package managers write — and
 * parses them into a flat {name, version, ecosystem} list for OSV.dev CVE
 * correlation on the server. This is endpoint Software Composition Analysis
 * of the CODE dependencies deployed on a host, distinct from the OS package
 * inventory collected by exsiem-inventory.js.
 *
 * Honest, safe-by-construction:
 *   - Lockfiles ONLY. We never execute npm/pip/mvn/go/etc. — no arbitrary
 *     code runs, nothing is installed, nothing hits the network.
 *   - Unpinned manifests (pom.xml, bare requirements without ==, package.json)
 *     are skipped with a note rather than guessed at.
 *   - node_modules/vendor/.git (and common cache/virtualenv dirs) are pruned
 *     so we don't double-count the transitive copies a lockfile already lists.
 *   - Bounded: walk depth, dirs visited, lockfiles parsed, total deps, and a
 *     wall-clock time budget are all capped. A bad/huge file is skipped with a
 *     warning; nothing here ever throws into the agent's ingest path.
 *
 * Ecosystems (OSV names): npm, PyPI, Maven, Go, RubyGems, Packagist,
 * crates.io, NuGet.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const path = require("path");

// ── Bounds ─────────────────────────────────────────────────────────────────
const DEFAULT_MAX_DEPS = 5000;      // total parsed dependencies (then truncate)
const DEFAULT_MAX_FILES = 4000;     // lockfiles parsed
const DEFAULT_MAX_DIRS = 200000;    // directories visited
const DEFAULT_MAX_DEPTH = 12;       // directory recursion depth from each root
const DEFAULT_TIME_BUDGET_MS = 20000;
const MAX_FILE_BYTES = 16 * 1024 * 1024; // skip individual lockfiles bigger than this

// Directory names never descended into: transitive-copy trees (already listed
// in the lockfile), VCS metadata, virtualenvs, and package-manager caches.
const SKIP_DIRS = new Set([
  "node_modules", "vendor", "bower_components",
  ".git", ".hg", ".svn",
  ".venv", "venv", "env", ".tox", "site-packages", "__pycache__",
  ".gradle", ".m2", ".cargo", ".terraform", ".serverless",
  // Download caches: every version ever fetched, none of them deployed.
  ".npm", ".pnpm-store", ".cache",
]);

/**
 * Directories whose lockfiles describe something other than a deployed app.
 * By position rather than name, because the names are ordinary:
 *   <…>/pkg/mod/…   Go's module cache — every module version any build fetched,
 *                   each with its own go.mod (one home directory on a test box
 *                   carried 116 of them and 496 "dependencies");
 *   <…>/gems/<gem>  an installed gem's own source tree, whose Gemfile.lock pins
 *                   the gem's DEVELOPMENT dependencies (rbs ships rexml 3.2.5
 *                   in its lockfile while the rexml installed is 3.3.9).
 */
function isCacheTree(parentName, name) {
  return (parentName === "pkg" && name === "mod") || parentName === "gems";
}

// ── Version cleaning helpers ────────────────────────────────────────────────
function isPlainVersion(v) {
  // A version OSV can query: starts with a digit, no scheme/path/range junk.
  return typeof v === "string" && /^[0-9]/.test(v) && !/[\s:/\\<>|^~*]/.test(v);
}

function normalizePyPI(name) {
  // PEP 503 canonical name (OSV keys PyPI advisories this way).
  return String(name).toLowerCase().replace(/[-_.]+/g, "-");
}

function cleanGoVersion(v) {
  return String(v).replace(/^v/, "").replace(/\+incompatible$/, "");
}

// ── Parsers (pure: (text) -> [{name, version, ecosystem}]) ──────────────────

function parseNpmLock(text) {
  const json = JSON.parse(text);
  const deps = [];
  if (json && json.packages && typeof json.packages === "object") {
    // lockfileVersion 2/3: flat "packages" map keyed by install path.
    for (const key of Object.keys(json.packages)) {
      if (!key) continue; // "" is the project root itself
      const val = json.packages[key];
      if (!val || typeof val !== "object" || val.link) continue;
      const version = val.version;
      if (!isPlainVersion(version)) continue;
      const idx = key.lastIndexOf("node_modules/");
      const name = idx >= 0 ? key.slice(idx + "node_modules/".length) : (val.name || key);
      if (name) deps.push({ name, version, ecosystem: "npm" });
    }
  } else if (json && json.dependencies && typeof json.dependencies === "object") {
    // lockfileVersion 1: nested "dependencies" tree.
    const walk = (obj) => {
      for (const name of Object.keys(obj)) {
        const val = obj[name];
        if (!val || typeof val !== "object") continue;
        if (isPlainVersion(val.version)) deps.push({ name, version: val.version, ecosystem: "npm" });
        if (val.dependencies && typeof val.dependencies === "object") walk(val.dependencies);
      }
    };
    walk(json.dependencies);
  }
  return deps;
}

function yarnDescriptorName(desc) {
  const d = desc.trim().replace(/^"|"$/g, "");
  const at = d.lastIndexOf("@");
  return at > 0 ? d.slice(0, at) : d; // scoped names start with '@'
}

function parseYarnLock(text) {
  const deps = [];
  const lines = text.split(/\r?\n/);
  let names = [];
  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      // Header: one or more comma-separated "name@range" descriptors ending ":"
      const header = line.replace(/:\s*$/, "");
      names = header.split(",").map(yarnDescriptorName).filter(Boolean);
    } else {
      const m = line.match(/^\s+version:?\s+"?([^"\s]+)"?/);
      if (m && names.length) {
        if (isPlainVersion(m[1])) for (const n of names) deps.push({ name: n, version: m[1], ecosystem: "npm" });
        names = [];
      }
    }
  }
  return deps;
}

function parsePnpmLock(text) {
  // Package keys in the three layouts pnpm has written:
  //   v5    /lodash/4.17.21:            /react-dom/18.2.0_react@18.2.0:
  //   v6    /lodash@4.17.21:            /@babel/plugin-syntax-jsx@7.23.3(@babel/core@7.23.6):
  //   v9    lodash@4.17.21:             '@alloc/quick-lru@5.2.0':   (scoped names QUOTED)
  // The peer-dependency suffix (`_…` in v5, `(…)` from v6) follows the version.
  // The pattern used to reject a leading quote and anything after the version,
  // so every scoped package of a v9 lockfile and every package resolved with a
  // peer was skipped — 477 of the 1,190 packages in this repository's own
  // pnpm-lock.yaml. v9 lists a package under both `packages:` and `snapshots:`,
  // so each name@version is reported once.
  const deps = [];
  const seen = new Set();
  const re = /^\s+['"]?\/?((?:@[^/\s'"]+\/)?[^@/\s'"(]+)[@/](\d[^\s:(_'"]*)(?:[(_][^'"]*?)?['"]?\s*:\s*$/;
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(re);
    if (!m || !isPlainVersion(m[2])) continue;
    const key = `${m[1]}@${m[2]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deps.push({ name: m[1], version: m[2], ecosystem: "npm" });
  }
  return deps;
}

function parseRequirementsTxt(text) {
  const deps = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/#.*$/, "").trim();
    if (!line || line.startsWith("-")) continue; // options: -r, -e, --hash, etc.
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9._!+-]*)/);
    if (m && isPlainVersion(m[2])) deps.push({ name: normalizePyPI(m[1]), version: m[2], ecosystem: "PyPI" });
  }
  return deps;
}

function parseTomlPackages(text, ecosystem, pypiNormalize) {
  // Shared [[package]] name/version reader for poetry.lock and Cargo.lock.
  const deps = [];
  let name = null;
  for (const raw of text.split(/\r?\n/)) {
    const t = raw.trim();
    if (t === "[[package]]") { name = null; continue; }
    let m = t.match(/^name\s*=\s*"([^"]+)"/);
    if (m) { name = m[1]; continue; }
    m = t.match(/^version\s*=\s*"([^"]+)"/);
    if (m && name && isPlainVersion(m[1])) {
      deps.push({ name: pypiNormalize ? normalizePyPI(name) : name, version: m[1], ecosystem });
      name = null;
    }
  }
  return deps;
}

function parsePipfileLock(text) {
  const json = JSON.parse(text);
  const deps = [];
  for (const section of ["default", "develop"]) {
    const obj = json && json[section];
    if (!obj || typeof obj !== "object") continue;
    for (const name of Object.keys(obj)) {
      const v = obj[name] && obj[name].version;
      const m = typeof v === "string" ? v.match(/^==\s*(.+)$/) : null;
      if (m && isPlainVersion(m[1])) deps.push({ name: normalizePyPI(name), version: m[1], ecosystem: "PyPI" });
    }
  }
  return deps;
}

function parseGemfileLock(text) {
  const deps = [];
  // Spec lines under GEM/specs: are indented exactly four spaces: "    name (1.2.3)".
  const re = /^ {4}([A-Za-z0-9][A-Za-z0-9._-]*) \(([0-9][^)]*)\)\s*$/;
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(re);
    if (m) {
      const version = m[2].split("-")[0]; // drop platform suffix (e.g. 1.2.3-x86_64-linux)
      if (isPlainVersion(version)) deps.push({ name: m[1], version, ecosystem: "RubyGems" });
    }
  }
  return deps;
}

function parseComposerLock(text) {
  const json = JSON.parse(text);
  const deps = [];
  for (const section of ["packages", "packages-dev"]) {
    const arr = json && json[section];
    if (!Array.isArray(arr)) continue;
    for (const p of arr) {
      if (!p || typeof p !== "object" || typeof p.name !== "string") continue;
      const version = typeof p.version === "string" ? p.version.replace(/^v(?=\d)/, "") : null;
      if (isPlainVersion(version)) deps.push({ name: p.name, version, ecosystem: "Packagist" });
    }
  }
  return deps;
}

function parseGoMod(text) {
  const deps = [];
  const add = (s) => {
    const m = s.match(/^(\S+)\s+(v\S+)/);
    if (m) { const v = cleanGoVersion(m[2]); if (isPlainVersion(v)) deps.push({ name: m[1], version: v, ecosystem: "Go" }); }
  };
  let inBlock = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\/\/.*$/, "").trim();
    if (!line) continue;
    if (line.startsWith("require (")) { inBlock = true; const rest = line.slice(9).trim(); if (rest) add(rest); continue; }
    if (inBlock) { if (line === ")") { inBlock = false; continue; } add(line); continue; }
    if (line.startsWith("require ")) add(line.slice(8).trim());
  }
  return deps;
}

function parseGoSum(text) {
  const deps = [];
  const seen = new Set(); // go.sum lists each module twice (hash + /go.mod hash)
  for (const line of text.split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 2) continue;
    const name = parts[0];
    const v = cleanGoVersion(parts[1].replace(/\/go\.mod$/, ""));
    if (!name || !isPlainVersion(v)) continue;
    const key = `${name}@${v}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deps.push({ name, version: v, ecosystem: "Go" });
  }
  return deps;
}

function parseGradleLockfile(text) {
  const deps = [];
  for (const raw of text.split(/\r?\n/)) {
    const t = raw.trim();
    if (!t || t.startsWith("#") || t.startsWith("empty=")) continue;
    const eq = t.indexOf("=");
    const coord = eq >= 0 ? t.slice(0, eq) : t;
    const parts = coord.split(":");
    if (parts.length >= 3 && isPlainVersion(parts[2])) {
      deps.push({ name: `${parts[0]}:${parts[1]}`, version: parts[2], ecosystem: "Maven" });
    }
  }
  return deps;
}

function parseDotnetPackagesLock(text) {
  const json = JSON.parse(text);
  const deps = [];
  const frameworks = json && json.dependencies;
  if (frameworks && typeof frameworks === "object") {
    for (const fw of Object.values(frameworks)) {
      if (!fw || typeof fw !== "object") continue;
      for (const name of Object.keys(fw)) {
        const resolved = fw[name] && fw[name].resolved;
        if (isPlainVersion(resolved)) deps.push({ name, version: resolved, ecosystem: "NuGet" });
      }
    }
  }
  return deps;
}

// filename → parser. pom.xml is intentionally absent: it's unpinned, so we
// note it and move on rather than guess resolved versions.
const LOCKFILE_PARSERS = {
  "package-lock.json": parseNpmLock,
  "npm-shrinkwrap.json": parseNpmLock,
  "yarn.lock": parseYarnLock,
  "pnpm-lock.yaml": parsePnpmLock,
  "requirements.txt": parseRequirementsTxt,
  "poetry.lock": (t) => parseTomlPackages(t, "PyPI", true),
  "Pipfile.lock": parsePipfileLock,
  "Cargo.lock": (t) => parseTomlPackages(t, "crates.io", false),
  "Gemfile.lock": parseGemfileLock,
  "composer.lock": parseComposerLock,
  "go.mod": parseGoMod,
  "go.sum": parseGoSum,
  "gradle.lockfile": parseGradleLockfile,
  "packages.lock.json": parseDotnetPackagesLock,
};

// filename → the OSV ecosystem it pins. Every lockfile a walk passes is recorded
// with it, parsed or not: removedEcosystems() must never read a lockfile it
// could not parse as one that is gone.
const LOCKFILE_ECOSYSTEM = {
  "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
  "requirements.txt": "PyPI", "poetry.lock": "PyPI", "Pipfile.lock": "PyPI",
  "Cargo.lock": "crates.io", "Gemfile.lock": "RubyGems", "composer.lock": "Packagist",
  "go.mod": "Go", "go.sum": "Go", "gradle.lockfile": "Maven", "packages.lock.json": "NuGet",
};

// ── A removed app ───────────────────────────────────────────────────────────
//
// The server never reads an ecosystem ABSENT from a dependency list as removed
// (security-regression invariant 328): an empty or junk list from a broken or
// compromised agent would otherwise clear every finding it has. So a removed
// app's findings used to stay open until someone closed them by hand. What
// closes them now is positive evidence, from a FINISHED walk: every lockfile
// that listed the ecosystem on the previous finished walk was looked up again,
// by its exact path, and the filesystem said it does not exist (ENOENT). A
// lockfile that is still there but unreadable, a walk cut short, or a first
// walk with nothing to compare against says nothing is removed.

/**
 * The ecosystems whose every lockfile from the previous finished walk is gone
 * from disk. `previous` and `current` are [{path, ecosystem}]; an ecosystem
 * that still has a lockfile now is not removed (its packages are reconciled the
 * ordinary way). statFn throws ENOENT/ENOTDIR for a path that is gone.
 */
function removedEcosystems(previous, current, statFn = fs.statSync) {
  const still = new Set((Array.isArray(current) ? current : []).map((l) => l && l.ecosystem));
  const before = new Map();
  for (const l of Array.isArray(previous) ? previous : []) {
    if (!l || typeof l.path !== "string" || !l.path || typeof l.ecosystem !== "string" || !l.ecosystem) continue;
    if (!before.has(l.ecosystem)) before.set(l.ecosystem, []);
    before.get(l.ecosystem).push(l.path);
  }
  const out = [];
  for (const [ecosystem, paths] of before) {
    if (still.has(ecosystem)) continue;
    let gone = paths.length > 0;
    for (const p of paths) {
      try { statFn(p); gone = false; break; } catch (e) {
        if (!e || (e.code !== "ENOENT" && e.code !== "ENOTDIR")) { gone = false; break; }
      }
    }
    if (gone) out.push({ ecosystem, lockfiles: paths.slice(0, 20) });
  }
  return out;
}

/** The lockfiles of the last finished walk the server received ([] when none, or the file is damaged). */
function readDepsState(statePath) {
  try {
    const parsed = JSON.parse(fs.readFileSync(statePath, "utf8"));
    return Array.isArray(parsed && parsed.lockfiles) ? parsed.lockfiles.filter((l) => l && typeof l.path === "string" && typeof l.ecosystem === "string") : [];
  } catch { return []; }
}

/** Record a finished walk's lockfiles once the server has them (tmp + rename, mode 0600). */
function writeDepsState(statePath, lockfiles) {
  try {
    const tmp = `${statePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ savedAt: new Date().toISOString(), lockfiles: (lockfiles || []).slice(0, 5000) }), { mode: 0o600 });
    fs.renameSync(tmp, statePath);
    return true;
  } catch { return false; }
}

// ── Default roots per platform ──────────────────────────────────────────────
function defaultRoots(platform) {
  if (platform === "win32") return ["C:\\inetpub\\wwwroot", "C:\\Apps", "C:\\Users"];
  if (platform === "darwin") return ["/Users", "/opt", "/srv", "/Library/WebServer"];
  return ["/var/www", "/opt", "/srv", "/home"];
}

// ── Walk + collect ──────────────────────────────────────────────────────────
/**
 * Collect application dependencies from lockfiles under `roots`.
 *
 * opts: { roots?, platform?, maxDeps?, maxFiles?, maxDirs?, maxDepth?,
 *         timeBudgetMs?, now? }  (now() injectable for tests)
 * Returns: { dependencies, truncated, stats, warnings, lockfiles } — never throws.
 * `lockfiles` is every lockfile the walk passed, [{path, ecosystem}].
 */
function collectDependencies(opts = {}) {
  const platform = opts.platform || process.platform;
  const roots = (Array.isArray(opts.roots) && opts.roots.length ? opts.roots : defaultRoots(platform))
    .filter((r) => typeof r === "string" && r.trim());
  const maxDeps = opts.maxDeps || DEFAULT_MAX_DEPS;
  const maxFiles = opts.maxFiles || DEFAULT_MAX_FILES;
  const maxDirs = opts.maxDirs || DEFAULT_MAX_DIRS;
  const maxDepth = opts.maxDepth || DEFAULT_MAX_DEPTH;
  const timeBudgetMs = opts.timeBudgetMs || DEFAULT_TIME_BUDGET_MS;
  const now = typeof opts.now === "function" ? opts.now : () => Date.now();

  const started = now();
  const warnings = [];
  const seen = new Set();            // dedup key -> ecosystem|name|version
  const dependencies = [];
  const lockfiles = [];
  const stats = { roots: roots.slice(), dirsScanned: 0, filesParsed: 0, pomSkipped: 0, durationMs: 0 };
  let truncated = false;

  const outOfTime = () => (now() - started) > timeBudgetMs;

  const addDep = (d) => {
    if (!d || typeof d.name !== "string" || !d.name || !isPlainVersion(d.version)) return;
    const key = `${d.ecosystem}|${d.name}|${d.version}`;
    if (seen.has(key)) return;
    if (dependencies.length >= maxDeps) { truncated = true; return; }
    seen.add(key);
    dependencies.push({ name: d.name, version: d.version, ecosystem: d.ecosystem });
  };

  const parseFile = (filePath, parser) => {
    if (stats.filesParsed >= maxFiles) { truncated = true; if (!warnings.includes(`dependency walk stopped at ${maxFiles} lockfiles`)) warnings.push(`dependency walk stopped at ${maxFiles} lockfiles`); return; }
    try {
      const st = fs.statSync(filePath);
      if (!st.isFile() || st.size > MAX_FILE_BYTES) {
        if (st.size > MAX_FILE_BYTES) warnings.push(`skipped oversized lockfile ${filePath} (${st.size} bytes)`);
        return;
      }
      const text = fs.readFileSync(filePath, "utf8");
      const parsed = parser(text) || [];
      stats.filesParsed++;
      for (const d of parsed) {
        addDep(d);
        if (dependencies.length >= maxDeps) { truncated = true; break; }
      }
    } catch (e) {
      warnings.push(`skipped unreadable/malformed lockfile ${filePath}: ${e && e.message ? e.message : String(e)}`);
    }
  };

  // A walk that stops early lists only part of the host, and says why once —
  // the server must not read what it never reached as removed.
  const stopped = (why) => {
    truncated = true;
    if (!warnings.includes(why)) warnings.push(why);
  };

  const walk = (root) => {
    // Iterative DFS so a deep tree can't blow the call stack.
    const stack = [{ dir: root, depth: 0 }];
    while (stack.length) {
      if (outOfTime()) { stopped("dependency walk hit time budget"); return; }
      if (stats.dirsScanned >= maxDirs) { stopped(`dependency walk stopped at ${maxDirs} directories`); return; }
      if (dependencies.length >= maxDeps) { stopped(`dependency walk stopped at ${maxDeps} dependencies`); return; }
      const { dir, depth } = stack.pop();
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        continue; // unreadable dir (permissions / gone) — skip
      }
      stats.dirsScanned++;

      // Parse lockfiles in this directory. If go.mod is present, skip go.sum
      // in the same dir (go.mod's require block already has the resolved set).
      const names = new Set(entries.filter((e) => e.isFile()).map((e) => e.name));
      if (names.has("pom.xml") && !names.has("gradle.lockfile")) {
        stats.pomSkipped++;
        warnings.push(`skipped unpinned pom.xml (no resolved lockfile) in ${dir}`);
      }
      for (const name of names) {
        if (LOCKFILE_ECOSYSTEM[name] && lockfiles.length < 5000) lockfiles.push({ path: path.join(dir, name), ecosystem: LOCKFILE_ECOSYSTEM[name] });
        if (name === "go.sum" && names.has("go.mod")) continue;
        const parser = LOCKFILE_PARSERS[name];
        if (parser) parseFile(path.join(dir, name), parser);
      }

      if (depth >= maxDepth) continue;
      const here = path.basename(dir);
      for (const e of entries) {
        if (!e.isDirectory() || e.isSymbolicLink()) continue;
        if (SKIP_DIRS.has(e.name)) continue;
        if (isCacheTree(here, e.name)) continue;
        stack.push({ dir: path.join(dir, e.name), depth: depth + 1 });
      }
    }
  };

  for (const root of roots) {
    if (outOfTime() || dependencies.length >= maxDeps) { truncated = true; break; }
    try {
      if (fs.existsSync(root)) walk(root);
    } catch (e) {
      warnings.push(`root ${root} failed: ${e && e.message ? e.message : String(e)}`);
    }
  }

  stats.durationMs = now() - started;
  return { dependencies, truncated, stats, warnings, lockfiles };
}

module.exports = {
  collectDependencies,
  defaultRoots,
  removedEcosystems,
  readDepsState,
  writeDepsState,
  LOCKFILE_ECOSYSTEM,
  // parsers exported for unit testing
  parseNpmLock,
  parseYarnLock,
  parsePnpmLock,
  parseRequirementsTxt,
  parsePoetryLock: (t) => parseTomlPackages(t, "PyPI", true),
  parseCargoLock: (t) => parseTomlPackages(t, "crates.io", false),
  parsePipfileLock,
  parseGemfileLock,
  parseComposerLock,
  parseGoMod,
  parseGoSum,
  parseGradleLockfile,
  parseDotnetPackagesLock,
  isPlainVersion,
  normalizePyPI,
};
