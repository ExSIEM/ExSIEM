/**
 * ExSIEM application-dependency (SCA) collector.
 *
 * Walks a bounded set of filesystem roots looking for *lockfiles* — the
 * resolved, pinned dependency manifests that package managers write — and
 * for Java archives (.jar/.war/.ear, read for the Maven coordinates they
 * carry; see "Java archives" below), and parses them into a flat
 * {name, version, ecosystem} list for OSV.dev CVE correlation on the server.
 * This is endpoint Software Composition Analysis of the CODE dependencies
 * deployed on a host, distinct from the OS package
 * inventory collected by exsiem-inventory.js.
 *
 * Honest, safe-by-construction:
 *   - Files ONLY: lockfiles, the records installers leave beside what they
 *     installed (site-packages *.dist-info, node_modules package.json — see
 *     "Installed trees") and Java archives' own pom.properties (see "Java
 *     archives"). We never execute npm/pip/mvn/java/go/etc. — no arbitrary
 *     code runs, nothing is installed or extracted, nothing hits the network.
 *   - Unpinned manifests (pom.xml, bare requirements without ==, package.json)
 *     are skipped with a note rather than guessed at.
 *   - vendor/.git and cache dirs are pruned; a node_modules is read only where
 *     no npm lockfile sits beside it (the lockfile already lists that tree).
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
const zlib = require("zlib");

// ── Bounds ─────────────────────────────────────────────────────────────────
const DEFAULT_MAX_DEPS = 5000;      // total parsed dependencies (then truncate)
const DEFAULT_MAX_FILES = 4000;     // lockfiles parsed
const DEFAULT_MAX_DIRS = 200000;    // directories visited
const DEFAULT_MAX_DEPTH = 12;       // directory recursion depth from each root
const DEFAULT_TIME_BUDGET_MS = 20000;
const MAX_FILE_BYTES = 16 * 1024 * 1024; // skip individual lockfiles bigger than this

// Directory names never descended into: transitive-copy trees (already listed
// in the lockfile), VCS metadata, test-runner environments, and package-manager
// caches. node_modules is the exception where no npm lockfile sits beside it,
// and virtualenvs and site-packages are read, not pruned ("Installed trees").
const SKIP_DIRS = new Set([
  "node_modules", "vendor", "bower_components",
  ".git", ".hg", ".svn",
  ".tox", ".nox", "__pycache__",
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
 *                   in its lockfile while the rexml installed is 3.3.9);
 *   <conda>/pkgs    conda's package cache (miniconda3/pkgs, ~/.conda/pkgs):
 *                   every build it downloaded, extracted with its site-packages
 *                   — installed in no environment.
 */
function isCacheTree(parentName, name) {
  return (parentName === "pkg" && name === "mod") || parentName === "gems"
    || (name === "pkgs" && /conda|mamba|miniforge/i.test(parentName));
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

// ── Installed trees: what is installed is what runs ─────────────────────────
//
// A lockfile records what an app was resolved against, and much deployed code
// has none: an app pip-installed into a virtualenv from unpinned requirements
// (or none), packages pip-installed system-wide or per user, global npm
// packages, a Node app shipped with node_modules and no lockfile. For those
// the walk reads what the installer wrote beside what it installed:
//
//   PyPI  every site-packages / dist-packages directory the walk reaches — a
//         virtualenv (pyvenv.cfg), pipx, pipenv, conda, pyenv, ~/.local, and
//         the system pip locations in the default roots: each *.dist-info's
//         METADATA, a legacy *.egg-info's PKG-INFO or an *.egg-info file. Its
//         Name: and Version: headers are authoritative, the entry's own name
//         only the fallback; names in PEP 503 canonical form.
//         NEVER a site directory under /usr/lib, /usr/lib64, /usr/share or
//         /System: dpkg, rpm and Apple own those, and the OS-package scan
//         already matches them against the distribution's own advisories —
//         read again, every distro Python package would be reported twice.
//   npm   node_modules/<pkg>/package.json and node_modules/@scope/<pkg>/
//         package.json, nested node_modules too (a transitive copy is code that
//         runs) — where NO npm lockfile sits beside the node_modules: an app
//         shipped without one, a global prefix. Beside a lockfile the lockfile
//         stays the source and node_modules is not read: npm ci installs
//         exactly it, pnpm's node_modules is a farm of symlinks, and reading
//         every locked project twice would double the walk on the hosts with
//         the most of them (a walk past its budget resolves nothing).
//
// One project, two sources. Where a virtualenv sits in the directory that
// holds a lockfile (app/.venv beside app/requirements.txt) and both name a
// package at different versions, only the installed version is reported — it
// is what runs, whichever of the two is older. A package the lockfile pins
// that the tree does not hold is still reported; one at the same version in
// both is reported once.
//
// Symlinks are never followed (npm link, workspaces, pnpm), so a reader cannot
// loop or leave the tree. Every tree read is recorded in `lockfiles` beside the
// lockfiles, as evidence for its ecosystem: a deleted virtualenv is a removed
// app (removedEcosystems), while one still on disk with a package uninstalled
// lists the rest, so the server resolves just that one.

const PY_SITE_DIRS = new Set(["site-packages", "dist-packages"]);
const NPM_LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"];
const PY_HEADER_BYTES = 64 * 1024;      // METADATA's headers come first; the long description after them is not read
const MAX_MANIFEST_BYTES = 1024 * 1024; // a package.json larger than this is not read

/** A site directory the OS package manager owns: Debian's /usr/lib/python3/dist-packages, Fedora's /usr/lib64/python3.12/site-packages. */
function isOsOwnedSiteDir(dir) {
  return /^\/(usr\/(lib|lib64|share)|System)\//.test(String(dir).replace(/\\/g, "/"));
}

/** Name and Version from the header block of a METADATA or PKG-INFO file (it ends at the first blank line). */
function parsePythonMetadata(text) {
  const out = { name: null, version: null };
  for (const line of String(text).split(/\r?\n/)) {
    if (line.trim() === "") break;
    const m = line.match(/^(name|version):[ \t]*(\S.*?)\s*$/i);
    if (m && out[m[1].toLowerCase()] === null) out[m[1].toLowerCase()] = m[2];
    if (out.name !== null && out.version !== null) break;
  }
  return out;
}

/** {name, version} from "<name>-<version>.dist-info" or "<name>-<version>[-pyX.Y].egg-info" — the fallback when the metadata cannot be read. */
function pythonDistFromEntryName(entry) {
  const stem = String(entry).replace(/\.(dist|egg)-info$/i, "").replace(/-py\d[\d.]*(-.*)?$/i, "");
  const at = stem.lastIndexOf("-");
  return at > 0 ? { name: stem.slice(0, at), version: stem.slice(at + 1) } : { name: stem, version: null };
}

// Opening a FIFO for reading blocks until a writer appears — a plain
// openSync(file, "r") on a METADATA that is a named pipe held the agent past
// every time budget (the budget is only checked between files). So every file
// the walk reads is opened non-blocking and without following a symlink, and
// read only when fstat says the descriptor IS a regular file.
const SAFE_OPEN_FLAGS = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);

/** Run fn(fd, stat) on `file` when it is a regular file; throws (code ENOTREG) when it is anything else. Never blocks on a FIFO or device. */
function withRegularFile(file, fn) {
  const fd = fs.openSync(file, SAFE_OPEN_FLAGS);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw Object.assign(new Error(`not a regular file: ${file}`), { code: "ENOTREG" });
    return fn(fd, st);
  } finally { fs.closeSync(fd); }
}

/** At most `max` bytes from the start of a regular file. */
function readHead(file, max) {
  return withRegularFile(file, (fd) => {
    const buf = Buffer.allocUnsafe(max);
    return buf.toString("utf8", 0, fs.readSync(fd, buf, 0, max, 0));
  });
}

/** A whole regular file of at most `max` bytes, as UTF-8; throws (code EFBIG) past it. */
function readRegularFile(file, max) {
  return withRegularFile(file, (fd, st) => {
    if (st.size > max) throw Object.assign(new Error(`${st.size} bytes (the limit is ${max})`), { code: "EFBIG" });
    const buf = Buffer.allocUnsafe(st.size);
    let got = 0;
    while (got < st.size) {
      const n = fs.readSync(fd, buf, got, st.size - got, got);
      if (n === 0) break;
      got += n;
    }
    return buf.toString("utf8", 0, got);
  });
}

/** A package.json's {name, version}, or null: not a plain file (a symlink is not followed), too large, or no name and version. */
function readPackageManifest(file) {
  try {
    const j = JSON.parse(readRegularFile(file, MAX_MANIFEST_BYTES));
    return j && typeof j.name === "string" && j.name && typeof j.version === "string" ? { name: j.name, version: j.version } : null;
  } catch { return null; }
}

/** The project a virtualenv's site directory belongs to — the directory holding the venv (marked by pyvenv.cfg) — or null. */
function venvProject(siteDir) {
  const up2 = path.dirname(path.dirname(siteDir));   // <venv>\Lib\site-packages (Windows)
  const up3 = path.dirname(up2);                      // <venv>/lib/python3.X/site-packages
  for (const venv of [up2, up3]) if (fs.existsSync(path.join(venv, "pyvenv.cfg"))) return path.dirname(venv);
  return null;
}

/** Every distribution installed in one site-packages / dist-packages directory. */
function readSitePackages(dir, io, project) {
  for (const e of io.readdir(dir) || []) {
    if (io.stop()) return;
    const dist = /\.dist-info$/i.test(e.name), egg = /\.egg-info$/i.test(e.name);
    if (!(dist && e.isDirectory()) && !(egg && (e.isDirectory() || e.isFile()))) continue;
    const meta = e.isFile() ? path.join(dir, e.name) : path.join(dir, e.name, dist ? "METADATA" : "PKG-INFO");
    let found = { name: null, version: null };
    try { found = parsePythonMetadata(readHead(meta, PY_HEADER_BYTES)); } catch { /* unreadable: the entry's name below */ }
    const fallback = pythonDistFromEntryName(e.name);
    io.add({ name: normalizePyPI(found.name || fallback.name), version: found.version || fallback.version, ecosystem: "PyPI" }, project);
  }
}

/** Every package in a node_modules tree — <pkg> and @scope/<pkg>, and each one's own node_modules, nested up to `maxNesting` levels. */
function readNodeModules(top, io, project, maxNesting) {
  const stack = [{ dir: top, nesting: 0 }];
  while (stack.length) {
    if (io.stop()) return;
    const { dir, nesting } = stack.pop();
    const pkgs = [];
    for (const e of io.readdir(dir) || []) {
      // .bin, .cache, .pnpm, .package-lock.json; a symlink is not a directory here (npm link, workspaces).
      if (!e.isDirectory() || e.name.startsWith(".")) continue;
      if (!e.name.startsWith("@")) { pkgs.push(path.join(dir, e.name)); continue; }
      for (const s of io.readdir(path.join(dir, e.name)) || []) {
        if (s.isDirectory() && !s.name.startsWith(".")) pkgs.push(path.join(dir, e.name, s.name));
      }
    }
    for (const pkg of pkgs) {
      if (io.stop()) return;
      const manifest = readPackageManifest(path.join(pkg, "package.json"));
      if (manifest) io.add({ name: manifest.name, version: manifest.version, ecosystem: "npm" }, project);
      let nested = null;
      try { nested = fs.lstatSync(path.join(pkg, "node_modules")); } catch { /* none */ }
      if (!nested || !nested.isDirectory()) continue;
      if (nesting >= maxNesting) { io.cut(`dependency walk stopped: node_modules nested deeper than ${maxNesting} levels under ${top}`); return; }
      stack.push({ dir: path.join(pkg, "node_modules"), nesting: nesting + 1 });
    }
  }
}

/**
 * The walk's hook: when `dir` is an installed tree, read it and return true,
 * so the walk does not also descend into it as an ordinary directory.
 */
function visitInstalledTree(dir, io) {
  const base = path.basename(dir);
  if (PY_SITE_DIRS.has(base)) {
    if (isOsOwnedSiteDir(dir)) return true; // dpkg's / rpm's: the OS-package scan has them
    io.evidence(dir, "PyPI");
    readSitePackages(dir, io, venvProject(dir));
    return true;
  }
  if (base === "node_modules") {
    io.evidence(dir, "npm");
    readNodeModules(dir, io, path.dirname(dir), io.maxNesting);
    return true;
  }
  return false;
}

/** Whether the walk enters a directory it otherwise prunes, to read it as an installed tree: a node_modules with no npm lockfile beside it. */
function readsInstalledTree(name, siblingFiles) {
  return name === "node_modules" && !NPM_LOCKFILES.some((f) => siblingFiles.has(f));
}

/** Roots with a `*` in a path segment (python3*), as the directories that match; any other root as given. */
function expandRoots(roots, platform) {
  const sep = platform === "win32" ? "\\" : "/";
  const out = [];
  for (const root of roots) {
    if (!root.includes("*")) { out.push(root); continue; }
    const parts = root.split(/[\\/]/);
    let bases = [parts[0]];
    for (const part of parts.slice(1)) {
      if (!part.includes("*")) { bases = bases.map((b) => b + sep + part); continue; }
      const re = new RegExp(`^${part.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`, platform === "win32" ? "i" : "");
      const next = [];
      for (const b of bases) {
        let entries = [];
        try { entries = fs.readdirSync(/^[A-Za-z]:$/.test(b) ? b + sep : (b || sep), { withFileTypes: true }); } catch { /* absent */ }
        for (const e of entries) if (e.isDirectory() && re.test(e.name)) next.push(b + sep + e.name);
      }
      bases = next.sort().slice(0, 64);
    }
    out.push(...bases);
  }
  return out;
}

// ── Java archives (.jar / .war / .ear) ──────────────────────────────────────
//
// A deployed Java application has no lockfile: it IS its archives — jars in
// /opt/app/lib, a .war in Tomcat's webapps/, a Spring Boot fat jar. Maven
// writes each artifact's coordinates INTO the archive it builds, as
// META-INF/maven/<groupId>/<artifactId>/pom.properties; a war, an ear or a fat
// jar carries its libraries as nested archives (WEB-INF/lib, lib/,
// BOOT-INF/lib), and a shaded jar keeps the pom.properties of every library
// folded into it. Each one is reported as the Maven dependency
// "groupId:artifactId" (OSV's Maven name) at its version.
//
// The reader is a small zip central-directory reader over positioned reads:
// the file's tail for the end-of-central-directory record, the central
// directory, then only the entries it needs (pom.properties and nested
// archives). A file is never read whole, nothing is extracted to disk and
// nothing is executed (no java, jar or mvn). A nested archive STORED in its
// parent — Spring Boot requires that — is read in place through the parent;
// one DEFLATED in it is inflated into memory, bounded. Bounds per archive:
// entries, central-directory size, an entry's inflated size and its
// compression ratio (a zip bomb is refused before it is inflated, and every
// inflate is capped at the size its header declares), nesting depth. Per walk:
// archives opened and bytes inflated, beyond the walk's own budgets. A zip64,
// spanned, encrypted, damaged or otherwise unreadable archive is skipped with a
// warning, never thrown.
//
// IDENTIFICATION IS pom.properties ONLY. A jar without one is counted
// (stats.archivesUnidentified) and reported as nothing. Its file name gives an
// artifactId and a version but no groupId, and a groupId guessed from a name
// is how a scanner files one project's advisories against another's artifact.
// MANIFEST.MF does not state Maven coordinates either. In the 19 jars without
// pom.properties in Apache's own struts2-showcase-2.5.26.war: Spring's say
// only "Implementation-Title: spring-core" and a version (no groupId at all);
// Implementation-Vendor-Id is "org.apache" in commons-chain and velocity,
// neither of which is its groupId; velocity and velocity-tools carry the same
// Implementation-Title; ASM's Bundle-SymbolicName is org.objectweb.asm while
// its groupId is org.ow2.asm; and dom4j-1.1.jar's manifest says version 1.2.
// No manifest rule is unambiguous, so none is used. The cost is stated in
// agent/README.md: a library built without Maven's descriptor (Spring
// Framework's own jars among them) is not identified.
//
// Not opened: archives in a package manager's own directories — a
// distribution's (/usr/share/java and friends: those jars belong to dpkg/rpm
// packages that the OS-package scan matches against the distribution's own
// advisories, so reading them again reports each CVE twice) and Homebrew's
// Cellar and Caskroom (the inventory reports each formula's keg, and a cask's
// application from /Applications; a formula's fix is its own upgrade) — and
// archives in Java download caches (.m2, .gradle, .ivy2, .sbt, .coursier:
// every version a build ever fetched, none of them deployed). A symlinked jar
// is not followed, as no symlink is anywhere in the walk.

const ARCHIVE_RE = /\.(?:jar|war|ear)$/i;
const POM_PROPERTIES_RE = /^META-INF\/maven\/([^/]+)\/([^/]+)\/pom\.properties$/;
const MAVEN_ID_RE = /^[A-Za-z0-9_.-]+$/;

const ARCHIVE_LIMITS = {
  maxArchives: 20000,                     // archives opened per walk, nested ones included (then truncate)
  maxInflateBytes: 1024 * 1024 * 1024,    // bytes inflated per walk (then truncate)
  maxEntries: 65535,                      // central-directory entries in one archive
  maxCentralDirBytes: 16 * 1024 * 1024,   // one archive's central directory
  maxNestedBytes: 64 * 1024 * 1024,       // a deflated nested archive, inflated into memory
  maxPomBytes: 64 * 1024,                 // one pom.properties
  maxRatio: 100,                          // inflated:compressed, for an entry over ratioFloor
  ratioFloor: 1024 * 1024,
  maxDepth: 3,                            // ear → war → jar → jar
  maxWarnings: 100,
};

// Archives here belong to a package manager, whose packages are reported and
// matched elsewhere. Absolute POSIX paths; a Windows path never matches.
const PACKAGE_MANAGED_JAR_DIRS = [
  "/usr/share/java", "/usr/lib/java", "/usr/share/maven-repo", "/usr/lib/jvm",
  "/opt/homebrew/Cellar", "/opt/homebrew/Caskroom", "/usr/local/Cellar", "/usr/local/Caskroom",
  "/home/linuxbrew/.linuxbrew/Cellar", "/home/linuxbrew/.linuxbrew/Caskroom",
];
const JAVA_CACHE_DIRS = new Set([".m2", ".gradle", ".ivy2", ".sbt", ".coursier"]);

/** Whether archives in `dir` are an application's to read (not a package manager's or a download cache's). */
function archivesReadableIn(dir, managedDirs = PACKAGE_MANAGED_JAR_DIRS) {
  const posix = String(dir).replace(/\\/g, "/");
  if (managedDirs.some((m) => posix === m || posix.startsWith(`${m}/`))) return false;
  return !posix.split("/").some((c) => JAVA_CACHE_DIRS.has(c));
}

/**
 * Where a packaged servlet container keeps its deployed applications, beyond
 * the default roots. Debian/Ubuntu and Red Hat put Tomcat's CATALINA_BASE in
 * /var/lib/tomcat<N> (/var/lib/tomcats/<instance> for Red Hat's instances):
 * webapps/, and lib/ for the jars an admin shares between apps. Debian's jetty
 * packages likewise use /var/lib/jetty<N>. Tomcat's Windows installer defaults
 * to C:\Program Files\Apache Software Foundation\Tomcat <N>. NOT
 * /usr/share/tomcat*: the distribution keeps Tomcat itself there (lib/ links
 * into /usr/share/java) and its webapps/ is a symlink into /var/lib.
 * Tarball installs (/opt/tomcat, /opt/<app>/lib, /srv) are already roots.
 */
function javaServerRoots(platform, listDir) {
  if (platform === "win32") return ["C:\\Program Files\\Apache Software Foundation"];
  if (platform === "darwin") return [];
  let names;
  try { names = listDir("/var/lib") || []; } catch { names = []; }
  return names.filter((n) => /^(?:tomcat\d*|tomcats|jetty\d*)$/.test(n)).sort().map((n) => `/var/lib/${n}`);
}

/** A pom.properties → {name: "groupId:artifactId", version, ecosystem: "Maven"}, or null. */
function parsePomProperties(text, entryName) {
  const props = Object.create(null);
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line[0] === "#" || line[0] === "!") continue;
    const m = line.match(/^([^=:\s]+)\s*[=:\s]\s*(.*)$/);
    if (m) props[m[1]] = m[2].trim().replace(/\\(.)/g, "$1"); // java.util.Properties: the last one wins
  }
  // The directory names are the build's own record too; the file's values win.
  const seg = POM_PROPERTIES_RE.exec(String(entryName || ""));
  const groupId = props.groupId || (seg ? seg[1] : "");
  const artifactId = props.artifactId || (seg ? seg[2] : "");
  const version = props.version || "";
  if (!MAVEN_ID_RE.test(groupId) || !MAVEN_ID_RE.test(artifactId) || groupId.length + artifactId.length > 250) return null;
  if (!isPlainVersion(version) || version.length > 100) return null;
  return { name: `${groupId}:${artifactId}`, version, ecosystem: "Maven" };
}

class ArchiveSkip extends Error {}
const refuse = (why) => { throw new ArchiveSkip(why); };

// A byte source: an open file (positioned reads), an inflated buffer, or a
// stored entry read in place through its parent.
function fileSource(fd, size) {
  return {
    size,
    read(offset, length) {
      if (offset < 0 || length < 0 || offset + length > size) refuse("a read past the end of the file");
      const buf = Buffer.alloc(length);
      let got = 0;
      while (got < length) {
        const n = fs.readSync(fd, buf, got, length - got, offset + got);
        if (n <= 0) break;
        got += n;
      }
      if (got !== length) refuse("the file is shorter than it says");
      return buf;
    },
  };
}
function bufferSource(buf) {
  return {
    size: buf.length,
    read(offset, length) {
      if (offset < 0 || length < 0 || offset + length > buf.length) refuse("a read past the end of the archive");
      return buf.subarray(offset, offset + length);
    },
  };
}
function sliceSource(parent, base, size) {
  return {
    size,
    read(offset, length) {
      if (offset < 0 || length < 0 || offset + length > size) refuse("a read past the end of the archive");
      return parent.read(base + offset, length);
    },
  };
}

/**
 * The entries of a zip archive that `want(name)` selects, from its central
 * directory. Throws ArchiveSkip for anything it will not read: no EOCD record,
 * zip64, spanned, too many entries, a central directory too large or damaged.
 * `shift` is the number of bytes in front of the archive proper (a launch
 * script, a self-extractor stub), computed as Java's own reader does.
 */
function readZipDirectory(src, limits, want) {
  const size = src.size;
  if (size < 22) refuse("too small to be a zip archive");
  const tailLen = Math.min(size, 22 + 0xffff);
  const tail = src.read(size - tailLen, tailLen);
  let eocd = -1;
  for (let i = tailLen - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === 0x06054b50 && i + 22 + tail.readUInt16LE(i + 20) === tailLen) { eocd = i; break; }
  }
  if (eocd < 0) refuse("not a zip archive (no end-of-central-directory record)");
  const eocdPos = size - tailLen + eocd;
  const disk = tail.readUInt16LE(eocd + 4), cdDisk = tail.readUInt16LE(eocd + 6);
  const onDisk = tail.readUInt16LE(eocd + 8), total = tail.readUInt16LE(eocd + 10);
  const cdSize = tail.readUInt32LE(eocd + 12), cdOffset = tail.readUInt32LE(eocd + 16);
  const locator = eocdPos >= 20 && (eocd >= 20 ? tail.readUInt32LE(eocd - 20) : src.read(eocdPos - 20, 4).readUInt32LE(0)) === 0x07064b50;
  if (locator || total === 0xffff || onDisk === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) refuse("a zip64 archive (not read)");
  if (disk !== 0 || cdDisk !== 0 || onDisk !== total) refuse("a spanned (multi-disk) archive");
  if (total > limits.maxEntries) refuse(`${total} entries (the limit is ${limits.maxEntries})`);
  if (cdSize > limits.maxCentralDirBytes) refuse(`a ${cdSize}-byte central directory (the limit is ${limits.maxCentralDirBytes})`);
  const cdStart = eocdPos - cdSize;
  const shift = cdStart - cdOffset;
  if (cdStart < 0 || shift < 0) refuse("a damaged central directory (out of bounds)");
  const cd = src.read(cdStart, cdSize);
  const entries = [];
  let p = 0;
  for (let i = 0; i < total; i++) {
    if (p + 46 > cd.length || cd.readUInt32LE(p) !== 0x02014b50) refuse("a damaged central directory");
    const flags = cd.readUInt16LE(p + 8), method = cd.readUInt16LE(p + 10);
    const csize = cd.readUInt32LE(p + 20), usize = cd.readUInt32LE(p + 24);
    const nameLen = cd.readUInt16LE(p + 28), next = p + 46 + nameLen + cd.readUInt16LE(p + 30) + cd.readUInt16LE(p + 32);
    if (next > cd.length) refuse("a damaged central directory");
    const name = cd.toString(flags & 0x800 ? "utf8" : "latin1", p + 46, p + 46 + nameLen);
    if (want(name)) {
      const lho = cd.readUInt32LE(p + 42);
      entries.push({ name, flags, method, csize, usize, lho, zip64: csize === 0xffffffff || usize === 0xffffffff || lho === 0xffffffff });
    }
    p = next;
  }
  return { entries, shift };
}

/** Where an entry's data starts in its archive, after the checks every entry must pass. */
function entryDataStart(src, zip, e) {
  if (e.zip64) refuse("a zip64 entry");
  if (e.flags & 0x41) refuse("encrypted");
  if (e.method !== 0 && e.method !== 8) refuse(`compression method ${e.method}`);
  const at = e.lho + zip.shift;
  const lh = src.read(at, 30);
  if (lh.readUInt32LE(0) !== 0x04034b50) refuse("no local header where the directory says");
  const start = at + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
  if (start + e.csize > src.size) refuse("data past the end of the archive");
  return start;
}

/** An entry's bytes, at most `max` of them, deflate bounded by its declared size and ratio. */
function inflateEntry(src, zip, e, max, limits) {
  const start = entryDataStart(src, zip, e);
  if (e.usize > max) refuse(`${e.usize} bytes inflated (the limit is ${max})`);
  if (e.method === 0) {
    if (e.csize !== e.usize) refuse("stored, but its two sizes disagree");
    return src.read(start, e.csize);
  }
  // Deflate never needs much more than the bytes it inflates to (its worst case
  // is a few bytes per stored block). An entry that declares more would have
  // the walk read that many compressed bytes into memory before any other limit
  // applied — a "pom.properties" of 64 bytes carrying a gigabyte — so it is
  // refused unread.
  if (e.csize > e.usize + (e.usize >>> 10) + 64) refuse(`${e.csize} compressed bytes declared for ${e.usize} inflated — not read`);
  if (e.usize > limits.ratioFloor && e.usize > e.csize * limits.maxRatio) {
    refuse(`a compression ratio over ${limits.maxRatio}:1 (${e.csize} bytes declared to inflate to ${e.usize}) — not inflated`);
  }
  let out;
  try {
    out = zlib.inflateRawSync(src.read(start, e.csize), { maxOutputLength: Math.max(1, e.usize) });
  } catch (err) {
    refuse(err && err.code === "ERR_BUFFER_TOO_LARGE" ? `it inflates past its declared ${e.usize} bytes — stopped there` : "damaged deflate data");
  }
  if (out.length !== e.usize) refuse(`inflated to ${out.length} bytes, its header says ${e.usize}`);
  return out;
}

/**
 * The Java-archive half of a walk. `ctx`: { addDep, full(), stopped(why),
 * outOfTime(), warnings, stats, record(path), limits, managedDirs }. Sets
 * stats.archivesRead / archivesUnidentified / archivesSkipped /
 * archivesNotOpened. Never throws.
 */
function createArchiveScanner(ctx) {
  const L = ctx.limits;
  const stats = ctx.stats;
  stats.archivesRead = 0; stats.archivesUnidentified = 0; stats.archivesSkipped = 0; stats.archivesNotOpened = 0;
  let opened = 0, inflated = 0, warned = 0;
  const warn = (msg) => {
    if (warned < L.maxWarnings) ctx.warnings.push(msg);
    else if (warned === L.maxWarnings) ctx.warnings.push(`further Java-archive warnings not listed (limit ${L.maxWarnings})`);
    warned++;
  };
  const reason = (err) => (err instanceof ArchiveSkip ? err.message : (err && err.code) || (err && err.message) || String(err));
  const want = (name) => POM_PROPERTIES_RE.test(name) || ARCHIVE_RE.test(name);

  // Every stop marks the walk truncated (ctx.stopped), so the server resolves nothing from it.
  const canGoOn = () => {
    if (ctx.outOfTime()) { ctx.stopped("dependency walk hit time budget"); return false; }
    if (ctx.full()) return false;
    if (opened >= L.maxArchives) { ctx.stopped(`dependency walk stopped at ${L.maxArchives} Java archives`); return false; }
    return true;
  };
  // Bytes about to be inflated, against the per-walk budget (declared sizes, checked before inflating).
  const spend = (n) => {
    if (inflated + n > L.maxInflateBytes) { ctx.stopped(`dependency walk stopped at ${L.maxInflateBytes} bytes inflated from Java archives`); return false; }
    inflated += n;
    return true;
  };

  // An archive (or a pom.properties inside one) that could not be read may
  // hold coordinates this walk never saw: Maven is not complete, so the server
  // resolves none of its Maven findings off this walk (dependencyScan.incomplete).
  const skipped = (msg) => {
    stats.archivesSkipped++;
    ctx.incomplete("Maven", msg);
    warn(msg);
  };

  // One archive, from an open source; its nested archives below it.
  const scan = (src, label, depth) => {
    if (!canGoOn()) return false;
    opened++;
    let zip;
    try { zip = readZipDirectory(src, L, want); } catch (err) {
      skipped(`skipped Java archive ${label}: ${reason(err)}`);
      return true;
    }
    stats.archivesRead++;
    const poms = zip.entries.filter((e) => POM_PROPERTIES_RE.test(e.name));
    const nested = zip.entries.filter((e) => ARCHIVE_RE.test(e.name));
    let own = 0;
    for (const e of poms) {
      // A crafted archive can list thousands of entries over the same bytes:
      // each one is on the clock and the inflate budget.
      if (!canGoOn()) return false;
      if (!spend(Math.min(e.usize, L.maxPomBytes))) return false;
      let dep;
      try { dep = parsePomProperties(inflateEntry(src, zip, e, L.maxPomBytes, L).toString("utf8"), e.name); } catch (err) {
        ctx.incomplete("Maven", `skipped ${label}!/${e.name}`);
        warn(`skipped ${label}!/${e.name}: ${reason(err)}`);
        continue;
      }
      if (dep) { own++; ctx.addDep(dep); }
    }
    if (own === 0 && nested.length === 0) {
      stats.archivesUnidentified++;
      warn(`not identified (no META-INF/maven/*/*/pom.properties; nothing reported): ${label}`);
    }
    for (const e of nested) {
      if (!canGoOn()) return false;
      const child = `${label}!/${e.name}`;
      if (depth >= L.maxDepth) { skipped(`skipped Java archive ${child}: nested more than ${L.maxDepth} archives deep`); continue; }
      let childSrc;
      try {
        if (e.method === 0) {
          const start = entryDataStart(src, zip, e);
          if (e.csize !== e.usize) refuse("stored, but its two sizes disagree");
          childSrc = sliceSource(src, start, e.csize); // read in place, never copied
        } else {
          if (!spend(e.usize)) return false;
          childSrc = bufferSource(inflateEntry(src, zip, e, L.maxNestedBytes, L));
        }
      } catch (err) {
        skipped(`skipped Java archive ${child}: ${reason(err)}`);
        continue;
      }
      if (!scan(childSrc, child, depth + 1)) return false;
    }
    return true;
  };

  // One archive on disk. Recorded as Maven evidence for removedEcosystems()
  // whether or not it can be read: an archive still on disk is not a removed app.
  const scanFile = (filePath) => {
    ctx.record(filePath);
    if (!canGoOn()) return false;
    let fd = null;
    try {
      fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
      const st = fs.fstatSync(fd);
      if (!st.isFile()) return true;
      return scan(fileSource(fd, st.size), filePath, 0);
    } catch (err) {
      skipped(`skipped Java archive ${filePath}: ${reason(err)}`);
      return true;
    } finally {
      if (fd !== null) { try { fs.closeSync(fd); } catch { /* already closed */ } }
    }
  };

  return {
    /** The archives among one directory's regular files. */
    scanDir(dir, fileNames) {
      try {
        let readable = null;
        for (const name of fileNames) {
          if (!ARCHIVE_RE.test(name)) continue;
          if (readable === null) {
            readable = archivesReadableIn(dir, ctx.managedDirs);
            if (!readable) warn(`Java archives in ${dir} not opened: a package manager's directory or a download cache`);
          }
          if (!readable) { stats.archivesNotOpened++; continue; }
          if (!scanFile(path.join(dir, name))) return;
        }
      } catch (err) {
        ctx.incomplete("Maven", `Java archives in ${dir} not read`);
        warn(`Java archives in ${dir} not read: ${reason(err)}`);
      }
    },
  };
}

// ── Default roots per platform ──────────────────────────────────────────────
// Beside the app roots, where installers put packages outside any app:
// system-wide pip and global npm. Per-user ones are under /home, /Users and
// C:\Users, which the walk already covers (~/.local, ~/.nvm, AppData\Roaming\npm,
// AppData\Local\Programs\Python); /opt covers Homebrew on Apple silicon.
const INSTALLED_ROOTS = {
  linux: ["/usr/local/lib/python3*/dist-packages", "/usr/local/lib/python3*/site-packages", "/usr/local/lib64/python3*/site-packages",
    "/usr/local/lib/node_modules", "/usr/lib/node_modules", "/root/.local", "/root/.nvm/versions/node/*/lib/node_modules"],
  darwin: ["/usr/local/lib/python3*/site-packages", "/usr/local/lib/node_modules",
    "/Library/Frameworks/Python.framework/Versions/*/lib/python3*/site-packages", "/Library/Python/*/site-packages"],
  win32: ["C:\\Program Files\\Python3*\\Lib\\site-packages", "C:\\Python3*\\Lib\\site-packages", "C:\\Program Files\\nodejs\\node_modules"],
};

function safeListDir(dir) {
  try { return fs.readdirSync(dir); } catch { return []; }
}

function defaultRoots(platform, listDir = safeListDir) {
  if (platform === "win32") return ["C:\\inetpub\\wwwroot", "C:\\Apps", "C:\\Users", ...javaServerRoots(platform, listDir), ...INSTALLED_ROOTS.win32];
  if (platform === "darwin") return ["/Users", "/opt", "/srv", "/Library/WebServer", ...INSTALLED_ROOTS.darwin];
  return ["/var/www", "/opt", "/srv", "/home", ...javaServerRoots(platform, listDir), ...INSTALLED_ROOTS.linux];
}

// ── Walk + collect ──────────────────────────────────────────────────────────
/**
 * Collect application dependencies from lockfiles, installed trees and Java archives under `roots`.
 *
 * opts: { roots?, platform?, maxDeps?, maxFiles?, maxDirs?, maxDepth?,
 *         timeBudgetMs?, now?, archiveLimits?, managedJarDirs? }
 *         (now(), archiveLimits and managedJarDirs injectable for tests)
 * Returns: { dependencies, truncated, incompleteEcosystems, stats, warnings, lockfiles } — never throws.
 * `truncated`: the walk stopped before reaching everything under its roots
 * (a budget, or the depth bound with directories left below it) — nothing on
 * the host may be read as removed. `incompleteEcosystems`: ecosystems with a
 * lockfile, Java archive or pom.properties the walk reached but could not read —
 * their part of the list is partial even when the walk finished.
 * `lockfiles` is every lockfile and Java archive the walk passed and every
 * installed tree it read (a site-packages or node_modules directory), [{path, ecosystem}].
 */
function collectDependencies(opts = {}) {
  const platform = opts.platform || process.platform;
  const roots = expandRoots((Array.isArray(opts.roots) && opts.roots.length ? opts.roots : defaultRoots(platform))
    .filter((r) => typeof r === "string" && r.trim()), platform);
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
  const stats = { roots: roots.slice(), dirsScanned: 0, filesParsed: 0, pomSkipped: 0, installedTrees: 0, installedPackages: 0, pinsSuperseded: 0, durationMs: 0 };
  let truncated = false;
  // Ecosystems this walk could not read in full — a lockfile, Java archive or
  // pom.properties it passed but could not parse. The walk as a whole may
  // still be finished (truncated:false); what it lists for these ecosystems is
  // only part of what is on disk, so the server must not resolve their
  // findings from it (dependencyScan.incomplete; AGT-01).
  const incompleteEcosystems = new Map(); // ecosystem -> first reason
  const incomplete = (ecosystem, why) => {
    if (ecosystem && !incompleteEcosystems.has(ecosystem)) incompleteEcosystems.set(ecosystem, why);
  };

  const outOfTime = () => (now() - started) > timeBudgetMs;

  // Where each dependency was listed, for "one project, two sources": the
  // directories of the lockfiles that pinned it, and whether anything else did.
  const sources = new Map();         // dedup key -> { pinnedIn: Set<dir>, elsewhere }
  const installedIn = new Set();     // ecosystem|name|project an installed tree in that project holds
  const noteSource = (key, d, from) => {
    let s = sources.get(key);
    if (!s) sources.set(key, (s = { pinnedIn: new Set(), elsewhere: false }));
    if (from && from.lockfileDir) s.pinnedIn.add(from.lockfileDir); else s.elsewhere = true;
    if (from && from.installedIn) installedIn.add(`${d.ecosystem}|${d.name}|${from.installedIn}`);
  };

  const addDep = (d, from) => {
    if (!d || typeof d.name !== "string" || !d.name || !isPlainVersion(d.version)) return;
    const key = `${d.ecosystem}|${d.name}|${d.version}`;
    if (seen.has(key)) { noteSource(key, d, from); return; }
    if (dependencies.length >= maxDeps) { truncated = true; return; }
    seen.add(key);
    noteSource(key, d, from);
    dependencies.push({ name: d.name, version: d.version, ecosystem: d.ecosystem });
  };

  const parseFile = (filePath, parser) => {
    if (stats.filesParsed >= maxFiles) { truncated = true; if (!warnings.includes(`dependency walk stopped at ${maxFiles} lockfiles`)) warnings.push(`dependency walk stopped at ${maxFiles} lockfiles`); return; }
    const ecosystem = LOCKFILE_ECOSYSTEM[path.basename(filePath)];
    try {
      let text;
      try { text = readRegularFile(filePath, MAX_FILE_BYTES); } catch (e) {
        if (e && e.code === "ENOTREG") return; // a FIFO, device or symlink named like a lockfile: not one
        if (e && e.code === "EFBIG") {
          incomplete(ecosystem, `oversized lockfile ${filePath}`);
          warnings.push(`skipped oversized lockfile ${filePath} (${e.message})`);
          return;
        }
        throw e;
      }
      const parsed = parser(text) || [];
      stats.filesParsed++;
      for (const d of parsed) {
        addDep(d, { lockfileDir: path.dirname(filePath) });
        if (dependencies.length >= maxDeps) { truncated = true; break; }
      }
    } catch (e) {
      incomplete(ecosystem, `unreadable/malformed lockfile ${filePath}`);
      warnings.push(`skipped unreadable/malformed lockfile ${filePath}: ${e && e.message ? e.message : String(e)}`);
    }
  };

  // A walk that stops early lists only part of the host, and says why once —
  // the server must not read what it never reached as removed.
  const stopped = (why) => {
    truncated = true;
    if (!warnings.includes(why)) warnings.push(why);
  };

  // What the installed-tree readers share with the walk: its directory count
  // and budgets, its dependency list, and its evidence ("Installed trees").
  const io = {
    maxNesting: maxDepth,
    readdir: (dir) => {
      if (stats.dirsScanned >= maxDirs) { stopped(`dependency walk stopped at ${maxDirs} directories`); return null; }
      try { const entries = fs.readdirSync(dir, { withFileTypes: true }); stats.dirsScanned++; return entries; } catch { return null; }
    },
    stop: () => {
      if (outOfTime()) { stopped("dependency walk hit time budget"); return true; }
      if (dependencies.length >= maxDeps) { stopped(`dependency walk stopped at ${maxDeps} dependencies`); return true; }
      if (stats.dirsScanned >= maxDirs) { stopped(`dependency walk stopped at ${maxDirs} directories`); return true; }
      return false;
    },
    cut: stopped,
    add: (d, project) => { stats.installedPackages++; addDep(d, { installedIn: project }); },
    evidence: (dir, ecosystem) => { stats.installedTrees++; if (lockfiles.length < 5000) lockfiles.push({ path: dir, ecosystem }); },
  };
  // Java archives (.jar/.war/.ear) — see "Java archives" above.
  const archives = createArchiveScanner({
    addDep, stopped, incomplete, outOfTime, warnings, stats,
    full: () => {
      if (dependencies.length < maxDeps) return false;
      stopped(`dependency walk stopped at ${maxDeps} dependencies`);
      return true;
    },
    record: (p) => { if (lockfiles.length < 5000) lockfiles.push({ path: p, ecosystem: "Maven" }); },
    limits: { ...ARCHIVE_LIMITS, ...(opts.archiveLimits || {}) },
    managedDirs: Array.isArray(opts.managedJarDirs) ? opts.managedJarDirs : PACKAGE_MANAGED_JAR_DIRS,
  });

  let depthCut = false;
  const walk = (root) => {
    // Iterative DFS so a deep tree can't blow the call stack.
    const stack = [{ dir: root, depth: 0 }];
    while (stack.length) {
      if (outOfTime()) { stopped("dependency walk hit time budget"); return; }
      if (stats.dirsScanned >= maxDirs) { stopped(`dependency walk stopped at ${maxDirs} directories`); return; }
      if (dependencies.length >= maxDeps) { stopped(`dependency walk stopped at ${maxDeps} dependencies`); return; }
      const { dir, depth } = stack.pop();
      if (visitInstalledTree(dir, io)) continue; // site-packages / node_modules: read by their own reader ("Installed trees")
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
      archives.scanDir(dir, names);

      const here = path.basename(dir);
      for (const e of entries) {
        if (!e.isDirectory() || e.isSymbolicLink()) continue;
        if (SKIP_DIRS.has(e.name) && !readsInstalledTree(e.name, names)) continue;
        if (isCacheTree(here, e.name)) continue;
        // A directory the depth bound leaves unvisited may hold lockfiles of any
        // ecosystem: the walk is not finished, and says so (AGT-04) — a scan
        // boundary is not evidence that a dependency below it was removed.
        if (depth >= maxDepth) {
          if (!depthCut) stopped(`dependency walk stopped at depth ${maxDepth}; directories below it were not read (first: ${path.join(dir, e.name)})`);
          depthCut = true;
          truncated = true;
          break;
        }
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

  // One project, two sources: a lockfile's pin for a package the project's own
  // installed tree holds at another version is not what runs ("Installed trees").
  const reported = dependencies.filter((d) => {
    const s = sources.get(`${d.ecosystem}|${d.name}|${d.version}`);
    if (!s || s.elsewhere) return true;
    for (const dir of s.pinnedIn) if (!installedIn.has(`${d.ecosystem}|${d.name}|${dir}`)) return true;
    return false;
  });
  stats.pinsSuperseded = dependencies.length - reported.length;

  stats.durationMs = now() - started;
  return { dependencies: reported, truncated, incompleteEcosystems: [...incompleteEcosystems.keys()].sort(), stats, warnings, lockfiles };
}

module.exports = {
  collectDependencies,
  defaultRoots,
  removedEcosystems,
  readDepsState,
  writeDepsState,
  LOCKFILE_ECOSYSTEM,
  // Java archives
  ARCHIVE_LIMITS,
  PACKAGE_MANAGED_JAR_DIRS,
  archivesReadableIn,
  javaServerRoots,
  parsePomProperties,
  readZipDirectory,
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
  // installed trees
  parsePythonMetadata,
  pythonDistFromEntryName,
  isOsOwnedSiteDir,
  expandRoots,
  INSTALLED_ROOTS,
};
