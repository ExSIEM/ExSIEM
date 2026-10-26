/**
 * The production-advisory release policy, as pure functions.
 *
 * Used by tools/production-advisory-gate.mjs (the live audit, in CI) and by
 * tests/production-advisories-are-fixed-or-excepted.test.ts (the offline check
 * of both lockfiles), so the two cannot disagree about what a range, an expiry
 * or an exception means. The register they both read is
 * security/advisory-exceptions.json; its "about" block is the policy in prose.
 *
 * EVERYTHING HERE FAILS CLOSED. A range it cannot parse throws; an audit report
 * whose own totals do not match what was extracted from it is a problem, not an
 * empty result; a lockfile graph that cannot be walked end to end is a problem.
 * The failure this module exists to prevent is a gate that reads nothing and
 * says "clean".
 *
 * No dependencies: the live gate runs in a CI job that has not installed the
 * tree yet, and `semver` is not a direct dependency of this repository.
 *
 * #StumpIndustriesLLC;)
 */

export const SEVERITIES = ["info", "low", "moderate", "high", "critical"];
export const severityRank = (s) => {
  const i = SEVERITIES.indexOf(String(s).toLowerCase());
  if (i < 0) throw new Error(`unknown severity "${s}"`);
  return i;
};

const GHSA = /^GHSA(-[0-9a-z]{4}){3}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

// ── Versions and ranges ─────────────────────────────────────────────────────
/** "1.20.6" / "4.6.7-beta.1" → {core:[1,20,6], pre:null|"beta.1"}; anything else throws. */
export function parseVersion(v) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(String(v).trim());
  if (!m) throw new Error(`not a version: "${v}"`);
  return { core: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ?? null };
}

/** Semver precedence, enough for advisory ranges: core first, then a prerelease sorts below its release. */
export function compareVersions(a, b) {
  const x = parseVersion(a), y = parseVersion(b);
  for (let i = 0; i < 3; i++) if (x.core[i] !== y.core[i]) return x.core[i] < y.core[i] ? -1 : 1;
  if (x.pre === y.pre) return 0;
  if (x.pre === null) return 1;
  if (y.pre === null) return -1;
  return x.pre < y.pre ? -1 : 1;
}

/**
 * The range forms advisories publish: comparator sets ("<1.20.9", ">=2.0.0 <2.5.0",
 * "<=10.7.3"), alternatives joined by "||", "x - y" hyphen ranges, and a bare
 * version. Anything else throws — guessing would decide what is vulnerable.
 */
export function parseRange(range) {
  const alternatives = String(range).split("||").map((s) => s.trim());
  if (!alternatives.length || alternatives.some((a) => !a)) throw new Error(`empty alternative in range "${range}"`);
  return alternatives.map((alt) => {
    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(alt);
    if (hyphen) return [{ op: ">=", version: hyphen[1] }, { op: "<=", version: hyphen[2] }].map(checked);
    return alt.split(/\s+/).map((tok) => {
      const m = /^(<=|>=|<|>|=)?(.+)$/.exec(tok);
      return checked({ op: m[1] ?? "=", version: m[2] });
    });
  });
  function checked(c) { parseVersion(c.version); return c; }
}

export function satisfies(version, range) {
  return parseRange(range).some((set) => set.every(({ op, version: bound }) => {
    const c = compareVersions(version, bound);
    return op === "<" ? c < 0 : op === "<=" ? c <= 0 : op === ">" ? c > 0 : op === ">=" ? c >= 0 : c === 0;
  }));
}

// ── The register ────────────────────────────────────────────────────────────
const key = (id, pkg) => `${id}::${pkg}`;
const dayMs = 86_400_000;
const dateMs = (d) => Date.parse(`${d}T00:00:00Z`);

/** An exception stops covering at 00:00 UTC on its `expires` date. */
export const isExpired = (exception, now = new Date()) => now.getTime() >= dateMs(exception.expires);

export function exceptionFor(register, id, pkg, now = new Date()) {
  const e = (register.exceptions ?? []).find((x) => x.id === id && x.package === pkg);
  return e && !isExpired(e, now) ? e : undefined;
}

/** Every way the register itself is wrong, as sentences. Empty means valid. */
export function validateRegister(register, now = new Date()) {
  const problems = [];
  const need = (cond, msg) => { if (!cond) problems.push(msg); };
  try { severityRank(register.blockAt); } catch { problems.push(`blockAt "${register.blockAt}" is not a severity`); }
  need(Number.isInteger(register.maxExceptionDays) && register.maxExceptionDays > 0, "maxExceptionDays must be a positive integer");
  need(Array.isArray(register.advisories) && register.advisories.length > 0, "advisories must be a non-empty array");
  need(Array.isArray(register.exceptions), "exceptions must be an array (empty is fine)");

  const known = new Map();
  for (const a of register.advisories ?? []) {
    const where = `advisory ${a.id ?? "?"} (${a.package ?? "?"})`;
    need(GHSA.test(a.id ?? ""), `${where}: id is not a GHSA identifier`);
    need(typeof a.package === "string" && a.package.length > 0, `${where}: package is missing`);
    try { severityRank(a.severity); } catch { problems.push(`${where}: severity "${a.severity}" is not a severity`); }
    try { parseRange(a.vulnerable); } catch (e) { problems.push(`${where}: vulnerable range unparseable — ${e.message}`); }
    need(typeof a.title === "string" && a.title.length > 0, `${where}: title is missing`);
    need(DATE.test(a.recorded ?? ""), `${where}: recorded is not YYYY-MM-DD`);
    need(!known.has(key(a.id, a.package)), `${where}: listed twice`);
    known.set(key(a.id, a.package), a);
  }

  const seen = new Set();
  for (const e of register.exceptions ?? []) {
    const where = `exception ${e.id ?? "?"} (${e.package ?? "?"})`;
    const advisory = known.get(key(e.id, e.package));
    need(!!advisory, `${where}: names no advisory in "advisories" — record the advisory first`);
    need(!seen.has(key(e.id, e.package)), `${where}: listed twice`);
    seen.add(key(e.id, e.package));
    need(Array.isArray(e.lockedVersions) && e.lockedVersions.length > 0, `${where}: lockedVersions must name the versions it covers`);
    for (const v of e.lockedVersions ?? []) {
      try {
        need(!advisory || satisfies(v, advisory.vulnerable), `${where}: ${v} is not inside the advisory's range "${advisory?.vulnerable}" — nothing to except`);
      } catch (err) { problems.push(`${where}: lockedVersions entry "${v}" — ${err.message}`); }
    }
    for (const field of ["why", "reachable", "mitigation", "mitigationGate", "exit", "approval"]) {
      need(typeof e[field] === "string" && e[field].trim().length >= 10, `${where}: "${field}" must say something (it is the documentation the policy requires)`);
    }
    need(DATE.test(e.recorded ?? "") && DATE.test(e.expires ?? ""), `${where}: recorded/expires must be YYYY-MM-DD`);
    if (DATE.test(e.recorded ?? "") && DATE.test(e.expires ?? "")) {
      const days = (dateMs(e.expires) - dateMs(e.recorded)) / dayMs;
      need(days > 0, `${where}: expires (${e.expires}) is not after recorded (${e.recorded})`);
      need(days <= register.maxExceptionDays, `${where}: runs ${days} days, over the ${register.maxExceptionDays}-day maximum — split the work or renew it under a new review`);
      need(!isExpired(e, now), `${where}: EXPIRED on ${e.expires} — adopt the fix, or renew it under a new Code Owner review`);
    }
  }
  return problems;
}

// ── Audit reports, normalised ───────────────────────────────────────────────
const idFromUrl = (url, fallback) => {
  const last = String(url ?? "").split("/").pop() ?? "";
  return GHSA.test(last) ? last : fallback;
};

/**
 * `npm audit --json` (report v2) → one entry per (advisory, package). npm keys its
 * report by PACKAGE and lists a package that is only affected THROUGH another one
 * (openai, via zod) with a string in `via`; those carry no advisory of their own
 * and resolve to the advisory of the package they name.
 */
export function normaliseNpmAudit(report) {
  const problems = [];
  if (!report || typeof report !== "object") return { advisories: [], problems: ["the npm audit output is not a JSON object"] };
  if (report.error) problems.push(`npm audit reported an error: ${JSON.stringify(report.error).slice(0, 300)}`);
  if (report.auditReportVersion !== 2) problems.push(`unexpected npm audit report version ${report.auditReportVersion}`);
  const vulns = report.vulnerabilities ?? {};
  const out = new Map();
  for (const [name, v] of Object.entries(vulns)) {
    for (const via of v.via ?? []) {
      if (typeof via === "string") {
        if (!vulns[via]) problems.push(`${name} is reported via "${via}", which the report does not list`);
        continue;
      }
      const id = idFromUrl(via.url, `npm-${via.source}`);
      const pkg = via.name ?? via.dependency ?? name;
      if (!out.has(key(id, pkg))) out.set(key(id, pkg), { id, package: pkg, severity: via.severity, range: via.range, title: via.title, url: via.url });
    }
  }
  const total = report.metadata?.vulnerabilities?.total;
  if (!Number.isInteger(total)) problems.push("the npm audit report carries no metadata.vulnerabilities.total");
  else if (total !== Object.keys(vulns).length) problems.push(`npm audit says ${total} vulnerable packages but lists ${Object.keys(vulns).length}`);
  if (total > 0 && out.size === 0) problems.push(`npm audit reports ${total} vulnerable package(s) but no advisory could be read from it`);
  return { advisories: [...out.values()], problems };
}

/** `pnpm audit --json` → one entry per (advisory, package); its own severity totals must add up to what was read. */
export function normalisePnpmAudit(report) {
  const problems = [];
  if (!report || typeof report !== "object") return { advisories: [], problems: ["the pnpm audit output is not a JSON object"] };
  if (report.error) problems.push(`pnpm audit reported an error: ${JSON.stringify(report.error).slice(0, 300)}`);
  const list = Object.values(report.advisories ?? {});
  const out = new Map();
  for (const a of list) {
    const id = a.github_advisory_id && GHSA.test(a.github_advisory_id) ? a.github_advisory_id : idFromUrl(a.url, `pnpm-${a.id}`);
    out.set(key(id, a.module_name), { id, package: a.module_name, severity: a.severity, range: a.vulnerable_versions, title: a.title, url: a.url });
  }
  const counts = report.metadata?.vulnerabilities;
  if (!counts || typeof counts !== "object") problems.push("the pnpm audit report carries no metadata.vulnerabilities");
  else {
    const sum = Object.values(counts).reduce((n, c) => n + (Number(c) || 0), 0);
    if (sum !== list.length) problems.push(`pnpm audit counts ${sum} advisories but lists ${list.length}`);
  }
  return { advisories: [...out.values()], problems };
}

/** Sort what an audit reported against the register. Nothing here exits; the caller decides. */
export function judge(advisories, register, now = new Date()) {
  const floor = severityRank(register.blockAt);
  const result = { blocking: [], excepted: [], belowFloor: [], expired: [], unreported: [] };
  const reported = new Set();
  for (const a of advisories) {
    reported.add(key(a.id, a.package));
    let rank;
    try { rank = severityRank(a.severity); } catch { rank = SEVERITIES.length; } // unknown severity: treat as blocking
    if (rank < floor) { result.belowFloor.push(a); continue; }
    const e = exceptionFor(register, a.id, a.package, now);
    (e ? result.excepted : result.blocking).push(e ? { ...a, expires: e.expires } : a);
  }
  for (const e of register.exceptions ?? []) {
    if (isExpired(e, now)) result.expired.push(e);
    if (!reported.has(key(e.id, e.package))) result.unreported.push(e);
  }
  return result;
}

// ── Lockfile production graphs ──────────────────────────────────────────────
/**
 * package-lock.json (v2/v3): every entry not marked `dev` is in the production
 * install (`npm ci --omit=dev`); devOptional entries are KEPT, the conservative
 * side. Returns Map<name, Set<version>>.
 */
export function productionVersionsNpm(lock) {
  const out = new Map();
  const problems = [];
  if (!lock?.packages || typeof lock.packages !== "object") return { versions: out, entries: 0, problems: ["package-lock.json has no packages map"] };
  let entries = 0;
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === "" || entry.dev === true || entry.link === true) continue;
    const name = entry.name ?? path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
    if (!name || !entry.version) { problems.push(`package-lock.json entry "${path}" has no name/version`); continue; }
    entries++;
    if (!out.has(name)) out.set(name, new Set());
    out.get(name).add(entry.version);
  }
  return { versions: out, entries, problems };
}

/**
 * pnpm-lock.yaml (v9), parsed: walk `snapshots` from the root importer's
 * dependencies + optionalDependencies. pnpm marks nothing as dev per package,
 * so the production set is the closure — the same set `pnpm audit --prod`
 * walks. A dependency that names a snapshot the file does not have is a
 * problem, not a skip: the closure would be silently short.
 */
export function productionVersionsPnpm(lock) {
  const out = new Map();
  const problems = [];
  const root = lock?.importers?.["."];
  const snaps = lock?.snapshots;
  if (!root || !snaps) return { versions: out, entries: 0, problems: ["pnpm-lock.yaml has no root importer or no snapshots"] };
  const resolve = (name, ref) => {
    // An aliased dependency is written `real-name@version`. Only the part BEFORE
    // the peer suffix can say so: `8.21.3(bufferutil@4.1.0)` is a version whose
    // peer list contains an `@`, not an alias.
    const v = String(typeof ref === "object" ? ref.version : ref);
    if (v.startsWith("link:") || v.startsWith("file:")) return null;
    const head = v.split("(")[0];
    const at = head.indexOf("@", 1);
    return at > 0 ? { name: head.slice(0, at), ref: v.slice(at + 1) } : { name, ref: v };
  };
  const queue = [];
  for (const group of ["dependencies", "optionalDependencies"]) {
    for (const [name, spec] of Object.entries(root[group] ?? {})) {
      const r = resolve(name, spec);
      if (r) queue.push(r);
    }
  }
  const visited = new Set();
  while (queue.length) {
    const { name, ref } = queue.pop();
    const snapKey = `${name}@${ref}`;
    if (visited.has(snapKey)) continue;
    visited.add(snapKey);
    const version = ref.replace(/\(.*$/, "");
    if (!out.has(name)) out.set(name, new Set());
    out.get(name).add(version);
    const snap = snaps[snapKey];
    if (snap === undefined) { problems.push(`pnpm-lock.yaml: ${snapKey} is depended on but has no snapshot`); continue; }
    for (const group of ["dependencies", "optionalDependencies"]) {
      for (const [dep, depRef] of Object.entries(snap?.[group] ?? {})) {
        const r = resolve(dep, depRef);
        if (r) queue.push(r);
      }
    }
  }
  return { versions: out, entries: visited.size, problems };
}

/** The locked production versions of `pkg` inside `range`. */
export function vulnerableLocked(versions, pkg, range) {
  return [...(versions.get(pkg) ?? [])].filter((v) => satisfies(v, range)).sort(compareVersions);
}
