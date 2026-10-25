/**
 * Version ordering for application-dependency ecosystems, so the local OSV
 * mirror can answer a dependency scan with no network.
 *
 * WHY THIS EXISTS. The dependency scan (server/vulnScanner.ts
 * runDependencyScan) asked api.osv.dev about every npm, PyPI, Maven, Go,
 * RubyGems, Packagist, crates.io and NuGet package an agent found, and an
 * air-gapped or offline manager — or one whose egress does not allow
 * api.osv.dev — assessed none of them, though the mirror had downloaded the
 * archives. OSV marks a package affected by range events whose values are
 * versions in the ecosystem's OWN ordering, and those orderings disagree:
 * "3.2" and "3.2.0" are the same PyPI release, "1.0-rc1" is older than "1.0"
 * in Maven but newer than "1.0" under a naive split, Composer reads "v5.4.21"
 * as 5.4.21.0, and RubyGems reads "1.0.0-rc1" as "1.0.0.pre.rc1".
 *
 * THE ORDERINGS, each a port of the reference and checked against it on
 * version pairs taken from OSV's real archives (tests/osv-app-version.test.ts,
 * fixture tests/fixtures/osv-app-version-oracle.json):
 *   semver    SemVer 2.0.0 §11 precedence (npm, Go, crates.io, and any
 *             range OSV types SEMVER); a leading "v" (Go) and missing minor
 *             or patch are accepted; build metadata ("+incompatible") ignored.
 *   pep440    PEP 440 as the `packaging` library implements it: epoch,
 *             release with trailing zeros insignificant, pre/post/dev,
 *             local; spellings normalised ("1.0-alpha.1" = "1.0a1").
 *   maven     Maven's ComparableVersion (maven-artifact 3.9): items split on
 *             ".", "-" and digit/letter transitions, the qualifier order
 *             alpha < beta < milestone < rc = cr < snapshot < "" = ga =
 *             final = release < sp, unknown qualifiers after them.
 *   nuget     NuGet's SemVer 2 with a fourth part: numeric parts (missing =
 *             0), a pre-release below its release, labels case-insensitive.
 *   rubygems  Gem::Version: "-" means ".pre.", segments split on digit/letter
 *             runs, a letter makes a pre-release, trailing zeros canonical.
 *   packagist Composer's normalisation (leading "v" dropped, numeric part
 *             padded to four, stability suffix kept) then PHP's
 *             version_compare.
 * Each is a total order over its input — every comparison answers, whatever
 * the strings — so an OSV range walk can sort events with it. A string an
 * ordering cannot read sorts below every string it can, and two unreadable
 * strings compare by their text; `parsesAs()` says which is which, and the
 * mirror never reports a range match for a version its ordering cannot read.
 *
 * NAMES. PyPI names are compared by PEP 503 ("PyYAML", "pyyaml",
 * "typing_extensions" and "typing-extensions" are each one package); NuGet and
 * Packagist names are case-insensitive. canonicalPackageName() is applied to
 * the mirror's stored names and to every name an agent reports.
 *
 * #StumpIndustriesLLC;)
 */

export type AppVersionScheme = "semver" | "pep440" | "maven" | "nuget" | "rubygems" | "packagist";

/** OSV ecosystem (lower case, text before the first ":") → its ordering. */
const APP_FAMILY_SCHEME: Readonly<Record<string, AppVersionScheme>> = {
  "npm": "semver",
  "go": "semver",
  "crates.io": "semver",
  "pypi": "pep440",
  "maven": "maven",
  "nuget": "nuget",
  "rubygems": "rubygems",
  "packagist": "packagist",
};

export function appSchemeForEcosystem(osvEcosystem: string): AppVersionScheme | null {
  if (typeof osvEcosystem !== "string") return null;
  const colon = osvEcosystem.indexOf(":");
  const family = (colon < 0 ? osvEcosystem : osvEcosystem.slice(0, colon)).trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(APP_FAMILY_SCHEME, family) ? APP_FAMILY_SCHEME[family] : null;
}

/** The name a package is stored and looked up under in this ecosystem. */
export function canonicalPackageName(osvEcosystem: string, name: string): string {
  const n = String(name ?? "").trim();
  switch (appSchemeForEcosystem(osvEcosystem)) {
    case "pep440": return n.toLowerCase().replace(/[-_.]+/g, "-");   // PEP 503
    case "nuget":
    case "packagist": return n.toLowerCase();
    default: return n;
  }
}

/**
 * The version as the ecosystem's registry writes it, from what a lockfile
 * wrote. A Gemfile.lock pins a platform build ("1.13.10-x86_64-linux"); the
 * advisory is about 1.13.10.
 */
export function canonicalCandidateVersion(osvEcosystem: string, version: string): string {
  const v = String(version ?? "").trim();
  if (appSchemeForEcosystem(osvEcosystem) === "rubygems") {
    const m = /^(\d[0-9A-Za-z.]*)-(?:x86|x64|arm|aarch64|universal|java|jruby|mswin|mingw|darwin|linux|freebsd|solaris)/i.exec(v);
    if (m) return m[1];
  }
  return v;
}

// ── shared helpers ───────────────────────────────────────────────────────────

const sign = (n: number): -1 | 0 | 1 => (n < 0 ? -1 : n > 0 ? 1 : 0);
/** Digit strings compared as numbers, of any length. */
function cmpDigits(a: string, b: string): -1 | 0 | 1 {
  const x = a.replace(/^0+(?=\d)/, "");
  const y = b.replace(/^0+(?=\d)/, "");
  if (x.length !== y.length) return x.length < y.length ? -1 : 1;
  return x < y ? -1 : x > y ? 1 : 0;
}
const isDigits = (s: string) => /^\d+$/.test(s);
function cmpText(a: string, b: string): -1 | 0 | 1 { return a < b ? -1 : a > b ? 1 : 0; }

// ── semver ───────────────────────────────────────────────────────────────────

interface SemVer { nums: [string, string, string]; pre: string[] }
const SEMVER_RE = /^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]*)?\s*$/;

function parseSemver(v: string): SemVer | null {
  const m = SEMVER_RE.exec(v);
  if (!m) return null;
  return { nums: [m[1], m[2] ?? "0", m[3] ?? "0"], pre: m[4] ? m[4].split(".") : [] };
}

function cmpSemver(a: SemVer, b: SemVer): -1 | 0 | 1 {
  for (let i = 0; i < 3; i++) {
    const c = cmpDigits(a.nums[i], b.nums[i]);
    if (c) return c;
  }
  // §11.3: a pre-release is below its release.
  if (a.pre.length === 0 || b.pre.length === 0) return a.pre.length === b.pre.length ? 0 : a.pre.length === 0 ? 1 : -1;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    if (i >= a.pre.length) return -1;
    if (i >= b.pre.length) return 1;
    const x = a.pre[i], y = b.pre[i];
    const nx = isDigits(x), ny = isDigits(y);
    if (nx && ny) { const c = cmpDigits(x, y); if (c) return c; continue; }
    if (nx !== ny) return nx ? -1 : 1;           // numeric identifiers are lower
    const c = cmpText(x, y);
    if (c) return c;
  }
  return 0;
}

// ── PEP 440 ──────────────────────────────────────────────────────────────────

// packaging.version.VERSION_PATTERN, verbatim in meaning.
const PEP440_RE = new RegExp(
  "^\\s*v?(?:(?:(\\d+)!)?(\\d+(?:\\.\\d+)*)" +
  "([-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\\d+)?)?" +
  "((?:-(\\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\\d+)?))?" +
  "([-_.]?(dev)[-_.]?(\\d+)?)?)" +
  "(?:\\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\\s*$",
  "i",
);

/** A comparison key element: -Infinity, +Infinity, or a value. */
type K = { inf: -1 | 1 } | { n: bigint } | { s: string } | K[];
const NEG: K = { inf: -1 };
const POS: K = { inf: 1 };

function cmpK(a: K, b: K): -1 | 0 | 1 {
  const ia = "inf" in (a as any) ? (a as any).inf : 0;
  const ib = "inf" in (b as any) ? (b as any).inf : 0;
  if (ia || ib) return sign(ia - ib);
  if (Array.isArray(a) && Array.isArray(b)) {
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      if (i >= a.length) return -1;
      if (i >= b.length) return 1;
      const c = cmpK(a[i], b[i]);
      if (c) return c;
    }
    return 0;
  }
  if ("n" in (a as any) && "n" in (b as any)) { const x = (a as any).n as bigint, y = (b as any).n as bigint; return x < y ? -1 : x > y ? 1 : 0; }
  if ("s" in (a as any) && "s" in (b as any)) return cmpText((a as any).s, (b as any).s);
  // Mixed kinds inside a local segment never reach here (each is wrapped as a pair).
  return "n" in (a as any) ? 1 : -1;
}

function pep440Key(v: string): K | null {
  const m = PEP440_RE.exec(v);
  if (!m) return null;
  const epoch = BigInt(m[1] ?? "0");
  const release = m[2].split(".").map((x) => BigInt(x));
  while (release.length > 1 && release[release.length - 1] === 0n) release.pop();
  if (release.length === 1 && release[0] === 0n) release.length = 1;
  const preL = m[4] ? m[4].toLowerCase() : null;
  const pre: K | null = preL === null ? null
    : [{ s: preL === "alpha" ? "a" : preL === "beta" ? "b" : (preL === "c" || preL === "pre" || preL === "preview") ? "rc" : preL }, { n: BigInt(m[5] ?? "0") }];
  const postN = m[7] ?? (m[8] !== undefined ? (m[9] ?? "0") : undefined);
  const post: K | null = postN === undefined ? null : { n: BigInt(postN) };
  const dev: K | null = m[11] ? { n: BigInt(m[12] ?? "0") } : null;
  const local: K | null = m[13]
    ? m[13].toLowerCase().split(/[-_.]/).map((p) => (isDigits(p) ? [{ n: BigInt(p) }, { s: "" }] : [NEG, { s: p }]) as K)
    : null;
  return [
    { n: epoch },
    release.map((n) => ({ n })),
    pre === null && post === null && dev !== null ? NEG : pre === null ? POS : pre,
    post === null ? NEG : post,
    dev === null ? POS : dev,
    local === null ? NEG : local,
  ];
}

// ── Maven ComparableVersion ─────────────────────────────────────────────────

type MItem = { t: "int"; v: string } | { t: "str"; v: string } | { t: "list"; v: MItem[] } | { t: "combo"; s: string; n: string };
const M_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const M_ALIASES: Record<string, string> = { ga: "", final: "", release: "", cr: "rc" };
const M_RELEASE = String(M_QUALIFIERS.indexOf(""));

function mQualifier(raw: string, followedByDigit: boolean): string {
  let q = raw;
  if (followedByDigit && q.length === 1) q = q === "a" ? "alpha" : q === "b" ? "beta" : q === "m" ? "milestone" : q;
  return M_ALIASES[q] ?? q;
}
function mComparable(q: string): string {
  const i = M_QUALIFIERS.indexOf(q);
  return i === -1 ? `${M_QUALIFIERS.length}-${q}` : String(i);
}
const mIsNull = (it: MItem): boolean =>
  it.t === "int" ? /^0+$/.test(it.v) : it.t === "str" ? mComparable(it.v) === M_RELEASE : it.t === "list" ? it.v.length === 0 : false;

function mParseItem(combination: boolean, digit: boolean, buf: string): MItem {
  if (combination) {
    const at = buf.search(/\d/);
    const s = buf.slice(0, at).replace(/-$/, "");
    return { t: "combo", s: mQualifier(s, true), n: buf.slice(at).replace(/^0+(?=\d)/, "") };
  }
  return digit ? { t: "int", v: buf.replace(/^0+(?=\d)/, "") } : { t: "str", v: mQualifier(buf, false) };
}

function mNormalize(list: MItem[]): void {
  for (let i = list.length - 1; i >= 0; i--) {
    const it = list[i];
    if (mIsNull(it)) list.splice(i, 1);
    else if (it.t !== "list") break;
  }
}

function mParse(version: string): MItem {
  const v = version.toLowerCase();
  const root: MItem[] = [];
  let list = root;
  const stack: MItem[][] = [root];
  let isDigit = false;
  let isCombination = false;
  let start = 0;
  const push = () => { const sub: MItem[] = []; list.push({ t: "list", v: sub }); list = sub; stack.push(sub); };
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (c === ".") {
      if (i === start) list.push({ t: "int", v: "0" });
      else list.push(mParseItem(isCombination, isDigit, v.slice(start, i)));
      isCombination = false;
      start = i + 1;
    } else if (c === "-") {
      if (i === start) list.push({ t: "int", v: "0" });
      else {
        if (!isDigit && i !== v.length - 1 && /\d/.test(v[i + 1])) { isCombination = true; continue; }
        list.push(mParseItem(isCombination, isDigit, v.slice(start, i)));
      }
      start = i + 1;
      if (list.length > 0) push();
      isCombination = false;
    } else if (c >= "0" && c <= "9") {
      if (!isDigit && i > start) {
        isCombination = true;
        if (list.length > 0) push();
      }
      isDigit = true;
    } else {
      if (isDigit && i > start) {
        list.push(mParseItem(isCombination, true, v.slice(start, i)));
        start = i;
        push();
        isCombination = false;
      }
      isDigit = false;
    }
  }
  if (v.length > start) {
    if (!isDigit && list.length > 0) push();
    list.push(mParseItem(isCombination, isDigit, v.slice(start)));
  }
  while (stack.length > 0) mNormalize(stack.pop()!);
  return { t: "list", v: root };
}

function mCompare(a: MItem | null, b: MItem | null): -1 | 0 | 1 {
  if (a === null) return b === null ? 0 : (-mCompare(b, null) as -1 | 0 | 1);
  switch (a.t) {
    case "int":
      if (b === null) return /^0+$/.test(a.v) ? 0 : 1;
      if (b.t === "int") return cmpDigits(a.v, b.v);
      return 1;                                             // int > string, combination and list
    case "str":
      if (b === null) return cmpText(mComparable(a.v), M_RELEASE);
      if (b.t === "int" || b.t === "list") return -1;
      if (b.t === "combo") { const c = cmpText(mComparable(a.v), mComparable(b.s)); return c === 0 ? -1 : c; }
      return cmpText(mComparable(a.v), mComparable(b.v));
    case "combo": {
      // "1-rc1" < "1", "1-ga1" > "1": the qualifier decides, then the number.
      if (b === null) { const c = cmpText(mComparable(a.s), M_RELEASE); return c !== 0 ? c : (/^0*$/.test(a.n) ? 0 : 1); }
      if (b.t === "int" || b.t === "list") return -1;
      if (b.t === "str") { const c = cmpText(mComparable(a.s), mComparable(b.v)); return c === 0 ? 1 : c; }
      const c = cmpText(mComparable(a.s), mComparable(b.s));
      return c !== 0 ? c : cmpDigits(a.n, b.n);
    }
    case "list": {
      if (b === null) {
        for (const it of a.v) { const c = mCompare(it, null); if (c) return c; }
        return 0;
      }
      if (b.t === "int") return -1;
      if (b.t === "str" || b.t === "combo") return 1;
      for (let i = 0; i < Math.max(a.v.length, b.v.length); i++) {
        const l = i < a.v.length ? a.v[i] : null;
        const r = i < b.v.length ? b.v[i] : null;
        const c = l === null ? (r === null ? 0 : (-mCompare(r, null) as -1 | 0 | 1)) : mCompare(l, r);
        if (c) return c;
      }
      return 0;
    }
  }
}

// ── NuGet ────────────────────────────────────────────────────────────────────

const NUGET_RE = /^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]*)?\s*$/;
function parseNuget(v: string): { nums: string[]; pre: string[] } | null {
  const m = NUGET_RE.exec(v);
  if (!m) return null;
  return { nums: [m[1], m[2] ?? "0", m[3] ?? "0", m[4] ?? "0"], pre: m[5] ? m[5].toLowerCase().split(".") : [] };
}
function cmpNuget(a: { nums: string[]; pre: string[] }, b: { nums: string[]; pre: string[] }): -1 | 0 | 1 {
  for (let i = 0; i < 4; i++) { const c = cmpDigits(a.nums[i], b.nums[i]); if (c) return c; }
  return cmpSemver({ nums: ["0", "0", "0"], pre: a.pre }, { nums: ["0", "0", "0"], pre: b.pre });
}

// ── RubyGems ─────────────────────────────────────────────────────────────────

const GEM_RE = /^\s*[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\s*$/;
function gemSegments(v: string): Array<string | bigint> | null {
  if (!GEM_RE.test(v)) return null;
  const s = v.trim().replace(/-/g, ".pre.");
  const segs: Array<string | bigint> = (s.match(/[0-9]+|[a-z]+/gi) ?? []).map((x) => (isDigits(x) ? BigInt(x) : x));
  // canonical_segments: trailing zeros dropped from the numeric part and from the part after the first string.
  const firstString = segs.findIndex((x) => typeof x === "string");
  const numeric = firstString < 0 ? segs : segs.slice(0, firstString);
  const rest = firstString < 0 ? [] : segs.slice(firstString);
  const drop = (xs: Array<string | bigint>) => { const out = [...xs]; while (out.length && out[out.length - 1] === 0n) out.pop(); return out; };
  return [...drop(numeric), ...drop(rest)];
}
function cmpGem(a: Array<string | bigint>, b: Array<string | bigint>): -1 | 0 | 1 {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = i < a.length ? a[i] : 0n;
    const y = i < b.length ? b[i] : 0n;
    if (x === y) continue;
    if (typeof x === "string" && typeof y !== "string") return -1;
    if (typeof x !== "string" && typeof y === "string") return 1;
    return (x as any) < (y as any) ? -1 : 1;
  }
  return 0;
}

// ── Packagist (Composer + PHP version_compare) ──────────────────────────────

const COMPOSER_RE = /^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[._-]?((?:stable|beta|b|rc|alpha|a|patch|pl|p)(?:[.-]?\d+)*))?(?:[.-]?dev)?\s*$/i;
/** Composer's VersionParser::normalize for tagged releases; null for a branch or an unreadable string. */
function composerNormalize(raw: string): string | null {
  const v = raw.trim().replace(/^([^,\s+]+)\+\S+$/, "$1");   // build metadata is not part of the version
  const m = COMPOSER_RE.exec(v);
  if (!m) {
    // A date-stamped release: "2020-09-14", "20200914.1".
    const d = /^v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})$/i.exec(v);
    return d ? d[1].replace(/\D/g, ".") : null;
  }
  if (m[1].length > 5) {
    const d = /^v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})$/i.exec(v);
    return d ? d[1].replace(/\D/g, ".") : null;
  }
  let out = [m[1], m[2] ?? "0", m[3] ?? "0", m[4] ?? "0"].join(".");
  if (m[5]) {
    const sm = /^([a-z]+)[.-]?(.*)$/i.exec(m[5])!;
    const stability = sm[1].toLowerCase();
    const tag = stability === "a" ? "alpha" : stability === "b" ? "beta" : stability === "p" || stability === "pl" ? "patch" : stability === "rc" ? "RC" : stability;
    if (tag !== "stable") out += `-${tag}${sm[2] ? sm[2].replace(/^[.-]/, "") : ""}`;
  }
  if (/[.-]?dev\s*$/i.test(v) && !/dev-/i.test(v)) out += "-dev";
  return out;
}

const PHP_SPECIAL: Array<[string, number]> = [["dev", 0], ["alpha", 1], ["a", 1], ["beta", 2], ["b", 2], ["RC", 3], ["rc", 3], ["#", 4], ["pl", 5], ["p", 5]];
function phpSpecial(form: string): number {
  for (const [name, order] of PHP_SPECIAL) if (form.startsWith(name)) return order;
  return -6;
}
/** PHP's version_compare (ext/standard/versioning.c). */
export function phpVersionCompare(a: string, b: string): -1 | 0 | 1 {
  const canon = (s: string) => {
    let out = "";
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      const prev = out[out.length - 1];
      if ("-_+".includes(c)) { if (prev !== "." && out.length) out += "."; continue; }
      if (out.length && prev !== "." && ((/\d/.test(c) && !/\d/.test(prev)) || (!/\d/.test(c) && c !== "." && /\d/.test(prev)))) out += ".";
      out += c;
    }
    return out.split(".").filter((p) => p !== "");
  };
  const x = canon(a), y = canon(b);
  const part = (p: string, q: string): number => {
    const dp = /^\d+$/.test(p), dq = /^\d+$/.test(q);
    if (dp && dq) return cmpDigits(p, q);
    if (!dp && !dq) return sign(phpSpecial(p) - phpSpecial(q));
    return dp ? sign(phpSpecial("#N#") - phpSpecial(q)) : sign(phpSpecial(p) - phpSpecial("#N#"));
  };
  let i = 0;
  for (; i < Math.min(x.length, y.length); i++) { const c = part(x[i], y[i]); if (c) return sign(c); }
  if (i < x.length) return /^\d/.test(x[i]) ? 1 : sign(part(x[i], "#N#"));
  if (i < y.length) return /^\d/.test(y[i]) ? -1 : sign(part("#N#", y[i]));
  return 0;
}

// ── the public ordering ──────────────────────────────────────────────────────

/** Can this ordering read `v`? A version it cannot read is never reported as inside a range. */
export function parsesAs(scheme: AppVersionScheme, v: string): boolean {
  const s = String(v ?? "");
  switch (scheme) {
    case "semver": return parseSemver(s) !== null;
    case "pep440": return pep440Key(s) !== null;
    case "maven": return /^\s*\S+\s*$/.test(s);            // ComparableVersion reads any string
    case "nuget": return parseNuget(s) !== null;
    case "rubygems": return gemSegments(s) !== null;
    case "packagist": return composerNormalize(s) !== null;
  }
}

/**
 * Total order: -1 when `a` is older than `b`, 1 when newer, 0 when the
 * ecosystem calls them the same release ("3.2" = "3.2.0" in PyPI, "1.0" =
 * "1.0.0" in Maven and RubyGems, "v1.2" = "1.2.0.0" in Composer). An
 * unreadable string sorts below every readable one; two unreadable strings
 * compare by their text.
 */
export function compareAppVersions(scheme: AppVersionScheme, a: string, b: string): -1 | 0 | 1 {
  const x = String(a ?? ""), y = String(b ?? "");
  const both = <T>(pa: T | null, pb: T | null, cmp: (p: T, q: T) => -1 | 0 | 1): -1 | 0 | 1 =>
    pa && pb ? cmp(pa, pb) : pa ? 1 : pb ? -1 : cmpText(x, y);
  switch (scheme) {
    case "semver": return both(parseSemver(x), parseSemver(y), cmpSemver);
    case "pep440": return both(pep440Key(x), pep440Key(y), cmpK);
    case "maven": return parsesAs("maven", x) && parsesAs("maven", y) ? mCompare(mParse(x.trim()), mParse(y.trim())) : both(parsesAs("maven", x) ? x : null, parsesAs("maven", y) ? y : null, () => 0);
    case "nuget": return both(parseNuget(x), parseNuget(y), cmpNuget);
    case "rubygems": return both(gemSegments(x), gemSegments(y), cmpGem);
    case "packagist": return both(composerNormalize(x), composerNormalize(y), phpVersionCompare);
  }
}
