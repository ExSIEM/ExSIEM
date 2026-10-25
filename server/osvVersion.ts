/**
 * Local evaluation of an OSV vulnerability record for Linux distro packages.
 *
 * WHY THIS EXISTS. OSV marks a package affected by a list of events
 * (`introduced` / `fixed` / `last_affected` / `limit`) whose values are
 * VERSIONS IN THE DISTRO'S OWN SCHEME. A Debian `1:2.0-1` and an Alpine
 * `1.2.13-r1` cannot be ordered with semver or a numeric split, and a wrong
 * order is a wrong verdict: `1.0~rc1` is OLDER than `1.0` in dpkg and rpm,
 * `1.0_p1` is NEWER than `1.0` in apk, and a dpkg epoch (`1:1.0`) outranks
 * `9.9`. This module is the three orderings plus the OSV range walk, with no
 * network and no dependency, so a record that is already on disk can be
 * evaluated without api.osv.dev.
 *
 * THE THREE ORDERINGS are ports of the reference implementations:
 *   dpkg  Debian policy 5.6.12; dpkg's `verrevcmp`.
 *   rpm   rpm's `rpmvercmp` (4.10+ semantics, so `^` is understood) over the
 *         `[epoch:]version[-release]` shape.
 *   apk   apk-tools' `version.c` token machine.
 * Each is a total preorder: for any strings a, b, c the answer is
 * antisymmetric and transitive, which is what `Array.sort` and the OSV event
 * walk both assume. Numbers are compared as digit strings, never parsed, so a
 * 30-digit build stamp cannot overflow.
 *
 * STRINGS A SCHEME CANNOT PARSE. `compareVersions` never throws; what it does
 * with input the scheme rejects is part of the contract:
 *   dpkg  the empty string is dpkg's "no version" and sorts below everything.
 *         The strings `dpkg --compare-versions` itself refuses (a non-numeric
 *         or oversized epoch, nothing after the colon, an empty version or
 *         revision, blanks inside) sort next, before every parseable version,
 *         and compare among themselves by raw UTF-16 code unit order.
 *   rpm   nothing is unparseable. `rpmvercmp` treats every non-alphanumeric
 *         character as a separator and accepts any string, and so does the
 *         `[epoch:]` split (an epoch only counts when all digits precede the
 *         colon).
 *   apk   the token machine runs as apk-tools runs it (bar the deviations
 *         below), including its verdicts on input it rejects: a rejected
 *         version compares by the tokens read before the rejection and ranks
 *         above an otherwise-equal valid one. Two rejected strings the machine
 *         cannot tell apart fall back to raw UTF-16 code unit order, which is
 *         what makes the order total.
 *
 * WHERE THIS DIFFERS FROM THE REFERENCES, deliberately:
 *   - apk-tools reads numbers into a C `int`; here they are unbounded.
 *   - After a run of leading zeros ("1.0", "1.02") the reference machine, as
 *     read from its source and from a Go port of it, keeps an empty digit
 *     token pending, so a bare `1.0` ranks BELOW `1.0_rc1` (and `1.0_alpha1`)
 *     although `1.1_rc1` ranks below `1.1`. That is a defect, not an ordering
 *     anyone wants; here a pre-release suffix is below the bare version in
 *     both cases. Only that one comparison is changed (see `skipEmptyDigit`).
 *   - dpkg trims surrounding whitespace the way `dpkg --compare-versions`
 *     does; rpm and apk do not (rpm reads whitespace as a separator).
 *   - apk-tools has no notion of a NUL inside a version; a NUL is an
 *     ordinary rejected character here.
 *   - The apk `~hash` marker (an abuild commit-hash suffix) is accepted after
 *     any suffix or `-rN` and its digits do not affect the order; a version
 *     carrying one sorts just above the same version without. That rule is
 *     written from the apk-tools sources as remembered, not exercised against
 *     an apk binary.
 *
 * #StumpIndustriesLLC;)
 */

import { appSchemeForEcosystem, compareAppVersions, parsesAs, type AppVersionScheme } from "./osvAppVersion";

/** The distro orderings here, and the application-dependency ones in server/osvAppVersion.ts. */
export type VersionScheme = "dpkg" | "rpm" | "apk" | AppVersionScheme;
const DISTRO_SCHEMES: ReadonlySet<string> = new Set(["dpkg", "rpm", "apk"]);
/** An application-dependency ordering (npm, PyPI, Maven, …), as opposed to a distro package ordering. */
export const isAppScheme = (s: VersionScheme): s is AppVersionScheme => !DISTRO_SCHEMES.has(s);

/** OSV ecosystem family name (lower case, text before the first ":") -> scheme. */
const FAMILY_SCHEME: Readonly<Record<string, VersionScheme>> = {
  "debian": "dpkg",
  "ubuntu": "dpkg",
  "alpine": "apk",
  "wolfi": "apk",
  "chainguard": "apk",
  "alpaquita": "apk",
  "almalinux": "rpm",
  "rocky linux": "rpm",
  "red hat": "rpm",
  "suse": "rpm",
  "opensuse": "rpm",
  "mageia": "rpm",
  "openeuler": "rpm",
  "azure linux": "rpm",
};

/**
 * Which ordering applies to an OSV `affected[].package.ecosystem` string.
 * The part before the first ":" names the family; the release after it
 * ("22.04:LTS", "v3.18", "enterprise_linux:9::appstream") is ignored. Anything
 * that is neither a distro package ecosystem nor an application ecosystem with an
 * ordering in server/osvAppVersion.ts (npm, PyPI, Maven, Go, RubyGems, Packagist,
 * crates.io, NuGet) — Linux, GIT, Hex, Pub, … — is null.
 */
export function schemeForEcosystem(osvEcosystem: string): VersionScheme | null {
  if (typeof osvEcosystem !== "string") return null;
  const colon = osvEcosystem.indexOf(":");
  const family = (colon < 0 ? osvEcosystem : osvEcosystem.slice(0, colon)).trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(FAMILY_SCHEME, family)) return FAMILY_SCHEME[family];
  return appSchemeForEcosystem(osvEcosystem);
}

// ── character classes ────────────────────────────────────────────────────────
// ASCII only, matching the C locale-independent ctype the references use.

const isDigit = (c: number): boolean => c >= 48 && c <= 57;
const isLower = (c: number): boolean => c >= 97 && c <= 122;
const isAlpha = (c: number): boolean => isLower(c) || (c >= 65 && c <= 90);
const isAlnum = (c: number): boolean => isDigit(c) || isAlpha(c);
const isHex = (c: number): boolean => isDigit(c) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70);

const TILDE = 126;
const CARET = 94;

type Order = -1 | 0 | 1;

/** Raw UTF-16 code unit order: the documented fallback, and JS's own `<`. */
function lexical(a: string, b: string): Order {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Compare two canonical non-negative digit strings (no leading zeros; "0" is zero). */
function cmpDigits(a: string, b: string): Order {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1;
  return lexical(a, b);
}

/** A digit run with its leading zeros removed ("" and "000" both become "0"). */
function canonicalDigits(s: string): string {
  let i = 0;
  while (i < s.length - 1 && s.charCodeAt(i) === 48) i++;
  return s.length === 0 ? "0" : s.slice(i);
}

// ── dpkg ─────────────────────────────────────────────────────────────────────

interface DpkgVersion {
  epoch: number;
  upstream: string;
  revision: string;
}

const INT_MAX = 2147483647;

const isBlank = (c: number): boolean => c === 32 || (c >= 9 && c <= 13);

function trimBlank(s: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && isBlank(s.charCodeAt(start))) start++;
  while (end > start && isBlank(s.charCodeAt(end - 1))) end--;
  return s.slice(start, end);
}

/**
 * `[epoch:]upstream[-revision]`, split the way dpkg splits it: the epoch ends at
 * the FIRST colon, the revision starts after the LAST hyphen. Null where
 * `dpkg --compare-versions` itself reports a syntax error. A character that is
 * merely unusual (a version that does not start with a digit, an underscore) is
 * a dpkg WARNING, not an error, and compares normally; blanks inside the
 * version are an error.
 */
function parseDpkg(raw: string): DpkgVersion | null {
  const s = trimBlank(raw);
  if (s === "") return null;
  for (let i = 0; i < s.length; i++) if (isBlank(s.charCodeAt(i))) return null;
  let epoch = 0;
  let rest = s;
  const colon = s.indexOf(":");
  if (colon >= 0) {
    // dpkg reads the epoch with strtol, which also accepts one leading "+".
    const head = s.charCodeAt(0) === 43 ? s.slice(1, colon) : s.slice(0, colon);
    if (head === "") return null;
    for (let i = 0; i < head.length; i++) if (!isDigit(head.charCodeAt(i))) return null;
    const canonical = canonicalDigits(head);
    if (canonical.length > 10 || (canonical.length === 10 && canonical > String(INT_MAX))) return null;
    epoch = Number(canonical);
    rest = s.slice(colon + 1);
    if (rest === "") return null;
  }
  const hyphen = rest.lastIndexOf("-");
  const upstream = hyphen < 0 ? rest : rest.slice(0, hyphen);
  const revision = hyphen < 0 ? "" : rest.slice(hyphen + 1);
  if (upstream === "") return null;
  if (hyphen >= 0 && revision === "") return null;
  return { epoch, upstream, revision };
}

/** dpkg's `order()`: digits and end-of-string 0, letters their code, `~` below all, the rest above letters. */
function dpkgOrder(c: number): number {
  if (isDigit(c)) return 0;
  if (isAlpha(c)) return c;
  if (c === TILDE) return -1;
  return c + 256;
}

/** dpkg's `verrevcmp`: alternate a non-digit run (by `dpkgOrder`) and a digit run (numerically). */
function verrevcmp(a: string, b: string): Order {
  const na = a.length;
  const nb = b.length;
  let i = 0;
  let j = 0;
  while (i < na || j < nb) {
    let firstDiff = 0;
    while ((i < na && !isDigit(a.charCodeAt(i))) || (j < nb && !isDigit(b.charCodeAt(j)))) {
      const ac = i < na ? dpkgOrder(a.charCodeAt(i)) : 0;
      const bc = j < nb ? dpkgOrder(b.charCodeAt(j)) : 0;
      if (ac !== bc) return ac < bc ? -1 : 1;
      i++;
      j++;
    }
    while (i < na && a.charCodeAt(i) === 48) i++;
    while (j < nb && b.charCodeAt(j) === 48) j++;
    while (i < na && j < nb && isDigit(a.charCodeAt(i)) && isDigit(b.charCodeAt(j))) {
      if (firstDiff === 0) firstDiff = a.charCodeAt(i) - b.charCodeAt(j);
      i++;
      j++;
    }
    if (i < na && isDigit(a.charCodeAt(i))) return 1;
    if (j < nb && isDigit(b.charCodeAt(j))) return -1;
    if (firstDiff !== 0) return firstDiff < 0 ? -1 : 1;
  }
  return 0;
}

function compareDpkg(a: string, b: string): Order {
  // dpkg's own command line sorts "no version" below every version.
  if (a === "" || b === "") return a === b ? 0 : a === "" ? -1 : 1;
  const pa = parseDpkg(a);
  const pb = parseDpkg(b);
  if (pa === null || pb === null) {
    if (pa === null && pb === null) return lexical(a, b);
    return pa === null ? -1 : 1;
  }
  if (pa.epoch !== pb.epoch) return pa.epoch < pb.epoch ? -1 : 1;
  return verrevcmp(pa.upstream, pb.upstream) || verrevcmp(pa.revision, pb.revision);
}

// ── rpm ──────────────────────────────────────────────────────────────────────

/**
 * rpm's `rpmvercmp`. Segments are maximal runs of digits or of letters; every
 * other character separates them. A numeric segment beats an alphabetic one,
 * numbers compare as integers, `~` sorts below everything including the end of
 * the string, `^` sorts above the end of the string but below any real
 * segment, and when every segment matched the longer string is newer.
 */
function rpmvercmp(a: string, b: string): Order {
  if (a === b) return 0;
  const na = a.length;
  const nb = b.length;
  let i = 0;
  let j = 0;
  while (i < na || j < nb) {
    while (i < na && !isAlnum(a.charCodeAt(i)) && a.charCodeAt(i) !== TILDE && a.charCodeAt(i) !== CARET) i++;
    while (j < nb && !isAlnum(b.charCodeAt(j)) && b.charCodeAt(j) !== TILDE && b.charCodeAt(j) !== CARET) j++;
    // 0 means "end of string": a NUL cannot reach here, the loops above skip it.
    const ca = i < na ? a.charCodeAt(i) : 0;
    const cb = j < nb ? b.charCodeAt(j) : 0;

    if (ca === TILDE || cb === TILDE) {
      if (ca !== TILDE) return 1;
      if (cb !== TILDE) return -1;
      i++;
      j++;
      continue;
    }
    if (ca === CARET || cb === CARET) {
      if (ca === 0) return -1;
      if (cb === 0) return 1;
      if (ca !== CARET) return 1;
      if (cb !== CARET) return -1;
      i++;
      j++;
      continue;
    }
    if (ca === 0 || cb === 0) break;

    const numeric = isDigit(ca);
    let ei = i;
    let ej = j;
    if (numeric) {
      while (ei < na && isDigit(a.charCodeAt(ei))) ei++;
      while (ej < nb && isDigit(b.charCodeAt(ej))) ej++;
    } else {
      while (ei < na && isAlpha(a.charCodeAt(ei))) ei++;
      while (ej < nb && isAlpha(b.charCodeAt(ej))) ej++;
    }
    // The segments are different kinds: a number is newer than letters.
    if (ej === j) return numeric ? 1 : -1;
    const sa = a.slice(i, ei);
    const sb = b.slice(j, ej);
    const cmp = numeric ? cmpDigits(canonicalDigits(sa), canonicalDigits(sb)) : lexical(sa, sb);
    if (cmp !== 0) return cmp;
    i = ei;
    j = ej;
  }
  if (i >= na && j >= nb) return 0;
  return i >= na ? -1 : 1;
}

interface RpmEvr {
  epoch: string;
  version: string;
  /** Null when the string has no hyphen at all. */
  release: string | null;
}

/**
 * rpm's EVR split. An epoch is the leading run of digits when a colon follows
 * it; anything else is part of the version. The release starts after the last
 * hyphen that follows the epoch. A missing epoch is 0, and a missing release
 * is older than any release, even an empty one (rpm's own label comparison).
 * Note rpm's DEPENDENCY comparison instead lets a missing release match
 * anything, which cannot be an ordering; a package always has a release.
 */
function parseRpmEvr(raw: string): RpmEvr {
  let epoch = "0";
  let rest = raw;
  let k = 0;
  while (k < raw.length && isDigit(raw.charCodeAt(k))) k++;
  if (k < raw.length && raw.charCodeAt(k) === 58) {
    if (k > 0) epoch = canonicalDigits(raw.slice(0, k));
    rest = raw.slice(k + 1);
  }
  const hyphen = rest.lastIndexOf("-");
  if (hyphen < 0) return { epoch, version: rest, release: null };
  return { epoch, version: rest.slice(0, hyphen), release: rest.slice(hyphen + 1) };
}

function compareRpm(a: string, b: string): Order {
  const pa = parseRpmEvr(a);
  const pb = parseRpmEvr(b);
  const byVersion = cmpDigits(pa.epoch, pb.epoch) || rpmvercmp(pa.version, pb.version);
  if (byVersion !== 0) return byVersion;
  if (pa.release === null || pb.release === null) return pa.release === pb.release ? 0 : pa.release === null ? -1 : 1;
  return rpmvercmp(pa.release, pb.release);
}

// ── apk ──────────────────────────────────────────────────────────────────────
// The token machine of apk-tools' version.c. A version reads as
//   digits {.digits} [letter] {_suffix [digits]} [-rDIGITS] [~hash]
// and every token carries a type describing what the NEXT token is. Two
// versions are compared token by token on value, and when the values tie the
// type of the next token decides ("1.0" ends where "1.0.1" continues).

const T_INVALID = -1;
const T_DIGIT_OR_ZERO = 0;
const T_DIGIT = 1;
const T_LETTER = 2;
const T_SUFFIX = 3;
const T_SUFFIX_NO = 4;
const T_REVISION_NO = 5;
const T_HASH = 6;
const T_END = 7;

const APK_PRE_SUFFIXES = ["alpha", "beta", "pre", "rc"] as const;
const APK_POST_SUFFIXES = ["cvs", "svn", "git", "hg", "p"] as const;

interface ApkCursor {
  s: string;
  p: number;
  type: number;
}

/** Decide the type of the token at the cursor, given the type of the one just read. */
function apkNextToken(c: ApkCursor): void {
  const { s } = c;
  const type = c.type;
  let n = T_INVALID;
  if (c.p >= s.length) {
    n = T_END;
  } else {
    const ch = s.charCodeAt(c.p);
    if ((type === T_DIGIT || type === T_DIGIT_OR_ZERO) && isLower(ch)) {
      n = T_LETTER;
    } else if (type === T_LETTER && isDigit(ch)) {
      n = T_DIGIT;
    } else if (type === T_SUFFIX && isDigit(ch)) {
      n = T_SUFFIX_NO;
    } else {
      if (ch === 46) {
        n = T_DIGIT_OR_ZERO;
      } else if (ch === 95) {
        n = T_SUFFIX;
      } else if (ch === 45) {
        if (c.p + 1 < s.length && s.charCodeAt(c.p + 1) === 114) {
          n = T_REVISION_NO;
          c.p++;
        }
      } else if (ch === TILDE) {
        n = T_HASH;
      }
      c.p++;
    }
  }
  if (n < type) {
    const allowed =
      (n === T_DIGIT_OR_ZERO && type === T_DIGIT) ||
      (n === T_SUFFIX && type === T_SUFFIX_NO) ||
      (n === T_DIGIT && type === T_LETTER);
    if (!allowed) n = T_INVALID;
  }
  c.type = n;
}

/**
 * Read one token of the cursor's current type and return its value as a
 * canonical signed integer string, then advance the cursor's type to the next.
 * Values: a number, a letter's code, a suffix rank (alpha -4 .. rc -1, cvs 0 ..
 * p 4), or -N for a run of N leading zeros after a dot (so "1.02" < "1.1").
 */
function apkGetToken(c: ApkCursor): string {
  const { s } = c;
  if (c.p >= s.length) {
    c.type = T_END;
    return "0";
  }
  let i = c.p;
  let nextType = T_INVALID;
  let value: string;
  if (c.type === T_DIGIT_OR_ZERO && s.charCodeAt(i) === 48) {
    const start = i;
    while (i < s.length && s.charCodeAt(i) === 48) i++;
    nextType = T_DIGIT;
    value = "-" + String(i - start);
  } else if (c.type === T_DIGIT_OR_ZERO || c.type === T_DIGIT || c.type === T_SUFFIX_NO || c.type === T_REVISION_NO) {
    const start = i;
    while (i < s.length && isDigit(s.charCodeAt(i))) i++;
    value = canonicalDigits(s.slice(start, i));
  } else if (c.type === T_LETTER) {
    value = String(s.charCodeAt(i));
    i++;
  } else if (c.type === T_SUFFIX) {
    let rank = Number.NaN;
    for (let k = 0; k < APK_PRE_SUFFIXES.length; k++) {
      if (s.startsWith(APK_PRE_SUFFIXES[k], i)) {
        rank = k - APK_PRE_SUFFIXES.length;
        i += APK_PRE_SUFFIXES[k].length;
        break;
      }
    }
    if (Number.isNaN(rank)) {
      for (let k = 0; k < APK_POST_SUFFIXES.length; k++) {
        if (s.startsWith(APK_POST_SUFFIXES[k], i)) {
          rank = k;
          i += APK_POST_SUFFIXES[k].length;
          break;
        }
      }
    }
    if (Number.isNaN(rank)) {
      c.type = T_INVALID;
      return "-1";
    }
    value = String(rank);
  } else if (c.type === T_HASH) {
    while (i < s.length && isHex(s.charCodeAt(i))) i++;
    value = "0";
  } else {
    c.type = T_INVALID;
    return "-1";
  }
  c.p = i;
  if (c.p >= s.length) c.type = T_END;
  else if (nextType !== T_INVALID) c.type = nextType;
  else apkNextToken(c);
  return value;
}

/** Compare two canonical signed integer strings. */
function cmpSigned(a: string, b: string): Order {
  const an = a.charCodeAt(0) === 45;
  const bn = b.charCodeAt(0) === 45;
  if (an !== bn) return an ? -1 : 1;
  const m = cmpDigits(an ? a.slice(1) : a, bn ? b.slice(1) : b);
  if (m === 0) return 0;
  return an ? (m === 1 ? -1 : 1) : m;
}

function compareApk(a: string, b: string): Order {
  const ca: ApkCursor = { s: a, p: 0, type: T_DIGIT };
  const cb: ApkCursor = { s: b, p: 0, type: T_DIGIT };
  let av = "0";
  let bv = "0";
  while (ca.type === cb.type && ca.type !== T_END && ca.type !== T_INVALID && av === bv) {
    av = apkGetToken(ca);
    bv = apkGetToken(cb);
  }
  const byValue = cmpSigned(av, bv);
  if (byValue !== 0) return byValue;
  if (ca.type === cb.type) return ca.type === T_INVALID ? lexical(a, b) : 0;
  // Equal so far and one side goes on. The longer version is newer unless what
  // follows is a pre-release suffix (an unknown suffix reads as one, as in apk).
  const ta = cb.type === T_END ? skipEmptyDigit(ca) : ca;
  const tb = ca.type === T_END ? skipEmptyDigit(cb) : cb;
  if (ta.type === T_SUFFIX && cmpSigned(apkGetToken({ s: a, p: ta.p, type: ta.type }), "0") < 0) return -1;
  if (tb.type === T_SUFFIX && cmpSigned(apkGetToken({ s: b, p: tb.p, type: tb.type }), "0") < 0) return 1;
  return ta.type > tb.type ? -1 : 1;
}

/**
 * A run of leading zeros ("1.0", "1.02") leaves a digit token pending, and when
 * no digit follows that token is empty. Against another number it still counts
 * (it is what ranks "1.0.1" below "1.06"). Against the END of the other
 * version it must not, or "1.0_rc1" would outrank "1.0" while "1.1_rc1" does
 * not outrank "1.1": step over it and judge the token that really follows.
 */
function skipEmptyDigit(c: ApkCursor): ApkCursor {
  if (c.type !== T_DIGIT || c.p >= c.s.length || isDigit(c.s.charCodeAt(c.p))) return c;
  const next: ApkCursor = { s: c.s, p: c.p, type: c.type };
  apkGetToken(next);
  return next;
}

// ── the public ordering ──────────────────────────────────────────────────────

/**
 * Total preorder over version strings of one scheme: -1 when `a` is older than
 * `b`, 1 when newer, 0 when they sort equal (which is not always string
 * equality: dpkg `1.0` = `1.00`, rpm `1.0` = `1_0`, a `0:` epoch is the same as
 * none). Never throws, whatever the input; see the header for what each scheme
 * does with strings it cannot parse.
 */
export function compareVersions(scheme: VersionScheme, a: string, b: string): -1 | 0 | 1 {
  const x = typeof a === "string" ? a : "";
  const y = typeof b === "string" ? b : "";
  switch (scheme) {
    case "dpkg": return compareDpkg(x, y);
    case "rpm": return compareRpm(x, y);
    case "apk": return compareApk(x, y);
    case "semver": case "pep440": case "maven": case "nuget": case "rubygems": case "packagist":
      return compareAppVersions(scheme, x, y);
    default: return lexical(x, y);
  }
}

// ── OSV ranges ───────────────────────────────────────────────────────────────

export interface OsvRangeEvent { introduced?: string; fixed?: string; last_affected?: string; limit?: string }
export interface OsvRange { type?: string; events?: OsvRangeEvent[] }

type EventKind = "introduced" | "last_affected" | "fixed" | "limit";

/** Position among events that name the same version: [introduced X, fixed X] must be empty. */
const KIND_RANK: Readonly<Record<EventKind, number>> = { introduced: 0, last_affected: 1, fixed: 2, limit: 3 };
const EVENT_KINDS = Object.keys(KIND_RANK) as EventKind[];

interface RangeEvent {
  kind: EventKind;
  value: string;
}

/**
 * The usable events of one range. An event is skipped, never fatal, when it is
 * not an object, names no recognised key, names more than one (the schema says
 * exactly one), or carries a value that is not a non-blank string.
 */
function usableEvents(events: unknown): RangeEvent[] {
  if (!Array.isArray(events)) return [];
  const out: RangeEvent[] = [];
  for (const raw of events as unknown[]) {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) continue;
    const record = raw as Record<string, unknown>;
    const named = EVENT_KINDS.filter((k) => Object.prototype.hasOwnProperty.call(record, k));
    if (named.length !== 1) continue;
    const value = record[named[0]];
    if (typeof value !== "string" || value.trim() === "") continue;
    out.push({ kind: named[0], value });
  }
  return out;
}

/** OSV's `introduced: "0"` means "from the first release", whatever the scheme thinks of "0". */
const isBeginning = (e: RangeEvent): boolean => e.kind === "introduced" && e.value.trim() === "0";

function inEcosystemRange(schemeIn: VersionScheme, version: string, range: unknown): boolean {
  if (typeof range !== "object" || range === null || Array.isArray(range)) return false;
  const r = range as { type?: unknown; events?: unknown };
  const type = typeof r.type === "string" ? r.type.toUpperCase() : "";
  // A SEMVER range is ordered by SemVer whatever the ecosystem (OSV schema);
  // distro records carry none, and are evaluated exactly as before.
  if (type !== "ECOSYSTEM" && !(type === "SEMVER" && isAppScheme(schemeIn))) return false;
  const scheme: VersionScheme = type === "SEMVER" ? "semver" : schemeIn;
  // A version this ordering cannot read is never placed inside a range.
  if (isAppScheme(scheme) && !parsesAs(scheme, version)) return false;
  const events = usableEvents(r.events);
  events.sort((x, y) => {
    const bx = isBeginning(x);
    const by = isBeginning(y);
    if (bx !== by) return bx ? -1 : 1;
    const byVersion = bx ? 0 : compareVersions(scheme, x.value, y.value);
    return byVersion !== 0 ? byVersion : KIND_RANK[x.kind] - KIND_RANK[y.kind];
  });
  let affected = false;
  for (const e of events) {
    if (e.kind === "introduced") {
      if (isBeginning(e) || compareVersions(scheme, version, e.value) >= 0) affected = true;
    } else if (e.kind === "fixed") {
      if (compareVersions(scheme, version, e.value) >= 0) affected = false;
    } else if (e.kind === "last_affected") {
      if (compareVersions(scheme, version, e.value) > 0) affected = false;
    } else if (compareVersions(scheme, version, e.value) >= 0) {
      affected = false;
    }
  }
  return affected;
}

/**
 * Is `version` inside any of `ranges` (an OSV `affected[].ranges` array)?
 *
 * ECOSYSTEM ranges are evaluated in the ecosystem's ordering, and for an
 * application ecosystem a SEMVER range in SemVer's; a GIT range never is (it
 * names commits), and a SEMVER range is never tested against a distro package
 * version. Events are sorted by version and walked
 * once, OSV's own algorithm: `introduced` at or below the version turns
 * affected on, `fixed` or `limit` at or below it turns it off, `last_affected`
 * below it turns it off. Because the walk visits every event, a range of
 * several disjoint introduced/fixed pairs answers correctly for the version
 * in any of them. An event that is malformed is skipped; a range with no
 * usable events, malformed `ranges`, or an empty `version` (nothing installed
 * to test) is simply not a match.
 */
export function versionInRanges(scheme: VersionScheme, version: string, ranges: unknown): boolean {
  if (typeof version !== "string" || version.trim() === "") return false;
  if (!Array.isArray(ranges)) return false;
  for (const range of ranges as unknown[]) {
    if (inEcosystemRange(scheme, version, range)) return true;
  }
  return false;
}
