/**
 * An OSV record can be evaluated locally: the three distro version orderings
 * and the OSV range walk in server/osvVersion.ts.
 *
 * WHY THIS IS A GATE. A version comparison that is almost right is the worst
 * kind of wrong: every verdict it gets wrong is a vulnerable host reported as
 * patched (or the reverse) with nothing on the screen to say so. The orderings
 * are ports of dpkg, rpm and apk-tools; this file pins them from ground truth
 * that does not depend on the port being correct:
 *
 *   1. dpkg    tests/fixtures/osv-version/dpkg-vectors.tsv holds 600 pairs of
 *              real Debian/Ubuntu version strings (and edits of them) with the
 *              verdict `dpkg --compare-versions` gave. The binary is NOT needed
 *              to run this file; README.md next to the vectors has the loop that
 *              re-verifies them where dpkg is installed.
 *   2. all     named-vectors.json: the cases a reader can check by eye, each
 *              with its reason. The dpkg and rpm rows were checked against the
 *              real tools; the apk rows against apk-tools' published vectors
 *              (no apk binary was available), and the file says which is which.
 *   3. all     properties over seeded random strings: never throws, reflexive,
 *              antisymmetric, transitive (a sorted list is consistent for every
 *              pair), whatever the input. `Array.sort` and the OSV event walk
 *              both assume this.
 *   4. ranges  versionInRanges on hand-built OSV ranges, then on ten real,
 *              trimmed OSV records (Debian, Ubuntu, Alpine, AlmaLinux, Rocky,
 *              Red Hat, SUSE) with a verdict written down for every boundary.
 *
 * Standalone: no database, no network, no server boot, no dpkg.
 * Run: npx tsx tests/osv-version.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { compareVersions, schemeForEcosystem, versionInRanges } from "../server/osvVersion";
import type { VersionScheme } from "../server/osvVersion";

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "osv-version");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string, detail?: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}
function eq<T>(got: T, want: T, msg: string): void {
  ok(got === want, msg, `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
}

/** Run `check` over every item; one assertion for the lot, naming the first few that failed. */
function all<T>(msg: string, items: readonly T[], check: (item: T) => boolean, show: (item: T) => string): void {
  const bad = items.filter((item) => !check(item));
  ok(bad.length === 0, `${msg} (${items.length} checked)`, `${bad.length} failed, e.g. ${bad.slice(0, 4).map(show).join("; ")}`);
}

const SCHEMES: VersionScheme[] = ["dpkg", "rpm", "apk"];

// ── fixtures ─────────────────────────────────────────────────────────────────

type Sign = -1 | 0 | 1;
type VectorRow = { a: string; b: string; want: Sign; note: string };

const asObject = (x: unknown): Record<string, unknown> =>
  typeof x === "object" && x !== null && !Array.isArray(x) ? (x as Record<string, unknown>) : {};

function toRows(x: unknown): VectorRow[] {
  if (!Array.isArray(x)) throw new Error("vectors: not an array");
  return (x as unknown[]).map((r) => {
    if (!Array.isArray(r) || typeof r[0] !== "string" || typeof r[1] !== "string" || ![-1, 0, 1].includes(r[2] as number)) {
      throw new Error(`vectors: bad row ${JSON.stringify(r)}`);
    }
    return { a: r[0], b: r[1], want: r[2] as Sign, note: typeof r[3] === "string" ? r[3] : "" };
  });
}

const named = asObject(JSON.parse(readFileSync(join(FIXTURES, "named-vectors.json"), "utf8")));
const NAMED: Record<VersionScheme, VectorRow[]> = { dpkg: toRows(named.dpkg), rpm: toRows(named.rpm), apk: toRows(named.apk) };

/** The verdicts `dpkg --compare-versions` gave. Fields are NOT trimmed: some strings carry blanks. */
const DPKG_TSV: VectorRow[] = readFileSync(join(FIXTURES, "dpkg-vectors.tsv"), "utf8")
  .split("\n")
  .filter((l) => l !== "" && !l.startsWith("#"))
  .map((l) => {
    const [a, b, v] = l.split("\t");
    return { a, b, want: Number(v) as Sign, note: "" };
  });

// ── 1. ecosystem → scheme ────────────────────────────────────────────────────
console.log("\n=== an OSV ecosystem string names the version ordering to use ===");
{
  const table: Array<[string, VersionScheme | null]> = [
    ["Debian:12", "dpkg"], ["Debian", "dpkg"], ["debian:11", "dpkg"], ["DEBIAN:13", "dpkg"],
    ["Ubuntu:22.04:LTS", "dpkg"], ["Ubuntu:Pro:16.04:LTS", "dpkg"], ["ubuntu", "dpkg"],
    ["Alpine:v3.18", "apk"], ["Alpine", "apk"], ["Wolfi", "apk"], ["Chainguard", "apk"], ["Alpaquita:glibc:23", "apk"],
    ["AlmaLinux:8", "rpm"], ["Rocky Linux:9", "rpm"], ["Red Hat:enterprise_linux:9::appstream", "rpm"],
    ["SUSE:Linux Enterprise Server 15 SP5", "rpm"], ["openSUSE:Leap 15.5", "rpm"], ["Mageia:9", "rpm"],
    ["openEuler:22.03-LTS", "rpm"], ["Azure Linux:3.0", "rpm"], ["rocky linux:8", "rpm"], [" Debian :12", "dpkg"],
    // Application ecosystems have orderings of their own now (server/osvAppVersion.ts,
    // tests/osv-app-version.test.ts); the ones with none stay null.
    ["npm", "semver"], ["PyPI", "pep440"], ["Go", "semver"], ["crates.io", "semver"], ["Maven", "maven"],
    ["NuGet", "nuget"], ["RubyGems", "rubygems"], ["Packagist", "packagist"],
    ["Linux", null], ["GIT", null], ["Hex", null], ["Pub", null], ["Hackage", null],
    ["", null], [":", null], [":Debian", null], ["   ", null],
    ["constructor", null], ["__proto__", null], ["toString", null], ["hasOwnProperty:1", null],
  ];
  all("every ecosystem maps to the documented scheme (or null)", table, ([eco, want]) => schemeForEcosystem(eco) === want,
    ([eco, want]) => `${JSON.stringify(eco)} -> ${schemeForEcosystem(eco)}, want ${want}`);
  ok(schemeForEcosystem(undefined as unknown as string) === null && schemeForEcosystem(5 as unknown as string) === null,
    "a non-string ecosystem is null, not an exception");
}

// ── 2. dpkg ──────────────────────────────────────────────────────────────────
const both = (scheme: VersionScheme, r: VectorRow): boolean =>
  compareVersions(scheme, r.a, r.b) === r.want && compareVersions(scheme, r.b, r.a) === -r.want;
const showRow = (r: VectorRow): string => `${JSON.stringify([r.a, r.b])} want ${r.want}${r.note ? ` (${r.note})` : ""}`;

console.log("\n=== dpkg: the ordering dpkg itself gives ===");
{
  ok(DPKG_TSV.length >= 500, `the committed dpkg verdict file has at least 500 pairs (${DPKG_TSV.length})`);
  ok(DPKG_TSV.filter((r) => r.a.includes("~") || r.b.includes("~")).length >= 50, "the dpkg verdict file exercises the tilde (50+ pairs)");
  ok(DPKG_TSV.filter((r) => /^[0-9]+:/.test(r.a) || /^[0-9]+:/.test(r.b)).length >= 50, "the dpkg verdict file exercises epochs (50+ pairs)");
  ok([-1, 0, 1].every((s) => DPKG_TSV.some((r) => r.want === s)), "the dpkg verdict file has pairs of every verdict (older, equal, newer)");
  all("every committed `dpkg --compare-versions` verdict is reproduced, in both directions", DPKG_TSV, (r) => both("dpkg", r), showRow);
  all("every named dpkg vector holds, in both directions", NAMED.dpkg, (r) => both("dpkg", r), showRow);
  eq(compareVersions("dpkg", "1.0~rc1", "1.0"), -1, "1.0~rc1 is OLDER than 1.0");
  eq(compareVersions("dpkg", "1:1.0", "9.9"), 1, "an epoch outranks any upstream version");
  eq(compareVersions("dpkg", "1.0-1-1", "1.0-2"), 1, "the revision starts after the LAST hyphen");
}

console.log("\n=== dpkg: strings dpkg itself refuses still order, deterministically ===");
{
  // `dpkg --compare-versions` exits 2 on each of these.
  const refused = ["a:1.0", "1:", ":1.0", "1.0-", "-1", "1.0 1", "2147483648:1"];
  all("a refused string sorts before every parseable one, even when its characters sort after", refused,
    (s) => compareVersions("dpkg", s, "0") === -1 && compareVersions("dpkg", "0", s) === 1 && compareVersions("dpkg", s, "~") === -1,
    (s) => JSON.stringify(s));
  eq(compareVersions("dpkg", "a:1", "b:1"), -1, "two refused strings fall back to raw string order");
  eq(compareVersions("dpkg", "b:1", "a:1"), 1, "...in both directions");
  eq(compareVersions("dpkg", "a:1", "a:1"), 0, "...and equal strings are equal");
  eq(compareVersions("dpkg", "", "a:1"), -1, "the empty string, dpkg's \"no version\", sorts below even a refused string");
  eq(compareVersions("dpkg", "   ", "1"), -1, "a string of only blanks is refused (not blank), so it sorts below a version");
}

// ── 3. rpm ───────────────────────────────────────────────────────────────────
console.log("\n=== rpm: rpmvercmp and the epoch:version-release shape ===");
{
  all("every named rpm vector holds, in both directions (rpm's own rpmvercmp.at cases and EVR cases)", NAMED.rpm, (r) => both("rpm", r), showRow);
  eq(compareVersions("rpm", "2:1.0-1.el9", "1:9.9-1.el9"), 1, "2:1.0-1.el9 is newer than 1:9.9-1.el9 (epoch first)");
  eq(compareVersions("rpm", "0:1.2.3-4.el9_2", "1.2.3-4.el9_2"), 0, "an explicit 0: epoch equals none");
  eq(compareVersions("rpm", "1.0-20000000000000000001", "1.0-20000000000000000002"), -1, "20-digit segments are compared as digit strings, not floats");
  eq(compareVersions("rpm", "1.0^git1", "1.0"), 1, "1.0^git1 is newer than 1.0 (caret)");
  eq(compareVersions("rpm", "1.0^", "1.0"), 1, "a lone trailing caret is newer than the end of the string");
  eq(compareVersions("rpm", "1.0^git1", "1.0.1"), -1, "...but older than the next real segment");
  eq(compareVersions("rpm", "1.0^20160102", "1.0^20160101^git1"), 1, "snapshot dates after a caret compare as numbers, before any later caret");
  eq(compareVersions("rpm", "1.0~rc1", "1.0"), -1, "1.0~rc1 is older than 1.0 (tilde)");
  eq(compareVersions("rpm", "@@@", ""), 0, "a string of separators equals the empty string: rpm has no unparseable input");
}

// ── 4. apk ───────────────────────────────────────────────────────────────────
console.log("\n=== apk: apk-tools' version.c ===");
{
  all("every named apk vector holds, in both directions", NAMED.apk, (r) => both("apk", r), showRow);
  const chain = ["1.0_alpha", "1.0_beta", "1.0_pre", "1.0_rc", "1.0", "1.0_cvs", "1.0_svn", "1.0_git", "1.0_hg", "1.0_p"];
  ok(chain.every((v, i) => i === 0 || compareVersions("apk", chain[i - 1], v) === -1),
    "suffix order: _alpha < _beta < _pre < _rc < (none) < _cvs < _svn < _git < _hg < _p");
  eq(compareVersions("apk", "1.0_p1", "1.0"), 1, "_p1 is newer than no suffix");
  eq(compareVersions("apk", "1.0_alpha1", "1.0"), -1, "_alpha1 is older than no suffix");
  eq(compareVersions("apk", "1.1_alpha1", "1.1"), -1, "...for a version that does not end in a zero too");
  eq(compareVersions("apk", "1.0.1", "1.06-r1"), -1, "1.0.1 is older than 1.06-r1 (a zero run is a token of its own)");
  eq(compareVersions("apk", "1.0bc", "1.0bd"), -1, "two invalid versions the token machine cannot tell apart compare as raw strings");
  eq(compareVersions("apk", "1.0bd", "1.0bc"), 1, "...in both directions");
}

// ── 5. never throws ──────────────────────────────────────────────────────────
console.log("\n=== compareVersions never throws, for any string ===");
{
  const hostile = [
    "", " ", "\t\n", "\0", "\0\0\0", "1\u00002", "~", "~~~~", "^", "^^^", ":", "::", "-", "--", "_", "__", ".", "..", "-r", "-r1", "~abc",
    "0", "00000", "9".repeat(60), "1.".repeat(40), "1:".repeat(40), "-".repeat(40), "~".repeat(40), "a".repeat(40),
    "\ud800", "\udfff", "é", "\u{1F600}", "٣.٤", "1.0\u{1F600}", "‮1.0", "__proto__", "constructor", "toString", "1.0-r999999999999999999999999",
    "_alpha", "_unknown", "1_", "1_alpha_", "1.0_alpha_beta_pre_rc_cvs_svn_git_hg_p", "2147483648:1", "99999999999999999999:1",
  ];
  const big = ["9".repeat(1_000_000), "~".repeat(500_000), "1.".repeat(250_000), "1:".repeat(250_000), "a-".repeat(250_000), "_p".repeat(250_000), "1".repeat(1_000_000) + ".0_rc1-r1"];
  let threw = 0, odd = 0, calls = 0;
  const probe = (s: VersionScheme, a: string, b: string): void => {
    calls++;
    try {
      const r = compareVersions(s, a, b);
      if (r !== -1 && r !== 0 && r !== 1) odd++;
      if (Object.is(r, -0)) odd++;
    } catch { threw++; }
  };
  for (const s of SCHEMES) {
    for (const a of hostile) for (const b of hostile) probe(s, a, b);
    for (const a of big) { probe(s, a, "1.0"); probe(s, "1.0", a); probe(s, a, a); probe(s, a, big[0]); }
  }
  eq(threw, 0, `no exception from ${calls} comparisons of hostile and million-character strings`);
  eq(odd, 0, "every answer is exactly -1, 0 or 1 (never -0, NaN or another number)");
  for (const s of SCHEMES) {
    eq(compareVersions(s, "9".repeat(1_000_000) + "1", "9".repeat(1_000_000)), 1, `${s}: a million-digit number plus one more digit is bigger`);
  }
  const garbage = [undefined, null, 5, {}, []] as unknown[];
  all("a non-string argument is read as the empty string, not an exception", garbage,
    (g) => SCHEMES.every((s) => compareVersions(s, g as string, "") === 0 && compareVersions(s, "", g as string) === 0),
    (g) => JSON.stringify(g));
}

// ── 6. properties ────────────────────────────────────────────────────────────
console.log("\n=== compareVersions is a total order: reflexive, antisymmetric, transitive ===");
{
  // mulberry32: tiny, seeded, no dependency.
  function prng(seed: number): () => number {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  const WIDE = Array.from({ length: 128 }, (_, i) => String.fromCharCode(i)).join("") + "éÿ\u{1F600}";
  const pickOf = (r: () => number, xs: readonly string[]): string => xs[Math.floor(r() * xs.length)];
  const randomOver = (r: () => number, alphabet: string, max: number): string => {
    let out = "";
    const n = Math.floor(r() * (max + 1));
    for (let i = 0; i < n; i++) out += alphabet[Math.floor(r() * alphabet.length)];
    return out;
  };
  const NUM = ["0", "00", "1", "2", "10", "01", "007", "99", "123456789012345678901234567890"];
  const structured: Record<VersionScheme, (r: () => number) => string> = {
    dpkg: (r) => (r() < 0.3 ? pickOf(r, NUM) + ":" : "") + pickOf(r, NUM) + pickOf(r, ["", ".", "~", "+", "a", ".b", "~rc", "+dfsg"]) + pickOf(r, NUM) + (r() < 0.5 ? "-" + pickOf(r, ["1", "0", "1ubuntu1", "2~bpo1", "1.1", ""]) : ""),
    rpm: (r) => (r() < 0.3 ? pickOf(r, NUM) + ":" : "") + pickOf(r, NUM) + pickOf(r, ["", ".", "~", "^", "_", "a", ".rc", "^git"]) + pickOf(r, NUM) + (r() < 0.6 ? "-" + pickOf(r, NUM) + pickOf(r, [".el9", ".el8_8", "", "~bpo", "^1"]) : ""),
    apk: (r) => {
      let s = pickOf(r, NUM);
      for (let i = Math.floor(r() * 4); i > 0; i--) s += "." + pickOf(r, NUM);
      if (r() < 0.3) s += pickOf(r, ["a", "b", "z"]);
      for (let i = Math.floor(r() * 3); i > 0; i--) s += "_" + pickOf(r, ["alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p", "foo"]) + (r() < 0.6 ? pickOf(r, NUM) : "");
      if (r() < 0.4) s += "~" + pickOf(r, ["abc", "0", "dead"]);
      if (r() < 0.5) s += "-r" + pickOf(r, NUM);
      if (r() < 0.15) s += pickOf(r, ["-r1", ".1", "_p", "A", "-", "-x", "~abc"]);
      return s;
    },
  };
  const ALPHABETS = ["0012349abcpz.._-~^:+rRA", "0123456789.-", WIDE];

  for (const scheme of SCHEMES) {
    const r = prng(0x5eed + scheme.length * 7919 + scheme.charCodeAt(0));
    const xs: string[] = [];
    for (let i = 0; i < 100; i++) xs.push(randomOver(r, ALPHABETS[i % ALPHABETS.length], 9));
    for (let i = 0; i < 200; i++) xs.push(structured[scheme](r));
    const cmp = (a: string, b: string): Sign => compareVersions(scheme, a, b);

    let reflexive = 0, antisymmetric = 0, threw = 0;
    for (const a of xs) {
      try {
        if (cmp(a, a) !== 0) reflexive++;
        for (const b of xs) if (cmp(a, b) !== -cmp(b, a)) antisymmetric++;
      } catch { threw++; }
    }
    eq(threw, 0, `${scheme}: no exception over ${xs.length} random strings`);
    eq(reflexive, 0, `${scheme}: every string equals itself`);
    eq(antisymmetric, 0, `${scheme}: compare(a,b) = -compare(b,a) for all ${xs.length * xs.length} ordered pairs`);

    // A sort is only consistent when the order is transitive: after sorting, no later element may sort below an earlier one.
    const sorted = xs.slice().sort(cmp);
    let inverted = 0;
    for (let i = 0; i < sorted.length; i++) for (let j = i + 1; j < sorted.length; j++) if (cmp(sorted[i], sorted[j]) > 0) inverted++;
    eq(inverted, 0, `${scheme}: a sorted list has no inverted pair among its ${(sorted.length * (sorted.length - 1)) / 2} pairs (transitive)`);

    let brokenTriple = 0, brokenCongruence = 0;
    for (let t = 0; t < 20000; t++) {
      const a = pickOf(r, xs), b = pickOf(r, xs), c = pickOf(r, xs);
      if (cmp(a, b) <= 0 && cmp(b, c) <= 0 && cmp(a, c) > 0) brokenTriple++;
      if (cmp(a, b) === 0 && cmp(a, c) !== cmp(b, c)) brokenCongruence++;
    }
    eq(brokenTriple, 0, `${scheme}: a <= b and b <= c always give a <= c (20000 random triples)`);
    eq(brokenCongruence, 0, `${scheme}: strings that compare equal compare the same against everything else`);
  }
}

// ── 7. the OSV range walk ────────────────────────────────────────────────────
console.log("\n=== versionInRanges: OSV's evaluation of introduced / fixed / last_affected / limit ===");
{
  const R = (...events: unknown[]) => ({ type: "ECOSYSTEM", events });
  const inR = (scheme: VersionScheme, v: string, ...ranges: unknown[]): boolean => versionInRanges(scheme, v, ranges);

  // introduced 0 .. fixed 2.0
  const simple = R({ introduced: "0" }, { fixed: "2.0" });
  eq(inR("dpkg", "1.9", simple), true, "introduced 0, fixed 2.0: 1.9 is affected");
  eq(inR("dpkg", "2.0", simple), false, "...the fixed version itself is not (fixed is exclusive)");
  eq(inR("dpkg", "2.0-1", simple), false, "...nor is a later revision of it");
  eq(inR("dpkg", "2.1", simple), false, "...nor anything newer");
  eq(inR("dpkg", "2.0~rc1", simple), true, "...but a pre-release of the fixed version is (tilde sorts before)");
  eq(inR("dpkg", "0~rc1", simple), true, "introduced 0 means from the beginning, even below the literal version 0");
  eq(inR("rpm", "0~rc1", simple), true, "...for rpm too");
  eq(inR("apk", "0.0.1", simple), true, "...and for apk");

  // introduced 1.0 .. fixed 2.0
  const window = R({ introduced: "1.0" }, { fixed: "2.0" });
  eq(inR("dpkg", "0.9", window), false, "introduced 1.0: below it is not affected");
  eq(inR("dpkg", "1.0", window), true, "...the introduced version itself is");
  eq(inR("dpkg", "1.5", window), true, "...and so is everything up to the fix");
  eq(inR("dpkg", "2.0", window), false, "...which is exclusive");

  // several disjoint windows in one range
  const disjoint = R({ introduced: "1.0" }, { fixed: "2.0" }, { introduced: "3.0" }, { fixed: "4.0" });
  all("two disjoint introduced/fixed pairs in one range: each window answers", [["0.5", false], ["1.5", true], ["2.0", false], ["2.5", false], ["3.0", true], ["3.5", true], ["4.0", false], ["5.0", false]] as Array<[string, boolean]>,
    ([v, want]) => inR("dpkg", v, disjoint) === want, ([v, want]) => `${v} want ${want}`);
  const three = R({ introduced: "1" }, { fixed: "2" }, { introduced: "3" }, { fixed: "4" }, { introduced: "5" });
  eq(inR("dpkg", "9", three), true, "a final introduced with no fix is open-ended");
  eq(inR("dpkg", "4.5", three), false, "...and the gap before it is clean");

  // sorting: events arrive in any order
  eq(inR("dpkg", "1.5", R({ fixed: "2.0" }, { introduced: "0" })), true, "events are sorted before the walk: [fixed, introduced] works");
  eq(inR("dpkg", "3.5", R({ fixed: "4.0" }, { introduced: "3.0" }, { fixed: "2.0" }, { introduced: "1.0" })), true, "...so does a shuffled pair of windows");
  eq(inR("dpkg", "2.5", R({ fixed: "4.0" }, { introduced: "3.0" }, { fixed: "2.0" }, { introduced: "1.0" })), false, "...and the gap between them is clean");

  // [introduced X, fixed X] is empty
  const empty = R({ introduced: "2.0" }, { fixed: "2.0" });
  all("[introduced X, fixed X] affects nothing", ["1.9", "2.0", "2.0-1", "2.1"], (v) => inR("dpkg", v, empty) === false, (v) => v);
  eq(inR("dpkg", "2.0", R({ fixed: "2.0" }, { introduced: "2.0" })), false, "...whichever order the two events are listed in");

  // last_affected is inclusive
  const last = R({ introduced: "0" }, { last_affected: "2.0" });
  eq(inR("dpkg", "2.0", last), true, "last_affected: the version itself is affected");
  eq(inR("dpkg", "1.0", last), true, "...and so is everything below");
  eq(inR("dpkg", "2.0-1", last), false, "...but a revision above it is not");
  eq(inR("dpkg", "2.0", R({ introduced: "2.0" }, { last_affected: "2.0" })), true, "[introduced X, last_affected X] is exactly X");

  // limit
  const limited = R({ introduced: "0" }, { limit: "2.0" });
  eq(inR("dpkg", "1.9", limited), true, "limit: below it is affected");
  eq(inR("dpkg", "2.0", limited), false, "...at it and above is not");

  // open-ended
  eq(inR("dpkg", "999.0", R({ introduced: "0" })), true, "introduced with no end affects every version");

  // only ECOSYSTEM ranges count
  const git = { type: "GIT", repo: "https://example.invalid/x", events: [{ introduced: "0" }, { fixed: "deadbeef" }] };
  const semver = { type: "SEMVER", events: [{ introduced: "0" }] };
  eq(inR("dpkg", "1.0", git), false, "a GIT range is ignored");
  eq(inR("dpkg", "1.0", semver), false, "a SEMVER range is ignored");
  eq(inR("dpkg", "1.0", { events: [{ introduced: "0" }] }), false, "a range with no type is ignored");
  eq(inR("dpkg", "1.0", { type: "ecosystem", events: [{ introduced: "0" }] }), true, "the type is matched case-insensitively");
  eq(inR("dpkg", "1.0", git, simple), true, "ranges are OR-ed: a later ECOSYSTEM range still counts after a GIT one");
  eq(inR("dpkg", "5.0", R({ introduced: "0" }, { fixed: "2.0" }), R({ introduced: "4.0" }, { fixed: "6.0" })), true, "...and a second ECOSYSTEM range catches what the first misses");
  eq(inR("dpkg", "3.0", R({ introduced: "0" }, { fixed: "2.0" }), R({ introduced: "4.0" }, { fixed: "6.0" })), false, "...while a version in neither is clean");

  // malformed input is skipped, never fatal
  const malformed: Array<[string, unknown]> = [
    ["undefined", undefined], ["null", null], ["a string", "ECOSYSTEM"], ["a number", 5], ["an object", { type: "ECOSYSTEM" }], ["an empty array", []],
    ["a null range", [null]], ["a range that is an array", [[{ introduced: "0" }]]], ["events not an array", [{ type: "ECOSYSTEM", events: "introduced" }]],
    ["events missing", [{ type: "ECOSYSTEM" }]], ["empty events", [R()]], ["a type that is not a string", [{ type: 5, events: [{ introduced: "0" }] }]],
  ];
  all("malformed ranges answer false and never throw", malformed, ([, v]) => SCHEMES.every((s) => versionInRanges(s, "1.0", v) === false), ([name]) => name);
  const messy = R({ fixed: 5 }, null, "x", [], {}, { bogus: "1" }, { introduced: "0" }, { introduced: "" }, { fixed: "  " }, { introduced: "0", fixed: "1.0" }, { fixed: "2.0" }, { introduced: { v: 1 } });
  eq(inR("dpkg", "1.5", messy), true, "bad events are skipped and the good ones around them still count (affected below the fix)");
  eq(inR("dpkg", "2.0", messy), false, "...and the fix still ends it");
  eq(inR("dpkg", "1.5", R({ introduced: "0", fixed: "1.0" })), false, "an event naming two keys is malformed and skipped entirely");
  eq(versionInRanges("dpkg", "", [simple]), false, "an empty installed version is never inside a range");
  eq(versionInRanges("dpkg", "   ", [simple]), false, "...nor is a blank one");
  eq(versionInRanges("dpkg", undefined as unknown as string, [simple]), false, "...nor a missing one");

  // the same walk under the other orderings
  eq(inR("rpm", "2.28-225.el8_8.5", R({ introduced: "0" }, { fixed: "0:2.28-225.el8_8.6" })), true, "rpm: an installed build below the fix, written without its epoch");
  eq(inR("rpm", "2.28-225.el8_8.6", R({ introduced: "0" }, { fixed: "0:2.28-225.el8_8.6" })), false, "rpm: the fixed build");
  eq(inR("apk", "4.14.5-r0", R({ introduced: "3.2" }, { fixed: "4.14.5-r0" })), false, "apk: the fixed build");
  eq(inR("apk", "4.14.4-r12", R({ introduced: "3.2" }, { fixed: "4.14.5-r0" })), true, "apk: one release below it");

  // a long range: thousands of windows
  const events: Array<Record<string, string>> = [];
  for (let k = 0; k < 3000; k++) { events.push({ introduced: String(3 * k) }, { fixed: String(3 * k + 1) }); }
  for (let i = events.length - 1; i > 0; i--) { const j = (i * 7919) % (i + 1); [events[i], events[j]] = [events[j], events[i]]; }
  const long = { type: "ECOSYSTEM", events };
  eq(inR("dpkg", "4500.5", long), true, "3000 shuffled windows: a version inside one is affected");
  eq(inR("dpkg", "4501.5", long), false, "...and one between two is not");
}

// ── 8. real OSV records ──────────────────────────────────────────────────────
console.log("\n=== real OSV records (trimmed): every listed version is inside, the fix is not, its neighbours are right ===");
{
  interface Affected { name: string; ecosystem: string; ranges: unknown; versions: string[] }
  const files = readdirSync(FIXTURES).filter((f) => f.startsWith("record-") && f.endsWith(".json")).sort();
  const records = files.map((f) => {
    const rec = asObject(JSON.parse(readFileSync(join(FIXTURES, f), "utf8")));
    const affected = (Array.isArray(rec.affected) ? (rec.affected as unknown[]) : []).map((e): Affected => {
      const a = asObject(e);
      const p = asObject(a.package);
      return { name: String(p.name), ecosystem: String(p.ecosystem), ranges: a.ranges, versions: Array.isArray(a.versions) ? (a.versions as unknown[]).map(String) : [] };
    });
    return { id: String(rec.id), affected };
  });
  ok(records.length >= 10, `at least ten real records are committed (${records.length})`);
  const families = new Set(records.flatMap((r) => r.affected.map((a) => a.ecosystem.split(":")[0])));
  eq([...families].sort().join(","), "AlmaLinux,Alpine,Debian,Red Hat,Rocky Linux,SUSE,Ubuntu", "the records cover Debian, Ubuntu, Alpine, AlmaLinux, Rocky Linux, Red Hat and SUSE");

  /** Add `delta` to the last run of digits, keeping its width. Null when there is none or it would go negative. */
  function bump(v: string, delta: number): string | null {
    const runs = [...v.matchAll(/\d+/g)];
    const last = runs[runs.length - 1];
    if (!last || last.index === undefined) return null;
    const n = BigInt(last[0]) + BigInt(delta);
    if (n < 0n) return null;
    return v.slice(0, last.index) + n.toString().padStart(last[0].length, "0") + v.slice(last.index + last[0].length);
  }

  /** Versions the record's own `versions` list names that its ranges, correctly, do not contain. */
  const STALE_LISTING: Record<string, string[]> = { "ALPINE-CVE-2018-6196": ["0.5.4-r0", "0.5.5-r0"] };

  const entries = records.flatMap((r) => r.affected.map((a) => ({ id: r.id, ...a })));
  all("every ecosystem in the records maps to a scheme", entries, (e) => schemeForEcosystem(e.ecosystem) !== null, (e) => `${e.id} ${e.ecosystem}`);

  const listed = entries.filter((e) => e.versions.length > 0);
  all("every version a record lists is inside its ranges (but for the documented stale listing)", listed,
    (e) => e.versions.every((v) => versionInRanges(schemeForEcosystem(e.ecosystem)!, v, e.ranges) === !(STALE_LISTING[e.id] ?? []).includes(v)),
    (e) => `${e.id} ${e.ecosystem} ${e.name}`);
  ok(listed.length >= 5, `at least five affected entries carry a versions list (${listed.length})`);

  const fixes: Array<{ e: (typeof entries)[number]; fixed: string }> = [];
  for (const e of entries) {
    for (const range of Array.isArray(e.ranges) ? (e.ranges as unknown[]) : []) {
      for (const ev of Array.isArray(asObject(range).events) ? (asObject(range).events as unknown[]) : []) {
        const fixed = asObject(ev).fixed;
        if (typeof fixed === "string") fixes.push({ e, fixed });
      }
    }
  }
  ok(fixes.length >= 10, `the records name ten or more fixed versions (${fixes.length})`);
  const scheme = (e: { ecosystem: string }): VersionScheme => schemeForEcosystem(e.ecosystem) as VersionScheme;
  all("the fixed version itself is never affected", fixes, ({ e, fixed }) => versionInRanges(scheme(e), fixed, e.ranges) === false, ({ e, fixed }) => `${e.id} ${fixed}`);
  const withPred = fixes.map((f) => ({ ...f, pred: bump(f.fixed, -1), succ: bump(f.fixed, 1) }));
  all("the version just below a fix (its last number minus one) is affected", withPred.filter((f) => f.pred !== null && compareVersions(scheme(f.e), f.pred, f.fixed) === -1),
    ({ e, pred }) => versionInRanges(scheme(e), pred as string, e.ranges) === true, ({ e, pred }) => `${e.id} ${pred}`);
  all("the version just above a fix (its last number plus one) is not", withPred.filter((f) => f.succ !== null && compareVersions(scheme(f.e), f.succ, f.fixed) === 1),
    ({ e, succ }) => versionInRanges(scheme(e), succ as string, e.ranges) === false, ({ e, succ }) => `${e.id} ${succ}`);

  // a verdict written down for every boundary
  const expectations = asObject(JSON.parse(readFileSync(join(FIXTURES, "expected-verdicts.json"), "utf8")));
  const keys = Object.keys(expectations).filter((k) => k !== "_comment");
  const rows: Array<{ key: string; e: (typeof entries)[number] | undefined; version: string; want: boolean; why: string }> = [];
  for (const key of keys) {
    const [id, eco, pkg] = key.split("|");
    const e = entries.find((x) => x.id === id && x.ecosystem === eco && x.name === pkg);
    for (const row of Array.isArray(expectations[key]) ? (expectations[key] as unknown[]) : []) {
      const r = Array.isArray(row) ? (row as unknown[]) : [];
      rows.push({ key, e, version: String(r[0]), want: r[1] === true, why: String(r[2]) });
    }
  }
  ok(rows.length >= 50, `a hand-written verdict exists for 50+ boundary versions (${rows.length})`);
  all("every expectation names an affected entry that exists in a committed record", rows, (r) => r.e !== undefined, (r) => r.key);
  all("every hand-written boundary verdict holds", rows.filter((r) => r.e !== undefined),
    (r) => versionInRanges(scheme(r.e as { ecosystem: string }), r.version, (r.e as { ranges: unknown }).ranges) === r.want,
    (r) => `${r.key}: ${r.version} want ${r.want} (${r.why})`);
  all("every committed affected entry has at least one expectation", entries, (e) => keys.includes(`${e.id}|${e.ecosystem}|${e.name}`), (e) => `${e.id}|${e.ecosystem}|${e.name}`);
}

console.log(`\n=== osv-version: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ dpkg, rpm and apk versions order as the reference tools order them, and OSV ranges are evaluated locally.");
process.exit(0);
