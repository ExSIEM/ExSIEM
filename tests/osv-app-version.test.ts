/** ExSIEM — release regression test. */
/**
 * The version orderings the local OSV mirror uses for application
 * dependencies (server/osvAppVersion.ts) agree with each ecosystem's own
 * implementation.
 *
 * A wrong ordering is a wrong verdict: a patched package reported vulnerable,
 * or a vulnerable one reported patched. So the orderings are checked against
 * the references themselves, on version pairs taken from OSV's real archives
 * (versions of one package, and each range's own events):
 *   pep440     Python `packaging` 24.0 Version
 *   rubygems   Gem::Version (RubyGems 3.5.22)
 *   maven      maven-artifact 3.9.11 ComparableVersion
 *   packagist  Composer's VersionParser::normalize, then PHP 8.3 version_compare
 * Measured when written, on 6,000 pairs per ecosystem: 5,978/5,978,
 * 5,938/5,938, 6,000/6,000 and 5,989/5,989 agree (the rest were pairs the
 * reference itself rejects). The fixture carries 500 of them each, weighted
 * toward the shapes that disagree when an ordering is wrong — pre-releases,
 * qualifiers, a leading "v", build metadata, unequal lengths.
 * SemVer (npm, Go, crates.io) and NuGet have no reference installed here:
 * they are checked against their specifications' own examples, and — like
 * every ordering — against OSV's archives in
 * tests/dependency-scans-work-offline-from-the-mirror.test.ts.
 *
 * Regenerate the fixture (all four tools needed): pairs from
 * <ecosystem>/all.zip, verdicts from each reference, as described in
 * tests/fixtures/osv-app-version-oracle.json's "_about".
 *
 * Run: npx tsx tests/osv-app-version.test.ts
 */
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync } from "fs";
import {
  compareAppVersions, parsesAs, canonicalPackageName, canonicalCandidateVersion, appSchemeForEcosystem, phpVersionCompare,
  type AppVersionScheme,
} from "../server/osvAppVersion";
import { schemeForEcosystem, compareVersions } from "../server/osvVersion";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const chain = (scheme: AppVersionScheme, xs: string[]) => xs.slice(1).every((v, i) => compareAppVersions(scheme, xs[i], v) === -1 && compareAppVersions(scheme, v, xs[i]) === 1);

// ───────────────────────── 1. against the references, on real versions
console.log("\n1. each ordering agrees with its ecosystem's own implementation");
{
  const oracle = JSON.parse(readFileSync(join(ROOT, "tests/fixtures/osv-app-version-oracle.json"), "utf8")).pairs as Record<string, [string, string, number][]>;
  for (const scheme of ["pep440", "rubygems", "maven", "packagist"] as AppVersionScheme[]) {
    const rows = oracle[scheme] ?? [];
    const wrong = rows.filter(([a, b, want]) => compareAppVersions(scheme, a, b) !== want);
    ok(rows.length >= 500 && wrong.length === 0,
      `${scheme}: ${rows.length - wrong.length}/${rows.length} pairs as the reference orders them${wrong.length ? ` — e.g. ${wrong.slice(0, 3).map(([a, b, w]) => `${a} vs ${b}: ${compareAppVersions(scheme, a, b)}, reference ${w}`).join("; ")}` : ""}`);
    const unreadable = rows.filter(([a, b]) => !parsesAs(scheme, a) || !parsesAs(scheme, b));
    ok(unreadable.length === 0, `${scheme}: every version the reference reads, this ordering reads too (${unreadable.length} not)`);
  }
}

// ───────────────────────── 2. the shapes that matter, named
console.log("\n2. the cases an ordering gets wrong first");
{
  ok(compareAppVersions("pep440", "3.2.0", "3.2") === 0 && compareAppVersions("pep440", "1.0-alpha.1", "1.0a1") === 0 && compareAppVersions("pep440", "2.0.post1", "2.0-1") === 0,
    "PEP 440: 3.2.0 is 3.2; spellings are normalised (1.0-alpha.1 = 1.0a1, 2.0.post1 = 2.0-1)");
  ok(chain("pep440", ["1.0.dev0", "1.0a1", "1.0a2.dev1", "1.0b1", "1.0rc1", "1.0", "1.0+local.1", "1.0.post1", "1!0.5"]),
    "PEP 440: dev < a < b < rc < release < local < post, and an epoch outranks everything");
  ok(compareAppVersions("maven", "1.0", "1.0.0") === 0 && chain("maven", ["1.0-alpha-1", "1.0-beta-1", "1.0-milestone-1", "1.0-rc-1", "1.0-SNAPSHOT", "1.0", "1.0-sp-1", "1.0.1"]),
    "Maven: 1.0 = 1.0.0; alpha < beta < milestone < rc < SNAPSHOT < release < sp");
  ok(compareAppVersions("maven", "7.4.0-ga1", "7.4.0") === 1 && compareAppVersions("maven", "2.15.0-rc1", "2.15.0") === -1 && compareAppVersions("maven", "1.0-cr1", "1.0-rc1") === 0,
    "Maven: 7.4.0-ga1 is after 7.4.0 (ga is the release, then its number), 2.15.0-rc1 before 2.15.0, cr = rc");
  ok(compareAppVersions("rubygems", "1.0", "1.0.0") === 0 && compareAppVersions("rubygems", "1.0.0-rc1", "1.0.0.pre.rc1") === 0 && chain("rubygems", ["1.0.0.a", "1.0.0.b1", "1.0.0.rc1", "1.0.0", "1.0.1"]),
    "RubyGems: 1.0 = 1.0.0; '-' means '.pre.'; a letter makes a pre-release");
  ok(compareAppVersions("packagist", "v5.4.21", "5.4.21") === 0 && compareAppVersions("packagist", "4.0.0-beta", "4.0") === -1 && compareAppVersions("packagist", "1.0.0-p1", "1.0.0") === 1
    && compareAppVersions("packagist", "3.28.67+230728", "3.28.67") === 0 && compareAppVersions("packagist", "2020-09-14", "2020.09.13") === 1,
    "Packagist: v5.4.21 = 5.4.21; a beta before its release; a patch after; build metadata ignored; date versions read as dates");
  ok(phpVersionCompare("1.0.0.0-beta2", "1.0.0.0-beta10") === -1 && phpVersionCompare("1.0.0.0", "1.0.0.0-dev") === 1 && phpVersionCompare("1.0.0.0-RC1", "1.0.0.0-beta3") === 1,
    "PHP version_compare: beta2 < beta10, a dev build before its release, RC after beta");
  // SemVer 2.0.0 §11.4's own example chain.
  ok(chain("semver", ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "2.0.0", "2.1.0", "2.1.1"]),
    "SemVer: the specification's §11 precedence example, in order");
  ok(compareAppVersions("semver", "1.0.0+20130313144700", "1.0.0") === 0 && compareAppVersions("semver", "v1.2.3", "1.2.3") === 0 && compareAppVersions("semver", "v2.0.0+incompatible", "2.0.0") === 0,
    "SemVer: build metadata is ignored (Go's +incompatible), a leading v is Go's spelling");
  ok(compareAppVersions("semver", "0.0.0-20220906165146-f3363e06e74c", "0.0.0-20220801000000-aaaaaaaaaaaa") === 1 && compareAppVersions("semver", "0.0.0-20220906165146-f3363e06e74c", "0.1.0") === -1,
    "SemVer: Go pseudo-versions order by their timestamp, below the first release");
  ok(compareAppVersions("semver", "1.2", "1.2.0") === 0 && compareAppVersions("semver", "123456789012345678901234.0.0", "123456789012345678901233.9.9") === 1,
    "SemVer: a missing minor/patch is 0; numbers of any length compare as numbers");
  ok(compareAppVersions("nuget", "1.0.0.0", "1.0.0") === 0 && compareAppVersions("nuget", "1.0.0-Beta", "1.0.0-beta") === 0 && chain("nuget", ["1.0.0-alpha.9", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0", "1.0.0.1", "1.0.1"]),
    "NuGet: a fourth part, 1.0.0.0 = 1.0.0, labels without case, alpha.9 < alpha.10, the release after its pre-releases");
}

// ───────────────────────── 3. a total order, whatever the input
console.log("\n3. every comparison answers, consistently, whatever the strings");
{
  const oracle = JSON.parse(readFileSync(join(ROOT, "tests/fixtures/osv-app-version-oracle.json"), "utf8")).pairs as Record<string, [string, string, number][]>;
  const junk = ["", "  ", "latest", "*", "dev-master", "-1", "..", "1..2", "v", "💥", "1.0.0-"];
  for (const scheme of ["semver", "pep440", "maven", "nuget", "rubygems", "packagist"] as AppVersionScheme[]) {
    const pool = [...new Set([...(oracle[scheme === "semver" || scheme === "nuget" ? "maven" : scheme] ?? []).slice(0, 60).flatMap(([a, b]) => [a, b]), ...junk])];
    let bad = "";
    for (const a of pool) for (const b of pool) {
      const ab = compareAppVersions(scheme, a, b), ba = compareAppVersions(scheme, b, a);
      if (ab !== -ba) { bad = `${a} vs ${b}: ${ab} / ${ba}`; break; }
    }
    const sorted = [...pool].sort((x, y) => compareAppVersions(scheme, x, y));
    const transitive = sorted.every((v, i) => sorted.slice(i + 1).every((w) => compareAppVersions(scheme, v, w) <= 0));
    ok(!bad && transitive, `${scheme}: antisymmetric and transitive over ${pool.length} real and junk strings${bad ? ` (${bad})` : ""}`);
    ok(junk.filter((j) => !parsesAs(scheme, j)).every((j) => pool.filter((p) => parsesAs(scheme, p)).every((p) => compareAppVersions(scheme, j, p) === -1)),
      `${scheme}: a string it cannot read sorts below every one it can`);
  }
}

// ───────────────────────── 4. names, versions as lockfiles write them, and the ecosystem table
console.log("\n4. names and lockfile versions in canonical form; which ecosystem uses which ordering");
{
  ok(canonicalPackageName("PyPI", "PyYAML") === "pyyaml" && canonicalPackageName("PyPI", "typing_extensions") === canonicalPackageName("PyPI", "Typing.Extensions"),
    "PyPI names by PEP 503 (PyYAML = pyyaml, typing_extensions = Typing.Extensions)");
  ok(canonicalPackageName("NuGet", "Newtonsoft.Json") === "newtonsoft.json" && canonicalPackageName("Packagist", "Symfony/HttpKernel") === "symfony/httpkernel",
    "NuGet and Packagist names without case");
  ok(canonicalPackageName("npm", "@babel/traverse") === "@babel/traverse" && canonicalPackageName("Maven", "org.apache.logging.log4j:log4j-core") === "org.apache.logging.log4j:log4j-core"
    && canonicalPackageName("Ubuntu:24.04", "Curl") === "Curl", "npm, Maven and distro names are left as written");
  ok(canonicalCandidateVersion("RubyGems", "1.13.10-x86_64-linux") === "1.13.10" && canonicalCandidateVersion("RubyGems", "1.13.10-arm64-darwin") === "1.13.10"
    && canonicalCandidateVersion("RubyGems", "7.0.0-rc3") === "7.0.0-rc3", "a Gemfile.lock platform build is the version it builds; a pre-release keeps its suffix");
  const table: Array<[string, string | null]> = [["npm", "semver"], ["Go", "semver"], ["crates.io", "semver"], ["PyPI", "pep440"], ["Maven", "maven"],
    ["NuGet", "nuget"], ["RubyGems", "rubygems"], ["Packagist", "packagist"], ["Hex", null], ["Pub", null], ["__proto__", null], ["constructor", null]];
  ok(table.every(([e, w]) => appSchemeForEcosystem(e) === w), "the eight dependency ecosystems map to their orderings; others (and prototype keys) to none");
  ok(schemeForEcosystem("npm") === "semver" && schemeForEcosystem("Ubuntu:24.04") === "dpkg" && compareVersions("pep440", "3.2.0", "3.2") === 0 && compareVersions("dpkg", "1.0~rc1", "1.0") === -1,
    "server/osvVersion.ts dispatches to them and keeps the distro orderings");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
