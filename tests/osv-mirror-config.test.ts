/**
 * Which advisories the local OSV mirror keeps, and which scans it may answer.
 *
 * WHAT IS PINNED. server/osvMirrorConfig.ts decides two things the rest of the
 * mirror trusts: whether an advisory entry belongs to a mirrored ecosystem (so
 * what is stored), and whether a host's ecosystem is covered by what was synced
 * (so what is answered locally rather than online). Both are prefix rules over
 * strings OSV invents — "Ubuntu:22.04:LTS", "Ubuntu:Pro:22.04:LTS",
 * "Red Hat:enterprise_linux:9::appstream" — where the plausible-looking wrong
 * rule (startsWith without the colon boundary, or a case-sensitive compare)
 * silently stores the wrong release's advisories or answers a host from data
 * that was never downloaded:
 *
 *   1. defaults: enabled, auto, 72 h freshness, 24 h cadence, OSV's own bucket;
 *      a numeric setting is clamped, junk falls back, "auto" may be combined with
 *      a list, an empty list means auto;
 *   2. a prefix covers itself and what extends it past a colon — and NOT a
 *      sibling that merely shares leading characters ("Ubuntu:22.04" vs
 *      "Ubuntu:22.041", "Debian:1" vs "Debian:12") or another release;
 *   3. Ubuntu Pro entries are not in a plain Ubuntu release's mirror;
 *   4. the effective set is the operator's list plus the fleet's ecosystems in
 *      auto mode, with a prefix already covered by a broader one dropped;
 *   5. the archive a prefix lives in is the text before the first colon.
 *
 * Run: npx tsx tests/osv-mirror-config.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import {
  archiveForEcosystem, configuredCovers, DEFAULT_IMPORT_DIR, DEFAULT_OSV_BASE_URL, ecosystemMatchesPrefix,
  effectivePrefixes, matchesAnyPrefix, normalizePrefixes, readOsvMirrorConfig,
} from "../server/osvMirrorConfig";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("1. configuration");
{
  const d = readOsvMirrorConfig({});
  ok(d.enabled && d.auto && d.explicitPrefixes.length === 0, "defaults: enabled, auto, no explicit list");
  ok(d.maxAgeHours === 72 && d.syncIntervalHours === 24, "defaults: 72 h freshness window, 24 h sync cadence");
  ok(d.baseUrl === DEFAULT_OSV_BASE_URL && d.importDir === DEFAULT_IMPORT_DIR && !d.offline, "defaults: OSV's own bucket, the standard import directory, online");
  ok(!readOsvMirrorConfig({ OSV_MIRROR_ENABLED: "false" }).enabled, "OSV_MIRROR_ENABLED=false switches it off");
  ok(readOsvMirrorConfig({ OSV_MIRROR_ENABLED: "FALSE" }).enabled === false, "the switch is case-insensitive");
  ok(readOsvMirrorConfig({ OSV_MIRROR_ENABLED: "banana" }).enabled, "anything but false leaves it on");
  const explicit = readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "Ubuntu:22.04, Debian:12 ,ubuntu:22.04," });
  ok(!explicit.auto && explicit.explicitPrefixes.join("|") === "Ubuntu:22.04|Debian:12", "an explicit list is trimmed and de-duplicated case-insensitively, and turns auto off");
  const both = readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "auto,Rocky Linux:9" });
  ok(both.auto && both.explicitPrefixes.join("|") === "Rocky Linux:9", "auto may be combined with a list");
  ok(readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "   " }).auto, "an empty list means auto, not 'mirror nothing'");
  ok(readOsvMirrorConfig({ OSV_MIRROR_MAX_AGE_HOURS: "0" }).maxAgeHours === 1, "freshness is clamped to at least an hour");
  ok(readOsvMirrorConfig({ OSV_MIRROR_MAX_AGE_HOURS: "999999" }).maxAgeHours === 8760, "freshness is clamped to a year");
  ok(readOsvMirrorConfig({ OSV_MIRROR_SYNC_HOURS: "soon" }).syncIntervalHours === 24, "a non-numeric cadence falls back to the default");
  ok(readOsvMirrorConfig({ OSV_MIRROR_BASE_URL: "https://mirror.corp.example/osv///" }).baseUrl === "https://mirror.corp.example/osv", "the base URL loses trailing slashes");
  ok(readOsvMirrorConfig({ EXSIEM_OFFLINE: "true" }).offline, "EXSIEM_OFFLINE=true is read");
}

console.log("2. a prefix covers itself and what extends it past a colon");
{
  ok(ecosystemMatchesPrefix("Ubuntu:22.04", "Ubuntu:22.04"), "a prefix matches itself");
  ok(ecosystemMatchesPrefix("Ubuntu:22.04:LTS", "Ubuntu:22.04"), "it matches the entry's longer spelling");
  ok(ecosystemMatchesPrefix("ubuntu:22.04:lts", "Ubuntu:22.04"), "the compare ignores case");
  ok(!ecosystemMatchesPrefix("Ubuntu:22.041", "Ubuntu:22.04"), "it does not match a sibling that shares leading characters");
  ok(!ecosystemMatchesPrefix("Debian:12", "Debian:1"), "Debian:1 does not take in Debian:12");
  ok(!ecosystemMatchesPrefix("Ubuntu:24.04:LTS", "Ubuntu:22.04"), "another release is not covered");
  ok(ecosystemMatchesPrefix("Red Hat:enterprise_linux:9::appstream", "Red Hat"), "a bare family covers every release in it");
  ok(ecosystemMatchesPrefix("Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9"), "and a narrower prefix covers its own streams");
  ok(!ecosystemMatchesPrefix("Red Hat:rhel_eus:9.4", "Red Hat:enterprise_linux"), "while a sibling product line is not covered");
  ok(!ecosystemMatchesPrefix("Ubuntu:22.04", ""), "an empty prefix matches nothing");
}

console.log("3. Ubuntu Pro is not part of a release's mirror");
{
  ok(!ecosystemMatchesPrefix("Ubuntu:Pro:22.04:LTS", "Ubuntu:22.04"), "Ubuntu:Pro:22.04:LTS is not Ubuntu:22.04");
  ok(!ecosystemMatchesPrefix("Ubuntu:Pro:FIPS-updates:22.04:LTS", "Ubuntu:22.04"), "nor is the FIPS stream");
  ok(matchesAnyPrefix("Ubuntu:Pro:22.04:LTS", ["Ubuntu:22.04", "Ubuntu:Pro:22.04"]), "a prefix that names Pro does cover it");
}

console.log("4. the effective set");
{
  const auto = effectivePrefixes({ explicitPrefixes: [], auto: true }, ["Ubuntu:22.04", "Debian:12", "ubuntu:22.04"]);
  ok(auto.join("|") === "Ubuntu:22.04|Debian:12", "auto mirrors the releases the fleet runs, once each");
  const fixed = effectivePrefixes({ explicitPrefixes: ["Alpine:v3.20"], auto: false }, ["Ubuntu:22.04"]);
  ok(fixed.join("|") === "Alpine:v3.20", "an explicit list ignores the fleet");
  const mixed = effectivePrefixes({ explicitPrefixes: ["Debian"], auto: true }, ["Debian:12", "Ubuntu:24.04"]);
  ok(mixed.join("|") === "Debian|Ubuntu:24.04", "a broader operator prefix absorbs the fleet's narrower one");
  ok(effectivePrefixes({ explicitPrefixes: [], auto: true }, []).length === 0, "auto with no hosts selects nothing — and downloads nothing");
  ok(normalizePrefixes(["Ubuntu:", " Ubuntu ", ""]).join("|") === "Ubuntu", "a trailing colon is dropped and spellings collapse");
  ok(configuredCovers(["Ubuntu:22.04", "Debian:12"], "Ubuntu:22.04"), "a host on a mirrored release is covered");
  ok(!configuredCovers(["Ubuntu:22.04"], "Ubuntu:24.04"), "a host on another release is not");
  ok(!configuredCovers(["Ubuntu:22.04"], "Ubuntu"), "a host whose release is unknown is not (it cannot be placed in a release's data)");
}

console.log("5. the archive a prefix lives in");
{
  ok(archiveForEcosystem("Ubuntu:22.04") === "Ubuntu", "Ubuntu:22.04 is in the Ubuntu archive");
  ok(archiveForEcosystem("Red Hat:enterprise_linux:9::appstream") === "Red Hat", "a multi-colon ecosystem is in its first segment's archive");
  ok(archiveForEcosystem("Rocky Linux") === "Rocky Linux", "a family with no release is its own archive");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log(failures.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
process.exit(0);
