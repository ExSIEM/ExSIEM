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
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  archiveForEcosystem, configuredCovers, DEFAULT_IMPORT_DIR, DEFAULT_OSV_BASE_URL, ecosystemMatchesPrefix,
  effectivePrefixes, FIRST_TICK_MS, matchesAnyPrefix, normalizePrefixes, orderArchives, readOsvMirrorConfig, RETRY_BACKOFF_MS, STARTER_PREFIXES,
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
  ok(d.enabled && d.auto && !d.starter && d.explicitPrefixes.length === 0, "defaults: enabled, auto, NOT the starter set (an install opts in; a bare process downloads nothing for a release no host runs)");
  ok(d.maxAgeHours === 72 && d.syncIntervalHours === 24, "defaults: 72 h freshness window, 24 h sync cadence");
  ok(d.baseUrl === DEFAULT_OSV_BASE_URL && d.importDir === DEFAULT_IMPORT_DIR && !d.offline, "defaults: OSV's own bucket, the standard import directory, online");
  ok(!readOsvMirrorConfig({ OSV_MIRROR_ENABLED: "false" }).enabled, "OSV_MIRROR_ENABLED=false switches it off");
  ok(readOsvMirrorConfig({ OSV_MIRROR_ENABLED: "FALSE" }).enabled === false, "the switch is case-insensitive");
  ok(readOsvMirrorConfig({ OSV_MIRROR_ENABLED: "banana" }).enabled, "anything but false leaves it on");
  const explicit = readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "Ubuntu:22.04, Debian:12 ,ubuntu:22.04," });
  ok(!explicit.auto && explicit.explicitPrefixes.join("|") === "Ubuntu:22.04|Debian:12", "an explicit list is trimmed and de-duplicated case-insensitively, and turns auto off");
  const both = readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "auto,Rocky Linux:9" });
  ok(both.auto && !both.starter && both.explicitPrefixes.join("|") === "Rocky Linux:9", "auto may be combined with a list");
  const inst = readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "auto,starter" });
  ok(inst.auto && inst.starter && inst.explicitPrefixes.length === 0, "auto,starter — what an install writes — turns on both and neither keyword is read as a prefix");
  const only = readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "Starter" });
  ok(only.starter && !only.auto && only.explicitPrefixes.length === 0, "starter alone is the baseline without the fleet's additions, and the keyword is case-insensitive");
  ok(!readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "Debian:12" }).starter, "an explicit list does not pull the starter set in");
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

console.log("4b. the starter set");
{
  const starter = [...STARTER_PREFIXES];
  ok(starter.length === new Set(starter.map((p) => p.toLowerCase())).size, "no prefix is listed twice");
  ok(starter.includes("Ubuntu:22.04") && starter.includes("Ubuntu:24.04") && starter.includes("Ubuntu:26.04") && !starter.includes("Ubuntu"), "Ubuntu — the one large archive — is limited to the supported releases, never mirrored whole");
  ok(["Debian", "Alpine", "Rocky Linux", "AlmaLinux", "Red Hat", "SUSE", "openSUSE"].every((f) => starter.includes(f)), "the small distributions are mirrored whole, every release");
  ok(starter.every((p) => !p.endsWith(":") && p === p.trim()), "every entry is a clean prefix");
  const fleetRun = effectivePrefixes({ explicitPrefixes: [], auto: true, starter: true }, ["Debian:12", "Ubuntu:20.04", "Ubuntu:22.04"]);
  ok(fleetRun.includes("Debian") && !fleetRun.includes("Debian:12") && fleetRun.filter((p) => p === "Ubuntu:22.04").length === 1, "a fleet release the starter set already covers is absorbed, not listed twice");
  ok(fleetRun.includes("Ubuntu:20.04"), "a fleet release OUTSIDE the starter set is added to it");
  ok(effectivePrefixes({ explicitPrefixes: [], auto: false, starter: true }, ["Ubuntu:20.04"]).join("|") === starter.join("|"), "starter without auto ignores the fleet entirely");
  ok(effectivePrefixes({ explicitPrefixes: [], auto: true, starter: false }, []).length === 0, "and auto without starter with no hosts still selects nothing");
  ok(configuredCovers(starter, "Debian:12") && configuredCovers(starter, "Ubuntu:24.04") && !configuredCovers(starter, "Ubuntu:20.04") && !configuredCovers(starter, "Ubuntu"), "the starter set covers a Debian 12 and an Ubuntu 24.04 host, and not an Ubuntu 20.04 or a release-less Ubuntu one");
}

console.log("4c. order and persistence of downloading");
{
  const order = orderArchives(["Ubuntu", "Debian", "Alpine", "Red Hat", "Rocky Linux", "AlmaLinux", "SUSE", "openSUSE"], new Set());
  ok(order.join(",") === "Alpine,Rocky Linux,AlmaLinux,openSUSE,SUSE,Red Hat,Debian,Ubuntu", "the starter set downloads smallest first, Ubuntu last, so most distributions answer locally within minutes");
  const fleetFirst = orderArchives(["Ubuntu", "Debian", "Alpine"], new Set(["ubuntu"]));
  ok(fleetFirst[0] === "Ubuntu" && fleetFirst.join(",") === "Ubuntu,Alpine,Debian", "an archive a registered host actually runs jumps the queue, even Ubuntu");
  ok(orderArchives(["Mystery", "Alpine"], new Set()).join(",") === "Alpine,Mystery", "an archive of unknown size sorts after the tiny ones");
  ok(RETRY_BACKOFF_MS === 30 * 60_000, "a failed archive is left alone for 30 minutes (so a broken first sync does not restart a 770 MB download every tick)");
  ok(FIRST_TICK_MS <= 60_000, "the scheduler's first look is within a minute of becoming leader — the starter set starts downloading at once, not on the next quarter-hour");
}

console.log("5. the archive a prefix lives in");
{
  ok(archiveForEcosystem("Ubuntu:22.04") === "Ubuntu", "Ubuntu:22.04 is in the Ubuntu archive");
  ok(archiveForEcosystem("Red Hat:enterprise_linux:9::appstream") === "Red Hat", "a multi-colon ecosystem is in its first segment's archive");
  ok(archiveForEcosystem("Rocky Linux") === "Rocky Linux", "a family with no release is its own archive");
}

console.log("6. the scanner does not need a database to be imported");
{
  // The mirror's store opens the database when it is loaded. tools/ and the typecheck job's
  // vuln-scanner gate import server/vulnScanner.ts with none, and a static import of the mirror
  // made that fail with "DATABASE_URL must be set" — on CI only, because laptops have a database set.
  const here = dirname(fileURLToPath(import.meta.url));
  const scanner = readFileSync(join(here, "..", "server", "vulnScanner.ts"), "utf8");
  ok(!/^import\s+(?!type\b)[^;]*from\s+"\.\/osvMirror(?:Lookup|Store|Sync|Routes)"/m.test(scanner), "server/vulnScanner.ts has no static (value) import of the mirror — it is loaded on use");
  ok(/await import\("\.\/osvMirrorLookup"\)/.test(scanner) && /catch \(err\)[\s\S]{0,200}return null;/.test(scanner), "…and a mirror that cannot be loaded answers nothing, so the scan goes online as before");
  const env = { ...process.env }; delete env.DATABASE_URL;
  let exit = 0;
  let out: string;
  try {
    out = execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", `const m = await import(${JSON.stringify(join(here, "..", "server", "vulnScanner.ts"))}); console.log(typeof m.scanPackagesDetailed);`],
      { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 60_000 });
  } catch (e: any) { exit = e.status ?? 1; out = String(e.stderr ?? e.message).slice(0, 300); }
  ok(exit === 0 && /function/.test(out), `importing server/vulnScanner.ts with DATABASE_URL unset works (${exit === 0 ? "ok" : out.replace(/\s+/g, " ")})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log(failures.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
process.exit(0);
