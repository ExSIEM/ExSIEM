/** ExSIEM — release regression test. */
/**
 * A mirror narrowed to one release answers that release's hosts.
 *
 * docs/CONFIGURATION.md has long said: set OSV_MIRROR_ECOSYSTEMS yourself
 * ("Red Hat:enterprise_linux:9") to keep only the lines you run. It did not
 * work. A RHEL host's scan asks for the vendor-wide ecosystem "Red Hat", and
 * decideMirrorUse asked whether the mirror's last sync covered all of "Red Hat"
 * — a mirror holding only RHEL 9 never does, so every RHEL 9 scan went to
 * api.osv.dev, and an offline manager assessed nothing on the host while its
 * mirror held every advisory it needed.
 *
 * Now the host's release (vulnScanner hostReleaseOf) names the prefixes that
 * hold all of its entries — "Red Hat:enterprise_linux:9" for RHEL 9 and
 * before, "openSUSE:Leap 15.5" for a Leap host — and a mirror holding them
 * answers. A SUSE service pack (about twenty products and modules) and RHEL 10
 * (one ecosystem per minor release) have no such prefix: those hosts still need
 * the whole family, and the docs say so.
 *
 * Section 3 needs PostgreSQL (ci.yml's http-integration job) and refuses to run
 * against a database that holds a real Red Hat mirror.
 */
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync } from "fs";
import { sql } from "drizzle-orm";
import { hostReleaseOf, mapOsToEcosystem, scanPackagesDetailed, clearVulnCaches, type FetchLike } from "../server/vulnScanner";
import { decideMirrorUse } from "../server/osvMirrorLookup";

const HAVE_DB = !!process.env.DATABASE_URL;
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const RECORDS: Record<string, any> = JSON.parse(read("tests/fixtures/osv-distro-release-records.json"));

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const RHEL9 = "Red Hat Enterprise Linux 9.4 (Plow) 5.14.0-427.13.1.el9_4.x86_64";
const RHEL8 = "Red Hat Enterprise Linux 8.10 (Ootpa) 4.18.0-553.el8_10.x86_64";
const RHEL10 = "Red Hat Enterprise Linux 10.2 (Coughlan) 6.12.0-124.8.1.el10_2.x86_64";
const LEAP155 = "openSUSE Leap 15.5 6.4.0-150500.55.39-default";
const LEAP156 = "openSUSE Leap 15.6 6.4.0-150600.23.25-default";
const SLES155 = "SUSE Linux Enterprise Server 15 SP5 5.14.21-150500.55.39-default";

// ───────────────────────── 1. the prefixes that hold a release
console.log("\n1. the mirror prefixes that hold every entry of a host's release");
{
  const p = (os: string) => JSON.stringify(hostReleaseOf(os)?.prefixes ?? null);
  ok(p(RHEL9) === '["Red Hat:enterprise_linux:9"]' && p(RHEL8) === '["Red Hat:enterprise_linux:8"]', "RHEL 9 and 8: their mainline prefix (every \"…:9::<repository>\" is under it)");
  ok(p(RHEL10) === "null", "RHEL 10: none — \"…:10.2\" is not under \"…:10\", so only the family holds it");
  ok(p(LEAP155) === '["openSUSE:Leap 15.5"]' && p("openSUSE Tumbleweed 6.11.5-1-default") === '["openSUSE:Tumbleweed"]', "openSUSE: the release itself");
  ok(p(SLES155) === "null", "a SUSE service pack: none — about twenty products and modules, no one prefix");
}

// ───────────────────────── 2. decideMirrorUse
console.log("\n2. decideMirrorUse: a mirror narrowed to the host's release answers it; another release, or the family's part, does not");
{
  const now = new Date("2026-10-26T06:00:00Z");
  const cfg = { enabled: true, maxAgeHours: 72, offline: false };
  const state = (archive: string, prefixes: string[]) => [{ archive, syncedAt: new Date(now.getTime() - 3_600_000), prefixes }];
  const decide = (os: string, prefixes: string[], withRelease = true) => {
    const eco = mapOsToEcosystem(os)!;
    return decideMirrorUse(cfg, state(eco === "openSUSE" ? "openSUSE" : eco, prefixes), eco, now, withRelease ? hostReleaseOf(os) : null);
  };
  const rhel9only = ["Red Hat:enterprise_linux:9"];
  const old = decide(RHEL9, rhel9only, false);
  ok(!old.use && /not part of the last completed Red Hat sync/.test((old as any).reason), `without the host's release (as before), a RHEL 9-only mirror declined a RHEL 9 host: "${(old as any).reason}"`);
  ok(decide(RHEL9, rhel9only).use, "with it, the RHEL 9-only mirror answers the RHEL 9 host");
  const r8 = decide(RHEL8, rhel9only);
  ok(!r8.use && /nor all of Red Hat:enterprise_linux:8/.test((r8 as any).reason), `…and not a RHEL 8 host, saying why ("${(r8 as any).reason}")`);
  ok(!decide(RHEL10, ["Red Hat:enterprise_linux:10"]).use && decide(RHEL10, ["Red Hat"]).use && decide(RHEL9, ["Red Hat"]).use,
    "a RHEL 10 host needs the family; the family answers every RHEL host, as before");
  ok(decide(LEAP156, ["openSUSE:Leap 15.6"]).use && !decide(LEAP155, ["openSUSE:Leap 15.6"]).use && !decide("openSUSE Tumbleweed 6.11.5-1-default", ["openSUSE:Leap 15.6"]).use,
    "a Leap 15.6-only mirror answers Leap 15.6 hosts, not Leap 15.5 or Tumbleweed");
  ok(!decide(SLES155, ["SUSE:Linux Enterprise Module for Basesystem 15 SP5"]).use && decide(SLES155, ["SUSE"]).use,
    "a SUSE host is answered by the family, never by one module of its service pack");
  const ubuntu = decideMirrorUse(cfg, state("Ubuntu", ["Ubuntu:22.04"]), "Ubuntu:22.04", now, hostReleaseOf("Ubuntu 22.04.3 LTS 6.5.0"));
  ok(ubuntu.use && !decideMirrorUse(cfg, state("Ubuntu", ["Ubuntu:24.04"]), "Ubuntu:22.04", now, null).use, "Ubuntu decides by its release as before");
  const src = read("server/vulnScanner.ts");
  ok(/return await lookupMirror\(ecosystem, candidates, \{ release \}\);/.test(src) && /lookupMirrorIfAvailable\(ecosystem, candidates, release\)/.test(src)
    && /decideMirrorUse\(config, await states\(now\.getTime\(\)\), ecosystem, now, options\.release \?\? null\)/.test(read("server/osvMirrorLookup.ts")),
    "the scan hands the host's release to the mirror lookup, which hands it to decideMirrorUse");
}

// ───────────────────────── 3. end to end, a RHEL 9-only mirror, no network
console.log("\n3. a RHEL 9 host scanned from a mirror holding only RHEL 9, with no network (PostgreSQL)");
if (!HAVE_DB) {
  console.log("  (no DATABASE_URL: run in ci.yml's http-integration job, which has PostgreSQL)");
} else {
  const store = await import("../server/osvMirrorStore");
  const { clearMirrorStateMemo } = await import("../server/osvMirrorLookup");
  const { db } = await import("../server/db");
  await store.ensureOsvMirrorSchema();
  const prior: any = await db.execute(sql`SELECT archive FROM osv_mirror_state WHERE archive = 'Red Hat' AND advisory_count > 0`);
  if ((prior.rows ?? []).length > 0) {
    ok(!process.env.CI, "this database holds a real Red Hat mirror — section 3 runs against a test database (CI's is empty)");
  } else {
    const ONLY = ["Red Hat:enterprise_linux:9"];
    try {
      const recs = Object.values(RECORDS).map((r) => store.trimAdvisory(r, ONLY, "Red Hat")).filter(Boolean) as any[];
      await store.applyAdvisoryBatch("Red Hat", recs, []);
      await store.writeMirrorState("Red Hat", { syncedAt: new Date(), prefixes: ONLY, mode: "full", trimRevision: store.trimRevisionFor("Red Hat"), lastError: null } as any);
      clearMirrorStateMemo(); clearVulnCaches();
      process.env.OSV_MIRROR_ENABLED = "true";
      const asked: string[] = [];
      const offline: FetchLike = async (url: string) => { asked.push(url); throw new Error("no network in this test"); };
      const rhel9 = await scanPackagesDetailed("Red Hat", [{ name: "java-11-openjdk", version: "1:11.0.24.0.8-1.el9" }], offline, hostReleaseOf(RHEL9));
      ok(rhel9.via === "mirror" && rhel9.complete && rhel9.matches.length === 1 && rhel9.matches[0].fixedIn === "1:11.0.24.0.8-2.el9" && asked.length === 0,
        `the RHEL 9 host is answered from the RHEL 9-only mirror: one finding, RHEL 9's fix, no request (${rhel9.via}, ${rhel9.matches.length}, ${rhel9.matches[0]?.fixedIn}, ${asked.length} asked)`);
      clearVulnCaches();
      const before = asked.length;
      const rhel8 = await scanPackagesDetailed("Red Hat", [{ name: "java-11-openjdk", version: "1:11.0.24.0.8-2.el8" }], offline, hostReleaseOf(RHEL8));
      ok(rhel8.via === "online" && !rhel8.complete && asked.length > before,
        "a RHEL 8 host is not answered from it — it asks online, and with no network the scan is incomplete (so it resolves nothing)");
    } finally {
      await db.execute(sql`DELETE FROM osv_mirror_affected WHERE archive = 'Red Hat'`);
      await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = 'Red Hat'`);
      await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = 'Red Hat'`);
      process.env.OSV_MIRROR_ENABLED = "false";
    }
  }
}

// ───────────────────────── 4. docs and CI
console.log("\n4. the reference, README and CI");
{
  const conf = read("docs/CONFIGURATION.md");
  ok(/`Red Hat:enterprise_linux:9` \(or `:8`, `:7`\) answers RHEL 9 hosts/.test(conf) && /There is no narrower prefix for SUSE or RHEL\s+10/.test(conf)
    && /This advice used not to work/.test(conf),
    "docs/CONFIGURATION.md: which narrowed prefix answers which hosts, that SUSE and RHEL 10 need the family, and that the old advice did not work");
  ok(/A Red Hat or openSUSE host's release is its family \(`Red Hat`,\s+`openSUSE`\) or the release's own prefix/.test(conf), "…and \"What answers a scan\" says it");
  ok(/a mirror narrowed to one release \(`OSV_MIRROR_ECOSYSTEMS=Red Hat:enterprise_linux:9`\)\s+answers that release's hosts/.test(read("README.md")), "README says it");
  ok(/run: npx tsx tests\/a-mirror-narrowed-to-one-release-answers-that-releases-hosts\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) for (const f of fails) console.log(`  - ${f}`);
process.exit(failed ? 1 : 0);
