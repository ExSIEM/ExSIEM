/**
 * A scan answered from the local mirror gives the findings the online lookup
 * would, and says plainly when it cannot answer.
 *
 * WHAT IS PINNED. The vulnerability scanner (server/vulnScanner.ts) used to put
 * every package to api.osv.dev; with the mirror it is answered from this manager's
 * database whenever that is honest. The danger in a local answer is not that it
 * fails — a failure falls back to the online path — but that it succeeds WRONGLY:
 * a boundary off by one, an epoch ignored, a Pro stream mistaken for the release
 * itself, an empty table read as "nothing is vulnerable". So:
 *
 *   1. WHEN IT MAY ANSWER (decideMirrorUse): not when switched off, not for an
 *      ecosystem it cannot order, not before its archive finished a sync, not for
 *      a release outside the last completed sync, not when stale and online —
 *      and yes, labelled stale, when the manager is offline;
 *   2. WHAT IS A HIT, on real records (Debian, Ubuntu, Alpine, Rocky): the version
 *      just below a fix is affected and the fix itself and anything above it is
 *      not, under each family's own ordering (dpkg `~` and `+deb12u1`, Ubuntu's
 *      `0.10` above `0.9`, Alpine's `-r0`, RPM's epoch); an open range (no fix
 *      yet) affects every version; Ubuntu Pro is not part of Ubuntu:22.04; an
 *      entry that lists versions without a range matches exactly;
 *   3. THROUGH THE SCANNER (real database, no network): matches carry the CVE
 *      from `upstream`, the severity from the CVSS vector, the fixed-in version
 *      for the host's own release (null when the release has no fix), and
 *      `via: "mirror"` with the archive's as-of; the injected fetch is never
 *      called. With the mirror unusable the same scan goes online and says so;
 *   4. the online path now reads the CVE from `upstream` and `related` too.
 *
 * Run: DATABASE_URL=… SESSION_SECRET=… FIELD_ENCRYPTION_KEY=… npx tsx tests/osv-mirror-lookup.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sql } from "drizzle-orm";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string): any => JSON.parse(readFileSync(join(here, "fixtures", "osv-mirror", `${name}.json`), "utf8"));

const NOW = new Date("2026-10-07T12:00:00Z");
const HOUR = 3_600_000;

async function main(): Promise<void> {
  const store = await import("../server/osvMirrorStore");
  const lookup = await import("../server/osvMirrorLookup");
  const scanner = await import("../server/vulnScanner");
  const { readOsvMirrorConfig } = await import("../server/osvMirrorConfig");
  const { db } = await import("../server/db");
  const { decideMirrorUse, advisoriesAffecting } = lookup;

  console.log("1. when the mirror may answer");
  {
    const cfg = { enabled: true, maxAgeHours: 72, offline: false };
    const fresh = [{ archive: "Debian", syncedAt: new Date(NOW.getTime() - 5 * HOUR), prefixes: ["Debian:12"] }];
    const yes = decideMirrorUse(cfg, fresh, "Debian:12", NOW);
    ok(yes.use && yes.scheme === "dpkg" && !yes.stale && yes.asOf.getTime() === NOW.getTime() - 5 * HOUR, "a fresh, covered archive answers, as dpkg, with its sync time as the as-of");
    ok(!decideMirrorUse({ ...cfg, enabled: false }, fresh, "Debian:12", NOW).use, "switched off: never");
    ok(!decideMirrorUse(cfg, fresh, "npm", NOW).use, "an ecosystem with no version ordering: never");
    ok(!decideMirrorUse(cfg, [], "Debian:12", NOW).use, "no sync recorded: never — an empty table is not 'no vulnerabilities'");
    ok(!decideMirrorUse(cfg, [{ archive: "Debian", syncedAt: null, prefixes: ["Debian:12"] }], "Debian:12", NOW).use, "an archive that has not finished its first sync: never");
    ok(!decideMirrorUse(cfg, fresh, "Debian:11", NOW).use, "a release outside the last completed sync: never");
    ok(!decideMirrorUse(cfg, fresh, "Debian", NOW).use, "a host whose release is unknown: never (it cannot be placed in a release's data)");
    const old = [{ archive: "Debian", syncedAt: new Date(NOW.getTime() - 100 * HOUR), prefixes: ["Debian:12"] }];
    const stale = decideMirrorUse(cfg, old, "Debian:12", NOW);
    ok(!stale.use && /older than 72 h/.test(stale.use ? "" : stale.reason), "past the freshness window and online: not used, and the reason names the window");
    const offline = decideMirrorUse({ ...cfg, offline: true }, old, "Debian:12", NOW);
    ok(offline.use && offline.stale, "past the window but offline: used, and labelled stale");
    ok(decideMirrorUse(cfg, [{ archive: "DEBIAN", syncedAt: NOW, prefixes: ["debian:12"] }], "Debian:12", NOW).use, "archive and prefix names compare case-insensitively");
    ok(decideMirrorUse(cfg, [{ archive: "Ubuntu", syncedAt: NOW, prefixes: ["Ubuntu"] }], "Ubuntu:22.04", NOW).use, "a family-wide mirror covers a release of it");
  }

  console.log("2. what is a hit, on real records");
  {
    const rows = (rec: any, prefixes: string[], archive: string) => {
      const t = store.trimAdvisory(rec, prefixes, archive);
      return (t?.affected ?? []).map((a) => ({ advisoryId: t!.id, ecosystem: a.ecosystem, packageName: a.packageName, ranges: a.ranges, versions: a.versions }));
    };
    const hit = (scheme: "dpkg" | "rpm" | "apk", eco: string, name: string, version: string, r: any[]) =>
      advisoriesAffecting(scheme, eco, { name, version }, r).length === 1;

    const deb = rows(fixture("debian-a"), ["Debian"], "Debian");
    ok(hit("dpkg", "Debian:12", "libxml-parser-perl", "2.46-4", deb), "Debian 12: 2.46-4 is below the fix 2.46-4+deb12u1, so affected");
    ok(!hit("dpkg", "Debian:12", "libxml-parser-perl", "2.46-4+deb12u1", deb), "the fixed version itself is not affected");
    ok(!hit("dpkg", "Debian:12", "libxml-parser-perl", "2.46-5", deb) && !hit("dpkg", "Debian:12", "libxml-parser-perl", "1:1.0-1", deb), "a higher revision, and a higher epoch, are not affected");
    ok(hit("dpkg", "Debian:13", "libxml-parser-perl", "2.47-2~deb13", deb) && !hit("dpkg", "Debian:13", "libxml-parser-perl", "2.47-2~deb13u1", deb), "dpkg's ~ sorts before: 2.47-2~deb13 is below the fix 2.47-2~deb13u1");
    ok(hit("dpkg", "Debian:12", "libxml-parser-perl", "2.46-3", deb), "…and an older upstream revision is affected too (below the fix)");
    ok(!hit("dpkg", "Debian:12", "some-other-package", "1.0", deb), "another package name is not affected");

    const ubuntu = rows(fixture("ubuntu"), ["Ubuntu:22.04", "Ubuntu:24.04"], "Ubuntu");
    ok(hit("dpkg", "Ubuntu:22.04", "libsoup2.4", "2.74.0-3ubuntu0.5", ubuntu) && hit("dpkg", "Ubuntu:22.04", "libsoup2.4", "99:1-1", ubuntu), "an open range (no fix published) affects every version of that release");
    ok(hit("dpkg", "Ubuntu:24.04", "libsoup3", "3.4.4-5ubuntu0.8", ubuntu) && !hit("dpkg", "Ubuntu:24.04", "libsoup3", "3.4.4-5ubuntu0.9", ubuntu), "Ubuntu 24.04: ubuntu0.8 is affected, the fix ubuntu0.9 is not");
    ok(!hit("dpkg", "Ubuntu:24.04", "libsoup3", "3.4.4-5ubuntu0.10", ubuntu), "ubuntu0.10 is above ubuntu0.9 (numeric, not lexical)");
    ok(!hit("dpkg", "Ubuntu:22.04", "libsoup3", "3.0.7-0ubuntu1", ubuntu), "the Ubuntu Pro libsoup3 entry is not part of plain Ubuntu:22.04");
    ok(!hit("dpkg", "Ubuntu:22.04", "libsoup2.4", "2.74.0-3", rows(fixture("ubuntu"), ["Ubuntu:24.04"], "Ubuntu")), "a release that was not mirrored has no entries to hit");

    const alpine = rows(fixture("alpine"), ["Alpine:v3.16"], "Alpine");
    ok(hit("apk", "Alpine:v3.16", "apache2", "2.4.54-r1", alpine) && !hit("apk", "Alpine:v3.16", "apache2", "2.4.55-r0", alpine), "Alpine: 2.4.54-r1 is affected, the fix 2.4.55-r0 is not");
    ok(!hit("apk", "Alpine:v3.16", "apache2", "2.4.100-r0", alpine), "2.4.100 is above 2.4.55 (numeric components)");

    const rocky = rows(fixture("rocky"), ["Rocky Linux:8"], "Rocky Linux");
    const fix = "1:0.1.15-2.git2d0b8a3.module+el8.4.0+557+48ba8b2f";
    ok(hit("rpm", "Rocky Linux:8", "oci-systemd-hook", "0.1.15-2.git2d0b8a3.module+el8.3.0+1+11111111", rocky), "RPM: no epoch means epoch 0, below the fix's epoch 1");
    ok(!hit("rpm", "Rocky Linux:8", "oci-systemd-hook", fix, rocky) && !hit("rpm", "Rocky Linux:8", "oci-systemd-hook", "2:0.1.0-1", rocky), "the fixed EVR itself, and a higher epoch, are not affected");

    const listed = [{ advisoryId: "L1", ecosystem: "Debian:12", packageName: "p", ranges: [], versions: ["1.0-1", "1.0-2"] }];
    ok(hit("dpkg", "Debian:12", "p", "1.0-2", listed) && !hit("dpkg", "Debian:12", "p", "1.0-3", listed) && !hit("dpkg", "Debian:12", "p", "1.0-2+b1", listed), "an entry that lists versions without a range matches those strings exactly");
    const twice = [...deb, ...deb];
    ok(advisoriesAffecting("dpkg", "Debian:12", { name: "libxml-parser-perl", version: "2.46-4" }, twice).length === 1, "an advisory listed twice for a package is one hit");
  }

  console.log("3. through the scanner, from the database, with no network");
  const archives = ["Debian", "Ubuntu", "Alpine", "Rocky Linux"];
  const held = ((await db.execute(sql`SELECT archive FROM osv_mirror_state WHERE archive IN (${sql.join(archives.map((a) => sql`${a}`), sql`, `)})`)) as any).rows;
  if (held.length > 0) {
    console.log(`  SKIP: this database already holds a real mirror (${held.map((r: any) => r.archive).join(", ")}); sections 3 and 4 would overwrite it. Run against a scratch database.`);
    console.log(`\n${passed} passed, ${failed} failed (sections 3-4 skipped)`);
    process.exit(failed > 0 ? 1 : 0);
  }
  const cleanup = async () => {
    for (const a of archives) {
      await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${a}`);
      await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${a}`);
    }
  };
  const savedEnabled = process.env.OSV_MIRROR_ENABLED;
  try {
    await store.ensureOsvMirrorSchema();
    const load = async (rec: any, prefixes: string[], archive: string) => {
      const t = store.trimAdvisory(rec, prefixes, archive);
      if (t) await store.applyAdvisoryBatch(t.archive, [t], []);
    };
    await load(fixture("debian-a"), ["Debian:12", "Debian:13"], "Debian");
    await load(fixture("debian-b"), ["Debian:12", "Debian:13"], "Debian");
    await load(fixture("ubuntu"), ["Ubuntu:22.04", "Ubuntu:24.04"], "Ubuntu");
    await load(fixture("alpine"), ["Alpine:v3.16"], "Alpine");
    const fresh = new Date(Date.now() - 2 * HOUR);
    await store.writeMirrorState("Debian", { syncedAt: fresh, prefixes: ["Debian:12", "Debian:13"], mode: "full" });
    await store.writeMirrorState("Ubuntu", { syncedAt: fresh, prefixes: ["Ubuntu:22.04", "Ubuntu:24.04"], mode: "full" });
    await store.writeMirrorState("Alpine", { syncedAt: fresh, prefixes: ["Alpine:v3.16"], mode: "full" });
    lookup.clearMirrorStateMemo();

    const noNetwork: any = async () => { throw new Error("the network must not be touched when the mirror answers"); };
    const deb = await scanner.scanPackagesDetailed("Debian:12", [{ name: "libxml-parser-perl", version: "2.46-4" } as any], noNetwork);
    ok(deb.via === "mirror" && deb.complete && deb.assessed === 1 && deb.matches.length === 1, "a Debian 12 package is answered by the mirror, completely, without a fetch");
    const m = deb.matches[0];
    ok(m?.vulnId === "DEBIAN-CVE-2006-10003" && JSON.stringify(m.cveIds) === JSON.stringify(["CVE-2006-10003"]), "the match carries the advisory and the CVE named in `upstream`");
    ok(m?.fixedIn === "2.46-4+deb12u1", "fixed-in is the host's own release's fix, not Debian 13's");
    ok(m?.severity === "critical" && m.cvssScore !== null && m.cvssScore >= 9, "severity is read from the stored CVSS vector (the advisory is C:H/I:H/A:H, network, no privileges)");
    ok(Math.abs((deb.mirrorAsOf?.getTime() ?? 0) - fresh.getTime()) < 1000 && deb.mirrorStale === false, "the outcome names the archive's as-of");
    const bin = await scanner.scanPackagesDetailed("Debian:12", [{ name: "libxml-parser-perl-bin", version: "2.46-4+b1", source: "libxml-parser-perl", sourceVersion: "2.46-4" } as any], noNetwork);
    ok(bin.matches.length === 1 && bin.matches[0].packageName === "libxml-parser-perl", "a binary package is matched as its SOURCE package and version, and the match names the source");
    const fixed = await scanner.scanPackagesDetailed("Debian:12", [{ name: "libxml-parser-perl", version: "2.46-4+deb12u1" } as any], noNetwork);
    ok(fixed.via === "mirror" && fixed.complete && fixed.matches.length === 0, "the fixed version is a complete scan with no findings — a clean host, not 'not assessed'");

    const u22 = await scanner.scanPackagesDetailed("Ubuntu:22.04", [{ name: "libsoup2.4", version: "2.74.0-3ubuntu0.5" } as any], noNetwork);
    ok(u22.matches.length === 1 && u22.matches[0].fixedIn === null, "Ubuntu 22.04's entry has no fix yet: a finding with fixed-in null, not another release's fix");
    ok(u22.matches[0]?.cveIds.join() === "CVE-2026-6324", "its CVE comes from the record's upstream list");
    const u24 = await scanner.scanPackagesDetailed("Ubuntu:24.04", [{ name: "libsoup3", version: "3.4.4-5ubuntu0.8" } as any], noNetwork);
    ok(u24.matches.length === 1 && u24.matches[0].fixedIn === "3.4.4-5ubuntu0.9", "Ubuntu 24.04's libsoup3 is fixed in 3.4.4-5ubuntu0.9 — the 26.04 and Pro fixes are not offered");
    const alp = await scanner.scanPackagesDetailed("Alpine:v3.16", [{ name: "apache2", version: "2.4.54-r1" } as any], noNetwork);
    ok(alp.matches.length === 1 && alp.matches[0].fixedIn === "2.4.55-r0", "an Alpine package is answered with its -r0 fix");

    // A host reports hundreds or thousands of packages. The entries are read a slice of
    // names at a time; a hit must survive the slice boundary and its entries must reach
    // the answer even though the other slices' rows are long gone.
    const per = lookup.NAMES_PER_READ;
    const cands = Array.from({ length: per * 2 + 40 }, (_, i) => ({ name: `filler-${i}`, version: "1.0-1" }));
    cands[0] = { name: "libxml-parser-perl", version: "2.46-4" };
    cands[per + 3] = { name: "alien-arena", version: "7.33-4" };
    cands[per * 2 + 39] = { name: "libxml-parser-perl", version: "2.46-4+deb12u1" };
    cands[per - 1] = { name: "libxml-parser-perl", version: "2.46-3" };
    const big = await lookup.lookupMirror("Debian:12", cands);
    ok(big !== null && big.hits.length === cands.length, "a candidate list longer than two read slices is answered, one hit list per candidate");
    ok(JSON.stringify(big?.hits[0]) === JSON.stringify(["DEBIAN-CVE-2006-10003"]) && JSON.stringify(big?.hits[per - 1]) === JSON.stringify(["DEBIAN-CVE-2006-10003"]), "the same package at two positions on the SAME slice boundary side is matched at both");
    ok(JSON.stringify(big?.hits[per + 3]) === JSON.stringify(["DEBIAN-CVE-2010-3439"]), "a package in the second slice is matched");
    ok((big?.hits[per * 2 + 39] ?? ["x"]).length === 0, "the fixed version of a package in the third slice is not");
    ok(cands.every((_, i) => [0, per - 1, per + 3].includes(i) || (big?.hits[i] ?? ["x"]).length === 0), "no filler candidate acquires a hit");
    ok(big?.details.size === 2 && (big.details.get("DEBIAN-CVE-2010-3439") as any)?.affected?.some((a: any) => a.package.name === "alien-arena"), "each hit carries its entries even though they were read in different slices");
    await store.writeMirrorState("Debian", { syncedAt: fresh });
    lookup.clearMirrorStateMemo();

    console.log("   …and when the mirror cannot answer, the scan goes online and says so");
    let online = 0;
    const onlineFetch: any = async (url: string) => {
      online++;
      if (url.endsWith("/v1/querybatch")) return { ok: true, status: 200, json: async () => ({ results: [{ vulns: [{ id: "DEBIAN-CVE-2099-0001" }] }] }) };
      return { ok: true, status: 200, json: async () => ({ id: "DEBIAN-CVE-2099-0001", upstream: ["CVE-2099-0001"], related: ["CVE-2099-0002"], summary: "an online record", severity: [], affected: [{ package: { ecosystem: "Debian:11", name: "oldpkg" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0" }] }] }] }) };
    };
    scanner.clearVulnCaches();
    const d11 = await scanner.scanPackagesDetailed("Debian:11", [{ name: "oldpkg", version: "1.0" } as any], onlineFetch);
    ok(d11.via === "online" && online >= 2 && d11.matches.length === 1, "Debian 11 is not in the mirror: the scan asks api.osv.dev (and says via: online)");
    ok(d11.matches[0]?.cveIds.join() === "CVE-2099-0001,CVE-2099-0002", "the online path now reads the CVE from `upstream` and `related` as well as `aliases`");
    await store.writeMirrorState("Debian", { syncedAt: new Date(Date.now() - 200 * HOUR) });
    lookup.clearMirrorStateMemo();
    scanner.clearVulnCaches();
    online = 0;
    const stale = await scanner.scanPackagesDetailed("Debian:12", [{ name: "oldpkg", version: "1.0" } as any], onlineFetch);
    ok(stale.via === "online" && online >= 1, "an archive past its freshness window stops answering a connected manager");
    process.env.OSV_MIRROR_ENABLED = "false";
    await store.writeMirrorState("Debian", { syncedAt: new Date() });
    lookup.clearMirrorStateMemo();
    scanner.clearVulnCaches();
    online = 0;
    const off = await scanner.scanPackagesDetailed("Debian:12", [{ name: "oldpkg", version: "1.0" } as any], onlineFetch);
    ok(off.via === "online" && online >= 1, "OSV_MIRROR_ENABLED=false sends every scan online even with fresh data");
    ok(readOsvMirrorConfig({}).enabled, "…and the default is on");
  } finally {
    if (savedEnabled === undefined) delete process.env.OSV_MIRROR_ENABLED; else process.env.OSV_MIRROR_ENABLED = savedEnabled;
    await cleanup();
  }
}

main().then(() => {
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log(failures.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
