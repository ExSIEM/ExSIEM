/** ExSIEM — release regression test. */
/**
 * A Red Hat, SUSE or openSUSE host is matched against its OWN release's
 * advisories, not every release its vendor publishes.
 *
 * OSV files these three vendors under one family name each, with every release
 * beneath it: "openSUSE:Leap 15.5" beside "openSUSE:Tumbleweed"; about twenty
 * SUSE products and modules per service pack ("SUSE:Linux Enterprise Module for
 * Basesystem 15 SP5", "…Server 15 SP5-LTSS"); RHEL 8, 9 and 10, their
 * EUS/AUS/E4S/TUS streams and other Red Hat products (JBoss, OpenShift) under
 * "Red Hat". The scanner maps such a host to the family, and every entry of the
 * family applied to it: a package was "affected" when it sat below ANY
 * release's fix. Measured on OSV's real archives through scanPackagesDetailed,
 * a host carrying exactly its own release's fix was still flagged on 439 of
 * RHEL 9's 40,823 advisory/package pairs and 1,491 of RHEL 8's 63,286; a host
 * at its release's newest builds was flagged by tens of thousands of advisories
 * that do not name its release; an unpatched RHEL 9 host was told to install
 * another release's build in 1,677 cases.
 *
 * The records below are OSV's own (tests/fixtures/osv-distro-release-records.json,
 * trimmed to one package each): RHSA-2024:4567 (java-11-openjdk: RHEL 8 entries
 * listed before RHEL 9's), RHBA-2021:1147 (python-urllib3: OpenShift 3.11 only),
 * RHBA-2025:12345 (libxslt: RHEL 10.0 only), SUSE-SU-2024:2195-1 (mpich: Leap
 * 15.5 and 15.6, SLE 15 SP5 and SP6), openSUSE-FU-2026:20562-1 (libgcrypt: Leap
 * 16.0 only), SUSE-RU-2025:0145-1 (flatpak: SLE 15 SP5 and SP6), SUSE-SU-2022:1396-1
 * (mgr-cfg: SUSE Manager Client Tools 15).
 *
 * Section 4 needs PostgreSQL (ci.yml's http-integration job) and refuses to run
 * against a database that holds a real Red Hat, SUSE or openSUSE mirror.
 */
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync } from "fs";
import { sql } from "drizzle-orm";
import {
  hostReleaseOf, mapOsToEcosystem, scanPackagesDetailed, runAssetScan, clearVulnCaches,
  type FetchLike, type VulnFindingStore, type HostRelease,
} from "../server/vulnScanner";
import { versionInRanges } from "../server/osvVersion";

process.env.OSV_MIRROR_ENABLED = "false"; // sections 2 and 3 ask the stand-in OSV below; section 4 the mirror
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

// The agent's OS string: /etc/os-release PRETTY_NAME, then the kernel release.
const RHEL9 = "Red Hat Enterprise Linux 9.4 (Plow) 5.14.0-427.13.1.el9_4.x86_64";
const RHEL8 = "Red Hat Enterprise Linux 8.10 (Ootpa) 4.18.0-553.el8_10.x86_64";
const RHEL10 = "Red Hat Enterprise Linux 10.2 (Coughlan) 6.12.0-124.8.1.el10_2.x86_64";
const LEAP155 = "openSUSE Leap 15.5 6.4.0-150500.55.39-default";
const LEAP156 = "openSUSE Leap 15.6 6.4.0-150600.23.25-default";
const SLES155 = "SUSE Linux Enterprise Server 15 SP5 5.14.21-150500.55.39-default";

// ───────────────────────── 1. the release read from the OS string
console.log("\n1. the host's release, read from its OS string, and the entries it names");
{
  const label = (os: string) => hostReleaseOf(os)?.label ?? null;
  ok(label(RHEL9) === "Red Hat:enterprise_linux:9" && label(RHEL8) === "Red Hat:enterprise_linux:8" && label(RHEL10) === "Red Hat:enterprise_linux:10"
    && label("Red Hat Enterprise Linux Server 7.9 (Maipo) 3.10.0-1160.el7.x86_64") === "Red Hat:enterprise_linux:7",
    "RHEL: the major release, whatever the variant word (Server 7.9) or the kernel after it");
  ok(label(LEAP155) === "openSUSE:Leap 15.5" && label("openSUSE Tumbleweed 6.11.5-1-default") === "openSUSE:Tumbleweed"
    && label("openSUSE Leap Micro 5.5 5.14.21-150500.55.39-default") === "openSUSE:Leap Micro 5.5",
    "openSUSE: Leap X.Y, Leap Micro X.Y, Tumbleweed");
  ok(label(SLES155) === "SUSE 15 SP5" && label("SUSE Linux Enterprise Server for SAP Applications 15 SP5 5.14.21-150500.55.39-default") === "SUSE 15 SP5"
    && label("SUSE Linux Enterprise Server 12 SP5 4.12.14-122.219-default") === "SUSE 12 SP5"
    && label("SUSE Linux Enterprise Micro 5.5 5.14.21-150500.55.39-default") === "SUSE:Linux Enterprise Micro 5.5"
    && label("SUSE Linux Micro 6.0 6.4.0-17-default") === "SUSE:Linux Micro 6.0",
    "SUSE: the service pack (not the kernel release after it), SLE Micro and SUSE Linux Micro by their own release");
  ok(label("Ubuntu 22.04.3 LTS 6.5.0-26-generic") === null && label("Debian GNU/Linux 12 (bookworm) 6.1.0-18-amd64") === null
    && label("Rocky Linux 9.3 (Blue Onyx) 5.14.0") === null && label("openSUSE Slowroll 6.10") === null && label("Windows 11 Pro") === null,
    "null where the ecosystem is already the release (Ubuntu, Debian, Rocky) or the release cannot be read (Slowroll): the scan reads what it did before");

  const m = (os: string) => hostReleaseOf(os) as HostRelease;
  const rhel9 = m(RHEL9), rhel10 = m(RHEL10), leap = m(LEAP155), sles = m(SLES155);
  ok(["Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9::crb", "Red Hat:enterprise_linux:9::realtime"].every(rhel9.matches),
    "RHEL 9: every mainline repository of RHEL 9");
  ok(!["Red Hat:enterprise_linux:8::appstream", "Red Hat:rhel_eus:9.4::appstream", "Red Hat:rhel_e4s:9.0::appstream", "Red Hat:enterprise_linux:10.2",
    "Red Hat:jboss_enterprise_application_platform:7.4::el9", "Red Hat:openshift:3.11::el7", "Red Hat:hummingbird:1", "Red Hat"].some(rhel9.matches),
    "…not RHEL 8's or 10's, not the EUS/E4S streams, not JBoss, OpenShift or Hummingbird");
  ok(["Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:10.1", "Red Hat:enterprise_linux:10.2", "Red Hat:enterprise_linux:10::fastdatapath"].every(rhel10.matches)
    && !["Red Hat:enterprise_linux_eus:10.0", "Red Hat:enterprise_linux:9::appstream"].some(rhel10.matches)
    && !m("Red Hat Enterprise Linux 1 1.0").matches("Red Hat:enterprise_linux:10.2"),
    "RHEL 10: each minor release (10.0, 10.1, 10.2) is RHEL 10's, its EUS is not — and RHEL 1 is not RHEL 10");
  ok(leap.matches("openSUSE:Leap 15.5") && !["openSUSE:Leap 15.6", "openSUSE:Tumbleweed", "openSUSE:Leap Micro 5.5", "SUSE:Linux Enterprise Module for Basesystem 15 SP5"].some(leap.matches),
    "Leap 15.5: Leap 15.5's entries only");
  ok(["SUSE:Linux Enterprise Module for Basesystem 15 SP5", "SUSE:Linux Enterprise Server 15 SP5-LTSS", "SUSE:Linux Enterprise High Performance Computing 15 SP5-ESPOS",
    "SUSE:Linux Enterprise Server for SAP Applications 15 SP5", "SUSE:Manager Client Tools 15", "SUSE:Multi Linux Manager Tools SLE-15"].every(sles.matches),
    "SLES 15 SP5: every product and module of the service pack, its support streams, and SUSE Manager's client tools for 15");
  ok(!["SUSE:Linux Enterprise Module for Basesystem 15 SP6", "SUSE:Linux Enterprise Server 15 SP4-LTSS", "SUSE:Linux Enterprise Server 12 SP5",
    "SUSE:Linux Enterprise Module for Basesystem 15", "SUSE:Manager Client Tools 15-BETA", "SUSE:Linux Enterprise Micro 5.5", "openSUSE:Leap 15.5"].some(sles.matches),
    "…not another service pack, not 15 GA, not a beta channel, not SLE Micro, not openSUSE");
  const sp4 = m("SUSE Linux Enterprise Server 15 SP4 5.14.21-150400.24.100-default");
  ok(sp4.matches("SUSE:Linux Enterprise Server 15 SP4-LTSS") && sp4.matches("SUSE:Linux Enterprise High Performance Computing 15 SP4-ESPOS")
    && !sp4.matches("SUSE:Linux Enterprise Server 15 SP4-TERADATA"),
    "a service pack's support streams (-LTSS, -ESPOS) are its own; SUSE's build for Teradata appliances (-TERADATA) is not");
}

// ───────────────────────── 2. through the scan, against OSV's own records
console.log("\n2. scanPackagesDetailed: a vendor-wide hit is checked against the host's release, and the fix is the release's");
// OSV's own answer to a vendor-wide query: every advisory with an entry of the family whose range holds the version.
const familyOf = (eco: string) => eco.split(":")[0];
const osv: (ids: string[]) => FetchLike = (ids) => async (url: string, init?: any) => {
  if (url.includes("querybatch")) {
    const queries = JSON.parse(init.body).queries;
    const results = queries.map((q: any) => ({ vulns: ids.filter((id) => RECORDS[id].affected.some((a: any) =>
      familyOf(a.package.ecosystem) === q.package.ecosystem && a.package.name === q.package.name && versionInRanges("rpm", q.version, a.ranges))).map((id) => ({ id })) }));
    return { ok: true, status: 200, json: async () => ({ results }) } as any;
  }
  const id = decodeURIComponent(url.slice(url.lastIndexOf("/") + 1));
  return RECORDS[id] ? { ok: true, status: 200, json: async () => RECORDS[id] } as any : { ok: false, status: 404, json: async () => ({}) } as any;
};
const scan = async (os: string, name: string, version: string, ids: string[], release: HostRelease | null = hostReleaseOf(os)) => {
  clearVulnCaches();
  const out = await scanPackagesDetailed(mapOsToEcosystem(os)!, [{ name, version }], osv(ids), release);
  return out;
};
{
  // RHSA-2024:4567 — RHEL 9's fix 1:11.0.24.0.8-2.el9; RHEL 8's 1:11.0.24.0.8-3.el8, listed first.
  const J = ["RHSA-2024:4567"];
  const patchedOld = await scan(RHEL9, "java-11-openjdk", "1:11.0.24.0.8-2.el9", J, null);
  const patched = await scan(RHEL9, "java-11-openjdk", "1:11.0.24.0.8-2.el9", J);
  ok(patchedOld.matches.length === 1 && patched.matches.length === 0 && patched.complete && patched.otherReleaseOnly === 1,
    `RHEL 9 at its own fix (…-2.el9): the family-wide read flagged it through RHEL 8's …-3.el8 (${patchedOld.matches.length}); the host's release does not (${patched.matches.length}, ${patched.otherReleaseOnly} other-release hit)`);
  const behindOld = await scan(RHEL9, "java-11-openjdk", "1:11.0.24.0.8-1.el9", J, null);
  const behind = await scan(RHEL9, "java-11-openjdk", "1:11.0.24.0.8-1.el9", J);
  ok(behindOld.matches[0]?.fixedIn === "1:11.0.24.0.8-3.el8" && behind.matches.length === 1 && behind.matches[0].fixedIn === "1:11.0.24.0.8-2.el9"
    && behind.matches[0].cveIds.includes("CVE-2024-21131"),
    `RHEL 9 one build behind: still a finding, with CVE-2024-21131, and the fix is RHEL 9's …-2.el9 — the family-wide read named RHEL 8's ${behindOld.matches[0]?.fixedIn}`);
  ok((await scan(RHEL8, "java-11-openjdk", "1:11.0.24.0.8-3.el8", J)).matches.length === 0
    && (await scan(RHEL8, "java-11-openjdk", "1:11.0.24.0.8-2.el8", J)).matches[0]?.fixedIn === "1:11.0.24.0.8-3.el8",
    "RHEL 8: at its own fix, nothing; behind it, RHEL 8's fix — not an EUS or AUS stream's (…-1.el8_6)");

  // A version RHEL 9's entry LISTS rather than ranges: affected, and the fix is
  // still RHEL 9's — not RHEL 8's range, which happens to contain the version too.
  const listed = structuredClone(RECORDS["RHSA-2024:4567"]);
  for (const a of listed.affected) if (a.package.ecosystem === "Red Hat:enterprise_linux:9::appstream") {
    a.versions = ["1:11.0.24.0.7-9.el9"]; a.ranges = [{ type: "ECOSYSTEM", events: [{ introduced: "1:11.0.24.0.8-0.el9" }, { fixed: "1:11.0.24.0.8-2.el9" }] }];
  }
  RECORDS["LISTED-RHSA-2024:4567"] = { ...listed, id: "LISTED-RHSA-2024:4567" };
  const listedHit = await scan(RHEL9, "java-11-openjdk", "1:11.0.24.0.7-9.el9", ["LISTED-RHSA-2024:4567"]);
  ok(listedHit.matches.length === 1 && listedHit.matches[0].fixedIn === "1:11.0.24.0.8-2.el9",
    `a version RHEL 9's entry lists by name is affected, and the fix is RHEL 9's, not the RHEL 8 range that also holds it (${listedHit.matches[0]?.fixedIn})`);

  const urllibOld = await scan(RHEL9, "python-urllib3", "1.26.5-5.el9", ["RHBA-2021:1147"], null);
  ok(urllibOld.matches.length === 1 && (await scan(RHEL9, "python-urllib3", "1.26.5-5.el9", ["RHBA-2021:1147"])).matches.length === 0,
    "an OpenShift 3.11 advisory for its own python-urllib3 is not a RHEL 9 host's (the family-wide read flagged it)");
  const xsltOld = await scan(RHEL9, "libxslt", "1.1.34-9.el9", ["RHBA-2025:12345"], null);
  const xslt10 = await scan(RHEL10, "libxslt", "1.1.39-6.el10_0", ["RHBA-2025:12345"]);
  ok(xsltOld.matches.length === 1 && (await scan(RHEL9, "libxslt", "1.1.34-9.el9", ["RHBA-2025:12345"])).matches.length === 0
    && xslt10.matches.length === 1 && /el10/.test(xslt10.matches[0].fixedIn ?? ""),
    `a RHEL 10.0 advisory is not a RHEL 9 host's — and is a RHEL 10.2 host's, whose minor releases are one line (fix ${xslt10.matches[0]?.fixedIn})`);

  const mpichOld = await scan(LEAP155, "mpich", "4.0.2-150500.3.2.1", ["SUSE-SU-2024:2195-1"], null);
  ok(mpichOld.matches.length === 1 && (await scan(LEAP155, "mpich", "4.0.2-150500.3.2.1", ["SUSE-SU-2024:2195-1"])).matches.length === 0
    && (await scan(LEAP155, "mpich", "4.0.2-150500.3.1.1", ["SUSE-SU-2024:2195-1"])).matches[0]?.fixedIn === "4.0.2-150500.3.2.1",
    "openSUSE Leap 15.5 at its own mpich fix: nothing (the family-wide read flagged it through Leap 15.6's 4.1.2); behind it, Leap 15.5's fix");
  const gcrypt = ["openSUSE-FU-2026:20562-1"];
  ok((await scan(LEAP156, "libgcrypt", "1.10.3-150600.3.9.1", gcrypt, null)).matches.length === 1 && (await scan(LEAP156, "libgcrypt", "1.10.3-150600.3.9.1", gcrypt)).matches.length === 0,
    "a Leap 16.0 update is not a Leap 15.6 host's");
  const flatpak = ["SUSE-RU-2025:0145-1"];
  ok((await scan(SLES155, "flatpak", "1.16.0-150500.3.15.1", flatpak, null)).matches.length === 1 && (await scan(SLES155, "flatpak", "1.16.0-150500.3.15.1", flatpak)).matches.length === 0
    && (await scan(SLES155, "flatpak", "1.16.0-150500.3.14.1", flatpak)).matches[0]?.fixedIn === "1.16.0-150500.3.15.1",
    "SLES 15 SP5 at its own flatpak fix: nothing (the family-wide read flagged it through SP6's 150600 build); behind it, SP5's fix");
  ok((await scan(SLES155, "mgr-cfg", "4.2.0-150000.1.0", ["SUSE-SU-2022:1396-1"])).matches.length === 1,
    "a SLES 15 SP5 host is still assessed against SUSE Manager's client tools for 15, which are published once for every service pack");
  const ubuntu = await scanPackagesDetailed("Ubuntu:22.04", [{ name: "x", version: "1" }], osv([]), hostReleaseOf("Ubuntu 22.04.3 LTS 6.5.0"));
  ok(ubuntu.complete && ubuntu.otherReleaseOnly === 0, "a host whose ecosystem is already its release (Ubuntu) is scanned as before");
}

// ───────────────────────── 3. runAssetScan: the host's release, end to end, and the old false finding resolves
console.log("\n3. runAssetScan matches the host's release, and a finding raised from another release's fix resolves");
{
  const rows: any[] = [{ id: "fp", tenantId: "t", hostname: "rhel9", status: "active", source: "osv", vulnId: "RHSA-2024:4567", packageName: "java-11-openjdk",
    packageVersion: "1:11.0.24.0.8-2.el9", packageEcosystem: "Red Hat", severity: "high", cvssScore: 7.4, summary: null, fixedIn: "1:11.0.24.0.8-3.el8", cveIds: ["CVE-2024-21131"], assetId: null, agentId: null }];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(t, f) { return rows.filter((r) => r.tenantId === t && r.hostname === f?.hostname && (!f?.status || r.status === f.status) && (!f?.source || r.source === f.source)) as any; },
    async createVulnerabilityFinding(x) { const r = { id: `n${rows.length}`, ...x }; rows.push(r); return r as any; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id)!; Object.assign(r, d); return r as any; },
  };
  clearVulnCaches();
  await runAssetScan({ tenantId: "t", hostname: "rhel9", operatingSystem: RHEL9, packages: [{ name: "java-11-openjdk", version: "1:11.0.24.0.8-2.el9" }] }, store, osv(["RHSA-2024:4567"]));
  ok(rows.find((r) => r.id === "fp")?.status === "resolved" && rows.filter((r) => r.status === "active").length === 0,
    "a patched RHEL 9 host's finding raised from RHEL 8's fix resolves on the next complete scan, and none is raised in its place");
  clearVulnCaches();
  await runAssetScan({ tenantId: "t", hostname: "rhel9b", operatingSystem: RHEL9, packages: [{ name: "java-11-openjdk", version: "1:11.0.24.0.8-1.el9" }] }, store, osv(["RHSA-2024:4567"]));
  const raised = rows.filter((r) => r.hostname === "rhel9b" && r.status === "active");
  ok(raised.length === 1 && raised[0].fixedIn === "1:11.0.24.0.8-2.el9", `an unpatched RHEL 9 host's finding names RHEL 9's fix (${raised[0]?.fixedIn})`);
  const src = read("server/vulnScanner.ts");
  ok(/const release = hostReleaseOf\(input\.operatingSystem\);\s*\n\s*const outcome = await scanPackagesDetailed\(ecosystem, kernel\.packages, fetchFn, release\);/.test(src),
    "runAssetScan passes the host's release to the scan");
}

// ───────────────────────── 4. the same through the mirror (PostgreSQL)
console.log("\n4. answered from the mirror: the mirror's family-wide hit is checked the same way (PostgreSQL)");
if (!HAVE_DB) {
  console.log("  (no DATABASE_URL: run in ci.yml's http-integration job, which has PostgreSQL)");
} else {
  const store = await import("../server/osvMirrorStore");
  const { clearMirrorStateMemo } = await import("../server/osvMirrorLookup");
  const { db } = await import("../server/db");
  await store.ensureOsvMirrorSchema();
  const ARCHIVES = ["Red Hat", "SUSE", "openSUSE"];
  const prior: any = await db.execute(sql`SELECT archive FROM osv_mirror_state WHERE archive IN ('Red Hat', 'SUSE', 'openSUSE') AND advisory_count > 0`);
  if ((prior.rows ?? []).length > 0) {
    ok(!process.env.CI, `this database holds a real ${(prior.rows ?? []).map((r: any) => r.archive).join("/")} mirror — section 4 runs against a test database (CI's is empty)`);
  } else {
    try {
      for (const archive of ARCHIVES) {
        // OSV's own records only — not section 2's hand-made listed-version copy.
        const recs = Object.values(RECORDS).filter((r) => !String(r.id).startsWith("LISTED-")).map((r) => store.trimAdvisory(r, [archive], archive)).filter(Boolean) as any[];
        await store.applyAdvisoryBatch(archive, recs, []);
        await store.writeMirrorState(archive, { syncedAt: new Date(), prefixes: [archive], mode: "full", trimRevision: store.trimRevisionFor(archive), lastError: null } as any);
      }
      clearMirrorStateMemo(); clearVulnCaches();
      process.env.OSV_MIRROR_ENABLED = "true";
      const asked: string[] = [];
      const offline: FetchLike = async (url: string) => { asked.push(url); throw new Error("no network in this test"); };
      const viaMirror = async (os: string, name: string, version: string, release: HostRelease | null = hostReleaseOf(os)) => {
        clearVulnCaches();
        return scanPackagesDetailed(mapOsToEcosystem(os)!, [{ name, version }], offline, release);
      };
      const old = await viaMirror(RHEL9, "java-11-openjdk", "1:11.0.24.0.8-2.el9", null);
      const now = await viaMirror(RHEL9, "java-11-openjdk", "1:11.0.24.0.8-2.el9");
      const behind = await viaMirror(RHEL9, "java-11-openjdk", "1:11.0.24.0.8-1.el9");
      ok(old.via === "mirror" && old.matches.length === 1 && now.via === "mirror" && now.matches.length === 0 && now.complete,
        `the mirror's family-wide hit flagged a patched RHEL 9 host (${old.matches.length}); checked against RHEL 9, nothing (${now.matches.length})`);
      ok(behind.matches.length === 1 && behind.matches[0].fixedIn === "1:11.0.24.0.8-2.el9", `…one build behind, RHEL 9's fix from the mirror (${behind.matches[0]?.fixedIn})`);
      ok((await viaMirror(LEAP155, "mpich", "4.0.2-150500.3.2.1")).matches.length === 0 && (await viaMirror(SLES155, "flatpak", "1.16.0-150500.3.15.1")).matches.length === 0
        && (await viaMirror(SLES155, "flatpak", "1.16.0-150500.3.14.1")).matches[0]?.fixedIn === "1.16.0-150500.3.15.1",
        "openSUSE and SUSE from the mirror: each host's own release decides");
      ok(asked.length === 0, `no network was asked (${asked.length} request(s))`);
    } finally {
      for (const archive of ARCHIVES) {
        await db.execute(sql`DELETE FROM osv_mirror_affected WHERE archive = ${archive}`);
        await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${archive}`);
        await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${archive}`);
      }
      process.env.OSV_MIRROR_ENABLED = "false";
    }
  }
}

// ───────────────────────── 5. docs and CI
console.log("\n5. the reference, README and CI");
{
  const conf = read("docs/CONFIGURATION.md");
  ok(/\*\*Red Hat, SUSE and openSUSE hosts are matched against their own release\.\*\*/.test(conf) && /no entry for the host's release does not\s+apply to it/.test(conf)
    && /end of\s+life/.test(conf) && /EUS subscription is not visible/.test(conf),
    "docs/CONFIGURATION.md says what is matched, that another release's advisory does not apply, the end-of-life cost and the EUS reading");
  ok(/\| Red Hat Enterprise Linux \| assessed \| OSV carries Red Hat's own advisories\. A host is matched against its \*\*major release's mainline\*\* entries only/.test(conf)
    && !/keyed by package NVR \(no release suffix\)/.test(conf),
    "…and the coverage table no longer says Red Hat's advisories have no release");
  ok(/A Red Hat, SUSE or openSUSE host\s+is matched against its own release's advisories/.test(read("README.md")), "README says it, in the vulnerability-data paragraph");
  ok(/run: npx tsx tests\/rhel-suse-and-opensuse-hosts-are-matched-against-their-own-release\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) for (const f of fails) console.log(`  - ${f}`);
process.exit(failed ? 1 : 0);
