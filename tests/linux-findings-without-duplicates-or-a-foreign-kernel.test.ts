/** ExSIEM — release regression test. */
/**
 * A Linux host's vulnerability findings name each CVE once, and kernel CVEs are
 * reported against a kernel that is installed — not against the headers of one
 * that is not running.
 *
 * Found by scanning a real Ubuntu 24.04 host with the real agent against OSV's
 * real Ubuntu data (the mirror, synced from the public bucket): 6,900 active
 * findings. Every "a fix exists and this host is older" verdict was right —
 * dpkg --compare-versions agreed on all 3,579 — but:
 *
 *   1. 6,028 of them (87 %) were kernel CVEs attached to linux-libc-dev, the
 *      userspace kernel HEADERS, on a host whose running kernel is not an Ubuntu
 *      kernel at all. Containers, WSL2 (Microsoft's kernel) and cloud images with
 *      their own kernel all look like this. Kernel advisories are filed against
 *      the kernel SOURCE package, and the headers are built from it.
 *   2. 143 were Ubuntu security notices (USN-…), each of which bundles the
 *      per-CVE records (UBUNTU-CVE-…) that were findings too — the same fix
 *      twice, the notice with no CVE and severity "unknown". Debian's DSA-/DLA-
 *      notices bundle DEBIAN-CVE-… records the same way.
 *   3. A notice's CVEs were invisible: a USN lists them only as "UBUNTU-CVE-…"
 *      references, which neither the mirror nor the scanner read as CVEs. The
 *      mirror now records which trimming rules made its rows (TRIM_REVISION) and
 *      reads an archive in full once when they change.
 *
 * Records below are copied in shape from OSV's real files (USN-8487-1,
 * UBUNTU-CVE-2026-8924, DSA-6189-1, DEBIAN-CVE-2026-33416).
 */
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync } from "fs";
import { sql } from "drizzle-orm";
import { zipSync, strToU8 } from "fflate";
import { createHash } from "crypto";
import {
  dropBundledNotices, withoutHeadersOfAForeignKernel, scanPackagesDetailed, runAssetScan, clearVulnCaches,
  type FetchLike, type VulnFindingStore, type InventoryPackage,
} from "../server/vulnScanner";
import { cveIdsOf, TRIM_REVISION, trimRevisionFor } from "../server/osvMirrorStore";

process.env.OSV_MIRROR_ENABLED = "false"; // the scanner sections ask the fake OSV below, never a mirror in the database
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ECO = "Ubuntu:24.04";
const range = (fixed: string) => [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed }] }];
const USN = {
  id: "USN-8487-1", summary: "curl vulnerabilities",
  upstream: ["UBUNTU-CVE-2026-8924", "UBUNTU-CVE-2026-8925"], related: ["UBUNTU-CVE-2026-8924", "UBUNTU-CVE-2026-8925"],
  affected: [{ package: { ecosystem: "Ubuntu:24.04:LTS", name: "curl" }, ranges: range("8.5.0-2ubuntu10.10") }],
};
const ucve = (n: string, score: string) => ({
  id: `UBUNTU-CVE-2026-${n}`, upstream: [`CVE-2026-${n}`], summary: `curl CVE-2026-${n}`,
  severity: [{ type: "Ubuntu", score }, { type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
  affected: [{ package: { ecosystem: "Ubuntu:24.04:LTS", name: "curl" }, ranges: range("8.5.0-2ubuntu10.10") }],
});
const KERNEL = { id: "UBUNTU-CVE-2026-1111", upstream: ["CVE-2026-1111"], summary: "kernel", affected: [{ package: { ecosystem: "Ubuntu:24.04:LTS", name: "linux" }, ranges: range("6.8.0-110.110") }] };
const RECORDS: Record<string, any> = {
  "USN-8487-1": USN, "UBUNTU-CVE-2026-8924": ucve("8924", "high"), "UBUNTU-CVE-2026-8925": ucve("8925", "medium"), "UBUNTU-CVE-2026-1111": KERNEL,
};
const queried: string[] = [];
const osv: FetchLike = async (url: string, init?: any) => {
  if (url.endsWith("/v1/querybatch")) {
    const body = JSON.parse(init.body);
    for (const q of body.queries) queried.push(q.package.name);
    return { ok: true, status: 200, json: async () => ({ results: body.queries.map((q: any) =>
      q.package.name === "curl" ? { vulns: [{ id: "USN-8487-1" }, { id: "UBUNTU-CVE-2026-8924" }, { id: "UBUNTU-CVE-2026-8925" }] }
      : q.package.name === "linux" ? { vulns: [{ id: "UBUNTU-CVE-2026-1111" }] } : {}) }) };
  }
  const id = decodeURIComponent(url.split("/").pop() ?? "");
  return RECORDS[id] ? { ok: true, status: 200, json: async () => RECORDS[id] } : { ok: false, status: 404, json: async () => ({}) };
};

// ───────────────────────── 1. a notice's CVEs, and one finding per CVE
console.log("\n1. a security notice is not a second finding for CVEs already reported");
{
  ok(JSON.stringify(cveIdsOf(USN as any).sort()) === JSON.stringify(["CVE-2026-8924", "CVE-2026-8925"]),
    "the mirror reads a USN's CVEs out of its UBUNTU-CVE-… references (it used to store none)");
  ok(TRIM_REVISION >= 2, `the mirror's trimming revision moved (${TRIM_REVISION}), so a mirror trimmed under the old rules re-reads its archives once`);
  clearVulnCaches();
  const out = await scanPackagesDetailed(ECO, [{ name: "curl", version: "8.5.0-2ubuntu10.8" }], osv);
  const ids = out.matches.map((m) => m.vulnId).sort();
  ok(JSON.stringify(ids) === JSON.stringify(["UBUNTU-CVE-2026-8924", "UBUNTU-CVE-2026-8925"]),
    `curl with a USN and its two CVE records: two findings, one per CVE (${ids.join(", ")})`);
  ok(out.matches.every((m) => m.severity !== "unknown" && m.cveIds.length === 1), "…each with its CVE and a severity");

  // Ubuntu's own priority, beside a CVSS v4 vector (UBUNTU-CVE-2026-53910's shape).
  clearVulnCaches();
  const v4: FetchLike = async (url: string, init?: any) => url.endsWith("/v1/querybatch")
    ? { ok: true, status: 200, json: async () => ({ results: JSON.parse(init.body).queries.map(() => ({ vulns: [{ id: "UBUNTU-CVE-2026-53910" }] })) }) }
    : { ok: true, status: 200, json: async () => ({ id: "UBUNTU-CVE-2026-53910", upstream: ["CVE-2026-53910"],
        severity: [{ type: "CVSS_V4", score: "CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:N/VC:N/VI:L/VA:L/SC:L/SI:L/SA:L" }, { type: "Ubuntu", score: "medium" }],
        affected: [{ package: { ecosystem: "Ubuntu:24.04:LTS", name: "binutils" }, ranges: range("2.42-4ubuntu2.11") }] }) };
  const rated = await scanPackagesDetailed(ECO, [{ name: "binutils", version: "2.42-4ubuntu2.10" }], v4);
  ok(rated.matches[0]?.severity === "medium", `a record with Ubuntu's priority beside a CVSS v4 vector is rated by that priority, not "unknown" (${rated.matches[0]?.severity})`);

  const m = (vulnId: string, cveIds: string[]) => ({ vulnId, cveIds });
  ok(dropBundledNotices([m("DSA-6189-1", ["CVE-2026-33416", "CVE-2026-33636"]), m("DEBIAN-CVE-2026-33416", ["CVE-2026-33416"]), m("DEBIAN-CVE-2026-33636", ["CVE-2026-33636"])]).map((x) => x.vulnId).join() === "DEBIAN-CVE-2026-33416,DEBIAN-CVE-2026-33636",
    "Debian: a DSA whose CVEs both have DEBIAN-CVE records is dropped");
  ok(dropBundledNotices([m("USN-8487-1", ["CVE-2026-8924", "CVE-2026-8926"]), m("UBUNTU-CVE-2026-8924", ["CVE-2026-8924"])]).map((x) => x.vulnId).join() === "UBUNTU-CVE-2026-8924",
    "a notice is dropped once ANY of its CVEs has a per-CVE finding: it lists every release's CVEs (CVE-2026-8926 affects only 25.10 and 26.04), the per-CVE records say which apply here");
  ok(dropBundledNotices([m("USN-8226-1", ["CVE-2026-31431"]), m("UBUNTU-CVE-2026-1001", ["CVE-2026-1001"])]).length === 2,
    "a notice none of whose CVEs is otherwise reported is KEPT — it is the only evidence (measured: USN-8226-1, kmod)");
  ok(dropBundledNotices([m("RLSA-2024:1234", ["CVE-2024-1234"])]).length === 1, "Red Hat-family notices — the only record there is — are kept");
  ok(dropBundledNotices([m("USN-8436-1", []), m("UBUNTU-CVE-2026-1001", ["CVE-2026-1001"])]).length === 2, "a notice with no CVEs at all is kept — an update that fixes no CVE (measured: ca-certificates)");
  ok(dropBundledNotices([m("USN-7003-1", ["CVE-2026-1005"]), m("USN-7003-2", ["CVE-2026-1005"])]).length === 2, "two notices never drop each other — only a per-CVE record supersedes a notice");
}

// ───────────────────────── 2. the running kernel
console.log("\n2. kernel advisories need the kernel that runs");
{
  const deb = (name: string, version: string, source?: string): InventoryPackage => ({ name, version, ...(source ? { source } : {}) });
  const container = [deb("linux-libc-dev", "6.8.0-106.106", "linux"), deb("libc6", "2.39-0ubuntu8.7", "glibc"), deb("linux-firmware", "20240318.git3b128b60-0ubuntu2.13")];
  const c = withoutHeadersOfAForeignKernel(container, "Ubuntu 24.04.4 LTS 6.18.44-fc-v153");
  ok(c.skipped.join() === "linux-libc-dev" && c.packages.length === 2, "a container running another kernel: linux-libc-dev is left out, glibc and linux-firmware stay");
  const wsl = withoutHeadersOfAForeignKernel([deb("linux-libc-dev", "5.15.0-118.128", "linux")], "Ubuntu 22.04.3 LTS 5.15.153.1-microsoft-standard-WSL2");
  ok(wsl.skipped.join() === "linux-libc-dev", "WSL2 (Microsoft's kernel): the same");
  const host = [deb("linux-image-6.8.0-45-generic", "6.8.0-45.45", "linux-signed"), deb("linux-modules-6.8.0-45-generic", "6.8.0-45.45", "linux"),
    deb("linux-headers-6.8.0-45-generic", "6.8.0-45.45", "linux"), deb("linux-libc-dev", "6.8.0-45.45", "linux")];
  ok(withoutHeadersOfAForeignKernel(host, "Ubuntu 24.04.1 LTS 6.8.0-45-generic").skipped.length === 0, "an Ubuntu host running its installed 6.8.0-45-generic: nothing is left out");
  const debian = [deb("linux-image-6.1.0-18-amd64", "6.1.76+1", "linux-signed-amd64"), deb("linux-headers-6.1.0-18-amd64", "6.1.76-1", "linux"), deb("linux-libc-dev", "6.1.76-1", "linux")];
  ok(withoutHeadersOfAForeignKernel(debian, "Debian GNU/Linux 12 (bookworm) 6.1.0-18-amd64").skipped.length === 0,
    "Debian running its kernel keeps the headers — its signed image reports another source, so they are the only kernel-versioned package");
  const custom = [deb("linux-modules-6.8.0-40-generic", "6.8.0-40.40", "linux"), deb("linux-headers-6.8.0-40-generic", "6.8.0-40.40", "linux"), deb("linux-tools-6.8.0-40", "6.8.0-40.40", "linux")];
  const cu = withoutHeadersOfAForeignKernel(custom, "Ubuntu 24.04 LTS 6.10.3-custom");
  ok(cu.skipped.join() === "linux-headers-6.8.0-40-generic,linux-tools-6.8.0-40" && cu.packages.some((p) => p.name.startsWith("linux-modules-")),
    "a host booted into a custom kernel keeps its installed Ubuntu kernel modules (bootable) and leaves out headers and tools");
  const rhelC = withoutHeadersOfAForeignKernel([{ name: "kernel-headers", version: "5.14.0-362.8.1.el9_3", source: "kernel" }], "Red Hat Enterprise Linux 9.3 (Plow) 6.8.0-1021-azure");
  ok(rhelC.skipped.join() === "kernel-headers", "RPM: a UBI container's kernel-headers on a foreign kernel are left out");
  const rhelH = withoutHeadersOfAForeignKernel([{ name: "kernel-core", version: "5.14.0-362.8.1.el9_3", source: "kernel" }, { name: "kernel-headers", version: "5.14.0-362.8.1.el9_3", source: "kernel" }], "Red Hat Enterprise Linux 9.3 (Plow) 5.14.0-362.8.1.el9_3.x86_64");
  ok(rhelH.skipped.length === 0, "RPM: a host running its installed kernel-core keeps everything");
  ok(withoutHeadersOfAForeignKernel(container, "Ubuntu 24.04.4 LTS").skipped.length === 0, "an OS string without a kernel release changes nothing");

  // Through the scan: the container's existing kernel finding is resolved, and "linux" is never asked about.
  clearVulnCaches();
  queried.length = 0;
  const rows: any[] = [{ id: "k1", tenantId: "t", hostname: "vm", status: "active", source: "osv", vulnId: "UBUNTU-CVE-2026-1111", packageName: "linux",
    packageVersion: "6.8.0-106.106", packageEcosystem: ECO, severity: "high", cvssScore: 7, summary: null, fixedIn: null, cveIds: ["CVE-2026-1111"], assetId: null, agentId: null }];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(t, f) { return rows.filter((r) => r.tenantId === t && (!f?.status || r.status === f.status) && (!f?.source || r.source === f.source)) as any; },
    async createVulnerabilityFinding(x) { const r = { id: `n${rows.length}`, ...x }; rows.push(r); return r as any; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id)!; Object.assign(r, d); return r as any; },
  };
  await runAssetScan({ tenantId: "t", hostname: "vm", operatingSystem: "Ubuntu 24.04.4 LTS 6.18.44-fc-v153", packages: [...container, deb("curl", "8.5.0-2ubuntu10.8")] }, store, osv);
  ok(!queried.includes("linux"), `the container's scan never asks about the kernel source (asked: ${[...new Set(queried)].join(", ")})`);
  ok(rows.find((r) => r.id === "k1")?.status === "resolved", "…and its existing kernel finding is resolved");
  ok(rows.filter((r) => r.status === "active").map((r) => r.vulnId).sort().join() === "UBUNTU-CVE-2026-8924,UBUNTU-CVE-2026-8925", "…while curl's two CVEs are recorded, once each");
}

// ───────────────────────── 3. a mirror trimmed under older rules is read again once
console.log("\n3. the mirror re-reads an archive trimmed under older rules, once");
if (!process.env.DATABASE_URL) {
  console.log("  (no DATABASE_URL: run in ci.yml's http-integration job, which has PostgreSQL)");
} else {
  delete process.env.OSV_MIRROR_ENABLED;
  const store = await import("../server/osvMirrorStore");
  const sync = await import("../server/osvMirrorSync");
  const { readOsvMirrorConfig } = await import("../server/osvMirrorConfig");
  const { db } = await import("../server/db");
  await store.ensureOsvMirrorSchema();
  const A = `Retrim${Date.now().toString(36)}`;
  const P = `${A}:1`;
  const usn = { ...USN, id: `${A}-USN-1`, modified: "2026-10-01T00:00:00Z", affected: [{ package: { ecosystem: P, name: "curl" }, ranges: range("1.1") }] };
  const zip = zipSync({ [`${usn.id}.json`]: strToU8(JSON.stringify(usn)) });
  const md5 = createHash("md5").update(zip).digest("base64");
  const BASE = "https://osv.test/bucket";
  const calls: string[] = [];
  const fetchFn = async (url: string): Promise<Response> => {
    calls.push(url.replace(BASE, ""));
    if (url.endsWith("/all.zip")) return new Response(Buffer.from(zip), { headers: { "content-length": String(zip.length), "x-goog-hash": `md5=${md5}` } });
    if (url.endsWith("/modified_id.csv")) return new Response("2026-10-01T00:00:00Z," + usn.id + "\n");
    return new Response("nf", { status: 404 });
  };
  const cfg = { ...readOsvMirrorConfig({}), baseUrl: BASE, auto: false, explicitPrefixes: [P], syncIntervalHours: 24, maxAgeHours: 72 };
  const run = (now: Date) => sync.syncMirror("schedule", { skipClusterLock: true, config: cfg, fetchFn, now: () => now } as any);
  const state = async () => (await store.readMirrorStates()).find((s) => s.archive === A);
  const cves = async () => (((await db.execute(sql`SELECT cve_ids FROM osv_mirror_advisories WHERE archive = ${A}`)) as any).rows[0]?.cve_ids ?? []) as string[];
  try {
    const T0 = new Date("2026-10-07T06:00:00Z");
    await run(T0);
    // A distro archive's rows are revision 2 (revision 3 changed only application ecosystems: trimRevisionFor).
    ok((await state())?.trimRevision === trimRevisionFor("Ubuntu") && trimRevisionFor("Ubuntu") === 2 && (await cves()).length === 2, `a first sync stores the notice's CVEs and records revision ${trimRevisionFor("Ubuntu")}`);
    // Pretend the rows came from the old rules: no CVEs, revision 0.
    await db.execute(sql`UPDATE osv_mirror_advisories SET cve_ids = '{}' WHERE archive = ${A}`);
    await db.execute(sql`UPDATE osv_mirror_state SET trim_revision = 0 WHERE archive = ${A}`);
    calls.length = 0;
    const r1 = await run(new Date(T0.getTime() + 3_600_000)); // an hour later: inside the cadence
    const a1 = r1.archives.find((a) => a.archive === A);
    ok(a1?.outcome === "synced" && a1.mode === "full" && calls.some((c) => c.endsWith("/all.zip")),
      `inside the cadence, an archive trimmed under revision 0 is read again IN FULL (${a1?.outcome}/${a1?.mode}: ${calls.join(", ")})`);
    ok((await cves()).length === 2 && (await state())?.trimRevision === trimRevisionFor("Ubuntu"), "…its notice now carries its CVEs, and the state says which rules made it");
    calls.length = 0;
    const r2 = await run(new Date(T0.getTime() + 2 * 3_600_000));
    ok(r2.archives.find((a) => a.archive === A)?.outcome === "fresh" && calls.length === 0, "…once: the next run is fresh again, with no request");
  } finally {
    await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${A}`);
    await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${A}`);
  }
}

// ───────────────────────── 4. the column in all three places, and CI
console.log("\n4. the column exists wherever the table is defined, and CI runs this");
{
  ok(/trimRevision: integer\("trim_revision"\)\.notNull\(\)\.default\(0\)/.test(read("shared/schema.ts")), "shared/schema.ts declares trim_revision");
  ok(/ADD COLUMN IF NOT EXISTS trim_revision integer NOT NULL DEFAULT 0/.test(read("migrations/0040_osv_mirror_trim_revision.sql")), "migrations/0040 adds it to an existing install");
  ok(/trim_revision\s+integer NOT NULL DEFAULT 0/.test(read("server/osvMirrorStore.ts")) && /ALTER TABLE osv_mirror_state ADD COLUMN IF NOT EXISTS trim_revision/.test(read("server/osvMirrorStore.ts")),
    "ensureOsvMirrorSchema creates and adds it");
  ok(/run: npx tsx tests\/linux-findings-without-duplicates-or-a-foreign-kernel\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) for (const f of fails) console.log(`  - ${f}`);
process.exit(failed ? 1 : 0);
