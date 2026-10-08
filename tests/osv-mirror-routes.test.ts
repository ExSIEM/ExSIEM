/**
 * The mirror's status and sync routes are authenticated, role-gated, and honest,
 * and the boot wiring starts the mirror exactly once across a cluster.
 *
 * WHAT IS PINNED. GET /api/vulnerabilities/mirror tells an analyst what the
 * manager actually holds — which archives, how old, what failed, and for each
 * kind of host the fleet runs whether its scans are answered locally or online and
 * why; POST /api/vulnerabilities/mirror/sync starts a download of up to a gigabyte
 * into the shared tables and is an admin action. The rest is the wiring that
 * decides whether any of it runs at all:
 *
 *   1. the pure shapes: an archive row reports its age in hours and whether it is
 *      past the freshness window; fleet coverage names, per ecosystem, the mirror or
 *      the reason it is not the mirror;
 *   2. over HTTP against the real routes: no session is a 401, a viewer cannot read
 *      the status or start a sync (403), an analyst reads it, only an admin starts a
 *      sync (202, and nothing downloads — the test switches the mirror off first, so
 *      CI never reaches for the network);
 *   3. the status answers from the database: a stored archive row appears with its
 *      counts, and the response never contains the database or any secret;
 *   4. boot wiring: the routes are registered, the schema is ensured at boot, and the
 *      scheduler is started on becoming leader and stopped on losing it — a cluster
 *      singleton, so two nodes never download the same archive.
 *
 * Run: DATABASE_URL=… SESSION_SECRET=… FIELD_ENCRYPTION_KEY=… npx tsx tests/osv-mirror-routes.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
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
const read = (rel: string) => readFileSync(join(here, "..", rel), "utf8");

// Nothing in this file may start a real download.
process.env.OSV_MIRROR_ENABLED = "false";
process.env.EXSIEM_OFFLINE = "true";

let SESSION: Record<string, any> | null = null;

async function main(): Promise<void> {
  const routes = await import("../server/osvMirrorRoutes");
  const store = await import("../server/osvMirrorStore");
  const { db } = await import("../server/db");
  await store.ensureOsvMirrorSchema();

  console.log("1. the pure shapes");
  {
    const now = new Date("2026-10-07T12:00:00Z");
    const row = (over: Partial<Parameters<typeof routes.archiveStatus>[0]>) => ({
      archive: "Debian", syncedAt: new Date(now.getTime() - 5 * 3_600_000), attemptedAt: now, watermark: now, mode: "delta", prefixes: ["Debian:12"],
      advisoryCount: 10, affectedCount: 25, lastError: null, upstreamModified: null, ...over,
    });
    const a = routes.archiveStatus(row({}), { maxAgeHours: 72 }, now);
    ok(a.ageHours === 5 && !a.stale && a.advisories === 10 && a.entries === 25 && a.mode === "delta", "a five-hour-old archive reports 5 h, not stale, with its counts");
    ok(routes.archiveStatus(row({ syncedAt: new Date(now.getTime() - 100 * 3_600_000) }), { maxAgeHours: 72 }, now).stale, "an archive past the window is stale");
    const never = routes.archiveStatus(row({ syncedAt: null }), { maxAgeHours: 72 }, now);
    ok(never.syncedAt === null && never.ageHours === null && !never.stale, "an archive that never finished reports no age rather than a stale one");
    const cfg = { enabled: true, maxAgeHours: 72, offline: false };
    const states = [{ archive: "Debian", syncedAt: new Date(now.getTime() - 3_600_000), prefixes: ["Debian:12"], watermark: now, mode: "full", advisoryCount: 1, affectedCount: 1, lastError: null, attemptedAt: now, upstreamModified: null }];
    const cov = routes.fleetCoverage(cfg, states, ["Ubuntu:22.04", "Debian:12", "Debian:11"], now);
    ok(cov.map((c) => c.ecosystem).join() === "Debian:11,Debian:12,Ubuntu:22.04", "coverage lists each ecosystem the fleet runs, sorted");
    ok(cov.find((c) => c.ecosystem === "Debian:12")?.answeredBy === "mirror" && cov.find((c) => c.ecosystem === "Debian:12")?.reason === null, "a covered release is answered by the mirror, with no reason");
    ok(cov.find((c) => c.ecosystem === "Debian:11")?.answeredBy === "online" && /last completed Debian sync/.test(cov.find((c) => c.ecosystem === "Debian:11")?.reason ?? ""), "an uncovered release is answered online, and the reason says it was not in the last sync");
    ok(cov.find((c) => c.ecosystem === "Ubuntu:22.04")?.answeredBy === "online" && /not finished its first sync/.test(cov.find((c) => c.ecosystem === "Ubuntu:22.04")?.reason ?? ""), "an archive that has not synced yet is answered online, and says so");
  }

  console.log("1b. is the database READY");
  {
    const base = { enabled: true, offline: false, maxAgeHours: 72, importDir: "/var/lib/exsiem/osv-import", syncing: null as any };
    const arch = (archive: string, prefixes: string[], over: Record<string, unknown> = {}) => ({
      archive, prefixes, syncedAt: "2026-10-07T00:00:00.000Z", ageHours: 2, stale: false, mode: "full", advisories: 1, entries: 1, lastError: null, lastAttemptAt: null, ...over,
    });
    const ready = routes.mirrorReadiness({ ...base, prefixes: ["Debian", "Ubuntu:22.04"], archives: [arch("Debian", ["Debian"]), arch("Ubuntu", ["Ubuntu:22.04"])] });
    ok(ready.status === "verified" && ready.ready === 2 && ready.expected === 2 && /Debian, Ubuntu/.test(ready.message), "every archive asked for, synced, current and covering what was asked: verified, and it names them");
    const off = routes.mirrorReadiness({ ...base, enabled: false, prefixes: ["Debian"], archives: [] });
    ok(off.status === "unverified" && /switched off/.test(off.message), "switched off is never 'ready' — and says every scan goes online");
    const nothing = routes.mirrorReadiness({ ...base, prefixes: [], archives: [] });
    ok(nothing.status === "unverified" && /Nothing is selected/.test(nothing.message) && /auto,starter/.test(nothing.message), "nothing selected reads as not ready and names the setting the installer writes");
    const none = routes.mirrorReadiness({ ...base, prefixes: ["Debian", "Alpine"], archives: [] });
    ok(none.status === "unverified" && none.ready === 0 && none.expected === 2, "before the first download completes: 0 of 2, unverified — not green");
    const partial = routes.mirrorReadiness({ ...base, prefixes: ["Debian", "Alpine", "Ubuntu:22.04"], archives: [arch("Alpine", ["Alpine"])], syncing: { archive: "Debian", phase: "downloading", records: 0, since: "x" } });
    ok(partial.status === "unverified" && partial.ready === 1 && /Downloading Debian \(downloading\)/.test(partial.message) && /1 of 3 archives ready/.test(partial.message), "mid-download: names what is arriving and how many are ready, and says the ready ones already answer");
    const stale = routes.mirrorReadiness({ ...base, prefixes: ["Debian"], archives: [arch("Debian", ["Debian"], { stale: true, ageHours: 120 })] });
    ok(stale.status !== "verified" && stale.ready === 0, "an archive past its freshness window is not ready");
    const narrow = routes.mirrorReadiness({ ...base, prefixes: ["Ubuntu:22.04", "Ubuntu:24.04"], archives: [arch("Ubuntu", ["Ubuntu:22.04"])] });
    ok(narrow.status !== "verified" && narrow.ready === 0, "an archive synced for one release is not ready for two");
    const broad = routes.mirrorReadiness({ ...base, prefixes: ["Debian:12"], archives: [arch("Debian", ["Debian"])] });
    ok(broad.status === "verified", "an archive synced for a whole family covers a release of it");
    const importing = routes.mirrorReadiness({ ...base, offline: true, prefixes: ["Debian", "Alpine"], archives: [arch("Alpine", ["Alpine"])], syncing: { archive: "Debian", phase: "importing", records: 5, since: "x" } });
    ok(/^Importing Debian \(importing\)/.test(importing.message) && !/Downloading/.test(importing.message), "offline, the archive comes from the import directory and the message says importing, not downloading");
    const failed = routes.mirrorReadiness({ ...base, prefixes: ["Debian", "Alpine"], archives: [arch("Alpine", ["Alpine"]), arch("Debian", ["Debian"], { syncedAt: null, ageHours: null, lastError: "boom: no route to host" })] });
    ok(failed.status === "attention" && /boom: no route to host/.test(failed.message) && /Sync now/.test(failed.message), "a failure with nothing downloaded needs attention, quotes the error and points at Sync now");
    const failedOffline = routes.mirrorReadiness({ ...base, offline: true, prefixes: ["Debian"], archives: [arch("Debian", ["Debian"], { syncedAt: null, ageHours: null, lastError: "x" })] });
    ok(failedOffline.status === "attention" && /\/var\/lib\/exsiem\/osv-import/.test(failedOffline.message), "offline, the remedy is the import directory, not a retry button");
  }

  console.log("1c. what the NVD store holds, said as the card says it");
  {
    const NOW = new Date("2026-10-07T12:00:00Z");
    const H = 3_600_000;
    const nvd = (over: Record<string, any> = {}, totals: Record<string, any> = {}): any => ({
      enabled: true, ttlHours: 24, refreshMaxProducts: 40, offline: false, products: [], missing: [],
      totals: { curated: 61, cached: 61, missing: 0, stale: 0, cveCount: 9000, oldestAsOf: NOW.getTime() - 5 * H, newestAsOf: NOW.getTime() - 1 * H, ...totals },
      ...over,
    });
    const full = routes.softwareDataStatus(nvd(), true, NOW);
    ok(!full.attention && /All 61 products held; the oldest was read 5 h ago/.test(full.message), `a full, fresh store says so with its age (${full.message})`);
    const partial = routes.softwareDataStatus(nvd({}, { cached: 12, missing: 49, oldestAsOf: NOW.getTime() - 2 * H, newestAsOf: NOW.getTime() - 30 * 60_000 }), true, NOW);
    ok(!partial.attention && /12 of 61 products downloaded so far/.test(partial.message) && /follow in the background/.test(partial.message), `a store still filling is not an alarm (${partial.message})`);
    const empty = routes.softwareDataStatus(nvd({}, { cached: 0, missing: 61, oldestAsOf: null, newestAsOf: null }), true, NOW);
    ok(!empty.attention && /five minutes after the manager starts/.test(empty.message), "an empty, connected store says when the background fill begins");
    const emptyOffline = routes.softwareDataStatus(nvd({ offline: true }, { cached: 0, missing: 61, oldestAsOf: null, newestAsOf: null }), true, NOW);
    ok(emptyOffline.attention && /tools\/nvd-store\.ts/.test(emptyOffline.message) && /not assessed/.test(emptyOffline.message), "empty and offline needs attention and names the import tool, not a retry");
    const partialOffline = routes.softwareDataStatus(nvd({ offline: true }, { cached: 20, missing: 41 }), true, NOW);
    ok(partialOffline.attention && /offline/.test(partialOffline.message), "partial and offline needs attention");
    const stale = routes.softwareDataStatus(nvd({}, { stale: 7 }), true, NOW);
    ok(!stale.attention && /7 older than the 24 h refresh window/.test(stale.message) && /refresh in the background/.test(stale.message), "stale rows on a connected manager refresh themselves: no alarm");
    const staleOffline = routes.softwareDataStatus(nvd({ offline: true }, { stale: 7 }), true, NOW);
    ok(staleOffline.attention && /served as stale and labelled so/.test(staleOffline.message), "stale rows offline are served labelled, and flagged");
    const broken = routes.softwareDataStatus(nvd({ error: "connection refused" }), true, NOW);
    ok(broken.attention && /connection refused/.test(broken.message), "a store that could not be read says why (not 'nothing is stored')");
    const storeOff = routes.softwareDataStatus(nvd({ enabled: false }), true, NOW);
    ok(!storeOff.attention && /NVD_STORE_ENABLED=false/.test(storeOff.message), "a switched-off store names its switch");
    const matchOff = routes.softwareDataStatus(nvd(), false, NOW);
    ok(!matchOff.attention && /NVD_MATCHING_ENABLED=false/.test(matchOff.message), "switched-off matching names its switch, and wins over the store");
    ok(full.newestAsOf === new Date(NOW.getTime() - H).toISOString() && full.oldestAsOf === new Date(NOW.getTime() - 5 * H).toISOString(), "the times are ISO strings the card can format");
  }

  console.log("2. the routes over HTTP");
  const S = randomUUID().slice(0, 8);
  const tenant = randomUUID();
  const analyst = randomUUID(), admin = randomUUID(), viewer = randomUUID();
  const archive = `Arc${S}`;
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  routes.registerOsvMirrorRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const call = async (method: string, path: string) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { "content-type": "application/json" }, body: method === "POST" ? "{}" : undefined });
    const text = await res.text();
    let body: any; try { body = JSON.parse(text); } catch { body = { raw: text }; }
    return { status: res.status, body, text };
  };
  const as = (id: string | null) => { SESSION = id ? { nativeUserId: id, loginAt: Date.now() } : null; };

  try {
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenant}, ${`mirror-routes-${S}`}, ${`m-${S}@example.test`})`);
    for (const [id, role] of [[analyst, "analyst"], [admin, "admin"], [viewer, "viewer"]] as const) {
      await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES (${id}, ${`${role}-${S}@example.test`}, ${role}, 'Test', ${tenant}, ${role})`);
    }
    await store.writeMirrorState(archive, { syncedAt: new Date(Date.now() - 3_600_000), prefixes: [`${archive}:1`], mode: "full", advisoryCount: 7, affectedCount: 19 });

    as(null);
    ok((await call("GET", "/api/vulnerabilities/mirror")).status === 401, "no session: 401");
    as(viewer);
    ok((await call("GET", "/api/vulnerabilities/mirror")).status === 403, "a viewer cannot read the mirror's status");
    ok((await call("POST", "/api/vulnerabilities/mirror/sync")).status === 403, "a viewer cannot start a sync");
    as(analyst);
    const got = await call("GET", "/api/vulnerabilities/mirror");
    ok(got.status === 200, "an analyst reads the status");
    ok(typeof got.body.enabled === "boolean" && Array.isArray(got.body.prefixes) && Array.isArray(got.body.archives) && Array.isArray(got.body.coverage) && typeof got.body.importDir === "string", "the status carries its settings, archives, per-ecosystem coverage and the import directory");
    const mine = got.body.archives.find((a: any) => a.archive === archive);
    ok(mine?.advisories === 7 && mine?.entries === 19 && mine?.mode === "full" && mine?.ageHours === 1 && mine?.stale === false, "a stored archive row is reported with its counts, mode and age");
    ok(got.body.enabled === false && got.body.offline === true, "it reports that the mirror is switched off and the manager offline, as configured here");
    ok(!/postgres:\/\/|password|secret|DATABASE_URL/i.test(got.text), "the response contains no connection string or secret");
    ok(got.body.readiness && ["verified", "unverified", "attention"].includes(got.body.readiness.status) && typeof got.body.readiness.message === "string", "the status carries the readiness verdict the setup checklist shows");
    ok(got.body.software && typeof got.body.software.message === "string" && typeof got.body.software.attention === "boolean" && typeof got.body.software.curated === "number", "…and the state of the NVD store, the other half of the data");
    ok((await call("POST", "/api/vulnerabilities/mirror/sync")).status === 403, "an analyst cannot start a sync");
    as(admin);
    const started = await call("POST", "/api/vulnerabilities/mirror/sync");
    ok(started.status === 202 && /started/i.test(started.body.message ?? ""), "an admin starts a sync (202) — and, with the mirror switched off here, nothing downloads");
    await new Promise((r) => setTimeout(r, 150));
    const after = await call("GET", "/api/vulnerabilities/mirror");
    ok(after.body.lastRun?.notRun && /switched off/.test(after.body.lastRun.notRun), "the status then shows why that run did nothing");
  } finally {
    await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${archive}`);
    await db.execute(sql`DELETE FROM users WHERE tenant_id = ${tenant}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${tenant}`);
    server.close();
  }

  console.log("3. the routes are guarded in source");
  {
    const src = read("server/osvMirrorRoutes.ts");
    ok(/app\.get\("\/api\/vulnerabilities\/mirror",[^\n]*isAuthenticated,\s*requireAnalyst,\s*tenantIsolation/.test(src), "GET is authenticated, analyst-gated and tenant-isolated");
    ok(/app\.post\("\/api\/vulnerabilities\/mirror\/sync",[^\n]*isAuthenticated,\s*requireAdmin,\s*tenantIsolation/.test(src), "POST is authenticated, admin-gated and tenant-isolated");
    ok(/Object\.defineProperty\(tenantIsolation, "name", \{ value: "enforceTenantIsolation" \}\)/.test(src), "the tenant guard keeps its name so the route inventory records it as isolated");
  }

  console.log("4. boot wiring");
  {
    const idx = read("server/index.ts");
    ok(/registerOsvMirrorRoutes\(app\)/.test(idx), "the routes are registered at boot");
    ok(/ensureOsvMirrorSchema\(\)\.catch/.test(idx), "the tables are ensured at boot, so a worker that restarts first still has them");
    ok(/onBecomeLeader\(\(\) => \{ stopVulnerabilityData = startVulnerabilityDataScheduler\(\); \}\)/.test(idx), "the vulnerability-data scheduler (OSV mirror and NVD store) starts only on the cluster leader");
    ok(/onLoseLeader\(\(\) => \{ stopVulnerabilityData\?\.\(\); stopVulnerabilityData = null; \}\)/.test(idx), "and stops when this node loses leadership, so a demoted node stops downloading");
    ok(!/startOsvMirrorScheduler\(/.test(idx), "index.ts does not start the OSV scheduler on its own — that would run it twice");
  }
}

main().then(() => {
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log(failures.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
