/** ExSIEM — release regression test. */
/**
 * Routes that act on PROCESS-WIDE state answer to a superadmin, not to the
 * administrator of one tenant.
 *
 * THE DEFECT (docs/SEMGREP_TRIAGE.md, "Observations outside this item"):
 * POST /api/logs/cleanup and POST /api/logs/verify-integrity act on the
 * server's own log directory — the audit, security and application logs of
 * EVERY tenant, in one set of files — and were gated by an inline
 * `roleAtLeast(…, "admin")`. In an MSSP deployment that is a customer's
 * administrator deleting every tenant's rotated audit logs, or walking the
 * platform's audit files. /api/logs/archive beside them was already
 * superadmin; these were not.
 *
 * THE SIBLING AUDIT (server/routes.ts + server/routes/*.ts, every route whose
 * guard admits a tenant `admin`): the ones that CHANGE or expose process-wide
 * state, and are now requireSuperAdmin —
 *
 *   POST /api/logs/cleanup              deletes process-wide log files
 *   POST /api/logs/verify-integrity     walks the process-wide audit/security logs
 *   POST /api/logs/emergency-cleanup    deletes process-wide log files, aggressively
 *   GET  /api/logs/statistics           file names and sizes of every tenant's logs
 *   GET  /api/logs/health               the same directory's health, host paths
 *   GET  /api/logs/disk-usage           the host disk
 *   POST /api/maintenance-alerts/:id/ack, POST /api/maintenance-alerts/run,
 *   PUT  /api/maintenance-alerts/config/:key
 *                                       ONE alert table and ONE probe schedule for
 *                                       the whole deployment: a tenant admin muting
 *                                       the disk or certificate check silenced it
 *                                       for the platform operator
 *   PUT  /api/geoip/maxmind, POST /api/geoip/maxmind/test, POST /api/geoip/maxmind/sync
 *                                       the deployment's MaxMind account, licence key
 *                                       and GeoIP database, shared by every tenant
 *   POST /api/ai/models/install         pulls a model into the ONE Ollama instance
 *                                       every tenant's AI features share
 *   POST /api/ldap/sync                 copies users from the deployment-wide LDAP
 *                                       directory into the caller's tenant
 *   PUT, DELETE /api/ldap/config        the deployment's one directory connection
 *                                       and its service-account password
 *   PUT  /api/scim/status               turns the /scim/v2 surface on or off for
 *                                       the whole install
 *
 * Reads that stay at admin, pinned here as a decision rather than an
 * oversight: GET /api/maintenance-alerts and /config (the System Health page)
 * and GET /api/geoip/maxmind (status; the licence key is never returned).
 *
 * This drives the REAL handlers (registerRoutes) against a real database as
 * a tenant admin (refused, 403, the handler never runs) and as a superadmin
 * (admitted). The superadmin calls are chosen to have no destructive effect:
 * cleanup with an unknown log type is refused by the handler itself after the
 * guard admitted it, sync names a file outside the import directory, and
 * emergency-cleanup / run / test are only checked as refusals.
 *
 * RED-ON-REVERT: put requireAdmin back on any one of these routes (or the old
 * inline roleAtLeast(…, "admin") on cleanup / verify-integrity) and its
 * "tenant admin is refused" line goes red.
 *
 * Run: DATABASE_URL=… npx tsx tests/process-wide-routes-superadmin-only.test.ts
 */
import express from "express";
import pg from "pg";
import { randomBytes, randomUUID } from "node:crypto";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route handlers against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenant = `pwr-${S}`;
const admin = randomUUID();
const superUser = randomUUID();
let SESSION: Record<string, any> | null = null;

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (who: string, method: string, path: string, body?: unknown) => {
    SESSION = { nativeUserId: who, loginAt: Date.now() };
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json().catch(() => ({}))) as any };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `Process-wide routes gate ${S}`, `${tenant}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Tenant','Admin',$3,'admin')`, [admin, `pwr-admin-${S}@example.test`, tenant]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Platform','Operator',$3,'superadmin')`, [superUser, `pwr-super-${S}@example.test`, tenant]);

    // Positive control for the session plumbing itself: the tenant admin IS an
    // admin (an admin read answers), so a 403 below is the guard, not a broken login.
    const cfgRead = await api(admin, "GET", "/api/maintenance-alerts/config");
    ok(cfgRead.status === 200 && Array.isArray(cfgRead.body?.checks) && cfgRead.body.checks.length > 0,
      `a tenant admin still reads the maintenance-check configuration (System Health page)  [${cfgRead.status}]`);
    const geoRead = await api(admin, "GET", "/api/geoip/maxmind");
    ok(geoRead.status === 200 && !("licenseKey" in (geoRead.body ?? {})), `a tenant admin still reads the GeoIP status, without the licence key  [${geoRead.status}]`);
    const checkKey: string = cfgRead.body?.checks?.[0]?.key ?? "database";

    console.log("\n=== a tenant admin is refused, before the handler runs ===");
    // Each body is chosen so that, should a guard regress and admit the tenant
    // admin, the handler still does no harm: an unknown log type is refused
    // before anything is deleted, the archive path is one the handler refuses,
    // sync names a file outside the import directory. emergency-cleanup has no
    // such body; on a regression it applies its own retention (15 days, 180 for
    // audit/security) to the process log directory.
    const refusals: Array<[string, string, unknown?]> = [
      ["POST", "/api/logs/cleanup", { logType: "__gate_not_a_log_type__" }],
      ["POST", "/api/logs/verify-integrity", { logType: "audit" }],
      ["POST", "/api/logs/emergency-cleanup", {}],
      ["POST", "/api/logs/archive", { archivePath: "/tmp/exsiem-gate-refused", olderThanDays: 36500 }],
      ["GET", "/api/logs/statistics"],
      ["GET", "/api/logs/health"],
      ["GET", "/api/logs/disk-usage"],
      ["POST", `/api/maintenance-alerts/${randomUUID()}/ack`, {}],
      ["POST", "/api/maintenance-alerts/run", {}],
      ["PUT", `/api/maintenance-alerts/config/${checkKey}`, { enabled: false }],
      ["PUT", "/api/geoip/maxmind", { enabled: false }],
      ["POST", "/api/geoip/maxmind/test", {}],
      ["POST", "/api/geoip/maxmind/sync", { fromFile: "../outside-the-import-dir.zip" }],
      // Owner decision (2.1405.0): the Ollama instance and the LDAP directory are shared by
      // every tenant — pulling a model, or copying the directory's users into a tenant, is
      // a platform-operator action. A non-catalogue tag / no LDAP config keeps a regression inert.
      ["POST", "/api/ai/models/install", { tag: "__gate_not_in_catalog__" }],
      ["POST", "/api/ldap/sync", {}],
      // The directory connection and the SCIM switch moved from .env into the
      // database (server/directorySettings.ts): still one per install.
      ["PUT", "/api/ldap/config", { host: "__gate_refused__" }],
      ["DELETE", "/api/ldap/config"],
      ["PUT", "/api/scim/status", { enabled: true }],
    ];
    for (const [method, path, body] of refusals) {
      const r = await api(admin, method, path, body);
      ok(r.status === 403, `${method} ${path} → 403 for a tenant admin  [${r.status} ${String(r.body?.message ?? "").slice(0, 80)}]`);
    }
    const muted = (await api(admin, "GET", "/api/maintenance-alerts/config")).body?.checks?.find((c: any) => c.key === checkKey);
    ok(muted?.enabled !== false, `…and the tenant admin's mute did not take effect  [${checkKey} enabled=${muted?.enabled}]`);

    console.log("\n=== a superadmin is admitted ===");
    const vi = await api(superUser, "POST", "/api/logs/verify-integrity", { logType: "audit" });
    ok(vi.status === 200 && typeof vi.body?.valid === "number", `verify-integrity runs for a superadmin  [${vi.status}]`);
    // An unknown log type is refused by the HANDLER (assertKnownLogType), after
    // the guard: proof of admission that deletes nothing.
    const cl = await api(superUser, "POST", "/api/logs/cleanup", { logType: "__gate_not_a_log_type__" });
    ok(cl.status !== 403 && cl.status !== 401 && /log cleanup/i.test(cl.body?.message ?? ""), `cleanup reaches its handler for a superadmin  [${cl.status} ${cl.body?.message}]`);
    for (const path of ["/api/logs/statistics", "/api/logs/health", "/api/logs/disk-usage"]) {
      const r = await api(superUser, "GET", path);
      ok(r.status === 200, `GET ${path} → 200 for a superadmin  [${r.status}]`);
    }
    const ack = await api(superUser, "POST", `/api/maintenance-alerts/${randomUUID()}/ack`, {});
    // The id is random, so the handler's own answer is "no such alert" (404 since
    // 2026-12-26; it used to say ok for an alert that did not exist). Reaching the
    // handler is what this checks: not 401, not 403.
    ok(ack.status === 404 && /not found/i.test(ack.body?.message ?? ""), `ack reaches its handler for a superadmin  [${ack.status}]`);
    const unmute = await api(superUser, "PUT", `/api/maintenance-alerts/config/${checkKey}`, { enabled: true });
    ok(unmute.status === 200 && unmute.body?.checks?.find((c: any) => c.key === checkKey)?.enabled === true, `a superadmin sets a check's enabled state  [${unmute.status}]`);
    const geo = await api(superUser, "PUT", "/api/geoip/maxmind", {});
    ok(geo.status === 200 && typeof geo.body?.enabled === "boolean", `a superadmin saves the GeoIP configuration (an empty change)  [${geo.status}]`);
    // Invalid bodies: the handler refuses them after the guard admitted the
    // caller, so nothing is saved and SCIM is not switched.
    const ldapSave = await api(superUser, "PUT", "/api/ldap/config", { host: "" });
    ok(ldapSave.status === 400 && Array.isArray(ldapSave.body?.errors), `a superadmin reaches the LDAP save handler (an empty host is refused by it)  [${ldapSave.status}]`);
    const scim = await api(superUser, "PUT", "/api/scim/status", { enabled: "yes" });
    ok(scim.status === 400 && /enabled/.test(scim.body?.message ?? ""), `a superadmin reaches the SCIM switch handler (a non-boolean is refused by it)  [${scim.status}]`);
    const sync = await api(superUser, "POST", "/api/geoip/maxmind/sync", { fromFile: "../outside-the-import-dir.zip" });
    ok(sync.status !== 403 && /import directory/.test(JSON.stringify(sync.body ?? {})), `sync reaches its handler for a superadmin (and still confines fromFile)  [${sync.status} ${JSON.stringify(sync.body ?? {}).slice(0, 120)}]`);
  } finally {
    server.close();
    try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
    try {
      const residue = await tenantResidue(pool, tenant);
      ok(residue.total === 0, `no residue left in the database  [${residue.total}]`);
    } catch { /* reported by the assertion count */ }
    await pool.end().catch(() => {});
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} process-wide-routes-superadmin-only: ${passed} passed, ${failed} failed`);
    if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
    process.exit(failed === 0 ? 0 : 1);
  });
