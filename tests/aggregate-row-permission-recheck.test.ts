/** ExSIEM — release regression test. */
/**
 * AC-01 — binding an aggregated-view request to a row's tenant re-checks the
 * route's FINE-GRAINED permissions in that tenant, before any side effect.
 *
 * In the aggregated view (X-Tenant-Scope: aggregated) a request is admitted by
 * its guards with the caller's HOME tenant role and policy, and only learns
 * which tenant's row it acts on inside the handler, when bindRequestToRowTenant
 * switches it there (clamping admin → analyst under a 'triage' link).
 * requireRole guards were recorded and re-checked at that moment; requirePermission
 * guards were not. So a parent admin, admitted by the home policy's
 * playbooks:create, added a step to a CHILD playbook under a triage link (201,
 * one insert) where an explicit child analyst gets 403 — and under a 'manage'
 * link the child's own same-name role policy was never consulted either.
 *
 * Part 1 (no database) drives the real binding with recorded permissions and
 * pre-computed decisions — missing, mismatched, denied, unavailable, granted.
 * Part 2 (live database, the CI job's) drives the REAL route stack over HTTP:
 * registerRoutes, the real hierarchy links, real role rows with differing
 * per-tenant policies, POST /api/soar/playbooks/:id/steps, and counts the step
 * rows actually written.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/aggregate-row-permission-recheck.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";
import { purgeTenant } from "./_tenant-cleanup";

process.env.SESSION_SECRET ??= "ac01-gate-session-secret-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= "ac01-gate-field-key-fedcba9876543210-fedcba9876543210";
process.env.EXSIEM_OFFLINE ??= "true";
const LIVE = !!process.env.DATABASE_URL;
process.env.DATABASE_URL ??= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
function finish(): never {
  console.log(`\naggregate-row-permission-recheck: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

const { bindRequestToRowTenant, assertRowInScope } = await import("../server/tenantScope");

// ── Part 1: the binding itself ──────────────────────────────────────────────
console.log("\n── 1. bindRequestToRowTenant re-checks recorded permissions in the row's tenant ──");
{
  const base = () => ({
    headers: {}, tenantId: "home", user: { id: "u", role: "admin", tenantId: "home" },
    tenantScope: { kind: "set", home: "home", tenantIds: ["home", "triageKid", "manageKid"], access: { triageKid: "triage", manageKid: "manage" } },
  }) as any;
  const res = () => ({ statusCode: 200, body: null as any, status(n: number) { this.statusCode = n; return this; }, json(b: any) { this.body = b; return this; } });

  let r = base(); r.routePermissions = [["playbooks:create"]];
  ok(bindRequestToRowTenant(r, "triageKid") === "refused" && r.tenantId === "home" && r.user.role === "admin",
    "a recorded permission with NO decision for the row's tenant → refused, request left unbound (fail closed)");
  r = base(); r.routePermissions = [["playbooks:create"]]; r.aggregatePermissionDecisions = { triageKid: { role: "analyst", decision: "denied" } };
  let rs = res();
  ok(assertRowInScope(r, rs, "triageKid", "Playbook") === false && rs.statusCode === 403 && rs.body?.error === "aggregation_permission_denied" && r.tenantId === "home",
    "triage link: the clamped analyst lacks the permission in the child → 403 aggregation_permission_denied, nothing bound");
  r = base(); r.routePermissions = [["playbooks:create"]]; r.aggregatePermissionDecisions = { manageKid: { role: "admin", decision: "denied" } };
  ok(bindRequestToRowTenant(r, "manageKid") === "refused", "manage link: the child's own same-name role policy denies → refused");
  r = base(); r.routePermissions = [["playbooks:create"]]; r.aggregatePermissionDecisions = { triageKid: { role: "admin", decision: "granted" } };
  ok(bindRequestToRowTenant(r, "triageKid") === "refused", "a decision computed for a different role than the binding's → refused");
  r = base(); r.routePermissions = [["playbooks:create"]]; r.aggregatePermissionDecisions = { triageKid: { role: "analyst", decision: "unavailable" } };
  rs = res();
  ok(assertRowInScope(r, rs, "triageKid") === false && rs.statusCode === 503, "the child's permission state unreadable → 503, not admitted");
  r = base(); r.routePermissions = [["playbooks:create"]]; r.aggregatePermissionDecisions = { manageKid: { role: "admin", decision: "granted" } };
  ok(bindRequestToRowTenant(r, "manageKid") === "bound" && r.tenantId === "manageKid" && r.user.role === "admin",
    "positive: granted in the row's tenant → bound there with the link's role");
  r = base(); r.routePermissions = [["playbooks:create"]];
  ok(bindRequestToRowTenant(r, "home") === "home", "positive: the caller's own row needs no re-check (the guard decided it)");
  r = base();
  ok(bindRequestToRowTenant(r, "triageKid") === "bound" && r.user.role === "analyst", "positive: a route with no permission guard binds as before (clamped role)");
  r = base(); r.isSuperAdmin = true; r.routePermissions = [["playbooks:create"]];
  ok(bindRequestToRowTenant(r, "triageKid") === "bound", "superadmin is not re-checked (it bypasses requirePermission too)");

  const rbac = read("server/rbac.ts");
  ok(/\(\(req as any\)\.routePermissions \?\?= \[\] as string\[\]\[\]\)\.push\(required\);/.test(rbac),
    "rbac.ts: requirePermission records what it demanded, as requireRole does");
  ok(/if \(scope && user\?\.role !== "superadmin"\) await primeAggregatePermissionDecisions\(req, scope\);/.test(rbac),
    "rbac.ts: in the aggregated view it decides those permissions for every tenant of the set before the handler runs");
}

if (!LIVE) {
  // The import-only placeholder above is not a database: let requireLiveDb see
  // the real absence (it FAILS in CI and prints NOT VERIFIED locally).
  delete process.env.DATABASE_URL;
  requireLiveDb("the aggregate-row permission re-check gate");
  finish();
}

// ── Part 2: the real routes over HTTP ───────────────────────────────────────
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
await pool.query(read("migrations/0041_tenant_hierarchy.sql"));
await pool.query(read("migrations/0042_policy_propagation.sql"));
const MARK = randomUUID().slice(0, 8);
const T = { P: `ac01-${MARK}-p`, TRI: `ac01-${MARK}-tri`, MAN: `ac01-${MARK}-man` };
const U = { PADMIN: randomUUID(), TRI_ANALYST: randomUUID(), SUPER: randomUUID() };
const allTenants = Object.values(T);
const allUsers = Object.values(U);
async function cleanup() {
  await pool.query(`DELETE FROM tenant_parent_links WHERE tenant_id = ANY($1) OR parent_tenant_id = ANY($1)`, [allTenants]);
  await pool.query(`DELETE FROM roles WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
  await pool.query(`DELETE FROM soar_playbooks WHERE tenant_id = ANY($1)`, [allTenants]).catch(() => {});
  for (let pass = 0; pass < 2; pass++) for (const t of allTenants) await purgeTenant(pool, t).catch(() => {});
  await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [allUsers]).catch(() => {});
}

const app = express();
app.use(express.json());
app.use((req: any, _res, next) => {
  const as = req.headers["x-test-as"];
  req.session = { ...(as ? { nativeUserId: String(as), loginAt: Date.now() } : {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
  next();
});
const { primeTenantHierarchy } = await import("../server/tenantHierarchy");
app.use(primeTenantHierarchy);
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const { registerTenantHierarchyRoutes } = await import("../server/routes/tenantHierarchy");
registerTenantHierarchyRoutes(app as any);
const { invalidatePermissionCache } = await import("../server/rbac");
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const BASE = `http://127.0.0.1:${(server.address() as any).port}`;
async function call(as: string, method: string, path: string, opts: { body?: unknown; aggregated?: boolean } = {}) {
  const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest", "x-test-as": as };
  if (opts.aggregated) headers["x-tenant-scope"] = "aggregated";
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(`${BASE}${path}`, { method, headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  const text = await r.text();
  let json: any = null; try { json = JSON.parse(text); } catch { /* */ }
  return { status: r.status, json };
}
const steps = async (pb: string) => Number((await pool.query(`SELECT COUNT(*)::int AS n FROM soar_playbook_steps WHERE playbook_id = $1`, [pb])).rows[0].n);
const stepTenant = async (pb: string) => (await pool.query(`SELECT p.tenant_id FROM soar_playbook_steps s JOIN soar_playbooks p ON p.id = s.playbook_id WHERE s.playbook_id = $1 LIMIT 1`, [pb])).rows[0]?.tenant_id;
const setRole = async (tenant: string, name: string, perms: string[]) => {
  await pool.query(`DELETE FROM roles WHERE tenant_id = $1 AND name = $2`, [tenant, name]);
  await pool.query(`INSERT INTO roles (id, name, display_name, permissions, tenant_id) VALUES ($1,$2,$2,$3::jsonb,$4)`, [randomUUID(), name, JSON.stringify(perms), tenant]);
  invalidatePermissionCache();
};
const STEP = { name: "ac01 gate step", actionType: "notify", actionConfig: {} };

try {
  await cleanup();
  for (const t of allTenants) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `AC-01 ${t}`, `${t}@example.test`]);
  const mkUser = (id: string, role: string, tenant: string) => pool.query(
    `INSERT INTO users (id, email, first_name, role, tenant_id, is_active) VALUES ($1,$2,'Gate',$3,$4,true)`, [id, `${id}@example.test`, role, tenant]);
  await mkUser(U.SUPER, "superadmin", T.P);
  await mkUser(U.PADMIN, "admin", T.P);
  await mkUser(U.TRI_ANALYST, "analyst", T.TRI);
  const put = (child: string, extra: Record<string, unknown>) => call(U.SUPER, "PUT", `/api/tenant-hierarchy/${child}/parent`, { body: { parentTenantId: T.P, ...extra } });
  const links = [await put(T.TRI, { parentAccess: "triage" }), await put(T.MAN, { parentAccess: "manage" })];
  ok(links.every((l) => l.status === 200), `the estate: P ─triage→ TRI, P ─manage→ MAN (${links.map((l) => l.status).join(",")})`);

  // Policies: the parent's admin may author playbooks at home (built-in admin,
  // playbooks:*). In TRI the analyst role may only read/execute; in MAN a
  // tenant-specific "admin" row grants playbook READ only.
  await setRole(T.TRI, "analyst", ["playbooks:read", "playbooks:execute", "alerts:*", "offenses:*"]);
  await setRole(T.MAN, "admin", ["playbooks:read", "alerts:*", "offenses:*"]);
  const mkPb = async (tenant: string) => (await pool.query(
    `INSERT INTO soar_playbooks (id, name, category, trigger_type, tenant_id) VALUES ($1,$2,'response','manual',$3) RETURNING id`,
    [randomUUID(), `AC-01 ${tenant}`, tenant])).rows[0].id as string;
  const PB = { P: await mkPb(T.P), TRI: await mkPb(T.TRI), MAN: await mkPb(T.MAN) };

  console.log("\n── 2. POST /api/soar/playbooks/:id/steps from the parent's aggregated view ──");
  let r = await call(U.PADMIN, "POST", `/api/soar/playbooks/${PB.TRI}/steps`, { body: STEP, aggregated: true });
  ok(r.status === 403 && (await steps(PB.TRI)) === 0,
    `triage link: parent admin (analyst there; the child's analyst lacks playbooks:create) → ${r.status} ${r.json?.error ?? ""}, zero steps written`);
  r = await call(U.TRI_ANALYST, "POST", `/api/soar/playbooks/${PB.TRI}/steps`, { body: STEP });
  ok(r.status === 403 && (await steps(PB.TRI)) === 0, `parity: the child's own analyst is refused the same action explicitly (${r.status})`);
  r = await call(U.PADMIN, "POST", `/api/soar/playbooks/${PB.MAN}/steps`, { body: STEP, aggregated: true });
  ok(r.status === 403 && (await steps(PB.MAN)) === 0,
    `manage link: the child's own "admin" policy lacks playbooks:create → ${r.status} ${r.json?.error ?? ""}, zero steps written`);

  console.log("\n── 3. positive controls ──");
  r = await call(U.PADMIN, "POST", `/api/soar/playbooks/${PB.P}/steps`, { body: STEP, aggregated: true });
  ok(r.status === 201 && (await steps(PB.P)) === 1, `the parent's own playbook in the aggregated view → ${r.status}, one step`);
  await setRole(T.MAN, "admin", ["playbooks:*", "alerts:*", "offenses:*"]);
  r = await call(U.PADMIN, "POST", `/api/soar/playbooks/${PB.MAN}/steps`, { body: STEP, aggregated: true });
  ok(r.status === 201 && (await steps(PB.MAN)) === 1 && (await stepTenant(PB.MAN)) === T.MAN,
    `manage link once the child's admin policy grants playbooks:create → ${r.status}, the step lands in the child`);
  await setRole(T.TRI, "analyst", ["playbooks:*", "alerts:*", "offenses:*"]);
  r = await call(U.PADMIN, "POST", `/api/soar/playbooks/${PB.TRI}/steps`, { body: STEP, aggregated: true });
  ok(r.status === 201 && (await steps(PB.TRI)) === 1, `triage link once the child's ANALYST policy grants playbooks:create → ${r.status} (the clamped role's policy decides)`);
} finally {
  server.close();
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
}
finish();
