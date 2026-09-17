/**
 * A tenant-switched request cannot be authorized as the caller's home admin.
 *
 * An MSSP grant is VIEW/TRIAGE only, so `enforceTenantIsolation` clamps a
 * switched request's role to at most analyst. That clamp is a middleware — and
 * on ~250 route registrations across 16 modules the role guard is registered
 * BEFORE it:
 *
 *     app.get('/api/backups', apiLimiter, isAuthenticated, requireAdmin,
 *             enforceTenantIsolation, handler)
 *
 * so `requireAdmin` decided while the caller still carried their HOME admin
 * role, and only then did the tenant narrow to the customer's. Measured on that
 * exact route: admitted_as_home_admin=true, role_after_isolation=analyst,
 * request continued. A second path did it from the other end: GET
 * /sessions/tenant re-fetched the caller's user row from storage and authorized
 * `currentUser.role`, reaching past the clamp that had already been applied to
 * `req.user.role`, and returned the customer's session audit with HTTP 200
 * (V88-001).
 *
 * Reordering 250 registrations would leave the property depending on a
 * convention nothing enforces, and the next route added would reintroduce it.
 * THE FIX this gate pins: the verdict is derived from the REQUEST, not from
 * what has run so far. `effectiveRoleFor` sees the switch and returns at most
 * analyst whether or not the clamp has happened yet, so middleware order stops
 * being load-bearing — and every role guard goes through it.
 *
 * The safety property that must NOT regress: a granted analyst can still read
 * and triage the customer tenant, home-tenant administration still works, and
 * an API key still cannot switch tenants at all.
 *
 * No database required.
 *
 * Run: npx tsx tests/tenant-switch-authorization-order.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

// rbac.ts pulls in the shared db module transitively; a placeholder DSN keeps
// this gate database-free. Assigned BEFORE the dynamic import below — a static
// import would be hoisted above it and evaluate db first.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= "tenant-switch-gate-secret-at-least-32-chars";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string) => readFileSync(join(root, rel), "utf8");

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

const { effectiveRoleFor, requireAdmin, requireContentDev, requireAnalyst, requireSuperAdmin } =
  await import("../server/rbac");

const HOME = "mssp-home", CUSTOMER = "customer-a";

/** A request shaped exactly as Express hands it to a role guard. */
function req(opts: {
  role: string; selected?: string; homeTenantId?: string;
  tenantId?: string; authMethod?: string;
}): any {
  return {
    headers: opts.selected ? { "x-selected-tenant": opts.selected } : {},
    user: { role: opts.role, tenantId: opts.tenantId ?? HOME },
    homeTenantId: opts.homeTenantId,
    authMethod: opts.authMethod,
  };
}

/** Run a real guard and report the status it produced (0 = called next()). */
function guard(mw: any, r: any): number {
  let status = 0;
  const res = { status(c: number) { status = c; return this; }, json() { return this; } };
  mw(r, res as any, () => { status = 0; });
  return status;
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. The verdict does not depend on middleware order ──");
// BEFORE the clamp: no homeTenantId yet, user.tenantId is still home. This is
// the state a guard registered before enforceTenantIsolation actually sees.
{
  const before = req({ role: "admin", selected: CUSTOMER });
  ok(effectiveRoleFor(before) === "analyst",
    `a switched admin is analyst BEFORE isolation runs (got ${effectiveRoleFor(before)})`);
  ok(guard(requireAdmin, before) === 403,
    `…so requireAdmin refuses it (got ${guard(requireAdmin, before)})`);

  // AFTER the clamp: isolation has set homeTenantId and rewritten user.tenantId
  // and user.role. The answer must be identical.
  const after = req({ role: "analyst", selected: CUSTOMER, homeTenantId: HOME, tenantId: CUSTOMER });
  ok(effectiveRoleFor(after) === "analyst", "…and analyst AFTER isolation runs");
  ok(guard(requireAdmin, after) === 403, "…with the same refusal");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. Every privileged guard refuses a switched request ──");
{
  for (const [name, mw] of [["requireAdmin", requireAdmin], ["requireContentDev", requireContentDev]] as const) {
    for (const role of ["admin", "content_developer"]) {
      const status = guard(mw, req({ role, selected: CUSTOMER }));
      ok(status === 403, `${name} refuses a switched ${role} (got ${status})`);
    }
  }
  ok(guard(requireSuperAdmin, req({ role: "admin", selected: CUSTOMER })) === 403,
    "requireSuperAdmin refuses a switched admin");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. What must still work ──");
// The clamp is view/triage, not a lockout. Breaking these would make the fix
// worse than the defect.
{
  ok(guard(requireAnalyst, req({ role: "admin", selected: CUSTOMER })) === 0,
    "a switched admin can still read and triage the customer tenant");
  ok(guard(requireAnalyst, req({ role: "analyst", selected: CUSTOMER })) === 0,
    "a granted analyst keeps customer view access");
  ok(guard(requireAdmin, req({ role: "admin" })) === 0,
    "home-tenant administration is untouched (no switch header)");
  ok(guard(requireAdmin, req({ role: "admin", selected: HOME })) === 0,
    "…including when the header names the caller's OWN tenant");
  ok(guard(requireAdmin, req({ role: "superadmin", selected: CUSTOMER })) === 0,
    "superadmin is cross-tenant by definition and is not clamped");
  ok(guard(requireAdmin, req({ role: "admin", selected: "all" })) === 0,
    "the superadmin 'all' view is not a grant switch (security.ts rejects it separately)");
  // An API key is confined to its own tenant and cannot switch — matching
  // enforceTenantIsolation, which skips the whole branch for api_key.
  ok(guard(requireAdmin, req({ role: "admin", selected: CUSTOMER, authMethod: "api_key" })) === 0,
    "an API key is confined elsewhere and is not treated as a switch");
  // Fail closed when the home tenant cannot be determined at all.
  ok(effectiveRoleFor(req({ role: "admin", selected: CUSTOMER, tenantId: undefined })) === "analyst",
    "an unknown home tenant is treated as a switch (fails closed)");
  // A viewer must not be PROMOTED by the clamp.
  ok(effectiveRoleFor(req({ role: "viewer", selected: CUSTOMER })) === "viewer",
    "a viewer stays a viewer — the clamp only ever lowers");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. The two runtime-proved paths no longer read the home role ──");
// Source pins, because these two were confirmed live and a regression here is
// silent: the endpoint keeps answering 200, just with the wrong tenant's data.
{
  const sec = read("server/securityRoutes.ts");
  const tenantSessions = sec.slice(sec.indexOf("router.get('/sessions/tenant'"),
                                  sec.indexOf("router.post('/sessions/:sessionId/revoke'"));
  ok(/effectiveRoleFor\(req\)/.test(tenantSessions),
    "/sessions/tenant authorizes on the effective role");
  ok(!/storage\.getUser\([^)]*\)[\s\S]{0,120}roleAtLeast/.test(tenantSessions),
    "…and no longer re-fetches the caller's home user to authorize");

  const routes = readRouteSource();
  ok(!/roleAtLeast\(currentUser\?\.role, "admin"\)/.test(routes),
    "no handler in routes.ts authorizes an admin action on a re-fetched home role");
  // The same defect in its other spellings. `storage.getUser(...)` returns the
  // account's HOME role; the grant clamp lives on req.user and never reaches it.
  // Twenty handlers (users CRUD, password reset, lockdown, log cleanup, branding,
  // tenant health) admitted a view-only MSSP grantee as the customer's admin
  // this way, and the role ceilings below them compared against the same home
  // role, so a grantee could mint or promote a customer admin.
  const homeRoleReads = routes.match(/(?:\['admin', ?'superadmin'\]\.includes|roleAtLeast)\((?:currentUser|callerUser)\?\.role/g) ?? [];
  ok(homeRoleReads.length === 0,
    `no handler in routes.ts reads a re-fetched home role for authorization (found ${homeRoleReads.length})`);

  const rbac = read("server/rbac.ts");
  ok(/export function requireRole[\s\S]{0,400}effectiveRoleFor\(req\)/.test(rbac),
    "requireRole itself reads the effective role, so every guard built on it inherits this");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. The switch definition has ONE home ──");
// security.ts and rbac.ts both decide what "switched" means. Two definitions
// drifting apart is how the clamp and the guard would disagree again.
{
  const sec = read("server/security.ts");
  const rbac = read("server/rbac.ts");
  for (const token of ['"x-selected-tenant"', '"all"', '"*"', '"api_key"']) {
    ok(sec.includes(token) && rbac.includes(token),
      `both modules agree on ${token}`);
  }
}

console.log(`\ntenant-switch-authorization-order: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("A switched request is authorized as what it is, whatever order the middleware ran in.");
process.exit(0);
