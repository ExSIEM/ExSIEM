/**
 * Tenant-isolation guard invariants (Lane A — AUTH/RBAC/SESSION/API-KEY/TENANT).
 *
 * These are the load-bearing authorization branches every tenant-scoped route
 * relies on. The rest of the codebase resolves the request's tenant from
 * `req.tenantId` (set here) and calls `assertTenantAccess` for per-row checks,
 * so a regression in EITHER silently opens cross-tenant read/write across the
 * whole product. The existing suite pins these by SOURCE grep; this test pins
 * them BEHAVIORALLY by actually invoking the middleware/helpers — it fails the
 * moment the resolved tenant, the cross-tenant 403, the superadmin api-key
 * hard-bind, or the null-tenant fail-closed changes.
 *
 * Only the DB-free branches are exercised (the cross-tenant reject returns before
 * the IP/quota gates; the superadmin branches return early), so no live Postgres
 * is required to load the assertions — though security.ts still opens a pool at
 * import, hence a DATABASE_URL is provided.
 *
 * Usage:
 *   DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem SESSION_SECRET=test \
 *     npx tsx tests/tenant-isolation-guard-invariants.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-abcdef";

const { enforceTenantIsolation, assertTenantAccess, getEffectiveTenantId } = await import("../server/security");
const { DEFAULT_TENANT_ID } = await import("../shared/schema");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Minimal Express req/res doubles that capture the terminal outcome.
function makeRes() {
  const r: any = {
    statusCode: 0,
    body: undefined as any,
    status(code: number) { r.statusCode = code; return r; },
    json(payload: any) { r.body = payload; return r; },
    // no-op header sink so that if a guard is (regressively) removed and the
    // request falls through to the downstream quota/IP gates, the test reports a
    // clean assertion failure (403 expected, next() called) rather than crashing.
    setHeader() { return r; },
    getHeader() { return undefined; },
  };
  return r;
}
function makeReq(over: any = {}) {
  return {
    user: over.user,
    query: over.query || {},
    body: over.body || {},
    headers: over.headers || {},
    apiKey: over.apiKey,
    authMethod: over.authMethod,
    ...over,
  } as any;
}
async function run(req: any) {
  const res = makeRes();
  let nextCalled = false;
  await enforceTenantIsolation(req, res, () => { nextCalled = true; });
  return { req, res, nextCalled };
}

console.log("enforceTenantIsolation — unauthenticated:");
{
  const { res, nextCalled } = await run(makeReq({ user: undefined }));
  ok(res.statusCode === 401 && !nextCalled, "no session user → 401, next() not called");
}

console.log("\nenforceTenantIsolation — a normal user can never target another tenant:");
{
  // Cross-tenant via ?tenantId — must be rejected BEFORE any handler runs.
  const { res, nextCalled } = await run(makeReq({
    user: { id: "u1", role: "analyst", tenantId: "tenant-A" },
    query: { tenantId: "tenant-B" },
  }));
  ok(res.statusCode === 403 && !nextCalled, "?tenantId=other-tenant → 403, next() not called");
}
{
  // Cross-tenant via body.tenantId — same guard.
  const { res, nextCalled } = await run(makeReq({
    user: { id: "u1", role: "analyst", tenantId: "tenant-A" },
    body: { tenantId: "tenant-B" },
  }));
  ok(res.statusCode === 403 && !nextCalled, "body.tenantId=other-tenant → 403, next() not called");
}

console.log("\nenforceTenantIsolation — a superadmin-owned API KEY gets NO cross-tenant reach:");
{
  // Even with X-Selected-Tenant: all, an api_key request is hard-bound to the
  // key's own tenant and the isSuperAdmin capability is dropped.
  const req = makeReq({
    user: { id: "sa", role: "superadmin", tenantId: "tenant-owner" },
    authMethod: "api_key",
    apiKey: { tenantId: "tenant-K" },
    headers: { "x-selected-tenant": "all" },
    query: { tenantId: "all" },
  });
  const { res, nextCalled } = await run(req);
  ok(nextCalled, "api_key superadmin request proceeds");
  ok((req as any).tenantId === "tenant-K", "request is hard-bound to the key's tenant (not 'all')");
  ok((req as any).isSuperAdmin === false && req.user.isSuperAdmin === false,
    "cross-tenant (isSuperAdmin) capability is dropped for the key");
  ok(res.statusCode === 0, "no error status was sent");
}

console.log("\nenforceTenantIsolation — an INTERACTIVE superadmin retains the tenant switcher:");
{
  // X-Selected-Tenant: all → aggregate cross-tenant view (tenantId null).
  const req = makeReq({
    user: { id: "sa", role: "superadmin", tenantId: "tenant-owner" },
    headers: { "x-selected-tenant": "all" },
  });
  const { nextCalled } = await run(req);
  ok(nextCalled && (req as any).tenantId === null && (req as any).viewAllTenants === true && (req as any).isSuperAdmin === true,
    "session superadmin + 'all' → tenantId null, viewAllTenants, isSuperAdmin true");
}
{
  // A specific selection scopes the superadmin to that tenant.
  const req = makeReq({
    user: { id: "sa", role: "superadmin", tenantId: "tenant-owner" },
    headers: { "x-selected-tenant": "tenant-X" },
  });
  const { nextCalled } = await run(req);
  ok(nextCalled && (req as any).tenantId === "tenant-X" && (req as any).isSuperAdmin === true,
    "session superadmin + specific tenant → scoped to that tenant, isSuperAdmin true");
}
{
  // The authorization role must come from the server-controlled session field,
  // NEVER the raw IdP claim — a claims.role="superadmin" must not grant reach.
  const req = makeReq({
    user: { id: "u2", role: "analyst", tenantId: "tenant-A", claims: { role: "superadmin" } },
    query: { tenantId: "tenant-B" },
  });
  const { res, nextCalled } = await run(req);
  ok(res.statusCode === 403 && !nextCalled,
    "a forged claims.role='superadmin' does NOT bypass the cross-tenant guard");
}

console.log("\nassertTenantAccess — per-row check is fail-closed:");
{
  const supRes = makeRes();
  ok(assertTenantAccess({ isSuperAdmin: true, tenantId: null }, supRes, "any-tenant", "X") === true,
    "superadmin may access any resource tenant");

  const okRes = makeRes();
  ok(assertTenantAccess({ isSuperAdmin: false, tenantId: "tenant-A" }, okRes, "tenant-A", "X") === true,
    "a resource in the caller's tenant is allowed");

  const nullRes = makeRes();
  const nullAllowed = assertTenantAccess({ isSuperAdmin: false, tenantId: "tenant-A" }, nullRes, null, "X");
  // Denied, and denied WITHOUT confirming existence: the helper answers a
  // cross-tenant/untenanted resource with the same 404 the callers emit for a
  // nonexistent id, so the by-id routes are not an existence oracle.
  ok(nullAllowed === false && nullRes.statusCode === 404,
    "a null/untenanted resource is NOT public → denied as 404 (never cross-tenant readable, and no existence disclosure)");

  const emptyRes = makeRes();
  ok(assertTenantAccess({ isSuperAdmin: false, tenantId: "tenant-A" }, emptyRes, "", "X") === false,
    "an empty-string resource tenant is denied");

  const mismRes = makeRes();
  const mismAllowed = assertTenantAccess({ isSuperAdmin: false, tenantId: "tenant-A" }, mismRes, "tenant-B", "X");
  ok(mismAllowed === false && mismRes.statusCode === 404,
    "a resource in a different tenant → denied as 404, indistinguishable from a nonexistent id");
}

console.log("\nassertTenantAccess — a superadmin's by-id reach follows the resolved workspace (B50-UI-003):");
{
  // The Build 50 audit reproduced a private Tenant B dashboard rendering (with
  // edit controls) while Tenant C was the server-resolved selected tenant. The
  // resolved workspace tenant is the authorization fact: with a CONCRETE tenant
  // selected, an object in another tenant must 404 exactly as it does for a
  // normal user. Only the explicit "All tenants" aggregate view spans tenants.
  const sameRes = makeRes();
  ok(assertTenantAccess({ isSuperAdmin: true, tenantId: "tenant-C" }, sameRes, "tenant-C", "X") === true,
    "superadmin + workspace tenant-C → a tenant-C resource is allowed");

  const foreignRes = makeRes();
  const foreignAllowed = assertTenantAccess({ isSuperAdmin: true, tenantId: "tenant-C" }, foreignRes, "tenant-B", "X");
  ok(foreignAllowed === false && foreignRes.statusCode === 404,
    "superadmin + workspace tenant-C → a tenant-B resource is denied as 404 (never the editor)");

  const aggRes = makeRes();
  ok(assertTenantAccess({ isSuperAdmin: true, tenantId: null, viewAllTenants: true }, aggRes, "tenant-B", "X") === true,
    "superadmin in the explicit 'All tenants' aggregate view retains cross-tenant reach");
}

console.log("\ngetEffectiveTenantId reflects the resolved request tenant:");
{
  ok(getEffectiveTenantId({ tenantId: "tenant-A" }) === "tenant-A", "returns the concrete request tenant");
  ok(getEffectiveTenantId({ tenantId: null }) === null, "returns null for the aggregate (all-tenants) view");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
