/**
 * MSSP analyst tenant grants — scoped cross-tenant access through the
 * isolation spine, without superadmin.
 *
 * The structural gap this closes: users belong to exactly one tenant and the
 * only cross-tenant principal was superadmin, so every MSSP SOC seat had to be
 * a full superadmin. Now a superadmin can grant a non-superadmin account the
 * right to switch its tenant VIEW to specific customer tenants, and
 * enforceTenantIsolation honors exactly that — nothing more:
 *
 *   - the ONE channel is the X-Selected-Tenant header (the same switcher
 *     channel superadmins use); ?tenantId/body cross-tenant stays rejected;
 *   - no grant, unknown user, or a lookup ERROR → 403, fail-closed and
 *     fail-loud (never a silent search of the wrong tenant);
 *   - "all" stays superadmin-only; API-key requests get no switching;
 *   - isSuperAdmin stays false in a switched view (per-row checks confine
 *     the request to the one granted tenant);
 *   - the account's REAL tenant survives as req.homeTenantId, and the console
 *     IP gate stays keyed on it (the analyst's own org's access policy).
 *
 * Source pins always run; the middleware is ALSO exercised BEHAVIORALLY
 * against a live database when DATABASE_URL is set (CI provides one),
 * mirroring tenant-isolation-guard-invariants.
 *
 * Usage: npx tsx tests/mssp-tenant-grants.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { requireLiveDb } from "./_require-live-db";
import { readRouteSource } from "./_route-source";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(join(root, p), "utf8");

const schema = read("shared/schema.ts");
const indexTs = read("server/index.ts");
const security = read("server/security.ts");
const grants = read("server/tenantGrants.ts");
const routes = readRouteSource();
const usersPage = read("client/src/pages/users.tsx");
const appShell = read("client/src/components/AppShell.tsx");
const logSearch = read("client/src/pages/log-search.tsx");

async function main() {
  console.log("\n=== the grant store ===");
  ok(/export const userTenantGrants = pgTable\("user_tenant_grants"/.test(schema) &&
     /uniqueIndex\("uq_user_tenant_grant"\)\.on\(table\.userId, table\.tenantId\)/.test(schema),
    "user_tenant_grants exists with a (user, tenant) uniqueness guarantee");
  ok(/CREATE TABLE IF NOT EXISTS user_tenant_grants/.test(indexTs),
    "…and boot backfills it, so a bare-metal upgrade that skips db:push fails closed instead of 500ing");
  ok(/return false;\s*\n?\s*\}\s*\n?\s*\}/.test(grants.slice(grants.indexOf("export async function userMayViewTenant"))) &&
     /deny \(fail-closed\)/.test(grants),
    "the lookup helper answers FALSE on any error — a database hiccup denies, never allows");
  ok(/GRANT_CACHE_TTL_MS = 30_000/.test(grants) && /export function invalidateGrantCache/.test(grants),
    "…with a short TTL cache and an invalidation hook the management endpoint calls");

  console.log("\n=== the spine honors grants, and nothing else changes ===");
  {
    const nonSuper = security.slice(security.indexOf("// Reject explicit cross-tenant requests"), security.indexOf("passesIpAccessGate(req, userTenantId)"));
    ok(/return res\.status\(403\)\.json\(\{ error: "Access denied: you do not have permission to access another tenant's data" \}\)/.test(nonSuper),
      "the ?tenantId/body cross-tenant reject still comes FIRST — the header is the one honest channel");
    ok(/analystHeaderSel !== userTenantId && \(req as any\)\.authMethod !== "api_key"/.test(nonSuper),
      "the grant branch activates only on a real switch by a session user — API keys get no switching");
    ok(/return res\.status\(403\)\.json\(\{ error: "The all-tenants view requires superadmin" \}\)/.test(nonSuper),
      "\"all\" stays superadmin-only, refused loudly");
    ok(/if \(!\(await userMayViewTenant\(user\.id \?\? user\.claims\?\.sub, analystHeaderSel\)\)\)/.test(nonSuper) &&
       /Access denied: your account has no grant for the selected tenant/.test(nonSuper),
      "an ungranted selection is a 403 naming the reason — never a silent search of the wrong tenant");
    ok(/\(req as any\)\.homeTenantId = userTenantId;/.test(nonSuper),
      "the account's real tenant survives the switch as req.homeTenantId");
  }
  ok(/passesIpAccessGate\(req, userTenantId\)/.test(security),
    "the console IP gate stays keyed on the analyst's HOME tenant, switched view or not");

  console.log("\n=== a grant is VIEW/TRIAGE only — never admin in the customer tenant ===");
  ok(/if \(user\.role === "admin" \|\| user\.role === "content_developer"\) \{\s*\n?\s*user\.role = "analyst";/.test(security),
    "the effective role is clamped to at most analyst in a switched view — an admin/content-dev grantee cannot manage the customer tenant");
  ok(/Cross-tenant search scope is not available to API keys/.test(routes),
    "the sweep refuses api_key requests — a key never inherits its owner's cross-tenant grant reach (matching the middleware's api_key confinement)");

  console.log("\n=== grant management is superadmin-only and durably audited ===");
  ok(/app\.put\("\/api\/users\/:id\/tenant-grants", apiLimiter, isAuthenticated, requireSuperAdmin, enforceTenantIsolation/.test(routes),
    "replacing a grant set requires superadmin, signed in (requireSuperAdmin refuses an API key on a write) — this hands out the exact power the middleware withholds");
  {
    const put = routes.slice(routes.indexOf('app.put("/api/users/:id/tenant-grants"'), routes.indexOf('app.post("/api/users"'));
    ok(/Superadmins already hold the full tenant switcher/.test(put),
      "granting to a superadmin is rejected as meaningless");
    ok(/\.filter\(\(t\) => t !== \(target as any\)\.tenantId\)/.test(put),
      "the target's home tenant is implicit and never stored as a grant");
    ok(/One or more tenantIds do not reference existing tenants/.test(put),
      "unknown tenant ids are rejected, not stored");
    ok(/db\.transaction\(/.test(put) && /invalidateGrantCache\(targetId\)/.test(put),
      "the set is replaced transactionally and the lookup cache dropped");
    ok(/auditLog\(SecurityEvents\.TENANT_GRANTS_UPDATED/.test(put),
      "…and every change is audited");
  }
  ok(/TENANT_GRANTS_UPDATED: 'tenant_grants_updated',/.test(security) && /'tenant_grants_updated',/.test(security.slice(security.indexOf("DURABLE_AUDIT_EVENTS"))),
    "tenant_grants_updated is a DURABLE audit event — who may see which customers is queryable");

  console.log("\n=== the UI completes the loop ===");
  ok(/tenant-grants-btn-\$\{user\.id\}/.test(usersPage) && /role === 'superadmin' && user\.role !== 'superadmin'/.test(usersPage),
    "the Users page offers Tenant Access only to superadmins, only for non-superadmin targets");
  ok(/function TenantGrantsDialog/.test(usersPage) && /\/tenant-grants`, "PUT", \{ tenantIds: Array\.from\(checked\) \}/.test(usersPage),
    "…via a checkbox dialog that PUTs the full set");
  // The switcher also lists the tenants BELOW the account's home tenant in the
  // tenant hierarchy (tests/tenant-hierarchy-access.test.ts), so "nothing to
  // switch into" is now "no grants AND no descendants".
  ok(/function GrantedTenantSwitcher/.test(appShell) && /if \(grants\.length === 0 && descendants\.length === 0\) return null;/.test(appShell) &&
     /role === "superadmin" \? <TenantSwitcher \/> : <GrantedTenantSwitcher \/>/.test(appShell),
    "granted analysts (and a parent tenant's users) get a top-bar tenant switcher — their granted set and the tenants below their home only; everyone else sees nothing");
  ok(/const canScopeTenants = isSuperAdmin \|\| grantList\.length > 0;/.test(logSearch) &&
     /\{isSuperAdmin && <SelectItem value="all">All tenants<\/SelectItem>\}/.test(logSearch),
    "Log Search offers the sweep to granted analysts too — but the all-tenants aggregate stays superadmin-only");

  // ── Behavioral half: the middleware against a real database ────────────────
  if (!requireLiveDb("the tenant-grant middleware exercise")) {
    // partial run — requireLiveDb has already said so (and fails in CI)
  } else {
    console.log("\n=== live: the spine grants exactly what the table says ===");
    const { sql } = await import("drizzle-orm");
    const { db } = await import("../server/db");
    const { enforceTenantIsolation } = await import("../server/security");
    const { invalidateGrantCache } = await import("../server/tenantGrants");

    const TA = "grants-tenant-a", TB = "grants-tenant-b";
    const UP = "grants-user-plain", UG = "grants-user-granted";
    await db.execute(sql`CREATE TABLE IF NOT EXISTS user_tenant_grants (
      id VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id VARCHAR NOT NULL, tenant_id VARCHAR NOT NULL, granted_by VARCHAR,
      created_at TIMESTAMP DEFAULT NOW(), CONSTRAINT uq_user_tenant_grant_t UNIQUE (user_id, tenant_id))`);
    for (const t of [TA, TB]) {
      await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, ${t + "@local"}) ON CONFLICT (id) DO NOTHING`);
    }
    for (const u of [UP, UG]) {
      await db.execute(sql`INSERT INTO users (id, email, role, tenant_id) VALUES (${u}, ${u + "@local"}, 'analyst', ${TA}) ON CONFLICT (id) DO NOTHING`);
    }
    await db.execute(sql`DELETE FROM user_tenant_grants WHERE user_id IN (${UP}, ${UG})`);
    await db.execute(sql`INSERT INTO user_tenant_grants (user_id, tenant_id, granted_by) VALUES (${UG}, ${TB}, 'test') ON CONFLICT DO NOTHING`);
    invalidateGrantCache();

    function makeRes() {
      const r: any = {
        statusCode: 0, body: undefined as any,
        status(c: number) { r.statusCode = c; return r; },
        json(p: any) { r.body = p; return r; },
        setHeader() { return r; }, getHeader() { return undefined; },
      };
      return r;
    }
    async function run(user: any, headers: any = {}, extra: any = {}) {
      const req: any = { user, query: {}, body: {}, headers, ...extra };
      const res = makeRes();
      let nextCalled = false;
      await enforceTenantIsolation(req, res, () => { nextCalled = true; });
      return { req, res, nextCalled };
    }

    {
      const { req, nextCalled } = await run({ id: UG, role: "analyst", tenantId: TA }, {});
      ok(nextCalled && req.tenantId === TA, "no selection → unchanged: scoped to the home tenant");
    }
    {
      const { res, nextCalled } = await run({ id: UP, role: "analyst", tenantId: TA }, { "x-selected-tenant": TB });
      ok(res.statusCode === 403 && !nextCalled && /no grant/.test(res.body?.error ?? ""),
        "an UNGRANTED analyst selecting another tenant → 403 naming the reason, next() not called");
    }
    {
      const { req, res, nextCalled } = await run({ id: UG, role: "analyst", tenantId: TA }, { "x-selected-tenant": TB });
      ok(nextCalled && req.tenantId === TB && req.homeTenantId === TA && req.isSuperAdmin === false && res.statusCode === 0,
        "a GRANTED analyst switches: scoped to the granted tenant, home preserved, isSuperAdmin still false");
    }
    {
      // An ADMIN account granted a customer "view": in the switched tenant the
      // effective role must be clamped to analyst so downstream requireAdmin
      // fails — the grant confers triage, not administration of the customer.
      await db.execute(sql`INSERT INTO user_tenant_grants (user_id, tenant_id, granted_by) VALUES (${UG}, ${TB}, 'test') ON CONFLICT DO NOTHING`);
      invalidateGrantCache(UG);
      const adminUser = { id: UG, role: "admin", tenantId: TA };
      const { req, nextCalled } = await run(adminUser, { "x-selected-tenant": TB });
      ok(nextCalled && req.tenantId === TB && req.user.role === "analyst" && (req as any).grantSwitched === true,
        "an ADMIN grantee is clamped to analyst in the switched view — cannot manage the customer tenant");
      // …and NOT clamped in their own home tenant (no switch).
      const adminHome = { id: UG, role: "admin", tenantId: TA };
      const { req: hReq } = await run(adminHome, {});
      ok(hReq.user.role === "admin" && hReq.tenantId === TA,
        "…while their home-tenant admin role is untouched (clamp is per-switched-request only)");
    }
    {
      const { res, nextCalled } = await run({ id: UG, role: "analyst", tenantId: TA }, { "x-selected-tenant": "all" });
      ok(res.statusCode === 403 && !nextCalled, "grants never unlock the all-tenants aggregate → 403");
    }
    {
      const { res, nextCalled } = await run({ id: UG, role: "analyst", tenantId: TA }, { "x-selected-tenant": "bad value!!" });
      ok(res.statusCode === 400 && !nextCalled, "a malformed selector → 400 before any lookup");
    }
    {
      const { req, nextCalled } = await run(
        { id: UG, role: "analyst", tenantId: TA },
        { "x-selected-tenant": TB },
        { authMethod: "api_key", apiKey: { tenantId: TA } },
      );
      ok(nextCalled && req.tenantId === TA, "an API-key request gets NO switching even with a grant — bound to its own tenant");
    }
    {
      await db.execute(sql`DELETE FROM user_tenant_grants WHERE user_id = ${UG}`);
      invalidateGrantCache(UG);
      const { res, nextCalled } = await run({ id: UG, role: "analyst", tenantId: TA }, { "x-selected-tenant": TB });
      ok(res.statusCode === 403 && !nextCalled, "revoking the grant revokes the view (cache invalidated on write)");
    }
    await db.execute(sql`DELETE FROM user_tenant_grants WHERE user_id IN (${UP}, ${UG})`);
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
