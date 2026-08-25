/**
 * MSSP analyst tenant grants — the lookup half of scoped tenant switching.
 *
 * A non-superadmin whose account holds rows in user_tenant_grants may switch
 * their tenant VIEW (the same X-Selected-Tenant channel the superadmin
 * switcher uses) to a granted tenant. enforceTenantIsolation calls
 * userMayViewTenant() on exactly one condition — a non-superadmin request
 * carrying a tenant selection different from the account's home tenant — so
 * the overwhelmingly common request (no selection) pays nothing.
 *
 * Fail-closed by construction: no row, an unknown user, or a lookup ERROR all
 * return false, and the middleware answers 403. A short TTL cache bounds the
 * per-request cost while an analyst works in a switched view; the price is
 * that a revocation can take up to GRANT_CACHE_TTL_MS to bite on an active
 * session — the grant-management endpoint invalidates the cache on write, so
 * that window only applies across cluster workers.
 */
import { eq } from "drizzle-orm";
import { db } from "./db";
import { userTenantGrants } from "@shared/schema";
import { createChildLogger } from "./logger";

const grantLog = createChildLogger("tenant-grants");

const GRANT_CACHE_TTL_MS = 30_000;
const grantCache = new Map<string, { at: number; tenantIds: Set<string> }>();

/** The set of OTHER tenants this user may view (home tenant is implicit, not listed). */
export async function getGrantedTenantIds(userId: string): Promise<Set<string>> {
  const cached = grantCache.get(userId);
  if (cached && Date.now() - cached.at < GRANT_CACHE_TTL_MS) return cached.tenantIds;
  const rows = await db
    .select({ tenantId: userTenantGrants.tenantId })
    .from(userTenantGrants)
    .where(eq(userTenantGrants.userId, userId));
  const tenantIds = new Set<string>(rows.map((r: { tenantId: string }) => r.tenantId));
  grantCache.set(userId, { at: Date.now(), tenantIds });
  return tenantIds;
}

/**
 * May this user view this tenant? FAIL-CLOSED: any error is "no".
 * (The caller has already established the target differs from the home tenant.)
 */
export async function userMayViewTenant(userId: string | undefined, tenantId: string): Promise<boolean> {
  try {
    if (!userId) return false;
    return (await getGrantedTenantIds(userId)).has(tenantId);
  } catch (err: any) {
    grantLog.warn(`Grant lookup failed for user ${userId} → deny (fail-closed): ${err?.message ?? String(err)}`);
    return false;
  }
}

/** Drop this worker's cached grants after a grant-management write. */
export function invalidateGrantCache(userId?: string) {
  if (userId) grantCache.delete(userId);
  else grantCache.clear();
}
