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
 * per-request cost while an analyst works in a switched view; the grant-
 * management endpoint invalidates it on write, and that invalidation is fanned
 * out to every cluster worker (see invalidateGrantCache), so a revocation bites
 * fleet-wide at once. GRANT_CACHE_TTL_MS remains only as the backstop for a
 * worker that missed the message.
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

/**
 * Drop the cached grants after a grant-management write, on EVERY worker.
 *
 * The local delete alone was the whole implementation, and the header above
 * recorded the consequence as an accepted cost: a revocation took up to
 * GRANT_CACHE_TTL_MS to bite on other workers. It is not an acceptable cost.
 * The cache decides `userMayViewTenant()`, so for up to 30 seconds after an
 * admin revokes cross-tenant access the revoked analyst kept reading the
 * customer's tenant on any worker that had cached the grant — and with N
 * workers the request that lands on a stale one is the common case, not the
 * unlucky one. Revocation is the operation whose entire purpose is to take
 * effect now.
 *
 * Fixed the way this codebase already fixes this class — the fifth instance,
 * after the license cache, the honeypot route registry, WebSocket broadcast
 * and the live log bus: tell the primary, which fans the invalidation out to
 * every other worker (cluster.ts). The TTL stays as a backstop for a worker
 * that missed the message; it is no longer the mechanism.
 */
export function invalidateGrantCache(userId?: string) {
  dropLocalGrantCache(userId);
  // A no-op outside cluster mode, where the local drop is already the whole story.
  try { process.send?.({ type: "TENANT_GRANTS_INVALIDATE", userId }); } catch { /* not in cluster */ }
}

/** The local half, shared by the origin worker and the workers the primary fans out to. */
function dropLocalGrantCache(userId?: string) {
  if (userId) grantCache.delete(userId);
  else grantCache.clear();
}

// Worker side: the primary fans the invalidation out here. Applied locally and
// NOT re-relayed, matching the deception/live-log listeners.
if (typeof process !== "undefined" && process.on) {
  process.on("message", (msg: any) => {
    if (msg?.type === "TENANT_GRANTS_INVALIDATE") {
      dropLocalGrantCache(typeof msg.userId === "string" ? msg.userId : undefined);
    }
  });
}
