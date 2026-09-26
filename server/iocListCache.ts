/**
 * The cached default IOC page (`ioc:list:<tenant>`, 5-minute TTL) and the one
 * call every writer of ioc_entries makes after it writes.
 *
 * The IOC routes cleared this key on their own create/update/delete and
 * nothing else did: a MISP sync, a MISP attribute import, the SOC bulk
 * import, Block IP / Unblock IP and every threat-intel feed poll wrote rows
 * that the Threat Intel page then could not see for up to five minutes —
 * "MISP sync successful: synced 120 IOCs" followed by the pre-sync list,
 * because the page's own invalidation was answered from this cache.
 *
 * Its own module so the writers (routes, the hub, the SOC API) can import it
 * without pulling the IOC router in.
 *
 * #StumpIndustriesLLC;)
 */
import { CacheService } from "./cacheService";

export const iocListCacheKey = (tenantId: string): string => `ioc:list:${tenantId}`;

/** Drop the tenant's cached default IOC page. Safe to call with no tenant (nothing to drop). */
export function invalidateIocList(tenantId: string | null | undefined): void {
  if (tenantId) CacheService.getInstance().delete('ioc', iocListCacheKey(tenantId));
}
