/**
 * How many of a tenant's events are resident in PostgreSQL, hot and warm.
 *
 * Two screens ask this — Storage's tier cards (GET /api/storage/tier-stats) and
 * the tier table (GET /api/storage/tiers) — and both asked it by counting the
 * tenant's whole share of security_logs, every time the page loaded, with no
 * cache. tier-stats did it twice (one statement for hot, one for warm). There is
 * no index that answers a count by tier, so each statement reads the heap:
 * 2.3 s over 700,000 events on the test host, and proportional to the table — on
 * an installation holding tens of gigabytes of logs, a page that takes minutes
 * and competes with ingest for the same pages (measured 2026-12-27).
 *
 * The count is still exact, and still a scan — but it is ONE pass for both
 * tiers, and it is kept for RESIDENT_COUNT_TTL_MS: tier populations move on the
 * hourly tiering cycle, which clears the kept value when it finishes. Callers
 * arriving while a count is running wait for that one instead of starting
 * another (a dashboard with three tabs open used to start six scans).
 *
 * tests/the-tier-count-is-one-pass-and-kept.test.ts
 */
import { sql } from "drizzle-orm";

export interface ResidentTierCounts {
  hot: { count: number; oldest: Date | null };
  warm: { count: number; oldest: Date | null };
  /** When the count was taken. */
  countedAt: Date;
}

/** How long a count is reused. The tiering cycle is hourly and clears it. */
export const RESIDENT_COUNT_TTL_MS = 5 * 60_000;
const MAX_KEPT = 2_000;

type Counter = (tenantId: string | null) => Promise<ResidentTierCounts>;
const kept = new Map<string, { at: number; value: ResidentTierCounts }>();
const running = new Map<string, Promise<ResidentTierCounts>>();
const keyOf = (tenantId: string | null) => tenantId ?? "\u0000all";

/** One pass over the tenant's resident rows. NULL storage_tier is hot, as everywhere in the lifecycle. */
export const countResidentTiers: Counter = async (tenantId) => {
  const { db } = await import("../db");
  const res: any = await db.execute(sql`
    SELECT count(*) FILTER (WHERE storage_tier = 'warm')::bigint AS warm,
           count(*) FILTER (WHERE storage_tier = 'hot' OR storage_tier IS NULL)::bigint AS hot,
           min(timestamp) FILTER (WHERE storage_tier = 'warm') AS warm_oldest,
           min(timestamp) FILTER (WHERE storage_tier = 'hot' OR storage_tier IS NULL) AS hot_oldest
    FROM security_logs
    WHERE ${tenantId ? sql`tenant_id = ${tenantId}` : sql`TRUE`} AND (storage_tier IN ('hot', 'warm') OR storage_tier IS NULL)`);
  const r = res?.rows?.[0] ?? res?.[0] ?? {};
  const d = (v: unknown) => (v ? new Date(v as any) : null);
  // bigint arrives as text: Number(), never an int cast (a busy tenant passes 2^31).
  return { hot: { count: Number(r.hot ?? 0), oldest: d(r.hot_oldest) }, warm: { count: Number(r.warm ?? 0), oldest: d(r.warm_oldest) }, countedAt: new Date() };
};

/**
 * The resident counts, at most `maxAgeMs` old. `maxAgeMs: 0` counts now (and
 * refreshes what is kept) — what the tiering tests and the engine itself use.
 */
export async function residentTierCounts(
  tenantId: string | null, opts: { maxAgeMs?: number; now?: number; count?: Counter } = {},
): Promise<ResidentTierCounts> {
  const maxAge = opts.maxAgeMs ?? RESIDENT_COUNT_TTL_MS, now = opts.now ?? Date.now(), key = keyOf(tenantId);
  const have = kept.get(key);
  if (have && maxAge > 0 && now - have.at < maxAge) return have.value;
  const inFlight = running.get(key);
  if (inFlight) return inFlight;
  const p = (opts.count ?? countResidentTiers)(tenantId).then((value) => {
    if (kept.size >= MAX_KEPT) kept.delete(kept.keys().next().value as string);
    kept.set(key, { at: opts.now ?? Date.now(), value });
    return value;
  }).finally(() => { running.delete(key); });
  running.set(key, p);
  return p;
}

/** Drop what is kept — for one tenant, or all. The tiering cycle calls this when it has moved rows. */
export function forgetResidentTierCounts(tenantId?: string | null): void {
  if (tenantId === undefined) kept.clear(); else kept.delete(keyOf(tenantId));
}
