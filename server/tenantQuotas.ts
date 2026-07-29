/**
 * Per-tenant API quotas — fair-share rate limiting for multi-tenant SaaS.
 *
 * Why on top of the existing per-(IP, user) apiLimiter:
 *   - apiLimiter prevents a single user from hammering the API
 *   - tenant quotas prevent one TENANT (across many users) from
 *     starving other tenants' workloads
 *
 * Without this, a single tenant with 50 concurrent users at 10 RPS each
 * = 500 RPS sustained for them, dropping ingest/search latency for every
 * other tenant sharing the same backend. With this in place, each tenant
 * gets a guaranteed slice (`apiQuotaPerMinute`) and is shed with a 429
 * past that.
 *
 * Storage: in-memory fixed-window counter per tenant (resets on the minute
 * boundary — not a rolling/sliding window). State doesn't
 * survive restart but that's fine — quotas reset at most once a minute
 * anyway, and a restart trivially clears the window.
 *
 * For multi-process / multi-worker clusters: each worker has its own
 * map. Effective tenant limit = configured limit × worker count. This
 * is acceptable because:
 *   - Tenant traffic is sticky-routed by load balancer, so most requests
 *     for one tenant hit the same worker.
 *   - Worker count is small (4 typically) — a 4x overshoot vs the
 *     configured limit is harmless when limits are set conservatively.
 *
 * Operator controls:
 *   - Tenant has apiQuotaPerMinute column. NULL (unconfigured) → the default
 *     quota below; 0 → unlimited (see the "trusted internal" line). NULL is NOT
 *     unlimited — leaving it unset applies TENANT_DEFAULT_QUOTA, not a bypass.
 *   - Default per-tenant limit via TENANT_DEFAULT_QUOTA env (default 1000/min).
 *   - Set tenant to 0 to mark "trusted internal" — bypasses quota.
 *
 * #StumpIndustriesLLC;)
 */
import type { Request, Response, NextFunction } from "express";
import { db } from "./db";
import { tenants } from "@shared/schema";
import { eq, sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const qlog = createChildLogger("tenant-quota");

const DEFAULT_QUOTA = parseInt(process.env.TENANT_DEFAULT_QUOTA || "1000", 10);
const WINDOW_MS = 60_000; // 1-minute fixed window (resets on the boundary)

interface TenantBucket {
  /** Window start (ms). When `now - windowStart >= WINDOW_MS` we reset. */
  windowStart: number;
  /** Requests counted in the current window. */
  count: number;
  /** Cached limit from the tenants table — refreshed lazily. */
  limit: number;
  /** When the cached limit was last fetched (ms). Refresh every 5 min. */
  limitFetchedAt: number;
}

const _buckets = new Map<string, TenantBucket>();
const LIMIT_CACHE_TTL_MS = 5 * 60_000;
// Cap the map so it can't grow without bound. Without this, every distinct tenantId
// that ever issued a request left a PERMANENT entry — including deleted tenants — so on
// a high-churn multi-tenant deployment (self-service signup/delete) the map leaked one
// bucket per ever-seen tenant until the long-lived worker OOM'd. Mirrors the sibling
// limiter apiKeyService.keyRateBuckets (cap + clear-on-overflow). Env-overridable for
// tests. On overflow we first evict fully-idle windows (a bucket whose window has
// elapsed carries no live count), then hard-reset if still full.
const MAX_BUCKETS = Math.max(1, parseInt(process.env.TENANT_QUOTA_MAX_BUCKETS || "50000", 10) || 50000);
function evictIfFull(now: number): void {
  if (_buckets.size < MAX_BUCKETS) return;
  for (const [k, b] of _buckets) if (now - b.windowStart >= WINDOW_MS) _buckets.delete(k);
  if (_buckets.size >= MAX_BUCKETS) _buckets.clear();
}

// Lazy ensure for the new column on installs that haven't run drizzle-kit push.
let _quotaColEnsured = false;
async function ensureQuotaColumn(): Promise<void> {
  if (_quotaColEnsured) return;
  try {
    await db.execute(sql`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS api_quota_per_minute INTEGER`);
    _quotaColEnsured = true;
  } catch (err: any) {
    qlog.warn(`Could not ensure api_quota_per_minute column: ${err?.message ?? String(err)}`);
  }
}

async function fetchTenantLimit(tenantId: string): Promise<number> {
  await ensureQuotaColumn();
  try {
    const rows = await db.execute(sql`SELECT api_quota_per_minute AS q FROM tenants WHERE id = ${tenantId} LIMIT 1`);
    const q = (rows as any).rows[0]?.q;
    if (q === null || q === undefined) return DEFAULT_QUOTA;
    const n = Number(q);
    return Number.isFinite(n) ? n : DEFAULT_QUOTA;
  } catch {
    return DEFAULT_QUOTA;
  }
}

/**
 * Express middleware that enforces the per-tenant per-minute quota.
 *
 * Skips: requests with no tenant (auth/health pre-routes), and requests
 * where the tenant has quota=0 (means "no quota — trusted").
 */
export function tenantQuotaMiddleware(req: Request, res: Response, next: NextFunction): void {
  const tenantId = (req as any).tenantId as string | undefined;
  if (!tenantId) return next();

  const now = Date.now();
  let bucket = _buckets.get(tenantId);
  if (!bucket) {
    evictIfFull(now); // bound the map before adding a new tenant's bucket
    bucket = { windowStart: now, count: 0, limit: DEFAULT_QUOTA, limitFetchedAt: 0 };
    _buckets.set(tenantId, bucket);
  }

  // Refresh window
  if (now - bucket.windowStart >= WINDOW_MS) {
    bucket.windowStart = now;
    bucket.count = 0;
  }

  // Lazy-refresh the limit from DB (off the hot path — fire-and-forget).
  if (now - bucket.limitFetchedAt >= LIMIT_CACHE_TTL_MS) {
    bucket.limitFetchedAt = now; // mark immediately to avoid stampede
    fetchTenantLimit(tenantId).then((n) => {
      const b = _buckets.get(tenantId);
      if (b) b.limit = n;
    }).catch(() => {});
  }

  // 0 = unlimited (trusted internal tenant)
  if (bucket.limit === 0) return next();

  bucket.count++;
  if (bucket.count > bucket.limit) {
    // Surface quota state in headers so SDKs can back off intelligently.
    res.setHeader("X-RateLimit-Tenant-Limit", String(bucket.limit));
    res.setHeader("X-RateLimit-Tenant-Remaining", "0");
    res.setHeader("X-RateLimit-Tenant-Reset", String(Math.ceil((bucket.windowStart + WINDOW_MS) / 1000)));
    const retryAfter = Math.max(1, Math.ceil((bucket.windowStart + WINDOW_MS - now) / 1000));
    res.setHeader("Retry-After", String(retryAfter));
    res.status(429).json({
      error: "tenant_quota_exceeded",
      message: `Tenant API quota of ${bucket.limit} requests/minute exceeded. Retry after ${retryAfter}s.`,
      retryAfter,
    });
    return;
  }

  // Useful for clients to display "you've used X/Y this minute"
  res.setHeader("X-RateLimit-Tenant-Limit", String(bucket.limit));
  res.setHeader("X-RateLimit-Tenant-Remaining", String(Math.max(0, bucket.limit - bucket.count)));
  res.setHeader("X-RateLimit-Tenant-Reset", String(Math.ceil((bucket.windowStart + WINDOW_MS) / 1000)));
  next();
}

/**
 * Operator endpoint: get current per-tenant quota usage.
 * Useful for the admin UI and for monitoring.
 */
export function getTenantQuotaSnapshot(): Array<{ tenantId: string; limit: number; count: number; windowResetsIn: number }> {
  const now = Date.now();
  const out: Array<{ tenantId: string; limit: number; count: number; windowResetsIn: number }> = [];
  for (const [tenantId, b] of _buckets) {
    const resetsIn = Math.max(0, (b.windowStart + WINDOW_MS) - now);
    out.push({ tenantId, limit: b.limit, count: b.count, windowResetsIn: Math.round(resetsIn / 1000) });
  }
  return out;
}
