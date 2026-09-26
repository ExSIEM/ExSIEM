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
 * For multi-process / multi-worker clusters: counting is CLUSTER-WIDE via
 * clusterRateLimiter.ts, so the configured limit is the limit in force.
 *
 * This used to be per-worker, documented as acceptable on two premises that
 * were both wrong. It claimed "tenant traffic is sticky-routed by load
 * balancer, so most requests for one tenant hit the same worker" — but the
 * standalone deployment the installer produces has no load balancer at all,
 * and the kernel spreads connections across workers via SO_REUSEPORT. And it
 * claimed "worker count is small (4 typically)" when the shipped default cap
 * (CLUSTER_WORKERS_MAX) is 8. So the real effective quota was up to 8x the
 * configured one, and the trade was never made with correct information. The
 * whole point of this control is stopping one tenant starving the others; an
 * 8x overshoot defeats it.
 *
 * Operator controls:
 *   - Tenant has apiQuotaPerMinute column. NULL (unconfigured) → the default
 *     quota below; 0 → unlimited (see the "trusted internal" line). On a server
 *     that tenants SHARE, NULL is NOT unlimited — leaving it unset applies
 *     TENANT_DEFAULT_QUOTA, not a bypass.
 *   - Default per-tenant limit via TENANT_DEFAULT_QUOTA env (default 10000/min;
 *     it was 1000 until the concurrent-analyst benchmark in BENCHMARKS.md
 *     measured that as ~40 active analysts for one SOC, with the console's own
 *     polling spending 4–6 of them per minute per open tab).
 *   - A SINGLE-ORGANISATION install (deployment shape single_org, or a lone
 *     tenant with no shape chosen) is not fair-shared against itself: a NULL
 *     column there means unlimited, and the per-user, per-IP and per-API-key
 *     limiters remain. An explicit column value always wins.
 *   - Set tenant to 0 to mark "trusted internal" — bypasses quota.
 *
 * #StumpIndustriesLLC;)
 */
import type { Request, Response, NextFunction } from "express";
import { db } from "./db";
import { tenants } from "@shared/schema";
import { eq, sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { ClusterRateLimiter, alignWindow } from "./clusterRateLimiter";

const qlog = createChildLogger("tenant-quota");

const DEFAULT_QUOTA = parseInt(process.env.TENANT_DEFAULT_QUOTA || "10000", 10);
const WINDOW_MS = 60_000; // 1-minute fixed window (resets on the boundary)

interface TenantBucket {
  /** Cached limit from the tenants table — refreshed lazily. */
  limit: number;
  /** When the cached limit was last fetched (ms). Refresh every 5 min. */
  limitFetchedAt: number;
}

// The LIMIT is cached per worker (it is read-only config; a per-worker copy
// costs nothing and drifts by at most the 5-minute TTL). The COUNT is not:
// counting is delegated to the cluster limiter so the fleet enforces one quota
// rather than one per worker.
const _buckets = new Map<string, TenantBucket>();
const _quotaLimiter = new ClusterRateLimiter("tenantquota", WINDOW_MS);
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
  // These are cached limits, not live counters: dropping one costs a re-fetch,
  // never a lost count (the counts live in the cluster limiter).
  for (const [k, b] of _buckets) if (now - b.limitFetchedAt >= LIMIT_CACHE_TTL_MS) _buckets.delete(k);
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

// ── A single-organisation install is not rate-limited against itself ─────────
// The quota is fair-share BETWEEN tenants. With one tenant there is nobody to
// be fair to, so a NULL column on a single_org deployment — or on the lone
// tenant of an install that never chose a shape — means unlimited; the
// per-user, per-IP and per-API-key limiters still apply. Read here rather
// than through readinessRoutes.getDeploymentShape: that module imports
// security.ts, which imports this one. Fails CLOSED — a read error keeps the
// quota in force — and is cached like the limit (env-overridable for tests,
// the same precedent TENANT_QUOTA_MAX_BUCKETS set).
const SHAPE_CACHE_TTL_MS = Math.max(0, parseInt(process.env.TENANT_QUOTA_SHAPE_TTL_MS || String(5 * 60_000), 10) || 0);
let _singleOrg: { value: boolean; at: number } | null = null;
async function isSingleOrgDeployment(): Promise<boolean> {
  const now = Date.now();
  if (_singleOrg && now - _singleOrg.at < SHAPE_CACHE_TTL_MS) return _singleOrg.value;
  let value = false;
  try {
    const r: any = await db.execute(sql`SELECT value FROM system_settings WHERE key = 'deployment_shape' LIMIT 1`);
    const shape = (r.rows ?? r)[0]?.value;
    if (shape === "single_org") value = true;
    else if (shape !== "mssp") {
      const t: any = await db.execute(sql`SELECT count(*)::int AS n FROM tenants`);
      value = Number((t.rows ?? t)[0]?.n ?? 0) <= 1;
    }
  } catch {
    value = false;
  }
  _singleOrg = { value, at: now };
  return value;
}

async function fetchTenantLimit(tenantId: string): Promise<number> {
  await ensureQuotaColumn();
  try {
    const rows = await db.execute(sql`SELECT api_quota_per_minute AS q FROM tenants WHERE id = ${tenantId} LIMIT 1`);
    const q = (rows as any).rows[0]?.q;
    if (q === null || q === undefined) return (await isSingleOrgDeployment()) ? 0 : DEFAULT_QUOTA;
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
    evictIfFull(now); // bound the map before adding a new tenant's entry
    bucket = { limit: DEFAULT_QUOTA, limitFetchedAt: 0 };
    _buckets.set(tenantId, bucket);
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

  // Window boundaries are aligned to absolute time inside the limiter, so every
  // worker resets at the same instant and the counts can actually be summed.
  const windowEnd = alignWindow(now, WINDOW_MS) + WINDOW_MS;
  const admitted = _quotaLimiter.tryConsume(tenantId, bucket.limit, now);
  if (!admitted) {
    // Surface quota state in headers so SDKs can back off intelligently.
    res.setHeader("X-RateLimit-Tenant-Limit", String(bucket.limit));
    res.setHeader("X-RateLimit-Tenant-Remaining", "0");
    res.setHeader("X-RateLimit-Tenant-Reset", String(Math.ceil(windowEnd / 1000)));
    const retryAfter = Math.max(1, Math.ceil((windowEnd - now) / 1000));
    res.setHeader("Retry-After", String(retryAfter));
    res.status(429).json({
      error: "tenant_quota_exceeded",
      message: `Tenant API quota of ${bucket.limit} requests/minute exceeded. Retry after ${retryAfter}s.`,
      retryAfter,
    });
    return;
  }

  // "You've used X/Y this minute". This worker's share of the window — the
  // fleet total is only known as of the last sync, and reporting a number that
  // moves backwards when a sync lands would be worse than reporting a local one.
  res.setHeader("X-RateLimit-Tenant-Limit", String(bucket.limit));
  res.setHeader("X-RateLimit-Tenant-Remaining",
    String(Math.max(0, bucket.limit - _quotaLimiter.countFor(tenantId, now))));
  res.setHeader("X-RateLimit-Tenant-Reset", String(Math.ceil(windowEnd / 1000)));
  next();
}

/**
 * Operator endpoint: get current per-tenant quota usage.
 * Useful for the admin UI and for monitoring.
 */
export function getTenantQuotaSnapshot(): Array<{ tenantId: string; limit: number; count: number; windowResetsIn: number }> {
  const now = Date.now();
  const out: Array<{ tenantId: string; limit: number; count: number; windowResetsIn: number }> = [];
  const resetsIn = Math.max(0, (alignWindow(now, WINDOW_MS) + WINDOW_MS) - now);
  for (const [tenantId, b] of _buckets) {
    out.push({
      tenantId, limit: b.limit,
      count: _quotaLimiter.countFor(tenantId, now),
      windowResetsIn: Math.round(resetsIn / 1000),
    });
  }
  return out;
}
