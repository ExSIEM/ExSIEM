/**
 * express-rate-limit Store backed by ClusterRateLimiter.
 *
 * Every HTTP limiter (login, API, AI search, ExQL, upload) used express-rate-limit's
 * default MemoryStore, which is per PROCESS. Production runs os.cpus().length
 * workers, so the advertised "5 login attempts per 15 minutes" was really
 * 5 × workers — a brute-force budget that scaled with the host's core count —
 * and no limit meant what the docs said it meant (D2-02).
 *
 * ClusterRateLimiter already solves the fleet-wide part for the offense storm
 * breaker, tenant quotas and API keys: each worker counts locally, reports to
 * the primary, and folds the fleet total back in (server/cluster.ts). This
 * adapter is the express-rate-limit contract over that same limiter, so the
 * HTTP limiters get the same cluster semantics with no new machinery. Between
 * two syncs a worker admits at most its share of the headroom, so the fleet
 * total stays bounded by construction (see ClusterRateLimiter.admits).
 *
 * Windows are ALIGNED (fixed windows keyed to the clock) rather than the
 * MemoryStore's per-key rolling windows — that is what lets workers agree
 * without coordinating, and it is the only semantic difference callers see.
 */
import type { Store, Options, ClientRateLimitInfo } from "express-rate-limit";
import { ClusterRateLimiter, alignWindow, getLimiter } from "../clusterRateLimiter";

export class ClusterRateLimitStore implements Store {
  /** Keys are NOT process-local: the fleet total governs admission. */
  localKeys = false;
  private limiter: ClusterRateLimiter;
  private max = 0;

  constructor(name: string, readonly windowMs: number) {
    this.limiter = getLimiter(name) ?? new ClusterRateLimiter(name, windowMs);
  }

  init(options: Options): void {
    const raw: unknown = (options as any).limit ?? (options as any).max;
    // A function-valued limit is evaluated per request by express-rate-limit and
    // is not supported here; every ExSIEM limiter passes a number.
    this.max = typeof raw === "number" && Number.isFinite(raw) ? raw : Number.MAX_SAFE_INTEGER;
  }

  private resetTime(nowMs: number): Date {
    return new Date(alignWindow(nowMs, this.windowMs) + this.windowMs);
  }

  async get(key: string): Promise<ClientRateLimitInfo | undefined> {
    const now = Date.now();
    return { totalHits: this.limiter.countFor(key, now), resetTime: this.resetTime(now) };
  }

  async increment(key: string): Promise<ClientRateLimitInfo> {
    const now = Date.now();
    const admitted = this.limiter.tryConsume(key, this.max, now);
    const count = this.limiter.countFor(key, now);
    // express-rate-limit rejects when totalHits > limit. A refusal from the
    // cluster limiter (fleet total over, even if this worker's own count is not)
    // must read as over-limit here too.
    return { totalHits: admitted ? count : Math.max(count, this.max) + 1, resetTime: this.resetTime(now) };
  }

  /** skipSuccessfulRequests/skipFailedRequests are off on every ExSIEM limiter;
   *  a decrement would also have to be un-reported to the fleet, so it is a no-op. */
  async decrement(_key: string): Promise<void> { /* intentionally empty */ }

  async resetKey(key: string): Promise<void> { this.limiter.forget(key); }

  async resetAll(): Promise<void> { this.limiter._reset(); }
}
