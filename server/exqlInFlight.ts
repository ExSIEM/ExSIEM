/**
 * A concurrency cap for ExQL searches — the thing a rate limit is not.
 *
 * WHY THIS EXISTS (review D-03). `exqlSearchLimiter` allows 300 structured
 * queries per minute per user, which is the right ceiling for how OFTEN an
 * analyst may search. It says nothing about how many may be running AT ONCE,
 * and those are different failure modes: 300/min is satisfied by 300 searches
 * fired in the same second, all still in flight.
 *
 * That matters here more than it would for a CRUD endpoint. One ExQL search can
 * fan out across three tiers — PostgreSQL for the hot window, ClickHouse for the
 * long range, Parquet on object storage for cold — hold a 5,000-row page from
 * each in memory, and occupy a database connection for its whole life. The
 * worker's pool is 50 connections. A dashboard with several auto-refreshing
 * panels, a scheduled report and one impatient analyst reloading a slow query
 * can saturate it without ever approaching the per-minute ceiling, and every
 * OTHER request on that worker — including the health probe — then waits behind
 * a queue it cannot see.
 *
 * So: two counters, and the request is refused rather than queued.
 *
 *   PER USER    (default 4) is the fairness bound. One person cannot take the
 *               whole worker; their fifth concurrent search waits for their own
 *               fourth to finish, and nobody else notices.
 *   PER WORKER  (default 16) is the survival bound. Even with many distinct
 *               users, the worker keeps connections and heap in reserve for
 *               everything that is not a search.
 *
 * REFUSED, NOT QUEUED, on purpose. A queue converts "too many searches" into
 * "every search is slow", which is harder to diagnose and still ends in a
 * timeout; a 429 with Retry-After tells the caller the truth immediately and
 * lets a dashboard back off. The response carries `scope` so an operator can
 * see WHICH bound was hit — their own, or the worker's — because the remedies
 * differ (wait, versus add capacity).
 *
 * THE RELEASE IS THE WHOLE RISK. A cap that leaks slots degrades to a total
 * outage of the endpoint: once the counter is stuck at the limit, every
 * subsequent search is refused forever, with no way back short of a restart.
 * So `release()` is idempotent and is wired to `res` finishing AND closing AND
 * erroring — a client that disconnects mid-query is the case a naive
 * implementation misses, and it is also the most common one in a browser.
 *
 * #StumpIndustriesLLC;)
 */
import type { Request, Response, NextFunction } from "express";
import { createChildLogger } from "./logger";

const log = createChildLogger("exql-inflight");

function envInt(name: string, dflt: number, min: number, max: number): number {
  const raw = process.env[name];
  const n = raw === undefined ? NaN : parseInt(raw, 10);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(Math.max(n, min), max);
}

/** 0 disables the bound entirely — an escape hatch for an operator who would
 *  rather saturate the pool than refuse a search. Both default to ON. */
export const EXQL_MAX_INFLIGHT_PER_USER = envInt("EXQL_MAX_INFLIGHT_PER_USER", 4, 0, 1000);
export const EXQL_MAX_INFLIGHT_PER_WORKER = envInt("EXQL_MAX_INFLIGHT_PER_WORKER", 16, 0, 10_000);

const perUser = new Map<string, number>();
let workerTotal = 0;

export interface InFlightSnapshot { workerTotal: number; users: number; perUserMax: number; perWorkerMax: number }
export function inFlightSnapshot(): InFlightSnapshot {
  return { workerTotal, users: perUser.size, perUserMax: EXQL_MAX_INFLIGHT_PER_USER, perWorkerMax: EXQL_MAX_INFLIGHT_PER_WORKER };
}

/** Test seam: reset the counters between cases. */
export function _resetInFlight(): void { perUser.clear(); workerTotal = 0; }

/**
 * The identity a slot is charged to. Deliberately the SAME derivation
 * exqlSearchLimiter's keyGenerator uses: if the two disagreed, a caller could be
 * one principal for the rate limit and another for the concurrency cap, and the
 * cheaper identity would win.
 */
export function inFlightKey(req: Request): string {
  const user = (req as any).user;
  const sess = (req as any).session;
  const userId =
    user?.claims?.sub ||
    user?.id ||
    sess?.nativeUserId ||
    sess?.passport?.user?.claims?.sub ||
    "anonymous";
  return `${req.ip}:${userId}`;
}

export type Acquired = { ok: true; release: () => void } | { ok: false; scope: "user" | "worker" };

/** Take a slot, or say which bound refused it. Never throws. */
export function acquire(key: string): Acquired {
  const mine = perUser.get(key) ?? 0;
  if (EXQL_MAX_INFLIGHT_PER_WORKER > 0 && workerTotal >= EXQL_MAX_INFLIGHT_PER_WORKER) {
    return { ok: false, scope: "worker" };
  }
  if (EXQL_MAX_INFLIGHT_PER_USER > 0 && mine >= EXQL_MAX_INFLIGHT_PER_USER) {
    return { ok: false, scope: "user" };
  }
  perUser.set(key, mine + 1);
  workerTotal++;
  let released = false;
  return {
    ok: true,
    // Idempotent: res 'finish' and 'close' both fire for a normal response, and
    // double-releasing would decrement a slot this request never held — which
    // reads as free capacity and is how a cap silently stops capping.
    release: () => {
      if (released) return;
      released = true;
      const n = (perUser.get(key) ?? 1) - 1;
      if (n <= 0) perUser.delete(key); else perUser.set(key, n);
      workerTotal = Math.max(0, workerTotal - 1);
    },
  };
}

/**
 * Express middleware. Mount AFTER the rate limiter and after whatever
 * establishes identity, so the slot is charged to the right principal.
 */
export function exqlInFlightCap(req: Request, res: Response, next: NextFunction): void {
  const key = inFlightKey(req);
  const got = acquire(key);
  if (!got.ok) {
    log.warn(`ExQL search refused: ${got.scope} concurrency cap reached`, {
      key, workerTotal, perUserMax: EXQL_MAX_INFLIGHT_PER_USER, perWorkerMax: EXQL_MAX_INFLIGHT_PER_WORKER,
    });
    res.setHeader("Retry-After", "1");
    res.status(429).json({
      error: got.scope === "user"
        ? `Too many searches running at once (limit ${EXQL_MAX_INFLIGHT_PER_USER}). Wait for one to finish, or narrow the time range.`
        : "This server is already running the maximum number of concurrent searches. Try again in a moment.",
      scope: got.scope,
      retryAfterSeconds: 1,
    });
    return;
  }
  // Every terminal event, because a browser that navigates away mid-query emits
  // 'close' without 'finish', and that leak is the common one.
  res.on("finish", got.release);
  res.on("close", got.release);
  res.on("error", got.release);
  next();
}
