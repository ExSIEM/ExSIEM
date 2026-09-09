/**
 * Cluster-aware rate limiting.
 *
 * Every rate limiter in the server kept its counters in a module-level Map. In
 * a multi-worker cluster (CLUSTER_WORKERS_MAX defaults to 8 in production) each
 * worker has its own copy, and the kernel load-balances connections across all
 * of them — so a limit an operator configured as N was really enforced at up to
 * N × workers. The number in the UI was not the number in force:
 *
 *   - apiKeyService.keyRateBuckets   an API key's per-minute throttle
 *   - tenantQuotas._buckets          per-tenant fair-share (the isolation control)
 *   - aiAnalysisSampler              per-tenant AI calls/second (a spend control)
 *
 * tenantQuotas documented the overshoot and accepted it on two premises, both
 * false: that "tenant traffic is sticky-routed by load balancer, so most
 * requests for one tenant hit the same worker" — on a single box there is no
 * load balancer, the kernel spreads connections via SO_REUSEPORT — and that
 * "worker count is small (4 typically)", where the shipped default cap is 8.
 * The trade was never actually made with correct information.
 *
 * ── Why not the two obvious fixes ────────────────────────────────────────────
 *
 * A shared counter in Postgres is exact, and costs a database round trip on
 * every request. That is the wrong trade for a limiter whose entire job is to
 * be cheaper than the work it protects.
 *
 * Dividing the limit by the worker count needs no coordination and is exactly
 * wrong under the traffic this server actually sees. An API client on a single
 * keep-alive connection is pinned to ONE worker for every request it ever
 * makes; give that worker limit/8 and a legitimate integration is throttled at
 * an eighth of its configured rate, with the other seven shares idle. A false
 * 429 is worse than the overshoot being fixed.
 *
 * ── What this does instead ───────────────────────────────────────────────────
 *
 * Workers periodically publish their per-key counts; the primary sums them and
 * broadcasts the total plus HOW MANY WORKERS actually used each key. A worker
 * then admits against the fleet's remaining headroom, split among the peers
 * that are demonstrably using that key:
 *
 *     headroom = limit - clusterTotalAtLastSync
 *     share    = headroom / peersUsingThisKey
 *     admit while localSinceLastSync < share
 *
 * `peers` is MEASURED, not assumed — that is the whole difference from blind
 * division. Traffic pinned to one worker sees peers = 1 and gets the entire
 * headroom, so the keep-alive case is not throttled. Traffic genuinely spread
 * over eight workers sees peers = 8 and each takes an eighth, so the fleet
 * total lands on the limit instead of eight times it.
 *
 * The bound is on cluster admissions BETWEEN syncs (≈ headroom), not per
 * window, so this is approximate by construction and says so: a limiter is a
 * safety valve, not an accounting ledger. It is bounded, cheap, and honest,
 * which the previous behaviour was not.
 *
 * Windows are aligned to absolute time (floor(now / windowMs) * windowMs) so
 * every worker agrees where a window starts without coordinating. The previous
 * limiters used `now + windowMs` floating windows, which drift apart per worker
 * and could never have been summed meaningfully even if someone had tried.
 *
 * Single-process mode is exact and unchanged: no peers, no cluster total, so
 * `admits()` reduces to `localCount < limit`.
 *
 * #StumpIndustriesLLC;)
 */

/** A key's state as the last cluster sync saw it. */
export interface ClusterKeyState {
  /** Aligned window this snapshot describes. Stale windows are ignored. */
  windowStart: number;
  /** Sum of every worker's count for this key in that window. */
  total: number;
  /** How many workers reported a NON-ZERO count — the real concurrency. */
  peers: number;
}

export interface AdmitInput {
  /** Configured limit for the window. <= 0 means "unlimited" and always admits. */
  limit: number;
  /** This worker's count for the current window, before this request. */
  localCount: number;
  /** This worker's count since the last cluster sync. */
  localSinceSync: number;
  /** What the last sync said about this key, or null if never synced. */
  cluster: ClusterKeyState | null;
  /** The current aligned window, so a stale cluster snapshot is discarded. */
  windowStart: number;
  /** Window length, so a snapshot from the IMMEDIATELY-previous window is recognisable. */
  windowMs: number;
}

/**
 * The admission decision. Pure — no clock, no IPC, no state — so the awkward
 * cases below can be tested directly rather than inferred from a running cluster.
 */
export function admits(i: AdmitInput): boolean {
  if (i.limit <= 0) return true;                 // 0 / negative = unlimited (trusted)

  const c = i.cluster && i.cluster.windowStart === i.windowStart ? i.cluster : null;
  if (!c) {
    // No snapshot for the LIVE window yet. A snapshot from the immediately-
    // previous window is not usage evidence — that spend reset with the window
    // — but its PEER COUNT is still the best available estimate of how many
    // workers share this key. Without this, every window opened with a hole:
    // until the first snapshot landed (~one sync period), every worker was in
    // the full-limit local fallback, so a burst timed into the window start
    // got workers × limit through — the per-worker bug, recurring for one
    // sync period at the top of every window. Splitting the fresh limit by
    // last window's measured peers closes that for any key with history; a
    // pinned single-worker client had peers = 1 and keeps its full rate.
    const prev = i.cluster && i.cluster.windowStart === i.windowStart - i.windowMs ? i.cluster : null;
    if (prev) {
      const share = Math.max(1, Math.floor(i.limit / Math.max(1, prev.peers)));
      return i.localCount < share;
    }
    // A key with no history at all (first use ever, or single-process mode):
    // the exact local check. This is the one remaining cold-start bound — a
    // brand-new key bursting on every worker simultaneously can admit up to
    // workers × limit for one sync period, once, before measurement exists.
    return i.localCount < i.limit;
  }

  // What the fleet has left in this window. `total` already includes this
  // worker's contribution as of the last sync, so anything this worker has done
  // since is added on top rather than double-counted.
  const headroom = i.limit - c.total;
  if (headroom <= 0) return false;

  // Split the remaining headroom among the workers actually using this key.
  // peers is at least 1 (this worker is using it, by definition of being here),
  // and share is at least 1 so a key can never be wedged at zero throughput by
  // integer division when headroom < peers.
  const peers = Math.max(1, c.peers);
  const share = Math.max(1, Math.floor(headroom / peers));
  return i.localSinceSync < share;
}

/** One worker's report for one key. */
export interface KeyReport { key: string; count: number }

/**
 * Fold every worker's report into the per-key cluster state.
 *
 * `peers` counts workers with a non-zero count, not workers that exist: a key
 * used by one worker out of eight must see peers = 1 and get the whole
 * headroom, which is what stops this from degenerating into blind division.
 */
export function foldReports(
  reports: Array<{ workerId: number; keys: KeyReport[] }>,
  windowStart: number,
): Map<string, ClusterKeyState> {
  const out = new Map<string, ClusterKeyState>();
  for (const r of reports) {
    for (const { key, count } of r.keys ?? []) {
      const n = Number(count) || 0;
      if (n <= 0) continue;                       // zero usage is not a peer
      const cur = out.get(key);
      if (cur) { cur.total += n; cur.peers += 1; }
      else out.set(key, { windowStart, total: n, peers: 1 });
    }
  }
  return out;
}

/**
 * Choose which keys to put on the wire.
 *
 * Reporting every key every sync is unbounded — a tenant-quota limiter on a
 * self-service deployment can hold tens of thousands. Report the busiest, since
 * those are the ones near a limit and therefore the ones where being wrong
 * matters. Keys past the cap simply are not synced and fall back to the exact
 * local check, i.e. to the previous per-worker behaviour: a bounded, named
 * degradation rather than an unbounded message.
 */
export function selectReportKeys(
  counts: Array<KeyReport>,
  maxKeys: number,
): KeyReport[] {
  const live = counts.filter((k) => k.count > 0);
  if (live.length <= maxKeys) return live;
  return [...live].sort((a, b) => b.count - a.count).slice(0, maxKeys);
}

/** Aligned window start, so every worker agrees without coordinating. */
export function alignWindow(nowMs: number, windowMs: number): number {
  return Math.floor(nowMs / windowMs) * windowMs;
}

// ── The stateful limiter ─────────────────────────────────────────────────────

const MAX_SYNC_KEYS = Math.max(1, parseInt(process.env.RATE_SYNC_MAX_KEYS || "1000", 10) || 1000);
/** Hard cap on tracked keys per limiter, so a key-space flood can't grow the map without bound. */
const MAX_TRACKED_KEYS = Math.max(1, parseInt(process.env.RATE_LIMIT_MAX_KEYS || "50000", 10) || 50000);

interface LocalEntry { windowStart: number; count: number; sinceSync: number }

export class ClusterRateLimiter {
  private local = new Map<string, LocalEntry>();
  private cluster = new Map<string, ClusterKeyState>();

  constructor(readonly name: string, readonly windowMs: number) {
    _registry.set(name, this as ClusterRateLimiter);
  }

  /**
   * Count one request against `key` and return whether it is admitted.
   * A rejected request is NOT counted — a caller being throttled must not push
   * its own key further past the limit and extend its own lockout.
   */
  tryConsume(key: string, limit: number, nowMs: number): boolean {
    const windowStart = alignWindow(nowMs, this.windowMs);
    let e = this.local.get(key);
    if (!e || e.windowStart !== windowStart) {
      if (!e && this.local.size >= MAX_TRACKED_KEYS) this.evict(windowStart);
      e = { windowStart, count: 0, sinceSync: 0 };
      this.local.set(key, e);
    }
    const ok = admits({
      limit,
      localCount: e.count,
      localSinceSync: e.sinceSync,
      cluster: this.cluster.get(key) ?? null,
      windowStart,
      windowMs: this.windowMs,
    });
    if (ok) { e.count++; e.sinceSync++; }
    return ok;
  }

  /** Current count for a key in the live window (diagnostics / headers). */
  countFor(key: string, nowMs: number): number {
    const e = this.local.get(key);
    return e && e.windowStart === alignWindow(nowMs, this.windowMs) ? e.count : 0;
  }

  /** This worker's report. Read-only: reporting must NOT re-arm the grant. */
  collectReport(nowMs: number): { windowStart: number; keys: KeyReport[] } {
    const windowStart = alignWindow(nowMs, this.windowMs);
    const live: KeyReport[] = [];
    for (const [key, e] of this.local) {
      if (e.windowStart === windowStart && e.count > 0) live.push({ key, count: e.count });
    }
    return { windowStart, keys: selectReportKeys(live, MAX_SYNC_KEYS) };
  }

  /**
   * Apply the primary's folded snapshot — and ONLY here re-arm the since-sync
   * grant. The first version of this class zeroed `sinceSync` in
   * collectReport(), which runs on the worker's REPORT timer; the snapshot that
   * refreshes the cluster totals arrives on the primary's BROADCAST timer. When
   * those cadences differ (they did: reports every 1s, broadcasts every 10s), a
   * worker re-granted itself a fresh share on every report against a total that
   * had not moved — share × workers × (broadcast/report) admissions between
   * snapshots. With 8 workers, limit 100 and a 10:1 ratio that is ~960 admitted
   * per window: nearly the original per-worker bug, reintroduced by the fix.
   * Tying the grant to the snapshot makes the invariant hold by construction:
   * between two snapshots the fleet admits at most peers × share ≈ headroom.
   */
  applyClusterState(windowStart: number, states: Array<[string, ClusterKeyState]>): void {
    const next = new Map(states.map(([k, v]) => [k, { ...v, windowStart }] as [string, ClusterKeyState]));
    // Carry forward recent entries the new fold does not mention, keeping their
    // OWN windowStart. The first fold after a window rolls is empty (workers
    // report only live-window counts, and none exist yet); replacing the map
    // wholesale would discard exactly the previous-window peer counts that
    // admits() uses to bound the window-start burst. Anything older than one
    // window is dropped, so the map cannot accumulate dead keys.
    for (const [k, v] of this.cluster) {
      if (!next.has(k) && v.windowStart >= windowStart - this.windowMs) next.set(k, v);
    }
    this.cluster = next;
    for (const [, e] of this.local) if (e.windowStart === windowStart) e.sinceSync = 0;
  }

  /** Drop entries whose window has passed; hard-clear if that wasn't enough. */
  private evict(windowStart: number): void {
    for (const [k, e] of this.local) if (e.windowStart !== windowStart) this.local.delete(k);
    if (this.local.size >= MAX_TRACKED_KEYS) this.local.clear();
  }

  /**
   * Per-key view of the live window: this worker's count, and what the fleet
   * looked like at the last sync. `local` and `cluster` are reported separately
   * rather than blended, because a single blended number would move backwards
   * whenever a sync landed and read as a bug.
   */
  snapshot(nowMs: number): Record<string, { count: number; clusterTotal: number; peers: number }> {
    const windowStart = alignWindow(nowMs, this.windowMs);
    const out: Record<string, { count: number; clusterTotal: number; peers: number }> = {};
    for (const [key, e] of this.local) {
      if (e.windowStart !== windowStart || e.count === 0) continue;
      const c = this.cluster.get(key);
      const live = c && c.windowStart === windowStart ? c : null;
      out[key] = { count: e.count, clusterTotal: live?.total ?? e.count, peers: live?.peers ?? 1 };
    }
    return out;
  }

  /** Drop one key's local count (express-rate-limit `resetKey`). */
  forget(key: string): void { this.local.delete(key); }

  /** Test hook: drop all state. */
  _reset(): void { this.local.clear(); this.cluster.clear(); }
}

const _registry = new Map<string, ClusterRateLimiter>();

/** Every limiter, for the sync plumbing in cluster.ts. */
export function allLimiters(): ClusterRateLimiter[] {
  return Array.from(_registry.values());
}
export function getLimiter(name: string): ClusterRateLimiter | undefined {
  return _registry.get(name);
}
