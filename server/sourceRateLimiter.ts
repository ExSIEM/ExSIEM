/**
 * ExSIEM Source Rate Limiter
 *
 * Tracks events-per-second per source (hostname or IP) using a 1-second
 * sliding-window counter.  When a source exceeds its tier threshold the gate
 * tightens its security score requirement so only genuinely high-confidence
 * events survive the flood.
 *
 * Thresholds (configurable via env):
 *   SOURCE_RATE_WARN   — above this → stricter scoring (default 500 EPS)
 *   SOURCE_RATE_FLOOD  — above this → drop-unless-critical (default 2000 EPS)
 *   SOURCE_RATE_BLOCK  — above this → block source entirely (default 10000 EPS)
 *
 * Source entries evict automatically after 10 s of silence.
 *
 * #StumpIndustriesLLC;)
 */

import { createChildLogger } from './logger';

const rlog = createChildLogger('source-rate');

const WARN_EPS  = parseInt(process.env.SOURCE_RATE_WARN  ?? '500',   10);
const FLOOD_EPS = parseInt(process.env.SOURCE_RATE_FLOOD ?? '2000',  10);
const BLOCK_EPS = parseInt(process.env.SOURCE_RATE_BLOCK ?? '10000', 10);

const WINDOW_MS    = 1_000; // 1-second bucket
const EVICT_AFTER  = 10_000; // remove idle sources after 10 s
// Hard ceiling on distinct buckets. `source` is attacker-controlled (syslog host/IP is
// spoofable), so without a size cap a flood of unique forged sources grows the map to
// OOM before the 5 s idle sweep can help. Mirrors dedupLru's hard bound in logGate.
const MAX_SOURCES  = 50_000;

export type RateVerdict = 'allow' | 'tighten' | 'flood' | 'block';

interface SourceBucket {
  count: number;       // events in the current 1-s window
  windowStart: number; // when the current window started
  verdict: RateVerdict;
  lastSeen: number;
  peakEps: number;
  totalEvents: number;
  alertedAt?: number;  // when we last alerted on this source
}

const sourceBuckets = new Map<string, SourceBucket>();

let evictTimer: NodeJS.Timeout | null = null;

function startEviction(): void {
  if (evictTimer) return;
  evictTimer = setInterval(() => {
    const cutoff = Date.now() - EVICT_AFTER;
    for (const [k, b] of sourceBuckets) {
      if (b.lastSeen < cutoff) sourceBuckets.delete(k);
    }
  }, 5_000);
  // Housekeeping only: it must never be the thing that keeps a finished process open.
  evictTimer.unref?.();
}

export interface RateResult {
  verdict: RateVerdict;
  currentEps: number;
  minScore: number;   // minimum gate score required for this source
  peaked: boolean;    // true if this is the first tick crossing a new tier
}

/**
 * Record one event from `source` and return the current rate verdict.
 * Call this before the gate's security scoring step.
 *
 * The bucket is keyed by (tenantId, source): `source` (hostname/IP) collides across
 * tenants constantly (RFC1918 addresses, common hostnames) and is spoofable, so a
 * tenant-agnostic key let one tenant's flood block another tenant's genuine events
 * from the same-looking source (cross-tenant detection evasion / data loss).
 */
export function checkSourceRate(source: string, tenantId?: string): RateResult {
  startEviction();

  const now = Date.now();
  const key = (tenantId || '') + '\u0000' + source;

  // Hard size cap. Evict the OLDEST bucket (Map preserves insertion order) so an
  // attacker-chosen source cardinality can't OOM.
  //
  // This deliberately does NOT sweep the whole map for stale entries first. `source`
  // is attacker-controlled, so an adversary can hold the map at its 50,000 ceiling
  // and make every subsequent event a new key — and the sweep was an O(MAX_SOURCES)
  // walk on that per-event path. Measured on this exact code: 1.3 us/event while
  // filling, then 788 us/event once saturated — a ~600x cliff that caps this
  // function near ~1,300 distinct-source events/s and turns spoofed source
  // cardinality into CPU exhaustion on the ingest hot path.
  //
  // Nothing is lost by dropping it: startEviction() already runs exactly that stale
  // sweep every 5 s, and the loop below still enforces the hard bound. The per-event
  // path is now O(1) amortized with the same memory guarantee.
  if (sourceBuckets.size >= MAX_SOURCES && !sourceBuckets.has(key)) {
    // Evict the oldest ALLOWED bucket: dropping a bucket in 'block'/'flood'
    // re-created that source as 'allow' on its next event, so a forged-name
    // flood could lift its own block. Bounded scan (at most 64 entries) so
    // the hot path stays O(1) amortised.
    let scanned = 0;
    for (const [k, b] of sourceBuckets) {
      if (sourceBuckets.size < MAX_SOURCES) break;
      if (b.verdict === 'allow' || ++scanned > 64) sourceBuckets.delete(k);
    }
    while (sourceBuckets.size >= MAX_SOURCES) {
      const oldest = sourceBuckets.keys().next().value;
      if (oldest === undefined) break;
      sourceBuckets.delete(oldest);
    }
  }

  let bucket = sourceBuckets.get(key);

  if (!bucket) {
    bucket = {
      count: 1, windowStart: now, verdict: 'allow',
      lastSeen: now, peakEps: 1, totalEvents: 1,
    };
    sourceBuckets.set(key, bucket);
    return { verdict: 'allow', currentEps: 1, minScore: 1, peaked: false };
  }

  bucket.lastSeen = now;
  bucket.totalEvents++;

  // Slide the window if more than 1 s has passed
  if (now - bucket.windowStart >= WINDOW_MS) {
    const eps = Math.round(bucket.count / ((now - bucket.windowStart) / 1_000));
    bucket.count = 1;
    bucket.windowStart = now;
    if (eps > bucket.peakEps) bucket.peakEps = eps;
  } else {
    bucket.count++;
  }

  const currentEps = bucket.count; // approximate (count in current window slice)
  const prevVerdict = bucket.verdict;

  let verdict: RateVerdict;
  let minScore: number;

  if (currentEps >= BLOCK_EPS) {
    verdict  = 'block';
    minScore = 999; // effectively block all
  } else if (currentEps >= FLOOD_EPS) {
    verdict  = 'flood';
    minScore = 8;   // only critical threats survive a flood
  } else if (currentEps >= WARN_EPS) {
    verdict  = 'tighten';
    minScore = 4;   // require confirmed threat indicators
  } else {
    verdict  = 'allow';
    minScore = 1;   // normal gate threshold
  }

  const peaked = verdict !== prevVerdict && verdict !== 'allow';
  bucket.verdict = verdict;

  if (peaked) {
    rlog.warn(`Source rate tier change: ${source} → ${verdict} at ${currentEps} EPS`, {
      source, verdict, currentEps, peak: bucket.peakEps,
    });
  }

  return { verdict, currentEps, minScore, peaked };
}

// ── Stats ─────────────────────────────────────────────────────────────────────

export interface SourceRateStats {
  activeSources: number;
  blockedSources: number;
  floodedSources: number;
  tightenedSources: number;
  topSources: { source: string; eps: number; verdict: RateVerdict; totalEvents: number }[];
}

export function getSourceRateStats(): SourceRateStats {
  const all = Array.from(sourceBuckets.entries())
    .map(([source, b]) => ({
      source,
      eps: b.count,
      verdict: b.verdict,
      totalEvents: b.totalEvents,
    }))
    .sort((a, b) => b.eps - a.eps);

  return {
    activeSources:   all.length,
    blockedSources:  all.filter(s => s.verdict === 'block').length,
    floodedSources:  all.filter(s => s.verdict === 'flood').length,
    tightenedSources: all.filter(s => s.verdict === 'tighten').length,
    topSources:      all.slice(0, 20),
  };
}
