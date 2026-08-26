/**
 * Per-tenant circuit breaker on AUTOMATED offense creation.
 *
 * Written after a live estate was driven to ~15 EPS (from a benchmarked ~19k)
 * by an offense storm: 6,890 offenses in 30 minutes, minted faster than any
 * analyst could ever look at them. Offense creation is the single most
 * amplified write in the platform — each new offense fans out into case
 * auto-creation, an AI narrative job, an auto-investigation eligibility check,
 * WebSocket broadcasts, and notification dispatch, and the correlation flush
 * loop AWAITS offense creation (bounded by OFFENSE_STITCH_MAX slots), so when
 * the offense path slows down, log ingestion slows down with it. A creator
 * that loses its dedup — or a detection that starts matching everything —
 * turns that fan-out into a self-reinforcing flood: more offenses → bigger
 * open-offense set → slower dedup probes → more flush-loop stall → UI and
 * ingest starve together.
 *
 * This module is the backstop that makes that failure mode bounded no matter
 * which engine misbehaves. Every AUTOMATED offense creator (correlation
 * engine, AI insight batch, alert stitching, BLADE/UEBA, SOAR create_ticket,
 * AI-analyst create_ticket) asks `offenseCreationAllowed()` before INSERTing a
 * NEW offense row. Linking, stitching, or rolling severity into an EXISTING
 * offense is never gated — evidence must keep accreting during a storm; it is
 * only the creation of NEW rows that is capped. Offenses a human creates by
 * hand in the UI are not gated either: an analyst clicking "create offense" is
 * not a storm, and must never be told no by this valve.
 *
 * The cap is per tenant per minute, CLUSTER-WIDE via ClusterRateLimiter (a
 * module-local Map would multiply the cap by the worker count — the exact bug
 * that class exists to prevent). The default, 60/min, is one brand-new
 * incident per second sustained for a full minute — far beyond any triage
 * capacity, and far below storm rates (the incident above ran at ~230/min).
 *
 *   OFFENSE_RATE_MAX_PER_MIN — cap per tenant per minute (default 60).
 *                              0 or negative disables the breaker entirely.
 *
 * A suppressed creation is counted (surfaced as
 * `exsiem_offenses_rate_limited_total` on /metrics, per-source breakdown in
 * the stats getter) and logged at warn — once per tenant per minute, not once
 * per suppression, so the breaker itself cannot become the log flood. Nothing
 * is lost that matters: the underlying alerts/logs are already persisted, and
 * once the window rolls the very next qualifying event re-opens an offense.
 *
 * #StumpIndustriesLLC;)
 */

import { ClusterRateLimiter } from "./clusterRateLimiter";
import { createChildLogger } from "./logger";

const blog = createChildLogger("offense-breaker");

const WINDOW_MS = 60_000;

// Read per call, not at import: the value is consulted at most once per
// offense creation (not per event), and per-call reads keep the gate testable
// and let an operator's edited unit file take effect on restart without any
// module-load-order surprises.
export function offenseRateMaxPerMin(): number {
  const raw = process.env.OFFENSE_RATE_MAX_PER_MIN;
  if (raw === undefined || raw === "") return 60;
  const n = parseInt(raw, 10);
  return Number.isFinite(n) ? n : 60;
}

// Registered in the module registry, so cluster.ts's existing limiter-sync
// plumbing folds per-worker counts into a fleet total automatically.
const limiter = new ClusterRateLimiter("offense-storm", WINDOW_MS);

let suppressedTotal = 0;
const suppressedBySource = new Map<string, number>();
const lastTripWarn = new Map<string, number>();

/**
 * Ask permission to INSERT one new automated offense row for `tenantId`.
 * `source` is the creating engine's offenses.source value (telemetry only —
 * the cap is per tenant, not per source). Returns false when the tenant is
 * over its per-minute cap; the caller must then skip the INSERT (and its
 * fan-out) without failing whatever operation carried it.
 */
export function offenseCreationAllowed(tenantId: string | null | undefined, source: string, nowMs: number = Date.now()): boolean {
  const cap = offenseRateMaxPerMin();
  if (cap <= 0) return true; // breaker disabled by the operator
  const key = tenantId || "default";
  if (limiter.tryConsume(key, cap, nowMs)) return true;

  suppressedTotal++;
  suppressedBySource.set(source, (suppressedBySource.get(source) ?? 0) + 1);
  const last = lastTripWarn.get(key) ?? 0;
  if (nowMs - last >= WINDOW_MS) {
    lastTripWarn.set(key, nowMs);
    blog.warn(
      `Offense storm breaker OPEN for tenant ${key}: automated offense creation exceeded ` +
      `${cap}/min (OFFENSE_RATE_MAX_PER_MIN). New offenses from [${source}] (and any other ` +
      `automated creator) are suppressed until the window rolls; alerts and evidence are ` +
      `unaffected. Total suppressed this process: ${suppressedTotal}.`,
    );
  }
  return false;
}

/** Metrics/diagnostics: totals since process start. */
export function getOffenseStormStats(): { suppressedTotal: number; bySource: Record<string, number> } {
  return { suppressedTotal, bySource: Object.fromEntries(suppressedBySource) };
}

// ── AI-insight broadcast throttle ────────────────────────────────────────────
// The same incident's other half. Every AI insight is pushed to every open
// browser tab as an "ai_insight" WebSocket message the moment it persists.
// During the storm that was a sustained ~2.5 msg/s feed into the client — the
// analyst's browser burned a third of a core re-rendering a stream no human
// can read, and the UI lagged even while the SERVER was healthy. The rows are
// in the database either way; the pages that list insights fetch on demand.
// The live push is a convenience, so past a per-tenant rate it is shed first.
//
//   AI_INSIGHT_BROADCAST_MAX_PER_MIN — cap per tenant per minute (default
//                                      120, i.e. 2/s). 0 or negative disables
//                                      the throttle (unbounded, old behavior).
//
// Suppressed broadcasts are counted (exsiem_ai_insight_broadcasts_suppressed_
// total on /metrics). Only the WebSocket push is shed — persistence, offense
// evaluation, and everything downstream are untouched.

export function aiInsightBroadcastMaxPerMin(): number {
  const raw = process.env.AI_INSIGHT_BROADCAST_MAX_PER_MIN;
  if (raw === undefined || raw === "") return 120;
  const n = parseInt(raw, 10);
  return Number.isFinite(n) ? n : 120;
}

const broadcastLimiter = new ClusterRateLimiter("ai-insight-broadcast", WINDOW_MS);
let broadcastsSuppressed = 0;

/** Ask permission to push one ai_insight WebSocket message for `tenantId`. */
export function aiInsightBroadcastAllowed(tenantId: string | null | undefined, nowMs: number = Date.now()): boolean {
  const cap = aiInsightBroadcastMaxPerMin();
  if (cap <= 0) return true;
  if (broadcastLimiter.tryConsume(tenantId || "default", cap, nowMs)) return true;
  broadcastsSuppressed++;
  return false;
}

/** Metrics: ai_insight broadcasts shed since process start. */
export function getAiInsightBroadcastsSuppressed(): number {
  return broadcastsSuppressed;
}

/** Test hook: clear counters and limiter windows. */
export function _resetOffenseStormBreaker(): void {
  suppressedTotal = 0;
  suppressedBySource.clear();
  lastTripWarn.clear();
  limiter._reset();
  broadcastsSuppressed = 0;
  broadcastLimiter._reset();
}
