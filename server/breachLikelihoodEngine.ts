// INTEGRATION REQUIRED - Add to server/index.ts:
// import { startBreachLikelihoodScheduler, stopBreachLikelihoodScheduler } from "./breachLikelihoodEngine";
// startBreachLikelihoodScheduler();
//
// Add route registration in server/routes.ts:
// import { registerBreachLikelihoodRoutes } from "./breachLikelihoodEngine";
// registerBreachLikelihoodRoutes(app, isAuthenticated, enforceTenantIsolation, apiLimiter);

import { db } from "./db";
import { offenses, alerts, iocEntries, aiInsights, tenants } from "@shared/schema";
import { attackChains } from "./attackChainPredictor";
import { createChildLogger } from "./logger";
import { eq, gte, and, desc, count, sql } from "drizzle-orm";
import { wsManager } from "./websocket";
import type { Express } from "express";

const log = createChildLogger("breach-likelihood");

// ── Interfaces ────────────────────────────────────────────────────────────────

export interface RiskFactor {
  name: string;
  weight: number;       // 0.0–1.0 contribution to score
  value: number;        // actual measured value
  threshold: number;    // value at which this becomes concerning
  description: string;
}

/**
 * WHAT THESE NUMBERS ARE. `probability4h` is a weighted INDEX of ten indicators
 * (buildFeatureVector), 0.0–1.0. It has never been calibrated against breach
 * outcomes, so it is not a probability in the sense that "0.3" means three
 * breaches in ten; the field names predate that being said plainly, and are kept
 * because the API, the history table and the WebSocket event carry them.
 * `probability1h` and `probability24h` are not separate estimates: they are
 * 0.4× and 2.2× the 4-hour figure (capped at 1). The screen shows the one index
 * and says what it is (client/src/pages/soc-command-center.tsx).
 */
export interface BreachLikelihoodScore {
  tenantId: string;
  computedAt: string;
  probability1h: number;    // 0.4 × probability4h
  probability4h: number;    // the index, 0.0–1.0; 0 when no indicator is present
  probability24h: number;   // 2.2 × probability4h, capped at 1
  /** How many of the ten indicators are present at all (0–10). 0 means there is nothing to score. */
  signalsPresent: number;
  riskLevel: "critical" | "high" | "medium" | "low" | "minimal";
  confidenceScore: number;  // 0.0–1.0 — how much data we have to base this on
  drivingFactors: RiskFactor[];
  recommendations: string[];
  estimatedBreachWindow: string | null;
  trendDirection: "escalating" | "stable" | "declining";
  previousScore?: number;
}

// ── In-memory state ───────────────────────────────────────────────────────────

// Ring buffer: up to 288 entries per tenant (5-min intervals × 24h)
const HISTORY_LIMIT = 288;
const MAX_TENANT_ENTRIES = 5000; // cap latestScores to prevent unbounded growth
const scoreHistory = new Map<string, BreachLikelihoodScore[]>();
const latestScores  = new Map<string, BreachLikelihoodScore>();

// Periodic eviction: remove stale tenant entries older than 48h
setInterval(() => {
  const cutoff = Date.now() - 48 * 60 * 60 * 1000;
  for (const [tenantId, score] of latestScores) {
    if (new Date(score.computedAt).getTime() < cutoff) {
      latestScores.delete(tenantId);
      scoreHistory.delete(tenantId);
    }
  }
  // Hard cap if still too large
  if (latestScores.size > MAX_TENANT_ENTRIES) {
    const oldest = [...latestScores.entries()].sort((a, b) => new Date(a[1].computedAt).getTime() - new Date(b[1].computedAt).getTime());
    oldest.slice(0, latestScores.size - MAX_TENANT_ENTRIES).forEach(([k]) => { latestScores.delete(k); scoreHistory.delete(k); });
  }
}, 60 * 60 * 1000).unref();

let schedulerTimer: NodeJS.Timeout | null = null;
const SCHEDULER_INTERVAL_MS = 5 * 60 * 1000; // 5 minutes
// Guards the self-reschedule against a leader demotion landing mid-cycle (timer
// already fired → stop's clearTimeout is a no-op → the running cycle re-arms AFTER
// stop). Without it a demoted ex-leader keeps recomputing breach scores and pushing
// BREACH_LIKELIHOOD_UPDATE WS broadcasts to every tenant forever, racing the real
// leader with no self-heal. Mirrors fleetMonitor/ingestQueueDrain/stagingFlusher.
let schedulerStopped = false;

// ── Math helpers ──────────────────────────────────────────────────────────────

/** Logistic sigmoid — maps any real to (0, 1). */
function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x));
}

/** Clamp v to [lo, hi]. */
function clamp(v: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, v));
}

/** Normalise a raw count against a saturation ceiling. Returns 0.0–1.0. */
function normalise(value: number, saturationAt: number): number {
  return clamp(value / saturationAt, 0, 1);
}

// ── Feature extraction ────────────────────────────────────────────────────────

interface RawFeatures {
  criticalOffenseCount: number;
  chainKillChainScore: number;  // MAX(kill_chain_progress)/100 × count, normalised (progress is a 0-100 percent)
  chainCount: number;
  dwellTimeHours: number;
  lateralMovementTargets: number;
  iocMatchRate: number;         // normalised rate 0–1
  aiConfidenceAvg: number;      // 0–1
  escalationRate: number;       // 0–1
  defenseEvasionCount: number;
  dataStagingCount: number;
  c2Count: number;
  totalAlerts1h: number;        // for confidence calculation
  extractorErrors: number;      // # of feature queries that failed (DB issues)
}

async function extractFeatures(tenantId: string): Promise<RawFeatures> {
  // Count feature-query failures. Previously each extractor swallowed its error
  // and left the feature at 0, so a DB outage produced an all-zero vector and a
  // confident "minimal risk" — an "all clear" during an actual outage. We now
  // log each failure and feed the count into the confidence score.
  let extractorErrors = 0;
  const now          = Date.now();
  const ago1h        = new Date(now - 1  * 60 * 60 * 1000);
  const ago2h        = new Date(now - 2  * 60 * 60 * 1000);
  const ago4h        = new Date(now - 4  * 60 * 60 * 1000);
  const ago24h       = new Date(now - 24 * 60 * 60 * 1000);

  // ── 1. Active critical offenses ──────────────────────────────────────────
  let criticalOffenseCount = 0;
  try {
    const rows = await db
      .select({ cnt: count() })
      .from(offenses)
      .where(
        and(
          eq(offenses.tenantId, tenantId),
          eq(offenses.severity, "critical"),
          eq(offenses.status, "open"),
        ),
      );
    criticalOffenseCount = Number(rows[0]?.cnt ?? 0);
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  // ── 2 & 3. Active attack chains: kill-chain score + dwell time ───────────
  let chainKillChainScore = 0;
  let chainCount          = 0;
  let dwellTimeHours      = 0;
  try {
    // Bound the scan: the predictor creates one chain per sourceIp+hour group,
    // so an attacker emitting alerts from many unique IPs can inflate a tenant's
    // active-chain count without limit. Without .limit() this loads them all AND
    // Math.max(...spread) below would hit V8's ~100k arg cap → RangeError →
    // breach scoring throws for that tenant (suppressed risk analytics).
    const chains = await db
      .select({
        killChainProgress: attackChains.killChainProgress,
        firstObservedAt:   attackChains.firstObservedAt,
        targetAssets:      attackChains.targetAssets,
      })
      .from(attackChains)
      .where(
        and(
          eq(attackChains.tenantId, tenantId),
          eq(attackChains.status, "active"),
        ),
      )
      .limit(10_000);

    chainCount = chains.length;

    if (chainCount > 0) {
      // Single-pass max (not Math.max(...spread)) so a large chain set can't
      // blow the argument-count limit.
      let maxProgress = 0;
      for (const c of chains) {
        const p = c.killChainProgress ?? 0;
        if (p > maxProgress) maxProgress = p;
      }
      // Normalise to 0..1, multiplied by chain density. kill_chain_progress is
      // already a 0-100 PERCENTAGE (calculateKillChainProgress returns
      // round((maxTacticOrder/14)*100) — attackChainPredictor.ts:294), so divide
      // by 100, not 14. The old /14 treated the percent as a 0-14 tactic count and
      // over-scaled this feature ~7.14× (100/14), so a single chain at ≥70%
      // progress saturated it to 1.0 — chronic false-high breach probability, and
      // this is the heaviest feature.
      chainKillChainScore = normalise((maxProgress / 100) * chainCount, 5);

      // Dwell time: hours since earliest first_observed_at
      const earliest = chains.reduce(
        (min: Date | null, c: { firstObservedAt: Date | null }) => {
          const d = c.firstObservedAt ? new Date(c.firstObservedAt) : null;
          return !min || (d && d < min) ? d : min;
        },
        null as Date | null,
      );
      if (earliest) {
        dwellTimeHours = (now - earliest.getTime()) / (60 * 60 * 1000);
      }
    }
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  // ── 4. Lateral movement velocity: unique target assets in last 4h ────────
  let lateralMovementTargets = 0;
  try {
    const chains4h = await db
      .select({ targetAssets: attackChains.targetAssets })
      .from(attackChains)
      .where(
        and(
          eq(attackChains.tenantId, tenantId),
          eq(attackChains.status, "active"),
          gte(attackChains.lastActivityAt, ago4h),
        ),
      )
      .limit(10000);

    const uniqueTargets = new Set<string>();
    for (const chain of chains4h) {
      const assets = chain.targetAssets as string[] | null;
      if (Array.isArray(assets)) assets.forEach((a) => uniqueTargets.add(a));
    }
    lateralMovementTargets = uniqueTargets.size;
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  // ── 5. IOC match rate in last 1h ─────────────────────────────────────────
  // Proxy: count active IOC entries updated in last 1h vs total alerts last 1h.
  // A rising hit-rate signals active attacker infrastructure re-use.
  let iocMatchRate = 0;
  let totalAlerts1h = 0;
  try {
    const [iocRows, alertRows] = await Promise.all([
      db
        .select({ cnt: count() })
        .from(iocEntries)
        .where(
          and(
            eq(iocEntries.tenantId, tenantId),
            eq(iocEntries.isActive, true),
            gte(iocEntries.lastSeen, ago1h),
          ),
        ),
      db
        .select({ cnt: count() })
        .from(alerts)
        .where(
          and(
            eq(alerts.tenantId, tenantId),
            gte(alerts.createdAt, ago1h),
          ),
        ),
    ]);
    const iocHits = Number(iocRows[0]?.cnt ?? 0);
    totalAlerts1h  = Number(alertRows[0]?.cnt ?? 0);
    iocMatchRate   = totalAlerts1h > 0 ? clamp(iocHits / totalAlerts1h, 0, 1) : 0;
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  // ── 6. AI confidence avg on critical insights last 4h ────────────────────
  let aiConfidenceAvg = 0;
  try {
    const rows = await db
      .select({
        avgConf: sql<string>`AVG(CAST(${aiInsights.confidence} AS DOUBLE PRECISION))`,
      })
      .from(aiInsights)
      .where(
        and(
          eq(aiInsights.tenantId, tenantId),
          eq(aiInsights.severity, "critical"),
          gte(aiInsights.createdAt, ago4h),
        ),
      );
    const raw = parseFloat(rows[0]?.avgConf ?? "0");
    // aiInsights.confidence is a decimal 0–100 (per schema precision/scale)
    aiConfidenceAvg = clamp(isNaN(raw) ? 0 : raw / 100, 0, 1);
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  // ── 7. Escalation rate last 1h ───────────────────────────────────────────
  let escalationRate = 0;
  try {
    const [escalatedRows, allRows] = await Promise.all([
      db
        .select({ cnt: count() })
        .from(alerts)
        .where(
          and(
            eq(alerts.tenantId, tenantId),
            eq(alerts.status, "escalated"),
            gte(alerts.createdAt, ago1h),
          ),
        ),
      db
        .select({ cnt: count() })
        .from(alerts)
        .where(
          and(
            eq(alerts.tenantId, tenantId),
            gte(alerts.createdAt, ago1h),
          ),
        ),
    ]);
    const escalated = Number(escalatedRows[0]?.cnt ?? 0);
    const total     = Number(allRows[0]?.cnt ?? 0);
    escalationRate  = total > 0 ? clamp(escalated / total, 0, 1) : 0;
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  // ── 8. Defense evasion alerts last 2h ────────────────────────────────────
  // alerts.category enum doesn't include defense_evasion directly; use
  // sql ILIKE on title/description as a best-effort proxy.
  let defenseEvasionCount = 0;
  try {
    const rows = await db
      .select({ cnt: count() })
      .from(alerts)
      .where(
        and(
          eq(alerts.tenantId, tenantId),
          gte(alerts.createdAt, ago2h),
          sql`(${alerts.title} ILIKE '%evasion%' OR ${alerts.description} ILIKE '%evasion%' OR ${alerts.title} ILIKE '%defense%evasion%')`,
        ),
      );
    defenseEvasionCount = Number(rows[0]?.cnt ?? 0);
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  // ── 9. Data staging / exfil indicators last 2h ───────────────────────────
  let dataStagingCount = 0;
  try {
    const rows = await db
      .select({ cnt: count() })
      .from(alerts)
      .where(
        and(
          eq(alerts.tenantId, tenantId),
          gte(alerts.createdAt, ago2h),
          sql`(${alerts.category} = 'data_exfil' OR ${alerts.title} ILIKE '%collection%' OR ${alerts.title} ILIKE '%staging%' OR ${alerts.description} ILIKE '%exfiltrat%')`,
        ),
      );
    dataStagingCount = Number(rows[0]?.cnt ?? 0);
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  // ── 10. C2 communication indicators last 2h ──────────────────────────────
  let c2Count = 0;
  try {
    const rows = await db
      .select({ cnt: count() })
      .from(alerts)
      .where(
        and(
          eq(alerts.tenantId, tenantId),
          gte(alerts.createdAt, ago2h),
          sql`(${alerts.title} ILIKE '%c2%' OR ${alerts.title} ILIKE '%command%control%' OR ${alerts.description} ILIKE '%command%control%' OR ${alerts.description} ILIKE '% c2 %')`,
        ),
      );
    c2Count = Number(rows[0]?.cnt ?? 0);
  } catch (err) {
    extractorErrors++;
    log.warn(`breach feature extraction failed: ${(err as any)?.message ?? String(err)}`);
  }

  return {
    criticalOffenseCount,
    chainKillChainScore,
    chainCount,
    dwellTimeHours,
    lateralMovementTargets,
    iocMatchRate,
    aiConfidenceAvg,
    escalationRate,
    defenseEvasionCount,
    dataStagingCount,
    c2Count,
    totalAlerts1h,
    extractorErrors,
  };
}

// ── Scoring model ─────────────────────────────────────────────────────────────

interface WeightedFeature {
  name: string;
  maxWeight: number;
  rawValue: number;
  normValue: number;    // 0–1
  saturation: number;   // value at which normValue = 1
  description: string;
}

/**
 * THE WEIGHTS (chosen 2026-11-18; the owner asked for the best available until
 * there are outcomes to calibrate against). They are still a judgment, not a
 * fit — no weight here was learned from a breach. The rule behind them:
 *
 *   an indicator counts for more the closer it is to an attacker actually
 *   getting what they came for, and the more directly it was OBSERVED rather
 *   than derived from other numbers.
 *
 * So what the attacker is seen doing late in an intrusion — command and
 * control, data staging, lateral movement — and the correlated evidence that
 * ties steps together (attack chains, critical offenses) carry the index.
 * Ratios computed from alert volume (IOC match rate, escalation rate) and the
 * model's own confidence carry little: on a quiet tenant one alert that matched
 * an indicator and was escalated makes both ratios 100 %.
 *
 * What was wrong with the first set: C2 was 0.02 and data staging 0.03, the two
 * lowest, while escalation rate and AI confidence were 0.07 and 0.08. With C2,
 * data staging AND defense evasion all saturated and nothing else present the
 * index read 4 — "minimal" — and one escalated IOC alert on a quiet tenant read
 * 26, "low", higher than a host visibly talking to its controller.
 *
 * `maxWeight` values sum to 1. The share each indicator really has is
 * maxWeight × its freshness multiplier (BREACH_DECAY_MAP) ÷ the ceiling:
 *   attack chains 16 %, critical offenses 15 %, C2 12 %, data staging 12 %,
 *   lateral movement 12 %, IOC match rate 9 %, defense evasion 7 %,
 *   escalation rate 7 %, dwell time 6 %, AI confidence 4 %.
 * tests/breach-weights-follow-the-evidence.test.ts recomputes those and holds
 * the two cases above.
 */
function buildFeatureVector(f: RawFeatures): WeightedFeature[] {
  return [
    {
      name:        "Active critical offenses",
      maxWeight:   0.13,
      rawValue:    f.criticalOffenseCount,
      normValue:   normalise(f.criticalOffenseCount, 5),
      saturation:  5,
      description: "Open offenses with critical severity",
    },
    {
      name:        "Active attack chains (kill chain progress)",
      maxWeight:   0.30,
      rawValue:    f.chainKillChainScore,
      normValue:   clamp(f.chainKillChainScore, 0, 1),
      saturation:  1,
      description: "MAX(kill_chain_progress)/100 × active chain count, capped at 5 chains",
    },
    {
      name:        "Attacker dwell time",
      maxWeight:   0.11,
      rawValue:    f.dwellTimeHours,
      normValue:   normalise(f.dwellTimeHours, 48),
      saturation:  48,
      description: "Hours since first observed activity in active chain",
    },
    {
      name:        "Lateral movement velocity",
      maxWeight:   0.10,
      rawValue:    f.lateralMovementTargets,
      normValue:   normalise(f.lateralMovementTargets, 10),
      saturation:  10,
      description: "Unique target assets across active chains in last 4h",
    },
    {
      name:        "IOC match rate (last 1h)",
      maxWeight:   0.04,
      rawValue:    f.iocMatchRate,
      normValue:   clamp(f.iocMatchRate, 0, 1),
      saturation:  1,
      description: "Active IOC hits vs total alert volume in last 1h",
    },
    {
      name:        "AI confidence on critical insights",
      maxWeight:   0.03,
      rawValue:    f.aiConfidenceAvg,
      normValue:   clamp(f.aiConfidenceAvg, 0, 1),
      saturation:  1,
      description: "AVG confidence of critical AI insights in last 4h",
    },
    {
      name:        "Escalation rate (last 1h)",
      maxWeight:   0.03,
      rawValue:    f.escalationRate,
      normValue:   clamp(f.escalationRate, 0, 1),
      saturation:  1,
      description: "Alerts escalated to offenses / total alerts last 1h",
    },
    {
      name:        "Defense evasion detected",
      maxWeight:   0.06,
      rawValue:    f.defenseEvasionCount,
      normValue:   normalise(f.defenseEvasionCount, 5),
      saturation:  5,
      description: "Alerts indicating defense evasion tactics in last 2h",
    },
    {
      name:        "Data staging indicators",
      maxWeight:   0.10,
      rawValue:    f.dataStagingCount,
      normValue:   normalise(f.dataStagingCount, 5),
      saturation:  5,
      description: "Alerts indicating collection or data exfiltration staging in last 2h",
    },
    {
      name:        "C2 communication detected",
      maxWeight:   0.10,
      rawValue:    f.c2Count,
      normValue:   normalise(f.c2Count, 3),
      saturation:  3,
      description: "Alerts suggesting command-and-control activity in last 2h",
    },
  ];
}

// Time-decay buckets, shared by the score computation (applyTimeDecay) AND the
// driving-factors breakdown (buildDrivingFactors) so the two can never drift: a
// factor's displayed "contribution" must be the SAME quantity that actually moved
// the probability.
//   • "fresh" signals (last 1h): IOC match rate, escalation rate → ×3
//   • "mid"   signals (1–4h):    critical offenses, AI confidence → ×1.5
//   • "older" signals (4–24h):   dwell time, kill-chain score → ×0.7
const BREACH_DECAY_MAP: Record<string, number> = {
  "IOC match rate (last 1h)":            3.0,
  "Escalation rate (last 1h)":           3.0,
  "Active critical offenses":            1.5,
  "AI confidence on critical insights":  1.5,
  "Defense evasion detected":            1.5,
  "C2 communication detected":           1.5,
  "Data staging indicators":             1.5,
  "Lateral movement velocity":           1.5,
  "Active attack chains (kill chain progress)": 0.7,
  "Attacker dwell time":                 0.7,
};
const breachDecay = (name: string): number => BREACH_DECAY_MAP[name] ?? 1.0;

function applyTimeDecay(features: WeightedFeature[], f: RawFeatures): number {
  // The feature vector represents blended measurements already anchored to
  // recent time windows; the decay buckets above re-weight them by freshness.

  let rawScore = 0;
  for (const feat of features) {
    rawScore += feat.maxWeight * feat.normValue * breachDecay(feat.name);
  }

  // Normalise back: sum of (maxWeight × decay) is the theoretical ceiling.
  // Compute it dynamically so the scale is always correct.
  let ceiling = 0;
  for (const feat of features) {
    ceiling += feat.maxWeight * breachDecay(feat.name);
  }

  return ceiling > 0 ? rawScore / ceiling : 0;
}

/** Each indicator's declared weight, freshness multiplier and real share of the index — for the gate. */
export function _breachWeightsForTest(): { name: string; maxWeight: number; decay: number; share: number }[] {
  const feats = buildFeatureVector(ZERO_FEATURES);
  const ceiling = feats.reduce((a, x) => a + x.maxWeight * breachDecay(x.name), 0);
  return feats.map((x) => ({ name: x.name, maxWeight: x.maxWeight, decay: breachDecay(x.name), share: (x.maxWeight * breachDecay(x.name)) / ceiling }));
}

/** The scores for a set of features — exported for the test that pins "no indicator scores zero". */
export function _breachScoresForTest(f: Partial<RawFeatures>): { probability1h: number; probability4h: number; probability24h: number; signalsPresent: number } {
  const full = { ...ZERO_FEATURES, ...f };
  return { ...computeScores(full), signalsPresent: countSignals(full) };
}
const ZERO_FEATURES: RawFeatures = {
  criticalOffenseCount: 0, chainKillChainScore: 0, chainCount: 0, dwellTimeHours: 0, lateralMovementTargets: 0,
  iocMatchRate: 0, aiConfidenceAvg: 0, escalationRate: 0, defenseEvasionCount: 0, dataStagingCount: 0, c2Count: 0,
  totalAlerts1h: 0, extractorErrors: 0,
};
/** How many of the ten indicators are present at all. */
function countSignals(f: RawFeatures): number {
  return buildFeatureVector(f).filter((feat) => feat.normValue > 0).length;
}

function computeScores(f: RawFeatures): {
  probability1h: number;
  probability4h: number;
  probability24h: number;
} {
  const features = buildFeatureVector(f);
  const normalisedRaw = applyTimeDecay(features, f);

  // Cascade multiplier: prolonged dwell + wide lateral movement
  const cascadeMultiplier =
    f.dwellTimeHours > 4 && f.lateralMovementTargets > 3 ? 1.4 : 1.0;

  const scaledRaw = normalisedRaw * cascadeMultiplier;

  // An S-curve over the weighted indicators, anchored at both ends: no
  // indicator → 0, half saturated → 0.5, fully saturated → 1.
  //
  // It used to be the bare sigmoid(6x − 3), whose value at x = 0 is 4.7% — so
  // with NOT ONE indicator present the 4-hour figure was 4.7% and the 24-hour
  // figure (2.2×) 10.4%. An install with no logs, no alerts and no offenses
  // showed "Breach Risk 24h: 10%" on the SOC command center. That floor was the
  // curve's offset, not a finding. Subtracting it and rescaling keeps the shape
  // and the midpoint and makes "nothing observed" read as nothing.
  const lo = sigmoid(-3), hi = sigmoid(3);
  const probability4h  = clamp((sigmoid(clamp(scaledRaw, 0, 1) * 6 - 3) - lo) / (hi - lo), 0, 1);
  const probability1h  = clamp(probability4h * 0.4, 0, 1);
  const probability24h = clamp(probability4h * 2.2, 0, 1);

  return { probability1h, probability4h, probability24h };
}

function deriveRiskLevel(
  p4h: number,
): BreachLikelihoodScore["riskLevel"] {
  if (p4h >= 0.80) return "critical";
  if (p4h >= 0.60) return "high";
  if (p4h >= 0.35) return "medium";
  if (p4h >= 0.15) return "low";
  return "minimal";
}

export function estimateBreachWindow(
  p1h: number,
  p4h: number,
): string | null {
  // Derive the window from p4h — the model's actual sigmoid output. The previous
  // logic gated the two most-urgent windows on p1h, but p1h is a fixed 0.4×
  // down-scaling of p4h (see computeScores) that maxes out near 0.40, so the old
  // "p1h >= 0.6 → within 1 hour" branch could NEVER fire — the single most urgent
  // window was dead code, and a near-certain imminent breach was reported only as
  // "within 2 hours". Basing all tiers on p4h keeps them reachable and monotonic
  // (higher p4h ⇒ more imminent). p1h is retained for signature stability.
  void p1h;
  if (p4h >= 0.90) return "within 1 hour";
  if (p4h >= 0.75) return "within 2 hours";
  if (p4h >= 0.60) return "within 4 hours";
  if (p4h >= 0.35) return "within 6 hours";
  return null;
}

function computeConfidenceScore(f: RawFeatures): number {
  // If feature extraction hit DB errors, the vector is incomplete — a low/zero
  // risk reading is not trustworthy, so cap confidence so consumers don't read
  // it as a reliable "all clear". (riskLevel itself is data-driven; confidence
  // is the signal that the data was degraded.)
  if (f.extractorErrors > 0) return clamp(0.2 - f.extractorErrors * 0.05, 0, 0.2);

  // Confidence rises with the volume of observed signals.
  let dataPoints = 0;
  if (f.criticalOffenseCount > 0) dataPoints += 2;
  if (f.chainCount > 0)           dataPoints += 3;
  if (f.totalAlerts1h > 0)        dataPoints += 2;
  if (f.aiConfidenceAvg > 0)      dataPoints += 2;
  if (f.iocMatchRate > 0)         dataPoints += 1;
  // max 10 → normalise to 0–1
  return clamp(dataPoints / 10, 0, 1);
}

function buildDrivingFactors(f: RawFeatures): RiskFactor[] {
  const features = buildFeatureVector(f);
  // A factor's contribution MUST be the same quantity that moved the score:
  // applyTimeDecay computes Σ(maxWeight × normValue × decay) / ceiling, so each
  // factor's fractional contribution is (maxWeight × normValue × decay) / ceiling
  // — the SAME decay and the SAME ceiling. Omitting the decay (as this did) ranked
  // factors by a pre-decay product: it under-ranked the ×3 fresh IOC/escalation
  // signals against the ×0.7 dwell-time signal, so the panel could name dwell time
  // the #1 breach driver and drop escalation off the top-3 entirely — inverting the
  // remediation guidance — while every displayed `weight × 100`% was a number the
  // model never used. Normalising by the ceiling makes weight a true 0–1 fraction
  // whose values sum to the pre-sigmoid score.
  let ceiling = 0;
  for (const feat of features) ceiling += feat.maxWeight * breachDecay(feat.name);
  const factors: RiskFactor[] = features.map((feat) => ({
    name:        feat.name,
    weight:      ceiling > 0 ? (feat.maxWeight * feat.normValue * breachDecay(feat.name)) / ceiling : 0,
    value:       feat.rawValue,
    threshold:   feat.saturation * 0.4,   // 40% of saturation is the concern threshold
    description: feat.description,
  }));
  // Sort by real (decayed, normalised) contribution descending
  return factors.sort((a, b) => b.weight - a.weight);
}

function buildRecommendations(
  f: RawFeatures,
  riskLevel: BreachLikelihoodScore["riskLevel"],
): string[] {
  const recs: string[] = [];

  if (f.criticalOffenseCount > 0)
    recs.push(`Immediately investigate ${f.criticalOffenseCount} open critical offense(s) and assign senior analyst.`);

  if (f.chainCount > 0 && f.dwellTimeHours > 4)
    recs.push("Threat actor has been active >4 hours — initiate containment and isolate affected hosts.");

  if (f.lateralMovementTargets > 3)
    recs.push(`Lateral movement detected across ${f.lateralMovementTargets} targets — enforce network micro-segmentation immediately.`);

  if (f.c2Count > 0)
    recs.push("Block suspected C2 infrastructure at perimeter firewall and DNS sinkholes.");

  if (f.defenseEvasionCount > 0)
    recs.push("Defense evasion techniques active — verify EDR/AV integrity and check for living-off-the-land binaries.");

  if (f.dataStagingCount > 0)
    recs.push("Data staging or exfiltration indicators present — audit DLP controls and egress traffic immediately.");

  if (f.iocMatchRate > 0.5)
    recs.push("High IOC hit rate — update threat intel feeds and re-scan all endpoints for matches.");

  if (recs.length === 0) {
    if (riskLevel === "low" || riskLevel === "minimal")
      recs.push("No immediate action required — maintain standard monitoring cadence.");
    else
      recs.push("Increase monitoring frequency and review recent alert triage decisions.");
  }

  return recs.slice(0, 5); // cap at 5 actionable recommendations
}

function deriveTrend(
  current4h: number,
  previous?: number,
): BreachLikelihoodScore["trendDirection"] {
  if (previous === undefined) return "stable";
  const delta = current4h - previous;
  if (delta >  0.05) return "escalating";
  if (delta < -0.05) return "declining";
  return "stable";
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Compute a fresh breach likelihood score for the given tenant and cache it.
 */
export async function computeBreachLikelihood(
  tenantId: string,
): Promise<BreachLikelihoodScore> {
  const features = await extractFeatures(tenantId);
  const { probability1h, probability4h, probability24h } = computeScores(features);
  const riskLevel       = deriveRiskLevel(probability4h);
  const confidenceScore = computeConfidenceScore(features);
  const drivingFactors  = buildDrivingFactors(features);
  const recommendations = buildRecommendations(features, riskLevel);
  const breachWindow    = estimateBreachWindow(probability1h, probability4h);

  const previous = latestScores.get(tenantId);
  const trend    = deriveTrend(probability4h, previous?.probability4h);

  const score: BreachLikelihoodScore = {
    tenantId,
    computedAt:            new Date().toISOString(),
    probability1h:         Math.round(probability1h  * 1000) / 1000,
    probability4h:         Math.round(probability4h  * 1000) / 1000,
    probability24h:        Math.round(probability24h * 1000) / 1000,
    signalsPresent:        countSignals(features),
    riskLevel,
    confidenceScore:       Math.round(confidenceScore * 100) / 100,
    drivingFactors,
    recommendations,
    estimatedBreachWindow: breachWindow,
    trendDirection:        trend,
    previousScore:         previous?.probability4h,
  };

  // In-memory cache: a fast path for getLatestScore on THIS worker only.
  latestScores.set(tenantId, score);

  // Ring-buffer history, likewise per-worker. Kept because it makes the common
  // read cheap, but it is no longer the system of record — see persistScore.
  const history = scoreHistory.get(tenantId) ?? [];
  history.push(score);
  if (history.length > HISTORY_LIMIT) history.shift();
  scoreHistory.set(tenantId, history);

  // Durable: the trend endpoint reads this, not the Map above.
  await persistScore(tenantId, score).catch((e: any) =>
    log.warn("[breach-likelihood] Could not persist score", { error: e?.message ?? String(e) }));

  log.info("[breach-likelihood] Score computed", {
    tenantId,
    probability4h: score.probability4h,
    riskLevel,
    trend,
  });

  return score;
}

// ── Durable score history ────────────────────────────────────────────────────
//
// `scoreHistory` above is a module-level Map, and the scheduler that fills it
// runs under onBecomeLeader — so it existed on exactly ONE worker of ONE node.
// GET /api/breach-likelihood/history read that Map directly with no fallback,
// so it answered `{count: 0, entries: []}` for every request the load balancer
// sent anywhere else: roughly 7 of 8 on a default box, and all of them on any
// non-leader node. The 24-hour trend chart was empty or fragmentary depending on
// which worker happened to answer, and changed between page loads.
//
// Nothing persisted it either, so even on the leader a restart erased the whole
// window — which for a "last 24 hours" trend means it is wrong for 24 hours
// after every deploy.
//
// Table created lazily under an advisory lock (the pattern used by
// backup_records / attack_chains / investigation_reports).
const HISTORY_RETENTION_HOURS = 48;

let _scoreTableReady = false;
let _scoreTableInit: Promise<void> | null = null;

export async function ensureBreachScoreTable(): Promise<void> {
  if (_scoreTableReady) return;
  if (!_scoreTableInit) {
    _scoreTableInit = db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:breach_likelihood_scores'))`);
      await tx.execute(sql`
        CREATE TABLE IF NOT EXISTS breach_likelihood_scores (
          id BIGSERIAL PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          computed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          score JSONB NOT NULL
        )
      `);
      await tx.execute(sql`CREATE INDEX IF NOT EXISTS idx_breach_scores_tenant_time ON breach_likelihood_scores (tenant_id, computed_at DESC)`);
    }).then(() => { _scoreTableReady = true; })
      .catch((e: any) => { _scoreTableInit = null; throw e; });
  }
  await _scoreTableInit;
}

async function persistScore(tenantId: string, score: BreachLikelihoodScore): Promise<void> {
  await ensureBreachScoreTable();
  await db.execute(sql`
    INSERT INTO breach_likelihood_scores (tenant_id, computed_at, score)
    VALUES (${tenantId}, ${new Date(score.computedAt)}, ${JSON.stringify(score)}::jsonb)
  `);
  // Age-based retention: the endpoint serves a 24h window, so keep a little more
  // and drop the rest rather than growing without bound.
  await db.execute(sql`
    DELETE FROM breach_likelihood_scores
    WHERE tenant_id = ${tenantId} AND computed_at < now() - (${HISTORY_RETENTION_HOURS} || ' hours')::interval
  `);
}

/**
 * The tenant's score history over the last `hours`, newest last — read from the
 * DB so it is the same on every worker and survives a restart.
 */
export async function getScoreHistory(
  tenantId: string,
  hours = 24,
): Promise<BreachLikelihoodScore[]> {
  await ensureBreachScoreTable();
  const cutoff = new Date(Date.now() - hours * 3600_000);
  const r: any = await db.execute(sql`
    SELECT score FROM breach_likelihood_scores
    WHERE tenant_id = ${tenantId} AND computed_at >= ${cutoff}
    ORDER BY computed_at ASC
    LIMIT ${HISTORY_LIMIT}
  `);
  return (r.rows ?? r).map((x: any) => x.score as BreachLikelihoodScore);
}

/**
 * Return the cached score if it is <5 minutes old; otherwise recompute.
 */
export async function getLatestScore(
  tenantId: string,
): Promise<BreachLikelihoodScore | null> {
  const FRESH_MS = 5 * 60 * 1000;
  const cached = latestScores.get(tenantId);
  if (cached) {
    const ageMs = Date.now() - new Date(cached.computedAt).getTime();
    if (ageMs < FRESH_MS) return cached;
  }
  // latestScores is per-worker: the scheduler fills it on the leader only, so
  // on every other worker the map entry is absent/stale and each of them
  // independently re-ran the full ~10-query feature pipeline. The scheduler
  // already persists every score (persistScore) — read the newest persisted
  // row first and only recompute when THAT is also >5 min old.
  try {
    await ensureBreachScoreTable();
    const r: any = await db.execute(sql`
      SELECT score FROM breach_likelihood_scores
      WHERE tenant_id = ${tenantId}
      ORDER BY computed_at DESC
      LIMIT 1
    `);
    const row = (r.rows ?? r)[0];
    if (row) {
      const persisted = row.score as BreachLikelihoodScore;
      const ageMs = Date.now() - new Date(persisted.computedAt).getTime();
      if (ageMs < FRESH_MS) {
        // Refresh this worker's fast path so the next poll within the window
        // doesn't even hit the DB.
        latestScores.set(tenantId, persisted);
        return persisted;
      }
    }
  } catch (e: any) {
    log.warn("[breach-likelihood] Could not read persisted score, recomputing", {
      error: e?.message ?? String(e),
    });
  }
  return computeBreachLikelihood(tenantId);
}

// ── Scheduler ─────────────────────────────────────────────────────────────────

export function startBreachLikelihoodScheduler(): void {
  if (schedulerTimer) return; // already running
  schedulerStopped = false;

  async function cycle(): Promise<void> {
    try {
      // Paginate over ALL tenants (a single .limit(200) silently skipped breach
      // scoring for every tenant beyond the cap → their risk stayed uncomputed).
      // Within each page, tenants are processed in slices of CONCURRENCY — a full
      // page of 200 run via one Promise.allSettled fired ~2400 queries in a single
      // burst every 5 min (computeBreachLikelihood is ~a dozen queries per tenant),
      // saturating the shared pool and starving foreground requests.
      const PAGE = 200;
      const CONCURRENCY = 8;
      for (let offset = 0; ; offset += PAGE) {
        const page = await db
          .select({ id: tenants.id })
          .from(tenants)
          .orderBy(tenants.id)
          .limit(PAGE)
          .offset(offset);
        if (page.length === 0) break;

        for (let i = 0; i < page.length; i += CONCURRENCY) {
          await Promise.allSettled(
            page.slice(i, i + CONCURRENCY).map(async (t: { id: string }) => {
              try {
                const score = await computeBreachLikelihood(t.id);
                wsManager.broadcastToTenant(t.id, "BREACH_LIKELIHOOD_UPDATE", score);
              } catch (err) {
                log.warn("[breach-likelihood] Failed for tenant", {
                  tenantId: t.id,
                  error: (err as Error)?.message,
                });
              }
            }),
          );
        }
        if (page.length < PAGE) break;
      }
    } catch (err) {
      const _e = err as any;
      const _c = _e?.cause?.message ?? '';
      log.error(`[breach-likelihood] Scheduler cycle error: ${_e?.message ?? String(err)}${_c ? ` | cause: ${_c}` : ''}`, { stack: _e?.stack });
    }

    // Don't re-arm if stop() ran mid-cycle (timer already fired → clearTimeout was a
    // no-op) — else a demoted ex-leader keeps scoring + broadcasting forever.
    if (schedulerStopped) return;
    schedulerTimer = setTimeout(cycle, SCHEDULER_INTERVAL_MS).unref();
  }

  // Delay first run by 15 s to let the rest of the server finish booting.
  schedulerTimer = setTimeout(cycle, 15_000).unref();
  log.info("[breach-likelihood] Scheduler started (5-minute cycle)");
}

export function stopBreachLikelihoodScheduler(): void {
  schedulerStopped = true;
  if (schedulerTimer) {
    clearTimeout(schedulerTimer);
    schedulerTimer = null;
    log.info("[breach-likelihood] Scheduler stopped");
  }
}

// ── Express routes ────────────────────────────────────────────────────────────

export function registerBreachLikelihoodRoutes(
  app: Express,
  isAuthenticated: (...a: any[]) => any,
  enforceTenantIsolation: (...a: any[]) => any,
  apiLimiter: (...a: any[]) => any,
): void {
  /**
   * GET /api/breach-likelihood
   * Returns the current score (cached if <5 min, otherwise recomputed).
   */
  app.get(
    "/api/breach-likelihood",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    async (req: any, res: any) => {
      try {
        const tenantId: string = (req as any).tenantId;
        if (!tenantId) return res.status(400).json({ error: "Tenant context missing" });

        const score = await getLatestScore(tenantId);
        if (!score) return res.status(404).json({ error: "No score available" });

        res.json(score);
      } catch (err) {
        log.error("[breach-likelihood] GET /api/breach-likelihood error", {
          error: (err as Error)?.message,
        });
        res.status(500).json({ error: "Failed to retrieve breach likelihood score" });
      }
    },
  );

  /**
   * GET /api/breach-likelihood/history
   * Returns up to 288 historical score entries for the tenant (last 24h).
   */
  app.get(
    "/api/breach-likelihood/history",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    async (req: any, res: any) => {
      try {
        const tenantId: string = (req as any).tenantId;
        if (!tenantId) return res.status(400).json({ error: "Tenant context missing" });

        // From the DB, not the process-local Map: the scheduler that fills that
        // Map runs on the leader only, so reading it here returned an empty
        // trend on every other worker.
        const history = await getScoreHistory(tenantId);
        res.json({
          tenantId,
          count: history.length,
          entries: history,
        });
      } catch (err) {
        log.error("[breach-likelihood] GET /api/breach-likelihood/history error", {
          error: (err as Error)?.message,
        });
        res.status(500).json({ error: "Failed to retrieve history" });
      }
    },
  );

  /**
   * POST /api/breach-likelihood/compute
   * Force a fresh computation immediately, bypassing the cache.
   */
  app.post(
    "/api/breach-likelihood/compute",
    apiLimiter,
    isAuthenticated,
    enforceTenantIsolation,
    async (req: any, res: any) => {
      try {
        const tenantId: string = (req as any).tenantId;
        if (!tenantId) return res.status(400).json({ error: "Tenant context missing" });

        const score = await computeBreachLikelihood(tenantId);
        wsManager.broadcastToTenant(tenantId, "BREACH_LIKELIHOOD_UPDATE", score);
        res.json(score);
      } catch (err) {
        log.error("[breach-likelihood] POST /api/breach-likelihood/compute error", {
          error: (err as Error)?.message,
        });
        res.status(500).json({ error: "Failed to compute breach likelihood score" });
      }
    },
  );

  log.info("[breach-likelihood] Routes registered");
}
