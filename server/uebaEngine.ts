/**
 * ExSIEM BLADE — Behavioral Learning & Anomaly Detection Engine v2.0.0
 *
 * Learns what normal looks like across users, endpoints, and networks.
 * Compares real-time activity against those baselines.
 * Raises MITRE ATT&CK-aligned detections when behavior deviates.
 *
 * HOW IT WORKS:
 *   1. PROFILING: Builds statistical baselines for users, endpoints, and networks
 *      - Sliding 14-day window, updated every cycle
 *      - Tracks: login hours, locations, devices, connection patterns,
 *        data volumes, authentication rates, process execution, DNS patterns
 *
 *   2. DETECTION: 22 detectors organized by MITRE ATT&CK tactic
 *      - Each detector maintains its own baseline dimensions
 *      - Uses z-score deviation from baseline to determine anomaly severity
 *      - Minimum 2 weeks of data before raising anomalies (configurable)
 *
 *   3. ALERTING: Anomalies written to ueba_anomalies table
 *      - Each anomaly maps to MITRE tactic + technique
 *      - Risk score contribution flows into user/endpoint risk profiles
 *      - WebSocket push for real-time SOC notification
 *
 * MITRE ATT&CK TACTICS COVERED:
 *   - Execution (T1059, T1053)
 *   - Persistence (T1053, T1543, T1547)
 *   - Discovery (T1046, T1018, T1135)
 *   - Lateral Movement (T1021, T1076, T1028)
 *   - Command & Control (T1071, T1568, T1573)
 *   - Exfiltration (T1048, T1041, T1567)
 *   - Credential Access (T1110, T1003, T1558)
 *   - Defense Evasion (T1070, T1562, T1036)
 *
 * DATA REQUIREMENTS:
 *   - Minimum 100 log entries per entity before baselines activate
 *   - Minimum 14 days stored data for full profiling
 *   - More data sources = more detector coverage
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { createHash } from "crypto";
import { db } from "./db";
import {
  uebaUserProfiles, uebaAnomalies, uebaRiskRules, securityLogs, tenants, alerts, offenses,
} from "@shared/schema";
import { eq, and, desc, sql, gte, count, inArray } from "drizzle-orm";
import { triageAnomaly } from "./bladeAI";
import { enqueueNarrativeGeneration } from "./incidentNarrativeEngine";
import { autoCreateCaseForOffense } from "./caseRoutes";
import { recordOffenseLogMappings } from "./offenseEvidence";
import { wsManager } from "./websocket";
import { createChildLogger } from "./logger";
import { isPrivateOrReservedIp } from "./ipScope";
import { probe, takeCapped } from "./sweepCoverage";

/** Tenants analysed per UEBA cycle; beyond this the sweep-coverage gap is reported. */
const UEBA_MAX_TENANTS_PER_CYCLE = 300;
import { offenseCreationAllowed } from "./offenseStormBreaker";
import { bladeOffenseGate, bladeWarmupDays, bladeOffenseMaxPerCycle } from "./lib/bladeNoise";
import { invalidateOffenseListCache } from "./cacheService";
import { LOG_CATEGORY, sameLogCategory } from "@shared/logCategory";
import { shellCallOf, assessPace, describePace, ESTABLISHED_DAYS, type ShellCall } from "./agentPace";
import { summariseTempoHistory, assessTempo, describeTempo, type TempoHistory } from "./identityTempo";

const log = createChildLogger("blade");

// BLADE anomalies carry a MITRE tactic NAME ("Discovery", "Exfiltration", …),
// never the alert-category enum tokens. The old `["reconnaissance","data_exfil"]
// .includes(anomaly.mitreTactic)` check was therefore ALWAYS false, so every
// BLADE alert was categorized "intrusion" and every offense "anomalous_behavior"
// regardless of tactic. Map the two tactics that have a dedicated alert category
// (shared/schema.ts alerts.category enum); other tactics use the caller fallback.
const BLADE_TACTIC_TO_CATEGORY: Record<string, string> = {
  "Discovery": "reconnaissance",
  "Exfiltration": "data_exfil",
};

// ── BLADE offense noise control ──────────────────────────────────────────────
// A fresh estate put 1,484 open BLADE offenses (and their auto-created cases)
// into the queue in nine hours: on thin baselines EVERYTHING deviates, titles
// carry the entity id so the exact-title stitch rightly can't collapse
// distinct entities, and each high/critical offense drags a case with it. No
// analyst triages behavioral anomalies at that rate — past a point they stop
// being signal. Two valves, both leaving ALERTS untouched (every anomaly is
// still recorded, visible, and stitchable — only offense/case minting is
// shaped):
//
//   BLADE_BASELINE_WARMUP_DAYS  (default 7; 0 disables) — while the tenant's
//     log estate is younger than this, only CRITICAL anomalies mint offenses;
//     high-severity ones stay alerts. Baselines built on days of data flag
//     everything; a week in, deviation starts meaning something.
//   BLADE_OFFENSE_MAX_PER_CYCLE (default 10; 0 disables) — at most this many
//     NEW BLADE offenses per tenant per 5-minute sweep, highest severities
//     first by arrival. 10/cycle is still 120/hour — beyond any triage pace.
//
// Suppressions are counted (exsiem_blade_offenses_suppressed_total) and
// logged once per tenant per cycle window, not per anomaly.

// The pure decision half (env parsing + the gate itself) lives in
// server/lib/bladeNoise.ts, dependency-free, so the gate is unit-testable
// without a database. This module owns the counters, the estate-age probe,
// and the wiring into createBladeOffense.

// Estate age (earliest stored log), cached 10 min per tenant — one indexed
// ORDER BY timestamp LIMIT 1 probe, not per-anomaly load.
const _estateAgeCache = new Map<string, { days: number | null; at: number }>();
async function estateAgeDaysFor(tenantId: string): Promise<number | null> {
  const hit = _estateAgeCache.get(tenantId);
  const now = Date.now();
  if (hit && now - hit.at < 10 * 60 * 1000) return hit.days;
  let days: number | null = null;
  try {
    const r: any = await db.execute(sql`
      SELECT timestamp FROM security_logs WHERE tenant_id = ${tenantId}
      ORDER BY timestamp ASC LIMIT 1`);
    const first = (r.rows ?? [])[0]?.timestamp;
    if (first) days = (now - new Date(first).getTime()) / 86_400_000;
  } catch { /* unknown age never suppresses */ }
  _estateAgeCache.set(tenantId, { days, at: now });
  return days;
}

// Per-tenant created-this-cycle counters, windowed on the sweep interval.
let _bladeWindowStart = 0;
const _bladeCreated = new Map<string, number>();
const _bladeSuppressedLogged = new Set<string>();
let _bladeSuppressedTotal = 0;
function bladeCycleWindow(nowMs: number): void {
  if (nowMs - _bladeWindowStart >= 5 * 60 * 1000) {
    _bladeWindowStart = nowMs;
    _bladeCreated.clear();
    _bladeSuppressedLogged.clear();
  }
}

/** Metrics: BLADE offense creations suppressed by the noise valves. */
export function getBladeOffensesSuppressed(): number {
  return _bladeSuppressedTotal;
}

/** Test hook. */
export function _resetBladeNoiseControl(): void {
  _bladeWindowStart = 0;
  _bladeCreated.clear();
  _bladeSuppressedLogged.clear();
  _bladeSuppressedTotal = 0;
  _estateAgeCache.clear();
}

/**
 * Create an offense from a high/critical BLADE anomaly so the UEBA engine — like
 * the correlation rules — produces offenses, not just alerts. Deduped against an
 * open BLADE offense for the same entity+detector in the last 24h, enriched with
 * the AI triage verdict, and queued for an AI incident narrative.
 */
export async function createBladeOffense(anomaly: any, triage: any | null, tenantId: string, alertId?: string): Promise<void> {
  try {
    const title = `BLADE: ${String(anomaly.detectorName).replace(/_/g, " ")} — ${anomaly.entityId}`;
    const relatedLogIds: string[] = Array.isArray(anomaly.relatedLogIds)
      ? [...new Set((anomaly.relatedLogIds as any[]).filter(Boolean) as string[])].slice(0, 200)
      : [];

    // F-002: link the ALREADY-INSERTED BLADE alert to whichever offense we settle on,
    // so the alert-stitching engine (which only offenses UNLINKED alerts) can't spawn a
    // SECOND, parallel BLADE offense for the same anomaly. Only claim an unlinked alert.
    const linkAlert = async (offenseId: string) => {
      if (!alertId) return;
      await db.execute(sql`UPDATE alerts SET offense_id = ${offenseId} WHERE id = ${alertId} AND offense_id IS NULL`).catch(() => {});
    };
    // F-003: map this anomaly's evidence logs (ON CONFLICT DO NOTHING) and let
    // recordOffenseLogMappings keep log_count in step with UNIQUE mappings — never
    // bump a counter without a successful evidence mapping.
    const mapEvidence = async (offenseId: string) => {
      if (relatedLogIds.length) await recordOffenseLogMappings(relatedLogIds, offenseId, "primary", 70).catch(() => {});
      await db.execute(sql`UPDATE offenses SET last_updated = NOW() WHERE id = ${offenseId}`).catch(() => {});
    };

    // F-002 cross-engine attach: if an OPEN incident already references any of this
    // anomaly's source logs (e.g. the correlation engine already offensed the same
    // event), attach to it instead of spawning a parallel BLADE offense — one source
    // event → one incident, regardless of how many engines detected it.
    if (relatedLogIds.length) {
      const shared: any = await db.execute(sql`
        SELECT o.id FROM offenses o
        WHERE o.tenant_id = ${tenantId}
          AND o.status IN ('open','investigating')
          AND o.last_updated >= NOW() - INTERVAL '24 hours'
          AND EXISTS (
            SELECT 1 FROM log_offense_mapping m
             WHERE m.offense_id = o.id
               AND m.log_id = ANY(${sql`ARRAY[${sql.join(relatedLogIds.map((id) => sql`${id}`), sql`, `)}]::text[]`})
          )
        ORDER BY o.last_updated DESC
        LIMIT 1`);
      if ((shared.rows ?? []).length > 0) {
        await linkAlert(shared.rows[0].id);
        await mapEvidence(shared.rows[0].id);
        return;
      }
    }

    // Dedup: reuse an open/investigating BLADE offense with the same title in 24h.
    // This is a find-or-create check-then-act: the UEBA cycle runs on the cluster
    // LEADER, but the leader gate has an acknowledged split-brain handoff window
    // (server/index.ts) where a demoted ex-leader and the new leader both run the
    // cycle. Two cycles surfacing the same behavior derive the SAME title, both
    // SELECT no offense, and both INSERT — forking duplicate BLADE offenses (there
    // is NO unique index on offenses.title). Serialize per (tenant, title) with a
    // transaction + pg_advisory_xact_lock — the key every concurrent caller derives —
    // and re-check existence INSIDE the lock. Different titles still parallelize.
    // Mirrors the realtimePipeline / caseRoutes / attackChainPredictor guards.
    const aiBlock = triage
      ? `\n\nAI triage (${triage.verdict}, threat≈${Math.round((triage.threatLikelihood ?? 0) * 100)}%): ${triage.explanation}` +
        (Array.isArray(triage.recommendations) && triage.recommendations.length
          ? `\nRecommended: ${triage.recommendations.slice(0, 3).join("; ")}`
          : "")
      : "";
    const description =
      `Behavioral anomaly detected by BLADE (UEBA).\n` +
      `Entity: ${anomaly.entityId}\nDetector: ${anomaly.detectorName}\n` +
      `Tactic: ${anomaly.mitreTactic ?? "N/A"}  Technique: ${anomaly.mitreTechniqueName || anomaly.mitreTechniqueId || "N/A"}\n` +
      `Deviation: ${anomaly.baselineDeviation != null ? anomaly.baselineDeviation.toFixed(1) + "σ" : "N/A"}\n\n` +
      `${anomaly.description}${aiBlock}`;

    const category = BLADE_TACTIC_TO_CATEGORY[anomaly.mitreTactic ?? ""] ?? "anomalous_behavior";

    // Noise valves (computed OUTSIDE the tx — one cached probe): warm-up and
    // per-cycle cap gate only the CREATE branch below; the cross-engine attach
    // above and the same-title reuse inside the tx always stay open, so a
    // recurring anomaly keeps enriching its existing offense either way.
    const nowMs = Date.now();
    bladeCycleWindow(nowMs);
    const estateAge = await estateAgeDaysFor(tenantId);
    const createdThisCycle = _bladeCreated.get(tenantId) ?? 0;

    const outcome = await db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${tenantId + ":blade-offense:" + title}))`);

      // The dedup existence check now lives INSIDE the lock so the SELECT and the
      // INSERT are one serialized critical section per (tenant, title): a concurrent
      // caller either created the offense before us (we reuse it) or is blocked here
      // until we commit (it then reuses ours). Matches the caseRoutes guard.
      const locked: any = await tx.execute(sql`
        SELECT id FROM offenses
        WHERE tenant_id = ${tenantId} AND source = 'blade_engine' AND title = ${title}
          AND status IN ('open','investigating') AND last_updated >= NOW() - INTERVAL '24 hours'
        LIMIT 1`);
      if ((locked.rows ?? []).length > 0) {
        return { id: locked.rows[0].id as string, created: false };
      }

      // Noise valves: warm-up (thin baselines flag everything; only critical
      // mints during the estate's first days) and the per-cycle cap. Only the
      // INSERT is gated — the reuse branch above already returned for a
      // recurring anomaly. The BLADE ALERT for this anomaly already persisted
      // regardless; suppression here shapes offense/case volume, not evidence.
      const gate = bladeOffenseGate(String(anomaly.severity), estateAge, createdThisCycle);
      if (!gate.allowed) {
        _bladeSuppressedTotal++;
        const logKey = `${tenantId}:${gate.reason}`;
        if (!_bladeSuppressedLogged.has(logKey)) {
          _bladeSuppressedLogged.add(logKey);
          log.warn(gate.reason === "warmup"
            ? `BLADE warm-up: estate is ${estateAge?.toFixed(1)} days old (< BLADE_BASELINE_WARMUP_DAYS=${bladeWarmupDays()}) — non-critical anomalies raise alerts only, no offenses/cases, until baselines mature. Suppressed this process: ${_bladeSuppressedTotal}.`
            : `BLADE per-cycle offense cap reached for tenant ${tenantId} (BLADE_OFFENSE_MAX_PER_CYCLE=${bladeOffenseMaxPerCycle()}) — further anomalies this sweep raise alerts only. Suppressed this process: ${_bladeSuppressedTotal}.`);
        }
        return null;
      }

      // Storm backstop: only the INSERT of a NEW offense is gated — the
      // cross-engine attach and same-title reuse branches above stay open
      // while the breaker is, so anomalies keep enriching existing incidents.
      if (!offenseCreationAllowed(tenantId, "blade_engine")) return null;
      const [inserted] = await tx.insert(offenses).values({
        tenantId,
        title,
        description,
        severity: anomaly.severity,
        status: "open",
        source: "blade_engine",
        category,
        riskScore: anomaly.severity === "critical" ? 90 : 70,
        // Starts at 0; recordOffenseLogMappings below bumps it by the unique logs it
        // actually maps, so the count never overstates the Logs-tab evidence (F-003).
        logCount: 0,
        // Attribute to the system actor so the incident-narrative engine can proceed:
        // generateOffenseNarrative needs a non-null author (offense_notes.author_id is
        // NOT NULL) and otherwise early-returns, so BLADE offenses got no narrative.
        // Matches the auto-offense path in routes.ts.
        createdBy: "system",
        lastUpdated: new Date(),
      } as any).returning();
      invalidateOffenseListCache(tenantId);
      return inserted ? { id: inserted.id as string, created: true } : null;
    });

    if (!outcome) return;
    if (outcome.created) _bladeCreated.set(tenantId, (_bladeCreated.get(tenantId) ?? 0) + 1);

    // F-002: link the BLADE alert to whichever offense we settled on so the
    // stitching engine won't create a parallel one.
    await linkAlert(outcome.id);

    if (!outcome.created) {
      // A concurrent caller won the create; behave like the reuse path — F-003: map
      // new evidence + recompute log_count from real mappings on reuse.
      await mapEvidence(outcome.id);
      return;
    }

    // F-003: map the related logs via the shared evidence recorder so log_count
    // reflects unique mappings.
    if (relatedLogIds.length) {
      await recordOffenseLogMappings(relatedLogIds, outcome.id, "primary", 70).catch(() => {});
    }

    // Phase-3 incident narrative (BLADE offenses here are always high/critical).
    enqueueNarrativeGeneration(outcome.id, tenantId);

    // Auto-open the investigation case (helper gates on high/critical, dedupes
    // under an advisory lock, fails soft).
    autoCreateCaseForOffense(outcome.id, tenantId, String(anomaly.severity)).catch((e: any) =>
      log.warn(`auto-case for BLADE offense ${outcome.id} failed: ${e?.message ?? String(e)}`));
  } catch (e: any) {
    log.warn(`createBladeOffense failed: ${e?.message ?? String(e)}`);
  }
}

// ── Configuration ────────────────────────────────────────────────────────────

const CONFIG = {
  CYCLE_INTERVAL_MS: 5 * 60 * 1000,       // Run every 5 minutes
  BASELINE_WINDOW_DAYS: 14,                 // 14-day sliding window for baselines
  MIN_EVENTS_FOR_BASELINE: 100,             // Need 100+ events before profiling activates
  MIN_DAYS_FOR_BASELINE: 14,                // Need 14+ days of data
  ANOMALY_ZSCORE_THRESHOLD: 2.5,            // Standard deviations from mean to trigger
  HIGH_SEVERITY_ZSCORE: 4.0,                // Z-score for high severity
  CRITICAL_SEVERITY_ZSCORE: 6.0,            // Z-score for critical severity
  ANALYSIS_WINDOW_MINUTES: 10,              // Look at last 10 minutes of logs per cycle
  BEACON_WINDOW_MINUTES: 240,               // Beaconing needs a wider window than 10min: a
                                            // 5-60min-jittered C2 beacon can't reach the ≥5
                                            // samples a periodicity test needs inside 10min, so
                                            // slow beacons were structurally invisible. Runs over
                                            // the last 4h of the already-in-memory baseline logs.
  TRAVEL_WINDOW_MINUTES: 60,                // Impossible-travel compares two logins for the same
                                            // user up to 30min apart (see detectImpossibleTravel),
                                            // but the 10min analysis window can never hold a pair
                                            // >10min apart — the 11-30min band was structurally
                                            // invisible. Feed it the last 60min of baseline logs
                                            // (covers the 30min gap plus 5min cycle jitter).
  MAX_ANOMALIES_PER_CYCLE: 50,              // Cap per cycle to prevent alert storms
  RISK_SCORE_DECAY_RATE: 0.95,              // Risk decays 5% per cycle if no new anomalies
  // Cold-start absolute floors: recon from a fresh/rarely-seen host has NO
  // ≥10-sample baseline, so the z-score detectors would skip it entirely — the
  // classic "recon from an unknown host evades UEBA" miss. When no baseline
  // exists, fire on a high absolute count alone (well above the z-gated floors,
  // to keep cold-start false positives low). A host contacting this many distinct
  // ports/hosts in a 10-minute window is unambiguous scanning regardless of history.
  COLD_START_PORTS_FLOOR: 100,              // distinct dst ports from one src, no baseline → port scan
  COLD_START_DESTS_FLOOR: 50,               // distinct dst hosts from one src, no baseline → sweep
};

// The "one anomaly per (entity, detector) per window" dedup lookback MUST be at
// least as wide as that detector's SOURCE-log window. Ordinary detectors scan
// ANALYSIS_WINDOW_MINUTES (10m) so a 10m dedup covers them exactly — once the
// triggering log ages past 10m the detector stops seeing it. But beaconing scans
// BEACON_WINDOW_MINUTES (240m) and impossible_travel scans TRAVEL_WINDOW_MINUTES
// (60m): they keep seeing the SAME source events long after a 10m dedup record
// expires, so a flat 10m lookback let them re-emit the identical anomaly every
// ~3rd cycle (~4/hour) — duplicate anomalies, an alert row per re-fire, and risk
// that re-increments inside every decay-exclusion window (pinned at 100, never
// decays). Dedup each type against its own window instead.
function dedupWindowMinutesFor(anomalyType: string): number {
  if (anomalyType === "beaconing") return CONFIG.BEACON_WINDOW_MINUTES;
  if (anomalyType === "impossible_travel") return CONFIG.TRAVEL_WINDOW_MINUTES;
  return CONFIG.ANALYSIS_WINDOW_MINUTES;
}
const MAX_DEDUP_WINDOW_MINUTES = Math.max(
  CONFIG.ANALYSIS_WINDOW_MINUTES, CONFIG.BEACON_WINDOW_MINUTES, CONFIG.TRAVEL_WINDOW_MINUTES,
);

// ── Types ────────────────────────────────────────────────────────────────────

interface Baseline {
  mean: number;
  stddev: number;
  count: number;
  min: number;
  max: number;
  p95: number;
}

interface EntityProfile {
  entityId: string;
  entityType: "user" | "endpoint" | "network";
  baselines: Record<string, Baseline>;
  lastUpdated: Date;
  totalEvents: number;
  firstSeen: Date;
}

interface DetectedAnomaly {
  entityId: string;
  entityType: "user" | "endpoint" | "network";
  detectorName: string;
  mitreTactic: string;
  mitreTechniqueId: string;
  mitreTechniqueName: string;
  severity: "critical" | "high" | "medium" | "low";
  description: string;
  baselineDeviation: number;
  evidence: Record<string, any>;
  sourceIp?: string;
  destinationIp?: string;
  relatedLogIds: string[];
  // When set (by a configured ueba_risk_rule), overrides the severity-derived
  // riskContribution so the rule's authored riskScoreImpact drives the risk delta.
  riskContributionOverride?: number;
}

// ── Statistical Helpers ──────────────────────────────────────────────────────

function buildBaseline(values: number[]): Baseline {
  const n = values.length;
  if (n === 0) return { mean: 0, stddev: 0, count: 0, min: 0, max: 0, p95: 0 };
  // Single-pass mean / sum-of-squares / min / max — no sort. The detectors
  // only consume mean and stddev (via zScore); p95 is for the storage tier's
  // display layer and tolerates the standard-normal approximation
  // p95 ≈ mean + 1.645σ (capped at max so it never exceeds the observed
  // range). This makes baseline construction O(n) instead of O(n log n) —
  // a ~5× speedup at n=1000 where the sort previously dominated.
  let sum = 0, min = values[0], max = values[0];
  for (let i = 0; i < n; i++) {
    const v = values[i];
    sum += v;
    if (v < min) min = v;
    if (v > max) max = v;
  }
  const mean = sum / n;
  let sqSum = 0;
  for (let i = 0; i < n; i++) {
    const d = values[i] - mean;
    sqSum += d * d;
  }
  const stddev = Math.sqrt(sqSum / n) || 0.001;
  const p95 = Math.min(max, mean + 1.645 * stddev);
  return { mean, stddev, count: n, min, max, p95 };
}

// Shared auth-failure classifier. The brute-force detector z-scores the current
// cycle's failure RATE against a per-user baseline of the same rate, so the
// baseline builder and the detector MUST classify "failure" identically — else
// they measure different things. They previously used divergent regexes
// (baseline had "reject" but not "incorrect"/"wrong"; the detector had the
// reverse), so a tenant whose failures read "incorrect password" had a ~0
// baseline while the detector saw a high rate → astronomical baselineZ and a
// spurious one-tier severity escalation. One predicate keeps them in lockstep.
const AUTH_FAILURE_RE = /fail|denied|reject|invalid|incorrect|wrong/i;
function isAuthFailure(message: string | null | undefined): boolean {
  return AUTH_FAILURE_RE.test(message || "");
}

// Circular ("clock") baseline for hour-of-day values. A linear buildBaseline is
// wrong for time-of-day: a user who logs in at 23:00 and 01:00 has a linear mean
// of ~12:00 (noon — the opposite of the truth) and a huge stddev, so a normal
// login flags as anomalous. Compute the mean/stddev on the 24-hour circle via
// vector averaging. Returned mean is in [0,24); stddev is angular deviation
// expressed in hours. Same shape as buildBaseline so downstream consumers work.
function buildCircularHourBaseline(hours: number[]): Baseline {
  const n = hours.length;
  if (n === 0) return { mean: 0, stddev: 0, count: 0, min: 0, max: 0, p95: 0 };
  const TWO_PI = Math.PI * 2;
  const toRad = TWO_PI / 24;
  let sumSin = 0, sumCos = 0, min = hours[0], max = hours[0];
  for (const h of hours) {
    const a = h * toRad;
    sumSin += Math.sin(a);
    sumCos += Math.cos(a);
    if (h < min) min = h;
    if (h > max) max = h;
  }
  const meanSin = sumSin / n, meanCos = sumCos / n;
  let meanAngle = Math.atan2(meanSin, meanCos);
  if (meanAngle < 0) meanAngle += TWO_PI;
  const meanHour = meanAngle / toRad;
  // R = mean resultant length in [0,1]; 1 = perfectly clustered, 0 = uniform.
  const R = Math.min(1, Math.sqrt(meanSin * meanSin + meanCos * meanCos));
  // Circular stddev (radians) = sqrt(-2 ln R), converted to hours; floored so a
  // tight cluster still has a usable, non-zero denominator (matches buildBaseline).
  const stddevHours = R > 0 ? Math.sqrt(-2 * Math.log(R)) / toRad : 12;
  return { mean: meanHour, stddev: stddevHours || 0.001, count: n, min, max, p95: 0 };
}

// Shortest distance between two hours on the 24-hour clock (0..12).
function circularHourDistance(a: number, b: number): number {
  const raw = Math.abs(a - b) % 24;
  return Math.min(raw, 24 - raw);
}

// `minStddev` floors the divisor so a (near-)zero-variance baseline can't explode
// the z-score. buildBaseline clamps stddev to 0.001 only to avoid Infinity/NaN, but
// 0.001 is orders of magnitude below the scale of the metrics fed here (per-hour
// distinct COUNTS), so a perfectly-stable baseline (e.g. a user always seen from
// exactly 1 IP → mean 1, stddev 0) turned a 1-unit deviation into z in the thousands
// → forced `critical` on a mild signal (alert fatigue + spurious offenses/risk). A
// count-scale floor (~1.0) makes a single-unit deviation score ~1σ, matching the
// login-hour detector's existing `Math.max(stddev, 1.0)` guard. Default 0 preserves
// behavior for callers that don't pass one.
// minCount: the 10-sample floor suits LONGITUDINAL baselines (hourly buckets of
// one entity's history) but silently killed the CROSS-SECTIONAL peer-group
// detector, whose baseline count is the number of active users — its explicit
// PEER_MIN_COHORT = 5 gate was unreachable as a firing condition for 5-9-user
// tenants because this returned 0 for every one of them. Callers scoring a
// cohort pass their own floor; default 10 preserves longitudinal behavior.
function zScore(value: number, baseline: Baseline, minStddev = 0, minCount = 10): number {
  const stddev = Math.max(baseline.stddev, minStddev);
  if (baseline.count < minCount || stddev <= 0 || !isFinite(stddev)) return 0;
  const z = Math.abs(value - baseline.mean) / stddev;
  return isFinite(z) ? z : 0;
}

function severityFromZScore(z: number): "critical" | "high" | "medium" | "low" {
  if (z >= CONFIG.CRITICAL_SEVERITY_ZSCORE) return "critical";
  if (z >= CONFIG.HIGH_SEVERITY_ZSCORE) return "high";
  if (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD) return "medium";
  return "low";
}

function riskContribution(severity: string): number {
  switch (severity) {
    case "critical": return 25;
    case "high": return 15;
    case "medium": return 8;
    case "low": return 3;
    default: return 0;
  }
}

// ── Configurable UEBA risk rules ──────────────────────────────────────────────
// ueba_risk_rules (admin CRUD + a "Risk Rules" UI tab) let an operator author their
// own behavioral detections — conditions, a point impact, a cooldown — but the engine
// never read the table, so authoring/tuning a rule did nothing (triggerCount /
// lastTriggeredAt never moved). This evaluator wires them in: it builds per-entity
// aggregates from the same recent-log window the built-in detectors use, evaluates each
// enabled rule's conditions, and emits DetectedAnomaly rows that flow through the SAME
// Phase-4 dedup → risk-update → alert/offense machinery (so a rule anomaly that shares
// an anomalyType with a built-in detector is DEDUPED, never double-counted).

type RuleEntityContext = {
  user: string;
  eventCount: number;
  failedAuthCount: number;
  distinctSourceIps: number;
  distinctDestinations: number;
  distinctPorts: number;
  fileAccessCount: number;
  loginHour: number;          // UTC hour of the most recent event
  sourceIp: string | null;
  relatedLogIds: string[];
};

function buildRuleEntityContexts(recentLogs: BladeLog[]): Map<string, RuleEntityContext> {
  const byUser = new Map<string, {
    ctx: RuleEntityContext; ips: Set<string>; dests: Set<string>; ports: Set<number>; lastTs: number;
  }>();
  for (const lg of recentLogs) {
    const user = lg.user;
    if (!user) continue;
    let e = byUser.get(user);
    if (!e) {
      e = { ctx: { user, eventCount: 0, failedAuthCount: 0, distinctSourceIps: 0, distinctDestinations: 0, distinctPorts: 0, fileAccessCount: 0, loginHour: 0, sourceIp: null, relatedLogIds: [] }, ips: new Set(), dests: new Set(), ports: new Set(), lastTs: 0 };
      byUser.set(user, e);
    }
    e.ctx.eventCount++;
    const cat = (lg.category || "").toLowerCase();
    const blob = `${lg.action || ""} ${lg.message || ""} ${lg.level || ""}`.toLowerCase();
    if (cat.includes("auth") && /fail|denied|invalid|error|lockout/.test(blob)) e.ctx.failedAuthCount++;
    if (cat === "file" || cat.includes("file")) e.ctx.fileAccessCount++;
    if (lg.sourceIp) { e.ips.add(lg.sourceIp); if (!e.ctx.sourceIp) e.ctx.sourceIp = lg.sourceIp; }
    if (lg.destinationIp) e.dests.add(lg.destinationIp);
    if (typeof lg.port === "number") e.ports.add(lg.port);
    const ts = lg.timestamp instanceof Date ? lg.timestamp.getTime() : new Date(lg.timestamp).getTime();
    if (ts >= e.lastTs) { e.lastTs = ts; e.ctx.loginHour = new Date(ts).getUTCHours(); }
    if (e.ctx.relatedLogIds.length < 200 && lg.id) e.ctx.relatedLogIds.push(lg.id);
  }
  for (const e of byUser.values()) {
    e.ctx.distinctSourceIps = e.ips.size;
    e.ctx.distinctDestinations = e.dests.size;
    e.ctx.distinctPorts = e.ports.size;
  }
  return new Map(Array.from(byUser.entries()).map(([k, v]) => [k, v.ctx]));
}

function evalRuleCondition(ctx: RuleEntityContext, cond: any): boolean {
  if (!cond || typeof cond !== "object") return false;
  const field = cond.field;
  const op = cond.operator;
  const raw = (ctx as any)[field];
  if (raw === undefined) return false;
  const numV = Number(cond.value);
  const numRaw = Number(raw);
  switch (op) {
    case "gt": return numRaw > numV;
    case "gte": return numRaw >= numV;
    case "lt": return numRaw < numV;
    case "lte": return numRaw <= numV;
    case "eq": case "equals": return String(raw) === String(cond.value);
    case "ne": case "not_equals": return String(raw) !== String(cond.value);
    case "contains": return String(raw).toLowerCase().includes(String(cond.value).toLowerCase());
    default: return false;
  }
}

function normalizeRuleSeverity(s: any): DetectedAnomaly["severity"] {
  return s === "critical" || s === "high" || s === "medium" || s === "low" ? s : "medium";
}

// Evaluate the tenant's enabled risk rules against the recent-log window. Returns
// DetectedAnomaly rows plus the ids of rules that fired (for trigger bookkeeping).
function evaluateRiskRules(
  rules: Array<any>, recentLogs: BladeLog[], now: number,
): { anomalies: DetectedAnomaly[]; firedRuleIds: string[] } {
  const anomalies: DetectedAnomaly[] = [];
  const firedRuleIds = new Set<string>();
  const active = rules.filter(r => r.isEnabled !== false && Array.isArray(r.conditions) && r.conditions.length > 0);
  if (active.length === 0) return { anomalies, firedRuleIds: [] };
  const contexts = buildRuleEntityContexts(recentLogs);
  if (contexts.size === 0) return { anomalies, firedRuleIds: [] };

  for (const rule of active) {
    // Cooldown: a single per-rule lastTriggeredAt (coarse anti-storm throttle). Per-entity
    // suppression is handled downstream by the (userProfileId, anomalyType) dedup window.
    const cooldownMs = Math.max(0, Number(rule.cooldownMinutes ?? 60)) * 60_000;
    if (rule.lastTriggeredAt && cooldownMs > 0) {
      const last = new Date(rule.lastTriggeredAt).getTime();
      if (Number.isFinite(last) && now - last < cooldownMs) continue;
    }
    for (const ctx of contexts.values()) {
      const matched = (rule.conditions as any[]).every(c => evalRuleCondition(ctx, c));
      if (!matched) continue;
      firedRuleIds.add(rule.id);
      const impact = Math.max(0, Math.min(100, Number(rule.riskScoreImpact) || 0));
      anomalies.push({
        entityId: ctx.user,
        entityType: "user",
        detectorName: String(rule.anomalyType || "risk_rule"),
        mitreTactic: String(rule.ruleCategory || "behavior"),
        mitreTechniqueId: "",
        mitreTechniqueName: String(rule.name || "Risk rule"),
        severity: normalizeRuleSeverity(rule.anomalySeverity),
        description: String(rule.description || `Risk rule "${rule.name}" matched for ${ctx.user}`),
        baselineDeviation: 0,
        evidence: {
          origin: "risk_rule",
          ruleId: rule.id,
          ruleName: rule.name,
          riskScoreImpact: impact,
          context: {
            eventCount: ctx.eventCount, failedAuthCount: ctx.failedAuthCount,
            distinctSourceIps: ctx.distinctSourceIps, distinctDestinations: ctx.distinctDestinations,
            distinctPorts: ctx.distinctPorts, fileAccessCount: ctx.fileAccessCount, loginHour: ctx.loginHour,
          },
        },
        sourceIp: ctx.sourceIp ?? undefined,
        relatedLogIds: ctx.relatedLogIds,
        riskContributionOverride: impact,
      });
    }
  }
  return { anomalies, firedRuleIds: Array.from(firedRuleIds) };
}

// Exported for tests.
export const __uebaRiskRuleTest = { evaluateRiskRules, buildRuleEntityContexts, evalRuleCondition };

// ── In-Memory Profile Cache ──────────────────────────────────────────────────
// Bounded at 100k entries with LRU-style eviction to prevent unbounded memory growth
const PROFILE_CACHE_MAX = 100_000;
const profileCache = new Map<string, EntityProfile>();

function profileCacheSet(key: string, profile: EntityProfile): void {
  if (profileCache.has(key)) {
    profileCache.delete(key); // refresh LRU position
  } else if (profileCache.size >= PROFILE_CACHE_MAX) {
    profileCache.delete(profileCache.keys().next().value!);
  }
  profileCache.set(key, profile);
}

// ── PROFILING: Build baselines from historical data ──────────────────────────

// Column projection for the BLADE baseline window. Drops the rawPayload and
// normalizedPayload jsonb columns (often kilobytes per row) that no detector
// reads — they only need a tabular view of (id, timestamp, identity, network
// 5-tuple, category, level, action, message). On a 50k-row 14-day window
// that's typically a 10–50× reduction in bytes-over-the-wire and a matching
// drop in per-row deserialisation cost on the Node side.
const BLADE_COLS = {
  id: securityLogs.id,
  timestamp: securityLogs.timestamp,
  user: securityLogs.user,
  // `source` is the reporting host/agent identity — the closest thing
  // security_logs has to a hostname (there is no hostname column). Host-based
  // detectors use it as the endpoint entity; without it they collapsed all
  // host telemetry into a single "unknown" bucket.
  source: securityLogs.source,
  sourceIp: securityLogs.sourceIp,
  destinationIp: securityLogs.destinationIp,
  port: securityLogs.port,
  protocol: securityLogs.protocol,
  category: securityLogs.category,
  level: securityLogs.level,
  action: securityLogs.action,
  message: securityLogs.message,
  // One short string out of normalizedPayload, not the document: the command
  // line of a process-creation event, which detectAgentPace reads. NULL for
  // every other kind of log.
  processCommandLine: sql<string | null>`${securityLogs.normalizedPayload}->'process'->>'command_line'`,
} as const;

type BladeLog = {
  id: string;
  timestamp: Date;
  user: string | null;
  source: string;
  sourceIp: string | null;
  destinationIp: string | null;
  port: number | null;
  protocol: string | null;
  category: string;
  level: string;
  action: string | null;
  message: string;
  processCommandLine?: string | null;
};

// Canonicalize a principal so the SAME user appearing in different log formats
// (jsmith / jsmith@CORP.LOCAL / CORP\jsmith) maps to ONE UEBA entity instead of
// three with independently-accumulated — and thus fragmented, under-counted —
// risk. Strip a NetBIOS domain prefix and a UPN domain suffix, then lowercase.
// Applied once at the analysis-cycle log-load boundary (runAnalysisCycle) so
// every detector, profile key, and stored username sees the canonical form.
// Merging same-principal variants is also the security-safe default: see the
// full risk picture for a principal rather than split it across name forms.
export function canonicalUser(u: string | null | undefined): string | null | undefined {
  if (u == null || u === "") return u;
  const c = String(u).replace(/^[^\\/]*[\\/]/, "").replace(/@.*$/, "").trim().toLowerCase();
  return c || String(u).trim().toLowerCase();
}

// Let queued I/O (API requests, SSE frames) run between synchronous chunks.
// BLADE shares its process with the UI server: the profile builders and the
// 24-detector loop used to run as ONE contiguous synchronous block over up to
// 50k logs per tenant, stalling the event loop for seconds every 5-minute
// cycle — the exact "UI is slow at times" cadence.
const yieldToEventLoop = () => new Promise<void>((resolve) => setImmediate(resolve));
const YIELD_EVERY_ENTITIES = 100;
// By the clock as well as by count. Entities are not the same size: one user
// or one firewall can own most of a tenant's 50,000 logs, and a hundred of
// those between two turns of the event loop was half a second during which no
// request on the worker was answered — every five minutes, per busy tenant.
const YIELD_AFTER_MS = 15;
/** Rows per query when a tenant's baseline logs are read. */
const BASELINE_PAGE = 5_000;
let _lastYieldAt = 0;
let _rowN = 0;
const yieldIfDue = async (): Promise<void> => { if (Date.now() - _lastYieldAt > YIELD_AFTER_MS) { await yieldToEventLoop(); _lastYieldAt = Date.now(); } };

async function buildUserProfiles(tenantId: string, logs: BladeLog[]): Promise<void> {
  // Group by user
  const byUser = new Map<string, BladeLog[]>();
  for (const l of logs) {
    if ((++_rowN & 2047) === 0) await yieldIfDue();
    const userId = l.user || l.sourceIp || "unknown";
    if (!byUser.has(userId)) byUser.set(userId, []);
    byUser.get(userId)!.push(l);
  }

  // Pre-compute baselines in memory, then batch-upsert at the end. Replaces
  // the prior per-user SELECT + UPDATE/INSERT loop (2N round-trips for N
  // users) with one batch SELECT + one batch INSERT + parallel UPDATEs.
  type PendingUpsert = {
    userId: string;
    normalHours: { start: number; end: number } | null;
    riskFactors: Record<string, Baseline>;
    baselineComplete: boolean;
    baselineStart: Date;
    lastActivity: Date;
  };
  const pending: PendingUpsert[] = [];

  let _entityN = 0;
  for (const [userId, userLogs] of byUser) {
    if (++_entityN % YIELD_EVERY_ENTITIES === 0) { await yieldToEventLoop(); _lastYieldAt = Date.now(); } else await yieldIfDue();
    const profileKey = `user:${tenantId}:${userId}`;
    const existing = profileCache.get(profileKey) || {
      entityId: userId, entityType: "user" as const,
      baselines: {}, lastUpdated: new Date(), totalEvents: 0,
      firstSeen: new Date(userLogs[0]?.timestamp || Date.now()),
    };

    // Login hour distribution (0-23)
    const loginHours = userLogs
      .filter(l => l.category === "authentication" || l.action === "login")
      .map(l => new Date(l.timestamp).getHours());
    if (loginHours.length > 5) existing.baselines.loginHour = buildCircularHourBaseline(loginHours);

    // Events per hour
    const hourBuckets = new Map<number, number>();
    for (const l of userLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      hourBuckets.set(bucket, (hourBuckets.get(bucket) || 0) + 1);
    }
    existing.baselines.eventsPerHour = buildBaseline([...hourBuckets.values()]);

    // Failed-auth rate per HOUR. detectBruteForce z-scores the current
    // ANALYSIS-WINDOW (10-min) failure rate against this baseline, so the baseline
    // must be built from comparably short windows or the scales don't match. A
    // per-DAY rate averages a brute-force burst into a full day of normal auth
    // traffic → a tiny, low-variance mean (e.g. ~0.005 ± 0.015); the detector only
    // reaches the bump once ≥5 failures already occurred in a 10-min window, so the
    // cycle rate is large (0.17–0.83) and z = (cycleRate − mean)/stddev was ALWAYS
    // ≫ HIGH_SEVERITY_ZSCORE (4). That made the "selective, only-when-extreme" tier
    // bump unconditional, nullifying the count-based tiering (every 10-failure
    // "medium" event became a "high" → spurious alert + BLADE offense). Bucket by
    // hour (like errorRate/blockedRate below) so the baseline variance reflects
    // short-window noise and the z-score is meaningful.
    const failedByHour = new Map<number, { failed: number; total: number }>();
    for (const l of userLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      if (l.category !== "authentication") continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      if (!failedByHour.has(bucket)) failedByHour.set(bucket, { failed: 0, total: 0 });
      const b = failedByHour.get(bucket)!;
      b.total++;
      if (isAuthFailure(l.message)) b.failed++;
    }
    const hourlyFailRates = [...failedByHour.values()].filter(b => b.total > 0).map(b => b.failed / b.total);
    if (hourlyFailRates.length > 0) existing.baselines.failedAuthRate = buildBaseline(hourlyFailRates);

    // Distinct source IPs per HOUR. detectUnusualCredentialUse observes distinct auth
    // source IPs over the 10-min analysis window, so a per-DAY baseline (mean ~5) was on
    // a time base ~144× longer than the observation — the detector needed 8-15+ distinct
    // IPs in a single window before it could fire, silently missing the moderate
    // credential-abuse bursts (T1078) it exists to catch. A per-hour distinct-IP baseline
    // is comparable to the window; distinct counts don't rescale linearly, so the detector
    // compares it UNSCALED (like detectAbnormalRemoteAccess against distinctDestsPerHour).
    // Same-predicate as detectUnusualCredentialUse, which counts distinct
    // AUTHENTICATION source IPs. Building this over ALL categories inflated the
    // mean/stddev with network/api chatter, so the detector's `ips.size >
    // baseline.mean` + z-score gate could never fire for exactly the chatty
    // accounts most likely to be compromised (T1078 silently missed). Filter to
    // auth so the baseline compares like with like (mirrors remoteDestsPerHour).
    const ipsByHour = new Map<number, Set<string>>();
    for (const l of userLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      if (l.category !== "authentication" || !l.sourceIp) continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      if (!ipsByHour.has(bucket)) ipsByHour.set(bucket, new Set());
      ipsByHour.get(bucket)!.add(l.sourceIp);
    }
    existing.baselines.distinctIpsPerHour = buildBaseline([...ipsByHour.values()].map(s => s.size));

    // Distinct destinations per hour
    const dstsByHour = new Map<number, Set<string>>();
    for (const l of userLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      if (!l.destinationIp) continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      if (!dstsByHour.has(bucket)) dstsByHour.set(bucket, new Set());
      dstsByHour.get(bucket)!.add(l.destinationIp);
    }
    existing.baselines.distinctDestsPerHour = buildBaseline([...dstsByHour.values()].map(s => s.size));

    // Distinct REMOTE-SERVICE destinations per hour — the dedicated baseline for
    // detectAbnormalRemoteAccess (T1021). That detector counts distinct
    // ssh/rdp/smb/winrm destinations, but previously scored them against
    // distinctDestsPerHour (ALL destinations of any kind). A user with broad normal
    // network activity (high all-dest mean) could then never satisfy
    // remoteHosts > allDestsMean, so lateral movement was suppressed for exactly the
    // chatty accounts most likely to be compromised. Build a SAME-PREDICATE baseline
    // (identical remote-service matcher) so the detector compares like with like.
    const remoteDstByHour = new Map<number, Set<string>>();
    for (const l of userLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      if (!l.destinationIp) continue;
      if (!/ssh|rdp|smb|winrm|wmi|psexec|remote/i.test(`${l.protocol ?? ""} ${l.message ?? ""} ${l.category ?? ""}`)) continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      if (!remoteDstByHour.has(bucket)) remoteDstByHour.set(bucket, new Set());
      remoteDstByHour.get(bucket)!.add(l.destinationIp);
    }
    existing.baselines.remoteDestsPerHour = buildBaseline([...remoteDstByHour.values()].map(s => s.size));

    // File-access rate per hour — baseline for detectMassFileAccess (T1005).
    // Mirrors that detector's file-access matcher so the two agree on what
    // counts as a file event; without this baseline the detector was dead code.
    const fileByHour = new Map<number, number>();
    for (const l of userLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      const m = l.message || "";
      if (!(/\b(file.access|file.open|file.read|readfile|open.*\.)\b/i.test(m) || /\b(accessed|opened|read)\s+\d+\s+file/i.test(m))) continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      fileByHour.set(bucket, (fileByHour.get(bucket) || 0) + 1);
    }
    if (fileByHour.size > 0) existing.baselines.fileAccessPerHour = buildBaseline([...fileByHour.values()]);

    // Data volume (message length as proxy)
    const msgLengths = userLogs.map(l => (l.message || "").length);
    existing.baselines.avgMessageLength = buildBaseline(msgLengths);

    // Unique categories accessed
    const catsByDay = new Map<string, Set<string>>();
    for (const l of userLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      const day = new Date(l.timestamp).toISOString().split("T")[0];
      if (!catsByDay.has(day)) catsByDay.set(day, new Set());
      catsByDay.get(day)!.add(l.category || "unknown");
    }
    existing.baselines.distinctCategoriesPerDay = buildBaseline([...catsByDay.values()].map(s => s.size));

    existing.totalEvents = userLogs.length;
    existing.lastUpdated = new Date();
    profileCacheSet(profileKey, existing);

    // Wrap onto the 24-hour clock — the circular mean±stddev can run below 0 or
    // past 23, which must not be persisted as a negative/overflowed hour.
    const wrapHour = (h: number) => ((Math.round(h) % 24) + 24) % 24;
    const normalHours = loginHours.length > 5
      ? { start: wrapHour(existing.baselines.loginHour.mean - existing.baselines.loginHour.stddev),
          end: wrapHour(existing.baselines.loginHour.mean + existing.baselines.loginHour.stddev) }
      : null;

    pending.push({
      userId,
      normalHours,
      riskFactors: existing.baselines,
      baselineComplete: userLogs.length >= CONFIG.MIN_EVENTS_FOR_BASELINE,
      baselineStart: new Date(userLogs[0]?.timestamp || Date.now()),
      lastActivity: new Date(userLogs[userLogs.length - 1]?.timestamp || Date.now()),
    });
  }

  // Batch-persist baselines: 2 round-trips total instead of 2N. First, fetch
  // every existing profile for these usernames in one shot. Partition into
  // update-existing vs insert-new sets. Updates run in parallel; inserts go
  // out as a single batch with onConflictDoNothing to absorb races.
  if (pending.length === 0) return;
  try {
    // Serialize the SELECT-existing → INSERT-missing under the SAME per-tenant
    // advisory lock the anomaly-write path (steps 4a/4e) uses. ueba_user_profiles
    // has no unique (tenant, username) constraint, so the onConflictDoNothing
    // below never actually dedups — without the lock, this Phase-1 build and a
    // concurrent /ueba/analyze or the 5-min scheduler both SELECT-miss the same
    // usernames and both INSERT them, producing duplicate profile rows per
    // (tenant, username). The xact lock (auto-released on commit, pool-safe)
    // makes the read-then-insert atomic across all profile writers for a tenant.
    // Must match the anomaly-writer's key EXACTLY (runAnalysisCycle step 4) or the two
    // profile writers take different advisory locks and never mutually exclude. The
    // `% 9007199254740991` reduction is load-bearing: slice(0,15) is 60 bits (up to
    // ~1.15e18), which overflows Number.MAX_SAFE_INTEGER, so the un-reduced value is
    // both imprecise and numerically different from the reduced key used at step 4.
    const tenantLockKey = parseInt(
      createHash("sha256").update(`ueba:anomaly:${tenantId}`).digest("hex").slice(0, 15), 16
    ) % 9007199254740991;
    await db.transaction(async (tx: any) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(${tenantLockKey})`);
      const usernames = pending.map(p => p.userId);
      const existingProfiles = await tx.select({ id: uebaUserProfiles.id, username: uebaUserProfiles.username })
        .from(uebaUserProfiles)
        .where(and(eq(uebaUserProfiles.tenantId, tenantId), inArray(uebaUserProfiles.username, usernames)));
      const idByUser = new Map<string, string>();
      for (const p of existingProfiles) if (p.username) idByUser.set(p.username, p.id);

      const inserts: any[] = [];
      const updates: Array<{ id: string; risk_factors: any; baseline_complete: boolean; normal_hours: any; last_activity: string }> = [];
      for (const p of pending) {
        const existingId = idByUser.get(p.userId);
        if (existingId) {
          updates.push({
            id: existingId,
            risk_factors: p.riskFactors,
            baseline_complete: p.baselineComplete,
            normal_hours: p.normalHours,
            last_activity: new Date(p.lastActivity).toISOString(),
          });
        } else {
          inserts.push({
            tenantId,
            username: p.userId,
            riskScore: 0,
            riskLevel: "low",
            riskFactors: p.riskFactors,
            behaviorBaselineComplete: p.baselineComplete,
            normalLoginHours: p.normalHours,
            baselineStartDate: p.baselineStart,
            lastActivityAt: p.lastActivity,
          });
        }
      }
      // One statement for ALL existing profiles. The old per-profile
      // tx.update loop was ~N sequential round-trips executed while holding
      // both a pool connection and the per-tenant advisory lock the anomaly
      // writers also need — at ~1k entities that serialized everything behind
      // this transaction for the whole loop.
      if (updates.length > 0) {
        await tx.execute(sql`
          UPDATE ueba_user_profiles p SET
            risk_factors               = v.risk_factors,
            behavior_baseline_complete = v.baseline_complete,
            normal_login_hours         = v.normal_hours,
            last_activity_at           = v.last_activity,
            updated_at                 = NOW()
          FROM jsonb_to_recordset(${JSON.stringify(updates)}::jsonb)
            AS v(id text, risk_factors jsonb, baseline_complete boolean, normal_hours jsonb, last_activity timestamptz)
          WHERE p.id = v.id AND p.tenant_id = ${tenantId}
        `);
      }
      if (inserts.length > 0) {
        await tx.insert(uebaUserProfiles).values(inserts as any[]).onConflictDoNothing();
      }
    });
  } catch (err: any) {
    log.debug(`UEBA: batch-persist of ${pending.length} baselines failed: ${err?.message ?? String(err)}`);
  }
}

async function buildEndpointProfiles(tenantId: string, logs: BladeLog[]): Promise<void> {
  // Group by source IP (endpoint proxy). Logs without sourceIp are skipped
  // here (vs the prior `WHERE source_ip IS NOT NULL` SQL filter) — same
  // result, but no extra round-trip and no second 50k-row scan.
  const byEndpoint = new Map<string, BladeLog[]>();
  for (const l of logs) {
    if ((++_rowN & 2047) === 0) await yieldIfDue();
    if (!l.sourceIp) continue;
    const ep = l.sourceIp;
    if (!byEndpoint.has(ep)) byEndpoint.set(ep, []);
    byEndpoint.get(ep)!.push(l);
  }

  let _entityN = 0;
  for (const [epId, epLogs] of byEndpoint) {
    if (++_entityN % YIELD_EVERY_ENTITIES === 0) { await yieldToEventLoop(); _lastYieldAt = Date.now(); } else await yieldIfDue();
    const profileKey = `endpoint:${tenantId}:${epId}`;
    const existing = profileCache.get(profileKey) || {
      entityId: epId, entityType: "endpoint" as const,
      baselines: {}, lastUpdated: new Date(), totalEvents: 0,
      firstSeen: new Date(epLogs[0]?.timestamp || Date.now()),
    };

    // Outbound connections per hour
    const connsByHour = new Map<number, number>();
    for (const l of epLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      if (!l.destinationIp) continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      connsByHour.set(bucket, (connsByHour.get(bucket) || 0) + 1);
    }
    existing.baselines.outboundConnsPerHour = buildBaseline([...connsByHour.values()]);

    // Outbound data VOLUME per hour (message-length proxy). Distinct from the
    // connection COUNT above: detectUnusualOutboundVolume (Exfiltration/T1048) must
    // z-score bytes, not connections — otherwise it's a pure clone of
    // detectConnectionSpike and misses the low-connection/high-volume exfil case.
    const bytesByHour = new Map<number, number>();
    for (const l of epLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      if (!l.destinationIp) continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      bytesByHour.set(bucket, (bytesByHour.get(bucket) || 0) + (l.message || "").length);
    }
    existing.baselines.outboundBytesPerHour = buildBaseline([...bytesByHour.values()]);

    // Distinct destination IPs per hour
    const dstByHour = new Map<number, Set<string>>();
    for (const l of epLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      if (!l.destinationIp) continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      if (!dstByHour.has(bucket)) dstByHour.set(bucket, new Set());
      dstByHour.get(bucket)!.add(l.destinationIp);
    }
    existing.baselines.distinctDestsPerHour = buildBaseline([...dstByHour.values()].map(s => s.size));

    // Distinct destination ports
    const portsByHour = new Map<number, Set<number>>();
    for (const l of epLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      if (!l.port) continue;
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      if (!portsByHour.has(bucket)) portsByHour.set(bucket, new Set());
      portsByHour.get(bucket)!.add(l.port);
    }
    existing.baselines.distinctPortsPerHour = buildBaseline([...portsByHour.values()].map(s => s.size));

    // Error/failure rate per hour. Same fix as failedAuthRate above: bucket
    // by hour to produce a real distribution instead of a 1-element
    // baseline (which zScore would reject as count<10).
    const errByHour = new Map<number, { errs: number; total: number }>();
    for (const l of epLogs) {
      if ((++_rowN & 2047) === 0) await yieldIfDue();
      const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
      if (!errByHour.has(bucket)) errByHour.set(bucket, { errs: 0, total: 0 });
      const b = errByHour.get(bucket)!;
      b.total++;
      if (l.level === "error" || /fail|denied|blocked|reject/i.test(l.message || "")) b.errs++;
    }
    const hourlyErrorRates = [...errByHour.values()].filter(b => b.total > 0).map(b => b.errs / b.total);
    if (hourlyErrorRates.length > 0) existing.baselines.errorRate = buildBaseline(hourlyErrorRates);

    // DNS query rate (if available). MUST use the SAME predicate as
    // detectAbnormalDNS's numerator (category/protocol==="dns" OR a dns/nxdomain
    // message match) — the detector z-scores its live DNS count against this
    // baseline, so a baseline built from a NARROWER (strict-tag-only) population
    // than the numerator meant the observed count was persistently a multiple of
    // the baseline mean for any host that logs some DNS via message text →
    // sustained z inflation → recurring false dns_volume_spike (T1071.004) alerts.
    const dnsLogs = epLogs.filter(l => l.category === "dns" || l.protocol === "dns" || /\bdns\b|nxdomain/i.test(l.message || ""));
    if (dnsLogs.length > 0) {
      const dnsByHour = new Map<number, number>();
      for (const l of dnsLogs) {
        const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
        dnsByHour.set(bucket, (dnsByHour.get(bucket) || 0) + 1);
      }
      existing.baselines.dnsQueriesPerHour = buildBaseline([...dnsByHour.values()]);
    }

    existing.totalEvents = epLogs.length;
    existing.lastUpdated = new Date();
    profileCacheSet(profileKey, existing);
  }
}

async function buildNetworkProfiles(tenantId: string, logs: BladeLog[]): Promise<void> {
  // Network-level baselines (aggregate across all endpoints).
  const profileKey = `network:${tenantId}:global`;
  const existing = profileCache.get(profileKey) || {
    entityId: "global", entityType: "network" as const,
    baselines: {}, lastUpdated: new Date(), totalEvents: 0,
    firstSeen: new Date(logs[0]?.timestamp || Date.now()),
  };

  // Total events per hour
  const eventsByHour = new Map<number, number>();
  for (const l of logs) {
    if ((++_rowN & 2047) === 0) await yieldIfDue();
    const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
    eventsByHour.set(bucket, (eventsByHour.get(bucket) || 0) + 1);
  }
  existing.baselines.totalEventsPerHour = buildBaseline([...eventsByHour.values()]);

  // Unique source IPs per hour
  const srcsByHour = new Map<number, Set<string>>();
  for (const l of logs) {
    if ((++_rowN & 2047) === 0) await yieldIfDue();
    if (!l.sourceIp) continue;
    const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
    if (!srcsByHour.has(bucket)) srcsByHour.set(bucket, new Set());
    srcsByHour.get(bucket)!.add(l.sourceIp);
  }
  existing.baselines.uniqueSourcesPerHour = buildBaseline([...srcsByHour.values()].map(s => s.size));

  // Blocked/denied rate per hour. Same fix: bucket so the resulting
  // Baseline has count>=10 and can actually drive a z-score.
  const blkByHour = new Map<number, { blocked: number; total: number }>();
  for (const l of logs) {
    if ((++_rowN & 2047) === 0) await yieldIfDue();
    const bucket = Math.floor(new Date(l.timestamp).getTime() / 3600000);
    if (!blkByHour.has(bucket)) blkByHour.set(bucket, { blocked: 0, total: 0 });
    const b = blkByHour.get(bucket)!;
    b.total++;
    if (/blocked|denied|reject|drop/i.test((l as any).action || l.message || "")) b.blocked++;
  }
  const hourlyBlockedRates = [...blkByHour.values()].filter(b => b.total > 0).map(b => b.blocked / b.total);
  if (hourlyBlockedRates.length > 0) existing.baselines.blockedRate = buildBaseline(hourlyBlockedRates);

  existing.totalEvents = logs.length;
  existing.lastUpdated = new Date();
  profileCacheSet(profileKey, existing);
}

// ══════════════════════════════════════════════════════════════════════════════
// DETECTORS — organized by MITRE ATT&CK tactic
// Each detector:
//   1. Queries recent logs (last ANALYSIS_WINDOW_MINUTES)
//   2. Compares metrics against entity baselines
//   3. Returns anomalies if z-score exceeds threshold
// ══════════════════════════════════════════════════════════════════════════════

type Detector = (tenantId: string, recentLogs: any[]) => DetectedAnomaly[];

// ── DISCOVERY (TA0007) ───────────────────────────────────────────────────────

function detectPortScan(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  // Group by source IP, count distinct destination ports. Track per-source
  // log refs in the same pass so the relatedLogIds projection at the end is
  // O(1) instead of O(N) per anomaly — the prior `logs.filter(l => l.sourceIp
  // === srcIp)` was N×K where K is the number of sources crossing threshold.
  const bySource = new Map<string, Set<number>>();
  const logsBySource = new Map<string, any[]>();
  for (const l of logs) {
    if (!l.sourceIp || !l.port) continue;
    if (!bySource.has(l.sourceIp)) bySource.set(l.sourceIp, new Set());
    bySource.get(l.sourceIp)!.add(l.port);
    if (!logsBySource.has(l.sourceIp)) logsBySource.set(l.sourceIp, []);
    logsBySource.get(l.sourceIp)!.push(l);
  }

  for (const [srcIp, ports] of bySource) {
    const profile = profileCache.get(`endpoint:${tenantId}:${srcIp}`);
    const baseline = profile?.baselines.distinctPortsPerHour;
    const hasBaseline = !!baseline && baseline.count >= 10;
    const z = hasBaseline ? zScore(ports.size, baseline!, 1.0) : 0;
    // With a baseline: z-score AND the magnitude floor. Cold-start (no baseline):
    // a high absolute floor alone, so recon from a fresh host isn't skipped.
    // zScore is absolute, so require the HIGH side (above baseline). Without it a
    // quiet host — a 10-min port count far BELOW its per-hour mean — trips a large z
    // and raises a false port_scan. Matches the sibling count-based detectors.
    const fires = hasBaseline
      ? (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD && ports.size > 20 && ports.size > baseline!.mean)
      : (ports.size >= CONFIG.COLD_START_PORTS_FLOOR);
    if (fires) {
      anomalies.push({
        entityId: srcIp, entityType: "endpoint",
        detectorName: "port_scan", mitreTactic: "Discovery",
        mitreTechniqueId: "T1046", mitreTechniqueName: "Network Service Discovery",
        severity: hasBaseline ? severityFromZScore(z) : "medium",
        description: hasBaseline
          ? `${srcIp} contacted ${ports.size} distinct ports (baseline: ${Math.round(baseline!.mean)} ± ${Math.round(baseline!.stddev)})`
          : `${srcIp} contacted ${ports.size} distinct ports (no baseline yet — cold-start absolute threshold)`,
        baselineDeviation: z,
        evidence: { distinctPorts: ports.size, baseline: hasBaseline ? baseline!.mean : null, coldStart: !hasBaseline, topPorts: [...ports].slice(0, 20) },
        sourceIp: srcIp, relatedLogIds: (logsBySource.get(srcIp) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

function detectNetworkSweep(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const bySource = new Map<string, Set<string>>();
  const logsBySource = new Map<string, any[]>();

  for (const l of logs) {
    if (!l.sourceIp || !l.destinationIp) continue;
    if (!bySource.has(l.sourceIp)) bySource.set(l.sourceIp, new Set());
    bySource.get(l.sourceIp)!.add(l.destinationIp);
    if (!logsBySource.has(l.sourceIp)) logsBySource.set(l.sourceIp, []);
    logsBySource.get(l.sourceIp)!.push(l);
  }

  for (const [srcIp, dests] of bySource) {
    const profile = profileCache.get(`endpoint:${tenantId}:${srcIp}`);
    const baseline = profile?.baselines.distinctDestsPerHour;
    const hasBaseline = !!baseline && baseline.count >= 10;
    const z = hasBaseline ? zScore(dests.size, baseline!, 1.0) : 0;
    // High-side guard (see detectPortScan): a quiet host below its per-hour dest mean
    // must not raise a false network_sweep off the absolute z-score alone.
    const fires = hasBaseline
      ? (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD && dests.size > 15 && dests.size > baseline!.mean)
      : (dests.size >= CONFIG.COLD_START_DESTS_FLOOR); // cold-start: recon from a fresh host
    if (fires) {
      anomalies.push({
        entityId: srcIp, entityType: "endpoint",
        detectorName: "network_sweep", mitreTactic: "Discovery",
        mitreTechniqueId: "T1018", mitreTechniqueName: "Remote System Discovery",
        severity: hasBaseline ? severityFromZScore(z) : "medium",
        description: hasBaseline
          ? `${srcIp} contacted ${dests.size} distinct hosts (baseline: ${Math.round(baseline!.mean)})`
          : `${srcIp} contacted ${dests.size} distinct hosts (no baseline yet — cold-start absolute threshold)`,
        baselineDeviation: z,
        evidence: { distinctDests: dests.size, baseline: hasBaseline ? baseline!.mean : null, coldStart: !hasBaseline },
        sourceIp: srcIp, relatedLogIds: (logsBySource.get(srcIp) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

function detectConnectionSpike(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const bySource = new Map<string, number>();
  const logsBySource = new Map<string, any[]>();

  for (const l of logs) {
    // Count only OUTBOUND (has destinationIp) logs — the outboundConnsPerHour
    // baseline is built from the same population (see buildBaseline). Counting
    // every sourceIp log (auth/local events too) drew the observed metric from a
    // strictly larger population than the baseline, inflating the z-score into
    // false-positive connection spikes.
    if (!l.sourceIp || !l.destinationIp) continue;
    bySource.set(l.sourceIp, (bySource.get(l.sourceIp) || 0) + 1);
    if (!logsBySource.has(l.sourceIp)) logsBySource.set(l.sourceIp, []);
    logsBySource.get(l.sourceIp)!.push(l);
  }

  for (const [srcIp, connCount] of bySource) {
    const profile = profileCache.get(`endpoint:${tenantId}:${srcIp}`);
    const baseline = profile?.baselines.outboundConnsPerHour;
    if (!baseline || baseline.count < 10) continue;

    // Scale the observed count up to the per-hour baseline scale (mean AND
    // stddev are per-hour). Scaling only the baseline mean down while leaving
    // stddev per-hour inflated the z denominator and silently understated the
    // score, missing real spikes.
    const scaledConnCount = connCount * (60 / CONFIG.ANALYSIS_WINDOW_MINUTES);
    const z = zScore(scaledConnCount, baseline, 1.0);
    // zScore is absolute, so require the HIGH side: a "spike" must be above
    // baseline. Without this a quiet endpoint (far below its baseline) trips a
    // large z and raises a false HIGH connection_spike (and inflates entity
    // risk). Mirrors the count floor in detectPortScan/detectNetworkSweep.
    if (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD && scaledConnCount > baseline.mean) {
      anomalies.push({
        entityId: srcIp, entityType: "endpoint",
        detectorName: "connection_spike", mitreTactic: "Discovery",
        mitreTechniqueId: "T1135", mitreTechniqueName: "Network Share Discovery",
        severity: severityFromZScore(z),
        description: `${srcIp} generated ${connCount} connections in ${CONFIG.ANALYSIS_WINDOW_MINUTES}min (baseline: ~${Math.round(baseline.mean * (CONFIG.ANALYSIS_WINDOW_MINUTES / 60))})`,
        baselineDeviation: z,
        evidence: { connections: connCount, baseline: baseline.mean * (CONFIG.ANALYSIS_WINDOW_MINUTES / 60) },
        sourceIp: srcIp, relatedLogIds: (logsBySource.get(srcIp) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

// ── LATERAL MOVEMENT (TA0008) ────────────────────────────────────────────────

function detectAbnormalRemoteAccess(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const remoteLogs = logs.filter(l =>
    /ssh|rdp|smb|winrm|wmi|psexec|remote/i.test(`${l.protocol} ${l.message} ${l.category}`)
  );

  const byUser = new Map<string, { ips: Set<string>; logs: any[] }>();
  for (const l of remoteLogs) {
    const user = l.user || l.sourceIp || "unknown";
    if (!byUser.has(user)) byUser.set(user, { ips: new Set(), logs: [] });
    const entry = byUser.get(user)!;
    if (l.destinationIp) entry.ips.add(l.destinationIp);
    entry.logs.push(l);
  }

  for (const [user, data] of byUser) {
    const profile = profileCache.get(`user:${tenantId}:${user}`);
    // Score the distinct REMOTE-SERVICE destinations against the same-predicate
    // remoteDestsPerHour baseline (not the all-destinations distinctDestsPerHour,
    // which blunted lateral-movement detection for network-chatty accounts).
    const baseline = profile?.baselines.remoteDestsPerHour;
    if (!baseline || baseline.count < 10) continue;

    const z = zScore(data.ips.size, baseline, 1.0);
    // zScore is absolute, so also require the HIGH side (above baseline) — same
    // guard the sibling detectors (detectConnectionSpike/OutboundVolume/DNS/
    // MassFileAccess) carry. Without it a user far BELOW their normal remote-host
    // count trips a large z and raises a false HIGH abnormal_remote_access
    // anomaly, spawning an alert + BLADE offense and inflating entity risk.
    if (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD && data.ips.size > 3 && data.ips.size > baseline.mean) {
      anomalies.push({
        entityId: user, entityType: "user",
        detectorName: "abnormal_remote_access", mitreTactic: "Lateral Movement",
        mitreTechniqueId: "T1021", mitreTechniqueName: "Remote Services",
        severity: severityFromZScore(z),
        description: `${user} accessed ${data.ips.size} remote hosts via SSH/RDP/SMB (baseline: ${Math.round(baseline.mean)})`,
        baselineDeviation: z,
        evidence: { remoteHosts: [...data.ips], protocols: [...new Set(data.logs.map(l => l.protocol).filter(Boolean))] },
        sourceIp: data.logs[0]?.sourceIp, relatedLogIds: data.logs.slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

function detectUnusualCredentialUse(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  // Users authenticating from new/unusual source IPs
  const authLogs = logs.filter(l => l.category === "authentication" && l.user && l.sourceIp);
  const byUser = new Map<string, Set<string>>();
  const authLogsByUser = new Map<string, any[]>();
  for (const l of authLogs) {
    if (!byUser.has(l.user)) byUser.set(l.user, new Set());
    byUser.get(l.user)!.add(l.sourceIp);
    if (!authLogsByUser.has(l.user)) authLogsByUser.set(l.user, []);
    authLogsByUser.get(l.user)!.push(l);
  }

  for (const [user, ips] of byUser) {
    const profile = profileCache.get(`user:${tenantId}:${user}`);
    const baseline = profile?.baselines.distinctIpsPerHour;
    if (!baseline || baseline.count < 10) continue;

    const z = zScore(ips.size, baseline, 1.0);
    // Absolute z needs a high-side guard (see detectAbnormalRemoteAccess): a user
    // authenticating from FEWER distinct IPs than their baseline must not trip a
    // false unusual_credential_use anomaly on the below-baseline deviation.
    if (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD && ips.size > 3 && ips.size > baseline.mean) {
      anomalies.push({
        entityId: user, entityType: "user",
        detectorName: "unusual_credential_use", mitreTactic: "Lateral Movement",
        mitreTechniqueId: "T1078", mitreTechniqueName: "Valid Accounts",
        severity: severityFromZScore(z),
        description: `${user} authenticated from ${ips.size} distinct IPs (baseline: ${Math.round(baseline.mean)})`,
        baselineDeviation: z,
        evidence: { sourceIps: [...ips], baseline: baseline.mean },
        sourceIp: [...ips][0], relatedLogIds: (authLogsByUser.get(user) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

// ── COMMAND & CONTROL (TA0011) ───────────────────────────────────────────────

function detectBeaconing(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  // Look for periodic connections to the same destination (C2 beaconing).
  // Track per-pair logs alongside timestamps so the relatedLogIds lookup
  // at the end is O(1) instead of O(N) per anomaly.
  const connPairs = new Map<string, number[]>(); // "src->dst" -> timestamps
  const logsByPair = new Map<string, any[]>();
  for (const l of logs) {
    if (!l.sourceIp || !l.destinationIp) continue;
    const key = `${l.sourceIp}->${l.destinationIp}`;
    if (!connPairs.has(key)) connPairs.set(key, []);
    connPairs.get(key)!.push(new Date(l.timestamp).getTime());
    if (!logsByPair.has(key)) logsByPair.set(key, []);
    logsByPair.get(key)!.push(l);
  }

  for (const [pair, timestamps] of connPairs) {
    if (timestamps.length < 5) continue;
    timestamps.sort((a, b) => a - b);

    // Calculate inter-arrival times
    const intervals: number[] = [];
    for (let i = 1; i < timestamps.length; i++) {
      intervals.push(timestamps[i] - timestamps[i - 1]);
    }

    // Beaconing = low variance in inter-arrival times
    const intervalBaseline = buildBaseline(intervals);
    const rawCoV = intervalBaseline.stddev / Math.max(intervalBaseline.mean, 1);
    const coeffOfVariation = isFinite(rawCoV) ? rawCoV : 1; // default to high variance on invalid data

    // CoV < 0.3 with 5+ connections = likely beaconing. Require a realistic period
    // floor (≥1s): bulk/batch-imported logs that share (or near-share) a timestamp
    // give intervals ≈ 0 → mean ≈ 0, CoV = 0 — a degenerate "beaconing every ~0s"
    // false positive. Real C2 beacons have a non-trivial interval. Upper bound is
    // 60min (was 10min): the detector now runs over the wider BEACON_WINDOW, so a
    // slow 5-60min-jittered beacon can accumulate ≥5 samples and be caught.
    if (coeffOfVariation < 0.3 && timestamps.length >= 5 && intervalBaseline.mean >= 1000 && intervalBaseline.mean <= 3600000) {
      const [src, dst] = pair.split("->");
      anomalies.push({
        entityId: src, entityType: "endpoint",
        detectorName: "beaconing", mitreTactic: "Command and Control",
        mitreTechniqueId: "T1071", mitreTechniqueName: "Application Layer Protocol",
        severity: coeffOfVariation < 0.1 ? "high" : "medium",
        description: `${src} beaconing to ${dst} every ~${Math.round(intervalBaseline.mean / 1000)}s (${timestamps.length} connections, CoV=${coeffOfVariation.toFixed(2)})`,
        baselineDeviation: (0.3 - coeffOfVariation) / 0.1, // Higher = more regular
        evidence: { destination: dst, connectionCount: timestamps.length, avgIntervalSec: Math.round(intervalBaseline.mean / 1000), coeffOfVariation },
        sourceIp: src, destinationIp: dst,
        relatedLogIds: (logsByPair.get(pair) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

function detectAbnormalDNS(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  // Drop the bare `query` alternative — it matched non-DNS logs ("query executed",
  // SQL/API query lines), inflating totalDNSBySource (the failRate denominator) and
  // thus SUPPRESSING the DGA/C2 detector. This predicate (category/protocol==="dns"
  // OR a dns/nxdomain message match) MUST stay in lockstep with the dnsQueriesPerHour
  // baseline builder (buildEndpointProfiles) — the volume-spike numerator below is
  // z-scored against that baseline, so a mismatch inflates z and false-fires.
  const dnsLogs = logs.filter(l => l.category === "dns" || l.protocol === "dns" || /\bdns\b|nxdomain/i.test(l.message || ""));
  if (dnsLogs.length === 0) return anomalies;

  // Failed/NXDOMAIN DNS queries per source. Same N×K → N×1 fix as the
  // network detectors: bucket per-source logs in the aggregation pass so
  // each anomaly's relatedLogIds is an O(1) lookup, not an O(N) filter.
  const failedDNSBySource = new Map<string, number>();
  const totalDNSBySource = new Map<string, number>();
  const dnsLogsBySource = new Map<string, any[]>();

  for (const l of dnsLogs) {
    const src = l.sourceIp || "unknown";
    totalDNSBySource.set(src, (totalDNSBySource.get(src) || 0) + 1);
    if (/nxdomain|fail|error|refused|timeout/i.test(l.message || "")) {
      failedDNSBySource.set(src, (failedDNSBySource.get(src) || 0) + 1);
    }
    if (!dnsLogsBySource.has(src)) dnsLogsBySource.set(src, []);
    dnsLogsBySource.get(src)!.push(l);
  }

  // High failed-DNS rate = possible DGA/C2 — over the sources that HAD failures.
  for (const [src, failedCount] of failedDNSBySource) {
    const total = totalDNSBySource.get(src) || 1;
    const failRate = failedCount / total;
    if (failRate > 0.5 && failedCount > 10) {
      anomalies.push({
        entityId: src, entityType: "endpoint",
        detectorName: "abnormal_dns", mitreTactic: "Command and Control",
        mitreTechniqueId: "T1568", mitreTechniqueName: "Dynamic Resolution",
        severity: failRate > 0.8 ? "high" : "medium",
        description: `${src} has ${Math.round(failRate * 100)}% DNS failure rate (${failedCount}/${total} queries) — possible DGA/C2`,
        baselineDeviation: failRate * 10,
        evidence: { failedQueries: failedCount, totalQueries: total, failRate },
        sourceIp: src, relatedLogIds: (dnsLogsBySource.get(src) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }

  // DNS volume spike (T1071.004 DNS Tunneling) — over ALL DNS sources, not just those
  // with failures. Classic DNS tunneling/exfil uses SUCCESSFUL queries (the attacker's
  // authoritative server answers, so no NXDOMAIN), so a high-volume tunneling host with
  // zero failures never appeared in failedDNSBySource and its spike was never scored —
  // exactly the case this detector exists to catch.
  for (const [src, total] of totalDNSBySource) {
    const profile = profileCache.get(`endpoint:${tenantId}:${src}`);
    const baseline = profile?.baselines.dnsQueriesPerHour;
    if (!baseline || baseline.count < 10) continue;
    const scaledTotal = total * (60 / CONFIG.ANALYSIS_WINDOW_MINUTES);
    const z = zScore(scaledTotal, baseline, 1.0);
    // High side only — a volume "spike" must exceed baseline (see detectConnectionSpike).
    if (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD && scaledTotal > baseline.mean) {
      anomalies.push({
        entityId: src, entityType: "endpoint",
        detectorName: "dns_volume_spike", mitreTactic: "Command and Control",
        mitreTechniqueId: "T1071.004", mitreTechniqueName: "DNS Tunneling",
        severity: severityFromZScore(z),
        description: `${src} generated ${total} DNS queries in ${CONFIG.ANALYSIS_WINDOW_MINUTES}min (baseline: ~${Math.round(baseline.mean)}/hr)`,
        baselineDeviation: z,
        evidence: { queries: total, baselinePerHour: baseline.mean },
        sourceIp: src, relatedLogIds: (dnsLogsBySource.get(src) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

// ── EXFILTRATION (TA0010) ────────────────────────────────────────────────────

function detectUnusualOutboundVolume(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  // Use message length as data volume proxy. Build per-source aggregates
  // (volume, event count, log refs) in a single pass — the prior version
  // ran `logs.filter` once for the eventCount and once again per anomaly
  // for relatedLogIds, both O(N) per source.
  const volumeBySource = new Map<string, number>();
  const eventCountBySource = new Map<string, number>();
  const logsBySource = new Map<string, any[]>();
  for (const l of logs) {
    // Outbound-only (has destinationIp) to match the outboundConnsPerHour
    // baseline this is z-scored against — otherwise non-connection logs inflate
    // the count into a false Exfiltration/T1048 detection (same fix as
    // detectConnectionSpike).
    if (!l.sourceIp || !l.destinationIp) continue;
    volumeBySource.set(l.sourceIp, (volumeBySource.get(l.sourceIp) || 0) + (l.message || "").length);
    eventCountBySource.set(l.sourceIp, (eventCountBySource.get(l.sourceIp) || 0) + 1);
    if (!logsBySource.has(l.sourceIp)) logsBySource.set(l.sourceIp, []);
    logsBySource.get(l.sourceIp)!.push(l);
  }

  for (const [srcIp, volume] of volumeBySource) {
    const profile = profileCache.get(`endpoint:${tenantId}:${srcIp}`);
    // Score the DATA VOLUME against the outbound-bytes baseline — NOT the connection
    // count against outboundConnsPerHour (that made this a duplicate of
    // detectConnectionSpike: it double-charged risk for one behavior and never fired on
    // the canonical low-connection/high-volume exfil the T1048 detector exists to catch).
    const baseline = profile?.baselines.outboundBytesPerHour;
    if (!baseline || baseline.count < 10) continue;

    const eventCount = eventCountBySource.get(srcIp) ?? 0;
    // Scale the observed volume up to the per-hour baseline scale (mean AND stddev are
    // per-hour) so they share one scale (see detectConnectionSpike).
    const scaledVolume = volume * (60 / CONFIG.ANALYSIS_WINDOW_MINUTES);
    const z = zScore(scaledVolume, baseline);

    // Exfiltration volume is a HIGH-side anomaly; the absolute z-score must be
    // paired with an above-baseline check or a quiet endpoint would be flagged
    // as unusual outbound volume (see detectConnectionSpike).
    if (z >= CONFIG.HIGH_SEVERITY_ZSCORE && scaledVolume > baseline.mean) {
      anomalies.push({
        entityId: srcIp, entityType: "endpoint",
        detectorName: "unusual_outbound_volume", mitreTactic: "Exfiltration",
        mitreTechniqueId: "T1048", mitreTechniqueName: "Exfiltration Over Alternative Protocol",
        severity: severityFromZScore(z),
        description: `${srcIp} sent abnormal outbound data volume (~${Math.round(volume)} bytes across ${eventCount} events in ${CONFIG.ANALYSIS_WINDOW_MINUTES}min, baseline: ~${Math.round(baseline.mean * (CONFIG.ANALYSIS_WINDOW_MINUTES / 60))} bytes)`,
        baselineDeviation: z,
        evidence: { dataVolume: volume, eventCount, baseline: baseline.mean * (CONFIG.ANALYSIS_WINDOW_MINUTES / 60) },
        sourceIp: srcIp, relatedLogIds: (logsBySource.get(srcIp) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

// ── CREDENTIAL ACCESS (TA0006) ───────────────────────────────────────────────

function detectBruteForce(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  // Walk all auth events once — both failures (for byUser counts) and
  // successes (so we can compute the cycle's actual fail-rate per user
  // and compare against the user's baseline failedAuthRate).
  const byUser = new Map<string, { count: number; totalAuth: number; ips: Set<string>; logs: any[] }>();
  for (const l of logs) {
    if (l.category !== "authentication") continue;
    const user = l.user || "unknown";
    if (!byUser.has(user)) byUser.set(user, { count: 0, totalAuth: 0, ips: new Set(), logs: [] });
    const entry = byUser.get(user)!;
    entry.totalAuth++;
    if (isAuthFailure(l.message)) {
      entry.count++;
      if (l.sourceIp) entry.ips.add(l.sourceIp);
      entry.logs.push(l);
    }
  }

  for (const [user, data] of byUser) {
    if (data.count < 5) continue; // Minimum threshold

    // Baseline-aware severity bump. Prior to this the `baseline` read was
    // dead — fetched but never used, leaving brute-force severity purely
    // count-based. failedAuthRate is a real per-HOUR failure-rate distribution
    // (built on the same short-window scale as this detector's 10-min cycle
    // rate, so the z-score is comparable), letting us bump severity one tier
    // when the deviation is extreme (z ≥ HIGH = 4σ). Catches stealthy
    // spraying where the count alone falls under the medium threshold
    // but the rate is wildly out of line with the user's baseline.
    const profile = profileCache.get(`user:${tenantId}:${user}`);
    const baseline = profile?.baselines.failedAuthRate;
    const cycleRate = data.totalAuth > 0 ? data.count / data.totalAuth : 0;
    const baselineZ = baseline && baseline.count >= 10 ? zScore(cycleRate, baseline) : 0;

    let severity: "critical" | "high" | "medium" | "low" =
      data.count >= 50 ? "critical" : data.count >= 20 ? "high" : data.count >= 10 ? "medium" : "low";
    if (baselineZ >= CONFIG.HIGH_SEVERITY_ZSCORE && cycleRate > baseline!.mean) {
      // Bump up one tier when the baseline deviation is extreme — but ONLY on the HIGH
      // side. zScore() is an ABSOLUTE deviation, so without the `cycleRate > mean` guard a
      // user failing auth far BELOW its own baseline (e.g. a fixed service account whose
      // creds got repaired) would be escalated to critical and spawn a spurious alert +
      // BLADE offense. Every sibling z-score detector pairs the bump with this same guard.
      severity = severity === "low" ? "medium" : severity === "medium" ? "high" : "critical";
    }

    anomalies.push({
      entityId: user, entityType: "user",
      detectorName: data.ips.size > 3 ? "password_spray" : "brute_force",
      mitreTactic: "Credential Access",
      mitreTechniqueId: data.ips.size > 3 ? "T1110.003" : "T1110.001",
      mitreTechniqueName: data.ips.size > 3 ? "Password Spraying" : "Password Guessing",
      severity,
      description: `${data.count} failed auth attempts against ${user} from ${data.ips.size} source(s) in ${CONFIG.ANALYSIS_WINDOW_MINUTES}min${baselineZ > 0 ? ` (baseline z=${baselineZ.toFixed(1)})` : ""}`,
      baselineDeviation: baselineZ > 0 ? baselineZ : data.count / 5,
      evidence: { failedAttempts: data.count, sourceIps: [...data.ips], isSpray: data.ips.size > 3, baselineZ },
      sourceIp: [...data.ips][0], relatedLogIds: data.logs.slice(0, 10).map(l => l.id),
    });
  }

  // Password spraying (T1110.003): ONE source tries a small number of passwords
  // against MANY distinct accounts. The per-user grouping above (≥5 failures/user)
  // structurally cannot see it — a spray is ~1 failure per account, so every
  // per-user group is skipped and the attack is silently missed. Aggregate the
  // same auth FAILURES by SOURCE and count DISTINCT targeted accounts; fire when
  // one source failed against many accounts even though no single account crossed
  // the per-user threshold. (Distinct from the per-user detector's ips.size>3
  // branch above, which is one account guessed from many IPs — the opposite axis.)
  const bySprayScr = new Map<string, { users: Set<string>; count: number; logs: any[]; ip?: string }>();
  for (const l of logs) {
    if (l.category !== "authentication" || !isAuthFailure(l.message)) continue;
    const src = l.sourceIp || l.source || "unknown";
    if (src === "unknown") continue;
    let e = bySprayScr.get(src);
    if (!e) { e = { users: new Set(), count: 0, logs: [], ip: l.sourceIp || undefined }; bySprayScr.set(src, e); }
    e.count++;
    e.users.add(l.user || "unknown");
    if (e.logs.length < 10) e.logs.push(l);
  }
  const SPRAY_MIN_USERS = 10; // distinct accounts hit from one source in the window
  for (const [src, data] of bySprayScr) {
    if (data.users.size < SPRAY_MIN_USERS) continue;
    const severity: "critical" | "high" | "medium" =
      data.users.size >= 30 ? "critical" : data.users.size >= 18 ? "high" : "medium";
    anomalies.push({
      entityId: src, entityType: "endpoint",
      detectorName: "password_spray", mitreTactic: "Credential Access",
      mitreTechniqueId: "T1110.003", mitreTechniqueName: "Password Spraying",
      severity,
      description: `Password spraying: ${data.count} failed auth attempts against ${data.users.size} distinct accounts from ${src} in ${CONFIG.ANALYSIS_WINDOW_MINUTES}min`,
      baselineDeviation: data.users.size / SPRAY_MIN_USERS,
      evidence: { distinctUsers: data.users.size, failedAttempts: data.count, targetedUsers: [...data.users].slice(0, 50) },
      sourceIp: data.ip, relatedLogIds: data.logs.map(l => l.id),
    });
  }
  return anomalies;
}

function detectCredentialDumping(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  // Detect LSASS access, SAM/NTDS.dit dumping, shadow file reads, and the common
  // dumping tools. Two fixes vs. the prior pattern:
  //  - the bare `sam\b` matched the NAME "sam" (a user "sam", host "SAM01",
  //    "user sam logged in") → a spurious CRITICAL credential_dumping offense. SAM
  //    now requires a dumping context (reg save / hive / hklm\sam / \sam path), and
  //    bare `shadow` (which matched "shadow copy" and usernames) is anchored to the
  //    Linux `/etc/shadow` read.
  //  - added the tool/technique keywords a real dump often shows instead of the
  //    literal "lsass" (procdump, comsvcs.dll, secretsdump, dcsync, nanodump, esentutl,
  //    vssadmin create/expose shadow) — their absence was a silent miss.
  //  - the shadow-copy branch requires a CREATE/EXPOSE verb (the credential-access
  //    precursor: snapshot a volume to copy the locked NTDS.dit/SAM). It must NOT
  //    match `vssadmin delete shadows` — that is ransomware/impact (T1490 Inhibit
  //    System Recovery), covered by the impact detectors — else a destructive
  //    ransomware command was mislabeled as a critical T1003 credential-dumping
  //    alert with the wrong tactic, technique, and response guidance.
  const suspiciousLogs = logs.filter(l => {
    const msg = (l.message || "").slice(0, 4096).toLowerCase();
    return /lsass|ntds\.dit|mimikatz|sekurlsa|hashdump|secretsdump|dcsync|procdump|comsvcs\.dll|nanodump|esentutl.*ntds|reg(\.exe)?\s+save[^\n]{0,40}\b(sam|system|security)\b|\bsam\b[^\n]{0,20}(hive|hklm)|hklm\\+sam|[\\/]etc[\\/]shadow|vssadmin[^\n]{0,40}\b(create|expose)\b[^\n]{0,40}shadow|credential[^\n]{0,20}dump/i.test(msg) ||
           (l.category === "credential_access");
  });

  if (suspiciousLogs.length > 0) {
    const bySource = new Map<string, any[]>();
    for (const l of suspiciousLogs) {
      const src = l.sourceIp || l.source || "unknown";
      if (!bySource.has(src)) bySource.set(src, []);
      bySource.get(src)!.push(l);
    }

    for (const [src, srcLogs] of bySource) {
      anomalies.push({
        entityId: src, entityType: "endpoint",
        detectorName: "credential_dumping", mitreTactic: "Credential Access",
        mitreTechniqueId: "T1003", mitreTechniqueName: "OS Credential Dumping",
        severity: "critical",
        description: `Credential dumping indicators detected on ${src}: ${srcLogs.map(l => l.message?.substring(0, 80)).join("; ")}`,
        baselineDeviation: 10, // Always critical
        evidence: { indicators: srcLogs.map(l => l.message?.substring(0, 200)) },
        sourceIp: srcLogs[0]?.sourceIp, relatedLogIds: srcLogs.slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

// ── DEFENSE EVASION (TA0005) ─────────────────────────────────────────────────

function detectLogClearing(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  const clearingLogs = logs.filter(l => {
    // Cap the input and use a bounded span for the multi-segment branch — an uncapped
    // attacker message against `event.*log.*delete` (two greedy stars) is O(n²).
    const msg = (l.message || "").slice(0, 4096).toLowerCase();
    // Strong, unambiguous clear-log indicators.
    const clearKeyword = /log[^\n]{0,40}clear|clear[^\n]{0,40}log|event[^\n]{0,80}log[^\n]{0,80}delete|audit[^\n]{0,40}clear|wevtutil\s+cl\b|clear-eventlog/i.test(msg);
    // `rm.*\.log` previously matched "confiRMed …app.log" (rm inside a word) — require
    // `rm` as a COMMAND (word-bounded) followed by a .log path.
    const rmLog = /\brm\b\s+[^\n]*\.log/i.test(msg);
    // Windows Security event 1102 (audit log cleared) — bare `1102` matched any
    // substring (byte counts, ids like abc1102). Require the number word-bounded AND
    // a log/audit/security context token so a random 1102 can't raise a CRITICAL.
    const evt1102 = /\b1102\b/.test(msg) && /(event|audit|security|windows)/i.test(msg);
    return clearKeyword || rmLog || evt1102 || l.category === "defense_evasion";
  });

  for (const l of clearingLogs) {
    anomalies.push({
      entityId: l.user || l.sourceIp || "unknown", entityType: "user",
      detectorName: "log_clearing", mitreTactic: "Defense Evasion",
      mitreTechniqueId: "T1070.001", mitreTechniqueName: "Clear Windows Event Logs",
      severity: "critical",
      description: `Log clearing detected: ${l.message?.substring(0, 200)}`,
      baselineDeviation: 10,
      evidence: { source: l.source, user: l.user, hostname: l.source },
      sourceIp: l.sourceIp, relatedLogIds: [l.id],
    });
  }
  return anomalies;
}

function detectSecurityToolDisabled(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  const disabledLogs = logs.filter(l => {
    const msg = (l.message || "").slice(0, 4096).toLowerCase();
    return /av.*disabled|antivirus.*stopped|firewall.*disabled|defender.*off|tamper.*protect|security.*service.*stop|edr.*uninstall/i.test(msg);
  });

  for (const l of disabledLogs) {
    anomalies.push({
      entityId: l.source || l.sourceIp || "unknown", entityType: "endpoint",
      detectorName: "security_tool_disabled", mitreTactic: "Defense Evasion",
      mitreTechniqueId: "T1562.001", mitreTechniqueName: "Disable or Modify Tools",
      severity: "high",
      description: `Security tool disabled: ${l.message?.substring(0, 200)}`,
      baselineDeviation: 8,
      evidence: { source: l.source, hostname: l.source },
      sourceIp: l.sourceIp, relatedLogIds: [l.id],
    });
  }
  return anomalies;
}

// ── EXECUTION (TA0002) ───────────────────────────────────────────────────────

function detectSuspiciousExecution(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  const execLogs = logs.filter(l => {
    const msg = (l.message || "").slice(0, 4096).toLowerCase();
    return /powershell.*-enc|cmd.*\/c.*whoami|certutil.*-urlcache|bitsadmin.*\/transfer|mshta|regsvr32.*\/s.*\/u|rundll32/i.test(msg) ||
           (l.category === "execution" && /encoded|obfuscat|bypass|download/i.test(msg));
  });

  for (const l of execLogs) {
    anomalies.push({
      entityId: l.source || l.sourceIp || "unknown", entityType: "endpoint",
      detectorName: "suspicious_execution", mitreTactic: "Execution",
      mitreTechniqueId: "T1059", mitreTechniqueName: "Command and Scripting Interpreter",
      severity: "high",
      description: `Suspicious command execution: ${l.message?.substring(0, 200)}`,
      baselineDeviation: 8,
      evidence: { command: l.message?.substring(0, 500), user: l.user, hostname: l.source },
      sourceIp: l.sourceIp, relatedLogIds: [l.id],
    });
  }
  return anomalies;
}

// ── PERSISTENCE (TA0003) ─────────────────────────────────────────────────────

function detectPersistenceMechanisms(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  const persistLogs = logs.filter(l => {
    const msg = (l.message || "").slice(0, 4096).toLowerCase();
    // Windows Service-Install event 7045 — bare `7045` matched ANY substring
    // (byte counts, ids like "17045", "a7045b"), firing a false persistence
    // anomaly and inflating the entity's risk with noise. Require it word-bounded
    // AND a service/event context token, mirroring the evt1102 gate in
    // detectLogClearing and the word-bounded event IDs in detectPrivilegeEscalation.
    const evt7045 = /\b7045\b/.test(msg) && /(service|event|scm|install)/i.test(msg);
    return /scheduled.*task.*create|schtasks.*\/create|service.*install|new-service|registry.*run|autostart|crontab.*-e|systemctl.*enable/i.test(msg) ||
           evt7045 ||
           l.category === "persistence";
  });

  for (const l of persistLogs) {
    anomalies.push({
      entityId: l.source || l.sourceIp || "unknown", entityType: "endpoint",
      detectorName: "persistence_mechanism", mitreTactic: "Persistence",
      mitreTechniqueId: "T1053", mitreTechniqueName: "Scheduled Task/Job",
      severity: "medium",
      description: `Persistence mechanism detected: ${l.message?.substring(0, 200)}`,
      baselineDeviation: 5,
      evidence: { source: l.source, hostname: l.source, user: l.user },
      sourceIp: l.sourceIp, relatedLogIds: [l.id],
    });
  }
  return anomalies;
}

// ── PRIVILEGE ESCALATION (TA0004) ────────────────────────────────────────────

function detectPrivilegeEscalation(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  const privLogs = logs.filter(l => {
    const msg = (l.message || "").slice(0, 4096).toLowerCase();
    // Event IDs are word-bounded so a stray "4672" substring (byte counts, ids)
    // can't match. Added the group-membership-add commands (net localgroup … /add,
    // Add-LocalGroupMember) so a Linux/command-shape escalation with no Windows
    // event id is still captured — these are the decisive single-event indicators.
    return /sudo\s+[^\n]*\broot\b|\bsu\s+-|\b(4672|4728|4732|4756)\b|net\s+(local)?group[^\n]{0,60}\/\s*add|add-localgroupmember[^\n]{0,40}admin|admin[^\n]{0,40}group[^\n]{0,20}add|privilege[^\n]{0,20}escalat|token[^\n]{0,20}manipul|runas/i.test(msg) ||
           l.category === "privilege" || l.category === "privilege_escalation";
  });

  // A DECISIVE single event — adding an account to a privileged group (4728/4732/
  // 4756, net localgroup …/add, Add-LocalGroupMember …admin) — is unambiguous
  // escalation on its own. The old `< 2` gate silently missed a lone such event
  // (attackers usually escalate once). Low-fidelity keyword hits (sudo/su/runas/
  // "privilege escalation" text) still need ≥2 to fire, for noise control.
  const isDecisive = (m: string) =>
    /\b(4728|4732|4756)\b|net\s+(local)?group[^\n]{0,60}\/\s*add|add-localgroupmember[^\n]{0,40}admin/i.test(m);

  const byUser = new Map<string, any[]>();
  for (const l of privLogs) {
    const user = l.user || "unknown";
    if (!byUser.has(user)) byUser.set(user, []);
    byUser.get(user)!.push(l);
  }

  for (const [user, userLogs] of byUser) {
    const decisive = userLogs.some(l => isDecisive((l.message || "").toLowerCase()));
    if (userLogs.length < 2 && !decisive) continue;
    anomalies.push({
      entityId: user, entityType: "user",
      detectorName: "privilege_escalation", mitreTactic: "Privilege Escalation",
      mitreTechniqueId: "T1548", mitreTechniqueName: "Abuse Elevation Control Mechanism",
      severity: userLogs.length >= 5 ? "high" : decisive ? "high" : "medium",
      description: `${user} triggered ${userLogs.length} privilege escalation event(s)${decisive ? " incl. a privileged-group membership change" : ""} in ${CONFIG.ANALYSIS_WINDOW_MINUTES}min`,
      baselineDeviation: userLogs.length,
      evidence: { eventCount: userLogs.length, decisive, events: userLogs.map(l => l.message?.substring(0, 100)) },
      sourceIp: userLogs[0]?.sourceIp, relatedLogIds: userLogs.slice(0, 10).map(l => l.id),
    });
  }
  return anomalies;
}

// ── UNUSUAL TIMING ───────────────────────────────────────────────────────────

function detectUnusualLoginHours(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const authLogs = logs.filter(l => l.category === "authentication" && l.user);

  for (const l of authLogs) {
    const user = l.user!;
    const profile = profileCache.get(`user:${tenantId}:${user}`);
    const baseline = profile?.baselines.loginHour;
    if (!baseline || baseline.count < 20) continue;

    const hour = new Date(l.timestamp).getHours();
    // Circular z: distance on the 24-hour clock (not linear subtraction) over
    // the circular stddev. A 23:00 login against a midnight baseline is 1h away,
    // not 23h — linear scoring produced ~23σ false positives for night-shift and
    // around-midnight users.
    if (baseline.stddev <= 0 || !isFinite(baseline.stddev)) continue;
    // Floor the login-hour stddev at 1.0h. A user whose logins cluster in one
    // integer hour yields a circular stddev of ~0.001, so a benign login one hour
    // off scored z = 1/0.001 = 1000 → a CRITICAL anomaly + BLADE offense every
    // day; hence a floor. But the earlier 0.5h floor was itself too low for
    // tight baselines: login hours are QUANTIZED to whole hours (getHours(), and
    // the baseline is built from the same integer samples), so for a
    // perfectly-regular user (stddev ≈ 0, floored) a login just 1.25h off mean
    // fired (z ≥ 2.5), 2h off read "high" (z 4) and a lunch-return 3h off read
    // CRITICAL (z 6) — recurring false anomalies for exactly the most regular
    // users. With a 1.0h floor and the same thresholds, a tight-baseline user
    // fires only from 2.5h off (medium), 4h reads high and ≥6h (opposite-shift
    // territory) reads critical — real off-schedule access still lands, ±2h of
    // ordinary human jitter no longer pages anyone. Users with genuinely wide
    // baselines (stddev > 1h) are untouched by the floor, as before.
    const stddevHours = Math.max(baseline.stddev, 1.0);
    const z = circularHourDistance(hour, baseline.mean) / stddevHours;

    if (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD) {
      anomalies.push({
        entityId: user, entityType: "user",
        // Off-baseline login TIMING by an otherwise-valid account maps to Valid
        // Accounts, not Masquerading (T1036 is disguising files/processes — an
        // unrelated technique that mis-buckets these for analysts pivoting on ATT&CK).
        detectorName: "unusual_login_hours", mitreTactic: "Initial Access",
        mitreTechniqueId: "T1078", mitreTechniqueName: "Valid Accounts",
        severity: severityFromZScore(z),
        description: `${user} authenticated at unusual hour ${hour}:00 (baseline: ${Math.round(baseline.mean)}:00 ± ${Math.round(baseline.stddev)}h)`,
        baselineDeviation: z,
        evidence: { loginHour: hour, baselineMeanHour: baseline.mean, baselineStddev: baseline.stddev },
        sourceIp: l.sourceIp, relatedLogIds: [l.id],
      });
    }
  }
  return anomalies;
}

function detectDataStaging(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const stagingPatterns = /\/(tmp|temp|var\/tmp|dev\/shm|AppData\/Local\/Temp|ProgramData\/Temp)\//i;
  const archivePatterns = /\.(zip|tar|gz|7z|rar|bz2)\b/i;

  const byUser = new Map<string, { stagingCount: number; archiveCount: number; logs: any[] }>();
  for (const l of logs) {
    if (!l.user || !l.message) continue;
    const isStaging = stagingPatterns.test(l.message);
    // Verb stems are PREFIXES — a trailing `\b` was fatal: `\bcreat\b` never
    // matches "create"/"created"/"creating" (the 't' is mid-word), `\bwrit\b`
    // never matches "write"/"written", `\bmov\b` never matches "moved"/"moving",
    // so the ONLY thing that ever matched was the exact word "copy". The whole
    // archive-staging axis of this T1074 detector (attackers zip/rar/tar collected
    // data before exfil, frequently OUTSIDE a temp dir so the staging-path branch
    // misses it) was therefore inert. Anchor only the start of each stem so real
    // conjugations match; still gated by the archive-extension test above and the
    // ≥3 count below, so broadening the verb can't fire on everything.
    const isArchive = archivePatterns.test(l.message) && /\b(creat|wrote|writ|copy|copie|mov|archiv|compress)/i.test(l.message);
    if (!isStaging && !isArchive) continue;
    if (!byUser.has(l.user)) byUser.set(l.user, { stagingCount: 0, archiveCount: 0, logs: [] });
    const u = byUser.get(l.user)!;
    if (isStaging) u.stagingCount++;
    if (isArchive) u.archiveCount++;
    u.logs.push(l);
  }

  for (const [user, data] of byUser) {
    if (data.stagingCount >= 5 || data.archiveCount >= 3) {
      const severity = (data.stagingCount >= 15 || data.archiveCount >= 8) ? "high" : "medium";
      anomalies.push({
        entityId: user, entityType: "user",
        detectorName: "data_staging", mitreTactic: "Collection",
        mitreTechniqueId: "T1074.001", mitreTechniqueName: "Data Staged: Local Data Staging",
        severity,
        description: `User "${user}" wrote ${data.stagingCount} files to staging directories and created ${data.archiveCount} archives — possible data staging before exfiltration`,
        baselineDeviation: data.stagingCount + data.archiveCount * 2,
        evidence: { stagingCount: data.stagingCount, archiveCount: data.archiveCount },
        relatedLogIds: data.logs.slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

// Internal / non-routable addresses are never "travel" — a VPN pool, NAT, or DHCP
// lease change swaps the private source IP without the user moving. Mirrors the
// asset engine's private ranges (IPv4 RFC-1918/loopback/link-local/CGNAT + IPv6
// loopback/link-local/ULA).
function isPrivateOrLocalIp(ip: string): boolean {
  // One definition, in ipScope.ts (EX63-006). The ninth copy of this
  // predicate in server/, and the one impossible-travel depends on: a
  // non-public source IP must not be treated as a location, and this copy
  // read 0.0.0.0, 240/4 and the TEST-NET ranges as real places to travel
  // from.
  return isPrivateOrReservedIp(ip);
}
// Two public IPs in the same /24 (IPv4) or /48 (IPv6) are almost certainly the same
// egress pool (proxy/VPN concentrator, carrier NAT), not two locations.
function sameEgressBlock(a: string, b: string): boolean {
  if (a.includes(":") && b.includes(":")) {
    const ah = a.split(":"), bh = b.split(":");
    return ah[0] === bh[0] && ah[1] === bh[1] && ah[2] === bh[2];
  }
  const am = a.match(/^(\d+)\.(\d+)\.(\d+)\./), bm = b.match(/^(\d+)\.(\d+)\.(\d+)\./);
  return !!am && !!bm && am[1] === bm[1] && am[2] === bm[2] && am[3] === bm[3];
}

function detectImpossibleTravel(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  // Require a PUBLIC source IP: an internal IP change (VPN/NAT/DHCP) is not travel,
  // and was the dominant false-positive source for this geo-less heuristic.
  const authLogs = logs.filter(l =>
    /\b(login|logon|auth|signed.in|session.start)\b/i.test(l.message || "") && l.user && l.sourceIp && !isPrivateOrLocalIp(l.sourceIp)
  );

  // Group by user, find successive logins from different IPs within a short window
  const byUser = new Map<string, { ip: string; ts: Date; logId: string }[]>();
  for (const l of authLogs) {
    const ts = new Date(l.timestamp);
    if (isNaN(ts.getTime())) continue;
    if (!byUser.has(l.user)) byUser.set(l.user, []);
    byUser.get(l.user)!.push({ ip: l.sourceIp, ts, logId: l.id });
  }

  for (const [user, events] of byUser) {
    if (events.length < 2) continue;
    events.sort((a, b) => a.ts.getTime() - b.ts.getTime());
    for (let i = 1; i < events.length; i++) {
      const prev = events[i - 1];
      const curr = events[i];
      if (prev.ip === curr.ip) continue;
      // Same egress block (proxy/VPN/carrier-NAT pool) is not travel.
      if (sameEgressBlock(prev.ip, curr.ip)) continue;
      const gapMinutes = (curr.ts.getTime() - prev.ts.getTime()) / 60000;
      // Flag if same user logged in from 2 different public IPs within 30 minutes.
      if (gapMinutes <= 30 && gapMinutes >= 0) {
        anomalies.push({
          entityId: user, entityType: "user",
          detectorName: "impossible_travel", mitreTactic: "Initial Access",
          mitreTechniqueId: "T1078", mitreTechniqueName: "Valid Accounts",
          // Geo-inferred without a geolocation DB (distinct public IPs, short gap):
          // downgraded from critical/high to high/medium to reflect that a mobile
          // handoff (cellular↔Wi-Fi) can still produce two distinct public IPs.
          severity: gapMinutes <= 5 ? "high" : "medium",
          description: `Possible impossible travel for "${user}": login from ${prev.ip} then ${curr.ip} only ${Math.round(gapMinutes)} minutes apart (distinct public networks; not geo-verified)`,
          baselineDeviation: 10,
          evidence: { fromIp: prev.ip, toIp: curr.ip, gapMinutes: Math.round(gapMinutes), geoVerified: false },
          relatedLogIds: [prev.logId, curr.logId].filter(Boolean),
        });
        break; // one anomaly per user per cycle
      }
    }
  }
  return anomalies;
}

function detectLateralHopping(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const remoteLogs = logs.filter(l =>
    /\b(ssh|rdp|winrm|wmi|smb|psexec|lateral|remote.login|remote.session)\b/i.test(l.message || "") && l.user
  );

  // Same N×K → N×1 pattern as #187: track per-user logs in the same
  // aggregation pass so relatedLogIds is an O(1) Map lookup, not an
  // O(N) filter() per anomaly.
  // The "host" a user reached is the destination of the remote-service log.
  // security_logs has no `hostname` column, so the previous `!l.source` guard
  // skipped EVERY log and this T1021 detector never fired. Group on
  // destinationIp (the accessed host); fall back to source (the reporting
  // host/agent) so host telemetry without a dest IP still counts.
  const byUser = new Map<string, Set<string>>();
  const remoteLogsByUser = new Map<string, any[]>();
  for (const l of remoteLogs) {
    const host = l.destinationIp || l.source;
    if (!l.user || !host) continue;
    if (!byUser.has(l.user)) byUser.set(l.user, new Set());
    byUser.get(l.user)!.add(host);
    if (!remoteLogsByUser.has(l.user)) remoteLogsByUser.set(l.user, []);
    remoteLogsByUser.get(l.user)!.push(l);
  }

  for (const [user, hosts] of byUser) {
    if (hosts.size >= 5) {
      const severity = hosts.size >= 10 ? "critical" : hosts.size >= 7 ? "high" : "medium";
      anomalies.push({
        entityId: user, entityType: "user",
        detectorName: "lateral_hopping", mitreTactic: "Lateral Movement",
        mitreTechniqueId: "T1021", mitreTechniqueName: "Remote Services",
        severity,
        description: `User "${user}" accessed ${hosts.size} distinct hosts via remote services in the analysis window — possible lateral movement`,
        baselineDeviation: hosts.size,
        evidence: { distinctHosts: hosts.size, sampleHosts: [...hosts].slice(0, 10) },
        relatedLogIds: (remoteLogsByUser.get(user) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

function detectMassFileAccess(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const fileLogs = logs.filter(l =>
    /\b(file.access|file.open|file.read|readfile|open.*\.)\b/i.test(l.message || "") ||
    /\b(accessed|opened|read)\s+\d+\s+file/i.test(l.message || "")
  );

  // Same N×K → N×1 pattern as #187: track per-user logs in the same
  // aggregation pass for O(1) relatedLogIds lookup.
  const byUser = new Map<string, number>();
  const fileLogsByUser = new Map<string, any[]>();
  for (const l of fileLogs) {
    if (!l.user) continue;
    byUser.set(l.user, (byUser.get(l.user) || 0) + 1);
    if (!fileLogsByUser.has(l.user)) fileLogsByUser.set(l.user, []);
    fileLogsByUser.get(l.user)!.push(l);
  }

  for (const [user, fileCount] of byUser) {
    const profile = profileCache.get(`user:${tenantId}:${user}`);
    const baseline = profile?.baselines.fileAccessPerHour;
    // Gate at <10 to match zScore's minimum-sample requirement; a <7 gate left
    // counts 7–9 running the detector but zScore always returned 0 (dead zone).
    if (!baseline || baseline.count < 10) continue;
    // fileAccessPerHour baselines mean/stddev PER HOUR, but fileCount is the sum
    // over the 10-min ANALYSIS_WINDOW. Scale the observed count up to the hourly
    // scale before scoring (mirrors detectConnectionSpike / detectUnusualOutbound
    // Volume / detectAbnormalDNS); comparing a raw 10-min count against an hourly
    // baseline massively overstated z. And zScore is absolute, so require the
    // HIGH side (scaledCount > baseline.mean): without it a quiet, below-baseline
    // user trips a large z and is falsely flagged critical (spawning an alert +
    // BLADE offense and inflating entity risk).
    const scaledCount = fileCount * (60 / CONFIG.ANALYSIS_WINDOW_MINUTES);
    const z = zScore(scaledCount, baseline, 1.0);
    if (z >= CONFIG.ANOMALY_ZSCORE_THRESHOLD && scaledCount > baseline.mean && fileCount > 50) {
      anomalies.push({
        entityId: user, entityType: "user",
        detectorName: "mass_file_access", mitreTactic: "Collection",
        mitreTechniqueId: "T1005", mitreTechniqueName: "Data from Local System",
        severity: severityFromZScore(z),
        description: `User "${user}" accessed ${fileCount} files in ${CONFIG.ANALYSIS_WINDOW_MINUTES}min (baseline: ~${Math.round(baseline.mean * (CONFIG.ANALYSIS_WINDOW_MINUTES / 60))} per window)`,
        baselineDeviation: z,
        evidence: { fileCount, baselineMean: Math.round(baseline.mean), zScore: Math.round(z * 10) / 10 },
        relatedLogIds: (fileLogsByUser.get(user) ?? []).slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

function detectOffHoursPrivilegedAccess(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const privLogs = logs.filter(l =>
    /\b(admin|root|sudo|su -|SYSTEM|privileged|elevated|domain.admin|enterprise.admin)\b/i.test(l.message || "") &&
    /\b(login|logon|auth|session|access|exec)\b/i.test(l.message || "")
  );

  const byUser = new Map<string, { offHourCount: number; logs: any[] }>();
  for (const l of privLogs) {
    if (!l.user) continue;
    const ts = new Date(l.timestamp);
    if (isNaN(ts.getTime())) continue;
    const hour = ts.getUTCHours(); // Use UTC; production tenants could customize timezone
    const isOffHours = hour < 6 || hour >= 22; // Outside 06:00-22:00 UTC
    if (!isOffHours) continue;
    if (!byUser.has(l.user)) byUser.set(l.user, { offHourCount: 0, logs: [] });
    byUser.get(l.user)!.offHourCount++;
    byUser.get(l.user)!.logs.push(l);
  }

  for (const [user, data] of byUser) {
    if (data.offHourCount >= 3) {
      anomalies.push({
        entityId: user, entityType: "user",
        detectorName: "off_hours_privileged_access", mitreTactic: "Privilege Escalation",
        mitreTechniqueId: "T1078.003", mitreTechniqueName: "Valid Accounts: Local Accounts",
        severity: data.offHourCount >= 8 ? "high" : "medium",
        description: `User "${user}" performed ${data.offHourCount} privileged actions outside business hours (before 06:00 or after 22:00 UTC)`,
        baselineDeviation: data.offHourCount,
        evidence: { offHourAccessCount: data.offHourCount },
        relatedLogIds: data.logs.slice(0, 10).map(l => l.id),
      });
    }
  }
  return anomalies;
}

// ── Detector-overlap gate (exported for tests) ───────────────────────────────
// detectAbnormalRemoteAccess (baseline z-score) and detectLateralHopping
// (absolute ≥5-distinct-host threshold) both count the SAME underlying behavior:
// one user reaching many distinct hosts over remote services (ssh/rdp/smb/winrm/
// wmi/psexec) in the analysis window — both emit entityType:"user" + T1021. When
// both fire for one user in one cycle, that single behavior lands as TWO anomaly
// rows → two risk-score deltas, two alert/offense candidates. Precedent: the
// detectUnusualOutboundVolume/detectConnectionSpike overlap was fixed by
// differentiating their signals (bytes vs connection count); these two measure the
// IDENTICAL signal, so instead the baseline-aware detector wins and the
// absolute-threshold twin is suppressed for that entity. lateral_hopping still
// fires alone for entities WITHOUT a usable remote-access baseline (cold start /
// <10 baseline buckets — where abnormal_remote_access structurally cannot fire),
// so detection coverage is unchanged.
export function suppressOverlappingAnomalies(anomalies: DetectedAnomaly[]): DetectedAnomaly[] {
  const remoteAccessEntities = new Set(
    anomalies.filter(a => a.detectorName === "abnormal_remote_access").map(a => a.entityId),
  );
  return anomalies.filter(a => !(a.detectorName === "lateral_hopping" && remoteAccessEntities.has(a.entityId)));
}

// ══════════════════════════════════════════════════════════════════════════════
// ALL DETECTORS REGISTRY
// ══════════════════════════════════════════════════════════════════════════════
// PEER-GROUP (COHORT) OUTLIER DETECTION
//
// Every other detector is LONGITUDINAL: it compares an entity to its OWN past
// (a self-baseline). That misses two whole classes of threat — an account with
// no usable history (freshly compromised, or newly created by an attacker), and
// a slow drift where the self-baseline creeps along WITH the attacker so nothing
// ever looks anomalous relative to yesterday.
//
// This detector is CROSS-SECTIONAL: within the current window it computes a
// metric per user, builds a cohort baseline ACROSS all users, and flags a user
// whose metric stands out from its PEERS right now. "This account is behaving
// unlike every other account this hour" is exactly the peer-group / rarity
// analytic that distinguishes real UEBA from single-entity thresholding.
//
// Guardrails against cohort noise: a minimum cohort size (a 3-user tenant has no
// meaningful "peer group"), a per-metric absolute floor (so a cohort of near-zero
// values can't turn a trivial count into a giant z), and the same z threshold the
// longitudinal detectors use.
// ══════════════════════════════════════════════════════════════════════════════

interface PeerMetricSpec {
  key: string;
  label: string;
  /** Minimum value for a user to even be considered an outlier on this metric. */
  floor: number;
}

const PEER_METRICS: PeerMetricSpec[] = [
  { key: "events", label: "total events", floor: 50 },
  { key: "distinctDstHosts", label: "distinct destination hosts", floor: 10 },
  { key: "distinctSrcIps", label: "distinct source IPs", floor: 3 },
  { key: "failedAuths", label: "failed authentications", floor: 10 },
  { key: "offHoursEvents", label: "off-hours events", floor: 20 },
];

// A tenant needs enough active users for "peer group" to mean anything.
const PEER_MIN_COHORT = 5;

function detectPeerGroupOutliers(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];

  // 1. Aggregate per-user metrics for this window in a single pass.
  interface UserAgg {
    events: number;
    dstHosts: Set<string>;
    srcIps: Set<string>;
    failedAuths: number;
    offHoursEvents: number;
    logs: any[];
  }
  const byUser = new Map<string, UserAgg>();
  for (const l of logs) {
    const user = l.user;
    if (!user || typeof user !== "string") continue;
    let a = byUser.get(user);
    if (!a) { a = { events: 0, dstHosts: new Set(), srcIps: new Set(), failedAuths: 0, offHoursEvents: 0, logs: [] }; byUser.set(user, a); }
    a.events++;
    if (l.destinationIp) a.dstHosts.add(l.destinationIp);
    if (l.sourceIp) a.srcIps.add(l.sourceIp);
    const act = String(l.action ?? "").toLowerCase();
    const msg = String(l.message ?? "").toLowerCase();
    if (l.level === "error" && (act.includes("fail") || act.includes("denied") || msg.includes("failed password") || msg.includes("authentication fail"))) a.failedAuths++;
    const hr = new Date(l.timestamp).getHours();
    if (hr < 6 || hr >= 22) a.offHoursEvents++;
    if (a.logs.length < 10) a.logs.push(l);
  }

  if (byUser.size < PEER_MIN_COHORT) return anomalies; // cohort too small to be meaningful

  // 2. Materialize the metric vector per user.
  const users = [...byUser.entries()].map(([user, a]) => ({
    user,
    logs: a.logs,
    values: {
      events: a.events,
      distinctDstHosts: a.dstHosts.size,
      distinctSrcIps: a.srcIps.size,
      failedAuths: a.failedAuths,
      offHoursEvents: a.offHoursEvents,
    } as Record<string, number>,
  }));

  // 3. For each metric build the COHORT baseline and flag high-side outliers.
  //    Record each user's worst metric so one anomaly per user carries the
  //    strongest signal rather than emitting five near-duplicates.
  const worst = new Map<string, { z: number; metric: PeerMetricSpec; value: number; cohortMean: number; cohortStd: number }>();
  for (const metric of PEER_METRICS) {
    const cohort = buildBaseline(users.map(u => u.values[metric.key]));
    if (cohort.count < PEER_MIN_COHORT || cohort.stddev <= 0) continue;
    for (const u of users) {
      const v = u.values[metric.key];
      if (v < metric.floor || v <= cohort.mean) continue; // only meaningful, high-side outliers
      const z = zScore(v, cohort, 1.0, PEER_MIN_COHORT);
      if (z < CONFIG.ANOMALY_ZSCORE_THRESHOLD) continue;
      const prev = worst.get(u.user);
      if (!prev || z > prev.z) worst.set(u.user, { z, metric, value: v, cohortMean: cohort.mean, cohortStd: cohort.stddev });
    }
  }

  // 4. Emit one anomaly per outlier user.
  for (const u of users) {
    const w = worst.get(u.user);
    if (!w) continue;
    anomalies.push({
      entityId: u.user, entityType: "user",
      detectorName: "peer_group_outlier", mitreTactic: "Discovery",
      // T1078 Valid Accounts — anomalous account behavior vs its peer cohort.
      mitreTechniqueId: "T1078", mitreTechniqueName: "Valid Accounts",
      severity: severityFromZScore(w.z),
      description: `${u.user} is a peer-group outlier on ${w.metric.label}: ${w.value} vs cohort ${Math.round(w.cohortMean)} ± ${Math.round(w.cohortStd)} (${w.z.toFixed(1)}σ across ${users.length} active users)`,
      baselineDeviation: w.z,
      evidence: {
        metric: w.metric.key, value: w.value,
        cohortMean: Number(w.cohortMean.toFixed(2)), cohortStddev: Number(w.cohortStd.toFixed(2)),
        cohortSize: users.length, analysis: "cross-sectional peer-group",
      },
      relatedLogIds: u.logs.slice(0, 10).map(l => l.id),
    });
  }
  return anomalies;
}

// ══════════════════════════════════════════════════════════════════════════════


// ── AGENT BEHAVIOUR PROFILES (AI control plane) ──────────────────────────────
//
// The detection that actually catches a HIJACKED agent rather than a noisy one:
// this agent has never called that tool.
//
// Why an agent needs its own profile rather than reusing the user profiles: the
// numeric baselines above answer "how much" (events/hour, distinct destinations),
// and for an agent the volume is nearly meaningless — a retrieval agent makes
// hundreds of calls a minute when it is behaving and hundreds when it is not.
// What changes under compromise is the SHAPE of what it reaches for. A support
// agent that has only ever called search_tickets and read documents suddenly
// calling execute_command is not a volume anomaly at all; it is a categorical
// one, and no z-score will ever see it.
//
// Built from the SAME baseline fetch the numeric profiles use — no extra query.
// The historical set is deliberately drawn from logs OLDER than the analysis
// window, because a tool first used two minutes ago must not count as "seen
// before" when the detector asks about the last ten minutes.
interface AgentProfile {
  /** Tool names this agent has invoked historically. */
  tools: Set<string>;
  /** MCP servers / AI providers it has talked to. */
  servers: Set<string>;
  /** Events observed in the historical window — the confidence gate. */
  historicalEvents: number;
  /** Oldest observation, so "how long have we watched this agent" is answerable. */
  firstSeen: Date;
}

const agentProfileCache = new Map<string, AgentProfile>();
const AGENT_PROFILE_CACHE_MAX = 5000;

/** `tool=<name>` / `resource=<name>` as the AI parsers emit them. */
function _agentToolOf(l: any): string | undefined {
  const m = /\btool=([^\s]+)/.exec(l.message ?? "");
  return m?.[1];
}
function _agentServerOf(l: any): string | undefined {
  const m = /\bresource=([^\s]+)/.exec(l.message ?? "");
  return m?.[1];
}
/**
 * The agent's identity. `ai_principal` is the client/workload the AI parsers
 * record; fall back to the normalized user. Explicitly NOT the source IP — an
 * address is not an identity, and profiling by address would merge every agent
 * behind one egress into a single meaningless baseline.
 */
function _agentIdOf(l: any): string | undefined {
  const m = /\bprincipal=([^\s]+)/.exec(l.message ?? "");
  return m?.[1] ?? (l.user || undefined);
}

function buildAgentProfiles(tenantId: string, baselineLogs: any[]): void {
  const windowStart = Date.now() - CONFIG.ANALYSIS_WINDOW_MINUTES * 60 * 1000;
  const byAgent = new Map<string, AgentProfile>();

  for (const l of baselineLogs) {
    if (!sameLogCategory(l.category, LOG_CATEGORY.AI_PLATFORM)) continue;
    // Historical ONLY — the analysis window is what we are about to judge.
    if (new Date(l.timestamp).getTime() >= windowStart) continue;
    const agent = _agentIdOf(l);
    if (!agent) continue;
    let prof = byAgent.get(agent);
    if (!prof) {
      prof = { tools: new Set(), servers: new Set(), historicalEvents: 0, firstSeen: new Date(l.timestamp) };
      byAgent.set(agent, prof);
    }
    prof.historicalEvents++;
    const tool = _agentToolOf(l);
    if (tool) prof.tools.add(tool);
    const server = _agentServerOf(l);
    if (server) prof.servers.add(server);
  }

  for (const [agent, prof] of byAgent) {
    const key = `agent:${tenantId}:${agent}`;
    if (agentProfileCache.has(key)) agentProfileCache.delete(key);
    else if (agentProfileCache.size >= AGENT_PROFILE_CACHE_MAX) {
      agentProfileCache.delete(agentProfileCache.keys().next().value!);
    }
    agentProfileCache.set(key, prof);
  }
}

/** Tools whose use is an ACTION rather than a lookup — same predicate the MCP parser marks. */
const _AGENT_HIGH_AUTHORITY =
  /^(?:.*_)?(?:exec|execute|run|shell|bash|command|spawn|eval|write_file|delete|remove|drop|deploy|provision|terminate|scale|grant|revoke|assume|sudo|chmod|chown|ssh|rdp|payment|transfer|send_email|post|publish|push|merge|approve)(?:_.*)?$/i;

/**
 * An agent reached for a tool it has never used.
 *
 * Confidence gates, because "first seen" is trivially noisy on a young profile:
 *   · the agent must have enough HISTORY to have had the chance to use the tool;
 *   · a brand-new agent is skipped entirely rather than reported as all-anomalous;
 *   · severity is driven by AUTHORITY, not novelty — a support agent's first
 *     call to a new search tool is a shrug, its first call to execute_command
 *     is the whole point of this detector.
 */
// ── AGENT PACE ─────────────────────────────────────────────────────────────────
// "Is something other than a person driving this shell?" — see agentPace.ts for
// the observation, the thresholds and what it cannot see. Here: the grouping
// (one user on one host), and the history that lets a developer's own coding
// assistant stop being news once it has been seen on that host for a few days.

/** `${tenant}:${user}@${host}` → the earlier days on which the pattern showed there. */
const agentPaceHistory = new Map<string, number>();

function _paceGroups(logs: any[]): Map<string, { user: string; host: string; calls: ShellCall[] }> {
  const groups = new Map<string, { user: string; host: string; calls: ShellCall[] }>();
  for (const l of logs) {
    if (!l.user || !l.source) continue;
    // Cheap refusal first: the great majority of logs are not process creations.
    if (!l.processCommandLine && !(typeof l.message === "string" && /command.?line|cmdline/i.test(l.message))) continue;
    const call = shellCallOf(l);
    if (!call) continue;
    const key = `${l.user}@${l.source}`;
    let g = groups.get(key);
    if (!g) { g = { user: l.user, host: l.source, calls: [] }; groups.set(key, g); }
    g.calls.push(call);
  }
  return groups;
}

/** From history (never the window being judged): on how many days did each user@host show the pattern? */
function buildAgentPaceHistory(tenantId: string, historicalLogs: any[]): void {
  const prefix = `${tenantId}:`;
  for (const k of agentPaceHistory.keys()) if (k.startsWith(prefix)) agentPaceHistory.delete(k);
  const windowMs = CONFIG.ANALYSIS_WINDOW_MINUTES * 60 * 1000;
  for (const [key, g] of _paceGroups(historicalLogs)) {
    const byWindow = new Map<number, ShellCall[]>();
    for (const c of g.calls) {
      const w = Math.floor(c.ts / windowMs);
      if (!byWindow.has(w)) byWindow.set(w, []);
      byWindow.get(w)!.push(c);
    }
    const days = new Set<number>();
    for (const [w, calls] of byWindow) if (assessPace(calls)) days.add(Math.floor((w * windowMs) / 86_400_000));
    if (days.size > 0) agentPaceHistory.set(prefix + key, days.size);
  }
}

function detectAgentPace(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  for (const [key, g] of _paceGroups(logs)) {
    const verdict = assessPace(g.calls);
    if (!verdict) continue;
    const priorDays = agentPaceHistory.get(`${tenantId}:${key}`) ?? 0;
    // Seen here on enough earlier days: this is how this person works on this
    // host. Stated in agentPace.ts as the blind spot it is.
    if (priorDays >= ESTABLISHED_DAYS) continue;
    anomalies.push({
      entityId: g.user, entityType: "user",
      detectorName: "agent_pace", mitreTactic: "Execution",
      mitreTechniqueId: "T1059", mitreTechniqueName: "Command and Scripting Interpreter",
      severity: verdict.severity,
      description: describePace(g.user, g.host, verdict, priorDays),
      baselineDeviation: verdict.severity === "critical" ? 10 : verdict.severity === "high" ? 8 : 6,
      evidence: { host: g.host, priorDays, ...verdict },
      relatedLogIds: g.calls.slice(0, 10).map((c) => c.id).filter((id): id is string => !!id),
    });
  }
  return anomalies;
}

// ── IDENTITY TEMPO ─────────────────────────────────────────────────────────────
// "This account just did a day's work in ten minutes" — see identityTempo.ts.
// Judged against the account's own history, which is rebuilt each cycle from
// the historical logs (never the window).

/** `${tenant}:${user}` → that account's own pace. */
const tempoHistory = new Map<string, TempoHistory>();

function buildTempoHistory(tenantId: string, historicalLogs: any[]): void {
  const prefix = `${tenantId}:`;
  for (const k of tempoHistory.keys()) if (k.startsWith(prefix)) tempoHistory.delete(k);
  const byUser = new Map<string, any[]>();
  for (const l of historicalLogs) {
    if (!l.user) continue;                       // an address is not an account
    let arr = byUser.get(l.user);
    if (!arr) { arr = []; byUser.set(l.user, arr); }
    arr.push(l);
  }
  const windowMs = CONFIG.ANALYSIS_WINDOW_MINUTES * 60 * 1000;
  for (const [user, logs] of byUser) tempoHistory.set(prefix + user, summariseTempoHistory(logs, windowMs));
}

function detectTempoShift(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const byUser = new Map<string, any[]>();
  for (const l of logs) {
    if (!l.user) continue;
    let arr = byUser.get(l.user);
    if (!arr) { arr = []; byUser.set(l.user, arr); }
    arr.push(l);
  }
  for (const [user, userLogs] of byUser) {
    const hist = tempoHistory.get(`${tenantId}:${user}`);
    const verdict = assessTempo(userLogs, hist);
    if (!verdict || !hist) continue;
    anomalies.push({
      entityId: user, entityType: "user",
      detectorName: "tempo_shift", mitreTactic: "Initial Access",
      mitreTechniqueId: "T1078", mitreTechniqueName: "Valid Accounts",
      severity: verdict.severity,
      description: describeTempo(user, verdict, hist, CONFIG.ANALYSIS_WINDOW_MINUTES),
      baselineDeviation: Math.min(10, Math.max(4, verdict.timesBusiest)),
      evidence: { ...verdict, typicalDailyActions: hist.typicalDailyActions, activeDays: hist.activeDays, peakWindowEvents: hist.peakWindowEvents },
      relatedLogIds: userLogs.slice(0, 10).map((l) => l.id).filter(Boolean),
    });
  }
  return anomalies;
}

function detectAgentToolDivergence(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const byAgent = new Map<string, { tools: Map<string, any[]>; servers: Set<string> }>();

  for (const l of logs) {
    if (!sameLogCategory(l.category, LOG_CATEGORY.AI_PLATFORM)) continue;
    const agent = _agentIdOf(l);
    const tool = _agentToolOf(l);
    if (!agent || !tool) continue;
    let e = byAgent.get(agent);
    if (!e) { e = { tools: new Map(), servers: new Set() }; byAgent.set(agent, e); }
    if (!e.tools.has(tool)) e.tools.set(tool, []);
    e.tools.get(tool)!.push(l);
    const srv = _agentServerOf(l);
    if (srv) e.servers.add(srv);
  }

  for (const [agent, seen] of byAgent) {
    const prof = agentProfileCache.get(`agent:${tenantId}:${agent}`);
    // No history at all, or too little for "never before" to mean anything.
    // MIN_AGENT_HISTORY is deliberately low relative to MIN_EVENTS_FOR_BASELINE:
    // a numeric baseline needs enough samples to estimate a variance, while a
    // set membership only needs enough to have plausibly contained the value.
    if (!prof || prof.historicalEvents < 50 || prof.tools.size === 0) continue;

    for (const [tool, toolLogs] of seen.tools) {
      if (prof.tools.has(tool)) continue;
      const highAuthority = _AGENT_HIGH_AUTHORITY.test(tool);
      anomalies.push({
        entityId: agent,
        entityType: "user",
        detectorName: "agent_tool_divergence",
        mitreTactic: "Execution",
        mitreTechniqueId: "T1059",
        mitreTechniqueName: "Command and Scripting Interpreter",
        severity: highAuthority ? "high" : "low",
        description:
          `AI agent ${agent} invoked ${tool} for the first time` +
          (highAuthority ? " — a tool that takes an ACTION (executes, writes, or changes access)" : "") +
          `. Baseline: ${prof.tools.size} distinct tool(s) over ${prof.historicalEvents} prior events.`,
        // Novelty is categorical, not a z-score. Report the size of the set it
        // broke out of rather than inventing a standard-deviation count.
        baselineDeviation: highAuthority ? 8 : 3,
        evidence: {
          agent, tool, highAuthority,
          knownTools: [...prof.tools].slice(0, 25),
          knownToolCount: prof.tools.size,
          historicalEvents: prof.historicalEvents,
          servers: [...seen.servers].slice(0, 10),
          analysis: "first-seen tool for this agent identity",
        },
        relatedLogIds: toolLogs.slice(0, 5).map((l: any) => l.id).filter(Boolean),
      });
    }
  }
  return anomalies;
}

/**
 * An agent talked to an MCP server it has never used.
 *
 * Separate from the tool detector because the failure modes differ: a new TOOL
 * on a known server is usually a feature shipping, while a new SERVER is a new
 * trust relationship — and a server can steer the agent (sampling/createMessage)
 * as well as serve it.
 */
function detectAgentServerDivergence(tenantId: string, logs: any[]): DetectedAnomaly[] {
  const anomalies: DetectedAnomaly[] = [];
  const byAgent = new Map<string, Map<string, any[]>>();

  for (const l of logs) {
    if (!sameLogCategory(l.category, LOG_CATEGORY.AI_PLATFORM)) continue;
    const agent = _agentIdOf(l);
    const server = _agentServerOf(l);
    if (!agent || !server) continue;
    if (!byAgent.has(agent)) byAgent.set(agent, new Map());
    const m = byAgent.get(agent)!;
    if (!m.has(server)) m.set(server, []);
    m.get(server)!.push(l);
  }

  for (const [agent, servers] of byAgent) {
    const prof = agentProfileCache.get(`agent:${tenantId}:${agent}`);
    if (!prof || prof.historicalEvents < 50 || prof.servers.size === 0) continue;
    for (const [server, srvLogs] of servers) {
      if (prof.servers.has(server)) continue;
      anomalies.push({
        entityId: agent,
        entityType: "user",
        detectorName: "agent_server_divergence",
        mitreTactic: "Initial Access",
        mitreTechniqueId: "T1195",
        mitreTechniqueName: "Supply Chain Compromise",
        severity: "medium",
        description:
          `AI agent ${agent} connected to ${server} for the first time — a new trust relationship. ` +
          `Baseline: ${prof.servers.size} known server(s) over ${prof.historicalEvents} prior events.`,
        baselineDeviation: 5,
        evidence: {
          agent, server,
          knownServers: [...prof.servers].slice(0, 25),
          historicalEvents: prof.historicalEvents,
          analysis: "first-seen MCP server / AI provider for this agent identity",
        },
        relatedLogIds: srvLogs.slice(0, 5).map((l: any) => l.id).filter(Boolean),
      });
    }
  }
  return anomalies;
}

const DETECTORS: { name: string; fn: Detector; tactic: string }[] = [
  // Discovery (TA0007)
  { name: "port_scan", fn: detectPortScan, tactic: "Discovery" },
  { name: "network_sweep", fn: detectNetworkSweep, tactic: "Discovery" },
  { name: "connection_spike", fn: detectConnectionSpike, tactic: "Discovery" },
  // Lateral Movement (TA0008)
  { name: "abnormal_remote_access", fn: detectAbnormalRemoteAccess, tactic: "Lateral Movement" },
  { name: "unusual_credential_use", fn: detectUnusualCredentialUse, tactic: "Lateral Movement" },
  // Command & Control (TA0011)
  { name: "beaconing", fn: detectBeaconing, tactic: "Command and Control" },
  { name: "abnormal_dns", fn: detectAbnormalDNS, tactic: "Command and Control" },
  // Exfiltration (TA0010)
  { name: "unusual_outbound_volume", fn: detectUnusualOutboundVolume, tactic: "Exfiltration" },
  // Credential Access (TA0006)
  { name: "brute_force", fn: detectBruteForce, tactic: "Credential Access" },
  { name: "credential_dumping", fn: detectCredentialDumping, tactic: "Credential Access" },
  // Defense Evasion (TA0005)
  { name: "log_clearing", fn: detectLogClearing, tactic: "Defense Evasion" },
  { name: "security_tool_disabled", fn: detectSecurityToolDisabled, tactic: "Defense Evasion" },
  // Registry tactic must match the tactic the detector emits (Initial Access /
  // T1078) — the old "Defense Evasion" label misreported the startup coverage count.
  { name: "unusual_login_hours", fn: detectUnusualLoginHours, tactic: "Initial Access" },
  // Execution (TA0002)
  { name: "suspicious_execution", fn: detectSuspiciousExecution, tactic: "Execution" },
  // Persistence (TA0003)
  { name: "persistence_mechanism", fn: detectPersistenceMechanisms, tactic: "Persistence" },
  // Privilege Escalation (TA0004)
  { name: "privilege_escalation", fn: detectPrivilegeEscalation, tactic: "Privilege Escalation" },
  { name: "off_hours_privileged_access", fn: detectOffHoursPrivilegedAccess, tactic: "Privilege Escalation" },
  // AI agent behaviour (TA0002 / TA0001) — categorical, not volumetric. See the
  // AGENT BEHAVIOUR PROFILES block above for why an agent needs its own profile.
  { name: "agent_tool_divergence", fn: detectAgentToolDivergence, tactic: "Execution" },
  { name: "agent_server_divergence", fn: detectAgentServerDivergence, tactic: "Initial Access" },
  // A shell driven at a model's pace: one fresh shell per command, steady,
  // varied. Timing and shape, no baseline needed to see it — see agentPace.ts.
  { name: "agent_pace", fn: detectAgentPace, tactic: "Execution" },
  // An account out of its own pace: a day's variety in one window, several
  // times its busiest ever. Where there is no shell to watch — see identityTempo.ts.
  { name: "tempo_shift", fn: detectTempoShift, tactic: "Initial Access" },
  // Collection (TA0009)
  { name: "data_staging", fn: detectDataStaging, tactic: "Collection" },
  { name: "mass_file_access", fn: detectMassFileAccess, tactic: "Collection" },
  // Initial Access (TA0001) — requires in-window correlation
  { name: "impossible_travel", fn: detectImpossibleTravel, tactic: "Initial Access" },
  // Lateral Movement (TA0008)
  { name: "lateral_hopping", fn: detectLateralHopping, tactic: "Lateral Movement" },
  // Discovery (TA0007) — cross-sectional peer-group (cohort) outlier analysis,
  // complementing the longitudinal self-baseline detectors above.
  { name: "peer_group_outlier", fn: detectPeerGroupOutliers, tactic: "Discovery" },
];

// ══════════════════════════════════════════════════════════════════════════════
// ENGINE CYCLE
// ══════════════════════════════════════════════════════════════════════════════

// Decay risk scores for this tenant's users with no new anomalies in the last 10
// minutes. Independent of the current cycle's log volume — a tenant whose log flow
// stops must still trend down, so this runs even when there are no recent logs
// (the `continue` in the cycle otherwise skipped it, freezing spiked risk forever).
async function decayStaleRiskScores(tenantId: string): Promise<void> {
  await db.execute(sql`
    UPDATE ueba_user_profiles
    SET risk_score = GREATEST(0, risk_score * ${CONFIG.RISK_SCORE_DECAY_RATE}),
        risk_level = CASE
          WHEN risk_score * ${CONFIG.RISK_SCORE_DECAY_RATE} >= 80 THEN 'critical'
          WHEN risk_score * ${CONFIG.RISK_SCORE_DECAY_RATE} >= 60 THEN 'high'
          WHEN risk_score * ${CONFIG.RISK_SCORE_DECAY_RATE} >= 30 THEN 'medium'
          ELSE 'low'
        END,
        updated_at = NOW()
    WHERE tenant_id = ${tenantId}
    AND id NOT IN (
      SELECT DISTINCT user_profile_id FROM ueba_anomalies
      WHERE detected_at >= NOW() - INTERVAL '10 minutes'
      AND user_profile_id IS NOT NULL
      AND tenant_id = ${tenantId}
    )
  `);
}

async function runAnalysisCycle(onlyTenantId?: string): Promise<{ anomaliesFound: number; detectorsRun: number }> {
  let totalAnomalies = 0;
  let detectorsRun = 0;

  try {
    // Get tenants to analyse — scope to a single tenant when called from a user request
    // Cap the sweep like the sibling engines (causality 500, attackChain 100):
    // with no cap and no time budget one very large fleet ran a cycle longer
    // than the 10-minute detector window, and every log between two windows
    // was never scanned. The gap is recorded so /api/... coverage reports it.
    const allTenants = onlyTenantId
      ? [{ id: onlyTenantId }]
      : takeCapped(
          await db.select({ id: tenants.id }).from(tenants).limit(probe(UEBA_MAX_TENANTS_PER_CYCLE)),
          UEBA_MAX_TENANTS_PER_CYCLE, "ueba:tenants", "tenant",
        );
    if (allTenants.length === 0) return { anomaliesFound: 0, detectorsRun: 0 };

    for (const tenant of allTenants) {
      const tenantId = tenant.id;
      // Per-tenant count for the Phase-6 broadcast. Using the cumulative
      // totalAnomalies would push tenant A's count to tenant B (wrong count +
      // minor cross-tenant leak) on a full multi-tenant cycle.
      let tenantAnomalies = 0;

      // Phase 1: Build/update baselines. ONE column-projected fetch shared
      // across the user / endpoint / network builders — replaces three
      // separate 50k-row `SELECT *` scans. The narrow projection drops the
      // rawPayload + normalizedPayload jsonb columns (which can be many KB
      // per row) so the wire bytes shrink ~10–50×; the planner still uses
      // the (tenant_id, timestamp) composite index.
      const baselineWindowStart = new Date(Date.now() - CONFIG.BASELINE_WINDOW_DAYS * 24 * 60 * 60 * 1000);
      // Take the MOST RECENT 50k logs in the window (DESC + limit), then flip
      // back to ascending for downstream use. Ordering ASC + limit returned the
      // OLDEST 50k, so any tenant exceeding 50k logs in the window baselined
      // only its earliest slice — baselines froze to the window's start and
      // never saw recent behavior. DESC caps the query on the newest rows.
      // In pages. One query for 50,000 rows hands the driver all of them to
      // turn into objects in a single pass, and the collector then pauses over
      // what that allocated: together about 0.4 s in which no request on the
      // worker is answered, every five minutes, for every busy tenant. A page
      // is a few milliseconds and the event loop gets a turn between pages.
      // Keyset on (timestamp, id), newest first: rows arriving while the pages
      // are read are newer than the first page and cannot shift a later one.
      const newestFirst: BladeLog[] = [];
      for (let lastTs: Date | null = null, lastId = ""; newestFirst.length < 50000;) {
        const page = (await db.select(BLADE_COLS).from(securityLogs)
        .where(and(
          eq(securityLogs.tenantId, tenantId),
          gte(securityLogs.timestamp, baselineWindowStart),
          lastTs === null ? undefined : sql`(${securityLogs.timestamp}, ${securityLogs.id}) < (${lastTs}, ${lastId})`,
        ))
        .orderBy(desc(securityLogs.timestamp), desc(securityLogs.id))
        .limit(Math.min(BASELINE_PAGE, 50000 - newestFirst.length))) as unknown as BladeLog[];
        for (const row of page) newestFirst.push(row);
        if (page.length < BASELINE_PAGE) break;
        lastTs = new Date(page[page.length - 1].timestamp as any); lastId = String((page[page.length - 1] as any).id);
        await yieldToEventLoop();
      }
      const baselineLogs = newestFirst.reverse();

      // Canonicalize usernames ONCE here, at the log-load boundary, so every
      // downstream profile/detector keys on one entity per principal (recentLogs
      // below is derived from this same array, so it inherits the normalization).
      for (const l of baselineLogs) { if (l.user) (l as any).user = canonicalUser(l.user); }
      await yieldToEventLoop();

      // Historical ONLY for the numeric baselines — the analysis window is what
      // we are about to judge. Feeding the window's own logs into the baselines
      // they're scored against let an in-progress burst raise its own mean and
      // stddev (understating z in the same cycle), and a sustained C2/exfil
      // host kept adding elevated buckets until its steady state read as
      // normal. The agent profiles already exclude the window (see
      // buildAgentProfiles) — the numeric builders now get the same contract.
      const analysisWindowStartMs = Date.now() - CONFIG.ANALYSIS_WINDOW_MINUTES * 60 * 1000;
      const historicalLogs = baselineLogs.filter(l => new Date(l.timestamp).getTime() < analysisWindowStartMs);

      // A turn of the event loop between the builders. Awaiting one that
      // resolved without waiting on anything does NOT give the loop a turn, so
      // without these the builders ran back to back as one block.
      await yieldToEventLoop(); _lastYieldAt = Date.now();
      await buildUserProfiles(tenantId, historicalLogs);
      await yieldToEventLoop(); _lastYieldAt = Date.now();
      await buildEndpointProfiles(tenantId, historicalLogs);
      await yieldToEventLoop(); _lastYieldAt = Date.now();
      await buildNetworkProfiles(tenantId, historicalLogs);
      await yieldToEventLoop(); _lastYieldAt = Date.now();
      // Categorical (set-membership) profiles for AI agent identities. Synchronous
      // and query-free: it reads the same baselineLogs array the three above use.
      buildAgentProfiles(tenantId, baselineLogs);
      await yieldToEventLoop();
      buildAgentPaceHistory(tenantId, historicalLogs);
      buildTempoHistory(tenantId, historicalLogs);
      await yieldToEventLoop(); _lastYieldAt = Date.now();

      // Phase 2: Recent logs for detection. Reuse the baseline fetch's tail
      // if the analysis window fits inside it — for the default config the
      // 10-minute analysis window is a strict subset of the 14-day baseline
      // window, so a second DB hit is unnecessary. Fall back to a fresh
      // narrow query if the baseline returned 0 rows (cold tenant).
      const windowStart = new Date(Date.now() - CONFIG.ANALYSIS_WINDOW_MINUTES * 60 * 1000);
      let recentLogs: BladeLog[] = baselineLogs.length > 0
        ? baselineLogs.filter(l => new Date(l.timestamp).getTime() >= windowStart.getTime()).slice(-10000)
        : [];

      if (recentLogs.length === 0) {
        recentLogs = await db.select(BLADE_COLS).from(securityLogs)
          .where(and(
            eq(securityLogs.tenantId, tenantId),
            gte(securityLogs.timestamp, windowStart),
          ))
          .orderBy(securityLogs.timestamp)
          .limit(10000) as unknown as BladeLog[];
        // Cold-tenant fallback path (baseline was empty) — normalize this
        // separately loaded array too, matching the baseline path above.
        for (const l of recentLogs) { if (l.user) (l as any).user = canonicalUser(l.user); }
      }

      if (recentLogs.length === 0) {
        // No logs this cycle, but risk must still decay — Phase 5 below is skipped
        // by this continue, so a quiet tenant's spiked entities would freeze forever.
        await decayStaleRiskScores(tenantId).catch((e: any) =>
          log.warn(`Risk decay (no-logs path) failed for tenant ${tenantId}: ${e?.message ?? String(e)}`));
        continue;
      }

      // Phase 3: Run all detectors
      const allAnomalies: DetectedAnomaly[] = [];

      // Beaconing needs a wider window than the 10-min analysis window — a
      // 5-60-min-jittered C2 beacon can't accumulate the ≥5 samples the periodicity
      // test requires inside 10 min, so slow beacons were structurally invisible.
      // Reuse the already-in-memory baseline logs (no extra query): last BEACON_WINDOW.
      const beaconWindowStart = Date.now() - CONFIG.BEACON_WINDOW_MINUTES * 60 * 1000;
      const beaconLogs: BladeLog[] = baselineLogs.length > 0
        ? baselineLogs.filter(l => new Date(l.timestamp).getTime() >= beaconWindowStart).slice(-20000)
        : recentLogs;

      // Impossible-travel needs a wider window than the 10-min analysis window too:
      // its own logic compares two logins up to 30min apart, unreachable inside 10min.
      // Reuse the in-memory baseline logs (no extra query): last TRAVEL_WINDOW.
      const travelWindowStart = Date.now() - CONFIG.TRAVEL_WINDOW_MINUTES * 60 * 1000;
      const travelLogs: BladeLog[] = baselineLogs.length > 0
        ? baselineLogs.filter(l => new Date(l.timestamp).getTime() >= travelWindowStart).slice(-20000)
        : recentLogs;

      for (const detector of DETECTORS) {
        try {
          const anomalies =
            detector.name === "beaconing"         ? detector.fn(tenantId, beaconLogs)
            : detector.name === "impossible_travel" ? detector.fn(tenantId, travelLogs)
            : detector.fn(tenantId, recentLogs);
          allAnomalies.push(...anomalies);
          detectorsRun++;
        } catch (err: any) {
          log.error(`Detector ${detector.name} failed: ${err?.message ?? String(err)}`, { stack: err?.stack, tenantId });
        }
        // Each detector synchronously scans 10-20k in-memory logs (most with
        // regexes per log). Running all 24 back-to-back was one contiguous
        // ~300-500k-iteration event-loop block; yielding between detectors
        // caps any single stall at one detector's cost.
        await yieldToEventLoop();
      }

      // One behavior must not be counted twice: drop the absolute-threshold
      // lateral_hopping anomaly for any entity where the baseline-aware
      // abnormal_remote_access detector fired this same cycle (both are T1021
      // distinct-remote-host counters — see suppressOverlappingAnomalies).
      {
        const gated = suppressOverlappingAnomalies(allAnomalies);
        allAnomalies.length = 0;
        allAnomalies.push(...gated);
      }

      // Phase 3b: configurable ueba_risk_rules — evaluate the tenant's authored rules
      // and merge their anomalies into the same pipeline (dedup/risk/alert/offense).
      try {
        const rules = await db.select().from(uebaRiskRules).where(eq(uebaRiskRules.tenantId, tenantId)).limit(500);
        if (rules.length > 0) {
          const { anomalies: ruleAnomalies, firedRuleIds } = evaluateRiskRules(rules, recentLogs as any, Date.now());
          allAnomalies.push(...ruleAnomalies);
          if (firedRuleIds.length > 0) {
            // Trigger bookkeeping (best-effort — never fails the cycle).
            await db.update(uebaRiskRules)
              .set({ triggerCount: sql`COALESCE(${uebaRiskRules.triggerCount}, 0) + 1`, lastTriggeredAt: new Date() })
              .where(and(eq(uebaRiskRules.tenantId, tenantId), inArray(uebaRiskRules.id, firedRuleIds)))
              .catch((e: any) => log.warn(`ueba_risk_rules trigger bookkeeping failed: ${e?.message ?? String(e)}`));
          }
        }
      } catch (err: any) {
        log.error(`Risk-rule evaluation failed: ${err?.message ?? String(err)}`, { stack: err?.stack, tenantId });
      }

      // Phase 4: Write anomalies to DB (capped per cycle) — batched to minimize round-trips.
      //
      // Collapse in-memory duplicates on (entityId, detectorName) BEFORE applying the
      // per-cycle cap. Several detectors emit ONE anomaly per matching log — e.g.
      // detectUnusualLoginHours (one per off-hours auth log), detectLogClearing,
      // detectSuspiciousExecution, detectPersistenceMechanisms, detectSecurityToolDisabled
      // — all sharing the same (entityId, detectorName), which is exactly the key the
      // authoritative under-lock dedup (step 4d/4e below) collapses to a single row.
      // Slicing the pre-dedup list let one noisy entity's duplicates consume the whole
      // MAX_ANOMALIES_PER_CYCLE budget and silently drop DISTINCT detections (and their
      // risk-score deltas) from detectors positioned later in the registry — precisely
      // during a high-activity / attack window. Keep the strongest representative per key
      // (highest severity, tie-broken by baseline deviation) so the cap governs distinct
      // detections, not duplicates.
      const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
      const collapsedAnomalies = new Map<string, DetectedAnomaly>();
      for (const a of allAnomalies) {
        const key = `${a.entityId}|${a.detectorName}`;
        const prev = collapsedAnomalies.get(key);
        if (!prev) { collapsedAnomalies.set(key, a); continue; }
        const aScore = (SEV_RANK[a.severity] ?? 0) * 1e6 + (a.baselineDeviation ?? 0);
        const pScore = (SEV_RANK[prev.severity] ?? 0) * 1e6 + (prev.baselineDeviation ?? 0);
        if (aScore > pScore) collapsedAnomalies.set(key, a);
      }
      const toWrite = [...collapsedAnomalies.values()].slice(0, CONFIG.MAX_ANOMALIES_PER_CYCLE);

      if (toWrite.length > 0) {
        try {
          const uniqueUsernames = [...new Set(toWrite.map(a => a.entityId))];

          // Steps 4a–4c all run inside the advisory lock so that profile upsert,
          // profile fetch, and anomaly dedup check are atomic — preventing a
          // concurrent worker from inserting anomalies between the upsert and the
          // dupSet build (TOCTOU race).
          const tenantLockKey = parseInt(
            createHash("sha256").update(`ueba:anomaly:${tenantId}`).digest("hex").slice(0, 15), 16
          ) % 9007199254740991;

          let existingProfiles: any[] = [];
          let dupSet = new Set<string>();
          let profileMap = new Map<string, any>();

          await db.transaction(async (tx: any) => {
            await tx.execute(sql`SELECT pg_advisory_xact_lock(${tenantLockKey})`);

            // Step 4a: Resolve ONE stable profile per entity. ueba_user_profiles
            // has no unique (tenant, username) constraint, so the old
            // onConflictDoNothing() never conflicted — it inserted a fresh
            // profile row every cycle. That bloated the table AND gave each
            // cycle's anomalies a new userProfileId, silently defeating the dedup
            // below. Fetch existing first (oldest wins for any legacy dups),
            // insert only the usernames that are genuinely missing.
            existingProfiles = await tx.select().from(uebaUserProfiles)
              .where(and(
                eq(uebaUserProfiles.tenantId, tenantId),
                inArray(uebaUserProfiles.username, uniqueUsernames),
              ))
              .orderBy(uebaUserProfiles.createdAt);
            for (const p of existingProfiles) if (!profileMap.has(p.username)) profileMap.set(p.username, p);

            const missingUsernames = uniqueUsernames.filter(u => !profileMap.has(u));
            if (missingUsernames.length > 0) {
              const inserted = await tx.insert(uebaUserProfiles)
                .values(missingUsernames.map(username => ({
                  tenantId, username, riskScore: 0, riskLevel: "low",
                } as any)))
                .returning();
              for (const p of inserted) profileMap.set(p.username, p);
            }

            // Steps 4b–4c: Build the dedup set keyed on (entity, anomalyType) —
            // NOT profileId — so one anomaly per entity per detector per analysis
            // window holds even if legacy duplicate profiles exist for an entity.
            // Read the WIDEST detector window, then keep each row only if it falls
            // inside its OWN type's dedup window (beaconing 240m / travel 60m /
            // rest 10m) — a flat 10m lookback re-emitted the wide-window detectors.
            const cycleStart = new Date(Date.now() - MAX_DEDUP_WINDOW_MINUTES * 60 * 1000);
            const now = Date.now();
            const recentAnomalies = uniqueUsernames.length > 0
              ? await tx.select({ username: uebaUserProfiles.username, type: uebaAnomalies.anomalyType, detectedAt: uebaAnomalies.detectedAt })
                  .from(uebaAnomalies)
                  .innerJoin(uebaUserProfiles, eq(uebaAnomalies.userProfileId, uebaUserProfiles.id))
                  .where(and(
                    eq(uebaAnomalies.tenantId, tenantId),
                    inArray(uebaUserProfiles.username, uniqueUsernames),
                    gte(uebaAnomalies.detectedAt as any, cycleStart),
                  ))
              : [];
            dupSet = new Set(recentAnomalies
              .filter((r: any) => now - new Date(r.detectedAt).getTime() <= dedupWindowMinutesFor(r.type) * 60 * 1000)
              .map((r: any) => `${r.username}:${r.type}`));
          });

          // Step 4d: Build and filter anomaly rows. The dupSet read above is a
          // PRE-filter (cheap, avoids wasting AI triage on likely dupes); the
          // AUTHORITATIVE dedup happens under the lock in step 4e together with
          // the insert, so a concurrent run can't slip a duplicate in between.
          const anomalyRows: any[] = [];
          const escalate: Array<{ anomaly: any; row: any; alertRow: any }> = [];

          for (const anomaly of toWrite) {
            const profile = profileMap.get(anomaly.entityId);
            if (!profile) continue;
            if (dupSet.has(`${anomaly.entityId}:${anomaly.detectorName}`)) continue;
            // Suppress repeats within this same batch too (defensive — two
            // detectors could surface the same entity+type).
            dupSet.add(`${anomaly.entityId}:${anomaly.detectorName}`);

            const arow: any = {
              tenantId,
              userProfileId: profile.id,
              anomalyType: anomaly.detectorName,
              anomalyCategory: anomaly.mitreTactic,
              severity: anomaly.severity,
              riskContribution: anomaly.riskContributionOverride ?? riskContribution(anomaly.severity),
              description: anomaly.description,
              baselineDeviation: anomaly.baselineDeviation,
              evidenceData: {
                ...anomaly.evidence,
                mitreTechniqueId: anomaly.mitreTechniqueId,
                mitreTechniqueName: anomaly.mitreTechniqueName,
                detectorName: anomaly.detectorName,
              },
              sourceIp: anomaly.sourceIp,
              actionType: anomaly.detectorName,
              relatedLogIds: anomaly.relatedLogIds,
              status: "new",
            };
            anomalyRows.push(arow);

            if (anomaly.severity === "critical" || anomaly.severity === "high") {
              escalate.push({
                anomaly,
                row: arow,
                alertRow: {
                  tenantId,
                  title: `BLADE: ${anomaly.detectorName.replace(/_/g, " ")}`,
                  description: `Behavioral anomaly detected by BLADE engine.\n\nEntity: ${anomaly.entityId}\nTactic: ${anomaly.mitreTactic}\nTechnique: ${anomaly.mitreTechniqueName || anomaly.mitreTechniqueId || "N/A"}\nDeviation: ${anomaly.baselineDeviation?.toFixed(1)}σ from baseline\n\n${anomaly.description}`,
                  severity: anomaly.severity,
                  status: "new",
                  category: (BLADE_TACTIC_TO_CATEGORY[anomaly.mitreTactic] ?? "intrusion"),
                  sourceLogIds: anomaly.relatedLogIds || [],
                  mitreTechniqueIds: anomaly.mitreTechniqueId ? [anomaly.mitreTechniqueId] : [],
                },
              });
            }
          }

          // Step 4d-bis: AI-triage the high/critical anomalies and embed the
          // verdict into evidenceData before insert (bounded + parallel; a no-op
          // when no "anomaly_detection" model is assigned).
          const triagePairs = escalate.slice(0, 12);
          const triageResults = await Promise.all(triagePairs.map(async ({ anomaly, row }) => {
            try {
              const t = await triageAnomaly({
                anomalyType: anomaly.detectorName, severity: anomaly.severity,
                description: anomaly.description, baselineDeviation: anomaly.baselineDeviation,
                evidenceData: anomaly.evidence,
              }, tenantId);
              if (t) row.evidenceData = { ...row.evidenceData, aiTriage: t };
              return t;
            } catch { return null; }
          }));
          const triageByAnomaly = new Map<any, any>(triagePairs.map((p, i) => [p.anomaly, triageResults[i]]));

          // Step 4e: AUTHORITATIVE dedup + anomaly insert + risk update, all under
          // ONE advisory lock so a concurrent run (manual /ueba/analyze racing the
          // scheduler) can't double-insert anomalies or double-count risk. The
          // previous code built the dupSet under a lock but committed/released it
          // BEFORE inserting, leaving the read→insert gap open. AI triage stays
          // OUTSIDE the lock (it does network I/O) — only the DB writes are locked.
          // Dedup key is (userProfileId, anomalyType): profile resolution above is
          // deterministic (oldest wins), so the id is stable per entity.
          const survivedKeys = new Set<string>();
          let insertedRows: any[] = [];
          await db.transaction(async (tx: any) => {
            await tx.execute(sql`SELECT pg_advisory_xact_lock(${tenantLockKey})`);

            // Widest detector window, then per-type window filter (see the pre-filter
            // read above and dedupWindowMinutesFor): beaconing/impossible_travel must
            // dedup against their own wide source windows, not a flat 10m lookback.
            const cycleStart = new Date(Date.now() - MAX_DEDUP_WINDOW_MINUTES * 60 * 1000);
            const nowAuth = Date.now();
            const profileIds = [...new Set(anomalyRows.map(r => r.userProfileId))];
            const committed = profileIds.length > 0
              ? await tx.select({ pid: uebaAnomalies.userProfileId, type: uebaAnomalies.anomalyType, detectedAt: uebaAnomalies.detectedAt })
                  .from(uebaAnomalies)
                  .where(and(
                    eq(uebaAnomalies.tenantId, tenantId),
                    inArray(uebaAnomalies.userProfileId, profileIds),
                    gte(uebaAnomalies.detectedAt as any, cycleStart),
                  ))
              : [];
            const committedKeys = new Set(committed
              .filter((r: any) => nowAuth - new Date(r.detectedAt).getTime() <= dedupWindowMinutesFor(r.type) * 60 * 1000)
              .map((r: any) => `${r.pid}:${r.type}`));

            insertedRows = anomalyRows.filter((r) => {
              const k = `${r.userProfileId}:${r.anomalyType}`;
              if (committedKeys.has(k) || survivedKeys.has(k)) return false;
              survivedKeys.add(k);
              return true;
            });

            if (insertedRows.length === 0) return;

            await tx.insert(uebaAnomalies).values(insertedRows as any[]);

            // Risk deltas from the rows that actually survived dedup, so the
            // increment matches what was inserted. Atomic SQL arithmetic reads
            // the live column at write time (no stale read-modify-write).
            const deltas = new Map<string, number>();
            for (const r of insertedRows) {
              deltas.set(r.userProfileId, (deltas.get(r.userProfileId) ?? 0) + (r.riskContribution ?? 0));
            }
            for (const [profileId, delta] of deltas) {
              await tx.execute(sql`
                UPDATE ueba_user_profiles SET
                  risk_score = LEAST(100, COALESCE(risk_score, 0) + ${delta}),
                  risk_level = CASE
                    WHEN LEAST(100, COALESCE(risk_score, 0) + ${delta}) >= 80 THEN 'critical'
                    WHEN LEAST(100, COALESCE(risk_score, 0) + ${delta}) >= 60 THEN 'high'
                    WHEN LEAST(100, COALESCE(risk_score, 0) + ${delta}) >= 30 THEN 'medium'
                    ELSE 'low'
                  END,
                  last_anomaly_at = NOW(),
                  -- True rolling 30-day count from the anomaly table (the newly
                  -- inserted rows are already committed in this txn). The old
                  -- COALESCE(...)+1 only ever grew, so despite its name it was a
                  -- monotonic lifetime counter that never dropped aged-out events.
                  anomaly_count_30_days = (
                    SELECT COUNT(*)::int FROM ueba_anomalies
                    WHERE user_profile_id = ${profileId}
                      AND detected_at >= NOW() - INTERVAL '30 days'
                  ),
                  updated_at = NOW()
                WHERE id = ${profileId} AND tenant_id = ${tenantId}
              `);
            }
          });

          totalAnomalies += insertedRows.length;
          tenantAnomalies += insertedRows.length;

          // Step 4f: Alerts + offenses only for anomalies that actually survived
          // dedup (a raced-out duplicate must not spawn a phantom alert/offense).
          const survivingEscalate = escalate.filter(
            ({ row }) => survivedKeys.has(`${row.userProfileId}:${row.anomalyType}`),
          );
          if (survivingEscalate.length > 0) {
            // F-002: insert each BLADE alert and capture its id so createBladeOffense
            // can LINK the alert to its offense — leaving it unlinked is exactly what
            // let the stitching engine spawn a second, duplicate BLADE offense.
            for (const { anomaly, alertRow } of survivingEscalate) {
              let alertId: string | undefined;
              try {
                const [inserted] = await db.insert(alerts).values(alertRow as any).returning({ id: alerts.id });
                alertId = inserted?.id;
              } catch (alertErr: any) {
                log.warn(`Failed to insert BLADE alert: ${alertErr?.message ?? String(alertErr)}`, { stack: alertErr?.stack });
              }
              await createBladeOffense(anomaly, triageByAnomaly.get(anomaly) ?? null, tenantId, alertId);
            }
          }
        } catch (err: any) {
          log.error(`Failed to write UEBA anomalies batch: ${err?.message ?? String(err)}`, { stack: err?.stack });
        }
      }

      // Phase 5: Decay risk scores for users with no new anomalies
      await decayStaleRiskScores(tenantId);

      // Phase 6: WebSocket push — this tenant's own count only
      if (tenantAnomalies > 0) {
        wsManager.broadcastToTenant(tenantId, "ueba_anomalies", {
          count: tenantAnomalies, detectors: DETECTORS.length, timestamp: new Date().toISOString(),
        });
      }
    }
  } catch (err: any) {
    const _cause = (err as any)?.cause?.message ?? '';
    log.error(`BLADE cycle failed: ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
  }

  return { anomaliesFound: totalAnomalies, detectorsRun };
}

// ══════════════════════════════════════════════════════════════════════════════
// ENGINE LIFECYCLE
// ══════════════════════════════════════════════════════════════════════════════

let cycleTimer: NodeJS.Timeout | null = null;
let cycleCount = 0;
let _cycleRunning = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_ueba_cycle = cycleWatch("ueba-cycle", { limitMs: LONG_CYCLE_LIMIT_MS });
export function startUebaEngine(): void {
  // Idempotent: a re-promotion flap must not overwrite (orphan) a running interval —
  // stopUebaEngine can only clear the most-recent handle.
  if (cycleTimer) return;
  log.info("BLADE engine starting", {
    detectors: DETECTORS.length,
    tactics: [...new Set(DETECTORS.map(d => d.tactic))].length,
    cycleInterval: `${CONFIG.CYCLE_INTERVAL_MS / 1000}s`,
    baselineWindow: `${CONFIG.BASELINE_WINDOW_DAYS} days`,
    anomalyThreshold: `z=${CONFIG.ANOMALY_ZSCORE_THRESHOLD}`,
  });

  function cycle() {
    // Reentrancy guard (same rationale as alertStitchingEngine's): a cycle
    // that outruns the 5-min interval must not get a second cycle stacked on
    // top of it — overlap doubles the CPU/DB burn exactly when the system is
    // already struggling.
    if (_watch_ueba_cycle.busy(_cycleRunning)) {
      log.warn(`BLADE cycle #${cycleCount + 1} skipped — previous cycle still running`);
      return;
    }
    _cycleRunning = true;
    cycleCount++;
    const start = Date.now();
    runAnalysisCycle().finally(() => { _cycleRunning = false; }).then(result => {
      const duration = Date.now() - start;
      if (result.anomaliesFound > 0 || cycleCount % 12 === 0) {
        log.info(`BLADE cycle #${cycleCount}`, {
          anomalies: result.anomaliesFound,
          detectors: result.detectorsRun,
          profiles: profileCache.size,
          durationMs: duration,
        });
      }
    }).catch((e: any) => {
      const _c = e?.cause?.message ?? '';
      log.error(`UEBA cycle error: ${e?.message ?? String(e)}${_c ? ` | cause: ${_c}` : ''}`, { stack: e?.stack });
    });
  }

  // First run after 30 seconds (let other engines start first)
  setTimeout(cycle, 30_000).unref();
  cycleTimer = setInterval(cycle, CONFIG.CYCLE_INTERVAL_MS);
  cycleTimer.unref();
}

export function stopUebaEngine(): void {
  if (cycleTimer) { clearInterval(cycleTimer); cycleTimer = null; }
  log.info("BLADE engine stopped", { totalCycles: cycleCount, profilesCached: profileCache.size });
}

export { runAnalysisCycle as runUebaAnalysis, DETECTORS, CONFIG as BLADE_CONFIG };
