/**
 * The top-bar risk light, derived from the active offense queue.
 *
 * WHAT WAS WRONG. GET /api/system-status computed `threatScore` as the MEAN
 * severity weight over active offenses (critical 10, high 7, medium 4, low 1).
 * A mean reads wrong in both directions: one critical offense among twenty
 * lows averaged to 1.4, which the shell rendered as NOMINAL — and every low
 * offense that arrived LOWERED the light. An indicator whose job is "is there
 * something critical in the queue" cannot be an average.
 *
 * WHAT IT IS NOW. The light reads the MOST SEVERE active offense. One critical
 * is HIGH RISK however many lows sit beside it; a high is ELEVATED; medium and
 * low are NOMINAL. `threatScore` keeps its 0–10 scale for the home page gauge
 * and is now that severity's weight (critical 10, high 7, medium 4, low 1, 0
 * for an empty queue), so a consumer that still scales it ×10 gets the same
 * answer as one that reads `riskLevel`.
 *
 * Pure: takes the GROUP BY rows the route already fetches and returns the
 * fields the shell and the home page read.
 *
 * #StumpIndustriesLLC;)
 */

export type OffenseSeverity = "critical" | "high" | "medium" | "low";
export type RiskLevel = "high" | "elevated" | "nominal";

/** Severity weight on the 0–10 `threatScore` scale. */
export const SEVERITY_WEIGHT: Record<OffenseSeverity, number> = { critical: 10, high: 7, medium: 4, low: 1 };

const ORDER: OffenseSeverity[] = ["critical", "high", "medium", "low"];

export interface ActiveRiskSummary {
  /** Offenses still in the queue (open / new / investigating). */
  activeCount: number;
  /** The most severe active offense's severity, or null for an empty queue. */
  topActiveSeverity: OffenseSeverity | null;
  /** What the top-bar light shows: critical → high, high → elevated, else nominal. */
  riskLevel: RiskLevel;
  /** 0–10: the weight of `topActiveSeverity`, 0 for an empty queue. */
  threatScore: number;
}

/** The light's level for a severity — the one place the mapping lives. */
export function riskLevelFor(top: OffenseSeverity | null): RiskLevel {
  if (top === "critical") return "high";
  if (top === "high") return "elevated";
  return "nominal";
}

/**
 * Fold `SELECT severity, COUNT(*) AS n … WHERE status IN (active) GROUP BY
 * severity` rows into the light. An unknown severity counts toward the total
 * but cannot raise the light — the queue page will still show it.
 */
export function summarizeActiveRisk(rows: ReadonlyArray<{ severity?: unknown; n?: unknown }>): ActiveRiskSummary {
  let activeCount = 0;
  let top: OffenseSeverity | null = null;
  for (const r of rows) {
    const n = Number(r.n) || 0;
    if (n <= 0) continue;
    activeCount += n;
    const sev = String(r.severity ?? "").toLowerCase() as OffenseSeverity;
    if (!ORDER.includes(sev)) continue;
    if (top === null || ORDER.indexOf(sev) < ORDER.indexOf(top)) top = sev;
  }
  return {
    activeCount,
    topActiveSeverity: top,
    riskLevel: riskLevelFor(top),
    threatScore: top ? SEVERITY_WEIGHT[top] : 0,
  };
}
