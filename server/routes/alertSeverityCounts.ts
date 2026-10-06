/**
 * Alert counts by severity — all time, and the ones still being worked.
 *
 * /api/siem/metrics/realtime grouped alerts by severity over every status, and
 * the SIEM Alerts page's "Critical Alerts" tile read that number: every
 * critical alert the tenant had ever had, resolved and false-positive ones
 * included. Its fallback while the metrics loaded counted critical AND new, so
 * the tile changed meaning the moment the metrics arrived. The route now folds
 * both: `bySeverity` (all time, which the Operations Dashboard's pie still
 * reads) and `active.bySeverity`, restricted to the statuses an analyst has
 * not yet settled. The tile reads the active one and says so.
 */

/** Statuses that mean the alert is still open for work. */
export const ACTIVE_ALERT_STATUSES = ["new", "acknowledged", "investigating", "escalated"] as const;

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
}

export interface SeverityFold {
  bySeverity: SeverityCounts;
  active: { total: number; bySeverity: SeverityCounts };
}

/** One GROUP BY severity row: n = every status, active = ACTIVE_ALERT_STATUSES only. */
export function foldSeverityRows(rows: Array<{ severity: unknown; n: unknown; active?: unknown }>): SeverityFold {
  const bySeverity: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
  const activeBySeverity: SeverityCounts = { ...bySeverity };
  let activeTotal = 0;
  for (const r of rows) {
    const sev = String(r.severity) as keyof SeverityCounts;
    if (!(sev in bySeverity)) continue;
    bySeverity[sev] += Number(r.n) || 0;
    const a = Number(r.active) || 0;
    activeBySeverity[sev] += a;
    activeTotal += a;
  }
  return { bySeverity, active: { total: activeTotal, bySeverity: activeBySeverity } };
}
