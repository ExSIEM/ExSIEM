/**
 * Offense severity × status folds for GET /api/dashboard-stats.
 *
 * WHAT WAS WRONG. The route folded EVERY status into one `severityDistribution`,
 * and the dashboard read it as the present: the "Critical Alerts" tile, the
 * Threat Level gauge ("Current risk") and the severity donut all counted
 * offenses resolved months ago, and the Security Score was `100 − total × 2`,
 * pinned at 0 for ever once a tenant had seen fifty offenses in its life.
 *
 * WHAT IT IS NOW. The same GROUP BY rows are folded twice: `severityDistribution`
 * over every offense (the all-time picture, still served) and
 * `activeSeverityDistribution` over the offenses still in the queue — open or
 * investigating, the definition /api/offenses/counts and the queue page use.
 * The tiles that claim the present read the second one and say so.
 *
 * Pure, so the route stays small and the fold can be tested without a server.
 *
 * #StumpIndustriesLLC;)
 */

export interface SeverityDistribution { critical: number; high: number; medium: number; low: number }

export interface OffenseDistributions {
  /** Every offense the tenant has ever had, by severity. */
  severityDistribution: SeverityDistribution;
  /** Offenses still in the queue (open / investigating), by severity. */
  activeSeverityDistribution: SeverityDistribution;
  totalOffenses: number;
  openOffenses: number;
  resolvedOffenses: number;
}

/** The queue: what the counts route, the queue page and the shell all call active. */
export const ACTIVE_OFFENSE_STATUSES: ReadonlySet<string> = new Set(["open", "investigating"]);
/** Dispositioned: false_positive is a resolved state (total = open + resolved). */
export const RESOLVED_OFFENSE_STATUSES: ReadonlySet<string> = new Set(["resolved", "closed", "false_positive"]);

const empty = (): SeverityDistribution => ({ critical: 0, high: 0, medium: 0, low: 0 });

/**
 * Fold `SELECT severity, status, COUNT(*) AS n … GROUP BY severity, status`
 * rows. Also accepts one row per offense (`n` absent → 1), which is how the
 * route's in-memory fallback feeds it.
 */
export function foldOffenseDistributions(
  rows: ReadonlyArray<{ severity?: unknown; status?: unknown; n?: unknown }>,
): OffenseDistributions {
  const out: OffenseDistributions = {
    severityDistribution: empty(),
    activeSeverityDistribution: empty(),
    totalOffenses: 0,
    openOffenses: 0,
    resolvedOffenses: 0,
  };
  for (const r of rows) {
    const n = r.n === undefined ? 1 : (Number(r.n) || 0);
    if (n <= 0) continue;
    const sev = String(r.severity ?? "low").toLowerCase();
    const st = String(r.status ?? "").toLowerCase();
    const active = ACTIVE_OFFENSE_STATUSES.has(st);
    out.totalOffenses += n;
    if (sev in out.severityDistribution) {
      out.severityDistribution[sev as keyof SeverityDistribution] += n;
      if (active) out.activeSeverityDistribution[sev as keyof SeverityDistribution] += n;
    }
    if (active) out.openOffenses += n;
    else if (RESOLVED_OFFENSE_STATUSES.has(st)) out.resolvedOffenses += n;
  }
  return out;
}
