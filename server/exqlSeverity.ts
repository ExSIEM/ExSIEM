/** Ranking severity and level words for ordered comparisons, shared by the ExQL executors. */
// Severity/level are TEXT enums, not numbers. An ordered comparison
// (`where severity >= high`, an advertised feature) must rank them by severity,
// not lexicographically (Postgres text order is 'critical' < 'high' < 'low' <
// 'medium', which both admits low/medium AND drops critical) and not with
// Number() (NaN in memory, dropping every row). This unified rank spans both the
// security_logs `level` domain and the alerts/offenses `severity` domain — the
// pairs that collapse together in LEVEL_TO_SEV share a rank (error/high=3,
// warn/medium=2, info/low=1, debug/informational=0).
export const SEVERITY_RANK: Record<string, number> = {
  debug: 0, informational: 0, trace: 0,
  info: 1, low: 1, notice: 1,
  warn: 2, warning: 2, medium: 2,
  error: 3, err: 3, high: 3,
  critical: 4, crit: 4, fatal: 4,
  emergency: 5, alert: 5,
};
export const SEVERITY_LEVEL_FIELDS = new Set(["severity", "level", "outputSeverity", "output_severity", "outputseverity"]);
export const ORDERED_OPS = new Set([">", "<", ">=", "<="]);
export function severityRankSatisfies(op: string, rank: number, target: number): boolean {
  return op === ">" ? rank > target : op === "<" ? rank < target : op === ">=" ? rank >= target : rank <= target;
}
// Stored severity/level tokens (of the given domain) that satisfy `token op value`
// by rank. Returns null when the value isn't a known severity token (caller falls
// back to its numeric/text path).
export function severityTokensFor(op: string, value: string, domain: string[]): string[] | null {
  const target = SEVERITY_RANK[String(value ?? "").toLowerCase()];
  if (target === undefined) return null;
  return domain.filter(tok => severityRankSatisfies(op, SEVERITY_RANK[tok], target));
}
