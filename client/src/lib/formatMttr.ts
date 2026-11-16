/**
 * A mean time to resolve — or a dash when nothing was resolved. With no
 * resolved offense the stored mean is 0, and 0 printed as "<1m": an analyst who
 * had resolved nothing was shown the best possible response time.
 */
export function formatMttr(minutes: number, resolved: number): string {
  if (!(resolved > 0)) return "—";
  if (minutes < 1) return "<1m";
  if (minutes < 60) return `${Math.round(minutes)}m`;
  return `${Math.floor(minutes / 60)}h ${Math.round(minutes % 60)}m`;
}
