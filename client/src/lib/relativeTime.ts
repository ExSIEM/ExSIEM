/**
 * "8/27/2026, 6:23:12 PM" is not the question an analyst is asking of a
 * last-run column — "12m ago" is. Kept in its own module (rather than inline in
 * the SOAR page) so the rounding boundaries are testable: a helper that silently
 * renders "0s ago" for a run that happened yesterday would look plausible on a
 * screenshot and be wrong on every row.
 *
 * Callers keep the absolute timestamp on a `title` attribute for when the exact
 * moment matters.
 */
export function relativeTime(d: Date, now: number = Date.now()): string {
  const ms = d?.getTime?.();
  if (ms === undefined || !isFinite(ms)) return "—";
  const secs = Math.round((now - ms) / 1000);
  // A clock skew between server and browser can put a timestamp slightly in the
  // future; "in -3s" would be nonsense, so clamp to the present.
  if (secs < 0) return "just now";
  if (secs < 60) return `${secs}s ago`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  const months = Math.floor(days / 30);
  return months < 12 ? `${months}mo ago` : `${Math.floor(months / 12)}y ago`;
}
