/**
 * Date formatting helpers that never render "Invalid Date" or "NaN".
 *
 * Timestamps reaching the UI come from agents, third-party integrations and
 * imported feeds, so null/empty/garbage values are routine. `new Date(x)` on any
 * of those yields an Invalid Date whose `toLocaleString()` is the literal string
 * "Invalid Date" — which reads to an analyst as data, not as a missing value.
 * These helpers collapse every unparseable input to a single placeholder.
 */

export const DATE_PLACEHOLDER = "—";

/** Parse anything into a Date, or null when the result would be invalid. */
export function parseDate(value: unknown): Date | null {
  if (value === null || value === undefined || value === "") return null;
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value : null;
  if (typeof value === "number") return Number.isFinite(value) ? new Date(value) : null;
  if (typeof value !== "string") return null;
  const d = new Date(value);
  return Number.isFinite(d.getTime()) ? d : null;
}

/** Locale date + time, or the placeholder. */
export function formatDateTime(value: unknown, placeholder = DATE_PLACEHOLDER): string {
  const d = parseDate(value);
  return d ? d.toLocaleString() : placeholder;
}

/** Locale date only, or the placeholder. */
export function formatDate(value: unknown, placeholder = DATE_PLACEHOLDER): string {
  const d = parseDate(value);
  return d ? d.toLocaleDateString() : placeholder;
}

/** Locale time only, or the placeholder. */
export function formatTime(value: unknown, placeholder = DATE_PLACEHOLDER): string {
  const d = parseDate(value);
  return d ? d.toLocaleTimeString() : placeholder;
}

/**
 * Coarse relative age ("3m ago"). Future timestamps clamp to "just now" rather
 * than rendering a negative age — clock skew between agents and the server is
 * common and a "-4m ago" badge looks like a bug to the analyst reading it.
 */
export function timeAgo(value: unknown, placeholder = "unknown"): string {
  const d = parseDate(value);
  if (!d) return placeholder;
  const diff = Date.now() - d.getTime();
  if (diff < 60_000) return "just now";
  const mins = Math.floor(diff / 60_000);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `${days}d ago`;
  return d.toLocaleDateString();
}

/**
 * Numeric formatter guard. `(NaN).toFixed(1)` is "NaN", so ROI/among-value cards
 * silently print "$NaN" when an upstream metric is missing.
 */
export function safeNumber(value: unknown, fallback = 0): number {
  const n = typeof value === "number" ? value : Number(value);
  return Number.isFinite(n) ? n : fallback;
}
