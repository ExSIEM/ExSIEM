/**
 * Date and number helpers that never render "Invalid Date" or "NaN".
 *
 * The formatters live in ./clock (one layout, the analyst's zone and hour
 * cycle, a zone label on every value) and are re-exported here so the older
 * import path keeps working. What stays here is what is not clock-dependent:
 * the coarse relative age and the NaN guard for computed metrics.
 */

export {
  DATE_PLACEHOLDER,
  NUMBER_PLACEHOLDER,
  parseDate,
  formatDateTime,
  formatDate,
  formatTime,
  formatTick,
  formatNumber,
  zoneLabel,
  calendarParts,
} from "./clock";
export type { ClockPreference, ClockZone, FormatOptions, TickUnit, CalendarParts } from "./clock";

import { parseDate, formatDate } from "./clock";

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
  return formatDate(d);
}

/**
 * Numeric formatter guard. `(NaN).toFixed(1)` is "NaN", so ROI/among-value cards
 * silently print "$NaN" when an upstream metric is missing.
 */
export function safeNumber(value: unknown, fallback = 0): number {
  const n = typeof value === "number" ? value : Number(value);
  return Number.isFinite(n) ? n : fallback;
}
