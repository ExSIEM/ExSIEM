/**
 * The window an executed ExQL query carries, as the Log Search page's Time
 * Range control spells it — so a saved search (whose stored text is the
 * executed ExQL, window and dropdown filters included) reopens on the range
 * it ran over, and the Saved Searches page can hand Log Search a link that
 * runs it there.
 *
 * Pure, so the gate can call it. Only a preset the control offers is
 * recognised (`last 7d` → "7d"); an absolute `after … before …` window is the
 * query's own and needs no control setting.
 */
import { encodeQueueState, decodeQueueState, LOG_SEARCH_SPEC } from "./queueUrlState";

const PRESETS = new Set<string>(LOG_SEARCH_SPEC.range.allowed.filter((r) => r !== "custom"));

/** "7d" for a query carrying `last 7d`; null when it carries no preset window. */
export function presetRangeOf(query: string): string | null {
  const m = query.match(/\blast\s+(\d+)\s*(h|hr|hour|hours|d|day|days)\b/i);
  if (!m) return null;
  const token = `${parseInt(m[1], 10)}${m[2].charAt(0).toLowerCase()}`;
  return PRESETS.has(token) ? token : null;
}

/** The /log-search link that runs `query` exactly, in Search mode, on the range it carries. */
export function logSearchHrefFor(query: string): string {
  const state = { ...decodeQueueState("", LOG_SEARCH_SPEC), q: query, mode: "search", range: presetRangeOf(query) ?? "24h" };
  return `/log-search${encodeQueueState(state, LOG_SEARCH_SPEC)}`;
}
