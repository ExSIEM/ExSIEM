/**
 * How the search page uses its first screen.
 *
 * Measured at 1280 × 1100 on 2.1406.0 (analyst search assessment): the Search
 * button began at y=759, the total at y=1705 and the first matching message at
 * y=1901 — below the first screen and most of the second. Help text, quick
 * filters, examples and the summary came first, and each event was a card of
 * 13–14 fields, about four to a screen.
 *
 * Three rules, kept here so they can be checked without a browser:
 *   - once there are results, the form folds to the bar, its mode tabs and the
 *     Search button; one line says which filters are set, and opens them again.
 *     Before the first search — where a new analyst needs the guided fields —
 *     it is open. A choice the analyst makes by hand is kept;
 *   - the summary is one line until it is opened;
 *   - events are a table of one line each, opening the same detail the card
 *     did. The cards are a click away, and the choice is remembered.
 *
 * tests/the-search-page-puts-events-on-the-first-screen.test.ts
 */
import { formatDateTime } from "./clock";

/** null: the analyst has not chosen — fold when there are results. */
export type FormChoice = boolean | null;

/** Is the form folded? */
export function formIsFolded(choice: FormChoice, hasResults: boolean): boolean {
  return choice === null ? hasResults : !choice;
}

export interface FilterSummaryInput {
  queryStatesWindow: boolean;
  timeRange: string; startDate?: string; endDate?: string;
  logLevel: string; category: string; source: string;
  quick: Array<[label: string, value: string]>;
  quickApplied: boolean;
}

const RANGE_LABEL: Record<string, string> = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days", "90d": "Last 90 days" };

/** The filters in force, as short chips for the folded form's one line. */
export function filterSummary(f: FilterSummaryInput): string[] {
  const out: string[] = [];
  if (f.queryStatesWindow) out.push("Window from the query");
  else if (f.timeRange === "custom") out.push(f.startDate || f.endDate ? `${f.startDate || "…"} → ${f.endDate || "now"}` : "Custom range (not set)");
  else out.push(RANGE_LABEL[f.timeRange] ?? f.timeRange);
  if (f.logLevel && f.logLevel !== "all") out.push(`Level: ${f.logLevel}`);
  if (f.category && f.category !== "all") out.push(`Category: ${f.category}`);
  if (f.source && f.source !== "all") out.push(`Source: ${f.source}`);
  if (f.quickApplied) for (const [label, value] of f.quick) if (value.trim()) out.push(`${label}: ${value.trim()}`);
  return out;
}

export type EntriesView = "table" | "cards";
export const ENTRIES_VIEW_KEY = "exsiem:log-search-view";
/** The stored choice, or the table. */
export function entriesViewFrom(stored: string | null | undefined): EntriesView {
  return stored === "cards" ? "cards" : "table";
}

export interface EventRow { time: string; level: string; category: string; source: string; user: string; sourceIp: string; action: string; text: string; archived: boolean }

/** One event as one line. `showRaw` puts the device's own line in the last cell when the row carries it. */
export function eventRow(log: any, showRaw: boolean): EventRow {
  const raw = typeof log?.rawPayload?.raw === "string" ? log.rawPayload.raw : "";
  const one = (v: unknown) => (v == null ? "" : String(v));
  return {
    time: formatDateTime(log?.timestamp, "—"),
    level: one(log?.level), category: one(log?.category), source: one(log?.source),
    user: one(log?.user), sourceIp: one(log?.sourceIp), action: one(log?.action),
    text: (showRaw && raw ? raw : one(log?.message)).replace(/\s+/g, " ").trim(),
    archived: log?.payloadFetched === false || /^(cold|frozen)$/.test(one(log?.storageTier)),
  };
}
