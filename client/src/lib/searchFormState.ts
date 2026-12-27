/**
 * What the Log Search form will actually send — so the form can say so.
 *
 * From the analyst assessment of 2.1406.0: the quick-filter fields stay filled
 * while a query in the bar takes precedence (a one-match message filter beside
 * a 15-match result), the time selector reads "Last 24 Hours" over a query that
 * ran February 2019, a phrase like "Failed password" stands in for "failed
 * logins" (1 event against the 15 that failed), and the sample buttons in exact
 * mode lead to Ask AI.
 *
 * tests/the-search-form-says-what-it-will-send.test.ts
 */

const maskQuoted = (s: string): string => {
  let out = "", quote: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) { if (c === "\\") { out += "  "; i++; continue; } if (c === quote) quote = null; out += " "; }
    else if (c === '"' || c === "'") { quote = c; out += " "; }
    else out += c;
  }
  return out;
};

/**
 * Does the query state a time window of its own? A hint for the form only —
 * the server's parser is the authority on what ran, and reports it back.
 */
export function queryStatesWindow(exql: string | null | undefined): boolean {
  if (!exql) return false;
  return /\b(?:last\s+\d+\s*(?:h|hr|hours?|d|days?|m|min|minutes?|w|weeks?)\b|today\b|yesterday\b|this\s+(?:week|month|year)\b|last\s+(?:week|month|quarter|year)\b|(?:after|before|from|between)\s+\d{4}-\d{2}|(?:since|before):\S)/i
    .test(maskQuoted(exql));
}

/** The quick-filter fields build the query only when the bar is empty. */
export function quickFiltersApply(mode: "search" | "ai", barText: string): boolean {
  return mode === "search" && barText.trim() === "";
}

export type OutcomeChoice = "any" | "failure" | "success";

/** The canonical outcome filter — what the event says happened, not a phrase that some failures contain. */
export function outcomeClause(outcome: OutcomeChoice): string {
  return outcome === "any" ? "" : ` | where event.outcome = "${outcome}"`;
}

/** One click for "what just came in": newest first, a page of it. The time range comes from the selector. */
export const RECENT_LOGS_QUERY = "logs | sort timestamp desc | head 50";

/** Exact ExQL an analyst can run as written. No model reads these. */
export const EXACT_TEMPLATES: ReadonlyArray<{ label: string; query: string }> = [
  { label: "Newest events", query: "logs last 24h | sort timestamp desc | head 50" },
  { label: "Failed outcomes", query: 'logs last 24h | where event.outcome = "failure" | sort timestamp desc | head 50' },
  { label: "Failures by user", query: 'logs last 24h | where event.outcome = "failure" | count by user' },
  { label: "Events by category", query: "logs last 24h | stats count by category" },
  { label: "Busiest source IPs", query: "logs last 24h | top 10 sourceIp" },
  { label: "Errors and warnings", query: "logs last 24h level:error OR level:warn | sort timestamp desc | head 50" },
  { label: "One day, long ago", query: "logs after 2026-01-01T00:00:00Z before 2026-01-02T00:00:00Z | sort timestamp asc | head 50" },
];
