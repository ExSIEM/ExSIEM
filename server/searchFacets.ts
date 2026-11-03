/**
 * What a search FOUND, at a glance — who, where, when, and what happened.
 *
 * WHY. The answer an AI log search handed back was one sentence:
 *
 *     Found 12 log entries. 12 error-level events detected. Sources: sshd.
 *
 * That is a row count and a level tally. It does not say which accounts, which
 * addresses, which hosts, over what window, or what the events actually did —
 * every one of which the rows already carry, and every one of which is the next
 * thing an analyst asks. So they scroll 200 rows and tally it in their head,
 * which is the work the machine was holding the data to do.
 *
 * This computes those facets from the rows the query returned, so the answer
 * leads with the shape of the evidence instead of its size.
 *
 * TWO RULES IT HOLDS TO.
 *
 * 1. IT NEVER CLAIMS MORE THAN IT COUNTED. `rows` is a capped page (200), not
 *    the whole result set, so every facet carries `basedOn` — how many rows it
 *    actually read — and `partial`, true when the result is larger than the
 *    page. A "top talker" derived from the first 200 of 40,000 matches is a
 *    sample, and calling it anything else is how a dashboard lies quietly.
 * 2. AN ABSENT FIELD IS NOT A VALUE. A `table`/`fields` projection can strip
 *    user, src or action from the rows entirely. Those rows are skipped for
 *    that facet rather than counted as blank, and a facet with nothing behind
 *    it is omitted — the same rule the row renderer already follows for a
 *    missing level ("— not selected", never "info").
 *
 * #StumpIndustriesLLC;)
 */

/** One value and how often it appeared in the rows that were read. */
export interface FacetValue {
  value: string;
  count: number;
}

export interface SearchFacet {
  /** Stable machine key — the UI keys its pivots on this. */
  key: string;
  label: string;
  /** Descending by count, then by value so ties are reproducible between calls. */
  values: FacetValue[];
  /** Distinct values seen, which may exceed `values.length` (that list is capped). */
  distinct: number;
}

export interface SearchFacets {
  /** How many rows these facets were computed from. */
  basedOn: number;
  /** True when the result set is larger than the rows read — facets are a sample. */
  partial: boolean;
  /** Total the query reported, when it reported one. */
  totalCount: number | null;
  /** Earliest and latest event timestamp among the rows read, ISO, or null. */
  timeSpan: { from: string; to: string } | null;
  facets: SearchFacet[];
}

/** How many values one facet lists. Enough to see a pattern, short enough to scan. */
export const FACET_VALUE_LIMIT = 8;
/** Rows are capped by the caller; this is a second belt so a huge page cannot stall a request. */
export const FACET_ROW_LIMIT = 1000;

/**
 * The fields worth faceting, in the order an analyst reads them: who, where,
 * what, then the bookkeeping. `source` and `level` are last because the old
 * one-line summary already covered them.
 */
const FIELDS: ReadonlyArray<{ key: string; label: string; pick: (r: any) => unknown }> = [
  { key: "user", label: "Users", pick: (r) => r.user },
  { key: "sourceIp", label: "Source IPs", pick: (r) => r.sourceIp },
  { key: "destinationIp", label: "Destination IPs", pick: (r) => r.destinationIp },
  { key: "hostname", label: "Hosts", pick: (r) => r.hostname ?? r.host },
  { key: "action", label: "Actions", pick: (r) => r.action },
  { key: "category", label: "Categories", pick: (r) => r.category },
  { key: "source", label: "Sources", pick: (r) => r.source },
  { key: "level", label: "Levels", pick: (r) => r.level },
];

/** A value worth counting: present, scalar, non-empty once trimmed. */
function usable(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  if (typeof v !== "string") return null;
  const t = v.trim();
  return t.length === 0 || t.length > 200 ? null : t;
}

export function computeSearchFacets(
  rows: unknown,
  totalCount?: number | null,
): SearchFacets {
  const list: any[] = Array.isArray(rows) ? rows.slice(0, FACET_ROW_LIMIT) : [];
  const total = typeof totalCount === "number" && Number.isFinite(totalCount) ? totalCount : null;

  const counters = new Map<string, Map<string, number>>();
  for (const f of FIELDS) counters.set(f.key, new Map());

  let earliest: number | null = null;
  let latest: number | null = null;

  for (const row of list) {
    if (!row || typeof row !== "object") continue;
    for (const f of FIELDS) {
      const v = usable(f.pick(row));
      if (v === null) continue;            // absent, not blank — see rule 2
      const m = counters.get(f.key)!;
      m.set(v, (m.get(v) ?? 0) + 1);
    }
    const ts = (row as any).timestamp;
    if (ts) {
      const t = new Date(ts as any).getTime();
      if (Number.isFinite(t)) {
        if (earliest === null || t < earliest) earliest = t;
        if (latest === null || t > latest) latest = t;
      }
    }
  }

  const facets: SearchFacet[] = [];
  for (const f of FIELDS) {
    const m = counters.get(f.key)!;
    if (m.size === 0) continue;            // nothing behind it — omit, do not render an empty row
    const values = [...m.entries()]
      .map(([value, count]) => ({ value, count }))
      .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))
      .slice(0, FACET_VALUE_LIMIT);
    facets.push({ key: f.key, label: f.label, values, distinct: m.size });
  }

  return {
    basedOn: list.length,
    partial: total !== null && total > list.length,
    totalCount: total,
    timeSpan: earliest !== null && latest !== null
      ? { from: new Date(earliest).toISOString(), to: new Date(latest).toISOString() }
      : null,
    facets,
  };
}

/**
 * The one-line answer, now carrying the facets it always should have.
 *
 * It lived in routes.ts, forty-six lines away from the data it summarises, and
 * said only how many rows matched. Moving it here put it next to
 * computeSearchFacets, which is what let it name the account, the address and
 * the window — the three things an analyst reads next and previously had to
 * scroll two hundred rows to assemble by hand.
 */
export function buildSearchSummary(query: string, result: any, facets?: SearchFacets): string {
  if (!result.success) return `Search failed: ${result.error}`;
  // Q21: a zero from a PARTIAL answer (a tier failed, rows went unevaluated) is
  // no matches in what was searched — never "no results" for the window.
  if (result.totalCount === 0 && (result.plan?.incomplete || (result.plan?.degraded?.length ?? 0) > 0)) {
    return `No matches in the part of the window that was searched for "${query}" — the answer is partial (${result.plan.reason}). Absence of results is not verified.`;
  }
  if (result.totalCount === 0) return `No results found for "${query}". Try broadening your search or adjusting the time range.`;

  const count = result.totalCount;
  if (result.aggregation) {
    const topEntries = Object.entries(result.aggregation.values).slice(0, 5);
    const topStr = topEntries.map(([k, v]) => `${k} (${v})`).join(", ");
    return `Found ${count} results grouped by ${result.aggregation.groupBy}. Top: ${topStr}.`;
  }

  // Analyze severity distribution — single pass over rows for both
  // counters instead of two filter().length calls.
  //
  // V75-EXQL-003: when a `table`/`fields` projection hid level/source, the rows
  // no longer carry the evidence — the engine's pre-projection `analysis`
  // aggregate does, and it is what the counts must come from. Reading the
  // stripped rows instead is what let twelve error-level SSH failures be
  // summarized as a bare "Found 12 log entries."
  const basis = result.projectionApplied ? result.analysis : null;
  const rows = result.rows || [];
  let errors = 0;
  let warnings = 0;
  let sources: string[];
  if (basis) {
    // Pre-bucketed with this function's own precedence, so a row that is both
    // level:error and severity:high counts once — not once in each column.
    errors = basis.summaryErrors ?? 0;
    warnings = basis.summaryWarnings ?? 0;
    sources = Object.keys(basis.sourceCounts ?? {});
  } else {
    for (const r of rows as any[]) {
      if (r.level === "error" || r.severity === "critical") errors++;
      else if (r.level === "warn" || r.severity === "high") warnings++;
    }
    sources = [...new Set(rows.slice(0, 50).map((r: any) => r.source).filter(Boolean))] as string[];
  }

  let summary = `Found ${count} log entries.`;
  if (errors > 0) summary += ` ${errors} error-level events detected.`;
  if (warnings > 0) summary += ` ${warnings} warning-level events.`;
  if (sources.length > 0 && sources.length <= 5) summary += ` Sources: ${sources.join(", ")}.`;

  // WHO and WHEN, which the count never said. An analyst reading "Found 12 log
  // entries. 12 error-level events detected." still has to scroll the rows to
  // learn that all twelve are one account from one address inside four minutes
  // — and that is the whole finding. The facets already hold it.
  const f = facets ?? computeSearchFacets(rows, result.totalCount);
  const lead = (key: string) => f.facets.find((x) => x.key === key);
  const phrase = (key: string, one: string, many: string) => {
    const facet = lead(key);
    if (!facet || facet.values.length === 0) return null;
    return facet.distinct === 1 ? `${one} ${facet.values[0].value}` : `${facet.distinct} ${many}`;
  };
  const who = [phrase("user", "user", "users"), phrase("sourceIp", "source", "source IPs")]
    .filter(Boolean).join(", ");
  if (who) summary += ` ${f.partial ? "In this page: " : ""}${who}.`;
  if (f.timeSpan) {
    const from = new Date(f.timeSpan.from), to = new Date(f.timeSpan.to);
    const mins = Math.round((to.getTime() - from.getTime()) / 60000);
    summary += mins <= 0
      ? ` All within the same minute (${from.toISOString()}).`
      : ` Spanning ${mins < 120 ? `${mins} minute(s)` : `${Math.round(mins / 60)} hour(s)`}, ${from.toISOString()} → ${to.toISOString()}.`;
  }
  if (f.partial) summary += ` (Counts above the row total are from the ${f.basedOn} rows returned, not all ${count}.)`;
  if (basis) summary += ` (Severity and source were read from the pre-projection evidence; your \`table\`/\`fields\` projection hid those columns from the rows below.)`;

  return summary;
}
