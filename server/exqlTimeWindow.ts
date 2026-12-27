/**
 * ExQL time windows — parsed once, resolved every time they run.
 *
 * WHAT WAS WRONG. parseTimeRange() turned `last 24h` into two absolute Dates
 * at parse time, and the parser's result went into a 512-entry cache keyed by
 * the raw query text that was never cleared. Running the same text again
 * reused the first run's window, so a Log Search repeated a minute later, a
 * scheduled saved search (server/savedSearches.ts) and a scheduled hunt
 * (server/huntWorkbenchRoutes.ts) all re-checked a window that stopped moving
 * the moment the query was first parsed — new events never appeared.
 *
 * The parser also prepended `last 24h | ` to any query that started with a
 * pipe command (`where …`, `top …`, `count by …`), which made a query with NO
 * time token of its own indistinguishable from one that said `last 24h`, so
 * the Log Search route's "add the dropdown window only when the query has no
 * token" guard never fired for those — they always ran over 24 hours whatever
 * the dropdown said.
 *
 * WHAT THIS DOES. The parse keeps the RELATIVE token as a spec (`last 24h` →
 * `{ kind: "last", ms }`, `yesterday` → `{ kind: "named", name }`) next to the
 * bounds it resolved to, and resolveTimeRange() recomputes those bounds from
 * the spec against the clock the query is being EXECUTED under. The engine
 * calls it on every parse-cache hit, so the cached parse is a recipe, not a
 * frozen answer. An absolute `after`/`before`/`between`/`from … to` bound is
 * marked fixed and never moves. The implicit 24-hour base is applied in the
 * engine as a window flagged `implicit: true`, so a caller asking "did the
 * analyst write a time token?" gets the truthful answer.
 *
 * placeInBaseSegment() is the one way a route adds tokens (a window, the
 * Level/Category/Source dropdowns) to a typed query: into the base segment,
 * AFTER the source keyword, or as the base of a pipe-first query — never as a
 * text prefix, which rerouted `alerts severity:high` to the logs source the
 * moment `level:error` was put in front of it.
 *
 * #StumpIndustriesLLC;)
 */
import { isEscapedAt } from "./exqlTextHelpers";

/** A window that moves with the clock: `last N<unit>` or a named calendar range. */
export type RelativeWindowSpec =
  | { kind: "last"; ms: number }
  | { kind: "named"; name: string };

export interface ExqlTimeRange {
  start?: Date;
  end?: Date;
  /**
   * Present when at least one bound is relative to "now". `startFixed` /
   * `endFixed` say which bound an absolute token pinned (`last 24h before
   * 2026-01-02` keeps its end still and lets its start move).
   */
  relative?: { spec: RelativeWindowSpec; startFixed: boolean; endFixed: boolean };
  /** The engine's own 24-hour default on a pipe-first query — not a token the analyst wrote. */
  implicit?: boolean;
}

export const DEFAULT_IMPLICIT_WINDOW: RelativeWindowSpec = Object.freeze({ kind: "last", ms: 24 * 3600000 }) as RelativeWindowSpec;

/**
 * The parser's implicit-base rule: a query STARTING with one of these pipe
 * commands has no base segment of its own. The engine, the validator and the
 * route-level token placement all read this one expression.
 */
export const EXQL_PIPE_FIRST_RX = /^(count\s+by|top\s+\d+|rare\s+\d+|stats\s+|timechart\s+|sort\s+|table\s+|dedup\s+|head\s+\d+|tail\s+\d+|regex\s+|where\s+|eval\s+|ioclookup\s+|risk\b|streamstats\s+|eventstats\s+|delta\s+|accum\s+|transaction\s+|extract\s+|multistats\s+)/i;

/** True when the query has no base segment: it starts with `|` or with a pipe command. */
export function isPipeFirstExQL(query: string): boolean {
  const q = query.trim();
  return q.startsWith("|") || EXQL_PIPE_FIRST_RX.test(q);
}

/**
 * Put base-segment tokens (a window, `level:error`, `category:auth`) where the
 * parser will read them as part of the base: appended to the existing base
 * segment, before the first pipe, or AS the base when the query is pipe-first.
 * Returns the query unchanged when there is nothing to add.
 */
export function placeInBaseSegment(query: string, tokens: string): string {
  const t = tokens.trim();
  const q = query.trim();
  if (!t) return q;
  if (!q) return t;
  if (isPipeFirstExQL(q)) return `${t} | ${q.replace(/^\|\s*/, "")}`;
  const pipeIdx = firstTopLevelPipe(q);
  return pipeIdx >= 0
    ? `${q.slice(0, pipeIdx).trim()} ${t} | ${q.slice(pipeIdx + 1).trim()}`
    : `${q} ${t}`;
}

/** Index of the first `|` outside a quoted literal, or -1. */
function firstTopLevelPipe(s: string): number {
  let inQ: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (!inQ && (c === '"' || c === "'")) inQ = c;
    else if (inQ && c === inQ && !isEscapedAt(s, i)) inQ = null;
    else if (!inQ && c === "|") return i;
  }
  return -1;
}

/**
 * Mask every quoted span (double- or single-quoted, backslash-escape aware,
 * same scan the pipe-splitter already uses) to spaces, preserving the
 * string's length and its quote characters. A caller matches a regex against
 * the masked copy and then removes the SAME span from the real string by
 * position (`match.index`/`match[0].length`) — never by `.replace(text, "")`,
 * which would target the first textual occurrence even when that occurrence
 * sits inside a quote the regex was never meant to see.
 *
 * M-102-01 (Differential Hotfix Assessment, 2026-10-01): parseTimeRange()
 * used to match straight against the raw query, so `message:"last 1h"` had
 * its quoted literal read as a real relative-time window — the quoted text
 * vanished from the filter and an unrelated 1-hour clock window got injected
 * in its place.
 */
export function maskQuotedLiterals(s: string): string {
  let out = "";
  let inQ: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (!inQ && (c === '"' || c === "'")) { inQ = c; out += c; }
    else if (inQ && c === inQ && !isEscapedAt(s, i)) { inQ = null; out += c; }
    else if (inQ) out += " ";
    else out += c;
  }
  return out;
}

/** Remove a regex match found against a MASKED copy from the real string, by position. */
function stripMatchByPosition(real: string, m: RegExpMatchArray): string {
  const idx = m.index ?? real.indexOf(m[0]);
  return (real.slice(0, idx) + real.slice(idx + m[0].length)).trim();
}

/** The bounds of a named calendar range as of `now`. */
export function namedRangeBounds(name: string, now: Date): { start?: Date; end?: Date } {
  let start: Date | undefined;
  let end: Date | undefined;
  if (name === "today") {
    start = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    end = now;
  } else if (name === "yesterday") {
    // Use the calendar constructor (like the other named ranges), not a fixed
    // 86,400,000 ms subtraction: on a DST-transition day the previous day isn't
    // exactly 24h, so ms-subtraction dropped the 00:00–01:00 slice of yesterday.
    start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
    end = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  } else if (name === "this week") {
    const day = now.getDay();
    const offset = day === 0 ? 6 : day - 1;
    start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset);
    end = now;
  } else if (name === "this month") {
    start = new Date(now.getFullYear(), now.getMonth(), 1);
    end = now;
  } else if (name === "this year") {
    start = new Date(now.getFullYear(), 0, 1);
    end = now;
  } else if (name === "last week") {
    const day = now.getDay();
    const offset = day === 0 ? 6 : day - 1;
    const thisMonday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset);
    // Calendar-day arithmetic (a DST change inside the week makes it != 168h).
    start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset - 7);
    end = thisMonday;
  } else if (name === "last month") {
    const d = new Date(now.getFullYear(), now.getMonth(), 1);
    start = new Date(d.getFullYear(), d.getMonth() - 1, 1);
    end = d;
  } else if (name === "last quarter") {
    const q = Math.floor(now.getMonth() / 3);
    if (q === 0) {
      start = new Date(now.getFullYear() - 1, 9, 1);
      end = new Date(now.getFullYear(), 0, 1);
    } else {
      start = new Date(now.getFullYear(), (q - 1) * 3, 1);
      end = new Date(now.getFullYear(), q * 3, 1);
    }
  } else if (name === "last year") {
    start = new Date(now.getFullYear() - 1, 0, 1);
    end = new Date(now.getFullYear(), 0, 1);
  }
  return { start, end };
}

/** The bounds a relative spec resolves to as of `now`. */
export function relativeWindowBounds(spec: RelativeWindowSpec, now: Date): { start?: Date; end?: Date } {
  if (spec.kind === "last") {
    // Implicit upper bound: exclude future-dated records.
    return { start: new Date(now.getTime() - spec.ms), end: new Date(now.getTime()) };
  }
  return namedRangeBounds(spec.name, now);
}

/**
 * The window a parsed query should run over NOW. A range with no relative
 * part is returned as it is; one with a relative part gets its moving bounds
 * recomputed against `now` while any fixed bound stays where the analyst put
 * it. Always a fresh object, so a cached parse is never mutated.
 */
export function resolveTimeRange(tr: ExqlTimeRange, now: Date = new Date()): ExqlTimeRange {
  if (!tr.relative) return { ...tr };
  const r = relativeWindowBounds(tr.relative.spec, now);
  return {
    ...tr,
    start: tr.relative.startFixed ? tr.start : r.start,
    end: tr.relative.endFixed ? tr.end : r.end,
  };
}

/**
 * Build the parse-time range: the resolved bounds plus the relative spec that
 * produced them. `implicitBase` is the engine's own default on a pipe-first
 * query that carried no token at all — flagged so it is never mistaken for
 * the analyst's choice.
 */
export function buildTimeRange(
  start: Date | undefined,
  end: Date | undefined,
  relative: ExqlTimeRange["relative"] | undefined,
  implicitBase: boolean,
): ExqlTimeRange | undefined {
  if (!start && !end) {
    if (!implicitBase) return undefined;
    const b = relativeWindowBounds(DEFAULT_IMPLICIT_WINDOW, new Date());
    return { start: b.start, end: b.end, relative: { spec: DEFAULT_IMPLICIT_WINDOW, startFixed: false, endFixed: false }, implicit: true };
  }
  return { start, end, ...(relative ? { relative } : {}) };
}

export interface ParsedTimeRange {
  start?: Date;
  end?: Date;
  cleaned: string;
  relative?: ExqlTimeRange["relative"];
}

export function parseTimeRange(query: string): ParsedTimeRange {
  let start: Date | undefined;
  let end: Date | undefined;
  let cleaned = query;
  let spec: RelativeWindowSpec | undefined;
  const now = new Date();

  // Named ranges: today, yesterday, this week, this month, this year, last week, last month, last quarter, last year
  const namedMatch = maskQuotedLiterals(cleaned).match(/\b(today|yesterday|this\s+week|this\s+month|this\s+year|last\s+week|last\s+month|last\s+quarter|last\s+year)\b/i);
  if (namedMatch) {
    const name = namedMatch[1].toLowerCase().replace(/\s+/g, " ");
    spec = { kind: "named", name };
    ({ start, end } = namedRangeBounds(name, now));
    cleaned = stripMatchByPosition(cleaned, namedMatch);
  }

  // "last Nh" / "last Nd" / "last Nm" / "last Nw"
  if (!start) {
    const lastMatch = maskQuotedLiterals(cleaned).match(/\blast\s+(\d+)\s*(h|hr|hour|hours|d|day|days|m|min|minute|minutes|w|week|weeks)\b/i);
    if (lastMatch) {
      const n = parseInt(lastMatch[1]);
      if (n <= 0 || n > 10000) throw new Error(`Invalid time range value: ${n}. Must be between 1 and 10000.`);
      const unit = lastMatch[2].charAt(0).toLowerCase();
      const ms = unit === "h" ? n * 3600000 : unit === "d" ? n * 86400000 : unit === "w" ? n * 604800000 : n * 60000;
      spec = { kind: "last", ms };
      ({ start, end } = relativeWindowBounds(spec, now));
      cleaned = stripMatchByPosition(cleaned, lastMatch);
    }
  }

  // "from YYYY-MM-DD to YYYY-MM-DD" / "from YYYY-MM-DD"
  if (!start) {
    const fromToMatch = maskQuotedLiterals(cleaned).match(/\bfrom\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)\s+to\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
    if (fromToMatch) {
      const ds = new Date(fromToMatch[1].replace(" ", "T"));
      const de = new Date(fromToMatch[2].replace(" ", "T") + (fromToMatch[2].length === 10 ? "T23:59:59Z" : ""));
      if (!isNaN(ds.getTime())) start = ds;
      if (!isNaN(de.getTime())) end = de;
      cleaned = stripMatchByPosition(cleaned, fromToMatch);
    } else {
      const fromMatch = maskQuotedLiterals(cleaned).match(/\bfrom\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
      if (fromMatch) {
        const d = new Date(fromMatch[1].replace(" ", "T"));
        if (!isNaN(d.getTime())) start = d;
        cleaned = stripMatchByPosition(cleaned, fromMatch);
      }
    }
  }

  // "since YYYY-MM-DD[T...]"
  if (!start) {
    const sinceMatch = maskQuotedLiterals(cleaned).match(/\bsince\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
    if (sinceMatch) {
      const d = new Date(sinceMatch[1].replace(" ", "T"));
      if (!isNaN(d.getTime())) start = d;
      cleaned = stripMatchByPosition(cleaned, sinceMatch);
    }
  }

  // Absolute bounds below OVERRIDE a relative one, and are then fixed: the
  // relative spec keeps moving only the bound it still owns.
  let startFixed = false;
  let endFixed = false;

  // FRACTIONAL SECONDS ARE PART OF THE TIME. Every absolute pattern here read
  // `HH:MM:SS` and stopped, so `after 2026-11-24T21:20:02.467Z` took the bound
  // and left ".467Z" behind as a word to search for. Date.toISOString() always
  // writes milliseconds, and the Log Search page builds its Custom Range from
  // exactly that — so every custom range also demanded the text "000Z" in the
  // event and answered "No events matched".
  // "after YYYY-MM-DD[[ T]HH:MM[:SS[.fff]][Z|±HH:MM]]"
  const afterMatch = maskQuotedLiterals(cleaned).match(/\bafter\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (afterMatch) {
    const d = new Date(afterMatch[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) { start = d; startFixed = true; }
    cleaned = stripMatchByPosition(cleaned, afterMatch);
  }

  // "before YYYY-MM-DD[[ T]HH:MM[:SS][Z|±HH:MM]]"
  const beforeMatch = maskQuotedLiterals(cleaned).match(/\bbefore\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (beforeMatch) {
    const d = new Date(beforeMatch[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) { end = d; endFixed = true; }
    cleaned = stripMatchByPosition(cleaned, beforeMatch);
  }

  // "between YYYY-MM-DD[T...] and YYYY-MM-DD[T...]"
  const betweenMatch = maskQuotedLiterals(cleaned).match(/\bbetween\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)\s+and\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (betweenMatch) {
    const ds = new Date(betweenMatch[1].replace(" ", "T"));
    // Extend a bare end date to end-of-day so the range is INCLUSIVE (end is
    // applied with lte). Without this `between 2024-01-01 and 2024-01-10` parsed
    // the end as Jan-10 00:00 and excluded all of Jan 10 — while the sibling
    // `from … to …` clause (which does append end-of-day) included it.
    const de = new Date(betweenMatch[2].replace(" ", "T") + (betweenMatch[2].length === 10 ? "T23:59:59Z" : ""));
    if (!isNaN(ds.getTime())) { start = ds; startFixed = true; }
    if (!isNaN(de.getTime())) { end = de; endFixed = true; }
    cleaned = stripMatchByPosition(cleaned, betweenMatch);
  }

  const relative = spec && !(startFixed && endFixed) ? { spec, startFixed, endFixed } : undefined;
  return { start, end, cleaned, relative };
}

/**
 * The query with every time bound the parser would read taken out — named and
 * relative ranges, after/before/between/from-to dates, and the `since:` /
 * `before:` shortcuts — so an analyst's explicit window can replace a model's
 * (Q22). Read with parseTimeRange itself, so nothing it would honour survives.
 */
export function withoutTimeTokens(query: string): string {
  let q = query;
  for (let i = 0; i < 6; i++) {
    let next: string;
    try { next = parseTimeRange(q).cleaned; } catch { break; }
    if (next === q) break;
    q = next;
  }
  const masked = maskQuotedLiterals(q);
  let out = "";
  let last = 0;
  for (const m of masked.matchAll(/\b(?:since|before):\S+/gi)) { out += q.slice(last, m.index) ; last = (m.index ?? 0) + m[0].length; }
  out += q.slice(last);
  return out.replace(/\s{2,}/g, " ").trim();
}

/**
 * Does the query state a time window of its own?
 *
 * Asked by anything that would otherwise ADD one (a request body's `timeRange`).
 * It is the parser's answer, not a second pattern: /exql/execute kept its own
 * regex, `\b(last\s+\d+|…)\b`, whose closing word boundary cannot fall between
 * the `4` and the `h` of `last 24h` — so the compact form every screen writes was
 * "no time expression", a second `last 24h` was appended, the parser consumed
 * one, and the other was searched for as text: a false zero (ExSIEM-ANALYST-001).
 *
 * A window the parser refuses (`last 0h`) is still the query's own statement;
 * the engine reports it, and nothing should be appended beside it.
 */
export function queryStatesItsOwnWindow(query: string): boolean {
  try {
    const t = parseTimeRange(query);
    if (t.start || t.end || t.relative) return true;
  } catch { return true; }
  return /\b(?:since|before):\S+/i.test(maskQuotedLiterals(query));
}

