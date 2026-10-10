/**
 * The search-window contract: what a request must say about its time window
 * before any search is allowed to run.
 *
 * Both halves used to live inside server/routes.ts, and both exist because the
 * same mistake was made twice — a request that said something incomplete about
 * its window was answered with a confident result set over a window nobody had
 * chosen:
 *
 *   V75-SEARCH-001 — a SUPPLIED-BUT-INVALID bound became an absent one
 *   (`typeof startDate === "string" && !isNaN(Date.parse(startDate)) ? … :
 *   undefined`), so `startDate: "not-a-date"` with a valid end came back HTTP
 *   200 and "this is a true no-match" about a window the server had silently
 *   widened — while the deterministic Log Management route rejected the
 *   identical input with a 400.
 *
 *   EXSIEM-106-008 — `timeRange: "custom"` with NEITHER bound named no window
 *   at all, and what got searched then depended on the SHAPE of the query: a
 *   pipe-first query (`| where …`) picked up the engine's implicit last-24h
 *   base, anything else got no window and scanned the whole table.
 *
 * So: supplied invalid data never becomes absence, an omitted bound stays
 * omitted, and "custom" with no dates is refused rather than guessed at. The
 * two rules belong together because they are one question — is this window
 * sayable? — and they live in a module of their own because server/routes.ts
 * is 21,000 lines the module-size ratchet is trying to shrink.
 *
 * It is under server/routes/ rather than server/lib/ on purpose: the route
 * corpus the source-pinning gates read (tests/_route-source.ts) is
 * server/routes.ts plus server/routes/*.ts, so a pin on this contract keeps
 * working wherever inside that corpus the code sits.
 *
 * #StumpIndustriesLLC;)
 */
import { queryHasExplicitTimeToken } from "../exqlEngine";

export type SearchBounds =
  | { ok: true; startDate?: string; endDate?: string; start?: Date; end?: Date }
  | { ok: false; message: string };

/**
 * Validate caller-supplied explicit search bounds (V75-SEARCH-001).
 *
 * ONE parser for every search surface, so the two cannot drift: anything
 * supplied must parse, the window must run forwards, and an omitted bound
 * stays omitted.
 */
export function validateExplicitSearchBounds(rawStart: unknown, rawEnd: unknown): SearchBounds {
  const parseBound = (v: unknown, field: "startDate" | "endDate"):
    { ok: true; value?: string; date?: Date } | { ok: false; message: string } => {
    if (v === undefined || v === null || v === "") return { ok: true };
    if (typeof v !== "string") return { ok: false, message: `${field} must be a valid ISO-8601 timestamp` };
    const d = new Date(v);
    if (isNaN(d.getTime())) return { ok: false, message: `${field} must be a valid ISO-8601 timestamp` };
    return { ok: true, value: v, date: d };
  };
  const s = parseBound(rawStart, "startDate");
  if (!s.ok) return s;
  const e = parseBound(rawEnd, "endDate");
  if (!e.ok) return e;
  if (s.date && e.date && e.date.getTime() <= s.date.getTime()) {
    return { ok: false, message: "endDate must be after startDate" };
  }
  return { ok: true, startDate: s.value, endDate: e.value, start: s.date, end: e.date };
}

/** The 400 body for a custom range that names no window, or null if it names one. */
export interface IncompleteCustomRange {
  message: string;
  code: "INCOMPLETE_CUSTOM_RANGE";
}

/**
 * EXSIEM-106-008 — a custom range needs at least one bound.
 *
 * Call it with the VALIDATED bounds, after validateExplicitSearchBounds has had
 * its say, so a supplied-but-unparsable date keeps its own error instead of
 * degrading into "no bound, therefore incomplete range" and losing which of the
 * two the caller got wrong.
 *
 * A query that carries its OWN explicit time token is already bounded by its
 * author and passes: that is a saved search whose stored text names its window,
 * running while the page's picker happens to sit on "custom".
 */
export function incompleteCustomRange(
  timeRange: unknown,
  validatedStartDate: string | undefined,
  validatedEndDate: string | undefined,
  query: string,
): IncompleteCustomRange | null {
  if (timeRange !== "custom" || validatedStartDate || validatedEndDate) return null;
  if (queryHasExplicitTimeToken(query)) return null;
  return {
    message: "A custom time range needs a start date, an end date, or both. Send startDate and/or endDate, or use a preset timeRange (e.g. \"24h\") to search a relative window.",
    code: "INCOMPLETE_CUSTOM_RANGE",
  };
}
