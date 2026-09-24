/**
 * The ⌘K palette's live record hits: a word from a case or offense title
 * opens the record.
 *
 * The palette searched the page catalogue and offered to hand the text to
 * Log Search or ExQL. It never looked at the analyst's own records: typing
 * "beaconing" found no case, an offense title found nothing, and the only
 * way to a record by name was the queue page and its filter box. Both list
 * routes already took a text search; nothing in the palette asked them.
 *
 * Plain functions, so the gate can DRIVE the exact requests the palette
 * issues against the real routes rather than pin their spelling.
 */

/** Fewer characters than this and the palette does not ask the server. */
export const RECORD_MIN_CHARS = 2;
/** Hits per group. Enough to recognise the one you meant; not a list page. */
export const RECORD_LIMIT = 5;
/** How long the analyst has to pause before a request goes out. */
export const RECORD_DEBOUNCE_MS = 250;

/** Whether a query is worth a request at all. */
export function recordQueryable(query: string): boolean {
  return query.trim().length >= RECORD_MIN_CHARS;
}

/**
 * GET /api/cases?search= runs the case query language: a bare word reaches
 * the title, the description, the timeline, the evidence and the linked
 * offense. No status filter on purpose — the case someone closed yesterday
 * is a record too — and the route's own order (triage score, descending)
 * puts the live ones first.
 */
export function caseHitsUrl(query: string): string {
  return `/api/cases?search=${encodeURIComponent(query.trim())}&limit=${RECORD_LIMIT}`;
}

/**
 * GET /api/offenses?search= matches title, description and category, most
 * recently updated first.
 */
export function offenseHitsUrl(query: string): string {
  return `/api/offenses?search=${encodeURIComponent(query.trim())}&limit=${RECORD_LIMIT}`;
}

export interface CaseHit { id: string; title: string; severity?: string | null; status?: string | null; triageScore?: number | null }
export interface OffenseHit { id: string; title: string; severity?: string | null; status?: string | null; riskScore?: number | null }

export const caseHref = (id: string) => `/cases/${id}`;
export const offenseHref = (id: string) => `/offenses/${id}`;
