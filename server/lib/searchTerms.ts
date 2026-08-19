/**
 * searchTerms — recognise search input that can be answered from an index
 * instead of a substring scan.
 *
 * The quick-search box accepts one free-text string, and the log store turned
 * every one of them into `message ILIKE '%…%'` OR'd with equality on a handful
 * of columns. An un-indexable branch inside an OR decides the plan for the
 * whole predicate, so even a perfectly indexed term produced a parallel
 * sequential scan: measured at 583k events, searching an IP read 33,006 buffers
 * and took 247 ms in the database (357 ms through the API, because the count(*)
 * shares the predicate), against 2.1 ms for the same answer from the source_ip
 * btree.
 *
 * Recognising the SHAPE of the term is what makes the difference, so the shape
 * tests live here, in one place, tested on their own.
 *
 * #StumpIndustriesLLC;)
 */

/**
 * True when the whole string is a dotted-quad IPv4 address.
 *
 * Anchored on purpose. A partial ("203.0.", "10.") or a pattern ("%.113.5") is
 * a substring hunt and must keep the text path; only a complete address can be
 * matched against an indexed column without changing what the query means.
 * Octets are range-checked so "999.1.1.1" — which is text, not an address —
 * does not get routed to a column that will never contain it.
 */
export const IPV4_SEARCH_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

/** @returns true when `term` is a complete IPv4 address and nothing else. */
export function isIpv4SearchTerm(term: string): boolean {
  return IPV4_SEARCH_RE.test(term.trim());
}
