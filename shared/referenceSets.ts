/**
 * Reference-set limits and timings — ONE definition, read by the server (routes,
 * storage, the detection engine's membership cache), the client (the Reference
 * Sets page prints the cache interval so the note it shows is the number the
 * engine actually uses) and the gates that pin both to this file.
 *
 * A reference set is a named list of values (IPs, users, hostnames, hashes…)
 * that detection rules test with `in_referenceset` / `not_in_referenceset`,
 * ExQL tests with the same operators, and the Reference Sets page maintains.
 * It is the analyst's tuning primitive: the rule stays put and the list moves.
 *
 * Kept free of drizzle/zod imports on purpose: the client bundle imports this
 * module directly, and shared/schema.ts pulls the whole ORM with it.
 */
export const REFERENCE_SET_LIMITS = {
  /** Values accepted by ONE `POST /api/reference-sets/:id/entries` call. Larger pastes are chunked by the client. */
  entriesPerRequest: 10_000,
  /**
   * Entries one set may hold. Every member is held in memory on every engine
   * node (see getAllReferenceSetValues' per-tenant cap of 200,000), so a single
   * set is bounded well inside that.
   */
  entriesPerSet: 100_000,
  /** Bytes of a pasted/uploaded CSV or text file the page will parse client-side. */
  uploadBytes: 1_048_576,
  /** Longest single value; longer values are truncated on write (memory-pressure guard). */
  valueLength: 1024,
  /**
   * Every engine node rebuilds its membership cache from the database on this
   * interval and NOTHING refreshes it on write, so an entry change reaches the
   * correlation engine within this long. ExQL is not affected: it reads the
   * set live from the database on every query.
   */
  cacheRefreshMs: 120_000,
} as const;

/** The value categories the page offers; `custom` is the server default for a bare create. */
export const REFERENCE_SET_CATEGORIES = ["ip", "domain", "hostname", "user", "hash", "url", "email", "custom"] as const;

/**
 * Split pasted text (one value per line; commas and semicolons also separate)
 * into trimmed, de-duplicated, non-empty values. `#` lines are comments. Pure,
 * so the page and its gate share it.
 */
export function splitReferenceSetValues(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of String(text ?? "").split(/[\r\n,;]+/)) {
    const v = raw.trim();
    if (!v || v.startsWith("#")) continue;
    if (seen.has(v)) continue;
    seen.add(v);
    out.push(v);
  }
  return out;
}
