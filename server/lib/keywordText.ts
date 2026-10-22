/**
 * What a bare search keyword is matched against — the definition every storage
 * tier applies.
 *
 * An analyst who types `fin-db-07` or `Firewall` into the search box means "the
 * events where this appears", wherever in the event it is. Before 2026-10-22 a
 * bare word matched the `message` column and nothing else, so a host name that
 * lived in the event's source and payload, a user name, or a URL carried only
 * in the payload returned no rows at all — with or without an AI model.
 *
 * A keyword now matches an event when it occurs, case-insensitively, in:
 *   • the message, source (the sending host or product), user, source and
 *     destination IP, category or action; or
 *   • any string VALUE of the normalized document (host.name, url.full,
 *     process.command_line, labels …) or of the raw record the sender posted.
 * Field NAMES never match: every raw record carries the key `gateReason`, and
 * "host" would otherwise match every event that has a host. The two keys
 * ExSIEM adds to each raw record for its own bookkeeping are skipped as values
 * too (RAW_BOOKKEEPING_KEYS).
 *
 * The hot tier evaluates this in SQL (server/exqlKeywordSearch.ts); ClickHouse
 * and the cold archive narrow by a superset in their own engines and then call
 * keywordTermMatches here, so the three tiers agree on which rows match.
 *
 * Pure: no database, no logger — the cold-tier readers import it.
 */

/** Top-level raw-record keys ExSIEM writes for itself (routes.ts, syslogServer.ts) — never evidence. */
export const RAW_BOOKKEEPING_KEYS: readonly string[] = ["parserUsed", "gateReason"];

/** The row columns a keyword is matched in, by the names tier rows carry. */
export interface KeywordColumns {
  message?: unknown;
  source?: unknown;
  user?: unknown;
  sourceIp?: unknown;
  destinationIp?: unknown;
  category?: unknown;
  action?: unknown;
}
export const KEYWORD_COLUMN_NAMES = ["message", "source", "user", "sourceIp", "destinationIp", "category", "action"] as const;

/**
 * A document as an object: JSON text is parsed, an object is used as is, and
 * anything else (absent, '', unreadable) is no document.
 */
export function keywordDocument(v: unknown): unknown {
  if (v == null || v === "") return undefined;
  if (typeof v === "object") return v;
  if (typeof v !== "string") return undefined;
  try { return JSON.parse(v); } catch { return undefined; }
}

/**
 * True when `needle` (already lower-cased) occurs in some string value of
 * `doc`, at any depth. Key names are not searched; numbers and booleans are
 * not either, matching the SQL path (jsonpath `like_regex` tests strings only).
 */
export function documentHasText(doc: unknown, needle: string, skipTopKeys?: readonly string[]): boolean {
  if (doc == null) return false;
  if (typeof doc === "string") return doc.toLowerCase().includes(needle);
  if (typeof doc !== "object") return false;
  const stack: unknown[] = [];
  if (Array.isArray(doc)) stack.push(...doc);
  else for (const [k, v] of Object.entries(doc as Record<string, unknown>)) {
    if (skipTopKeys && skipTopKeys.includes(k)) continue;
    stack.push(v);
  }
  while (stack.length > 0) {
    const v = stack.pop();
    if (typeof v === "string") { if (v.toLowerCase().includes(needle)) return true; }
    else if (Array.isArray(v)) stack.push(...v);
    else if (v != null && typeof v === "object") stack.push(...Object.values(v as Record<string, unknown>));
  }
  return false;
}

/** One keyword term against one event: the columns, then the two documents. */
export function keywordTermMatches(cols: KeywordColumns, normalizedDoc: unknown, rawDoc: unknown, term: string): boolean {
  const needle = term.toLowerCase();
  if (needle.length === 0) return true;
  for (const name of KEYWORD_COLUMN_NAMES) {
    const v = cols[name];
    if (v != null && String(v).toLowerCase().includes(needle)) return true;
  }
  return documentHasText(normalizedDoc, needle) || documentHasText(rawDoc, needle, RAW_BOOKKEEPING_KEYS);
}

/**
 * Whether a term reads the same in a document's JSON text as in its values.
 * JSON escapes `"`, `\` and control characters, so a term carrying one of them
 * can be in a value and still not be in the text — a substring search over the
 * serialized document is then not a safe pre-filter and must be skipped.
 */
export function termSurvivesJsonEscaping(term: string): boolean {
  return !/["\\\u0000-\u001f]/.test(term);
}

/**
 * Every term against one cold-archive row as its reader decodes it — Parquet
 * columns are snake_case, legacy NDJSON rows camelCase; the documents are JSON
 * text or objects.
 */
export function coldRowHasKeywords(row: any, terms: readonly string[]): boolean {
  if (terms.length === 0) return true;
  const cols: KeywordColumns = {
    message: row?.message, source: row?.source, user: row?.user,
    sourceIp: row?.source_ip ?? row?.sourceIp, destinationIp: row?.destination_ip ?? row?.destinationIp,
    category: row?.category, action: row?.action,
  };
  const nd = keywordDocument(row?.normalized_payload ?? row?.normalizedPayload);
  const rd = keywordDocument(row?.raw_payload ?? row?.rawPayload);
  return terms.every((t) => keywordTermMatches(cols, nd, rd, t));
}

/** The cold-archive columns a keyword search has to decode. */
export const KEYWORD_COLD_COLUMNS: readonly string[] = [
  "message", "source", "user", "source_ip", "destination_ip", "category", "action", "normalized_payload", "raw_payload",
];
