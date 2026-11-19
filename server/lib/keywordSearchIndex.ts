/**
 * The whole-event search index: what makes a bare keyword fast.
 *
 * A bare word in a search matches an event when it appears ANYWHERE in it —
 * message, source, user, either address, category, action, or any value of the
 * normalized document or the raw record (lib/keywordText.ts). No single column
 * index can serve that, so PostgreSQL reads every event of the tenant in the
 * time range and tests each one: about 16 µs an event, eight seconds for half a
 * million, and growing in step with the window.
 *
 * This index is over ONE text per event that holds all of those places
 * (exsiem_event_text_v1). A keyword search asks it first — "which events have
 * these characters anywhere in that text?" — and runs the exact test only on
 * what comes back. The text is a superset of what the exact test reads (it
 * also holds the documents' key names), so the index can let an extra row
 * through to be rejected by the exact test, and can never hide a row the exact
 * test would have matched. Results are identical with and without it;
 * tests/keyword-search-index-is-a-superset.test.ts holds that, term by term.
 *
 * Measured on 500,000 events (tools/bench-keyword-search.ts):
 *   - a rare word: 8–9 s without the index, 8–31 ms with it;
 *   - a word that is not there: about 7.7 s without, 6–14 ms with;
 *   - a common word (one event in five): about 2.9 s without, 1.4 s with;
 *   - every insert costs about twice as much with the index (214 → 408–441 µs a
 *     row), and the index is 39 % of the table's size.
 * It buys search speed with ingest capacity, never with stored events — and it
 * is ON unless ENABLE_KEYWORD_SEARCH_INDEX=false (the owner's decision,
 * 2026-11-18: the search is what an analyst waits on). One exception, in
 * decideKeywordIndexBuild: a log table that is already large is not indexed
 * unasked, because the build needs about 40 % of the table's size in free disk
 * on the database server, and this process cannot see that disk.
 *
 * Pure SQL text plus one cached boolean; the database handle is passed in so
 * the keyword-search module and the gate can drive it.
 */

/** "on": ENABLE_KEYWORD_SEARCH_INDEX=true. "off": =false. "auto": unset (or anything else) — the default. */
export type KeywordIndexMode = "on" | "off" | "auto";
export function keywordIndexMode(v: string | undefined = process.env.ENABLE_KEYWORD_SEARCH_INDEX): KeywordIndexMode {
  const t = (v ?? "").trim().toLowerCase();
  return t === "true" ? "on" : t === "false" ? "off" : "auto";
}

/** Above this size (table + its indexes) an EXISTING log table is not indexed without being asked. */
export const KEYWORD_INDEX_AUTO_MAX_GB = (() => {
  const n = Number(process.env.KEYWORD_SEARCH_INDEX_AUTO_MAX_GB ?? "20");
  return Number.isFinite(n) && n >= 0 ? n : 20;
})();

/**
 * Should startup build the index? Pure, so the gate can drive every case.
 *
 *   off   never. An index that is already there is left alone (nothing is
 *         dropped unasked) and is still used; the message says how to drop it.
 *   on    always.
 *   auto  yes on a new or modest table, and yes when the index already exists
 *         (CREATE … IF NOT EXISTS is then a no-op). NOT on a table already
 *         larger than the limit: a CONCURRENTLY build blocks nothing, but it
 *         writes an index about 40 % of the table's size, and a database disk
 *         that fills up stops ingest. That install is told what to set.
 */
export function decideKeywordIndexBuild(a: { mode: KeywordIndexMode; indexExists: boolean; tableBytes: number; autoMaxGb?: number }): { build: boolean; reason: string } {
  const gb = a.tableBytes / 1024 ** 3;
  const max = a.autoMaxGb ?? KEYWORD_INDEX_AUTO_MAX_GB;
  if (a.mode === "off") {
    return { build: false, reason: a.indexExists
      ? `ENABLE_KEYWORD_SEARCH_INDEX=false — not building. The index that already exists is left in place and still used; to remove it: DROP INDEX CONCURRENTLY ${KEYWORD_INDEX_NAME}`
      : "ENABLE_KEYWORD_SEARCH_INDEX=false — bare-keyword search reads every event in the time range" };
  }
  if (a.mode === "on") return { build: true, reason: "ENABLE_KEYWORD_SEARCH_INDEX=true" };
  if (a.indexExists) return { build: true, reason: "the whole-event search index is present" };
  if (gb <= max) return { build: true, reason: `whole-event search index: on by default (log table ${gb.toFixed(1)} GB)` };
  return { build: false, reason:
    `Whole-event search index NOT built automatically: the log table is already ${gb.toFixed(1)} GB (limit ${max} GB, KEYWORD_SEARCH_INDEX_AUTO_MAX_GB). ` +
    `Building it needs roughly ${(gb * 0.4).toFixed(0)} GB free on the database server and about twice the insert cost afterwards. ` +
    `When there is room, set ENABLE_KEYWORD_SEARCH_INDEX=true and restart — it is built without blocking writes. Set it to false to silence this.` };
}

export const KEYWORD_INDEX_NAME = "idx_security_logs_event_text_trgm";
/** Versioned: a different text is a different function and a different index, never a redefinition under a live one. */
export const KEYWORD_TEXT_FUNCTION = "exsiem_event_text_v1";

/** Every place a keyword is matched, joined by newlines. NULL-free, so `ILIKE` over it is never NULL. */
export const KEYWORD_TEXT_FUNCTION_SQL = `CREATE OR REPLACE FUNCTION ${KEYWORD_TEXT_FUNCTION}(message text, source text, usr text, source_ip text, destination_ip text, category text, action text, np jsonb, rp jsonb)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $fn$
  SELECT coalesce(message, '') || E'\\n' || coalesce(source, '') || E'\\n' || coalesce(usr, '') || E'\\n'
      || coalesce(source_ip, '') || E'\\n' || coalesce(destination_ip, '') || E'\\n' || coalesce(category, '') || E'\\n'
      || coalesce(action, '') || E'\\n' || coalesce(np::text, '') || E'\\n' || coalesce(rp::text, '')
$fn$`;

/** The function call over security_logs' own columns — the SAME text in the index definition and in every query. */
export const KEYWORD_TEXT_EXPR = `${KEYWORD_TEXT_FUNCTION}("security_logs"."message", "security_logs"."source", "security_logs"."user", "security_logs"."source_ip", "security_logs"."destination_ip", "security_logs"."category", "security_logs"."action", "security_logs"."normalized_payload", "security_logs"."raw_payload")`;

export const KEYWORD_INDEX_SQL = `CREATE INDEX CONCURRENTLY IF NOT EXISTS ${KEYWORD_INDEX_NAME} ON security_logs USING gin (${KEYWORD_TEXT_FUNCTION}(message, source, "user", source_ip, destination_ip, category, action, normalized_payload, raw_payload) gin_trgm_ops)`;

/** A trigram index cannot narrow a pattern shorter than three characters; it would be read whole. */
export const KEYWORD_INDEX_MIN_TERM = 3;

type Exec = (query: string) => Promise<unknown>;

let usable = false;
let checkedAt = 0;
let checking: Promise<void> | null = null;
const RECHECK_MS = 60_000;

/**
 * True when the index exists and PostgreSQL considers it valid. An index still
 * being built (or left invalid by an interrupted build) is not usable: asking
 * for the text without it would compute the function for every row, which is
 * slower than the scan it was meant to replace.
 */
export function keywordIndexUsable(): boolean { return usable; }

/** Ask the database; never throws — a failed check leaves search on the exact path, which is always correct. */
export async function refreshKeywordIndexState(exec: Exec): Promise<boolean> {
  try {
    const res: any = await exec(
      `SELECT i.indisvalid AND i.indisready AS ok FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid ` +
      `JOIN pg_class t ON t.oid = i.indrelid WHERE c.relname = '${KEYWORD_INDEX_NAME}' AND t.relname = 'security_logs'`);
    const rows = Array.isArray(res) ? res : (res?.rows ?? []);
    usable = rows.length > 0 && rows.every((r: any) => r.ok === true || r.ok === "t");
  } catch {
    usable = false;
  }
  checkedAt = Date.now();
  return usable;
}

/**
 * Called from the (synchronous) SQL builder: re-checks in the background when
 * the answer is older than a minute, so an index that finishes building — or is
 * dropped by an operator — is noticed without a restart.
 */
export function noteKeywordSearch(exec: Exec): void {
  if (checking || Date.now() - checkedAt < RECHECK_MS) return;
  checking = refreshKeywordIndexState(exec).then(() => undefined).finally(() => { checking = null; });
}

/** Tests only: force the answer and stop background re-checks from overriding it for a minute. */
export function _setKeywordIndexUsableForTest(v: boolean): void { usable = v; checkedAt = Date.now(); }
