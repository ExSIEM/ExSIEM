/**
 * Keyword search on security_logs: what a bare word in an ExQL query means.
 *
 * The rule (server/lib/keywordText.ts has the full definition):
 *   • a bare word or "quoted phrase" matches an event when it appears anywhere
 *     in it — message, source, user, either IP, category, action, or any value
 *     of the normalized document or raw record;
 *   • several terms must all appear (`fin-db-07 failed`), `a OR b` takes
 *     either, `NOT x` excludes events where x appears;
 *   • a word that also names a log family (`firewall`, `auth`, `blocked`,
 *     `fortigate` …) matches that family's logs OR events that mention the
 *     word — "Firewall" finds the pfSense block and the Windows Firewall event
 *     whose category is only "network";
 *   • `message:x`, `host:x`, `user:x` and every other shortcut keep their own
 *     columns — this is about the words with no field in front of them.
 *
 * planKeywordSearch reads a query whose base is only keywords; the ExQL
 * parser marks the keyword filters of every other query `anywhere` itself.
 * keywordFilterCondition is the hot-tier SQL for such a filter.
 */
import { sql, or, not, type SQL } from "drizzle-orm";
import { securityLogs } from "@shared/schema";
import { escapeLike } from "./storage";
import { virtualSourceCondition, virtualSourceMatches } from "./exqlVirtualSources";
import { RAW_BOOKKEEPING_KEYS, termSurvivesJsonEscaping, keywordTermMatches } from "./lib/keywordText";
import { KEYWORD_TEXT_EXPR, KEYWORD_INDEX_MIN_TERM, keywordIndexUsable, noteKeywordSearch } from "./lib/keywordSearchIndex";
import { db } from "./db";

/** The parser's filter, as far as keyword search reads it. */
export interface KeywordFilter {
  field: string;
  operator: string;
  value: string;
  /** A bare keyword: matched across the event, not only in `message`. */
  anywhere?: boolean;
  /** Terms (lower-cased) that are also a log-family word, mapped to their `_virtual_*` field. */
  keywordVirtual?: Record<string, string>;
  /**
   * On a `_virtual_*` filter: the keyword the analyst typed, which the family
   * condition is OR-ed with (`=`), or which is excluded with it (`!=`). Such a
   * filter is its own AND-ed term, not a member of an OR-chain of families.
   */
  keywordText?: string;
  /** With keywordText: a member of an `a OR b` of family words, OR-ed with the others. */
  keywordOrGroup?: boolean;
}

/** The terms one keyword filter carries: one for contains/not_contains, the `|`-joined set for `in`. */
export function keywordTerms(f: Pick<KeywordFilter, "operator" | "value">): string[] {
  if (f.operator === "in") return String(f.value).split("|").map((t) => t.trim()).filter(Boolean);
  return [String(f.value)];
}

/** The keyword filters the hot tier must evaluate across the event. */
export function isAnywhereKeyword(f: { field: string; anywhere?: boolean }): boolean {
  return f.field === "message" && f.anywhere === true;
}

/**
 * The jsonpath that is true when some string value at any depth contains the
 * term, compared literally (`q`) and case-insensitively (`i`). Keys are never
 * tested. The term is a jsonpath string literal: backslash, quote and control
 * characters escaped, so nothing in it is read as path syntax.
 */
export function keywordJsonPath(term: string): string {
  const lit = term
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/[\u0000-\u001f]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
  return `strict $.** ? (@ like_regex "${lit}" flag "iq")`;
}

const RAW_BOOKKEEPING_SQL = sql.raw(`ARRAY[${RAW_BOOKKEEPING_KEYS.map((k) => `'${k}'`).join(",")}]::text[]`);

/**
 * One term, anywhere in the event, as SQL. Never NULL, so a NOT over it is a
 * total complement: a row missing every column is "not containing" the term.
 *
 * A document is tested by jsonpath only when its JSON text contains the term
 * at all — a cheap substring test that is a superset, because the text holds
 * every value (and the keys besides). The CASE makes PostgreSQL run the cheap
 * test first. A term with a quote, backslash or control character reads
 * differently once escaped into JSON text, so for those the pre-test is
 * skipped rather than allowed to miss a row.
 */
export function keywordTextCondition(term: string): SQL {
  const pat = `%${escapeLike(term)}%`;
  const jp = keywordJsonPath(term);
  const cols = [
    securityLogs.message, securityLogs.source, securityLogs.user, securityLogs.sourceIp,
    securityLogs.destinationIp, securityLogs.category, securityLogs.action,
  ].map((c) => sql`COALESCE(${c}, '') ILIKE ${pat}`);
  const np = securityLogs.normalizedPayload;
  const rp = securityLogs.rawPayload;
  const rawDoc = sql`(CASE WHEN jsonb_typeof(${rp}) = 'object' THEN ${rp} - ${RAW_BOOKKEEPING_SQL} ELSE ${rp} END)`;
  const docs = termSurvivesJsonEscaping(term)
    ? [
        sql`(CASE WHEN ${np}::text ILIKE ${pat} THEN COALESCE(jsonb_path_exists(${np}, ${jp}::jsonpath), false) ELSE false END)`,
        sql`(CASE WHEN ${rp}::text ILIKE ${pat} THEN COALESCE(jsonb_path_exists(${rawDoc}, ${jp}::jsonpath), false) ELSE false END)`,
      ]
    : [
        sql`COALESCE(jsonb_path_exists(${np}, ${jp}::jsonpath), false)`,
        sql`COALESCE(jsonb_path_exists(${rawDoc}, ${jp}::jsonpath), false)`,
      ];
  const exact = sql`(${sql.join([...cols, ...docs], sql` OR `)})`;
  // The whole-event index, when the operator has built it (lib/keywordSearchIndex.ts):
  // ask it which events hold these characters anywhere in their text, then run
  // the exact test on those. The text is a superset of what the exact test
  // reads, so `prefilter AND exact` selects exactly the rows `exact` does — and
  // is still never NULL, so a NOT over it stays a total complement. Skipped for
  // a term the index cannot narrow (under three characters) and for one that
  // reads differently inside JSON text, where the superset would not hold.
  noteKeywordSearch((q) => db.execute(sql.raw(q)));
  if (keywordIndexUsable() && term.length >= KEYWORD_INDEX_MIN_TERM && termSurvivesJsonEscaping(term)) {
    return sql`(${sql.raw(KEYWORD_TEXT_EXPR)} ILIKE ${pat} AND ${exact})`;
  }
  return exact;
}

/**
 * A family filter that carries the analyst's word (planKeywordSearch): the
 * family's condition OR the word anywhere in the event, negated as a whole for
 * `NOT firewall`. A family the table does not define is the word alone.
 */
export function familyKeywordCondition(f: KeywordFilter): SQL {
  const text = keywordTextCondition(String(f.keywordText ?? f.value));
  const fam = virtualSourceCondition(f.field);
  const any = fam ? sql`(${text} OR COALESCE((${fam}), false))` : text;
  return f.operator === "!=" ? not(any) : any;
}

/** A keyword filter as hot-tier SQL: each term anywhere, OR its log family when it names one. */
export function keywordFilterCondition(f: KeywordFilter): SQL {
  const one = (term: string): SQL => {
    const text = keywordTextCondition(term);
    const family = f.keywordVirtual?.[term.toLowerCase()];
    const fam = family ? virtualSourceCondition(family) : undefined;
    return fam ? sql`(${text} OR COALESCE((${fam}), false))` : text;
  };
  const terms = keywordTerms(f);
  if (terms.length === 0) return sql`1=1`;
  const any = terms.length === 1 ? one(terms[0]) : or(...terms.map(one))!;
  return f.operator === "not_contains" || f.operator === "not_in" ? not(any) : any;
}

// ── The same three conditions on a row the SQL did not serve ────────────────
// A ClickHouse or cold-archive row (exqlEngine's filterTierRows), carrying the
// columns under their camelCase names and the two documents as objects. Each
// function below is the one above it, term for term — the family included,
// which the historical tiers used to pass on the benefit of the doubt
// (EXSIEM-109-008).

/** A tier row as these read it. */
type TierRow = Readonly<Record<string, unknown>>;
const familyHolds = (r: TierRow, field: string | undefined): boolean => !!field && virtualSourceMatches(r, field) === true;
const termAnywhere = (r: TierRow, term: string): boolean => keywordTermMatches(r, r.normalizedPayload, r.rawPayload, term);

/** familyKeywordCondition on one row: the family OR the word anywhere, negated as a whole for `!=`. */
export function familyKeywordMatches(r: TierRow, f: KeywordFilter): boolean {
  const any = termAnywhere(r, String(f.keywordText ?? f.value)) || familyHolds(r, f.field);
  return f.operator === "!=" ? !any : any;
}

/** keywordFilterCondition on one row: each term anywhere OR its family, negated as a whole. */
export function keywordFilterMatches(r: TierRow, f: KeywordFilter): boolean {
  const terms = keywordTerms(f);
  if (terms.length === 0) return true;
  const any = terms.some((t) => termAnywhere(r, t) || familyHolds(r, f.keywordVirtual?.[t.toLowerCase()]));
  return f.operator === "not_contains" || f.operator === "not_in" ? !any : any;
}

/**
 * Every `_virtual_*` filter of a query on one row, composed as the hot tier
 * composes them (exqlEngine, the logs source): a family word typed as a keyword
 * is its own AND-ed term unless it is one of an `a OR b`; the plain families
 * and those OR-members are OR-ed together. A field the table does not define
 * adds no condition, there as here.
 */
export function virtualFiltersMatch(r: TierRow, filters: readonly KeywordFilter[]): boolean {
  const alternatives: boolean[] = [];
  for (const vf of filters) {
    if (!vf.field.startsWith("_virtual_")) continue;
    if (vf.keywordText !== undefined) {
      const k = familyKeywordMatches(r, vf);
      if (vf.keywordOrGroup) alternatives.push(k);
      else if (!k) return false;
      continue;
    }
    const fam = virtualSourceMatches(r, vf.field);
    if (fam !== undefined) alternatives.push(fam);
  }
  return alternatives.length === 0 || alternatives.some(Boolean);
}

/**
 * What one word means when the parser reads it on its own: a plain keyword, a
 * log-family word, the `logs` routing word itself, a word that routes to a
 * different source (`alerts`, `network` → assets, `user` → the user
 * directory), or something else the parser turns into a structured filter.
 */
export type KeywordWordRole =
  | { kind: "text" }
  | { kind: "family"; field: string; value: string }
  | { kind: "routing" }
  | { kind: "elsewhere" }
  | { kind: "other" };

const TOKEN_RE = /"([^"]*)"|'([^']*)'|(\S+)/g;
const URL_TOKEN = /^[a-z][a-z0-9+.-]*:\/\/[^\s"'|]+$/i;
const WINDOWS_PATH_TOKEN = /^[a-z]:\\[^\s"'|]*$/i;
const PLAIN_TOKEN = /^[^\s:=<>!()[\]{}|*?"'`]+$/;
const IPV4_TOKEN = /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/;

/**
 * The filters for a base segment that is only keywords — words, quoted
 * phrases, AND / OR / NOT — or null for anything else, which the full parser
 * reads as before. The base has already lost its time phrase
 * (parseTimeRange). Supported shapes: terms that all must appear, with NOT on
 * any of them; or a flat `a OR b OR c`. A mix of the two, parentheses,
 * wildcards, field shortcuts, comparisons and bare IP addresses (which keep
 * their exact-match `ip:` meaning) all return null.
 */
export function planKeywordSearch(base: string, roleOf: (word: string) => KeywordWordRole): KeywordFilter[] | null {
  const text = base.trim();
  if (!text) return null;
  type Tok = { conn?: "AND" | "OR" | "NOT"; term?: string; quoted?: boolean };
  const toks: Tok[] = [];
  for (const m of text.matchAll(TOKEN_RE)) {
    if (m[1] !== undefined || m[2] !== undefined) {
      const phrase = (m[1] ?? m[2]).trim();
      if (!phrase || phrase.includes("|")) return null;
      toks.push({ term: phrase, quoted: true });
      continue;
    }
    const w = m[3];
    const conn = w.toUpperCase();
    if (conn === "AND" || conn === "OR" || conn === "NOT") { toks.push({ conn }); continue; }
    if (IPV4_TOKEN.test(w)) return null;
    if (!(PLAIN_TOKEN.test(w) || URL_TOKEN.test(w) || WINDOWS_PATH_TOKEN.test(w))) return null;
    toks.push({ term: w });
  }

  const hasOr = toks.some((t) => t.conn === "OR");
  if (hasOr) {
    // Strictly term OR term OR term.
    if (toks.length < 3 || toks.length % 2 === 0) return null;
    for (let i = 0; i < toks.length; i++) {
      if (i % 2 === 0 ? !toks[i].term : toks[i].conn !== "OR") return null;
    }
  }

  const items: Array<{ term: string; neg: boolean; family?: string; familyValue?: string }> = [];
  let neg = false;
  for (const t of toks) {
    if (t.conn === "NOT") { if (neg) return null; neg = true; continue; }
    if (t.conn) { if (neg) return null; continue; }
    const term = t.term!;
    if (t.quoted) { items.push({ term, neg }); neg = false; continue; }
    const role = roleOf(term);
    const first = items.length === 0 && !neg;
    if (role.kind === "other") return null;
    if (role.kind === "elsewhere" && first) return null;
    if (role.kind === "routing" && first) { continue; }
    items.push({ term, neg, ...(role.kind === "family" ? { family: role.field, familyValue: role.value } : {}) });
    neg = false;
  }
  if (neg || items.length === 0) return null;

  const virtualOf = (list: typeof items): Record<string, string> | undefined => {
    const m: Record<string, string> = {};
    for (const it of list) if (it.family) m[it.term.toLowerCase()] = it.family;
    return Object.keys(m).length ? m : undefined;
  };
  if (hasOr) {
    if (items.length < 2) return null;
    // Family words only (`blocked OR failed`): the family filters the parser
    // has always produced for that chain, each carrying its word.
    if (items.every((i) => i.family)) {
      return items.map((it) => ({ field: it.family!, operator: "=", value: it.familyValue ?? it.term, keywordText: it.term, keywordOrGroup: true }));
    }
    const kv = virtualOf(items);
    return [{ field: "message", operator: "in", value: items.map((i) => i.term).join("|"), anywhere: true, ...(kv ? { keywordVirtual: kv } : {}) }];
  }
  // A family word stays the family filter the parser has always produced for
  // it (`firewall` → _virtual_firewall = firewall), now carrying the word so
  // the executor ORs the family with the text (keywordText).
  return items.map((it) => it.family
    ? { field: it.family, operator: it.neg ? "!=" : "=", value: it.familyValue ?? it.term, keywordText: it.term }
    : { field: "message", operator: it.neg ? "not_contains" : "contains", value: it.term, anywhere: true });
}

/**
 * The bare keyword terms of a free-text residue (what is left of a base
 * segment once the parser has taken its shortcuts): quoted phrases stay whole,
 * other words are separate terms, and `NOT` negates the term after it. The
 * residue used to be ONE phrase, so `fin-db-07 failed` asked for those two
 * words adjacent and in that order.
 */
export function keywordResidueTerms(residue: string): { positive: string[]; negated: string[] } {
  const positive: string[] = [];
  const negated: string[] = [];
  let neg = false;
  for (const m of residue.matchAll(TOKEN_RE)) {
    const quoted = m[1] ?? m[2];
    if (quoted === undefined) {
      const conn = m[3].toUpperCase();
      if (conn === "NOT") { neg = true; continue; }
      if (conn === "AND" || conn === "OR") continue;
    }
    const term = (quoted ?? m[3]).trim().replace(/^["']+|["']+$/g, "").trim();
    if (term.length > 1) (neg ? negated : positive).push(term);
    neg = false;
  }
  return { positive, negated };
}

/**
 * `logs firewall action=deny` means `firewall action=deny`: the family word
 * after `logs` routes the query as it does with nothing in front of it. It was
 * dropped whenever a filter followed (`logs auth host:dc01` searched every
 * event on dc01), and the model prompt teaches the `logs …` form (2026-12-13).
 */
export function familyAfterLogs(base: string, roleOf: (word: string) => KeywordWordRole): string {
  const m = /^logs?\s+(?=([A-Za-z][\w-]*)\s+\S)/i.exec(base);
  return m && roleOf(m[1]).kind === "family" ? base.slice(m[0].length) : base;
}
