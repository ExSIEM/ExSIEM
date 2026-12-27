/**
 * Type-ahead suggestions for Log Search's ExQL box — the "old-school search,
 * made easier via the GUI" affordance that works with or without AI. Typing
 * a loose field-ish word like `sourceip 8.8.8.8` (space, not colon) now
 * offers a one-keystroke fix to `sourceip:8.8.8.8`, and typing a partial
 * field name offers the real completions — never invented ones, since both
 * are read from EXQL_SUGGESTION_SHORTCUTS / EXQL_SUGGESTION_KV_FIELDS, which
 * are generated from server/exqlEngine.ts itself
 * (tools/extract-exql-suggestion-catalog.ts). A suggestion here is, by
 * construction, a query the engine actually accepts.
 */
import { EXQL_SUGGESTION_SHORTCUTS, EXQL_SUGGESTION_KV_FIELDS } from "./generated/exqlSuggestionCatalog";

/** Every alias the engine recognizes as a field, lower-cased, for O(1) lookup. */
const KNOWN_ALIASES = new Set<string>();
for (const s of EXQL_SUGGESTION_SHORTCUTS) for (const n of s.names) KNOWN_ALIASES.add(n.toLowerCase());
for (const f of EXQL_SUGGESTION_KV_FIELDS) KNOWN_ALIASES.add(f.toLowerCase());

/** Sorted once: shortest first (the more likely completion), then alphabetically. */
const ALL_ALIASES: readonly string[] = [...KNOWN_ALIASES].sort(
  (a, b) => a.length - b.length || a.localeCompare(b),
);

export function isKnownFieldAlias(word: string): boolean {
  return KNOWN_ALIASES.has(word.toLowerCase());
}

/** Prefix completions for a partial field name, e.g. "sourc" → ["source", "sourceip", …]. */
export function fieldCompletions(prefix: string, limit = 8): string[] {
  const p = prefix.toLowerCase();
  if (!p) return [];
  return ALL_ALIASES.filter((a) => a.startsWith(p)).slice(0, limit);
}

export interface SearchSuggestion {
  kind: "field-completion" | "colon-fix" | "host-value" | "user-value";
  /** What to show the analyst. */
  label: string;
  /** A second, quieter line: for a seen name, when it was last seen and from where. */
  detail?: string;
  /** Span of `text` this suggestion replaces. */
  replaceStart: number;
  replaceEnd: number;
  /** What to put in place of that span. */
  insertText: string;
  /** Where the cursor lands afterward, relative to `replaceStart`. */
  cursorOffset: number;
}

/** The token containing (or ending at) `pos`, split on whitespace and `|`. */
function currentToken(text: string, pos: number): { start: number; end: number; token: string } {
  let start = pos;
  while (start > 0 && !/[\s|]/.test(text[start - 1])) start--;
  let end = pos;
  while (end < text.length && !/[\s|]/.test(text[end])) end++;
  return { start, end, token: text.slice(start, end) };
}

/** True when `pos` falls after an unquoted `|` — inside a pipe command, not the search terms. */
export function insidePipeCommand(text: string, pos: number): boolean {
  let quote: string | null = null;
  for (let i = 0; i < pos && i < text.length; i++) {
    const c = text[i];
    if (quote) { if (c === "\\") i++; else if (c === quote) quote = null; }
    else if (c === '"' || c === "'") quote = c;
    else if (c === "|") return true;
  }
  return false;
}

/**
 * Suggestions for the text as typed so far, anchored at the cursor. Two
 * independent things can fire at once (a colon-fix for what was just
 * finished, completions for what's being typed now), so callers get a
 * ranked list rather than a single answer.
 */
export function getSearchSuggestions(text: string, cursorPos: number): SearchSuggestion[] {
  const suggestions: SearchSuggestion[] = [];
  const clampedPos = Math.max(0, Math.min(cursorPos, text.length));
  const { start, end, token } = currentToken(text, clampedPos);

  // Colon-fix: "<alias> <value>" immediately before the cursor, no operator
  // between them yet — this is what turns the user's literal example,
  // `sourceip 8.8.8.8`, into a one-click `sourceip:8.8.8.8`.
  const before = text.slice(0, end);
  const fixMatch = before.match(/(^|[\s|])([A-Za-z][\w.]*)([ \t]+)(\S+)$/);
  if (fixMatch) {
    const [whole, lead, field, gap, value] = fixMatch;
    const fieldLower = field.toLowerCase();
    const matchStart = before.length - whole.length + lead.length;
    // Only in the search segment. After a pipe, "<field> <word>" is a command's
    // own grammar — `sort category asc`, `stats count by user`, `table id user`
    // — and `category:asc` offered as a "fix" for a valid sort was wrong advice
    // (ExSIEM-ANALYST-002).
    if (!insidePipeCommand(before, matchStart) && KNOWN_ALIASES.has(fieldLower) && !value.includes(":") && !value.includes("=") && !value.includes("|")) {
      const insertText = `${field}:${value}`;
      suggestions.push({
        kind: "colon-fix",
        label: `${field}:${value}`,
        replaceStart: matchStart,
        replaceEnd: matchStart + field.length + gap.length + value.length,
        insertText,
        cursorOffset: insertText.length,
      });
    }
  }

  // Field-name completion for the word the cursor is currently inside.
  if (token.length >= 1 && !token.includes(":") && !token.includes("=")) {
    for (const alias of fieldCompletions(token)) {
      suggestions.push({
        kind: "field-completion",
        label: `${alias}:`,
        replaceStart: start,
        replaceEnd: end,
        insertText: `${alias}:`,
        cursorOffset: alias.length + 1,
      });
    }
  }

  return suggestions;
}

/** Apply one suggestion to `text`/`cursorPos`, returning the new pair. */
export function applySearchSuggestion(
  text: string,
  suggestion: SearchSuggestion,
): { text: string; cursorPos: number } {
  const newText = text.slice(0, suggestion.replaceStart) + suggestion.insertText + text.slice(suggestion.replaceEnd);
  return { text: newText, cursorPos: suggestion.replaceStart + suggestion.cursorOffset };
}

// ── Seen host and user names ──────────────────────────────────────────────────
//
// The names the tenant's logs have carried come from the server
// (GET /api/logs/suggest, server/observedValues.ts); these helpers decide WHEN
// to ask and turn the answer into suggestions, so the page and its test share
// one reading of the cursor.

export type ValueKind = "host" | "user";

export interface ValueContext {
  kind: ValueKind;
  /** What has been typed of the name so far. */
  partial: string;
  /** Span of the text a chosen name replaces. */
  replaceStart: number;
  replaceEnd: number;
  /** The field as typed (`host`, `hostname`, `user`) — or null for a bare word, whose pick becomes `host:<name>`. */
  field: string | null;
}

const HOST_FIELDS = new Set(["host", "hostname"]);
const USER_FIELDS = new Set(["user"]);
const CONNECTIVES = new Set(["and", "or", "not"]);
/** A bare word needs this many characters before host names are looked up for it. */
export const BARE_WORD_MIN = 2;

/**
 * Whether the cursor is in a host or user name: after `host:` / `hostname:` /
 * `user:`, or in a bare word that could be the start of a host name. Not
 * inside a pipe command — names are for the base search.
 */
export function valueContextAt(text: string, cursorPos: number): ValueContext | null {
  const pos = Math.max(0, Math.min(cursorPos, text.length));
  if (text.slice(0, pos).includes("|")) return null;
  const { start, end, token } = currentToken(text, pos);
  const m = token.match(/^([A-Za-z]+):(.*)$/);
  if (m) {
    const field = m[1];
    const lower = field.toLowerCase();
    const kind: ValueKind | null = HOST_FIELDS.has(lower) ? "host" : USER_FIELDS.has(lower) ? "user" : null;
    if (!kind) return null;
    const partial = m[2].replace(/^["']/, "");
    return { kind, partial, replaceStart: start, replaceEnd: end, field };
  }
  if (token.length < BARE_WORD_MIN || /[:="'()]/.test(token) || CONNECTIVES.has(token.toLowerCase())) return null;
  // Digits, dots and slashes only — an address, a port, a time — is not the
  // start of a host name worth a lookup.
  if (/^[\d.:/]+[smhdw]?$/i.test(token)) return null;
  return { kind: "host", partial: token, replaceStart: start, replaceEnd: end, field: null };
}

export interface SeenName { value: string; lastSeen: string | null; origins: string[] }

/** "4m ago", "3h ago", "2d ago" — for the dropdown's second line. */
export function seenAgo(iso: string | null, now = Date.now()): string {
  if (!iso) return "";
  const ms = now - new Date(iso).getTime();
  if (!Number.isFinite(ms)) return "";
  const m = Math.max(0, Math.round(ms / 60000));
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

/** How a chosen name is written into the query. */
export function nameToken(ctx: ValueContext, value: string): string {
  // A name with a space or a quote cannot follow a shortcut's colon; it is
  // searched as a quoted keyword instead, which matches it anywhere.
  if (/[\s"'|]/.test(value)) return `"${value.replace(/"/g, "")}"`;
  const field = ctx.field ?? "host";
  return `${field}:${value}`;
}

/** Seen names as suggestions for the context they were asked for. */
export function seenNameSuggestions(ctx: ValueContext, names: readonly SeenName[], now = Date.now()): SearchSuggestion[] {
  const out: SearchSuggestion[] = [];
  for (const n of names) {
    const insertText = nameToken(ctx, n.value);
    // The name already typed in full is not a suggestion.
    if (insertText === `${ctx.field ?? "host"}:${ctx.partial}` && ctx.field) continue;
    const where = n.origins.filter((o) => o !== "logs").join(", ");
    const ago = seenAgo(n.lastSeen, now);
    const detail = [ctx.kind, ago ? `seen ${ago}` : "", where].filter(Boolean).join(" · ");
    out.push({
      kind: ctx.kind === "host" ? "host-value" : "user-value",
      label: insertText,
      detail,
      replaceStart: ctx.replaceStart,
      replaceEnd: ctx.replaceEnd,
      insertText: `${insertText} `,
      cursorOffset: insertText.length + 1,
    });
  }
  return out;
}

/** The suggest endpoint's URL for a context. */
export function suggestUrl(kind: ValueKind, partial: string, limit = 8): string {
  return `/api/logs/suggest?kind=${kind}&q=${encodeURIComponent(partial)}&limit=${limit}`;
}
