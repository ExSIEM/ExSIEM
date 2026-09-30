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
  kind: "field-completion" | "colon-fix";
  /** What to show the analyst. */
  label: string;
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
    if (KNOWN_ALIASES.has(fieldLower) && !value.includes(":") && !value.includes("=") && !value.includes("|")) {
      const matchStart = before.length - whole.length + lead.length;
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
