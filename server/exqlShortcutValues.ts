/**
 * A quoted value on a base shortcut means the text inside the quotes.
 *
 * The shortcuts read their value with patterns like `user:([^\s()]+)`, which
 * take the quote as part of the value and stop at the first space:
 *
 *     user:"alice"          → user = "\"alice\""        matched nothing
 *     user:"bob smith"      → user = "\"bob" AND the word smith
 *     category:"my category", hostname:"web 01", level:"info", app:"web 01"
 *                           → 0 events, each
 *
 * (found 2026-12-27 by searching seeded values). `source:"…"` alone handled
 * quotes. Rather than teach every pattern, the query is rewritten before it is
 * parsed: for the shortcuts below, in the search terms only (before the first
 * pipe), `key:"some value"` becomes `key:some␠value` — one token — and the
 * placeholder is turned back into a space in every parsed filter value.
 *
 * tests/a-shortcut-filters-on-what-was-typed.test.ts
 */

/** Stands in for a space inside a quoted shortcut value while the query is parsed. */
const SPACE = "\u2420";
/** Shortcuts whose own patterns do not read a quoted value. */
const KEYS = ["user", "username", "hostname", "host", "category", "level", "app", "action", "protocol", "proto"];
const QUOTED = new RegExp(`\\b(${KEYS.join("|")}):(["'])([^"'|]*?)\\2`, "gi");

/** Index of the first `|` outside quotes, or the text's length. */
function firstPipe(text: string): number {
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) { if (c === "\\") i++; else if (c === quote) quote = null; }
    else if (c === '"' || c === "'") quote = c;
    else if (c === "|") return i;
  }
  return text.length;
}

export function encodeQuotedShortcutValues(query: string): string {
  if (!query.includes(":\"") && !query.includes(":'")) return query;
  const at = firstPipe(query);
  const base = query.slice(0, at).replace(QUOTED, (whole, key: string, _q: string, value: string) => {
    const v = value.trim();
    // An empty value, or one a shortcut would read as syntax, is left for the parser to judge.
    if (!v || /[()]/.test(v)) return whole;
    return `${key}:${v.replace(/\s+/g, SPACE)}`;
  });
  return base + query.slice(at);
}

/** Turn the placeholder back into a space in every filter value of a parsed query. */
export function decodeShortcutValues<T>(parsed: T): T {
  const fix = (node: any): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) { for (const x of node) fix(x); return; }
    for (const k of Object.keys(node)) {
      const v = node[k];
      if (typeof v === "string") { if (v.includes(SPACE)) node[k] = v.split(SPACE).join(" "); }
      else if (v && typeof v === "object" && !(v instanceof Date) && !(v instanceof RegExp)) fix(v);
    }
  };
  fix((parsed as any)?.filters);
  return parsed;
}
