/**
 * The leaves of an ExQL `where` body, for validation.
 *
 * WHAT WAS WRONG. validateExQL() checked only the FIRST identifier after
 * `where`, so `where NOT user = "svc"` was flagged as the unknown field "NOT"
 * (and server/exqlGenerator.ts discarded such model output as invalid), while
 * `where user = "a" AND bogus = "b"` passed with the second leaf unchecked —
 * the engine then failed that leaf closed, silently. A field path the parser
 * cannot read at all (`labels.build-id`: its grammar is `[\w.]+`) made the
 * whole clause vanish with no message anywhere.
 *
 * WHAT THIS DOES. Splits a where body into its leaves the way the parser's
 * own splitter does — on top-level AND/OR, never inside quotes or parens,
 * `between X and Y` kept whole — strips a leading NOT and surrounding parens
 * from each, and names the field token a leaf starts with. The validator in
 * server/exqlEngine.ts checks every leaf, and a token outside the parser's
 * field grammar gets a warning that says the clause was ignored.
 *
 * #StumpIndustriesLLC;)
 */
import { isEscapedAt } from "./exqlTextHelpers";

/**
 * The parser's field-path grammar (`@?[\w.]+` in parseWhereClause). The
 * leading `@` exists for ECS `@timestamp`, a field the catalog advertises
 * that the parser used to drop on the floor.
 */
export const EXQL_WHERE_FIELD_RX = /^@?[\w.]+$/;

const BETWEEN_AND = "\u0001";

/** Split on a top-level boolean keyword, respecting quotes and parens. */
function splitTopLevel(s: string, keyword: string): string[] {
  const upper = keyword.toUpperCase();
  const parts: string[] = [];
  let depth = 0, start = 0, i = 0, quote = "";
  while (i < s.length) {
    const ch = s[i];
    if (quote) { if (ch === quote && !isEscapedAt(s, i)) quote = ""; i++; continue; }
    if (ch === '"' || ch === "'") { quote = ch; i++; continue; }
    if (ch === "(") { depth++; i++; continue; }
    if (ch === ")") { depth--; i++; continue; }
    if (depth === 0) {
      const ahead = s.slice(i, i + upper.length);
      if (ahead.toUpperCase() === upper && (i === 0 || !/\w/.test(s[i - 1])) && (i + upper.length >= s.length || !/\w/.test(s[i + upper.length]))) {
        parts.push(s.slice(start, i));
        start = i + upper.length;
        i = start;
        continue;
      }
    }
    i++;
  }
  parts.push(s.slice(start));
  return parts.map((p) => p.trim()).filter(Boolean);
}

function stripOuter(s: string): string {
  let t = s.trim();
  for (;;) {
    const before = t;
    while (t.startsWith("(") && t.endsWith(")") && balanced(t.slice(1, -1))) t = t.slice(1, -1).trim();
    t = t.replace(/^NOT\s+/i, "").trim();
    if (t === before) return t;
  }
}

function balanced(s: string): boolean {
  let depth = 0, quote = "";
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) { if (ch === quote && !isEscapedAt(s, i)) quote = ""; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === "(") depth++;
    else if (ch === ")") { depth--; if (depth < 0) return false; }
  }
  return depth === 0;
}

/**
 * Every leaf of a where body (the text after `where`), NOT and parens
 * stripped, in source order. `port between 80 and 443` is one leaf.
 */
export function whereLeaves(body: string): string[] {
  const masked = body.replace(/(\bbetween\s+(?:"[^"]*"|'[^']*'|\S+))\s+and\s+/gi, `$1${BETWEEN_AND}`);
  const out: string[] = [];
  const visit = (s: string): void => {
    const t = stripOuter(s);
    if (!t) return;
    const ors = splitTopLevel(t, "OR");
    if (ors.length > 1) { ors.forEach(visit); return; }
    const ands = splitTopLevel(t, "AND");
    if (ands.length > 1) { ands.forEach(visit); return; }
    out.push(t.split(BETWEEN_AND).join(" and "));
  };
  visit(masked);
  return out;
}

/** The field token a leaf starts with (`user` in `user = "a"`, `src` in `src:1.2.3.4`), or null. */
export function leafFieldToken(leaf: string): string | null {
  const m = leaf.trim().match(/^([^\s=!<>~:()]+)/);
  return m ? m[1] : null;
}
