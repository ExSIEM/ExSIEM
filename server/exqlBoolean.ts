/**
 * One Boolean grammar for every ExQL filter expression — the base query
 * (`message:"x" AND (sourceIp:"a" OR sourceIp:"b")`) and the `| where` pipe
 * (`where action=deny OR port=22`) alike.
 *
 * WHAT WAS WRONG (Assessment 110: EXSIEM-110-R01/R02, Q04, Q06, Q09). The base
 * query had no Boolean grammar at all. Each shortcut regex scanned the whole
 * string for its own `alias:value` and AND-ed what it found; a separate OR
 * pre-pass grouped `field=value` pairs by field into an IN list. So
 *
 *   message:"M" AND message:"alpha"            → message contains M OR alpha
 *   message:"M" AND (sourceIp:"a" OR sourceIp:"b") → message contains M (the OR vanished)
 *   action=deny OR port=22                      → action=deny AND port=22
 *   user!=alice OR user=bob                     → user IN (alice, bob)
 *
 * all reported as direct, exact answers. The `where` pipe had its own
 * hand-rolled splitter (one level of parentheses, De Morgan only for leaves,
 * `between … and …` swallowing the clause after it).
 *
 * WHAT THIS IS. A quote-aware tokenizer, a precedence parser
 * (NOT > AND > OR; adjacency is AND; parentheses nest to any depth) and a
 * conversion to disjunctive normal form — an OR of AND-groups, the shape the
 * executor already evaluates identically on PostgreSQL, ClickHouse residuals
 * and the cold archive (`where_or`, exqlTierResidual.ts). NOT is pushed to the
 * leaves by De Morgan and each leaf's operator flipped; a leaf whose operator
 * has no exact complement is refused, never emitted positive. The leaves
 * themselves are read by ONE function the engine passes in, for the base and
 * the pipe alike, so `field:value` means the same thing in both places.
 *
 * Pure: no table, tenant or clock. Kept out of exqlEngine.ts (module-size cap).
 */
import { isEscapedAt, unquoteLiteral } from "./exqlTextHelpers";
import { normalizeField } from "./exqlExpr";
import { resolveExNormField } from "@shared/exnorm";

export type BoolNode =
  | { kind: "atom"; text: string }
  | { kind: "and"; kids: BoolNode[] }
  | { kind: "or"; kids: BoolNode[] }
  | { kind: "not"; kid: BoolNode };

type Tok =
  | { t: "atom"; text: string }
  | { t: "and" } | { t: "or" } | { t: "not" }
  | { t: "("; } | { t: ")" };

interface Word { text: string; start: number; end: number; paren?: "(" | ")" }

/** Most DNF groups one expression may expand to before it is refused as too large. */
export const EXQL_BOOLEAN_MAX_GROUPS = 64;

const FIELD = String.raw`@?[\w.]+(?:-[\w.]+)*`;
const FIELD_RX = new RegExp(`^${FIELD}$`);
const SYM_OP = String.raw`=~|!~|==|!=|>=|<=|>|<|=`;
/** `field<op>value` (or `field<op>` with the value in the next word) inside one word. */
const ATTACHED_RX = new RegExp(`^(${FIELD})(${SYM_OP})(.*)$`, "s");
const OP_ONLY_RX = new RegExp(`^(?:${SYM_OP})$`);
const OP_PREFIX_RX = new RegExp(`^(?:${SYM_OP})\\S`);
const NAMED_OPS = new Set([
  "contains", "not_contains", "regex", "not_regex", "like", "ilike", "not_like", "not_ilike",
  "starts_with", "startswith", "ends_with", "endswith", "in", "not_in",
  "in_referenceset", "not_in_referenceset",
]);
const LIST_OPS = new Set(["in", "not_in", "in_referenceset", "not_in_referenceset"]);
const NULL_OPS = new Set(["is_null", "is_not_null"]);

function connective(w: Word): "and" | "or" | "not" | null {
  if (w.paren) return null;
  const u = w.text.toUpperCase();
  return u === "AND" || u === "&&" ? "and" : u === "OR" || u === "||" ? "or" : u === "NOT" ? "not" : null;
}

/**
 * Words, quote-aware. A `(` at the start of a word and the `)` that closes it
 * are grouping tokens; a parenthesis inside a word (`cmdline:foo(1)`) is part
 * of the word.
 */
function words(s: string): Word[] {
  const out: Word[] = [];
  let i = 0;
  const n = s.length;
  let openGroups = 0;
  while (i < n) {
    const ch = s[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === "(") { out.push({ text: "(", start: i, end: i + 1, paren: "(" }); openGroups++; i++; continue; }
    if (ch === ")") { out.push({ text: ")", start: i, end: i + 1, paren: ")" }); openGroups--; i++; continue; }
    const start = i;
    let quote = "";
    let inner = 0;
    while (i < n) {
      const c = s[i];
      if (quote) { if (c === quote && !isEscapedAt(s, i)) quote = ""; i++; continue; }
      if (c === '"' || c === "'") { quote = c; i++; continue; }
      if (/\s/.test(c)) break;
      if (c === "(") { inner++; i++; continue; }
      if (c === ")") { if (inner > 0) { inner--; i++; continue; } break; }
      i++;
    }
    out.push({ text: s.slice(start, i), start, end: i });
  }
  void openGroups;
  return out;
}

/**
 * Group words into atoms. An atom is one predicate: `field=value`,
 * `field = "v"`, `field contains "x"`, `field not like "x%"`,
 * `field between 1 and 10`, `field is not null`, `field in (a, b)`,
 * `alias:value`, or one bare/quoted word.
 */
function tokenize(s: string): Tok[] {
  const ws = words(s);
  const toks: Tok[] = [];
  const isFree = (w: Word | undefined) => !!w && !w.paren && connective(w) === null;
  let i = 0;
  const atom = (from: number, to: number) => { toks.push({ t: "atom", text: s.slice(ws[from].start, ws[to].end) }); i = to + 1; };
  /**
   * An unquoted value runs on over following plain words (`message contains
   * password spray`), stopping at a connective, a parenthesis, or a word that
   * starts a predicate of its own.
   */
  const valueEnd = (v: number) => {
    if (/^["']/.test(ws[v].text)) return v;
    let e = v;
    for (;;) {
      const w = ws[e + 1];
      if (!isFree(w) || /^["']/.test(w.text) || /[:=<>!~]/.test(w.text)) return e;
      const after = ws[e + 2];
      if (FIELD_RX.test(w.text) && after && !after.paren && (OP_ONLY_RX.test(after.text) || OP_PREFIX_RX.test(after.text) || NAMED_OPS.has(after.text.toLowerCase()) || /^(?:between|is|not)$/i.test(after.text))) return e;
      e++;
    }
  };
  /** Index of the `)` closing the `(` at ws[k], or -1. */
  const closeOf = (k: number) => { let d = 0; for (let j = k; j < ws.length; j++) { if (ws[j].paren === "(") d++; else if (ws[j].paren === ")") { d--; if (d === 0) return j; } } return -1; };
  while (i < ws.length) {
    const w = ws[i];
    if (w.paren) { toks.push({ t: w.paren }); i++; continue; }
    const c = connective(w);
    if (c) { toks.push({ t: c }); i++; continue; }
    const next = ws[i + 1], next2 = ws[i + 2];
    const att = w.text.match(ATTACHED_RX);
    if (att) {
      if (att[3] === "" && isFree(next)) { atom(i, i + 1); continue; }
      atom(i, i); continue;
    }
    // `<word> <op> <value>` stays one atom even when <word> is no field, so
    // the leaf reader refuses it whole (`$$$ = 1`) rather than in pieces.
    if (next && !next.paren && isFree(w) && OP_ONLY_RX.test(next.text) && isFree(next2)) { atom(i, valueEnd(i + 2)); continue; }
    if (next && !next.paren && isFree(w) && OP_PREFIX_RX.test(next.text)) { atom(i, /^(?:=~|!~|==|!=|>=|<=|>|<|=)["']/.test(next.text) ? i + 1 : valueEnd(i + 1)); continue; }
    if (FIELD_RX.test(w.text) && next && !next.paren) {
      const lo = next.text.toLowerCase();
      if (lo === "between" && isFree(next2) && ws[i + 3] && connective(ws[i + 3]) === "and" && isFree(ws[i + 4])) { atom(i, i + 4); continue; }
      if (NULL_OPS.has(lo)) { atom(i, i + 1); continue; }
      if (lo === "is" && next2 && /^null$/i.test(next2.text)) { atom(i, i + 2); continue; }
      if (lo === "is" && next2 && /^not$/i.test(next2.text) && ws[i + 3] && /^null$/i.test(ws[i + 3].text)) { atom(i, i + 3); continue; }
      let opEnd = i + 1;
      let op = lo;
      if (lo === "not" && next2 && NAMED_OPS.has(`not_${next2.text.toLowerCase()}`)) { opEnd = i + 2; op = `not_${next2.text.toLowerCase()}`; }
      if (NAMED_OPS.has(op)) {
        const v = ws[opEnd + 1];
        if (v && v.paren === "(" && LIST_OPS.has(op)) { const close = closeOf(opEnd + 1); if (close > 0) { atom(i, close); continue; } }
        if (isFree(v)) { atom(i, valueEnd(opEnd + 1)); continue; }
      }
    }
    atom(i, i);
  }
  return toks;
}

export type BooleanParse = { ok: true; node: BoolNode } | { ok: false; error: string };

/** Parse an expression. Precedence NOT > AND > OR; adjacent operands AND. */
export function parseBooleanExpression(s: string): BooleanParse {
  const toks = tokenize(s);
  let p = 0;
  const fail = (msg: string): never => { throw new Error(msg); };
  const startsOperand = (t: Tok | undefined) => !!t && (t.t === "atom" || t.t === "(" || t.t === "not");
  function orExpr(): BoolNode {
    const kids = [andExpr()];
    while (toks[p]?.t === "or") { p++; if (!startsOperand(toks[p])) fail("OR has nothing on its right"); kids.push(andExpr()); }
    return kids.length === 1 ? kids[0] : { kind: "or", kids };
  }
  function andExpr(): BoolNode {
    const kids = [unary()];
    for (;;) {
      if (toks[p]?.t === "and") { p++; if (!startsOperand(toks[p])) fail("AND has nothing on its right"); kids.push(unary()); continue; }
      if (startsOperand(toks[p])) { kids.push(unary()); continue; }
      break;
    }
    return kids.length === 1 ? kids[0] : { kind: "and", kids };
  }
  function unary(): BoolNode {
    const t = toks[p];
    if (!t) return fail("the expression ends where a condition was expected");
    if (t.t === "not") { p++; if (!startsOperand(toks[p])) fail("NOT has nothing to negate"); return { kind: "not", kid: unary() }; }
    if (t.t === "(") {
      p++;
      if (toks[p]?.t === ")") fail("empty parentheses");
      const inner = orExpr();
      if (toks[p]?.t !== ")") fail("a \"(\" is never closed");
      p++;
      return inner;
    }
    if (t.t === "atom") { p++; return { kind: "atom", text: t.text }; }
    return fail(t.t === ")" ? "a \")\" closes nothing" : `${t.t.toUpperCase()} where a condition was expected`);
  }
  try {
    if (toks.length === 0) return { ok: false, error: "empty expression" };
    const node = orExpr();
    if (p < toks.length) fail(toks[p].t === ")" ? "a \")\" closes nothing" : "unexpected text after the expression");
    return { ok: true, node };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

/**
 * True when the text has Boolean structure: a top-level AND/OR connective or a
 * grouping parenthesis. A bare `NOT` prefix alone is not structure — the base
 * shortcut registry reads its polarity per token (exqlEngine applyShortcut).
 */
export function hasBooleanStructure(s: string): boolean {
  return tokenize(s).some((t) => t.t !== "atom" && t.t !== "not");
}

/** True when the text groups with a parenthesis outside quotes. */
export function hasGrouping(s: string): boolean {
  return tokenize(s).some((t) => t.t === "(");
}

/** The atoms of an expression, in order (for callers that classify them). */
export function booleanAtoms(node: BoolNode): string[] {
  if (node.kind === "atom") return [node.text];
  if (node.kind === "not") return booleanAtoms(node.kid);
  return node.kids.flatMap(booleanAtoms);
}

export interface BooleanLeafFilter { field: string; operator: string; value: any }

export type DnfResult<F> = { ok: true; groups: F[][] } | { ok: false; error: string };

/**
 * The expression as an OR of AND-groups.
 *
 * `readAtom` turns one atom into the conjunction of filters it means (most
 * atoms are one filter; `ip:X/N`-style shortcuts may be more), or a string
 * error. `negate` returns the exact complement of one filter, or a string
 * error when there is none — the expression is then refused, never run with
 * the negation dropped.
 */
export function booleanToDnf<F>(
  node: BoolNode,
  readAtom: (text: string) => F[] | { anyOf: F[][] } | string,
  negate: (f: F) => F | string,
  maxGroups = EXQL_BOOLEAN_MAX_GROUPS,
): DnfResult<F> {
  const fail = (msg: string): never => { throw new Error(msg); };
  const cross = (a: F[][], b: F[][]): F[][] => {
    if (a.length * b.length > maxGroups) fail(`the expression expands to more than ${maxGroups} alternatives; simplify the grouping`);
    const out: F[][] = [];
    for (const x of a) for (const y of b) out.push([...x, ...y]);
    return out;
  };
  const cap = (g: F[][]) => (g.length > maxGroups ? fail(`the expression expands to more than ${maxGroups} alternatives; simplify the grouping`) : g);
  function go(n: BoolNode, neg: boolean): F[][] {
    if (n.kind === "atom") {
      const fs = readAtom(n.text);
      if (typeof fs === "string") return fail(fs);
      if (!Array.isArray(fs)) {
        // One atom that itself means an OR of AND-groups (`ip:X` — source OR destination).
        if (!neg) return cap(fs.anyOf);
        return fs.anyOf
          .map((g) => g.map((f) => { const x = negate(f); return typeof x === "string" ? fail(x) : [x]; }))
          .reduce((acc, g) => cross(acc, g), [[]] as F[][]);
      }
      if (fs.length === 0) return fail(`"${n.text}" is not a condition this grammar can read`);
      if (!neg) return [fs];
      return cap(fs.map((f) => { const g = negate(f); return typeof g === "string" ? fail(g) : [g]; }));
    }
    if (n.kind === "not") return go(n.kid, !neg);
    const conj = (n.kind === "and") !== neg;
    const parts = n.kids.map((k) => go(k, neg));
    if (conj) return parts.reduce((acc, g) => cross(acc, g));
    return cap(parts.flat());
  }
  try {
    return { ok: true, groups: go(node, false) };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

/**
 * Split DNF groups into the filters every group shares (they AND with the
 * whole OR, so they can stand alone) and the per-group remainder. A remainder
 * that becomes empty in any group makes the OR always true for that group's
 * rows — the whole OR is then implied by the common part and dropped.
 */
export function factorCommon<F>(groups: F[][], key: (f: F) => string): { common: F[]; rest: F[][] | null } {
  if (groups.length === 1) return { common: groups[0], rest: null };
  const keys = groups.map((g) => new Set(g.map(key)));
  const common = groups[0].filter((f) => keys.every((ks) => ks.has(key(f))));
  const ck = new Set(common.map(key));
  const rest = groups.map((g) => g.filter((f) => !ck.has(key(f))));
  if (rest.some((g) => g.length === 0)) return { common, rest: null };
  return { common, rest };
}

/** The filter shape an explicit-operator leaf reads to. */
export interface ExqlLeafFilter {
  field: string;
  rawField?: string;
  operator: any;
  value: string;
  value2?: string;
  /** Unquoted and identifier-shaped: may name a computed field (`where a > avg_a`). A quoted value never does. */
  fieldRef?: boolean;
  /** Written in quotes where that matters: `= "null"` is the four letters, not the null test; `= ""` is the empty text. */
  quoted?: boolean;
}

const WHERE_FIELD = String.raw`(@?[\w.]+(?:-[\w.]+)*)`;
// A field token may carry "-" only when ExNorm knows the spelling (`fw-action`,
// `c-ip`, `cs-uri-stem`); any other hyphenated token is not a field.
const hyphenatedUnknown = (tok: string) => tok.includes("-") && !resolveExNormField(tok);
const BETWEEN_LEAF_RX = new RegExp(`^${WHERE_FIELD}\\s+between\\s+(['"]?)([^'"]+?)\\2\\s+and\\s+(['"]?)([^'"]+?)\\4$`, "i");
const NULL_LEAF_RX = new RegExp(`^${WHERE_FIELD}\\s+(is_null|is_not_null|is\\s+null|is\\s+not\\s+null)\\s*$`, "i");
const OP_LEAF_RX = new RegExp(`^${WHERE_FIELD}(?:\\s*(=~|!~|==|!=|>=|<=|>|<|=)|\\s+(not\\s+ilike|not\\s+like|ilike|like|not\\s+contains|contains|not_contains|not_regex|regex|starts_with|startswith|ends_with|endswith|not_in_referenceset|in_referenceset|not\\s+in|not_in|in)(?=[\\s'"(]))\\s*(['"]?)(.+?)\\4\\s*$`, "is");
const COLON_LEAF_RX = new RegExp(`^${WHERE_FIELD}:(?:(['"])(.+?)\\2|(\\S+))$`, "s");

/**
 * One explicit-operator predicate: `field <op> value`, `field between a and b`,
 * `field is [not] null`. Null when the text is not one (a colon shortcut or a
 * bare word is the caller's to read). Same grammar in the base query and the
 * `where` pipe.
 */
export function parseOperatorLeaf(clause: string): ExqlLeafFilter | null {
  clause = clause.trim();
  const b = clause.match(BETWEEN_LEAF_RX);
  if (b) {
    if (hyphenatedUnknown(b[1])) return null;
    const nf = normalizeField(b[1]);
    return { field: nf, rawField: b[1] !== nf ? b[1] : undefined, operator: "between", value: b[3].trim(), value2: b[5].trim() };
  }
  const n = clause.match(NULL_LEAF_RX);
  if (n) {
    if (hyphenatedUnknown(n[1])) return null;
    const nf = normalizeField(n[1]);
    return { field: nf, rawField: n[1] !== nf ? n[1] : undefined, operator: n[2].toLowerCase().replace(/\s+/g, "_"), value: "" };
  }
  const w = clause.match(OP_LEAF_RX);
  if (w) {
    if (hyphenatedUnknown(w[1])) return null;
    const nf = normalizeField(w[1]);
    const rawOp = (w[2] ?? w[3]).toLowerCase().replace(/\s+/g, "_");
    // =~ → regex (SPL-style), !~ → not_regex, == → =, like → ilike, not like → not_ilike
    const op = rawOp === "=~" ? "regex" : rawOp === "!~" ? "not_regex" : rawOp === "==" ? "="
      : rawOp === "like" ? "ilike" : rawOp === "not_like" ? "not_ilike" : rawOp;
    let value = unquoteLiteral(w[5].trim(), w[4]);
    // `user = ""`: the value pattern needs a character between the quotes, so an
    // empty pair arrives unquoted, as the two quote characters. It is the empty text.
    let inQuotes = !!w[4];
    if (!inQuotes && (value === '""' || value === "''")) { value = ""; inQuotes = true; }
    const fieldRef = !inQuotes && /^[A-Za-z_][\w.]*$/.test(value) ? true : undefined;
    // Marked only where it changes the meaning: "null" in quotes is the word, and "" is the empty text.
    const quoted = inQuotes && (value === "" || value.toLowerCase() === "null") ? true : undefined;
    return { field: nf, rawField: w[1] !== nf ? w[1] : undefined, operator: op, value, ...(fieldRef ? { fieldRef } : {}), ...(quoted ? { quoted } : {}) };
  }
  return null;
}

/**
 * `field:value` read literally, for a colon form no base shortcut claims:
 * numeric/IP-shaped values compare exact, text values match contains.
 */
export function parseLiteralColonLeaf(clause: string): ExqlLeafFilter | null {
  const c = clause.trim().match(COLON_LEAF_RX);
  if (!c || hyphenatedUnknown(c[1])) return null;
  const nf = normalizeField(c[1]);
  const val = c[3] !== undefined ? unquoteLiteral(c[3].trim(), c[2]) : c[4].trim();
  if (!val) return null;
  const exactish = /^[0-9.:a-fA-F]+$/.test(val) && /\d/.test(val);
  return { field: nf, rawField: c[1] !== nf ? c[1] : undefined, operator: exactish ? "=" : "contains", value: val };
}

/**
 * Every OR whose branches are all atoms `isMember` accepts becomes ONE atom,
 * `mark(texts)` — deepest first. The logs source uses it for an OR of log
 * families (`(ssh OR rdp) message:fail`): its executor already ORs every
 * family in a query, so the group is read as one leaf carrying the families
 * rather than expanded into alternatives the OR check refuses.
 */
export function collapseOrOf(node: BoolNode, isMember: (text: string) => boolean, mark: (texts: string[]) => string): BoolNode {
  if (node.kind === "atom") return node;
  if (node.kind === "not") return { kind: "not", kid: collapseOrOf(node.kid, isMember, mark) };
  const kids = node.kids.map((k) => collapseOrOf(k, isMember, mark));
  if (node.kind === "or" && kids.every((k) => k.kind === "atom" && isMember(k.text))) {
    return { kind: "atom", text: mark(kids.map((k) => (k as { text: string }).text)) };
  }
  return { ...node, kids };
}
