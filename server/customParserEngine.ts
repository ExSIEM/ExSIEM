/**
 * ExSIEM Custom Parser Engine v0.4.0
 *
 * QRadar DSM Editor equivalent — lets analysts create, test, and deploy
 * regex-based log parsers without code changes or restarts.
 *
 * How it works:
 *   1. Custom parsers are stored in the `custom_parsers` table
 *   2. On startup + every 60 seconds, active parsers are loaded into memory
 *   3. For every log line, custom parsers are tried BEFORE built-in parsers
 *   4. If a custom parser's `overridesBuiltIn` matches a built-in parser name,
 *      the built-in is skipped and the custom one runs instead
 *
 * Field Extraction Rules format:
 *   [
 *     { "field": "sourceIp",  "regex": "src=([\\d.]+)",     "group": 1 },
 *     { "field": "message",   "regex": "msg=\"([^\"]+)\"",  "group": 1 },
 *     { "field": "level",     "regex": "severity=(\\w+)",   "group": 1, "map": { "critical": "error", "high": "warn", "medium": "info", "low": "debug" } },
 *     { "field": "port",      "regex": "dpt=(\\d+)",        "group": 1, "type": "number" },
 *     { "field": "timestamp", "regex": "(\\d{4}-\\d{2}-\\d{2}T[\\d:]+)",  "group": 1 },
 *     { "field": "user",      "value": "static-value" }
 *   ]
 *
 * Supported field names:
 *   timestamp, source, level, category, message, sourceIp, destinationIp,
 *   port, protocol, action, user, hostname, application
 *
 * Any OTHER field name (e.g. "transactionId", "deviceSerial") is treated as a
 * CUSTOM field: it lands in NormalizedLog.fields and flows into
 * normalizedPayload/ECS labels, so correlation rules and ExQL can key on it.
 *
 * Special features:
 *   - "map" object: maps extracted values to normalized values (e.g., severity names → levels)
 *   - "type": "number" — converts extracted string to integer
 *   - "value" (no regex) — sets a static value
 *   - "default" — fallback if regex doesn't match
 *
 * #StumpIndustriesLLC;)
 */

import { createHash } from "crypto";
import { freshSingleFlight } from "./lib/freshRefresh";
import { db } from "./db";
import { customParsers } from "@shared/schema";
import { eq, and, desc, sql, asc } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { normalizeAction } from "./parsers/common";
import { PARSER_CONTENT, childTenantsOf, loadPropagationPlan, onOptOutChanged } from "./inheritedContent";
import { onHierarchyInvalidated } from "./tenantHierarchy";

const log = createChildLogger("custom-parser");

// ── Types ────────────────────────────────────────────────────────────────────

export interface FieldExtractionRule {
  field: string;           // "sourceIp", "message", "level", etc.
  regex?: string;          // Regex pattern to extract the value
  group?: number;          // Capture group number (default 1)
  value?: string;          // Static value (no regex needed)
  default?: string;        // Fallback if regex doesn't match
  map?: Record<string, string>; // Value mapping (e.g., {"critical":"error"})
  type?: "string" | "number";   // Type conversion
}

export interface CompiledParser {
  id: string;
  name: string;
  priority: number;
  detectRegex: RegExp;
  detectContains?: string;
  fieldRules: (FieldExtractionRule & { compiledRegex?: RegExp })[];
  defaultSource?: string;
  defaultCategory?: string;
  defaultLevel?: "error" | "warn" | "info" | "debug";
  timestampField?: string;
  timestampFormat?: string;
  overridesBuiltIn?: string;
  /** The OWNER's tenant; undefined for a platform-global (NULL-tenant) parser. */
  tenantId?: string;
  // Policy propagation (tenant hierarchy, phase 2b): a tenant-owned parser with
  // appliesToChildren is placed — this same compiled object, never a copy —
  // in the bucket of every tenant below its owner that the links reach, minus
  // the children that opted out where childMayDisable allows it.
  appliesToChildren?: boolean;
  childMayDisable?: boolean;
}

export interface NormalizedLog {
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  hostname?: string;
  application?: string;
  rawLine: string;
  parserUsed?: string;
  // Arbitrary custom fields extracted by rules whose `field` name is not one of
  // the core names above. Mirrors parsers/common.ts NormalizedLog.fields — the
  // post-parse pipeline merges these into normalizedPayload (ECS labels), where
  // correlation rules and ExQL can key on them.
  fields?: Record<string, string | number>;
}

// Core field names that map to flat NormalizedLog members. Every other rule
// `field` name is routed into the `fields` map instead of being dropped.
const CORE_FIELD_NAMES = new Set([
  "timestamp", "source", "level", "category", "message",
  "sourceIp", "destinationIp", "port", "protocol", "action",
  "user", "hostname", "application",
]);

// Guard rails for custom field names: reject prototype-pollution vectors and
// names that would collide with NormalizedLog's own structural members, and
// require a sane identifier shape (ECS-style dotted paths allowed). Bounded so
// a misconfigured parser can't bloat every stored row.
const RESERVED_FIELD_NAMES = new Set(["__proto__", "constructor", "prototype", "rawLine", "parserUsed", "iocs", "fields"]);
const CUSTOM_FIELD_NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const MAX_CUSTOM_FIELDS = 32;
const MAX_CUSTOM_FIELD_VALUE_LEN = 512;

export function isValidCustomFieldName(name: string): boolean {
  return !RESERVED_FIELD_NAMES.has(name) && CUSTOM_FIELD_NAME_RE.test(name);
}

// ── ReDoS Guard ──────────────────────────────────────────────────────────────
// Heuristic check for catastrophically backtracking patterns.
const REDOS_PATTERNS = [
  /(\+|\*|\{[0-9,]+\})[+*?]/,          // quantifier-on-quantifier: (.+)* (.*)+ etc.
  /\([^)]*(\+|\*)[^)]*\)(\+|\*|\?)/,   // (q+) followed by another quantifier
  /\(\?:[^)]*\|[^)]*\)(\+|\*|\{)/,     // non-capture group alternation + quantifier: (?:a|b)*
  /\([^)]*\|[^)]*\)(\+|\*|\{)/,        // alternation group + quantifier: (a|b)+
  /(\([^)]+\)){3,}/,                    // three or more consecutive groups: (a)(b)(c)...
  /(\.\*){2,}/,                         // multiple ADJACENT .* (catastrophic with long input)
  /\(\?=.*\)\+/,                        // quantified lookahead
];
// NOTE on the `.*X.*Y` (two greedy stars separated by a literal) class: it is the dominant
// shape across ~1750 trusted built-in rules, so rejecting degree-2 wholesale would silently
// disable most shipped content — it is therefore still PERMITTED here. But the original
// justification ("only O(n²), which the call-site input caps keep tractable") was WRONG and
// must not be relied on: degree-2 is O(n²) only when ANCHORED. Unanchored — how real rules
// are written — the engine retries at every start position, giving O(n³). Measured at the
// hot path's own 4 KB cap: `/.*a.*b/` 11.4 s, `/a.*a.*b/` 11.2 s, `/[^x]*a[^x]*b/` 9.5 s.
// So input caps alone do NOT tame degree-2; the actual mitigation is the required-literal
// prefilter in lib/regexPrefilter.ts, applied at the rule-eval call sites, which proves the
// non-match in O(n) (catastrophic backtracking only ever happens while the engine
// exhaustively proves a NON-match). DEGREE ≥3 (`.*X.*Y.*Z…`) is O(nᵏ) polynomial that NO
// practical length cap tames — empirically `.*a.*a.*a.*a.*b` hangs the event loop at n≈1000,
// far under the 16 KB ingest cap — so `broadUnboundedQuantifierCount` below rejects it. This
// closes a cross-tenant ingest DoS reachable via user custom parsers and Sigma `|re` imports.

// Max number of OVERLAPPING "broad unbounded" quantifiers along any single
// concatenation path — a matcher that matches almost every character (`.`, a
// NEGATED class `[^…]`, or a negated shorthand `\S \D \W`) immediately followed by
// an unbounded quantifier (`*`, `+`, `{n,}`). Three or more of these IN SEQUENCE
// give O(nᵏ) (k≥3) catastrophic backtracking on a non-matching input.
//
// ALTERNATION-AWARE: alternation branches (`a|b|c`) are tried independently and do
// NOT compound backtracking, so this takes the MAX across `|` branches and SUMs only
// within a concatenation, recursing into groups. Counting across `|` boundaries
// (the naive scan) wrongly flags the shipped correlation library — big alternations
// like `(DCOM.*lat|impacket.*dcom|dcomcnfg.*rem)` where each `.*` lives in a separate
// branch (per-branch degree 1) — as degree ≥3.
//
// POSITIVE shorthands (`\d \w \s`) and small positive classes are deliberately NOT
// counted: they match a narrow subset, so a separating literal the atom cannot match
// (the `.` in `\d+\.\d+\.\d+\.\d+`, the `@` in `\w+@\w+`) segments the greedy runs —
// no overlap, no super-linear backtracking.
function broadUnboundedQuantifierCount(re: string): number {
  let i = 0;
  const n = re.length;
  // Consume a quantifier at position i; return true iff it is unbounded (`*`,`+`,`{k,}`).
  const consumeQuant = (): boolean => {
    if (i >= n) return false;
    const q = re[i];
    if (q === "*" || q === "+") { i++; if (i < n && (re[i] === "?" || re[i] === "+")) i++; return true; }
    if (q === "?") { i++; if (i < n && (re[i] === "?" || re[i] === "+")) i++; return false; } // 0/1 — bounded
    if (q === "{") {
      let k = i + 1, body = "";
      while (k < n && re[k] !== "}") { body += re[k]; k++; }
      if (k < n) { i = k + 1; if (i < n && (re[i] === "?" || re[i] === "+")) i++; return /^\d*,$/.test(body); }
    }
    return false;
  };
  const parseAtom = (): number => {
    let broad = false;
    const c = re[i];
    if (c === "(") {
      i++;
      if (i < n && re[i] === "?") { // skip (?: (?= (?! (?<= (?<! (?<name>
        i++;
        if (i < n && (re[i] === ":" || re[i] === "=" || re[i] === "!")) i++;
        else if (i < n && re[i] === "<") {
          i++;
          if (i < n && (re[i] === "=" || re[i] === "!")) i++;
          else { while (i < n && re[i] !== ">") i++; if (i < n) i++; }
        }
      }
      const inner = parseAlt();
      if (i < n && re[i] === ")") i++;
      consumeQuant(); // a quantifier on the whole group; nesting handled by hasNestedQuantifier
      return inner;
    } else if (c === "\\") {
      const nx = re[i + 1];
      if (nx === "S" || nx === "D" || nx === "W") broad = true; // negated shorthands only
      i += 2;
    } else if (c === ".") {
      broad = true; i++;
    } else if (c === "[") {
      const start = i; i++;
      if (i < n && re[i] === "^") i++;
      if (i < n && re[i] === "]") i++;
      while (i < n && re[i] !== "]") { if (re[i] === "\\") i++; i++; }
      const body = re.slice(start + 1, i);
      broad = body.startsWith("^"); // only NEGATED classes match near-everything
      if (i < n) i++;
    } else {
      i++;
    }
    const unbounded = consumeQuant();
    return broad && unbounded ? 1 : 0;
  };
  const parseConcat = (): number => {
    let sum = 0;
    while (i < n && re[i] !== "|" && re[i] !== ")") sum += parseAtom();
    return sum;
  };
  const parseAlt = (): number => {
    let best = parseConcat();
    while (i < n && re[i] === "|") { i++; best = Math.max(best, parseConcat()); }
    return best;
  };
  return parseAlt();
}

// Balanced-paren walk for NESTED quantifiers. The regex heuristics above use
// `[^)]*`, which stops at the first `)` and so miss a double-paren wrap like
// `((a+))+$` (matching-equivalent to the classic evil `(a+)+$`). This walks the
// paren nesting: a group that itself contains a quantifier or alternation and is
// then quantified is catastrophic regardless of how deeply it's wrapped.
export function hasNestedQuantifier(re: string): boolean {
  // Unbounded quantifiers (`+`, `*`, `{n,}`) and alternation create the ambiguity
  // that makes nesting exponential. BOUNDED repetition is not automatically safe:
  // the backtracking cost of `(X{a,b}){c,d}` grows like b^d, so `(.{1,50}){1,50}`
  // is every bit as catastrophic as `(a+)+` — measured here at ~2x per 2 input
  // chars, i.e. it never returns on a normal-length log line. Treating bounded
  // repetition as "polynomial and safe" left the single gate that every untrusted
  // regex path depends on (ExQL `regex`, custom parsers, gate rules, suppression,
  // correlation rules) fully bypassable by any authenticated user.
  //
  // What IS safe is a bounded repetition whose total combination count stays
  // small, which is what the legitimate cases look like — the IPv4 form
  // `(\d{1,3}\.){3}` is 3x3 = 9. So track the repetition COUNTS and reject only
  // when the inner x outer product exceeds NEST_PRODUCT_MAX.
  const NEST_PRODUCT_MAX = 64;
  // Largest bounded outer repetition still tolerated over an unbounded inner.
  const RISKY_OUTER_MAX = 4;
  const braceInfo = (j: number): { unbounded: boolean; max: number; end: number } => {
    let k = j + 1, body = '';
    while (k < re.length && re[k] !== '}') { body += re[k]; k++; }
    const m = /^(\d*),?(\d*)$/.exec(body);
    if (!m) return { unbounded: false, max: 1, end: k }; // not a quantifier: `{` is literal
    const unbounded = /^\d+,$/.test(body); // {n,} is open-ended
    // {n} -> n; {n,m} -> m; {n,} -> Infinity
    const max = unbounded ? Infinity : (m[2] ? Number(m[2]) : (m[1] ? Number(m[1]) : 1));
    return { unbounded, max, end: k };
  };
  // Per open group: does it contain unbounded repetition / alternation, and what
  // is the largest bounded repetition directly inside it?
  const stack: { risky: boolean; innerMax: number }[] = [];
  for (let i = 0; i < re.length; i++) {
    const c = re[i];
    if (c === '\\') { i++; continue; }
    if (c === '[') { // skip character class (its contents aren't groups)
      i++;
      while (i < re.length && re[i] !== ']') { if (re[i] === '\\') i++; i++; }
      continue;
    }
    if (c === '{') { // a quantifier on the preceding atom
      const info = braceInfo(i);
      if (stack.length) {
        const top = stack[stack.length - 1];
        if (info.unbounded) top.risky = true;
        else if (info.max > top.innerMax) top.innerMax = info.max;
      }
      i = info.end;
      continue;
    }
    if (c === '(') { stack.push({ risky: false, innerMax: 1 }); continue; }
    if ((c === '|' || c === '+' || c === '*') && stack.length) {
      stack[stack.length - 1].risky = true;
    }
    // `?` on an atom is a bounded {0,1} quantifier: `(a?a?)+` is the classic
    // exponential shape (measured: 11 s at 20 chars, doubling every ~2) and
    // passed here because only + * | { marked a group risky. Count it as a
    // repetition of 2 so the inner × outer product check below rejects it
    // under an unbounded outer, while `(https?://)?` and `(\d{1,3}\.?){3}`
    // stay accepted. A `?` right after `(` is a group modifier, and after
    // + * ? } it is the lazy flag — neither is a quantifier.
    if (c === '?' && stack.length && i > 0 && !'(+*?}'.includes(re[i - 1])) {
      const top = stack[stack.length - 1];
      if (top.innerMax < 2) top.innerMax = 2;
    }
    if (c === ')') {
      const grp = stack.pop() || { risky: false, innerMax: 1 };
      const n = re[i + 1];
      let outerMax = 1;
      let outerUnbounded = n === '+' || n === '*';
      if (n === '{') { const b = braceInfo(i + 1); outerUnbounded = b.unbounded; outerMax = b.max; }
      else if (outerUnbounded) outerMax = Infinity;
      else if (n === '?' && (re[i + 2] === '+' || re[i + 2] === '*')) { outerUnbounded = true; outerMax = Infinity; }

      // Unbounded inner (or alternation) under an UNBOUNDED outer -> the classic
      // exponential `(a+)+`. A small BOUNDED outer is only polynomial — `(a+){3}`
      // is O(n^3), ugly but survivable — so it stays allowed, as before. A large
      // bounded outer is not: `(a+){1,50}` splits the input into up to 50 parts,
      // a degree-50 blowup that never returns on real input.
      if (grp.risky && (outerUnbounded || outerMax > RISKY_OUTER_MAX)) return true;
      // Both sides bounded: exponential in practice once the product is large.
      if (grp.innerMax > 1 && outerMax > 1 && grp.innerMax * outerMax > NEST_PRODUCT_MAX) return true;

      if (stack.length) {
        const parent = stack[stack.length - 1];
        if (grp.risky || outerUnbounded) parent.risky = true; // propagate up the nesting
        else {
          const eff = grp.innerMax * outerMax;
          if (eff > parent.innerMax) parent.innerMax = eff;
        }
      }
    }
  }
  return false;
}

// SHAPE gate — rejects the genuinely catastrophic-SHAPE regexes (nested/quantified
// quantifiers `(a+)+`, adjacent `.*.*`, alternation-then-quantifier `(a|b)+`) that
// are super-linear regardless of input size. This is the appropriate gate for the
// correlation hot path, which (a) matches against a hard 4 KB-capped input — proven
// to keep even degree-3/4 multi-anchor patterns under a few ms — and (b) runs a
// large library of trusted, vendor-curated alternation rules. It deliberately does
// NOT apply the blunt total-quantifier-count or per-branch greedy-degree limits,
// which false-reject ~1,700 shipped rules (big `(A.*x|B.*y|…)` alternations) and
// caused a silent detection blackout.
export function isSafeRegexShape(pattern: string): boolean {
  if (pattern.length > 500) return false;
  for (const check of REDOS_PATTERNS) {
    if (check.test(pattern)) return false;
  }
  if (hasNestedQuantifier(pattern)) return false;
  return true;
}

// Character-set model as a bitmask over four DISJOINT categories, so overlap is a
// precise set-intersection test (mask & mask). This distinguishes complements
// like \s vs \S (disjoint) from genuine overlaps like \d vs \w.
const _CC_DIGIT = 1;  // 0-9
const _CC_ALPHA = 2;  // a-zA-Z_ (the non-digit part of \w)
const _CC_SPACE = 4;  // whitespace
const _CC_OTHER = 8;  // punctuation / everything else
const _CC_ALL = _CC_DIGIT | _CC_ALPHA | _CC_SPACE | _CC_OTHER;

// Which category a single literal character belongs to.
function _bitForChar(ch: string | undefined): number {
  if (ch === undefined || ch === "") return 0;
  const code = ch.charCodeAt(0);
  if (code >= 48 && code <= 57) return _CC_DIGIT;                                   // 0-9
  if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122) || ch === "_") return _CC_ALPHA; // A-Za-z_
  if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v") return _CC_SPACE;
  return _CC_OTHER;
}

// PRECISE category mask for the body of a POSITIVE char class `[...]` (caller
// handles the negated `[^...]` case, which matches near-everything → _CC_ALL).
// Parsing the class contents instead of assuming _CC_ALL is what lets the overlap
// detector see that `\s*[A-Za-z0-9._-]+` is DISJOINT (space vs word/punct) and
// therefore linear — a very common redaction/field pattern — while still catching
// genuinely overlapping `[a-z]+[a-z]+` / `[0-9]+[0-9]+`.
function _classMask(body: string): number {
  let mask = 0;
  for (let j = 0; j < body.length; j++) {
    const ch = body[j];
    if (ch === "\\") {
      const nx = body[j + 1]; j++;
      if (nx === "d") mask |= _CC_DIGIT;
      else if (nx === "w") mask |= _CC_DIGIT | _CC_ALPHA;
      else if (nx === "s") mask |= _CC_SPACE;
      else if (nx === "S") mask |= _CC_ALL & ~_CC_SPACE;
      else if (nx === "D") mask |= _CC_ALL & ~_CC_DIGIT;
      else if (nx === "W") mask |= _CC_ALL & ~(_CC_DIGIT | _CC_ALPHA);
      else if (nx === "t" || nx === "n" || nx === "r" || nx === "f" || nx === "v") mask |= _CC_SPACE;
      else mask |= _bitForChar(nx); // escaped literal: \. \- \/ \\ etc.
      continue;
    }
    // Range a-z / 0-9 / A-Z (a '-' that is neither first nor last, with a following char).
    if (body[j + 1] === "-" && j + 2 < body.length && body[j + 2] !== undefined) {
      const lo = ch.charCodeAt(0), hi = body[j + 2].charCodeAt(0);
      if (hi - lo > 300) { mask |= _CC_ALL; }
      else { for (let cp = lo; cp <= hi; cp++) mask |= _bitForChar(String.fromCharCode(cp)); }
      j += 2;
      continue;
    }
    mask |= _bitForChar(ch);
  }
  return mask || _CC_OTHER;
}

// Detect adjacent greedy quantifiers over OVERLAPPING character sets — the
// polynomial-backtracking shape broadUnboundedQuantifierCount misses because it
// deliberately ignores positive shorthands/classes (safe ONLY when a separating
// literal segments the run). `\d+\d+\d+\d+\d+x`, `\w+\w+x`, `[a-z]+[a-z]+x`,
// `\S+\S+x` all backtrack O(nᵏ) on a non-matching tail and hang the ingest
// worker; `\d+\s+\w+` and `\s+\S+` do NOT (disjoint sets) and stay accepted.
// Group boundaries are TRANSPARENT to the chain: `\d+(?:\d+)x` backtracks exactly
// like `\d+\d+x`, and an earlier version that reset the chain at every "(" / ")"
// accepted the grouped spelling (measured 3–5 s per 3000-char line) while
// refusing the flat one — the one bypass an attacker needs. A group that is
// itself repeated without bound (`(\d)+(\d)+`) is treated as one wide atom
// whose leading atom borders what came before it and whose trailing atom
// borders what follows. Alternation restarts the chain from the atom that
// preceded the group, since every branch is adjacent to it. Returns the atom's
// char-set mask, or 0 for a narrow literal.
export function hasAdjacentOverlapQuantifiers(re: string): boolean {
  let i = 0; const n = re.length;
  const consumeQuant = (): boolean => {
    if (i >= n) return false;
    const q = re[i];
    if (q === "*" || q === "+") { i++; if (i < n && (re[i] === "?" || re[i] === "+")) i++; return true; }
    if (q === "?") { i++; if (i < n && (re[i] === "?" || re[i] === "+")) i++; return false; }
    if (q === "{") {
      let k = i + 1, body = "";
      while (k < n && re[k] !== "}") { body += re[k]; k++; }
      if (k < n) { i = k + 1; if (i < n && (re[i] === "?" || re[i] === "+")) i++; return /^\d*,$/.test(body); }
    }
    return false;
  };
  let prev = 0;     // char-set mask of the immediately-preceding unbounded-quantified wide atom (0 = none)
  let lastAtom = 0; // char-set mask of the most recent atom, quantified or not (a repeated group's trailing edge)
  type Frame = { prevAtEntry: number; lastAtomAtEntry: number; firstAtom: number; seenAtom: boolean };
  const stack: Frame[] = [];
  const noteAtom = (mask: number) => {
    const f = stack[stack.length - 1];
    if (f && !f.seenAtom) { f.seenAtom = true; f.firstAtom = mask; }
    lastAtom = mask;
  };
  while (i < n) {
    const c = re[i];
    let mask = 0;
    if (c === "(") {
      i++;
      // Skip the group prefix — `?:`, `?=`, `?!`, `?<=`, `?<!`, `?<name>` — so its
      // punctuation is not mistaken for a narrow literal that breaks the chain.
      if (i < n && re[i] === "?") {
        i++;
        if (i < n && re[i] === "<" && re[i + 1] !== "=" && re[i + 1] !== "!") { while (i < n && re[i] !== ">") i++; i++; }
        else if (i < n && re[i] === "<") i += 2;
        else i++;
      }
      stack.push({ prevAtEntry: prev, lastAtomAtEntry: lastAtom, firstAtom: 0, seenAtom: false });
      continue;
    }
    if (c === "|") {
      const f = stack[stack.length - 1];
      prev = f ? f.prevAtEntry : 0;
      lastAtom = f ? f.lastAtomAtEntry : 0;
      i++; continue;
    }
    if (c === ")") {
      i++;
      const f = stack.pop();
      const unbounded = consumeQuant();
      if (unbounded && f) {
        if (f.firstAtom && f.prevAtEntry && (f.prevAtEntry & f.firstAtom) !== 0) return true;
        prev = lastAtom;
      }
      // A group that is not repeated is transparent: the chain carries through
      // from its last atom to whatever follows the ")".
      continue;
    }
    else if (c === "\\") {
      const nx = re[i + 1];
      if (nx === "d") mask = _CC_DIGIT;
      else if (nx === "w") mask = _CC_DIGIT | _CC_ALPHA;
      else if (nx === "s") mask = _CC_SPACE;
      else if (nx === "S") mask = _CC_ALL & ~_CC_SPACE;   // non-whitespace
      else if (nx === "D") mask = _CC_ALL & ~_CC_DIGIT;   // non-digit
      else if (nx === "W") mask = _CC_ALL & ~(_CC_DIGIT | _CC_ALPHA); // non-word
      else mask = 0; // escaped literal — narrow separator
      i += 2;
    } else if (c === ".") { mask = _CC_ALL; i++; }
    else if (c === "[") {
      i++;
      let negated = false;
      if (i < n && re[i] === "^") { negated = true; i++; }
      const bodyStart = i;
      if (i < n && re[i] === "]") i++; // leading ] is a literal member, not the terminator
      while (i < n && re[i] !== "]") { if (re[i] === "\\") i++; i++; }
      const body = re.slice(bodyStart, i);
      if (i < n) i++;
      // A negated class matches near-everything; a positive class gets a PRECISE
      // category mask so a disjoint pair like `\s*[\w.-]+` is not a false overlap.
      mask = negated ? _CC_ALL : _classMask(body);
    } else { mask = 0; i++; }
    const unbounded = consumeQuant();
    noteAtom(mask);
    if (mask && unbounded) {
      if (prev && (prev & mask) !== 0) return true;
      prev = mask;
    } else {
      prev = 0; // a narrow literal or a bounded atom breaks the chain
    }
  }
  return false;
}

// STRICT gate — the shape gate PLUS quantitative limits. For UNTRUSTED, attacker-
// authored patterns that run against the larger 16 KB ingest line: user custom-parser
// detectRegex/field regexes and imported Sigma `|re` modifiers. There a degree-≥3
// greedy chain (`.*a.*a.*a.*a.*b`) is O(nᵏ) that the 16 KB cap cannot tame — empirically
// hangs the event loop — so it must be rejected even though the trusted 4 KB-capped
// correlation path tolerates it. broadUnboundedQuantifierCount is alternation-aware so
// legitimate `(.*a|.*b|.*c)` user patterns are still accepted.
export function isSafeRegex(pattern: string): boolean {
  if (!isSafeRegexShape(pattern)) return false;
  if (broadUnboundedQuantifierCount(pattern) >= 3) return false;
  // Reject adjacent overlapping greedy quantifiers (`\d+\d+…`, `\w+\w+`,
  // `[a-z]+[a-z]+`) — positive-shorthand/class runs the broad-degree counter
  // skips but which still backtrack polynomially with no separating literal.
  if (hasAdjacentOverlapQuantifiers(pattern)) return false;
  if (quantifierCount(pattern) > 10) return false;
  return true;
}

/**
 * Count the QUANTIFIERS in a pattern.
 *
 * The subtlety this exists for: `?` is overloaded in regex syntax. It is a
 * quantifier in `a?`, but it is also the second character of every group
 * modifier — `(?:`, `(?=`, `(?!`, `(?<=`, `(?<!`, `(?<name>`, and the `(?i)`
 * inline-flag convention these rules use. A naive `[+*?]` count therefore scores
 * a pattern by how many NON-CAPTURING GROUPS it has, which has nothing to do
 * with backtracking.
 *
 * That was not theoretical. The shipped rule "Prompt Injection Pattern in
 * Captured Prompt Text" has three real quantifiers and ten group modifiers; the
 * naive count scored it 13 and the strict gate rejected it. The effect was a
 * split brain — the ingest path (shape gate only) would have run the rule, while
 * the authoring API returned 400 on it and the rule-test endpoint reported it
 * matching nothing. A rule that behaves differently in test and in production is
 * worse than one that is simply refused.
 *
 * Stripping group syntax before counting narrows the check to what it claims to
 * measure. It does not weaken ReDoS protection: nested quantifiers, the broad
 * unbounded-quantifier degree, adjacent overlapping quantifiers and the
 * catastrophic-shape patterns are all still enforced above, and a pattern with
 * more than ten GENUINE quantifiers is still rejected.
 */
function quantifierCount(pattern: string): number {
  const withoutGroupSyntax = pattern.replace(
    /\(\?(?:<[=!]|<[A-Za-z_][A-Za-z0-9_]*>|[:=!>]|[A-Za-z]*\))/g,
    "(",
  );
  return (withoutGroupSyntax.match(/[+*?]/g) || []).length;
}

function safeRegex(pattern: string, context: string): RegExp {
  if (!isSafeRegex(pattern)) {
    throw new Error(`Regex rejected (potential ReDoS): ${context} — ${pattern.substring(0, 80)}`);
  }
  return new RegExp(pattern);
}

// ── In-Memory Parser Cache ───────────────────────────────────────────────────

let compiledParsers: CompiledParser[] = [];
// Inverted index — parsers without a tenantId live in `parsersGlobal`,
// parsers scoped to a tenant in `parsersByTenant[tenantId]`. tryCustom
// Parsers walks only the relevant buckets per log instead of the full
// list. On a 100-tenant install with ~5 custom parsers each, that's
// ~50× fewer iterations per log on the hot ingest path.
let parsersGlobal: CompiledParser[] = [];
let parsersByTenant: Map<string, CompiledParser[]> = new Map();
let overriddenBuiltIns = new Set<string>();
let lastRefresh = 0;
const REFRESH_INTERVAL = 60_000; // Reload from DB every 60 seconds

function compileParser(row: any): CompiledParser | null {
  try {
    const fieldRules = (typeof row.fieldRules === "string" ? JSON.parse(row.fieldRules) : row.fieldRules) as FieldExtractionRule[];

    return {
      id: row.id,
      name: row.name,
      priority: row.priority || 100,
      detectRegex: safeRegex(row.detectRegex, `parser "${row.name}" detectRegex`),
      detectContains: row.detectContains || undefined,
      fieldRules: fieldRules.map(rule => ({
        ...rule,
        compiledRegex: rule.regex ? safeRegex(rule.regex, `parser "${row.name}" field "${rule.field}"`) : undefined,
      })),
      defaultSource: row.defaultSource,
      defaultCategory: row.defaultCategory,
      defaultLevel: row.defaultLevel,
      timestampField: row.timestampField,
      timestampFormat: row.timestampFormat,
      overridesBuiltIn: row.overridesBuiltIn,
      tenantId: row.tenantId,
      appliesToChildren: row.appliesToChildren === true,
      childMayDisable: row.childMayDisable === true,
    };
  } catch (err: any) {
    log.error(`Failed to compile parser "${row.name}": ${err instanceof Error ? err.message : String(err)}`);
    // Update error in DB
    db.update(customParsers).set({
      errorCount: sql`COALESCE(error_count, 0) + 1`,
      lastError: `Compilation: ${err instanceof Error ? err.message : String(err)}`,
    }).where(eq(customParsers.id, row.id)).catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
    return null;
  }
}

// One in-flight refresh at a time, process-wide. `tryCustomParsers` runs on
// EVERY log line, and its staleness check fired an unawaited refresh each time,
// so a single query slower than the ingest interval had hundreds of copies of
// the same SELECT racing for pool connections. See `_refreshAttempted` below
// for why that became self-sustaining.
// (The single-flight itself is freshSingleFlight, below: one run at a time,
// and a caller arriving mid-run gets a run that starts after it, not the stale one.)
// Stamped on every ATTEMPT, success or failure, and the backoff floor after a
// failure. `lastRefresh` is stamped only on success — correct for "how stale is
// the cache", fatally wrong as a rate limiter, because a FAILED refresh left it
// untouched and every subsequent log line saw a stale cache and started another
// refresh. That is a positive feedback loop: the condition that makes the query
// fail (a busy pool) is the condition the retries make worse, so a transient
// slowdown became a guaranteed pool exhaustion that starved the batch writer and
// turned the agent ingest endpoints into bare 500s. Observed in the Build 46
// two-node burst: dozens of identical failures per second on one node, p95
// batch latency 12.7 s against 2.1 s on its twin, and `timeout exceeded when
// trying to connect` in the writer, threat-intel, fleet-monitor, supply-chain
// and zero-trust cycles.
let _refreshAttempted = 0;
let _refreshFailures = 0;
const REFRESH_RETRY_MIN_MS = 5_000;
const REFRESH_RETRY_MAX_MS = 300_000;

// Exponential backoff after a failed refresh, capped. Returning `false` here is
// what keeps the loop closed: the caller does not start another query until the
// backoff expires, no matter how many log lines arrive.
function _refreshAllowed(now: number): boolean {
  if (_parserRefresh.busy()) return false;
  if (_refreshFailures === 0) return now - lastRefresh > REFRESH_INTERVAL;
  const backoff = Math.min(REFRESH_RETRY_MIN_MS * 2 ** (_refreshFailures - 1), REFRESH_RETRY_MAX_MS);
  return now - _refreshAttempted > backoff;
}

// A route that writes a parser awaits this so the change is in force when it
// answers. Returning a refresh already running handed it one that had read the
// table BEFORE the write (see server/lib/freshRefresh.ts).
const _parserRefresh = freshSingleFlight<number>(() => {
  _refreshAttempted = Date.now();
  return _refreshCustomParsersOnce();
});

export function refreshCustomParsers(): Promise<number> {
  return _parserRefresh.refresh();
}

async function _refreshCustomParsersOnce(): Promise<number> {
  try {
    const rows = await db.select().from(customParsers)
      .where(eq(customParsers.isEnabled, true))
      .orderBy(asc(customParsers.priority));

    const compiled: CompiledParser[] = [];
    const overrides = new Set<string>();

    for (const row of rows) {
      const parser = compileParser(row);
      if (parser) {
        compiled.push(parser);
        if (parser.overridesBuiltIn) {
          overrides.add(parser.overridesBuiltIn);
        }
      }
    }

    compiledParsers = compiled;
    // Re-bucket the inverted index every refresh so tryCustomParsers can
    // dispatch in O(tenantBucket + globalBucket) instead of O(all).
    const globalBucket: CompiledParser[] = [];
    const tenantBucket = new Map<string, CompiledParser[]>();
    for (const p of compiled) {
      // A parser with tenant_id = '' (empty string) is malformed: it is neither a
      // valid tenant scope nor the intentional NULL-tenant "global" parser this
      // engine supports. Because the dispatch (tryCustomParsers) applies the global
      // bucket to EVERY tenant's log line, and the `if (p.tenantId)` test treats an
      // empty string as falsy, such a row would silently parse every tenant's stream
      // — the exact tenant-confusion hazard refreshCorrelationRules was hardened
      // against (realtimePipeline.ts: isNotNull + ne(tenantId, "")). Custom parsers
      // DO support a legitimate NULL-tenant global parser, so we exclude only the
      // empty-string case (drop it entirely), keeping NULL as global.
      if (p.tenantId === "") continue;
      if (p.tenantId) {
        const list = tenantBucket.get(p.tenantId);
        if (list) list.push(p);
        else tenantBucket.set(p.tenantId, [p]);
      } else {
        globalBucket.push(p);
      }
    }
    // Policy propagation (phase 2b): a tenant-owned parser marked as applying to
    // child tenants goes into the bucket of every tenant below its owner that
    // the links reach (opt-outs honoured) — the SAME compiled object, so a
    // 200-child estate holds one compiled regex set, not 200. Computed once per
    // refresh from the hierarchy snapshot and the opt-out table; nothing on the
    // per-line path consults the hierarchy. Fails closed: an unreadable plan
    // propagates nothing this refresh.
    const propagated = compiled.filter((p) => p.tenantId && p.appliesToChildren);
    if (propagated.length > 0) {
      const plan = await loadPropagationPlan(PARSER_CONTENT);
      for (const p of propagated) {
        for (const target of childTenantsOf({ id: p.id, tenantId: p.tenantId!, appliesToChildren: true, childMayDisable: p.childMayDisable }, plan) ?? []) {
          const list = tenantBucket.get(target);
          if (list) list.push(p); else tenantBucket.set(target, [p]);
        }
      }
      // Each bucket stays priority-ordered (a tenant's own parser comes first on a tie: it was pushed first).
      for (const list of tenantBucket.values()) list.sort((a, b) => a.priority - b.priority);
    }
    parsersGlobal = globalBucket;
    parsersByTenant = tenantBucket;
    overriddenBuiltIns = overrides;
    lastRefresh = Date.now();
    _refreshFailures = 0;

    if (compiled.length > 0) {
      log.info(`Loaded ${compiled.length} custom parsers (${overrides.size} built-in overrides)`);
    }

    // Best-effort control-plane publish for the Go processor lane: the RAW
    // (uncompiled) definitions of every parser that compiled here, so the Go
    // side can run tenant custom parsers at its own throughput. Publishes on
    // change (or a 10-minute heartbeat) — never blocks or fails the refresh.
    publishParserSetForGoLane(rows.filter((r: any) => compiled.some(c => c.id === r.id)))
      .catch((e: any) => log.debug(`Custom-parser Kafka publish failed (non-fatal): ${e?.message ?? String(e)}`));

    return compiled.length;
  } catch (err: any) {
    _refreshFailures++;
    // Log the FIRST failure of a run and then one line per doubling, not one per
    // attempt. The Build 46 node log carried dozens of identical entries inside
    // the same second, each reprinting the full 22-column SELECT — roughly
    // 700 bytes apiece, at the exact moment an operator needs the log to be
    // readable. The count and the backoff say everything the repetition did.
    if (_refreshFailures === 1 || (_refreshFailures & (_refreshFailures - 1)) === 0) {
      const backoff = Math.min(REFRESH_RETRY_MIN_MS * 2 ** (_refreshFailures - 1), REFRESH_RETRY_MAX_MS);
      log.error(`Custom parser refresh failed (${_refreshFailures} consecutive, next attempt in ${Math.round(backoff / 1000)}s; serving the last good set of ${parsersGlobal.length + parsersByTenant.size} parsers): ${err instanceof Error ? err.message : String(err)}`);
    }
    return 0;
  }
}

// ── Go-lane control-plane publication ────────────────────────────────────────
// The Go processor (go-processor/) executes custom parsers in its high-
// throughput lane, compiled with Go's RE2 engine. It learns the active set from
// the compacted `exsiem.custom-parsers` topic; this publishes the raw parser
// definitions there after each successful refresh. Deduped by content hash with
// a 10-minute heartbeat so a idle system still re-asserts state periodically.
let _lastPublishedHash = "";
let _lastPublishedAt = 0;
const PUBLISH_HEARTBEAT_MS = 10 * 60 * 1000;

async function publishParserSetForGoLane(rows: any[]): Promise<void> {
  const { kafka } = await import("./kafkaClient");
  if (!kafka.isEnabled) return;
  const parsers = rows.map(r => ({
    id: r.id,
    tenantId: r.tenantId ?? null,
    name: r.name,
    priority: r.priority ?? 100,
    detectRegex: r.detectRegex,
    detectContains: r.detectContains ?? undefined,
    fieldRules: typeof r.fieldRules === "string" ? JSON.parse(r.fieldRules) : r.fieldRules,
    defaultSource: r.defaultSource ?? undefined,
    defaultCategory: r.defaultCategory ?? undefined,
    defaultLevel: r.defaultLevel ?? undefined,
    timestampField: r.timestampField ?? undefined,
    timestampFormat: r.timestampFormat ?? undefined,
  }));
  const body = JSON.stringify(parsers);
  const hash = createHash("sha256").update(body).digest("hex");
  const now = Date.now();
  if (hash === _lastPublishedHash && now - _lastPublishedAt < PUBLISH_HEARTBEAT_MS) return;
  await kafka.publishCustomParsers({ version: now, count: parsers.length, parsers });
  _lastPublishedHash = hash;
  _lastPublishedAt = now;
  log.debug(`Published ${parsers.length} custom parsers to the Go-lane control topic`);
}

// ── Timestamp-format parsing ─────────────────────────────────────────────────

const MONTHS: Record<string, number> = {
  jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5,
  jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11,
};

// Ordered longest-first so multi-char tokens win over their single-char prefixes.
// Each token maps to a regex fragment and a component key the match feeds.
const TS_TOKENS: Array<{ tok: string; re: string; key: string }> = [
  { tok: "YYYY", re: "(\\d{4})", key: "year" },
  { tok: "MMMM", re: "([A-Za-z]+)", key: "monthName" },
  { tok: "MMM",  re: "([A-Za-z]{3,})", key: "monthName" },
  { tok: "SSS",  re: "(\\d{1,3})", key: "ms" },
  { tok: "YY",   re: "(\\d{2})", key: "year2" },
  { tok: "MM",   re: "(\\d{2})", key: "month" },
  { tok: "DD",   re: "(\\d{2})", key: "day" },
  { tok: "HH",   re: "(\\d{2})", key: "hour24" },
  { tok: "hh",   re: "(\\d{2})", key: "hour12" },
  { tok: "mm",   re: "(\\d{2})", key: "minute" },
  { tok: "ss",   re: "(\\d{2})", key: "second" },
  { tok: "ZZ",   re: "([+-]\\d{2}:?\\d{2}|Z)", key: "offset" },
  { tok: "M",    re: "(\\d{1,2})", key: "month" },
  { tok: "D",    re: "(\\d{1,2})", key: "day" },
  { tok: "H",    re: "(\\d{1,2})", key: "hour24" },
  { tok: "h",    re: "(\\d{1,2})", key: "hour12" },
  { tok: "m",    re: "(\\d{1,2})", key: "minute" },
  { tok: "s",    re: "(\\d{1,2})", key: "second" },
  { tok: "A",    re: "(AM|PM|am|pm)", key: "ampm" },
  { tok: "Z",    re: "([+-]\\d{2}:?\\d{2}|Z)", key: "offset" },
];

// Parse a timestamp string using a moment-style format (YYYY-MM-DD HH:mm:ss, DD/MM/YYYY,
// MMM D HH:mm:ss, etc.). Returns a Date or null when the value doesn't match the format —
// callers MUST fall back to native Date parsing so this can only improve, never regress.
// Components with no explicit timezone are interpreted as UTC (deterministic, server-tz
// independent); an explicit offset token (Z / ±HH:mm) is honored.
export function parseTimestampWithFormat(value: string, format: string): Date | null {
  if (!value || !format) return null;
  // Length cap: a real timestamp is short. The value here is an extracted field
  // (up to the 16 KB line cap), and the format-derived regex below is NOT run
  // through isSafeRegex — a degenerate format like "MMMMMMMM" expands to adjacent
  // unbounded ([A-Za-z]+) groups (polynomial backtracking). Without this cap a
  // ~2 KB letter value hangs the shared ingest event loop (cross-tenant DoS).
  if (value.length > 100) return null;
  // epoch shortcuts
  if (format === "X" || format === "x") {
    const n = Number(value);
    if (!Number.isFinite(n)) return null;
    const d = new Date(format === "X" ? n * 1000 : n);
    return isNaN(d.getTime()) ? null : d;
  }

  const keys: string[] = [];
  let regexStr = "^";
  for (let i = 0; i < format.length; ) {
    const match = TS_TOKENS.find(t => format.startsWith(t.tok, i));
    if (match) {
      regexStr += match.re;
      keys.push(match.key);
      i += match.tok.length;
    } else {
      // literal char — regex-escape it
      regexStr += format[i].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i += 1;
    }
  }
  regexStr += "$";

  // Defence in depth beyond the length cap: reject a format that assembled into a
  // ReDoS-prone regex (adjacent unbounded same-class groups), mirroring the
  // isSafeRegex gate applied to every other user-supplied parser pattern.
  if (!isSafeRegex(regexStr)) return null;
  let m: RegExpMatchArray | null;
  try {
    m = value.trim().match(new RegExp(regexStr));
  } catch {
    return null;
  }
  if (!m) return null;

  const c: Record<string, string> = {};
  keys.forEach((k, idx) => { c[k] = m![idx + 1]; });

  let year: number;
  if (c.year != null) year = Number(c.year);
  else if (c.year2 != null) { const y = Number(c.year2); year = y < 70 ? 2000 + y : 1900 + y; }
  // Year-less formats (RFC3164 syslog "MMM D HH:mm:ss") mean the current year — the
  // standard convention. Default to the current UTC year rather than rejecting.
  else year = new Date().getUTCFullYear();

  let month: number;
  if (c.month != null) month = Number(c.month) - 1;
  else if (c.monthName != null) {
    const mm = MONTHS[c.monthName.slice(0, 3).toLowerCase()];
    if (mm == null) return null;
    month = mm;
  } else return null; // month required

  if (c.day == null) return null; // day required
  const day = Number(c.day);

  let hour = c.hour24 != null ? Number(c.hour24) : (c.hour12 != null ? Number(c.hour12) : 0);
  if (c.hour12 != null && c.ampm) {
    const pm = c.ampm.toLowerCase() === "pm";
    if (pm && hour < 12) hour += 12;
    if (!pm && hour === 12) hour = 0;
  }
  const minute = c.minute != null ? Number(c.minute) : 0;
  const second = c.second != null ? Number(c.second) : 0;
  const ms = c.ms != null ? Number(c.ms.padEnd(3, "0").slice(0, 3)) : 0;

  // Range sanity — reject impossible components rather than letting Date roll them over.
  if (month < 0 || month > 11 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) return null;

  let epochMs = Date.UTC(year, month, day, hour, minute, second, ms);
  if (c.offset && c.offset !== "Z") {
    const sign = c.offset[0] === "-" ? -1 : 1;
    const digits = c.offset.slice(1).replace(":", "");
    const offMin = sign * (Number(digits.slice(0, 2)) * 60 + Number(digits.slice(2, 4)));
    epochMs -= offMin * 60_000; // convert local-with-offset to UTC
  }
  const d = new Date(epochMs);
  return isNaN(d.getTime()) ? null : d;
}

// ── Runtime Parser Execution ─────────────────────────────────────────────────

function executeParser(parser: CompiledParser, line: string): NormalizedLog | null {
  try {
    // Detection check
    if (parser.detectContains && !line.includes(parser.detectContains)) return null;
    if (!parser.detectRegex.test(line)) return null;

    // Extract fields
    const extracted: Record<string, any> = {};

    for (const rule of parser.fieldRules) {
      let value: string | undefined;

      if (rule.value !== undefined) {
        // Static value
        value = rule.value;
      } else if (rule.compiledRegex) {
        // Regex extraction — guard group index against null match and out-of-bounds
        const match = line.match(rule.compiledRegex);
        if (match) {
          // `?? 1` (not `|| 1`) so an explicit group:0 (whole match) is honored
          // rather than coerced to group 1. An out-of-bounds group index yields
          // no value (let `default` apply) instead of silently substituting the
          // entire match — which would map a too-broad value into the field.
          const groupIdx = rule.group ?? 1;
          value = (groupIdx >= 0 && groupIdx < match.length ? match[groupIdx] : undefined) ?? undefined;
        }
      }

      // Apply mapping. Guard the lookup with hasOwnProperty: rule.map is a plain
      // JSON object, so a bare rule.map[value] resolves inherited Object.prototype
      // members — an extracted value of "constructor"/"toString"/"__proto__" would
      // return a function/object (truthy) and corrupt the field. Own-keys only.
      if (value && rule.map) {
        const hasOwn = Object.prototype.hasOwnProperty;
        const lower = value.toLowerCase();
        value = hasOwn.call(rule.map, value) ? rule.map[value]
              : hasOwn.call(rule.map, lower) ? rule.map[lower]
              : value;
      }

      // Apply default
      if (!value && rule.default) {
        value = rule.default;
      }

      // Type conversion
      if (value) {
        if (rule.type === "number") {
          extracted[rule.field] = parseInt(value) || 0;
        } else {
          extracted[rule.field] = value;
        }
      }
    }

    // Build timestamp. When the parser declares a timestampFormat, use it first so
    // non-ISO event times (DD/MM/YYYY, MMM D HH:mm:ss, epoch, …) parse to the REAL
    // event time instead of collapsing to ingest-time now() — the configured format
    // was previously compiled but never consulted. Fail-safe: on any format mismatch
    // fall through to native Date parsing, so this can only improve accuracy.
    let timestamp = new Date();
    const rawTs = (parser.timestampField && extracted[parser.timestampField]) || extracted.timestamp;
    if (rawTs) {
      let ts: Date | null = null;
      if (parser.timestampFormat) ts = parseTimestampWithFormat(String(rawTs), parser.timestampFormat);
      if (!ts || isNaN(ts.getTime())) {
        const native = new Date(rawTs);
        ts = isNaN(native.getTime()) ? null : native;
      }
      if (ts) timestamp = ts;
    }

    // Validate level
    const level = (["error", "warn", "info", "debug"].includes(extracted.level)
      ? extracted.level
      : parser.defaultLevel || "info") as "error" | "warn" | "info" | "debug";

    // Collect CUSTOM fields — rule names outside the core set used to be
    // silently dropped here (the return object below has a fixed shape), which
    // made "extract your own fields" a lie for custom parsers. Route them into
    // the `fields` map the rest of the pipeline already understands.
    let customFields: Record<string, string | number> | undefined;
    for (const key of Object.keys(extracted)) {
      if (CORE_FIELD_NAMES.has(key)) continue;
      if (!isValidCustomFieldName(key)) continue;
      if (customFields && Object.keys(customFields).length >= MAX_CUSTOM_FIELDS) break;
      const v = extracted[key];
      if (typeof v === "number") {
        (customFields ??= {})[key] = v;
      } else if (typeof v === "string" && v.length > 0) {
        (customFields ??= {})[key] = v.slice(0, MAX_CUSTOM_FIELD_VALUE_LEN);
      }
    }

    return {
      timestamp,
      source: extracted.source || parser.defaultSource || "custom",
      level,
      category: extracted.category || parser.defaultCategory || "custom",
      message: extracted.message || line.substring(0, 500),
      sourceIp: extracted.sourceIp,
      destinationIp: extracted.destinationIp,
      port: extracted.port,
      protocol: extracted.protocol,
      action: extracted.action,
      user: extracted.user,
      hostname: extracted.hostname,
      application: extracted.application,
      rawLine: line,
      parserUsed: `custom:${parser.name}`,
      ...(customFields ? { fields: customFields } : {}),
    };
  } catch (err: any) {
    // Record error without crashing
    db.update(customParsers).set({
      errorCount: sql`COALESCE(error_count, 0) + 1`,
      lastError: `Runtime: ${err instanceof Error ? err.message : String(err)}`,
    }).where(eq(customParsers.id, parser.id)).catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
    return null;
  }
}

// ── Public API: Try Custom Parsers on a Log Line ─────────────────────────────

// ── Runtime CPU budget per custom parser ─────────────────────────────────────
// The static ReDoS shape check (isSafeRegex) rejects known-catastrophic
// patterns at save time, but it cannot prove a pattern fast on all inputs. A
// tenant parser that averages pathological wall-time per evaluation degrades
// EVERY tenant's ingest (custom parsers run first in the dispatch chain). This
// runtime budget catches what the static check misses: a parser averaging over
// CUSTOM_PARSER_BUDGET_MS per evaluation across a meaningful sample window is
// auto-disabled (DB isEnabled=false + lastError note) and drops out of the
// compiled set on the next refresh.
const CUSTOM_PARSER_BUDGET_MS = Math.max(0.5, parseFloat(process.env.CUSTOM_PARSER_BUDGET_MS ?? "") || 5);
const BUDGET_MIN_SAMPLES = 200;
// A per-EVALUATION ceiling alongside the windowed average. The average alone is
// evadable: a parser that is cheap on ordinary traffic and pathological only on
// lines the attacker chooses keeps its 200-sample mean under budget while each
// chosen line still costs hundreds of milliseconds on the ingest thread. One
// evaluation this far over budget (default 50× → 250 ms) is disabling on its own.
const CUSTOM_PARSER_HARD_MS = Math.max(
  CUSTOM_PARSER_BUDGET_MS,
  parseFloat(process.env.CUSTOM_PARSER_HARD_MS ?? "") || CUSTOM_PARSER_BUDGET_MS * 50,
);
const _parserCpu = new Map<string, { totalMs: number; evals: number; windowStart: number }>();
const BUDGET_WINDOW_MS = 5 * 60 * 1000;
const _budgetDisabled = new Set<string>();

function _noteParserCpu(parser: CompiledParser, elapsedMs: number): void {
  let s = _parserCpu.get(parser.id);
  const now = Date.now();
  if (!s || now - s.windowStart >= BUDGET_WINDOW_MS) {
    if (!s && _parserCpu.size >= 10_000) _parserCpu.clear();
    s = { totalMs: 0, evals: 0, windowStart: now };
    _parserCpu.set(parser.id, s);
  }
  s.totalMs += elapsedMs;
  s.evals++;
  const overAverage = s.evals >= BUDGET_MIN_SAMPLES && s.totalMs / s.evals > CUSTOM_PARSER_BUDGET_MS;
  const overCeiling = elapsedMs > CUSTOM_PARSER_HARD_MS;
  if ((overAverage || overCeiling) && !_budgetDisabled.has(parser.id)) {
    _budgetDisabled.add(parser.id);
    const avg = (s.totalMs / s.evals).toFixed(2);
    const why = overCeiling
      ? `one evaluation took ${elapsedMs.toFixed(1)}ms (ceiling ${CUSTOM_PARSER_HARD_MS}ms)`
      : `${avg}ms/line average over ${s.evals} evaluations exceeds the ${CUSTOM_PARSER_BUDGET_MS}ms budget`;
    log.warn(`Custom parser "${parser.name}" auto-disabled: ${why}`);
    db.update(customParsers).set({
      isEnabled: false,
      lastError: `Auto-disabled: ${why}. The detect/field regexes are too expensive for the ingest hot path — simplify and re-enable.`,
    }).where(eq(customParsers.id, parser.id)).catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
    // Drop it from the live compiled buckets immediately (refresh would take 60s).
    for (const bucket of parsersByTenant.values()) {
      const i = bucket.findIndex(p => p.id === parser.id);
      if (i >= 0) bucket.splice(i, 1);
    }
    const gi = parsersGlobal.findIndex(p => p.id === parser.id);
    if (gi >= 0) parsersGlobal.splice(gi, 1);
  }
}

export function getCustomParserBudgetStats() {
  return {
    budgetMsPerLine: CUSTOM_PARSER_BUDGET_MS,
    hardCeilingMs: CUSTOM_PARSER_HARD_MS,
    autoDisabled: [..._budgetDisabled],
    tracked: _parserCpu.size,
  };
}

export function tryCustomParsers(line: string, tenantId?: string): NormalizedLog | null {
  // Auto-refresh if stale — but at most one in flight, and backed off after a
  // failure. This runs per LOG LINE, so an unguarded check here is a load
  // amplifier, not a cache policy.
  if (_refreshAllowed(Date.now())) {
    refreshCustomParsers().catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
  }

  // Inverted-index dispatch: walk only the tenant's own bucket plus the
  // global bucket, instead of iterating every custom parser ever loaded.
  // Both buckets are kept priority-sorted by refreshCustomParsers (rows
  // are ORDER BY priority ASC), so we honour that ordering by walking
  // the tenant bucket first when present.
  const buckets: CompiledParser[][] = [];
  if (tenantId) {
    const tenantBucket = parsersByTenant.get(tenantId);
    if (tenantBucket) buckets.push(tenantBucket);
  }
  buckets.push(parsersGlobal);

  for (const list of buckets) for (const parser of list) {
    const _t0 = performance.now();
    const result = executeParser(parser, line);
    _noteParserCpu(parser, performance.now() - _t0);
    if (result) {
      // Update match stats (fire-and-forget)
      db.update(customParsers).set({
        matchCount: sql`COALESCE(match_count, 0) + 1`,
        lastMatchAt: new Date(),
      }).where(eq(customParsers.id, parser.id)).catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));

      return result;
    }
  }

  return null;
}

// ── Check if a built-in parser is overridden ─────────────────────────────────

export function isBuiltInOverridden(parserName: string): boolean {
  return overriddenBuiltIns.has(parserName);
}

// ── Live Test (for the API — test a parser against sample lines) ─────────────

export function testParser(
  config: {
    detectRegex: string;
    detectContains?: string;
    fieldRules: FieldExtractionRule[];
    defaultSource?: string;
    defaultCategory?: string;
    defaultLevel?: string;
    timestampField?: string;
  },
  sampleLines: string[],
): { results: (NormalizedLog | null)[]; errors: string[] } {
  const errors: string[] = [];

  // Validate and compile
  let detectRegex: RegExp;
  try {
    detectRegex = safeRegex(config.detectRegex, "detectRegex");
  } catch (e: any) {
    return { results: [], errors: [`Invalid detect regex: ${e.message}`] };
  }

  const compiledRules = config.fieldRules.map(rule => {
    let compiledRegex: RegExp | undefined;
    if (rule.regex) {
      try {
        compiledRegex = safeRegex(rule.regex, `field "${rule.field}"`);
      } catch (e: any) {
        errors.push(`Invalid regex for field "${rule.field}": ${e.message}`);
      }
    }
    return { ...rule, compiledRegex };
  });

  if (errors.length > 0) return { results: [], errors };

  const parser: CompiledParser = {
    id: "test",
    name: "test",
    priority: 0,
    detectRegex,
    detectContains: config.detectContains,
    fieldRules: compiledRules,
    defaultSource: config.defaultSource,
    defaultCategory: config.defaultCategory,
    defaultLevel: config.defaultLevel as any,
    timestampField: config.timestampField,
  };

  // Show what will be STORED. parseLogLine normalises `action` after any parser
  // runs (denied/deny/drop → block, …) so rules match one spelling; the test
  // showed the parser's own word, and a rule written from what the test showed
  // ("action equals denied") then matched nothing.
  const results = sampleLines.map(line => {
    const r = executeParser(parser, line.trim());
    if (r && r.action != null) r.action = normalizeAction(r.action);
    return r;
  });
  return { results, errors };
}

// ── Get Current Custom Parser Stats ──────────────────────────────────────────

export function getCustomParserStats(): {
  loaded: number;
  overrides: string[];
  lastRefresh: number;
  // Consecutive refresh failures and the backoff they impose. Surfaced because
  // "the cache is stale and we have stopped trying for five minutes" is an
  // operational fact an admin needs, and because a throttled log line is no
  // longer a per-attempt record of it.
  refreshFailures: number;
  refreshBackoffMs: number;
} {
  return {
    loaded: compiledParsers.length,
    overrides: Array.from(overriddenBuiltIns),
    lastRefresh,
    refreshFailures: _refreshFailures,
    refreshBackoffMs: _refreshFailures === 0 ? 0
      : Math.min(REFRESH_RETRY_MIN_MS * 2 ** (_refreshFailures - 1), REFRESH_RETRY_MAX_MS),
  };
}

// Tenant-facing statistics (B47-P2-01): a tenant-local parser page must report
// only that tenant's own rule count plus the count of intentionally-global
// (NULL-tenant) rules that apply to every tenant. It must NOT disclose other
// tenants' parser names, override names, or process-wide compilation state —
// that remains in getCustomParserStats(), which is superadmin diagnostics.
export function getTenantParserStats(tenantId: string): {
  tenantId: string;
  tenantParserCount: number;
  effectiveGlobalParserCount: number;
  /** Parsers inherited from the tenants above through propagation-enabled links (phase 2b) — counted, never named here. */
  inheritedParserCount: number;
  effectiveParserCount: number;
  lastRefresh: number;
} {
  const bucket = parsersByTenant.get(tenantId) ?? [];
  const tenantParserCount = bucket.filter((p) => p.tenantId === tenantId).length;
  const inheritedParserCount = bucket.length - tenantParserCount;
  const effectiveGlobalParserCount = parsersGlobal.length;
  return {
    tenantId,
    tenantParserCount,
    effectiveGlobalParserCount,
    inheritedParserCount,
    effectiveParserCount: tenantParserCount + inheritedParserCount + effectiveGlobalParserCount,
    lastRefresh,
  };
}

/** The ids in a tenant's compiled bucket, inherited ones marked `*` — for the propagation gate. */
export function _tenantBucketIdsForTests(tenantId: string): string[] {
  return (parsersByTenant.get(tenantId) ?? []).map((p) => `${p.id}${p.tenantId === tenantId ? "" : "*"}`);
}
/** The compiled objects in a tenant's bucket — the gate proves an inherited parser is the OWNER's object, not a copy. */
export function _tenantBucketForTests(tenantId: string): CompiledParser[] {
  return parsersByTenant.get(tenantId) ?? [];
}

// A hierarchy change (a link's propagation switch, a tenant moved) or a
// parser opt-out changes which buckets a propagated parser belongs in: mark
// the cache stale so the next line (or the next refresh tick) rebuilds it.
onHierarchyInvalidated(() => { lastRefresh = 0; });
onOptOutChanged((contentType) => {
  if (contentType !== PARSER_CONTENT) return;
  lastRefresh = 0;
  refreshCustomParsers().catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
});

// ── Periodic Refresh ─────────────────────────────────────────────────────────

let refreshTimer: NodeJS.Timeout | null = null;

export function startCustomParserRefresh(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopCustomParserRefresh can only clear the most-recent handle.
  if (refreshTimer) return;
  refreshCustomParsers().catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`));
  refreshTimer = setInterval(() => refreshCustomParsers().catch((e: any) => log.debug(`Background task failed: ${e?.message ?? String(e)}`)), REFRESH_INTERVAL);
  refreshTimer.unref();
}

export function stopCustomParserRefresh(): void {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
}
