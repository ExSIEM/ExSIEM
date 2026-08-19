/**
 * Required-literal prefilter — the systemic ReDoS mitigation for the rule engine.
 *
 * WHY: `isSafeRegex` deliberately PERMITS "degree-2" broad-unbounded shapes
 * (`.*X.*Y`, `[^q]*X[^q]*Y`) because they are the dominant form across the ~1750
 * shipped correlation rules. The exemption was justified by a complexity claim that
 * measurement disproves: the ANCHORED form is O(n^2) (~2ms at n=2048), but the
 * UNANCHORED form — the one real rules use — is O(n^3), because the engine retries the
 * whole match at every start position. Measured against the hot path's own 4 KB cap:
 *
 *     /.*a.*b/        on 4096 'a'  -> 11.4 s
 *     /a.*a.*b/       on 4096 'a'  -> 11.2 s
 *     /[^x]*a[^x]*b/  on 4096 'a'  ->  9.5 s
 *
 * So the 4 KB input cap does NOT make these tractable, and one crafted log line stalls
 * the synchronous ingest hot path — for every tenant in the process.
 *
 * KEY OBSERVATION: catastrophic backtracking is the engine exhaustively PROVING A
 * NON-MATCH (every case above returns false). So if we can prove "no match" cheaply, we
 * skip the blowup entirely. This module extracts, conservatively, a set of literal
 * strings such that ANY match of the pattern must contain AT LEAST ONE of them. When
 * none is present in the input, a match is impossible and the regex is never run — O(n)
 * instead of O(n^3).
 *
 * SOUNDNESS IS THE WHOLE POINT: this is a security product, so a wrong "skip" would be a
 * MISSED DETECTION. The extractor is deliberately conservative and returns `null`
 * ("cannot prefilter" — always run the regex) for anything it does not fully understand:
 * lookarounds (a negative lookaround INVERTS a requirement), backreferences, character
 * classes, shorthands, hex/unicode escapes, and any optional/zero-width construct. A
 * `null` result is always safe; only a non-null result must be exactly right.
 *
 * The regex shape itself is left untouched — no rule is rewritten or rejected.
 *
 * #StumpIndustriesLLC;)
 */

/** Max literal alternatives per clause, and max clauses — keeps the prefilter itself cheap. */
const MAX_ALTERNATIVES = 8;
const MAX_CLAUSES = 6;

/**
 * A requirement in CNF: a list of CLAUSES that must ALL hold, where each clause is a set
 * of alternatives of which AT LEAST ONE must appear in the input.
 *
 * Checking every clause (AND) rather than a single literal is what actually defuses the
 * blowup: for `.*a.*b` both `a` and `b` are required, and the pathological input (all
 * 'a', no 'b') only fails the SECOND clause. Testing one literal would let it through.
 */
type Req = string[][] | null; // null = cannot prefilter

interface Quant { optional: boolean; present: boolean } // present = the atom appears ≥1 time

/**
 * Extract a CNF requirement: every returned clause must be satisfied, and a clause is
 * satisfied when at least one of its literals appears in the input.
 * Returns null when no sound requirement can be derived.
 */
export function requiredLiteralAlternatives(source: string, flags = ""): string[][] | null {
  // Constructs whose semantics we do not model — bail outright (always safe).
  if (/\(\?<?[=!]/.test(source)) return null; // lookahead / lookbehind (negative INVERTS)
  if (/\\[1-9]/.test(source)) return null;    // numeric backreference
  if (/\\k</.test(source)) return null;       // named backreference

  const ci = flags.includes("i");
  let i = 0;
  const n = source.length;

  /** Consume a quantifier at the cursor, if any. */
  function readQuantifier(): Quant {
    const c = source[i];
    if (c === "?") { i++; if (source[i] === "?" || source[i] === "+") i++; return { optional: true, present: false }; }
    if (c === "*") { i++; if (source[i] === "?" || source[i] === "+") i++; return { optional: true, present: false }; }
    if (c === "+") { i++; if (source[i] === "?" || source[i] === "+") i++; return { optional: false, present: true }; }
    if (c === "{") {
      const m = /^\{(\d+)(,(\d*))?\}/.exec(source.slice(i));
      if (m) {
        i += m[0].length;
        if (source[i] === "?" || source[i] === "+") i++;
        const min = parseInt(m[1], 10);
        return min >= 1 ? { optional: false, present: true } : { optional: true, present: false };
      }
      // a literal `{` — not a quantifier
    }
    return { optional: false, present: false }; // no quantifier: atom appears exactly once
  }

  function skipCharClass(): void {
    i++; // [
    if (source[i] === "^") i++;
    if (source[i] === "]") i++; // a leading ] is literal
    while (i < n && source[i] !== "]") { if (source[i] === "\\") i++; i++; }
    if (i < n) i++; // ]
  }

  /** A concatenation: every element must match, so ALL elements' clauses hold (AND). */
  function parseConcat(): Req {
    const clauses: string[][] = [];
    let run = "";
    const flushRun = () => { if (run.length > 0) { clauses.push([run]); run = ""; } };

    // A literal character, with its (optional) quantifier already pending at the cursor.
    const literalChar = (ch: string) => {
      const q = readQuantifier();
      if (q.optional) { flushRun(); return; }        // may be absent — contributes nothing
      if (q.present) { flushRun(); clauses.push([ch]); return; } // ≥1 occurrence, breaks the run
      run += ch;                                      // exactly once — extends the contiguous run
    };

    while (i < n && source[i] !== "|" && source[i] !== ")") {
      const c = source[i];

      if (c === "(") {
        flushRun();
        i++;
        if (source[i] === "?") {          // (?: … ) or (?<name> … ); lookarounds already bailed
          i++;
          if (source[i] === ":") i++;
          else if (source[i] === "<") { i++; while (i < n && source[i] !== ">") i++; if (i < n) i++; }
        }
        const inner = parseAlt();
        if (i < n && source[i] === ")") i++;
        const q = readQuantifier();
        if (inner && inner.length > 0 && !q.optional) clauses.push(...inner);
        continue;
      }

      if (c === "[") { flushRun(); skipCharClass(); readQuantifier(); continue; }
      if (c === ".") { flushRun(); i++; readQuantifier(); continue; }
      if (c === "^" || c === "$") { flushRun(); i++; continue; } // zero-width: be conservative

      if (c === "\\") {
        const nx = source[i + 1];
        if (nx === undefined) { i++; continue; }
        if (nx === "n" || nx === "r" || nx === "t" || nx === "f" || nx === "v") {
          const ch = nx === "n" ? "\n" : nx === "r" ? "\r" : nx === "t" ? "\t" : nx === "f" ? "\f" : "\v";
          i += 2; literalChar(ch); continue;
        }
        if (/[a-zA-Z0-9]/.test(nx)) {   // \d \w \s \S \b \x41 A \0 … — not a plain literal
          flushRun(); i += 2;
          if (nx === "x") { for (let k = 0; k < 2 && /[0-9a-fA-F]/.test(source[i] ?? ""); k++) i++; }
          if (nx === "u") {
            if (source[i] === "{") { while (i < n && source[i] !== "}") i++; if (i < n) i++; }
            else for (let k = 0; k < 4 && /[0-9a-fA-F]/.test(source[i] ?? ""); k++) i++;
          }
          readQuantifier();
          continue;
        }
        i += 2; literalChar(nx); continue;  // escaped punctuation → the literal character
      }

      i++; literalChar(c);
    }
    flushRun();

    return clauses.length > 0 ? clauses : null;
  }

  /** An alternation: a match takes ONE branch, so we can only require the UNION of one
   *  clause per branch — and only if EVERY branch has one (a branch with no requirement
   *  could match anything, making the whole alternation unconstrained). */
  function parseAlt(): Req {
    const branches: Req[] = [parseConcat()];
    while (i < n && source[i] === "|") { i++; branches.push(parseConcat()); }
    if (branches.length === 1) return branches[0];
    const union: string[] = [];
    for (const b of branches) {
      if (!b || b.length === 0) return null;
      union.push(...strongest(b)); // one clause per branch, OR-ed together
    }
    return union.length > 0 && union.length <= MAX_ALTERNATIVES ? [union] : null;
  }

  /** The most selective clause of a set (the one whose weakest member is longest). */
  function strongest(clauses: string[][]): string[] {
    const strength = (set: string[]) => Math.min(...set.map((s) => s.length));
    let best = clauses[0];
    for (const c of clauses) if (strength(c) > strength(best)) best = c;
    return best;
  }

  const req = parseAlt();
  if (!req || req.length === 0) return null;
  // Normalise: case-fold, drop empties, cap the alternation width, then keep the most
  // selective clauses so the prefilter stays a handful of substring searches.
  const norm: string[][] = [];
  for (const clause of req) {
    const lits = Array.from(new Set(clause.map((s) => (ci ? s.toLowerCase() : s)).filter((s) => s.length > 0)));
    if (lits.length === 0 || lits.length > MAX_ALTERNATIVES) continue; // unusable clause — drop (safe)
    norm.push(lits);
  }
  if (norm.length === 0) return null;
  norm.sort((a, b) => Math.min(...b.map((s) => s.length)) - Math.min(...a.map((s) => s.length)));
  return norm.slice(0, MAX_CLAUSES);
}

// Extraction memo, keyed by PATTERN (source + flags), not by RegExp identity.
//
// It was a WeakMap<RegExp, …> on the assumption that "compiled rules reuse one
// RegExp instance across every evaluation". They do — until the rule set is
// refreshed. refreshCorrelationRules runs every 120 s and rebuilds every rule
// through safeRegex(), producing ~1,600 BRAND-NEW RegExp objects with the same
// patterns, so every entry in an identity-keyed memo died on each refresh and
// the whole extraction ran again — synchronously, on the event loop, spread
// across the next flood of logs.
//
// That is the periodic stall measured on the bench instance: during 2,000 EPS
// ingest most API calls returned in ~20 ms while an occasional one took 15 s,
// and the same query took 3 ms straight from Postgres. Requests were not slow;
// they were queued behind a burst of re-analysis that should never have
// happened twice.
//
// The analysis is a pure function of (source, flags), so keying on those is
// exact — a rebuilt RegExp with an identical pattern reuses the identical
// result. Bounded so a caller that mints unique patterns can't grow it without
// limit; the cap is far above any real rule set (~1,600 rules ship enabled).
const MAX_MEMO_ENTRIES = 50_000;

// Literals are stored with their first-trigram hash precomputed (t = -1 for
// literals shorter than 3 chars), so the per-call gate below is a Set lookup
// with no per-call charCode work.
interface PreLit { s: string; t: number }
interface PrefilterEntry { clauses: PreLit[][] | null; ci: boolean }

function _tri(s: string): number {
  return ((s.charCodeAt(0) & 255) << 16) | ((s.charCodeAt(1) & 255) << 8) | (s.charCodeAt(2) & 255);
}

const _memo = new Map<string, PrefilterEntry>();

// Identity fast-path IN FRONT of the pattern-keyed memo. The pattern memo is
// what survives refreshCorrelationRules (see above) — but its key is
// `source + flags`, and rule patterns run to hundreds of characters (the shape
// ceiling is 500), so every call paid a long string concat + full-string hash,
// ~1,600 times per event. Compiled rules DO reuse one RegExp instance between
// refreshes, so a WeakMap pointer lookup answers almost every call; on a
// refresh the new instances fall through to the pattern memo (no re-analysis)
// and repopulate. Dead instances are GC'd with their entries.
const _idMemo = new WeakMap<RegExp, PrefilterEntry>();

// One-entry lowercase memo, keyed by string IDENTITY.
//
// The caller shape is rule-inner, log-outer: ONE log line is checked against
// every candidate rule in turn, and most shipped rules are case-insensitive. So
// `input.toLowerCase()` here allocated and copied the whole message once PER
// RULE — with ~1,600 seeded correlation rules that is 1,600 copies of the same
// string per event. A CPU profile of a 2,000 EPS ingest put 20.2% of all
// on-CPU time in this one function, the single largest entry in the profile,
// ahead of the regex engine itself.
//
// The same `input` reference arrives on consecutive calls, so a one-slot cache
// hits essentially every time and the comparison is a pointer check. Nothing
// about the result changes — only how often the copy is made.
let _lcSource: string | undefined;
let _lcValue = "";
function lowerCached(input: string): string {
  if (input !== _lcSource) {
    _lcSource = input;
    _lcValue = input.toLowerCase();
  }
  return _lcValue;
}

// One-slot trigram index of the current haystack, keyed by string IDENTITY —
// the same rule-inner/log-outer shape as lowerCached (and the lowered string
// IS a stable reference via lowerCached, so both case-spaces hit the slot).
//
// Why: with the clauses satisfied-check below, the common case is a required
// literal that is ABSENT (that is the prefilter's whole job), and proving
// absence cost one native `includes()` scan of the message per literal, per
// rule — ~1,600 rules × up to 6 clauses per event. The trigram set is built
// ONCE per event (O(len) integer inserts) and then each literal ≥3 chars is
// gated by an O(1) Set lookup: if the literal's first trigram is not in the
// haystack's trigram set, the literal cannot be a substring — same
// necessary-condition discipline as the parser dispatch's _ng3 index.
// `includes()` still confirms every PRESENT trigram hit, so the result is
// bit-identical; the &255 masking is applied to both sides, so equal strings
// always produce equal hashes (a collision can only cause a redundant
// includes(), never a wrong skip).
let _triSource: string | undefined;
let _triSet = new Set<number>();
function triSetFor(hay: string): Set<number> {
  if (hay === _triSource) return _triSet;
  _triSource = hay;
  const set = new Set<number>();
  const n = hay.length;
  if (n >= 3) {
    let a = hay.charCodeAt(0) & 255, b = hay.charCodeAt(1) & 255;
    for (let i = 2; i < n; i++) {
      const c = hay.charCodeAt(i) & 255;
      set.add((a << 16) | (b << 8) | c);
      a = b; b = c;
    }
  }
  _triSet = set;
  return set;
}

/**
 * Cheap, SOUND pre-check: returns false only when the pattern provably cannot match the
 * input (a required literal is absent), so the caller may skip `.test()` entirely.
 * Returns true whenever a match is possible OR no requirement could be derived.
 */
export function regexMayMatch(rx: RegExp, input: string): boolean {
  let entry = _idMemo.get(rx);
  if (entry === undefined) {
    const key = rx.source + "\u0000" + rx.flags;
    entry = _memo.get(key);
    if (entry === undefined) {
      const raw = requiredLiteralAlternatives(rx.source, rx.flags);
      entry = {
        clauses: raw === null ? null : raw.map((clause) => clause.map((s) => ({ s, t: s.length >= 3 ? _tri(s) : -1 }))),
        ci: rx.flags.includes("i"),
      };
      if (_memo.size >= MAX_MEMO_ENTRIES) _memo.clear();   // bounded, never unbounded growth
      _memo.set(key, entry);
    }
    _idMemo.set(rx, entry);
  }
  const clauses = entry.clauses;
  if (clauses === null) return true;          // cannot prefilter — run the regex
  const hay = entry.ci ? lowerCached(input) : input;
  let tris: Set<number> | null = null;        // built lazily, once per haystack
  for (const clause of clauses) {
    let satisfied = false;
    for (const lit of clause) {
      if (lit.t >= 0) {
        tris ??= triSetFor(hay);
        if (!tris.has(lit.t)) continue;       // first trigram absent -> literal cannot be a substring
      }
      if (hay.includes(lit.s)) { satisfied = true; break; }
    }
    if (!satisfied) return false;             // a required clause is unsatisfiable → no match
  }
  return true;
}

/** Prefiltered `.test()`. Identical result to `rx.test(input)`, without the blowup. */
export function regexTest(rx: RegExp | undefined | null, input: string): boolean {
  if (!rx) return false;
  return regexMayMatch(rx, input) ? rx.test(input) : false;
}
