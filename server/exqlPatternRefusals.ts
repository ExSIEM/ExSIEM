/**
 * A regex the engine REFUSED is reported, instead of answering zero.
 *
 * `safeRegex()` returns null for a pattern that cannot be compiled (a trailing
 * backslash, an unbalanced group) or whose shape the ReDoS guard rejects. Every
 * consumer then fails CLOSED, which is the right safety choice and was made
 * deliberately — the SQL builders emit `1=0` and say so in their comments. What
 * none of them did was TELL the analyst. Measured:
 *
 *     where message regex '(a+)+b' | count        →  count: 0, no warning
 *     where message regex 'C:\'    | count        →  count: 0, no warning
 *     rex field=message '(a+)+b' | count by who   →  one bucket, no extraction
 *
 * The result is indistinguishable from "the indicator is not there", which is
 * the exact reading this repository already rejected for executor refusals:
 * "'0 results' means the indicator is not there and they stop; 'your predicate
 * was invalid' means fix it and look again" (V76-SEARCH-001, server/routes.ts).
 * The unknown-field warning makes the same promise for a field that resolves to
 * nothing. A refused pattern is the third case and now reads the same way.
 *
 * A warning rather than a 400: the query DOES run, and the rest of its clauses
 * are honoured — it is that one predicate which matched nothing. Same posture
 * as "Unknown field … so a positive filter matches nothing (fails closed)".
 *
 * Pinned by tests/a-refused-pattern-is-not-a-no-match.test.ts.
 */

/** A pattern a pipeline hands the engine, and the pipe that carries it. */
export interface PatternSite {
  /** How to name it in a message: "where … regex", "rex", "extract", "replace". */
  pipe: string;
  /** As the analyst typed it — what a message should quote back. */
  pattern: string;
  /**
   * What the CONSUMER actually compiles, which is not always what was typed:
   * `rex` and `extract` convert Python/PCRE named groups first
   * (`pattern.replace(/\(\?P</g, "(?<")`, server/exqlEngine.ts), because
   * `(?P<proc>…)` is the spelling a Splunk/Sigma user brings and JS does not
   * accept. Testing the TYPED text instead flagged twelve shipped Explorer
   * templates as refused — caught by
   * tests/every-shipped-template-executes.test.ts before this reached anyone,
   * and the reason the check now mirrors each consumer rather than guessing.
   * `where … regex` is NOT converted: it runs as Postgres `~*`, which does not
   * accept that spelling either, so a conversion here would hide a real
   * refusal.
   */
  compiled: string;
}

/** The conversion `rex`/`extract` perform before compiling a pattern. */
const toJsNamedGroups = (pattern: string): string => pattern.replace(/\(\?P</g, "(?<");

/** `regex` / `not_regex` operands inside a `where` body's leaves. */
const LEAF_REGEX_OPERAND = /\b(not_regex|regex)\s+(.+)$/i;

/** Strip one layer of matching quotes from an operand, leaving the pattern. */
function unquoteOperand(raw: string, unquote: (value: string, quote?: string) => string): string {
  const t = raw.trim();
  const q = t.startsWith('"') ? '"' : t.startsWith("'") ? "'" : undefined;
  if (!q) return t;
  const end = t.lastIndexOf(q);
  return unquote(end > 0 ? t.slice(1, end) : t.slice(1), q);
}

/**
 * Every pattern a query carries: the `where` leaves' regex operands, and the
 * `pattern` argument of the pipes that take one (`rex`, `extract`, `replace`,
 * and the `regex field="…"` pipe form).
 */
export function patternSites(
  leaves: readonly string[],
  pipes: ReadonlyArray<{ type: string; args: any }>,
  unquote: (value: string, quote?: string) => string,
): PatternSite[] {
  const out: PatternSite[] = [];
  for (const leaf of leaves) {
    const m = LEAF_REGEX_OPERAND.exec(leaf.trim());
    if (!m) continue;
    const pattern = unquoteOperand(m[2], unquote);
    out.push({ pipe: `where … ${m[1].toLowerCase()}`, pattern, compiled: pattern });
  }
  for (const p of pipes) {
    const pat = p?.args?.pattern;
    if (typeof pat !== "string" || !pat.trim()) continue;
    const converts = p.type === "rex" || p.type === "extract";
    out.push({ pipe: p.type, pattern: pat, compiled: converts ? toJsNamedGroups(pat) : pat });
  }
  return out;
}

/** One warning per distinct refused pattern, in the order the query names them. */
export function refusedPatternWarnings(
  sites: readonly PatternSite[],
  isUsable: (pattern: string) => boolean,
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const { pipe, pattern, compiled } of sites) {
    if (seen.has(pattern) || isUsable(compiled)) continue;
    seen.add(pattern);
    const shown = pattern.length > 60 ? pattern.slice(0, 60) + "…" : pattern;
    // The consequence differs by pipe, and naming the wrong one is its own small
    // lie: a refused `where` predicate matches nothing, while a refused `rex`
    // leaves the field it was going to create absent.
    const consequence = pipe.startsWith("where")
      ? "that predicate therefore matches nothing, so this result is a REFUSAL and not a no-match"
      : pipe === "replace"
      ? "the value is therefore left unchanged"
      : "no field is extracted, so anything downstream that filters or groups by it sees nothing";
    out.push(`The pattern "${shown}" in ${pipe} was REFUSED — it cannot be compiled, `
      + `or its shape risks catastrophic backtracking and the ReDoS guard rejected it — and `
      + `${consequence}. A literal backslash inside a quoted value is written "\\\\"; `
      + `otherwise narrow the pattern so no quantifier nests inside another.`);
  }
  return out;
}
