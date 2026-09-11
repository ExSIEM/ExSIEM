/**
 * One spelling per category concept.
 *
 * `security_logs.category` is a FILTER and GROUPING dimension, so two spellings
 * of one concept are two buckets: a query for one silently misses the other.
 * server/logParsers.ts therefore folds case and separators on every parsed line
 * (`AI-Platform`, `ai platform`, `ai-platform` → `ai_platform`) — a correct
 * change that fixed the storage side and silently broke the READING side,
 * because nothing folded the literals that code compares against.
 *
 * What that cost, measured against a live database before this module existed:
 *
 *   · server/uebaEngine.ts guarded three AI-agent detectors on
 *     `l.category !== "ai-platform"`. Every stored row says `ai_platform`, so
 *     all three were dead code — agent_tool_divergence and
 *     agent_server_divergence could not fire on any input.
 *   · server/autoInvestigationTrigger.ts compared the same hyphenated literal
 *     in isEligible(), and `ai-platform` is the DEFAULT scope. Autonomous
 *     investigation refused every offense on a stock install.
 *   · server/detectionCoverage.ts keyed CATEGORY_TO_CLASSES by seven hyphenated
 *     names. Each was unreachable, so telemetry in those categories earned no
 *     ATT&CK coverage credit.
 *
 * None of that failed anything. A detector that cannot fire looks exactly like
 * a quiet network.
 *
 * So the fold lives here, once, and both sides use it: the parser folds what it
 * writes, and every comparison folds what it compares. A literal written with
 * hyphens is then still correct, because it is canonicalised before use.
 *
 * #StumpIndustriesLLC;)
 */

/**
 * Canonical form of a log category: lower-cased, with runs of whitespace and
 * hyphens collapsed to a single underscore.
 *
 * Deliberately NOT a pass-list. server/logParsers.ts emits ~150 legitimate
 * vendor-specific categories beyond any house vocabulary, and dropping those to
 * a default would lose more than the duplicate spellings ever cost. This
 * normalises the SPELLING and nothing else.
 */
export function foldLogCategory(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase().replace(/[\s-]+/g, "_");
}

/** True when two category values name the same concept, whichever spelling. */
export function sameLogCategory(a: unknown, b: unknown): boolean {
  const fa = foldLogCategory(a);
  return fa !== "" && fa === foldLogCategory(b);
}

/**
 * Category names that appear in CODE — compared against, switched on, or used
 * as a lookup key. Already canonical, so a comparison against one of these
 * needs no fold at the call site.
 *
 * A category that is only ever WRITTEN by a parser does not belong here; the
 * parser folds it on the way out and nothing reads it by name.
 */
export const LOG_CATEGORY = {
  /** Anything the AI parsers or the Agent Identity Service produced. */
  AI_PLATFORM: "ai_platform",
} as const;
