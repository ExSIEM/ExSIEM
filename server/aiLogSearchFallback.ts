/**
 * Natural-language → ExQL keyword fallback (B47-UI-P2-11).
 *
 * Its own module, with NO server dependencies, deliberately. This is pure text
 * handling and belongs where it can be exercised without booting the app: while
 * it lived in routes.ts, testing it meant importing the entire server, which
 * needed a database and a session secret to load and then hung outright once an
 * unrelated import in that graph started doing work at module scope. A safety
 * fallback whose test cannot be run cheaply is a safety fallback that stops
 * being run.
 */

// Turn a natural-language sentence into a keyword expression an ExQL keyword
// search can actually match.
//
// This used to strip a handful of time and severity words and hand the ENTIRE
// remaining sentence over as one literal keyword. So when no AI model was
// configured — precisely when the UI tells the analyst it has fallen back to
// keyword search — asking for
//   "Find the event labeled AUDIT-B47-LIVE-STREAM in the current tenant only."
// ran a keyword search for that whole sentence and returned zero results, while
// searching `AUDIT-B47-LIVE-STREAM` alone returned the event in 14 ms. The page
// reported "no such event" about an event it could retrieve: a false negative
// delivered at the exact moment the operator has been told the safety fallback
// is in play, which is the worst time to be quietly wrong.
//
// A SENTENCE's terms are joined with OR, never AND. A superset of results is a
// usable answer an analyst can narrow; a false "no results" ends the
// investigation. Prose words are dropped in favour of high-value literals when
// any are present, because "AUDIT-B47-LIVE-STREAM" is evidence and "find the
// event" is grammar.
//
// Keywords typed AS keywords are different: `Connection refused` or
// `jsmith failed` has no grammar to discard, and every word is something the
// analyst wants in the event. Those are AND-ed, as any keyword search does —
// read as OR, `jsmith failed` returned every failure in the tenant.
const PROSE_STOPWORDS = new Set([
  "find", "show", "me", "get", "list", "search", "for", "all", "any", "the", "a", "an",
  "in", "on", "at", "of", "to", "from", "with", "and", "or", "not", "is", "are", "was",
  "were", "be", "been", "that", "this", "these", "those", "there", "where", "when",
  "which", "who", "what", "how", "why", "please", "give", "display", "return", "only",
  "current", "tenant", "event", "events", "log", "logs", "entry", "entries", "record",
  "records", "recent", "last", "today", "yesterday", "week", "month", "year", "day",
  // Severity words in both numbers: the singulars were always here, but the
  // plurals survived as literal keywords — "any errors in the last 4 hours"
  // searched the message text for the word "errors" ANDed with the derived
  // level filter and returned zero rows over a tenant full of error events.
  "hour", "hours", "days", "critical", "error", "errors", "warning", "warnings",
  "warn", "info", "debug",
  "labeled", "labelled", "named", "called", "tagged", "about", "related", "involving",
  "it", "its", "my", "our", "us", "we", "you",
  // Ordinary question verbs and fillers. Without these a sentence with no
  // literal in it ("anything about mimikatz") kept its grammar alongside the one
  // word worth searching for, widening the OR for no benefit.
  "anything", "something", "everything", "happened", "happen", "ever", "did",
  "do", "does", "see", "saw", "seen", "know", "should", "could", "would", "can",
  "may", "might", "want", "need", "look", "looking", "check", "tell", "talking",
  "talked", "involving", "related", "regarding", "concerning", "some", "much",
  // The grammar of a search request itself: "payload contains X", "logs
  // containing X", "events mentioning X". The thing searched for is X.
  "payload", "payloads", "contains", "contain", "containing", "contained", "include", "includes",
  "including", "mention", "mentions", "mentioning", "matching", "match", "matches", "text",
  "keyword", "keywords", "string", "word", "words", "value", "anywhere",
]);

// A token worth searching for on its own: an identifier, address, path or other
// literal a human would have copied out of a log rather than typed as prose.
export function isHighValueLiteral(tok: string): boolean {
  if (tok.length < 4) return false;
  if (/^[\d.]+$/.test(tok) && !/\d+\.\d+\.\d+\.\d+/.test(tok)) return false; // bare numbers
  return (
    /\d{1,3}(?:\.\d{1,3}){3}/.test(tok) ||             // IPv4 (incl. CIDR text)
    /^CVE-\d{4}-\d{4,7}$/i.test(tok) ||                 // CVE
    /^[a-f0-9]{32,64}$/i.test(tok) ||                    // md5 / sha1 / sha256
    /@/.test(tok) ||                                     // email / UPN
    /[\\/]/.test(tok) ||                                 // file path / UNC
    /^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(tok) ||         // domain / FQDN (any depth)
    (/[-_]/.test(tok) && /\d/.test(tok)) ||              // AUDIT-B47-LIVE-STREAM, host-01
    (/^[A-Z0-9][A-Z0-9-]{5,}$/.test(tok))                // ALLCAPS identifier
  );
}

/**
 * Keywords typed as keywords ("Connection refused", "jsmith failed"): nothing
 * to discard, every word must appear. Quoted when a word carries a character
 * the engine would read as syntax. Null when the words read as prose.
 */
export function typedKeywords(tokens: string[]): string | null {
  if (tokens.length < 1 || tokens.length > 6
      || !tokens.every((t) => t.length > 1 && !PROSE_STOPWORDS.has(t.toLowerCase()))) return null;
  return Array.from(new Set(tokens)).map((t) => (/^[^\s:=<>!()[\]{}|*?"'`]+$/.test(t) ? t : `"${t.replace(/"/g, "")}"`)).join(" ");
}

export function keywordFromProse(query: string): string {
  // Quoted spans are the operator saying "this exact phrase" — honour them first.
  const quoted = Array.from(query.matchAll(/"([^"]{2,})"|'([^']{2,})'/g))
    .map((m) => (m[1] ?? m[2]).trim())
    .filter(Boolean);
  if (quoted.length) return quoted.length === 1 ? quoted[0] : quoted.map((q) => `"${q}"`).join(" OR ");

  // Strip the time phrases the caller has already turned into a range, then
  // tokenise on whitespace and sentence punctuation (but NOT on the characters
  // that hold identifiers together: - _ . / \ @ :).
  const stripped = query
    .replace(/\blast\s*\d*\s*\w+/gi, " ")
    .replace(/\b(today|yesterday|this\s*week|this\s*month|this\s*year|last\s*week|last\s*month|last\s*year)\b/gi, " ");
  const tokens = stripped
    .split(/[\s,;!?()\[\]{}<>]+/)
    .map((t) => t.replace(/^[."']+|[."']+$/g, ""))   // trailing sentence punctuation only
    .filter(Boolean);

  const typed = typedKeywords(tokens);
  if (typed && tokens.length > 1) return typed;

  const literals = tokens.filter(isHighValueLiteral);
  const chosen = literals.length
    ? literals
    : tokens.filter((t) => t.length > 2 && !PROSE_STOPWORDS.has(t.toLowerCase()));

  // Nothing but grammar. Returning "" leaves the caller's time-bounded base
  // query, which is honest: we could not tell what to look for. Inventing a
  // match-everything keyword would be the same false confidence in the other
  // direction.
  if (!chosen.length) return "";

  const unique = Array.from(new Set(chosen)).slice(0, 6);
  return unique.length === 1 ? unique[0] : unique.join(" OR ");
}
