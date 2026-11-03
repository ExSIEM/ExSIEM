/**
 * The ingest hot-path length guards: how much of a line the vendor parsers scan,
 * and the delimiter-free-run check that keeps their key=value loops linear.
 *
 * Lifted out of server/logParsers.ts whole, behaviour unchanged. logParsers was
 * past the module-size ratchet's baseline, and the ratchet only shrinks: a
 * change either takes at least as many lines out or lands in a bounded module.
 * These four declarations have no dependencies at all and are read together by
 * one caller (parseLogLineInternal) and one gate
 * (tests/parser-corpus-redos.test.ts), which makes them the natural cut.
 *
 * The comment below is the profiling record that justifies the hand-rolled
 * scan; it moved with the code rather than being summarised, because the
 * measurement is the argument.
 */
// Field-extraction window. This bounds ONLY how much of a line the vendor
// parsers scan — the caller preserves the full original text separately
// (rawPayload.originalMessage), so nothing is lost from storage. Lowered from
// 64 KB to 16 KB: real log lines that need structured parsing front-load their
// fields well inside 16 KB (syslog, CEF/LEEF, Windows EventLog, JSON), and the
// smaller window caps the worst-case cost of the O(n^2) key=value extractors
// (see _hasLongUnbrokenRun below) to a few tens of ms instead of ~3 s per line.
export const _MAX_PARSE_BYTES = 16384;

// A run of thousands of non-whitespace characters with no delimiter is never a
// legitimate structured log line — real KV/CEF/syslog/JSON breaks every few
// dozen chars — but such a run forces the vendor `while (re.exec(line))`
// key=value loops into quadratic backtracking, blocking the single-threaded
// ingest loop for every tenant. Lines matching this are routed straight to a
// raw normalization (full text still preserved by the caller).
//
// THIS GUARD WAS ITSELF THE WORST THING IN THE INGEST PATH, and the sentence
// that used to end this comment — "The test is a single bounded,
// non-backtracking scan → linear in line length" — was false.
//
// It was `/[^\s]{2048,}/`, unanchored. A regex with no anchor is retried from
// EVERY start position: at index 0 it consumes a 2,000-character run, needs
// 2,048, fails; at index 1 it consumes 1,999 and fails; and so on down the
// line. The cost is O(n × min(run, 2048)) — up to 33 million character
// comparisons on a 16KB line — and the worst case is not a hostile line at
// all but one that ALMOST trips the guard, because a line that really does
// carry a 2,048-character run matches at the first position and returns in
// 0.02ms.
//
// A CPU profile of 150 parses of a 14KB line of 2,000-character runs put
// 81.3% of the entire parse in this one regex: 13.7 seconds of 16.9. Not the
// 3,915 vendor parsers, not the backfills, not the IOC sweep — the DoS guard.
// In isolation it cost 29ms on a 16KB line, which at ingest rates is 34
// lines/second/worker.
//
// The replacement is the single pass the comment always claimed: walk the
// string once, reset the counter at each whitespace character, return as soon
// as a run reaches the limit. O(n), no backtracking, no allocation.
//
// `_isJsWhitespace` enumerates exactly what the regex's `\s` matched, Unicode
// spaces included, because which lines get diverted to raw decides how they
// parse — an approximation here would silently re-route records. ECMA-262
// defines `\s` as WhiteSpace plus LineTerminator: tab/LF/VT/FF/CR, space,
// NBSP, ZWNBSP (BOM), and the Unicode Zs category, plus LS and PS.
export const _LONG_RUN_LIMIT = 2048;
function _isJsWhitespace(c: number): boolean {
  return c === 0x20                       // space
    || (c >= 0x09 && c <= 0x0d)           // tab, LF, VT, FF, CR
    || c === 0xa0                         // NBSP
    || c === 0xfeff                       // ZWNBSP / BOM
    || c === 0x1680                       // OGHAM SPACE MARK
    || (c >= 0x2000 && c <= 0x200a)       // EN QUAD … HAIR SPACE
    || c === 0x2028                       // LINE SEPARATOR
    || c === 0x2029                       // PARAGRAPH SEPARATOR
    || c === 0x202f                       // NARROW NO-BREAK SPACE
    || c === 0x205f                       // MEDIUM MATHEMATICAL SPACE
    || c === 0x3000;                      // IDEOGRAPHIC SPACE
}
/** True when any run of non-whitespace reaches `_LONG_RUN_LIMIT`. One pass. */
export function _hasLongUnbrokenRun(s: string): boolean {
  let run = 0;
  for (let i = 0; i < s.length; i++) {
    if (_isJsWhitespace(s.charCodeAt(i))) run = 0;
    else if (++run >= _LONG_RUN_LIMIT) return true;
  }
  return false;
}

/** The fast raw-exit predicate (see parseLogLineInternal): plain text no parser
 *  can claim. Shared with customParseForTenant so both skip the same lines. */
export function _isPlainUnstructured(trimmed: string): boolean {
  return trimmed.length < 200
      && !/[=:[\]{}<\t]/.test(trimmed)
      && !/^\d{4}-\d{2}-\d{2}/.test(trimmed)
      && !/^\w{3}\s+\d{1,2}\s/.test(trimmed)
      && !/\b(?:eni-|i-[0-9a-f]{8}|vpc-|subnet-|arn:aws)/.test(trimmed)
      && (trimmed.match(/\s+/g) ?? []).length < 8;
}
