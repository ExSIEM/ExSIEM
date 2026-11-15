/** ExSIEM — release regression test. */
/**
 * A JSON line no vendor parser recognises walks the vendor branches once, not twice.
 *
 * WHERE THIS CAME FROM. An unrecognised JSON line was the slowest thing the
 * parser handled — 6 to 19 times a recognised line. Half of that was one
 * avoidable repeat: step 1 of the dispatch runs parseJSON, which tries ~1,500
 * vendor branches and, finding none, returns a generic result that is held
 * while the rest of the chain gets its turn. For a source whose last line was
 * also generic JSON, the per-source memo then called parseJSON AGAIN on the
 * same line — the same 1,500 branches, the same answer.
 *
 * Measured for a source of generic JSON: 438 µs → 260 µs per line.
 *
 * WHAT IT HOLDS.
 *   1. For a source of generic JSON, a line costs one walk of parseJSON's
 *      vendor branches. Counted, not timed: one of those branches serialises
 *      the document (JSON.stringify), so the number of serialisations per line
 *      is the number of walks.
 *   2. The result is the same with and without the per-source memo — field for
 *      field — for generic JSON, for vendor JSON, and for a source that
 *      switches between them.
 *   3. A vendor record arriving after generic ones from the same source is
 *      still attributed to its vendor on that very line: the reuse applies only
 *      to a generic result, which a vendor record does not produce.
 *
 * Shown to fail: remove the reuse line in the affinity block → 2 walks per line.
 *
 * Run: npx tsx tests/generic-json-is-walked-once.test.ts
 */
import { parseLogLine } from "../server/logParsers";

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

const generic = (i: number) => `{"message":"hello ${i}","level":"info","n":${i}}`;
const nested = (i: number) => `{"a":{"b":{"c":{"d":"deep ${i}"}}},"note":"x"}`;
const cloudtrail = (i: number) => `{"eventVersion":"1.08","eventTime":"2026-11-15T12:00:0${i % 10}Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.${i % 250}","userIdentity":{"type":"IAMUser","userName":"alice"},"responseElements":{"ConsoleLogin":"Failure"}}`;

console.log("\n── 1. one walk per line ──");
{
  const real = JSON.stringify; let n = 0;
  (JSON as any).stringify = function (...a: unknown[]) { n++; return (real as any).apply(JSON, a); };
  const count = (f: () => void) => { n = 0; f(); return n; };
  try {
    const cold = count(() => parseLogLine(generic(1), "t", "walk-src"));
    const warm = [2, 3, 4, 5].map((i) => count(() => parseLogLine(generic(i), "t", "walk-src")));
    ok(cold >= 1, `the probe sees the walk: a line serialises the document ${cold} time(s) on its way through parseJSON`);
    ok(warm.every((w) => w === cold), `every later line from the same source costs the same single walk  [cold ${cold}, then ${warm.join(", ")}]`);
    const deep = [1, 2, 3].map((i) => count(() => parseLogLine(nested(i), "t", "walk-src-deep")));
    ok(deep.every((w) => w === deep[0]), `…for nested documents too  [${deep.join(", ")}]`);
  } finally { (JSON as any).stringify = real; }
}

console.log("\n── 2. the memo never changes the result ──");
{
  const strip = (p: any) => { const { timestamp: _t, ...rest } = p ?? {}; void _t; return JSON.stringify(rest); };
  const stream = [generic(1), generic(2), nested(1), generic(3), cloudtrail(1), generic(4), cloudtrail(2), cloudtrail(3), nested(2), generic(5)];
  let same = 0; const diffs: string[] = [];
  for (const [i, line] of stream.entries()) {
    const withKey = parseLogLine(line, "t", "mixed-src"), without = parseLogLine(line, "t");
    if (strip(withKey) === strip(without)) same++; else diffs.push(`line ${i}: ${withKey?.parserUsed} vs ${without?.parserUsed}`);
  }
  ok(same === stream.length, `ten lines from one source that switches between generic and vendor JSON parse identically with and without the memo  [${diffs.join("; ") || "all equal"}]`);
}

console.log("\n── 3. a vendor record after generic ones is still its vendor's ──");
{
  for (let i = 0; i < 6; i++) parseLogLine(generic(100 + i), "t", "switch-src");
  const ct: any = parseLogLine(cloudtrail(7), "t", "switch-src");
  ok(ct?.parserUsed && ct.parserUsed !== "json" && /cloudtrail|aws/i.test(`${ct.parserUsed} ${ct.source}`), `the first CloudTrail record after six generic lines is read as CloudTrail  [${ct?.parserUsed}]`);
  const back: any = parseLogLine(generic(200), "t", "switch-src");
  ok(back?.parserUsed === "json", `…and a generic line after it is generic again  [${back?.parserUsed}]`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} generic-json-is-walked-once: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
