/**
 * Regression: ExQL's `regex` / `not_regex` operators silently did not filter.
 *
 * DEFECT (server/exqlEngine.ts, the main filter parser): the text-operator
 * alternation was
 *
 *   /(\w+)\s+(contains|not_contains|starts_with|startswith|ends_with|endswith|in|not_in)\s+…/gi
 *
 * — `regex` and `not_regex` are absent. buildCondition() fully implements both
 * (including the ReDoS shape gate and the fail-closed `1=0` on rejection), and
 * the `search` pipe elsewhere in the file accepts `regex`, so the operator looks
 * supported end to end. But a query like `message regex "…"` matched no operator
 * in THIS parser, produced no filter at all, and fell through to an unfiltered
 * scan.
 *
 * Measured live before the fix on a 22-row tenant where 20 rows matched:
 *   message contains "administrator"   → 20   (correct)
 *   message regex    "administrator"   → 22   (should be 20)
 *   message regex    "zzz-no-match"    → 22   (should be 0)
 *
 * The last line is the dangerous one: a pattern matching NOTHING returned
 * EVERYTHING. A filter that silently does not filter is worse than one that
 * errors — an analyst narrowing a hunt to a suspicious pattern gets the whole
 * haystack back with no signal that their expression was ignored, and may read
 * the result as "all of these match".
 *
 * FIX: add `not_regex|regex` to the alternation (longer alternative first so
 * `not_regex` is not partially consumed as `regex`). No change to
 * buildCondition — the executor was already correct.
 *
 * Verified live after the fix, same tenant:
 *   message regex "administrator"  → 20
 *   message regex "zzz-no-match"   → 0
 *   message regex "a{5,}X"         → 1
 *   message regex "(a+)+X"         → 0   (ReDoS shape gated, fail-closed)
 *   message not_regex "administrator" → 2   (22 − 20)
 *   message contains "administrator"  → 20  (unchanged)
 *   *                                 → 22  (unchanged)
 *
 * Run:
 *   npx tsx tests/exql-regex-operator-filters.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "exqlEngine.ts"), "utf8");

// ── 1. The parser alternation now carries both regex operators ──────────────
// M-102-01 (2026-10-01) renamed the scanned segment from `baseSegment` to
// `_kvScanSegment` (quoted-literal masking, unrelated to this fix) — match on
// the stable `const kvTextMatches = ….matchAll(` prefix so a future rename
// doesn't make this pin stale again while a real alternation regression still
// trips it.
const altLine = src.split("\n").find((l) => /const kvTextMatches = \w+\.matchAll\(/.test(l)) ?? "";
ok(altLine.length > 0, "the text-operator parser line is present");
ok(/\bregex\b/.test(altLine), "the alternation includes `regex`");
ok(/not_regex/.test(altLine), "the alternation includes `not_regex`");
ok(/not_regex\|regex/.test(altLine),
  "`not_regex` precedes `regex` in the alternation so it is not partially consumed");
ok(/contains\|not_contains/.test(altLine), "the pre-existing operators are still present");

// ── 2. The executor already supported them — unchanged ──────────────────────
ok(/case "regex":/.test(src), "buildCondition still handles `regex`");
ok(/case "not_regex":/.test(src), "buildCondition still handles `not_regex`");
ok(/if \(!safeRegex\(filter\.value\)\) return sql`1=0`;/.test(src),
  "the ReDoS gate still fails CLOSED (1=0) on a rejected pattern");

// ── 3. Replicate the parser and prove the operator is now extracted ─────────
// Mirrors the real alternation; if the source line changes shape, assertion 4
// above catches it.
const OP_RE = /(\w+)\s+(contains|not_contains|starts_with|startswith|ends_with|endswith|not_regex|regex|in|not_in)\s+(?:"([^"]+)"|'([^']+)'|([^'"\s|]+))/gi;
const parseOps = (q: string) => {
  const out: Array<{ field: string; operator: string; value: string }> = [];
  for (const m of q.matchAll(OP_RE)) {
    out.push({ field: m[1].toLowerCase(), operator: m[2].toLowerCase(), value: m[3] ?? m[4] ?? m[5] ?? "" });
  }
  return out;
};

// The exact queries that produced a full unfiltered scan before the fix.
const r1 = parseOps('message regex "administrator"');
ok(r1.length === 1, "`message regex \"administrator\"` now yields a filter (it yielded NONE before)");
ok(r1[0]?.operator === "regex" && r1[0]?.field === "message" && r1[0]?.value === "administrator",
  "…parsed as field=message operator=regex value=administrator");

const r2 = parseOps('message regex "zzz-no-match-zzz"');
ok(r2.length === 1 && r2[0].value === "zzz-no-match-zzz",
  "a never-matching pattern also yields a filter — it returned every row before");

const r3 = parseOps('message not_regex "administrator"');
ok(r3.length === 1 && r3[0].operator === "not_regex",
  "`not_regex` is parsed as not_regex, NOT as a bare regex");

// Unquoted and single-quoted forms, and other fields.
ok(parseOps("source regex windows")[0]?.operator === "regex", "unquoted regex value parses");
ok(parseOps("user regex 'admin.*'")[0]?.value === "admin.*", "single-quoted regex value parses");

// Pre-existing operators must be untouched.
for (const [q, op] of [
  ['message contains "x"', "contains"],
  ['message not_contains "x"', "not_contains"],
  ['message starts_with "x"', "starts_with"],
  ['message ends_with "x"', "ends_with"],
  ['message in "a,b"', "in"],
  ['message not_in "a,b"', "not_in"],
] as const) {
  ok(parseOps(q)[0]?.operator === op, `\`${op}\` still parses unchanged`);
}

// A query with no operator still yields no filter (that path is legitimate —
// it becomes a keyword search, not an unfiltered scan).
ok(parseOps("administrator").length === 0, "a bare keyword yields no kv-operator filter");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
