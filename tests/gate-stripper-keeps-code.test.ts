/**
 * The security-regression gate's comment stripper keeps code.
 *
 * WHAT THIS REPRODUCES. tests/security-regression.test.ts (12,000 source-text
 * assertions) carried its own two-regex comment stripper: line comments
 * first, then `/\*[\s\S]*?\*\/`. Line-first made a `/*` inside a LINE comment
 * inert, but a `/*` inside a STRING literal was still an opening delimiter to
 * the block regex, which paired it with the next closing delimiter anywhere
 * below and
 * deleted everything between. server/logParsers.ts's parser catalogue holds
 * two such strings ("…channel SIP/* + asterisk_version…", "…(spiffe://*)…").
 *
 * At HEAD each paired with a nearby real block comment's closer and cut a
 * small hole. Under tools/comment-only-assertions.mjs — which strips every
 * real comment from the product source first and then re-runs the gate — the
 * next closing delimiter was 46 KB and 167 KB away, and the second span erased
 * the head of
 * server/parsers/common.ts: normalizeLevel, normalizeAction, _yearlessUtcMs,
 * safeProto, _MONTH_ABBR, _MSG_DIRECT, _isJsonDoc. Six independent
 * conversions of comment-verified assertions each ran into it: pins on that
 * code were being reported as pins on prose, and at HEAD some assertions were
 * reading a corpus with holes.
 *
 * THE FIX is that the gate now delegates to tools/strip-comments.mjs, the
 * lexing stripper whose correctness the measurement tool proves file by file
 * (transpile before and after; require byte-identical output). This gate
 * pins the delegation, proves the parser corpus keeps that code once stripped
 * the way the gate strips it, and DEMONSTRATES the defect on the old form so
 * nobody "simplifies" the delegation back into two regexes.
 *
 * Run: npx tsx tests/gate-stripper-keeps-code.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
// @ts-expect-error — plain .mjs with no type declarations; `strip` takes and returns a string.
import { strip } from "../tools/strip-comments.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** The two-regex form the gate used to carry — kept here only to show what it does. */
const twoRegexStrip = (s: string) =>
  s.replace(/(^|[^:])\/\/[^\n]*/g, "$1").replace(/\/\*[\s\S]*?\*\//g, "");

/** The parser corpus exactly as the gate's readParserSource() joins it. */
const parserCorpus = ["server/logParsers.ts",
  ...readdirSync(join(ROOT, "server", "parsers")).filter((f) => f.endsWith(".ts")).sort()
    .map((f) => "server/parsers/" + f)].map(read).join("\n");

// Code the holes used to swallow. Every one of these is the subject of at
// least one security-regression assertion.
const SYMBOLS = [
  "export function _yearlessUtcMs(",
  "function normalizeLevel(",
  "function normalizeAction(",
  "export function safeProto(",
  "const _MONTH_ABBR = [",
  "export const _MSG_DIRECT = [",
  "function _isJsonDoc(",
];

console.log("\n=== 1. the gate delegates to the proven stripper ===");
{
  const gate = read("tests/security-regression.test.ts");
  ok(/import \{ strip as _stripProven \} from "\.\.\/tools\/strip-comments\.mjs";/.test(gate),
    "security-regression imports tools/strip-comments.mjs");
  ok(/const stripComments = \(s: string\): string => _stripProven\(s\) as string;/.test(gate),
    "…and its stripComments is exactly that delegation");
  ok(!/const stripComments = \(s: string\) =>\s*s\.replace\(/.test(gate),
    "…the two-regex form is gone from the gate");
  ok(/const stripLineComments = \(s: string\) =>\s*s\.replace\(\/\(\^\|\[\^:\]\)\\\/\\\/\[\^\\n\]\*\/g, "\$1"\);/.test(gate),
    "stripLineComments (per-line, cannot span) is still there for the literal-heavy checks that chose it");
}

console.log("\n=== 2. stripped the way the gate strips, the parser corpus keeps its code ===");
{
  const kept = strip(parserCorpus) as string;
  for (const sym of SYMBOLS) ok(kept.includes(sym), `still holds ${sym.trim()}`);
  ok(kept.length < parserCorpus.length, `…and comments really were removed  [${parserCorpus.length - kept.length} chars]`);
  const leftover = (kept.match(/\/\*/g) ?? []).length;
  ok(leftover >= 2,
    `the corpus still carries /* INSIDE literals after a correct strip, so the demonstration below is live, not historical  [${leftover}]`);
}

console.log("\n=== 3. the defect, demonstrated: the two-regex form erases that code ===");
{
  // The measurement's view: every real comment already gone (a correct strip),
  // then the gate's own stripper applied on top — which is exactly the order
  // tools/comment-only-assertions.mjs produces.
  const holed = twoRegexStrip(strip(parserCorpus) as string);
  const erased = SYMBOLS.filter((s) => !holed.includes(s));
  ok(erased.length > 0,
    `on a comment-free corpus the two-regex form erases code  [${erased.length} of ${SYMBOLS.length}: ${erased.map((s) => s.trim()).join(", ")}]`);
  // And at HEAD, with real comments present, it still cuts more than comments.
  const atHead = twoRegexStrip(parserCorpus);
  const correct = strip(parserCorpus) as string;
  // A correct strip only removes comments and keeps newlines; anything the
  // two-regex form removes BEYOND that is code (or literal text) it ate.
  ok(atHead.replace(/\s+/g, "").length < correct.replace(/\s+/g, "").length,
    `at HEAD it removes more non-whitespace than a correct strip does  [${correct.replace(/\s+/g, "").length - atHead.replace(/\s+/g, "").length} chars beyond comments]`);
}

console.log(`\n${"═".repeat(60)}\n  gate-stripper-keeps-code: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
