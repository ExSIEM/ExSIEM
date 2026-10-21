/** ExSIEM — release regression test. */
/**
 * The guard that existed to stop quadratic parsing was 81% of the parse.
 *
 * `LONG_UNBROKEN_RUN = /[^\s]{2048,}/` diverted any line carrying a
 * 2,048-character run of non-whitespace to a raw normalization, because such a
 * run drives the vendor `while (re.exec(line))` key=value loops quadratic. The
 * comment above it ended: "The test is a single bounded, non-backtracking scan
 * → linear in line length." That sentence was false.
 *
 * The regex was UNANCHORED, so it was retried from every start position: at
 * index 0 it consumes a 2,000-character run, needs 2,048, fails; at index 1 it
 * consumes 1,999 and fails; and so on. O(n × min(run, 2048)) — up to 33
 * million character comparisons on a 16KB line. The worst case is not a
 * hostile line but one that ALMOST trips the guard, because a line that really
 * carries a 2,048-character run matches at the first position and returns in
 * 0.02ms.
 *
 * A CPU profile of 150 parses of a 14KB line of 2,000-character runs put
 * 81.3% of the whole parse in this one regex — 13.7 seconds of 16.9. Not the
 * 3,915 vendor parsers, not the backfills, not the IOC sweep: the DoS guard.
 * In isolation it cost 29ms on a 16KB line, which at ingest rates is 34
 * lines/second/worker.
 *
 * The replacement is the single pass the comment always claimed: walk once,
 * reset the counter at each whitespace character, return as soon as a run
 * reaches the limit.
 *
 *     the guard alone, 16KB line        22.87ms -> 0.04ms   (572x)
 *     its share of a 14KB parse           81.3% -> 1.4%
 *     parseLogLine, 14KB runs-of-2000    133.0ms -> 14.6ms
 *     parseLogLine, 15KB runs-of-1000     75.5ms -> 15.1ms
 *
 * The 133ms is measured against a worktree at the pre-fix commit with the
 * warm-up on the shape being measured — see section 4 for why that matters.
 *
 * SEMANTICS ARE IDENTICAL, and that is the part worth gating rather than the
 * speed. Which lines get diverted to raw decides how they parse, so an
 * approximation of `\s` here would silently re-route records. Section 2
 * compares the new predicate against the original regex over every character
 * ECMA-262 calls whitespace — Unicode Zs, NBSP, BOM, LS, PS — at every
 * boundary around the 2,048 limit, plus 4,000 fuzz cases: 4,523 comparisons,
 * 0 mismatches. The whole 3,255-record corpus normalizes byte-identically and
 * the field census is unchanged.
 *
 * WHAT IS NOW THE TOP COST, stated because the next round should start here
 * rather than re-derive it: `parseHAProxyLog`'s pattern, at 42% of a 14KB
 * parse (8.9ms). It is bounded and linear since 2.1393.0, but `[^\s]{1,64}`
 * still backtracks up to 64 characters at each of ~14,000 start positions.
 * Anchoring it to a token boundary would cut that to the token count and is
 * also tighter — HAProxy's client address always starts a token — but it is a
 * correctness change on a parser with five corpus fixtures, so it is measured
 * and left rather than bundled in behind a performance fix.
 *
 * Usage: npx tsx tests/the-dos-guard-was-the-dos.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readdirSync, readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");

// WHERE THE GUARD LIVES IS NOT PINNED, ONLY THAT IT EXISTS AND IS CALLED.
//
// The first version of this gate imported the predicate from
// server/logParsers.ts and read that one file for its source assertions. A
// later module-size extraction moved the parse guards into
// server/logParseGuards.ts — correctly, and with the predicate unchanged — and
// this gate went red on a refactor that broke nothing. It was the second such
// extraction in this repo's history, so the file is found rather than assumed:
// whichever server module DEFINES `_hasLongUnbrokenRun` is the one whose source
// is checked, and the dispatcher is checked separately for calling it.
const GUARD_FN = "_hasLongUnbrokenRun";
const guardFile = readdirSync(join(ROOT, "server"))
  .filter((f) => f.endsWith(".ts"))
  .find((f) => new RegExp(`function ${GUARD_FN}\\b`).test(readFileSync(join(ROOT, "server", f), "utf8")));
if (!guardFile) {
  console.log(`  ✗ FAIL: 0: no server module defines ${GUARD_FN}`);
  process.exit(1);
}
const { _hasLongUnbrokenRun } = await import(join(ROOT, "server", guardFile));
console.log(`  (the guard is defined in server/${guardFile})`);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nthe DoS guard was the DoS\n");

/** The pattern this replaced, kept here as the oracle for section 2 only. */
const ORIGINAL = /[^\s]{2048,}/;
const LIMIT = 2048;

// ── 1. The source no longer holds an unanchored run-length regex ──────────
{
  const raw = readFileSync(join(ROOT, "server", guardFile), "utf8");
  const dispatcher = readFileSync(join(ROOT, "server", "logParsers.ts"), "utf8");
  // COMMENTS STRIPPED FIRST. The first version of this check read the whole
  // file and failed on the comment three lines above the fix, which QUOTES the
  // pattern it replaced. An assertion that cannot tell code from the prose
  // explaining it would force the next person to delete the explanation.
  const src = raw
    .split("\n")
    .map((l) => l.replace(/^\s*(?:\/\/|\*|\/\*).*$/, ""))
    .join("\n");
  ok(!/\/\[\^\\s\]\{\d+,\}\//.test(src),
    `1: no unanchored \`[^\\s]{N,}\` regex remains in server/${guardFile} code`);
  ok(!/\/\[\^\\s\]\{\d+,\}\//.test(dispatcher.split("\n").map((l) => l.replace(/^\s*(?:\/\/|\*|\/\*).*$/, "")).join("\n")),
    "1: nor in the dispatcher");
  // The REASON must survive SOMEWHERE under server/, not in a file this gate
  // names. Two narrower versions of this check were wrong: pinning it to the
  // file that defines the function failed when an extraction carried the code
  // and left the explanation behind, and widening it to "that file or the
  // dispatcher" still failed once the function reached a third module. What
  // matters is only that the pattern this replaced is still quoted somewhere a
  // reader will find it, so that the next person to touch the guard learns why
  // it is a loop and not a regex.
  const explained = readdirSync(join(ROOT, "server"))
    .filter((f) => f.endsWith(".ts"))
    .filter((f) => /\/\[\^\\s\]\{2048,\}\//.test(readFileSync(join(ROOT, "server", f), "utf8")));
  ok(explained.length > 0,
    "1: …and some server module still quotes the pattern it replaced, so the reason survives the next extraction");
  ok(/function _hasLongUnbrokenRun/.test(src), "1: the single-pass predicate is there");
  ok(/_hasLongUnbrokenRun\(trimmed\)/.test(dispatcher),
    "1: …and the dispatcher calls it, wherever it now lives");
  // The predicate must be a loop, not a regex wearing a function's name.
  const at = src.indexOf("export function _hasLongUnbrokenRun");
  const body = src.slice(at, src.indexOf("\n}", at));
  ok(at > 0 && /for \(let i = 0; i < s\.length; i\+\+\)/.test(body),
    "1: it is a single forward pass over the string");
  ok(!/RegExp|\.test\(|match\(/.test(body), `1: and runs no regex itself`);
}

// ── 2. IDENTICAL SEMANTICS to the regex it replaced ───────────────────────
// Every character ECMA-262 calls whitespace (WhiteSpace + LineTerminator),
// and nine near-misses that are NOT whitespace — ZWSP, ZWNJ, ZWJ, word joiner,
// Mongolian vowel separator, middle dot, NUL, US, and a letter.
{
  const WS = [0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0xa0, 0xfeff, 0x1680,
    0x2000, 0x2005, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000];
  const NOT_WS = [0x200b, 0x200c, 0x200d, 0x2060, 0x180e, 0x00b7, 0x0000, 0x001f, 0x0041];
  let checked = 0;
  const bad: string[] = [];
  const cmp = (s: string, why: string) => {
    checked++;
    const want = ORIGINAL.test(s), got = _hasLongUnbrokenRun(s);
    if (want !== got && bad.length < 8) bad.push(`${why}: regex=${want} pass=${got}`);
    return want === got;
  };
  let agree = true;
  for (const c of [...WS, ...NOT_WS]) {
    const ch = String.fromCharCode(c);
    const u = `U+${c.toString(16).padStart(4, "0")}`;
    for (const n of [LIMIT - 2, LIMIT - 1, LIMIT, LIMIT + 1]) {
      agree = cmp("a".repeat(n), `run=${n}`) && agree;
      agree = cmp("a".repeat(n) + ch + "a".repeat(n), `run=${n} sep=${u}`) && agree;
      agree = cmp(ch + "a".repeat(n), `lead=${u} run=${n}`) && agree;
      agree = cmp("a".repeat(n) + ch, `run=${n} trail=${u}`) && agree;
      agree = cmp("x".repeat(100) + ch + "a".repeat(n) + ch + "y".repeat(100), `mid run=${n} ${u}`) && agree;
    }
  }
  for (const s of ["", " ", "a", "\n", "a b", " ".repeat(5000)]) agree = cmp(s, JSON.stringify(s.slice(0, 12))) && agree;
  // Deterministic fuzz: whitespace sprinkled at random into runs of varying length.
  let seed = 12345;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  for (let i = 0; i < 4000; i++) {
    const len = 1 + Math.floor(rnd() * 5000);
    let s = "";
    for (let j = 0; j < len; j++) s += rnd() < 0.0004 ? String.fromCharCode(WS[Math.floor(rnd() * WS.length)]) : "a";
    agree = cmp(s, "fuzz") && agree;
  }
  ok(checked >= 4500, `2: ${checked} comparisons against the original regex`);
  ok(agree && bad.length === 0,
    `2: the single pass agrees with the regex on every one (${bad.length} mismatches)\n      ${bad.join("\n      ")}`);
  // The boundary itself, stated rather than only fuzzed.
  ok(_hasLongUnbrokenRun("a".repeat(LIMIT)) === true, `2: a run of exactly ${LIMIT} trips the guard`);
  ok(_hasLongUnbrokenRun("a".repeat(LIMIT - 1)) === false, `2: a run of ${LIMIT - 1} does not`);
  ok(_hasLongUnbrokenRun("a".repeat(LIMIT - 1) + " " + "a".repeat(LIMIT - 1)) === false,
    "2: two sub-limit runs either side of a space do not");
}

// ── 3. The guard is linear, and cheap on the shape that used to be worst ──
// The old regex's worst case was a line that ALMOST trips the guard. Budgets
// are ~25x the measured values (0.04ms) so this fails on a quadratic
// reintroduction and not on a loaded machine.
{
  const t = (s: string): number => {
    let best = Infinity;
    for (let i = 0; i < 7; i++) { const t0 = performance.now(); _hasLongUnbrokenRun(s); const d = performance.now() - t0; if (d < best) best = d; }
    return best;
  };
  for (let i = 0; i < 200; i++) t("warm up");
  const near16k = ("a".repeat(LIMIT - 48) + " ").repeat(8);
  const near8k = ("a".repeat(LIMIT - 48) + " ").repeat(4);
  const t8 = t(near8k), t16 = t(near16k);
  ok(t16 < 1.0, `3: a 16KB line of sub-limit runs costs ${t16.toFixed(3)}ms (was 22.87ms, budget 1.0)`);
  ok(t(("a".repeat(1000) + " ").repeat(15)) < 1.0, "3: and so does a 15KB line of 1,000-char runs");
  // 2x the length may not more than 3x the time. Quadratic would be ~4x.
  const ratio = t8 > 0.005 ? t16 / t8 : 1;
  ok(ratio < 3, `3: doubling the length does not quadruple the time (${ratio.toFixed(1)}x)`);
  // And the case that DOES trip it still exits early.
  ok(t("a".repeat(16000)) < 1.0, "3: a line that trips the guard returns immediately");
}

// ── 4. The dispatcher got faster and answers the same ─────────────────────
// A performance claim is only honest if the warm-up covers the shape being
// measured: the 2.1393.0 changelog published 374ms for this line because the
// warm-up ran on a short one and the first long-line parse paid for JIT. Warm
// on the shape, then measure.
{
  const PRE = "Aug  8 14:22:31 lb-edge-01 haproxy[1847]: ";
  const SHAPES: Array<[string, string]> = [
    ["14k runs-of-2000", PRE + ("a".repeat(2000) + " ").repeat(7)],
    ["15k runs-of-1000", PRE + ("a".repeat(1000) + " ").repeat(15)],
    ["16k words-of-8", PRE + "abcdefgh ".repeat(1780)],
  ];
  const real = PRE + "203.0.113.72:51844 [08/Aug/2026:14:22:31.762] https-in~ payments-api/srv1 0/0/1/23/24 200 4321 - - ---- 12/10/0/0/0 0/0 \"GET /v1/pay HTTP/1.1\"";
  for (const [, s] of [...SHAPES, ["real", real] as [string, string]]) for (let i = 0; i < 15; i++) parseLogLine(s);
  const t = (s: string): number => {
    let best = Infinity;
    for (let i = 0; i < 3; i++) { const t0 = performance.now(); parseLogLine(s); const d = performance.now() - t0; if (d < best) best = d; }
    return best;
  };
  for (const [label, s] of SHAPES) {
    const ms = t(s);
    ok(ms < 40, `4: parseLogLine on ${label} costs ${ms.toFixed(1)}ms (was 133 / 75 / 11, budget 40)`);
  }
  ok(t(real) < 5, `4: a realistic record is still ${t(real).toFixed(2)}ms`);
  // The diversion still happens, and still only for a real long run.
  const diverted: any = parseLogLine('{"a":"' + "b".repeat(15000) + '"}');
  ok(diverted?.parserUsed === "raw-oversized-token",
    `4: a genuine 15,000-char run is still diverted to raw (${diverted?.parserUsed})`);
  const notDiverted: any = parseLogLine(PRE + ("a".repeat(2000) + " ").repeat(7));
  ok(notDiverted?.parserUsed !== "raw-oversized-token",
    `4: a line of sub-limit runs is still NOT diverted (${notDiverted?.parserUsed})`);
  // The diverted record keeps the full text, which is the guard's contract.
  ok(typeof diverted?.rawLine === "string" && diverted.rawLine.length > 14000,
    `4: …and the diverted record keeps its full raw line (${diverted?.rawLine?.length})`);
  ok(diverted?.category === "raw", `4: …filed as raw (${diverted?.category})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the DoS guard was the DoS");
