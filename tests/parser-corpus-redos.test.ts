/**
 * ReDoS regression gate for the BUILT-IN parser corpus (server/logParsers.ts).
 *
 * The ~13,900 vendor parser regexes in logParsers.ts are compiled as literal
 * `RegExp` objects — they NEVER pass through the `isSafeRegex` guard that screens
 * untrusted custom-parser / correlation-rule patterns (that path is covered by
 * tests/custom-parser-redos.test.ts and tests/redos-polynomial-dynamic.test.ts).
 * So a catastrophic-backtracking regex committed into the built-in corpus would
 * hang the single-threaded ingest loop for every tenant with no guard to catch it.
 *
 * An empirical sweep (workers, 6–8 KB adversarial inputs, growth-exponent scaling)
 * established the current corpus has ZERO exponential and ZERO super-quadratic
 * regexes: the worst literals are clean O(n²) unanchored key=value scanners
 * (exponent ≈ 2.0), and even those are bounded on the hot path by TWO layers —
 * `_MAX_PARSE_BYTES` (16 KB line cap) and `LONG_UNBROKEN_RUN` (any ≥2048-char
 * delimiter-free run is routed to raw normalization BEFORE the vendor chain). This
 * test locks that in three ways so a future parser edit cannot silently regress it:
 *
 *   A. DETERMINISTIC corpus scan — every regex literal is walked via the TS AST and
 *      screened with the REAL guard functions (hasNestedQuantifier for the
 *      exponential `(a+)+` signature; a narrow adjacent-same-set overlap check for
 *      `\d+\d+`/`.*.*`). The only permitted nested-quantifier literals are two
 *      known-safe "unrolled" disjoint-alternation forms, allow-listed by exact body
 *      with justification; ANY new one fails the gate and forces review.
 *   B. HOT-PATH GUARD invariants (source-invariant) — asserts _MAX_PARSE_BYTES and
 *      LONG_UNBROKEN_RUN exist with safe thresholds and that the LONG_UNBROKEN_RUN
 *      short-circuit runs BEFORE the vendor parser chain in parseLogLineInternal.
 *   C. BEHAVIORAL proof — parseLogLine() on the worst adversarial 16–20 KB lines
 *      returns fast (generous ceilings; real is <10 ms) and classifies the long-run
 *      case as raw-oversized-token, proving the short-circuit fires end-to-end.
 *
 * Self-contained (dummy DB/secret env; no live DB).
 * Run:  npx tsx tests/parser-corpus-redos.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, resolve } from "path";
import ts from "typescript";

const __dirname_ = dirname(fileURLToPath(import.meta.url));
// The parser corpus is the dispatch barrel plus the mechanically-split pack
// modules under server/parsers/ — every regex literal in any of them ships.
const PARSER_FILES = [
  resolve(__dirname_, "../server/logParsers.ts"),
  ...readdirSync(resolve(__dirname_, "../server/parsers"))
    .filter((f) => f.endsWith(".ts")).sort()
    .map((f) => resolve(__dirname_, "../server/parsers", f)),
];

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log("  ✅", msg); }
  else { failed++; failures.push(msg); console.log("  ❌", msg); }
};

// Two nested-quantifier literals that hasNestedQuantifier conservatively flags but
// which are the classic SAFE "unrolled loop" form — the alternatives / repetitions
// are separated by a disjoint required token, so there is no backtracking ambiguity
// (empirically flat <0.2 ms up to n=8000). Allow-listed by EXACT body; a new
// nested-quantifier regex will not match either and must be reviewed & justified.
const KNOWN_SAFE_NESTED = new Set<string>([
  // RFC5424 structured-data: (?:[^\]\\]|\\.)* — alternatives disjoint on first char
  // ([^\]\\] excludes '\', \\. requires it) inside \[...\], then + over bracket groups.
  "^<(\\d{1,3})>(\\d)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(?:-|(?:\\[(?:[^\\]\\\\]|\\\\.)*\\])+)\\s*(.*)",
  // key=multi-word-value: [^\s]+(?:\s+(?!\w+=)[^\s]+)* — repetitions separated by a
  // required \s+ that [^\s]+ cannot match → disjoint, linear.
  "(\\w+)=([^\\s]+(?:\\s+(?!\\w+=)[^\\s]+)*)",
  // IPv6: ([0-9a-fA-F]{1,4}:)+ — bounded inner under an unbounded outer, which IS
  // exponential in the ambiguous case (cf. /(a{1,4})+b/, measured 10.3s at 32
  // chars). Safe HERE because every repetition is anchored by a mandatory ':'
  // that the inner hex class cannot match, so the split points are forced and no
  // backtracking alternative exists. Measured linear: 0ms at 60 chars of 'a', and
  // 0ms on colon-heavy adversarial input ("1:" x 18).
  "\\b(?:(?:[0-9a-fA-F]{1,4}:)+(?::[0-9a-fA-F]{1,4})*(?:[0-9a-fA-F]{1,4})?|::[0-9a-fA-F:]{0,39})\\b",
  // The cloud-service harvest (_RAW_CLOUD_SERVICE, server/parsers/common.ts).
  // The flagged nest is (?:\.[a-z0-9-]+){1,5} — [a-z0-9-] cannot match the '.'
  // that separates each repetition, so the split points are FORCED and there is
  // no backtracking alternative; and the outer count is bounded at 5, so even an
  // ambiguous version of this shape could only be polynomial of degree 5, never
  // exponential. Measured below on dot-dense and label-dense adversarial input.
  //
  // This literal was added by the cloud.* harvest and never allow-listed, so
  // this gate had been failing on main — unseen, because the security-gate lane
  // was already failing at an earlier step and a job stops there.
  "(?:^|[\\s,{\"])(eventSource|serviceName|cloud_service)\"?\\s*[=:]\\s*\"?([a-z][a-z0-9-]*(?:\\.[a-z0-9-]+){1,5})(?=[\"\\s,}\\]]|$)",
  // The email-address witness (_EMAIL_ADDRESS, server/parsers/common.ts). The
  // flagged nest is (?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+ — an
  // unbounded outer + over a group holding an unbounded inner *, which is the
  // shape that CAN be exponential. It is not here, for two independent reasons:
  //
  //   · every outer repetition must begin with a literal '.', and neither
  //     [A-Za-z0-9] nor [A-Za-z0-9-] can match '.', so the split points between
  //     labels are FORCED — there is no alternative partition to backtrack into;
  //   · inside one label, [A-Za-z0-9-]*[A-Za-z0-9] is followed by '.' or $, so a
  //     failure is resolved in a single linear pass over that label.
  //
  // The '@' position is forced too: the prefix class [^\s@<>",;] excludes '@',
  // so there is exactly one way to split address and domain.
  //
  // MEASURED (node, this container), doubling the input and watching the time
  // double — linear, not exponential:
  //     dot-dense  "a@" + "a."×n + "!"      n=800 0.01ms   n=6400 0.09ms
  //     hyphen     "a@" + "a-"×n + "!"      n=800 0.01ms   n=6400 0.06ms
  //     96-char local part + "ab."×n + "_"  n=800 0.03ms   n=6400 0.20ms
  // and at the REAL bound — _addressesUnder only tests captures of at most 160
  // characters — the worst of 600 runs was 0.062ms.
  //
  // Added by the email-section harvest (ac97c8e) and never allow-listed, so this
  // gate had been failing on main, and with it the nine security-gate steps that
  // run after it. That is the second time this exact sequence has happened to
  // this gate; the C4 inputs below now reach THIS nest as well.
  "^[^\\s@<>\",;]{1,96}@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$",
  // The Windows SID witness (server/parsers/common.ts, the user_sid harvest).
  // Flagged nest: (?:-\d+)* — an unbounded outer over an unbounded \d+. Safe for
  // the same forced-split reason as the two entries above: every repetition must
  // begin with a literal '-', which \d cannot match, so the sub-authority
  // boundaries are fixed and there is no alternative partition to backtrack
  // into. MEASURED, doubling the input: "S-1-5" + "-21"×n + "!" takes 0.01 ms at
  // n=800 and 0.11 ms at n=6400; a single long sub-authority 0.00 → 0.03 ms. The
  // capture that feeds it is bounded at 80 characters ([0-9-]{1,80}?), where the
  // worst of 600 runs was 0.033 ms.
  "^S-1-\\d+(?:-\\d+)*$",
]);

async function main() {
  // Real guard implementations — single source of truth, so the gate tracks the
  // shipped detector rather than a drifting copy.
  const { hasNestedQuantifier } = await import("../server/customParserEngine");

  // The barrel (PARSER_FILES[0]) holds the dispatch machinery whose anchors
  // sections B+ inspect; the regex-literal scan walks every parser source file.
  const src = readFileSync(PARSER_FILES[0], "utf8");

  // ── A. Deterministic corpus scan ──────────────────────────────────────────
  console.log("\n── A. Built-in regex corpus: exponential/overlap signature scan ──");
  const nestedHits: { line: string; body: string }[] = [];
  const overlapHits: { line: string; body: string }[] = [];
  let regexCount = 0;
  // Narrow adjacent same-set overlap: \d+\d+, \w+\w+, \S+\S+ (same shorthand repeated
  // with no separating literal) or adjacent .* — genuinely polynomial, no false
  // positive from conservative class masking.
  const NARROW_OVERLAP = /(\\[dwsSDW])[+*]\1[+*]|\.\*\.\*/;
  for (const file of PARSER_FILES) {
    const fileSrc = file === PARSER_FILES[0] ? src : readFileSync(file, "utf8");
    const sf = ts.createSourceFile(file, fileSrc, ts.ScriptTarget.Latest, true);
    const tag = file.replace(/^.*\/server\//, "server/");
    const walk = (node: ts.Node) => {
      if (node.kind === ts.SyntaxKind.RegularExpressionLiteral) {
        const m = (node as ts.RegularExpressionLiteral).text.match(/^\/(.*)\/([a-z]*)$/s);
        if (m) {
          regexCount++;
          const body = m[1];
          const line = `${tag}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`;
          if (hasNestedQuantifier(body)) nestedHits.push({ line, body });
          if (NARROW_OVERLAP.test(body)) overlapHits.push({ line, body });
        }
      }
      ts.forEachChild(node, walk);
    };
    walk(sf);
  }
  console.log(`  scanned ${regexCount} regex literals`);
  ok(regexCount > 5000, `corpus scan reached the full parser set (${regexCount} literals)`);

  const unexpectedNested = nestedHits.filter(h => !KNOWN_SAFE_NESTED.has(h.body));
  for (const h of unexpectedNested) {
    console.log(`     ⚠ L${h.line}  /${h.body.length > 120 ? h.body.slice(0, 120) + "…" : h.body}/`);
  }
  ok(unexpectedNested.length === 0,
    `no unreviewed nested-unbounded-quantifier (exponential-ReDoS) literals (${nestedHits.length} flagged, all allow-listed-safe)`);
  for (const h of overlapHits) {
    console.log(`     ⚠ L${h.line}  /${h.body.length > 120 ? h.body.slice(0, 120) + "…" : h.body}/`);
  }
  ok(overlapHits.length === 0,
    `no narrow adjacent same-set overlap literals (\\d+\\d+, .*.*)`);

  // ── B. Hot-path length-guard invariants ───────────────────────────────────
  console.log("\n── B. Ingest hot-path length guards present & ordered ──");
  // The guards moved into their own bounded module (server/logParseGuards.ts)
  // when logParsers went past the size ratchet. Read BOTH: the declarations are
  // there, the ordering they must keep is here. Which file declares them is
  // followed from the import rather than assumed, so another move does not make
  // this gate quietly stop checking anything.
  const guardsPath = /from "\.\/(logParseGuards)"/.exec(src)?.[1];
  const guardsSrc = guardsPath ? readFileSync(resolve(__dirname_, "../server", `${guardsPath}.ts`), "utf8") : "";
  ok(guardsSrc !== "" || /const\s+_MAX_PARSE_BYTES/.test(src),
    `the length guards are readable${guardsPath ? ` (server/${guardsPath}.ts)` : " (declared in logParsers.ts)"}`);
  const decl = guardsSrc || src;
  const maxBytesMatch = decl.match(/const\s+_MAX_PARSE_BYTES\s*=\s*(\d+)/);
  ok(!!maxBytesMatch, "_MAX_PARSE_BYTES is defined");
  if (maxBytesMatch) {
    const v = parseInt(maxBytesMatch[1], 10);
    ok(v > 0 && v <= 65536, `_MAX_PARSE_BYTES bounds line length to a safe cap (${v} ≤ 65536)`);
  }
  // The guard used to be `const LONG_UNBROKEN_RUN = /[^\s]{2048,}/` tested
  // inline, and these three checks pinned that spelling. It was refactored into
  // a hand-rolled linear scan — which is BETTER, because a `[^\s]{2048,}`
  // regex is itself in the class of patterns this file exists to police — and
  // the three checks went red on the improvement while the behavioural half
  // below stayed green. So find the guard by what it DOES: the short-circuit
  // that returns `parserUsed: "raw-oversized-token"`, whatever it is called.
  const guardName = /if \(([A-Za-z_][A-Za-z0-9_]*)\([^)]*\)\) \{[\s\S]{0,900}?parserUsed: "raw-oversized-token"/.exec(src)?.[1] ?? "";
  ok(guardName !== "", `the delimiter-free-run guard is identifiable from its short-circuit (${guardName || "NOT FOUND"})`);
  const limitMatch = decl.match(/const\s+_?LONG_RUN_LIMIT\s*=\s*(\d+)/)
    ?? decl.match(/const\s+LONG_UNBROKEN_RUN\s*=\s*\/\[\^\\s\]\{(\d+),\}\//);
  ok(!!limitMatch, "…and its threshold is a named constant");
  if (limitMatch) {
    const thr = parseInt(limitMatch[1], 10);
    ok(thr > 0 && thr <= 2048, `the delimiter-free-run threshold bounds the O(n²) window (${thr} ≤ 2048)`);
  }
  // The scan itself must stay regex-free: the whole point of replacing the
  // old `[^\s]{2048,}` literal was that a quantified negated class over an
  // adversarial line is the hazard, not the cure.
  if (guardName) {
    const guardBody = new RegExp(`function ${guardName}\\b[\\s\\S]*?\\n\\}`).exec(decl)?.[0] ?? "";
    ok(guardBody !== "", `${guardName}'s body is readable`);
    ok(guardBody !== "" && !/\/[^/\n]*\{\d+,\}?[^/\n]*\//.test(guardBody),
      `${guardName} finds the run without a quantified regex of its own`);
  }
  // Ordering: within parseLogLineInternal, the truncation and the guard must
  // both precede the vendor parser chain (the exported parseLogLine dispatcher
  // that follows it). Anchored on the guard's CALL, found above.
  const fnStart = src.indexOf("function parseLogLineInternal");
  const truncIdx = src.indexOf("_MAX_PARSE_BYTES", fnStart);
  const guardIdx = guardName ? src.indexOf(`${guardName}(`, fnStart) : -1;
  const exportIdx = src.indexOf("export function parseLogLine(", fnStart);
  ok(fnStart >= 0 && truncIdx > fnStart && guardIdx > truncIdx,
    "line truncation precedes the delimiter-free-run short-circuit inside parseLogLineInternal");
  ok(guardIdx > 0 && exportIdx > guardIdx,
    "the short-circuit runs before the vendor parser chain / parseLogLine dispatcher");

  // ── C. Behavioral proof on adversarial lines ───────────────────────────────
  console.log("\n── C. parseLogLine() stays fast on adversarial input ──");
  const { parseLogLine } = await import("../server/logParsers");
  const timeParse = (line: string): number => {
    const t = process.hrtime.bigint();
    parseLogLine(line);
    return Number(process.hrtime.bigint() - t) / 1e6;
  };

  // C1: 20 KB single delimiter-free run → LONG_UNBROKEN_RUN must short-circuit.
  const longRun = "A".repeat(20000);
  const r1 = parseLogLine(longRun);
  const t1 = timeParse(longRun);
  console.log(`  C1 long delimiter-free run: ${t1.toFixed(1)}ms → parserUsed="${r1.parserUsed}"`);
  ok(r1.parserUsed === "raw-oversized-token", "20 KB delimiter-free run short-circuits to raw-oversized-token");
  ok(t1 < 250, `20 KB delimiter-free run parses in <250ms (${t1.toFixed(1)}ms)`);

  // C2: 16 KB of ~2000-char runs separated by single spaces — passes LONG_UNBROKEN_RUN
  // (no run ≥2048) so it DOES reach the O(n²) key=value extractors; the 16 KB cap must
  // keep it bounded. Generous ceiling vs CI noise; a real hang is multi-second.
  const nearGuard = (("k=" + "v".repeat(1990) + " ").repeat(8)).slice(0, 16000);
  const t2 = timeParse(nearGuard);
  console.log(`  C2 near-guard O(n²) worst case: ${t2.toFixed(1)}ms`);
  ok(t2 < 1000, `16 KB near-guard adversarial line parses in <1000ms (${t2.toFixed(1)}ms)`);

  // C3: an all-'a' 16 KB line with spaces every 40 chars (many short key=value-ish
  // tokens) — the common structured-log adversarial shape.
  const manyTokens = (("x=" + "a".repeat(38) + " ").repeat(400)).slice(0, 16000);
  const t3 = timeParse(manyTokens);
  console.log(`  C3 many-short-token line: ${t3.toFixed(1)}ms`);
  ok(t3 < 1000, `16 KB many-short-token line parses in <1000ms (${t3.toFixed(1)}ms)`);

  // C4: EVERY allow-listed nested-quantifier literal must be genuinely linear.
  // (It said "the two" while there were four, which is how a stale count reads
  // when the list grows — the loop below has always covered the whole set.)
  //
  // SHORT-INPUT-FIRST, AND BAIL. This loop used to run one fixed 9,000-character
  // input per shape, which means an allow-listed literal that is actually
  // exponential does not FAIL here — it HANGS, and the lane dies on its
  // timeout-minutes with no finding to read. Demonstrated while adding the email
  // entry below: swapping it for the exponential cousin `(?:[A-Za-z0-9-]+)+` ran
  // past 120 seconds and had to be killed. That is the same lesson
  // tests/correlation-regex-budget-terminates.test.ts records about the runtime
  // probe — "a pattern whose cost explodes with input length trips the budget
  // while the input is still tiny" — which this gate had never learned. Each
  // shape is now a FUNCTION of length, walked shortest-first, and the walk stops
  // at the first length over budget, so the same cousin fails in milliseconds.
  console.log("\n── C4. Allow-listed nested-quantifier literals are linear ──");
  const C4_BUDGET_MS = 50;
  // The ladder stops at the hot path's OWN delimiter-free-run threshold, read
  // from the source above rather than restated. Every shape below is a single
  // unbroken token, and a line carrying a run that long is short-circuited to
  // `raw-oversized-token` before any parser regex sees it (section C1 measures
  // that at 1.2 ms), so a measurement past the threshold measures an input the
  // ingest path cannot deliver. It is not idle precision: `"S-1-" + "9"×9000 +
  // "x"`, added for the SID witness, drives the key=value literal to 80 ms —
  // that literal is quadratic on a `\w`-dense run with no '=', which is real but
  // unreachable, and failing a linear-literal gate on an unreachable input is
  // how a gate gets its budget raised instead of its finding read.
  const C4_MAX_LEN = limitMatch ? parseInt(limitMatch[1], 10) : 2048;
  const C4_LENGTHS = [16, 32, 64, 128, 256, 512, 1024, C4_MAX_LEN].filter((n) => n <= C4_MAX_LEN);
  // Each shape must be able to reach some literal's nest; a battery that cannot
  // enter the loop it is testing proves nothing about that loop.
  const C4_SHAPES: Array<(n: number) => string> = [
    (n) => "<13>1 " + "[".repeat(n),
    (n) => "k=" + "v ".repeat(Math.ceil(n / 2)),
    (n) => "k=" + "v".repeat(n) + " ".repeat(n),
    (n) => 'cloud_service="' + "a.".repeat(Math.ceil(n / 2)),
    (n) => "cloud_service=" + "a".repeat(n),
    (n) => "serviceName=" + "a.".repeat(Math.ceil(n / 2)) + "!",
    // The email witness is ^-anchored: an input that does not open with a local
    // part and '@' never enters its dotted-label loop at all.
    (n) => "a@" + "a.".repeat(Math.ceil(n / 2)) + "!",
    (n) => "a@" + "a-".repeat(Math.ceil(n / 2)) + "!",
    (n) => "a".repeat(96) + "@" + "ab.".repeat(Math.ceil(n / 3)) + "_",
    (n) => "a@b" + ".".repeat(n),
    // The SID witness is ^-anchored on "S-1-": nothing else enters its loop.
    (n) => "S-1-5" + "-21".repeat(Math.ceil(n / 3)) + "!",
    (n) => "S-1-" + "9".repeat(n) + "x",
  ];
  for (const body of KNOWN_SAFE_NESTED) {
    const rx = new RegExp(body);
    let worst = 0, worstAt = "";
    outer: for (const shape of C4_SHAPES) {
      for (const n of C4_LENGTHS) {
        const input = shape(n);
        const t0 = process.hrtime.bigint();
        rx.test(input);
        const ms = Number(process.hrtime.bigint() - t0) / 1e6;
        if (ms > worst) { worst = ms; worstAt = `${input.slice(0, 24)}… n=${n}`; }
        if (ms > C4_BUDGET_MS) break outer;   // cost already explodes — stop growing it
      }
    }
    ok(worst < C4_BUDGET_MS,
      `allow-listed literal stays linear on adversarial input (${worst.toFixed(2)}ms${worst > C4_BUDGET_MS ? ` at ${worstAt}` : ""}) — /${body.slice(0, 48)}…/`);
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Built-in parser-corpus ReDoS gate: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Built-in parser corpus is free of catastrophic-backtracking regexes and the hot-path guards hold!");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
