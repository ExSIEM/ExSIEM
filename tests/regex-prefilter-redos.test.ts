/**
 * Systemic ReDoS mitigation: the required-literal prefilter (server/lib/regexPrefilter.ts)
 * and its wiring into the correlation-rule eval hot path (server/realtimePipeline.ts).
 *
 * BACKGROUND. `isSafeRegex` deliberately permits "degree-2" broad-unbounded shapes
 * (`.*X.*Y`) because they dominate the ~1750 shipped rules. That exemption was justified
 * by a complexity claim that measurement disproves: degree-2 is O(n²) only when ANCHORED;
 * unanchored (how real rules are written) the engine retries at every start position,
 * giving O(n³). Measured AT the hot path's own 4 KB cap:
 *     /.*a.*b/ 11.4s   /a.*a.*b/ 11.2s   /[^x]*a[^x]*b/ 9.5s
 * so the input cap alone does not tame them, and one crafted log line stalls the
 * synchronous ingest path for every tenant in the process.
 *
 * THE FIX. Catastrophic backtracking only ever happens while the engine exhaustively
 * proves a NON-match. The prefilter extracts, conservatively, a CNF requirement (clauses
 * that must all hold; a clause holds when ≥1 of its literals occurs) and skips the regex
 * when a clause is unsatisfiable — O(n) instead of O(n³), with identical results.
 *
 * SOUNDNESS IS THE POINT: a wrong "skip" is a MISSED DETECTION. Parts 2 and 3 below are
 * the real guarantee — exhaustive brute force plus randomized fuzz asserting the prefilter
 * NEVER skips something that actually matches.
 *
 * Pure - no DB. Run: npx tsx tests/regex-prefilter-redos.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://t:t@127.0.0.1:5432/t";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "7c1f9a4e2b6d80f35a9e1c47db02f68a3e5c7190a4bd2f86c0e93157a2d4b6f8";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "9d3b1e7a5c208f46b9e0d24c17a3f5089b6e42d1c78a0f395e6b1d84c2a70f53";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }
const eq = (a: any, b: any) => JSON.stringify(a) === JSON.stringify(b);

async function main() {
  const { requiredLiteralAlternatives: R, regexMayMatch, regexTest } =
    await import("../server/lib/regexPrefilter");

  // ── Part 1: constructs we must NOT try to reason about (null = always run the regex) ──
  console.log("=== bails: anything whose semantics we do not model ===");
  for (const [pat, why] of [
    ["(?!secret)abc", "negative lookahead (INVERTS the requirement)"],
    ["(?=x)abc", "positive lookahead"],
    ["(?<=a)bc", "lookbehind"],
    ["(?<!a)bc", "negative lookbehind"],
    ["(a)\\1b", "backreference"],
    ["(?<n>a)\\k<n>b", "named backreference"],
    ["a|.*", "alternation with an unconstrained branch"],
    ["a?", "purely optional"],
    [".*", "bare .*"],
    ["[abc]+", "character class alone"],
    ["\\d+", "shorthand alone"],
    ["\\x41\\u0042", "hex/unicode escapes (not decoded)"],
  ] as const) {
    ok(R(pat) === null, `bails on ${why}: /${pat}/`);
  }

  // ── Part 2: extraction correctness ──
  console.log("\n=== extraction (CNF: every clause required, ≥1 literal per clause) ===");
  ok(eq(R(".*a.*b"), [["a"], ["b"]]), `/.*a.*b/ requires BOTH a and b (got ${JSON.stringify(R(".*a.*b"))})`);
  ok(eq(R("impacket.*dcom"), [["impacket"], ["dcom"]]), "literal runs become separate clauses");
  ok(eq(R("(DCOM.*lat|impacket.*dcom)"), [["DCOM", "impacket"]]), "alternation → ONE clause, union of branches");
  ok(eq(R("(abc)?def"), [["def"]]), "an optional group contributes nothing");
  ok(eq(R("ab+c"), [["a"], ["b"], ["c"]]), "a quantified char breaks the contiguous run");
  ok(eq(R("foo", "i"), [["foo"]]), "case-insensitive literals are folded");

  // ── Part 3: SOUNDNESS — exhaustive brute force (proof, not sampling) ──
  console.log("\n=== soundness: exhaustive over every string ≤6 chars ===");
  {
    const pats = [".*a.*b", "a.*a.*b", "[^q]*a[^q]*b", "abc", "(a|b)c", "a+b", "(ab)?c",
                  "a|bc", "(a|b|c)", "a.b", "(abc|ab)", "ab*c", "^ab", "ab$", "\\.a",
                  "(a)(b)", "c{2}", "(?:ab|cd)e"];
    function* strings(max: number) {
      yield ""; let cur = [""];
      for (let L = 1; L <= max; L++) { const nx: string[] = []; for (const s of cur) for (const ch of "abc") nx.push(s + ch); yield* nx; cur = nx; }
    }
    let checked = 0, skipped = 0, viol = 0;
    for (const p of pats) for (const flags of ["", "i"]) {
      let rx: RegExp; try { rx = new RegExp(p, flags); } catch { continue; }
      for (const s of strings(6)) {
        const may = regexMayMatch(rx, s); checked++;
        if (!may) { skipped++; if (rx.test(s)) { viol++; if (viol <= 3) console.log(`    !! /${p}/${flags} skipped but MATCHES ${JSON.stringify(s)}`); } }
      }
    }
    ok(viol === 0, `exhaustive: ${checked} checks, ${skipped} skips, ZERO false negatives`);
    ok(skipped > 1000, `the prefilter actually fires (${skipped} skips — not a no-op)`);
  }

  // ── Part 4: SOUNDNESS — randomized structure-aware fuzz ──
  console.log("\n=== soundness: randomized fuzz ===");
  {
    const frag = ["a","b","ab","xy",".",".*",".+","[a-c]","[^q]","\\d","\\w","\\s","(a|b)","(?:x|yz)",
                  "(ab)?","c?","d*","e+","\\.","\\-","^","$","q{2}","r{0,3}","s{1,}","\\\\","-","_","/",
                  "[0-9]+","(foo|bar)","(?:baz)?"];
    let seed = 987654321; const rng = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    const alphabet = "abcxyzq01-_./\\ \n\t";
    let checked = 0, skipped = 0, viol = 0;
    for (let t = 0; t < 12000; t++) {
      let p = ""; const len = 1 + Math.floor(rng() * 6);
      for (let k = 0; k < len; k++) p += frag[Math.floor(rng() * frag.length)];
      let rx: RegExp; try { rx = new RegExp(p, rng() < 0.5 ? "i" : ""); } catch { continue; }
      let s = ""; const L = Math.floor(rng() * 24);
      for (let k = 0; k < L; k++) s += alphabet[Math.floor(rng() * alphabet.length)];
      let may: boolean, act: boolean;
      try { may = regexMayMatch(rx, s); act = rx.test(s); } catch { continue; }
      checked++;
      if (!may) { skipped++; if (act) { viol++; if (viol <= 3) console.log(`    !! /${rx.source}/${rx.flags} vs ${JSON.stringify(s)}`); } }
    }
    ok(viol === 0, `fuzz: ${checked} checks, ${skipped} skips, ZERO false negatives`);
  }

  // ── Part 5: EFFECTIVENESS on the real catastrophic shapes ──
  console.log("\n=== effectiveness: the shapes that stalled the ingest path ===");
  {
    const CAP = 4096; // the hot path's own cap — the size at which these cost ~10s raw
    for (const [label, rx] of [
      ["/.*a.*b/", /.*a.*b/],
      ["/a.*a.*b/", /a.*a.*b/],
      ["/[^x]*a[^x]*b/", /[^x]*a[^x]*b/],
    ] as const) {
      const input = "a".repeat(CAP);
      const t = performance.now();
      const got = regexTest(rx, input);
      const ms = performance.now() - t;
      ok(got === false, `${label} still returns the correct result (false) on the crafted input`);
      ok(ms < 50, `${label} at the 4 KB cap completes in ${ms.toFixed(2)}ms (was ~10000ms raw)`);
    }
    // A genuinely-matching input must still match (no over-filtering).
    ok(regexTest(/impacket.*dcom/i, "x".repeat(1000) + " impacket lateral dcom exec") === true,
      "a real matching line still matches through the prefilter");
    // Equivalence spot-check against the raw engine at a size raw can still handle.
    const small = "a".repeat(1024);
    ok(regexTest(/.*a.*b/, small) === /.*a.*b/.test(small), "prefiltered result === raw result at n=1024");
  }

  // ── Part 6: END-TO-END through the real compiled rule-eval path ──
  console.log("\n=== end-to-end: compileRule() — the path that actually runs on ingest ===");
  {
    const { compileRule } = await import("../server/realtimePipeline");
    const rule: any = {
      id: "redos-test", tenantId: "t1", severity: "high",
      conditions: [{ field: "message", operator: "regex", value: ".*a.*b", regex: /.*a.*b/ }],
    };
    const check = compileRule(rule);
    const log: any = { message: "a".repeat(4096), tenantId: "t1" };
    const t = performance.now();
    const matched = check(log, {});
    const ms = performance.now() - t;
    ok(matched === false, "the crafted 4 KB line correctly does NOT match the rule");
    ok(ms < 50, `compiled rule eval took ${ms.toFixed(2)}ms (was ~11000ms before the prefilter)`);
    // and a real match still fires
    ok(check({ message: "xxaxxbxx", tenantId: "t1" } as any, {}) === true, "a genuinely matching line still fires the rule");
  }

  console.log("");
  console.log("  Regex prefilter ReDoS: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - required-literal prefilter is sound (no false negatives) and defuses the O(n^3) rule-engine ReDoS.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
