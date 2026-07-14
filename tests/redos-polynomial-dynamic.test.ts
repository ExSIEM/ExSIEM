/**
 * Dynamic (runtime) ReDoS regression for the POLYNOMIAL backtracking family.
 *
 * Complements tests/custom-parser-redos.test.ts (which covers exponential
 * nested-quantifier patterns like `(a+)+$`) by covering the *polynomial* class
 * `.*a.*a.*b` — the exact family the correlation-rule ReDoS fix (2.167.0) closed
 * when it applied `isSafeRegex` to BOTH `conditions` and `ruleLogic.conditions`.
 * A degree-k pattern with k unbounded `.*`/.+ segments backtracks in ~O(n^k) on a
 * non-matching input; at the ingest slice cap (4096 chars) a degree-3 pattern
 * stalls the single-threaded correlation loop for minutes — a cross-tenant DoS a
 * content_developer could otherwise store via the rule-import/create path.
 *
 * This test (a) empirically demonstrates the super-linear backtracking of an
 * UNGUARDED degree-3 regex — the real hang the guard prevents — and (b) asserts
 * `isSafeRegex` rejects the polynomial family before it can ever compile onto the
 * hot path, while still allowing legitimate bounded/degree-1 patterns.
 *
 * Self-contained (dummy DB/secret env + isSafeRegex; no live DB).
 * Run:  npx tsx tests/redos-polynomial-dynamic.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log("  ✅", msg); }
  else { failed++; failures.push(msg); console.log("  ❌", msg); }
};

// Best-of-N wall time (ms) for one regex .test() on a crafted non-matching input.
function backtrackMs(rx: RegExp, n: number): number {
  const s = "a".repeat(n); // no trailing 'b' → forces full backtracking
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const t = process.hrtime.bigint();
    rx.test(s);
    best = Math.min(best, Number(process.hrtime.bigint() - t) / 1e6);
  }
  return best;
}

async function main() {
  const { isSafeRegex } = await import("../server/customParserEngine");

  // ── 1. The polynomial family must be REJECTED (the 2.167.0 correlation-rule class) ──
  console.log("\n── polynomial (degree ≥3) patterns must be REJECTED ──");
  for (const p of [".*a.*a.*b", ".*a.*a.*a.*b", ".+a.+a.+b", "\\S*x\\S*x\\S*y"]) {
    ok(!isSafeRegex(p), `rejects polynomial ${p}`);
  }

  // ── 2. Legitimate bounded / low-degree patterns must be ALLOWED (no false positives) ──
  console.log("\n── legitimate patterns must be ALLOWED ──");
  for (const p of [".*a.*b", "error=(\\w+)", "^[0-9]{1,5}$", "user=\\S+", "(GET|POST) /\\S+"]) {
    ok(isSafeRegex(p), `allows legitimate ${p}`);
  }

  // ── 3. Empirical proof the DoS is real: an UNGUARDED degree-3 regex backtracks
  //       super-linearly. This is the hang the guard prevents from reaching the hot path. ──
  console.log("\n── empirical backtracking of an unguarded degree-3 regex (the prevented DoS) ──");
  const evil = /.*a.*a.*b/;
  const t80 = backtrackMs(evil, 80);
  const t160 = backtrackMs(evil, 160);
  const ratio = t160 / Math.max(t80, 0.01);
  console.log(`  n=80 → ${t80.toFixed(2)}ms,  n=160 → ${t160.toFixed(2)}ms,  growth ×${ratio.toFixed(1)} (linear would be ×2)`);
  ok(ratio > 2.5, `doubling input more-than-doubles time (×${ratio.toFixed(1)}) — confirms super-linear (polynomial) backtracking`);

  // ── 4. The guard itself is cheap on the same evil pattern (never the bottleneck). ──
  console.log("\n── the guard is fast on the evil pattern ──");
  const g0 = process.hrtime.bigint();
  for (let i = 0; i < 1000; i++) isSafeRegex(".*a.*a.*b");
  const gms = Number(process.hrtime.bigint() - g0) / 1e6;
  ok(gms < 100, `1000 isSafeRegex checks of the evil pattern in <100ms (took ${gms.toFixed(1)}ms)`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Polynomial-ReDoS guard dynamic tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ All polynomial-ReDoS guard runtime invariants hold!");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
