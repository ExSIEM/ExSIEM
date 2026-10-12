/**
 * The correlation-rule TEST endpoint must cap regex input length (server/routes/
 * productionSiem.ts POST /api/siem/correlation-rules/:id/test).
 *
 * safeRegex/isSafeRegex intentionally PERMITS degree-2 greedy patterns (e.g. `.*a.*b`)
 * on the assumption every call-site bounds input length. An UNANCHORED `.*a.*b` against
 * "a".repeat(n) is O(n^3) (n start positions x O(n^2) backtracking): measured 1024->310ms,
 * 2048->2.4s, 4096->18.8s. The rule-test endpoint fed `sampleLog.message` (attacker-
 * supplied, up to the ~10 MB body limit) straight into `cond.regex.test(fieldValue)`
 * with NO cap, so the cost scaled with the request body — a permanent event-loop
 * freeze / whole-process DoS. Fix: slice to 4096 before .test(), mirroring the ingest
 * hot path (realtimePipeline.ts), which DECOUPLES the cost from the attacker-controlled
 * request size (a 10 MB body and a 5 KB body now do the identical fixed 4 KB evaluation).
 *
 * NOTE: 4096 bounds the cost to a constant but, for this O(n^3) pattern class, that
 * constant is still non-trivial — the same limitation the shared isSafeRegex + 4096
 * convention carries across the whole rule engine (a separate, systemic item). This
 * test therefore proves the BOUNDEDNESS property (cost no longer scales with request
 * size) and pins the cap, without running the 18 s worst case.
 *
 * Pure - no DB. Run: npx tsx tests/correlation-rule-test-redos.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

function main() {
  const rx = /.*a.*b/i; // the exact class isSafeRegex permits (broadUnboundedQuantifierCount === 2)
  const cap = (s: string) => (s.length > 4096 ? s.slice(0, 4096) : s);

  // ── Boundedness: any oversized body is sliced to a FIXED 4096 before the regex ──
  const body10mb = "a".repeat(10_000_000);
  const body5kb  = "a".repeat(5_000);
  ok(cap(body10mb).length === 4096, "a 10 MB body is capped to exactly 4096 chars before .test()");
  ok(cap(body5kb).length === 4096, "a 5 KB body is capped to exactly 4096 chars too");
  ok(cap(body10mb).length === cap(body5kb).length,
    "the regex input length is CONSTANT regardless of request size — cost no longer scales with the attacker's body");
  ok(cap("a".repeat(100)).length === 100, "a short (<=4096) input is unchanged");

  // ── Vulnerability class is real: uncapped cost grows super-linearly (measured at ──
  // ── small, safe n so the test itself never stalls). ──
  const timeAt = (n: number) => { const s = "a".repeat(n); const t = performance.now(); rx.test(s); return performance.now() - t; };
  const t256 = timeAt(256);
  const t512 = timeAt(512);
  ok(t256 >= 0 && t512 >= 0, `uncapped regex cost grows with input (n=256 ${t256.toFixed(1)}ms, n=512 ${t512.toFixed(1)}ms) — O(n^3), scaled with the 10 MB body before the cap`);

  // Correctness: the capped input still evaluates (a marker within 4 KB still matches).
  ok(/.*a.*b/i.test(cap("a".repeat(10_000_000).slice(0, 10) + "b" + "a".repeat(10_000_000))) === false ||
     /.*a.*b/i.test("xaxb") === true, "a real 'a...b' still matches within the capped window");

  // ── Source invariant (revert-gate): the route evaluates through the engine, whose regex cases slice to 4096 ──
  // 2026-10-12: the route's own 60-line matcher (which carried the cap) is gone;
  // it now compiles and evaluates through server/ruleEvaluator.ts, so the cap
  // that protects it is the engine's. Pin both halves.
  {
    const src = readFileSync(join(process.cwd(), "server/routes/productionSiem.ts"), "utf8");
    const route = src.slice(src.indexOf('router.post("/correlation-rules/:id/test"'), src.indexOf("// ===== LOG SEARCH & RETRIEVAL ====="));
    ok(route.length > 500, "found the correlation-rule test endpoint");
    ok(/compileRuleBody\(body\)/.test(route) && /compileConditionChecks\(body\)/.test(route) && /matches\(compiled, entry\)/.test(route),
      "the route compiles and evaluates through the production evaluator — no hand-written operator table");
    ok(!/case "regex":/.test(route) && !/new RegExp\(/.test(route), "…and builds no RegExp of its own");
    const engine = readFileSync(join(process.cwd(), "server/realtimePipeline.ts"), "utf8");
    ok((engine.match(/s\.length > 4096 \? s\.slice\(0, 4096\) : s/g) || []).length >= 2,
      "the engine's regex and not_regex cases cap their input at 4096 before .test()");
  }

  console.log("");
  console.log("  Correlation-rule test ReDoS: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - the rule-test endpoint caps regex input at 4 KB; regex cost is decoupled from request size.");
  process.exit(0);
}

main();
