/** ExSIEM — release regression test. */
/**
 * The agent's multilineStartPattern goes through the ReDoS guard.
 *
 * exsiem-multiline.js compiled config.multilineStartPattern with a bare
 * `new RegExp(...)` and .test()ed it against every tailed line on the agent's
 * one event loop. The lines come from whatever writes the tailed file — a web
 * server's access log carries attacker-chosen text — so a catastrophic pattern
 * plus one long line froze the agent: no heartbeats, no spool delivery, no
 * active response. Every sibling path (pipeline rules, predetect, threatscan,
 * credguard, and the server's syslog multiline path) already refused such
 * patterns; this one did not. Found in the Semgrep triage
 * (detect-non-literal-regexp, docs/SEMGREP_TRIAGE.md).
 *
 * Run: npx tsx tests/agent-multiline-start-pattern-redos.test.ts
 */
import { createRequire } from "node:module";

const require2 = createRequire(import.meta.url);
const { createMultilineJoiner, MULTILINE_DEFAULT_START } = require2("../agent/exsiem-multiline.js");

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const warnings: string[] = [];
const origWarn = console.warn;
console.warn = (...a: unknown[]) => { warnings.push(a.map(String).join(" ")); };

try {
  // 1. A catastrophic pattern is refused, and one hostile line costs nothing.
  const out: string[] = [];
  const j = createMultilineJoiner((l: string) => out.push(l), "(a+)+$", { flushMs: 10_000 });
  const hostile = "a".repeat(24) + "!";
  const t0 = process.hrtime.bigint();
  j.push(hostile);
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  j.flush();
  ok(ms < 100, `a hostile line against "(a+)+$" is handled in ${ms.toFixed(1)} ms (< 100 ms)`);
  ok(warnings.some((w) => /multilineStartPattern refused/.test(w) && /catastrophic/.test(w)),
    "the refusal is logged with its reason");
  ok(out.length === 1 && out[0] === hostile, "the line is still delivered (default heuristic in force)");

  // 2. The other catastrophic shapes the guard knows are refused too.
  for (const p of ["(a|a)*$", "(.*a){3}$", "\\d+\\d+x", ".*a.*a.*b"]) {
    warnings.length = 0;
    createMultilineJoiner(() => {}, p);
    ok(warnings.some((w) => /refused/.test(w)), `refused: ${p}`);
  }

  // 3. A sane operator pattern still works — the guard does not disable the feature.
  warnings.length = 0;
  const got: string[] = [];
  const k = createMultilineJoiner((l: string) => got.push(l), "^\\d{4}-\\d{2}-\\d{2} ", { flushMs: 10_000 });
  k.push("2026-11-05 ERROR boom");
  k.push("    at com.example.Foo.bar(Foo.java:1)");
  k.push("2026-11-05 INFO next");
  k.flush();
  ok(warnings.length === 0, "a safe pattern is accepted without a warning");
  ok(got.length === 2 && got[0] === "2026-11-05 ERROR boom\n    at com.example.Foo.bar(Foo.java:1)",
    "and joins the continuation line onto its event");

  // 4. No pattern → the built-in heuristic, unchanged.
  ok(MULTILINE_DEFAULT_START instanceof RegExp, "default heuristic is exported unchanged");
} finally {
  console.warn = origWarn;
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
