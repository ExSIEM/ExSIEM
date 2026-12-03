/** ExSIEM — release regression test. */
/**
 * The macOS ASL dispatch gate costs time linear in the line.
 *
 * The gate was `/^<date> <time>.*\s+[\w.]+\.[\w.]+:\s/` and ran BEFORE its cheap
 * `com.apple` literal. On a line that opens with a date and then carries a long
 * run of whitespace — `2023-01-01 00:00:00,123 ERROR ` + 16,000 tabs — `.*\s+`
 * backtracked over every split of the run: ~170 ms for one line, on the parser
 * thread, from any sender. The literal now runs first, and the `token:` test can
 * only start at whitespace, so it is linear even when `com.apple` is present.
 *
 * The bound is generous (a slow runner passes it by a wide margin) and still
 * fails the old gate by several times; a real ASL line must keep parsing.
 *
 * Run: npx tsx tests/macos-asl-gate-is-linear.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { parseLogLine } from "../server/logParsers";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const real = "2026-08-09 14:22:31.123 -0700 com.apple.securityd: authentication failed for user jdoe from 10.1.2.3";
const r: any = parseLogLine(real);
ok(r.source === "com.apple.securityd" && r.user === "jdoe", `a real ASL line still reaches the macOS parser  [${r.parserUsed} ${r.source} ${r.user}]`);

const hostile = [
  ["no com.apple", "2023-01-01 00:00:00,123 ERROR " + "\t".repeat(16000) + "!"],
  ["com.apple present", "2023-01-01 00:00:00,123 ERROR com.apple " + "\t".repeat(16000) + "!"],
  ["com.apple, spaces and a dotted token", "2023-01-01 00:00:00 com.apple " + "a.b ".repeat(4000) + " ".repeat(8000) + "!"],
];
for (const [label, line] of hostile) {
  parseLogLine(line);                                     // warm (and fill any per-line caches)
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const t0 = process.hrtime.bigint();
    parseLogLine(line + " ".repeat(i + 1));               // defeat a whole-line memo
    best = Math.min(best, Number(process.hrtime.bigint() - t0) / 1e6);
  }
  ok(best < 60, `${label}: ${line.length} chars parsed in ${best.toFixed(1)} ms (<60; the old gate took ~170 ms)`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
