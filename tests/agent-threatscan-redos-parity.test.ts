/**
 * The YARA-subset regex guard in exsiem-threatscan.js must match exsiem-logpipe.js.
 *
 * threatYaraRules are SERVER-PUSHED and their `regex` strings are .test()'d against file
 * content on the root agent's single event loop, with no execution timeout (JS regexes
 * are not preemptible). threatscan carried only 2 of the 5 backtracking checks logpipe
 * performs, so an alternation-group quantifier like `^([\s\S]|[\s\S])+ZZZZ$` — which has
 * no quantifier INSIDE the parens and no adjacent quantifier pair, and therefore passes
 * both of the checks it had — validated fine and then backtracked forever. Verified: that
 * pattern hangs indefinitely on a 40-BYTE subject. One such rule permanently freezes the
 * EDR agent on every endpoint it is pushed to.
 *
 * Usage: npx tsx tests/agent-threatscan-redos-parity.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const threatscan = readFileSync(join(ROOT, "agent", "exsiem-threatscan.js"), "utf8");
const logpipe = readFileSync(join(ROOT, "agent", "exsiem-logpipe.js"), "utf8");

// The five backtracking checks, as literal source fragments. Both modules must carry all
// five — they are deliberately kept in lockstep.
const CHECKS: Array<[string, RegExp]> = [
  ["nested quantifier inside a group", /\\\(\[\^\)\]\*\[\+\*\]\[\^\)\]\*\\\)/],
  ["adjacent quantifier pair", /\/\[\+\*\]\\s\*\[\+\*\]\//],
  ["alternation-group quantifier", /\\\(\[\^\)\]\*\\\|\[\^\)\]\*\\\)\\s\*\[\+\*\{\]/],
  // The adjacency check is now group-transparent and set-aware (it runs on a
  // copy with group syntax removed and refuses \d+\w+ / [^x]+[^y]+ too, the
  // round-one server bypass); the identical-atom rule survives inside it.
  ["adjacent same-set quantifiers", /\(\\\\\[dwsSDW\]\|\\\[\[\^\\\]\]\*\\\]\)\[\+\*\]\\1\[\+\*\]/],
  ["polynomial greedy degree", /\\\.\\s\*\[\*\+\]\|\\\\\[SDW\]\\s\*\[\*\+\]/],
];
for (const [label, re] of CHECKS) {
  ok(re.test(threatscan), `threatscan carries the "${label}" check`);
  ok(re.test(logpipe), `logpipe carries the "${label}" check (lockstep partner)`);
}

// ── Behavioral: the guard must now REJECT the patterns that used to slip through ──
// Mirrors threatscan's validator exactly (all five checks, in order).
function rejects(src: string): boolean {
  if (/(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(src) || /[+*]\s*[+*]/.test(src)
      || /\([^)]*\|[^)]*\)\s*[+*{]/.test(src)) return true;
  if (/(\\[dwsSDW])[+*]\1[+*]/.test(src) || /\.[*+]\.[*+]/.test(src)
      || /(\[[^\]]*\])[+*]\1[+*]/.test(src)) return true;
  if ((src.match(/(\.\s*[*+]|\\[SDW]\s*[*+]|\[\^[^\]]*\]\s*[*+])/g) || []).length >= 3) return true;
  return false;
}
// The old two-check guard, to prove these genuinely slipped through before.
function oldRejects(src: string): boolean {
  return /(\([^)]*[+*][^)]*\)|\{\d+,?\d*\})\s*[+*{]/.test(src) || /[+*]\s*[+*]/.test(src);
}

const CATASTROPHIC = [
  ["^([\\s\\S]|[\\s\\S])+ZZZZ$", "alternation-group quantifier (hangs on a 40-byte subject)"],
  ["(a|a)+$", "classic alternation-group quantifier"],
  ["\\d+\\d+\\d+x", "adjacent same-set quantifiers"],
  [".*.*x", "adjacent broad greedy runs"],
  [".*a.*a.*b", "polynomial greedy degree >= 3"],
];
for (const [pat, label] of CATASTROPHIC) {
  ok(rejects(pat), `REJECTS: ${label}`);
  ok(!oldRejects(pat), `  …and the old 2-check guard ACCEPTED it (this is the closed bypass)`);
}

// ── Legitimate YARA-style regexes must still be accepted (no over-blocking) ──────
for (const good of [
  "eval\\s*\\(",
  "powershell\\s+-enc\\s+[A-Za-z0-9+/=]{20,}",
  "\\bmimikatz\\b",
  "/dev/tcp/[0-9.]+/[0-9]+",
  "^MZ",
]) {
  ok(!rejects(good), `accepts a legitimate pattern: ${good}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
