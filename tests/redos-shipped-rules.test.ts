/**
 * ReDoS guard for SHIPPED correlation-rule regexes.
 *
 * The realtime correlation engine compiles each rule's regex condition and runs it
 * against every ingested log line's `message` (attacker-controllable — any source
 * that can emit a log line controls the input). The runtime ReDoS gate
 * (isSafeRegexShape, server/realtimePipeline.ts) DELIBERATELY omits the strict
 * quantifier-count / adjacent-overlap limits that the write-time gate (isSafeRegex)
 * applies, because the strict limits false-reject ~1,700 legit multi-anchor vendor
 * rules (`.*a.*b.*c` — safe at the 4 KB input cap). But seeded/shipped rules bypass
 * the write-time zod validation entirely, so a shipped rule with a catastrophic
 * pattern reaches the hot path with only the weaker shape gate in front of it.
 *
 * One shipped rule did exactly that: `[0-9]+.*ports.*scanned.*version` (Service
 * Version Enumeration Scan). Its UNANCHORED leading `[0-9]+` matched at every
 * position of a crafted all-digit 4 KB log line and, with the following `.*` chain
 * over absent literals, backtracked O(n³) → ~22 SECONDS to test a single message,
 * freezing the single-threaded ingest worker (a platform-wide DoS an attacker
 * triggers by emitting one long numeric log line).
 *
 * This test compiles EVERY shipped rule regex that the runtime gate would accept and
 * times it against an adversarial 4 KB battery, asserting each stays well under a
 * budget. It reproduces the bug on revert (the un-bounded rule blows the budget) and
 * guards every future seeded rule against the same class.
 *
 * Usage: npx tsx tests/redos-shipped-rules.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const SERVER = join(ROOT, "server");

const { isSafeRegexShape } = await import("../server/customParserEngine");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── Extract every regex-condition value shipped in any server/*.ts seeder ──────
// Source-invariant so a NEW seeder file is auto-covered without editing this test.
const VALUE_RE = [
  /operator:\s*["']regex["']\s*,\s*value:\s*"((?:[^"\\]|\\.)*)"/g,
  /value:\s*"((?:[^"\\]|\\.)*)"\s*,\s*operator:\s*["']regex["']/g,
  /\b(?:pattern|regex|regexPattern|detectRegex)\s*:\s*"((?:[^"\\]|\\.)*)"/g,
];
function jsUnescape(s: string): string {
  // The captured text was a JS double-quoted string literal; undo \\" and \\\\.
  return s.replace(/\\"/g, '"').replace(/\\\\/g, "\\");
}
const seen = new Set<string>();
const patterns: { file: string; value: string }[] = [];
// server/*.ts seeders, plus the rule packs mechanically split out of
// outOfBoxRules.ts into server/rules/packNN-*.ts — same auto-coverage contract.
const SEEDER_FILES = [
  ...readdirSync(SERVER).filter((n) => n.endsWith(".ts")),
  ...readdirSync(join(SERVER, "rules")).filter((n) => n.endsWith(".ts")).map((n) => join("rules", n)),
];
for (const f of SEEDER_FILES) {
  let src = "";
  try { src = readFileSync(join(SERVER, f), "utf8"); } catch { continue; }
  for (const rx of VALUE_RE) {
    rx.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rx.exec(src))) {
      const v = jsUnescape(m[1]);
      const key = f + "|" + v;
      if (!seen.has(key)) { seen.add(key); patterns.push({ file: f, value: v }); }
    }
  }
}
ok(patterns.length > 500, `extracted a substantial corpus of shipped regex patterns (${patterns.length})`);

// ── Adversarial 4 KB input battery (homogeneous fills across char categories) ──
const CAP = 4096; // the correlation hot path slices message input to 4 KB
const BATTERY = ["0", "9", "a", "A", " ", "/", ".", "-", "=", "_", "x", ";", ":", "|", "%", "@", "#"]
  .map((c) => c.repeat(CAP))
  .concat([
    ("0a. /".repeat(CAP)).slice(0, CAP),
    ("aA0_".repeat(CAP)).slice(0, CAP),
    ("/etc/".repeat(CAP)).slice(0, CAP),
  ]);

// The runtime engine strips PCRE inline flags then compiles with the "i" flag.
function compileLikeRuntime(pattern: string): RegExp | null {
  const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
  try { return new RegExp(cleaned, "i"); } catch { return null; }
}
function worstMs(re: RegExp): number {
  let worst = 0;
  for (const inp of BATTERY) {
    const t0 = process.hrtime.bigint();
    try { re.test(inp); } catch { /* engine error → not a timing concern */ }
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    if (ms > worst) worst = ms;
    if (ms > 3000) break; // already catastrophic — stop hammering the CI box
  }
  return worst;
}

// ── The guarantee: no runtime-accepted shipped rule hangs on a 4 KB input ──────
// Budget generous enough for legit worst-case (~50 ms observed) but far below the
// 22-SECOND catastrophic case, so a reintroduced un-bounded rule fails loudly.
const BUDGET_MS = 500;
let tested = 0;
const offenders: { file: string; value: string; ms: number }[] = [];
for (const { file, value } of patterns) {
  if (!isSafeRegexShape(value)) continue; // runtime would reject → never runs
  const re = compileLikeRuntime(value);
  if (!re) continue;
  tested++;
  const ms = worstMs(re);
  if (ms > BUDGET_MS) offenders.push({ file, value, ms });
}
if (offenders.length) {
  for (const o of offenders) {
    console.log(`     ✗ ${o.ms.toFixed(0)}ms [${o.file}] ${o.value.slice(0, 100)}`);
  }
}
ok(tested > 500, `timed a substantial number of runtime-accepted shipped regexes (${tested})`);
ok(offenders.length === 0,
  `no shipped correlation-rule regex exceeds ${BUDGET_MS}ms on a 4 KB adversarial input (found ${offenders.length})`);

// ── Self-validation: the OLD vulnerable shape IS catastrophic (documents the vector) ──
// If this ever stops being catastrophic the budget/battery has drifted and the guard
// above would be toothless — assert the known-bad pattern still trips the budget.
const OLD_BAD = /(nmap.*-sV|version.*scan|service.*enum|banner.*grab.*bulk|[0-9]+.*ports.*scanned.*version)/i;
ok(worstMs(OLD_BAD) > BUDGET_MS,
  "the pre-fix pattern ([0-9]+.*ports.*scanned.*version) still blows the budget (battery is still adversarial)");

// ── Source-invariant: the Service Version Enumeration rule is the bounded form ──
const rulesSrc = [join(SERVER, "outOfBoxRules.ts"),
  ...readdirSync(join(SERVER, "rules")).filter((n) => /^pack\d+.*\.ts$/.test(n)).sort().map((n) => join(SERVER, "rules", n))]
  .map((p) => readFileSync(p, "utf8")).join("\n");
// Scope to an active rule `value:` (not the explanatory comment, which quotes the
// old pattern for context) so the invariant tracks the shipped condition, not prose.
ok(!/value:\s*"[^"]*\[0-9\]\+\.\*ports\.\*scanned\.\*version/.test(rulesSrc),
  "the un-bounded [0-9]+.*ports.*scanned.*version pattern is gone from any shipped rule value");
// The invariant is that the numeric run is BOUNDED and the gap after it is
// bounded — not that it is one particular spelling. This used to pin the exact
// 2.595.0 literal, and a later change that tightened the gap further (`.{0,40}`
// → `[^\n]{0,12}`, to buy budget headroom) failed this line while making the
// pattern strictly cheaper. A pin that rejects an improvement to the thing it
// guards is measuring the wrong property, so it now reads the shape from source.
const PORTS_ALT = /\[0-9\]\{1,\d+\}(?:\[\^\\\\n\]|\.)\{0,\d+\}ports(?:\[\^\\\\n\]|\.)\{0,\d+\}scanned(?:\[\^\\\\n\]|\.)\{0,\d+\}version/;
ok(PORTS_ALT.test(rulesSrc),
  "the shipped ports/scanned/version alternative is bounded at every step (no unbounded run or gap)");

// ── Detection preserved: the SHIPPED rule still matches real scan log lines ────
// Extracted from source rather than copied here, so this exercises what actually
// ships. The copy version passed while the shipped rule had changed underneath it.
const shippedAlt = rulesSrc.match(/value:\s*"\(\?i\)\((nmap[^"]*?ports[^"]*?scanned[^"]*?version)\)"/);
ok(!!shippedAlt, "located the shipped Service Version Enumeration pattern in source");
const FIXED = new RegExp(
  `(${(shippedAlt?.[1] ?? "").replace(/\\\\/g, "\\")})`, "i");
for (const sample of [
  "Nmap scan report: 1024 ports scanned, service version detection complete",
  "1024 open ports scanned during version enumeration",
  "host: 65535 ports scanned; running version probe",
]) {
  ok(FIXED.test(sample), `fixed rule still detects: "${sample.slice(0, 48)}…"`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
