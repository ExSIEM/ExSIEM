// ── Which rules are still waiting for the log to say it in English? ─────────
//
//   npm run rules:prose            # report
//   npm run rules:prose -- --json  # machine-readable, for the ratchet gate
//
// THE SHAPE THIS FINDS, and why it is worth a tool of its own.
//
// A rule written as `browser.*cookie.*steal` makes three assumptions at once:
// that all three words appear, that they appear IN THAT ORDER, and that the
// product chose those words at all. Real records satisfy roughly none of it.
// Sysmon writes an image path and a target filename; a firewall writes
// `action="block"`; hostd writes `Cannot login root@1.2.3.4`. Every rule
// rewritten in this repo over the last several releases had this same shape,
// and each was found one at a time by probing a vendor line and watching it
// miss.
//
// So this audit asks the question directly: for how many shipped rules is EVERY
// top-level branch a multi-wildcard chain? Those rules cannot be reached by a
// record that merely describes what happened — only by one that has already
// reached the conclusion.
//
// ── What it deliberately does NOT do ────────────────────────────────────────
//
// It does not fail the build on the count, and it must not: 355 rules carry
// this shape today and failing on it would mean a red build until every one is
// rewritten, which is how a gate gets disabled rather than satisfied. The
// RATCHET lives in tests/prose-chain-ratchet.test.ts, which fails only if the
// number goes UP. Shrinking is work; not growing is a rule.
//
// It also does not judge a rule with SEVERAL conditions. Two conditions ANDed
// together are two independent facts, which is the shape a rewrite produces —
// counting those as prose would report the fixes as the defect.
//
// A single-branch pattern is likewise out of scope: `\bqmstop\b` is one literal,
// not a chain, and an alternation of one is not evidence of anything.

import { readFileSync } from "fs";
import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
// Dynamic, so a plain-node start reaches the relaunch above before resolving TypeScript.
const { OUT_OF_BOX_RULES, resolveRuleLibrary } = await import("../server/outOfBoxRules.js");
const { ALL_CLOUD_RULES } = await import("../server/cloudDetectionRules.js");
const { ALL_AI_SECURITY_RULES } = await import("../server/aiSecurityRules.js");
const { isSafeRegexShape } = await import("../server/customParserEngine.js");

const ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const JSON_OUT = process.argv.includes("--json");

/** Top-level alternation branches, respecting groups, classes and escapes. */
function splitBranches(src) {
  const out = [];
  let depth = 0, cls = false, cur = "";
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") { cur += c + (src[i + 1] ?? ""); i++; continue; }
    if (cls) { cur += c; if (c === "]") cls = false; continue; }
    if (c === "[") { cls = true; cur += c; continue; }
    if (c === "(") { depth++; cur += c; continue; }
    if (c === ")") { depth--; cur += c; continue; }
    if (c === "|" && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur);
  return out.filter((b) => b.trim() !== "");
}

/** These patterns are written `(?i)(a|b|c)`, so unwrap a whole-body group. */
function topBranches(body) {
  let s = String(body).replace(/^\(\?[imsx]+\)/i, "").trim();
  for (let guard = 0; guard < 4; guard++) {
    const b = splitBranches(s);
    if (b.length > 1) return b;
    const m = /^\((\?:)?([\s\S]*)\)$/.exec(s);
    if (!m) break;
    let d = 0, whole = true;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === "\\") { i++; continue; }
      if (c === "(") d++;
      else if (c === ")") { d--; if (d === 0 && i < s.length - 1) { whole = false; break; } }
    }
    if (!whole) break;
    s = m[2];
  }
  return splitBranches(s);
}

// The SHIPPED library, read from source the way the seeder reads it — not the
// compiled snapshot of whichever database happens to be reachable. The first
// baseline was taken from one session's database (1,332 rules); the next
// session's database held 1,340 and reported three more chains, none of them
// a new rule, and the CI job the ratchet runs in has no database at all. The
// same three modules tests/readme-claims-match-source.test.ts counts, resolved
// with the same shape gate the seeder passes, so the number is a property of
// the repository at a commit and nothing else.
const all = [
  ...resolveRuleLibrary(OUT_OF_BOX_RULES, isSafeRegexShape),
  ...ALL_CLOUD_RULES,
  ...ALL_AI_SECURITY_RULES,
];
// The same floor tools/rule-firing-probe.ts refuses below: a near-empty library
// would report a beautiful zero it had not earned.
if (all.length < 200) {
  console.error(`\n✗ REFUSING TO REPORT: only ${all.length} rule(s) in the library (expected >= 200).`);
  console.error(`  Every rule would look clean. The library modules did not load what they ship.`);
  process.exit(2);
}

let LEDGER = {};
try {
  LEDGER = JSON.parse(readFileSync(ROOT + "/tests/fixtures/rule-verification-ledger.json", "utf8")).byRule ?? {};
} catch { /* first run */ }

const rows = [];
for (const r of all) {
  const pos = (r.conditions ?? []).filter((c) =>
    c.field === "message" && c.operator === "regex" && c.value);
  if (pos.length !== 1) continue;                       // several conditions = several facts
  const bs = topBranches(pos[0].value);
  if (bs.length < 2) continue;                          // one branch is not a chain
  if (!bs.every((b) => (b.match(/\.\*/g) ?? []).length >= 2)) continue;
  rows.push({
    name: r.name,
    severity: r.severity ?? r.outputSeverity ?? "unknown",
    status: String(LEDGER[r.name] ?? "?").split("+")[0],
    branches: bs.length,
  });
}
rows.sort((a, b) => a.name.localeCompare(b.name));

if (JSON_OUT) {
  console.log(JSON.stringify({ total: all.length, prose: rows.length, rules: rows }, null, 2));
  process.exit(0);
}

const bySev = {};
for (const x of rows) (bySev[x.severity] ??= []).push(x);
console.log("\n═══════════════════════════════════════════════════════════════");
console.log("  PROSE CHAINS — rules waiting for the log to say it in English");
console.log("═══════════════════════════════════════════════════════════════\n");
console.log(`  rules audited      ${all.length}`);
console.log(`  PROSE CHAINS       ${rows.length}   ${((rows.length / all.length) * 100).toFixed(1)}%`);
const untested = rows.filter((x) => x.status === "UNTESTED").length;
console.log(`    · UNTESTED       ${untested}`);
console.log(`    · otherwise      ${rows.length - untested}   (a real line in the corpus does reach them)`);
for (const sev of ["critical", "high", "medium", "low", "unknown"]) {
  const g = bySev[sev] ?? [];
  if (!g.length) continue;
  console.log(`\n  ── ${sev} (${g.length})`);
  for (const x of g.slice(0, 40)) console.log(`     ${x.status.padEnd(9)} ${String(x.branches).padStart(2)}br  ${x.name}`);
  if (g.length > 40) console.log(`     … and ${g.length - 40} more`);
}
console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: a prose chain is a SMELL, not a verdict.");
console.log("  A rule listed here can still be correct — an EDR that genuinely");
console.log("  writes `Malware detected` is real evidence, and several of these");
console.log("  are PROVEN precisely because a product does say it. What the");
console.log("  number measures is how much of the library can only be reached");
console.log("  by a log that has already drawn the conclusion.");
console.log("");
console.log("  Nothing here fails a build. tests/prose-chain-ratchet.test.ts");
console.log("  fails if this number GOES UP — shrinking is work, not growing is");
console.log("  a rule.");
console.log("───────────────────────────────────────────────────────────────\n");
process.exit(0);
