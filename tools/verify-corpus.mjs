#!/usr/bin/env node
/**
 * Corpus candidate verifier. Reads a JSON array of {label, line, wantSourceIp?,
 * wantFields?} and reports, per line, whether the REAL parseLogLine routes it to
 * a genuine vendor parser (not a generic fallback) and satisfies its assertions
 * — the exact contract tests/parser-corpus.test.ts enforces.
 *
 * Usage:
 *   npx esbuild server/logParsers.ts --bundle --platform=node --format=esm \
 *     --outfile=/tmp/parsers-standalone.mjs --log-level=error
 *   node tools/verify-corpus.mjs <candidates.json>
 *
 * Output: PASS/FAIL per line with the parserUsed + reason, then a summary.
 * Exit 0 if ALL pass, 1 otherwise — so an agent can loop until green.
 */
import { readFileSync } from "node:fs";
import { parseLogLine } from "/tmp/parsers-standalone.mjs";

const GENERIC = new Set(["raw", "json", "unknown", "empty", "syslog", "kv", "keyvalue", "kv-generic", "raw-oversized-token", "error"]);

const file = process.argv[2];
if (!file) { console.error("usage: node tools/verify-corpus.mjs <candidates.json>"); process.exit(2); }

let cases;
try { cases = JSON.parse(readFileSync(file, "utf8")); }
catch (e) { console.error("cannot parse " + file + ": " + e.message); process.exit(2); }
if (!Array.isArray(cases)) { console.error("expected a JSON array"); process.exit(2); }

let pass = 0, fail = 0;
for (const c of cases) {
  const problems = [];
  let r;
  try { r = parseLogLine(c.line); }
  catch (e) { problems.push("threw: " + e.message); r = {}; }
  const pu = r.parserUsed || "(none)";
  if (GENERIC.has(pu)) problems.push(`generic fallback parserUsed=${pu} (needs a real vendor parser)`);
  if (c.wantSourceIp && r.sourceIp !== c.wantSourceIp) problems.push(`sourceIp: got ${r.sourceIp ?? "(none)"} want ${c.wantSourceIp}`);
  for (const [k, want] of Object.entries(c.wantFields ?? {})) {
    const got = r[k];
    if (want === "*") { if (got == null || got === "") problems.push(`field ${k}: empty (want non-empty)`); }
    else if (String(got) !== String(want)) problems.push(`field ${k}: got ${got ?? "(none)"} want ${want}`);
  }
  if (problems.length === 0) { pass++; console.log(`  PASS  ${c.label}  [${pu}]`); }
  else { fail++; console.log(`  FAIL  ${c.label}  [${pu}]  — ${problems.join("; ")}`); }
}
console.log(`\n${pass} pass / ${fail} fail / ${cases.length} total`);
process.exit(fail === 0 ? 0 : 1);
