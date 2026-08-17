/**
 * SOC acceptance audit (2.323.0) F-12 (Low) — parser counts were internally inconsistent.
 *
 * The README claimed "3,869 Log Parsers" while docs/SUPPORTED_LOG_SOURCES.md said
 * "78 built-in parsers" and that the engine "tries all 78 parsers in order" — three
 * different, undefined numbers (and the "78" contradicted both the ~3,869 real parser
 * implementations and its own table). A reader could not tell the actual supported
 * surface or compare releases.
 *
 * Fix: the docs now DEFINE each number (parser implementations vs documented vendor
 * families vs completeness cases vs corpus lines), and this test verifies the
 * README's headline implementation count against the actual `parseXxx` functions in
 * server/logParsers.ts — the count can drift as parsers are added, but the headline
 * may never OVERSTATE the real number, and must stay reasonably current.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Ground truth: count the parser-implementation functions in the source.
// The parser library is the dispatch barrel (server/logParsers.ts) plus the
// mechanically-split pack modules under server/parsers/ — a parseXxx
// implementation may live in either, so both are scanned.
const parserFiles = ["server/logParsers.ts",
  ...readdirSync(join(__dirname, "..", "server", "parsers"))
    .filter((f) => f.endsWith(".ts")).sort().map((f) => join("server", "parsers", f))];
const parsersSrc = parserFiles.map(read).join("\n");
const actualParsers = (parsersSrc.match(/^(?:export )?function parse[A-Z]/gm) || []).length;
console.log(`\n(actual parseXxx implementations across ${parserFiles.length} parser source files: ${actualParsers})`);

// The README headline number, e.g. "3,869 Log Parsers".
const readme = read("README.md");
const headline = readme.match(/([\d,]+)\s+Log Parsers/);
const readmeCount = headline ? Number(headline[1].replace(/,/g, "")) : NaN;

console.log("\n=== the README parser count is truthful vs the source ===");
{
  ok(Number.isFinite(readmeCount), `README states a parser count (${headline?.[1]})`);
  ok(actualParsers >= 500, `logParsers.ts actually defines many parsers (${actualParsers})`);
  ok(readmeCount <= actualParsers,
    `README count (${readmeCount}) does NOT overstate the real implementation count (${actualParsers})`);
  ok(actualParsers - readmeCount <= 250,
    `README count is kept reasonably current (drift ${actualParsers - readmeCount} ≤ 250) — bump the headline when it grows`);
}

console.log("\n=== the README is internally consistent (headline vs coverage section) ===");
{
  const coverage = readme.match(/ships with \*\*([\d,]+) log parsers\*\*/i);
  const coverageCount = coverage ? Number(coverage[1].replace(/,/g, "")) : NaN;
  ok(Number.isFinite(coverageCount), "the Log Parser Coverage section states a count");
  ok(coverageCount === readmeCount, `the headline (${readmeCount}) and coverage-section (${coverageCount}) counts agree`);
}

console.log("\n=== SUPPORTED_LOG_SOURCES defines the numbers instead of contradicting them ===");
{
  const sls = read("docs/SUPPORTED_LOG_SOURCES.md");
  ok(/Parser counts, defined/.test(sls), "SUPPORTED_LOG_SOURCES has the 'Parser counts, defined' reconciliation note");
  // Compare against the README headline dynamically (Round 281 dropped the
  // count to 3,864 after deleting 34 duplicate dead parsers) — a hardcoded
  // number here would drift the moment the parser set changes again.
  const slsCount = sls.match(/([\d,]+) parser implementations/);
  ok(slsCount != null && Number(slsCount[1].replace(/,/g, "")) === readmeCount,
    `SUPPORTED_LOG_SOURCES cites the implementation count (${slsCount?.[1]}) consistent with the README (${readmeCount})`);
  ok(!/tries all 78 parsers/.test(sls), "the misleading 'tries all 78 parsers' claim is gone");
  ok(!/^\*\*78 built-in parsers\*\*/m.test(sls), "the standalone '78 built-in parsers' headline (contradicting 3,869) is gone");
}

console.log("\n=== independent-audit F-05: the remaining drifted surfaces are pinned too ===");
{
  // The agent README carried "v1.1.0" while agent/package.json shipped 1.29.6 —
  // a 28-minor-version lie in the first sentence a customer reads. The README
  // must cite the version the package actually declares.
  const agentPkg = JSON.parse(read("agent/package.json"));
  const agentReadme = read("agent/README.md");
  ok(typeof agentPkg.version === "string" && agentPkg.version.length > 0,
    `agent/package.json declares a version (${agentPkg.version})`);
  ok(agentReadme.includes(`(v${agentPkg.version})`),
    `agent/README.md cites the real agent version v${agentPkg.version} — regenerate it when the agent version bumps`);

  // DESIGN-PARTNERS.md quoted its own parser count (3,864) disagreeing with
  // both the README and the source. Same contract as the README headline:
  // never overstate, stay reasonably current.
  const dp = read("docs/DESIGN-PARTNERS.md");
  const dpMatch = dp.match(/([\d,]+) parsers/);
  const dpCount = dpMatch ? Number(dpMatch[1].replace(/,/g, "")) : NaN;
  ok(Number.isFinite(dpCount), `DESIGN-PARTNERS.md states a parser count (${dpMatch?.[1]})`);
  ok(dpCount <= actualParsers,
    `DESIGN-PARTNERS count (${dpCount}) does not overstate the source (${actualParsers})`);
  ok(actualParsers - dpCount <= 250,
    `DESIGN-PARTNERS count is reasonably current (drift ${actualParsers - dpCount} ≤ 250)`);

  // 149 historical release notes were ALL labelled "Latest (…)". Exactly one
  // entry may carry the label; history gets fixed version headings.
  const latestCount = (readme.match(/^> \*\*Latest \(/gm) || []).length;
  ok(latestCount === 1,
    `exactly one README release note is labelled "Latest" (found ${latestCount}) — demote the old one when cutting a release`);
}

console.log(`\n=== parser-count-consistency: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Parser counts are defined and the README headline is verified against the source (never overstated).");
process.exit(0);
