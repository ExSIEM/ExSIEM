/**
 * The ATT&CK coverage CSV — the artifact that goes into the audit binder —
 * shipped its verdicts stripped of every caveat that says they might be wrong.
 *
 * `computeDataSourceCoverage` returns a telemetry-posture object (`reliable`,
 * `degraded`, `truncated`, `stale`) and up to ten caveat strings. The JSON
 * endpoints return them. The CSV export emitted `report.techniques` and nothing
 * else.
 *
 * Several of the dropped caveats qualify THAT TABLE'S OWN COLUMNS:
 *
 *   "Every BLIND verdict below is therefore 'probable' rather than 'confirmed'"
 *       → the Confidence column
 *   "A rule pinned to one of those sources will be shown BLIND even though its
 *    telemetry may be arriving"
 *       → the Status column
 *   "N rule(s) carry no MITRE technique mapping and are invisible to this report"
 *       → rows are MISSING, not merely uncertain
 *
 * So a matrix the report itself calls unreliable exported as a finding of fact.
 * And a CSV is precisely the artifact that leaves the system — into a compliance
 * packet, a board deck, a customer report — where nobody goes back to the JSON
 * to check whether the number they pasted was qualified.
 *
 * What this file measures, on the emitted BYTES rather than on the presence of
 * code:
 *
 *   1. EVERY caveat survives, not a sample — each names a different way the
 *      table can be wrong, so a truncated list re-creates the defect on whatever
 *      fell off the end.
 *   2. `reliable: false` produces an explicit warning in words, not a boolean
 *      the reader has to interpret.
 *   3. The data table is byte-identical to what it always was once the `#`
 *      lines are stripped — a caveat block that corrupts the data it qualifies
 *      would be a worse defect than the one it fixes.
 *
 * Run:  npx tsx tests/coverage-export-caveats.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));

const TECHNIQUES = [
  {
    id: "T1059.001", name: "PowerShell", tacticNames: ["Execution"],
    status: "BLIND", confidence: "probable",
    ruleCount: 4, liveRuleCount: 0, blindRuleCount: 4, disabledRuleCount: 1,
    requiredDataSources: ["process", "script"], dataSourcesPresent: [], missingDataSources: ["process", "script"],
    requirementBasis: "mitre", severity: "high", reason: "No process telemetry in window",
  },
  {
    // Comma and quote in free text: the caveat block must not disturb quoting.
    id: "T1078", name: 'Valid Accounts, "shared"', tacticNames: ["Persistence", "Defense Evasion"],
    status: "COVERED", confidence: "confirmed",
    ruleCount: 9, liveRuleCount: 9, blindRuleCount: 0, disabledRuleCount: 0,
    requiredDataSources: ["auth"], dataSourcesPresent: ["auth"], missingDataSources: [],
    requirementBasis: "pin", severity: "critical", reason: "auth present, 9 live",
  },
];

function report(over: any = {}): any {
  return {
    tenantId: "t-audit", windowDays: 30, computedAt: "2026-08-10T00:00:00.000Z",
    techniques: TECHNIQUES, tactics: [], summary: {},
    telemetry: { reliable: true, degraded: false, truncated: false, stale: false, unclassifiedSources: [] },
    caveats: [],
    ...over,
  };
}

async function main() {
  const mod: any = await import("../server/detectionCoverage.ts");
  // Fall back so an unfixed tree FAILS these assertions rather than throwing on
  // a missing export and hiding every assertion after it.
  const build = mod.buildCoverageCsv ?? (() => "");
  ok(typeof mod.buildCoverageCsv === "function",
    "the CSV builder is exported as a pure function — a caveat signal only reachable through an authenticated HTTP round-trip is one nobody writes a test for, which is how this one stayed absent");

  const dataRows = (csv: string) => csv.split("\n").filter((l) => !l.startsWith("#"));
  const preamble = (csv: string) => csv.split("\n").filter((l) => l.startsWith("#"));

  console.log("\n=== the data table is unchanged once the # lines are stripped ===");
  const clean = build(report());
  const rows = dataRows(clean);
  ok(rows[0] === "Technique ID,Technique Name,Tactics,Status,Confidence,Enabled Rules,Live Rules,Blind Rules,Disabled Rules,Required Data Sources,Present,Missing,Requirement Basis,Severity,Reason",
    "the header row is byte-identical to the original — a preamble that shifted or renamed a column would break every consumer to fix a labelling problem");
  ok(rows.length === 1 + TECHNIQUES.length,
    `every technique still gets exactly one row (${rows.length - 1} of ${TECHNIQUES.length})`);
  // Every field goes through `csvCell`, which quotes unconditionally — assert
  // against what the builder actually emits, not against a plausible-looking
  // unquoted form. (Written from a guess the first time; the emitted bytes are
  // the only authority here, which is the entire reason this builder was pulled
  // out into a pure function.)
  ok(rows[1] === '"T1059.001","PowerShell","Execution","BLIND","probable","4","0","4","1","process script","","process script","mitre","high","No process telemetry in window"',
    "…with its values quoted, in the original column order");
  // Optional access: with the fix reverted the builder returns "", so `rows[2]`
  // is undefined. A bare `.includes` there THROWS, which aborts the run and
  // hides every assertion below it — a crash proves a symbol is missing, not
  // that the behaviour is wrong. The negative control is what surfaces this,
  // and it has surfaced it more than once in this codebase.
  ok(rows[2]?.includes('"Valid Accounts, ""shared"""'),
    "…and a comma+quote inside a technique name is still CSV-escaped, so the preamble did not disturb the quoting of the data it qualifies");
  ok(clean.split("\n").every((l) => l.startsWith("#") || l.split('"').length % 2 === 1),
    "…and no emitted line carries an unbalanced quote");

  console.log("\n=== every caveat survives, not a sample ===");
  // Ten is the real maximum the module can produce; use more than any plausible
  // 'show the first few' truncation would keep.
  const TEN = Array.from({ length: 10 }, (_, i) => `Caveat number ${i + 1} about the rows below.`);
  const withCaveats = build(report({ caveats: TEN }));
  const pre = preamble(withCaveats);
  for (const c of TEN) {
    ok(pre.some((l) => l.includes(c)), `caveat "${c.slice(0, 24)}…" is present`);
  }
  ok(pre.some((l) => /10 caveat\(s\)/.test(l)),
    "…and the count is stated, so a reader can tell at a glance whether any were lost in transit");

  console.log("\n=== a caveat containing a newline cannot forge a data row ===");
  // A caveat is built from source names, which come from log data. If a newline
  // survived into the preamble it would end the comment line and the remainder
  // would parse as a CSV record — injected content in an audit artifact.
  const evil = build(report({ caveats: ["line one\nT9999,INJECTED,,COVERED,confirmed,1,1,0,0,,,,,,"] }));
  ok(dataRows(evil).length === 1 + TECHNIQUES.length,
    "a newline inside a caveat does NOT produce an extra data row — it is flattened, so log-derived text cannot forge a technique verdict in an exported audit artifact");
  ok(preamble(evil).some((l) => l.includes("line one") && l.includes("INJECTED")),
    "…and the text is still shown in full on its comment line rather than being silently dropped");

  console.log("\n=== an unreliable report says so, in words ===");
  const unreliable = build(report({
    telemetry: { reliable: false, degraded: true, truncated: true, stale: true, unclassifiedSources: ["weird-src"] },
    caveats: ["Source inventory was truncated at the scan cap."],
  }));
  ok(/NOT reliable/.test(unreliable),
    "`reliable: false` produces an explicit warning — the one claim this module states as PROOF ('this rule is pinned to a source that sent nothing, so it CANNOT fire') is exactly what an unreliable inventory cannot support");
  ok(/BLIND verdict below as unproven/.test(unreliable),
    "…naming the consequence for the Status column specifically, rather than leaving the reader to infer it from a boolean");
  ok(/reliable=false/.test(unreliable) && /degraded=true/.test(unreliable)
     && /truncated=true/.test(unreliable) && /stale=true/.test(unreliable),
    "…and all four posture flags are printed, since they fail for different reasons and have different remedies");

  console.log("\n=== a clean report says THAT too, rather than staying silent ===");
  // Absence of a warning is ambiguous: it could mean 'no caveats' or 'caveats
  // were dropped'. Only an explicit statement distinguishes them — which is the
  // whole defect this file exists for, one level up.
  ok(/No caveats: the source inventory was complete/.test(clean),
    "a report with nothing to qualify states that explicitly, so a silent preamble reads as a bug rather than as good news");
  ok(!/NOT reliable/.test(clean), "…and a reliable report carries no warning");

  console.log("\n=== the route sets the machine-readable twin ===");
  const src = readFileSync(join(here, "..", "server", "detectionCoverage.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  for (const h of ["X-Coverage-Reliable", "X-Coverage-Degraded", "X-Coverage-Truncated", "X-Coverage-Stale", "X-Coverage-Caveat-Count"]) {
    ok(new RegExp(`setHeader\\("${h}"`).test(code), `${h} is set on the response`);
  }
  ok(/return res\.send\(buildCoverageCsv\(report\)\)/.test(code),
    "…and the route sends the BUILT csv — a builder the route does not call would make every assertion above vacuous");

  console.log(`\ncoverage-export-caveats: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("The matrix now travels with the reasons it might be wrong.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
