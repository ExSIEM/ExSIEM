/**
 * Empty states do not hide a failed fetch (round 2).
 *
 * WHAT WAS WRONG. Five list queries never rendered their error flag, so a
 * 500 or a 403 on the fetch showed the empty state — "No analyst activity
 * yet", "No team data available", "No contributions yet", "No scans recorded
 * yet", "No closed offenses found" — which an analyst reads as an all-clear.
 * The [646] gate in security-regression pinned the first round of these
 * (dark-web breaches, integrations providers); this pins the next five.
 *
 * WHAT THIS PINS, per site: the query destructures an error flag, the flag
 * guards a branch that renders BEFORE the empty state, and the branch says
 * "Could not load". Red when a guard is removed.
 *
 * Run: npx tsx tests/empty-states-do-not-hide-a-failed-fetch.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

interface Site { file: string; what: string; destructure: RegExp; flag: string; testid: string; empty: string }
const SITES: Site[] = [
  { file: "client/src/pages/soc-metrics.tsx", what: "SOC leaderboard", destructure: /const \{ data: board, isLoading, isError: boardError \} = useQuery</, flag: "boardError", testid: "leaderboard-error", empty: "No analyst activity yet" },
  { file: "client/src/pages/soc-metrics.tsx", what: "SOC team summary", destructure: /const \{ data: teamSummary, isLoading: teamLoading, isError: teamError \} = useQuery</, flag: "teamError", testid: "team-summary-error", empty: "No team data available" },
  { file: "client/src/pages/community-intel.tsx", what: "community contributions", destructure: /const \{ data: contribData, isLoading: contribLoading, isError: contribError \} = useQuery</, flag: "contribError", testid: "contributions-error", empty: "No contributions yet" },
  { file: "client/src/pages/supply-chain.tsx", what: "supply-chain scan history", destructure: /const \{ data: scanHistory = \[\], isError: scanHistoryError \} = useQuery</, flag: "scanHistoryError", testid: "scan-history-error", empty: "No scans recorded yet" },
  { file: "client/src/pages/artifacts.tsx", what: "Artifacts closed-offenses tab", destructure: /data: closedPages, isError: closedError, fetchNextPage: fetchMoreClosed/, flag: "closedError", testid: "closed-offenses-error", empty: "No closed offenses found" },
  // The page renders the coverage error only in the rules view; the detections
  // view handed the table `tactics ?? []` on a failure, so the table itself
  // takes `failed` and says so before its own empty state.
  { file: "client/src/pages/mitre-coverage.tsx", what: "MITRE strong-coverage table", destructure: /<StrongCoverageTable tactics=\{coverage\?\.tactics \?\? \[\]\} failed=\{!!error\} \/>/, flag: "failed", testid: "strong-coverage-error", empty: "No alert data yet" },
];

console.log("\n=== every site renders its error before its empty state ===");
for (const s of SITES) {
  const src = read(s.file);
  ok(s.destructure.test(src), `${s.what}: the query destructures ${s.flag}`);
  // Either shape: a ternary branch (`flag ? (<div …>`) or an early return
  // (`if (flag) { return (<div …>`) inside the component that owns the empty state.
  const guard = new RegExp(`(?:${s.flag} \\? \\(|if \\(${s.flag}\\) \\{\\s*return \\()\\s*<div[^>]*data-testid="${s.testid}"[^>]*>[\\s\\S]{0,200}?Could not load`).exec(src);
  ok(!!guard, `${s.what}: ${s.flag} guards a "Could not load" branch (${s.testid})`);
  const emptyAt = src.indexOf(s.empty);
  ok(emptyAt > 0 && !!guard && guard.index < emptyAt && emptyAt - guard.index < 1200, `…rendered before "${s.empty}", not after it  [guard@${guard?.index ?? -1}, empty@${emptyAt}]`);
}

console.log("\n=== README ===");
const readme = readFileSync(join(ROOT, "README.md"), "utf8");
const claims = (readme.match(/shows? a load error instead of/g) ?? []).length;
ok(claims >= 5, `README says so on the five touched rows  [got ${claims}]`);

console.log(`\n${"═".repeat(60)}\n  empty-states-do-not-hide-a-failed-fetch: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
