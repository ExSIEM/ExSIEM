/**
 * Log Search remembers its last run across Back.
 *
 * WHAT THIS REPRODUCES. log-search.tsx ran a deep-linked ?q= once and then
 * STRIPPED it from the URL (replaceState to the bare path), so a later
 * refresh would not re-run a query the analyst had since edited away; every
 * search typed on the page lived in React state only. So: search → open a
 * row → pivot to the offense or the case → Back, and the page was empty.
 * The analyst re-typed the query after every pivot.
 *
 * WHAT IT IS NOW. Every run — the search button, a facet or field "narrow
 * to", a deep link — writes the query that RAN and its time range (custom
 * ranges carry their ISO bounds) to the URL, replacing the entry; the case
 * the search came from rides along. The deep-link effect re-runs the URL's
 * query with the URL's range unless it is the one last run, so writing the
 * URL never re-runs the search that wrote it. The edited-away concern is
 * gone because the URL tracks what ran, not what was typed.
 *
 * HOW IT IS CHECKED. Section 1 drives the spec's round trip. Section 2 pins
 * the page: the strip is gone; the URL is written from the run sites and
 * from nowhere else (not on a keystroke); the last-run guard; the URL's
 * range and custom bounds honoured on re-run; the case kept.
 *
 * Run: npx tsx tests/log-search-remembers-its-run.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import { decodeQueueState, encodeQueueState, LOG_SEARCH_SPEC } from "../client/src/lib/queueUrlState";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

console.log("\n=== 1. the run round-trips through the URL ===");
{
  const dflt = decodeQueueState("", LOG_SEARCH_SPEC);
  ok(same(dflt, { q: "", range: "24h", from: "", to: "", case: "" }), `no URL is no run, over the default range  [${JSON.stringify(dflt)}]`);
  ok(encodeQueueState(dflt, LOG_SEARCH_SPEC) === "", "…and encodes to the bare path");
  const run = { q: "logs sourceIp:10.0.0.5 | head 50", range: "7d", from: "", to: "", case: "c-1" };
  const qs = encodeQueueState(run, LOG_SEARCH_SPEC);
  ok(qs === "?case=c-1&q=logs+sourceIp%3A10.0.0.5+%7C+head+50&range=7d", `a run is a sorted, encoded query string  [${qs}]`);
  ok(same(decodeQueueState(qs, LOG_SEARCH_SPEC), run), "…that decodes to the run that produced it");
  const custom = { q: "x", range: "custom", from: "2026-09-20T00:00:00.000Z", to: "2026-09-21T00:00:00.000Z", case: "" };
  ok(same(decodeQueueState(encodeQueueState(custom, LOG_SEARCH_SPEC), LOG_SEARCH_SPEC), custom), "a custom range carries its bounds");
  ok(decodeQueueState("?q=x&range=90d", LOG_SEARCH_SPEC).range === "24h", "an unknown range is the default, not a request the server refuses");
  ok(same(LOG_SEARCH_SPEC.range.allowed, ["1h", "24h", "7d", "30d", "custom"]), "the ranges are the page's own five");
  const pivot = decodeQueueState("?q=192.0.2.45&case=c-9", LOG_SEARCH_SPEC);
  ok(pivot.q === "192.0.2.45" && pivot.case === "c-9", "the deep link a case's chip builds decodes to its query and its case");
}

console.log("\n=== 2. the page writes the run and re-runs from it ===");
{
  const ls = stripComments(read("client/src/pages/log-search.tsx"));
  ok(!/replaceState\(\{\}, "", window\.location\.pathname\)/.test(ls), "the one-run strip is gone: the URL keeps the query");
  ok(/const view = decodeQueueState\(searchString, LOG_SEARCH_SPEC\);/.test(ls), "the deep-link effect reads the whole run from the URL");
  ok(/if \(!q \|\| q === lastRunRef\.current\) return;\s*lastRunRef\.current = q;/.test(ls),
    "…and re-runs it only when it is not the query last run — writing the URL never re-runs the search that wrote it");
  ok(/timeRange: view\.range,\s*startDate: view\.range === "custom" \? view\.from \|\| undefined : undefined,\s*endDate: view\.range === "custom" \? view\.to \|\| undefined : undefined,/.test(ls),
    "…over the URL's range and custom bounds, not a hard-coded 24h");
  ok(/if \(view\.range !== timeRange\) setTimeRange\(view\.range\);/.test(ls), "…and the range control shows the range that ran");
  ok(/if \(view\.case\) setFromCaseId\(view\.case\);/.test(ls), "…the case the search came from is kept");

  const writes = ls.match(/syncQueueUrl\(encodeQueueState\(/g) ?? [];
  ok(writes.length === 2, `the URL is written from exactly the run sites: the search button (via rememberRun) and narrow-to  [${writes.length}]`);
  ok(/\} as any\);\s*rememberRun\(effectiveQuery, localInputToIso\(customStartDate\), localInputToIso\(customEndDate\)\);\s*\};/.test(ls),
    "the search button writes the run AFTER it starts, with the custom bounds it used");
  ok(/searchMutation\.mutate\(\{ query: next, timeRange, logLevel \}\);\s*lastRunRef\.current = next;\s*syncQueueUrl\(encodeQueueState\(\{ q: next, range: timeRange/.test(ls),
    "narrow-to writes the narrowed query it ran");
  ok(/const rememberRun = \(q: string, from\?: string, to\?: string\) => \{\s*lastRunRef\.current = q;/.test(ls),
    "…both mark the query as the one last run before the URL changes");
  ok(!/useEffect\(\(\) => \{[^}]*syncQueueUrl/.test(ls), "…and no effect writes it on a keystroke — only a run does");

  const readme = read("README.md");
  ok(/Log Search remembers its last run/.test(readme) && /not as you type/.test(readme), "README says so");
}

console.log(`\n${"═".repeat(60)}\n  log-search-remembers-its-run: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
