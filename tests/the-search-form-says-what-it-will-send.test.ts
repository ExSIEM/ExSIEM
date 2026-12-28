/** ExSIEM — release regression test. */
/**
 * The Log Search form says what it will send.
 *
 * From the analyst assessment of 2.1406.0 (2026-12-27): quick-filter fields
 * stayed filled and live-looking while a query in the bar ran instead; the time
 * selector read "Last 24 Hours" over a search of February 2019; "Failed
 * password" (1 event) stood in for failed sign-ins (15); an empty form had no
 * one-click way to see recent logs; and the examples offered in exact mode were
 * prose that switched the page to Ask AI.
 *
 *   npx tsx tests/the-search-form-says-what-it-will-send.test.ts
 */
import { readFileSync } from "node:fs";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const src = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

const f = await import("../client/src/lib/searchFormState");
const { queryStatesItsOwnWindow } = await import("../server/exqlTimeWindow");

console.log("\n1. Which controls apply");
{
  ok(f.quickFiltersApply("search", "") && f.quickFiltersApply("search", "   "), "an empty bar: the quick filters build the query");
  ok(!f.quickFiltersApply("search", "logs last 24h") && !f.quickFiltersApply("ai", ""), "a query in the bar, or Ask AI: they do not");
  const cases = ["logs last 24h | head 5", "logs last 24 hours", "ip:192.0.2.11 last 7d", "today", "logs last week", "logs after 2019-02-01T00:00:00Z before 2019-02-02T00:00:00Z",
    "logs from 2026-01-01 to 2026-01-02", "user:bob since:2026-01-01", "logs", `logs | where message contains "last 24h"`, `"Failed password"`, "user:last", "logs | head 24", "logs | sort timestamp desc | head 50"];
  let agree = 0;
  for (const q of cases) if (f.queryStatesWindow(q) === queryStatesItsOwnWindow(q)) agree++; else console.log(`      differs: ${q}`);
  ok(agree === cases.length, `the form's hint agrees with the server's parser on ${cases.length} queries  [${agree}]`);
  ok(!f.queryStatesWindow(f.RECENT_LOGS_QUERY), "Show recent logs states no window — the selector applies to it");
}

console.log("\n2. Outcome is a filter of its own");
{
  ok(f.outcomeClause("any") === "" && f.outcomeClause("failure") === ` | where event.outcome = "failure"` && f.outcomeClause("success") === ` | where event.outcome = "success"`, "any / failure / success compile to the canonical outcome predicate");
  const page = src("client/src/pages/log-search.tsx");
  ok(/return `\$\{parts\.join\(" "\)\}\$\{outcomeClause\(fOutcome\)\} \| head 200`;/.test(page), "the quick-filter query carries it before the page limit");
  ok(/sourceFilter === "all" && fOutcome === "any"\) return null;/.test(page), "an outcome alone is a search");
  ok(/\(\["any", "failure", "success"\] as const\)\.map/.test(page) && /data-testid=\{`filter-outcome-\$\{o\}`\}/.test(page), "three buttons, not a dropdown");
}

console.log("\n3. The page says it");
{
  const page = src("client/src/pages/log-search.tsx");
  ok(/const quickApplied = quickFiltersApply\(searchMode, exqlText\);/.test(page) && /\{!quickApplied && \([\s\S]{0,400}Quick filters not applied/.test(page), "quick filters are labelled \"not applied\" while the bar has a query");
  ok(/\$\{quickApplied \? "" : "opacity-50"\}/.test(page) && /onClick=\{\(\) => setExqlText\(""\)\} data-testid="button-use-quick-filters"/.test(page), "…dimmed, with one click to use them instead");
  ok(/\{barStatesWindow && \([\s\S]{0,200}Not applied — the query sets its own time range\./.test(page), "the time selector says when the query's own range overrides it");
  ok(/data-testid="searched-window"[\s\S]{0,260}formatDateTime\(searchResults\.window\.since\)/.test(page), "the window that was searched is shown above the results, through the one clock");
  ok(/runSearch\(RECENT_LOGS_QUERY\)[\s\S]{0,200}Show recent logs/.test(page), "Show recent logs runs with one click");
  ok(/\{searchMode === "search" && \(\s*<details className=\{`text-sm \$\{fold\}`\} data-testid="exact-templates">/.test(page) && /onClick=\{\(\) => setExqlText\(t\.query\)\}/.test(page), "exact mode offers exact templates, which fill the bar");
  ok(/\{aiAvailable && searchMode === "ai" && \(\s*<div className="space-y-2">\s*<label className="text-sm font-medium">Sample Queries<\/label>/.test(page), "the prose samples are shown in Ask AI, where a model reads them");
  ok(/completeness: searchCompleteness\(result\.plan\), window: searchedWindow\(exqlQuery, filters\),/.test(src("server/routes.ts")), "the server reports the window it parsed from the executed query");
}

console.log("\n4. The exact templates");
{
  // That the engine RUNS each of them is checked against a database, in
  // tests/an-archived-event-shows-its-evidence.test.ts.
  ok(f.EXACT_TEMPLATES.length >= 5 && f.EXACT_TEMPLATES.every((t: any) => t.label && /^logs\b/.test(t.query)), `${f.EXACT_TEMPLATES.length} templates, each a logs query`);
  ok(f.EXACT_TEMPLATES.some((t: any) => /event\.outcome = "failure"/.test(t.query)), "one of them is the canonical failure hunt");
  ok(/EXACT_TEMPLATES/.test(src("tests/an-archived-event-shows-its-evidence.test.ts")), "and they are executed by the database gate");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-search-form-says-what-it-will-send: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
