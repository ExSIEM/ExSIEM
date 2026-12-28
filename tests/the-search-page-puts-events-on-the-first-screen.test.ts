/** ExSIEM — release regression test. */
/**
 * The search page puts events on the first screen.
 *
 * Measured at 1280 × 1100 on 2.1406.0 (analyst search assessment): Search
 * button at y=759, total at y=1705, first matching message at y=1901. Help
 * text, quick filters, examples and a full summary card came first, and each
 * event was a card of 13–14 fields — about four to a screen.
 *
 * The rules are in client/src/lib/logSearchLayout.ts: the form folds once
 * there are results, the summary is one line until opened, and events are a
 * table of one line each that opens the same detail the card did. Measured in
 * a browser at the same size after the change (2026-12-28, 3,000 events):
 * Search button y=425, total y=684, first event y=855, nine events readable without scrolling.
 *
 *   npx tsx tests/the-search-page-puts-events-on-the-first-screen.test.ts   (no database)
 */
import fs from "node:fs";
import path from "node:path";
import { formIsFolded, filterSummary, entriesViewFrom, eventRow } from "../client/src/lib/logSearchLayout";

const ROOT = path.resolve(import.meta.dirname, "..");
const read = (f: string) => fs.readFileSync(path.join(ROOT, f), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

console.log("\n1. When the form folds");
ok(!formIsFolded(null, false), "before the first search it is open: a new analyst needs the guided fields");
ok(formIsFolded(null, true), "once there are results it folds to the bar and the Search button");
ok(!formIsFolded(true, true) && formIsFolded(false, false), "a choice made by hand is kept, with results or without");

console.log("\n2. The folded form still says which filters are in force");
{
  const base = { queryStatesWindow: false, timeRange: "24h", logLevel: "all", category: "all", source: "all", quick: [] as Array<[string, string]>, quickApplied: true };
  ok(JSON.stringify(filterSummary(base)) === `["Last 24 hours"]`, "the time range, always");
  ok(filterSummary({ ...base, queryStatesWindow: true })[0] === "Window from the query", "a query that states its own window: the selector is not what is searched, and the line says so");
  ok(filterSummary({ ...base, timeRange: "custom", startDate: "2019-02-01", endDate: "" })[0] === "2019-02-01 → now" && filterSummary({ ...base, timeRange: "custom" })[0] === "Custom range (not set)", "a custom range by its dates — or as not set");
  const all = filterSummary({ ...base, logLevel: "error", category: "authentication", source: "sshd", quick: [["Host", "fin-db-07"], ["User", " "], ["Outcome", "failure"]] });
  ok(JSON.stringify(all) === JSON.stringify(["Last 24 hours", "Level: error", "Category: authentication", "Source: sshd", "Host: fin-db-07", "Outcome: failure"]), `every filter that is set, none that is not  [${all.join(" | ")}]`);
  ok(!filterSummary({ ...base, quick: [["Host", "fin-db-07"]], quickApplied: false }).some((c) => /Host/.test(c)), "quick filters the search bar has overridden are not listed as in force");
}

console.log("\n3. An event as one line");
{
  process.env.TZ = "UTC";
  const log = { id: "1", timestamp: "2026-12-27T23:14:13.000Z", level: "info", category: "authentication", source: "sshd", user: "alice", sourceIp: "10.1.0.0", action: "login_failed", message: "Failed password\n for alice  from 10.1.0.0", rawPayload: { raw: "<38>sshd[100]: Failed password for alice" }, storageTier: "hot" };
  const r = eventRow(log, false);
  ok(r.level === "info" && r.user === "alice" && r.sourceIp === "10.1.0.0" && r.action === "login_failed" && r.text === "Failed password for alice from 10.1.0.0", "the fields an analyst scans, and the message on one line");
  ok(/2026/.test(r.time) && r.time.length > 10, `the time, through the page's clock  [${r.time}]`);
  ok(eventRow(log, true).text === "<38>sshd[100]: Failed password for alice", "with Raw on, the device's own line");
  ok(eventRow({ ...log, rawPayload: null }, true).text === r.text, "…or the message, when the row carries no raw line");
  ok(!r.archived && eventRow({ ...log, storageTier: "cold" }, false).archived && eventRow({ ...log, payloadFetched: false }, false).archived, "an archived event is marked");
  const empty = eventRow({ id: "2" }, false);
  ok(empty.user === "" && empty.text === "" && empty.time === "—", "a row with nothing in it is blanks, not 'undefined'");
  ok(entriesViewFrom(null) === "table" && entriesViewFrom("cards") === "cards" && entriesViewFrom("nonsense") === "table", "the table is the default; the cards are a remembered choice");
}

console.log("\n4. The page");
{
  const page = read("client/src/pages/log-search.tsx");
  ok(/data-testid="search-form" data-folded=\{formFolded \? "yes" : "no"\}/.test(page), "the form card carries whether it is folded");
  for (const id of ["filters-mode", "search-filters", "exact-templates"]) ok(new RegExp(`className=\\{\`[^\`]*\\$\\{fold\\}\`\\} data-testid="${id}"`).test(page), `${id} folds with it`);
  ok(/data-testid="button-toggle-filters"/.test(page) && /setFormChoice\(formFolded\)/.test(page) && /data-testid="active-filter"/.test(page), "one line opens it again and lists the filters in force");
  ok(page.indexOf('data-testid="button-toggle-filters"') < page.indexOf('data-testid="button-search-logs"'), "…above the Search button, which never folds");
  ok(/data-testid="text-summary-line"/.test(page) && /<CardContent className=\{`space-y-4 \$\{summaryOpen \? "" : "hidden"\}`\}>/.test(page) && /data-testid="button-toggle-summary"/.test(page), "the summary is its sentence on one line until Details is pressed");
  ok(/entriesView === "table" \? \(\s*<LogEventsTable/.test(page) && /data-testid="entries-view-cards"/.test(page) && /<LogResultsList/.test(page), "events are the table by default, and the cards are still there");
  const table = read("client/src/components/LogEventsTable.tsx");
  ok(/onClick=\{\(\) => onSelectLog\(log\)\}/.test(table) && /onKeyDown=/.test(table) && /tabIndex=\{0\}/.test(table), "a line opens the event's detail, by click or by keyboard");
  ok(/onSelectLog=\{openLogDetail\}/.test(page.slice(page.indexOf("<LogEventsTable"), page.indexOf("<LogEventsTable") + 400)), "…the same detail the card opened");
  ok(!/toLocaleString\(/.test(table + read("client/src/lib/logSearchLayout.ts")), "no raw toLocaleString: times go through the one clock");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-search-page-puts-events-on-the-first-screen: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
