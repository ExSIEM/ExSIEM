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
 * to", a tenant-digest drill-down, a deep link — writes the query that RAN,
 * its time range (custom ranges carry their ISO bounds) and the MODE it ran
 * in (the search bar / Ask AI) to the URL, replacing the entry; the case the
 * search came from rides along. The deep-link effect re-runs the URL's query
 * with the URL's range unless it is the one last run, so writing the URL
 * never re-runs the search that wrote it. The edited-away concern is gone
 * because the URL tracks what ran, not what was typed.
 *
 * `mode` closes a second gap the first pass left open: restoring `q` alone
 * re-ran the right query but always reopened on the search bar, so an
 * "Ask AI" question ran again in the background while the box actually
 * holding that text was never the one on screen. To the analyst that reads
 * exactly like the text having vanished. (Phase 2 of the search UX
 * simplification later collapsed what used to be separate Filters and ExQL
 * tabs into that one search bar — `mode` dropped from three values to two,
 * and a URL still carrying an old "filters"/"exql" value just opens the bar,
 * the view it would have shown anyway.)
 *
 * CC-05/M-101-05 (Hotfix Bug Assessment, 2026-10-01) closes a THIRD gap: the
 * URL carried only the query and time range, so Back or a shared link reset
 * the Level/Category/Source dropdowns to "all" and a sweep's tenant scope to
 * "current" — a filtered, scoped search read back as its own broader,
 * unscoped one. `level`/`category`/`source`/`scope`/`tenants` now round out
 * the receipt, built by ONE pure transform (`searchRunToQueueState`) every
 * search-triggering control calls with the fields it actually sent — not
 * three call sites each assembling their own partial, drifting copy. The
 * same drift had reached two OTHER places that read the live search box
 * instead of this receipt: the case-evidence attachment dialog (CC-04/
 * M-101-04) and the tenant-digest drill-down (CC-06/M-101-06) — both covered
 * by their own gates (tests/log-row-to-case-evidence.test.ts,
 * tests/mssp-tenant-search.test.ts).
 *
 * HOW IT IS CHECKED. Section 1 drives the spec's round trip, including the
 * new fields. Section 2 pins the page: the strip is gone; the URL is written
 * from the run sites and from nowhere else (not on a keystroke); the
 * last-run guard; the URL's range and custom bounds honoured on re-run; the
 * case kept; the restored mode reopens the right view, with the search bar
 * re-populated so it is not merely selected but shows what ran; the filters
 * and tenant scope restore too, fed straight into the re-run rather than
 * relying on not-yet-updated component state. Section 3 pins the shared
 * pure transform both run sites now go through.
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
  ok(same(dflt, { q: "", range: "24h", from: "", to: "", case: "", mode: "search", level: "", category: "", source: "", scope: "current", tenants: "" }),
    `no URL is no run, over the default range, mode and scope  [${JSON.stringify(dflt)}]`);
  ok(encodeQueueState(dflt, LOG_SEARCH_SPEC) === "", "…and encodes to the bare path");
  const run = {
    q: "What are the indicators of lateral movement?", range: "7d", from: "", to: "", case: "c-1", mode: "ai",
    level: "error", category: "malware", source: "firewall", scope: "current", tenants: "",
  };
  const qs = encodeQueueState(run, LOG_SEARCH_SPEC);
  ok(same(decodeQueueState(qs, LOG_SEARCH_SPEC), run), `a run with filters is a sorted, encoded query string that decodes to the run that produced it  [${qs}]`);
  const custom = { q: "x", range: "custom", from: "2026-09-20T00:00:00.000Z", to: "2026-09-21T00:00:00.000Z", case: "", mode: "search", level: "", category: "", source: "", scope: "current", tenants: "" };
  ok(same(decodeQueueState(encodeQueueState(custom, LOG_SEARCH_SPEC), LOG_SEARCH_SPEC), custom), "a custom range carries its bounds, alongside the mode");
  // 90d became a real range when the spec caught up with the page's control
  // (tests/log-search-narrows-what-ran.test.ts); `2w` is one the page has never offered.
  ok(decodeQueueState("?q=x&range=2w", LOG_SEARCH_SPEC).range === "24h", "an unknown range is the default, not a request the server refuses");
  ok(decodeQueueState("?q=x&mode=chat", LOG_SEARCH_SPEC).mode === "search", "an unknown mode is the default, not a mode the page doesn't have");
  ok(decodeQueueState("?q=x&mode=filters", LOG_SEARCH_SPEC).mode === "search" && decodeQueueState("?q=x&mode=exql", LOG_SEARCH_SPEC).mode === "search",
    "a pre-Phase-2 link (mode=filters or mode=exql, from before the two tabs merged) still opens the search bar — the view it would have shown anyway");
  ok(same(LOG_SEARCH_SPEC.range.allowed, ["1h", "24h", "7d", "30d", "90d", "custom"]), "the ranges are the page's own six (90d included)");
  ok(same(LOG_SEARCH_SPEC.mode.allowed, ["search", "ai"]), "the modes are the page's own two: the search bar, or Ask AI");
  const pivot = decodeQueueState("?q=192.0.2.45&case=c-9", LOG_SEARCH_SPEC);
  ok(pivot.q === "192.0.2.45" && pivot.case === "c-9" && pivot.mode === "search",
    "the deep link a case's chip builds decodes to its query and its case, defaulting to the search bar it always ran as");

  console.log("\n--- CC-05/M-101-05: level, category, source and tenant scope round-trip too ---");
  ok(same(LOG_SEARCH_SPEC.scope.allowed, ["current", "all", "custom"]), "scope is the page's own three tenant-scope values");
  const filtered = { q: "x", range: "24h", from: "", to: "", case: "", mode: "search", level: "warn", category: "auth", source: "sshd", scope: "current", tenants: "" };
  ok(same(decodeQueueState(encodeQueueState(filtered, LOG_SEARCH_SPEC), LOG_SEARCH_SPEC), filtered),
    "a filtered search (level + category + source) round-trips, not just the query and range");
  const swept = { q: "x", range: "24h", from: "", to: "", case: "", mode: "search", level: "", category: "", source: "", scope: "custom", tenants: "t-1,t-2" };
  ok(same(decodeQueueState(encodeQueueState(swept, LOG_SEARCH_SPEC), LOG_SEARCH_SPEC), swept),
    "a custom sweep's scope and its comma-joined tenant set round-trip");
  ok(decodeQueueState("?scope=global", LOG_SEARCH_SPEC).scope === "current", "an unknown scope is the default, not a scope the page doesn't have");
  ok(LOG_SEARCH_SPEC.level.default === "" && LOG_SEARCH_SPEC.category.default === "" && LOG_SEARCH_SPEC.source.default === "",
    `level/category/source default to "" — the server's own no-filter sentinel (currentSearchFields already translates the UI dropdowns' "all" to "" before a run is ever remembered), so a URL never carries a literal "level=all"`);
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
  ok(/if \(view\.mode !== searchMode\) setSearchMode\(view\.mode as typeof searchMode\);/.test(ls),
    "…the page reopens on the mode that actually ran, not always the search bar");
  ok(/if \(view\.mode !== "ai"\) setExqlText\(q\);/.test(ls),
    "…and restoring a non-AI run re-populates the search bar, not just selects an empty one");

  console.log("\n--- CC-05/M-101-05: the restore feeds filters and tenant scope into the SAME run, not just the UI controls ---");
  ok(/setLogLevel\(view\.level \|\| "all"\);\s*setCategoryFilter\(view\.category \|\| "all"\);\s*setSourceFilter\(view\.source \|\| "all"\);/.test(ls),
    "the Level/Category/Source dropdowns restore to what the run actually used, not reset to \"all\"");
  ok(/setTenantScope\(view\.scope as typeof tenantScope\);/.test(ls) &&
     /const tenants = view\.tenants \? view\.tenants\.split\(","\)\.filter\(Boolean\) : \[\];\s*setSelectedTenants\(new Set\(tenants\)\);/.test(ls),
    "…and the tenant-scope control restores a custom sweep's exact tenant set");
  ok(/logLevel: view\.level,\s*category: view\.category \|\| undefined,\s*source: view\.source \|\| undefined,/.test(ls),
    "the re-run itself carries the decoded filters directly — not the (not-yet-updated) component state");
  ok(/\(view\.scope === "all" \? \{ scopeAll: true \}\s*: view\.scope === "custom" && tenants\.length > 0 \? \{ tenantIds: tenants \}\s*: \{\}\)/.test(ls),
    "…and the decoded tenant scope, translated to the same scopeAll/tenantIds shape every other search sends");

  // Three since a team saved search became runnable in one click: runSavedSearch
  // writes its own receipt because it records the run as a Search-mode run on
  // the preset the stored text carries, before the mode/range state has caught
  // up (tests/saved-search-round-trip.test.ts).
  const writes = ls.match(/syncQueueUrl\(encodeQueueState\(/g) ?? [];
  ok(writes.length === 3, `the URL is written from exactly the run sites: the shared runSearch (rememberRun), narrow-to (refineSearch) and a saved-search run (runSavedSearch)  [${writes.length}]`);
  ok(/const runSavedSearch = \(query: string\) => \{[\s\S]{0,900}?syncQueueUrl\(encodeQueueState\(searchRunToQueueState\(fields, fromCaseId \?\? "", "search"\), LOG_SEARCH_SPEC\)\);/.test(ls),
    "…and the saved-search run records itself as a Search-mode run of exactly the stored query");
  ok(/const runSearch = \(query: string, scopeOverride\?: \{ scopeAll\?: true; tenantIds\?: string\[\] \}\) => \{/.test(ls),
    "CC-05/06/07: ONE function runs a search and remembers its receipt — the search button, the tenant-digest drill-down and the post-offense-create refresh all call it, instead of each assembling its own partial copy");
  ok(/setShowSuggestions\(false\);\s*runSearch\(effectiveQuery\);\s*\};/.test(ls),
    "the search button goes through runSearch");
  ok(/const ranQuery = searchResults\?\.query \?\? searchQuery;\s*if \(ranQuery\) runSearch\(ranQuery\);/.test(ls),
    "CC-06: the post-Create-Offense refresh re-runs the query that ACTUALLY ran (searchResults.query), not the live search box — which in \"search\" mode never even holds the compiled ExQL");
  ok(/runSearch\(searchResults\.query, \{ tenantIds: \[t\.tenantId\] \}\);/.test(ls),
    "CC-06/M-101-06: the tenant-digest drill-down narrows with the sweep's own executed query, not the live search box");
  ok(/const rememberRun = \(fields: SearchRunFields\) => \{\s*lastRunRef\.current = fields\.query;\s*syncQueueUrl\(encodeQueueState\(searchRunToQueueState\(fields, fromCaseId \?\? "", searchMode\), LOG_SEARCH_SPEC\)\);/.test(ls),
    "rememberRun builds the receipt from the fields a search was ACTUALLY sent with, via the shared pure transform");
  // A narrowed query is exact ExQL, so narrow-to now lands it in the search
  // bar and records the run as a Search-mode run (tests/log-search-narrows-what-ran.test.ts).
  ok(/const ranFields = resultFieldsRef\.current;\s*const fields: SearchRunFields = ranFields \? \{ \.\.\.ranFields, query: next, broadenToRawEvidence: undefined, executionMode: "deterministic" \} : \{ \.\.\.searchFieldsRef\.current\(next\), executionMode: "deterministic" \};\s*searchMutation\.mutate\(fields\);\s*lastRunRef\.current = next;\s*syncQueueUrl\(encodeQueueState\(searchRunToQueueState\(fields, fromCaseIdRef\.current \?\? "", "search"\), LOG_SEARCH_SPEC\)\);/.test(ls),
    "narrow-to writes the narrowed query it ran, its filters and scope, and the tab it ran in — Search (the case read off a ref, not a dependency)");
  ok(!/useEffect\(\(\) => \{[^}]*syncQueueUrl/.test(ls), "…and no effect writes it on a keystroke — only a run does");
  ok(/query=\{searchResults\?\.query \?\? searchQuery\}/.test(ls),
    "CC-04/M-101-04: the case-evidence attachment records the query that actually produced the row, not the live search box");

  const readme = read("README.md");
  ok(/Log Search remembers its last run/.test(readme) && /not as you type/.test(readme), "README says so");
}

console.log("\n=== 3. the shared transform: one place decides what a run's receipt looks like ===");
{
  const ls = stripComments(read("client/src/pages/log-search.tsx"));
  ok(/function searchRunToQueueState\(fields: SearchRunFields, caseId: string, mode: string\) \{/.test(ls),
    "a module-level pure function, not a component closure — safe to call from a ref-stable callback (narrow-to) as well as the component body");
  ok(/scope: fields\.scopeAll \? "all" : tenantIds\.length > 0 \? "custom" : "current",/.test(ls),
    "scope is DERIVED from the fields a search actually carried (scopeAll/tenantIds), never asserted independently — so it can't drift from what was really sent");
  ok(/tenants: tenantIds\.join\(","\),/.test(ls), "the tenant set is comma-joined for the URL and split back out on decode");
}

console.log(`\n${"═".repeat(60)}\n  log-search-remembers-its-run: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
