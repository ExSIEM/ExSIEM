/**
 * A narrowed Log Search runs over the window and filters the analyst chose.
 *
 * WHAT WAS WRONG. Log Search had four request sites and three request bodies.
 * The search button sent the query, the time range WITH its custom bounds, the
 * level, category and source filters and the tenant scope. The "narrow to this
 * value" path (facet panel, every row's field table, the detail dialog) sent
 * `{ query, timeRange, logLevel }`: for a custom window that is
 * `timeRange: "custom"` with no dates, which the server reads as "last 24h" —
 * so narrowing a search over last March silently re-ran it over today, and it
 * dropped the category and source filters and the tenant scope besides. The
 * refetch after Create Offense and the "hits by tenant" chip each dropped the
 * dates, category and source the same way. The URL written by the narrow path
 * recorded `from: "", to: ""` for a custom run, so reopening it lost the window
 * again.
 *
 * WHAT THIS PINS. One builder, currentSearchFields(query), assembles the body,
 * and every request site sends what it returns (the chip overrides only the
 * tenant set). The narrow path reads it off a ref so its identity stays stable
 * for the memoised result list.
 *
 * EXSIEM-106-008. Section 3 used to pin the server FALLBACK that made the
 * omission silent — `custom` with no dates became `last 24h`. That fallback was
 * removed by a later change to the same guard, and this gate kept asserting it:
 * it was pinning a description of the server that had stopped being true, while
 * the real behaviour had become *two* silent answers depending on query shape
 * (an implicit last-24h base for a pipe-first query, an unbounded whole-table
 * scan for a base query). The route now REFUSES an incomplete custom range with
 * a 400, so there is one stated contract instead of an accident, and section 3
 * pins that refusal. The live proof that the 400 actually comes back is
 * tests/custom-range-without-bounds-is-refused.test.ts.
 *
 * Run: npx tsx tests/log-search-narrow-keeps-the-window.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { routeSourceFiles } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ls = read("client/src/pages/log-search.tsx");

console.log("\n=== 1. one builder carries the window, the filters and the scope ===");
ok(/const currentSearchFields = \(query: string\): SearchRunFields => \(\{\s*query,\s*timeRange,\s*startDate: timeRange === "custom" \? localInputToIso\(customStartDate\) : undefined,\s*endDate:\s*timeRange === "custom" \? localInputToIso\(customEndDate\)\s*: undefined,\s*logLevel: logLevel === "all" \? "" : logLevel,\s*category: categoryFilter === "all" \? undefined : categoryFilter,\s*source: sourceFilter === "all" \? undefined : sourceFilter,[\s\S]{0,800}?\.\.\.tenantScopeFields\(\),\s*\}\);/.test(ls),
  "currentSearchFields(query) builds the custom bounds, level, category, source and tenant scope in one place");
ok(/category\?: string;\s*source\?: string;\s*scopeAll\?: boolean;\s*tenantIds\?: string\[\];/.test(ls),
  "…and the mutation's own type names category and source, so no site needs an `as any` to send them");

console.log("\n=== 2. every request site sends what the builder returns ===");
// Since the canonical search-run receipt (CC-05/06/07, 2026-10-01) the search
// button, the post-create refetch and the hits-by-tenant chip all go through
// ONE runSearch(), which sends the builder's body and writes the URL from the
// very fields it sent. The URL restore (which feeds the decoded link, never
// not-yet-updated component state) and narrow-to (a stable callback reading
// the builder off a ref) are the only other request sites. Five sites became
// three plus one shared path; the property — every request carries the
// window, the filters and the scope — is the same.
// Four since a team saved search became runnable in one click (runSavedSearch,
// tests/saved-search-round-trip.test.ts): it sends the builder's body too, with
// the preset range the stored text carries, so the property — every request
// carries the window, the filters and the scope — still holds at every site.
// Five since a sweep cut short by its time budget offers "Search the remaining
// N tenants" (tests/sweep-scales-with-the-deployment.test.ts): it re-sends the
// fields the sweep itself RAN with — the builder's body as it was then, never
// the live controls — over only the unreached tenants, so the property holds
// there too.
// Six since a typed query's exact zero offers "Broaden to raw evidence"
// (EXSIEM-110-R03, tests/exql-boolean-one-grammar-every-tier.test.ts): it
// re-sends the fields that zero RAN with, plus the opt-in flag, so the property
// holds there too.
const sites = ls.match(/searchMutation\.mutate\(/g) ?? [];
ok(sites.length === 6, `six request sites: URL restore, runSearch, narrow-to, saved-search run, search-the-remaining-tenants, broaden-to-raw-evidence  [${sites.length}]`);
ok(/const ran = resultFieldsRef\.current; if \(ran\) searchMutation\.mutate\(\{ \.\.\.ran, broadenToRawEvidence: true \}\);/.test(ls),
  "…the broaden run sends the fields the zero ran with, plus the opt-in");
ok(/const ran = resultFieldsRef\.current \?\? currentSearchFields\(base\.query\);\s*const vars: SearchRunFields = \{ \.\.\.ran, query: base\.query, scopeAll: undefined, tenantIds: remaining \};\s*sweepMergeRef\.current = \{ vars, base \};\s*searchMutation\.mutate\(vars\);/.test(ls)
   && /resultFieldsRef\.current = variables as SearchRunFields;/.test(ls),
  "…the remaining-tenants run sends the fields the sweep ran with (the builder's body), narrowed to the unreached tenants");
ok(/const fields: SearchRunFields = \{\s*\.\.\.currentSearchFields\(q\),\s*\.\.\.\(preset \? \{ timeRange: preset, startDate: undefined, endDate: undefined \} : \{\}\),\s*executionMode: "deterministic",\s*\};\s*searchMutation\.mutate\(fields\);/.test(ls),
  "…the saved-search run sends the builder's body with the stored query's own preset range");
const runs = ls.match(/\brunSearch\(/g) ?? [];
// Four since 2026-12-27: Show recent logs runs a fixed query through the same runSearch,
// so it sends the form's own time range and filters like every other run.
ok(runs.length === 4 && /const runSearch = \(query: string/.test(ls) && /runSearch\(RECENT_LOGS_QUERY\)/.test(ls), `runSearch is defined once and called from exactly the post-create refetch, the search button, Show recent logs and the tenant chip  [${runs.length} calls]`);
// runSearch first refuses a custom range with neither bound — the server reads
// that as the last 24 hours (tests/log-search-narrows-what-ran.test.ts) — then
// sends the builder's body.
ok(/const runSearch = \(query: string, scopeOverride\?: \{ scopeAll\?: true; tenantIds\?: string\[\] \}\) => \{\s*if \(unboundedCustomRange\(\)\) \{[\s\S]{0,400}?return;\s*\}\s*const fields: SearchRunFields = scopeOverride\s*\?\s*\{ \.\.\.currentSearchFields\(query\), scopeAll: scopeOverride\.scopeAll, tenantIds: scopeOverride\.tenantIds \}\s*:\s*currentSearchFields\(query\);\s*searchMutation\.mutate\(fields\);\s*rememberRun\(fields\);/.test(ls),
  "runSearch sends the builder's body and records exactly the fields it sent");
ok(/if \(ranQuery\) runSearch\(ranQuery\);/.test(ls),
  "the refetch after Create Offense re-runs the search the analyst had on screen — window, filters and scope included");
ok(/runSearch\(effectiveQuery\);/.test(ls),
  "the search button sends the builder's body and records the bounds it actually sent");
ok(/const searchFieldsRef = useRef\(currentSearchFields\);\s*searchFieldsRef\.current = currentSearchFields;/.test(ls),
  "narrow-to reads the builder off a ref, so the window and filters are current without being dependencies");
// The narrowed query is exact ExQL, so it runs deterministically; the body is
// still the builder's (tests/log-search-narrows-what-ran.test.ts).
ok(/const ranFields = resultFieldsRef\.current;\s*const fields: SearchRunFields = ranFields \? \{ \.\.\.ranFields, query: next, broadenToRawEvidence: undefined, executionMode: "deterministic" \} : \{ \.\.\.searchFieldsRef\.current\(next\), executionMode: "deterministic" \};\s*searchMutation\.mutate\(fields\);\s*lastRunRef\.current = next;/.test(ls),
  "…narrowing sends the narrowed query WITH the current window, filters and scope");
ok(/\}, \[searchMutation\.mutate, toast\]\);/.test(ls),
  "…and its identity no longer changes when the range or level does (the memoised result list keeps one onPivot)");
ok(/from: fields\.timeRange === "custom" \? \(fields\.startDate \?\? ""\) : "",\s*to: fields\.timeRange === "custom" \? \(fields\.endDate \?\? ""\) : "",/.test(ls)
   && /const rememberRun = \(fields: SearchRunFields\) => \{\s*lastRunRef\.current = fields\.query;\s*syncQueueUrl\(encodeQueueState\(searchRunToQueueState\(fields,/.test(ls),
  "…and the URL it writes carries the custom bounds, not empty strings");
ok(!/searchMutation\.mutate\(\{ query: next, timeRange, logLevel \}\)/.test(ls),
  "the bare { query, timeRange, logLevel } body is gone");
ok(/runSearch\(searchResults\.query, \{ tenantIds: \[t\.tenantId\] \}\);/.test(ls),
  "the hits-by-tenant chip narrows ONLY the tenant set; the window and filters ride along and scopeAll is cleared (the override carries none)");
ok(!/\bas any\);\s*(?:rememberRun|\}\s*\}\s*,\s*onError)/.test(ls) && !/searchMutation\.mutate\([^;]*\bas any\b/.test(ls) && !/\} as any\);\s*\/\/ The dependency list/.test(ls),
  "no request site is cast to `any` any more");

console.log("\n=== 3. an incomplete custom range is refused at the API boundary, not answered silently ===");
// Read the whole route corpus, not routes.ts: the contract itself moved into
// server/routes/searchWindowContract.ts (the module-size ratchet would not take
// 28 more lines in a 21,000-line file), and a pin that names one file goes
// silently green-but-empty the next time something moves.
const rt = routeSourceFiles().map(read).join("\n");
ok(/export function incompleteCustomRange\([\s\S]{0,400}?if \(timeRange !== "custom" \|\| validatedStartDate \|\| validatedEndDate\) return null;\s*if \(queryHasExplicitTimeToken\(query\)\) return null;[\s\S]{0,400}?code: "INCOMPLETE_CUSTOM_RANGE",/.test(rt),
  "a custom range with neither bound is an INCOMPLETE_CUSTOM_RANGE — unless the query's own text names a window");
ok(/const _range = incompleteCustomRange\(timeRange, validatedStartDate, validatedEndDate, query\);\s*if \(_range\) return res\.status\(400\)\.json\(_range\);/.test(rt),
  "…and POST /api/logs/ai-search answers it with a 400 — which is why the client must always send the dates");
// It is handed the VALIDATED bounds, which is the ordering proof: an unparsable
// date has already become the 400 validateExplicitSearchBounds gives it
// (V75-SEARCH-001) and can never degrade into "no bound, therefore incomplete".
ok(/const validatedStartDate = _bounds\.startDate;/.test(rt)
   && rt.indexOf("const validatedStartDate = _bounds.startDate;") < rt.indexOf("const _range = incompleteCustomRange("),
  "…and it reads the VALIDATED bounds, after validation, so a supplied-but-invalid date keeps its own error");

console.log("\n=== 3b. every client request site refuses an incomplete custom range before sending ===");
// Four sending sites (section 2) and four refusals: runSearch, the narrow
// path (off a ref, so its identity stays stable), the saved-search run — only
// when the stored text carries no preset range of its own, since a preset
// overrides the picker — and the URL restore, which checks the DECODED link
// because that, not component state, is what it sends.
ok(/const unboundedCustomRange = \(\) =>\s*timeRange === "custom" && !localInputToIso\(customStartDate\) && !localInputToIso\(customEndDate\);/.test(ls),
  "one predicate names the incomplete window");
const refusals = ls.match(/unboundedCustomRange(?:Ref\.current)?\(\)/g) ?? [];
ok(refusals.length === 3, `runSearch, narrow-to and the saved-search run each consult it  [${refusals.length}]`);
ok(/if \(!preset && unboundedCustomRange\(\)\) \{[\s\S]{0,400}?return;\s*\}/.test(ls),
  "the saved-search run refuses only the preset-less case, where the page's own range is what runs");
ok(/if \(view\.range === "custom" && !view\.from && !view\.to\) \{[\s\S]{0,400}?return;\s*\}\s*searchMutation\.mutate\(\{/.test(ls),
  "the URL restore refuses a stale link whose custom range carries neither bound");
ok(!/would silently run over the last 24 hours/.test(ls),
  "no toast still tells the analyst about the last-24h fallback that no longer exists");

console.log("\n=== 4. README ===");
const readme = read("README.md");
ok(/\*\*Narrowing a search keeps its window, filters and tenant scope, and builds on the query that ran:\*\* clicking a facet, a field value or a "hits by tenant" chip appends `\| where …` to the executed ExQL, puts the result in the search bar and re-runs it with the same custom dates, level, category and source/.test(readme),
  "README's Log Search row says a narrowed search keeps the window, filters and tenant scope");

console.log(`\n=== log-search-narrow-keeps-the-window: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
