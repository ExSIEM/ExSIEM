/**
 * A page-capped total must be LABELLED as a floor, not rendered as a count.
 *
 * The cross-tier row fan-out fetches a bounded page from ClickHouse
 * (min(need, 5000) rows) and then re-applies in memory the filters ClickHouse
 * could not evaluate — `action:`, `port:`, `| where` pipes. In that branch:
 *
 *     totalCount = pgTotal + chFiltered.length
 *
 * `chFiltered.length` counts matches WITHIN the fetched page, not within the
 * range. So `action:denied last 60d` over half a million matches reported a few
 * thousand, and the UI rendered it flat as "1,247 results".
 *
 * The sum is still the right number to report — the alternative, ClickHouse's
 * own `count()`, only saw the pushed-down predicates and would count the
 * UNFILTERED window, over-reporting far more grossly in the other direction.
 * Neither is the answer, so the fix is to say which one this is.
 *
 * These are structural assertions across the engine and the UI, because the
 * failure is a rendered STRING and a boolean flag: the number is already
 * whatever the data made it, and a live ClickHouse (unavailable here) would not
 * make the label appear.
 *
 * Run:  npx tsx tests/exql-total-lower-bound.test.ts
 */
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
const engine = readFileSync(join(here, "..", "server", "exqlEngine.ts"), "utf8");
const ui = readFileSync(join(here, "..", "client", "src", "pages", "exql-explorer.tsx"), "utf8");
// Comment-insensitive: these are claims about behaviour, and the explanatory
// comments quote the wording they replaced.
const engineCode = engine.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
const uiCode = ui.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

console.log("\n=== the engine detects and reports the floor ===");
ok(/totalCountIsLowerBound\?: boolean;/.test(engine),
  "the query plan carries a totalCountIsLowerBound flag — a caller cannot decide how to render a number it has no way to distinguish");
// The floor has two conditions since the bounded-count work: the residual page
// FILLED (rows incomplete too) or the count was BOUNDED (rows whole, number a
// floor). Pinning the page condition under its own name keeps both flagged.
ok(/_pageFloor = _residualTotal && chRows\.length >= _chFetchCap/.test(engineCode) && /_totalIsFloor = _pageFloor \|\| _boundedFloor/.test(engineCode),
  "the floor is detected from the CH page coming back FULL: under the cap the page held the whole window and the sum is exact, so the label must NOT fire then");
// Q16 (Assessment 110): the fetch and its cap are the page window cap now.
ok(/_chFetchCap = Math\.min\(tierMergeNeed, TIER_PAGE_CAP\)/.test(engineCode),
  "…and the cap it compares against is the same expression the fetch actually used — a hard-coded 5000 would miss every query whose page need was smaller");
// `incomplete` means the ROWS are not exhaustive — true of a page floor, not of
// a bounded count whose page is whole; the total flag is set for both.
ok(/_totalIsFloor \? \{ totalCountIsLowerBound: true, \.\.\.\(_pageFloor \? \{ incomplete: true \} : \{\}\) \}/.test(engineCode),
  "a floor also sets `incomplete`, the flag that already means 'do not present these rows as exhaustive' — the two conditions are the same claim");
ok(/if \(_pageFloor\) \{[\s\S]{0,400}?queryPlan\.reason \+=/.test(engineCode) && /else if \(_boundedFloor\) \{[\s\S]{0,200}?queryPlan\.reason \+=/.test(engineCode),
  "…and the plan's human-readable reason says so too, matching how every other partial-coverage condition in this engine is surfaced");
ok(/LOWER BOUND, not the number of matches/.test(engine),
  "the wording names what the number is, rather than hedging — an analyst reading it must not have to infer the failure mode");

console.log("\n=== the UI renders it as a floor ===");
ok(/totalCountIsLowerBound\?: boolean;/.test(ui),
  "the client's result type knows about the flag — a flag the UI cannot see is a fix on paper only");
ok(/totalCountIsLowerBound && "at least "/.test(uiCode),
  "the headline count is prefixed 'at least' when the total is a floor");
ok(/data-testid="total-lower-bound"/.test(ui),
  "…and an explicit callout is rendered alongside it, not only a tooltip");
ok(/of \{result\.plan\?\.totalCountIsLowerBound \? "at least " : ""\}/.test(uiCode),
  "the pagination line says 'of at least N' too — it is the same number, and labelling one place and not the other is worse than labelling neither");

console.log("\n=== paging must not stop at a boundary that isn't the end ===");
ok(/totalCountIsLowerBound[\s\S]{0,120}?result\.rows\.length >= PAGE_SIZE/.test(uiCode),
  "the pager is shown when a floor total comes back with a FULL page — gating it on `totalCount > PAGE_SIZE` alone hides paging exactly when there is more to page through");
ok(/totalCountIsLowerBound[\s\S]{0,160}?result\.rows\.length < PAGE_SIZE[\s\S]{0,160}?offset \+ result\.rows\.length >= result\.totalCount/.test(uiCode),
  "…and Next is enabled off the page-full signal instead of the under-reported total, which would go 'past the end' while rows remain");

console.log(`\nexql-total-lower-bound: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
console.log("A page-capped total is labelled a floor, in the engine and on screen.");
process.exit(0);
