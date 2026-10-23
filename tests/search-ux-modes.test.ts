/**
 * The search UX contract: one page, two EXPLICIT modes, honest receipts.
 *
 * The V72 first-user validation passed search functionally but called the
 * experience what it was: "Log Search" was secretly AI-only under a generic
 * name, deterministic search hid behind DSL literacy in a separately named
 * ExQL Explorer, and the honest response fields (fallback, reliability) never
 * reached the operator's eyes with any prominence. The owner's verdict:
 * "quite confusing and inaccurate." V72 fixed that with three explicit tabs
 * (Filters / ExQL / Ask AI); a later owner's verdict on THAT was "too many
 * tabs... make it easier to do via the GUI."
 *
 * Phase 2 of the search UX simplification (this file now pins) collapsed
 * Filters and ExQL — the two tabs that were both exact and never touched a
 * model — into ONE search bar, with the quick-filter fields shown beside it
 * always, never hidden behind a tab of their own:
 *  - ONE unified page with a mode selector: Search (exact, DEFAULT; the bar
 *    plus its quick filters) | Ask AI (interpreted, labeled as such).
 *  - The quick filters compile client-side to deterministic ExQL from
 *    allowlisted fields with CANONICAL values (warn, not warning) — no
 *    model, ever — and are consulted only when the bar itself is empty; the
 *    bar is authoritative the moment it has text.
 *  - Every result answers "how did this run": an exact-search receipt for
 *    deterministic runs, the AI-interpreted banner (with the generated query
 *    and one-click "Edit as ExQL") for model runs, the AI-unavailable
 *    fallback banner when NL degraded to keywords.
 *  - The V72 unverified-zero state renders as loudly as an error, with the
 *    matching evidence shown in the results table instead of a blank screen.
 *  - Navigation says what each entry is: Log Search = "one search bar,
 *    exact by default"; ExQL Explorer = the advanced console.
 *
 * Run: npx tsx tests/search-ux-modes.test.ts   (no DB needed)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const page = readFileSync(join(ROOT, "client", "src", "pages", "log-search.tsx"), "utf8");

console.log("\n=== one page, two explicit modes — deterministic by default ===");
{
  ok(/useState<"search" \| "ai">\("search"\)/.test(page),
    "the page opens in Search mode — exact search is the default, AI is a choice");
  for (const t of ["mode-search", "mode-ai"]) {
    ok(page.includes(`data-testid="${t}"`), `mode tab '${t}' exists`);
  }
  ok(!page.includes('data-testid="mode-filters"') && !page.includes('data-testid="mode-exql"'),
    "Filters and ExQL are no longer separate tabs — Phase 2 collapsed them into the one Search tab");
  ok(page.includes('role="tablist"') && page.includes('aria-label="Search mode"'),
    "the mode selector is an accessible tablist");
  ok(/interpreted/.test(page) && /never a model/.test(page),
    "the tabs SAY which mode is exact and which is interpreted");
  ok(/data-testid="search-mode"/.test(page) && /data-testid="exql-mode"/.test(page) && /data-testid="filters-mode"/.test(page),
    "the search bar and the quick filters render together under one Search tab, not two");
}

console.log("\n=== Quick filters: exact, allowlisted, canonical, always visible ===");
{
  ok(page.includes("buildFilterExQL"), "the form compiles to ExQL client-side");
  const fn = page.slice(page.indexOf("const buildFilterExQL"), page.indexOf("const handleSearch"));
  ok(/sourceIp:\$\{ip\}/.test(fn) && /user:\$\{usr\}/.test(fn) && /level:\$\{logLevel\}/.test(fn),
    "…from allowlisted fields only (sourceIp, user, level + shared controls)");
  ok(!/aiModelProvider|ai-search.*ai|Brain/.test(fn),
    "…and the compiler involves no model");
  ok(page.includes("<code>warn</code>") && page.includes('"warning" is stored as'),
    'the canonical level values are shown to the user (a device\'s "warning" is stored as warn — the V72 zero-result confusion)');
  // Host and User are SeenNameInputs (they drop down seen names), which render
  // their testId as the input's data-testid.
  for (const t of ["filter-source-ip", "filter-text", "filter-user", "filter-host"]) {
    ok(page.includes(`data-testid="${t}"`) || page.includes(`testId="${t}"`), `filter input '${t}' exists`);
  }
}

console.log("\n=== every result answers 'how did this run' ===");
{
  ok(page.includes('data-testid="exact-query-banner"') && page.includes("no model involved"),
    "deterministic runs get an exact-search receipt naming the verbatim query");
  ok(page.includes('data-testid="ai-query-banner"') && page.includes("AI interpreted your search as ExQL"),
    "AI runs show the generated query, labeled as interpretation");
  ok(page.includes('data-testid="ai-unavailable-banner"'),
    "NL-degraded-to-keywords is announced, never silent");
  ok((page.match(/data-testid="edit-as-exql"|data-testid="unverified-edit-exql"/g) ?? []).length >= 2,
    "one-click 'Edit as ExQL' hands any query to the exact mode for refinement");
  ok(/setExqlText\(searchResults\.query\); setSearchMode\("search"\)/.test(page),
    "…and the handoff actually loads the query into the search bar");
}

console.log("\n=== the V72 unverified-zero state is loud and evidence-bearing ===");
{
  ok(page.includes('data-testid="unverified-zero-banner"'),
    "an aggregate zero contradicted by evidence renders a dedicated banner");
  ok(page.includes("query fault, not an absence of activity"),
    "…that says plainly what the zero means");
  ok(/reliability === "unverified-zero" && data\.aggregateFallbackEvidence\?\.rows\?\.length/.test(page) &&
     /logs: data\.aggregateFallbackEvidence\.rows/.test(page),
    "…and the matching evidence rows are surfaced in the results table, not hidden behind a blank screen");
  ok(page.includes("Matching Evidence (query itself matched 0)"),
    "…with the table header labeling them as evidence, never as the query's own result");
  ok(/reliability\?: "direct" \| "fallback" \| "unverified-zero"/.test(page),
    "the SearchResult type carries the server's reliability contract");
}

console.log("\n=== navigation says what each entry is ===");
{
  const nav = readFileSync(join(ROOT, "client", "src", "lib", "navigation.ts"), "utf8");
  ok(/Log Search[\s\S]{0,600}exact ExQL syntax \(default\)/.test(nav),
    "the Log Search entry names its one search bar, exact-by-default");
  ok(/ExQL Explorer[\s\S]{0,300}Advanced ExQL console/.test(nav),
    "ExQL Explorer is described as the advanced console, not a mystery sibling");
  ok((nav.match(/href: "\/log-search"/g) ?? []).length === 1,
    "exactly one navigation entry points at /log-search");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
