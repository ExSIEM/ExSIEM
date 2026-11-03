/**
 * "0 direct matches" and three rendered rows, on one screen, with nothing tying
 * them together.
 *
 * A Build 60 engineer ran a natural-language search with no AI model configured.
 * ExSIEM said so, showed the ExQL it had interpreted (`category=firewall last
 * 24h`), warned that the query returned ZERO direct matches — and then displayed
 * three result rows, a Total Logs of 3, and a deterministic summary. Both numbers
 * were right. Neither the sentence nor the layout said which was which, and the
 * assessment recorded it twice: "technically explainable but confusing… a new
 * engineer or analyst sees zero results and three result rows on the same
 * screen." Its recommendation was to present the deterministic fallback as a
 * FIRST-CLASS RESULT MODE rather than a footnote on a failed query.
 *
 * The contradiction had two halves.
 *
 *   THE SENTENCE was written for the structured ExQL surfaces, where a zero
 *   result really is displayed and "Search returned 0 results, but 3 accepted
 *   event(s) match…" is exactly true. AI Log Search then overwrote totalCount
 *   and rows with the fallback before rendering, so on that surface the same
 *   sentence described a result that had been replaced. The subject had to
 *   become the QUERY — the thing that returned nothing — and never "search",
 *   which the analyst can see returned rows.
 *
 *   THE PAGE never read the flag. The server had marked these rows
 *   `hotStoreFallback: true` with a `fallbackReason` since B50-UI-002; the log
 *   search page ignored both, so evidence-store rows arrived looking exactly
 *   like query results under a shared "Total Logs" label.
 *
 * Measured on the auditor's own scenario — three firewall test events, ExQL
 * `category=firewall last 24h`, tenant-scoped:
 *
 *   before  "Search returned 0 results, but 3 accepted event(s) … match …"
 *   after   "The executed query — interpreted as `category=firewall last 24h` —
 *            matched 0 events directly. The results shown are evidence-store
 *            matches: 3 accepted event(s) …"
 *
 * Usage: npx tsx tests/search-fallback-result-mode.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  const consistency = read("server/searchConsistency.ts");
  const routes = readRouteSource();
  const feature = read("server/routes/featureRoutes.ts");
  const page = read("client/src/pages/log-search.tsx");

  console.log("\n=== the warning's subject is the query, where the query's rows were replaced ===");
  {
    ok(/servesFallback\?: boolean;/.test(consistency),
      "the probe is told whether its caller will SHOW the fallback rows");
    ok(/opts\.servesFallback\s*\n?\s*\? `The executed query — \$\{ran\} — matched 0 events directly\./.test(consistency),
      "…and when it will, the zero is attributed to the executed query by name");
    ok(/The results shown are evidence-store matches/.test(consistency),
      "…and the rows on screen are named as what they are");
    ok(/: `Search returned 0 results, but \$\{matched\}\.`/.test(consistency),
      "…while the structured surface, which really does display zero rows, keeps its accurate wording");

    // The two callers, which is what makes the flag meaningful rather than decorative.
    // V72 made the flag presentation-dependent: a row presentation replaces
    // result.rows (servesFallback), an aggregate presentation only ATTACHES the
    // evidence (aggregateFallbackEvidence) because the count/timechart itself
    // still displays its zero. servesFallback is therefore the negation of
    // isAggregatePresentation, not a constant.
    // Formatting-tolerant since the v74 remediation made the call multi-line
    // (it now also threads effectiveFilters); the invariant pinned here is
    // unchanged: servesFallback is the negation of isAggregatePresentation.
    // Since EXSIEM-110-R03 the call lives in searchConsistency.ts zeroResultPolicy,
    // and a typed query's authoritative zero (no opt-in) is never replaced either.
    ok(/zeroResultConsistencyCheck\(\{[\s\S]{0,400}?servesFallback: !isAggregatePresentation && !authoritative/.test(consistency),
      "AI Log Search — which replaces result.rows and result.totalCount when the presentation is rows — passes it presentation-dependently");
    ok(/result\.rows = probe\.fallbackRows;[\s\S]{0,80}result\.totalCount = probe\.fallbackTotal;/.test(consistency),
      "…control: that replacement is exactly why the old sentence contradicted the screen");
    ok(/zeroResultConsistencyCheck\(\{ originalQuery, exqlQuery, tenantId \}\)/.test(feature),
      "the structured ExQL surfaces do not, because they only ATTACH the warning");
    ok(/result\.warnings = \[\.\.\.\(result\.warnings \?\? \[\]\), \.\.\.probe\.warnings\]/.test(feature),
      "…control: they leave the zero result standing, so their wording must stay as it was");
  }

  console.log("\n=== the fallback is a result mode on the page, not a footnote ===");
  {
    ok(/hotStoreFallback\?: boolean;/.test(page),
      "the page reads the flag the server has been sending all along");
    ok(/fallbackReason\?: "indexing-lag" \| "query-rewrite" \| null;/.test(page),
      "…and the reason, which decides whether retrying can possibly help");
    ok(/data-testid="evidence-fallback-banner"/.test(page),
      "…rendering a dedicated banner rather than one more line in the amber warnings list");
    ok(/Evidence-store results — the executed query matched 0 events directly/.test(page),
      "…whose headline states the two facts together, in one sentence");
    ok(/searchResults\.fallbackReason === "indexing-lag"[\s\S]{0,400}retrying shortly/.test(page),
      "…telling the analyst to retry only when retrying is the remedy");
    ok(/this is not indexing lag — the query is what has to change/.test(page),
      "…and to change the query when it is not");
  }

  console.log("\n=== …and no count is labelled as something it is not ===");
  {
    ok(/searchResults\.hotStoreFallback \? "Evidence-Store Matches" : "Total Logs"/.test(page),
      "the count tile names which count it is showing");
    // The card title grew a count and two more modes (a sweep, an
    // unverified-zero run) ahead of the fallback branch; the label contract
    // is the same — the fallback is named, and the plain run is "Log Entries".
    ok(/searchResults\.hotStoreFallback\s*\?\s*`Evidence-Store Entries \(/.test(page) && /:\s*`Log Entries \(\$\{\(searchResults\.logs \?\? \[\]\)\.length\}\)`\}/.test(page),
      "…as does the results card");
    ok(/hotStoreFallback\s*\n?\s*\? `The query matched 0 directly — showing \$\{data\.totalCount\} evidence-store match/.test(page),
      "…and the search toast, which otherwise announced a plain 'Found 3 matching logs'");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} search-fallback-result-mode: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
