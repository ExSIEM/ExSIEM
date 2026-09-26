/**
 * Attack Paths: "Discover Chains" refreshes the list but not the summary cards.
 *
 * WHAT THIS REPRODUCES. attack-path.tsx's "Discover Chains" button runs the
 * causality engine and, on success, invalidated exactly one query key:
 *
 *   queryClient.invalidateQueries({ queryKey: ["/api/attack-paths"] });
 *
 * The page has TWO server-backed queries, deliberately kept separate (the
 * list is capped at 200-500 rows; the four summary cards above it — Attack
 * Paths, High Severity, Affected Nodes, Active Threats — are uncapped
 * estate-wide SQL counts, per the comment at attack-path.tsx:158-161):
 *
 *   useQuery({ queryKey: ["/api/attack-paths", selectedOffense], ... })
 *   useQuery({ queryKey: ["/api/attack-paths/stats", selectedOffense], ... })
 *
 * TanStack Query's default `invalidateQueries` match (`exact: false`) walks
 * each cached query's key and requires every element of the *filter* key to
 * be deep-equal to the query's key at the same position — it is array-
 * element equality, not URL string-prefix matching. `"/api/attack-paths"`
 * and `"/api/attack-paths/stats"` are two different strings, so element 0
 * never matches and the stats query was never invalidated by that call —
 * verified below against the real library, not an assumption about it.
 *
 * An analyst clicks "Discover Chains", gets a toast reading "Discovered 3
 * attack chains from 850 events", watches new rows land in the list below —
 * and reads "Attack Paths: 12 / Affected Nodes: 40" in the cards directly
 * above it, unchanged, because those numbers came from a query the mutation
 * never told to refetch. The toast, the list and the cards contradict each
 * other until the next 60s poll happens to catch the cards up.
 *
 * WHAT IT IS NOW. The mutation's onSuccess invalidates both query keys.
 *
 * HOW IT IS CHECKED. Section 1 builds a real `QueryClient` (the same one
 * the app imports, from @tanstack/react-query) and drives its actual
 * `invalidateQueries` against the two literal keys this page uses, proving
 * — against the library, not a description of it — that invalidating
 * "/api/attack-paths" alone leaves "/api/attack-paths/stats" un-invalidated,
 * and that a second, explicit call for the stats key is what it takes.
 * Section 2 pins the source: the onSuccess handler now issues both calls,
 * with the exact key each of the two live useQuery hooks on this page uses.
 *
 * Run: npx tsx tests/attack-path-stats-invalidation.test.ts   (no database)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { QueryClient } from "@tanstack/react-query";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the real @tanstack/react-query library: invalidateQueries matches by key-array equality, not URL prefix ===");
{
  const listKey = ["/api/attack-paths", "offense-1"];
  const statsKey = ["/api/attack-paths/stats", "offense-1"];

  const qc = new QueryClient();
  qc.setQueryData(listKey, []);
  qc.setQueryData(statsKey, {});
  ok(qc.getQueryState(listKey)?.isInvalidated === false && qc.getQueryState(statsKey)?.isInvalidated === false,
    "both queries start fresh (neither invalidated)");

  void qc.invalidateQueries({ queryKey: ["/api/attack-paths"] });
  ok(qc.getQueryState(listKey)?.isInvalidated === true,
    "invalidating [\"/api/attack-paths\"] does invalidate the list query (its key starts with that element)");
  ok(qc.getQueryState(statsKey)?.isInvalidated === false,
    "…but leaves the stats query un-invalidated — \"/api/attack-paths/stats\" is a different string, not a URL-prefix match — this is the bug this page had");

  void qc.invalidateQueries({ queryKey: ["/api/attack-paths/stats"] });
  ok(qc.getQueryState(statsKey)?.isInvalidated === true,
    "…a second, explicit invalidateQueries call for the stats key is what actually catches it up");
}

console.log("\n=== 2. the page: both live query keys, and the mutation that now invalidates both ===");
{
  const page = stripComments(read("client/src/pages/attack-path.tsx"));

  ok(/queryKey: \["\/api\/attack-paths", selectedOffense\]/.test(page),
    "the attack-path list query is still keyed [\"/api/attack-paths\", selectedOffense]");
  ok(/queryKey: \["\/api\/attack-paths\/stats", selectedOffense\]/.test(page),
    "the summary-card stats query is still keyed [\"/api/attack-paths\/stats\", selectedOffense] — a distinct key from the list's");

  const mutStart = page.indexOf("const analyzeMutation = useMutation({");
  ok(mutStart > 0, "analyzeMutation is still defined");
  const onSuccessStart = page.indexOf("onSuccess:", mutStart);
  const onErrorStart = page.indexOf("onError:", onSuccessStart);
  const onSuccessBody = page.slice(onSuccessStart, onErrorStart);

  ok(/invalidateQueries\(\{ queryKey: \["\/api\/attack-paths"\] \}\)/.test(onSuccessBody),
    "…onSuccess still invalidates the list query");
  ok(/void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/attack-paths\/stats"\] \}\)/.test(onSuccessBody),
    "…and now ALSO invalidates the stats query the summary cards read — the fix");
  ok((onSuccessBody.match(/invalidateQueries/g) ?? []).length === 2,
    "…exactly two invalidations, one per distinct server-backed query this mutation affects");
}

console.log(`\n${"═".repeat(60)}\n  attack-path-stats-invalidation: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
