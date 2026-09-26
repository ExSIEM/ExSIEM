/**
 * Data Fields page: create/edit/delete/seed/discover never refreshed the
 * Total/Built-in/AI-detected tiles above the table.
 *
 * WHAT THIS REPRODUCES. data-fields.tsx has five mutations that change the
 * field set — createMutation, updateMutation, deleteMutation, seedMutation,
 * discoverMutation — and every one of them invalidated only
 * ["/api/siem/data-fields"]. The three headline tiles are read from a
 * distinct query:
 *
 *   useQuery({ queryKey: ["/api/siem/data-fields/stats"] })
 *
 * kept separate on purpose — the comment right above it explains the field
 * list caps at 2000 rows, so folding the tiles over it would stop growing
 * at the cap. Fifth instance of the same TanStack Query key-array-equality
 * bug as tasks #101 (attack-path.tsx), #102 (threat-intel.tsx), #103
 * (log-sources.tsx) and #105 (users.tsx): invalidating "/api/siem/data-fields"
 * never touches "/api/siem/data-fields/stats" — verified below against the
 * real library. This query also carries no refetchInterval, so the tiles
 * were stale indefinitely.
 *
 * The symptom is sharpest on Seed and Discover: both exist specifically to
 * bulk-add fields in one action ("Seeded 40 data fields", "Discovered 12
 * fields") and both left the Total/Built-in/AI-detected tiles completely
 * unmoved, directly contradicting the success toast a click away.
 *
 * WHAT IT IS NOW. All five mutations' onSuccess also invalidate the stats
 * query key.
 *
 * HOW IT IS CHECKED. Section 1 drives the real `QueryClient` (imported from
 * @tanstack/react-query) against the two literal keys this page uses,
 * proving the list invalidation alone leaves the stats key un-invalidated.
 * Section 2 pins the source: the stats query's key, the tiles that read it,
 * and that each of the five mutations now issues the stats invalidation.
 *
 * Run: npx tsx tests/data-fields-stats-invalidation.test.ts   (no database)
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

console.log("\n=== 1. the real @tanstack/react-query library: the two keys are distinct ===");
{
  const listKey = ["/api/siem/data-fields"];
  const statsKey = ["/api/siem/data-fields/stats"];

  const qc = new QueryClient();
  qc.setQueryData(listKey, []);
  qc.setQueryData(statsKey, { total: 0, builtIn: 0, aiDetected: 0 });
  ok(qc.getQueryState(listKey)?.isInvalidated === false && qc.getQueryState(statsKey)?.isInvalidated === false,
    "both queries start fresh (neither invalidated)");

  void qc.invalidateQueries({ queryKey: listKey });
  ok(qc.getQueryState(listKey)?.isInvalidated === true, "invalidating the list key invalidates the list query");
  ok(qc.getQueryState(statsKey)?.isInvalidated === false,
    "…but leaves the stats key un-invalidated — a distinct string, not a URL-prefix match — this is the bug this page had");

  void qc.invalidateQueries({ queryKey: statsKey });
  ok(qc.getQueryState(statsKey)?.isInvalidated === true,
    "…a second, explicit invalidateQueries call for the stats key is what actually catches it up");
}

console.log("\n=== 2. the page: the stats query, its tiles, and every mutation that should refresh it ===");
{
  const page = stripComments(read("client/src/pages/data-fields.tsx"));

  ok(/queryKey: \["\/api\/siem\/data-fields\/stats"\]/.test(page),
    "the headline-tile stats query is still keyed [\"/api/siem/data-fields/stats\"]");
  ok(/fieldStats\?\.total/.test(page) && /fieldStats\?\.builtIn/.test(page) && /fieldStats\?\.aiDetected/.test(page),
    "…and the Total/Built-in/AI-detected tiles still read from fieldStats");

  const extractOnSuccess = (marker: string): string => {
    const start = page.indexOf(marker);
    ok(start > 0, `${marker.trim()} is still defined`);
    const onSuccessStart = page.indexOf("onSuccess:", start);
    const onErrorStart = page.indexOf("onError:", onSuccessStart);
    return page.slice(onSuccessStart, onErrorStart);
  };

  const STATS_INVALIDATION = /void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/siem\/data-fields\/stats"\] \}\)/;

  for (const marker of [
    "const createMutation = useMutation({",
    "const updateMutation = useMutation({",
    "const deleteMutation = useMutation({",
    "const seedMutation = useMutation({",
    "const discoverMutation = useMutation({",
  ]) {
    const body = extractOnSuccess(marker);
    ok(STATS_INVALIDATION.test(body), `${marker.replace("const ", "").replace(" = useMutation({", "")}'s onSuccess now also invalidates data-fields/stats`);
  }
}

console.log(`\n${"═".repeat(60)}\n  data-fields-stats-invalidation: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
