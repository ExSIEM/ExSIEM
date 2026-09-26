/**
 * Threat Intel Hub: polling, adding, or removing a feed never refreshed the headline cards.
 *
 * WHAT THIS REPRODUCES. threat-intel.tsx has three mutations that change the
 * feed set — `pollMutation`, `addFeedMutation`, `deleteFeedMutation` — and
 * each invalidated only `["/api/threat-intel/feeds"]` (poll also
 * `["/api/iocs/count"]`). The page's two headline cards, "Active Feeds" and
 * "Total IOCs", are read from a THIRD, distinct query:
 *
 *   useQuery({ queryKey: ["/api/threat-intel/feeds/stats"] })
 *
 * kept separate on purpose — the comment right above it (threat-intel.tsx)
 * explains the feed list caps at 500 rows, so folding the cards over it
 * would undercount past that cap; the counts are computed server-side
 * instead. As with attack-path.tsx's identical bug (task #101), TanStack
 * Query's `invalidateQueries` matches by query-key array-element equality,
 * not URL string-prefix, so invalidating `"/api/threat-intel/feeds"` never
 * touches `"/api/threat-intel/feeds/stats"` — verified below against the
 * real library, not an assumption about it. The stats query also carries no
 * `refetchInterval`, so the cards don't even self-correct on a timer; they
 * are stale until the next full page load.
 *
 * An analyst clicks "Poll Now", gets a toast reading "N feeds polled, M IOCs
 * processed" — direct, immediate proof the action worked — and the "Total
 * IOCs" card three inches above the toast doesn't move. Adding a feed
 * doesn't bump "Active Feeds"; removing an erroring feed leaves it counted.
 *
 * WHAT IT IS NOW. All three mutations' onSuccess also invalidate the stats
 * query key.
 *
 * HOW IT IS CHECKED. Section 1 drives the real `QueryClient` (imported from
 * @tanstack/react-query, the same package the app uses) against the three
 * literal keys this page uses, proving the list invalidation alone leaves
 * the stats query un-invalidated, and that an explicit call for the stats
 * key is what it takes. Section 2 pins the source: the headline cards still
 * read `feedStats`, and each of the three mutations' onSuccess now issues
 * the stats invalidation alongside its original one(s).
 *
 * Run: npx tsx tests/threat-intel-stats-invalidation.test.ts   (no database)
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

console.log("\n=== 1. the real @tanstack/react-query library: the feeds and feeds/stats keys are distinct ===");
{
  const feedsKey = ["/api/threat-intel/feeds"];
  const statsKey = ["/api/threat-intel/feeds/stats"];

  const qc = new QueryClient();
  qc.setQueryData(feedsKey, []);
  qc.setQueryData(statsKey, { total: 0, active: 0, error: 0, totalIocs: 0 });
  ok(qc.getQueryState(feedsKey)?.isInvalidated === false && qc.getQueryState(statsKey)?.isInvalidated === false,
    "both queries start fresh (neither invalidated)");

  void qc.invalidateQueries({ queryKey: feedsKey });
  ok(qc.getQueryState(feedsKey)?.isInvalidated === true, "invalidating the feeds key invalidates the feeds query");
  ok(qc.getQueryState(statsKey)?.isInvalidated === false,
    "…but leaves feeds/stats un-invalidated — a distinct string, not a URL-prefix match — this is the bug this page had");

  void qc.invalidateQueries({ queryKey: statsKey });
  ok(qc.getQueryState(statsKey)?.isInvalidated === true,
    "…a second, explicit invalidateQueries call for the stats key is what actually catches it up");
}

console.log("\n=== 2. the page: the headline cards' query key, and all three mutations invalidating it ===");
{
  const page = stripComments(read("client/src/pages/threat-intel.tsx"));

  ok(/queryKey: \["\/api\/threat-intel\/feeds\/stats"\]/.test(page),
    "the headline-card stats query is still keyed [\"/api/threat-intel/feeds/stats\"]");
  ok(/\{feedStats\?\.active/.test(page), "…and the Active Feeds card still reads feedStats.active");
  ok(/feedStats\.totalIocs\.toLocaleString\(\)/.test(page), "…and the Total IOCs card still reads feedStats.totalIocs");

  const extractOnSuccess = (marker: string): string => {
    const start = page.indexOf(marker);
    ok(start > 0, `${marker.trim()} is still defined`);
    const onSuccessStart = page.indexOf("onSuccess:", start);
    const onErrorStart = page.indexOf("onError:", onSuccessStart);
    return page.slice(onSuccessStart, onErrorStart);
  };

  const pollBody = extractOnSuccess("const pollMutation = useMutation({");
  ok(/invalidateQueries\(\{ queryKey: \["\/api\/threat-intel\/feeds"\] \}\)/.test(pollBody),
    "pollMutation's onSuccess still invalidates the feed list");
  ok(/invalidateQueries\(\{ queryKey: \["\/api\/iocs\/count"\] \}\)/.test(pollBody),
    "…and the separate IOC count");
  ok(/void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/threat-intel\/feeds\/stats"\] \}\)/.test(pollBody),
    "…and now ALSO the feeds/stats query the headline cards read — the fix");

  const addBody = extractOnSuccess("const addFeedMutation = useMutation({");
  ok(/void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/threat-intel\/feeds\/stats"\] \}\)/.test(addBody),
    "addFeedMutation's onSuccess now also invalidates feeds/stats");

  const deleteBody = extractOnSuccess("const deleteFeedMutation = useMutation({");
  ok(/void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/threat-intel\/feeds\/stats"\] \}\)/.test(deleteBody),
    "deleteFeedMutation's onSuccess now also invalidates feeds/stats");
}

console.log(`\n${"═".repeat(60)}\n  threat-intel-stats-invalidation: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
