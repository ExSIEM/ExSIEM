/**
 * Log Sources: creating, editing, deleting, enabling, testing, polling, or
 * bulk-importing a source never refreshed the headline cards above it.
 *
 * WHAT THIS REPRODUCES. log-sources.tsx has seven mutations that change the
 * source set or a source's counters — createMutation, updateMutation,
 * deleteMutation, statusMutation, testMutation, pollNowMutation,
 * bulkCreateMutation — and every one of them invalidated only
 * `['/api/siem/log-sources']`. The three headline cards, "Total Sources",
 * "Active", and "Total Events", are read from a distinct query:
 *
 *   useQuery({ queryKey: ['/api/siem/log-sources/stats'] })
 *
 * kept separate on purpose — the comment right above it explains the source
 * list caps at 500 rows, so folding the cards over it would undercount past
 * that cap; the counts are computed server-side instead. As with
 * attack-path.tsx (task #101) and threat-intel.tsx (task #102),
 * TanStack Query's `invalidateQueries` matches by query-key array-element
 * equality, not URL string-prefix, so invalidating `/api/siem/log-sources`
 * never touched `/api/siem/log-sources/stats` — verified below against the
 * real library. That query also carries no `refetchInterval`, so the cards
 * were stale indefinitely, not just briefly.
 *
 * The two effects verified server-side to actually change these counts:
 * `/log-sources/:id/test`'s synthetic path increments `eventsReceived` and
 * can flip `status` to "active" (server/routes/productionSiem.ts); and
 * `/log-sources/:id/poll-now` ingests new events into `eventsReceived` via
 * `pollSourceById` (server/cloudApiPoller.ts). `rotateTokenMutation` (only
 * rewrites `webhookToken`) and `validateEndpointMutation` (a pre-creation
 * dry-run probe with no DB write) are deliberately NOT touched — neither
 * changes anything this stats query counts.
 *
 * An admin creates a source, deletes one, flips a source's enabled state,
 * clicks "Test" and gets "Source reachable" or "Poll complete" — and the
 * Total Sources / Active / Total Events cards above the table keep showing
 * their pre-action numbers.
 *
 * WHAT IT IS NOW. All seven mutations' onSuccess also invalidate the stats
 * query key.
 *
 * HOW IT IS CHECKED. Section 1 drives the real `QueryClient` (imported from
 * @tanstack/react-query) against the two literal keys this page uses,
 * proving the list invalidation alone leaves the stats query
 * un-invalidated. Section 2 pins the source: the headline cards' query key
 * and each of the seven mutations' onSuccess now issuing the stats
 * invalidation, and confirms the two deliberately-excluded mutations were
 * NOT touched (a change there would be scope creep this gate should catch).
 *
 * Run: npx tsx tests/log-sources-stats-invalidation.test.ts   (no database)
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
  const listKey = ["/api/siem/log-sources"];
  const statsKey = ["/api/siem/log-sources/stats"];

  const qc = new QueryClient();
  qc.setQueryData(listKey, []);
  qc.setQueryData(statsKey, { total: 0, active: 0, totalEvents: 0 });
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

console.log("\n=== 2. the page: the headline cards' query key, and every mutation that should refresh it ===");
{
  const page = stripComments(read("client/src/pages/log-sources.tsx"));

  ok(/queryKey: \['\/api\/siem\/log-sources\/stats'\]/.test(page),
    "the headline-card stats query is still keyed ['/api/siem/log-sources/stats']");
  ok(/const activeSources = sourceStats\?\.active;/.test(page), "…and Active still reads sourceStats.active");
  ok(/const totalEvents = sourceStats\?\.totalEvents;/.test(page), "…and Total Events still reads sourceStats.totalEvents");

  const extractOnSuccess = (marker: string): string => {
    const start = page.indexOf(marker);
    ok(start > 0, `${marker.trim()} is still defined`);
    const onSuccessStart = page.indexOf("onSuccess:", start);
    const onErrorStart = page.indexOf("onError:", onSuccessStart);
    return page.slice(onSuccessStart, onErrorStart);
  };

  const STATS_INVALIDATION = /void queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/siem\/log-sources\/stats'\] \}\)/;

  for (const marker of [
    "const createMutation = useMutation({",
    "const updateMutation = useMutation({",
    "const deleteMutation = useMutation({",
    "const statusMutation = useMutation({",
    "const testMutation = useMutation({",
    "const pollNowMutation = useMutation({",
    "const bulkCreateMutation = useMutation({",
  ]) {
    const body = extractOnSuccess(marker);
    ok(STATS_INVALIDATION.test(body), `${marker.replace("const ", "").replace(" = useMutation({", "")}'s onSuccess now also invalidates log-sources/stats`);
  }

  // Deliberately excluded: neither mutation's server route writes anything
  // this stats query counts, so adding the invalidation would be needless.
  const rotateBody = extractOnSuccess("const rotateTokenMutation = useMutation({");
  ok(!STATS_INVALIDATION.test(rotateBody),
    "rotateTokenMutation is correctly left untouched — it only rewrites the token, nothing the stats cards count");
  const validateBody = extractOnSuccess("const validateEndpointMutation = useMutation({");
  ok(!STATS_INVALIDATION.test(validateBody),
    "validateEndpointMutation is correctly left untouched — a pre-creation dry-run probe with no DB write");
}

console.log(`\n${"═".repeat(60)}\n  log-sources-stats-invalidation: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
