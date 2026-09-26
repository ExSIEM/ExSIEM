/**
 * Integrations page: creating, deleting, testing, or editing a connector
 * never refreshed the Total/Active tiles above the table.
 *
 * WHAT THIS REPRODUCES. integrations.tsx has four mutations that change the
 * connector set or its status — createMutation, deleteMutation,
 * testMutation, updateMutation — and every one of them invalidated only
 * ['/api/siem/integrations']. The two headline tiles are read from a
 * distinct query:
 *
 *   useQuery({ queryKey: ['/api/siem/integrations/stats'] })
 *
 * kept separate on purpose — the comment right above it explains the
 * connector list caps at 1000 rows, so folding the tiles over it would
 * stop growing at the cap. Sixth instance of the same TanStack Query
 * key-array-equality bug as tasks #101, #102, #103, #105 and #106:
 * invalidating "/api/siem/integrations" never touches
 * "/api/siem/integrations/stats" — verified below against the real
 * library. Neither query carries a refetchInterval, so the tiles were
 * stale indefinitely.
 *
 * The sharpest instance is Test: the test route (server/routes/productionSiem.ts)
 * writes `status: 'active'` on the connector only when the probe succeeds,
 * and the stats route counts `status = 'active'` (not `isEnabled`) toward
 * the Active tile. So a successful Test is precisely the action that
 * should move the Active tile — and it was the one action guaranteed never
 * to, because testMutation never invalidated the stats key at all.
 *
 * WHAT IT IS NOW. All four mutations' onSuccess also invalidate the stats
 * query key.
 *
 * HOW IT IS CHECKED. Section 1 drives the real `QueryClient` (imported from
 * @tanstack/react-query) against the two literal keys this page uses,
 * proving the list invalidation alone leaves the stats key un-invalidated.
 * Section 2 pins the source: the stats query's key, the field the server
 * route counts toward Active, the code line that writes it on a
 * successful test, the tiles that read it, and that each of the four
 * mutations now issues the stats invalidation.
 *
 * Run: npx tsx tests/integrations-stats-invalidation.test.ts   (no database)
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
  const listKey = ["/api/siem/integrations"];
  const statsKey = ["/api/siem/integrations/stats"];

  const qc = new QueryClient();
  qc.setQueryData(listKey, []);
  qc.setQueryData(statsKey, { total: 0, active: 0 });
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

console.log("\n=== 2. the page: the stats query, the field it counts, and every mutation that should refresh it ===");
{
  const page = stripComments(read("client/src/pages/integrations.tsx"));

  ok(/queryKey: \['\/api\/siem\/integrations\/stats'\]/.test(page),
    "the headline-tile stats query is still keyed ['/api/siem/integrations/stats']");
  ok(/integrationStats\?\.total/.test(page) && /integrationStats\?\.active/.test(page),
    "…and the Total/Active tiles still read from integrationStats");

  const routes = stripComments(read("server/routes/productionSiem.ts"));
  const statsRoute = routes.slice(routes.indexOf('router.get("/integrations/stats"'), routes.indexOf('router.get("/integrations"'));
  ok(/\.status\} = 'active'/.test(statsRoute), "GET /integrations/stats still counts status = 'active' toward the Active tile (not isEnabled)");

  const testRoute = routes.slice(routes.indexOf('router.post("/integrations/:id/test"'), routes.indexOf('router.post("/integrations/:id/test"') + 6000);
  ok(/\.set\(\{\s*status: 'active',/.test(testRoute),
    "…and a successful test still writes status: 'active' on the connector — the exact field the stats tile counts");

  const extractOnSuccess = (marker: string): string => {
    const start = page.indexOf(marker);
    ok(start > 0, `${marker.trim()} is still defined`);
    const onSuccessStart = page.indexOf("onSuccess:", start);
    const onErrorStart = page.indexOf("onError:", onSuccessStart);
    return page.slice(onSuccessStart, onErrorStart);
  };

  const STATS_INVALIDATION = /void queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/siem\/integrations\/stats'\] \}\)/;

  for (const marker of [
    "const createMutation = useMutation({",
    "const deleteMutation = useMutation({",
    "const testMutation = useMutation({",
    "const updateMutation = useMutation({",
  ]) {
    const body = extractOnSuccess(marker);
    ok(STATS_INVALIDATION.test(body), `${marker.replace("const ", "").replace(" = useMutation({", "")}'s onSuccess now also invalidates integrations/stats`);
  }
}

console.log(`\n${"═".repeat(60)}\n  integrations-stats-invalidation: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
