/**
 * Users page: creating, editing, or deleting a user never refreshed the
 * Total/Admins/Non-Admins/Active tiles above the table.
 *
 * WHAT THIS REPRODUCES. users.tsx has three mutations that change the user
 * set — createUserMutation, updateUserMutation, deleteUserMutation — and
 * each invalidated only ["/api/users"]. The four headline tiles are read
 * from a distinct query:
 *
 *   useQuery({ queryKey: ["/api/users/stats"] })
 *
 * kept separate on purpose — the comment right above it explains the user
 * directory defaults to 1000 rows, so folding the tiles over it would stop
 * growing at the cap. Fourth instance of the same TanStack Query
 * key-array-equality bug as tasks #101 (attack-path.tsx), #102
 * (threat-intel.tsx) and #103 (log-sources.tsx): invalidating
 * "/api/users" never touches "/api/users/stats" — verified below against
 * the real library. That query also carries no refetchInterval, so the
 * tiles were stale indefinitely, not just briefly.
 *
 * The stats server route (GET /api/users/stats) counts `role IN
 * ('admin','superadmin')` and `is_active` — both fields present in
 * createUserSchema/updateUserSchema (users.tsx), so create/update/delete
 * all genuinely change what the tiles report. An admin promotes a user to
 * admin, or deactivates one, or deletes a stale account — the table updates
 * immediately, but the Admins/Active/Total tiles above it keep the
 * pre-change numbers, which is exactly the kind of count an admin auditing
 * privileged access or headcount would trust at face value.
 *
 * WHAT IT IS NOW. All three mutations' onSuccess also invalidate the stats
 * query key.
 *
 * HOW IT IS CHECKED. Section 1 drives the real `QueryClient` (imported from
 * @tanstack/react-query) against the two literal keys this page uses,
 * proving the list invalidation alone leaves the stats key un-invalidated.
 * Section 2 pins the source: the stats query's key and the fields the
 * server route counts, and that each of the three mutations now issues the
 * stats invalidation.
 *
 * Run: npx tsx tests/users-stats-invalidation.test.ts   (no database)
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
  const listKey = ["/api/users"];
  const statsKey = ["/api/users/stats"];

  const qc = new QueryClient();
  qc.setQueryData(listKey, []);
  qc.setQueryData(statsKey, { total: 0, admins: 0, nonAdmins: 0, active: 0 });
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

console.log("\n=== 2. the page: the stats query, the fields it counts, and every mutation that should refresh it ===");
{
  const page = stripComments(read("client/src/pages/users.tsx"));

  ok(/queryKey: \["\/api\/users\/stats"\]/.test(page), "the headline-tile stats query is still keyed [\"/api/users/stats\"]");
  ok(/role: z\.enum\(\["admin", "content_developer", "analyst", "viewer"\]\)/.test(page),
    "createUserSchema still exposes role, which the stats route counts toward Admins");

  const routes = stripComments(read("server/routes.ts"));
  const statsRoute = routes.slice(routes.indexOf('app.get("/api/users/stats"'), routes.indexOf('app.get("/api/users",'));
  ok(/role IN \('admin','superadmin'\)/.test(statsRoute), "GET /api/users/stats still counts admin+superadmin roles toward the Admins tile");
  ok(/WHERE is_active/.test(statsRoute), "…and is_active toward the Active tile — so create/update/delete genuinely change these numbers");

  const extractOnSuccess = (marker: string): string => {
    const start = page.indexOf(marker);
    ok(start > 0, `${marker.trim()} is still defined`);
    const onSuccessStart = page.indexOf("onSuccess:", start);
    const onErrorStart = page.indexOf("onError:", onSuccessStart);
    return page.slice(onSuccessStart, onErrorStart);
  };

  const STATS_INVALIDATION = /queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/users\/stats"\] \}\)/;

  for (const marker of [
    "const createUserMutation = useMutation({",
    "const updateUserMutation = useMutation({",
    "const deleteUserMutation = useMutation({",
  ]) {
    const body = extractOnSuccess(marker);
    ok(STATS_INVALIDATION.test(body), `${marker.replace("const ", "").replace(" = useMutation({", "")}'s onSuccess now also invalidates /api/users/stats`);
  }
}

console.log(`\n${"═".repeat(60)}\n  users-stats-invalidation: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
