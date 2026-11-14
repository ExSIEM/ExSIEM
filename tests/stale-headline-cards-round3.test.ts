/**
 * Stale headline cards, round 3: eight pages refreshed one query key while
 * the cards on screen read another.
 *
 * TanStack Query matches keys element-wise, so invalidating ["/api/x"]
 * refreshes ["/api/x", …] but never ["/api/x/summary"]. Each site below
 * mutated something a card is computed from and refreshed only the list:
 *
 *   - saved-searches: Run refreshed the list, not the row's own cached-result
 *     badge (its own key, 60s poll); and setRunningId(null) cleared whichever
 *     row was running, not the one that ran.
 *   - deception: a honeypot hit refreshed attacker-intel, not its summary
 *     cards right beside the toast.
 *   - sla-config: saving/deleting an SLA refreshed the configs, not the
 *     compliance metrics computed from them (no poll — up to five minutes).
 *   - network-hierarchy: segment/asset create, edit and CSV import never
 *     refreshed the four headline tiles.
 *   - community-intel: Sync refreshed the feed and stats, not "Last synced"
 *     (from the config) nor the trending list.
 *   - log-sources: creating/deleting a custom parser left "N custom parsers
 *     active" on the old number.
 *   - roles: terminating a session left the Active Sessions count.
 *   - tenants: create/edit refreshed the health list, not the health summary
 *     the banner reads.
 *
 * Source pins per site; each anchored so a partial revert is caught.
 *
 * Run: npx tsx tests/stale-headline-cards-round3.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));
const count = (s: string, re: RegExp) => (s.match(re) ?? []).length;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. saved-searches.tsx ===");
{
  const s = read("client/src/pages/saved-searches.tsx");
  ok(/queryKey: \[`\/api\/saved-searches\/\$\{searchId\}\/cached`\]/.test(s), "the row badge reads its own cached key");
  ok(/onSuccess: \(result, id\) => \{[\s\S]*?queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/saved-searches\/\$\{id\}\/cached`\] \}\);/.test(s), "Run refreshes that row's cached key");
  ok(count(s, /setRunningId\(\(cur\) => \(cur === id \? null : cur\)\);/g) === 2, "success and error clear the spinner only of the row that ran");
  ok(!/setRunningId\(null\);\s*\},\s*onError/.test(s), "…the unconditional clear is gone");
}
console.log("\n=== 2. deception.tsx ===");
{
  const s = read("client/src/pages/deception.tsx");
  ok(/queryKey: \["\/api\/deception\/attacker-intel\/summary"\]/.test(s), "the summary cards read their own key");
  ok(/queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/deception\/attacker-intel"\] \}\);\s*void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/deception\/attacker-intel\/summary"\] \}\);/.test(s), "a hit refreshes the summary too");
}
console.log("\n=== 3. sla-config.tsx ===");
{
  const s = read("client/src/pages/sla-config.tsx");
  ok(/queryKey: \['\/api\/siem\/sla-metrics'\]/.test(s), "the metrics read their own key");
  ok(count(s, /queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/siem\/sla-metrics'\] \}\);/g) === 3, "save, delete and Refresh all refresh the metrics (3 sites)");
}
console.log("\n=== 4. network-hierarchy.tsx ===");
{
  const s = read("client/src/pages/network-hierarchy.tsx");
  ok(/queryKey: \["\/api\/network-hierarchy\/summary"\]/.test(s), "the tiles read their own key");
  ok(count(s, /queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/network-hierarchy\/summary"\] \}\);/g) === 5, "segment create/edit, asset create/edit and import all refresh the tiles (5 sites)");
}
console.log("\n=== 5. community-intel.tsx ===");
{
  const s = read("client/src/pages/community-intel.tsx");
  ok(/queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/community\/stats"\] \}\);\s*void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/community\/config"\] \}\);\s*void queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/community\/trending"\] \}\);\s*toast\(\{ title: "Sync complete"/.test(s),
    "Sync refreshes the config (Last synced) and the trending list");
  ok(/Last synced: \{formatDateTime\(config\.lastSyncAt/.test(s), "…Last synced is rendered from the config");
}
console.log("\n=== 6. log-sources.tsx ===");
{
  const s = read("client/src/pages/log-sources.tsx");
  // 3, not 2, since the tenant hierarchy's phase 2b: a child's opt-out of an inherited
  // parser moves it out of (or back into) the effective set the stats count.
  // 4 since a saved parser can be edited and switched off from the list (2026-11-13):
  // disabling one changes the "N active" count the same way deleting it does.
  ok(count(s, /queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/custom-parsers\/stats"\] \}\);/g) === 4, "parser create, update, delete and opt-out refresh the stats (4 sites)");
}
console.log("\n=== 7. roles.tsx ===");
{
  const s = read("client/src/pages/roles.tsx");
  ok(count(s, /queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/security\/sessions\/tenant\/count"\] \}\);/g) === 2, "terminate and refresh both refresh the Active Sessions count (2 sites)");
}
console.log("\n=== 8. tenants.tsx ===");
{
  const s = read("client/src/pages/tenants.tsx");
  ok(count(s, /queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/tenants\/health\/summary"\] \}\);/g) === 2, "create and edit refresh the health summary the banner reads (2 sites)");
}

console.log(`\n${"═".repeat(60)}\n  stale-headline-cards-round3: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
