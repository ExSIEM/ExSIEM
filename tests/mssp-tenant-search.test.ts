/**
 * MSSP tenant-scoped log search: honest scope controls, sweep, labeled results.
 *
 * The defect this round replaced: the Log Search page rendered a Tenant
 * dropdown for EVERYONE and sent its choice as body.tenantId — which the
 * header-first tenant selector silently outranked for superadmins with a
 * top-bar selection, and which was silently ignored entirely for everyone
 * else. An analyst could "pick" Customer B, search their own tenant, and
 * report Customer B clean. Nothing said so.
 *
 * What this suite pins instead:
 *
 *   1. HONEST: cross-tenant scope is explicit (scopeAll / tenantIds), is
 *      REFUSED with a 403 for non-superadmins (fail-loud, never silently
 *      rescoped), is authoritative per request regardless of the top-bar
 *      view, and the page hides the control from single-tenant users.
 *   2. SWEEP: one query fans out across a validated tenant set, bounded by
 *      the deployment's sweep capacity (20 per data node), with
 *      per-tenant hit counts — the "this IOC hit Customer A, check the other
 *      39" motion. The NL→ExQL translation is resolved ONCE so every tenant
 *      runs the SAME query and the counts are comparable.
 *   3. LABELED: cross-tenant results carry a tenant chip on every row and a
 *      clickable per-tenant digest, so no anonymous 40-customer firehose.
 *   4. SHARED: saving a search from the page lands in the server-backed
 *      team store (the one the scheduler/alerting already use), with a
 *      migration path for the old browser-local saves.
 *
 * Source-invariant. Usage: npx tsx tests/mssp-tenant-search.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(join(root, p), "utf8");

const routes = readRouteSource();
const page = read("client/src/pages/log-search.tssx".replace(".tssx", ".tsx"));

console.log("\n=== honest scope: explicit, refused loudly, authoritative ===");
ok(/if \(scopeAll && !\(req as any\)\.isSuperAdmin\) \{\s*\n?\s*return res\.status\(403\)\.json\(\{ message: "The all-tenants view requires superadmin" \}\);/.test(routes),
  "the all-tenants aggregate stays superadmin-only — refused with a 403, never silently rescoped");
ok(/Cross-tenant search scope requires superadmin or tenant grants covering every selected tenant/.test(routes) &&
   /const ungranted = rawTenantIds\.filter\(\(t: any\) => typeof t !== "string" \|\| !allowedSweep\.has\(t\)\);/.test(routes),
  "a granted MSSP analyst may sweep EXACTLY their granted set (+ home) — anything outside is a loud 403, and a grant-lookup error fails closed");
ok(/const effectiveSearchTenantId = scopeAll \? null : \(req as any\)\.tenantId;/.test(routes),
  "scopeAll aggregates for a VERIFIED superadmin regardless of the top-bar header (per-request authoritative)");
ok(!/tenantId: tenantFilter/.test(page) && !/tenantFilter/.test(page),
  "the page's dead body.tenantId path — the silently-outranked dropdown — is gone entirely");
ok(/\{canScopeTenants && \(\s*\n?\s*<div className="space-y-2">\s*\n?\s*<label className="text-sm font-medium">Tenant Scope<\/label>/.test(page) &&
   /const canScopeTenants = isSuperAdmin \|\| grantList\.length > 0;/.test(page),
  "the scope control renders only for superadmins and grant-holding MSSP analysts — single-tenant users still see no knob that does nothing");
ok(/enabled: isSuperAdmin,/.test(page),
  "…and the tenant-list fetch is superadmin-only (no more error banner or wasted call for analysts)");
ok(/data-testid="search-scope-chip"/.test(page) && /Searching: <span className="font-medium text-foreground">your tenant<\/span>/.test(page),
  "a scope chip says WHAT will be searched before the search runs — for every role");

console.log("\n=== sweep: validated, capped, one query for all ===");
// The fixed 20 became the deployment's own limit — 20 per data node, computed
// by server/lib/sweepRunner.ts and refused with a message that says how
// (tests/sweep-scales-with-the-deployment.test.ts drives it live).
ok(!/const SWEEP_MAX_TENANTS = 20;/.test(routes) &&
   /if \(ids\.length > sweepCapacity\.limit\) return res\.status\(400\)\.json\(sweepLimitRefusal\(sweepCapacity, ids\.length\)\);/.test(routes),
  "the fan-out is bounded by the deployment's sweep capacity, with a clear message instead of an unbounded scan");
ok(/rawTenantIds\.filter\(\(t: any\) => typeof t === "string" && \/\^\[A-Za-z0-9\]\[A-Za-z0-9_-\]\{0,63\}\$\/\.test\(t\)\)/.test(routes),
  "tenant ids are syntactically validated with the same alphabet the tenant selector enforces");
ok(/\.from\(tenantsTable\)\.where\(inArray\(tenantsTable\.id, ids\)\)/.test(routes),
  "…and resolved against the tenants table — unknown ids are dropped, not guessed");
{
  const sweep = routes.slice(routes.indexOf("const sweepCapacity = await getSweepCapacity()"), routes.indexOf("const effectiveSearchTenantId"));
  const genIdx = sweep.indexOf("generateExQL(sweepQuery");
  const fanIdx = sweep.indexOf("runSweepLegs(validTenants");
  ok(genIdx > 0 && fanIdx > genIdx,
    "natural language is resolved to ExQL ONCE, before the fan-out — every tenant runs the SAME query, so counts are comparable");
  ok(/tenantId: t\.id,/.test(sweep),
    "each fan-out leg is scoped to exactly one validated tenant");
  ok(/tenantId: l\.tenantId \?\? tenant\.id/.test(sweep),
    "every merged row carries its tenant id");
  ok(/tenantName: tenant\.name,/.test(sweep) && /error,/.test(sweep),
    "the per-tenant digest carries name, count, and per-tenant failure (one broken tenant doesn't sink the sweep)");
}

console.log("\n=== labeled results ===");
ok(/data-testid=\{`badge-tenant-\$\{log\.id\}`\}/.test(page),
  "cross-tenant result rows carry a tenant chip");
ok(/showTenant=\{!!searchResults\.sweep \|\| \(isSuperAdmin && tenantScope === "all"\)\}/.test(page),
  "…shown for sweeps AND the all-tenants aggregate view");
// task #141 moved this call from four hand-picked fields (which dropped the
// custom window, category and source) to the shared field builder plus an
// override — a strictly more complete re-run, not a different feature.
//
// CC-06/M-101-06 (Hotfix Bug Assessment, 2026-10-01): that shared builder was
// STILL being handed `searchQuery` — the live search box — not the sweep's
// own executed query. A sweep's digest and counts come from whatever ExQL
// actually ran (resolved once, before the fan-out); narrowing with the box
// instead could re-translate a natural-language question differently, or run
// text the analyst had since edited but never re-ran. The fix (and its gate,
// tests/log-search-remembers-its-run.test.ts) routes every search-triggering
// control, this one included, through ONE runSearch() that both executes and
// remembers the receipt — see that file for the full "canonical receipt"
// picture (it also covers CC-04/M-101-04 and CC-05/M-101-05).
ok(/data-testid="sweep-tenant-counts"/.test(page) && /tenantIds: \[t\.tenantId\]/.test(page),
  "the sweep digest is clickable — one click narrows the sweep to that customer and re-runs");
ok(/runSearch\(searchResults\.query, \{ tenantIds: \[t\.tenantId\] \}\)/.test(page),
  "…re-running with the SWEEP'S OWN executed query (searchResults.query), not the live search box, via the shared runSearch path");
ok(!/searchMutation\.mutate\(\{ \.\.\.currentSearchFields\(searchQuery\), scopeAll: undefined, tenantIds: \[t\.tenantId\] \}\)/.test(page),
  "…the old direct mutate call, built from the live search box, is gone");
{
  const picker = read("client/src/components/SweepTenantPicker.tsx");
  ok(/capacity=\{sweepCapacity\}/.test(page) && /if \(on\) onChange\(selectUpTo\(selected, \[t\], limit\)\);/.test(picker) && /const limit = sweepLimitOf\(capacity\);/.test(picker),
    "the tenant picker enforces the server's own limit client-side (GET /api/logs/sweep-capacity), not a fixed 20");
}

console.log("\n=== saved searches: team store, not this-browser-only ===");
// Save now posts the EXECUTED query the mutation is handed (searchResults.query),
// not the Ask AI textarea — tests/saved-search-round-trip.test.ts; the store is the same.
ok(/apiJson\("\/api\/saved-searches", "POST", \{\s*\n?\s*name,\s*\n?\s*query,/.test(page),
  "Save Search lands in the server-backed team store (scheduler/alerting included), not localStorage");
ok(/queryKey: \["\/api\/saved-searches"\],/.test(page) && /teamSavedSearches\.map\(\(saved\) => \(/.test(page),
  "…and the page lists the team's saved searches");
ok(/const migrateLocalSearch = async/.test(page) && /Migrated from this browser's local saved searches/.test(page) &&
   /aria-label=\{`Move "\$\{saved\.name\}" to team saved searches`\}/.test(page),
  "legacy browser-local saves keep working and get a one-click, accessible migration to the team store");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
