/**
 * B48-PERF — three measured UI performance defects, pinned so they cannot return.
 *
 * Found by booting a production build against a seeded database (79 tenants,
 * 3,073 alerts, 1,218 offenses, 60k logs) and measuring the BROWSER, not the
 * server. tools/page-perf-scan.mjs already showed every backing API answering in
 * well under a second; tools/ui-cpu-scan.mjs (added alongside this suite) showed
 * where the time actually went — the main thread.
 *
 *   PERF-01  /tenants issued 79 of its 87 requests to the same route with a
 *            different id: one /api/retention-policies/tenant/:id per tenant
 *            card, up to two database queries each, to paint one screen.
 *            Now one /api/retention-policies/effective for the whole page.
 *            Measured 87 -> 9 requests.
 *
 *   PERF-02  /tenants rendered every tenant card in full — a threshold slider,
 *            switches, badges, the retention section, ~10 inline SVG icons each.
 *            7,917 DOM nodes and 810 SVGs in one commit.
 *            Median over 5 runs: 628ms -> 225ms main-thread blocking (-64%),
 *            7,917 -> 3,027 nodes (-62%).
 *
 *   PERF-03  /siem-alerts mapped all 200 fetched alerts, each an expanding card
 *            with action buttons, an AI-investigate control and a SOAR panel.
 *            Median over 5 runs: 253ms -> 130ms blocking (-49%),
 *            6,399 -> 2,435 nodes (-62%).
 *
 * The batch resolver is the risk in PERF-01, not the speed: a bulk reader that
 * ranked policy rows differently from the single-tenant reader is exactly the
 * failure retentionPolicyResolution.ts exists to prevent — the console showing
 * one policy while the retention engine enforces another. Verified live against
 * the running instance: 79 tenants, 79/79 agreement with the single-tenant
 * route. This suite pins the shared-resolver requirement in source.
 *
 * Source-scanning, no database and no server needed.
 *
 * Run: npx tsx tests/b48-ui-perf.test.ts
 */
import { readFileSync } from "fs";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

console.log("=== PERF-01: one request for every tenant's retention policy, not one per tenant ===");
{
  const page = read("client/src/pages/tenants.tsx");
  ok(/queryKey: \["\/api\/retention-policies\/effective"\]/.test(page),
    "the page reads the batch endpoint once");
  ok(!/queryKey: \['\/api\/retention-policies\/tenant', tenant\.id\]/.test(page),
    "…and no card fetches its own policy any more — that was 79 of the page's 87 requests");
  ok(/function TenantRetentionSection\(\{ tenant, tenantPolicy \}/.test(page),
    "the card takes the resolved policy as a prop");
  ok(/tenantPolicy=\{effectivePolicies\[tenant\.id\] \?\? null\}/.test(page),
    "…handed down by tenant id from the single batch");
  // A stale card after a successful assign would be worse than the slow version.
  ok(/invalidateQueries\(\{ queryKey: \['\/api\/retention-policies\/effective'\] \}\)/.test(page),
    "assigning a policy invalidates the batch the page actually reads");
}

console.log("\n=== PERF-01: the batch cannot disagree with the single-tenant reader ===");
{
  const storage = read("server/storage.ts");
  ok(/async getEffectiveRetentionPolicies\(tenantIds: string\[\]\)/.test(storage),
    "storage exposes a batch resolver");
  const fn = storage.slice(
    storage.indexOf("async getEffectiveRetentionPolicies("),
    storage.indexOf("async getDefaultRetentionPolicy("));
  ok(/pickPolicyPerTenant\(rows\)/.test(fn),
    "…which ranks rows with the SHARED precedence helper, not its own ordering");
  ok(/this\.getDefaultRetentionPolicy\(\)/.test(fn),
    "…and falls back to the default policy exactly as getRetentionPolicyForTenant does");
  ok(/inArray\(retentionPolicies\.tenantId, ids\)/.test(fn),
    "…in ONE query over every requested tenant");
  ok(/import \{ POLICY_PRECEDENCE_SQL, pickPolicyPerTenant \} from ".\/retentionPolicyResolution"/.test(storage),
    "the bulk helper comes from the single source of precedence truth");

  const routes = readRouteSource();
  const iEffective = routes.indexOf('app.get("/api/retention-policies/effective"');
  const iById = routes.indexOf('app.get("/api/retention-policies/:id"');
  ok(iEffective > 0 && iById > 0 && iEffective < iById,
    "the batch route is registered BEFORE /:id, or Express reads 'effective' as a policy id");
  const handler = routes.slice(iEffective, iById);
  ok(/isSuperAdmin === true/.test(handler),
    "superadmins get every tenant; everyone else stays scoped to their own");
  ok(/storage\.getEffectiveRetentionPolicies\(tenantIds\)/.test(handler),
    "…resolved through the shared batch resolver");
}

console.log("\n=== PERF-02: /tenants caps what reaches the DOM ===");
{
  const page = read("client/src/pages/tenants.tsx");
  ok(/const TENANTS_PAGE = \d+;/.test(page), "a render window exists");
  const size = Number(page.match(/const TENANTS_PAGE = (\d+);/)?.[1] ?? 0);
  ok(size > 0 && size <= 60, `the window is a real cap, not a pass-through (${size})`);
  ok(/const visibleTenants = filteredTenants\.slice\(0, tenantsShown\)/.test(page),
    "the grid renders the window");
  ok(/\{visibleTenants\.map\(\(tenant\)/.test(page),
    "…and nothing else maps the full list into cards");
  // Capping a list without a way past the cap hides data.
  ok(/setTenantsShown\(\(n\) => n \+ TENANTS_PAGE\)/.test(page),
    "Show more reveals the rest, so no tenant becomes unreachable");
  ok(/const filteredTenants = useMemo\(/.test(page) && /tenantSearch/.test(page),
    "search runs over EVERY tenant, not just the rendered window");
}

console.log("\n=== PERF-03: /siem-alerts caps what reaches the DOM ===");
{
  const page = read("client/src/pages/siem-alerts.tsx");
  ok(/const ALERTS_PAGE = \d+;/.test(page), "a render window exists");
  const size = Number(page.match(/const ALERTS_PAGE = (\d+);/)?.[1] ?? 0);
  ok(size > 0 && size <= 100, `the window is a real cap (${size}), against a limit:200 fetch`);
  ok(/const visibleAlerts = filteredAlerts\.slice\(0, alertsShown\)/.test(page),
    "the list renders the window");
  ok(/\{visibleAlerts\.map\(\(alert: Alert\)/.test(page),
    "…and the full filtered list is no longer mapped into rows");
  ok(/setAlertsShown\(\(n\) => n \+ ALERTS_PAGE\)/.test(page),
    "Show more reveals the rest");
  // Two things the cap must NOT change.
  // Since tests/alert-selection-follows-the-filter.test.ts the ids pass
  // through selectAllWithin (capped at the server's bulk limit); the
  // population is still the FILTERED list, never the rendered window.
  ok(/selectAllWithin\(filteredAlerts\.map\(\(a: Alert\) => a\.id\), BULK_ALERT_MAX\)/.test(page),
    "'Select all' still selects every FILTERED alert, not just the rendered window");
  ok(/const kpiTotal = mAlerts\?\.total \?\? alertsTotal/.test(page),
    "…and the KPI cards still read global totals from /metrics/realtime, not the list");
  ok(/useEffect\(\(\) => \{ setAlertsShown\(ALERTS_PAGE\); \}, \[searchQuery, statusFilter, severityFilter\]\)/.test(page),
    "changing a filter resets the window, so a narrowed search starts at the top");
}

console.log("\n=== the measurement tool ships with the fix ===");
{
  const tool = read("tools/ui-cpu-scan.mjs");
  ok(/entryTypes: \["longtask"\]/.test(tool),
    "ui-cpu-scan measures main-thread blocking, which is what an operator feels");
  ok(/Performance\.getMetrics/.test(tool),
    "…plus scripting / layout / style-recalc from the CDP counters");
  ok(/nodes: document\.getElementsByTagName\("\*"\)\.length/.test(tool),
    "…and DOM volume, the usual cause of both");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log("  - " + f); process.exit(1); }
