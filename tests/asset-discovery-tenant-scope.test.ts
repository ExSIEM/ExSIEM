/**
 * Asset auto-discovery must be tenant-scoped and RBAC-gated (adversarial audit:
 * MEDIUM starvation + MEDIUM/LOW route).
 *
 * Two defects:
 * 1. The background sweep ran one global `.limit(500)` scan across ALL tenants, so
 *    a tenant flooding logs with many distinct public source IPs consumed the whole
 *    500-row budget and other tenants' new assets were never discovered while the
 *    flood continued (cross-tenant availability). Fixed by fanning out per tenant
 *    (discoverAllTenants), each under its own PER_TENANT_ROW_CAP.
 * 2. POST /api/network-assets/discover was gated only by isAuthenticated (every
 *    other asset write requires requireAdmin) AND ignored req.tenantId, running a
 *    global all-tenant scan. Any user — including a viewer — could kick a heavy
 *    cross-tenant job. Fixed by requireAdmin + passing req.tenantId so it scans
 *    only the caller's tenant.
 *
 * Source-invariant (DB-bound module). Usage:
 *   npx tsx tests/asset-discovery-tenant-scope.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const disc = readFileSync(join(__dirname, "..", "server", "assetDiscovery.ts"), "utf8");
const routes = readRouteSource();

console.log("\n=== discoverFromLogs is tenant-scopable + per-tenant capped ===");
ok(/export async function discoverFromLogs\([^)]*tenantId\?: string/.test(disc),
  "discoverFromLogs takes an optional tenantId parameter");
ok(/if \(tenantId\) conditions\.push\(eq\(securityLogs\.tenantId, tenantId\)\)/.test(disc),
  "when tenantId is supplied the query filters securityLogs.tenantId to it");
ok(/const PER_TENANT_ROW_CAP\s*=\s*500/.test(disc) && /\.limit\(PER_TENANT_ROW_CAP\)/.test(disc),
  "the row cap is PER_TENANT_ROW_CAP applied to the (optionally tenant-scoped) scan");

console.log("\n=== background sweep fans out per tenant (no global-budget starvation) ===");
ok(/export async function discoverAllTenants/.test(disc), "discoverAllTenants driver exists");
const driver = disc.slice(disc.indexOf("export async function discoverAllTenants"),
                          disc.indexOf("let _timer"));
ok(/selectDistinct\(\{\s*tenantId: securityLogs\.tenantId\s*\}\)/.test(driver),
  "the driver enumerates distinct tenants with recent activity");
ok(/await discoverFromLogs\(lookbackMs, tenantId\)/.test(driver),
  "it runs discoverFromLogs per tenant (each tenant gets its own row cap)");
const starter = disc.slice(disc.indexOf("export function startAssetDiscovery"));
ok(/discoverAllTenants\(intervalMs\)/.test(starter) && !/[^s]discoverFromLogs\(intervalMs\)/.test(starter),
  "startAssetDiscovery drives discoverAllTenants (not a single global discoverFromLogs)");

console.log("\n=== manual discover route: requireAdmin + tenant-scoped ===");
const route = routes.slice(
  routes.indexOf("app.post('/api/network-assets/discover'"),
  routes.indexOf("app.post('/api/network-assets/discover'") + 1400,
);
ok(route.length > 30, "manual discover route present");
ok(/requireAdmin/.test(route.slice(0, route.indexOf("async"))),
  "route is gated by requireAdmin (matching other asset writes)");
ok(/discoverFromLogs\(24 \* 60 \* 60 \* 1000, tenantId\)/.test(route),
  "route passes req.tenantId so the scan is tenant-scoped, not global");
ok(/const tenantId = \(req as any\)\.tenantId/.test(route),
  "tenantId is derived from the request/session");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
