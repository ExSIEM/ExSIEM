/**
 * Real-time / RBAC audit — two authorization hardening fixes (both audits converged here).
 *
 * (A) LOW — platform-GLOBAL ingest telemetry was readable by any authenticated user.
 *     /api/stream/ingest-metrics (SSE), /api/soc/stats/ingestion, and /api/.../metrics/eps
 *     stream/return batchLogWriter.getStats() — process-global, all-tenant EPS / queue
 *     depth / drop rate — behind `isAuthenticated` only. Any tenant's viewer could infer
 *     other tenants' aggregate ingestion volume in real time. Now admin-gated
 *     (requireAdmin), matching the JSON /api/metrics route.
 *
 * (B) INFO/def-in-depth — dashboard share target not tenant-validated. POST
 *     /custom-dashboards/:id/share verified the SHARER owns the dashboard but never
 *     checked the share RECIPIENT is in the same tenant, so a cross-tenant share row
 *     could be written (inert today — read paths re-check tenant — but a latent
 *     cross-tenant grant if accessLevel is ever enforced). Now the target must be a
 *     user in the caller's tenant.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== (A) global ingest telemetry is admin-gated (not every authenticated user) ===");
{
  const routes = readRouteSource();
  ok(/app\.get\('\/api\/stream\/ingest-metrics', isAuthenticated, requireAdmin,/.test(routes),
    "/api/stream/ingest-metrics requires admin");

  const soc = read("server/routes/socOperations.ts");
  ok(/router\.get\("\/stats\/ingestion", isAuthenticated, requireAdmin,/.test(soc),
    "/api/soc/stats/ingestion requires admin");
  ok(/requireAdmin/.test(soc.split("\n").slice(0, 40).join("\n")), "socOperations imports requireAdmin");

  const missing = read("server/routes/missingRoutes.ts");
  ok(/router\.get\("\/metrics\/eps", isAuthenticated, requireAdmin,/.test(missing),
    "/metrics/eps requires admin");

  // Regression guard: the JSON /api/metrics route was already admin-gated — keep it.
  ok(/app\.get\("\/api\/metrics", apiLimiter, isAuthenticated, requireAdmin,/.test(routes),
    "/api/metrics stays admin-gated (consistency baseline)");
}

console.log("\n=== (B) dashboard share validates the recipient's tenant before writing ===");
{
  const routes = readRouteSource();
  const i = routes.indexOf('app.post("/api/custom-dashboards/:dashboardId/share"');
  ok(i !== -1, "the dashboard share route exists");
  const block = routes.slice(i, i + 2400);
  ok(/const targetUser = targetUserId \? await storage\.getUser\(String\(targetUserId\)\) : null;/.test(block),
    "the share route looks up the target user");
  ok(/if \(!targetUser \|\| \(targetUser as any\)\.tenantId !== req\.tenantId\)/.test(block),
    "it rejects a target user that is missing or in another tenant");
  // The tenant check must precede the shareDashboard write.
  const guardIdx = block.indexOf("Share target must be a user in your tenant");
  const writeIdx = block.indexOf("storage.shareDashboard(");
  ok(guardIdx !== -1 && writeIdx !== -1 && guardIdx < writeIdx, "the tenant check runs BEFORE the share row is written");
  // Both the cross-tenant and sharer-owns checks are retained. B48-UI-P1-02
  // split them so cross-tenant returns an indistinguishable 404 (enumeration
  // oracle) while a same-tenant non-owner still gets 403 — so they are now two
  // statements rather than one `||`.
  ok(/if \(!dashboard \|\| dashboard\.tenantId !== req\.tenantId\) \{[\s\S]{0,160}?res\.status\(404\)/.test(block),
    "cross-tenant (or missing) share target is an indistinguishable 404");
  ok(/if \(dashboard\.createdBy !== grantedBy\) \{[\s\S]{0,80}?res\.status\(403\)/.test(block),
    "the sharer-owns-the-dashboard check is retained (403 for a same-tenant non-owner)");
}

console.log(`\n=== realtime-telemetry-authz: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Global ingest telemetry is admin-only; dashboard shares can't name a foreign-tenant recipient.");
process.exit(0);
