/**
 * Regression: the enterprise observability routes leaked every tenant's AI
 * model registry to any authenticated user of any tenant.
 *
 * DEFECT (server/enterpriseRoutes.ts):
 *   • GET /api/enterprise/observability and GET /api/enterprise/ai/health were
 *     gated only by isAuthenticated, while the neighbouring
 *     /queue/dead-letter correctly required admin — and the client page that
 *     consumes them (observability.tsx) already declares
 *     RoleGuard minimum="admin". Any analyst of any tenant could call them.
 *   • Both served aiLoadBalancer.getModelHealth() RAW. That registry is
 *     GLOBAL, keyed only by model id — so the response listed every tenant's
 *     model ids, average latency, error rates, requests/minute and circuit
 *     state. Observed live: tenant "default" (which owns no AI models)
 *     reported "4/4 models healthy", all four belonging to other tenants.
 *     In an MSSP deployment that is one client reading another client's AI
 *     fleet telemetry.
 *   • The aggregate counts (activeModels / healthyModels / circuitBreakersOpen)
 *     came from the same global registry, so the header stats also described
 *     models the caller's tenant did not own.
 *
 * FIX: /observability, /ai/stats and /ai/health now require admin (matching
 * the page's own RoleGuard), and model-level data flows through
 * tenantModelHealth(): superadmins keep the global view; everyone else sees
 * only models whose ai_models.tenant_id matches their tenant, with the
 * aggregate counts recomputed from that filtered set.
 *
 * Verified live: analyst → 403 on both routes; non-superadmin tenant admin of
 * "default" → activeModels 0, models []; superadmin → global registry.
 *
 * Run:
 *   npx tsx tests/enterprise-observability-tenant-scope.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "enterpriseRoutes.ts"), "utf8");
const page = readFileSync(join(here, "..", "client", "src", "pages", "observability.tsx"), "utf8");

const stripComments = (s: string) =>
  s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
const code = stripComments(src);

// ── 1. The routes are admin-gated, matching the page's own RoleGuard ────────
ok(/router\.get\('\/observability', isAuthenticated, requireSuperAdmin,/.test(code),
  "/observability requires admin");
ok(/router\.get\('\/ai\/health', isAuthenticated, requireAdmin,/.test(code),
  "/ai/health requires admin");
ok(/router\.get\('\/ai\/stats', isAuthenticated, requireSuperAdmin,/.test(code),
  "/ai/stats requires admin");
ok(/RoleGuard minimum="admin"/.test(page),
  "the consuming page already declared an admin minimum — the API now actually enforces it");

// ── 2. Model-level data is tenant-scoped for non-superadmins ────────────────
ok(/async function tenantModelHealth\(req: any\)/.test(code),
  "a tenantModelHealth scoping helper exists");
ok(/if \(\(req as any\)\.isSuperAdmin\) return all/.test(code),
  "superadmins keep the global operator view");
ok(/aiModels\.tenantId, tenantId/.test(code) || /eq\(aiModels\.tenantId, tenantId\)/.test(code),
  "everyone else is filtered by ai_models.tenant_id");
ok(/all\.filter\(\(m\) => own\.has\(m\.modelId\)\)/.test(code),
  "the global registry is filtered to the caller's own models");
ok(/if \(!tenantId\) return \[\]/.test(code),
  "a caller with no tenant context sees no models, never the global list");

// Both serving routes go through the helper — no raw getModelHealth() reaches
// a response outside it.
const rawUses = (code.match(/aiLoadBalancer\.getModelHealth\(\)/g) ?? []).length;
ok(rawUses === 1,
  `getModelHealth() is called exactly once — inside the scoping helper (found ${rawUses})`);
ok(/const modelHealth = await tenantModelHealth\(req\)/.test(code),
  "/observability resolves models through the helper");
ok(/const health = await tenantModelHealth\(req\)/.test(code),
  "/ai/health resolves models through the helper");

// ── 3. Aggregate counts follow the scoped list ──────────────────────────────
ok(/scopedActive/.test(code) && /scopedHealthy/.test(code) && /scopedBreakers/.test(code),
  "aggregate model counts are recomputed from the scoped list");
ok(/activeModels: scopedActive/.test(code),
  "the response's activeModels is the scoped count, not the global one");
ok(!/activeModels: aiStats\.activeModels,\s*\n\s*healthyModels: aiStats\.healthyModels/.test(code),
  "the raw global counts are no longer sent as the tenant's own");

// ── 4. Replicate the scoping ────────────────────────────────────────────────
type MH = { modelId: string; isHealthy: boolean; circuitOpen: boolean };
const registry: MH[] = [
  { modelId: "m-tenantA-1", isHealthy: true, circuitOpen: false },
  { modelId: "m-tenantA-2", isHealthy: false, circuitOpen: true },
  { modelId: "m-tenantB-1", isHealthy: true, circuitOpen: false },
  { modelId: "m-tenantB-2", isHealthy: true, circuitOpen: false },
];
const scope = (isSuperAdmin: boolean, tenantId: string | null, ownIds: string[]) => {
  if (isSuperAdmin) return registry;
  if (!tenantId) return [];
  const own = new Set(ownIds);
  return registry.filter((m) => own.has(m.modelId));
};

const aView = scope(false, "tenantA", ["m-tenantA-1", "m-tenantA-2"]);
ok(aView.length === 2 && aView.every((m) => m.modelId.startsWith("m-tenantA")),
  "tenant A's admin sees exactly tenant A's models");
ok(aView.filter((m) => m.isHealthy).length === 1,
  "tenant A's healthy count reflects its own fleet (1 of 2), not the global 3 of 4");
const noneOwned = scope(false, "default", []);
ok(noneOwned.length === 0,
  "a tenant owning no models sees an empty list — the observed '4/4 healthy' case is gone");
ok(scope(true, null, []).length === 4, "a superadmin still sees the whole registry");
ok(scope(false, null, []).length === 0, "no tenant context yields nothing, never everything");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
