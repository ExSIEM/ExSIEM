/**
 * Ollama auto-discovery must be tenant-scoped.
 *
 * POST /ai/ollama-discover is a per-tenant admin route. Its discovery
 * (autoDiscoverAndRegisterOllama) used to insert aiModels rows with a null
 * tenantId — platform-wide, visible to EVERY tenant via the isNull(tenantId)
 * union — and re-prioritize every ollama model of that name across all tenants.
 * So one tenant's admin mutated the AI-model config all tenants see. It now
 * threads the requesting tenantId end-to-end and scopes the existence check,
 * the insert, and the priority update to that tenant; the route applies
 * enforceTenantIsolation. Source-invariant (the module needs a DB + a live
 * Ollama). Usage: npx tsx tests/ollama-discovery-tenant-scope.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== ollamaDiscovery threads + scopes to the tenant ===");
const od = read("server/ollamaDiscovery.ts");
// First parameter must be the tenantId (a prefetched discovery result may follow).
ok(/export async function autoDiscoverAndRegisterOllama\(\s*tenantId: string[,)]/.test(od),
  "autoDiscoverAndRegisterOllama takes a tenantId");
ok(/export async function handleOllamaDiscovery\(tenantId: string\)/.test(od),
  "handleOllamaDiscovery takes a tenantId");
ok(/autoDiscoverAndRegisterOllama\(tenantId[,)]/.test(od),
  "handleOllamaDiscovery passes the tenantId through");

// The inserted rows must carry tenantId (not null / platform-wide).
const insertBlock = od.slice(od.indexOf("newRows.push({"), od.indexOf("gpuAccelerated"));
ok(/\btenantId,/.test(insertBlock), "discovered models are inserted WITH tenantId (not platform-wide)");

// Existence check + priority update must be tenant-scoped.
ok(/eq\(aiModels\.tenantId, tenantId\)[\s\S]*?inArray\(aiModels\.name/.test(od),
  "the already-registered check is scoped to the tenant");
ok((od.match(/eq\(aiModels\.tenantId, tenantId\)/g) || []).length >= 2,
  "both the existence check and the priority update filter on aiModels.tenantId");
// The priority update must no longer be a cross-tenant sweep by name alone.
// Bounded by the STATEMENT, not by a fixed character count. A 220-char window was
// tried first and broke the moment a comment was added inside the .set({…}) —
// reporting a missing tenant predicate that was sitting just past the cutoff. The
// same false-positive shape invariant 807 records for fixed-line windows.
const prioStart = od.indexOf("db.update(aiModels)");
const prio = od.slice(prioStart, od.indexOf(";", od.indexOf(".where(", prioStart)) + 1);
ok(/eq\(aiModels\.tenantId, tenantId\)/.test(prio) && /eq\(aiModels\.name, bestModel\.name\)/.test(prio),
  "the best-model priority update is scoped by tenantId AND name");

console.log("\n=== the route enforces tenant isolation ===");
const fr = read("server/routes/featureRoutes.ts");
const route = fr.slice(fr.indexOf('router.post("/ai/ollama-discover"'), fr.indexOf('router.post("/ai/ollama-discover"') + 700);
ok(/enforceTenantIsolation/.test(route), "the /ai/ollama-discover route applies enforceTenantIsolation");
ok(/handleOllamaDiscovery\(\(req as any\)\.tenantId\)/.test(route), "the route passes req.tenantId into discovery");

console.log(`\n=== ollama-discovery-tenant-scope: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
console.log("Ollama discovery now writes only the requesting tenant's models.");
process.exit(0);
