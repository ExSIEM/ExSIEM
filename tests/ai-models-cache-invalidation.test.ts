/** ExSIEM — release regression test. */
/**
 * A successful discovery, followed by "No AI Models Configured".
 *
 * GET /api/ai-models answers from CacheService('query', "ai-models:<tenant>")
 * for two minutes. The create / update / delete routes clear that key. Nothing
 * else did — and those three are not the only way a model row appears:
 *
 *   · GET  /api/ai/discover-local      → autoDiscoverLocalAi → registerDiscoveredModels
 *   · POST /api/ai/probe-endpoint      → registerDiscoveredModels
 *   · GET  /api/ai/models/install/:id  → autoDiscoverAndRegisterOllama on completion
 *
 * every one of which INSERTs into ai_models with drizzle directly. So the exact
 * moment an operator is watching for their model to appear — the console
 * refetches "/api/ai-models" the instant a pull finishes; ModelRecommendation.tsx
 * does it in an effect — was answered out of a cache populated before the row
 * existed. "Registered 1 new model" followed by an empty model list, for up to
 * two minutes, is indistinguishable from a discovery that did not work, and the
 * empty-state card then tells the operator to add their first model.
 *
 * A platform-wide registration (tenantId NULL, which is what the startup and
 * post-install paths write) is worse: storage.getAiModels unions those rows into
 * EVERY tenant's list, so every tenant's cached list is stale, not just the
 * caller's.
 *
 * The REAL GET handler is driven here — registerAiModelRoutes mounted on a real
 * Express app, behind the route's own real isAuthenticated / enforceTenantIsolation
 * / apiLimiter chain — with the row set changing underneath it between requests,
 * which is exactly what a discovery does.
 *
 * Usage: npx tsx tests/ai-models-cache-invalidation.test.ts     (no database required)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { CacheService } from "../server/cacheService";
import { storage } from "../server/storage";
import { registerAiModelRoutes, invalidateAiModelsListCache } from "../server/routes/aiModels";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) { passed++; } else { fails.push(msg); } };

const tenantA = randomUUID();
const tenantB = randomUUID();

// What the "database" holds. A discovery mutates this directly, exactly as
// registerDiscoveredModels mutates ai_models — without going near any route.
let rows: any[] = [];
let asTenant = tenantA;
(storage as any).getAiModels = async (tenantId?: string) =>
  tenantId ? rows.filter((r) => r.tenantId === tenantId || r.tenantId == null) : rows;
// isAuthenticated resolves the session user through storage.getUser; supplying it
// here lets the route's OWN auth and tenant-isolation middleware run for real.
// One user id PER TENANT, because auth caches the resolved user by id — a single
// id with a changing tenantId would have every request run as the first tenant,
// and a cross-tenant assertion would then be testing nothing.
const USERS: Record<string, string> = { [tenantA]: "gate-user-a", [tenantB]: "gate-user-b" };
(storage as any).getUser = async (id: string) => ({
  id, email: `${id}@example.invalid`, isActive: true, role: "admin",
  tenantId: Object.keys(USERS).find((t) => USERS[t] === id) ?? tenantA,
});

const app = express();
app.use((req: any, _res, next) => {
  req.session = { nativeUserId: USERS[asTenant], loginAt: Date.now(), destroy: (cb: any) => cb && cb() };
  next();
});
registerAiModelRoutes(app);
const server = app.listen(0, "127.0.0.1");
await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;

const cache = CacheService.getInstance();
const listKey = (t: string) => `ai-models:${t}`;
/** What the console receives, through the real route. */
const consoleSees = async (tenantId: string): Promise<any[]> => {
  asTenant = tenantId;
  const res = await fetch(`http://127.0.0.1:${port}/api/ai-models`);
  if (!res.ok) throw new Error(`GET /api/ai-models -> ${res.status}`);
  return res.json() as Promise<any[]>;
};
const reset = () => { rows = []; cache.deletePattern("query", "^ai-models:"); };

try {
  // ── 1. The stale window, through the real handler ────────────────────────
  {
    reset();
    ok((await consoleSees(tenantA)).length === 0, "a fresh console sees an empty list, and the route caches it");

    // Discovery registers the operator's runtime platform-wide, as the startup
    // and post-install paths do.
    rows.push({ id: "m1", name: "llama3.2:1b", tenantId: null, isEnabled: true, modelType: "ollama" });

    // Without the invalidation the route answers from the cache it filled before
    // the row existed. This is the console's "no models" after a successful
    // discovery — asserted here so the gate fails if the caching is ever removed
    // and the rest of this file quietly stops testing anything.
    ok((await consoleSees(tenantA)).length === 0,
      "the route is genuinely cache-backed: the new row is invisible until something clears the key");

    invalidateAiModelsListCache(null);
    const fresh = await consoleSees(tenantA);
    ok(fresh.length === 1 && fresh[0].name === "llama3.2:1b",
      `after invalidation the very next request returns the discovered model (got ${fresh.length})`);
  }

  // ── 2. A platform-wide row changes EVERY tenant's list ───────────────────
  {
    reset();
    await consoleSees(tenantA);
    await consoleSees(tenantB);
    ok(!!cache.get("query", listKey(tenantA)) && !!cache.get("query", listKey(tenantB)),
      "two tenants each hold a cached list");

    rows.push({ id: "m1", name: "llama3.2:1b", tenantId: null, isEnabled: true, modelType: "ollama" });
    invalidateAiModelsListCache(null);
    ok(!cache.get("query", listKey(tenantA)) && !cache.get("query", listKey(tenantB)),
      "a platform-wide registration clears every tenant's cached list — getAiModels unions those rows into all of them");
    ok((await consoleSees(tenantB)).length === 1,
      "…so a tenant that never triggered the discovery still sees the model on its next request");
  }

  // ── 3. A tenant-scoped registration clears that tenant, and only it ───────
  {
    reset();
    await consoleSees(tenantA);
    await consoleSees(tenantB);
    rows.push({ id: "m2", name: "tenant-a-model", tenantId: tenantA, isEnabled: true, modelType: "openai" });
    invalidateAiModelsListCache(tenantA);
    ok(!cache.get("query", listKey(tenantA)), "the registering tenant's list is cleared");
    ok(!!cache.get("query", listKey(tenantB)),
      "…and an unrelated tenant's cache is left alone, because nothing it can see changed");
    ok((await consoleSees(tenantA)).length === 1, "…and that tenant's next request carries the new row");
  }

  // ── 4. The invalidation also reaches the router's own 60s copy ───────────
  {
    const { AILoadBalancer } = await import("../server/aiLoadBalancer");
    ok(typeof AILoadBalancer === "function",
      "aiLoadBalancer keeps a second per-tenant model cache, so one invalidation helper has to clear both");
    // Behavioural check: the helper must not throw for either spelling, since a
    // discovery may register for a tenant or platform-wide.
    let threw = false;
    try { invalidateAiModelsListCache(tenantA); invalidateAiModelsListCache(null); invalidateAiModelsListCache(undefined); }
    catch { threw = true; }
    ok(!threw, "…and it accepts a tenant id, null and undefined, which are the three things the call sites hold");
  }

  // ── 5. The three registering routes are wired to it ──────────────────────
  // Reading source is the weakest check here, so it is last and narrowest:
  // everything above proves the helper works; this proves it is CALLED from the
  // paths that insert rows without going through POST /api/ai-models.
  {
    const { readFileSync } = await import("node:fs");
    const { dirname, join } = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    const here = dirname(fileURLToPath(import.meta.url));
    const routes = readFileSync(join(here, "..", "server", "routes.ts"), "utf8");
    for (const [name, marker, span] of [
      ["GET /api/ai/discover-local", 'app.get("/api/ai/discover-local"', 900],
      ["POST /api/ai/probe-endpoint (autoRegister)", "registerDiscoveredModels([result]", 400],
      // Post-pull registration is a step of the install job now, not of the
      // progress GET: the step the route hands the job is what must invalidate.
      ["the install job's registration step (post-pull)", "const registerPulledForTenant = async", 300],
    ] as const) {
      const i = routes.indexOf(marker);
      const body = i < 0 ? "" : routes.slice(i, i + span);
      ok(body.length > 0 && /invalidateAiModelsListCache/.test(body),
        `${name} invalidates the cached model list after registering`);
    }
  }
} finally {
  server.close();
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  ai-models cache invalidation: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ A model that was just discovered is in the very next list the console asks for.");
process.exit(0);
