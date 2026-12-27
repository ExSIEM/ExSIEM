/**
 * Log Search's "Ask AI" box used to always render, whether or not a model was
 * actually configured for the tenant — a natural-language search silently
 * fell back to a keyword heuristic and only told the analyst AFTER the
 * search ran (an amber "AI model unavailable" banner). An analyst with no AI
 * configured at all saw a natural-language box that could never do anything
 * but degrade.
 *
 * FIX: GET /api/logs/ai-search-available resolves the SAME client
 * aiModelProvider.getClientForTask would pick for a "log_search" call on
 * this tenant/user (task assignment, per-user ACL, env-key fallback all
 * included), and the client (useAiSearchAvailable) hides the Ask AI tab,
 * its content, the Learned Searches card and the natural-language Sample
 * Queries entirely when it answers false.
 *
 * HOW THIS IS CHECKED. Sections 1-4 drive the REAL registered route over
 * HTTP against a real database — express + a stand-in session +
 * registerRoutes, the same harness as tests/offense-status-on-the-page.test.ts.
 * Section 5 pins the client to that contract.
 *
 * Run: DATABASE_URL=… npx tsx tests/log-search-ai-availability.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import { setMonthlyBudget, recordUsage } from "../server/aiTokenBudget";
import { aiAvailabilityTenantHint, aiAvailabilityHeaders } from "../client/src/lib/aiSearchTenantScope";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });

let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();
const analystB = randomUUID();

const superadminId = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM ai_models WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM ai_task_assignments WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM ai_token_budget WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM ai_token_usage WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2) OR id = $3`, [tenantA, tenantB, superadminId]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `ai-avail-A-${S}`, `a-${S}@example.test`, tenantB, `ai-avail-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Bea','Franklin',$3,'analyst')`,
      [analystB, `bea-${S}@example.test`, tenantB]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Super','Admin','superadmin',true)`,
      [superadminId, `super-${S}@example.test`]);

    async function available(asUser: string, selectedTenant?: string): Promise<{ status: number; body: any }> {
      SESSION = { nativeUserId: asUser, loginAt: Date.now() };
      const headers: Record<string, string> = {};
      if (selectedTenant) headers["X-Selected-Tenant"] = selectedTenant;
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search-available`, { headers });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n=== 1. no AI model configured for the tenant → unavailable ===");
    {
      const r = await available(analystA);
      ok(r.status === 200, `200  [${r.status}]`);
      ok(r.body?.available === false, `available:false  [${JSON.stringify(r.body)}]`);
    }

    console.log("\n=== 2. an enabled model for the tenant → available ===");
    const modelId = randomUUID();
    {
      await pool.query(
        `INSERT INTO ai_models (id, name, display_name, model_type, api_key, is_enabled, priority, tenant_id, max_tokens, temperature)
         VALUES ($1,$2,'Test Model','anthropic','sk-ant-test-not-real',true,1,$3,4096,0.7)`,
        [modelId, `gate-model-${S}`, tenantA]);
      const r = await available(analystA);
      ok(r.body?.available === true, `available:true once a usable model exists  [${JSON.stringify(r.body)}]`);
    }

    console.log("\n=== 3. that model disabled → unavailable again ===");
    {
      await pool.query(`UPDATE ai_models SET is_enabled = false WHERE id = $1`, [modelId]);
      const r = await available(analystA);
      ok(r.body?.available === false, `available:false once the model is disabled  [${JSON.stringify(r.body)}]`);
      await pool.query(`UPDATE ai_models SET is_enabled = true WHERE id = $1`, [modelId]);
    }

    console.log("\n=== 4. tenant isolation: tenant A's model doesn't make tenant B available ===");
    {
      const r = await available(analystB);
      ok(r.body?.available === false, `tenant B (no model of its own) still sees available:false  [${JSON.stringify(r.body)}]`);
    }

    console.log("\n=== 5. client: the AI surface is gated on the same signal, not always-on ===");
    {
      const hook = read("client/src/hooks/useAiSearchAvailable.ts");
      ok(/queryKey:\s*\["\/api\/logs\/ai-search-available",\s*tenantHint\s*\?\?\s*null\]/.test(hook),
        "useAiSearchAvailable reads the availability route, keyed by the tenant hint (CC-03)");
      ok(/headers: aiAvailabilityHeaders\(tenantHint, getSelectedTenant\(\)\)/.test(hook),
        "…and builds its request headers from the SAME pure function section 7b drives directly (CC-03)");

      const page = stripComments(read("client/src/pages/log-search.tsx"));
      ok(/import \{ useAiSearchAvailable \} from "@\/hooks\/useAiSearchAvailable";/.test(page),
        "log-search.tsx imports the hook");
      ok(/const \{ available: aiAvailable, loading: aiAvailableLoading \} = useAiSearchAvailable\(aiTenantHint\);/.test(page),
        "…and calls it with the computed tenant hint (CC-03)");
      ok(/\{aiAvailable && \(\s*<Button role="tab" aria-selected=\{searchMode === "ai"\}/.test(page),
        "the Ask AI tab button only renders when aiAvailable");
      ok(/\{searchMode === "ai" && aiAvailable && \(/.test(page),
        "the Ask AI input content only renders when aiAvailable (defensive, alongside the tab gate)");
      ok(/\{aiAvailable && learnedSearches\.length > 0 && \(/.test(page),
        "the Learned Searches card requires aiAvailable, not just a non-empty list");
      ok(/\{aiAvailable && searchMode === "ai" && \(\s*<div className="space-y-2">\s*<label className="text-sm font-medium">Sample Queries<\/label>/.test(page),
        "the natural-language Sample Queries block requires aiAvailable");
      ok(/!aiAvailableLoading && !aiAvailable && searchMode === "ai"\) setSearchMode\("search"\)/.test(page),
        "a stale 'ai'-mode deep link (or a model disabled after the fact) falls back to the search bar once availability actually resolves");

      const aiModelRoutes = stripComments(read("server/routes/aiModels.ts"));
      ok(/app\.get\("\/api\/logs\/ai-search-available", isAuthenticated, apiLimiter, enforceTenantIsolation,/.test(aiModelRoutes),
        "the route is tenant-isolated and requires auth");
      ok(/aiModelProvider\.getClientForTask\(tenantId, "log_search", \{ userId \}\)/.test(aiModelRoutes),
        "…and asks the SAME resolver a real Ask AI call would use, for the 'log_search' task");
      ok(/const available = client !== null && !unhealthy && !\(await isOverBudget\(tenantId\)\);/.test(aiModelRoutes),
        "CC-03: a resolvable client is not enough — the tenant's monthly AI budget (the same one aiModelProvider.chat() enforces on every real call) is checked too");
      ok(/unhealthy = modelStatus\?\.status === "error";/.test(aiModelRoutes),
        "M-102-06: nor is a resolvable client a HEALTHY one — a model's own recorded ai_model_status is consulted too");
    }

    console.log("\n=== 6. CC-03 (health-blind): an exhausted monthly AI budget reports unavailable, even with a usable enabled model ===");
    {
      // Sanity baseline — tenantA's model is enabled (section 3 restored it)
      // and no budget is configured yet, so this must still read available.
      const baseline = await available(analystA);
      ok(baseline.body?.available === true, `baseline available:true before any budget is set  [${JSON.stringify(baseline.body)}]`);

      await setMonthlyBudget(tenantA, 100);
      await recordUsage(tenantA, 250); // over the 100-token cap
      const over = await available(analystA);
      ok(over.body?.available === false,
        `available:false once the tenant is over budget, though getClientForTask would still resolve a client  [${JSON.stringify(over.body)}]`);

      // Clearing the cap (0 = unlimited) must restore availability — proves
      // the check reads live budget state, not a cached verdict.
      await setMonthlyBudget(tenantA, 0);
      const cleared = await available(analystA);
      ok(cleared.body?.available === true, `available:true again once the budget is cleared  [${JSON.stringify(cleared.body)}]`);
    }

    console.log("\n=== 7. CC-03 (scope-blind): aiAvailabilityTenantHint — pure function behavior ===");
    {
      const base = { isSuperAdmin: true, viewingAllTenants: true, tenantScope: "custom" as const, selectedTenants: ["t1", "t2"] };
      ok(aiAvailabilityTenantHint(base) === "t1",
        `a superadmin viewing the aggregate, sweeping a custom tenant set, hints the FIRST swept tenant (got ${aiAvailabilityTenantHint(base)})`);
      ok(aiAvailabilityTenantHint({ ...base, isSuperAdmin: false }) === undefined,
        "a non-superadmin never gets a hint — the real sweep's null-tenantId fallback is superadmin-only");
      ok(aiAvailabilityTenantHint({ ...base, viewingAllTenants: false }) === undefined,
        "viewing a concrete tenant (not the aggregate) needs no hint — the header alone already names it");
      ok(aiAvailabilityTenantHint({ ...base, tenantScope: "current" }) === undefined,
        "tenantScope 'current' (no custom sweep) needs no hint");
      ok(aiAvailabilityTenantHint({ ...base, tenantScope: "all" }) === undefined,
        "tenantScope 'all' (no custom sweep) needs no hint");
      ok(aiAvailabilityTenantHint({ ...base, selectedTenants: [] }) === undefined,
        "an empty custom selection (nothing actually picked yet) needs no hint");
    }

    console.log("\n=== 7b. CC-03 (scope-blind): aiAvailabilityHeaders — the hint actually overrides the header, behaviorally ===");
    {
      ok(aiAvailabilityHeaders("tenant-x", "all")["X-Selected-Tenant"] === "tenant-x",
        "a given hint wins over the globally selected tenant");
      ok(aiAvailabilityHeaders(undefined, "tenant-y")["X-Selected-Tenant"] === "tenant-y",
        "with no hint, the global selection is used, unchanged");
      ok(!("X-Selected-Tenant" in aiAvailabilityHeaders(undefined, "")),
        "with neither a hint nor a global selection, no tenant header is sent at all");
      ok(aiAvailabilityHeaders(undefined, "")["X-Requested-With"] === "XMLHttpRequest",
        "the CSRF header is always present regardless of scope");
    }

    console.log("\n=== 8. CC-03 (scope-blind): log-search.tsx computes and threads the hint ===");
    {
      const page = stripComments(read("client/src/pages/log-search.tsx"));
      ok(/import \{ aiAvailabilityTenantHint \} from "@\/lib\/aiSearchTenantScope";/.test(page),
        "log-search.tsx imports the pure hint function");
      ok(/aiAvailabilityTenantHint\(\{\s*isSuperAdmin,\s*viewingAllTenants: getSelectedTenant\(\) === "all",\s*tenantScope,\s*selectedTenants,\s*\}\)/.test(page),
        "…and feeds it the live superadmin/scope/sweep state");
    }

    console.log("\n=== 9. CC-03 (scope-blind), end to end: the hint's header override actually changes which tenant's model answers ===");
    {
      // Viewing the cross-tenant aggregate with NO hint: only a PLATFORM-WIDE
      // model would count, and tenantA's model is tenant-scoped — unavailable.
      const aggregate = await available(superadminId, "all");
      ok(aggregate.body?.available === false,
        `superadmin viewing the aggregate, no hint → unavailable (tenantA's model is tenant-scoped, not platform-wide)  [${JSON.stringify(aggregate.body)}]`);

      // The hint (what useAiSearchAvailable sends as X-Selected-Tenant once
      // aiAvailabilityTenantHint names a swept tenant) overrides "all" and
      // resolves tenantA's own model instead.
      const hinted = await available(superadminId, tenantA);
      ok(hinted.body?.available === true,
        `the SAME superadmin, hinted at tenantA, sees tenantA's own model → available  [${JSON.stringify(hinted.body)}]`);
    }

    console.log("\n=== 10. M-102-06: a model with a recorded FAILED test reports unavailable, though it still resolves a client ===");
    {
      // Baseline: tenantA's model is enabled (section 3 restored it) and has
      // never been tested — no ai_model_status row at all. Never-tested must
      // NOT read as unhealthy (the column defaults to 'inactive', not 'error';
      // only an actual failed test should flip availability).
      const untested = await available(analystA);
      ok(untested.body?.available === true,
        `a model with no recorded status at all still reads available (never-tested is not failed)  [${JSON.stringify(untested.body)}]`);

      // Exactly what POST /api/ai-models/:id/test writes on a failed test
      // (server/routes/aiModels.ts) — status: "error".
      await pool.query(
        `INSERT INTO ai_model_status (id, model_id, status, last_error)
         VALUES ($1,$2,'error','connection refused')
         ON CONFLICT (model_id) DO UPDATE SET status = 'error', last_error = 'connection refused'`,
        [randomUUID(), modelId]);
      const failed = await available(analystA);
      ok(failed.body?.available === false,
        `available:false once the model's own test is recorded as failed, though getClientForTask would still resolve it  [${JSON.stringify(failed.body)}]`);

      // A later passing test (the admin fixed the key, or the endpoint came
      // back) must restore availability — this reads LIVE status, not a
      // cached verdict.
      await pool.query(`UPDATE ai_model_status SET status = 'active' WHERE model_id = $1`, [modelId]);
      const recovered = await available(analystA);
      ok(recovered.body?.available === true,
        `available:true again once the model's test is recorded as passing  [${JSON.stringify(recovered.body)}]`);

      await pool.query(`DELETE FROM ai_model_status WHERE model_id = $1`, [modelId]);
    }
  } finally {
    await cleanup();
    await new Promise<void>((r) => server.close(() => r()));
    await pool.end();
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
  process.exit(failed === 0 ? 0 : 1);
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  process.exitCode = 1;
});
