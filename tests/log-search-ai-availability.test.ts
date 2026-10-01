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

async function cleanup() {
  try {
    await pool.query(`DELETE FROM ai_models WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM ai_task_assignments WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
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

    async function available(asUser: string): Promise<{ status: number; body: any }> {
      SESSION = { nativeUserId: asUser, loginAt: Date.now() };
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search-available`);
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
      ok(/queryKey:\s*\["\/api\/logs\/ai-search-available"\]/.test(hook),
        "useAiSearchAvailable reads the availability route");

      const page = stripComments(read("client/src/pages/log-search.tsx"));
      ok(/import \{ useAiSearchAvailable \} from "@\/hooks\/useAiSearchAvailable";/.test(page),
        "log-search.tsx imports the hook");
      ok(/const \{ available: aiAvailable, loading: aiAvailableLoading \} = useAiSearchAvailable\(\);/.test(page),
        "…and calls it");
      ok(/\{aiAvailable && \(\s*<Button role="tab" aria-selected=\{searchMode === "ai"\}/.test(page),
        "the Ask AI tab button only renders when aiAvailable");
      ok(/\{searchMode === "ai" && aiAvailable && \(/.test(page),
        "the Ask AI input content only renders when aiAvailable (defensive, alongside the tab gate)");
      ok(/\{aiAvailable && learnedSearches\.length > 0 && \(/.test(page),
        "the Learned Searches card requires aiAvailable, not just a non-empty list");
      ok(/\{aiAvailable && \(\s*<div className="space-y-2">\s*<label className="text-sm font-medium">Sample Queries<\/label>/.test(page),
        "the natural-language Sample Queries block requires aiAvailable");
      ok(/!aiAvailableLoading && !aiAvailable && searchMode === "ai"\) setSearchMode\("search"\)/.test(page),
        "a stale 'ai'-mode deep link (or a model disabled after the fact) falls back to the search bar once availability actually resolves");

      const aiModelRoutes = stripComments(read("server/routes/aiModels.ts"));
      ok(/app\.get\("\/api\/logs\/ai-search-available", isAuthenticated, apiLimiter, enforceTenantIsolation,/.test(aiModelRoutes),
        "the route is tenant-isolated and requires auth");
      ok(/aiModelProvider\.getClientForTask\(tenantId, "log_search", \{ userId \}\)/.test(aiModelRoutes),
        "…and asks the SAME resolver a real Ask AI call would use, for the 'log_search' task");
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
