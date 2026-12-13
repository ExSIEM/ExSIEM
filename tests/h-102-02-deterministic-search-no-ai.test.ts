/**
 * H-102-02 (Differential Hotfix Assessment, 2026-10-01, severity High,
 * evidence grade code-path-confirmed) — the deterministic "Search" tab can
 * still invoke AI.
 *
 * The Log Search page's Search tab says, right on the button: "exact, never
 * a model" — and the card description repeats it: "One search bar — exact
 * ExQL syntax, never a model" (client/src/pages/log-search.tsx). But
 * performAiLogSearch() (server/routes.ts) decided AI-vs-heuristic from
 * looksLikeExQL(query) ALONE, with no way for a caller to say which tab sent
 * the request. Prose typed into the Search tab's box — e.g. "show me
 * suspicious WIDGET-9f3 activity", which does not match any of
 * looksLikeExQL's shortcut/pipe/operator patterns — still reached
 * generateExQL() whenever the tenant had a model configured, silently
 * breaking the tab's own promise. The same gap existed in the custom-tenant
 * sweep branch, which resolves its one shared query via its own direct
 * generateExQL() call.
 *
 * THE FIX (server/routes.ts):
 *   - performAiLogSearch() takes an explicit `executionMode` filter.
 *     'deterministic' refuses the AI branch outright, whatever the query
 *     text looks like; omitted/'interpreted' preserves the prior
 *     auto-detect behavior for every existing caller.
 *   - POST /api/logs/ai-search reads `executionMode` from the request body
 *     (only the literal string "deterministic" counts) and threads it into
 *     both the single-tenant call AND the sweep branch's own sweepQuery
 *     resolution + each per-tenant performAiLogSearch call.
 *   - client/src/pages/log-search.tsx's single query-field builder
 *     (currentSearchFields) now sends `executionMode: "deterministic"`
 *     whenever searchMode !== "ai" — covering the Search tab's typed-ExQL
 *     box, its quick filters, "Narrow" (refineSearch), the Create-Offense
 *     refetch, the tenant-chip drill-down, and the Back/deep-link restore.
 *
 * This drives the REAL POST /api/logs/ai-search route over HTTP against a
 * REAL tenant with a REAL (mocked-transport) AI model configured and
 * reachable — proving not just that the output looks heuristic, but that
 * the AI provider's HTTP endpoint received ZERO requests when
 * executionMode is "deterministic". Each deterministic assertion is paired
 * with a same-query "interpreted" control that DOES call the model, so the
 * gate can only pass if the flag is the thing making the difference (not,
 * say, a model that's unreachable for unrelated reasons).
 *
 * Run: DATABASE_URL=… npx tsx tests/h-102-02-deterministic-search-no-ai.test.ts
 */
import express from "express";
import http from "node:http";
import { randomUUID } from "node:crypto";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = (await import("node:crypto")).randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const tenantId = randomUUID();
const analystId = randomUUID();
const superadminId = randomUUID();
// A distinctive marker that the mock model's output carries and nothing the
// heuristic translator could ever independently produce would contain.
const AI_MARKER = `ai-mock-${S}`;

async function cleanup() {
  try { await purgeTenant(pool as any, tenantId); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM users WHERE id = ANY($1)`, [[analystId, superadminId]]); } catch { /* best effort */ }
}

// ── Mock OpenAI-compatible model — counts every request it receives ─────────
let aiCallCount = 0;
async function startMock(): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      aiCallCount++;
      // The answer keeps the identifier the question names: a model answer that
      // drops it is now rejected (server/nlFacts.ts), and this test is about
      // which tab may call a model, not about what the model says.
      let named = "";
      try { named = (JSON.stringify(JSON.parse(b).messages ?? []).match(new RegExp(`${S}-[A-Z]+`)) ?? [""])[0]; } catch { /* no messages */ }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        id: "cmpl", object: "chat.completion", created: Date.now() / 1000 | 0, model: "mock",
        choices: [{ index: 0, message: { role: "assistant", content: `auth category:${AI_MARKER}${named ? ` "${named}"` : ""} last 24h` }, finish_reason: "stop" }],
        usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
      }));
    });
  });
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()));
  return srv;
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
  const mock = await startMock();
  const mockPort = (mock.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `h10202-${S}`, `h10202-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'A','B',$3,'analyst',true)`,
      [analystId, `h10202-analyst-${S}@example.test`, tenantId]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Super','Admin','superadmin',true)`,
      [superadminId, `h10202-super-${S}@example.test`]);
    // A reachable, enabled model for the tenant — exactly what a configured,
    // healthy "Ask AI" tab requires. If generateExQL() is reached at all, this
    // is what it reaches.
    await pool.query(
      `INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id)
       VALUES ($1,$2,'Mock','vllm',$3,true,1,$4)`,
      [randomUUID(), `mock-${S}`, `http://127.0.0.1:${mockPort}/v1`, tenantId]);

    async function search(body: Record<string, unknown>) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    // Prose that looksLikeExQL() reliably reads as natural language (the
    // leading "show" word trips its nlRequest guard) — exactly the shape of
    // input the Search tab's free-text box accepts and is supposed to run
    // verbatim/heuristically, never through a model. Each section below uses
    // a DISTINCT phrase — generateExQL() caches a successful NL→ExQL pair
    // per exact text (recordSuccessfulGeneration/"learned-cache"), so reusing
    // one phrase across an "interpreted" control would make the second call
    // hit that cache instead of the mock provider, and wrongly look like the
    // deterministic flag had no effect to disprove.
    const prose = `show me suspicious ${S}-WIDGET activity`;
    const proseSweep = `show me suspicious ${S}-GADGET activity`;

    console.log("\n=== single-tenant: executionMode 'deterministic' never calls the model ===");
    {
      const before = aiCallCount;
      SESSION = { nativeUserId: analystId, loginAt: Date.now() };
      const { status, body } = await search({ query: prose, executionMode: "deterministic" });
      ok(status === 200, `the search succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(aiCallCount === before, `the AI provider received ZERO requests (count ${before} → ${aiCallCount})`);
      ok(body.queryOrigin === "heuristic", `queryOrigin is "heuristic", not AI-derived (got "${body.queryOrigin}")`);
      ok(body.naturalLanguage === true, "the input is still recorded as natural language (not literal ExQL)");
      ok(!String(body.exqlQuery ?? "").includes(AI_MARKER), `the executed ExQL does NOT carry the model's marker (got "${body.exqlQuery}")`);
    }

    console.log("\n=== control: the SAME prose with no executionMode DOES call the model ===");
    {
      const before = aiCallCount;
      const { status, body } = await search({ query: prose });
      ok(status === 200, `the search succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(aiCallCount === before + 1, `the AI provider received exactly one request (count ${before} → ${aiCallCount})`);
      ok(body.queryOrigin === "ai", `queryOrigin is "ai" (got "${body.queryOrigin}") — proves the harness CAN detect the AI path the deterministic case above refused`);
      ok(String(body.exqlQuery ?? "").includes(AI_MARKER), `the executed ExQL carries the model's marker (got "${body.exqlQuery}")`);
    }

    console.log("\n=== sweep: executionMode 'deterministic' never calls the model ===");
    {
      const before = aiCallCount;
      SESSION = { nativeUserId: superadminId, loginAt: Date.now() };
      const { status, body } = await search({ query: proseSweep, tenantIds: [tenantId], executionMode: "deterministic" });
      ok(status === 200, `the sweep succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(body.sweep === true, "the response is flagged as a sweep");
      ok(aiCallCount === before, `the AI provider received ZERO requests during the sweep (count ${before} → ${aiCallCount})`);
      const receipt = (body.tenantCounts ?? [])[0];
      ok(receipt?.queryOrigin === "heuristic", `the swept tenant's receipt says queryOrigin "heuristic" (got "${receipt?.queryOrigin}")`);
      ok(!String(body.exqlQuery ?? "").includes(AI_MARKER), `the sweep's top-level query does NOT carry the model's marker (got "${body.exqlQuery}")`);
      ok(!String(receipt?.exqlQuery ?? "").includes(AI_MARKER), `the swept tenant's executed ExQL does NOT carry the model's marker (got "${receipt?.exqlQuery}")`);
    }

    console.log("\n=== control: the SAME sweep with no executionMode DOES call the model (once, not per tenant) ===");
    {
      const before = aiCallCount;
      const { status, body } = await search({ query: proseSweep, tenantIds: [tenantId] });
      ok(status === 200, `the sweep succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(aiCallCount === before + 1, `the AI provider received exactly one request for the whole sweep (count ${before} → ${aiCallCount})`);
      // Note: the swept tenant's own receipt.queryOrigin reads "heuristic"
      // here, same as in the deterministic case above — sweepQuery is already
      // a concrete ExQL string by the time performAiLogSearch resolves each
      // tenant leg (looksLikeExQL is true on it), so that per-tenant field
      // never reflects how the ONE shared sweepQuery was produced. The
      // model's marker surviving into both the top-level and per-tenant
      // executed ExQL is the real, unambiguous proof the AI path ran.
      const receipt = (body.tenantCounts ?? [])[0];
      ok(String(body.exqlQuery ?? "").includes(AI_MARKER), `the sweep's top-level query carries the model's marker (got "${body.exqlQuery}")`);
      ok(String(receipt?.exqlQuery ?? "").includes(AI_MARKER), `the swept tenant's executed ExQL carries the model's marker (got "${receipt?.exqlQuery}") — proves the harness CAN detect the AI path the deterministic sweep above refused`);
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    const residue = await tenantResidue(pool as any, tenantId);
    ok(residue.total === 0, `no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await cleanup().catch(() => {});
    server.close();
    mock.close();
    await pool.end();
  }

  console.log(`\n=== h-102-02-deterministic-search-no-ai: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
