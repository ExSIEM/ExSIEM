/**
 * CC-04 (Hotfix Bug Assessment, 2026-10-01, severity Medium, evidence grade
 * code-path-confirmed) — shared level and relative-time controls do not
 * constrain direct ExQL.
 *
 * The page tells the analyst, right under the search bar: "Level, category,
 * source and time range apply from the controls below regardless" (mode
 * carve-out, none — client/src/pages/log-search.tsx). Category and source
 * were already applied uniformly to every query path in
 * performAiLogSearch() (server/routes.ts), but level and the Time Range /
 * custom-date controls were only ever turned into ExQL inside
 * translateNaturalLanguageToExQL() — reached exclusively when the input is
 * NOT already ExQL. A query the analyst typed directly ran with whatever
 * level the query itself named (or none), and with no time bound at all
 * unless the query supplied its own — the engine has no implicit default
 * window, so a bare typed query silently became an unbounded scan instead
 * of honoring either the Time Range dropdown or an explicit custom window.
 *
 * THE FIX (server/routes.ts, performAiLogSearch):
 *   - `level:<value>` joins the existing category/source base-filter prefix
 *     (same "only when not already present, skip all/any" guard).
 *   - A NEW block fires only for a typed ExQL query (isExQL) that carries
 *     NO time token of its own (no after/before, no "last Nh/d/w"):
 *     explicit custom dates win when set, else the Time Range dropdown is
 *     appended as a base filter. A query's OWN typed time token is never
 *     stripped or second-guessed — only a query with none at all gets one
 *     filled in.
 *
 * This drives the real POST /api/logs/ai-search route over HTTP (no mock)
 * and reads back the executed `exqlQuery` the server actually ran.
 *
 * Run: DATABASE_URL=… npx tsx tests/cc-04-direct-exql-honors-shared-controls.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = (await import("node:crypto")).randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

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
const userId = randomUUID();

async function cleanup() {
  try { await purgeTenant(pool as any, tenantId); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM users WHERE id = $1`, [userId]); } catch { /* best effort */ }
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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `cc04-${S}`, `cc04-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'A','B',$3,'analyst',true)`,
      [userId, `cc04-user-${S}@example.test`, tenantId]);
    SESSION = { nativeUserId: userId, loginAt: Date.now() };

    async function search(body: Record<string, unknown>) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ tenantIds: undefined, ...body }),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n=== level dropdown now constrains a typed ExQL query ===");
    {
      const { status, body } = await search({ query: `logs ${S}-MARKER`, logLevel: "error" });
      ok(status === 200, `the search succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(/\blevel:error\b/i.test(body.exqlQuery ?? ""),
        `the executed ExQL carries level:error from the dropdown (got "${body.exqlQuery}")`);
    }

    console.log("\n=== time-range dropdown constrains a typed ExQL query with NO time token of its own ===");
    {
      const { body } = await search({ query: `logs ${S}-MARKER`, timeRange: "7d" });
      ok(/\blast\s+7d\b/i.test(body.exqlQuery ?? ""),
        `the executed ExQL carries "last 7d" from the Time Range dropdown (got "${body.exqlQuery}")`);
    }

    console.log("\n=== a query's OWN typed time token is never overridden by the dropdown ===");
    {
      const { body } = await search({ query: `logs last 1h ${S}-MARKER`, timeRange: "7d" });
      ok(/\blast\s+1h\b/i.test(body.exqlQuery ?? "") && !/\blast\s+7d\b/i.test(body.exqlQuery ?? ""),
        `the analyst's own "last 1h" survives untouched, the "7d" dropdown is not injected on top of it (got "${body.exqlQuery}")`);
    }

    console.log("\n=== an explicit custom date window constrains a typed ExQL query ===");
    {
      const { body } = await search({
        query: `logs ${S}-MARKER`,
        startDate: "2026-01-01T00:00:00Z", endDate: "2026-01-02T00:00:00Z",
      });
      ok(/\bafter\s+2026-01-01/i.test(body.exqlQuery ?? "") && /\bbefore\s+2026-01-02/i.test(body.exqlQuery ?? ""),
        `the executed ExQL carries the explicit after/before bounds (got "${body.exqlQuery}")`);
    }

    console.log("\n=== level:all is the sentinel, not a literal filter (matches category/source's all/any) ===");
    {
      const { body } = await search({ query: `logs ${S}-MARKER`, logLevel: "all" });
      ok(!/\blevel:/i.test(body.exqlQuery ?? ""),
        `logLevel:"all" is not injected as a literal level:all filter (got "${body.exqlQuery}")`);
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    const residue = await tenantResidue(pool as any, tenantId);
    ok(residue.total === 0, `no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end();
  }

  console.log(`\n=== cc-04-direct-exql-honors-shared-controls: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
