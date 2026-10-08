/**
 * L-102-01 (Differential Hotfix Assessment, 2026-10-01, severity Normal) —
 * `timeRange: "all"` produced a malformed `last all` ExQL token.
 *
 * Two places in server/routes.ts build a `last {timeRange}` bound straight
 * from the raw `timeRange` value: the no-time-token injection guard inside
 * performAiLogSearch (a typed/AI-resolved ExQL query that carries no time
 * token of its own gets one filled in from the Time Range control) and
 * translateNaturalLanguageToExQL's own time resolution (the heuristic
 * fallback used when AI is unavailable or deterministic mode is forced).
 * Neither treated "all" as the same explicit no-bound sentinel
 * category/source/level already do (`!== "all" && !== "any"`) — both just
 * appended it, producing `last all`. Currently harmless only by ACCIDENT:
 * the time parser doesn't recognize "all" as a range, so the token sits
 * inert and the query stays unbounded regardless — not by design, and not
 * guaranteed to stay that way if the parser's recognized-token set ever
 * widens.
 *
 * THE FIX: both sites now special-case `timeRange === "all"` to inject
 * NOTHING — matching the pre-existing effective behavior (still unbounded)
 * but without the malformed text, and explicitly NOT the heuristic
 * translator's own "nothing else matched" default of `last 24h`, which
 * would have silently narrowed what "all time" asked for.
 *
 * HOW THIS IS CHECKED. Section 1 drives the real POST /api/logs/ai-search
 * route with a typed ExQL query (exercises the injection guard). Section 2
 * drives it with a natural-language query under executionMode:"deterministic"
 * (H-102-02 — forces the heuristic translator, never AI), exercising
 * translateNaturalLanguageToExQL directly. Section 3 source-pins both fixes.
 *
 * Run: DATABASE_URL=… npx tsx tests/l-102-01-timerange-all-sentinel.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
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
const analystId = randomUUID();
const MARKER = `NOBOUND-${S}`;

async function cleanup() {
  try { await purgeTenant(pool as any, tenantId); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM users WHERE id = $1`, [analystId]); } catch { /* best effort */ }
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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantId, `l10201-${S}`, `${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ana','Lyst',$3,'analyst')`,
      [analystId, `l10201-analyst-${S}@example.test`, tenantId]);
    SESSION = { nativeUserId: analystId, loginAt: Date.now() };

    async function search(body: Record<string, unknown>) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n=== 1. a typed ExQL query with no time token + timeRange:'all' gets no injected bound at all ===");
    {
      const { status, body } = await search({ query: `logs ${MARKER}`, timeRange: "all" });
      ok(status === 200, `the search succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(!/\ball\b/i.test(body.exqlQuery ?? ""), `no stray "all" token at all in the executed query (got "${body.exqlQuery}")`);
      ok(!/\blast\s+all\b/i.test(body.exqlQuery ?? ""), `specifically, no malformed "last all" (got "${body.exqlQuery}")`);
      ok(!/\blast\s+\d/i.test(body.exqlQuery ?? ""), `…and nothing silently defaulted to a numeric last-N bound either (got "${body.exqlQuery}")`);
    }

    console.log("\n=== 2. the heuristic translator (AI off) treats timeRange:'all' the same way — no bound injected, no silent 24h default ===");
    {
      const { status, body } = await search({
        query: `show me events mentioning ${MARKER}`,
        timeRange: "all",
        executionMode: "deterministic", // H-102-02: forces the heuristic path, AI never runs
      });
      ok(status === 200, `the search succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(body.naturalLanguage === true || body.queryOrigin === "heuristic" || !/^logs\s/i.test(body.exqlQuery ?? ""),
        `the heuristic translator actually ran (sanity check)  [queryOrigin=${body.queryOrigin}, naturalLanguage=${body.naturalLanguage}]`);
      ok(!/\ball\b/i.test(body.exqlQuery ?? ""), `no stray "all" token in the translated query (got "${body.exqlQuery}")`);
      ok(!/\blast\s+all\b/i.test(body.exqlQuery ?? ""), `specifically, no malformed "last all" (got "${body.exqlQuery}")`);
      ok(!/\blast\s+24h\b/i.test(body.exqlQuery ?? ""),
        `…and "all time" was NOT silently narrowed to the translator's own last-24h default (got "${body.exqlQuery}")`);
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    const residue = await tenantResidue(pool as any, tenantId);
    ok(residue.total === 0, `no residue for ${tenantId}  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end();
  }

  console.log("\n=== 3. source pins: both sites treat 'all' as the explicit no-bound sentinel ===");
  {
    const routes = readFileSync(new URL("../server/routes.ts", import.meta.url), "utf8");
    ok(/\} else if \(filters\.timeRange && filters\.timeRange !== "custom" && filters\.timeRange !== "all"\) \{/.test(routes),
      "the no-time-token injection guard excludes the 'all' sentinel from the last-${timeRange} fallback");
    // The translator moved out of routes.ts into its own pure module
    // (server/nlHeuristicTranslator.ts, 2026-10-08); the sentinel branch
    // moved with it.
    const translator = readFileSync(new URL("../server/nlHeuristicTranslator.ts", import.meta.url), "utf8");
    ok(/\} else if \(filters\.timeRange === "all"\) \{/.test(translator),
      "translateNaturalLanguageToExQL's own time resolution has a dedicated no-op branch for 'all'");
  }

  console.log(`\n=== l-102-01-timerange-all-sentinel: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
