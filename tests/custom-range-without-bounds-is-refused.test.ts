/** ExSIEM — release regression test. */
/**
 * EXSIEM-106-008 — an incomplete custom time range is refused, not answered.
 *
 * WHAT WAS WRONG. POST /api/logs/ai-search accepted `timeRange: "custom"` with
 * neither `startDate` nor `endDate` and returned a confident result set over a
 * window nobody had chosen. What that window WAS had never been written down,
 * and it had already changed once:
 *
 *   - The route's no-time-token injection guard reads "custom" as "the dates
 *     are authoritative", so with no dates it injects no bound at all.
 *   - The engine's own default is not one thing. A pipe-first query
 *     (`| where …`) gets the implicit last-24h base
 *     (DEFAULT_IMPLICIT_WINDOW, server/exqlTimeWindow.ts). Any other query
 *     gets `buildTimeRange(undefined, undefined, …, false) === undefined` —
 *     no window, a whole-table scan.
 *
 *   So the same malformed request got two different silent answers depending on
 *   the SHAPE of the analyst's query, and both the page's refusal toast and the
 *   route's own regression gate still described a `last 24h` fallback that had
 *   been deleted.
 *
 * WHAT THIS PINS. One stated contract at the boundary: a custom range needs at
 * least one bound, or the route answers 400 INCOMPLETE_CUSTOM_RANGE. Three
 * things it must NOT break, each exercised here against the real route and a
 * real database:
 *
 *   1. a custom range with ONE bound is complete and still runs;
 *   2. a query carrying its OWN explicit time token is already bounded by its
 *      author and runs even while the picker sits on "custom" (this is the
 *      saved-search case: the stored text names the window);
 *   3. a supplied-but-INVALID date keeps the 400 that validates it
 *      (V75-SEARCH-001), rather than degrading to "no bound, therefore
 *      incomplete range" and losing which of the two went wrong.
 *
 * The client-side half — that no sending site produces this request in the
 * first place — is source-pinned in
 * tests/log-search-narrow-keeps-the-window.test.ts section 3b.
 *
 * Run: DATABASE_URL=… npx tsx tests/custom-range-without-bounds-is-refused.test.ts
 *
 * #StumpIndustriesLLC;)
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
const analystId = randomUUID();
const MARKER = `NOWINDOW-${S}`;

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
      [tenantId, `e106008-${S}`, `${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ana','Lyst',$3,'analyst')`,
      [analystId, `e106008-analyst-${S}@example.test`, tenantId]);
    SESSION = { nativeUserId: analystId, loginAt: Date.now() };

    async function search(body: Record<string, unknown>) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n=== 1. a custom range with NEITHER bound is refused ===");
    // A BASE query: the shape that used to scan the whole table, because the
    // engine gives an implicit window only to a pipe-first query.
    {
      const { status, body } = await search({ query: `logs ${MARKER}`, timeRange: "custom", executionMode: "deterministic" });
      ok(status === 400, `a base query with timeRange:"custom" and no dates is a 400 (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(body.code === "INCOMPLETE_CUSTOM_RANGE", `…with the machine-readable code  [${body.code}]`);
      ok(typeof body.message === "string" && /start date|startDate/i.test(body.message) && /preset/i.test(body.message),
        `…and a message that names both ways out — a bound, or a preset range  [${JSON.stringify(body.message)}]`);
      ok(body.logs === undefined && body.totalCount === undefined,
        "…and no result set at all: the refusal is not a zero-match dressed up as an answer");
    }
    // A PIPE-FIRST query: the shape that used to get a silent last-24h window.
    // Same request shape, same refusal — the answer no longer depends on how
    // the analyst happened to phrase the query.
    {
      const { status, body } = await search({ query: `| where message = "${MARKER}"`, timeRange: "custom", executionMode: "deterministic" });
      ok(status === 400 && body.code === "INCOMPLETE_CUSTOM_RANGE",
        `a pipe-first query is refused identically — no silent implicit 24h window (got ${status}, code ${body.code})`);
    }

    console.log("\n=== 2. one bound is a complete range and still runs ===");
    for (const [label, extra] of [
      ["startDate only", { startDate: "2026-01-01T00:00:00.000Z" }],
      ["endDate only",   { endDate: "2026-01-01T00:00:00.000Z" }],
      ["both bounds",    { startDate: "2026-01-01T00:00:00.000Z", endDate: "2026-02-01T00:00:00.000Z" }],
    ] as [string, Record<string, unknown>][]) {
      const { status, body } = await search({ query: `logs ${MARKER}`, timeRange: "custom", executionMode: "deterministic", ...extra });
      ok(status === 200, `${label}: the search runs (got ${status}: ${JSON.stringify(body).slice(0, 160)})`);
      ok(body.code !== "INCOMPLETE_CUSTOM_RANGE", `${label}: and is not mistaken for the incomplete shape`);
    }

    console.log("\n=== 3. a query that carries its own explicit time token is already bounded ===");
    // The saved-search case: the stored text names the window, and it runs
    // while the page's Time Range control happens to sit on "custom".
    for (const q of [`logs ${MARKER} last 7d`, `logs ${MARKER} after 2026-01-01`, `logs ${MARKER} yesterday`]) {
      const { status, body } = await search({ query: q, timeRange: "custom", executionMode: "deterministic" });
      ok(status === 200, `"${q}" runs on the window its own text names (got ${status}: ${JSON.stringify(body).slice(0, 160)})`);
      ok(body.code !== "INCOMPLETE_CUSTOM_RANGE", `…and is not refused for the picker's sake  [${body.code}]`);
    }

    console.log("\n=== 4. an invalid date keeps its own error (V75-SEARCH-001), and is not re-reported as an incomplete range ===");
    {
      const { status, body } = await search({ query: `logs ${MARKER}`, timeRange: "custom", startDate: "not-a-date", executionMode: "deterministic" });
      ok(status === 400, `an unparsable startDate is still a 400 (got ${status})`);
      ok(body.code !== "INCOMPLETE_CUSTOM_RANGE",
        `…attributed to the BOUND, not to the range being incomplete — the analyst supplied a date  [code ${body.code}, message ${JSON.stringify(body.message).slice(0, 120)}]`);
      ok(typeof body.message === "string" && /startDate/i.test(body.message),
        `…and the message names the field that is wrong  [${JSON.stringify(body.message)}]`);
    }

    console.log("\n=== 5. a preset range is untouched by any of this ===");
    {
      const { status, body } = await search({ query: `logs ${MARKER}`, timeRange: "24h", executionMode: "deterministic" });
      ok(status === 200 && body.code !== "INCOMPLETE_CUSTOM_RANGE",
        `timeRange:"24h" runs as before (got ${status}, code ${body.code})`);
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

  console.log(`\n=== custom-range-without-bounds-is-refused: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
