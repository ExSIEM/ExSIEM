/**
 * M-102-03 (Differential Hotfix Assessment, 2026-10-01, severity Medium/
 * Urgent release priority, evidence grade live-reproduced) — a custom-tenant
 * sweep's top-level receipt names the PRE-EXECUTION query, not what any
 * tenant leg actually ran.
 *
 * H-101-01 already taught each tenant leg to carry its own canonical receipt
 * (executed exqlQuery, origin, reliability, …) in `tenantCounts[i]`. But the
 * sweep's TOP-LEVEL `query`/`exqlQuery` — the fields the client's tenant-chip
 * drill-down (`runSearch(searchResults.query, …)`) and case-evidence
 * attachment (`AttachToCase query={searchResults?.query}`) both read — were
 * still `sweepQuery`: resolved ONCE before any tenant leg ran, and before
 * performAiLogSearch injects the shared Category/Source/Level/Time-Range
 * base filters every leg actually executes with.
 *
 * Live reproduction: a sweep of `category:auth level:error logs
 * SWEEP-RECEIPT-PROBE last 7d` had every tenant leg execute exactly that
 * (confirmed in each tenantCounts[i].exqlQuery), while the top-level
 * query/exqlQuery stayed the bare `logs SWEEP-RECEIPT-PROBE` — the analyst's
 * narrowing controls silently vanished the moment they drilled into a tenant
 * or attached a row as case evidence.
 *
 * THE FIX (server/routes.ts, the `rawTenantIds` sweep branch): the top-level
 * query/exqlQuery is now DERIVED from the first successful tenant leg's own
 * executed exqlQuery — every leg runs the identical resolved query by
 * design, so any one is representative — falling back to the pre-execution
 * sweepQuery only when every leg errored (nothing was actually executed to
 * read a receipt from).
 *
 * This drives the real POST /api/logs/ai-search route (tenantIds) over HTTP
 * as an authenticated superadmin against real tenants with seeded rows.
 *
 * Run: DATABASE_URL=… npx tsx tests/m-102-03-sweep-top-level-query-is-executed.test.ts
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
const tenantA = randomUUID();
const tenantB = randomUUID();
const superadminId = randomUUID();
const MARKER = `SWEEP-RECEIPT-${S}`;

async function cleanup() {
  for (const t of [tenantA, tenantB]) {
    try { await purgeTenant(pool as any, t); } catch { /* best effort */ }
  }
  try { await pool.query(`DELETE FROM users WHERE id = $1`, [superadminId]); } catch { /* best effort */ }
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
      [tenantA, `m10203-a-${S}`, `a-${S}@example.test`, tenantB, `m10203-b-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Super','Admin','superadmin',true)`,
      [superadminId, `m10203-super-${S}@example.test`]);
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
       VALUES ($1,$2,NOW(),'sshd','error','auth',$3)`,
      [randomUUID(), tenantA, `${MARKER} hit`]);
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
       VALUES ($1,$2,NOW(),'sshd','error','auth',$3)`,
      [randomUUID(), tenantB, `${MARKER} hit`]);
    SESSION = { nativeUserId: superadminId, loginAt: Date.now() };

    async function sweep(body: Record<string, unknown>) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n=== the sweep's top-level query/exqlQuery carries the shared controls every leg actually ran with ===");
    {
      const { status, body } = await sweep({
        query: `logs ${MARKER}`, category: "auth", logLevel: "error", timeRange: "7d",
        tenantIds: [tenantA, tenantB],
      });
      ok(status === 200, `the sweep succeeds (got ${status}: ${JSON.stringify(body).slice(0, 300)})`);
      ok(body.sweep === true, "the response is flagged as a sweep");

      const byTenant: Record<string, any> = Object.fromEntries((body.tenantCounts ?? []).map((t: any) => [t.tenantId, t]));
      const legA = byTenant[tenantA];
      const legB = byTenant[tenantB];
      ok(!!legA?.exqlQuery && /\bcategory:auth\b/.test(legA.exqlQuery) && /\blevel:error\b/.test(legA.exqlQuery),
        `tenant A's own receipt carries the injected category/level filters (got "${legA?.exqlQuery}")`);
      ok(!!legB?.exqlQuery && legB.exqlQuery === legA.exqlQuery,
        `tenant B ran the IDENTICAL resolved query as tenant A, by design (got "${legB?.exqlQuery}")`);

      ok(body.exqlQuery === legA.exqlQuery,
        `the sweep's TOP-LEVEL exqlQuery equals a tenant leg's actual executed query (got top="${body.exqlQuery}" vs leg="${legA.exqlQuery}") — this is M-102-03's defect: it used to stay the bare pre-injection "logs ${MARKER}"`);
      ok(body.query === legA.exqlQuery,
        `…and the top-level "query" field (what the client's drill-down/case-evidence re-run reads) matches too (got "${body.query}")`);
      ok(/\bcategory:auth\b/.test(body.exqlQuery ?? "") && /\blevel:error\b/.test(body.exqlQuery ?? "") && /\blast\s+7d\b/i.test(body.exqlQuery ?? ""),
        `…and concretely carries category:auth, level:error AND the last 7d time bound (got "${body.exqlQuery}")`);
    }

    console.log("\n=== fallback: every leg erroring still returns a usable (pre-execution) top-level query, no crash ===");
    {
      // in_referenceset against a set name that exists in neither tenant
      // parses fine (the route's upfront validateExQL preflight never
      // touches the reference_set_entries table) but refuses at EXECUTION —
      // ExQLReferenceSetError, thrown inside executeExQL for every leg, each
      // caught by the sweep's own per-tenant try/catch as { result: null,
      // error }. No leg has an executed exqlQuery to read.
      const badQuery = `logs ${MARKER} | where tag in_referenceset "nonexistent-set-${S}"`;
      const { status, body } = await sweep({ query: badQuery, tenantIds: [tenantA, tenantB] });
      ok(status === 200, `the sweep still responds 200 at the envelope level (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok((body.tenantCounts ?? []).length === 2 && (body.tenantCounts ?? []).every((t: any) => !!t.error),
        `every tenant leg recorded an error (unknown reference set) (got ${JSON.stringify((body.tenantCounts ?? []).map((t: any) => t.error))})`);
      ok(body.exqlQuery === badQuery,
        `the top-level exqlQuery falls back to the pre-execution sweepQuery when no leg succeeded (got "${body.exqlQuery}")`);
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    for (const t of [tenantA, tenantB]) {
      const residue = await tenantResidue(pool as any, t);
      ok(residue.total === 0, `no residue for ${t}  [${JSON.stringify(residue.byTable)}]`);
    }
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end();
  }

  console.log(`\n=== m-102-03-sweep-top-level-query-is-executed: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
