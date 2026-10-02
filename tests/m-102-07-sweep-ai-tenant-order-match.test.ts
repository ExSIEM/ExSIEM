/**
 * M-102-07 (Differential Hotfix Assessment, 2026-10-01, severity High) — a
 * custom sweep's "first tenant" can disagree between the client's AI-
 * availability hint and the server's actual sweep resolution.
 *
 * aiAvailabilityTenantHint (client/src/lib/aiSearchTenantScope.ts) names the
 * tenant the availability check should ask about as
 * `Array.from(selectedTenants)[0]` — the FIRST id in the page's own tenant
 * selection, sent verbatim to the server as `tenantIds` on the real sweep
 * request too. The sweep's AI-translation fallback (server/routes.ts, the
 * `rawTenantIds` branch) resolves against that SAME "first swept tenant" —
 * but it read `validTenants[0].id`, where `validTenants` comes from
 * `WHERE id IN (...ids)` with no ORDER BY. Postgres makes no promise that an
 * IN-list query returns rows in the list's own order, so `validTenants[0]`
 * could silently be a DIFFERENT tenant than `ids[0]` — the client's hint and
 * the server's own resolution then name different tenants for the same
 * sweep, and the cached availability answer stops matching what the sweep
 * actually does. Not an authorization bypass (both paths are separately
 * access-checked) — an incorrect tenant-specific UI/state decision.
 *
 * THE FIX (server/routes.ts, right after validTenants is fetched):
 *   validTenants.sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id));
 * — re-orders the DB result to match the client's own selection order before
 * anything downstream reads validTenants[0], so "the first swept tenant"
 * means the same tenant everywhere.
 *
 * HOW THIS IS CHECKED. tenantCounts in the sweep response is built by
 * `perTenant.map(...)`, and perTenant is `Promise.all(validTenants.map(...))`
 * — Promise.all preserves input order in its resolved array regardless of
 * completion order, so tenantCounts[i].tenantId === validTenants[i].id for
 * every i. Driving the real sweep route with the SAME three tenant ids in
 * three different orders and asserting tenantCounts matches each requested
 * order exactly is therefore a direct, fully-HTTP-observable proof of what
 * validTenants itself resolved to — the exact array the AI-translation
 * fallback also reads from. Red-proofing removes the .sort() call: with three
 * random UUIDs, Postgres's own IN-list order is fixed regardless of the
 * request, so at most one of the three differently-ordered requests can
 * accidentally match — the other two must fail.
 *
 * Run: DATABASE_URL=… npx tsx tests/m-102-07-sweep-ai-tenant-order-match.test.ts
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
const tenant1 = randomUUID();
const tenant2 = randomUUID();
const tenant3 = randomUUID();
const superadminId = randomUUID();
const MARKER = `ORDER-SWEEP-${S}`;

async function cleanup() {
  for (const t of [tenant1, tenant2, tenant3]) {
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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6), ($7,$8,$9)`,
      [tenant1, `m10207-1-${S}`, `1-${S}@example.test`,
       tenant2, `m10207-2-${S}`, `2-${S}@example.test`,
       tenant3, `m10207-3-${S}`, `3-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Super','Admin','superadmin',true)`,
      [superadminId, `m10207-super-${S}@example.test`]);
    for (const t of [tenant1, tenant2, tenant3]) {
      await pool.query(
        `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
         VALUES ($1,$2,NOW(),'sshd','error','auth',$3)`,
        [randomUUID(), t, `${MARKER} hit`]);
    }
    // Superadmin viewing the cross-tenant aggregate: the exact condition
    // aiAvailabilityTenantHint and the sweep's req.tenantId-null fallback
    // both require (isSuperAdmin, viewingAllTenants).
    SESSION = { nativeUserId: superadminId, loginAt: Date.now() };

    async function sweep(tenantIds: string[]) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-selected-tenant": "all" },
        body: JSON.stringify({ query: `logs ${MARKER}`, tenantIds }),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n=== the response's tenant order matches the REQUESTED order, in three different permutations ===");
    const permutations: string[][] = [
      [tenant1, tenant2, tenant3],
      [tenant2, tenant3, tenant1],
      [tenant3, tenant1, tenant2],
    ];
    for (const order of permutations) {
      const { status, body } = await sweep(order);
      ok(status === 200, `the sweep succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      const got = (body.tenantCounts ?? []).map((t: any) => t.tenantId);
      ok(JSON.stringify(got) === JSON.stringify(order),
        `requested [${order.map((t) => t.slice(0, 8)).join(",")}] → tenantCounts in the SAME order (got [${got.map((t: string) => t?.slice?.(0, 8)).join(",")}])`);
      ok(got[0] === order[0],
        `…specifically, tenantCounts[0] is the FIRST requested tenant — the same one aiAvailabilityTenantHint() would name (Array.from(selectedTenants)[0]) and the AI-translation fallback resolves against`);
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    for (const t of [tenant1, tenant2, tenant3]) {
      const residue = await tenantResidue(pool as any, t);
      ok(residue.total === 0, `no residue for ${t}  [${JSON.stringify(residue.byTable)}]`);
    }
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end();
  }

  console.log("\n=== source pins: the fix and the client rule it matches ===");
  {
    const routes = readFileSync(new URL("../server/routes.ts", import.meta.url), "utf8");
    ok(/validTenants\.sort\(\(a: \{ id: string \}, b: \{ id: string \}\) => ids\.indexOf\(a\.id\) - ids\.indexOf\(b\.id\)\);/.test(routes),
      "server/routes.ts re-sorts validTenants to match the client's own tenantIds order before anything reads validTenants[0]");

    const scope = readFileSync(new URL("../client/src/lib/aiSearchTenantScope.ts", import.meta.url), "utf8");
    ok(/const first = Array\.from\(opts\.selectedTenants\)\[0\];/.test(scope),
      "aiAvailabilityTenantHint still names the first tenant by the same rule this fix now honors server-side");
  }

  console.log(`\n=== m-102-07-sweep-ai-tenant-order-match: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
