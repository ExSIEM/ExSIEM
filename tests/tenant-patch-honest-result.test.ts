/**
 * PATCH /api/tenants/:id must never report an edit it did not make.
 *
 * WHY THIS GATE EXISTS. The handler ended with
 *
 *     res.json(tenant ?? { id, updated: true });
 *
 * and `storage.updateTenant` is `UPDATE tenants SET … WHERE id = $1 RETURNING *`
 * destructured to its first row — so it returns `undefined` when it matched
 * NOTHING, without throwing. The `??` turned "matched nothing" into a 200 that
 * says `updated: true`. Measured against the real registered route, before the
 * fix:
 *
 *   PATCH /api/tenants/<uuid that does not exist>   -> 200 {"id":"800e…","updated":true}
 *   PATCH /api/tenants/current  (X-Selected-Tenant: all)
 *                                                  -> 200 {"id":null,"updated":true}
 *
 * The second case is the one an operator actually hits: `current` resolves from
 * req.tenantId, and enforceTenantIsolation sets that to NULL for a superadmin in
 * the aggregate "all tenants" view. Every write in the handler is keyed on that
 * id, so the whole request went to `WHERE id = NULL` — nothing updated, 200
 * returned, and the console showed the old values back on the next load with no
 * error to explain why the change "didn't stick".
 *
 * The retentionDays branch was worse than a no-op: its lookup
 * (`WHERE tenant_id = NULL`, never true) missed, so it took the INSERT fallback
 * and wrote a *new* retention_policies row with tenant_id NULL — one more on
 * every call. Measured: orphan rows 1 -> 2 for a single request. (Those rows do
 * not govern anyone: both engines fall back on `is_default = true` and these
 * default to false. It is litter in a security-relevant table, not a retention
 * hazard, and this gate says so rather than overstating it.)
 *
 * So there are three claims to keep true, and they are checked against the route
 * as Express actually registered it — not against the source text:
 *
 *   1. A tenant that does not exist gets 404, and no write happens for it.
 *   2. `current` with no single tenant in scope gets 400, not a no-op 200.
 *   3. `current` WITH a tenant in scope still resolves to that tenant and really
 *      writes. This is what makes deleting the unreachable literal
 *      `PATCH /api/tenants/current` rewriter safe: the alias is served by the
 *      :id handler, and #3 is the proof it is served correctly.
 *
 * Usage: npx tsx tests/tenant-patch-honest-result.test.ts   (needs DATABASE_URL)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });

/** The session the next request will be made under. Swapped between callers. */
let SESSION: Record<string, any> | null = null;

const SUFFIX = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const adminA = randomUUID();
const superUser = randomUUID();
const ghostTenant = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  // Stand in for express-session, which server/index.ts installs ahead of
  // registerRoutes. isAuthenticated reads session.nativeUserId and loads the
  // real user row, so the rest of the auth + RBAC + tenant-isolation chain runs
  // exactly as it does in production.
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
    await pool.query(
      `INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `gate-A-${SUFFIX}`, `a-${SUFFIX}@example.test`,
       tenantB, `gate-B-${SUFFIX}`, `b-${SUFFIX}@example.test`],
    );
    await pool.query(
      `INSERT INTO users (id, email, tenant_id, role) VALUES ($1,$2,$3,'admin'), ($4,$5,$3,'superadmin')`,
      [adminA, `admin-${SUFFIX}@example.test`, tenantA, superUser, `super-${SUFFIX}@example.test`],
    );

    const as = (userId: string) => { SESSION = { nativeUserId: userId, loginAt: Date.now() }; };
    async function patch(path: string, body: unknown, headers: Record<string, string> = {}) {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, {
        method: "PATCH",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify(body),
      });
      let parsed: any;
      const text = await res.text();
      try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }
    const nameOf = async (id: string) =>
      (await pool.query(`SELECT name FROM tenants WHERE id = $1`, [id])).rows[0]?.name ?? null;
    const orphanPolicies = async () =>
      (await pool.query(`SELECT count(*)::int AS c FROM retention_policies WHERE tenant_id IS NULL`)).rows[0].c as number;
    const policyDaysFor = async (id: string) =>
      (await pool.query(
        `SELECT log_retention_days FROM retention_policies WHERE tenant_id = $1
           ORDER BY created_at DESC NULLS LAST, id DESC LIMIT 1`, [id])).rows[0]?.log_retention_days ?? null;

    // ── 1. A tenant that does not exist ─────────────────────────────────────
    console.log("\n── A tenant that is not there ──");
    as(superUser);
    {
      const r = await patch(`/api/tenants/${ghostTenant}`, { name: "renamed nothing" });
      ok(r.status === 404, `PATCH of a nonexistent tenant is 404, not a 200 that claims success (got ${r.status} ${JSON.stringify(r.body)})`);
      ok(r.body?.updated !== true, "the response does not say updated:true for a tenant that does not exist");
      const created = await pool.query(`SELECT 1 FROM tenants WHERE id = $1`, [ghostTenant]);
      ok(created.rowCount === 0, "a PATCH of an unknown id does not conjure the tenant into existence");
    }
    {
      // The retentionDays branch runs BEFORE the tenant update, so a 404 has to
      // be decided ahead of it or the handler writes a policy for a tenant that
      // isn't there — a foreign-key-shaped lie the column happens to allow.
      const r = await patch(`/api/tenants/${ghostTenant}`, { retentionDays: 45 });
      ok(r.status === 404, `retentionDays for a nonexistent tenant is refused too (got ${r.status})`);
      ok((await policyDaysFor(ghostTenant)) === null,
        "no retention policy is written for a tenant that does not exist");
    }

    // ── 2. `current` with nothing in scope ──────────────────────────────────
    console.log("\n── `current` with no single tenant in scope ──");
    {
      const before = await orphanPolicies();
      const r = await patch(`/api/tenants/current`, { name: "no-op rename" }, { "x-selected-tenant": "all" });
      ok(r.status === 400, `a superadmin in the all-tenants view is told 400, not handed a silent no-op 200 (got ${r.status} ${JSON.stringify(r.body)})`);
      ok(r.body?.updated !== true, "the all-tenants no-op does not report updated:true");
      ok(r.body?.id !== null || r.status !== 200, "the response is never a 200 carrying a null tenant id");

      const r2 = await patch(`/api/tenants/current`, { retentionDays: 30 }, { "x-selected-tenant": "all" });
      ok(r2.status === 400, `retentionDays in the all-tenants view is refused (got ${r2.status})`);
      ok((await orphanPolicies()) === before,
        "no orphan retention_policies row (tenant_id NULL) is created — the INSERT fallback is never reached with a null tenant");
    }

    // ── 3. `current` with a tenant in scope still works ─────────────────────
    // Deleting the unreachable literal PATCH /api/tenants/current route is only
    // safe because the :id handler resolves the alias itself. This is that proof.
    console.log("\n── `current` still resolves and still writes ──");
    as(adminA);
    {
      const want = `gate-A-renamed-${SUFFIX}`;
      const r = await patch(`/api/tenants/current`, { name: want });
      ok(r.status === 200, `an admin PATCHing /api/tenants/current succeeds (got ${r.status} ${JSON.stringify(r.body)})`);
      ok((await nameOf(tenantA)) === want,
        "the alias wrote to the CALLER'S OWN tenant row in the database, not merely returned 200");
      ok((await nameOf(tenantB)) === `gate-B-${SUFFIX}`,
        "the alias did not touch any other tenant");
    }
    {
      const want = `gate-A-explicit-${SUFFIX}`;
      const r = await patch(`/api/tenants/${tenantA}`, { name: want });
      ok(r.status === 200 && (await nameOf(tenantA)) === want,
        "the explicit-id form of the same edit behaves identically to `current`");
    }
    {
      const r = await patch(`/api/tenants/${tenantB}`, { name: "cross-tenant rename" });
      ok(r.status === 403, `an admin may not edit another tenant (got ${r.status})`);
      ok((await nameOf(tenantB)) === `gate-B-${SUFFIX}`,
        "the refused cross-tenant edit changed nothing");
    }

    // ── 4. The success path is still a real success ─────────────────────────
    console.log("\n── a real edit is still reported as one ──");
    as(superUser);
    {
      const r = await patch(`/api/tenants/${tenantA}`, { retentionDays: 45 });
      ok(r.status === 200, `retentionDays alone still returns 200 (got ${r.status} ${JSON.stringify(r.body)})`);
      ok((await policyDaysFor(tenantA)) === 45,
        "…and the retention policy really carries the new window — the 200 is earned");
    }

    // ── 5. No dead literal route may be re-added below the :id route ────────
    // Read from the recorded route table (ground truth from a real
    // registerRoutes walk), not from the source text.
    console.log("\n── registration order ──");
    {
      const lines: string[] =
        JSON.parse(readFileSync(join(ROOT, "tests/fixtures/route-inventory.json"), "utf8")).lines;
      // Each line is "<ordinal> <METHOD> <path> [<middleware chain>]".
      const idx = (m: string, p: string) =>
        lines.findIndex((l) => l.slice(5).startsWith(`${m} ${p} [`));
      const literal = idx("PATCH", "/api/tenants/current");
      const param = idx("PATCH", "/api/tenants/:id");
      ok(param >= 0, "PATCH /api/tenants/:id is registered");
      ok(literal === -1 || literal < param,
        "PATCH /api/tenants/current is either absent (the :id handler serves it) or registered BEFORE :id — a literal below :id is unreachable, which is exactly the rewriter this fix removed");
    }
  } finally {
    await pool.query(`DELETE FROM users WHERE id = ANY($1::text[])`, [[adminA, superUser]]).catch(() => {});
    await pool.query(`DELETE FROM retention_policies WHERE tenant_id = ANY($1::text[])`, [[tenantA, tenantB, ghostTenant]]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id = ANY($1::text[])`, [[tenantA, tenantB, ghostTenant]]).catch(() => {});
    server.close();
    await pool.end().catch(() => {});
  }
}

await main();

console.log(`\n${"═".repeat(62)}`);
console.log(`  Tenant PATCH honesty: ${passed} passed, ${failed} failed`);
console.log(`${"═".repeat(62)}`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
console.log(failed
  ? "\n❌ PATCH /api/tenants can report an edit it did not make."
  : "\n✅ Every 200 from PATCH /api/tenants corresponds to a row that actually changed.");
process.exit(failed ? 1 : 0);
