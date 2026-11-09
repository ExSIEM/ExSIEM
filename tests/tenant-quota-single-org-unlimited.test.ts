/**
 * A single-organisation install is not rate-limited against itself.
 *
 * WHAT THIS PINS. The per-tenant API quota is a fair-share control BETWEEN
 * tenants that share a server. The concurrent-analyst benchmark
 * (BENCHMARKS.md) measured its old default of 1,000 requests/minute as ~40
 * active analysts for ONE SOC — the console's own polling spends 4–6 of
 * those per minute per open tab — while the hardware sat far below its
 * ceiling. So:
 *
 *   - deployment shape single_org, or a lone tenant with no shape chosen →
 *     a tenant whose api_quota_per_minute is NULL is unlimited;
 *   - deployment shape mssp (tenants share the server) → a NULL column still
 *     inherits TENANT_DEFAULT_QUOTA, whose default is now 10,000/min;
 *   - an explicit column value ALWAYS wins, on any shape — an operator can
 *     still cap a single-org install;
 *   - a read error fails CLOSED (quota stays in force).
 *
 * Wholly live against the real middleware and database; the shape cache TTL
 * is set to 0 so each check re-reads the shape it just wrote.
 *
 * Run: DATABASE_URL=… npx tsx tests/tenant-quota-single-org-unlimited.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { stripCommentsUnlessProse } from "./_strip-comments";

if (!requireLiveDb("tenant quota on a single-organisation install")) process.exit(0);

// Read at module init by server/tenantQuotas.ts — must be set BEFORE the import.
process.env.TENANT_DEFAULT_QUOTA = "50";
process.env.TENANT_QUOTA_SHAPE_TTL_MS = "0";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { db } = await import("../server/db");
const { tenantQuotaMiddleware, getTenantQuotaSnapshot } = await import("../server/tenantQuotas");
const { sql } = await import("drizzle-orm");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

function fire(tenantId: string): number {
  let status = 200;
  const req: any = { tenantId };
  const res: any = { setHeader() {}, status(c: number) { status = c; return { json() { return res; } }; } };
  tenantQuotaMiddleware(req, res, () => { status = 200; });
  return status;
}

/** Fire until the middleware's cached limit for the tenant equals `want` (the async DB fetch has landed). */
async function waitForCachedLimit(tenantId: string, want: number, timeoutMs = 8000): Promise<boolean> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    fire(tenantId);
    const snap = getTenantQuotaSnapshot().find((s) => s.tenantId === tenantId);
    if (snap && snap.limit === want) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return false;
}

const rows = (r: any) => (r.rows ?? r) as any[];
async function setShape(shape: string | null): Promise<void> {
  if (shape === null) { await db.execute(sql`DELETE FROM system_settings WHERE key = 'deployment_shape'`); return; }
  await db.execute(sql`INSERT INTO system_settings (key, value, updated_at) VALUES ('deployment_shape', ${shape}, NOW())
                       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`);
}
async function insertTenant(id: string, quota: number | null): Promise<void> {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email, api_quota_per_minute)
                       VALUES (${id}, ${"quota-shape-" + id}, ${id + "@example.test"}, ${quota})`);
}
/** Count 429s over `n` fires. */
function shed(tenantId: string, n: number): number { let c = 0; for (let i = 0; i < n; i++) if (fire(tenantId) === 429) c++; return c; }

const S = crypto.randomBytes(4).toString("hex");
const single = `qshape-single-${S}`, shared = `qshape-shared-${S}`, capped = `qshape-capped-${S}`, lone = `qshape-lone-${S}`;

(async () => {
  await db.execute(sql`CREATE TABLE IF NOT EXISTS system_settings (key VARCHAR(255) PRIMARY KEY, value TEXT, updated_at TIMESTAMP DEFAULT NOW())`);
  const prior = rows(await db.execute(sql`SELECT value FROM system_settings WHERE key = 'deployment_shape'`))[0]?.value ?? null;
  try {
    console.log("\n=== 1. single_org: a NULL quota means unlimited ===");
    await setShape("single_org");
    await insertTenant(single, null);
    ok(await waitForCachedLimit(single, 0), "the cached limit for a NULL-quota tenant resolves to 0 (unlimited) on a single-organisation install");
    ok(shed(single, 3000) === 0, "3,000 requests — 60× the env default of 50 — are ALL admitted");

    console.log("\n=== 2. …but an explicit column value still wins on the same install ===");
    await insertTenant(capped, 5);
    ok(await waitForCachedLimit(capped, 5), "an explicit api_quota_per_minute of 5 is honoured on the single_org install");
    ok(shed(capped, 10) > 0, "…and the 6th+ request in the window is shed (the operator can still cap a single-org install)");

    console.log("\n=== 3. mssp: tenants share the server, so a NULL quota inherits the default ===");
    await setShape("mssp");
    await insertTenant(shared, null);
    ok(await waitForCachedLimit(shared, 50), "the cached limit for a NULL-quota tenant is TENANT_DEFAULT_QUOTA (50 here) when the shape is mssp");
    ok(shed(shared, 60) > 0, "…and it is enforced — a 429 within 60 requests");

    console.log("\n=== 4. no shape chosen: a lone tenant is a single organisation; more than one is not ===");
    await setShape(null);
    const n = Number(rows(await db.execute(sql`SELECT count(*)::int AS n FROM tenants`))[0]?.n ?? 0);
    await insertTenant(lone, null);
    ok(await waitForCachedLimit(lone, n + 1 <= 1 ? 0 : 50),
      `with no shape and ${n + 1} tenants in the database the NULL-quota tenant resolves to ${n + 1 <= 1 ? "unlimited" : "the default"} — the count decides`);

    console.log("\n=== 5. source: the decision is made where the limit is fetched, fails closed, and does not import the routes module ===");
    const src = read("server/tenantQuotas.ts");
    ok(/const DEFAULT_QUOTA = parseInt\(process\.env\.TENANT_DEFAULT_QUOTA \|\| "10000", 10\);/.test(src), "the shared-server default is 10000/min");
    ok(/if \(q === null \|\| q === undefined\) return \(await isSingleOrgDeployment\(\)\) \? 0 : DEFAULT_QUOTA;/.test(src),
      "a NULL column asks the deployment shape; an explicit value never does");
    ok(/if \(shape === "single_org"\) value = true;\s*else if \(shape !== "mssp"\) \{/.test(src) && /value = Number\(\(t\.rows \?\? t\)\[0\]\?\.n \?\? 0\) <= 1;/.test(src),
      "single_org → unlimited; mssp → never; unset → only a lone tenant");
    ok(/\} catch \{\s*value = false;\s*\}/.test(src), "a shape/count read error fails CLOSED — the quota stays in force");
    ok(!/from "\.\/readinessRoutes"/.test(src), "tenantQuotas does not import readinessRoutes (which imports security.ts, which imports this module)");
  } finally {
    await setShape(prior).catch(() => {});
    await db.execute(sql`DELETE FROM tenants WHERE id IN (${single}, ${shared}, ${capped}, ${lone})`).catch(() => {});
  }
  const left = Number(rows(await db.execute(sql`SELECT count(*)::int AS n FROM tenants WHERE id IN (${single}, ${shared}, ${capped}, ${lone})`))[0]?.n ?? -1);
  ok(left === 0, "the scratch tenants are gone and the deployment shape is back to what it was");

  console.log(`\n=== tenant-quota-single-org-unlimited: ${passed} passed, ${failed} failed ===`);
  process.exit(failed > 0 ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
