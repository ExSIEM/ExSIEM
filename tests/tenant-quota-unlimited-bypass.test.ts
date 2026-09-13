/**
 * Tenant API quota — the "0 = unlimited (trusted internal)" bypass, and the
 * enforcement boundary, exercised against the REAL tenantQuotaMiddleware + live PG.
 *
 * tenantQuotas.ts documents two operator-facing semantics on tenants.api_quota_per_minute:
 *   - a positive N  → the tenant is shed with a 429 on the (N+1)-th request in a window,
 *   - 0             → "trusted internal" → the quota is BYPASSED (never 429),
 *   - NULL          → inherit TENANT_DEFAULT_QUOTA (not tested here — covered elsewhere).
 *
 * The sibling tenant-quota-bucket-cap.test.ts pins the default-quota boundary and the
 * map bound, but NOTHING exercises the `bucket.limit === 0` unlimited bypass end-to-end.
 * A planted regression that dropped the bypass, or wrote it as `<= 0` while the limit is
 * left at the default before the async DB fetch lands, or flipped the boundary operator,
 * would silently 429-throttle a tenant an operator explicitly marked unlimited (a feature
 * gate BLOCKING a capability it must allow) — with no test to catch it.
 *
 * This drives the real middleware. Because the per-tenant limit is fetched from the DB
 * lazily (fire-and-forget, off the hot path), we prime the bucket and poll the exported
 * snapshot until the cached limit reflects the DB value, then assert the behavior.
 *
 * Live-PG: DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem
 * Usage:   DATABASE_URL=... SESSION_SECRET=<high-entropy> npx tsx tests/tenant-quota-unlimited-bypass.test.ts
 */
import crypto from "crypto";

// Real, high-entropy secret before any server module loads (literal "test" rejected).
process.env.SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET !== "test"
    ? process.env.SESSION_SECRET
    : crypto.randomBytes(32).toString("hex");
import { requireLiveDb } from "./_require-live-db";
// Wholly live: there is no source-pin half to run without a database. A
// placeholder URL here only turned "no database" into ECONNREFUSED; the
// contract is requireLiveDb — CI without one FAILS, a laptop is told it is a
// partial run, and this file exits before importing anything that connects.
if (!requireLiveDb("tenant quota enforcement")) process.exit(0);
// NOTE on import order: the DATABASE_URL placeholder above only helps if it is
// assigned BEFORE server/db.ts constructs. A static `import` is hoisted above
// every statement in the file, so the assignment ran too late and this test
// died on its own import graph with "DATABASE_URL must be set" — it was never
// runnable as written and never wired into CI. Dynamic imports run in order.
const { db } = await import("../server/db");
const { tenantQuotaMiddleware, getTenantQuotaSnapshot } = await import("../server/tenantQuotas");

process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
// Small default so the positive-limit boundary case is fast, and short lazy-refresh
// so the DB-backed limit lands quickly.
process.env.TENANT_DEFAULT_QUOTA = "50";


import { sql } from "drizzle-orm";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Minimal express req/res/next doubles: capture the status code (429 on quota hit).
function fire(tenantId: string): number {
  let status = 200;
  const req: any = { tenantId };
  const res: any = {
    setHeader() {},
    status(c: number) { status = c; return { json() { return res; } }; },
  };
  tenantQuotaMiddleware(req, res, () => { status = 200; });
  return status;
}

// Fire until the middleware's cached limit for `tenantId` equals `want`, or time out.
// The first fire creates the bucket and kicks off the async DB fetch; subsequent fires
// let the resolved value take effect. Returns true once the cached limit matches.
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

async function insertTenant(id: string, quota: number | null): Promise<void> {
  await db.execute(sql`
    INSERT INTO tenants (id, name, contact_email, api_quota_per_minute)
    VALUES (${id}, ${"quota-test-" + id}, ${id + "@example.test"}, ${quota})
    ON CONFLICT (id) DO UPDATE SET api_quota_per_minute = ${quota}
  `);
}

(async () => {
  const idUnlimited = `qtest-unlimited-${crypto.randomBytes(4).toString("hex")}`;
  const idLimited = `qtest-limited-${crypto.randomBytes(4).toString("hex")}`;
  try {
    // ── 1. A trusted tenant (quota = 0) is NEVER rate-limited ───────────────────
    console.log("\n=== quota = 0 → trusted internal → bypass (never 429) ===");
    await insertTenant(idUnlimited, 0);
    const landed0 = await waitForCachedLimit(idUnlimited, 0);
    ok(landed0, "the DB-configured quota of 0 propagates into the middleware's cached limit");

    // Far past ANY finite default; a bypass must let every one of these through.
    let any429 = false;
    for (let i = 0; i < 5000; i++) {
      if (fire(idUnlimited) === 429) { any429 = true; break; }
    }
    ok(!any429, "5000 requests from a quota-0 tenant are ALL allowed (unlimited bypass holds)");

    // ── 2. A positive quota still enforces its boundary ─────────────────────────
    console.log("\n=== quota = N → shed on the (N+1)-th request in the window ===");
    const N = 5;
    await insertTenant(idLimited, N);
    const landedN = await waitForCachedLimit(idLimited, N);
    ok(landedN, `the DB-configured quota of ${N} propagates into the cached limit`);

    // The bucket already has some count from waitForCachedLimit polling, so measure
    // relative to the current snapshot rather than from a clean window.
    const before = getTenantQuotaSnapshot().find((s) => s.tenantId === idLimited)!;
    // Requests remaining until the boundary: allowed while count <= limit.
    let saw429 = false, allowedAfter = 0;
    for (let i = 0; i < N + 5; i++) {
      const s = fire(idLimited);
      if (s === 429) { saw429 = true; break; }
      allowedAfter++;
    }
    ok(saw429, `a positive quota is still enforced — a 429 appears within ${N + 5} further requests`);
    ok(before.count <= N + allowedAfter, "the boundary is consistent with the configured limit (not bypassed)");

    // ── 3. The two tenants are isolated (limited tenant's 429 didn't affect the other) ─
    console.log("\n=== per-tenant isolation ===");
    ok(fire(idUnlimited) !== 429, "the quota-0 tenant is unaffected by the limited tenant hitting its cap");
  } finally {
    await db.execute(sql`DELETE FROM tenants WHERE id IN (${idUnlimited}, ${idLimited})`).catch(() => {});
  }

  console.log(`\n=== tenant-quota-unlimited-bypass: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("A trusted (quota-0) tenant is never throttled; a positive quota is still enforced; both are per-tenant.");
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
