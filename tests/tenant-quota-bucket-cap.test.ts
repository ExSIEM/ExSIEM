/**
 * Per-tenant quota bucket map must be bounded (memory-leak regression).
 *
 * tenantQuotaMiddleware keeps a module-scope `_buckets` Map keyed by tenantId and runs
 * on every authenticated non-superadmin request. The old code only ever `.set()` a new
 * bucket and never evicted, so every distinct tenantId that ever issued a request left a
 * PERMANENT entry — including deleted tenants — leaking memory in the long-lived worker
 * until OOM on a high-churn (self-service signup/delete) multi-tenant deployment.
 *
 * Fix: cap the map (MAX_BUCKETS, env-overridable) and, on overflow, evict fully-idle
 * windows then hard-reset — mirroring the sibling apiKeyService.keyRateBuckets limiter.
 *
 * Sets a tiny cap and drives the real middleware with many distinct tenants to prove the
 * map stays bounded, plus confirms the quota is still enforced and a source-invariant.
 *
 * Usage: npx tsx tests/tenant-quota-bucket-cap.test.ts   (no DB — the lazy limit fetch
 * fails closed to the default quota under a dummy DATABASE_URL)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";
process.env.TENANT_DEFAULT_QUOTA = "1000";
process.env.TENANT_QUOTA_MAX_BUCKETS = "100"; // tiny cap so the test is fast

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const mod: any = await import("../server/tenantQuotas");
const { tenantQuotaMiddleware, getTenantQuotaSnapshot } = mod;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Minimal Express req/res/next doubles. res captures the status code (429 on quota hit).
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

// ── 1. The map stays bounded no matter how many distinct tenants appear ─────────
console.log("Bucket map bound (cap = 100):");
for (let i = 0; i < 1000; i++) fire("tenant-" + i);
const size = getTenantQuotaSnapshot().length;
ok(size <= 100, `after 1000 distinct tenants, the bucket map holds ≤ 100 entries (got ${size})`);
ok(size > 0, "the map still tracks recent tenants (not emptied to zero)");

// ── 2. The quota is still enforced (the cap didn't break rate limiting) ─────────
console.log("\nQuota still enforced:");
// Fresh single tenant; default quota 1000 → the 1001st request in the window is shed.
let sawOk = false, saw429 = false;
for (let i = 0; i < 1001; i++) {
  const s = fire("steady-tenant");
  if (i === 0) sawOk = s === 200;
  if (i === 1000) saw429 = s === 429;
}
ok(sawOk, "first request under the limit → allowed (200/next)");
ok(saw429, "the 1001st request in the window → 429 (quota still enforced)");

// ── 3. Source-invariant: the cap + eviction exist and gate new-bucket insertion ─
console.log("\nSource-invariant:");
const src = readFileSync(join(ROOT, "server", "tenantQuotas.ts"), "utf8");
ok(/const MAX_BUCKETS =/.test(src) && /function evictIfFull\(/.test(src),
  "tenantQuotas defines MAX_BUCKETS and evictIfFull");
ok(/if \(!bucket\) \{\s*evictIfFull\(now\);/.test(src),
  "evictIfFull runs before a new tenant bucket is inserted");
ok(/if \(_buckets\.size >= MAX_BUCKETS\) _buckets\.clear\(\)/.test(src),
  "overflow hard-resets the map when idle eviction isn't enough (matches keyRateBuckets)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
