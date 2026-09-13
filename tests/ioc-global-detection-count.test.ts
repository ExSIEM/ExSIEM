/**
 * B41 P2-01 — a GLOBAL IOC's detection telemetry must move when it matches.
 *
 * The IOC cache serves tenant-scoped indicators AND global indicators
 * (ioc_entries rows with tenant_id IS NULL, cached with tenantId ""). The
 * counter bump after a match ran `WHERE tenant_id = ${eventTenant}` — a
 * predicate a NULL-tenant row can never satisfy — so a global indicator fired
 * alerts forever while the IOC UI showed detection_count 0 and a stale
 * last_seen. The fix scopes the UPDATE by the MATCHED row's own scope
 * (tenant_id IS NULL for a global hit, the row's tenant otherwise), which also
 * keeps a tenant IOC and a global IOC sharing one value on separate honest
 * counters.
 *
 * Drives the REAL cache builder, matcher, and fireIocAlert bookkeeping
 * against the real tables — same harness as ioc-dst-detection-count.
 *
 * Requires DATABASE_URL. Run: DATABASE_URL=... npx tsx tests/ioc-global-detection-count.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { __setIocCacheForTests, matchIpIocs, fireIocAlert } from "../server/realtimePipeline";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

const T = "ioc-globalcount-tenant";
const GLOBAL_IP = "203.0.113.201";  // global indicator (tenant_id IS NULL)
const TENANT_IP = "198.51.100.202"; // tenant-scoped indicator
const SHARED_IP = "192.0.2.203";    // value present as BOTH a global and a tenant row

async function counts(value: string): Promise<{ global: number; tenant: number }> {
  const g: any = await db.execute(sql`SELECT detection_count n FROM ioc_entries WHERE tenant_id IS NULL AND value = ${value}`);
  const t: any = await db.execute(sql`SELECT detection_count n FROM ioc_entries WHERE tenant_id = ${T} AND value = ${value}`);
  return { global: Number((g.rows ?? g)[0]?.n ?? -1), tenant: Number((t.rows ?? t)[0]?.n ?? -1) };
}
async function globalLastSeen(value: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT last_seen ts FROM ioc_entries WHERE tenant_id IS NULL AND value = ${value}`);
  const v = (r.rows ?? r)[0]?.ts; return v ? new Date(v).getTime() : 0;
}
const cleanup = async () => {
  await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id IS NULL AND description = 'b41-p2-01 regression'`);
};

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await cleanup();
  const staleSeen = new Date(Date.now() - 3600_000);
  // Global rows: tenant_id IS NULL. Tenant rows: tenant T.
  for (const [tenant, v] of [[null, GLOBAL_IP], [T, TENANT_IP], [null, SHARED_IP], [T, SHARED_IP]] as const) {
    await db.execute(sql`INSERT INTO ioc_entries (tenant_id, source, type, value, threat_level, description, is_active, detection_count, last_seen)
      VALUES (${tenant}, 'test', 'IP', ${v}, 'high', 'b41-p2-01 regression', true, 0, ${staleSeen})`);
  }

  // Cache exactly as the refresh loop would: global rows carry tenantId "".
  __setIocCacheForTests([
    { tenantId: "", type: "IP", value: GLOBAL_IP, threatLevel: "high", description: "global ioc" },
    { tenantId: T,  type: "IP", value: TENANT_IP, threatLevel: "high", description: "tenant ioc" },
    { tenantId: "", type: "IP", value: SHARED_IP, threatLevel: "high", description: "shared value, global row" },
  ]);

  console.log("── a GLOBAL indicator's hit moves its telemetry ──");
  {
    const log: any = { tenantId: T, sourceIp: GLOBAL_IP, destinationIp: "10.0.0.5", source: "test", message: "global hit", timestamp: new Date() };
    const hits = matchIpIocs(T, GLOBAL_IP, "10.0.0.5");
    ok(hits.length === 1, `a tenant's event matches the global indicator (got ${hits.length} hits)`);
    for (const hit of hits) fireIocAlert(log, T, hit.hitValue, "IP", hit.ioc);
    let c = { global: 0, tenant: 0 };
    for (let i = 0; i < 60 && c.global < 1; i++) { await sleep(50); c = await counts(GLOBAL_IP); }
    ok(c.global === 1, `the GLOBAL row's detection_count bumped to 1 — the frozen-telemetry defect (got ${c.global})`);
    ok(await globalLastSeen(GLOBAL_IP) > staleSeen.getTime(), "…and its last_seen advanced");
  }

  console.log("── a tenant indicator still counts on its own row ──");
  {
    const log: any = { tenantId: T, sourceIp: TENANT_IP, destinationIp: "10.0.0.6", source: "test", message: "tenant hit", timestamp: new Date() };
    for (const hit of matchIpIocs(T, TENANT_IP, "10.0.0.6")) fireIocAlert(log, T, hit.hitValue, "IP", hit.ioc);
    let c = { global: -1, tenant: 0 };
    for (let i = 0; i < 60 && c.tenant < 1; i++) { await sleep(50); c = await counts(TENANT_IP); }
    ok(c.tenant === 1, `the tenant row's detection_count bumped to 1 (got ${c.tenant})`);
  }

  console.log("── exact scope: a shared value bumps ONLY the matched row ──");
  {
    // The cache holds the GLOBAL row for SHARED_IP, so the hit is global — the
    // tenant row with the same value must stay untouched.
    const log: any = { tenantId: T, sourceIp: SHARED_IP, destinationIp: "10.0.0.7", source: "test", message: "shared hit", timestamp: new Date() };
    for (const hit of matchIpIocs(T, SHARED_IP, "10.0.0.7")) fireIocAlert(log, T, hit.hitValue, "IP", hit.ioc);
    let c = { global: 0, tenant: 0 };
    for (let i = 0; i < 60 && c.global < 1; i++) { await sleep(50); c = await counts(SHARED_IP); }
    await sleep(300); // grace: an OR-scoped bump would land on the tenant row here
    c = await counts(SHARED_IP);
    ok(c.global === 1, `the matched (global) row counted once (got ${c.global})`);
    ok(c.tenant === 0, `the same-value TENANT row did NOT count — exact matched scope, no OR double-bump (got ${c.tenant})`);
  }

  await cleanup();
}

main().then(async () => {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Global IOC detection count: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("✅ Global and tenant indicators each keep honest detection telemetry!");
  process.exit(0);
}).catch((e) => { console.error("crash:", e); process.exit(2); });
