/** ExSIEM — release regression test. */
/**
 * The resident tier count is one pass over the log table, and is kept.
 *
 * GET /api/storage/tier-stats and GET /api/storage/tiers each counted the
 * tenant's whole resident share of security_logs on every page load — tier-stats
 * in two statements — with no cache: 2.3 s over 700,000 events, growing with the
 * table. server/lib/residentTierCounts.ts counts both tiers in one statement and
 * keeps the answer until the tiering cycle moves rows.
 *
 *   DATABASE_URL=… npx tsx tests/the-tier-count-is-one-pass-and-kept.test.ts
 */
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

process.env.NODE_ENV ??= "test";
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const src = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

const { residentTierCounts, forgetResidentTierCounts, RESIDENT_COUNT_TTL_MS } = await import("../server/lib/residentTierCounts");

console.log("\n1. Kept, shared, and dropped when it should be (no database)");
{
  let calls = 0;
  const count = async () => { calls++; await new Promise((r) => setTimeout(r, 30)); return { hot: { count: calls, oldest: null }, warm: { count: 0, oldest: null }, countedAt: new Date() }; };
  forgetResidentTierCounts();
  const a = await residentTierCounts("t1", { count, now: 1_000 });
  const b = await residentTierCounts("t1", { count, now: 1_000 + RESIDENT_COUNT_TTL_MS - 1 });
  ok(calls === 1 && a === b, "a second request inside the keep time reuses the count");
  await residentTierCounts("t1", { count, now: 1_000 + RESIDENT_COUNT_TTL_MS + 1 });
  ok(calls === 2, "past the keep time it counts again");
  forgetResidentTierCounts();
  calls = 0;
  const [x, y, z] = await Promise.all([residentTierCounts("t2", { count }), residentTierCounts("t2", { count }), residentTierCounts("t2", { count })]);
  ok(calls === 1 && x === y && y === z, `three requests arriving together start one scan, not three  [${calls}]`);
  await residentTierCounts("t3", { count });
  ok(calls === 2, "another tenant is its own count");
  await residentTierCounts("t2", { count, maxAgeMs: 0 });
  ok(calls === 3, "maxAgeMs 0 counts now — what the tiering engine and its tests ask for");
  forgetResidentTierCounts("t2");
  await residentTierCounts("t2", { count }); await residentTierCounts("t3", { count });
  ok(calls === 4, "forgetting one tenant recounts that tenant only");
  const failing = async () => { throw new Error("db down"); };
  forgetResidentTierCounts();
  const threw = await residentTierCounts("t4", { count: failing }).then(() => false, () => true);
  const after = await residentTierCounts("t4", { count });
  ok(threw && after.hot.count > 0, "a failed count is not kept, and does not block the next one");
}

console.log("\n2. Where it is used");
{
  const lib = src("server/lib/residentTierCounts.ts");
  ok((lib.match(/FROM security_logs/g) ?? []).length === 1 && /count\(\*\) FILTER \(WHERE storage_tier = 'warm'\)/.test(lib) && /count\(\*\) FILTER \(WHERE storage_tier = 'hot' OR storage_tier IS NULL\)/.test(lib), "one statement counts both tiers, NULL as hot");
  const engine = src("server/storageTieringEngine.ts");
  const fn = engine.slice(engine.indexOf("export async function getStorageTierStats"), engine.indexOf("// ── Periodic Runner"));
  ok(/residentTierCounts\(tenantId, \{ maxAgeMs: opts\.maxAgeMs \?\? 0 \}\)/.test(fn) && !/from\(securityLogs\)/.test(fn), "getStorageTierStats asks it, and scans security_logs nowhere else");
  ok(/forgetResidentTierCounts\(tenant\.id\); \/\/ the kept count is now wrong/.test(engine), "a tiering cycle that moved rows drops the kept count");
  ok(/getStorageTierStats\(tenantId, \{ maxAgeMs: RESIDENT_COUNT_TTL_MS \}\)/.test(src("server/routes/featureRoutes.ts")), "GET /api/storage/tier-stats reuses a kept count");
  const tiers = src("server/routes/missingRoutes.ts");
  const route = tiers.slice(tiers.indexOf('router.get("/storage/tiers"'), tiers.indexOf("GET /storage/tiers failed"));
  ok(/const resident = await residentTierCounts\(tenantId\);/.test(route) && !/FROM security_logs/.test(route), "GET /api/storage/tiers shares it, and no longer counts the table itself");
}

if (!requireLiveDb("the tier count exercise")) {
  console.log(`\nthe-tier-count-is-one-pass-and-kept: ${passed} passed, ${failed} failed (database half skipped)`);
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const T = `tiercount-${randomUUID().slice(0, 8)}`;
try {
  console.log("\n3. The count is the database's");
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [T, "tier count gate", `${T}@example.test`]);
  const now = Date.now();
  const put = async (i: number, tier: string | null, ageMin: number) => pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, storage_tier) VALUES ($1,$2,$3,'tc','info','test',$4,$5)`,
    [`${T}-${i}`, T, new Date(now - ageMin * 60_000).toISOString(), `m${i}`, tier]);
  for (let i = 0; i < 7; i++) await put(i, "hot", i + 1);
  for (let i = 7; i < 10; i++) await put(i, null, i + 1);          // NULL is hot
  for (let i = 10; i < 22; i++) await put(i, "warm", 10_000 + i);
  await pool.query(`UPDATE security_logs SET storage_tier = NULL WHERE tenant_id = $1 AND id = ANY($2)`, [T, [7, 8, 9].map((i) => `${T}-${i}`)]);
  forgetResidentTierCounts();
  const c = await residentTierCounts(T, { maxAgeMs: 0 });
  ok(c.hot.count === 10 && c.warm.count === 12, `10 hot (3 of them NULL-tier) and 12 warm  [${c.hot.count} / ${c.warm.count}]`);
  ok(c.hot.oldest && Math.abs(c.hot.oldest.getTime() - (now - 10 * 60_000)) < 2_000 && c.warm.oldest && Math.abs(c.warm.oldest.getTime() - (now - 10_021 * 60_000)) < 2_000, "each tier's oldest event is its own");
  const { getStorageTierStats } = await import("../server/storageTieringEngine");
  await put(22, "hot", 1);
  const fresh = await getStorageTierStats(T);
  ok(fresh.hot.count === 11 && fresh.warm.count === 12 && fresh.residentCountedAt instanceof Date, `getStorageTierStats counts now by default — the new event is in  [${fresh.hot.count}]`);
  await put(23, "hot", 1);
  const keptRead = await getStorageTierStats(T, { maxAgeMs: RESIDENT_COUNT_TTL_MS });
  ok(keptRead.hot.count === 11, `a screen's read reuses the kept count  [${keptRead.hot.count}]`);
  forgetResidentTierCounts(T);
  ok((await getStorageTierStats(T, { maxAgeMs: RESIDENT_COUNT_TTL_MS })).hot.count === 12, "and sees the new event once the kept count is dropped");
  ok((await residentTierCounts(`${T}-nobody`, { maxAgeMs: 0 })).hot.count === 0, "a tenant with no events counts zero");
} finally {
  await purgeTenant(pool as any, T).catch(() => undefined);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [T]).catch(() => undefined);
  await pool.end();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-tier-count-is-one-pass-and-kept: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
