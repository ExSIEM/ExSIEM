/**
 * End-to-end storage-tiering LIFECYCLE conservation regression (live Postgres).
 *
 * Drives the REAL tiering engine (runTieringCycle / getStorageTierStats /
 * searchColdTier) through hot→warm→cold→frozen→purge and asserts, after EACH
 * transition, that NO row is lost, duplicated, or stranded in a state no reader
 * returns:
 *
 *   (rows before) == (rows still queryable across all tiers) + (rows legitimately purged)
 *
 * Also covers the historically-recurring failure classes:
 *   - storage_tier = NULL is treated as HOT everywhere (moved by hot→warm, counted
 *     as hot by getStorageTierStats).
 *   - the DESTRUCTIVE frozen purge is gated exactly (autoDelete off / legal-hold →
 *     nothing erased) and on maxTimestamp (an object with any still-in-window row
 *     is never purged — no data loss one day early).
 *   - the warm→cold CUTOVER RACE: concurrent ingest into the same time window loses
 *     and double-moves nothing.
 *
 * "Queryable across all tiers" = security_logs rows (hot/warm) UNION the ids inside
 * the cold/frozen object blobs actually decoded by searchColdTier — so a row that
 * has a reference but whose bytes can't be read would NOT count as conserved.
 *
 * Requires DATABASE_URL pointing at a schema'd DB and a writable COLD_STORAGE_PATH.
 * Run:  DATABASE_URL=... COLD_STORAGE_PATH=/tmp/cold npx tsx tests/tiering-lifecycle-conservation.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
if (!process.env.COLD_STORAGE_PATH && !process.env.COLD_EXPORT_DIR) {
  process.env.COLD_STORAGE_PATH = "/tmp/exsiem-tiering-conservation-cold";
}

// FIRST of the imports, as in server/index.ts: the process is pinned to UTC
// before any module reads a clock. This gate drives the engine directly; on a
// host with a local TZ, seedLog's JS-Date timestamps were serialized in that
// zone while the engine's cutoffs run on the UTC database clock, so the
// "30 minutes old" rows read as 4.5 hours old and moved hot→warm.
import "../server/bootTimezone";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { runTieringCycle, getStorageTierStats } from "../server/storageTieringEngine";
import { searchColdTier } from "../server/coldTierQuery";
import { purgeTenantVia } from "./_tenant-cleanup";

const HOUR = 3_600_000, DAY = 24 * HOUR;
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) { passed++; console.log("  ok - " + msg); } else { failed++; fails.push(msg); console.log("  FAIL - " + msg); } }

async function setPolicy(t: string, p: { hot?: number; warm?: number; cold?: number; frozen?: number; auto?: boolean; cm?: string | null }) {
  await db.execute(sql`
    UPDATE retention_policies SET
      hot_retention_hours=${p.hot ?? 1}, warm_retention_days=${p.warm ?? 3650},
      cold_retention_days=${p.cold ?? 3650}, frozen_retention_days=${p.frozen ?? 0},
      auto_delete_enabled=${p.auto ?? false}, compliance_mode=${p.cm ?? null}
    WHERE tenant_id=${t}`);
}
async function objCount(t: string, tier: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT COALESCE(sum(row_count),0)::int n FROM log_object_references WHERE tenant_id=${t} AND storage_tier=${tier}`);
  return Number((r.rows ?? r)[0]?.n ?? 0);
}
async function pgTierCount(t: string, tier: string | "null"): Promise<number> {
  const cond = tier === "null" ? sql`storage_tier IS NULL` : sql`storage_tier=${tier}`;
  const r: any = await db.execute(sql`SELECT count(*)::int n FROM security_logs WHERE tenant_id=${t} AND ${cond}`);
  return Number((r.rows ?? r)[0]?.n ?? 0);
}
// Every id still readable across all tiers: PG rows + ids decoded out of cold/frozen blobs.
async function liveIds(t: string): Promise<Set<string>> {
  const ids = new Set<string>();
  const r: any = await db.execute(sql`SELECT id FROM security_logs WHERE tenant_id=${t}`);
  for (const row of (r.rows ?? r)) ids.add(row.id);
  const res = await searchColdTier({ tenantId: t, limit: 50000, maxFiles: 5000 });
  for (const row of res.rows as any[]) ids.add(row.id);
  return ids;
}
async function seedLog(t: string, id: string, ageMs: number, tier: string | null) {
  const ts = new Date(Date.now() - ageMs);
  await db.execute(sql`
    INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,raw_payload,created_at)
    VALUES (${id},${ts},'unit','info',${"m-" + id},'test',${t},${tier},'{"k":1}'::jsonb,${ts})`);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("WARN  DATABASE_URL not set — skipping (needs a live schema'd DB)."); return; }

  const T = "tiering-conservation-tenant";
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T},'Conserve','c@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${T}`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T}`);
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id=${T}`);
  await db.execute(sql`INSERT INTO retention_policies (tenant_id,name,hot_retention_hours,warm_retention_days,cold_retention_days,frozen_retention_days) VALUES (${T},'p',1,3650,3650,0)`);

  const seed: Array<[string, number, string | null]> = [
    ["A-hot-young", 30 * 60_000, "hot"],   // <1h stays hot
    ["A-null-young", 30 * 60_000, null],   // NULL <1h: must count hot & stay
    ["B-2h", 2 * HOUR, "hot"],
    ["N-null-2h", 2 * HOUR, null],         // NULL >1h: must move hot->warm
    ["C-2d", 2 * DAY, "hot"],
    ["D-20d", 20 * DAY, "hot"],
    ["E-200d", 200 * DAY, "hot"],
  ];
  for (const [id, age, tier] of seed) await seedLog(T, id, age, tier);
  const initial = await liveIds(T);
  ok(initial.size === 7, `seeded 7 distinct rows (got ${initial.size})`);

  // Stage 1: hot -> warm
  await setPolicy(T, { hot: 1, warm: 3650, cold: 3650, frozen: 0 });
  await runTieringCycle();
  ok(await pgTierCount(T, "hot") === 1, "1 explicit-hot young row stays hot");
  ok(await pgTierCount(T, "null") === 1, "NULL young row untouched & still NULL");
  ok(await pgTierCount(T, "warm") === 5, "5 rows moved hot->warm (incl NULL >1h)");
  let stats = await getStorageTierStats(T);
  ok(stats.hot.count === 2, "getStorageTierStats counts NULL-young AS hot (=2)");
  ok(stats.warm.count === 5, "getStorageTierStats warm === 5");
  let ids = await liveIds(T);
  ok(ids.size === 7 && [...initial].every(x => ids.has(x)), "conservation after hot->warm (all 7 queryable)");

  // Stage 2: warm -> cold, isolating E then D into SEPARATE objects (one batch/object per cycle)
  await setPolicy(T, { hot: 1, warm: 100, cold: 3650, frozen: 0 }); await runTieringCycle(); // E only
  await setPolicy(T, { hot: 1, warm: 10, cold: 3650, frozen: 0 }); await runTieringCycle();  // D only
  ok(await pgTierCount(T, "warm") === 3, "3 warm rows remain (<10d: N,B,C)");
  ok(await objCount(T, "cold") === 2, "2 rows exported to cold (D,E)");
  stats = await getStorageTierStats(T);
  ok(stats.cold.count === 2, "getStorageTierStats cold === 2");
  ids = await liveIds(T);
  ok(ids.size === 7 && [...initial].every(x => ids.has(x)), "conservation after warm->cold (cold blobs decode back)");

  // Stage 3: cold -> frozen (E's object only; D's object stays cold)
  await setPolicy(T, { hot: 1, warm: 10, cold: 100, frozen: 3650 });
  await runTieringCycle();
  ok(await objCount(T, "cold") === 1, "1 cold ref remains (D-20d)");
  ok(await objCount(T, "frozen") === 1, "1 ref moved cold->frozen (E-200d)");
  ids = await liveIds(T);
  ok(ids.size === 7 && [...initial].every(x => ids.has(x)), "conservation after cold->frozen (all 7 queryable)");

  // Stage 4a: purge gate CLOSED (autoDelete off) — nothing erased
  await setPolicy(T, { hot: 1, warm: 10, cold: 3650, frozen: 100, auto: false });
  await runTieringCycle();
  ok(await objCount(T, "frozen") === 1, "frozen ref survives with autoDelete OFF (E 200d > 100d)");

  // Stage 4b: legal hold blocks purge even with autoDelete on
  await setPolicy(T, { hot: 1, warm: 10, cold: 3650, frozen: 100, auto: true, cm: "legal_hold" });
  await runTieringCycle();
  ok(await objCount(T, "frozen") === 1, "frozen ref survives under legal_hold");

  // Stage 4c: purge gate OPEN — exactly E erased, D untouched
  await setPolicy(T, { hot: 1, warm: 10, cold: 3650, frozen: 100, auto: true, cm: null });
  await runTieringCycle();
  ok(await objCount(T, "frozen") === 0, "frozen E-200d purged (200d > 100d)");
  ok(await objCount(T, "cold") === 1, "D-20d still in cold, untouched by purge");
  ids = await liveIds(T);
  const purged = new Set([...initial].filter(x => !ids.has(x)));
  ok(purged.size === 1 && purged.has("E-200d"), "exactly E-200d purged (conservation: 6 live + 1 purged = 7)");
  ok(ids.size === 6, "6 ids remain queryable after 1 legit purge");

  // Stage 5: purge boundary exactness — object with a still-in-window newest row is spared
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T}`);
  const mk = async (key: string, minAgeD: number, maxAgeD: number) => {
    await db.execute(sql`
      INSERT INTO log_object_references (tenant_id,object_key,storage_tier,storage_backend,bucket_name,row_count,min_timestamp,max_timestamp,partition_date,file_format,compression_format,file_size_bytes)
      VALUES (${T},${key},'frozen','local','local',1,${new Date(Date.now() - minAgeD * DAY)},${new Date(Date.now() - maxAgeD * DAY)},${new Date(Date.now() - minAgeD * DAY)},'ndjson','gzip',10)`);
  };
  await mk("frozenX-inside", 40, 29); // newest row 29d old -> inside 30d window
  await mk("frozenY-past", 50, 31);   // newest row 31d old -> past 30d window
  await setPolicy(T, { hot: 1, warm: 10, cold: 3650, frozen: 30, auto: true, cm: null });
  await runTieringCycle();
  const refs: any = await db.execute(sql`SELECT object_key FROM log_object_references WHERE tenant_id=${T} AND storage_tier='frozen'`);
  const keys = (refs.rows ?? refs).map((r: any) => r.object_key);
  ok(keys.includes("frozenX-inside"), "object with an in-window newest row NOT purged (no early data loss)");
  ok(!keys.includes("frozenY-past"), "object fully past cutoff IS purged (not one day late)");

  // Stage 6: warm->cold CUTOVER RACE — concurrent ingest into the same window
  const T2 = "tiering-conservation-race";
  await db.execute(sql`INSERT INTO tenants (id,name,contact_email) VALUES (${T2},'Race','r@local') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id=${T2}`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id=${T2}`);
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id=${T2}`);
  await db.execute(sql`INSERT INTO retention_policies (tenant_id,name,hot_retention_hours,warm_retention_days,cold_retention_days,frozen_retention_days) VALUES (${T2},'p',1,10,3650,0)`);
  const N = 300;
  for (let i = 0; i < N; i++) {
    const ts = new Date(Date.now() - 20 * DAY - i * 1000);
    await db.execute(sql`INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,created_at)
      VALUES (${"race-warm-" + i},${ts},'unit','info',${"w" + i},'test',${T2},'warm',${ts})`);
  }
  const ingestIds = new Set<string>();
  const ingest = (async () => {
    for (let i = 0; i < 50; i++) {
      const id = "race-ingest-" + i;
      const ts = new Date(Date.now() - 20 * DAY - 500_000 - i * 1000);
      await db.execute(sql`INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,created_at)
        VALUES (${id},${ts},'unit','info',${"g" + i},'test',${T2},'hot',NOW())`);
      ingestIds.add(id);
      if (i % 5 === 0) await new Promise(r => setTimeout(r, 3));
    }
  })();
  await Promise.all([runTieringCycle(), ingest]);
  await runTieringCycle(); // sweep whatever the first cycle raced past

  const seen = new Map<string, number>();
  const pgRace: any = await db.execute(sql`SELECT id FROM security_logs WHERE tenant_id=${T2}`);
  for (const r of (pgRace.rows ?? pgRace)) seen.set(r.id, (seen.get(r.id) || 0) + 1);
  const coldRace = await searchColdTier({ tenantId: T2, limit: 50000, maxFiles: 5000 });
  for (const r of coldRace.rows as any[]) seen.set(r.id, (seen.get(r.id) || 0) + 1);
  const dupes = [...seen.values()].filter(n => n > 1).length;
  let lost = 0;
  for (let i = 0; i < N; i++) if (!seen.has("race-warm-" + i)) lost++;
  for (const id of ingestIds) if (!seen.has(id)) lost++;
  ok(dupes === 0, "cutover race: no row double-moved (in PG and cold at once)");
  ok(lost === 0, "cutover race: no row lost");
  ok(seen.size === N + ingestIds.size, `cutover race: all ${N + ingestIds.size} rows accounted exactly once (got ${seen.size})`);

  // Cleanup
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id IN (${T},${T2})`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id IN (${T},${T2})`);
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id IN (${T},${T2})`);

  console.log(`\n${passed} passed, ${failed} failed`);
  if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T2);
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
