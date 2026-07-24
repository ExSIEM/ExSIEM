/**
 * Cold-start DDL-race regression — the two 500s the UI click-through E2E caught.
 *
 * On a cold boot several browser requests hit /api/backups and /api/community/stats
 * at once. Both endpoints lazily create their tables (ensureBackupTable /
 * community ensureTables) on first use. The old code guarded only with a boolean
 * flag, so N concurrent callers all ran `CREATE TABLE/INDEX IF NOT EXISTS`
 * simultaneously — which Postgres can still reject (duplicate pg_type key / tuple
 * concurrently updated), and a raced/swallowed failure left a table half-made so
 * the follow-up SELECT 500'd. The fix caches the in-flight init promise (in-process
 * serialization) AND wraps the DDL in a pg_advisory_xact_lock'd transaction
 * (cross-worker serialization).
 *
 * This fires a concurrent stampede of both inits and asserts none throw and the
 * follow-up SELECTs both handlers run succeed. Requires DATABASE_URL (a real DB;
 * pgcrypto for gen_random_uuid). Run: DATABASE_URL=... npx tsx tests/cold-start-ddl-race.test.ts
 */
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (a real DB)."); process.exit(2); }
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(40);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "0".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
// Keep the stampede about the DDL race, not sample-data seeding.
process.env.COMMUNITY_SIMULATE_FEED = "false";

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; console.log("  ❌", m); } };

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { ensureBackupTable, getBackupHistory } = await import("../server/backupService");
  const community = await import("../server/communityThreatNetwork");
  const T = "coldstart-race-tenant";

  // Make sure pgcrypto is present (community_shares defaults gen_random_uuid()).
  await db.execute(sql`CREATE EXTENSION IF NOT EXISTS pgcrypto`).catch(() => {});

  // ── Concurrent stampede: 25× each init at once (the cold-boot request burst) ──
  const N = 25;
  const results = await Promise.allSettled([
    ...Array.from({ length: N }, () => ensureBackupTable()),
    ...Array.from({ length: N }, () => community.initCommunityNetwork(T)),
  ]);
  const rejected = results.filter((r) => r.status === "rejected");
  for (const r of rejected) console.log("     rejection:", String((r as PromiseRejectedResult).reason).slice(0, 160));
  ok(rejected.length === 0, `${2 * N} concurrent lazy-init calls, none rejected`);

  // ── The follow-up SELECTs the two handlers run must succeed (tables fully made) ──
  let backupOk = false, communityOk = false;
  try { const rows = await getBackupHistory(T); backupOk = Array.isArray(rows); } catch (e: any) { console.log("     getBackupHistory:", String(e?.message || e).slice(0, 160)); }
  ok(backupOk, "getBackupHistory() succeeds after the stampede (backup_records exists)");

  try {
    await db.execute(sql`
      SELECT COUNT(*) AS total_iocs, COUNT(DISTINCT malware_family) AS fams,
             MAX(community_latest_seen) AS latest, SUM(community_seen_count) AS sightings
      FROM community_shares WHERE tenant_id = ${T} AND is_received = TRUE
    `);
    await db.execute(sql`SELECT total_contributed, total_received, is_opted_in FROM community_feed_config WHERE tenant_id = ${T}`);
    communityOk = true;
  } catch (e: any) { console.log("     community SELECT:", String(e?.message || e).slice(0, 160)); }
  ok(communityOk, "community_shares + community_feed_config SELECTs succeed (both tables + columns exist)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Cold-start DDL-race guard: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ Concurrent lazy-init no longer races — /api/backups and /api/community/stats survive a cold-boot burst.");
  process.exit(0); // imported server modules keep timers/pools open; exit explicitly
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
