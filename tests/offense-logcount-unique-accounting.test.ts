/**
 * Live-Postgres regression for FIND-02: offense.log_count must always equal the
 * number of UNIQUE source logs mapped to the offense — never a running "+1 per
 * stitched alert" counter, and never drifting under concurrency.
 *
 * This is the accounting invariant that BLADE/UEBA (createBladeOffense), the
 * correlation pipeline (createOffenseFromAlert), and the alert-stitching engine
 * all rely on: they each map a detection's source logs via
 * recordOffenseLogMappings and trust it to bump log_count only by the rows that
 * genuinely INSERT (ON CONFLICT DO NOTHING + RETURNING against the unique index
 * uq_log_offense_mapping_log_offense), so one source log producing several
 * alerts counts ONCE.
 *
 * Two properties are asserted against a real Postgres:
 *   1. SEQUENTIAL dedup — mapping the same log set twice leaves log_count at the
 *      unique count (a repeat is a no-op), and the mapping-row count matches.
 *   2. CONCURRENT no-drift — many overlapping recordOffenseLogMappings calls
 *      fired with Promise.all settle to log_count === |union of all log ids|,
 *      regardless of interleaving. The unique index makes exactly one INSERT win
 *      per (log, offense); every RETURNING-derived bump sums to the true unique
 *      total, so the denormalised counter can never exceed (double-count) or
 *      fall short of the real evidence set.
 *
 * Reverting the accounting to a naive `+ distinct.length` bump, or dropping the
 * onConflictDoNothing dedup, makes both checks fail (log_count > unique count).
 *
 * Requires DATABASE_URL. Run:
 *   DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem SESSION_SECRET=test \
 *     npx tsx tests/offense-logcount-unique-accounting.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { recordOffenseLogMappings } from "../server/offenseEvidence";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { purgeTenantVia } from "./_tenant-cleanup";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "logcount-acct-tenant";

async function mkOffense(): Promise<string> {
  const id = randomUUID();
  await db.execute(sql`
    INSERT INTO offenses (id, tenant_id, title, description, severity, status, source, category, risk_score, log_count, created_by, last_updated)
    VALUES (${id}, ${T}, ${"acct test"}, ${"acct test"}, ${"high"}, ${"open"}, ${"test"}, ${"other"}, 0, 0, ${"system"}, NOW())`);
  return id;
}

async function mkLogs(n: number): Promise<string[]> {
  const ids: string[] = [];
  for (let i = 0; i < n; i++) {
    const id = randomUUID();
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, source, level, category, message, timestamp)
      VALUES (${id}, ${T}, ${"host"}, ${"error"}, ${"security"}, ${"evt " + i}, NOW())`);
    ids.push(id);
  }
  return ids;
}

async function logCount(offenseId: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT log_count FROM offenses WHERE id = ${offenseId}`);
  return Number((r.rows ?? r)[0]?.log_count ?? -1);
}
async function mappingRows(offenseId: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*) n FROM log_offense_mapping WHERE offense_id = ${offenseId}`);
  return Number((r.rows ?? r)[0]?.n ?? -1);
}

async function cleanup() {
  await db.execute(sql`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id = ${T})`);
  await db.execute(sql`DELETE FROM offenses WHERE tenant_id = ${T}`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${T}`);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }

  // Prove the unique index the accounting depends on actually exists in the DB
  // (created at runtime by dbOptimize). Without it, ON CONFLICT DO NOTHING never
  // dedups and every property below silently drifts.
  const idx: any = await db.execute(sql`SELECT 1 FROM pg_indexes WHERE indexname = 'uq_log_offense_mapping_log_offense'`);
  ok(((idx.rows ?? idx).length) > 0, "unique index uq_log_offense_mapping_log_offense must exist (FIND-02 dedup depends on it)");

  await db.execute(sql`
    INSERT INTO users (id, email, first_name, last_name, is_active)
    VALUES ('system', 'system@exsiem.local', 'ExSIEM', 'System', false)
    ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await cleanup();

  // ── Property 1: sequential dedup — same log set mapped twice counts once ─────
  {
    const off = await mkOffense();
    const logs = await mkLogs(3);
    const first = await recordOffenseLogMappings(logs, off, "primary", 80);
    ok(first === 3, `first mapping of 3 unique logs must insert 3 (got ${first})`);
    // Re-map the SAME three logs (models a source log producing several stitched
    // alerts, each re-mapping its evidence). Must be a pure no-op.
    const second = await recordOffenseLogMappings(logs, off, "supporting", 70);
    ok(second === 0, `re-mapping the same 3 logs must insert 0 (got ${second})`);
    // Map the same 3 PLUS 2 new ones — only the 2 new count.
    const more = await recordOffenseLogMappings([...logs, ...(await mkLogs(2))], off, "primary", 80);
    ok(more === 2, `mapping 3 dup + 2 new must insert only the 2 new (got ${more})`);

    const lc = await logCount(off);
    const rows = await mappingRows(off);
    ok(lc === 5, `log_count must equal the 5 unique mapped logs, not the 8 map attempts (got ${lc})`);
    ok(rows === 5, `there must be exactly 5 mapping rows, no duplicates (got ${rows})`);
    ok(lc === rows, `log_count (${lc}) must equal the actual mapping-row count (${rows})`);
  }

  // ── Property 2: concurrent overlapping mappings must not drift ───────────────
  {
    const off = await mkOffense();
    const L = await mkLogs(6); // L0..L5
    // Overlapping windows fired concurrently. Union of all ids = all 6.
    const batches: string[][] = [
      [L[0], L[1], L[2]],
      [L[1], L[2], L[3]],
      [L[2], L[3], L[4]],
      [L[3], L[4], L[5]],
      [L[0], L[2], L[4]],
      [L[1], L[3], L[5]],
      // exact-duplicate batch to maximise the ON CONFLICT contention window
      [L[0], L[1], L[2]],
    ];
    const results = await Promise.all(
      batches.map(b => recordOffenseLogMappings(b, off, "primary", 75)),
    );
    const totalInserted = results.reduce((a, b) => a + b, 0);
    const lc = await logCount(off);
    const rows = await mappingRows(off);
    ok(rows === 6, `concurrent overlapping maps must yield exactly 6 unique mapping rows (got ${rows})`);
    ok(lc === 6, `concurrent overlapping maps must leave log_count === 6 unique logs, no drift (got ${lc})`);
    ok(lc === rows, `log_count (${lc}) must equal mapping-row count (${rows}) after concurrency`);
    ok(totalInserted === 6, `sum of RETURNING-reported inserts must equal 6 unique logs (got ${totalInserted})`);
  }

  await cleanup();

  console.log(`\n${failed === 0 ? "✅" : "❌"} offense-logcount-unique-accounting: ${passed} passed, ${failed} failed`);
  // Own the cleanup: the tenant row and every per-tenant row its creation seeded
  // (tools/run-tests.cjs named this file as leaving its tenant behind).
  await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T);
  if (failed > 0) { console.log("  - " + fails.join("\n  - ")); process.exit(1); }
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
