/**
 * Manual alert creation (POST /api/siem/alerts) must dedup identical alerts under
 * CONCURRENT load. Needs a real Postgres.
 *
 * The endpoint dedups on (tenant, title, severity, category) within a 1-hour rolling
 * window (open alerts only): a match increments the existing alert's duplicate_count,
 * a miss inserts a new alert. It did this with a LOCK-FREE check-then-act — SELECT the
 * matching open alert, then branch to UPDATE or INSERT — plus a JS-side
 * `duplicateCount = (existing.duplicateCount || 1) + 1` read-modify-write. Two failure
 * modes under parallel identical POSTs:
 *
 *   1. Lost dedup: both requests run the SELECT before either commits, both see no
 *      existing alert, both INSERT → TWO alert rows for one incident (dedup defeated,
 *      double SLA timers / notification fan-out). Manual alerts carry no fingerprint,
 *      so the partial-unique index on alerts.fingerprint does NOT catch this.
 *   2. Lost update: both see the existing row and both compute the same +1 → the
 *      duplicate_count lands at 2 instead of 3 (undercounts every concurrent dup).
 *
 * Fix: serialize identical-identity creators on a transaction-scoped advisory lock
 * (pg_advisory_xact_lock, keyed on manual-alert:tenant:title:severity:category — the
 * same idiom realtimePipeline.createOffenseFromAlert and first-install registration
 * use) and run the SELECT + INSERT/UPDATE inside it; the increment is atomic SQL too.
 *
 * This proves the MECHANISM against a live DB — the exact lock-key derivation and the
 * find-or-create shape the shipped route now uses — showing ONE row + a correct count
 * WITH the lock and the duplicate/lost-update WITHOUT it. Plus source-invariants that
 * pin the shipped wiring.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/manual-alert-dedup-race.test.ts
 */
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (a real DB)."); process.exit(2); }

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { createHash } from "crypto";
import pg from "pg";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✓", m); } else { failed++; console.log("  ✗ FAIL:", m); } };

// The exact advisory-lock key derivation the shipped route uses.
const dedupLock = (seed: string): number =>
  parseInt(createHash("sha256").update(seed).digest("hex").slice(0, 15), 16) % 9007199254740991;

const { Pool } = pg as any;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 12 });

async function main() {
  const AL = "_manualalert_dedup";
  const suffix = createHash("sha256").update(String(process.pid)).digest("hex").slice(0, 8);
  const T = "t-" + suffix;
  const TITLE = "Suspicious login", SEV = "high", CAT = "authentication";
  const seed = `manual-alert:${T}:${TITLE}:${SEV}:${CAT}`;

  await pool.query(`CREATE TABLE IF NOT EXISTS ${AL} (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id text, title text, severity text, category text,
    status text DEFAULT 'new', duplicate_count int DEFAULT 1,
    created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now())`).catch(async () => {
      await pool.query(`CREATE EXTENSION IF NOT EXISTS pgcrypto`);
      await pool.query(`CREATE TABLE IF NOT EXISTS ${AL} (
        id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
        tenant_id text, title text, severity text, category text,
        status text DEFAULT 'new', duplicate_count int DEFAULT 1,
        created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now())`);
    });

  // One "creator": (optionally lock) → find open alert for (tenant,title,sev,cat) in the
  // last hour → UPDATE duplicate_count if found, else INSERT. Mirrors the shipped route.
  async function creator(useLock: boolean, gateMs: number): Promise<void> {
    const c = await pool.connect();
    try {
      await c.query("BEGIN");
      if (useLock) await c.query(`SELECT pg_advisory_xact_lock($1)`, [dedupLock(seed)]);
      const r = await c.query(
        `SELECT id, duplicate_count FROM ${AL}
          WHERE tenant_id=$1 AND title=$2 AND severity=$3 AND category=$4
            AND created_at >= now() - interval '1 hour'
            AND status NOT IN ('resolved','closed','false_positive')
          LIMIT 1`, [T, TITLE, SEV, CAT]);
      if (gateMs) await new Promise((res) => setTimeout(res, gateMs)); // widen the race window
      if (r.rows.length > 0) {
        // Atomic increment (matches the shipped COALESCE(duplicate_count,1)+1).
        await c.query(`UPDATE ${AL} SET duplicate_count = COALESCE(duplicate_count,1) + 1, updated_at = now() WHERE id=$1`, [r.rows[0].id]);
      } else {
        await c.query(`INSERT INTO ${AL} (tenant_id, title, severity, category, duplicate_count) VALUES ($1,$2,$3,$4,1)`, [T, TITLE, SEV, CAT]);
      }
      await c.query("COMMIT");
    } catch (e) { await c.query("ROLLBACK").catch(() => {}); throw e; }
    finally { c.release(); }
  }
  const rowCount = async (): Promise<number> =>
    Number((await pool.query(`SELECT COUNT(*)::int n FROM ${AL} WHERE tenant_id=$1`, [T])).rows[0].n);
  const sumDup = async (): Promise<number> =>
    Number((await pool.query(`SELECT COALESCE(SUM(duplicate_count),0)::int s FROM ${AL} WHERE tenant_id=$1`, [T])).rows[0].s);

  // ── WITHOUT the lock: two concurrent identical creators BOTH insert (dedup lost) ──
  await pool.query(`DELETE FROM ${AL} WHERE tenant_id=$1`, [T]);
  await Promise.all([creator(false, 150), creator(false, 150)]);
  const noLockRows = await rowCount();
  ok(noLockRows === 2, `WITHOUT the advisory lock, two concurrent identical POSTs make ${noLockRows} alert rows (reproduces the lost-dedup race)`);

  // ── WITH the lock (the fix): exactly ONE row, duplicate_count == 2 (nothing lost) ──
  await pool.query(`DELETE FROM ${AL} WHERE tenant_id=$1`, [T]);
  await Promise.all([creator(true, 150), creator(true, 150)]);
  const lockRows = await rowCount(), lockDup = await sumDup();
  ok(lockRows === 1, `WITH the advisory lock, two concurrent identical POSTs make exactly ONE alert row (${lockRows})`);
  ok(lockDup === 2, `WITH the lock, duplicate_count reflects BOTH requests (${lockDup} == 2 — no lost update)`);

  // ── Higher concurrency: still ONE row, count == N (no lost inserts or increments) ──
  await pool.query(`DELETE FROM ${AL} WHERE tenant_id=$1`, [T]);
  const N = 10;
  await Promise.all(Array.from({ length: N }, () => creator(true, 40)));
  const manyRows = await rowCount(), manyDup = await sumDup();
  ok(manyRows === 1, `${N} concurrent locked creators still make exactly ONE alert row (${manyRows})`);
  ok(manyDup === N, `${N} concurrent locked creators land duplicate_count == ${N} exactly (${manyDup} — every request counted once)`);

  await pool.query(`DROP TABLE IF EXISTS ${AL}`).catch(() => {});

  // ── Source-invariants: the shipped route takes the advisory lock, re-checks inside
  //    the transaction, and increments atomically (never a JS read-modify-write). ─────
  const src = readFileSync(join(ROOT, "server", "routes", "productionSiem.ts"), "utf8");
  ok(/manual-alert:\$\{tenantId\}:\$\{validation\.data\.title\}:\$\{validation\.data\.severity\}:\$\{validation\.data\.category\}/.test(src),
    "route derives the dedup advisory-lock key from (tenant,title,severity,category)");
  ok(/db\.transaction\(async[\s\S]{0,200}pg_advisory_xact_lock\(\$\{dedupLockKey\}\)/.test(src),
    "route acquires the transaction-scoped advisory lock before the SELECT + INSERT/UPDATE");
  ok(/duplicateCount:\s*sql`COALESCE\(\$\{alerts\.duplicateCount\}, 1\) \+ 1`/.test(src),
    "route increments duplicate_count with atomic SQL (no `(existing.duplicateCount || 1) + 1` read-modify-write)");
  ok(!/duplicateCount:\s*\(existingAlert\.duplicateCount\s*\|\|\s*1\)\s*\+\s*1/.test(src),
    "the old JS-side read-modify-write increment is gone");

  console.log(`\n${passed} passed, ${failed} failed`);
  await pool.end();
  if (failed > 0) process.exit(1);
  console.log("\n✅ Manual alert creation dedups under concurrency — no duplicate alert, no lost duplicate_count.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
