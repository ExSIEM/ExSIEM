/**
 * Offense creation must serialize across the correlation pipeline and the stitching
 * engine (duplicate-offense race). Needs a real Postgres.
 *
 * Two independent find-or-create-offense paths existed: realtimePipeline's
 * createOffenseFromAlert (every worker) — which serializes on a pg_advisory_xact_lock
 * keyed on (tenant, source-log) then (tenant, rule) — and alertStitchingEngine's
 * stitchAlerts (leader) create-new branch, which ran a LOCK-FREE check-then-insert. In
 * the interleaving where the stitcher reads the alert as unlinked, then the pipeline
 * creates+links an offense, then the stitcher inserts, BOTH create a new offense for one
 * incident (duplicate / split offense, double SLA + AI-narrative). The offenses table has
 * no unique key on the correlation identity, so nothing else stops it.
 *
 * Fix: the stitcher's create-new branch now takes the SAME advisory lock(s) in the SAME
 * order and re-runs the SAME existing-open-offense lookup before inserting.
 *
 * This proves the MECHANISM against a live DB: two concurrent "creators" for one
 * (tenant, rule) yield exactly ONE offense WITH the advisory lock, and demonstrably TWO
 * WITHOUT it (the pre-fix behavior). Plus source-invariants pinning the shipped wiring.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/offense-stitch-dedup-race.test.ts
 */
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (a real DB)."); process.exit(2); }

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { createHash } from "crypto";
// Use the same pg the app uses.
import pg from "pg";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✓", m); } else { failed++; console.log("  ✗ FAIL:", m); } };

// The exact lock-key derivation the two engines share.
const advisoryLock = (seed: string): number =>
  parseInt(createHash("sha256").update(seed).digest("hex").slice(0, 15), 16) % 9007199254740991;

const { Pool } = pg as any;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 8 });

async function main() {
  const OFF = "_stitchrace_offenses";
  const suffix = createHash("sha256").update(String(process.pid)).digest("hex").slice(0, 8);
  const T = "t-" + suffix;
  const RULE = "r-" + suffix;

  await pool.query(`CREATE TABLE IF NOT EXISTS ${OFF} (
    id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    tenant_id text, correlation_rule_id text, status text DEFAULT 'open',
    last_updated timestamptz DEFAULT now())`).catch(async () => {
      await pool.query(`CREATE EXTENSION IF NOT EXISTS pgcrypto`);
      await pool.query(`CREATE TABLE IF NOT EXISTS ${OFF} (
        id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
        tenant_id text, correlation_rule_id text, status text DEFAULT 'open',
        last_updated timestamptz DEFAULT now())`);
    });

  // One "creator" transaction: (optionally lock) → find open offense for (tenant,rule) →
  // insert if none. Mirrors both engines' find-or-create shape.
  async function creator(useLock: boolean, gateMs: number): Promise<void> {
    const c = await pool.connect();
    try {
      await c.query("BEGIN");
      if (useLock) await c.query(`SELECT pg_advisory_xact_lock($1)`, [advisoryLock(`offense:${T}:${RULE}`)]);
      const r = await c.query(`SELECT id FROM ${OFF} WHERE tenant_id=$1 AND correlation_rule_id=$2 AND status IN ('open','investigating') LIMIT 1`, [T, RULE]);
      if (r.rows.length === 0) {
        if (gateMs) await new Promise((res) => setTimeout(res, gateMs)); // widen the race window
        await c.query(`INSERT INTO ${OFF} (tenant_id, correlation_rule_id) VALUES ($1,$2)`, [T, RULE]);
      }
      await c.query("COMMIT");
    } catch (e) { await c.query("ROLLBACK").catch(() => {}); throw e; }
    finally { c.release(); }
  }
  const countOffenses = async (): Promise<number> =>
    Number((await pool.query(`SELECT COUNT(*)::int n FROM ${OFF} WHERE tenant_id=$1`, [T])).rows[0].n);

  // ── WITHOUT the lock: the forced interleaving creates TWO (the bug) ────────────
  await pool.query(`DELETE FROM ${OFF} WHERE tenant_id=$1`, [T]);
  await Promise.all([creator(false, 150), creator(false, 150)]);
  const noLock = await countOffenses();
  ok(noLock === 2, `WITHOUT the advisory lock, two concurrent creators make ${noLock} offenses (reproduces the duplicate-offense race)`);

  // ── WITH the lock (the fix): exactly ONE ──────────────────────────────────────
  await pool.query(`DELETE FROM ${OFF} WHERE tenant_id=$1`, [T]);
  await Promise.all([creator(true, 150), creator(true, 150)]);
  const withLock = await countOffenses();
  ok(withLock === 1, `WITH the shared advisory lock, two concurrent creators make exactly ONE offense (${withLock})`);

  // ── Higher concurrency stays at one ───────────────────────────────────────────
  await pool.query(`DELETE FROM ${OFF} WHERE tenant_id=$1`, [T]);
  await Promise.all(Array.from({ length: 8 }, () => creator(true, 40)));
  const many = await countOffenses();
  ok(many === 1, `8 concurrent locked creators still make exactly ONE offense (${many})`);

  await pool.query(`DROP TABLE IF EXISTS ${OFF}`).catch(() => {});

  // ── Source-invariants: the stitcher shares the pipeline's lock + re-checks ─────
  const stitch = readFileSync(join(ROOT, "server", "alertStitchingEngine.ts"), "utf8");
  const pipe = readFileSync(join(ROOT, "server", "realtimePipeline.ts"), "utf8");
  const seedRe = /parseInt\(createHash\("sha256"\)\.update\(seed\)\.digest\("hex"\)\.slice\(0, 15\), 16\) % 9007199254740991/;
  ok(seedRe.test(stitch) && seedRe.test(pipe),
    "stitcher and pipeline derive the advisory-lock key with the identical formula");
  ok(/pg_advisory_xact_lock\(\$\{stitchAdvisoryLock\(`offense:\$\{stTenant\}:\$\{alert\.correlationRuleId\}`\)\}\)/.test(stitch),
    "stitcher create-new branch takes the (tenant,rule) advisory lock the pipeline uses");
  ok(/pg_advisory_xact_lock\(\$\{stitchAdvisoryLock\(`offense:\$\{stTenant\}:log:\$\{stPrimaryLogId\}`\)\}\)/.test(stitch),
    "stitcher also takes the (tenant,source-log) lock first (same order as the pipeline — deadlock-free)");
  // linkToExisting is now GATED on the roll-up matching an active offense (the
  // terminal-stitch-race fix), so the call moved from `{ await linkToExisting(...) }`
  // to `&& await linkToExisting(...)) return [null]` — same lookup-then-link wiring,
  // just conditional on the offense still being open. Regex realigned to the new shape.
  ok(/a\.correlation_rule_id = \$\{alert\.correlationRuleId\}[\s\S]{0,120}LIMIT 1[\s\S]{0,120}if \(er\.length > 0 && await linkToExisting/.test(stitch),
    "stitcher re-runs the existing-open-offense lookup under the lock and links instead of inserting");

  console.log(`\n${passed} passed, ${failed} failed`);
  await pool.end();
  if (failed > 0) process.exit(1);
  console.log("\n✅ Offense creation serializes across both engines — no duplicate offense for one incident.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
