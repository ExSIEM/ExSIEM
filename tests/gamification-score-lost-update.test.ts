/**
 * SOC gamification score/counter updates must be atomic (server/socGamificationRoutes.ts,
 * POST /api/soc-metrics/record).
 *
 * The handler recomputes every counter as an ABSOLUTE value from the row it read
 * (score = read + points, streakDays = read + 1, the MTTR running average, the badges
 * JSONB merge) and wrote it back with a blind `.set(updates)` — no transaction, no row
 * lock, no atomic SQL increment. Two concurrent record calls for the same analyst
 * (bulk-triage UI firing in parallel, or two cluster workers) both read the same
 * starting value and the second write silently clobbers the first: N actions worth of
 * points land as 1. Fix: re-read the row `.for("update")` inside a `db.transaction` so
 * concurrent calls serialize (the second blocks until the first commits, then reads the
 * already-incremented value).
 *
 * Part 1 (source invariant, always runs) pins the fix — reverting it fails here.
 * Part 2 (live, only with a reachable Postgres) proves it on the real table with a
 * DETERMINISTIC two-client interleaving: without FOR UPDATE a lost update is forced;
 * with FOR UPDATE the second client blocks and both increments survive.
 *
 * Run: npx tsx tests/gamification-score-lost-update.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";
import { stripComments } from "./_strip-comments";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ─── Part 1: source invariant ────────────────────────────────────────────────
function sourceInvariants() {
  // Comments stripped FIRST. This gate used to read the raw file, and the
  // explanatory comment above the lock says `.for("update")` in prose — so
  // deleting the real call left every assertion below green. A gate that pins
  // its own documentation is not a gate.
  const src = stripComments(readFileSync(join(process.cwd(), "server/socGamificationRoutes.ts"), "utf8"));
  // The read-modify-write moved OUT of the route handler and into
  // awardVerifiedAction() when the product's own work paths started crediting
  // actions directly (a route was no longer the only caller). Slice the function
  // that actually does the work, not the route that used to contain it — a
  // file-wide search would keep passing if the lock were deleted from the only
  // place it matters, which is the failure mode this repo has already shipped.
  const start = src.indexOf("export async function awardVerifiedAction(");
  ok(start > 0, "found awardVerifiedAction — the read-modify-write both the route and the work paths go through");
  const end = src.indexOf("\nexport ", start + 10);
  const handler = src.slice(start, end > 0 ? end : start + 8000);

  // The route must not have grown a second, unlocked copy of the award.
  const routeStart = src.indexOf('app.post("/api/soc-metrics/record"');
  const routeEnd = src.indexOf("  app.", routeStart + 10);
  const route = src.slice(routeStart, routeEnd > 0 ? routeEnd : routeStart + 6000);
  ok(routeStart > 0 && /awardVerifiedAction\(/.test(route) && !/db\.transaction\(/.test(route),
    "POST /api/soc-metrics/record delegates to it rather than keeping its own copy");

  ok(/db\.transaction\(/.test(handler),
    "the award wraps its read-modify-write in db.transaction");
  ok(/\.for\(["']update["']\)/.test(handler),
    "it re-reads the metrics row .for('update') (row lock serializes concurrent updates)");
  // The write must go through the transaction handle, not the global db (which would
  // escape the lock).
  ok(/tx\s*\n?\s*\.update\(socAnalystMetrics\)/.test(handler) || /tx\.update\(socAnalystMetrics\)/.test(handler),
    "the metrics UPDATE runs on the transaction handle (tx.update), inside the lock");
  ok(!/\bawait\s+db\s*\n?\s*\.update\(socAnalystMetrics\)/.test(handler) && !/\bawait\s+db\.update\(socAnalystMetrics\)/.test(handler),
    "there is no un-locked `db.update(socAnalystMetrics)` in the award (the lost-update path)");
  ok(/tx\.insert\(socAchievements\)/.test(handler),
    "achievement inserts also run inside the transaction");
}

// ─── Part 2: live deterministic interleaving on the real table ───────────────
async function liveProof(): Promise<"ran" | "skipped"> {
  const url = process.env.DATABASE_URL;
  if (!url || /localhost:5432\/t\b|:\/\/t:t@|novalue/.test(url)) return "skipped";

  let pg: any;
  try { pg = await import("pg"); } catch { return "skipped"; }
  const { Pool } = pg.default ?? pg;
  const pool = new Pool({ connectionString: url, max: 6 });

  // Probe reachability quickly.
  try { await pool.query("SELECT 1"); } catch { await pool.end().catch(() => {}); return "skipped"; }

  const TID = "test-tenant-gam-" + Math.abs(hash(url)).toString(36);
  const POINTS = 10;

  async function seedRow(uid: string): Promise<string> {
    // tenant_id is nullable (FK only enforced when non-null) — use NULL to avoid a
    // tenants row dependency. period_start/end are NOT NULL.
    const r = await pool.query(
      `INSERT INTO soc_analyst_metrics (id, tenant_id, user_id, period_start, period_end, period_type, score)
       VALUES (gen_random_uuid(), NULL, $1, '2020-01-01', '2099-12-31', 'all_time', 0)
       RETURNING id`,
      [uid],
    );
    return r.rows[0].id;
  }

  // Deterministic lost update WITHOUT a row lock: A and B both read 0 before either writes.
  async function noLock(id: string): Promise<number> {
    const a = await pool.connect(); const b = await pool.connect();
    try {
      await a.query("BEGIN"); await b.query("BEGIN");
      const ra = (await a.query("SELECT score FROM soc_analyst_metrics WHERE id=$1", [id])).rows[0].score;
      const rb = (await b.query("SELECT score FROM soc_analyst_metrics WHERE id=$1", [id])).rows[0].score;
      await a.query("UPDATE soc_analyst_metrics SET score=$1 WHERE id=$2", [ra + POINTS, id]);
      await a.query("COMMIT");
      await b.query("UPDATE soc_analyst_metrics SET score=$1 WHERE id=$2", [rb + POINTS, id]);
      await b.query("COMMIT");
    } finally { a.release(); b.release(); }
    return (await pool.query("SELECT score FROM soc_analyst_metrics WHERE id=$1", [id])).rows[0].score;
  }

  // WITH SELECT ... FOR UPDATE: B's locking read blocks until A commits, then reads the
  // incremented value — both increments survive.
  async function withLock(id: string): Promise<number> {
    const a = await pool.connect(); const b = await pool.connect();
    try {
      await a.query("BEGIN"); await b.query("BEGIN");
      const ra = (await a.query("SELECT score FROM soc_analyst_metrics WHERE id=$1 FOR UPDATE", [id])).rows[0].score;
      // Fire B's locking read but DON'T await yet — it will block on A's lock.
      const bReadPromise = b.query("SELECT score FROM soc_analyst_metrics WHERE id=$1 FOR UPDATE", [id]);
      await sleep(150); // give B time to reach the lock wait
      await a.query("UPDATE soc_analyst_metrics SET score=$1 WHERE id=$2", [ra + POINTS, id]);
      await a.query("COMMIT"); // releases the lock; B's read now unblocks with the new value
      const rb = (await bReadPromise).rows[0].score;
      await b.query("UPDATE soc_analyst_metrics SET score=$1 WHERE id=$2", [rb + POINTS, id]);
      await b.query("COMMIT");
    } finally { a.release(); b.release(); }
    return (await pool.query("SELECT score FROM soc_analyst_metrics WHERE id=$1", [id])).rows[0].score;
  }

  try {
    const idA = await seedRow(TID + "-nolock");
    const lost = await noLock(idA);
    ok(lost === POINTS, `without a row lock, two concurrent increments collapse to one (score=${lost}, expected the buggy ${POINTS})`);

    const idB = await seedRow(TID + "-lock");
    const kept = await withLock(idB);
    ok(kept === 2 * POINTS, `with SELECT ... FOR UPDATE, both increments survive (score=${kept} === ${2 * POINTS})`);

    // cleanup
    await pool.query("DELETE FROM soc_analyst_metrics WHERE id = ANY($1)", [[idA, idB]]).catch(() => {});
  } finally {
    await pool.end().catch(() => {});
  }
  return "ran";
}

function hash(s: string): number { let h = 0; for (let i = 0; i < s.length; i++) { h = (h * 31 + s.charCodeAt(i)) | 0; } return h; }

async function main() {
  console.log("=== source invariants ===");
  sourceInvariants();

  console.log("\n=== live deterministic interleaving ===");
  const state = await liveProof();
  if (state === "skipped") console.log("  (skipped — no reachable Postgres; DATABASE_URL not a live DB)");

  console.log("");
  console.log("  Gamification score lost-update: " + passed + " passed, " + failed + " failed" + (state === "skipped" ? " (live proof skipped)" : ""));
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - analyst score/counter updates are serialized under a row lock; no lost updates.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
