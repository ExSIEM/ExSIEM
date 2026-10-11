/** ExSIEM — release regression test. */
/**
 * `sort <field> | head N` over a field that is not a database column answered
 * with the N NEWEST rows in sorted order, not the top N.
 *
 * The SQL fetch is limited to what the query asked for — `head 3` fetched three
 * rows — and `ORDER BY` is only pushed down for a real column. A sort key the
 * database cannot order by (`riskScore` from `| risk`, an `| eval` field, a
 * `np.*` payload path) is therefore applied IN MEMORY to whichever rows the
 * fetch returned: the most recent ones. Measured on this file's corpus, where
 * every `warn` row is older than the newest 45:
 *
 *     | eval lvl = level | sort lvl desc | head 3     info, info, info
 *     …the same query with no `head`                 warn, warn, warn
 *
 * `| risk | sort riskScore desc | head 10` — "the ten riskiest events", the
 * first thing an analyst asks after a risk pipe — had exactly this shape, and
 * answered with the ten most recent events ranked among themselves. Measured on
 * 40 rows carrying scores 0–9: it returned riskScore 1 and 0 for `head 2`.
 * Nothing warned; the list looked like a ranking.
 *
 * THE FIX. The fetch draws a POOL for such a sort, the same way a computed
 * `dedup` already does, and the ordering is applied to that. A pool is bounded
 * (10,000 rows at the floor), so when it is FULL and more rows matched, the
 * result says so — the one part that cannot be fixed by fetching more. Section
 * 3 below drives that with a corpus larger than the pool, which is why this
 * file seeds 50,100 rows — one INSERT … SELECT over generate_series. The cap is
 * 50,000, the same bound the sibling pooled paths use and for the same reason
 * (a pool materializes whole log rows, rawPayload included, per request).
 *
 * WHAT THIS PINS: the extreme a computed sort reports is the extreme of the
 * MATCH SET, not of the newest page of it — and when the pool cannot hold the
 * match set, that is stated rather than implied.
 *
 * Run: DATABASE_URL=… npx tsx tests/exql-computed-sort-is-not-the-newest-n.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the ExQL computed-sort exercise")) process.exit(0);
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-csort-${randomUUID().slice(0, 8)}`;

/**
 * 50,100 rows, ONE MINUTE apart, newest first (i = 0 is now) — so the whole
 * corpus fits inside a 90-day window and exceeds the 50,000-row pool.
 *
 * `warn` on every row where i % 50 = 45, so a 2-day window (2,881 rows, well
 * inside the pool) holds ~57 of them and NONE is among the newest 45. That is
 * what separates "the top of the match set" from "the top of the newest page":
 * a fetch limited to `head 3` can only see `info`.
 */
const TOTAL = 50_100;
const POOL_CAP = 50_000;          // the computed-sort pool's hard cap (exqlEngine)
const WINDOW_2D_ROWS = 2881;      // 2 days / 1 minute, inclusive of now

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "exql computed-sort probe", `${TENANT}@example.test`]);
  await pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message,
       source_ip, port, protocol, action, "user", threat_score)
     SELECT $1 || '-' || i, $1, now() - (i * interval '1 minute'), 'sshd',
            CASE WHEN i % 50 = 45 THEN 'warn' ELSE 'info' END, 'authentication',
            'Accepted password for svc_x from 10.0.0.5 port 4242 ssh2',
            '10.0.0.5', 22, 'tcp', 'allow', 'svc_x', (i % 10)
     FROM generate_series(0, $2::int) AS g(i)`,
    [TENANT, TOTAL - 1],
  );
}

async function main(): Promise<void> {
  const { executeExQL } = await import("../server/exqlEngine");
  const { computedSortSampleWarning } = await import("../server/exqlComputedSort");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;
  const col = (r: any, k: string): any[] => (r.rows ?? []).map((x: any) => x[k]);
  const sampleWarning = (r: any): string | undefined =>
    (r.warnings ?? []).find((w: string) => w.startsWith("Sorted by "));

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 0. the corpus the assertions read ===");
    {
      const all = await run("last 90d | count");
      ok(Number(all.rows?.[0]?.count) === TOTAL, `${TOTAL} rows seeded  [${all.rows?.[0]?.count}]`);
      const twoDay = await run("last 2d | count");
      ok(Math.abs(Number(twoDay.rows?.[0]?.count) - WINDOW_2D_ROWS) <= 5,
        `~${WINDOW_2D_ROWS} rows in a 2-day window, inside the pool  [${twoDay.rows?.[0]?.count}]`);
      const warnByLevel = await run("last 2d | where level = warn | count");
      ok(Number(warnByLevel.rows?.[0]?.count) >= 3,
        `…of which several are warn, all older than the newest 45  [${warnByLevel.rows?.[0]?.count}]`);
    }

    console.log("\n=== 1. the extreme is the MATCH SET's, not the newest page's ===");
    {
      // `lvl` is an eval field, so SQL cannot order by it. "warn" > "info".
      const head3 = await run("last 2d | eval lvl = level | sort lvl desc | head 3");
      ok(col(head3, "lvl").length === 3 && col(head3, "lvl").every((v) => v === "warn"),
        `sort desc | head 3 is the top three, not the newest three  [${JSON.stringify(col(head3, "lvl"))}]`);
      const head3asc = await run("last 2d | eval lvl = level | sort lvl asc | head 3");
      ok(col(head3asc, "lvl").every((v) => v === "info"),
        `…and asc is the other end  [${JSON.stringify(col(head3asc, "lvl"))}]`);
      // The same ordering with no `head` always worked — it is the pairing of a
      // computed sort WITH a limit that fetched too little.
      const noHead = await run("last 2d | eval lvl = level | sort lvl desc");
      ok(col(noHead, "lvl")[0] === "warn", `the no-limit form still agrees  [${col(noHead, "lvl")[0]}]`);
      // A risk pipe is the shape an analyst actually types.
      // The true maximum is read from the unlimited form rather than assumed:
      // `risk` weights threatScore 0.7 and aiPriorityScore 0.3, and the latter is
      // null here, so the top score is not simply the top threatScore.
      const riskAll = await run("last 2d | risk | sort riskScore desc");
      const topScore = Number(col(riskAll, "riskScore")[0]);
      const risky = await run("last 2d | risk | sort riskScore desc | head 2");
      const scores = col(risky, "riskScore").map(Number);
      ok(scores.length === 2 && scores.every((v) => v === topScore) && topScore > 0,
        `"the riskiest events" are the riskiest  [${JSON.stringify(scores)} vs max ${topScore}]`);
      // And a DB column still sorts in SQL, unpooled and unchanged.
      const byLevel = await run("last 2d | sort level desc | head 3");
      ok(col(byLevel, "level").every((v) => v === "warn"),
        `an ordinary column is untouched  [${JSON.stringify(col(byLevel, "level"))}]`);
    }

    console.log("\n=== 2. an exact ordering says nothing (the warning is not noise) ===");
    {
      for (const q of ["last 2d | eval lvl = level | sort lvl desc | head 3",
                       "last 2d | risk | sort riskScore desc | head 2",
                       "last 2d | sort level desc | head 3"]) {
        const r = await run(q);
        ok(!sampleWarning(r), `${q.replace("last 2d | ", "")} carries no sample warning  [${JSON.stringify(r.warnings ?? [])?.slice(0, 80)}]`);
      }
    }

    console.log("\n=== 3. a match set larger than the pool is SAID to be a sample ===");
    {
      const r = await run("last 90d | eval lvl = level | sort lvl desc | head 5");
      const w = sampleWarning(r);
      ok(w, `${TOTAL} rows against a ${POOL_CAP}-row pool is reported  [${JSON.stringify(r.warnings ?? [])?.slice(0, 100)}]`);
      ok(w?.includes(POOL_CAP.toLocaleString()) && w?.includes(TOTAL.toLocaleString()),
        `…with both numbers in it, so the analyst can see how much was left out  [${w?.slice(0, 170)}]`);
      ok(w?.includes("not of the whole match set"),
        `…and it says what the top of the result therefore means  [${w?.slice(-90)}]`);
      ok(Number(r.totalCount) === TOTAL, `…while totalCount still reports every match  [${r.totalCount}]`);
    }

    console.log("\n=== 4. the message itself ===");
    {
      ok(computedSortSampleWarning("riskScore", 50_000, 50_100)?.includes("riskScore"),
        "the warning names the field it sorted by");
      ok(computedSortSampleWarning("riskScore", 2881, 2881) === null,
        "…and a pool that held every matching row produces NO warning");
      ok(computedSortSampleWarning("riskScore", 300, 200) === null,
        "…nor does a pool larger than the match set");
    }

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, TENANT);
    const residue = await tenantResidue(pool as any, TENANT);
    ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n=== exql-computed-sort-is-not-the-newest-n: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
