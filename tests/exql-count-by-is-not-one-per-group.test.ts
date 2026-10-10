/** ExSIEM — release regression test. */
/**
 * `| count by <computed field>` returned 1 for every group.
 *
 * WHAT WAS WRONG. A `count by` whose group key is not a database column —
 * anything produced by `| eval`, `| rex` or `| bin`, which is the ordinary way
 * to group by something security_logs has no column for — was aggregated
 * TWICE. applyPostProcessing() groups and counts them (its own top/rare branch
 * does exactly that), and then a second block in the row-fetch path grouped the
 * result again. Each group was by then a single aggregate row, so `g.length`
 * was 1, and the second pass overwrote the real count with it.
 *
 * Measured against 120 rows, 80 info and 40 warn:
 *
 *     | eval lvl = level | count by lvl         lvl=info count=1   lvl=warn count=1
 *     | eval lvl = level | stats count by lvl   lvl=info count=80  lvl=warn count=40
 *
 * The same data, the same grouping, two of the engine's own paths, and the
 * `count by` answer was 1 per bucket. The GROUPS were right, which is what made
 * it convincing: an analyst gets a chart with the correct bars and every one of
 * them a 1. Nothing was logged and `success` was true.
 *
 * It also reached the unknown-field case: `count by frobnicate` answered
 * `count: 1` against 39 rows and against 120 — a constant, not a count.
 *
 * THE FIX. A count over rows that are ALREADY counts is a SUM. Raw rows carry
 * no `count` key and still fall back to counting themselves, so one expression
 * is right for both inputs and no flag has to be plumbed through the fetch path.
 *
 * THE SECOND DEFECT, found by section 4 of this file while the first was being
 * pinned: `top`/`rare` over a computed key did not group at all. The grouping ran
 * as the FIRST thing applyPostProcessing did — ahead of every pipe that creates a
 * field (`eval`, `rex`, `bin`, `extract`, `risk`) — so it read a field no row had
 * yet and bucketed all of them under one undefined key:
 *
 *     | eval lvl = level | top 1 lvl    lvl=null count=120   (120, or 1, by release)
 *     | rex … (?<who>…) | top 2 who     who=null count=120
 *
 * `top 10 <something>` is the first query an analyst writes. The grouping now runs
 * after the pre-apply block, on the same rows the in-memory `stats` grouping sees.
 *
 * WHAT THIS PINS, and why it is a conservation law rather than pinned numbers:
 * the counts a grouping reports must ADD UP to the number of rows it grouped.
 * That is what was violated — a sum of 1s against 120 rows — and it cannot
 * drift as the corpus or the engine's plan changes. The two paths are also
 * required to AGREE, because the bug was one path contradicting the other.
 *
 * Run: DATABASE_URL=… npx tsx tests/exql-count-by-is-not-one-per-group.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the ExQL count-by conservation exercise")) process.exit(0);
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
const TENANT = `exql-countby-${randomUUID().slice(0, 8)}`;

/** 120 rows: 80 info / 40 warn, four users of 30, four source IPs of 30. */
const TOTAL = 120;
const BY_LEVEL = { info: 80, warn: 40 };

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "exql count-by probe", `${TENANT}@example.test`]);
  const users = ["jdoe", "svc_backup", "admin", "mrossi"];
  const ips = ["10.0.0.5", "10.0.0.6", "203.0.113.9", "198.51.100.7"];
  const now = Date.now();
  for (let i = 0; i < TOTAL; i++) {
    const warn = i % 3 === 0;                       // 40 of 120
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message,
         source_ip, destination_ip, port, protocol, action, "user")
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
      [`${TENANT}-${i}`, TENANT, new Date(now - i * 60_000).toISOString(), "sshd",
       warn ? "warn" : "info", "authentication",
       `${warn ? "Failed" : "Accepted"} password for ${users[i % 4]} from ${ips[i % 4]} port 4242 ssh2`,
       ips[i % 4], "10.0.0.1", 22, "tcp", warn ? "fail" : "allow", users[i % 4]],
    );
  }
}

/** The group rows a query returns, as {key -> count}. */
function groups(rows: any[], key: string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const r of rows) out[String(r[key] ?? "null")] = Number(r.count);
  return out;
}
const sum = (g: Record<string, number>) => Object.values(g).reduce((a, b) => a + b, 0);

async function main(): Promise<void> {
  const { executeExQL } = await import("../server/exqlEngine");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 0. the corpus is what the assertions below assume ===");
    {
      const all = await run("last 7d | count");
      ok(Number(all.rows?.[0]?.count) === TOTAL, `${TOTAL} rows in the window  [${all.rows?.[0]?.count}]`);
      const byLevel = groups((await run("last 7d | count by level")).rows ?? [], "level");
      ok(byLevel.info === BY_LEVEL.info && byLevel.warn === BY_LEVEL.warn,
        `a DB-column grouping is right, so the corpus and the SQL path agree  [${JSON.stringify(byLevel)}]`);
    }

    console.log("\n=== 1. a computed group key: the two paths agree, and the counts add up ===");
    {
      const countBy = groups((await run("last 7d | eval lvl = level | count by lvl")).rows ?? [], "lvl");
      const statsBy = groups((await run("last 7d | eval lvl = level | stats count by lvl")).rows ?? [], "lvl");
      ok(JSON.stringify(countBy) === JSON.stringify(statsBy),
        `count by and stats count by agree on an eval field  [count by ${JSON.stringify(countBy)} vs stats ${JSON.stringify(statsBy)}]`);
      ok(sum(countBy) === TOTAL,
        `…and the group counts add up to the ${TOTAL} rows they grouped  [sum ${sum(countBy)}]`);
      // The defect's signature, named so a regression cannot be mistaken for noise.
      ok(!Object.values(countBy).every((n) => n === 1),
        `…so not every bucket is 1, which is what a second aggregation pass produced  [${JSON.stringify(countBy)}]`);
      ok(countBy.info === BY_LEVEL.info && countBy.warn === BY_LEVEL.warn,
        `…and they are the real numbers, matching the DB-column grouping  [${JSON.stringify(countBy)}]`);
    }

    console.log("\n=== 2. the same for a rex-extracted key, which has no column at all ===");
    {
      const q = 'last 7d | rex field=message "password for (?<who>[a-z_]+) from" | count by who';
      const byWho = groups((await run(q)).rows ?? [], "who");
      const statsWho = groups((await run(q.replace("| count by who", "| stats count by who"))).rows ?? [], "who");
      ok(sum(byWho) === TOTAL, `the extracted key's counts add up to ${TOTAL}  [${JSON.stringify(byWho)}]`);
      ok(JSON.stringify(byWho) === JSON.stringify(statsWho),
        `…and the two paths agree  [${JSON.stringify(byWho)} vs ${JSON.stringify(statsWho)}]`);
    }

    console.log("\n=== 3. a group key the source cannot provide reports the honest total, not a constant ===");
    {
      // `count by frobnicate` used to answer 1 whether the window held 39 rows
      // or 120 — a constant dressed as a count. One bucket is the correct SHAPE
      // (no row has the field); the number in it has to be real.
      const wide = groups((await run("last 7d | count by frobnicate")).rows ?? [], "frobnicate");
      const narrow = groups((await run("last 30m | count by frobnicate")).rows ?? [], "frobnicate");
      ok(sum(wide) === TOTAL, `the 7-day window's single bucket holds all ${TOTAL} rows  [${JSON.stringify(wide)}]`);
      ok(sum(narrow) > 0 && sum(narrow) < TOTAL,
        `…and a narrower window holds fewer, so it is a count and not a constant  [${JSON.stringify(narrow)} vs ${JSON.stringify(wide)}]`);
    }

    console.log("\n=== 4. top/rare over a computed key group BY that key, not into one bucket ===");
    {
      const r1 = (await run("last 7d | eval lvl = level | top 1 lvl")).rows ?? [];
      ok(r1.length === 1, `top 1 returns one row  [${r1.length}]`);
      ok(r1[0]?.lvl === "info" && Number(r1[0]?.count) === BY_LEVEL.info,
        `…and it is the largest group, KEYED, with its real count  [${JSON.stringify(r1[0])}]`);

      // The second defect's exact signature: a single row whose key is null.
      const r2 = (await run("last 7d | eval lvl = level | top 5 lvl")).rows ?? [];
      ok(!(r2.length === 1 && r2[0]?.lvl === null),
        `top over a computed key is not one null-keyed bucket  [${JSON.stringify(r2)}]`);
      ok(sum(groups(r2, "lvl")) === TOTAL,
        `…and with N above the group count its buckets add up to ${TOTAL}  [${JSON.stringify(groups(r2, "lvl"))}]`);

      // `rare` is the same grouping read from the other end — it has to pick the
      // SMALLER group, which an all-in-one-bucket result cannot do.
      const r3 = (await run("last 7d | eval lvl = level | rare 1 lvl")).rows ?? [];
      ok(r3[0]?.lvl === "warn" && Number(r3[0]?.count) === BY_LEVEL.warn,
        `rare 1 picks the smallest group, keyed, with its real count  [${JSON.stringify(r3[0])}]`);

      // A rex-extracted key has no column at all, so nothing but the in-memory
      // grouping can produce it. Four users of 30 — a result of one bucket, or of
      // buckets of 1, fails both halves.
      const r4 = (await run('last 7d | rex field=message "password for (?<who>[a-z_]+) from" | top 4 who')).rows ?? [];
      const byWho = groups(r4, "who");
      ok(Object.keys(byWho).length === 4 && !("null" in byWho),
        `top 4 over a rex-extracted key returns its four keys  [${JSON.stringify(byWho)}]`);
      ok(sum(byWho) === TOTAL, `…and they add up to ${TOTAL}  [${JSON.stringify(byWho)}]`);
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

  console.log(`\n=== exql-count-by-is-not-one-per-group: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
