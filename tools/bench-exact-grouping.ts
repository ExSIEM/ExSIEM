/**
 * ExSIEM exact-grouping bench — aggregates the engine cannot push to SQL,
 * over more rows than its in-memory pool, checked against the database.
 *
 *   DATABASE_URL=… npx tsx tools/bench-exact-grouping.ts [events=400000]
 *
 * What it measures: a tenant of `events` rows (default 400,000 — eight times
 * the 50,000-row pool) and, for each query shape below, how long the shipped
 * executeExQL takes and whether its answer is the answer PostgreSQL gives to
 * the same question. The shapes are the ones an analyst writes that have no
 * SQL form, because the grouping field exists only after the row is read:
 * a `rex` capture, an `eval`, a `bin`, a filter on a computed field, a join.
 *
 * Until 2026-12-23 every one of these answered from the newest 50,000 rows and
 * did not say so. They are now read a pool at a time and merged
 * (server/exqlSlicedAggregate.ts). The two shapes at the end cannot be merged
 * and are reported as what they are: a sample, with the engine's own warning.
 *
 * It prints one line per shape: seconds, groups, EXACT / SAMPLE / WRONG.
 * Exit status 1 if any shape that claims to be exact is not.
 *
 * Rows are written in clusters that share one timestamp, so every place a pool
 * stops is inside a cluster — the case a boundary bug would lose or double.
 */
import { randomUUID } from "node:crypto";

const EVENTS = Math.max(60_000, parseInt(process.argv[2] ?? "400000", 10) || 400_000);
if (!process.env.DATABASE_URL) { console.error("DATABASE_URL is required"); process.exit(2); }

const pg = (await import("pg")).default;
const { executeExQL } = await import("../server/exqlEngine");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const RUN = randomUUID().slice(0, 8);
const TENANT = `bench-exact-${RUN}`;
const W = "from 2026-03-01T00:00:00Z to 2026-03-31T00:00:00Z";
const BASE = `FROM security_logs WHERE tenant_id = $1`;

type Shape = { name: string; query: string; sql: string; exact: boolean };
const WHO = `substring(message from 'for ([a-z0-9]+) from')`;
const shapes: Shape[] = [
  { name: "rex capture | top 5", exact: true,
    query: `logs ${W} | rex "for (?P<who>[a-z0-9]+) from" from message | top 5 who`,
    sql: `SELECT ${WHO} k, count(*)::float8 v ${BASE} GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 5` },
  { name: "eval | count by | sort", exact: true,
    query: `logs ${W} | eval hour = strftime(timestamp, "%H") | count by hour | sort hour asc | head 30`,
    sql: `SELECT to_char(timestamp, 'HH24') k, count(*)::float8 v ${BASE} GROUP BY 1` },
  { name: "eval | stats avg by", exact: true,
    query: `logs ${W} | eval host = lower(source) | stats avg(port) by host`,
    sql: `SELECT lower(source) k, round(avg(port), 4)::float8 v ${BASE} GROUP BY 1` },
  { name: "eval | stats max by | where", exact: true,
    query: `logs ${W} | eval host = lower(source) | stats max(port) by host | where max_port > 7990`,
    sql: `SELECT lower(source) k, max(port)::float8 v ${BASE} GROUP BY 1 HAVING max(port) > 7990` },
  { name: "computed filter | several statistics", exact: true,
    query: `logs ${W} | eval twice = port * 2 | where twice > 9000 | stats count as events, max(port) as top by level`,
    sql: `SELECT level k, count(*)::float8 v ${BASE} AND port * 2 > 9000 GROUP BY 1` },
  { name: "computed filter | stats count", exact: true,
    query: `logs ${W} | eval twice = port * 2 | where twice > 9000 | stats count`,
    sql: `SELECT 'all' k, count(*)::float8 v ${BASE} AND port * 2 > 9000` },
  { name: "bin | count by", exact: true,
    query: `logs ${W} | where port is_not_null | bin port span=1000 as bucket | count by bucket`,
    sql: `SELECT (floor(port / 1000) * 1000)::int || '-' || (floor(port / 1000) * 1000 + 1000)::int k, count(*)::float8 v ${BASE} AND port IS NOT NULL GROUP BY 1` },
  { name: "eval | stats distinct by (not mergeable)", exact: false,
    query: `logs ${W} | eval host = lower(source) | stats distinct(port) by host`,
    sql: `SELECT lower(source) k, count(distinct port)::float8 v ${BASE} GROUP BY 1` },
  { name: "eval | stats p95 by (not mergeable)", exact: false,
    query: `logs ${W} | eval host = lower(source) | stats p95(port) by host`,
    sql: `SELECT lower(source) k, (percentile_cont(0.95) within group (order by port))::float8 v ${BASE} GROUP BY 1` },
];

let wrong = 0;
try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, TENANT, `b-${RUN}@example.test`]);
  const t0 = Date.now();
  await pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, port)
     SELECT gen_random_uuid(), $1, timestamp '2026-03-01T00:00:00Z' + ((i / 100) * interval '600 seconds'),
            'Host-' || (i % 23), (ARRAY['info','info','warn','error'])[1 + i % 4], 'authentication',
            'Failed password for ' || CASE WHEN i <= 5000 THEN 'zed' ELSE 'u' || (i % 41) END || ' from 198.51.100.' || (i % 250) || ' port 22',
            '198.51.100.' || (i % 250), CASE WHEN i % 5 = 0 THEN NULL ELSE 1000 + (i % 7000) END
     FROM generate_series(1, $2::int) AS i`, [TENANT, EVENTS]);
  await pool.query(`ANALYZE security_logs`);
  console.log(`\nexact-grouping bench: ${EVENTS.toLocaleString("en-US")} events seeded in ${((Date.now() - t0) / 1000).toFixed(1)} s (tenant ${TENANT})\n`);
  console.log(`${"shape".padEnd(42)} ${"seconds".padStart(8)} ${"groups".padStart(7)}  verdict`);
  for (const s of shapes) {
    const t = Date.now();
    const r: any = await executeExQL(s.query, TENANT);
    const secs = (Date.now() - t) / 1000;
    if (!r.success) { wrong++; console.log(`${s.name.padEnd(42)} ${secs.toFixed(1).padStart(8)} ${"-".padStart(7)}  FAILED: ${r.error}`); continue; }
    const want = new Map((await pool.query(s.sql, [TENANT])).rows.map((x: any) => [String(x.k), Math.round(Number(x.v) * 100) / 100]));
    const got = new Map(r.rows.map((x: any) => { const v = Object.values(x); return [v.length > 1 ? String(v[0]) : "all", Math.round(Number(s.name.includes("several") ? v[1] : v[v.length - 1]) * 100) / 100]; }));
    const same = got.size === want.size && [...want].every(([k, v]) => got.get(k) === v);
    const sampled = !!r.sampled || (r.warnings ?? []).some((w: string) => /most recent of/.test(w));
    const verdict = same && !sampled ? "EXACT" : sampled ? `SAMPLE (says so: ${r.sampled?.read?.toLocaleString("en-US")} of ${r.sampled?.matched?.toLocaleString("en-US")})` : "WRONG";
    if ((s.exact && verdict !== "EXACT") || verdict === "WRONG") wrong++;
    console.log(`${s.name.padEnd(42)} ${secs.toFixed(1).padStart(8)} ${String(r.rows.length).padStart(7)}  ${verdict}`);
  }
} finally {
  await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => {});
  await pool.end();
}
console.log(wrong === 0 ? "\nevery shape that claims to be exact is exact" : `\n${wrong} shape(s) did not hold`);
process.exit(wrong === 0 ? 0 : 1);
