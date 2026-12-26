/** ExSIEM — release regression test. */
/**
 * An aggregate counts every matching row — or says how many it read.
 * A bare address is an address filter. A bad query is refused, not answered.
 *
 * Found by asking PostgreSQL the same questions as ExQL over a week of 436,430
 * simulated events (2026-12-23). All of these answered 200 with numbers that
 * were not the numbers, and none carried a warning:
 *
 *   203.0.113.6 last 7d | stats count           159,430 — every log; 41 touch it
 *   stats count, distinct(user) by category     syslog 44,628 — it is 145,425
 *   count by source | where count > 5000        2 sources — there are 9
 *   stats count | where count > 5               50,000 — it is 436,430
 *   eval hour = … | count by hour               9 hours of 223 — 24 of ~1,560
 *   count by category                           "50 groups" — there are 201
 *   count by user | sort count asc | head 5     the smallest 5 of the largest 50
 *   stats bogus(port)                           bogus_port: 719191 (a row count)
 *   logs last 99999d                            HTTP 500
 *
 * Each section below seeds a tenant bigger than the in-memory pool (50,000
 * rows), asks ExQL, and compares with SQL.
 *
 *   npx tsx tests/an-aggregate-counts-every-matching-row.test.ts
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
const live = process.env.DATABASE_URL !== "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

const { ipShortcutMatches } = await import("../server/exqlIpShortcuts");
const { parseExQLQuery, structuredExQLPreflight, executeExQL } = await import("../server/exqlEngine");
const agg = await import("../server/exqlExactAggregate");
const { probeTerms } = await import("../server/searchConsistency");

const filters = (q: string) => (parseExQLQuery(q) as any).filters.map((f: any) => `${f.field}${f.operator}${f.value}`).join(" ");

console.log("\n1. a bare address is the address filter");
{
  ok(filters("203.0.113.6") === "sourceIp=203.0.113.6 destinationIp=203.0.113.6", `alone  [${filters("203.0.113.6")}]`);
  ok(filters("203.0.113.6 last 7d | stats count") === filters("ip:203.0.113.6 last 7d | stats count"), "with a window and a pipe it is the same query as ip:");
  ok(filters("NOT 203.0.113.6 last 1h") === "sourceIp!=203.0.113.6 destinationIp!=203.0.113.6", "NOT in front excludes it, in both directions");
  ok(filters("logs sourceIp=10.0.0.5") === "sourceIp=10.0.0.5", "the operand of a comparison is left to the comparison");
  ok(filters("logs sourceIp in 10.0.0.5,10.0.0.6") === "sourceIpin10.0.0.5,10.0.0.6", "…and so is a list");
  ok(ipShortcutMatches('logs "from 10.0.0.5 port"').length === 0, "an address inside a quoted phrase is part of the phrase");
  ok(ipShortcutMatches("logs | where message contains 10.0.0.5").length === 0, "…and after `contains` it is text");
  ok(ipShortcutMatches("10.0.0.5 OR 10.0.0.9").length === 0, "either side of OR stays the keyword search it was");
  ok(ipShortcutMatches("src:10.0.0.5 dst:10.0.0.9").length === 0, "src: and dst: keep their own direction");
  ok(ipShortcutMatches("10.0.0.5 10.0.0.9").length === 2, "two addresses are two conditions");
  ok(ipShortcutMatches("999.1.1.1 version 1.2.3.4.5").length === 0, "something that only looks like an address is not one");
  ok(ipShortcutMatches("203.0.113.0/24").length === 0, "a subnet stays with the subnet filter");
}

console.log("\n2. a query the engine cannot answer is refused");
{
  const tooFar = structuredExQLPreflight("logs last 99999d");
  ok(tooFar?.status === 400 && /between 1 and 10000/.test(String(tooFar.body.error)), `an out-of-range "last N" is a 400 with the reason  [${tooFar?.status}]`);
  ok(structuredExQLPreflight("logs last 0h | stats count")?.status === 400, "…and so is zero");
  const bogus = structuredExQLPreflight("logs | stats bogus(port)");
  ok(bogus?.status === 400 && /"bogus" is not a statistic/.test(String(bogus.body.error)), `an unknown statistic is refused by name  [${bogus?.body.error}]`);
  ok(structuredExQLPreflight("logs | stats count, avg(port), p95(port), dc(user) as n by category") === null, "every real statistic still passes");
  ok(structuredExQLPreflight("logs | eventstats avg(port) as a by source | streamstats count as n") === null, "…in eventstats and streamstats too");
  ok(agg.unknownStatFunctions('stats count by category | where message contains "max(x)"').length === 0, "a parenthesis inside a quoted value or after `by` is not a function");
  ok(structuredExQLPreflight("logs last 24h | stats count by level") === null, "an ordinary query is not touched");
}

console.log("\n3. what is a filter on the aggregate's output");
{
  const pipes = (q: string) => (parseExQLQuery(q) as any).pipes as Array<{ type: string; args: any }>;
  const post = (q: string) => { const ps = pipes(q); return ps.filter((p) => p.type === "where").map((p) => agg.isPostAggregateWhere(ps, p, p.args.field, new Set(["ioc_match"]))); };
  ok(post("logs | count by source | where count > 5").join() === "true", "`where count > 5` after `count by`");
  ok(post("logs | stats count as n by user | where n > 5").join() === "true", "an `as` alias");
  ok(post("logs | stats count by source | eval pct = count / 10 | where pct > 5").join() === "true", "a field an eval AFTER the aggregate derives");
  ok(post("logs | eval pct = port / 10 | where pct > 5 | count by source").join() === "false", "a field computed BEFORE the aggregate is a row filter");
  ok(post("logs | count by source | where level = warn").join() === "false", "a log column is a row filter wherever it is written");
  ok(post("logs | where count > 5").join() === "false", "with no aggregate there is nothing to be after");
  ok(post("logs | stats count | where count > 5").join() === "true", "a single total can be filtered too");
}

console.log("\n4. the pipes after an aggregate run in the order written, over every group");
{
  const match = (r: any, f: any) => f.operator === ">" ? Number(r[f.field]) > Number(f.value) : r[f.field] === f.value;
  const tail = { match, run: (rows: any[], ps: any[]) => rows.map((r) => ({ ...r, ...Object.fromEntries(ps.map((p) => [p.args.name, r.count * 2])) })) };
  const rows = Array.from({ length: 80 }, (_, i) => ({ k: `g${i}`, count: 80 - i }));
  const countBy = { type: "count", args: { field: "k" } };
  const plain = agg.finishAggregate(rows, countBy, [countBy], tail);
  ok(plain.rows.length === 50 && plain.total === 80 && /Showing 50 of 80 groups/.test(String(plain.notice)), `80 groups: 50 shown, 80 reported, and the result says so  [${plain.rows.length}/${plain.total}]`);
  const headed = agg.finishAggregate(rows, countBy, [countBy, { type: "head", args: { n: 70 } }], tail);
  ok(headed.rows.length === 70 && headed.notice === null, "`| head 70` shows 70 and has nothing to add");
  const smallest = agg.finishAggregate(rows, countBy, [countBy, { type: "sort", args: { field: "count", direction: "asc" } }, { type: "head", args: { n: 3 } }], tail);
  ok(smallest.rows.map((r) => r.count).join() === "1,2,3", `sort asc | head 3 is the smallest three of ALL groups  [${smallest.rows.map((r) => r.count).join()}]`);
  const filtered = agg.finishAggregate(rows, countBy, [countBy, { type: "where", args: { field: "count", operator: ">", value: "75" } }], tail);
  ok(filtered.rows.length === 5 && filtered.total === 5, "a where on the count keeps the groups that pass it");
  const derived = agg.finishAggregate(rows, countBy, [countBy, { type: "eval", args: { name: "twice" } }, { type: "where", args: { field: "twice", operator: ">", value: "150" } }], tail);
  ok(derived.rows.length === 5 && derived.rows[0].twice === 160, "an eval before a where is applied before it");
  const unknown = agg.finishAggregate(rows, countBy, [countBy, { type: "where", args: { field: "nosuch", operator: ">", value: "1" } }], tail);
  ok(unknown.rows.length === 0, "a where on a field the groups do not carry matches nothing, not everything");
  const top = { type: "top", args: { field: "k", n: 60 } };
  ok(agg.finishAggregate(rows.slice(0, 60), top, [top], tail).rows.length === 60, "`top 60` is 60: an explicit N is not cut to the display default");
  ok(agg.groupReadLimit(top) === 60 && agg.groupReadLimit(countBy) === agg.GROUP_READ_LIMIT + 1, "top N reads N groups; count by reads them all, bounded");
  const total = { type: "stats", args: { totalOnly: true } };
  ok(agg.finishAggregate([{ count: 9 }], total, [total, { type: "where", args: { field: "count", operator: ">", value: "10" } }], tail).rows.length === 0, "a total that fails its where is no row");
}

console.log("\n5. a pooled aggregate says how much it read");
{
  const w = agg.pooledAggregateWarning('"eval h = … | count by h"', 50_000, 436_430);
  ok(!!w && /50,000 most recent of 436,430 matching rows/.test(w) && /not for the whole match set/.test(w), "more matched than were read: the figures are named a sample");
  ok(agg.pooledAggregateWarning("x", 3_000, 3_000) === null && agg.pooledAggregateWarning("x", 3_000, 2_000) === null, "the pool held every row: nothing to say");
}

console.log("\n6. the zero-result probe reads ExQL as ExQL");
{
  ok(probeTerms("users | where status = locked | table email").length === 0, "another source has no log evidence to probe");
  ok(probeTerms("alerts severity=critical last 1h").length === 0, "…alerts neither");
  ok(!probeTerms("auth last 24h | where level = error | count by user").includes("auth"), "the word that routes to a log family is not a term");
  ok(probeTerms("logs from 2026-12-10T00:00:00Z to 2026-12-17T00:00:00Z fin-db-07").join() === "fin-db-07", `an absolute time is not a term  [${probeTerms("logs from 2026-12-10T00:00:00Z to 2026-12-17T00:00:00Z fin-db-07").join()}]`);
  ok(probeTerms('vuln last 30d | rex "CVSS:(?P<cvss>[0-9.]+)" from message').length === 0, "a quoted regular expression is not a phrase");
  ok(probeTerms('logs "connection refused" last 24h').includes("connection refused"), "a quoted phrase still is");
  ok(probeTerms("AUDIT-B50 last 24h | head 20").includes("AUDIT-B50"), "and a marker still is");
}

console.log("\n7. against a tenant bigger than the pool");
if (live && requireLiveDb("an-aggregate-counts-every-matching-row")) {
  const pg = (await import("pg")).default;
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const S = randomUUID().slice(0, 8);
  const tenant = `exact-${S}`;
  const N = 60_000;
  const W = "from 2026-06-01T00:00:00Z to 2026-06-03T00:00:00Z";
  const one = async (q: string) => Number((await pool.query(q, [tenant])).rows[0]?.n);
  const exql = async (q: string) => { const r = await executeExQL(q, tenant); if (!r.success) throw new Error(`${q} → ${r.error}`); return r; };
  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, tenant, `e-${S}@example.test`]);
    // 60,000 rows over 36 hours. Category c0…c79 (80 groups, sizes differ), the
    // newest rows are all category c0, so a pool of the newest 50,000 is not a
    // fair sample of anything.
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, destination_ip, port, "user")
       SELECT gen_random_uuid(), $1, timestamp '2026-06-01T00:00:00Z' + (i * interval '2 seconds'),
              'h' || (i % 7), CASE WHEN i % 5 = 0 THEN 'warn' ELSE 'info' END,
              CASE WHEN i > 40000 THEN 'c0' ELSE 'c' || (1 + (i % 79)) END,
              'Failed password for u' || (i % 13) || ' from 198.51.100.' || (i % 200),
              '198.51.100.' || (i % 200), CASE WHEN i % 300 = 0 THEN '203.0.113.6' ELSE '10.0.0.' || (i % 50) END,
              CASE WHEN i % 4 = 0 THEN NULL ELSE 1000 + (i % 9000) END, CASE WHEN i % 3 = 0 THEN NULL ELSE 'u' || (i % 13) END
       FROM generate_series(1, $2::int) AS i`, [tenant, N]);
    const base = `FROM security_logs WHERE tenant_id = $1`;

    console.log("  — a bare address");
    const touching = await one(`SELECT count(*) n ${base} AND (source_ip = '203.0.113.6' OR destination_ip = '203.0.113.6')`);
    const bare = await exql(`203.0.113.6 ${W} | stats count`);
    ok(touching > 0 && bare.rows[0].count === touching, `203.0.113.6 | stats count is the ${touching} rows that touch it  [${bare.rows[0].count}]`);
    const bareRows = await exql(`203.0.113.6 ${W}`);
    ok(bareRows.totalCount === touching && bareRows.rows.every((r: any) => r.destinationIp === "203.0.113.6" || r.sourceIp === "203.0.113.6"), "the row search returns those rows and no others");
    const not = await exql(`NOT 203.0.113.6 ${W} | stats count`);
    ok(not.rows[0].count === N - touching, `NOT 203.0.113.6 is every other row  [${not.rows[0].count}]`);

    console.log("  — several statistics at once");
    const truth = (await pool.query(`SELECT category, count(*)::int n, count(distinct "user")::int u, max(port)::int p ${base} GROUP BY 1`, [tenant])).rows;
    const ms = await exql(`logs ${W} | stats count, distinct(user), max(port) by category | head 1000`);
    const byCat = new Map(ms.rows.map((r: any) => [r.category, r]));
    ok(ms.rows.length === truth.length && truth.length === 80, `every group is there  [${ms.rows.length} of ${truth.length}]`);
    ok(truth.every((t: any) => byCat.get(t.category)?.count === t.n), "each count is the database's count");
    ok(truth.every((t: any) => byCat.get(t.category)?.distinct_user === t.u), "each distinct(user) is the database's");
    ok(truth.every((t: any) => byCat.get(t.category)?.max_port === t.p), "each max(port) is the database's");
    ok(!(ms.warnings ?? []).some((w) => /most recent of/.test(w)), "and nothing calls it a sample, because it is not one");
    const msTop = await exql(`logs ${W} | stats count as events, distinct(user) as users by category | sort events desc | head 3`);
    const top3 = [...truth].sort((a: any, b: any) => b.n - a.n).slice(0, 3).map((t: any) => t.n).join();
    ok(msTop.rows.map((r: any) => r.events).join() === top3, `sort | head after it is the real top three  [${msTop.rows.map((r: any) => r.events).join()}]`);
    const msWhere = await exql(`logs ${W} | multistats count as events, max(port) as p by category | where events > 1000`);
    ok(msWhere.rows.length === truth.filter((t: any) => t.n > 1000).length && msWhere.rows.length >= 1, `a where on its alias filters the groups  [${msWhere.rows.length}]`);
    const msAll = await exql(`logs ${W} | stats count, avg(port), min(port), sum(port)`);
    const allTruth = (await pool.query(`SELECT count(*)::int n, round(avg(port),4)::float8 a, min(port)::int mn, sum(port)::float8 s ${base}`, [tenant])).rows[0];
    ok(msAll.rows.length === 1 && msAll.rows[0].count === allTruth.n && msAll.rows[0].min_port === allTruth.mn && msAll.rows[0].sum_port === allTruth.s && Math.abs(msAll.rows[0].avg_port - allTruth.a) < 0.001,
      `with no "by" it is one row over all ${N.toLocaleString("en-US")}  [count ${msAll.rows[0]?.count}]`);

    console.log("  — a where on the count");
    const big = (await pool.query(`SELECT source, count(*)::int n ${base} GROUP BY 1 HAVING count(*) > 8571`, [tenant])).rows;
    const cw = await exql(`logs ${W} | count by source | where count > 8571`);
    ok(cw.rows.length === big.length && big.every((b: any) => cw.rows.find((r: any) => r.source === b.source)?.count === b.n), `count by source | where count > 8571 — ${big.length} sources with the database's counts  [${cw.rows.length}]`);
    const tot = await exql(`logs ${W} | stats count | where count > 5`);
    ok(tot.rows[0]?.count === N, `stats count | where count > 5 is ${N.toLocaleString("en-US")}, not the pool size  [${tot.rows[0]?.count}]`);
    const none = await exql(`logs ${W} | stats count | where count > 99999999`);
    ok(none.rows.length === 0, "and a total that fails the where returns no row");
    const derived = await exql(`logs ${W} | stats count by source | eval k = count / 1000 | where k > 8.571`);
    ok(derived.rows.length === big.length, `a where on an eval of the count is exact too  [${derived.rows.length}]`);

    console.log("  — the group list");
    const cb = await exql(`logs ${W} | count by category`);
    ok(cb.rows.length === 50 && cb.totalCount === 80 && (cb.warnings ?? []).some((w) => /Showing 50 of 80 groups/.test(w)), `80 categories: 50 shown, totalCount 80, and a line saying so  [${cb.rows.length}/${cb.totalCount}]`);
    const cbAll = await exql(`logs ${W} | count by category | head 200`);
    ok(cbAll.rows.length === 80, `| head 200 lists all 80  [${cbAll.rows.length}]`);
    const least = await exql(`logs ${W} | count by category | sort count asc | head 3`);
    const least3 = [...truth].sort((a: any, b: any) => a.n - b.n).slice(0, 3).map((t: any) => t.n).join();
    ok(least.rows.map((r: any) => r.count).join() === least3, `sort count asc | head 3 is the three smallest of all 80  [${least.rows.map((r: any) => r.count).join()} — database ${least3}]`);
    const t10 = await exql(`logs ${W} | top 10 category`);
    ok(t10.rows.length === 10 && t10.rows[0].count === Math.max(...truth.map((t: any) => t.n)), "top 10 is still ten, largest first");

    console.log("  — an aggregate that has to be pooled");
    // A count adds up, so since 2026-12-25 it is read a pool at a time and is exact
    // (tests/a-computed-grouping-counts-every-row.test.ts). A distinct count of
    // slices is not the distinct count: it is still a sample, and still says so.
    const pooled = await exql(`logs ${W} | eval bucket = port % 2 | stats distinct(user) by bucket`);
    ok((pooled.warnings ?? []).some((w) => /Computed over the 50,000 most recent of 60,000 matching rows/.test(w)), `a distinct count grouped by an eval field over 60,000 rows says it read 50,000  [${(pooled.warnings ?? []).join(" | ").slice(0, 90)}]`);
    const counted = await exql(`logs ${W} | eval bucket = port % 2 | count by bucket`);
    ok(counted.rows.reduce((n: number, r: any) => n + r.count, 0) === N && !(counted.warnings ?? []).some((w) => /most recent of/.test(w)), `a count grouped the same way covers all ${N.toLocaleString("en-US")} and says nothing`);
    const small = await exql(`logs ${W} category=c5 | eval bucket = port % 2 | count by bucket`);
    ok(!(small.warnings ?? []).some((w) => /most recent of/.test(w)), "the same query over fewer rows than the pool says nothing");
    const synthetic = await exql(`logs ${W} | makeresults count=5 | stats count`);
    ok(!(synthetic.warnings ?? []).some((w) => /most recent of/.test(w)), "makeresults rows are not a sample of the logs, and are not called one");
    const rex = await exql(`logs ${W} category=c5 | rex "for (?P<who>u\\d+) from" from message | top 3 who`);
    const rexTruth = (await pool.query(`SELECT substring(message from 'for (u[0-9]+) from') w, count(*)::int n ${base} AND category = 'c5' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1`, [tenant])).rows[0];
    ok(rex.rows.length === 3 && rex.rows[0].count === rexTruth.n, `inside the pool a rex | top is exact  [${rex.rows[0]?.count} = ${rexTruth.n}]`);

    console.log("  — a row with no value is in no bucket");
    const bins = await exql(`logs ${W} category=c5 | bin port span=100000 as b | count by b`);
    const withPort = await one(`SELECT count(*) n ${base} AND category = 'c5' AND port IS NOT NULL`);
    const without = await one(`SELECT count(*) n ${base} AND category = 'c5' AND port IS NULL`);
    const zero = bins.rows.find((r: any) => r.b === "0-100000"), nul = bins.rows.find((r: any) => r.b == null);
    ok(without > 0 && zero?.count === withPort && nul?.count === without, `bin port: ${withPort} rows in 0-100000, the ${without} with no port in their own group  [${zero?.count} / ${nul?.count}]`);
  } finally {
    await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenant]).catch(() => {});
    await pool.end();
  }
} else {
  requireLiveDb("an-aggregate-counts-every-matching-row");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} an-aggregate-counts-every-matching-row: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
