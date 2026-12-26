/** ExSIEM — release regression test. */
/**
 * A grouping by a computed field counts every matching row; a pipe argument
 * the engine cannot honour is refused; a long search is not a server fault.
 *
 * The follow-up to tests/an-aggregate-counts-every-matching-row.test.ts. That
 * change made a pooled aggregate SAY it was a sample. Over a week of 436,430
 * events the honest answer to
 *
 *   rex "Failed password for (?P<who>\w+)" | top 5 who
 *
 * was then "no row in the newest 50,000 carries a value" — true, and useless:
 * the table held 26 accounts. A count adds up, so the engine now reads the
 * window one pool at a time and merges (server/exqlSlicedAggregate.ts). The same
 * query answers bob 56, msmith 40, grace 39 — the database's numbers — in about
 * eight seconds.
 *
 *   npx tsx tests/a-computed-grouping-counts-every-row.test.ts
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
const live = process.env.DATABASE_URL !== "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

const { parseExQLQuery, structuredExQLPreflight, executeExQL } = await import("../server/exqlEngine");
const sliced = await import("../server/exqlSlicedAggregate");
const { pipeArgProblems, isJoinableSource, applyJoinPipe, joinPrecedesAggregate } = await import("../server/exqlPipeArgChecks");
const { applyPostProcessing } = await import("../server/exqlEngine") as any;
const { planRowConditions } = await import("../server/exqlAlertFields");
const { PerformanceMonitor } = await import("../server/middleware/performance-monitoring");

console.log("\n1. an argument the engine cannot honour is refused");
{
  const refused = (q: string) => { const r = structuredExQLPreflight(q); return r?.status === 400 ? String(r.body.error) : null; };
  ok(/span "banana" is not a span/.test(refused("logs last 7d | timechart span=banana count") ?? ""), "timechart span=banana (it charted hourly buckets)");
  ok(/is zero/.test(refused("logs last 7d | timechart span=0s count") ?? ""), "timechart span=0s (it charted one-minute buckets)");
  ok(refused("logs last 7d | timechart span=5m count by level") === null && refused("logs last 7d | timechart count") === null, "a real span, and no span at all, pass");
  ok(/needs a field name and an expression/.test(refused("logs last 1d | eval x = | head 1") ?? ""), "eval with nothing after the = (it returned no rows)");
  ok(refused('logs last 1d | eval who = lower(user) | eval label = "a = b"') === null, "a real eval passes, also with = inside a string");
  ok(/"nosuch" is not a source/.test(refused("logs last 1d | join source=nosuch on sourceIp | head 2") ?? ""), "join source=nosuch (it ran a 12-second keyword search for the word)");
  ok(refused("logs last 1d | join source=alerts on sourceIp keep severity") === null && refused("logs last 1d | join source=auth on user") === null, "a first-class source and a log family can be joined");
  ok(/a alerts query cannot be joined/.test(refused("alerts last 6h | join source=logs on sourceIp keep category") ?? ""), "a join on an alerts query — never joined anything — names the form that works");
  ok(isJoinableSource("offenses") && isJoinableSource("LOGS") && !isJoinableSource("banana"), "isJoinableSource");
  ok(pipeArgProblems("where", "where span=banana").length === 0, "the checks read their own command only");
  const { EXQL_EXAMPLES } = await import("../server/exqlSyntaxHelp").then((m: any) => ({ EXQL_EXAMPLES: Object.values(m).flatMap((v: any) => Array.isArray(v) ? v : Array.isArray(v?.examples) ? v.examples : []).filter((e: any) => typeof e?.query === "string") }));
  const bad = EXQL_EXAMPLES.filter((e: any) => structuredExQLPreflight(e.query) !== null);
  ok(EXQL_EXAMPLES.length > 100 && bad.length === 0, `every shipped example still passes the checks  [${EXQL_EXAMPLES.length} examples, ${bad.length} refused${bad[0] ? `: ${bad[0].query}` : ""}]`);
}

console.log("\n2. which queries can be answered a pool at a time");
{
  const plan = (q: string) => sliced.slicePlan(q, (parseExQLQuery(q) as any).pipes);
  const top = plan('logs last 7d | rex "for (?P<who>\\w+) from" from message | top 5 who');
  ok(top?.rank === 5 && /\| count by who \| head 100000$/.test(top.sub) && top.merge === "sum", `top N: every group is counted per slice and ranked once  [${top?.sub.slice(-36)}]`);
  ok(plan("logs last 7d | eval h = strftime(timestamp, \"%H\") | count by h | sort h asc")?.sub.endsWith("| count by h | head 100000"), "the pipes after the aggregate are left for the merged groups");
  ok(plan("logs last 7d | eval k = lower(source) | stats max(port) by k")?.merge === "max" && plan("logs last 7d | eval k = lower(source) | stats min(port) by k")?.merge === "min", "max and min merge as max and min");
  ok(plan("logs last 7d | eval k = lower(source) | stats sum(port) by k")?.merge === "sum", "sum merges as a sum");
  const avg = plan("logs last 7d | eval k = lower(source) | stats avg(port) as ap by k");
  ok(avg?.avgAs === "ap" && /eval __n = if\(isnum\(port\), 1, 0\) \| stats sum\(port\) as __s, sum\(__n\) as __n by k/.test(avg.sub), "an average is carried as its sum and its count of numeric values");
  ok(sliced.finishAverage([{ k: "a", __s: 10, __n: 4 }, { k: "b", __s: 0, __n: 0 }], "ap").map((r: any) => r.ap).join() === "2.5,0", "…and divided once, at the end (no numeric value: 0, as the in-memory average gives)");
  ok(plan("logs last 7d | eval k = lower(source) | stats distinct(user) by k") === null, "a distinct count of slices is not the distinct count: not sliced");
  ok(plan("logs last 7d | eval k = lower(source) | stats p95(port) by k") === null, "nor a percentile");
  ok(plan("logs last 7d | eval big = port * 10 | where big > 4000 | stats count")?.merge === "sum", "a single total after a computed filter merges like one group");
  ok(plan("logs last 7d | dedup user | eval k = lower(source) | count by k") === null, "a dedup before the aggregate reads across rows: not sliced");
  ok(plan("logs last 7d | head 500 | eval k = lower(source) | count by k") === null, "nor a head");
  ok(plan("logs last 7d | streamstats count as n | count by n") === null, "nor a streamstats");
  ok(JSON.stringify(plan("logs last 7d | eval k = lower(source) | stats count, max(port), min(port) by k")?.merge) === '["sum","max","min"]', "several statistics merge column by column when each adds up");
  ok(plan("logs last 7d | eval k = lower(source) | stats count, distinct(user) by k") === null, "…and not at all when one of them does not");
  const { wheresStillToApply } = sliced;
  const ms = { type: "multistats", args: { fns: [{ as: "s" }, { as: "c" }], byFields: ["level"] } };
  ok(wheresStillToApply([{ field: "x" }, { field: "c" }, { field: "level" }], ms).map((f) => f.field).join() === "c,level", "after several statistics only a filter on their output is left to apply");
  ok(wheresStillToApply([{ field: "x" }], undefined).length === 1, "with no multi-statistic pipe every filter still applies");
  ok(plan("logs last 7d | where port > 5") === null, "a query with no aggregate has nothing to merge");
}

console.log("\n3. merging, and where a pool stops");
{
  const m = new Map<string, any>();
  sliced.mergeGroups(m, [{ who: "bob", count: 3 }, { who: null, count: 10 }], "sum");
  sliced.mergeGroups(m, [{ who: "bob", count: 4 }, { who: "eve", count: 1 }, { who: null, count: 5 }], "sum");
  const by = Object.fromEntries([...m.values()].map((r) => [String(r.who), r.count]));
  ok(by.bob === 7 && by.eve === 1 && by.null === 15, `counts add up across slices, the no-value group too  [${JSON.stringify(by)}]`);
  const mx = new Map<string, any>();
  sliced.mergeGroups(mx, [{ k: "a", level: "warn", max_port: 80 }], "max");
  sliced.mergeGroups(mx, [{ k: "a", level: "warn", max_port: 443 }, { k: "a", level: "info", max_port: 22 }, { k: "a", level: "warn", max_port: null }], "max");
  ok([...mx.values()].find((r) => r.level === "warn").max_port === 443 && mx.size === 2, "a two-field key is one group; max keeps the larger and ignores a missing value");

  const at = (ms: number) => ({ timestamp: new Date(1_800_000_000_000 + ms) });
  const pool = [at(50), at(40), at(40), at(30), at(30), at(30)];
  const fit = sliced.fitPool(pool, 6, { window: { start: new Date(0), end: new Date(), fit: true } });
  ok(fit.rows.length === 3 && fit.cut?.getTime() === 1_800_000_000_030, `a full pool is cut back to the rows newer than the oldest instant it reached  [${fit.rows.length} kept]`);
  ok(sliced.fitPool(pool, 7, { window: { start: new Date(0), end: new Date(), fit: true } }).cut === undefined, "a pool that is not full held everything: no cut");
  ok(sliced.fitPool(pool, 6, undefined).rows.length === 6, "and an ordinary query's pool is never cut");
  const oneInstant = sliced.fitPool([at(7), at(7), at(7)], 3, { window: { start: new Date(0), end: new Date(), fit: true } });
  ok(oneInstant.rows.length === 0 && !!oneInstant.cut, "a pool that is one instant keeps nothing (the caller then gives up and the sample stands)");
}

console.log("\n4. a where on a count, for alerts and offenses");
{
  const pipes = (q: string) => (parseExQLQuery(q) as any);
  const a = pipes("alerts | count by severity | where count > 5");
  const plan = planRowConditions("alerts", a.filters, a.pipes);
  ok(plan.refusal === null && plan.sqlPipes.length === 0, "`alerts | count by severity | where count > 5` is not an unknown alert field");
  const b = pipes("alerts | where bogus = 1 | count by severity");
  ok(!!planRowConditions("alerts", b.filters, b.pipes).refusal, "a where on an unknown field BEFORE the aggregate is still refused");
  const c = pipes("offenses | count by status | where status = open");
  ok(planRowConditions("offenses", c.filters, c.pipes).sqlPipes.length === 1, "a where on the row's own field stays a row condition wherever it is written");
}

console.log("\n5. a search the analyst asked for is not a server fault");
{
  ok(PerformanceMonitor.verySlowThresholdFor("POST /exql/execute") === 75_000, "POST /exql/execute may take as long as the search is allowed to, plus a margin");
  ok(PerformanceMonitor.verySlowThresholdFor("POST /api/logs/ai-search") === 75_000, "…and Log Search");
  ok(PerformanceMonitor.verySlowThresholdFor("GET /api/alerts") === 5_000 && PerformanceMonitor.verySlowThresholdFor("GET /api/exql/syntax") === 5_000, "every other endpoint keeps five seconds");
  ok(sliced.SLICE_MAX_MS < 75_000, "the search's own bound is inside that margin");
}

console.log("\n6. a join is applied before the aggregate that follows it");
{
  const right = [{ sourceIp: "10.0.0.1", severity: "high", title: "a" }, { sourceIp: "", severity: "critical", title: "no key" }, { sourceIp: null, severity: "critical", title: "no key" }];
  const left = [{ sourceIp: "10.0.0.1", n: 1 }, { sourceIp: "10.0.0.2", n: 2 }, { sourceIp: null, n: 3 }, { sourceIp: "", n: 4 }];
  const joined = applyJoinPipe(left, { args: { onField: "sourceIp", keepFields: ["severity"], rightRows: right } });
  ok(joined[0].join_severity === "high" && !("join_title" in joined[0]), "a matching row gets join_<field> for the kept fields");
  ok(!("join_severity" in joined[1]), "a row with no match is left as it was");
  ok(!("join_severity" in joined[2]) && !("join_severity" in joined[3]), "a row with no value for the key matches nothing — it used to match the right-hand row that had none");
  ok(applyJoinPipe(left, { args: { onField: "sourceIp", keepFields: [], rightRows: [] } }) === left, "with nothing on the right the rows pass through");
  const pipes = (q: string) => (parseExQLQuery(q) as any).pipes as any[];
  const before = pipes("logs last 1d | join source=alerts on sourceIp keep severity | count by join_severity");
  const after = pipes("logs last 1d | count by sourceIp | join source=alerts on sourceIp keep severity");
  ok(joinPrecedesAggregate(before, before[0]) && !joinPrecedesAggregate(after, after[1]), "a join written before the aggregate is the one applied before it");
  if (typeof applyPostProcessing === "function") {
    const q = pipes("logs last 1d | join source=alerts on sourceIp keep severity | where join_severity is_not_null | stats count by join_severity");
    q.find((p: any) => p.type === "join").args.rightRows = right;
    const rows = Array.from({ length: 10 }, (_, i) => ({ sourceIp: i < 4 ? "10.0.0.1" : i < 8 ? "10.0.0.9" : null, message: "m" }));
    const out = applyPostProcessing(rows, q);
    ok(out.length === 1 && out[0].join_severity === "high" && out[0].count === 4, `join | where join_severity is_not_null | stats count by join_severity counts the 4 joined rows  [${JSON.stringify(out)}]`);
    const q2 = pipes("logs last 1d | join source=alerts on sourceIp keep severity | stats count by join_severity");
    q2.find((p: any) => p.type === "join").args.rightRows = right;
    const out2 = applyPostProcessing(rows, q2);
    const by = Object.fromEntries(out2.map((r: any) => [String(r.join_severity ?? null), r.count]));
    ok(by.high === 4 && by.null === 6 && !("critical" in by), `without the where: high 4, no value 6 — and no group invented from a keyless right-hand row  [${JSON.stringify(by)}]`);
  } else ok(false, "applyPostProcessing is exported for this check"); // exported for this gate
  const plan = sliced.slicePlan("logs last 7d | join source=alerts on sourceIp keep severity | count by join_severity", before);
  ok(!!plan && /join source=alerts/.test(plan.sub), "and a join before a count can be read a pool at a time");
}

console.log("\n7. against a tenant bigger than the pool");
if (live && requireLiveDb("a-computed-grouping-counts-every-row")) {
  const pg = (await import("pg")).default;
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const S = randomUUID().slice(0, 8);
  const tenant = `sliced-${S}`;
  const N = 120_000;
  const W = "from 2026-06-01T00:00:00Z to 2026-06-03T00:00:00Z";
  const exql = async (q: string) => { const r = await executeExQL(q, tenant); if (!r.success) throw new Error(`${q} → ${r.error}`); return r; };
  const sampledNote = (r: any) => (r.warnings ?? []).some((w: string) => /most recent of/.test(w));
  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, tenant, `s-${S}@example.test`]);
    // 120,000 rows in clusters of 100 that share one instant, so every place a
    // pool stops is inside a cluster. The accounts in the message are NOT evenly
    // spread: "zed" exists only in the oldest 5,000 rows, far outside the newest
    // 50,000.
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, port)
       SELECT gen_random_uuid(), $1, timestamp '2026-06-01T00:00:00Z' + ((i / 100) * interval '90 seconds'),
              'Host-' || (i % 9), 'info', 'authentication',
              'Failed password for ' || CASE WHEN i <= 5000 THEN 'zed' ELSE 'u' || (i % 17) END || ' from 198.51.100.' || (i % 250) || ' port 22',
              '198.51.100.' || (i % 250), CASE WHEN i % 5 = 0 THEN NULL ELSE 1000 + (i % 7000) END
       FROM generate_series(1, $2::int) AS i`, [tenant, N]);
    const base = `FROM security_logs WHERE tenant_id = $1`;
    const groups = async (expr: string, agg = "count(*)::int") => new Map((await pool.query(`SELECT ${expr} k, ${agg} n ${base} GROUP BY 1`, [tenant])).rows.map((r: any) => [r.k, Number(r.n)]));

    console.log("  — rex | top");
    const whoTruth = await groups(`substring(message from 'for ([a-z0-9]+) from')`);
    const top = await exql(`logs ${W} | rex "for (?P<who>[a-z0-9]+) from" from message | top 20 who`);
    ok(top.rows.length === whoTruth.size && whoTruth.size === 18, `every account is found  [${top.rows.length} of ${whoTruth.size}]`);
    ok(top.rows.every((r: any) => whoTruth.get(r.who) === r.count), "each with the database's count");
    ok(top.rows.find((r: any) => r.who === "zed")?.count === 5000, `"zed" — only in the oldest rows, outside any newest-50,000 sample — is counted  [${top.rows.find((r: any) => r.who === "zed")?.count}]`);
    ok(top.rows.reduce((n: number, r: any) => n + r.count, 0) === N, `the counts add up to all ${N.toLocaleString("en-US")} rows: no row lost or read twice where a pool stopped`);
    ok(!sampledNote(top) && top.sampled === undefined, "and the result is not called a sample, because it is not one");
    const top3 = await exql(`logs ${W} | rex "for (?P<who>[a-z0-9]+) from" from message | top 3 who`);
    const want3 = [...whoTruth.values()].sort((a, b) => b - a).slice(0, 3).join();
    ok(top3.rows.length === 3 && top3.rows.map((r: any) => r.count).join() === want3, `top 3 is the three largest of the whole  [${top3.rows.map((r: any) => r.count).join()}]`);
    const rare = await exql(`logs ${W} | rex "for (?P<who>[a-z0-9]+) from" from message | rare 1 who`);
    ok(rare.rows.length === 1 && rare.rows[0].who === "zed", `rare 1 is the least common of the whole  [${rare.rows[0]?.who}]`);

    console.log("  — eval | count by, and what follows it");
    const hostTruth = await groups("lower(source)");
    const cb = await exql(`logs ${W} | eval h = lower(source) | count by h | sort h asc`);
    ok(cb.rows.length === 9 && cb.rows.every((r: any) => hostTruth.get(r.h) === r.count) && cb.rows[0].h === "host-0", `count by an eval field, then sort  [${cb.rows.length} hosts, first ${cb.rows[0]?.h}]`);
    const cw = await exql(`logs ${W} | eval h = lower(source) | count by h | where count > 13333`);
    ok(cw.rows.length === [...hostTruth.values()].filter((n) => n > 13333).length && cw.rows.length > 0 && cw.rows.length < 9, `…then a where on the count  [${cw.rows.length}]`);
    const filtered = await exql(`logs ${W} | eval h = lower(source) | where h = "host-3" | count by h`);
    ok(filtered.rows.length === 1 && filtered.rows[0].count === hostTruth.get("host-3"), "a where on the eval field BEFORE the count is a row filter in every slice");

    console.log("  — max, min and sum");
    const mx = await groups("lower(source)", "max(port)"), mn = await groups("lower(source)", "min(port)"), sm = await groups("lower(source)", "sum(port)");
    const rmx = await exql(`logs ${W} | eval h = lower(source) | stats max(port) by h`);
    const rmn = await exql(`logs ${W} | eval h = lower(source) | stats min(port) by h`);
    const rsm = await exql(`logs ${W} | eval h = lower(source) | stats sum(port) by h`);
    ok(rmx.rows.length === 9 && rmx.rows.every((r: any) => mx.get(r.h) === r.max_port), "stats max(port) by an eval field");
    ok(rmn.rows.length === 9 && rmn.rows.every((r: any) => mn.get(r.h) === r.min_port), "stats min(port)");
    ok(rsm.rows.length === 9 && rsm.rows.every((r: any) => sm.get(r.h) === r.sum_port), "stats sum(port)");

    console.log("  — what is not sliced still says so");
    const av = await groups("lower(source)", "round(avg(port), 4)::float8");
    const ravg = await exql(`logs ${W} | eval h = lower(source) | stats avg(port) by h`);
    ok(ravg.rows.length === 9 && ravg.rows.every((r: any) => Math.abs(av.get(r.h)! - r.avg_port) < 0.0002) && !sampledNote(ravg), "stats avg(port) by an eval field is the average of every row");
    const all = (await pool.query(`SELECT lower(source) k, count(*)::int c, max(port)::int m ${base} AND port * 2 > 4000 GROUP BY 1`, [tenant])).rows;
    const multi = await exql(`logs ${W} | eval h = lower(source) | eval twice = port * 2 | where twice > 4000 | stats count as c, max(port) as m by h`);
    ok(multi.rows.length === all.length && all.every((a: any) => { const r = multi.rows.find((x: any) => x.h === a.k); return r && r.c === a.c && r.m === a.m; }) && !sampledNote(multi),
      `a filter on a computed field, then several statistics — it returned no row at all  [${multi.rows.length} groups]`);
    const tot = await exql(`logs ${W} | eval twice = port * 2 | where twice > 4000 | stats count`);
    ok(tot.rows[0]?.count === all.reduce((n: number, a: any) => n + a.c, 0), `…and then a single total  [${tot.rows[0]?.count}]`);
    const dc = await exql(`logs ${W} | eval h = lower(source) | stats distinct(port) by h`);
    ok(sampledNote(dc) && dc.sampled?.read === 50_000 && dc.sampled?.matched === N, `a distinct count keeps the sample and its warning  [${dc.sampled?.read} of ${dc.sampled?.matched}]`);
    const small = await exql(`logs from 2026-06-01T00:00:00Z to 2026-06-01T01:00:00Z | eval h = lower(source) | count by h`);
    ok(!sampledNote(small) && small.rows.reduce((n: number, r: any) => n + r.count, 0) === 4099, `a window that fits the pool is one run, as before  [${small.rows.reduce((n: number, r: any) => n + r.count, 0)} rows]`);
  } finally {
    await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenant]).catch(() => {});
    await pool.end();
  }
} else {
  requireLiveDb("a-computed-grouping-counts-every-row");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-computed-grouping-counts-every-row: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
