/** ExSIEM — release regression test. */
/**
 * A statistic answers what was asked — or the query is refused.
 *
 * Found on 2026-12-28 by asking the engine for answers that were already
 * known, over events in PostgreSQL and in the archive. Each of these answered
 * 200 with a result for a different question, and no warning:
 *
 *   stats count by port | stats count         the 971 port groups — the second
 *                                             aggregate was dropped
 *   timechart span=1h avg(port)               the number of events per hour, for
 *                                             avg, sum, max, dc and p95 alike
 *   stats min(timestamp), max(timestamp)      0 and 0; over an archived range,
 *                                             0 and 1781407863192
 *   stats count(user)                         every event, the 9% with no user
 *                                             included
 *   stats blah by category                    counts, under the heading "count"
 *   stats avg(port)                           "498.45" in quotes; beside another
 *                                             statistic, 498.4493
 *   stats avg(bytes)                          a column named avg_np.network.bytes
 *   stats avg(port), sum(port) [archived]     the resident events only
 *
 * Real PostgreSQL rows and real Parquet objects under a temporary cold root.
 * Every expectation is worked out here from the seeded rows.
 *
 *   DATABASE_URL=… npx tsx tests/a-statistic-answers-what-was-asked.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.NODE_ENV ??= "test";
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_COLD_MASTER_KEY ??= "y".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
delete process.env.CLICKHOUSE_URL;
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-stat-asked-"));
process.env.COLD_STORAGE_PATH = COLD;

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const j = (v: unknown) => JSON.stringify(v);

const { chainOf, chainProblems, numbersKept, runChain } = await import("../server/exqlChainedAggregate");
const { chartValue, addValue, addParts, noParts, numericSql, chartCells, partsFromRow } = await import("../server/exqlChartValue");
const { statCell, timeStatLabels, asTime, timesWritten, statNumber, timeSql } = await import("../server/exqlTimeStatistics");
const { pipeArgProblems } = await import("../server/exqlPipeArgChecks");
const { weightedStat, tablePlan, chartPlan } = await import("../server/exqlArchiveStatistics");

console.log("\n1. A query that aggregates twice is split at the second aggregate");
{
  const a = chainOf(`logs last 7d | stats count by port | stats count`);
  ok(a && a.head === "logs last 7d | stats count by port | head 10000" && j(a.stages) === j([["stats count"]]) && a.all, `the first aggregate is asked for every group  [${a?.head}]`);
  const b = chainOf(`logs | where port > 1 | count by user | where count > 60 | sort count desc | stats count as n, sum(count) | eval k = n * 2`);
  ok(b && /count by user \| where count > 60 \| sort count desc \| head 10000$/.test(b.head) && j(b.stages) === j([["stats count as n, sum(count)", "eval k = n * 2"]]), "pipes between the two stay with the first; pipes after the second stay with it");
  const c = chainOf(`logs | stats count by port | sort count desc | head 10 | stats sum(count)`);
  ok(c && !c.all && !/head 10000/.test(c.head) && /head 10$/.test(c.head), "a limit the query sets itself is kept");
  const d = chainOf(`logs | stats count by a, b | stats count by a | stats count`);
  ok(d && d.stages.length === 2, "three aggregates are two stages after the first");
  ok(chainOf(`logs | stats count by port | sort count desc`) === null && chainOf(`logs | where a = "x | stats count" | stats count`) === null && chainOf(`logs last 1h`) === null, "one aggregate is not a chain — nor is the word inside a quoted value");
  ok(chainOf(`logs | timechart span=1h count | stats sum(count)`) !== null && chainOf(`logs | stats count by a | timechart span=1h count`) === null, "an aggregate may follow a timechart; a timechart after an aggregate is not run as one");
  ok(chainProblems(`logs | stats count by a | timechart span=1h count`).length === 1 && chainProblems(`logs | timechart span=1h count | stats sum(count)`).length === 0 && chainProblems(`logs | stats count`).length === 0, "a timechart after an aggregate is refused: groups have no time to bucket");
  ok(j(numbersKept([{ n: 3, k: "a" }, { n: 167, k: "b" }, { n: null, k: "c" }], [{ n: "3", ports: 2, k: "a" }, { n: "167", ports: 1, k: "b" }])) === j([{ n: 3, ports: 2, k: "a" }, { n: 167, ports: 1, k: "b" }]), "a group key that was a number is a number again");
  ok(numbersKept([{ n: "3" }], [{ n: "3" }])[0].n === "3" && numbersKept([{ n: 3 }, { n: "x" }], [{ n: "3" }])[0].n === "3", "a column that held text is left as text");
  // runChain: the engine answers the first part; the stages run over its rows.
  const calls: string[] = [];
  const res: any = await runChain(`logs | stats count by port | stats count`, a!, {
    execute: async (q) => { calls.push(q); return { success: true, rows: Array.from({ length: 10_000 }, (_, i) => ({ port: i, count: 1 })), totalCount: 10_000, warnings: ["Showing 50 of 971 groups — add \"| head N\" to list more.", "kept"], aggregation: {}, plan: { tiers: ["hot_warm", "cold_parquet"] } } as any; },
    pipes: () => [{ type: "stats" }], run: (rows) => [{ count: rows.length }],
  });
  ok(calls.length === 1 && calls[0] === a!.head && j(res.rows) === j([{ count: 10_000 }]) && res.totalCount === 1 && j(res.columns) === j(["count"]) && !("aggregation" in res) && res.plan?.tiers?.length === 2, "the result is the last stage's rows, with the first part's tier receipt");
  ok(res.warnings.length === 2 && res.warnings[0] === "kept" && /10,000 largest were read/.test(res.warnings[1]), `the 50-group notice goes; a first aggregate that filled its read limit is said  [${res.warnings[1]}]`);
  const failedHead: any = await runChain(`q`, a!, { execute: async () => ({ success: false, error: "no" } as any), pipes: () => [], run: (r) => r });
  ok(failedHead.success === false && failedHead.error === "no", "a first part that fails is the failure");
}

console.log("\n2. A timechart's value: four numbers that add up");
{
  const p = noParts();
  for (const v of [5, "7", null, "", "abc", 2.5, new Date(NaN)]) addValue(p, v);
  ok(p.n === 3 && p.s === 14.5 && p.lo === 2.5 && p.hi === 7, `numbers, and text that is a number, are read; null, empty and words are not  [${j(p)}]`);
  const q = noParts(); addValue(q, 100); addParts(p, q); addParts(p, noParts());
  ok(p.n === 4 && p.s === 114.5 && p.lo === 2.5 && p.hi === 100, "two tiers' buckets add; an empty one changes nothing");
  ok(chartValue("sum", p) === 114.5 && chartValue("avg", p) === 28.625 && chartValue("min", p) === 2.5 && chartValue("max", p) === 100, "sum, avg, min, max");
  ok(chartValue("avg", noParts()) === null && chartValue("min", noParts()) === null && chartValue("max", noParts()) === null && chartValue("sum", noParts()) === 0, "a bucket with no number has no average, minimum or maximum — null, not 0");
  ok(j(chartCells({ fn: "avg", fnLabel: "avg_bytes" }, p)) === j({ avg_bytes: 28.625 }) && j(chartCells({ fn: "count" }, p)) === "{}" && j(Object.keys(chartCells({ fn: "parts" }, p))) === j(["__s", "__n", "__lo", "__hi"]), "a row carries the statistic under its label; the engine's own request carries the four numbers");
  ok(partsFromRow({ count: 1 }) === null && j(partsFromRow({ __s: 3, __n: 2, __lo: 1, __hi: 2 })) === j({ s: 3, n: 2, lo: 1, hi: 2 }), "a row without the four numbers is not a bucket of them");
  ok(/CASE WHEN \("port"\)::text ~ /.test(numericSql(`"port"`)) && /::float8 END/.test(numericSql(`"port"`)), "the SQL reads a value as a number only when it is one");
  const { parseExQLCached } = await import("../server/exqlEngine");
  const pipesOf = (q: string) => parseExQLCached(q).pipes as any[];
  const tc = pipesOf(`logs | timechart span=1h avg(bytes) by category`)[0];
  ok(tc.args.fn === "avg" && tc.args.fnField && tc.args.fnLabel === "avg_bytes" && tc.args.byField === "category" && tc.args.spanMinutes === 60, `the parser reads the function, its field and the label as written  [${j(tc.args)}]`);
  ok(pipesOf(`logs | timechart span=1h count by max`)[0].args.fn === "count" && pipesOf(`logs | timechart span=1h`)[0].args.fn === "count", "a grouping field named like a function is not the function");
  const cp = chartPlan(`logs last 90d | where port > 5 | timechart span=1d avg(port) by category | head 3`, pipesOf(`logs last 90d | where port > 5 | timechart span=1d avg(port) by category | head 3`));
  ok(cp?.value?.fn === "avg" && cp.value.label === "avg_port" && / \| timechart span=1440m parts\(port\) by category$/.test(cp.sub), `across tiers the resident share is asked for the four numbers  [${cp?.sub}]`);
  const refuse = (seg: string) => pipeArgProblems("timechart", seg).join(" ");
  ok(/not something it charts/.test(refuse("timechart span=1h dc(user)")) && /not something it charts/.test(refuse("timechart span=1h p95(port)")) && /not something it charts/.test(refuse("timechart span=1h max")) && /not something it charts/.test(refuse("timechart span=1h count(user)")), "dc, a percentile, a function with no field: refused, not counted");
  ok(/avg works on numbers and user is text/.test(refuse("timechart span=1h avg(user)")), "a value of a text column: refused");
  ok(refuse("timechart span=1h") === "" && refuse("timechart span=1h count") === "" && refuse("timechart count by level") === "" && refuse("timechart span=5m sum(bytes) by category") === "" && refuse("timechart span=1h max( port )") === "", "a count, and sum/avg/min/max of a field, are accepted");
}

console.log("\n3. A statistic that is not one, and a count of a field");
{
  const refuse = (seg: string) => pipeArgProblems("stats", seg).join(" ");
  ok(/"blah" is not a statistic/.test(refuse("stats blah by category")), `a word that is not a statistic is refused  [${refuse("stats blah by category")}]`);
  ok(/sum needs a field/.test(refuse("stats sum by level")) && /dc needs a field/.test(refuse("stats count, dc by level")), "a statistic of a field, written without one, is refused");
  for (const fine of ["stats count", "stats count by category", "stats count as n by user, category", "stats count, avg(port) as a by category", "stats count avg(port) max(port)", "stats count(*) by level", "stats count() by level",
    "stats dc(user) as users, values(category) by level", "stats p95(network.bytes), median(port)", "stats count by count"]) ok(refuse(fine) === "", `accepted: ${fine}`);
  ok(weightedStat("count", [[null, 4], ["x", 1], ["", 2]]) === 3 && weightedStat("count", [[1, 7]]) === 7, "count(field) from a table: the events that carry the field");
  const { computeStatValue, parseExQLCached } = await import("../server/exqlEngine");
  ok(computeStatValue("count", ["a", null, undefined, "", 0]) === 3 && computeStatValue("count", [{ a: 1 }, { a: null }]) === 2, "count(field) in memory: null is not counted, an empty string and 0 are; a count of rows counts rows");
  const pipesOf = (q: string) => parseExQLCached(q).pipes as any[];
  const tp = (q: string) => tablePlan(q, pipesOf(q));
  ok(tp(`logs last 90d | stats count(user), count, dc(port)`)?.fns.map((f) => f.column).join() === "0,,1", "count(user) reads the user column of the table; count reads none");
  ok(tp(`logs last 90d | stats avg(port), sum(port)`) !== null && tp(`logs last 90d | stats count, avg(port) by category`) !== null, "an average beside another statistic is worked out from the table (it fell between the two plans)");
  ok(tp(`logs last 90d | stats sum(port), min(port), count by category`) === null && tp(`logs last 90d | stats avg(port) by category`) === null, "what adds up as written, and an average alone, are merged directly");
}

console.log("\n4. First seen and last seen are times");
{
  const d = new Date("2026-06-01T10:00:00.250Z");
  ok(statCell({ timestamp: d }, "timestamp", "min") === d.getTime() && statCell({ timestamp: "2026-06-01T10:00:00.250Z" }, "timestamp", "max") === d.getTime(), "a time is read as milliseconds for min and max");
  ok(statCell({ timestamp: d }, "timestamp", "values") === d && statCell({ port: 5 }, "port", "min") === 5 && statCell({ timestamp: null }, "timestamp", "min") === null, "any other statistic, and any other field, reads the value as it is");
  ok(timeSql("min", "timestamp", `"timestamp"`) === `(extract(epoch from "timestamp") * 1000)::bigint` && timeSql("avg", "timestamp", `"timestamp"`) === `"timestamp"` && timeSql("max", "port", `"port"`) === `"port"` && timeSql("min", "timestamp", null) === null, "PostgreSQL reads it as milliseconds too — for min, max and range of a time field only");
  ok(asTime(d.getTime()) === d.toISOString() && asTime(String(d.getTime())) === d.toISOString() && asTime(d) === d.toISOString() && asTime(0) === null && asTime("2026-06-01T10:00:00.250Z") === "2026-06-01T10:00:00.250Z", "milliseconds, in either form, and a Date are written as ISO-8601; 0 — nothing to take the minimum of — is null, not 1970");
  const { parseExQLCached } = await import("../server/exqlEngine");
  const labels = (q: string) => timeStatLabels(parseExQLCached(q).pipes as any[]);
  ok(j(labels(`logs | stats min(timestamp) as first, max(timestamp), count, max(port) by user`)) === j(["first", "max_timestamp"]) && j(labels(`logs | stats max(timestamp)`)) === j(["max_timestamp"]) && j(labels(`logs | stats max(timestamp) as last by user`)) === j(["last"]), "the columns that are a time are known from the query");
  ok(labels(`logs | stats range(timestamp), avg(port)`).length === 0 && labels(`logs | stats max(port)`).length === 0, "a range of time is a duration, and a maximum of anything else is a number: neither is rewritten");
  const out = timesWritten({ success: true, rows: [{ user: "a", last: d.getTime(), n: 3 }, { user: "b", last: 0, n: 0 }] }, parseExQLCached(`logs | stats max(timestamp) as last, count as n by user`).pipes as any[]);
  ok(j(out.rows) === j([{ user: "a", last: d.toISOString(), n: 3 }, { user: "b", last: null, n: 0 }]), "a result's time columns are written; the others are untouched");
  ok(statNumber("avg", "498.4493") === 498.4493 && statNumber("sum", "992911") === 992911 && statNumber("values", "1, 2") === "1, 2" && statNumber("first", "7") === "7" && statNumber("avg", 5) === 5 && statNumber("avg", "498.44934") === 498.4493, "a number PostgreSQL sent as text is a number, to four places; a text statistic stays text");
}

if (!requireLiveDb("the statistics exercise")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const { executeExQL, validateExQL, computeStatValue } = await import("../server/exqlEngine");
const { __setArchiveLimitsForTests } = await import("../server/exqlArchiveAggregate");
const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `statasked-${randomUUID().slice(0, 8)}`;
type Row = { id: string; ts: number; category: string; user: string | null; port: number | null; bytes: number | null };
const CATS = ["authentication", "network", "application"];
const mk = (id: string, ts: number, i: number): Row => ({
  id, ts, category: CATS[i % 3], user: i % 11 === 0 ? null : `user${(i * 7) % 43}`, port: i % 13 === 0 ? null : ((i * 31) % 997) + (i % 3),
  bytes: i % 5 === 0 ? null : ((i * 37) % 1000 + 1) * 400_000_000, // larger than a numeric(10,2) holds
});

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [TENANT, "statistics gate", `${TENANT}@example.test`]);
  const now = Date.now();
  const hot: Row[] = Array.from({ length: 3_000 }, (_, i) => mk(`${TENANT}-h${i}`, now - (i + 1) * 20_000, i));
  const tA = now - 200 * 864e5, tC = now - 90 * 864e5;
  const a: Row[] = Array.from({ length: 6_000 }, (_, i) => mk(`${TENANT}-a${i}`, tA + i * 60_000, i + 5));
  const c: Row[] = Array.from({ length: 2_500 }, (_, i) => mk(`${TENANT}-c${i}`, tC + i * 30_000, i + 2));
  const doc = (r: Row) => (r.bytes === null ? {} : { network: { bytes: r.bytes } });
  for (let i = 0; i < hot.length; i += 500) {
    const part = hot.slice(i, i + 500), vals: any[] = [], ph: string[] = [];
    part.forEach((r, k) => { const n = k * 8; ph.push(`($${n + 1},$${n + 2},$${n + 3},'statasked','info',$${n + 4},$${n + 5},$${n + 6},$${n + 7},$${n + 8}::jsonb)`); vals.push(r.id, TENANT, new Date(r.ts).toISOString(), r.category, `m ${r.id}`, r.user, r.port, JSON.stringify(doc(r))); });
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", port, normalized_payload) VALUES ${ph.join(",")}`, vals);
  }
  const { writeParquet } = await import("../server/parquetColdWriter");
  const put = async (name: string, rows: Row[]) => {
    const key = `statasked/${TENANT}-${name}.parquet`;
    fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
    await writeParquet(rows.map((r) => ({ id: r.id, tenantId: TENANT, timestamp: new Date(r.ts), source: "statasked", level: "info", category: r.category, message: `m ${r.id}`, user: r.user, port: r.port, normalizedPayload: doc(r), rawPayload: {} })) as any,
      { outputPath: path.join(COLD, key), compression: "BROTLI" });
    await pool.query(
      `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
       VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','brotli',$6,false)`,
      [TENANT, key, rows.length, new Date(rows[0].ts).toISOString(), new Date(rows[rows.length - 1].ts).toISOString(), fs.statSync(path.join(COLD, key)).size]);
  };
  await put("a", a); await put("c", c);
  __setArchiveLimitsForTests({ page: 10_000 });

  const ALL = [...hot, ...a, ...c];
  const DAY = `last 12h`, YEAR = `after ${new Date(tA - 864e5).toISOString()} before ${new Date(now + 60_000).toISOString()}`;
  const run = async (q: string) => await executeExQL(q, TENANT, 0) as any;
  const refused = (q: string) => (validateExQL(q) as any).argErrors as string[];
  const merged = (r: any) => r.success && r.plan?.tiers?.includes("cold_parquet") && !r.plan?.incomplete;
  const tally = <T,>(rows: Row[], f: (r: Row) => T) => { const m = new Map<T, number>(); for (const r of rows) m.set(f(r), (m.get(f(r)) ?? 0) + 1); return m; };
  const sum = (xs: Array<number | null>) => xs.reduce<number>((x, y) => x + (y ?? 0), 0);
  const near = (got: unknown, want: number) => typeof got === "number" && Math.abs(got - want) <= 1e-4 * Math.max(1, Math.abs(want));

  console.log("\n5. An aggregate of an aggregate, over PostgreSQL and the archive");
  {
    const ports = tally(ALL, (r) => r.port).size, users = tally(ALL, (r) => r.user);
    const r1 = await run(`logs ${YEAR} | stats count by port | stats count`);
    ok(merged(r1) && j(r1.rows) === j([{ count: ports }]), `stats count by port | stats count → the number of ports, ${ports}  [${j(r1.rows).slice(0, 80)}]`);
    const busy = [...users.values()].filter((n) => n > 250).length;
    const r2 = await run(`logs ${YEAR} | stats count by user | where count > 250 | stats count`);
    ok(merged(r2) && j(r2.rows) === j([{ count: busy }]) && busy > 0 && busy < users.size, `how many users sent more than 250 events: ${busy} of ${users.size}  [${j(r2.rows)}]`);
    const r3 = await run(`logs ${YEAR} | count by port | stats sum(count), max(count)`);
    ok(r3.rows[0]?.sum_count === ALL.length && r3.rows[0]?.max_count === Math.max(...tally(ALL, (r) => r.port).values()), `count by port | stats sum(count), max(count)  [${j(r3.rows)}]`);
    const top5 = [...users.values()].sort((x, y) => y - x).slice(0, 5).reduce((x, y) => x + y, 0);
    const r4 = await run(`logs ${YEAR} | top 5 user | stats sum(count)`);
    ok(j(r4.rows) === j([{ sum_count: top5 }]), `top 5 user | stats sum(count) → ${top5}  [${j(r4.rows)}]`);
    const r5 = await run(`logs ${YEAR} | stats count by user, category | stats count as categories, sum(count) as events by user | sort events desc | head 1`);
    const top = [...users].sort((x, y) => y[1] - x[1])[0];
    ok(r5.rows.length === 1 && r5.rows[0].events === top[1] && r5.rows[0].categories === new Set(ALL.filter((r) => r.user === top[0]).map((r) => r.category)).size, `a second grouping, sorted and cut  [${j(r5.rows)}]`);
    const r6 = await run(`logs ${YEAR} | stats count as n by port | stats count as ports by n | sort n desc | head 1`);
    const byN = tally([...tally(ALL, (r) => r.port).values()].map((n) => ({ port: n } as any)), (r) => r.port);
    const biggest = Math.max(...byN.keys() as any);
    ok(r6.rows[0]?.n === biggest && r6.rows[0]?.ports === byN.get(biggest), `a count used as a group key sorts as a number: the largest is ${biggest}  [${j(r6.rows)}]`);
    const r7 = await run(`logs ${YEAR} | timechart span=1d count | stats sum(count), count`);
    ok(r7.rows[0]?.sum_count === ALL.length && r7.rows[0]?.count === tally(ALL, (r) => Math.floor(r.ts / 864e5)).size, `timechart | stats: the events and the number of days with any  [${j(r7.rows)}]`);
    const r8 = await run(`logs ${YEAR} | stats count by port | stats count | stats count`);
    ok(j(r8.rows) === j([{ count: 1 }]), "three aggregates");
    ok(refused(`logs ${YEAR} | stats count by category | timechart span=1h count`).some((e) => /no time to bucket/.test(e)), "a timechart after an aggregate is refused");
  }

  console.log("\n6. A timechart of a value, bucket by bucket");
  {
    const D = 864e5;
    const per = (rows: Row[], f: (xs: number[]) => number | null) => {
      const m = new Map<string, Row[]>();
      for (const r of rows) { const k = new Date(Math.floor(r.ts / D) * D).toISOString(); (m.get(k) ?? m.set(k, []).get(k)!).push(r); }
      return [...m].sort().map(([k, v]) => ({ _bucket: k, count: v.length, v: f(v.map((r) => r.port).filter((x): x is number => x != null)) }));
    };
    const same = (got: any[], want: Array<{ _bucket: string; count: number; v: number | null }>, label: string) =>
      got.length === want.length && want.every((w, i) => got[i]._bucket === w._bucket && got[i].count === w.count && (w.v === null ? got[i][label] === null : near(got[i][label], w.v)));
    for (const [fn, f] of [
      ["avg", (xs: number[]) => (xs.length ? sum(xs) / xs.length : null)], ["sum", (xs: number[]) => sum(xs)],
      ["min", (xs: number[]) => (xs.length ? Math.min(...xs) : null)], ["max", (xs: number[]) => (xs.length ? Math.max(...xs) : null)],
    ] as Array<[string, (xs: number[]) => number | null]>) {
      const r = await run(`logs ${YEAR} | timechart span=1d ${fn}(port)`);
      const want = per(ALL, f);
      ok(merged(r) && same(r.rows, want, `${fn}_port`), `timechart span=1d ${fn}(port): ${want.length} daily buckets, resident and archived, each as worked out here  [${j(r.rows[0])}]`);
    }
    const counts = await run(`logs ${YEAR} | timechart span=1d count`);
    const avgs = await run(`logs ${YEAR} | timechart span=1d avg(port)`);
    ok(counts.rows.length > 3 && counts.rows.some((b: any, i: number) => avgs.rows[i].avg_port !== b.count), "the average is not the count (it was, for every bucket)");
    const fr = await run(`logs ${YEAR} | where port > 900 | timechart span=1d avg(port) by category | head 4`);
    const first = ALL.filter((r) => r.port !== null && r.port > 900).sort((x, y) => x.ts - y.ts)[0];
    const firstDay = Math.floor(first.ts / D) * D;
    const cell = (cat: string) => ALL.filter((r) => r.port !== null && r.port > 900 && Math.floor(r.ts / D) * D === firstDay && r.category === cat).map((r) => r.port as number);
    ok(fr.rows.length > 0 && fr.rows.filter((b: any) => b._bucket === new Date(firstDay).toISOString()).every((b: any) => near(b.avg_port, sum(cell(b.category)) / cell(b.category).length) && b.count === cell(b.category).length), `filtered and split by a field  [${j(fr.rows[0])}]`);
    const big = await run(`logs ${DAY} | timechart span=1d sum(bytes) | stats sum(sum_bytes)`);
    const dayRows = await run(`logs ${DAY} | stats sum(bytes)`);
    ok(big.rows[0]?.sum_sum_bytes === dayRows.rows[0]?.sum_bytes && dayRows.rows[0].sum_bytes > 1e12, `a value in the event's document, larger than a 32-bit number: the buckets add up to the total  [${j(big.rows)} / ${j(dayRows.rows)}]`);
    for (const q of [`timechart span=1h dc(user)`, `timechart span=1h p95(port)`, `timechart span=1h max`, `timechart span=1h avg(user)`]) ok(refused(`logs ${DAY} | ${q}`).length === 1, `refused: ${q}`);
  }

  console.log("\n7. First seen, last seen, and count(field)");
  {
    const iso = (n: number) => new Date(n).toISOString();
    const span = (rows: Row[]) => [iso(Math.min(...rows.map((r) => r.ts))), iso(Math.max(...rows.map((r) => r.ts)))];
    const r1 = await run(`logs ${YEAR} | stats min(timestamp), max(timestamp)`);
    ok(merged(r1) && j([r1.rows[0].min_timestamp, r1.rows[0].max_timestamp]) === j(span(ALL)), `two statistics, resident and archived: ${span(ALL).join(" … ")}  [${j(r1.rows)}]`);
    const r2 = await run(`logs ${YEAR} | stats min(timestamp)`), r3 = await run(`logs ${YEAR} | stats max(timestamp)`);
    ok(r2.rows[0].min_timestamp === span(ALL)[0] && r3.rows[0].max_timestamp === span(ALL)[1], `one statistic gives the same times  [${j(r2.rows)} ${j(r3.rows)}]`);
    const r4 = await run(`logs ${YEAR} | stats min(timestamp) as first, max(timestamp) as last, count by user | sort last asc | head 1`);
    const users = [...new Set(ALL.map((r) => r.user))].map((u) => ({ u, rows: ALL.filter((r) => r.user === u) })).sort((x, y) => Math.max(...x.rows.map((r) => r.ts)) - Math.max(...y.rows.map((r) => r.ts)));
    ok(r4.rows[0]?.user === users[0].u && j([r4.rows[0].first, r4.rows[0].last]) === j(span(users[0].rows)) && r4.rows[0].count === users[0].rows.length, `first and last seen per user, sorted by time: the user seen longest ago is ${users[0].u}  [${j(r4.rows)}]`);
    const r5 = await run(`logs ${DAY} user:nobody-at-all | stats min(timestamp), max(timestamp)`);
    ok(r5.rows[0].min_timestamp === null && r5.rows[0].max_timestamp === null, "no events: no time — null, not 1970");
    const r6 = await run(`logs ${YEAR} | stats max(timestamp) as last by category | sort category`);
    ok(r6.rows.length === 3 && r6.rows.every((g: any) => g.last === span(ALL.filter((r) => r.category === g.category))[1]), "one statistic, grouped");

    const withUser = ALL.filter((r) => r.user !== null).length, withPort = ALL.filter((r) => r.port !== null).length;
    const c1 = await run(`logs ${YEAR} | stats count(user), count(port), count`);
    ok(merged(c1) && j(c1.rows) === j([{ count_user: withUser, count_port: withPort, count: ALL.length }]) && withUser < ALL.length, `count(user), count(port), count → ${withUser}, ${withPort}, ${ALL.length}  [${j(c1.rows)}]`);
    const c2 = await run(`logs ${YEAR} | stats count(user)`);
    ok(j(c2.rows) === j([{ count_user: withUser }]), `count(user) alone  [${j(c2.rows)}]`);
    const c3 = await run(`logs ${YEAR} | stats count(user) by category | sort category`);
    ok(merged(c3) && c3.rows.every((g: any) => g.count_user === ALL.filter((r) => r.user !== null && r.category === g.category).length), `count(user) by category, resident and archived  [${j(c3.rows)}]`);
    const c4 = await run(`logs ${DAY} | stats count(network.bytes) as b, count as n`);
    ok(c4.rows[0].b > 0 && c4.rows[0].b < c4.rows[0].n, `count of a field in the event's document  [${j(c4.rows)}]`);
    ok(refused(`logs ${DAY} | stats blah by category`).length === 1 && refused(`logs ${DAY} | stats sum by category`).length === 1 && refused(`logs ${DAY} | stats count by category`).length === 0, "a word that is not a statistic is refused");
  }

  console.log("\n8. One statistic, one answer — whichever way it is worked out");
  {
    const ports = ALL.map((r) => r.port);
    const alone = await run(`logs ${YEAR} | stats avg(port)`), beside = await run(`logs ${YEAR} | stats avg(port), sum(port)`), counted = await run(`logs ${YEAR} | stats count, avg(port)`);
    const avg = computeStatValue("avg", ports), total = sum(ports);
    ok(merged(alone) && merged(beside) && merged(counted), "an average alone, beside a sum, and beside a count are all worked out over the archive too");
    ok(alone.rows[0].avg_port === avg && beside.rows[0].avg_port === avg && beside.rows[0].sum_port === total && counted.rows[0].avg_port === avg && counted.rows[0].count === ALL.length, `…and agree: ${avg}, ${total}  [${j(alone.rows)} ${j(beside.rows)} ${j(counted.rows)}]`);
    const g = await run(`logs ${YEAR} | stats avg(port), sum(port) by category | sort category`);
    ok(merged(g) && g.rows.every((x: any) => x.avg_port === computeStatValue("avg", ALL.filter((r) => r.category === x.category).map((r) => r.port))), "grouped");
    // Resident only: the single-statistic path is PostgreSQL's own aggregate.
    const day = ALL.filter((r) => r.ts >= now - 6 * 3600e3 && r.ts <= now - 3600e3);
    const W = `after ${new Date(now - 6 * 3600e3).toISOString()} before ${new Date(now - 3600e3).toISOString()}`;
    const s1 = await run(`logs ${W} | stats avg(port)`), s2 = await run(`logs ${W} | stats sum(port)`), s3 = await run(`logs ${W} | stats avg(port), sum(port)`), s4 = await run(`logs ${W} | stats avg(port) by category | sort category`), s5 = await run(`logs ${W} | stats avg(port), count by category | sort category`);
    const dAvg = computeStatValue("avg", day.map((r) => r.port));
    ok(s1.rows[0].avg_port === dAvg && typeof s1.rows[0].avg_port === "number" && s3.rows[0].avg_port === dAvg, `an average is a number to four places alone and beside another: ${dAvg}  [${j(s1.rows)} ${j(s3.rows)}]`);
    ok(s2.rows[0].sum_port === sum(day.map((r) => r.port)) && typeof s2.rows[0].sum_port === "number", `a sum is a number, not text  [${j(s2.rows)}]`);
    ok(s4.rows.length === 3 && s4.rows.every((x: any, i: number) => x.avg_port === s5.rows[i].avg_port && typeof x.avg_port === "number"), `grouped, alone and beside a count  [${j(s4.rows[0])} ${j(s5.rows[0])}]`);
    const b1 = await run(`logs ${W} | stats avg(bytes)`), b2 = await run(`logs ${W} | stats avg(network.bytes), max(bytes)`), b3 = await run(`logs ${W} | stats p95(bytes) by category`), b4 = await run(`logs ${W} | stats median(bytes) by category`);
    const bytes = day.map((r) => r.bytes);
    ok(b1.success && near(b1.rows[0].avg_bytes, computeStatValue("avg", bytes) as number) && (b1.rows[0].avg_bytes as number) > 1e8, `an average above 100,000,000 (it did not fit the type it was cast to)  [${j(b1.rows)}]`);
    ok(j(Object.keys(b1.rows[0])) === j(["avg_bytes"]) && j(Object.keys(b2.rows[0])) === j(["avg_network.bytes", "max_bytes"]) && "p95_bytes" in b3.rows[0] && "median_bytes" in b4.rows[0], `a column is named for the field as it was written  [${j(Object.keys(b1.rows[0]))} ${j(Object.keys(b2.rows[0]))} ${j(Object.keys(b3.rows[0]))} ${j(Object.keys(b4.rows[0]))}]`);
    const v1 = await run(`logs ${W} | stats values(category)`), v2 = await run(`logs ${W} | stats values(category), count`);
    ok(v1.rows[0].values_category.split(", ").sort().join() === v2.rows[0].values_category.split(", ").sort().join() && v1.rows[0].values_category.split(", ").length === 3, `values() is written the same way alone and beside another  [${j(v1.rows)} ${j(v2.rows)}]`);
    const rg = await run(`logs ${W} | stats range(timestamp)`);
    ok(rg.success && rg.rows[0].range_timestamp === Math.max(...day.map((r) => r.ts)) - Math.min(...day.map((r) => r.ts)), `range(timestamp) is the milliseconds between first and last (it failed with PostgreSQL's error text)  [${j(rg.rows ?? rg.error)}]`);
  }
} finally {
  await purgeTenant(pool as any, TENANT).catch((e: any) => console.log(`  (cleanup: ${e?.message})`));
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
