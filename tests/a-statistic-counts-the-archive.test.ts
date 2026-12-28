/** ExSIEM — release regression test. */
/**
 * A distinct count, a percentile and a timechart count the archive too.
 *
 * Counts and sums were merged across tiers; `stats dc(user)`, `stats
 * p95(port)` and `timechart` were not, and answered for PostgreSQL alone under
 * an "incomplete" label — over a window whose events were 99% archived, a
 * median of the other 1%. server/exqlArchiveStatistics.ts works them out from
 * the table of values behind them, which adds up; a timechart is a count by
 * bucket. A row search's total over more archived events than can be counted
 * while the page waits used to stay "at least N" for good: the page now says
 * the total can be completed, and asking with `completeTotal` counts it.
 *
 * Real PostgreSQL rows and real Parquet objects under a temporary cold root.
 * Every expectation is worked out here from the seeded rows, with the engine's
 * own single-statistic function over the values written out one by one.
 *
 *   DATABASE_URL=… npx tsx tests/a-statistic-counts-the-archive.test.ts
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
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-archive-stat-"));
process.env.COLD_STORAGE_PATH = COLD;

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

if (!requireLiveDb("the archive statistics exercise")) process.exit(0);

const { weightedStat, worksFromTable, tablePlan, chartPlan, rowsFromTable } = await import("../server/exqlArchiveStatistics");
const { archiveStretches, __setArchiveLimitsForTests } = await import("../server/exqlArchiveAggregate");
const { computeStatValue, executeExQL, parseExQLCached } = await import("../server/exqlEngine");
const { searchCompleteness } = await import("../shared/searchCompleteness");
const pipesOf = (q: string) => parseExQLCached(q).pipes as any[];

console.log("\n1. A statistic from a table of values is the statistic of the values");
{
  const FNS = ["count", "sum", "sumsq", "avg", "mean", "min", "max", "median", "dc", "distinct", "stddev", "std", "variance", "range", "p0", "p1", "p25", "p50", "p75", "p90", "p95", "p99", "p100"];
  let seed = 20261227;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  let tables = 0;
  const wrong: string[] = [];
  for (let t = 0; t < 300; t++) {
    const distinct = 1 + Math.floor(rnd() * 12);
    const pairs: Array<[unknown, number]> = [];
    for (let i = 0; i < distinct; i++) {
      const kind = rnd();
      const v = kind < 0.08 ? null : kind < 0.14 ? "not-a-number" : kind < 0.2 ? String(Math.floor(rnd() * 50)) : kind < 0.3 ? Math.round(rnd() * 1000) / 10 : Math.floor(rnd() * 2000) - 300;
      pairs.push([v, 1 + Math.floor(rnd() * (t % 7 === 0 ? 400 : 6))]);
    }
    const written = pairs.flatMap(([v, n]) => Array.from({ length: n }, () => v));
    tables++;
    for (const fn of FNS) {
      const got = weightedStat(fn, pairs), want = computeStatValue(fn, written);
      const same = typeof want === "number" && typeof got === "number" ? Math.abs(got - want) <= 1e-4 * Math.max(1, Math.abs(want)) : got === want;
      if (!same) wrong.push(`${fn}: ${got} ≠ ${want} over ${JSON.stringify(pairs).slice(0, 80)}`);
    }
  }
  ok(wrong.length === 0, `${tables} random tables × ${FNS.length} statistics agree with the engine's own function over the values written out  [${wrong.slice(0, 2).join(" | ")}]`);
  ok(weightedStat("values", [["b", 2], [null, 9], ["a", 1], ["b", 4]]) === "b, a" && weightedStat("mode", [["b", 2], ["a", 5], ["b", 4]]) === "b", "values lists each value once; mode is the value most events carry");
  ok(weightedStat("p95", []) === 0 && weightedStat("dc", [[null, 4]]) === 0 && weightedStat("count", [[null, 4], ["x", 1]]) === 1 && weightedStat("count", [[1, 4], [1, 1]]) === 5, "an empty table, an all-null field, a count of the events that carry the field, and a count of events");
  ok(worksFromTable("p99") && worksFromTable("dc") && !worksFromTable("first") && !worksFromTable("last") && !worksFromTable("list"), "first, last and list depend on the order of single events and are not worked out from a table");
}

console.log("\n2. Which queries have a table, and which a chart");
{
  const tp = (q: string) => tablePlan(q, pipesOf(q));
  const a = tp(`logs last 90d | stats dc(user)`);
  ok(a && /stats count as __c by user \| head 100000$/.test(a.sub) && a.groups === 0 && a.width === 1, `dc(user) reads "count by user"  [${a?.sub}]`);
  const b = tp(`logs last 90d | stats count, dc(user) as u, p90(port) as p by category`);
  ok(b && /by category, user, port \|/.test(b.sub) && b.groups === 1 && b.fns.map((f) => f.column).join() === ",1,2", `several statistics share one table  [${b?.sub}]`);
  const c = tp(`logs last 90d | where port > 100 | stats median(port) by category | where category = "network"`);
  ok(c && c.pre.length === 3 && /where category = "network"/.test(c.pre[2]), "a row filter before the statistic, and one on a log column after it, decide which rows are in the table");
  ok(tp(`logs last 90d | stats count by user`) === null && tp(`logs last 90d | stats sum(port), max(port)`) === null && tp(`logs last 90d | stats avg(port)`) === null, "a query whose parts add up directly is left to the direct merge");
  ok(tp(`logs last 90d | stats first(user)`) === null && tp(`logs last 90d | stats dc(user), list(user)`) === null, "first / list have no table");
  ok(tp(`logs last 90d | dedup user | stats dc(port)`) === null, "a pipe that reads across rows before the statistic has no table");
  const cp = (q: string) => chartPlan(q, pipesOf(q));
  const d = cp(`logs last 90d category:network | where port = 443 | timechart span=1d count by user | tail 3`);
  ok(d && d.spanMs === 864e5 && d.by === "user" && d.cuts.length === 1 && d.pre.length === 2, "a filtered timechart by a field, cut after");
  ok(cp(`logs last 90d | eval x = port * 2 | timechart span=1h count`) === null && cp(`logs last 90d | timechart span=1h count | where count > 5`) === null, "a computed field before the chart, or a filter after it, is left alone");
  const st = archiveStretches([
    { min: new Date("2026-01-01T00:00:00Z"), max: new Date("2026-01-02T00:00:00Z"), rows: 10 },
    { min: new Date("2026-01-01T12:00:00Z"), max: new Date("2026-01-03T00:00:00Z"), rows: 5 },
    { min: new Date("2026-02-01T00:00:00Z"), max: new Date("2026-02-02T00:00:00Z"), rows: 7 },
    { min: new Date("2027-01-01T00:00:00Z"), max: new Date("2027-01-02T00:00:00Z"), rows: 99 },
  ], { start: new Date("2026-01-01T06:00:00Z"), end: new Date("2026-12-31T00:00:00Z") });
  ok(st.length === 2 && st[0].rows === 7 && st[1].rows === 15 && st[1].start.toISOString() === "2026-01-01T06:00:00.000Z" && st[1].end.toISOString() === "2026-01-03T00:00:00.000Z",
    "objects whose times overlap are read as one stretch, clipped to the window, newest first; one outside it is not read");
  const rows = rowsFromTable([{ category: "a", user: "x", __c: 3 }, { category: "a", user: null, __c: 2 }, { category: "b", user: "x", __c: 1 }],
    { sub: "", pre: [], agg: { type: "multistats", args: {} }, groups: 1, fns: [{ fn: "count", column: null }, { fn: "dc", column: 1 }], width: 2 }, ["category", "count", "u"]);
  ok(JSON.stringify(rows) === JSON.stringify([{ category: "a", count: 5, u: 1 }, { category: "b", count: 1, u: 1 }]), `a table becomes the analyst's rows  [${JSON.stringify(rows)}]`);
  const sc = searchCompleteness({ tiers: ["hot_warm"], reason: "r", totalCountIsLowerBound: true, totalPending: true } as any);
  ok(sc?.totalPending === true && !("totalPending" in (searchCompleteness({ tiers: ["hot_warm"], reason: "r" }) as any)), "the receipt carries \"this floor can be completed\" — and only then");
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `archstat-${randomUUID().slice(0, 8)}`;
type Row = { id: string; ts: number; category: string; user: string | null; port: number | null; message: string };
const CATS = ["authentication", "network", "application"];
const mk = (id: string, ts: number, i: number): Row => ({ id, ts, category: CATS[i % 3], user: i % 11 === 0 ? null : `user${(i * 7) % 43}`, port: i % 13 === 0 ? null : ((i * 31) % 997) + (i % 3), message: `archstat ${id}` });

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [TENANT, "archive statistics gate", `${TENANT}@example.test`]);
  const now = Date.now();
  // Resident: 10,600 recent events, each with its own message — more groups than one aggregate read returns.
  const hot: Row[] = Array.from({ length: 10_600 }, (_, i) => mk(`${TENANT}-h${i}`, now - (i + 1) * 5_000, i));
  // Archive: two objects 200 and 190 days back whose times overlap, and one 90 days back.
  const tA = now - 200 * 864e5, tB = tA + 6_000 * 60_000 - 3_600_000, tC = now - 90 * 864e5;
  const a: Row[] = Array.from({ length: 6_000 }, (_, i) => mk(`${TENANT}-a${i}`, tA + i * 60_000, i + 5));
  const b: Row[] = Array.from({ length: 4_000 }, (_, i) => mk(`${TENANT}-b${i}`, tB + i * 60_000, i + 9));
  const c: Row[] = Array.from({ length: 2_500 }, (_, i) => mk(`${TENANT}-c${i}`, tC + i * 30_000, i + 2));
  const both = c.slice(0, 4); // still resident as well: a tier move in progress
  const insert = async (rows: Row[]) => {
    for (let i = 0; i < rows.length; i += 500) {
      const part = rows.slice(i, i + 500), vals: any[] = [], ph: string[] = [];
      part.forEach((r, k) => { const n = k * 7; ph.push(`($${n + 1},$${n + 2},$${n + 3},'archstat','info',$${n + 4},$${n + 5},$${n + 6},$${n + 7})`); vals.push(r.id, TENANT, new Date(r.ts).toISOString(), r.category, r.message, r.user, r.port); });
      await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", port) VALUES ${ph.join(",")}`, vals);
    }
  };
  await insert([...hot, ...both]);
  const { writeParquet } = await import("../server/parquetColdWriter");
  const put = async (name: string, rows: Row[]) => {
    const key = `archstat/${TENANT}-${name}.parquet`;
    fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
    await writeParquet(rows.map((r) => ({ id: r.id, tenantId: TENANT, timestamp: new Date(r.ts), source: "archstat", level: "info", category: r.category, message: r.message, user: r.user, port: r.port, normalizedPayload: {}, rawPayload: { raw: r.message } })) as any,
      { outputPath: path.join(COLD, key), compression: "BROTLI" });
    await pool.query(
      `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
       VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','brotli',$6,false)`,
      [TENANT, key, rows.length, new Date(rows[0].ts).toISOString(), new Date(rows[rows.length - 1].ts).toISOString(), fs.statSync(path.join(COLD, key)).size]);
  };
  await put("a", a); await put("b", b); await put("c", c);
  // Pages of 10,000 — as deep as the archive reader goes for a filter it cannot
  // apply itself, and no shallower: the 12,500 archived events take several.
  __setArchiveLimitsForTests({ page: 10_000 });

  const ALL = [...hot, ...a, ...b, ...c]; // `both` are members of c: one event each
  const run = async (q: string, opts?: any) => await executeExQL(q, TENANT, 0, opts) as any;
  const W = `after ${new Date(tA - 864e5).toISOString()} before ${new Date(now + 60_000).toISOString()}`;
  const complete = (r: any) => r.success && !r.plan?.incomplete && r.plan?.tiers?.join() === "hot_warm,cold_parquet" && !(r.warnings ?? []).some((w: string) => /hot\/warm|incomplete|only what/i.test(w));
  const stat = (fn: string, rows: Row[], f: (r: Row) => unknown) => computeStatValue(fn, rows.map(f));
  const last = (row: any) => Number(Object.values(row ?? {}).slice(-1)[0]);
  const groups = (rows: Row[], key: (r: Row) => string) => { const m = new Map<string, Row[]>(); for (const r of rows) (m.get(key(r)) ?? m.set(key(r), []).get(key(r))!).push(r); return m; };
  ok(ALL.length === 23_100, `seeded: ${hot.length} resident, ${a.length + b.length + c.length} archived in three objects (two overlapping in time), 4 in both`);

  console.log("\n3. Statistics that do not add up, over every tier");
  {
    const dc = await run(`logs ${W} | stats dc(user)`);
    ok(last(dc.rows[0]) === stat("dc", ALL, (r) => r.user) && complete(dc), `dc(user) is ${stat("dc", ALL, (r) => r.user)} and the receipt says both tiers answered  [${JSON.stringify(dc.rows[0])} ${dc.plan?.tiers?.join()}]`);
    ok(/4 also still resident and counted once/.test(dc.plan?.reason ?? ""), "the four events in both tiers are in the table once");
    for (const fn of ["p95", "median", "p10", "stddev", "variance", "range"]) {
      const r = await run(`logs ${W} | stats ${fn}(port)`);
      const want = Number(stat(fn, ALL, (x) => x.port));
      ok(Math.abs(last(r.rows[0]) - want) < 1e-3 && complete(r), `${fn}(port) = ${want}  [${JSON.stringify(r.rows[0])}]`);
    }
    const by = await run(`logs ${W} | stats median(port) by category`);
    const wantBy = groups(ALL, (r) => r.category);
    ok(by.rows.length === 3 && by.rows.every((x: any) => last(x) === Number(stat("median", wantBy.get(String(x.category))!, (r) => r.port))) && complete(by), `median(port) by category  [${JSON.stringify(by.rows)}]`);
    const mix = await run(`logs ${W} | stats count, dc(user) as u, p90(port) as p, avg(port) as a, max(port) as m by category`);
    const mixOk = mix.rows.length === 3 && mix.rows.every((x: any) => {
      const g = wantBy.get(String(x.category))!;
      return Number(x.count) === g.length && Number(x.u) === stat("dc", g, (r) => r.user) && Number(x.p) === stat("p90", g, (r) => r.port) && Math.abs(Number(x.a) - Number(stat("avg", g, (r) => r.port))) < 1e-3 && Number(x.m) === stat("max", g, (r) => r.port);
    });
    ok(mixOk && complete(mix), `count, dc, p90, avg and max on one line, by category  [${JSON.stringify(mix.rows[0])}]`);
    const filtered = await run(`logs ${W} category:network | where port > 500 | stats dc(user) as u, p50(port) as p`);
    const net = ALL.filter((r) => r.category === "network" && r.port != null && r.port > 500);
    ok(Number(filtered.rows[0]?.u) === stat("dc", net, (r) => r.user) && Number(filtered.rows[0]?.p) === stat("p50", net, (r) => r.port) && complete(filtered), `a filter before the statistic holds in both tiers  [${JSON.stringify(filtered.rows[0])}]`);
    const after = await run(`logs ${W} | stats dc(user) as u by category | where category = "network"`);
    ok(after.rows.length === 1 && Number(after.rows[0].u) === stat("dc", wantBy.get("network")!, (r) => r.user) && complete(after), `a filter on the group written after the statistic  [${JSON.stringify(after.rows)}]`);
    const sorted = await run(`logs ${W} | stats p75(port) as p by user | sort p desc | head 3`);
    const wantTop = [...groups(ALL, (r) => String(r.user))].map(([, g]) => Number(stat("p75", g, (r) => r.port))).sort((x, y) => y - x).slice(0, 3);
    ok(sorted.rows.length === 3 && sorted.rows.every((x: any, i: number) => Number(x.p) === wantTop[i]) && complete(sorted), `sorted and cut once, over the merged groups  [${JSON.stringify(sorted.rows.map((x: any) => x.p))} / ${wantTop}]`);
    const wide = await run(`logs ${W} | stats dc(message)`);
    ok(last(wide.rows[0]) === ALL.length && complete(wide), `dc(message): ${ALL.length} values, ${hot.length} of them resident — more than one aggregate read returns, taken in pieces  [${JSON.stringify(wide.rows[0])} ${String(wide.plan?.reason).slice(0, 60)}]`);
    const none = await run(`logs ${W} category:nosuch | stats dc(user)`);
    ok(none.success && last(none.rows[0]) === 0, `nothing matching: one row, 0  [${JSON.stringify(none.rows)}]`);
    const first = await run(`logs ${W} | stats first(user)`);
    ok(first.success && first.plan?.incomplete === true, "first(user) is not worked out across tiers and still says so");
  }

  console.log("\n4. A timechart over every tier");
  {
    const day = (r: Row) => new Date(Math.floor(r.ts / 864e5) * 864e5).toISOString();
    const want = [...groups(ALL, day)].map(([k, g]) => [k, g.length] as const).sort((x, y) => (x[0] < y[0] ? -1 : 1));
    const tc = await run(`logs ${W} | timechart span=1d count`);
    ok(tc.rows.length === want.length && tc.rows.every((x: any, i: number) => x._bucket === want[i][0] && Number(x.count) === want[i][1]) && complete(tc),
      `${want.length} daily buckets, each the seeded count, oldest first — it was the resident days only  [${tc.rows.length}: ${JSON.stringify(tc.rows[0])}]`);
    ok(Array.isArray(tc.timechart?.buckets) && tc.timechart.buckets.length === want.length && tc.totalCount === want.length, "the chart the screen draws is the merged one");
    const byCat = await run(`logs ${W} | timechart span=1w count by category`);
    const week = (r: Row) => `${new Date(Math.floor(r.ts / 6048e5) * 6048e5).toISOString()}|${r.category}`;
    const wantW = groups(ALL, week);
    ok(byCat.rows.length === wantW.size && byCat.rows.every((x: any) => wantW.get(`${x._bucket}|${x.category}`)?.length === Number(x.count)) && complete(byCat), `weekly by category: ${wantW.size} buckets  [${byCat.rows.length}]`);
    const filt = await run(`logs ${W} category:network | where port > 800 | timechart span=1d count | tail 2`);
    const wantF = [...groups(ALL.filter((r) => r.category === "network" && r.port != null && r.port > 800), day)].map(([k, g]) => [k, g.length] as const).sort((x, y) => (x[0] < y[0] ? -1 : 1)).slice(-2);
    ok(filt.rows.length === wantF.length && filt.rows.every((x: any, i: number) => x._bucket === wantF[i][0] && Number(x.count) === wantF[i][1]) && complete(filt), `filtered, then the last two buckets  [${JSON.stringify(filt.rows)} / ${JSON.stringify(wantF)}]`);
    const recent = await run(`logs last 24h | timechart span=1h count`);
    ok(recent.success && !recent.plan?.tiers?.includes("cold_parquet"), "a chart inside the resident tiers reads no archive");
  }

  console.log("\n5. A total over more archived events than the page waits for");
  {
    __setArchiveLimitsForTests({ inlineTotalRows: 1_000 });
    const page = await run(`logs ${W} | head 5`);
    ok(page.rows.length === 5 && page.plan?.totalCountIsLowerBound === true && page.plan?.totalPending === true && page.totalCount === hot.length + both.length,
      `the page comes back at once with its floor, marked as one that can be completed  [${page.totalCount} pending=${page.plan?.totalPending}]`);
    ok(searchCompleteness(page.plan)?.totalPending === true, "…and the search receipt says so");
    const counted = await run(`logs ${W} | head 5`, { completeTotal: true });
    ok(counted.totalCount === ALL.length && !counted.plan?.totalCountIsLowerBound && !counted.plan?.totalPending && counted.plan?.tiers?.join() === "hot_warm,cold_parquet",
      `asked for by itself, the total is counted across the archive: ${ALL.length}  [${counted.totalCount}]`);
    const f = await run(`logs ${W} user:user7 | where port > 100 | sort timestamp desc | head 3`, { completeTotal: true });
    const wantF = ALL.filter((r) => r.user === "user7" && r.port != null && r.port > 100).length;
    ok(f.totalCount === wantF && !f.plan?.totalCountIsLowerBound, `a filtered search's total too: ${wantF}  [${f.totalCount}]`);
    // The same count made a slice at a time: one page a request here, each picking up where the last stopped.
    {
      const { readTotalCursor } = await import("../server/exqlArchiveAggregate");
      __setArchiveLimitsForTests({ sliceMs: 0 });
      // A filter the archive reader cannot apply itself, so every archived event is read: several pages.
      const q = `logs ${W} | where port > 100 | sort timestamp desc | head 3`;
      const wantP = ALL.filter((r) => r.port != null && r.port > 100).length;
      let cursor: any, steps = 0, last: any;
      for (; steps < 40; steps++) {
        last = await run(q, { completeTotal: true, totalCursor: cursor });
        if (!last.plan?.totalProgress) break;
        const next = last.plan.totalProgress;
        if (cursor && !(next.before < cursor.before)) { steps = 99; break; }
        cursor = next;
      }
      ok(steps >= 2 && steps < 40 && last.totalCount === wantP && !last.plan?.totalCountIsLowerBound && !last.plan?.totalPending,
        `counted over ${steps + 1} requests, each reporting how far it got and resuming there: ${wantP}, exact — no size past which it stays a floor  [${last.totalCount}]`);
      ok(readTotalCursor({ before: "2026-06-01T00:00:00Z", start: "2026-01-01T00:00:00Z", counted: 5 })?.counted === 5
        && readTotalCursor({ before: "2026-01-01T00:00:00Z", start: "2026-06-01T00:00:00Z", counted: 5 }) === null && readTotalCursor({ before: "x", start: "y", counted: -1 }) === null && readTotalCursor("nonsense") === null,
        "a cursor from a request is checked: dates in order, a whole count — anything else is ignored and the count starts over");
      __setArchiveLimitsForTests({ sliceMs: 15_000 });
    }
    // A window holding only the two older objects, whole, and no resident event:
    // an unfiltered total is their recorded row counts, exact at once — nothing is read.
    const WOLD = `after ${new Date(tA - 864e5).toISOString()} before ${new Date(tC - 864e5).toISOString()}`;
    const old = await run(`logs ${WOLD} | head 5`);
    ok(old.totalCount === a.length + b.length && !old.plan?.totalCountIsLowerBound && !old.plan?.totalPending && /\b1 stretch\(es\) from the archive's own records, 0 read/.test(String(old.plan?.reason)),
      `an unfiltered search over whole archive objects is counted from their records: ${a.length + b.length}, with the inline limit at 1,000  [${old.totalCount}: ${String(old.plan?.reason).slice(-70)}]`);
    // A window that cuts through an object: its record is not the count, so it is read.
    const cutAt = tA + 1_000 * 60_000;
    const cut = await run(`logs after ${new Date(cutAt).toISOString()} before ${new Date(tC - 864e5).toISOString()} | head 5`, { completeTotal: true });
    const wantCut = [...a, ...b].filter((r) => r.ts >= cutAt).length;
    ok(cut.totalCount === wantCut && !cut.plan?.totalCountIsLowerBound, `a window that cuts through an object is read, not taken from its record: ${wantCut}  [${cut.totalCount}]`);
    const oldF = await run(`logs ${WOLD} user:user7 | head 5`);
    ok(oldF.plan?.totalPending === true, "the same window with a filter is not counted from records");
    __setArchiveLimitsForTests({ inlineTotalRows: 200_000 });
    const inline = await run(`logs ${W} | head 5`);
    ok(inline.totalCount === ALL.length && !inline.plan?.totalCountIsLowerBound && !inline.plan?.totalPending, "under the limit the total is exact on the page itself");
  }
} finally {
  await purgeTenant(pool as any, TENANT).catch((e: any) => console.log(`  (cleanup: ${e?.message})`));
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
