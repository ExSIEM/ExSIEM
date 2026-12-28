/** ExSIEM — release regression test. */
/**
 * A pipe before an aggregate decides which rows it sees — and a ranked row
 * search ranks the archive too.
 *
 * Found on 2026-12-28, the same day and the same way as
 * a-statistic-answers-what-was-asked: answers already known, asked of the
 * engine. Each of these answered 200 for a different question, unlabelled:
 *
 *   head 10 | stats count                        900 — every matching event
 *   sort port desc | head 10 | stats sum(port)   the sum of all of them
 *   sample 50 | stats count                      900
 *   fields user, port | stats dc(user)           a row with no columns
 *   streamstats count as i | where i <= 3 | stats count        900
 *   accum port as running | stats max(running)   0
 *   fillnull value="none" user | stats count by user           a nameless group
 *   eval user = coalesce(user, "none") | where user = none     nothing
 *   dedup user, category                         one row per user
 *   top 3 user by category                       the `by` dropped
 *   logs <90 days> | sort port desc | head 10    the ten largest of the resident
 *                                                tier, called complete, while
 *                                                the archive held ten larger
 *
 * Real PostgreSQL rows and real Parquet objects under a temporary cold root.
 *
 *   DATABASE_URL=… npx tsx tests/a-pipe-before-an-aggregate-decides-its-rows.test.ts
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
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-row-order-"));
process.env.COLD_STORAGE_PATH = COLD;

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const j = (v: unknown) => JSON.stringify(v);

const { fillnullAsEval, overwrittenBefore, rowsFirst, rankKey, rankedSplit, reachesArchive, rankProblems, ROW_POOL } = await import("../server/exqlRowOrder");
const { rowsChain, runChain, onePipe, rankedAcrossTiers } = await import("../server/exqlChainedAggregate");

console.log("\n1. Which queries read their rows first, and where they are split");
{
  const a = rowsFirst(`logs last 7d | where port > 5 | head 10 | stats count by category | sort count desc`);
  ok(a && a.head === "logs last 7d | where port > 5 | head 10" && j(a.rest) === j(["stats count by category", "sort count desc"]) && !a.pooled, `head N standing first is the row search's own limit  [${a?.head}]`);
  const b = rowsFirst(`logs last 7d | streamstats count as i | where i <= 3 | stats count`);
  ok(b && b.head === `logs last 7d | head ${ROW_POOL}` && j(b.rest) === j(["streamstats count as i", "where i <= 3", "stats count"]) && b.pooled, `anything else reads the pool, and every pipe from there on is applied in order  [${b?.head}]`);
  for (const cmd of ["tail 5", "limit 5", "sample 50", "fields user, port", "table user, port", "delta port as d", "accum port as running", "fillnull 0"]) ok(rowsFirst(`logs | ${cmd} | stats count`) !== null, `read first: ${cmd}`);
  ok(rowsFirst(`logs | where port > 5 | eval x = port * 2 | stats sum(x)`) === null && rowsFirst(`logs | stats count | head 5`) === null && rowsFirst(`logs | head 5`) === null && rowsFirst(`logs | dedup user | stats count`) === null,
    "a filter or an eval before the aggregate, a limit after it, and a row search are left to the engine");
  const c = rowsFirst(`logs last 90d | sort port desc | head 10 | stats sum(port)`);
  ok(c && c.head === `logs last 90d | head ${ROW_POOL}` && j(c.rest) === j(["sort port desc", "head 10", "stats sum(port)"]) && c.pooled && c.direct?.head === "logs last 90d | sort port desc | head 10" && j(c.direct.rest) === j(["stats sum(port)"]),
    "a ranked sort before the limit is applied to the rows too — or, in a resident range, taken from the row search as it is");
  ok(rowsFirst(`logs | sort timestamp asc | head 10 | stats count`)?.head === "logs | sort timestamp asc | head 10", "a sort by time is the row search's own order");
  ok(rankKey("sort port desc") === "port" && rankKey("sort -bytes") === "bytes" && rankKey("sort timestamp asc, port desc") === "port" && rankKey("sort timestamp desc") === null && rankKey("sort +time") === null && rankKey("where port > 5") === null, "which sorts rank by something other than time");
  const d = rankedSplit(`logs last 90d category:network | where port > 5 | sort port desc | head 10 | fields port`);
  ok(d && d.head === `logs last 90d category:network | where port > 5 | head ${ROW_POOL}` && j(d.rest) === j(["sort port desc", "head 10", "fields port"]), `a ranked row search is split at its sort  [${d?.head}]`);
  ok(rankedSplit(`logs | sort timestamp desc | head 5`) === null && rankedSplit(`logs | sort port desc | stats count`) === null && rankedSplit(`logs | head 100 | sort port desc`) === null && rankedSplit(`logs | where port > 1`) === null, "a time sort, an aggregate, and a limit before the sort are not that shape");
  ok(reachesArchive({ tiers: ["hot_warm", "cold_parquet"] }) && reachesArchive({ tiers: ["hot_warm"], reason: "time range crosses the 30d warm-retention boundary, but no historical tier was read" }) && reachesArchive({ tiers: ["hot_warm"], reason: "Aggregation covers only the hot/warm tier (~30d). The query range starts before the warm-retention boundary" }),
    "a receipt that names the archive, or says the range crosses the warm boundary");
  ok(!reachesArchive({ tiers: ["hot_warm"], reason: "time range within the 30d warm-retention boundary — no long-range fanout needed" }) && !reachesArchive(undefined), "\"within the warm-retention boundary\" is the opposite case, in nearly the same words");
}

console.log("\n2. fillnull as an eval, and a filter on a column a pipe assigned");
{
  ok(fillnullAsEval(`logs | fillnull value="none" user | stats count by user`) === `logs | eval user = coalesce(user, "none") | stats count by user`, `fillnull value="none" user  [${fillnullAsEval(`logs | fillnull value="none" user | stats count by user`)}]`);
  ok(fillnullAsEval(`logs last 1d | fillnull port bytes value=0 | stats avg(port)`) === `logs last 1d | eval port = coalesce(port, 0), bytes = coalesce(bytes, 0) | stats avg(port)`, "several fields, a number");
  for (const same of [`logs | fillnull value="none" | stats count by user`, `logs | fillnull 0 | stats count`, `logs | fillnull value="none" user`, `logs | stats count by user | fillnull value="none" user`, `logs | head 5`])
    ok(fillnullAsEval(same) === same, `left as written: ${same.slice(7)}`);
  const odd = `logs | fillnull value="a\\"b" user | stats count`;
  ok(fillnullAsEval(odd) === odd && fillnullAsEval(`logs | fillnull value="x" user) | stats count`) === `logs | fillnull value="x" user) | stats count`, "a value or a field it cannot read exactly is left as written, never spliced into an expression");
  const pipes = [{ type: "eval", args: { name: "user" } }, { type: "where", args: { field: "user" } }, { type: "fillnull", args: { fields: ["port"] } }, { type: "where", args: { field: "port" } }, { type: "where", args: { field: "category" } }];
  ok(overwrittenBefore(pipes, pipes[1], "user") && overwrittenBefore(pipes, pipes[3], "port") && !overwrittenBefore(pipes, pipes[4], "category") && !overwrittenBefore(pipes, pipes[0], "user"), "an eval or a fillnull BEFORE the filter assigned its field");
  ok(overwrittenBefore([{ type: "fillnull", args: { fields: [] } }, pipes[4]], pipes[4], "category") && !overwrittenBefore([pipes[1], pipes[0]], pipes[1], "user"), "a fillnull of every field assigns it; an eval after the filter does not");
  ok(rankProblems("top", "top 3 user by category").length === 1 && /stats count by category, user \| sort count desc/.test(rankProblems("top", "top 3 user by category")[0]) && rankProblems("rare", "rare 2 user by a, b").length === 1 && rankProblems("top", "top 3 user").length === 0 && rankProblems("stats", "stats count by user").length === 0,
    `top/rare with a "by" is refused with what to write  [${rankProblems("top", "top 3 user by category")[0]}]`);
}

console.log("\n3. One pipe at a time over rows in hand");
{
  const rows = [{ t: 3, u: "a", timestamp: "2026-01-01T01:00:00Z" }, { t: 1, u: "b", timestamp: "2026-01-01T02:00:00Z" }, { t: 2, u: "a", timestamp: "2026-01-02T01:00:00Z" }];
  const deps = { run: (r: any[]) => r.map((x) => ({ ...x, ran: true })), match: (r: any, f: any) => (f.op === ">" ? r[f.field] > f.value : r[f.field] === f.value) };
  ok(onePipe(rows, "head 2", [{ type: "head", args: { n: 2 } }], deps).length === 2 && onePipe(rows, "tail 1", [{ type: "tail", args: { n: 1 } }], deps)[0].t === 2 && onePipe(rows, "limit 1", [{ type: "head", args: { n: 1 } }], deps).length === 1, "head, tail and limit cut");
  const sample = onePipe(rows, "sample 2", [{ type: "sample", args: { n: 2 } }], deps);
  ok(sample.length === 2 && sample.every((r) => rows.includes(r)) && new Set(sample).size === 2, "sample N is N different rows of those in hand");
  ok(j(onePipe(rows, "where t > 1", [{ type: "where", args: { field: "t", op: ">", value: 1 } }], deps).map((r) => r.t)) === "[3,2]", "a filter filters");
  ok(j(onePipe(rows, "where a OR b", [{ type: "where_or", args: { orGroups: [[{ field: "t", value: 1 }], [{ field: "u", value: "a" }, { field: "t", value: 2 }]] } }], deps).map((r) => r.t)) === "[1,2]", "an OR filter keeps a row any leg keeps");
  ok(j(onePipe(rows, "where x = 1", [{ type: "where", args: { field: "x", rawField: "t", value: 1 } }], deps).map((r) => r.t)) === "[1]", "a filter is read by the name the rows carry");
  ok(j(onePipe(rows, "sort t asc", [{ type: "sort", args: { field: "t", direction: "asc" } }], deps).map((r) => r.t)) === "[1,2,3]", "a sort sorts");
  ok(onePipe(rows, "eval z = 1", [{ type: "eval" }], deps).every((r) => r.ran), "anything else is computed by the post-processor");
  const { parseExQLCached } = await import("../server/exqlEngine");
  const chart = onePipe(rows, "timechart span=1d count", parseExQLCached("logs | timechart span=1d count").pipes as any[], deps);
  ok(j(chart) === j([{ _bucket: "2026-01-01T00:00:00.000Z", count: 2 }, { _bucket: "2026-01-02T00:00:00.000Z", count: 1 }]), `a timechart buckets the rows in hand  [${j(chart)}]`);

  // runChain in rows mode: the receipt about a row total does not travel; a short pool is said.
  const chain = rowsChain(`logs | fields u | stats count`)!;
  const mk = (total: number) => async () => ({ success: true, rows, totalCount: total, plan: { tiers: ["hot_warm", "cold_parquet"], totalCountIsLowerBound: true, totalPending: true, reason: "r" } } as any);
  const fake = { pipes: (q: string) => [{ type: /stats/.test(q) ? "stats" : "fields" }], run: (r: any[], ps: any[]) => (ps[0].type === "stats" ? [{ count: r.length }] : r) };
  const whole: any = await runChain(`q`, chain, { execute: mk(3), ...fake });
  ok(j(whole.rows) === j([{ count: 3 }]) && !whole.plan.totalPending && !whole.plan.totalCountIsLowerBound && !whole.plan.incomplete && !whole.warnings, "every matching row was read: the statistic is whole, and the row search's note about its total is not carried over");
  const short: any = await runChain(`q`, chain, { execute: mk(900_000), ...fake });
  ok(short.plan.incomplete === true && /Computed over the 3 most recent of 900,000 matching rows/.test(short.warnings?.[0] ?? ""), `more matched than were read: said, and marked incomplete  [${short.warnings?.[0]?.slice(0, 70)}]`);
  // A ranked sort | head in a resident range uses the row search's own answer.
  const ranked = rowsChain(`logs last 1d | sort port desc | head 2 | stats count`)!;
  const asked: string[] = [];
  const exec = (plan: any) => async (q: string) => { asked.push(q); return { success: true, rows: rows.slice(0, 2), totalCount: 500_000, plan } as any; };
  const res1: any = await runChain(`q`, ranked, { execute: exec({ tiers: ["hot_warm"], reason: "time range within the 30d warm-retention boundary" }), pipes: () => [{ type: "x" }], run: (r) => [{ count: r.length }] });
  ok(asked.length === 1 && asked[0] === "logs last 1d | sort port desc | head 2" && j(res1.rows) === j([{ count: 2 }]) && !res1.warnings, "resident range: PostgreSQL's own top N, one query, no pool");
  asked.length = 0;
  await runChain(`q`, ranked, { execute: exec({ tiers: ["hot_warm", "cold_parquet"] }), pipes: (q) => [{ type: q.split("| ")[1].split(" ")[0], args: { n: 2, field: "t", direction: "desc" } }], run: (r) => r, match: () => true });
  ok(asked.length === 2 && asked[1] === `logs last 1d | head ${ROW_POOL}`, "a range that reaches the archive: the rows of every tier are read to be ranked here");
  const tooMany: any = await runChain(`q`, ranked, { execute: exec({ tiers: ["hot_warm", "cold_parquet"] }), pipes: () => [{ type: "x" }], run: (r) => [{ count: r.length }] });
  ok(j(tooMany.rows) === j([{ count: 2 }]) && tooMany.plan.incomplete === true && /ranked within the resident tier/.test(tooMany.warnings?.[0] ?? ""), `…and when more match than were read (500,000 against 2), the resident ranking is used and said to be partial  [${tooMany.warnings?.[0]?.slice(0, 60)}]`);
  // rankedAcrossTiers leaves every other answer alone.
  const first = { success: true, rows: [1], plan: { tiers: ["hot_warm"], reason: "time range within the 30d warm-retention boundary" } } as any;
  const never = { execute: async () => { throw new Error("must not run"); }, pipes: () => [], run: (r: any[]) => r };
  ok(await rankedAcrossTiers(first, `logs last 1d | sort port desc | head 3`, 0, never) === first, "a ranked search in a resident range is PostgreSQL's answer, untouched");
  const arch = { success: true, rows: [1], plan: { tiers: ["hot_warm", "cold_parquet"] } } as any;
  ok(await rankedAcrossTiers(arch, `logs last 90d | sort timestamp desc | head 3`, 0, never) === arch && await rankedAcrossTiers(arch, `logs last 90d | head 3`, 0, never) === arch && await rankedAcrossTiers(arch, `logs last 90d | sort port desc | stats count`, 0, never) === arch,
    "a time-ordered search, an unsorted one and an aggregate over the archive are untouched");
  const realPipes = (q: string) => parseExQLCached(q).pipes as any[];
  ok(await rankedAcrossTiers(arch, `logs last 90d | sort port desc | head 3`, 0, { ...never, pipes: realPipes, ranksItself: () => true }) === arch, "where the long-range tier takes the ORDER BY itself (ClickHouse), its ranking stands");
  const poolOf = (total: number) => ({ execute: async () => ({ success: true, rows: [{ port: 1, big: 2 }, { port: 9, big: 18 }, { port: 5, big: 10 }], totalCount: total, plan: { tiers: ["hot_warm", "cold_parquet"], totalPending: true } } as any), pipes: realPipes, run: (r: any[]) => r, match: () => true });
  const exact: any = await rankedAcrossTiers(arch, `logs last 90d | sort port desc | head 2`, 0, poolOf(3));
  ok(j(exact.rows.map((r: any) => r.port)) === "[9,5]" && exact.totalCount === 3 && !exact.plan.incomplete && !exact.plan.totalPending && /ranked by port over every matching event/.test(exact.plan.reason), `every match was read: ranked here, whole  [${j(exact.rows)}]`);
  const part: any = await rankedAcrossTiers(arch, `logs last 90d | sort port desc | head 2`, 0, poolOf(80_000));
  ok(j(part.rows) === j(arch.rows) && part.plan.incomplete === true && /Ranked by port within the resident tier: .* its 80,000 matching events are more than can be ranked together \(3 were read\)/.test(part.warnings?.[0] ?? ""),
    `more matched than can be ranked together: PostgreSQL's ranking of the resident tier is kept, and no longer called complete  [${part.warnings?.[0]?.slice(0, 60)}]`);
  const own = { success: true, rows: [{ big: 4 }], warnings: ["the engine's own note"], plan: { tiers: ["hot_warm", "cold_parquet"] } } as any;
  const computedExact: any = await rankedAcrossTiers(own, `logs last 90d | eval big = port * 2 | sort big desc | head 1`, 0, poolOf(3));
  const computedShort: any = await rankedAcrossTiers(own, `logs last 90d | eval big = port * 2 | sort big desc | head 1`, 0, poolOf(80_000));
  ok(j(computedExact.rows.map((r: any) => r.big)) === "[18]" && j(computedShort.rows) === j(own.rows) && computedShort.plan.incomplete === true && computedShort.warnings.length === 2 && computedShort.warnings[0] === "the engine's own note",
    "a sort on a computed field: ranked here when every match was read; otherwise the engine's pooled ranking is kept, marked incomplete with a note beside its own");
}

if (!requireLiveDb("the row-order exercise")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

const { executeExQL, validateExQL } = await import("../server/exqlEngine");
const { __setArchiveLimitsForTests } = await import("../server/exqlArchiveAggregate");
const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `roworder-${randomUUID().slice(0, 8)}`;
type Row = { id: string; ts: number; category: string; user: string | null; port: number | null };
const CATS = ["authentication", "network", "application"];
const mk = (id: string, ts: number, i: number, portOf: (i: number) => number | null): Row => ({ id, ts, category: CATS[i % 3], user: i % 11 === 0 ? null : `user${(i * 7) % 43}`, port: portOf(i) });

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [TENANT, "row order gate", `${TENANT}@example.test`]);
  const now = Date.now();
  // Resident ports stop at 900; the archive holds the largest (up to 5,000) and the smallest (negative) of the range.
  const hot: Row[] = Array.from({ length: 3_000 }, (_, i) => mk(`${TENANT}-h${i}`, now - (i + 1) * 20_000, i, (k) => (k % 13 === 0 ? null : (k * 31) % 900)));
  const tA = now - 200 * 864e5;
  const cold: Row[] = Array.from({ length: 6_000 }, (_, i) => mk(`${TENANT}-a${i}`, tA + i * 60_000, i + 5, (k) => (k % 13 === 0 ? null : k % 500 === 7 ? 4_000 + (k % 1_000) : k % 700 === 3 ? -(k % 90) - 1 : (k * 17) % 950)));
  for (let i = 0; i < hot.length; i += 500) {
    const part = hot.slice(i, i + 500), vals: any[] = [], ph: string[] = [];
    part.forEach((r, k) => { const n = k * 7; ph.push(`($${n + 1},$${n + 2},$${n + 3},'roworder','info',$${n + 4},$${n + 5},$${n + 6},$${n + 7})`); vals.push(r.id, TENANT, new Date(r.ts).toISOString(), r.category, `m ${r.id}`, r.user, r.port); });
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", port) VALUES ${ph.join(",")}`, vals);
  }
  const { writeParquet } = await import("../server/parquetColdWriter");
  const key = `roworder/${TENANT}-a.parquet`;
  fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
  await writeParquet(cold.map((r) => ({ id: r.id, tenantId: TENANT, timestamp: new Date(r.ts), source: "roworder", level: "info", category: r.category, message: `m ${r.id}`, user: r.user, port: r.port, normalizedPayload: {}, rawPayload: {} })) as any,
    { outputPath: path.join(COLD, key), compression: "BROTLI" });
  await pool.query(
    `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
     VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','brotli',$6,false)`,
    [TENANT, key, cold.length, new Date(cold[0].ts).toISOString(), new Date(cold[cold.length - 1].ts).toISOString(), fs.statSync(path.join(COLD, key)).size]);
  __setArchiveLimitsForTests({ page: 10_000 });

  const ALL = [...hot, ...cold];
  const YEAR = `after ${new Date(tA - 864e5).toISOString()} before ${new Date(now + 60_000).toISOString()}`;
  const lo = now - 6 * 3600e3, hi = now - 3600e3;
  const DAY = `after ${new Date(lo).toISOString()} before ${new Date(hi).toISOString()}`;
  const H = hot.filter((r) => r.ts >= lo && r.ts <= hi);
  const run = async (q: string, offset = 0) => await executeExQL(q, TENANT, offset) as any;
  const refused = (q: string) => (validateExQL(q) as any).argErrors as string[];
  const sum = (xs: Array<number | null>) => xs.reduce<number>((x, y) => x + (y ?? 0), 0);
  const ports = (rows: Row[]) => rows.map((r) => r.port).filter((x): x is number => x !== null);
  const newest = (rows: Row[]) => [...rows].sort((x, y) => y.ts - x.ts);

  console.log("\n4. A limit before an aggregate is the aggregate's rows — resident range");
  {
    const r1 = await run(`logs ${DAY} | head 10 | stats count`);
    ok(j(r1.rows) === j([{ count: 10 }]) && H.length > 100, `head 10 | stats count → 10 of ${H.length}  [${j(r1.rows)}]`);
    const top10 = ports(H).sort((x, y) => y - x).slice(0, 10);
    const r2 = await run(`logs ${DAY} | sort port desc | head 10 | stats sum(port), min(port)`);
    ok(j(r2.rows) === j([{ sum_port: sum(top10), min_port: top10[9] }]), `sort port desc | head 10 | stats sum(port), min(port) → ${sum(top10)}, ${top10[9]}  [${j(r2.rows)}]`);
    const r3 = await run(`logs ${DAY} | where port > 800 | head 5 | stats count by category`);
    ok(sum(r3.rows.map((g: any) => g.count)) === 5 && H.filter((r) => (r.port ?? 0) > 800).length > 5, `where … | head 5 | stats count by category: the groups add up to 5  [${j(r3.rows)}]`);
    const r4 = await run(`logs ${DAY} | tail 7 | stats count, sum(port)`);
    ok(j(r4.rows) === j([{ count: 7, sum_port: sum(newest(H).slice(-7).map((r) => r.port)) }]), `tail 7 | stats: the seven oldest  [${j(r4.rows)}]`);
    const r5 = await run(`logs ${DAY} | sample 50 | stats count`);
    ok(j(r5.rows) === j([{ count: 50 }]), `sample 50 | stats count → 50  [${j(r5.rows)}]`);
    const r6 = await run(`logs ${DAY} | head 10 | stats count by category | stats count`);
    ok(j(r6.rows) === j([{ count: new Set(newest(H).slice(0, 10).map((r) => r.category)).size }]), "a limit, an aggregate, and an aggregate of that");
    const r7 = await run(`logs ${DAY} | head 20 | timechart span=1d count`);
    ok(sum(r7.rows.map((b: any) => b.count)) === 20 && r7.rows.every((b: any) => "_bucket" in b), `head 20 | timechart: buckets of those 20  [${j(r7.rows)}]`);
  }

  console.log("\n5. Pipes that rewrite or number the rows");
  {
    const users = new Set(H.map((r) => r.user).filter(Boolean)).size, noUser = H.filter((r) => r.user === null).length, noPort = H.filter((r) => r.port === null).length;
    const r1 = await run(`logs ${DAY} | fields user, port | stats dc(user), count`);
    ok(j(r1.rows) === j([{ dc_user: users, count: H.length }]), `fields user, port | stats dc(user), count → ${users}, ${H.length}  [${j(r1.rows)}]`);
    const r2 = await run(`logs ${DAY} | table user, port | stats dc(user)`);
    ok(j(r2.rows) === j([{ dc_user: users }]), `table … | stats  [${j(r2.rows)}]`);
    const r3 = await run(`logs ${DAY} | streamstats count as i | where i <= 3 | stats count`);
    ok(j(r3.rows) === j([{ count: 3 }]), `streamstats count as i | where i <= 3 | stats count → 3  [${j(r3.rows)}]`);
    const r4 = await run(`logs ${DAY} | sort timestamp asc | accum port as running | stats max(running)`);
    ok(r4.rows[0]?.max_running === sum(H.map((r) => r.port)), `accum port as running | stats max(running) → the sum, ${sum(H.map((r) => r.port))}  [${j(r4.rows)}]`);
    const r5 = await run(`logs ${DAY} | fillnull value="none" user | stats count by user | sort count desc | head 1`);
    ok(j(r5.rows) === j([{ user: "none", count: noUser }]), `fillnull value="none" user | stats count by user → none: ${noUser}  [${j(r5.rows)}]`);
    const r6 = await run(`logs ${DAY} | fillnull value=0 port | stats avg(port), count(port)`);
    ok(r6.rows[0]?.count_port === H.length && Math.abs(r6.rows[0].avg_port - sum(H.map((r) => r.port)) / H.length) < 0.01, `fillnull value=0 port | stats avg(port), count(port): the filled rows count  [${j(r6.rows)}]`);
    const one = await run(`logs ${DAY} | fillnull value=0 port | stats avg(port)`), ev = await run(`logs ${DAY} | eval port = coalesce(port, 0) | stats sum(port), count(port)`);
    ok(Math.abs(one.rows[0]?.avg_port - sum(H.map((r) => r.port)) / H.length) < 0.01 && ev.rows[0]?.count_port === H.length, `…and so does a single statistic of a column an eval assigned (PostgreSQL averaged the column as stored)  [${j(one.rows)} ${j(ev.rows)}]`);
    const r7 = await run(`logs ${DAY} | fillnull value="none" | stats count by user | sort count desc | head 1`);
    ok(j(r7.rows) === j([{ user: "none", count: noUser }]), `fillnull of every field  [${j(r7.rows)}]`);
    const r8 = await run(`logs ${DAY} | fillnull value="none" user | where user = none | stats count`), r9 = await run(`logs ${DAY} | eval user = coalesce(user, "none") | where user = none | stats count`);
    ok(j(r8.rows) === j([{ count: noUser }]) && j(r9.rows) === j([{ count: noUser }]), `a filter on a column a fillnull or an eval assigned reads the new value: ${noUser}  [${j(r8.rows)} ${j(r9.rows)}]`);
    const r10 = await run(`logs ${DAY} | eval user = upper(user) | where user = USER1 | stats count`);
    ok(j(r10.rows) === j([{ count: H.filter((r) => r.user === "user1").length }]) && r10.rows[0].count > 0, `eval user = upper(user) | where user = USER1  [${j(r10.rows)}]`);
    void noPort;
    const pairs = new Set(H.map((r) => `${r.user}|${r.category}`)).size;
    const d1 = await run(`logs ${DAY} | dedup user, category | stats count`), d2 = await run(`logs ${DAY} | dedup user | stats count`), d3 = await run(`logs ${DAY} | dedup user, category`);
    ok(j(d1.rows) === j([{ count: pairs }]) && j(d2.rows) === j([{ count: users + 1 }]) && d3.totalCount === pairs && pairs > users + 1, `dedup user, category keeps one row per pair: ${pairs} (not ${users + 1}, one per user)  [${j(d1.rows)} ${d3.totalCount}]`);
    ok(refused(`logs ${DAY} | top 3 user by category`).length === 1 && refused(`logs ${DAY} | rare 3 user by category`).length === 1 && refused(`logs ${DAY} | top 3 user`).length === 0, "top/rare with a \"by\" is refused");
  }

  console.log("\n6. Over a range that reaches the archive");
  {
    const r1 = await run(`logs ${YEAR} | head 5000 | stats count, sum(port)`);
    ok(j(r1.rows) === j([{ count: 5_000, sum_port: sum(newest(ALL).slice(0, 5_000).map((r) => r.port)) }]), `head 5000 | stats: the 5,000 newest, 3,000 resident and 2,000 archived  [${j(r1.rows)}]`);
    const r2 = await run(`logs ${YEAR} | tail 7 | stats count, sum(port)`);
    ok(j(r2.rows) === j([{ count: 7, sum_port: sum(newest(ALL).slice(-7).map((r) => r.port)) }]), `tail 7 | stats: the seven oldest, all archived  [${j(r2.rows)}]`);
    const r3 = await run(`logs ${YEAR} | sort timestamp asc | accum port as running | stats max(running), count`);
    const running = [...ALL].sort((x, y) => x.ts - y.ts).reduce<number[]>((acc, r) => { acc.push((acc[acc.length - 1] ?? 0) + (r.port ?? 0)); return acc; }, []);
    ok(r3.rows[0]?.count === ALL.length && r3.rows[0]?.max_running === Math.max(...running), `accum over both tiers in time order  [${j(r3.rows)} want ${Math.max(...running)}]`);
    const r4 = await run(`logs ${YEAR} | fields user | stats dc(user), count`);
    ok(j(r4.rows) === j([{ dc_user: new Set(ALL.map((r) => r.user).filter(Boolean)).size, count: ALL.length }]) && !r4.plan?.incomplete && !r4.warnings?.some((w: string) => /Computed over/.test(w)), `every matching row fits the pool: whole, and unlabelled  [${j(r4.rows)}]`);
    const r5 = await run(`logs ${YEAR} | streamstats count as i | where i <= 3 | stats count`);
    ok(j(r5.rows) === j([{ count: 3 }]), "streamstats | where | stats");
    const top10 = ports(ALL).sort((x, y) => y - x).slice(0, 10);
    const r6 = await run(`logs ${YEAR} | sort port desc | head 10 | stats sum(port), min(port)`);
    ok(j(r6.rows) === j([{ sum_port: sum(top10), min_port: top10[9] }]) && top10[9] > 900, `sort port desc | head 10 | stats: the ten largest are archived (≥ ${top10[9]}; no resident port exceeds 899)  [${j(r6.rows)}]`);
  }

  console.log("\n7. A row search ranked by a field ranks the archive too");
  {
    const desc = ports(ALL).sort((x, y) => y - x), asc = ports(ALL).sort((x, y) => x - y);
    const r1 = await run(`logs ${YEAR} | sort port desc | head 10 | fields port`);
    ok(j(r1.rows.map((r: any) => r.port)) === j(desc.slice(0, 10)) && !r1.plan?.incomplete, `sort port desc | head 10 → ${j(desc.slice(0, 10))}  [${j(r1.rows.map((r: any) => r.port))}]`);
    ok(Math.max(...ports(hot)) < desc[9], "…none of which the resident tier holds (it used to answer with its own ten)");
    const r2 = await run(`logs ${YEAR} | sort port asc | head 5 | fields port`);
    ok(j(r2.rows.map((r: any) => r.port)) === j(asc.slice(0, 5)) && asc[0] < 0 && !r2.plan?.incomplete, `sort port asc | head 5 → ${j(asc.slice(0, 5))}  [${j(r2.rows.map((r: any) => r.port))}]`);
    const net = ports(ALL.filter((r) => r.category === "network")).sort((x, y) => y - x);
    const r3 = await run(`logs ${YEAR} | where category = network | sort -port | head 4`);
    ok(j(r3.rows.map((r: any) => r.port)) === j(net.slice(0, 4)) && r3.totalCount === ALL.filter((r) => r.category === "network").length, `filtered, with the -field spelling; the total is the matches  [${j(r3.rows.map((r: any) => r.port))} of ${r3.totalCount}]`);
    const page1 = await run(`logs ${YEAR} | sort port desc`), page2 = await run(`logs ${YEAR} | sort port desc`, page1.rows.length);
    ok(page1.rows.length > 10 && j(page1.rows.slice(0, 5).map((r: any) => r.port)) === j(desc.slice(0, 5)) && j(page2.rows.slice(0, 3).map((r: any) => r.port)) === j(desc.slice(page1.rows.length, page1.rows.length + 3)), `with no limit it is a page, and the next page follows it  [${page1.rows.length} rows, then ${j(page2.rows.slice(0, 3).map((r: any) => r.port))}]`);
    ok(/ranked by port over every matching event/.test(page1.plan?.reason ?? ""), `the receipt says how it was ranked  [${page1.plan?.reason}]`);
    const r5 = await run(`logs ${YEAR} | eval big = port * 2 | sort big desc | head 3`);
    ok(j(r5.rows.map((r: any) => r.big)) === j(desc.slice(0, 3).map((x) => x * 2)), "ranked by a computed field");
    const byTime = await run(`logs ${YEAR} | sort timestamp desc | head 3`), plain = await run(`logs ${YEAR} | head 3`);
    ok(j(byTime.rows.map((r: any) => r.id)) === j(newest(ALL).slice(0, 3).map((r) => r.id)) && j(plain.rows.map((r: any) => r.id)) === j(byTime.rows.map((r: any) => r.id)) && !/ranked by/.test(byTime.plan?.reason ?? ""), "a search in time order is as it was");
    const resident = await run(`logs ${DAY} | sort port desc | head 3`);
    ok(j(resident.rows.map((r: any) => r.port)) === j(ports(H).sort((x, y) => y - x).slice(0, 3)) && !/ranked by/.test(resident.plan?.reason ?? ""), "a resident range is PostgreSQL's own ranking, untouched");
  }
} finally {
  await purgeTenant(pool as any, TENANT).catch((e: any) => console.log(`  (cleanup: ${e?.message})`));
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
