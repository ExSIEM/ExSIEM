/** ExSIEM — release regression test. */
/**
 * Order, paging and counts across the historical tiers (Assessment 110: Q14,
 * Q15, Q16, Q17, Q18, Q19, Q-R01).
 *
 *   Q14   `sort threatScore desc | head 1` over 60 days read ClickHouse's
 *         NEWEST row and re-sorted it: an older row scoring 99 lost to a new
 *         one scoring 1. The sort is now pushed to ClickHouse when it holds the
 *         column; when it cannot be, a read that stopped at its cap marks the
 *         answer incomplete instead of calling it the top N.
 *   Q15   a Parquet file is ordered (source, source_ip, timestamp) and the
 *         reader stopped at the first N matching rows — `head 1` was the
 *         alphabetically-first source, not the newest event.
 *   Q16   ClickHouse was read 5,000 deep under a 10,000-row page window, so
 *         offset 5000 came back empty with a complete receipt.
 *   Q17   a failed cross-tier page re-fetch fell back to a page-local merge
 *         known to repeat/skip rows, silently.
 *   Q18   a page ClickHouse filled never read (or counted) the window past
 *         its TTL, and the total read exact.
 *   Q-R01 equal timestamps had no shared tie-break across tiers.
 *
 * Live: hot rows in security_logs, ClickHouse enabled against a closed port
 * with queryLogs answered by a stand-in that honours exactly what is pushed
 * (columns, order, limit), real Parquet files for the reader.
 * NOT exercised: a real ClickHouse server; an injected PostgreSQL failure for
 * Q17 (pinned from source).
 *
 * Run: npx tsx tests/exql-tier-order-and-paging.test.ts
 */
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ??= "ab".repeat(32);
process.env.EXSIEM_OFFLINE ??= "true";
process.env.CLICKHOUSE_URL = "http://127.0.0.1:59995";
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-order-gate-"));
process.env.COLD_STORAGE_PATH = COLD;
const LIVE = requireLiveDb("tier order and paging");
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => fs.readFileSync(path.join(process.cwd(), p), "utf8");

console.log("\n── Q15: a Parquet file's newest rows, not its first ──");
{
  const { writeParquet } = await import("../server/parquetColdWriter");
  const { readParquetFile, searchParquetFiles } = await import("../server/parquetColdReader");
  const t = Date.now() - 50 * 864e5;
  const rows = [
    { id: "old-a", tenantId: "T", timestamp: new Date(t - 3_600_000), source: "aaa", level: "info", category: "c", message: "m" },
    { id: "mid-m", tenantId: "T", timestamp: new Date(t - 1_800_000), source: "mmm", level: "info", category: "c", message: "m" },
    { id: "new-z", tenantId: "T", timestamp: new Date(t), source: "zzz", level: "info", category: "c", message: "m" },
  ];
  const f = path.join(COLD, "order.parquet");
  await writeParquet(rows as any, { outputPath: f, compression: "UNCOMPRESSED" });
  const firstN = (await readParquetFile(f, { tenantId: "T", limit: 1 } as any)).map((r) => r.id);
  ok(firstN.join() === "old-a", `control: without an order the reader returns the file's first row (source order)  [${firstN}]`);
  const newest = (await readParquetFile(f, { tenantId: "T", limit: 1, order: "newest" } as any)).map((r) => r.id);
  ok(newest.join() === "new-z", `order newest, limit 1 → the newest event  [${newest}]`);
  const oldest = (await readParquetFile(f, { tenantId: "T", limit: 2, order: "oldest" } as any)).map((r) => r.id);
  ok(oldest.join() === "old-a,mid-m", `order oldest, limit 2 → the two oldest, oldest first  [${oldest}]`);
  const viaSearch = (await searchParquetFiles([f], { tenantId: "T", limit: 1, order: "newest" } as any, { concurrency: 1 } as any)).map((r: any) => r.id);
  ok(viaSearch.join() === "new-z", `…and through searchParquetFiles  [${viaSearch}]`);
  ok(/const order = input\.order;/.test(read("server/coldTierQuery.ts")) && /^\s+order, \/\/ Q15/m.test(read("server/coldTierQuery.ts")), "searchColdTier passes its order to the Parquet reader");
  ok(/if \(!q\.order\) \{ if \(out\.length >= limit\) break; \}/.test(read("server/parquetWorker.cjs")), "the worker-pool reader keeps time extremes too");
}

console.log("\n── Q17 / Q-R01 (source) ──");
{
  const src = read("server/exqlEngine.ts");
  ok(/tierPageRefetchFailed = String\(/.test(src) && /queryPlan\.incomplete = true;\s*queryPlan\.degraded = \[\.\.\.\(queryPlan\.degraded \?\? \[\]\), \{ tier: "hot_warm", error: `cross-tier page window re-fetch failed/.test(src),
    "Q17: a failed page re-fetch marks the page incomplete and names the failure (no silent page-local merge)");
  // The tie-break direction and the cross-tier tie are gated in tests/exql-tie-order-and-cold-early-stop.test.ts.
  ok(/ORDER BY \$\{orderBy\} \$\{orderDir\}, id \$\{idDir\}/.test(read("server/clickhouseClient.ts")), "Q-R01: ClickHouse breaks ties on id");
}

console.log("\n── Q19: aggregates and timecharts carry the receipt ──");
{
  const { aggregateReceipt } = await import("../server/exqlTierResidual");
  const { searchCompleteness } = await import("../shared/searchCompleteness");
  const w = "Aggregation covers only the hot/warm tier (~7d).";
  const r: any = aggregateReceipt({ success: true, warnings: [w] } as any, w);
  ok(searchCompleteness(r.plan)?.partial === true && r.plan.reason === w, `a hot-only long-range aggregate is a partial receipt, not none  [${JSON.stringify(r.plan)}]`);
  const lb: any = aggregateReceipt({ success: true, countIsLowerBound: true } as any, null);
  ok(searchCompleteness(lb.plan)?.totalIsLowerBound === true, "a bounded aggregate count is \"at least N\" in the receipt");
  ok(aggregateReceipt({ success: true } as any, null).plan === undefined, "control: a complete aggregate gets no invented receipt");
}

if (!LIVE) {
  console.log(`\n  tier order and paging: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `order-gate-${randomUUID().slice(0, 8)}`;

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "order gate", `${TENANT}@example.test`]);
  const now = Date.now();
  await pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, threat_score, "user")
     VALUES ($1,$2,$3,'order-gate','info','c','hot',$4,'mallory')`, [`${TENANT}-hot-low`, TENANT, new Date(now - 60_000).toISOString(), 2]);
  const { executeExQL } = await import("../server/exqlEngine");
  const { clickhouse } = await import("../server/clickhouseClient") as any;
  const realQueryLogs = clickhouse.queryLogs;
  let chRows: any[] = [];
  const asked: any[] = [];
  const COLS: Record<string, string> = { timestamp: "timestamp", ai_threat_score: "ai_threat_score", level: "level", source: "source", source_ip: "source_ip" };
  // What clickhouseClient.queryLogs does with what it is given: tenant, time,
  // the asked ORDER BY column + id tie-break, LIMIT/OFFSET.
  clickhouse.queryLogs = async (o: any) => {
    asked.push(o);
    const col = COLS[o.orderBy ?? "timestamp"];
    const dir = o.orderDir === "ASC" ? 1 : -1;
    const key = (r: any) => (col === "timestamp" ? Date.parse(r.timestamp) : r[col]);
    const rows = chRows.filter((r) => r.tenant_id === o.tenantId && (!o.since || Date.parse(r.timestamp) >= o.since.getTime()))
      .sort((a, b) => { const d = key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0; return d !== 0 ? dir * d : dir * (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); })
      .slice(o.offset ?? 0, (o.offset ?? 0) + Math.min(o.limit ?? 100, 10_000));
    return { rows, total: rows.length, totalIsLowerBound: false };
  };
  const ch = (id: string, daysAgo: number, score: number, extra: any = {}) => ({ id: `${TENANT}-ch-${id}`, tenant_id: TENANT, timestamp: new Date(now - daysAgo * 864e5).toISOString(),
    source: "order-gate", level: "info", category: "c", message: "ch", action: "", user: "", protocol: "", source_ip: "", dest_ip: "", port: 0, ai_threat_score: score, ...extra });
  try {
    console.log("\n── Q14: top-N by a column ClickHouse holds ──");
    chRows = [ch("new-low", 10, 1), ch("old-high", 40, 99)];
    let r: any = await executeExQL("logs source=order-gate last 60d | sort threatScore desc | head 1", TENANT);
    ok(r.success && String(r.rows[0]?.id).endsWith("old-high"), `sort threatScore desc | head 1 → the 99, not the newest  [${r.rows.map((x: any) => x.id)}]`);
    ok(asked.at(-1)?.orderBy === "ai_threat_score" && asked.at(-1)?.orderDir === "DESC", `…because the sort was pushed to ClickHouse  [${asked.at(-1)?.orderBy} ${asked.at(-1)?.orderDir}]`);
    r = await executeExQL("logs source=order-gate last 60d | sort user asc | head 1", TENANT);
    ok(r.success && r.plan?.incomplete === true && /not the window's true top 1/.test(r.plan.reason ?? ""),
      `a sort ClickHouse cannot take, over a read that hit its cap, says it is not the true top N  [${r.plan?.reason}]`);

    console.log("\n── Q-R01: ties broken by id the same way on every tier ──");
    chRows = [ch("tie-a", 20, 5), ch("tie-b", 20, 5)];
    chRows[1].timestamp = chRows[0].timestamp;
    const t1: any = await executeExQL("logs source=order-gate last 60d | head 3", TENANT);
    const t2: any = await executeExQL("logs source=order-gate last 60d | head 3", TENANT);
    const ids1 = t1.rows.map((x: any) => x.id).join(), ids2 = t2.rows.map((x: any) => x.id).join();
    ok(ids1 === ids2 && ids1.indexOf("tie-b") < ids1.indexOf("tie-a"), `equal timestamps: id descending, run after run  [${ids1}]`);

    console.log("\n── Q16: a page past row 5000 ──");
    chRows = Array.from({ length: 5002 }, (_, i) => ch(`p${String(i).padStart(5, "0")}`, 10 + i / 1000, 1));
    const p5000: any = await executeExQL("logs source=order-gate last 60d | head 1", TENANT, 5001);
    // Merged order: the hot row, then ClickHouse p00000…; index 5001 is p05000. (It used to be [].)
    ok(p5000.success && p5000.rows.length === 1 && String(p5000.rows[0].id).endsWith("ch-p05000"), `offset 5001 (row 5002 of 5003) is served  [${p5000.rows.map((x: any) => x.id)}; total ${p5000.totalCount}]`);
    ok(asked.at(-1)?.limit >= 5002, `…ClickHouse is read as deep as the page window  [limit ${asked.at(-1)?.limit}]`);
    const deep: any = await executeExQL("logs source=order-gate last 60d | head 1", TENANT, 10_000);
    ok(deep.success && deep.plan?.incomplete === true && /cross-tier paging cap/.test(deep.plan.reason ?? ""), `past the 10,000-row cap the page says it is incomplete  [${deep.plan?.reason}]`);

    console.log("\n── Q19 live (ClickHouse off): a 60-day count and timechart say they are hot-only ──");
    {
      const realEnabled = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(clickhouse), "isEnabled")!;
      Object.defineProperty(clickhouse, "isEnabled", { get: () => false, configurable: true });
      try {
        const agg: any = await executeExQL("logs source=order-gate last 60d | count by user", TENANT);
        // With ClickHouse off the archive is the historical tier, and since 2026-12-27 a
        // mergeable aggregate reads it (server/exqlArchiveAggregate.ts): the plan names
        // both tiers and is complete. It used to be PostgreSQL-only, labelled incomplete.
        ok(agg.success && !agg.plan?.incomplete && agg.plan?.tiers?.join() === "hot_warm,cold_parquet", `count by over 60 days reads the archive too and says so  [${agg.plan?.tiers?.join()}: ${agg.plan?.reason?.slice(0, 60)}]`);
        const dc: any = await executeExQL("logs source=order-gate last 60d | stats dc(user) as users", TENANT);
        // Since 2026-12-28 a distinct count and a timechart read the archive as well
        // (server/exqlArchiveStatistics.ts): both tiers named, nothing incomplete.
        ok(dc.success && !dc.plan?.incomplete && dc.plan?.tiers?.join() === "hot_warm,cold_parquet", `a distinct count over 60 days is worked out across both tiers  [${dc.plan?.reason?.slice(0, 60)}]`);
        const tc: any = await executeExQL("logs source=order-gate last 60d | timechart span=1d count", TENANT);
        ok(tc.success && !tc.plan?.incomplete && tc.plan?.tiers?.join() === "hot_warm,cold_parquet" && !(tc.warnings ?? []).some((x: string) => /hot\/warm tier/.test(x)), `a 60-day timechart has the archive's buckets too  [${tc.plan?.reason?.slice(0, 80)}]`);
        const fu: any = await executeExQL("logs source=order-gate last 60d | stats first(user) as u", TENANT);
        ok(fu.success && fu.plan?.incomplete === true, `first(user), which depends on the order of single events, still carries an incomplete plan  [${fu.plan?.reason?.slice(0, 60)}]`);
      } finally { Object.defineProperty(clickhouse, "isEnabled", { get: realEnabled.get!.bind(clickhouse), configurable: true }); }
    }

    console.log("\n── Q18: a filled page over a window past ClickHouse's TTL ──");
    chRows = [ch("recent", 10, 1)];
    const long: any = await executeExQL("logs source=order-gate last 180d | head 1", TENANT);
    ok(long.success && long.plan?.totalCountIsLowerBound === true && /TTL \(cold archive\) was read, so its events are not counted/.test(long.plan.reason ?? ""),
      `the uncounted cold window makes the total a floor  [${long.plan?.reason}]`);
  } finally { clickhouse.queryLogs = realQueryLogs; }
} finally {
  console.log("\n── cleanup ──");
  await purgeTenant(pool as any, TENANT);
  const residue = await tenantResidue(pool as any, TENANT);
  ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n=== tier order and paging: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0); // the engine import holds timers open
