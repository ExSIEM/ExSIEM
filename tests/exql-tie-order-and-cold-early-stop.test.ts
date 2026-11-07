/** ExSIEM — release regression test. */
/**
 * Two cross-tier ordering defects the 2.1403.0 gates could not see
 * (Assessment 110, Q-R01 and Q15 — left PARTIAL there).
 *
 *   Q-R01  Equal timestamps must rank the same way on every tier: PostgreSQL
 *          orders `…, id DESC` (ASC on a tail read). The tier merge was a
 *          stable sort over "PostgreSQL rows, then ClickHouse rows", so a tie
 *          ACROSS tiers kept tier order: hot `m` came before ClickHouse `z`.
 *          The earlier check tied two ClickHouse rows only, which the stand-in
 *          already handed back in id order — it passed on the old merge too.
 *          ClickHouse broke ties `id ${orderDir}`, so `sort timestamp asc |
 *          head 1` read the tie's SMALLEST id where PostgreSQL shows the
 *          largest; the cold reader kept the largest on a `tail` read where
 *          PostgreSQL keeps the smallest.
 *   Q15    An ordered (head/tail by time) cold read stopped once the files
 *          read so far held N rows. Files are picked by partition date and
 *          overlap in time, so a newer row in a later file was never read.
 *          Now: stop only when no unread file's recorded [min, max] can hold a
 *          row ranking inside the current top N.
 *
 * Every check asserts an exact, ordered event-id list.
 * Live: hot rows in security_logs, ClickHouse enabled against a closed port
 * with queryLogs answered by a stand-in honouring exactly what is pushed
 * (order column, direction, id tie-break direction, limit) — as
 * tests/exql-tier-order-and-paging.test.ts does; real Parquet and gzip-NDJSON
 * cold objects with real log_object_references rows.
 * NOT exercised: a real ClickHouse server.
 *
 * Run: DATABASE_URL=… npx tsx tests/exql-tie-order-and-cold-early-stop.test.ts
 */
await import("../server/bootTimezone"); // the server's clock
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ??= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ??= "ab".repeat(32);
process.env.EXSIEM_OFFLINE ??= "true";
process.env.CLICKHOUSE_URL = "http://127.0.0.1:59994";
const COLD = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-tie-gate-"));
process.env.COLD_STORAGE_PATH = COLD;
const LIVE = requireLiveDb("tie order and cold early stop");
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { writeParquet } = await import("../server/parquetColdWriter");
const { searchParquetFiles, readParquetFile, keepTimeExtremes, orderedReadIsFinal } = await import("../server/parquetColdReader");
const MIN = 60_000;
const T = Date.now() - 200 * 864e5;
const row = (id: string, minsAgo: number, tenantId = "T") =>
  ({ id, tenantId, timestamp: new Date(T - minsAgo * MIN), source: "tie-gate", level: "info", category: "c", message: `m ${id}` });

console.log("\n── Q15: the stop rule ──");
{
  const top = [row("x", 10), row("y", 20)];
  ok(orderedReadIsFinal(top, 2, "newest", [{ min: T - 90 * MIN, max: T - 21 * MIN }]), "newest: an unread file entirely older than the 2nd-newest row may be skipped");
  ok(!orderedReadIsFinal(top, 2, "newest", [{ min: T - 900 * MIN, max: T - 15 * MIN }]), "newest: an unread file whose max is newer than the 2nd-newest row must be read");
  ok(!orderedReadIsFinal(top, 2, "newest", [{ min: T - 90 * MIN, max: T - 20 * MIN }]), "newest: a file reaching the same instant must be read (the id tie-break can rank it inside)");
  ok(!orderedReadIsFinal(top, 2, "newest", [null]), "a file with no recorded range must be read");
  ok(!orderedReadIsFinal([row("x", 10)], 2, "newest", [{ min: T - 900 * MIN, max: T - 800 * MIN }]), "fewer than N rows held: keep reading");
  ok(orderedReadIsFinal([row("x", 30), row("y", 20)].reverse(), 2, "oldest", [{ min: T - 10 * MIN, max: T }]), "oldest: an unread file entirely newer than the 2nd-oldest row may be skipped");
}

console.log("\n── Q15: overlapping Parquet files, read one at a time ──");
{
  // Partition order F0..F5. F5 is last but holds the 2nd-newest event.
  const files: Record<string, ReturnType<typeof row>[]> = {
    F0: [row("f0a", 10), row("f0b", 100), row("f0c", 110)],
    F1: [row("f1a", 500)], F2: [row("f2a", 600)], F3: [row("f3a", 700)], F4: [row("f4a", 800)],
    F5: [row("f5a", 20), row("f5b", 900)],
  };
  const paths: string[] = [], ranges: Array<{ min: number; max: number }> = [];
  for (const [name, rows] of Object.entries(files)) {
    const p = path.join(COLD, `q15-${name}.parquet`);
    await writeParquet(rows as any, { outputPath: p, compression: "UNCOMPRESSED" });
    paths.push(p);
    const ts = rows.map((r) => r.timestamp.getTime());
    ranges.push({ min: Math.min(...ts), max: Math.max(...ts) });
  }
  const ids = (rs: any[]) => rs.map((r) => r.id).join(",");
  const newest = await searchParquetFiles(paths, { tenantId: "T", limit: 2, order: "newest" } as any, { concurrency: 1, ranges });
  ok(ids(newest) === "f0a,f5a", `head 2 over overlapping files → f0a,f5a  [${ids(newest)}]`);
  const noRanges = await searchParquetFiles(paths, { tenantId: "T", limit: 2, order: "newest" } as any, { concurrency: 1 });
  ok(ids(noRanges) === "f0a,f5a", `…and without recorded ranges (every file is read)  [${ids(noRanges)}]`);
  const viaPool = await searchParquetFiles(paths, { tenantId: "T", limit: 2, order: "newest" } as any, { concurrency: 1, ranges, useWorkerPool: true });
  ok(ids(viaPool) === "f0a,f5a", `…and through the worker-thread pool  [${ids(viaPool)}]`);
  const oldestPaths = [...paths].reverse(), oldestRanges = [...ranges].reverse();
  const oldest = await searchParquetFiles(oldestPaths, { tenantId: "T", limit: 2, order: "oldest" } as any, { concurrency: 1, ranges: oldestRanges });
  ok(ids(oldest) === "f5b,f4a", `tail side: the 2 oldest → f5b,f4a  [${ids(oldest)}]`);
  const unordered = await searchParquetFiles(paths, { tenantId: "T", limit: 2 } as any, { concurrency: 1, ranges });
  // The writer orders a file (source, source_ip, timestamp): first N in file order is its OLDEST rows.
  ok(ids(unordered) === "f0c,f0b", `control: an unordered read keeps first-N-in-file-order  [${ids(unordered)}]`);
}

console.log("\n── Q-R01: the cold reader's tie-break follows the read ──");
{
  const p = path.join(COLD, "tie.parquet");
  await writeParquet([row("tie-a", 50), row("tie-z", 50), row("newer", 1)] as any, { outputPath: p, compression: "UNCOMPRESSED" });
  const head = (await readParquetFile(p, { tenantId: "T", limit: 1, order: "oldest" } as any)).map((r) => r.id).join();
  ok(head === "tie-z", `oldest-first for \`sort timestamp asc | head 1\`: the tie's largest id, as PostgreSQL's id DESC  [${head}]`);
  const tail = (await readParquetFile(p, { tenantId: "T", limit: 1, order: "oldest", idAsc: true } as any)).map((r) => r.id).join();
  ok(tail === "tie-a", `oldest-first for \`| tail 1\`: the tie's smallest id, as PostgreSQL's tail read (id ASC)  [${tail}]`);
  const pool = (await searchParquetFiles([p], { tenantId: "T", limit: 1, order: "oldest", idAsc: true } as any, { concurrency: 1, useWorkerPool: true })).map((r: any) => r.id).join();
  ok(pool === "tie-a", `…and in the worker-thread reader  [${pool}]`);
  const k = keepTimeExtremes([row("b", 5), row("a", 5), row("c", 5)], 3, "newest", true).map((r) => r.id).join();
  ok(k === "a,b,c", `keepTimeExtremes idAsc  [${k}]`);
}

if (!LIVE) {
  console.log(`\n  tie order and cold early stop: ${passed} passed, ${failed} failed (database half skipped)`);
  fs.rmSync(COLD, { recursive: true, force: true });
  process.exit(failed > 0 ? 1 : 0);
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `tie-gate-${randomUUID().slice(0, 8)}`;
const short = (id: unknown) => String(id).slice(TENANT.length + 1);

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, "tie gate", `${TENANT}@example.test`]);

  console.log("\n── Q15: searchColdTier — a later object (other format) overlaps ──");
  {
    const { searchColdTier } = await import("../server/coldTierQuery");
    // Newest partition: Parquet, 3 rows. Older partition: gzip NDJSON whose
    // range overlaps and which holds the 2nd-newest event. Older still: one
    // Parquet object entirely older (may be skipped).
    const day = (d: number) => new Date(T - d * 864e5);
    const pqRows = [row(`${TENANT}-pq-a`, 10, TENANT), row(`${TENANT}-pq-b`, 100, TENANT), row(`${TENANT}-pq-c`, 110, TENANT)];
    const ndRows = [row(`${TENANT}-nd-a`, 20, TENANT), row(`${TENANT}-nd-b`, 3000, TENANT)];
    const oldRows = [row(`${TENANT}-old-a`, 9000, TENANT)];
    const put = async (key: string, fmt: "parquet" | "ndjson", rows: any[], partition: Date) => {
      const p = path.join(COLD, key);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      if (fmt === "parquet") await writeParquet(rows, { outputPath: p, compression: "UNCOMPRESSED" });
      else fs.writeFileSync(p, zlib.gzipSync(rows.map((r) => JSON.stringify({ ...r, timestamp: r.timestamp.toISOString() })).join("\n")));
      const ts = rows.map((r) => r.timestamp.getTime());
      await pool.query(
        `INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted)
         VALUES ($1,$2,'cold','local','local',$3,$4,$5,$6,$7,$8,$9,false)`,
        [TENANT, key, rows.length, new Date(Math.min(...ts)).toISOString(), new Date(Math.max(...ts)).toISOString(), partition.toISOString(), fmt, fmt === "parquet" ? "none" : "gzip", fs.statSync(p).size],
      );
    };
    await put(`tie-gate/${TENANT}/p0.parquet`, "parquet", pqRows, day(0));
    await put(`tie-gate/${TENANT}/n1.ndjson.gz`, "ndjson", ndRows, day(1));
    await put(`tie-gate/${TENANT}/p2.parquet`, "parquet", oldRows, day(7));
    const r = await searchColdTier({ tenantId: TENANT, limit: 2, order: "newest", startTime: new Date(T - 30 * 864e5), endTime: new Date(T + MIN) } as any);
    ok(r.rows.map((x: any) => short(x.id)).join() === "pq-a,nd-a", `head 2 → pq-a,nd-a (the NDJSON object is read)  [${r.rows.map((x: any) => short(x.id))}]`);
    const t: any = await searchColdTier({ tenantId: TENANT, limit: 2, order: "oldest", startTime: new Date(T - 30 * 864e5), endTime: new Date(T + MIN) } as any);
    ok(t.rows.map((x: any) => short(x.id)).join() === "old-a,nd-b", `tail side → old-a,nd-b  [${t.rows.map((x: any) => short(x.id))}]`);
    await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1`, [TENANT]);
  }

  const { executeExQL } = await import("../server/exqlEngine");
  const { clickhouse } = await import("../server/clickhouseClient") as any;
  const realQueryLogs = clickhouse.queryLogs;

  console.log("\n── Q-R01: the SQL the real ClickHouse client builds ──");
  {
    const realRead = clickhouse.read;
    const sent: string[] = [];
    clickhouse.read = async (a: any) => { sent.push(String(a.query)); return { json: async () => (/count\(\)/.test(a.query) ? [{ total: "0" }] : []) }; };
    try {
      const orderOf = () => (sent.find((q) => /SELECT id, tenant_id/.test(q)) ?? "").match(/ORDER BY [^\n]+/)?.[0].trim();
      await realQueryLogs.call(clickhouse, { tenantId: TENANT, limit: 1, orderBy: "timestamp", orderDir: "ASC", idDir: "DESC", withTotal: false });
      ok(orderOf() === "ORDER BY timestamp ASC, id DESC", `orderDir ASC + idDir DESC → ${orderOf()}`);
      sent.length = 0;
      await realQueryLogs.call(clickhouse, { tenantId: TENANT, limit: 1, orderBy: "timestamp", orderDir: "DESC", withTotal: false });
      ok(orderOf() === "ORDER BY timestamp DESC, id DESC", `no idDir → the old tie-break, id follows orderDir  [${orderOf()}]`);
    } finally { clickhouse.read = realRead; }
  }

  let chRows: any[] = [];
  const asked: any[] = [];
  // clickhouseClient.queryLogs: tenant, time, `ORDER BY <col> <orderDir>, id <idDir ?? orderDir>`, LIMIT/OFFSET.
  clickhouse.queryLogs = async (o: any) => {
    asked.push(o);
    const dir = o.orderDir === "ASC" ? 1 : -1;
    const idd = (o.idDir ?? o.orderDir) === "ASC" ? 1 : -1;
    const rows = chRows.filter((r) => r.tenant_id === o.tenantId && (!o.since || Date.parse(r.timestamp) >= o.since.getTime()))
      .sort((a, b) => { const d = Date.parse(a.timestamp) - Date.parse(b.timestamp); return d !== 0 ? dir * Math.sign(d) : idd * (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); })
      .slice(o.offset ?? 0, (o.offset ?? 0) + Math.min(o.limit ?? 100, 10_000));
    return { rows, total: rows.length, totalIsLowerBound: false };
  };
  const now = Date.now();
  const X = new Date(now - 20 * 864e5).toISOString();
  const ch = (id: string, ts: string) => ({ id: `${TENANT}-${id}`, tenant_id: TENANT, timestamp: ts, source: "tie-gate", level: "info", category: "c", message: "ch",
    action: "", user: "", protocol: "", source_ip: "", dest_ip: "", port: 0, ai_threat_score: 1 });
  const hot = (id: string, ts: string, source = "tie-gate") => pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1,$2,$3,$4,'info','c','hot')`, [`${TENANT}-${id}`, TENANT, ts, source]);
  const ids = (r: any) => (r.rows ?? []).map((x: any) => short(x.id)).join(",");
  try {
    console.log("\n── Q-R01: PostgreSQL's own order for a three-way tie (the reference) ──");
    await hot("pg-m", X, "tie-ref"); await hot("pg-a", X, "tie-ref"); await hot("pg-z", X, "tie-ref");
    chRows = [];
    const ref: any = await executeExQL("logs source=tie-ref last 60d | head 3", TENANT);
    ok(ids(ref) === "pg-z,pg-m,pg-a", `hot only: id descending  [${ids(ref)}]`);

    console.log("\n── Q-R01: the same tie split across tiers ──");
    await hot("m", X);                      // PostgreSQL holds m
    chRows = [ch("a", X), ch("z", X)];      // ClickHouse holds a and z, same instant
    const merged: any = await executeExQL("logs source=tie-gate last 60d | head 3", TENANT);
    ok(ids(merged) === "z,m,a", `hot m + ClickHouse a,z tied → z,m,a, the order PostgreSQL gives the same three  [${ids(merged)}]`);
    const again: any = await executeExQL("logs source=tie-gate last 60d | head 3", TENANT);
    ok(ids(again) === ids(merged), "…run after run");
    const asc: any = await executeExQL("logs source=tie-gate last 60d | sort timestamp asc | head 3", TENANT);
    ok(ids(asc) === "z,m,a", `sort timestamp asc: equal keys still id descending, as PostgreSQL's ORDER BY …, id DESC  [${ids(asc)}]`);

    console.log("\n── Q-R01: ClickHouse's tie-break at its LIMIT ──");
    await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1 AND source = 'tie-gate'`, [TENANT]);
    const OLD = new Date(now - 40 * 864e5).toISOString();
    await hot("newest", new Date(now - 60_000).toISOString());
    chRows = [ch("tie-a", OLD), ch("tie-z", OLD)];
    const oldestHead: any = await executeExQL("logs source=tie-gate last 60d | sort timestamp asc | head 1", TENANT);
    ok(ids(oldestHead) === "tie-z", `sort timestamp asc | head 1 → tie-z (PostgreSQL: ts asc, id DESC), not the tie ClickHouse cut to  [${ids(oldestHead)}]`);
    ok(asked.at(-1)?.orderDir === "ASC" && asked.at(-1)?.idDir === "DESC", `…ClickHouse was asked ORDER BY timestamp ASC, id DESC  [${asked.at(-1)?.orderDir} / ${asked.at(-1)?.idDir}]`);
    const tail: any = await executeExQL("logs source=tie-gate last 60d | tail 1", TENANT);
    ok(ids(tail) === "tie-a", `control: tail 1 → tie-a (the display's last row: oldest, smallest id)  [${ids(tail)}]`);
    ok(asked.at(-1)?.orderDir === "ASC" && asked.at(-1)?.idDir === "ASC", `…read ORDER BY timestamp ASC, id ASC  [${asked.at(-1)?.orderDir} / ${asked.at(-1)?.idDir}]`);
  } finally { clickhouse.queryLogs = realQueryLogs; }
} finally {
  console.log("\n── cleanup ──");
  await pool.query(`DELETE FROM log_object_references WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
  await purgeTenant(pool as any, TENANT);
  const residue = await tenantResidue(pool as any, TENANT);
  ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
  await pool.end();
  fs.rmSync(COLD, { recursive: true, force: true });
}

console.log(`\n=== tie order and cold early stop: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { for (const f of failures) console.log("  - " + f); process.exit(1); }
process.exit(0); // the engine import holds timers open
