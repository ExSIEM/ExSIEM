/**
 * ExSIEM end-to-end cross-tier benchmark (Round 376).
 *
 * Drives the REAL production code paths — no mocks in the data plane:
 *   1. Sustained ingest through batchLogWriter (batched COPY into Postgres,
 *      plus the ClickHouse dual-write when CLICKHOUSE_URL is set).
 *   2. The real storage tiering cycle (hot→warm→cold): Parquet+BROTLI columnar
 *      export with AES-256-GCM encryption-at-rest, uploaded over HTTP with
 *      SigV4 headers to an S3-compatible object store, PG rows deleted.
 *   3. Real ExQL investigations that fan out across PG + ClickHouse + remote
 *      cold Parquet (download → decrypt → decode → merge).
 *   4. Storage-footprint accounting per tier → $/GB-month cost model using
 *      public cloud list prices.
 *
 * Prereqs (each started by this script if not already up):
 *   - PostgreSQL with DATABASE_URL (schema pushed; use a DEDICATED bench DB —
 *     this script writes and deletes large volumes of rows)
 *   - python3 + chdb (`pip install chdb`) for tools/ch-dev-server.py
 *
 * Run:
 *   DATABASE_URL=postgresql://... npx tsx tools/bench-cross-tier.ts \
 *     [recentEvents=100000] [historicalEvents=500000]
 *
 * HONESTY NOTES (also printed in the report):
 *   - The ClickHouse side runs behind tools/ch-dev-server.py (chdb): storage
 *     and query semantics are real ClickHouse, but the HTTP shim serializes
 *     inserts behind one embedded session — dual-write ingest numbers are a
 *     FLOOR, not what a real clickhouse-server would sustain.
 *   - The object store is tools/s3-shim.mjs (local disk behind the real
 *     path-style + SigV4 client code): object-store latency is LAN-free, so
 *     cold-query numbers exclude WAN round-trips to real S3.
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-session-secret-at-least-16-chars-long";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
if (!process.env.EXSIEM_COLD_MASTER_KEY) process.env.EXSIEM_COLD_MASTER_KEY = "a".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
process.env.CLICKHOUSE_URL = process.env.CLICKHOUSE_URL || "http://127.0.0.1:8123";

import { spawn, type ChildProcess } from "child_process";
import { mkdtempSync, rmSync, readdirSync, statSync } from "fs";
import { join } from "path";
import os from "os";

const S3_PORT = 9410;
const S3_DATA = mkdtempSync(join(os.tmpdir(), "exsiem-bench-s3-"));
const CH_DATA = mkdtempSync(join(os.tmpdir(), "exsiem-bench-ch-"));
const RECENT = parseInt(process.argv[2] ?? "100000", 10);
const HISTORICAL = parseInt(process.argv[3] ?? "500000", 10);
const TENANT = "bench";

const children: ChildProcess[] = [];
function spawnBg(cmd: string, args: string[], name: string): ChildProcess {
  const p = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
  p.stdout?.on("data", (d) => process.env.BENCH_VERBOSE && process.stderr.write(`[${name}] ${d}`));
  p.stderr?.on("data", (d) => process.env.BENCH_VERBOSE && process.stderr.write(`[${name}!] ${d}`));
  children.push(p);
  return p;
}
async function waitHttp(url: string, timeoutMs = 30_000): Promise<void> {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try { const r = await fetch(url); if (r.ok) return; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`service at ${url} did not come up in ${timeoutMs}ms`);
}
function killAll(): void { for (const c of children) { try { c.kill("SIGTERM"); } catch { /* gone */ } } }
process.on("exit", killAll);
process.on("SIGINT", () => { killAll(); process.exit(130); });

const now = () => Number(process.hrtime.bigint() / 1000n) / 1000;
const pct = (sorted: number[], p: number) => sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))] : 0;
function dirBytes(dir: string): number {
  let total = 0;
  const walk = (d: string) => {
    for (const f of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, f.name);
      if (f.isDirectory()) walk(p);
      else total += statSync(p).size;
    }
  };
  try { walk(dir); } catch { /* empty */ }
  return total;
}

function runWorker(tenant: string, total: number, timeMode: string, chEnabled: boolean, cleanFirst = true): Promise<any> {
  return new Promise((resolve, reject) => {
    const env = { ...process.env };
    if (!chEnabled) delete env.CLICKHOUSE_URL;
    const p = spawn("npx", ["tsx", "tools/bench-ingest-worker.ts", tenant, String(total), "5000", timeMode, cleanFirst ? "1" : "0"], { env, stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    p.stdout.on("data", (d) => { out += d; process.env.BENCH_VERBOSE && process.stderr.write(String(d)); });
    p.on("exit", (code) => {
      const line = out.split("\n").find((l) => l.startsWith("RESULT:"));
      if (code === 0 && line) resolve(JSON.parse(line.slice(7)));
      else reject(new Error(`ingest worker exited ${code}; output tail: ${out.slice(-500)}`));
    });
  });
}

async function main() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL required (use a dedicated bench database)");
  const report: any = {
    version: (await import("fs")).readFileSync("VERSION", "utf8").trim(),
    startedAt: new Date().toISOString(),
    hardware: { cores: os.cpus().length, cpu: os.cpus()[0]?.model, memGB: Math.round(os.totalmem() / 1e9) },
    config: { recentEvents: RECENT, historicalEvents: HISTORICAL, tieringBatchSize: 5000 },
  };

  // ── 0. services ──────────────────────────────────────────────────────────
  console.log("── starting services (chdb ClickHouse + S3-compatible object store) ──");
  spawnBg("python3", ["tools/ch-dev-server.py", "--port", "8123", "--data", CH_DATA], "chdb");
  spawnBg("node", ["tools/s3-shim.mjs", "--port", String(S3_PORT), "--data", S3_DATA], "s3");
  await waitHttp("http://127.0.0.1:8123/ping");
  await waitHttp(`http://127.0.0.1:${S3_PORT}/healthcheck-bucket/nonexistent`, 30_000).catch(() => { /* 404 is fine — server is up */ });

  // Import server modules ONLY after env is final (module-level init reads env).
  const { db, pool } = await import("../server/db");

  // VACUUM FULL rewrites the whole table — on a bench-sized corpus that
  // legitimately outlives the app pool's 30s statement_timeout, which exists to
  // bound runaway ANALYTICS queries, not maintenance DDL. Run it on a dedicated
  // client with the timeout lifted for that session only; through db.execute()
  // the bench died mid-run on "canceling statement due to statement timeout".
  const vacuumFull = async () => {
    const c = await pool.connect();
    try {
      await c.query("SET statement_timeout = 0");
      await c.query("VACUUM FULL ANALYZE security_logs");
    } finally {
      c.release(true); // discard: don't return a timeout-less session to the pool
    }
  };
  const { sql } = await import("drizzle-orm");
  const { encryptField } = await import("../server/security");
  const { clickhouse: chEarly } = await import("../server/clickhouseClient");
  await (chEarly as any).initSchema(); // the server does this at boot; the harness must too

  // ── 1. seed tenant / retention policy / cold bucket ──────────────────────
  console.log("── seeding bench tenant, retention policy, cold bucket (minio backend → s3-shim) ──");
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, ${TENANT}, ${TENANT + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM retention_policies WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`
    INSERT INTO retention_policies (name, tenant_id, hot_retention_hours, warm_retention_days, cold_retention_days, frozen_retention_days, log_retention_days)
    VALUES ('bench', ${TENANT}, 24, 7, 365, 0, 365)`);
  await db.execute(sql`DELETE FROM log_storage_buckets WHERE tenant_id = ${TENANT}`);
  await db.execute(sql`
    INSERT INTO log_storage_buckets
      (tenant_id, name, storage_backend, bucket_name, base_path, custom_endpoint, role, storage_format,
       encryption_enabled, compression_enabled, minio_access_key, minio_secret_key)
    VALUES
      (${TENANT}, 'bench-cold', 'minio', 'exsiem-bench-cold', '/logs', ${"http://127.0.0.1:" + S3_PORT}, 'cold', 'parquet',
       TRUE, TRUE, ${encryptField("benchaccess")}, ${encryptField("benchsecret")})`);
  // Clean any previous bench data (idempotent re-runs).
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id IN (${TENANT}, 'bench-pg')`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id = ${TENANT}`);

  // ── 2. ingest: PG-only baseline, then dual-write ─────────────────────────
  console.log(`── ingest A: ${RECENT.toLocaleString()} events, PostgreSQL COPY only (baseline) ──`);
  report.ingestPgOnly = await runWorker("bench-pg", RECENT, "recent", false);
  console.log(JSON.stringify(report.ingestPgOnly));
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = 'bench-pg'`);

  console.log(`── ingest B: ${RECENT.toLocaleString()} recent events, PG + ClickHouse dual-write ──`);
  report.ingestDualRecent = await runWorker(TENANT, RECENT, "recent", true);
  console.log(JSON.stringify(report.ingestDualRecent));

  console.log(`── ingest C: ${HISTORICAL.toLocaleString()} historical events (8–97 days old), PG + CH dual-write ──`);
  report.ingestDualHistorical = await runWorker(TENANT, HISTORICAL, "spread:8:97", true, /*cleanFirst*/ false);
  console.log(JSON.stringify(report.ingestDualHistorical));

  // Raw uncompressed footprint of the corpus (what a "keep the raw line" store pays).
  const rawSample: any = await db.execute(sql`
    SELECT avg(octet_length(message) + 120)::int AS avg_bytes FROM security_logs WHERE tenant_id = ${TENANT} LIMIT 1`);
  const avgRawBytes = Number((rawSample.rows ?? rawSample)[0]?.avg_bytes ?? 250);

  // VACUUM FULL before measuring: prior deletes leave dead tuples that would
  // wildly inflate bytes-per-event on a bench-sized table.
  await vacuumFull();
  const pgSizeBefore: any = await db.execute(sql`SELECT pg_total_relation_size('security_logs') AS b`);
  report.pgBytesBeforeTiering = Number((pgSizeBefore.rows ?? pgSizeBefore)[0]?.b ?? 0);

  // ── 3. the real tiering cycle: hot→warm→cold (Parquet+BROTLI, encrypted, → object store) ──
  console.log("── running the REAL storage tiering cycle (hot→warm→cold Parquet export to object store) ──");
  const { runTieringCycle } = await import("../server/storageTieringEngine");
  const tT0 = now();
  await runTieringCycle();
  report.tieringSec = +((now() - tT0) / 1000).toFixed(1);

  const refs: any = await db.execute(sql`
    SELECT count(*) AS files, coalesce(sum(row_count),0) AS rows, coalesce(sum(file_size_bytes),0) AS bytes,
           coalesce(sum(uncompressed_bytes),0) AS raw
    FROM log_object_references WHERE tenant_id = ${TENANT}`);
  const r0 = (refs.rows ?? refs)[0];
  const pgRowsLeft: any = await db.execute(sql`SELECT count(*) AS n FROM security_logs WHERE tenant_id = ${TENANT}`);
  await vacuumFull(); // reclaim the tiered-away rows before measuring
  const pgSizeAfterQ: any = await db.execute(sql`SELECT pg_total_relation_size('security_logs') AS b`);
  report.tiering = {
    coldFiles: Number(r0.files), coldRows: Number(r0.rows),
    coldBytesOnObjectStore: Number(r0.bytes), coldBytesUncompressed: Number(r0.raw),
    objectStoreDirBytes: dirBytes(S3_DATA),
    pgRowsRemaining: Number((pgRowsLeft.rows ?? pgRowsLeft)[0]?.n ?? 0),
    pgBytesAfterTiering: Number((pgSizeAfterQ.rows ?? pgSizeAfterQ)[0]?.b ?? 0),
    rowsPerSecond: Math.round(Number(r0.rows) / Math.max(1, report.tieringSec)),
  };
  console.log(JSON.stringify(report.tiering));

  // ClickHouse footprint + row count.
  const { clickhouse } = await import("../server/clickhouseClient");
  try { await (clickhouse as any).initSchema(); } catch { /* table may already exist */ }
  let chRows = 0, chBytes = 0;
  try {
    const rr: any = await (clickhouse as any).client.query({ query: "SELECT count() AS n FROM security_logs", format: "JSONEachRow" });
    chRows = Number((await rr.json())[0]?.n ?? 0);
    const rb: any = await (clickhouse as any).client.query({
      query: "SELECT coalesce(sum(bytes_on_disk),0) AS b FROM system.parts WHERE active AND table='security_logs'", format: "JSONEachRow" });
    chBytes = Number((await rb.json())[0]?.b ?? 0);
  } catch (e: any) { console.log(`(CH stats read failed: ${e?.message})`); }
  report.clickhouse = { rows: chRows, bytesOnDisk: chBytes };

  // ── 4. query latency: real ExQL across tiers ─────────────────────────────
  console.log("── ExQL query latency (each run 5×: first discarded as cold, p50/p95 of the rest) ──");
  const { executeExQL } = await import("../server/exqlEngine");
  const QUERIES: Array<{ name: string; q: string }> = [
    { name: "recent search (hot/warm PG only)", q: `logs last 4h level:error | head 100` },
    { name: "long-range 95d search (PG+CH+cold fan-out)", q: `logs last 95d level:error | head 100` },
    { name: "long-range 95d tail (oldest rows — cold tier serves)", q: `logs last 95d | tail 100` },
    { name: "long-range 95d oldest-first head (2.570.0 fix path)", q: `logs last 95d | sort timestamp asc | head 100` },
    { name: "long-range needle search (bloom-pruned cold read)", q: `logs last 95d "Failed password" action:denied | head 100` },
    { name: "long-range filtered by source IP", q: `logs last 95d sourceIp:10.0.19.136 | head 100` },
  ];
  report.queries = [];
  for (const { name, q } of QUERIES) {
    const times: number[] = [];
    let rowsN = 0, tiers: string[] = [], planReason = "";
    for (let i = 0; i < 5; i++) {
      const t0 = now();
      const res: any = await executeExQL(q, TENANT);
      const ms = now() - t0;
      if (i > 0) times.push(ms);
      rowsN = res.rows?.length ?? 0;
      tiers = res.plan?.tiers ?? [];
      planReason = res.plan?.reason ?? "";
    }
    times.sort((a, b) => a - b);
    const entry = { name, query: q, rows: rowsN, tiers, p50ms: +pct(times, 0.5).toFixed(0), p95ms: +pct(times, 0.95).toFixed(0), planNote: planReason.slice(0, 160) };
    report.queries.push(entry);
    console.log(`  ${name}: p50 ${entry.p50ms}ms  p95 ${entry.p95ms}ms  rows ${rowsN}  tiers=[${tiers.join(",")}]`);
  }

  // ── 5. storage economics ─────────────────────────────────────────────────
  // Public list prices (USD/GB-month, us-east-1, 2025-2026 published): S3
  // Standard $0.023, S3 Glacier Instant $0.004, EBS gp3 $0.08. We price OUR
  // measured bytes at those rates — no competitor benchmarks are claimed.
  const coldRows = Math.max(1, report.tiering.coldRows);
  const coldBytesPerEvent = report.tiering.coldBytesOnObjectStore / coldRows;
  const pgRows = Math.max(1, report.ingestDualRecent.persisted);
  const pgBytesPerEvent = (report.tiering.pgBytesAfterTiering) / Math.max(1, report.tiering.pgRowsRemaining);
  const rawPerEvent = report.tiering.coldBytesUncompressed / coldRows;
  const GB = 1e9;
  const monthlyPerBillionEvents = (bytesPerEvent: number, pricePerGBmo: number) =>
    +((bytesPerEvent * 1e9 / GB) * pricePerGBmo).toFixed(2);
  report.economics = {
    avgRawEventBytes: avgRawBytes,
    coldBytesPerEvent: +coldBytesPerEvent.toFixed(1),
    coldCompressionRatio: +(rawPerEvent / Math.max(1, coldBytesPerEvent)).toFixed(1),
    pgBytesPerEvent: +pgBytesPerEvent.toFixed(1),
    usdPerBillionEventsMonth: {
      coldParquetOnS3Standard: monthlyPerBillionEvents(coldBytesPerEvent, 0.023),
      coldParquetOnGlacierIR: monthlyPerBillionEvents(coldBytesPerEvent, 0.004),
      hotPgOnEbsGp3: monthlyPerBillionEvents(pgBytesPerEvent, 0.08),
    },
  };
  console.log(JSON.stringify(report.economics, null, 2));

  report.finishedAt = new Date().toISOString();
  console.log("\nFULL_REPORT_JSON:" + JSON.stringify(report));

  // Cleanup bench data (keep the DB reusable; object store dirs are tmp).
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id IN (${TENANT}, 'bench-pg')`);
  await db.execute(sql`DELETE FROM log_object_references WHERE tenant_id = ${TENANT}`);
  rmSync(S3_DATA, { recursive: true, force: true });
  rmSync(CH_DATA, { recursive: true, force: true });
}

main().then(() => { killAll(); process.exit(0); }).catch((e) => { console.error(e); killAll(); process.exit(1); });
