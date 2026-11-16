/**
 * Ingest worker for tools/bench-cross-tier.ts — runs ONE ingest configuration in
 * an isolated process (the ClickHouse dual-write is decided at module import
 * time from CLICKHOUSE_URL, so PG-only vs dual-write must be separate processes).
 *
 * Drives the REAL hot path: batchLogWriter.enqueue() → batched COPY into
 * security_logs (+ ClickHouse JSONEachRow insert when CLICKHOUSE_URL is set).
 *
 * SYSLOG_STAGING_TABLE=true measures the whole shipped path, not half of it:
 * COPY lands in the index-free security_logs_staging table and the staging
 * flusher (server/stagingFlusher.ts, which only server/index.ts used to start)
 * moves rows into security_logs. `eps` is end-to-end — the rows are counted
 * in security_logs after staging drains — and `stagingCopyEps` is the rate at
 * which COPY alone accepted them. Before this the worker never started the
 * flusher, so the 2026-10-13 campaign measured 43,100 "EPS" with 100,000 rows
 * reported as silent loss: every one of them was sitting in staging.
 *
 * Args: <tenantId> <total> <chunk> <timeMode>
 *   timeMode "recent" — timestamps now-ish (hot data)
 *   timeMode "spread:<minDays>:<maxDays>" — timestamps uniformly minDays..maxDays ago
 *
 * Prints a single JSON line (prefixed RESULT:) with throughput stats.
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-session-secret-at-least-16-chars-long";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { db } from "../server/db";
import { batchLogWriter } from "../server/batchLogWriter";
import { clickhouse } from "../server/clickhouseClient";
import { startStagingFlusher, stopStagingFlusher } from "../server/stagingFlusher";
import { ensureDurableStagingTable } from "../server/lib/stagingDurability";
import { sql } from "drizzle-orm";

const STAGING = process.env.SYSLOG_STAGING_TABLE === "true";

const [tenant, totalArg, chunkArg, timeMode, cleanArg] = process.argv.slice(2);
const TOTAL = parseInt(totalArg ?? "100000", 10);
const CHUNK = parseInt(chunkArg ?? "5000", 10);
// Only wipe the tenant's rows when asked — successive workers ADD to the same
// tenant's dataset (e.g. recent batch then historical batch).
const CLEAN_FIRST = (cleanArg ?? "1") === "1";

const now = () => Number(process.hrtime.bigint() / 1000n) / 1000;

let tsFor: (i: number) => Date;
if (timeMode?.startsWith("spread:")) {
  const [, minD, maxD] = timeMode.split(":").map(Number);
  const minMs = minD * 86_400_000, maxMs = maxD * 86_400_000;
  // Deterministic pseudo-uniform spread (reproducible without Math.random).
  tsFor = (i) => new Date(Date.now() - (minMs + ((i * 2654435761) % 100_000) / 100_000 * (maxMs - minMs)));
} else {
  tsFor = () => new Date();
}

// A realistic mixed corpus: auth failures, firewall denies, web hits, DNS —
// so parse/serialize cost, cardinality, and compressibility are representative
// rather than a single repeated string.
const USERS = ["root", "admin", "svc-backup", "jsmith", "deploy", "oracle", "postgres", "guest"];
// Canonical action vocabulary (what the parsers store post-normalization —
// ExQL's `action:` shortcut also normalizes to these).
const ACTIONS = ["deny", "allow", "drop", "accept"];
const CATS = ["security", "network", "web", "dns", "auth"];
function mkEntry(i: number): any {
  const ip = `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`;
  const dst = `172.16.${(i >> 8) & 255}.${(i * 7) & 255}`;
  const kind = i % 5;
  const msg =
    kind === 0 ? `sshd[${1000 + (i % 5000)}]: Failed password for invalid user ${USERS[i % USERS.length]} from ${ip} port ${2000 + (i % 40000)} ssh2` :
    kind === 1 ? `%ASA-4-106023: Deny tcp src outside:${ip}/443 dst inside:${dst}/${1024 + (i % 30000)} by access-group "outside_in"` :
    kind === 2 ? `${ip} - - [x] "GET /api/v1/items?id=${i % 9999} HTTP/1.1" ${i % 11 === 0 ? 500 : 200} ${300 + (i % 4000)}` :
    kind === 3 ? `named[772]: client @0x7f ${ip}#53: query: cdn-${i % 300}.example.com IN A + (172.16.0.1)` :
    `kernel: [UFW ${ACTIONS[i % 4].toUpperCase()}] IN=eth0 SRC=${ip} DST=${dst} PROTO=TCP SPT=${i % 65535} DPT=${i % 1024}`;
  return {
    tenantId: tenant,
    source: `host-${i % 64}`,
    level: (i % 19 === 0) ? "error" : (i % 5 === 0) ? "warn" : "info",
    category: CATS[i % CATS.length],
    message: msg,
    sourceIp: ip,
    destinationIp: dst,
    action: ACTIONS[i % 4],
    protocol: i % 3 === 0 ? "tcp" : "udp",
    port: 1024 + (i % 30000),
    user: USERS[i % USERS.length],
    timestamp: tsFor(i),
    rawPayload: {},
  };
}

async function count(): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*) n FROM security_logs WHERE tenant_id = ${tenant}`);
  return Number((r.rows ?? r)[0]?.n ?? 0);
}

async function stagingBacklog(t: string): Promise<number> {
  const r: any = await db.execute(sql`SELECT count(*) n FROM security_logs_staging WHERE tenant_id = ${t}`);
  return Number((r.rows ?? r)[0]?.n ?? 0);
}

// Wait for the flusher to move this tenant's staging rows into security_logs.
// Bounded: a flusher that stalls is reported as loss, not waited on forever.
async function awaitStagingDrained(t: string, maxMs: number): Promise<void> {
  const deadline = Date.now() + maxMs;
  while ((await stagingBacklog(t)) > 0) {
    if (Date.now() > deadline) return;
    await new Promise((r) => setTimeout(r, 50));
  }
}

async function main() {
  // The server normally creates the CH table at boot (index.ts); a standalone
  // worker must do it itself or every dual-write silently falls back to PG.
  if (clickhouse.isEnabled) await (clickhouse as any).initSchema();
  // Same for the staging table (server/dbOptimize.ts creates it at boot): without
  // it the writer's COPY silently falls back to the indexed path and the run
  // measures the default mode under the staging mode's name.
  if (STAGING) await ensureDurableStagingTable(true);
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenant}, ${tenant}, ${tenant + "@local"}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES ('bench-warmup', 'bench-warmup', 'w@local') ON CONFLICT (id) DO NOTHING`);

  // Warm the pool + JIT (not counted) with a throwaway tenant, so the warmup
  // rows never pollute (or require wiping) the measured tenant's dataset.
  for (let i = 0; i < 500; i++) batchLogWriter.enqueue({ ...mkEntry(i), tenantId: "bench-warmup" });
  await batchLogWriter.flushAll();
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = 'bench-warmup'`);
  if (CLEAN_FIRST) await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${tenant}`);
  if (STAGING) {
    await db.execute(sql`DELETE FROM security_logs_staging WHERE tenant_id = 'bench-warmup'`);
    if (CLEAN_FIRST) await db.execute(sql`DELETE FROM security_logs_staging WHERE tenant_id = ${tenant}`);
    // The production drain runs concurrently with ingest; so does this one.
    startStagingFlusher();
  }

  const before = await count();
  let accepted = 0, dropped = 0;
  const t0 = now();
  for (let base = 0; base < TOTAL; base += CHUNK) {
    const n = Math.min(CHUNK, TOTAL - base);
    for (let i = 0; i < n; i++) {
      if (batchLogWriter.enqueue(mkEntry(base + i))) accepted++;
      else dropped++;
    }
    await batchLogWriter.flushAll(); // sustained throughput under backpressure, not RAM buffering
  }
  await batchLogWriter.flushAll();
  const copyElapsed = (now() - t0) / 1000;
  // Staging mode: the number is not "in" until the flusher has moved it.
  if (STAGING) await awaitStagingDrained(tenant, 120_000);
  const elapsed = (now() - t0) / 1000;
  const persisted = (await count()) - before;
  const stats = batchLogWriter.getStats();
  if (STAGING) stopStagingFlusher();

  console.log("RESULT:" + JSON.stringify({
    tenant, total: TOTAL, accepted, dropped, persisted,
    elapsedSec: +elapsed.toFixed(2),
    eps: Math.round(accepted / Math.max(0.001, elapsed)),
    ...(STAGING ? { staging: true, stagingCopySec: +copyElapsed.toFixed(2), stagingCopyEps: Math.round(accepted / Math.max(0.001, copyElapsed)), stagingLeft: await stagingBacklog(tenant) } : {}),
    clickhouse: !!process.env.CLICKHOUSE_URL,
    writerPeakEps: Math.round(stats.peakEps ?? 0),
    silentLoss: persisted < accepted ? accepted - persisted : 0,
  }));
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
