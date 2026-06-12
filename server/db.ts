import * as schema from "@shared/schema";
import { createChildLogger } from "./logger";
const dbConnLog = createChildLogger("dbConn");
import { RESOLVED_WORKER_COUNT } from "./cluster";

if (!process.env.DATABASE_URL) {
  throw new Error(
    "DATABASE_URL must be set. Did you forget to provision a database?",
  );
}

const isNeon = process.env.DATABASE_URL.includes("neon.tech") ||
               process.env.DATABASE_URL.includes("neon.database");

/**
 * Connection pool sizing for high-throughput SIEM operation.
 *
 * When running in cluster mode (CLUSTER_WORKERS > 1), each worker process
 * maintains its own connection pool. The total connections across all workers
 * must not exceed PostgreSQL's max_connections.
 *
 * Pool per worker = DB_POOL_MAX / CLUSTER_WORKERS
 * Total connections = CLUSTER_WORKERS × pool_per_worker = DB_POOL_MAX
 *
 * Env overrides:
 *   DB_POOL_MAX      — total max connections across all workers (default 50)
 *   DB_POOL_MIN      — min idle per worker (default 2)
 *   DB_IDLE_TIMEOUT  — idle connection timeout ms (default 30000)
 *
 * Scaling guidelines:
 *   Single server, 1 worker (dev):     DB_POOL_MAX=20
 *   Single server, 8 workers:          DB_POOL_MAX=80  (10 per worker)
 *   Multi-server, 8 nodes × 8 workers: DB_POOL_MAX=800 (10 per worker, set on PostgreSQL: max_connections=1000)
 */
const POOL_TOTAL_MAX  = parseInt(process.env.DB_POOL_MAX     ?? "100",   10);
const POOL_MIN        = parseInt(process.env.DB_POOL_MIN     ?? "2",     10);
const IDLE_TIMEOUT    = parseInt(process.env.DB_IDLE_TIMEOUT ?? "30000", 10);

// Divide total pool across workers so each worker gets a fair share
const POOL_PER_WORKER = Math.max(2, Math.floor(POOL_TOTAL_MAX / Math.max(1, RESOLVED_WORKER_COUNT)));

let pool: any;
let db: any;

if (isNeon) {
  const { Pool, neonConfig } = await import('@neondatabase/serverless');
  const { drizzle } = await import('drizzle-orm/neon-serverless');
  const ws = (await import('ws')).default;
  neonConfig.webSocketConstructor = ws;
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    max: POOL_PER_WORKER,
    min: POOL_MIN,
    idleTimeoutMillis: IDLE_TIMEOUT,
    connectionTimeoutMillis: 5_000,
  });
  db = drizzle({ client: pool, schema });
  dbConnLog.info(`[DB] Neon driver (pool ${POOL_PER_WORKER}/worker, ${RESOLVED_WORKER_COUNT} workers)`);
} else {
  const { Pool } = await import('pg');
  const { drizzle } = await import('drizzle-orm/node-postgres');
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    options: '-c synchronous_commit=off',
    max: POOL_PER_WORKER,
    min: POOL_MIN,
    idleTimeoutMillis: IDLE_TIMEOUT,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 30_000,
  });
  db = drizzle({ client: pool, schema });
  dbConnLog.info(`[DB] Standard pg (pool ${POOL_PER_WORKER}/worker × ${RESOLVED_WORKER_COUNT} workers = ${POOL_PER_WORKER * RESOLVED_WORKER_COUNT} total)`);
}

// Dedicated COPY pool for batchLogWriter and StagingFlusher — never shared
// with API routes. batchLogWriter uses up to 4 priority-lane connections;
// StagingFlusher runs only in worker 1 and uses up to STAGING_LANES (4) more.
// In cluster mode, divide across workers so total = COPY_POOL_SIZE:
//   COPY_POOL_SIZE=16, 4 workers → 4 per worker = 16 total
// Default 16 total / 1 worker = 16 per single-process (dev); set explicitly for cluster.
// Minimum 8 per worker: 4 batchLogWriter lanes + up to 4 overlapping COPYs
// (medium lane at 500k EPS can have 2 in flight + headroom for other lanes).
const COPY_POOL_SIZE = Math.max(
  8,
  Math.floor(parseInt(process.env.COPY_POOL_SIZE ?? "32", 10) / Math.max(1, RESOLVED_WORKER_COUNT))
);
let copyPool: any;
if (isNeon) {
  const { Pool: NeonPool } = await import('@neondatabase/serverless');
  copyPool = new NeonPool({
    connectionString: process.env.DATABASE_URL,
    max: COPY_POOL_SIZE,
    min: 1,
    connectionTimeoutMillis: 5_000,
  });
} else {
  const { Pool: PgPool } = await import('pg');
  copyPool = new PgPool({
    connectionString: process.env.DATABASE_URL,
    options: '-c synchronous_commit=off',
    max: COPY_POOL_SIZE,
    min: 1,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 60_000,
  });
}

// node-postgres emits 'error' on the Pool when an IDLE backend connection dies
// (DB restart, failover, network reset). With no listener that surfaces as an
// uncaughtException — and since every worker holds idle connections, a single
// DB restart would crash the whole cluster. The pool already discards the
// broken client; we just must not let the event go unhandled.
pool.on?.("error", (err: any) => {
  dbConnLog.error(`[DB] idle client error (recovered): ${err?.message ?? String(err)}`);
});
copyPool.on?.("error", (err: any) => {
  dbConnLog.error(`[DB] idle COPY client error (recovered): ${err?.message ?? String(err)}`);
});

export { pool, db, copyPool };

/**
 * Warm up the connection pool by establishing POOL_MIN connections immediately
 * on worker startup. Without this, the first burst of requests after a cold
 * start saturates the pool with connection setup overhead.
 */
export async function warmupPool(): Promise<void> {
  const warmCount = Math.max(1, POOL_MIN);
  const clients: any[] = [];
  try {
    for (let i = 0; i < warmCount; i++) {
      const client = await pool.connect();
      clients.push(client);
    }
  } catch { /* ignore — pool may not be fully provisioned yet */ }
  finally {
    for (const c of clients) try { c.release(); } catch { /* ignore */ }
  }
  dbConnLog.info(`[DB] Pool warmed: ${warmCount} connections pre-established`);
}
