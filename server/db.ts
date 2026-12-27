import * as schema from "@shared/schema";
import { AsyncLocalStorage } from "node:async_hooks";
import { createChildLogger } from "./logger";
const dbConnLog = createChildLogger("dbConn");
import { RESOLVED_WORKER_COUNT } from "./cluster";
import { rowSecurityMode, confinePool } from "./lib/rowSecurityContext";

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
// Default 50 (matches the documented scaling guidance above and cluster.ts's
// startup log). The previous default of 100 equalled Postgres's own default
// max_connections, leaving zero headroom for the copy pool, the replica pool,
// the session store, and admin/backup sessions — a multi-worker boot could then
// exceed the server ceiling. Operators who provisioned a higher max_connections
// set DB_POOL_MAX explicitly.
// `|| default`: a value that does not parse ("fifty", "auto", a stray
// character) must not become NaN — NaN passed every comparison below as
// false, sized every pool as NaN and, with a declared multi-node topology in
// production, refused to boot over a "NaN/node usable budget".
const POOL_TOTAL_MAX  = parseInt(process.env.DB_POOL_MAX     ?? "50",    10) || 50;
const DB_MAX_CONNECTIONS_ASSUMED = parseInt(process.env.DB_MAX_CONNECTIONS ?? "100", 10) || 100;

// ── The ceiling is MEASURED, not assumed ────────────────────────────────────
// The F-001 clamp below calls the "total < max_connections" invariant
// "machine-true instead of advisory". It was not: the ceiling it clamped
// against was this env var, defaulting to 100, and nothing ever asked
// PostgreSQL what its max_connections actually is.
//
// The harmless direction is over-provisioning — an operator who raised
// max_connections to 500 and did not set the env var merely throttled
// themselves. The dangerous direction had no protection at all: tune a small
// box DOWN to max_connections=50, leave the env var unset, and the app sizes
// pools for 85 against a 50-connection server. It boots fine, serves fine when
// idle, and fails under exactly the sustained load a soak produces — with
// "remaining connection slots are reserved for non-replication superuser
// connections", which is the precise failure the clamp exists to prevent.
//
// So ask the server. One short-lived connection at boot, bounded by a timeout,
// closed immediately. If the probe cannot run (PG briefly down, restarting,
// unreachable) we fall back to the assumption AND say so, because a silent
// fallback to a guess is how this was wrong in the first place.
//
// Skipped for Neon: it is a serverless pooler whose max_connections reflects
// the proxy, not a fixed backend ceiling, so the env value remains the right
// input there.
/** Slots carved out by superuser_reserved_connections, once measured. */
let _measuredReservedConnections = 0;

async function probeServerMaxConnections(): Promise<number | null> {
  if (isNeon) return null;
  try {
    const { Client } = await import("pg");
    const probe = new Client({
      connectionString: process.env.DATABASE_URL,
      connectionTimeoutMillis: 4_000,
      // The probe must never be the thing that exhausts the ceiling it is
      // measuring, so it holds exactly one connection for a few milliseconds.
      statement_timeout: 4_000,
    });
    await probe.connect();
    try {
      const r = await probe.query("SELECT setting::int AS m FROM pg_settings WHERE name = 'max_connections'");
      const m = Number(r.rows?.[0]?.m);
      // superuser_reserved_connections is carved out of max_connections and is
      // NOT available to us, so subtract it rather than discovering it as a
      // failed connect under load.
      const rr = await probe.query("SELECT setting::int AS r FROM pg_settings WHERE name = 'superuser_reserved_connections'");
      const reserved = Number(rr.rows?.[0]?.r);
      if (!Number.isFinite(m) || m <= 0) return null;
      const usable = Number.isFinite(reserved) && reserved > 0 && reserved < m ? m - reserved : m;
      // Retained so remediation advice can be phrased in terms of the knob the
      // operator actually edits (max_connections), not the usable figure. They
      // differ by exactly the reserved slots, and advising the usable number
      // sends them to set a value that still fails.
      _measuredReservedConnections = m - usable;
      return usable;
    } finally {
      await probe.end().catch(() => {});
    }
  } catch {
    return null;
  }
}

const _measuredMaxConnections = await probeServerMaxConnections();
const DB_MAX_CONNECTIONS = _measuredMaxConnections ?? DB_MAX_CONNECTIONS_ASSUMED;

if (_measuredMaxConnections === null) {
  if (!isNeon) {
    dbConnLog.warn(
      `[DB] could not read max_connections from the server — sizing pools against the ASSUMED ceiling ` +
      `${DB_MAX_CONNECTIONS_ASSUMED} (set DB_MAX_CONNECTIONS to match your server if this is wrong)`,
    );
  }
} else if (_measuredMaxConnections < DB_MAX_CONNECTIONS_ASSUMED) {
  // The dangerous direction, now caught at boot instead of under load.
  dbConnLog.warn(
    `[DB] server max_connections (usable ${_measuredMaxConnections}) is BELOW the assumed ${DB_MAX_CONNECTIONS_ASSUMED} — ` +
    `sizing pools against the real ceiling. Raise max_connections or expect reduced pool sizes.`,
  );
} else {
  dbConnLog.info(`[DB] server max_connections measured: ${_measuredMaxConnections} usable (assumed ${DB_MAX_CONNECTIONS_ASSUMED})`);
}
const POOL_MIN        = parseInt(process.env.DB_POOL_MIN     ?? "2",     10);
const IDLE_TIMEOUT    = parseInt(process.env.DB_IDLE_TIMEOUT ?? "30000", 10);

// ── Commit durability ───────────────────────────────────────────────────────
// `synchronous_commit=off` lets PostgreSQL acknowledge a COMMIT before the WAL
// record is on disk. It is a large throughput win and a real durability trade:
// on an unclean stop (crash, OOM kill, power loss, `pg_ctl stop -m immediate`)
// the last few hundred milliseconds of ALREADY-ACKNOWLEDGED commits are gone.
// The rows are not corrupt — the database recovers cleanly — they simply are not
// there, and nothing in the application knows, because PostgreSQL said the
// commit succeeded and the writer counted it as written.
//
// MEASURED, not assumed: a soak that hard-killed PostgreSQL mid-ingest lost 379
// acknowledged events with `off` and zero with `on`, same load, same kill, and
// the writer reported `dropped: 0` in both runs. That is silent loss.
//
// dbOptimize.ts documented this as "scoped to the high-throughput COPY ingest
// pool only ... database-wide would risk losing committed alerts/audit/lockout
// rows on a crash". That was the right call, but it was not what the code did:
// all three pools carried the flag, so alerts, offenses, audit records, session
// rows and account-lockout state — the writes the comment specifically set out
// to protect — were exposed to exactly that loss. For a SIEM, a lockout or audit
// row lost to a crash is a worse outcome than a lost log line, because it is
// evidence about the incident that just happened.
//
// So the scoping is now real — and the default is now durable everywhere,
// including the COPY pool.
//
// Scoping alone was not enough. With the flag left on the COPY pool, chaos runs
// still lost events: 2 of 4 hard-kill soaks lost ~380 acknowledged events each,
// depending only on whether the crash landed just after a successful COPY commit
// or during a failing one. Intermittent silent loss is not better than
// consistent silent loss; it is harder to diagnose. And the durable ingest spool
// does not cover it — those events were ack'd as committed and dropped from the
// spool before PostgreSQL discarded them.
//
// The cost was measured rather than assumed. At write-path saturation on the
// development box (PostgreSQL 16, 100 max_connections): 6,116 EPS with the flag,
// 5,652 EPS without it — about 7.6%. That is a small price for a SIEM never
// silently losing evidence, which is close to the whole product promise. Sites
// that would rather have the throughput and accept a sub-second loss window on
// an unclean stop can opt back in explicitly.
// Stated EXPLICITLY, not inherited. Omitting the option would let the pools take
// the server default — and docs/DEPLOYMENT.md and docs/CONFIGURATION.md both
// tell operators to put `synchronous_commit = off` in postgresql.conf ("Safe for
// logs"). An operator following the shipped guidance would silently undo this
// protection for alerts, audit and lockout writes, with nothing to indicate it.
// A durability guarantee that any postgresql.conf can quietly revoke is not a
// guarantee, so these pools assert it per-connection.
// ── Idle-in-transaction bound ────────────────────────────────────────────────
// statement_timeout does NOT cover a session that has opened a transaction and
// then stopped issuing statements: nothing is running, so there is nothing to
// cancel. That session keeps its snapshot, and a held snapshot blocks VACUUM from
// reclaiming ANY dead tuple newer than it — across every table, not just the one
// it touched.
//
// On a SIEM that is the expensive failure. Measured on a 50,000-row probe: an
// UPDATE produced 50,000 dead tuples, VACUUM reclaimed ZERO of them while one
// session sat idle in a transaction, and all 50,000 the moment the snapshot was
// released. security_logs takes 500k EPS against a 568 MB heap, so the bloat is
// unbounded and autovacuum cannot catch up while any such session exists.
//
// The condition was already MONITORED (service-health-recorder raises
// postgres_idle_in_transaction) and REPORTED (support-bundle collects the
// setting) — but never BOUNDED, and the server default is 0 (disabled).
//
// Set per pool at roughly twice its statement_timeout: long enough that no
// legitimate multi-statement transaction is at risk, short enough that a
// forgotten one cannot hold a snapshot for the life of the process. Postgres
// terminates the backend (SQLSTATE 25P03) and node-postgres surfaces that as an
// 'error' event on the pooled client — which is why every pool below already
// carries an error handler; without one this bound would turn bloat into a
// process crash.
const IDLE_TX_TIMEOUT_MS = Math.max(5_000, parseInt(process.env.DB_IDLE_TX_TIMEOUT_MS ?? "60000", 10) || 60_000);

// ── Connection identity ──────────────────────────────────────────────────────
// Every pool names itself in pg_stat_activity. Without this, application_name is
// EMPTY for every connection the server holds, so the four pools — analytics,
// bulk COPY, interactive/session, replica — are indistinguishable in the one view
// an operator reaches for during an incident.
//
// That gap bites precisely when it matters. The health recorder raises
// postgres_idle_in_transaction and the connection-budget check above warns about
// exhaustion; both leave you asking WHICH pool, and an empty application_name
// cannot answer. tools/service-health-recorder.mjs and tools/support-bundle.mjs
// already set their own application_name, so the convention existed — the server's
// own pools were the ones not following it.
//
// The pid alone is not enough under CLUSTER_WORKERS: worker processes are
// interchangeable and restart, so the name carries the ROLE, which is stable and
// is what a diagnosis actually turns on.
const APP_NAME = (role: string) => `exsiem-${role}`;

// Every connection speaks UTC.
//
// security_logs.timestamp is `timestamp without time zone` and the app writes
// JS Dates into it, so the stored instants are UTC. `NOW()` in a session whose
// timezone is local yields LOCAL wall-clock, and comparing the two silently
// shifts every window by the UTC offset. On a field install running
// America/New_York that made `WHERE timestamp > NOW() - INTERVAL '10 minutes'`
// match the last FOUR HOURS AND ten minutes — the ingest health check, the
// hourly rollup refresher, the asset-risk 30-day scans and the IOC 7-day
// enrichment window were all reading the wrong range, and a 10-second rate
// probe reported ~18,000 EPS on an idle system.
//
// Pinning the session timezone fixes all of them at once, with no query
// rewrites, and makes DB-side defaults (`defaultNow()` on the timestamp
// columns) agree with what the app inserts instead of differing by the offset.
// UTC is also simply the right choice for a SIEM: correlation across hosts in
// different zones has to share one clock.
const UTC_POOL_OPTION = '-c timezone=UTC';
const DURABLE_POOL_OPTIONS = `-c synchronous_commit=on ${UTC_POOL_OPTION}`;
const INGEST_FAST_COMMIT = process.env.INGEST_FAST_COMMIT === "true";
const COPY_POOL_OPTIONS = INGEST_FAST_COMMIT ? `-c synchronous_commit=off ${UTC_POOL_OPTION}` : DURABLE_POOL_OPTIONS;
if (INGEST_FAST_COMMIT) {
  dbConnLog.warn(
    "[DB] INGEST_FAST_COMMIT=true — the bulk-log COPY pool acknowledges commits before the WAL is on disk. " +
    "An unclean stop (crash, OOM kill, power loss) will silently lose roughly the last half-second of ingested " +
    "logs, and the writer will still count them as written. Measured cost of leaving this off: ~7.6% ingest throughput.",
  );
}

// Divide total pool across workers so each worker gets a fair share. Raw shares
// first; the global budget clamp below reduces them if the resolved cluster
// total would exceed the server ceiling (F-001).
let POOL_PER_WORKER = Math.max(2, Math.floor(POOL_TOTAL_MAX / Math.max(1, RESOLVED_WORKER_COUNT)));
// Dedicated COPY pool for batchLogWriter and StagingFlusher — never shared with
// API routes. batchLogWriter uses up to 4 priority-lane connections; StagingFlusher
// runs only in worker 1 and uses up to STAGING_LANES (4) more. Divide across workers
// so total = COPY_POOL_SIZE (floor 4 = the 4 batchLogWriter priority lanes).
let COPY_POOL_SIZE = Math.max(
  4,
  Math.floor(parseInt(process.env.COPY_POOL_SIZE ?? "16", 10) / Math.max(1, RESOLVED_WORKER_COUNT))
);

// Dedicated INTERACTIVE pool (per worker) for latency-sensitive, short-lived
// queries — the session-store lookup that gates EVERY authenticated request, and
// the /api/health DB ping the supervisor/LB polls. These MUST NOT queue behind
// the analytics/correlation queries on the main pool: under sustained ingest the
// main pool's query queue backs up for seconds, so a shared session lookup times
// out and every page 500s ("all pages failing to load"), and the health ping
// flaps 503 and can trip a health-checking supervisor into restarting a healthy
// node. Isolating these onto their own small pool keeps auth + health responsive
// no matter how saturated the analytics pool is. Small because the queries are
// sub-millisecond; a couple of connections per worker is plenty.
let INTERACTIVE_POOL_SIZE = Math.max(2, parseInt(process.env.INTERACTIVE_POOL_SIZE ?? "4", 10) || 4);

// ── F-001 global connection-budget clamp ────────────────────────────────────
// The old code only LOGGED an error when the resolved cluster total exceeded the
// server ceiling — it still opened oversubscribed pools, so a high-core host
// (e.g. 56 CPUs) hit "remaining connection slots reserved" under load. Now the
// per-worker main+copy shares are scaled DOWN (each floored at 1) so the resolved
// total (main × replica-factor + copy, across all workers) fits DB_MAX_CONNECTIONS
// with 15% headroom reserved for admin/session/replication/backup sessions.
//
// The clamp has a FLOOR, and the floor can lose. Each worker needs at minimum
// main 1 (× replica factor) + copy 1 + interactive 2, so a cluster cannot be
// squeezed below `minPerWorker × workers` no matter what the ceiling is. Past
// `maxSupportableWorkers()` the scale-down runs, hits the floors, and leaves the
// total ABOVE budget — and the old message still announced "clamped to fit
// DB_MAX_CONNECTIONS=97" while printing "= 128" in the same breath. An operator
// reading that reasonably concludes the budget is safe; it is not, and the
// failure lands later as "remaining connection slots are reserved" under load.
//
// A guarantee the code did not deliver must not be reported as delivered. So the
// two outcomes are now distinguished: a clamp that fit says it fit, and a clamp
// that could not fit says exactly that, with the numbers needed to act on it.
/**
 * The most workers whose floored per-worker pools still fit `budget`.
 * Pure and exported so the property is testable without booting a pool.
 */
export function maxSupportableWorkers(budget: number, replicaFactor: number = 1): number {
  const minPerWorker = 1 * replicaFactor + 1 + 2; // main + copy + interactive floors
  return Math.max(1, Math.floor(budget / minPerWorker));
}

// ── B39-P1-01: the budget must be DEPLOYMENT-global, not node-local ─────────
// The clamp above sized ONE node's pools against the WHOLE server ceiling.
// RESOLVED_WORKER_COUNT is only this process's worker count, so a second
// application node connected to the same PostgreSQL independently claimed the
// same 85% budget — the live two-node audit exhausted a 97-slot server under a
// 25k-event distributed ingest ("sorry, too many clients already", 5xx ingest
// batches, starved threshold checks). DB_CLUSTER_NODE_COUNT declares how many
// application NODES (independent OS processes/hosts, each its own cluster
// primary) share this database; each node sizes itself inside ceiling/nodes.
// Workers within a node are already divided by RESOLVED_WORKER_COUNT — this is
// the missing outer division. Deployments beyond a handful of nodes should put
// PgBouncer (or an equivalent pooler) in front instead of slicing the ceiling
// ever thinner — see docs/DEPLOYMENT.md.
export interface ClusterPoolShares {
  main: number; copy: number; interactive: number;
  /** This node's slice of the 85%-headroom usable budget. */
  nodeBudget: number;
  /** Per-node resolved total after the clamp (may exceed nodeBudget when floors win). */
  resolvedNodeTotal: number;
  fits: boolean;
  /** Most workers this node's slice can serve at the per-worker floors. */
  maxWorkers: number;
}
/** Pure so two-node sizing is testable without booting a pool. */
export function resolveClusterPoolShares(i: {
  poolPerWorker: number; copyPoolSize: number; interactivePoolSize: number;
  workers: number; nodeCount: number; usableCeiling: number; replicaFactor: number;
}): ClusterPoolShares {
  const nodes = Math.max(1, Math.floor(i.nodeCount) || 1);
  const nodeBudget = Math.max(1, Math.floor((i.usableCeiling * 0.85) / nodes));
  let main = i.poolPerWorker, copy = i.copyPoolSize, inter = i.interactivePoolSize;
  const total = () => (main * i.replicaFactor + copy + inter) * i.workers;
  if (total() > nodeBudget) {
    const scale = nodeBudget / total();
    main = Math.max(1, Math.floor(main * scale));
    copy = Math.max(1, Math.floor(copy * scale));
    // Floor the interactive pool higher (2): it must always be able to serve a
    // session lookup + a health ping concurrently even on a tight budget — that
    // isolation is the whole reason it exists.
    inter = Math.max(2, Math.floor(inter * scale));
  }
  return {
    main, copy, interactive: inter, nodeBudget,
    resolvedNodeTotal: total(), fits: total() <= nodeBudget,
    maxWorkers: maxSupportableWorkers(nodeBudget, i.replicaFactor),
  };
}

const DB_CLUSTER_NODE_COUNT = Math.max(1, parseInt(process.env.DB_CLUSTER_NODE_COUNT ?? "1", 10) || 1);
{
  const replicaFactor = (process.env.DATABASE_REPLICA_URL?.trim()) ? 2 : 1;
  const shares = resolveClusterPoolShares({
    poolPerWorker: POOL_PER_WORKER, copyPoolSize: COPY_POOL_SIZE, interactivePoolSize: INTERACTIVE_POOL_SIZE,
    workers: RESOLVED_WORKER_COUNT, nodeCount: DB_CLUSTER_NODE_COUNT,
    usableCeiling: DB_MAX_CONNECTIONS, replicaFactor,
  });
  const clamped = shares.main !== POOL_PER_WORKER || shares.copy !== COPY_POOL_SIZE || shares.interactive !== INTERACTIVE_POOL_SIZE;
  POOL_PER_WORKER = shares.main;
  COPY_POOL_SIZE = shares.copy;
  INTERACTIVE_POOL_SIZE = shares.interactive;

  const nodePhrase = DB_CLUSTER_NODE_COUNT > 1 ? ` per node × ${DB_CLUSTER_NODE_COUNT} nodes` : "";
  const shape = `main ${POOL_PER_WORKER} + copy ${COPY_POOL_SIZE} + interactive ${INTERACTIVE_POOL_SIZE} per worker × ${RESOLVED_WORKER_COUNT} workers${replicaFactor > 1 ? " + replica" : ""} = ${shares.resolvedNodeTotal}${nodePhrase}`;
  if (clamped && shares.fits) {
    dbConnLog.warn(`[DB] connection budget clamped to fit DB_MAX_CONNECTIONS=${DB_MAX_CONNECTIONS} (15% headroom ÷ ${DB_CLUSTER_NODE_COUNT} node${DB_CLUSTER_NODE_COUNT > 1 ? "s" : ""} → ${shares.nodeBudget}/node): ${shape}`);
  } else if (!shares.fits) {
    // The floors won. Say so plainly rather than claiming a fit.
    // What the operator must set max_connections TO. The budget is 85% of the
    // USABLE ceiling divided across nodes, and usable = max_connections −
    // superuser_reserved, so multiply back out and re-add the reserved slots.
    const neededMax = Math.ceil((shares.resolvedNodeTotal * DB_CLUSTER_NODE_COUNT) / 0.85) + _measuredReservedConnections;
    const msg =
      `[DB] connection budget CANNOT fit the server ceiling: ${shape}, which exceeds the ${shares.nodeBudget}/node usable budget ` +
      `(85% of DB_MAX_CONNECTIONS=${DB_MAX_CONNECTIONS} across ${DB_CLUSTER_NODE_COUNT} node${DB_CLUSTER_NODE_COUNT > 1 ? "s" : ""}). The pools are already at their minimum sizes, so this ` +
      `topology cannot be served by this server. Expect "remaining connection slots are reserved for non-replication superuser ` +
      `connections" under sustained load. Fix by setting CLUSTER_WORKERS=${shares.maxWorkers} or lower per node, raising PostgreSQL ` +
      `max_connections to at least ${neededMax} (postgresql.conf, then restart), reducing DB_CLUSTER_NODE_COUNT, or putting ` +
      `PgBouncer in front of PostgreSQL (transaction pooling) so app-side pools stop consuming real server slots.`;
    // An EXPLICITLY DECLARED multi-node topology that cannot fit is a startup
    // refusal in production (B39-P1-01): booting anyway trades a clear boot-time
    // failure for connection exhaustion under load — the worse outage, because
    // it takes ingest down mid-stream and starves the correlation engine. The
    // implicit single-node default keeps the loud error (a dev box limping is
    // acceptable; silently refusing to boot there is not).
    const declaredMultiNode = (process.env.DB_CLUSTER_NODE_COUNT ?? "") !== "" && DB_CLUSTER_NODE_COUNT > 1;
    if (declaredMultiNode && process.env.NODE_ENV === "production") {
      dbConnLog.error(msg);
      dbConnLog.error(`[DB] FATAL: declared DB_CLUSTER_NODE_COUNT=${DB_CLUSTER_NODE_COUNT} topology does not fit the server ceiling — refusing to start.`);
      process.exit(1);
    }
    dbConnLog.error(msg);
  }
}

// Every pool below is allowExitOnIdle. pg-pool then unrefs an idle client (and
// its idle timer), so a pool keeps the process alive only while a query is in
// flight. The server does not notice: its listeners and timers hold it up as
// they always did. What changes is a one-shot importer of this module — a
// tool, a test, a migration script — which used to sit on its idle connection
// forever (pool `min` is 2, so the client is never reaped) and had to be
// process.exit'ed by whoever noticed; it now terminates when its work is done.
// tests/db-pool-exits-on-idle.test.ts imports this file in a child, runs one
// query, and expects that child to exit on its own.
let pool: any;
let db: any;

if (isNeon) {
  const { Pool, neonConfig } = await import('@neondatabase/serverless');
  const { drizzle } = await import('drizzle-orm/neon-serverless');
  const ws = (await import('ws')).default;
  neonConfig.webSocketConstructor = ws;
  pool = new Pool({
    allowExitOnIdle: true,
    connectionString: process.env.DATABASE_URL,
    max: POOL_PER_WORKER,
    min: POOL_MIN,
    idleTimeoutMillis: IDLE_TIMEOUT,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 30_000, // bound runaway analytics queries on Neon too (parity with the pg branch)
    idle_in_transaction_session_timeout: IDLE_TX_TIMEOUT_MS,
    application_name: APP_NAME("main"),
  });
  db = drizzle({ client: pool, schema });
  dbConnLog.info(`[DB] Neon driver (pool ${POOL_PER_WORKER}/worker, ${RESOLVED_WORKER_COUNT} workers)`);
} else {
  const pgModule = await import('pg');
  const { Pool } = pgModule;
  // A value the database refuses as malformed is recorded against the request
  // that sent it, so a wrong id in a URL is answered 404 (lib/requestInputGuard.ts).
  (await import("./lib/requestInputGuard")).observeMalformedInput((pgModule as any).default ?? pgModule);
  const { drizzle } = await import('drizzle-orm/node-postgres');
  pool = new Pool({
    allowExitOnIdle: true,
    connectionString: process.env.DATABASE_URL,
    // Durable commits: this pool writes alerts, offenses, audit records and
    // lockout state. See the commit-durability note above.
    options: DURABLE_POOL_OPTIONS,
    max: POOL_PER_WORKER,
    min: POOL_MIN,
    idleTimeoutMillis: IDLE_TIMEOUT,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 30_000,
    idle_in_transaction_session_timeout: IDLE_TX_TIMEOUT_MS,
    application_name: APP_NAME("main"),
  });
  db = drizzle({ client: pool, schema });
  dbConnLog.info(`[DB] Standard pg (pool ${POOL_PER_WORKER}/worker × ${RESOLVED_WORKER_COUNT} workers = ${POOL_PER_WORKER * RESOLVED_WORKER_COUNT} total)`);
}

// COPY_POOL_SIZE + POOL_PER_WORKER are computed and budget-clamped above (F-001).
let copyPool: any;
if (isNeon) {
  const { Pool: NeonPool } = await import('@neondatabase/serverless');
  copyPool = new NeonPool({
    allowExitOnIdle: true,
    connectionString: process.env.DATABASE_URL,
    max: COPY_POOL_SIZE,
    min: 1,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 60_000, // parity with the pg copy branch — bound a stuck COPY
    idle_in_transaction_session_timeout: IDLE_TX_TIMEOUT_MS * 2,
    application_name: APP_NAME("copy"),
  });
} else {
  const { Pool: PgPool } = await import('pg');
  copyPool = new PgPool({
    allowExitOnIdle: true,
    connectionString: process.env.DATABASE_URL,
    // The ONE pool that trades commit durability for bulk-log throughput.
    options: COPY_POOL_OPTIONS,
    max: COPY_POOL_SIZE,
    min: 1,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 60_000,
    idle_in_transaction_session_timeout: IDLE_TX_TIMEOUT_MS * 2,
    application_name: APP_NAME("copy"),
  });
}

// Belt-and-braces: the options string above covers the node-postgres pools at
// startup; this catches any pool (e.g. the Neon driver) that does not forward
// it, at the cost of one statement per NEW physical connection.
function _pinSessionUtc(p: any, label: string) {
  // pg-branch pools already pin UTC race-free via their `options` connection
  // string ('-c timezone=UTC' applied during connection startup). Re-issuing
  // SET TIME ZONE from the connect event races whatever query the pool's
  // waiting caller fires on that same client — pg queues it but logs the
  // "client already executing a query" deprecation, one noisy line per worker
  // during the startup burst (B34: keep pristine cold-start logs clean). The
  // event-pin is therefore only for drivers that did NOT get the options
  // string (Neon serverless).
  if (typeof p?.options?.options === "string" && p.options.options.includes("timezone=UTC")) return;
  try {
    p?.on?.("connect", (client: any) => {
      client?.query?.("SET TIME ZONE 'UTC'")?.catch?.((e: any) =>
        dbConnLog.warn(`[DB] could not pin ${label} session to UTC: ${e?.message ?? e}`));
    });
  } catch { /* pool without an event emitter — options string already applied */ }
}

// Dedicated interactive pool + drizzle instance (session store + health ping).
// Isolated from the analytics main pool so auth/health never queue behind
// correlation/dashboard queries under sustained ingest. Kept small; a SHORTER
// statement_timeout (10s) than the main pool (30s) ensures a pathological
// interactive query can't monopolise this reserved capacity.
let interactivePool: any;
let interactiveDb: any;
if (isNeon) {
  const { Pool: NeonPool } = await import('@neondatabase/serverless');
  const { drizzle } = await import('drizzle-orm/neon-serverless');
  interactivePool = new NeonPool({
    allowExitOnIdle: true,
    connectionString: process.env.DATABASE_URL,
    max: INTERACTIVE_POOL_SIZE,
    min: 1,
    idleTimeoutMillis: IDLE_TIMEOUT,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 10_000,
    idle_in_transaction_session_timeout: Math.max(5_000, Math.round(IDLE_TX_TIMEOUT_MS / 2)),
    application_name: APP_NAME("interactive"),
  });
  interactiveDb = drizzle({ client: interactivePool, schema });
} else {
  const { Pool: PgPool } = await import('pg');
  const { drizzle } = await import('drizzle-orm/node-postgres');
  interactivePool = new PgPool({
    allowExitOnIdle: true,
    connectionString: process.env.DATABASE_URL,
    // Durable commits: the session store writes here. A session or lockout row
    // lost to a crash is an authentication-state loss, not a throughput concern.
    options: DURABLE_POOL_OPTIONS,
    max: INTERACTIVE_POOL_SIZE,
    min: 1,
    idleTimeoutMillis: IDLE_TIMEOUT,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 10_000,
    idle_in_transaction_session_timeout: Math.max(5_000, Math.round(IDLE_TX_TIMEOUT_MS / 2)),
    application_name: APP_NAME("interactive"),
  });
  interactiveDb = drizzle({ client: interactivePool, schema });
}

// Dedicated DDL pool for boot-time index maintenance (server/dbOptimize.ts).
//
// The main pool sets statement_timeout=30s, and node-postgres applies that as
// a per-connection startup parameter — so it bound the CREATE INDEX
// CONCURRENTLY statements too. On any table large enough that a build takes
// longer than 30 s (a GIN over security_logs.message on a few GB of events)
// Postgres cancelled the build and left an INVALID index; the next boot's
// cleanup dropped it and the loop tried again. Every restart paid one full
// table read per index, the planner never got the index, and the write path
// maintained the invalid one in between. No statement_timeout here; a
// lock_timeout keeps a build from queueing behind a long transaction forever.
let ddlPool: any;
let ddlDb: any;
if (isNeon) {
  const { Pool: NeonPool } = await import('@neondatabase/serverless');
  const { drizzle } = await import('drizzle-orm/neon-serverless');
  ddlPool = new NeonPool({
    allowExitOnIdle: true,
    connectionString: process.env.DATABASE_URL,
    max: 1,
    min: 0,
    idleTimeoutMillis: IDLE_TIMEOUT,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 0,
    lock_timeout: 60_000,
    idle_in_transaction_session_timeout: IDLE_TX_TIMEOUT_MS,
    application_name: APP_NAME("ddl"),
  });
  ddlDb = drizzle({ client: ddlPool, schema });
} else {
  const { Pool: PgPool } = await import('pg');
  const { drizzle } = await import('drizzle-orm/node-postgres');
  ddlPool = new PgPool({
    allowExitOnIdle: true,
    connectionString: process.env.DATABASE_URL,
    options: DURABLE_POOL_OPTIONS,
    max: 1,
    min: 0,
    idleTimeoutMillis: IDLE_TIMEOUT,
    connectionTimeoutMillis: 5_000,
    statement_timeout: 0,
    lock_timeout: 60_000,
    idle_in_transaction_session_timeout: IDLE_TX_TIMEOUT_MS,
    application_name: APP_NAME("ddl"),
  });
  ddlDb = drizzle({ client: ddlPool, schema });
}
ddlPool.on?.("error", (err: any) => {
  dbConnLog.error(`[DB] ddl pool idle client error (recovered): ${err?.message ?? String(err)}`);
});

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
interactivePool.on?.("error", (err: any) => {
  dbConnLog.error(`[DB] idle interactive client error (recovered): ${err?.message ?? String(err)}`);
});

// Surface the combined connection budget so exhaustion is visible at boot, not
// discovered under load. main + copy are per-worker × worker count; the replica
// pool (if configured) adds another main-sized share. Warn loudly if the cluster
// total could exceed the server's max_connections.
{
  const replicaConfigured = !!(process.env.DATABASE_REPLICA_URL?.trim());
  const perWorker = POOL_PER_WORKER + COPY_POOL_SIZE + INTERACTIVE_POOL_SIZE;
  const nodeTotal = perWorker * RESOLVED_WORKER_COUNT
    + (replicaConfigured ? POOL_PER_WORKER * RESOLVED_WORKER_COUNT : 0);
  // B39-P1-01: the number that has to fit the server is the DEPLOYMENT total —
  // every node's pools — not one node's. Report and compare accordingly.
  const deploymentTotal = nodeTotal * DB_CLUSTER_NODE_COUNT;
  dbConnLog.info(`[DB] connection budget: ${perWorker}/worker (main ${POOL_PER_WORKER} + copy ${COPY_POOL_SIZE} + interactive ${INTERACTIVE_POOL_SIZE}) × ${RESOLVED_WORKER_COUNT} workers${replicaConfigured ? " + replica" : ""} = ${nodeTotal} max/node${DB_CLUSTER_NODE_COUNT > 1 ? ` × ${DB_CLUSTER_NODE_COUNT} nodes = ${deploymentTotal} deployment max` : ""}`);
  if (deploymentTotal > DB_MAX_CONNECTIONS) {
    dbConnLog.error(`[DB] deployment connection budget ${deploymentTotal} (${DB_CLUSTER_NODE_COUNT} node${DB_CLUSTER_NODE_COUNT > 1 ? "s" : ""}) EXCEEDS DB_MAX_CONNECTIONS=${DB_MAX_CONNECTIONS} — raise Postgres max_connections, lower DB_POOL_MAX / COPY_POOL_SIZE, set DB_CLUSTER_NODE_COUNT to the real node count, or front PostgreSQL with PgBouncer to avoid "remaining connection slots reserved" errors under load.`);
  }
}

// ── Read-replica routing + failover (Tier 2 HA) ──────────────────────────────
//
// Off by default: with DATABASE_REPLICA_URL unset, readDb() === db and
// readQuery() runs straight on the primary — byte-for-byte current behavior.
//
// When set, replica-safe reads (analytics/dashboard aggregations, log search,
// reports — anything that tolerates a few seconds of replication lag) can opt in
// via readQuery()/readDb(). Writes and read-after-write paths keep using `db`
// (the primary). If the replica is unhealthy (idle-connection error or a failed
// health ping) reads transparently fall back to the primary, and readQuery()
// additionally retries a connection-level failure on the primary in-flight — so
// a replica outage degrades to primary-only, never to an error.
const REPLICA_URL = process.env.DATABASE_REPLICA_URL?.trim() || "";
const REPLICA_PING_MS = Math.max(1_000, parseInt(process.env.DB_REPLICA_PING_MS ?? "10000", 10));
let replicaPool: any = null;
let replicaDb: any = null;
let replicaHealthy = false; // pessimistic until the first successful ping

/** Pure routing decision — exported for tests. */
export function chooseReadTarget(state: { configured: boolean; healthy: boolean }): "replica" | "primary" {
  return state.configured && state.healthy ? "replica" : "primary";
}

/** A connection-level (not query-logic) failure that warrants failover to primary. */
export function isConnectionError(err: any): boolean {
  const code = err?.code ? String(err.code) : "";
  // pg/network connection failure classes — NOT constraint/syntax/etc.
  if (["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "EPIPE", "ENOTFOUND", "EHOSTUNREACH", "57P01", "57P03", "08006", "08001", "08004"].includes(code)) return true;
  const msg = String(err?.message ?? "").toLowerCase();
  return /connect|connection|terminat|shut\s?(down|ting)|shutdown|timeout|socket/.test(msg);
}

if (REPLICA_URL) {
  const replicaIsNeon = REPLICA_URL.includes("neon.tech") || REPLICA_URL.includes("neon.database");
  // Sized from the CLAMPED per-worker main share, which is what replicaFactor
  // models in resolveClusterPoolShares and what the budget line reports. The
  // raw DB_POOL_MAX / workers share ignored the F-001 / B39-P1-01 clamp: on a
  // tight ceiling main scaled down to fit and the replica pool did not, so the
  // node exceeded the very budget the clamp had just computed.
  const REPLICA_POOL_MAX = Math.max(1, POOL_PER_WORKER);
  if (replicaIsNeon) {
    const { Pool: NeonPool } = await import('@neondatabase/serverless');
    const { drizzle: neonDrizzle } = await import('drizzle-orm/neon-serverless');
    replicaPool = new NeonPool({ allowExitOnIdle: true, connectionString: REPLICA_URL, max: REPLICA_POOL_MAX, min: POOL_MIN, idleTimeoutMillis: IDLE_TIMEOUT, connectionTimeoutMillis: 5_000, statement_timeout: 30_000, idle_in_transaction_session_timeout: IDLE_TX_TIMEOUT_MS, application_name: APP_NAME("replica") });
    replicaDb = neonDrizzle({ client: replicaPool, schema });
  } else {
    const { Pool: PgPool } = await import('pg');
    const { drizzle: pgDrizzle } = await import('drizzle-orm/node-postgres');
    replicaPool = new PgPool({ allowExitOnIdle: true, connectionString: REPLICA_URL, options: UTC_POOL_OPTION, max: REPLICA_POOL_MAX, min: POOL_MIN, idleTimeoutMillis: IDLE_TIMEOUT, connectionTimeoutMillis: 5_000, statement_timeout: 30_000, idle_in_transaction_session_timeout: IDLE_TX_TIMEOUT_MS, application_name: APP_NAME("replica") });
    replicaDb = pgDrizzle({ client: replicaPool, schema });
  }
  replicaPool.on?.("error", (err: any) => {
    replicaHealthy = false;
    dbConnLog.error(`[DB] replica idle client error → failing over reads to primary: ${err?.message ?? String(err)}`);
  });
  const pingReplica = async () => {
    try {
      const c = await replicaPool.connect();
      try { await c.query("SELECT 1"); } finally { c.release(); }
      if (!replicaHealthy) dbConnLog.info("[DB] read replica healthy — routing replica-safe reads to it");
      replicaHealthy = true;
    } catch (err: any) {
      if (replicaHealthy) dbConnLog.error(`[DB] read replica ping failed → reads on primary: ${err?.message ?? String(err)}`);
      replicaHealthy = false;
    }
  };
  void pingReplica();
  setInterval(pingReplica, REPLICA_PING_MS).unref?.();
  dbConnLog.info(`[DB] Read replica configured (pool ${REPLICA_POOL_MAX}/worker, ping ${REPLICA_PING_MS}ms)`);
}

export function isReplicaConfigured(): boolean { return !!REPLICA_URL; }
export function isReplicaHealthy(): boolean { return replicaHealthy; }

/** The drizzle instance to use for a replica-safe read: the replica when healthy, else the primary. */
export function readDb(): typeof db {
  return chooseReadTarget({ configured: !!REPLICA_URL, healthy: replicaHealthy }) === "replica" ? replicaDb : db;
}

/**
 * Pure failover algorithm — exported for tests. Runs the replica exec for a
 * "replica" target; on a connection-level error it invokes onReplicaConnError
 * and retries on the primary exec. Non-connection (query-logic) errors propagate
 * unchanged and never retry. A "primary" target runs the primary exec directly.
 */
export async function runReadWithFailover<T>(
  target: "replica" | "primary",
  replicaExec: () => Promise<T>,
  primaryExec: () => Promise<T>,
  onReplicaConnError: () => void,
): Promise<T> {
  if (target === "primary") return primaryExec();
  try {
    return await replicaExec();
  } catch (err: any) {
    if (isConnectionError(err)) {
      onReplicaConnError();
      return primaryExec();
    }
    throw err;
  }
}

/**
 * Run a replica-safe read with automatic failover. `fn` receives the chosen
 * drizzle instance. On a connection-level failure against the replica the query
 * is retried once on the primary (and the replica is marked unhealthy); query
 * errors (constraint/syntax/etc.) are NOT retried and propagate unchanged.
 */
export async function readQuery<T>(fn: (d: typeof db) => Promise<T>): Promise<T> {
  const target = chooseReadTarget({ configured: !!REPLICA_URL, healthy: replicaHealthy });
  return runReadWithFailover<T>(
    target,
    () => fn(replicaDb),
    () => fn(db),
    () => {
      replicaHealthy = false;
      dbConnLog.error("[DB] replica read failed (connection) → retried on primary; replica marked unhealthy");
    },
  );
}

// Applied once every pool exists, so no driver is left on the host's local
// timezone (see UTC_POOL_OPTION above for why this matters).
_pinSessionUtc(pool, "main");
_pinSessionUtc(copyPool, "copy");
_pinSessionUtc(interactivePool, "interactive");
_pinSessionUtc(replicaPool, "replica");

// Row-level security (EXSIEM_ROW_SECURITY=enforce): the pools that serve
// requests confine a tenant-scoped request's queries to its tenants. The copy
// and DDL pools are never confined — ingest and schema work run as the owner.
// Standard PostgreSQL only: the serverless driver has no session to hold a role.
if (rowSecurityMode() === "enforce") {
  if (isNeon) {
    dbConnLog.error("[DB] EXSIEM_ROW_SECURITY=enforce is not supported on the Neon serverless driver — queries are NOT confined");
  } else {
    const onResetFailure = (msg: string) => dbConnLog.error(`[DB] row security: ${msg}`);
    for (const p of [pool, interactivePool, replicaPool]) confinePool(p, onResetFailure);
    dbConnLog.info("[DB] row security: request pools confine tenant-scoped queries to their tenants");
  }
}

export { pool, db, copyPool, replicaPool, interactivePool, interactiveDb, ddlPool, ddlDb };

/**
 * Serialize cross-process startup DDL with a Postgres advisory lock.
 *
 * `CREATE TABLE IF NOT EXISTS` is NOT concurrency-safe at the catalog level:
 * two sessions can both pass the "not exists" check and one then fails with
 * "duplicate key value violates unique constraint pg_type_typname_nsp_index".
 * On a PRISTINE database, N cluster workers (or N nodes sharing one Postgres)
 * racing through their startup migrations emitted exactly that error on first
 * boot (B34 audit P2). The advisory lock makes whichever process arrives first
 * run the idempotent DDL alone; everyone else waits, then finds the tables
 * already present.
 *
 * The lock is held on a DEDICATED client (advisory locks are session-scoped;
 * the pool would otherwise hand the lock's session to another query). If the
 * lock cannot be acquired — exotic driver, restricted role — the callback runs
 * unserialized rather than failing startup: the DDL itself is idempotent, the
 * lock only exists to make pristine-DB cold starts deterministic and quiet.
 */
const STARTUP_DDL_LOCK_NAME = "exsiem:startup-ddl";
// How long a caller waits for the lock before running unserialized. The wait
// used to be bounded by the pool's ordinary 30 s statement_timeout, and on a
// pristine single-node boot that was not enough: every boot-time ensure*()
// queues on this one lock while the first holder creates its tables and
// indexes, the last in line waited past 30 s, Postgres cancelled its
// pg_advisory_lock ("canceling statement due to statement timeout"), and it
// ran unserialized — the lock giving up at exactly the moment it exists for.
// Bounded still (a holder that never releases must not wedge boot), just
// sized for a cold start rather than a query.
const STARTUP_DDL_LOCK_WAIT_MS = Math.max(1_000, Number(process.env.STARTUP_DDL_LOCK_WAIT_MS) || 120_000);

// Re-entrant within a process, and one waiter per process. index.ts takes the
// lock once around its whole boot migration and, inside it, ensureCaseTables()
// takes it again on its own pool client — a session-level advisory lock is
// re-entrant only on the SAME session, so the inner call waited for the outer
// one to finish, which was waiting for the inner. The 30 s query timeout used
// to cancel the inner wait and let it "run unserialized" (the warning every
// boot logged); a wait sized for a cold start turned that into a two-minute
// stall before /api/health. So: a call made from inside the callback of a
// holder runs inline (AsyncLocalStorage knows), and siblings queue in-process
// so one pool client at a time waits on the database lock rather than one per
// caller.
const ddlLockContext = new AsyncLocalStorage<true>();
let ddlLockQueue: Promise<unknown> = Promise.resolve();
export function withStartupDdlLock<T>(fn: () => Promise<T>): Promise<T> {
  if (ddlLockContext.getStore()) return fn();
  const run = ddlLockQueue.then(() => acquireStartupDdlLockAndRun(fn));
  ddlLockQueue = run.then(() => undefined, () => undefined);
  return run;
}

async function acquireStartupDdlLockAndRun<T>(fn: () => Promise<T>): Promise<T> {
  let client: any = null;
  let sessionAltered = false;
  try {
    client = await pool.connect();
    // Session-scoped on the dedicated client, reset before it goes back to the pool.
    await client.query(`SET statement_timeout = ${Math.floor(STARTUP_DDL_LOCK_WAIT_MS)}`);
    sessionAltered = true;
    await client.query("SELECT pg_advisory_lock(hashtext($1))", [STARTUP_DDL_LOCK_NAME]);
  } catch (e: any) {
    dbConnLog.warn(`[DB] startup-DDL advisory lock unavailable after ${STARTUP_DDL_LOCK_WAIT_MS} ms (${e?.message ?? String(e)}) — running unserialized`);
    await releaseDdlLockClient(client, sessionAltered, false);
    client = null;
  }
  try {
    return await ddlLockContext.run(true, fn);
  } finally {
    if (client) await releaseDdlLockClient(client, sessionAltered, true);
  }
}

async function releaseDdlLockClient(client: any, sessionAltered: boolean, unlock: boolean): Promise<void> {
  if (!client) return;
  let destroy = false;
  if (unlock) { try { await client.query("SELECT pg_advisory_unlock(hashtext($1))", [STARTUP_DDL_LOCK_NAME]); } catch { destroy = true; } }
  // The pool must never be handed a session with a foreign statement_timeout;
  // if the reset itself fails, the connection is discarded rather than reused.
  if (sessionAltered) { try { await client.query("SET statement_timeout TO DEFAULT"); } catch { destroy = true; } }
  try { client.release(destroy); } catch { /* ignore */ }
}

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
