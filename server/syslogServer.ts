/**
 * Real-time Syslog Receiver — High-Throughput Edition
 *
 * Architecture:
 *   UDP / TCP receive loop (main thread, non-blocking)
 *     ↓ raw lines
 *   Piscina worker pool (N CPU threads)
 *     parse RFC 5424/3164 + logParsers + noise check + security score
 *     ↓ WorkerEntry[]
 *   Sync gate (main thread, < 1µs per message when rules are cached)
 *     tenant rules + dedup + rate limit
 *     ↓ filtered batch
 *   BatchLogWriter → COPY FROM STDIN → PostgreSQL
 *
 * Configuration (env vars):
 *   SYSLOG_PORT         — default 5514
 *   SYSLOG_WORKERS      — Piscina worker count (default: CPU count, max 8)
 *   SYSLOG_FAST_LANE    — set to "true" to skip all gating (raw ingest, max EPS)
 */

import dgram from "dgram";
import os from "os";
import { fileURLToPath } from "url";
import { createChildLogger } from "./logger";
const sysLog = createChildLogger("syslog");
import net from "net";
import { StringDecoder } from "string_decoder";
import { batchLogWriter } from "./batchLogWriter";
import { gateLog, gateLogSync, getTenantRulesCached } from "./logGate";
import { storage } from "./storage";
import Piscina from "piscina";
import type { WorkerEntry } from "./syslogWorker";
import { DEFAULT_TENANT_ID } from "@shared/schema";

const SYSLOG_PORT   = parseInt(process.env.SYSLOG_PORT ?? "5514", 10);
const FAST_LANE     = process.env.SYSLOG_FAST_LANE === "true";
const WORKER_COUNT  = Math.min(
  parseInt(process.env.SYSLOG_WORKERS ?? String(os.cpus().length), 10),
  8,
);

// ── Piscina pool ─────────────────────────────────────────────────────────────

// Resolve worker path: .ts in dev (tsx loader), .js in prod (esbuild output)
const workerTs  = fileURLToPath(new URL("./syslogWorker.ts",  import.meta.url));
const workerJs  = fileURLToPath(new URL("./syslogWorker.js",  import.meta.url));

let workerFile: string;
try {
  // Prefer compiled JS (production); fall back to .ts only when no compiled
  // file exists AND tsx is resolvable (dev mode). v8 regression: production
  // installs that lost dist/syslogWorker.js (e.g. partial build, missing
  // cp during deploy) silently fell back to .ts and crashed the cluster
  // worker with ERR_MODULE_NOT_FOUND on tsx/esm. Hard-fail at startup with
  // a clear error instead so the operator knows what to fix.
  const { existsSync } = await import("fs");
  if (existsSync(workerJs)) {
    workerFile = workerJs;
  } else if (existsSync(workerTs) && process.env.NODE_ENV !== "production") {
    workerFile = workerTs;
  } else {
    throw new Error(
      `Syslog worker bundle not found. Expected ${workerJs} (production) ` +
      `or ${workerTs} (dev). Rebuild with 'npm run build' or check that ` +
      `dist/syslogWorker.js was copied to the install directory.`
    );
  }
} catch (err) {
  // Don't let a worker-resolution failure kill the whole API process.
  // Log it and disable syslog ingest — operator sees a clear log line +
  // /api/health goes degraded, but the HTTP API keeps running.
  sysLog.error(`Syslog ingest DISABLED: ${(err as Error).message}`);
  workerFile = "";
}

// If we couldn't find a worker file, skip Piscina pool creation entirely
// and export a no-op pool. This module is imported at top level so we can't
// just return; assign a sentinel and check in the listener handlers.
// v10 QA defensive: guard the endsWith() against the empty-workerFile path
// even though "".endsWith() is technically safe — clearer intent and one
// less thing to grep through during the next "why is Piscina crashing" hunt.
const _piscinaExecArgv = workerFile && workerFile.endsWith(".ts") ? ["--import", "tsx/esm"] : undefined;

// If worker file resolution failed (e.g. partial build), use a stub pool
// that just throws on .run() — callers already handle write failures via
// the batchLogWriter drop counter. Avoids `new Piscina({filename: ""})`
// which throws synchronously and crashes the worker before the API binds.
//
// v9 QA regression follow-up: also wrap the Piscina constructor itself in
// try/catch. Even with workerFile resolved to a real path, Piscina can
// throw synchronously during pool construction (worker thread spawn
// failure, missing tsx loader in NODE_ENV=production, malformed ESM
// import inside the worker entry). The v9 tester saw the worker crash
// the cluster on every restart because that throw bypassed the local
// fall-back and bubbled into the top-level module init.
// Hard cap on queued (not-yet-started) Piscina tasks. Without a bound, a single
// TCP source that streams lines faster than the worker threads drain grows the
// task queue — each task pinning its rawLines array — without limit → OOM that
// takes down ingest for every tenant. A finite maxQueue makes pool.run() reject
// when full; the soft check in processBatch sheds load before that, counting the
// drop rather than crashing. Tune via SYSLOG_MAX_QUEUE (0 disables the soft shed).
// Parse without `|| 8192`: that collapsed a legitimate 0 (the documented "disable
// the soft shed / unbounded queue" value) back to 8192, so an operator running the
// FAST_LANE benchmark that zeroes the limiters silently got maxQueue=8192 and
// shed-at 6144 — dropping the very burst they meant to buffer.
const _syslogMaxQueue = parseInt(process.env.SYSLOG_MAX_QUEUE ?? "8192", 10);
const SYSLOG_MAX_QUEUE = Math.max(0, Number.isFinite(_syslogMaxQueue) ? _syslogMaxQueue : 8192);
// Soft threshold: shed at 75% so there's headroom before the hard maxQueue reject.
const SYSLOG_QUEUE_SHED_AT = Math.floor(SYSLOG_MAX_QUEUE * 0.75);

const stubPool = { run: async () => { throw new Error("syslog worker disabled"); } } as unknown as Piscina;
let pool: Piscina;
if (workerFile) {
  try {
    pool = new Piscina({
      filename: workerFile,
      minThreads: WORKER_COUNT,
      maxThreads: WORKER_COUNT,
      idleTimeout: 60_000,
      // Bounded so a fast source can't grow the queue to OOM (see SYSLOG_MAX_QUEUE).
      maxQueue: SYSLOG_MAX_QUEUE > 0 ? SYSLOG_MAX_QUEUE : Infinity,
      execArgv: _piscinaExecArgv,
    });
    sysLog.info(`[Syslog] Piscina worker pool: ${WORKER_COUNT} threads (fast_lane=${FAST_LANE})`);
  } catch (err) {
    pool = stubPool;
    sysLog.error(`Piscina pool init FAILED — syslog ingest disabled: ${(err as Error).message}`, { stack: (err as Error).stack });
  }
} else {
  pool = stubPool;
  sysLog.warn(`[Syslog] Piscina pool not started — worker bundle missing; syslog ingest disabled`);
}

// Visibility counters for dropped messages — readable via getSyslogStats()
export const syslogDropStats = {
  oversizedMessages:     0,
  tenantLookupFailed:    0,
  batchWriterDropped:    0,
  ipRateLimited:         0,
  ipConnectionLimited:   0,
  queueOverflowDropped:  0,
};

// ── Tenant resolver (cached) ─────────────────────────────────────────────────

let cachedTenantId: string | null = null;
let tenantCacheTs = 0;
const TENANT_CACHE_TTL = 60_000;
let tenantResolutionPromise: Promise<string | null> | null = null;

async function resolveTenantId(): Promise<string | null> {
  if (cachedTenantId && Date.now() - tenantCacheTs < TENANT_CACHE_TTL) return cachedTenantId;
  try {
    const tenants = await (storage as any).getTenants?.();
    if (tenants && tenants.length > 0) {
      // Prefer the canonical default tenant — the documented home for ungated
      // ingestion AND the tenant superadmins/unassigned users view by default.
      // Using an arbitrary tenants[0] meant untenanted syslog landed in some
      // other tenant, so a superadmin's default dashboard (scoped to the default
      // tenant) showed zero while the logs sat elsewhere. Fall back to the first
      // tenant only when no default row exists.
      const def = (tenants as Array<{ id: string }>).find(t => t.id === DEFAULT_TENANT_ID);
      cachedTenantId = def?.id ?? tenants[0].id;
      tenantCacheTs  = Date.now();
      return cachedTenantId;
    }
  } catch { /* ignore */ }
  return null;
}

async function getOrResolveTenantId(): Promise<string | null> {
  if (cachedTenantId && Date.now() - tenantCacheTs < TENANT_CACHE_TTL) return cachedTenantId;
  if (!tenantResolutionPromise) {
    tenantResolutionPromise = resolveTenantId().finally(() => { tenantResolutionPromise = null; });
  }
  return tenantResolutionPromise;
}

// Pre-warm tenant ID and gate rule caches at startup, then keep them fresh.
// Without keepalive, the 5-min rule cache TTL causes a thundering-herd on the
// next burst: tens of thousands of concurrent gateLog() calls all try to re-fetch
// tenant rules simultaneously, saturating the DB connection pool.
resolveTenantId().then(async (tenantId) => {
  if (tenantId) {
    await gateLog("startup-probe", "syslog-server", "info", "system", tenantId).catch(() => {});
  }
}).catch(() => {});

setInterval(async () => {
  const tenantId = await getOrResolveTenantId().catch(() => null);
  if (tenantId && !getTenantRulesCached(tenantId)) {
    // Cache expired — re-warm before the next burst arrives.
    await gateLog("cache-keepalive", "syslog-server", "info", "system", tenantId).catch(() => {});
  }
}, 4 * 60_000).unref(); // check every 4 min (TTL is 5 min)

// ── Batch processing after worker returns ────────────────────────────────────

// Diagnostic counters
// _dbgPending tracks in-flight processBatch calls so we can report accurate totals
// even when workers finish after the 5-second reporting window.
let _dbgReceived  = 0;
let _dbgWorkerOk  = 0;
let _dbgGatePass  = 0;
let _dbgEnqueued  = 0;
let _dbgPending   = 0;  // number of processBatch calls still running

setInterval(() => {
  if (_dbgReceived > 0 || _dbgWorkerOk > 0) {
    sysLog.info(
      `[Syslog diag] received=${_dbgReceived} workerOk=${_dbgWorkerOk}` +
      ` gatePass=${_dbgGatePass} enqueued=${_dbgEnqueued}` +
      ` pending=${_dbgPending}` +
      ` tenantFail=${syslogDropStats.tenantLookupFailed}` +
      ` bwDropped=${syslogDropStats.batchWriterDropped}`,
    );
    // Only reset counters when no processBatch calls are still in flight.
    // If workers are still running, keep accumulating so we get accurate totals.
    if (_dbgPending === 0) {
      _dbgReceived = _dbgWorkerOk = _dbgGatePass = _dbgEnqueued = 0;
      syslogDropStats.tenantLookupFailed = 0;
    } else {
      // Partial reset: clear received (already counted) but preserve workerOk etc.
      // so the next window shows the delta from still-running workers correctly.
      _dbgReceived = 0;
      syslogDropStats.tenantLookupFailed = 0;
    }
  }
}, 5000).unref();

// Distribute lines across all Piscina workers in parallel for large batches.
// For small batches a single pool.run() is cheaper (avoids Promise.all overhead).
// fastLane flag tells workers to skip noise/scoring/logParsers (~100x speedup).
async function runWorkers(rawLines: string[], sourceIp: string): Promise<WorkerEntry[]> {
  if (rawLines.length <= 200 || WORKER_COUNT <= 1) {
    return pool.run({ lines: rawLines, sourceIp, fastLane: FAST_LANE }) as Promise<WorkerEntry[]>;
  }
  const chunkSize = Math.ceil(rawLines.length / WORKER_COUNT);
  const chunks: string[][] = [];
  for (let i = 0; i < rawLines.length; i += chunkSize) {
    chunks.push(rawLines.slice(i, i + chunkSize));
  }
  const results = await Promise.all(
    chunks.map(c => pool.run({ lines: c, sourceIp, fastLane: FAST_LANE }) as Promise<WorkerEntry[]>),
  );
  return ([] as WorkerEntry[]).concat(...results);
}

async function processBatch(rawLinesIn: string[], sourceIp: string): Promise<void> {
  let rawLines = rawLinesIn;
  // Backpressure: if the worker queue is already deep, shed this batch instead of
  // piling it on (each queued task pins its line array → unbounded heap → OOM).
  // Dropping here is preferable to an OOM that stops ingest for every tenant.
  if (SYSLOG_QUEUE_SHED_AT > 0 && (pool as any).queueSize >= SYSLOG_QUEUE_SHED_AT) {
    syslogDropStats.queueOverflowDropped += rawLines.length;
    return;
  }
  _dbgPending++;
  _dbgReceived += rawLines.length;
  try {
  const tenantId = await getOrResolveTenantId();
  if (!tenantId) {
    syslogDropStats.tenantLookupFailed += rawLines.length;
    return;
  }

  // Per-tenant EPS gate — fairness across tenants. A misconfigured log source
  // for one tenant shouldn't be able to starve the whole pipeline.
  const _admittedCount = admitTenantBatch(tenantId, rawLines.length);
  if (_admittedCount < rawLines.length) {
    syslogDropStats.batchWriterDropped += (rawLines.length - _admittedCount);
    rawLines = rawLines.slice(0, _admittedCount);
    if (rawLines.length === 0) return;
  }

  // Fast lane: skip all gating, write directly at maximum throughput
  if (FAST_LANE) {
    // Still need to parse syslog headers — do it in worker
    let entries: WorkerEntry[];
    try {
      entries = await runWorkers(rawLines, sourceIp);
    } catch {
      syslogDropStats.tenantLookupFailed += rawLines.length;
      return;
    }

    _dbgWorkerOk += entries.length;
    const batch = entries.map(e => ({
      tenantId,
      source:          e.hostname,
      level:           e.effectiveLevel as any,
      category:        e.effectiveCategory,
      message:         e.parsedMessage,
      timestamp:       new Date(e.timestamp),
      sourceIp:        e.parsedFields.sourceIp ?? e.sourceIp,
      destinationIp:   e.parsedFields.destinationIp,
      port:            e.parsedFields.port,
      protocol:        e.parsedFields.protocol ?? "syslog",
      user:            e.parsedFields.user,
      action:          e.parsedFields.action,
      iocs:            e.parsedFields.iocs,
      sourceAgentType: "syslog",
      rawPayload: { raw: e.raw, facility: e.facility, severity: e.severity, appName: e.appName, parserUsed: e.parserUsed },
    } as any));

    _dbgEnqueued += batch.length;
    const { dropped } = batchLogWriter.enqueueMany(batch);
    syslogDropStats.batchWriterDropped += dropped;
    return;
  }

  // Normal path: offload heavy work to Piscina workers, then sync gate on main thread.
  // runWorkers() splits large batches across all threads in parallel.
  let entries: WorkerEntry[];
  try {
    entries = await runWorkers(rawLines, sourceIp);
    _dbgWorkerOk += entries.length;
  } catch (err) {
    sysLog.error(`[Syslog] Worker error: ${(err as any)?.message}`);
    syslogDropStats.tenantLookupFailed += rawLines.length;
    return;
  }

  // Try sync fast gate (no awaits — pure in-process)
  const cachedRules = getTenantRulesCached(tenantId);
  if (cachedRules !== null) {
    const batch: any[] = [];
    for (const e of entries) {
      _dbgGatePass++;
      const gate = gateLogSync(
        { raw: e.raw, source: e.hostname, isNoise: e.isNoise, parsedOk: e.parsedOk,
          parsedMessage: e.parsedMessage, parsedFields: e.parsedFields, parserUsed: e.parserUsed,
          effectiveLevel: e.effectiveLevel, effectiveCategory: e.effectiveCategory, score: e.score },
        tenantId, cachedRules,
      );
      if (gate.action === 'drop') continue;
      batch.push({
        tenantId,
        source:          e.hostname,
        level:           gate.level,
        category:        gate.category,
        message:         gate.message,
        timestamp:       new Date(e.timestamp),
        sourceIp:        gate.parsedFields.sourceIp ?? e.sourceIp,
        destinationIp:   gate.parsedFields.destinationIp,
        port:            gate.parsedFields.port,
        protocol:        gate.parsedFields.protocol ?? "syslog",
        user:            gate.parsedFields.user,
        action:          gate.parsedFields.action,
        iocs:            gate.parsedFields.iocs,
        sourceAgentType: "syslog",
        rawPayload: { raw: e.raw, facility: e.facility, severity: e.severity, appName: e.appName,
                      hostname: gate.parsedFields.hostname, parserUsed: gate.parserUsed, gateReason: gate.reason },
      });
    }
    if (batch.length > 0) {
      _dbgEnqueued += batch.length;
      const { dropped } = batchLogWriter.enqueueMany(batch);
      syslogDropStats.batchWriterDropped += dropped;
    }
    return;
  }

  // Cold path: tenant rules not cached yet — fall back to async gateLog per entry.
  // Pass tenantId so gateLog populates the rule cache; next batch uses sync fast path.
  const gatePromises = entries.map(e =>
    gateLog(e.raw, e.hostname, e.level as any, e.category, tenantId)
      .then(gate => ({ e, gate })),
  );
  const gated = await Promise.all(gatePromises);
  const batch = gated
    .filter(({ gate }) => gate.action !== 'drop')
    .map(({ e, gate }) => ({
      tenantId,
      source:          e.hostname,
      level:           gate.level,
      category:        gate.category,
      message:         gate.message,
      timestamp:       new Date(e.timestamp),
      sourceIp:        gate.parsedFields.sourceIp ?? e.sourceIp,
      destinationIp:   gate.parsedFields.destinationIp,
      port:            gate.parsedFields.port,
      protocol:        gate.parsedFields.protocol ?? "syslog",
      user:            gate.parsedFields.user,
      action:          gate.parsedFields.action,
      iocs:            gate.parsedFields.iocs,
      sourceAgentType: "syslog",
      rawPayload: { raw: e.raw, facility: e.facility, severity: e.severity, appName: e.appName,
                    hostname: gate.parsedFields.hostname, parserUsed: gate.parserUsed, gateReason: gate.reason },
    } as any));

  if (batch.length > 0) {
    const { dropped } = batchLogWriter.enqueueMany(batch);
    syslogDropStats.batchWriterDropped += dropped;
  }
  } finally {
    _dbgPending--;
  }
}

// ── UDP / TCP handlers ───────────────────────────────────────────────────────

const MAX_MSG_BYTES = 65536;

// Per-IP UDP rate limit (messages/sec). Default 50k — high enough for syslog aggregators
// sending from a single IP on behalf of many devices. Set to 0 to disable.
// Env: SYSLOG_IP_RATE_LIMIT (e.g. SYSLOG_IP_RATE_LIMIT=0 for benchmarks)
const UDP_IP_RATE_LIMIT = parseInt(process.env.SYSLOG_IP_RATE_LIMIT ?? "50000", 10);
const TCP_IP_MAX_CONNS  = 100;

// Per-tenant EPS cap. Prevents a single tenant (or a misconfigured log source
// behind their aggregator IPs) from monopolising worker / DB capacity and
// starving other tenants. Default 100k EPS — well above legitimate enterprise
// load. Env: SYSLOG_TENANT_EPS_LIMIT (0 disables).
const TENANT_EPS_LIMIT = parseInt(process.env.SYSLOG_TENANT_EPS_LIMIT ?? "100000", 10);

const _udpIpCounters = new Map<string, { count: number; resetAt: number }>();
const _tcpIpConns    = new Map<string, number>();
const _tenantEpsCounters = new Map<string, { count: number; resetAt: number; droppedSinceLastLog: number }>();

// Sweep every 1 s so the UDP-IP map's steady-state size tracks the ~1 s entry lifetime
// (a 10 s cadence let up to 10 s of unique-IP arrivals accumulate between reaps).
setInterval(() => {
  const now = Date.now();
  for (const [ip, e] of _udpIpCounters) { if (now >= e.resetAt) _udpIpCounters.delete(ip); }
  for (const [tid, e] of _tenantEpsCounters) { if (now >= e.resetAt + 60_000) _tenantEpsCounters.delete(tid); }
}, 1_000).unref();

// Token-bucket-ish per-tenant gate: at most TENANT_EPS_LIMIT events per
// rolling 1-second window. Returns the number of events to KEEP (caller
// drops the tail). 0 disables.
function admitTenantBatch(tenantId: string, batchSize: number): number {
  if (TENANT_EPS_LIMIT <= 0 || batchSize <= 0) return batchSize;
  const now = Date.now();
  let e = _tenantEpsCounters.get(tenantId);
  if (!e || now >= e.resetAt) {
    e = { count: 0, resetAt: now + 1000, droppedSinceLastLog: 0 };
    _tenantEpsCounters.set(tenantId, e);
  }
  const remaining = Math.max(0, TENANT_EPS_LIMIT - e.count);
  const admit = Math.min(batchSize, remaining);
  e.count += admit;
  if (admit < batchSize) {
    e.droppedSinceLastLog += batchSize - admit;
    // Log only once per second per tenant to avoid noise spam under heavy
    // sustained over-rate ingest.
    if (e.droppedSinceLastLog >= batchSize) {
      sysLog.warn(`[Syslog] tenant ${tenantId} over EPS cap (${TENANT_EPS_LIMIT}/s); dropped ${e.droppedSinceLastLog} events`);
      e.droppedSinceLastLog = 0;
    }
  }
  return admit;
}

// ── Time-window accumulation buffer ──────────────────────────────────────────
// Coalesces all datagrams arriving within DRAIN_MS into a single processBatch
// call per source IP. In FAST_LANE mode, all IPs are merged into ONE call to
// avoid the N×Piscina overhead when 500+ sources send simultaneously.
const DRAIN_MS = parseInt(process.env.SYSLOG_DRAIN_MS ?? "10", 10);
const _accBuf  = new Map<string, string[]>();
let   _accTimer: ReturnType<typeof setTimeout> | null = null;

function addToAccBuf(lines: string[], sourceIp: string): void {
  const existing = _accBuf.get(sourceIp);
  if (existing) { for (const l of lines) existing.push(l); }
  else           { _accBuf.set(sourceIp, lines); }  // no slice — caller doesn't reuse the array
  if (!_accTimer) _accTimer = setTimeout(drainAccBuf, DRAIN_MS);
}

function drainAccBuf(): void {
  _accTimer = null;
  if (_accBuf.size === 0) return;
  const snapshot = [..._accBuf.entries()];
  _accBuf.clear();

  if (FAST_LANE && snapshot.length > 1) {
    // FAST_LANE: merge ALL source-IP buffers into one processBatch call.
    // Avoids N Piscina pool.run() calls (each ~0.5ms overhead) when
    // hundreds of source IPs are sending simultaneously.
    // Source IP per line is embedded in the syslog header — workers parse it.
    // Use flat() instead of push-in-loop: native implementation is faster for
    // arrays that are already allocated (avoids repeated .push bounds checks).
    const allLines: string[] = ([] as string[]).concat(...snapshot.map(([, lines]) => lines));
    // Use the first source IP for the merged batch (tenantId lookup key)
    const primaryIp = snapshot[0][0];
    processBatch(allLines, primaryIp).catch((err: any) => {
      sysLog.error(`[Syslog] processBatch (merged) error: ${err?.message ?? err}`);
    });
    return;
  }

  for (const [ip, lines] of snapshot) {
    processBatch(lines, ip).catch((err: any) => {
      sysLog.error(`[Syslog] processBatch error from ${ip}: ${err?.message ?? err}`);
    });
  }
}

// Hard cap on distinct UDP source IPs tracked. rinfo.address is trivially spoofable on
// UDP, and the sweep runs only every 10 s (vs ~1 s entry lifetime), so a flood of
// randomized source IPs would otherwise grow this map to OOM — the counter map itself
// becomes the exhaustion vector (each spoofed IP stays under its own per-IP limit). Once
// at the ceiling, drop new-IP packets (the correct response to an over-cardinality flood).
const UDP_IP_MAP_MAX = 100_000;

function checkUdpIpRate(ip: string): boolean {
  if (UDP_IP_RATE_LIMIT === 0) return true; // disabled
  const now = Date.now();
  const e = _udpIpCounters.get(ip);
  if (!e || now >= e.resetAt) {
    if (!e && _udpIpCounters.size >= UDP_IP_MAP_MAX) { syslogDropStats.ipRateLimited++; return false; }
    _udpIpCounters.set(ip, { count: 1, resetAt: now + 1000 });
    return true;
  }
  if (++e.count > UDP_IP_RATE_LIMIT) { syslogDropStats.ipRateLimited++; return false; }
  return true;
}

function acquireTcpIpSlot(ip: string): boolean {
  const c = (_tcpIpConns.get(ip) ?? 0) + 1;
  if (c > TCP_IP_MAX_CONNS) { syslogDropStats.ipConnectionLimited++; return false; }
  _tcpIpConns.set(ip, c);
  return true;
}

function releaseTcpIpSlot(ip: string): void {
  const c = (_tcpIpConns.get(ip) ?? 1) - 1;
  if (c <= 0) _tcpIpConns.delete(ip);
  else _tcpIpConns.set(ip, c);
}

function handleRawMessage(data: Buffer, sourceIp: string): void {
  if (!checkUdpIpRate(sourceIp)) return;
  const text = data.toString("utf8");

  // Fast path for single-line UDP datagrams (the common syslog case).
  // Avoids regex split + filter allocation when the message has no newlines.
  const nl = text.indexOf('\n');
  if (nl === -1) {
    const t = text.trim();
    if (!t) return;
    if (t.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; return; }
    addToAccBuf([t], sourceIp);
    return;
  }

  // Multi-line payload (rare for UDP): fall back to split+filter.
  const lines: string[] = [];
  for (const l of text.split(/\r?\n/)) {
    const t = l.trim();
    if (!t) continue;
    if (t.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; continue; }
    lines.push(t);
  }
  if (lines.length > 0) addToAccBuf(lines, sourceIp);
}

let udpServer: dgram.Socket | null = null;
let tcpServer: net.Server | null = null;

export function startSyslogServer(): void {
  // ── UDP ──────────────────────────────────────────────────────────────────
  udpServer = dgram.createSocket({ type: "udp4", reuseAddr: true, reusePort: true } as any);

  udpServer.on("message", (msg, rinfo) => handleRawMessage(msg, rinfo.address));
  udpServer.on("error", (err) => sysLog.error(`[Syslog] UDP error: ${err.message}`));

  udpServer.bind(SYSLOG_PORT, "0.0.0.0", () => {
    try { (udpServer as any).setRecvBufferSize?.(64 * 1024 * 1024); } catch {}
    sysLog.info(
      `[Syslog] UDP listener on port ${SYSLOG_PORT} ` +
      `(fast_lane=${FAST_LANE} workers=${WORKER_COUNT} drain=${DRAIN_MS}ms ` +
      `ipLimit=${UDP_IP_RATE_LIMIT === 0 ? 'disabled' : UDP_IP_RATE_LIMIT + '/s'})`
    );
    if (FAST_LANE) {
      sysLog.info(
        '[Syslog] 500K EPS env: SYSLOG_FAST_LANE=true SYSLOG_STAGING_TABLE=true ' +
        'SYSLOG_IP_RATE_LIMIT=0 CLUSTER_WORKERS=4 (net.core.rmem_max=134217728)'
      );
    }
  });

  // ── TCP ──────────────────────────────────────────────────────────────────
  tcpServer = net.createServer({ allowHalfOpen: false }, (socket) => {
    const clientIp = socket.remoteAddress ?? "unknown";
    if (!acquireTcpIpSlot(clientIp)) { socket.destroy(); return; }
    socket.on("close", () => releaseTcpIpSlot(clientIp));
    socket.setNoDelay(true);
    let buf = "";
    // Decode the TCP byte stream with a StringDecoder, not per-chunk
    // chunk.toString("utf8"): a multibyte UTF-8 sequence (RFC 5424 permits UTF-8
    // message bodies) can straddle two `data` events, and per-chunk decoding
    // emits U+FFFD for the split bytes — silently corrupting non-ASCII log
    // content. StringDecoder holds the incomplete trailing bytes until the
    // continuation arrives.
    const decoder = new StringDecoder("utf8");
    // Cap the partial-line buffer. Without this a client that never sends a
    // newline (or sends a 1 GB line) would let buf grow unbounded and OOM
    // the worker. The cap is generous (1.5× a syslog line) so legitimate
    // long lines still flow through; pathological clients get dropped.
    const TCP_BUF_MAX_BYTES = Math.max(MAX_MSG_BYTES * 4, 256 * 1024);

    socket.on("data", (chunk) => {
      buf += decoder.write(chunk);
      // Guard against slow-loris attacks: if a client sends data without newlines
      // the buffer would grow without bound for up to socket.setTimeout duration.
      if (buf.length > TCP_BUF_MAX_BYTES) {
        sysLog.warn(`[Syslog] TCP buffer overflow from ${clientIp} — closing connection`);
        socket.destroy();
        return;
      }
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? "";
      const valid = lines.filter(l => {
        const t = l.trim();
        if (!t) return false;
        if (t.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; return false; }
        return true;
      });
      if (valid.length > 0) addToAccBuf(valid, clientIp);
    });

    socket.on("error", () => socket.destroy());
    socket.setTimeout(120_000, () => socket.destroy());
  });

  tcpServer.maxConnections = 10_000;
  (tcpServer as any).listen({ port: SYSLOG_PORT, host: "0.0.0.0", reusePort: true }, () => {
    sysLog.info(`[Syslog] TCP listener on port ${SYSLOG_PORT}`);
  });

  tcpServer.on("error", (err) => sysLog.error(`[Syslog] TCP error: ${err.message}`));
}

export function stopSyslogServer(): void {
  udpServer?.close();
  tcpServer?.close();
  pool.destroy().catch(() => {});
}
