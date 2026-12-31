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
 *   SYSLOG_ENABLED      — set to "false" to disable syslog ingest entirely
 *                         (no parser pool, no UDP/TCP listeners)
 *   SYSLOG_PORT         — UDP port, default 5514
 *   SYSLOG_TCP_PORT     — TCP port, default: same as SYSLOG_PORT
 *   SYSLOG_WORKERS      — Piscina parser threads PER CLUSTER WORKER
 *                         (default: CPU count ÷ cluster workers, min 1, max 8)
 *   SYSLOG_FAST_LANE    — set to "true" to skip all gating (raw ingest, max EPS)
 *
 * #StumpIndustriesLLC;)
 */

import dgram from "dgram";
import cluster from "node:cluster";
import { setHealthFact } from "./nodeHealth";
import { takeEarlySocket, forgetStoredSyslogSocket, earlyJournalDir, EARLY_FILE_ENV, type EarlyLine } from "./syslogEarlyIntake";
import { detachFromPortGroup } from "./lib/udpPortGroup";
import { adoptEarlyLeftovers } from "./syslogEarlyLeftovers";
import { ledgerRefuse } from "./ingestLedger";
import { readFileSync } from "fs";
import fs from "node:fs";
import path from "node:path";
import { createIngestJournal, readJournalSegmentChecked, type IngestJournal } from "./ingestJournal";
import { createSpoolOwnership, spoolOwnerFromEnv, spoolLeaseTtlMs } from "./spoolOwnership";
import os from "os";
import { fileURLToPath } from "url";
import { createChildLogger } from "./logger";
const sysLog = createChildLogger("syslog");
import net from "net";
import { SyslogTcpFramer } from "./syslogTcpFraming";
import { batchLogWriter } from "./batchLogWriter";
import { gateLog, gateLogSync, getTenantRulesCached, getGateStats, releaseDedupReservation, type DedupReservation } from "./logGate";
import { customParseForTenant } from "./parsers/customParseForTenant";
import { storage } from "./storage";
import { lookupSourceConfig, startSourceConfigCache, getSourceConfigCacheStats } from "./sourceConfigCache";
import { autoDiscoverSyslogSource, noteSyslogProtocol } from "./sourceAutoDiscovery";
import { isSafeRegex } from "./customParserEngine";
import Piscina from "piscina";
import type { WorkerEntry } from "./syslogWorker";
import { DEFAULT_TENANT_ID } from "@shared/schema";
import { RESOLVED_WORKER_COUNT } from "./cluster";
import { syslogSenderTrusted, noteUntrustedSyslogSender } from "./syslogSourceTrust";
import { REUSE_PORT } from "./lib/reusePort";

// Master enable switch. This module is imported at top level by index.ts, so
// without the guard SYSLOG_ENABLED=false still built the full Piscina parser
// pool in every cluster worker (and, in tsx source mode, crashed trying to
// load the .ts worker) — the flag only skipped the listeners.
const SYSLOG_ENABLED = process.env.SYSLOG_ENABLED !== "false";
const SYSLOG_PORT   = parseInt(process.env.SYSLOG_PORT ?? "5514", 10);
// Independent TCP port. The TCP listener used to bind SYSLOG_PORT — the
// documented SYSLOG_TCP_PORT setting simply did not exist, so an operator
// configuring TCP on its own port got ECONNREFUSED while UDP worked
// (audit DEF-001). Defaults to SYSLOG_PORT to preserve the historical
// same-port-both-transports behavior when unset.
const _tcpPortEnv = parseInt(process.env.SYSLOG_TCP_PORT ?? "", 10);
const SYSLOG_TCP_PORT = Number.isFinite(_tcpPortEnv) && _tcpPortEnv > 0 ? _tcpPortEnv : SYSLOG_PORT;
const FAST_LANE     = process.env.SYSLOG_FAST_LANE === "true";
// Parser threads PER CLUSTER WORKER. The old default was the raw CPU count in
// EVERY worker: production auto-scales one Express process per core, so a
// 6-core host started 6 workers × 6 parser threads = 36 threads for one box —
// the process/thread multiplication the v2.1002 audit flagged (PERF-001) as
// the memory-pressure suspect behind UI lag. Default now divides a node-wide
// budget (the CPU count) across the resolved cluster worker count; operators
// can still set SYSLOG_WORKERS explicitly for dedicated ingest nodes.
const WORKER_COUNT  = Math.min(
  Math.max(
    1,
    parseInt(
      process.env.SYSLOG_WORKERS
        ?? String(Math.max(1, Math.floor(os.cpus().length / Math.max(1, RESOLVED_WORKER_COUNT)))),
      10,
    ) || 1,
  ),
  8,
);
{
  const totalThreads = WORKER_COUNT * Math.max(1, RESOLVED_WORKER_COUNT);
  if (totalThreads > os.cpus().length * 2) {
    sysLog.warn(
      `[Syslog] parser-pool oversubscription: ${RESOLVED_WORKER_COUNT} cluster workers × ` +
      `${WORKER_COUNT} parser threads = ${totalThreads} threads on ${os.cpus().length} CPUs. ` +
      `Tune CLUSTER_WORKERS and SYSLOG_WORKERS together (they multiply).`,
    );
  }
}

// ── Piscina pool ─────────────────────────────────────────────────────────────

// Resolve worker path: .ts in dev (tsx loader), .js in prod (esbuild output)
const workerTs  = fileURLToPath(new URL("./syslogWorker.ts",  import.meta.url));
const workerJs  = fileURLToPath(new URL("./syslogWorker.js",  import.meta.url));

let workerFile: string;
if (!SYSLOG_ENABLED) {
  // Disabled: no worker resolution, no pool — the stub assignment below
  // handles everything downstream, and startSyslogServer() early-returns.
  workerFile = "";
} else try {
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
// "--import tsx" (not "tsx/esm"): tsx's documented programmatic entry that
// registers BOTH loader hooks. The bare esm hook left worker threads unable to
// resolve .ts (ERR_UNKNOWN_FILE_EXTENSION spam in source mode — audit DEV-001).
const _piscinaExecArgv = workerFile && workerFile.endsWith(".ts") ? ["--import", "tsx"] : undefined;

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

// The stand-in for a pool that never started (SYSLOG_ENABLED=false, or the
// worker bundle missing) has to answer everything the real one is asked:
// run() refuses, and destroy() — which stopSyslogServer awaits on every clean
// shutdown — resolves. It had only run(), so every restart of an install
// without syslog logged "Application Error pool.destroy is not a function"
// on the way down.
const stubPool = {
  run: async () => { throw new Error("syslog worker disabled"); },
  destroy: async () => {},
} as unknown as Piscina;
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
  if (SYSLOG_ENABLED) {
    sysLog.warn(`[Syslog] Piscina pool not started — worker bundle missing; syslog ingest disabled`);
  } else {
    sysLog.info(`[Syslog] disabled via SYSLOG_ENABLED=false — no parser pool, no listeners`);
  }
}

// Visibility counters for dropped messages — readable via getSyslogStats()
export const syslogDropStats = {
  oversizedMessages:     0,
  tenantLookupFailed:    0,
  batchWriterDropped:    0,
  ipRateLimited:         0,
  ipConnectionLimited:   0,
  queueOverflowDropped:  0,
  untrustedSourceDropped: 0,
  /** Lines whose batch could not be processed this time and stayed journaled for another try (not a loss). */
  deferredForRetry:      0,
  tenantRateDeferred:    0,  // held over the tenant events-per-second cap; stored on the retry
  /** Lines fed back from the journal — after a kill, or after a deferral. */
  journalReplayed:       0,
};

// ── Per-source queue fairness + poison-line quarantine ──────────────────────
// The old shed policy was pure arrival timing: once the shared worker queue hit
// the soft threshold, WHOEVER'S batch arrived next was dropped wholesale — a
// flooding/pathological source could push a healthy low-volume source's batches
// into the shed window. Two-tier weighted shedding fixes the victim selection:
//   soft threshold (75%): shed only HEAVY sources (recent EPS above the fair
//     line — the sources actually causing the pressure);
//   hard threshold (90%): shed anyone (OOM protection, unchanged semantics).
// Poison quarantine bounds the OTHER starvation vector — a source whose lines
// are pathologically slow to parse (catastrophic-backtracking shapes that slip
// past the static guards) pins worker threads. Batches are wall-clock-timed;
// a source that repeatedly exceeds the per-line budget is quarantined to the
// header-only fast lane for a cooldown: its events KEEP FLOWING (stored with
// header attribution, surfaced as "unparsed" in parser health → drift alert),
// but it can no longer burn vendor-chain CPU that healthy sources need.
const SYSLOG_QUEUE_SHED_HARD = Math.floor(SYSLOG_MAX_QUEUE * 0.9);
const SYSLOG_FAIR_EPS = Math.max(100, parseInt(process.env.SYSLOG_FAIR_EPS ?? "2000", 10) || 2000);
const POISON_MS_PER_LINE = Math.max(1, parseInt(process.env.SYSLOG_POISON_MS_PER_LINE ?? "10", 10) || 10);
const POISON_MIN_BATCH_MS = 500;   // ignore fast batches regardless of per-line math
const POISON_STRIKES = 3;
const POISON_WINDOW_MS = 10 * 60 * 1000;
const POISON_COOLDOWN_MS = Math.max(60_000, parseInt(process.env.SYSLOG_POISON_COOLDOWN_MS ?? "", 10) || 10 * 60 * 1000);
const FAIR_MAP_MAX = 100_000;

// Non-spoofable GLOBAL slow-parse guard. The per-source quarantine above keys on
// the source IP, which is trivially spoofable over UDP — so a flood with
// RANDOMIZED source IPs never accumulates POISON_STRIKES on any one IP and is
// never quarantined, leaving the workers doing full (slow) parsing while every
// tenant's ingest stalls. This global counter increments on EVERY slow batch
// regardless of source; when too many slow batches occur in a short window (a
// symptom no single spoofed IP can hide), the whole listener drops to header-only
// parsing for a cooldown. Events are still ingested (header-only), so it degrades
// gracefully rather than dropping. Tunable; default trips at 20 slow batches/min.
const GLOBAL_POISON_STRIKES = Math.max(1, parseInt(process.env.SYSLOG_GLOBAL_POISON_STRIKES ?? "20", 10) || 20);
const GLOBAL_POISON_WINDOW_MS = 60 * 1000;
let _globalPoison = { count: 0, windowStart: 0 };
let _globalDegradeUntil = 0;
function _noteGlobalPoisonBatch(): void {
  const now = Date.now();
  if (now - _globalPoison.windowStart >= GLOBAL_POISON_WINDOW_MS) _globalPoison = { count: 0, windowStart: now };
  _globalPoison.count++;
  if (_globalPoison.count >= GLOBAL_POISON_STRIKES && now >= _globalDegradeUntil) {
    _globalDegradeUntil = now + POISON_COOLDOWN_MS;
    _globalPoison = { count: 0, windowStart: now };
    (syslogFairnessStats as any).globalDegrades = ((syslogFairnessStats as any).globalDegrades ?? 0) + 1;
    sysLog.warn(`[Syslog] GLOBAL SLOW-PARSE DEGRADE: ${GLOBAL_POISON_STRIKES}+ slow batches in ${GLOBAL_POISON_WINDOW_MS / 1000}s across sources (spoofed-IP flood symptom) — header-only parsing for ALL sources for ${Math.round(POISON_COOLDOWN_MS / 60000)}min (events still ingested).`);
  }
}
function _isGlobalDegraded(): boolean { return Date.now() < _globalDegradeUntil; }

const _srcRecent = new Map<string, { count: number; windowStart: number }>();
const _poisonStrikes = new Map<string, { count: number; windowStart: number }>();
const _quarantined = new Map<string, number>(); // sourceIp → quarantined-until epoch ms
const _shedBySource = new Map<string, number>(); // bounded top-shed attribution

export const syslogFairnessStats = {
  shedHeavy: 0,        // batches shed at the soft threshold (heavy sources only)
  shedHard: 0,         // batches shed at the hard threshold (any source)
  quarantines: 0,      // times a source entered poison quarantine
  quarantinedLines: 0, // lines parsed header-only while their source was quarantined
};

// Rolling 1s per-source-IP line counter; returns the source's current-window count.
function _noteSourceLines(ip: string, n: number): number {
  const now = Date.now();
  let e = _srcRecent.get(ip);
  if (!e) {
    if (_srcRecent.size >= FAIR_MAP_MAX) {
      // Sweep windows older than 1 s instead of clearing everything: a clear
      // reset every heavy source's EPS so the soft-shed tier stopped selecting them.
      for (const [k, v] of _srcRecent) if (now - v.windowStart >= 1000) _srcRecent.delete(k);
      if (_srcRecent.size >= FAIR_MAP_MAX) _srcRecent.clear();
    }
    e = { count: 0, windowStart: now };
    _srcRecent.set(ip, e);
  } else if (now - e.windowStart >= 1000) {
    e.count = 0;
    e.windowStart = now;
  }
  e.count += n;
  return e.count;
}

function _attributeShed(ip: string, n: number): void {
  syslogDropStats.queueOverflowDropped += n;
  if (_shedBySource.size >= 100 && !_shedBySource.has(ip)) ip = "_other";
  _shedBySource.set(ip, (_shedBySource.get(ip) ?? 0) + n);
}

// Wall-time strike accounting; returns true when the source just crossed into quarantine.
function _notePoisonBatch(ip: string): boolean {
  const now = Date.now();
  let s = _poisonStrikes.get(ip);
  if (!s || now - s.windowStart >= POISON_WINDOW_MS) {
    if (!s && _poisonStrikes.size >= FAIR_MAP_MAX) _poisonStrikes.clear();
    s = { count: 0, windowStart: now };
    _poisonStrikes.set(ip, s);
  }
  s.count++;
  if (s.count >= POISON_STRIKES && !_quarantined.has(ip)) {
    if (_quarantined.size >= FAIR_MAP_MAX) _quarantined.clear();
    _quarantined.set(ip, now + POISON_COOLDOWN_MS);
    _poisonStrikes.delete(ip);
    syslogFairnessStats.quarantines++;
    sysLog.warn(`[Syslog] POISON QUARANTINE: source ${ip} repeatedly exceeded ${POISON_MS_PER_LINE}ms/line parse budget — parsing header-only for ${Math.round(POISON_COOLDOWN_MS / 60000)}min (events still ingested; see parser health)`);
    return true;
  }
  return false;
}

function _isQuarantined(ip: string): boolean {
  const until = _quarantined.get(ip);
  if (until === undefined) return false;
  if (Date.now() >= until) {
    _quarantined.delete(ip);
    sysLog.info(`[Syslog] poison quarantine lifted for ${ip} — full parsing resumed`);
    return false;
  }
  return true;
}

export function getSyslogFairnessStats() {
  const topShed = [...(_shedBySource.entries())]
    .sort((a, b) => b[1] - a[1]).slice(0, 20)
    .map(([source, lines]) => ({ source, lines }));
  return {
    ...syslogFairnessStats,
    fairEps: SYSLOG_FAIR_EPS,
    quarantinedNow: [..._quarantined.keys()],
    topShedSources: topShed,
    // Per-source config enforcement (Log Sources rows matched by device IP/CIDR).
    sourceEnforcement: { ...sourceEnforcementStats, cache: getSourceConfigCacheStats() },
  };
}

// ── Per-source config enforcement (Log Sources → runtime) ───────────────────
// lookupSourceConfig resolves the device's Log Sources row by IP/CIDR; its
// parserConfig/rate-limit fields — previously informational — are enforced here:
// per-source EPS ceiling, per-source RFC3164 timezone (threaded to the worker),
// multi-line event joining, and parser-pin validation (a pinned source whose
// traffic stops matching its pin is counted + logged, feeding the drift story).
export const sourceEnforcementStats = {
  perSourceRateDropped: 0,   // lines over the source's own maxEventsPerSecond/burstLimit, with no journal to hold them
  perSourceRateDeferred: 0,  // …held in the journal instead, and processed when the retry runs
  pinMismatches: 0,          // parsed lines that violated the source's parserType pin
  multilineJoins: 0,         // continuation lines folded into a previous event
};
const _pinWarned = new Set<string>();

const _PIN_EXPECT: Record<string, RegExp> = {
  syslog_rfc3164: /^syslog3164/,
  syslog_rfc5424: /^syslog5424/,
  json: /^json/,
  cef: /^cef/,
  leef: /^leef/,
};

function _validateParserPin(cfg: import("./sourceConfigCache").ResolvedSourceConfig, entries: WorkerEntry[], sourceIp: string): void {
  const expect = _PIN_EXPECT[cfg.parserType];
  if (!expect) return; // auto / csv / regex / grok pins are not validated here
  let mismatches = 0;
  for (const e of entries) {
    if (e.parsedOk && e.parserUsed && !expect.test(e.parserUsed)) mismatches++;
  }
  if (mismatches > 0) {
    sourceEnforcementStats.pinMismatches += mismatches;
    if (!_pinWarned.has(cfg.id)) {
      _pinWarned.add(cfg.id);
      if (_pinWarned.size > 10_000) _pinWarned.clear();
      sysLog.warn(`[Syslog] parser-pin mismatch: source "${cfg.name}" (${sourceIp}) is pinned to ${cfg.parserType} but traffic is parsing as something else — check the device format or the pin`);
    }
  }
}

// Multi-line joining (per source, opt-in via Log Sources parserConfig.multiline).
// Default event-start heuristic: PRI, BSD timestamp, ISO timestamp, or JSON —
// anything else is a continuation of the previous event (stack traces, wrapped
// dumps). One pending event per source IP, force-completed at maxLines/maxBytes
// and flushed by timer so a trailing fragment is never lost.
const _ML_DEFAULT_START = /^(?:<\d{1,3}>|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:|\{)/;
const _mlStartCache = new Map<string, RegExp>();
// `tokens` are the journal tokens of the held lines: a held line is still only in
// memory, so its journal entry stays open until the event it belongs to is stored.
const _mlPending = new Map<string, { lines: string[]; bytes: number; timer: NodeJS.Timeout; tokens: number[] }>();
// Journal tokens of lines the joiner is holding for their event to end. They are
// in hand, like a batch being processed: the journal's stale retry must not take
// their segment. It did whenever a source's flushMs was longer than the retry
// interval — the held line was replayed, held again and stored once per replay
// (measured 2026-12-28 with flushMs 10 s and a 2 s retry: the last line of a
// 300-line stream stored three times).
const _mlHeldTok = new Set<number>();

// Exported for tests/syslog-multiline-redos.test.ts (ReDoS-guard regression).
export function _mlStartRe(cfg: import("./sourceConfigCache").ResolvedSourceConfig): RegExp {
  const pat = cfg.multiline?.startPattern;
  if (!pat) return _ML_DEFAULT_START;
  let re = _mlStartCache.get(pat);
  if (!re) {
    // Gate the source-supplied start pattern through the canonical ReDoS guard
    // before compiling — this regex runs against EVERY incoming syslog line on the
    // ingest hot path, so a catastrophic-backtracking pattern would stall the
    // receiver. It's the one regex-compile path that skipped isSafeRegex (every
    // sibling — parser engine, gate rules, ExQL, sigma import — gates it); an unsafe
    // (or uncompilable) pattern falls back to the safe built-in start heuristic.
    const src = pat.slice(0, 512);
    if (isSafeRegex(src)) {
      try { re = new RegExp(src); } catch { re = _ML_DEFAULT_START; }
    } else {
      re = _ML_DEFAULT_START;
    }
    if (_mlStartCache.size > 1000) _mlStartCache.clear();
    _mlStartCache.set(pat, re);
  }
  return re;
}

/** Journal bookkeeping for a join: which tokens each emitted event carries, and
 *  which are still held in memory at the end of the batch. */
interface MlTokens { in: number[]; perOut: number[][]; held: number[] }

function _joinMultiline(rawLines: string[], cfg: import("./sourceConfigCache").ResolvedSourceConfig, sourceIp: string, tok?: MlTokens): string[] {
  const ml = cfg.multiline!;
  const startRe = _mlStartRe(cfg);
  const maxLines = ml.maxLines ?? 50;
  const maxBytes = ml.maxBytes ?? 32_768;
  const out: string[] = [];
  let pending = _mlPending.get(sourceIp);
  if (pending) { clearTimeout(pending.timer); for (const t of pending.tokens) _mlHeldTok.delete(t); }
  let cur: string[] = pending?.lines ?? [];
  let curBytes = pending?.bytes ?? 0;
  let curTok: number[] = pending?.tokens ?? [];
  const complete = () => {
    if (cur.length > 0) {
      if (cur.length > 1) sourceEnforcementStats.multilineJoins += cur.length - 1;
      out.push(cur.join("\n"));
      tok?.perOut.push(curTok);
      cur = []; curBytes = 0; curTok = [];
    }
  };
  for (let li = 0; li < rawLines.length; li++) {
    const line = rawLines[li];
    const t = tok ? tok.in[li] : undefined;
    if (startRe.test(line)) {
      complete();
      cur = [line]; curBytes = line.length; curTok = t === undefined ? [] : [t];
    } else if (cur.length > 0) {
      cur.push(line); curBytes += line.length + 1;
      if (t !== undefined) curTok.push(t);
      if (cur.length >= maxLines || curBytes >= maxBytes) complete();
    } else {
      // Continuation with no open event (stream started mid-event) — emit as-is.
      out.push(line);
      tok?.perOut.push(t === undefined ? [] : [t]);
    }
  }
  // Hold the trailing (possibly incomplete) event; flush by timer so it is
  // never lost if the source goes quiet.
  if (cur.length > 0) {
    if (_mlPending.size > 10_000 && !_mlPending.has(sourceIp)) {
      // Bound the pending map — degrade to emitting immediately.
      out.push(cur.join("\n"));
      tok?.perOut.push(curTok);
    } else {
      const held = cur;
      const heldTok = curTok;
      const timer = setTimeout(() => {
        const p = _mlPending.get(sourceIp);
        if (p && p.lines === held) {
          _mlPending.delete(sourceIp);
          for (const t of p.tokens) _mlHeldTok.delete(t);   // processBatch below takes them in hand itself
          if (held.length > 1) sourceEnforcementStats.multilineJoins += held.length - 1;
          // The held lines' journal entries close only when this event is stored.
          processBatch([held.join("\n")], sourceIp, undefined, p.tokens).catch((err: any) => {
            sysLog.warn(`[Syslog] a multi-line event from ${sourceIp} (${held.length} lines) could not be processed: ${err?.message ?? err}`);
          });
        }
      }, ml.flushMs ?? 1_500);
      timer.unref();
      _mlPending.set(sourceIp, { lines: held, bytes: curBytes, timer, tokens: heldTok });
      for (const t of heldTok) if (t >= 0) _mlHeldTok.add(t);
      if (tok) tok.held = heldTok;
    }
  } else {
    _mlPending.delete(sourceIp);
  }
  return out;
}

/** Test hook: reset fairness/quarantine state (per-process module singleton). */
export function _resetFairnessForTest(): void {
  _srcRecent.clear(); _poisonStrikes.clear(); _quarantined.clear(); _shedBySource.clear();
  syslogFairnessStats.shedHeavy = 0; syslogFairnessStats.shedHard = 0;
  syslogFairnessStats.quarantines = 0; syslogFairnessStats.quarantinedLines = 0;
}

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
    await gateLog("startup-probe", "syslog-server", "info", "system", tenantId, { probe: true }).catch(() => {});
  }
}).catch(() => {});

setInterval(async () => {
  const tenantId = await getOrResolveTenantId().catch(() => null);
  if (tenantId && !getTenantRulesCached(tenantId)) {
    // Cache expired — re-warm before the next burst arrives.
    await gateLog("cache-keepalive", "syslog-server", "info", "system", tenantId, { probe: true }).catch(() => {});
  }
}, 4 * 60_000).unref(); // check every 4 min (TTL is 5 min)

// ── Batch processing after worker returns ────────────────────────────────────

// Diagnostic counters
// _dbgPending tracks in-flight processBatch calls so we can report accurate totals
// even when workers finish after the 5-second reporting window.
let _dbgReceived  = 0;
let _dbgWorkerOk  = 0;
// Entries handed TO the gate. Named _dbgGatePass and printed as "gatePass"
// until a field bundle made the cost obvious: it counts what ENTERED the gate,
// not what survived it, so a line reading `gatePass=380 enqueued=235` looks
// like 380 passed and 145 vanished somewhere unnamed. The gate had simply
// dropped them as noise/duplicates — the single most common reason an operator
// asks "why is the SIEM not retaining my logs". Report the drop explicitly.
let _dbgGateIn    = 0;
let _dbgGateDrop  = 0;
let _dbgEnqueued  = 0;
let _dbgPending   = 0;  // number of processBatch calls still running

// Datagrams the KERNEL discarded because this node could not drain the socket
// fast enough. Every other counter in this line describes events that reached
// the application; these never did, so the pipeline can look perfectly healthy
// while most of the traffic is already gone — the loss shape that made an
// undersized SO_RCVBUF (see the bind handler) invisible. /proc/net/snmp is the
// only place it is observable, so read it and put it next to the rest.
// Linux-only and best-effort: any failure disables the probe for good rather
// than logging an error every 10s on a platform that has no such file.
let _rcvbufErrBase: number | null = null;
let _rcvbufProbeOk = true;
function kernelUdpDrops(): number | null {
  if (!_rcvbufProbeOk) return null;
  try {
    const snmp = readFileSync("/proc/net/snmp", "utf8");
    // Two aligned lines: "Udp: <names...>" then "Udp: <values...>".
    const lines = snmp.split("\n").filter(l => l.startsWith("Udp:"));
    if (lines.length < 2) { _rcvbufProbeOk = false; return null; }
    const names = lines[0].trim().split(/\s+/);
    const vals  = lines[1].trim().split(/\s+/);
    const i = names.indexOf("RcvbufErrors");
    if (i < 0) { _rcvbufProbeOk = false; return null; }
    const total = Number(vals[i]);
    if (!Number.isFinite(total)) { _rcvbufProbeOk = false; return null; }
    // Host-wide and monotonic, so report the delta since the previous sample —
    // an absolute count carried in from before boot would be noise.
    if (_rcvbufErrBase === null) { _rcvbufErrBase = total; return 0; }
    const delta = Math.max(0, total - _rcvbufErrBase);
    _rcvbufErrBase = total;
    return delta;
  } catch {
    _rcvbufProbeOk = false;
    return null;
  }
}

setInterval(() => {
  const _kernelDrops = kernelUdpDrops();
  if (_dbgReceived > 0 || _dbgWorkerOk > 0) {
    const _gatePct = _dbgGateIn > 0
      ? ` (${((_dbgGateDrop / _dbgGateIn) * 100).toFixed(0)}% of gated)` : "";
    sysLog.info(
      `[Syslog diag] received=${_dbgReceived} workerOk=${_dbgWorkerOk}` +
      ` gateIn=${_dbgGateIn} gateDropped=${_dbgGateDrop}${_gatePct}` +
      // WHY the gate dropped, not only how many: "gateDropped=21" with no
      // reason is how 21 of 50 accepted lines went missing with nothing to
      // look at. Cumulative since this worker started, shown whenever the
      // window dropped anything.
      (_dbgGateDrop > 0 ? (() => { const g = getGateStats(); return ` gateDropReasons[noise=${g.droppedNoise} tenantRule=${g.droppedTenantRule} lowScore=${g.droppedLowScore} duplicate=${g.droppedDuplicate} rate=${g.droppedRateLimit} ai=${g.droppedAI}]`; })() : "") +
      ` enqueued=${_dbgEnqueued}` +
      ` pending=${_dbgPending}` +
      ` tenantFail=${syslogDropStats.tenantLookupFailed}` +
      ` untrustedDropped=${syslogDropStats.untrustedSourceDropped}` +
      ` bwDropped=${syslogDropStats.batchWriterDropped}` +
      // Read this as a SIGNAL, not an exact count, for two reasons the operator
      // should know about:
      //  - /proc/net/snmp RcvbufErrors is HOST-WIDE. The kernel does not
      //    attribute it per socket, so it means "UDP overflow somewhere on this
      //    host", not necessarily on the syslog port.
      //  - Every ingest worker samples it against its OWN baseline, so the
      //    windows overlap and these numbers must NOT be summed across workers.
      // Both caveats are worth living with: an approximate number is the only
      // warning an operator gets that syslog is being discarded before ingest,
      // and the alternative (what shipped before) was no number at all. Measured
      // on this box: 620,100 RcvbufErrors against 208,401 datagrams delivered —
      // three quarters of the traffic lost, with every in-app counter reading
      // clean.
      (_kernelDrops !== null ? ` kernelUdpDropped~${_kernelDrops}` : ""),
    );
    if (_kernelDrops !== null && _kernelDrops > 0) {
      sysLog.warn(
        `[Syslog] the kernel discarded ~${_kernelDrops} UDP datagram(s) since this worker last checked — ` +
        `these never reached ExSIEM and are counted in no ingest stat. If this is syslog traffic it is ` +
        `LOST. Raise net.core.rmem_max (see the CLAMPED warning at startup) and/or add ingest workers.`,
      );
    }
    // Only reset counters when no processBatch calls are still in flight.
    // If workers are still running, keep accumulating so we get accurate totals.
    if (_dbgPending === 0) {
      _dbgReceived = _dbgWorkerOk = _dbgGateIn = _dbgGateDrop = _dbgEnqueued = 0;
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
async function runWorkers(rawLines: string[], sourceIp: string, forceFastLane = false, srcTzOffsetMin?: number): Promise<WorkerEntry[]> {
  const fastLane = FAST_LANE || forceFastLane;
  if (rawLines.length <= 200 || WORKER_COUNT <= 1) {
    return pool.run({ lines: rawLines, sourceIp, fastLane, srcTzOffsetMin }) as Promise<WorkerEntry[]>;
  }
  const chunkSize = Math.ceil(rawLines.length / WORKER_COUNT);
  const chunks: string[][] = [];
  for (let i = 0; i < rawLines.length; i += chunkSize) {
    chunks.push(rawLines.slice(i, i + chunkSize));
  }
  const results = await Promise.all(
    chunks.map(c => pool.run({ lines: c, sourceIp, fastLane, srcTzOffsetMin }) as Promise<WorkerEntry[]>),
  );
  // Each worker numbered the lines of its own chunk; number them in the batch.
  results.forEach((r, c) => { if (c > 0) for (const e of r) if (e.line !== undefined) e.line += c * chunkSize; });
  return ([] as WorkerEntry[]).concat(...results);
}

/**
 * Gate one batch of worker-parsed syslog entries for `tenantId` and return the
 * rows to write — the sync fast gate when the tenant's rules are cached, the
 * async gate otherwise, and tenant-scoped custom parsers either way (ING-17).
 * Exported for the gate test; processBatch is its only production caller.
 */
export async function gateSyslogEntries(
  entries: WorkerEntry[], tenantId: string,
  /** Filled in step with the returned rows: the entry each row came from, and
   *  the dedup window its store verdict opened (to close if it is not kept). */
  out?: { entry: number[]; reservation: Array<DedupReservation | undefined> },
): Promise<any[]> {
  // Tenant-scoped custom parsers (audit 110 ING-17). The workers parse with no
  // tenant and no custom-parser hook (it is installed on the main thread
  // only), so a line a tenant's custom parser owns over HTTP was stored over
  // syslog as whatever built-in parser matched — kv-generic, typically — with
  // the custom parser's fields, category and ownership gone. The batch's tenant
  // is known here, so ask the custom step for each non-noise line on this
  // thread; a claimed line is gated with that parse (gateLog preParsed — the
  // tenant's parsers run once), exactly as the HTTP paths gate it. When no
  // custom parser exists the step is a hook call that walks two empty lists.
  const customClaims = new Map<number, NonNullable<ReturnType<typeof customParseForTenant>>>();
  for (let i = 0; i < entries.length; i++) {
    if (entries[i].isNoise) continue;
    const p = customParseForTenant(entries[i].raw, tenantId);
    if (p) customClaims.set(i, p);
  }
  const claimedRow = (e: WorkerEntry, gate: Awaited<ReturnType<typeof gateLog>>) => ({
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
    _liveScore:      e.score,
    rawPayload: { raw: e.raw, facility: e.facility, severity: e.severity, appName: e.appName,
                  hostname: gate.parsedFields.hostname, parserUsed: gate.parserUsed, gateReason: gate.reason,
                  ...(gate.parsedFields.source && gate.parsedFields.source !== e.hostname ? { parsedSource: gate.parsedFields.source } : {}) },
    // The tenant-context parse's document, not the worker's (which came from
    // the built-in parser the custom one displaces).
    normalizedPayload: gate.normalizedPayload ?? e.normalizedPayload,
  } as any);

  // Try sync fast gate (no awaits — pure in-process)
  const cachedRules = getTenantRulesCached(tenantId);
  if (cachedRules !== null) {
    const batch: any[] = [];
    const claimed: Array<{ e: WorkerEntry; p: NonNullable<ReturnType<typeof customParseForTenant>>; i: number }> = [];
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      const claim = customClaims.get(i);
      if (claim) { claimed.push({ e, p: claim, i }); continue; }
      _dbgGateIn++;
      const gate = gateLogSync(
        { raw: e.raw, source: e.hostname, isNoise: e.isNoise, parsedOk: e.parsedOk,
          parsedMessage: e.parsedMessage, parsedFields: e.parsedFields, parserUsed: e.parserUsed,
          effectiveLevel: e.effectiveLevel, effectiveCategory: e.effectiveCategory, score: e.score },
        tenantId, cachedRules,
      );
      if (gate.action === 'drop') { _dbgGateDrop++; continue; }
      out?.entry.push(i); out?.reservation.push(gate.dedupReservation);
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
        // Never persisted (see BatchLogEntry._liveScore) — carried so the live
        // tail can filter on the same security score the gate just used.
        _liveScore:      e.score,
        rawPayload: { raw: e.raw, facility: e.facility, severity: e.severity, appName: e.appName,
                      hostname: gate.parsedFields.hostname, parserUsed: gate.parserUsed, gateReason: gate.reason,
                  ...(gate.parsedFields.source && gate.parsedFields.source !== e.hostname ? { parsedSource: gate.parsedFields.source } : {}) },
        normalizedPayload: e.normalizedPayload,
      });
    }
    if (claimed.length > 0) {
      _dbgGateIn += claimed.length;
      const gatedClaims = await Promise.all(claimed.map(({ e, p, i }) =>
        gateLog(e.raw, e.hostname, e.level as any, e.category, tenantId, { preParsed: p }).then((gate) => ({ e, gate, i }))));
      for (const { e, gate, i } of gatedClaims) {
        if (gate.action === 'drop') { _dbgGateDrop++; continue; }
        out?.entry.push(i); out?.reservation.push(gate.dedupReservation);
        batch.push(claimedRow(e, gate));
      }
    }
    return batch;
  }

  // Cold path: tenant rules not cached yet — fall back to async gateLog per entry.
  // Pass tenantId so gateLog populates the rule cache; next batch uses sync fast path.
  const gatePromises = entries.map((e, i) => {
    const claim = customClaims.get(i);
    return gateLog(e.raw, e.hostname, e.level as any, e.category, tenantId, claim ? { preParsed: claim } : undefined)
      .then(gate => ({ e, gate, claimed: !!claim, i }));
  });
  const gated = await Promise.all(gatePromises);
  const kept = gated.filter(({ gate }) => gate.action !== 'drop');
  for (const { gate, i } of kept) { out?.entry.push(i); out?.reservation.push(gate.dedupReservation); }
  const batch = kept
    .map(({ e, gate, claimed }) => claimed ? claimedRow(e, gate) : ({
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
      _liveScore:      e.score,
      rawPayload: { raw: e.raw, facility: e.facility, severity: e.severity, appName: e.appName,
                    hostname: gate.parsedFields.hostname, parserUsed: gate.parserUsed, gateReason: gate.reason,
                  ...(gate.parsedFields.source && gate.parsedFields.source !== e.hostname ? { parsedSource: gate.parsedFields.source } : {}) },
      normalizedPayload: e.normalizedPayload ?? gate.normalizedPayload,
    } as any));

  return batch;
}

/**
 * One batch of accepted lines, and what becomes of its journal entries.
 *
 * The lines were journaled when they were accepted (rawJournal). They are
 * marked done when the batch ran to its end — stored, or deliberately not kept
 * (an untrusted sender, a configured rate cap, a gate rule). They are NOT
 * marked done when the batch could not be processed THIS time: shed under
 * load, the tenant lookup failing, the parser pool erroring, anything thrown.
 * Those used to be counted and discarded. Now they stay in the journal and
 * come back for another try (replayRawJournal), and survive a restart.
 */
/** What a batch tells its caller about the journal:
 *   retry  — nothing was settled; every token stays open and the lines come back.
 *   keep   — tokens of lines this batch deliberately did not store yet (a rate
 *            cap's tail, a multi-line event still being assembled).
 *   extra  — tokens from an EARLIER batch whose lines this batch finally stored
 *            (the head of a multi-line event that was being held). */
interface BatchCtl { retry: boolean; keep: number[]; extra: number[]; tokens?: number[]; assembled: boolean }

/** Journal tokens of lines a batch is processing right now. The journal's retry leaves their segments alone. */
const _busyTok = new Set<number>();
/** Batches that have started and not finished. The stop waits for them before it takes the parser pool away. */
const _inFlight = new Set<Promise<void>>();
function processBatch(rawLinesIn: string[], sourceIp: string, tokens?: number[], heldTokens?: number[]): Promise<void> {
  const p = processBatchTracked(rawLinesIn, sourceIp, tokens, heldTokens);
  _inFlight.add(p);
  const forget = () => { _inFlight.delete(p); };
  p.then(forget, forget);
  return p;
}
async function processBatchTracked(rawLinesIn: string[], sourceIp: string, tokens?: number[], heldTokens?: number[]): Promise<void> {
  // `heldTokens` given (even empty) means the lines ARE one multi-line event the
  // joiner already assembled and its timer released.
  const ctl: BatchCtl = { retry: false, keep: [], extra: heldTokens ? [...heldTokens] : [], tokens, assembled: heldTokens !== undefined };
  const journaled = tokens !== undefined || (heldTokens !== undefined && heldTokens.length > 0);
  const inHand: number[] = [];
  for (const t of tokens ?? []) if (t >= 0) { _busyTok.add(t); inHand.push(t); }
  for (const t of ctl.extra) if (t >= 0) { _busyTok.add(t); inHand.push(t); }
  try {
    await processBatchInner(rawLinesIn, sourceIp, ctl, journaled);
  } catch (err) {
    ctl.retry = true;
    throw err;
  } finally {
    for (const t of inHand) _busyTok.delete(t);
    const all = (tokens?.length ?? 0) + ctl.extra.length;
    if (all > 0 && !ctl.retry) {
      // Settled: everything this batch carried, minus what it is still holding.
      const keep = ctl.keep.length ? new Set(ctl.keep) : null;
      const settled: number[] = [];
      for (const t of tokens ?? []) if (!keep || !keep.has(t)) settled.push(t);
      for (const t of ctl.extra) if (!keep || !keep.has(t)) settled.push(t);
      if (settled.length) rawJournal()?.doneMany(settled);
      syslogDropStats.deferredForRetry += all - settled.length;
    } else if (all > 0) {
      syslogDropStats.deferredForRetry += all;
    }
  }
}

async function processBatchInner(rawLinesIn: string[], sourceIp: string, ctl: BatchCtl, journaled: boolean): Promise<void> {
  let rawLines = rawLinesIn;
  // The journal tokens behind each line of `rawLines`, kept in step with every
  // slice and join below so "these lines are not stored yet" names exact tokens.
  let lineTok: number[][] | null = ctl.tokens ? ctl.tokens.map((t) => [t]) : null;
  const holdTail = (n: number): boolean => {
    if (!lineTok) {
      // A multi-line event flushed by its timer carries only the tokens of the
      // lines it was assembled from. Held back by a cap, the whole event waits:
      // its entries stay open and the lines come back on the retry.
      if (ctl.extra.length > 0) { ctl.retry = true; return true; }
      return false;
    }
    for (const ts of lineTok.slice(lineTok.length - n)) ctl.keep.push(...ts);
    lineTok = lineTok.slice(0, lineTok.length - n);
    return true;
  };
  // Hand the rows to the writer one by one and keep open ONLY the journal
  // entries of the lines it refused (lane full and nothing could be spooled).
  // This used to set ctl.retry on any refusal, so every token of the batch
  // stayed open and the WHOLE batch came back: the rows that had landed were
  // written again under new random ids, and a refused row whose gate had
  // opened a dedup window was then discarded on the retry as a "duplicate" of
  // itself. The refused rows' windows are closed here, as the HTTP receivers
  // close theirs (ING-01). `lineOf[k]` is the index in `rawLines` of row k.
  const writeRows = (rows: any[], lineOf: Array<number | undefined>, resv?: Array<DedupReservation | undefined>): void => {
    const refused = new Set<number>();
    let unplaced = 0;
    for (let k = 0; k < rows.length; k++) {
      if (batchLogWriter.enqueue(rows[k])) continue;
      releaseDedupReservation(resv?.[k]);
      const li = lineOf[k];
      if (li === undefined || !lineTok || !lineTok[li]) unplaced++; else refused.add(li);
    }
    const dropped = refused.size + unplaced;
    syslogDropStats.batchWriterDropped += dropped;
    if (dropped === 0) return;
    if (unplaced > 0) { ctl.retry = true; return; }      // cannot name the lines: the whole batch comes back
    for (const li of refused) ctl.keep.push(...lineTok![li]);
  };
  // Two-tier weighted backpressure (see the fairness block above). Track this
  // source's recent rate FIRST so the shed decision sees its own contribution.
  const srcEps = _noteSourceLines(sourceIp, rawLines.length);
  if (SYSLOG_QUEUE_SHED_AT > 0) {
    const depth = (pool as any).queueSize as number;
    if (depth >= SYSLOG_QUEUE_SHED_HARD) {
      // Hard threshold: OOM protection — shed regardless of source (old behavior).
      _attributeShed(sourceIp, rawLines.length);
      if (!journaled) ledgerRefuse(sourceIp, "shed", rawLines.length);   // journaled, it is held and tried again
      syslogFairnessStats.shedHard++;
      ctl.retry = true;
      return;
    }
    if (depth >= SYSLOG_QUEUE_SHED_AT && srcEps > SYSLOG_FAIR_EPS) {
      // Soft threshold: only HEAVY sources shed — a healthy low-volume source's
      // batch rides through the pressure the heavy source created.
      _attributeShed(sourceIp, rawLines.length);
      if (!journaled) ledgerRefuse(sourceIp, "shed", rawLines.length);
      syslogFairnessStats.shedHeavy++;
      ctl.retry = true;
      return;
    }
  }

  // Per-source config enforcement (Log Sources row matched by device IP/CIDR):
  // the source's OWN maxEventsPerSecond/burstLimit ceiling, then opt-in
  // multi-line joining. Fail-open: no config row = no per-source overrides.
  const srcCfg = lookupSourceConfig(sourceIp);
  if (srcCfg) {
    const limit = Math.max(srcCfg.maxEventsPerSecond ?? 0, srcCfg.burstLimit ?? 0);
    if (limit > 0 && srcEps > limit) {
      const overage = Math.min(rawLines.length, srcEps - limit);
      if (overage > 0) {
        // Over the source's own ceiling (5,000 lines in a second by default).
        // Journaled lines are HELD, not dropped: they stay in the journal and
        // come back when the retry runs, so the cap smooths a burst instead of
        // deleting its tail. Without the journal they are dropped, as before.
        if (journaled && holdTail(overage)) sourceEnforcementStats.perSourceRateDeferred += overage;
        else { sourceEnforcementStats.perSourceRateDropped += overage; ledgerRefuse(sourceIp, "source_rate", overage, srcCfg.tenantId); }
        rawLines = rawLines.slice(0, rawLines.length - overage);
        if (rawLines.length === 0) return;
      }
    }
    // An event the joiner's timer released is complete: it must not go back into
    // the joiner. It did — the event began with a start line, so it was held
    // again, timed out again, and came back here, for as long as the source stayed
    // quiet. The last event before a pause was never stored until the source spoke
    // again, and was lost if the process stopped first.
    if (srcCfg.multiline?.enabled && !ctl.assembled) {
      if (lineTok) {
        const tok: MlTokens = { in: lineTok.map((ts) => ts[0]), perOut: [], held: [] };
        const mine = new Set(tok.in);
        rawLines = _joinMultiline(rawLines, srcCfg, sourceIp, tok);
        lineTok = tok.perOut;
        // Still in memory: the trailing event being assembled. Its entries stay open.
        ctl.keep.push(...tok.held);
        // Stored by THIS batch although accepted by an earlier one.
        for (const ts of tok.perOut) for (const t of ts) if (!mine.has(t)) ctl.extra.push(t);
      } else {
        rawLines = _joinMultiline(rawLines, srcCfg, sourceIp);
      }
      if (rawLines.length === 0) return; // whole batch held as a pending event
    }
  }
  // Optional strict source authentication: in a multi-tenant deployment a syslog
  // batch from an IP with NO matching Log Sources row is unauthenticated and
  // otherwise fails open into the default tenant (forged-telemetry injection).
  // When SYSLOG_REQUIRE_SOURCE_MATCH is set, drop such traffic instead. Default
  // off = current behavior (ungated ingestion into the default tenant).
  if (!srcCfg && process.env.SYSLOG_REQUIRE_SOURCE_MATCH === "1") {
    syslogDropStats.tenantLookupFailed += rawLines.length;
    ledgerRefuse(sourceIp, "no_source_match", rawLines.length);
    return;
  }
  // EX84-003. Short of full strict mode, an unmatched sender is accepted only
  // from a trusted network — private/reserved space by default, plus anything
  // in SYSLOG_TRUSTED_NETWORKS. Everything else is refused, counted and logged;
  // see syslogSourceTrust.ts for why this is the default rather than either
  // extreme. A sender WITH a Log Sources row is authenticated by that row and
  // never reaches this check.
  if (!srcCfg && !syslogSenderTrusted(sourceIp)) {
    syslogDropStats.untrustedSourceDropped += rawLines.length;
    ledgerRefuse(sourceIp, "untrusted_sender", rawLines.length);
    noteUntrustedSyslogSender(sourceIp, rawLines.length);
    return;
  }
  _dbgPending++;
  _dbgReceived += rawLines.length;
  try {
  // Attribute the batch to the MATCHED source's tenant (Log Sources row →
  // tenantId); fall back to the default tenant only when no source row matched.
  // Previously every syslog event was written to the DEFAULT tenant regardless of
  // its resolved source — a tenant-isolation break: a genuine tenant-B syslog
  // device's events landed in the default tenant (and superadmin/default
  // dashboards), never tenant B.
  const tenantId = srcCfg?.tenantId || await getOrResolveTenantId();
  if (!tenantId) {
    syslogDropStats.tenantLookupFailed += rawLines.length;
    ctl.retry = true;       // a lookup that failed now may succeed in a minute
    return;
  }

  // First event from a device no Log Sources row covers: register it, the way
  // an analyst expects a SIEM to behave. Fire-and-forget — one DB attempt per
  // (tenant, ip) per process, never blocking the batch. A device a configured
  // row already matches (srcCfg) is represented and is skipped; in strict mode
  // (SYSLOG_REQUIRE_SOURCE_MATCH=1) unmatched traffic was dropped above, so
  // explicit-config deployments never auto-register anything.
  if (!srcCfg) autoDiscoverSyslogSource(tenantId, sourceIp);

  // Per-tenant EPS gate — fairness across tenants. A misconfigured log source
  // for one tenant shouldn't be able to starve the whole pipeline.
  const _admittedCount = admitTenantBatch(tenantId, rawLines.length);
  if (_admittedCount < rawLines.length) {
    // Over the tenant's events-per-second cap. Journaled lines are HELD, like a
    // source's own cap above: the rate is still enforced, the tail is stored when
    // the retry runs. Without the journal the tail is dropped, as before.
    const over = rawLines.length - _admittedCount;
    if (journaled && holdTail(over)) syslogDropStats.tenantRateDeferred += over;
    else { syslogDropStats.batchWriterDropped += over; ledgerRefuse(sourceIp, "tenant_rate", over, tenantId); }
    rawLines = rawLines.slice(0, _admittedCount);
    if (rawLines.length === 0) return;
  }

  // Fast lane: skip all gating, write directly at maximum throughput
  if (FAST_LANE) {
    // Still need to parse syslog headers — do it in worker. Even in fast lane,
    // honor the non-spoofable global slow-parse degrade and feed its counter, so a
    // spoofed-IP flood can't pin the workers here either.
    let entries: WorkerEntry[];
    try {
      const _tf0 = Date.now();
      entries = await runWorkers(rawLines, sourceIp, _isGlobalDegraded(), srcCfg?.tzOffsetMinutes);
      const _tfDur = Date.now() - _tf0;
      if (rawLines.length > 0 && _tfDur > POISON_MIN_BATCH_MS && _tfDur / rawLines.length > POISON_MS_PER_LINE) {
        _noteGlobalPoisonBatch();
      }
    } catch {
      syslogDropStats.tenantLookupFailed += rawLines.length;
      ctl.retry = true;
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
      normalizedPayload: e.normalizedPayload,
    } as any));

    stampSender(batch, sourceIp, srcCfg?.id);
    _dbgEnqueued += batch.length;
    writeRows(batch, entries.map((e) => e.line));
    return;
  }

  // Normal path: offload heavy work to Piscina workers, then sync gate on main thread.
  // runWorkers() splits large batches across all threads in parallel.
  // Poison quarantine: a source that repeatedly blows the per-line wall-time
  // budget gets header-only parsing for a cooldown (events still ingested).
  // header-only when THIS source is quarantined OR the global (non-spoofable)
  // slow-parse degrade is active (rotating-IP flood).
  const _quar = _isQuarantined(sourceIp) || _isGlobalDegraded();
  let entries: WorkerEntry[];
  try {
    const _t0 = Date.now();
    entries = await runWorkers(rawLines, sourceIp, _quar, srcCfg?.tzOffsetMinutes);
    const _dur = Date.now() - _t0;
    if (_quar) {
      syslogFairnessStats.quarantinedLines += rawLines.length;
    } else if (rawLines.length > 0 && _dur > POISON_MIN_BATCH_MS && _dur / rawLines.length > POISON_MS_PER_LINE) {
      // Feed BOTH the per-source strike counter and the non-spoofable global one,
      // so a spoofed-IP flood (which never trips the per-source quarantine) still
      // trips the global degrade.
      _notePoisonBatch(sourceIp);
      _noteGlobalPoisonBatch();
    }
    // Parser-pin validation: a source pinned to a format whose traffic parses
    // as something else is counted + warned (the drift alerts do the rest).
    if (srcCfg) _validateParserPin(srcCfg, entries, sourceIp);
    _dbgWorkerOk += entries.length;
  } catch (err) {
    sysLog.error(`[Syslog] Worker error: ${(err as any)?.message}`);
    syslogDropStats.tenantLookupFailed += rawLines.length;
    ctl.retry = true;
    return;
  }

  const gated: { entry: number[]; reservation: Array<DedupReservation | undefined> } = { entry: [], reservation: [] };
  const batch = await gateSyslogEntries(entries, tenantId, gated);
  if (batch.length > 0) {
    stampSender(batch, sourceIp, srcCfg?.id);
    _dbgEnqueued += batch.length;
    // The writer could neither queue nor spool some of it (no disk): those
    // lines stay journaled; the rest of the batch is finished.
    writeRows(batch, gated.entry.map((i) => entries[i]?.line), gated.reservation);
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
/**
 * Mark which device delivered these rows: the socket peer address and the Log
 * Sources row that matched it. Internal fields the writer reads and never
 * stores (BatchLogEntry._syslogSender / _logSourceId) — it credits that one
 * source's counters, so a device's row shows what that device sent. The
 * address is the socket peer, never the hostname inside the message, which
 * the sender writes and can forge.
 */
export function stampSender(rows: any[], sourceIp: string, sourceId: string | undefined): void {
  for (const r of rows) {
    r._syslogSender = sourceIp;
    if (sourceId) r._logSourceId = sourceId;
  }
}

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
const _accTok  = new Map<string, number[]>();     // journal tokens, in step with _accBuf
let   _accTimer: ReturnType<typeof setTimeout> | null = null;

// ── Write-ahead journal for accepted lines (ingestJournal.ts) ────────────────
// A line is in memory from the moment it is accepted until the writer has it:
// in this buffer, in the parser pool, in the gate. A killed process lost all of
// that, and syslog has no retry — the sender believes the line delivered. Each
// accepted line is journaled here first.
interface JournaledLine { ip: string; l: string }
const RAW_JOURNAL_ENABLED =
  (process.env.INGEST_SPOOL_ENABLED === "true" || (process.env.INGEST_SPOOL_ENABLED === undefined && process.env.NODE_ENV === "production"))
  // The fast lane is a throughput mode and runs without the journal unless it is
  // asked for by name (INGEST_JOURNAL=on).
  && (process.env.INGEST_JOURNAL === "on" || (process.env.INGEST_JOURNAL !== "off" && !FAST_LANE));
let _rawJournal: IngestJournal<JournaledLine> | null | undefined;
function rawJournal(): IngestJournal<JournaledLine> | null {
  if (_rawJournal !== undefined) return _rawJournal;
  _rawJournal = null;
  if (!RAW_JOURNAL_ENABLED) return null;
  const base = process.env.INGEST_SPOOL_DIR || path.join(process.cwd(), ".ingest-spool");
  const ownership = createSpoolOwnership({
    root: path.join(base, "syslog-journal"), owner: spoolOwnerFromEnv(), workerId: parseInt(process.env.WORKER_INDEX ?? "0", 10) || 0, ttlMs: spoolLeaseTtlMs(),
    log: { info: (m) => sysLog.info(m), warn: (m) => sysLog.warn(m) },
  });
  const journal = createIngestJournal<JournaledLine>({
    dir: ownership.dir, fsync: process.env.INGEST_SPOOL_FSYNC === "always" ? "always" : "os",   // the journal fsyncs each segment as it rolls in either mode
    // Lines are done within milliseconds of being accepted; a short segment
    // keeps what a kill replays twice down to the last quarter second.
    segmentMaxAgeMs: 250,
    maxDiskMb: parseInt(process.env.INGEST_JOURNAL_MAX_DISK_MB ?? "2048", 10),
  });
  _rawJournal = journal;
  // A journal whose instance is gone (shared volume) is replayed here.
  ownership.start({ hasRoomFor: () => true, adoptSegment: (file) => replayRawJournalFile(file) });
  const left = journal.takeLeftovers();
  if (left.length) sysLog.warn(`[Syslog] ${left.length} journal segment(s) were left by the previous process — replaying the lines it had accepted and not stored (it was killed, or they arrived while it was stopping)`);
  for (const f of left) replayRawJournalFile(f);
  const t = setInterval(() => {
    // Lines whose batch could not be processed (shed, a failed lookup, a
    // parser-pool error) come back here, with a delay that grows while they
    // keep failing.
    // Not while lines are being held for the pipeline (below): they are in
    // memory AND open in the journal by design, and replaying their segment
    // would store each of them twice.
    // Nor a segment with a line that a batch still has in hand (_busyTok): a
    // slow batch is not a failed one. With the retry at 2 s, a 5,000-line batch
    // that took longer was replayed while it ran and stored twice.
    // Nor while stopping: the pool that would process them is being taken down.
    if (!_stopping) if (!_held && _heldQueue.length === 0) for (const f of journal.takeStale(RAW_JOURNAL_RETRY_MS, (t) => _busyTok.has(t) || _mlHeldTok.has(t))) replayRawJournalFile(f);
    const st = journal.stats();
    if (st.lastError && st.lastError !== _rawJournalLastError) sysLog.warn(`[Syslog] line journal: ${st.lastError} (${st.unjournaled} line(s) not journaled so far; they are still processed)`);
    _rawJournalLastError = st.lastError;
  }, Math.min(15_000, RAW_JOURNAL_RETRY_MS));
  t.unref?.();
  return journal;
}
const RAW_JOURNAL_RETRY_MS = Math.max(1_000, parseInt(process.env.SYSLOG_JOURNAL_RETRY_MS ?? "60000", 10));
let _rawJournalLastError: string | null = null;

/**
 * Feed a journal file's lines back through the normal path (which journals them
 * afresh), then delete it — and only then. A file that cannot be read stays; so
 * does one whose lines did not all reach the current journal on disk, because it
 * is still the only durable copy of them (EXSIEM-SYSLOG-122-02). Kept, it is
 * replayed by the next start: a line may then be stored twice, never dropped.
 */
function replayRawJournalFile(file: string): boolean {
  try {
    const read = readJournalSegmentChecked<JournaledLine>(file);
    if (!read.ok) {
      sysLog.warn(`[Syslog] could not read journal file ${file}: ${read.error} — it stays on disk and is replayed by the next start`);
      return false;
    }
    const byIp = new Map<string, string[]>();
    for (const it of read.items) {
      if (!it || typeof it.l !== "string" || typeof it.ip !== "string") continue;
      const a = byIp.get(it.ip); if (a) a.push(it.l); else byIp.set(it.ip, [it.l]);
    }
    const journal = rawJournal();
    const notJournaledBefore = journal?.stats().unjournaled ?? 0;
    let n = 0;
    for (const [ip, lines] of byIp) { n += lines.length; if (_held) addToAccBuf(lines, ip); else feedReplayed(lines, ip); }
    // The lines are in the current journal segment now; only then does the old file go.
    const landed = journal ? journal.flush() && journal.stats().unjournaled === notJournaledBefore : true;
    syslogDropStats.journalReplayed += n;
    if (!landed) {
      sysLog.warn(`[Syslog] journal file ${file} was replayed, but its ${n} line(s) did not all reach the current journal (${journal?.stats().lastError ?? "not journaled"}) — it stays on disk as their durable copy`);
      return true;
    }
    fs.unlinkSync(file);
    return true;
  } catch (e: any) {
    sysLog.warn(`[Syslog] could not replay journal file ${file}: ${e?.code ?? e?.message} — it stays on disk`);
    return false;
  }
}

/** The line journal's state, for health and tests. */
export function getSyslogJournalStats() { return _rawJournal ? _rawJournal.stats() : null; }

/**
 * Lines per source per HOLD_FEED_MS when deferred lines are fed back: half the
 * source's own ceiling, so the backlog and whatever the source is still
 * sending fit under it together. A source with no ceiling was deferred by the
 * shared queue's depth, not by a rate of its own.
 */
export function replayFeedLines(limit: number): number {
  return limit > 0 ? Math.max(HOLD_FEED_LINES, Math.floor(limit / 4)) : HOLD_FEED_LINES * 4;
}

/**
 * Feed lines that were deferred — over their source's ceiling, or shed — back
 * through the pipeline AT A PACE, not all at once.
 *
 * They used to be handed back in one piece. A source that had sent 8,000 lines
 * a second for thirty seconds against the default 5,000 ceiling left 97,000
 * lines deferred; the retry offered all 97,000 in one second, 5,000 passed and
 * 92,000 were deferred again, and each failed round doubled the wait up to ten
 * minutes. Measured: 5,000 lines stored per round, the rounds 1, 2, 4… minutes
 * apart — a thirty-second burst was still arriving hours later, and a source
 * that stayed busy never caught up.
 *
 * Journaled afresh first (the caller deletes the old file once that is on
 * disk), then queued on the same feed the start-up hold uses. The retry timer
 * does not take segments while that queue has lines in it, so nothing here is
 * replayed a second time while it waits its turn.
 */
function feedReplayed(lines: string[], sourceIp: string): void {
  const journal = rawJournal();
  const tokens = journal ? journal.append(lines.map((l) => ({ ip: sourceIp, l }))) : undefined;
  const cfg = lookupSourceConfig(sourceIp);
  const feed = replayFeedLines(cfg ? Math.max(cfg.maxEventsPerSecond ?? 0, cfg.burstLimit ?? 0) : 0);
  const q = _heldQueue.find((x) => x.ip === sourceIp && x.feed !== undefined && !!x.tokens === !!tokens);
  if (q) {
    for (const l of lines) q.lines.push(l);
    if (tokens && q.tokens) for (const k of tokens) q.tokens.push(k);
    q.feed = feed;
  } else {
    _heldQueue.push({ ip: sourceIp, lines, tokens: tokens ?? undefined, feed });
  }
  if (!_heldFeedTimer) { _heldFeedTimer = setTimeout(() => { void feedHeld(); }, HOLD_FEED_MS); _heldFeedTimer.unref?.(); }
}

function addToAccBuf(lines: string[], sourceIp: string): void {
  const journal = rawJournal();
  const tokens = journal ? journal.append(lines.map((l) => ({ ip: sourceIp, l }))) : null;
  const existing = _accBuf.get(sourceIp);
  if (existing) { for (const l of lines) existing.push(l); }
  else           { _accBuf.set(sourceIp, lines); }  // no slice — caller doesn't reuse the array
  if (tokens) {
    const t = _accTok.get(sourceIp);
    if (t) { for (const k of tokens) t.push(k); } else _accTok.set(sourceIp, tokens);
  }
  if (_held) {
    // Accepted and journaled; not processed yet. See "Accepting before the
    // pipeline is ready" below.
    _holdStats.held += lines.length;
    if (_holdStats.held >= HOLD_MAX_LINES) releaseSyslogHold(`${HOLD_MAX_LINES} lines are waiting`);
    return;
  }
  if (!_accTimer) _accTimer = setTimeout(drainAccBuf, DRAIN_MS);
}

// ── Accepting before the pipeline is ready ───────────────────────────────────
// The listeners used to stay CLOSED at start until every tenant's rule library
// was seeded and loaded (index.ts, F-001) — so that no event is stored without
// having been correlated. Measured on this tree: the API answered 7 s after
// start and the syslog port 70 s after, and every restart did it again. A UDP
// sender has no retry, so each restart and each upgrade discarded a minute of
// logs while the updater reported the service healthy.
//
// Both properties are kept now. The listeners open at once in a HELD state:
// lines are accepted, journaled and kept, and nothing is processed. When the
// rules are loaded the hold is released and the kept lines go through the
// pipeline they were waiting for. The hold ends early when HOLD_MAX_LINES are
// waiting — processing against a part-loaded library is better than not having
// the log — and stop() releases it, so a shutdown stores or journals them.
//
// Released lines are fed at HOLD_FEED_LINES per source per HOLD_FEED_MS, well
// under a source's own rate ceiling, so being kept does not make them look
// like a burst.
const HOLD_MAX_LINES = 250_000;
const HOLD_FEED_LINES = 500;
const HOLD_FEED_MS = 500;
let _held = false;
let _heldQueue: { ip: string; lines: string[]; tokens?: number[]; /** lines per feed tick; set for replayed lines */ feed?: number }[] = [];
let _heldFeedTimer: ReturnType<typeof setTimeout> | null = null;
const _holdStats = { held: 0, released: 0, heldSince: 0, releasedAt: 0, reason: "" };

/** What the start-up hold is doing, for health and tests. */
export function getSyslogHoldStats() {
  return { holding: _held, held: _holdStats.held, released: _holdStats.released, waiting: _heldQueue.reduce((n, q) => n + q.lines.length, 0),
    heldForMs: _holdStats.heldSince ? (_holdStats.releasedAt || Date.now()) - _holdStats.heldSince : 0, reason: _holdStats.reason };
}

function feedHeld(all = false): Promise<unknown> {
  _heldFeedTimer = null;
  const work: Promise<unknown>[] = [];
  for (const q of _heldQueue) {
    const n = all ? q.lines.length : Math.min(q.feed ?? HOLD_FEED_LINES, q.lines.length);
    const lines = q.lines.splice(0, n);
    const tokens = q.tokens ? q.tokens.splice(0, n) : undefined;
    _holdStats.released += lines.length;
    work.push(processBatch(lines, q.ip, tokens).catch((err: any) => {
      sysLog.error(`[Syslog] processBatch error for held lines from ${q.ip}: ${err?.message ?? err}${tokens ? " — they stay journaled and will be retried" : ""}`);
    }));
  }
  _heldQueue = _heldQueue.filter((q) => q.lines.length > 0);
  if (_heldQueue.length > 0) { _heldFeedTimer = setTimeout(() => { void feedHeld(); }, HOLD_FEED_MS); _heldFeedTimer.unref?.(); }
  return Promise.allSettled(work);
}

/** End the start-up hold: everything kept since the listeners opened is processed, and new lines flow normally. */
export function releaseSyslogHold(reason = "the pipeline is ready"): void {
  if (!_held) return;
  _held = false;
  _holdStats.releasedAt = Date.now();
  _holdStats.reason = reason;
  for (const [ip, lines] of _accBuf) _heldQueue.push({ ip, lines, tokens: _accTok.get(ip) });
  _accBuf.clear();
  _accTok.clear();
  if (_holdStats.held > 0) {
    sysLog.info(`[Syslog] ${_holdStats.held} line(s) accepted in the ${Math.round((_holdStats.releasedAt - _holdStats.heldSince) / 100) / 10}s before processing began (${reason}) — processing them now`);
  }
  if (_heldQueue.length > 0) void feedHeld();
}

function drainAccBuf(): void {
  _accTimer = null;
  if (_accBuf.size === 0) return;
  const snapshot = [..._accBuf.entries()];
  const tokens = new Map(_accTok);
  _accBuf.clear();
  _accTok.clear();

  // Process each source IP's buffer with ITS OWN IP. The old FAST_LANE path merged
  // ALL source-IP buffers into one processBatch(allLines, snapshot[0][0]) call to save
  // Piscina overhead — but the fastLane worker returns sourceIp = primaryIp for every
  // line (it does NOT parse the per-line syslog header, contrary to the old comment),
  // so under >1 concurrent source IP every stored row got the FIRST datagram's IP,
  // corrupting source attribution / geo for all of them. Correct attribution outranks
  // the per-batch overhead; keep one processBatch call per source IP.
  for (const [ip, lines] of snapshot) {
    processBatch(lines, ip, tokens.get(ip)).catch((err: any) => {
      // Not lost: the batch's lines stay in the journal and are tried again.
      sysLog.error(`[Syslog] processBatch error from ${ip}: ${err?.message ?? err}${tokens.get(ip) ? " — its lines stay journaled and will be retried" : ""}`);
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
    if (!e && _udpIpCounters.size >= UDP_IP_MAP_MAX) { syslogDropStats.ipRateLimited++; ledgerRefuse(ip, "sender_rate"); return false; }
    _udpIpCounters.set(ip, { count: 1, resetAt: now + 1000 });
    return true;
  }
  if (++e.count > UDP_IP_RATE_LIMIT) { syslogDropStats.ipRateLimited++; ledgerRefuse(ip, "sender_rate"); return false; }
  return true;
}

function acquireTcpIpSlot(ip: string): boolean {
  const c = (_tcpIpConns.get(ip) ?? 0) + 1;
  if (c > TCP_IP_MAX_CONNS) { syslogDropStats.ipConnectionLimited++; ledgerRefuse(ip, "connection_limit"); return false; }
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
    if (t.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; ledgerRefuse(sourceIp, "oversized"); return; }
    addToAccBuf([t], sourceIp);
    return;
  }

  // Multi-line payload (rare for UDP): fall back to split+filter.
  const lines: string[] = [];
  for (const l of text.split(/\r?\n/)) {
    const t = l.trim();
    if (!t) continue;
    if (t.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; ledgerRefuse(sourceIp, "oversized"); continue; }
    lines.push(t);
  }
  if (lines.length > 0) addToAccBuf(lines, sourceIp);
}

let udpServer: dgram.Socket | null = null;
/** Cluster only: the socket the primary opened before any worker existed (syslogEarlyIntake). */
let udpAdopted: dgram.Socket | null = null;
/** UDP sockets this process created and nobody else holds — the only ones that may leave the port's group (lib/udpPortGroup.ts). */
const _ownUdp = new WeakSet<dgram.Socket>();
const _leftGroup = new WeakSet<dgram.Socket>();
let tcpServer: net.Server | null = null;

// Newline framing (splitCompleteLines) and RFC 6587 octet counting live in
// syslogTcpFraming.ts; re-exported for the gate tests that import it from here.
export { splitCompleteLines } from "./syslogTcpFraming";

export function startSyslogServer(opts: { held?: boolean } = {}): void {
  // Master switch: no listeners at all when disabled (the parser pool was
  // already skipped at module init above).
  if (!SYSLOG_ENABLED) {
    sysLog.info(`[Syslog] listeners not started — SYSLOG_ENABLED=false`);
    return;
  }
  // Open the line journal first: lines a killed process had accepted and not
  // yet handed on are replayed before new ones arrive behind them.
  if (opts.held && !udpServer && !tcpServer) {   // what the journal replays is held too
    _held = true; _holdStats.held = 0; _holdStats.released = 0; _holdStats.heldSince = Date.now(); _holdStats.releasedAt = 0; _holdStats.reason = "";
  }
  rawJournal();
  if (!_earlyLeftoverTimer) {
    replayEarlyLeftovers();
    _earlyLeftoverTimer = setInterval(() => { if (!_stopping) replayEarlyLeftovers(); }, 30_000);
    _earlyLeftoverTimer.unref?.();
  }
  // Double-start guard: the UDP socket binds with reuseAddr/reusePort, so a
  // second start would bind a SECOND listener in this process and every
  // datagram would be ingested once per listener (duplicate logs), not fail
  // with EADDRINUSE. Guard on the existing handles.
  // …and on "started", because a listener that is waiting to retry its bind has
  // no handle for a moment.
  if (udpServer || tcpServer) return;
  if (_listenersStarted) return;
  _listenersStarted = true;
  // Per-source config (parser pins / timezones / rate limits / multi-line) from
  // the Log Sources table — refreshed every 30s, matched by device IP/CIDR.
  startSourceConfigCache();

  // ── UDP ──────────────────────────────────────────────────────────────────
  // The port has been open since the top of the process (syslogEarlyIntake).
  // With no workers that socket is in this process, and it becomes the
  // listener — closing it to bind a fresh one would discard what the kernel
  // has queued on it.
  const earlyTaken = cluster.isPrimary ? takeEarlySocket() : null;
  const openUdp = (early: typeof earlyTaken) => {
  // reusePort only — see syslogEarlyIntake.ts open(): with reuseAddr a later socket could take the port's datagrams.
  const sock = early ? early.socket : dgram.createSocket({ type: "udp4", reusePort: REUSE_PORT } as any);
  udpServer = sock;
  if (!early) _ownUdp.add(sock);

  sock.on("message", onUdpMessage);
  sock.on("error", (err) => {
    sysLog.error(`[Syslog] UDP error: ${err.message}`);
    // An error before the bind completed is a failed bind: there is no
    // listener. It is tried again, for as long as the process runs.
    if (_listen.udp.state === "listening") return;
    if (udpServer === sock) udpServer = null;
    try { sock.close(); } catch { /* never bound */ }
    if (early) forgetStoredSyslogSocket();   // its replacement is a new socket; the stored one would be read by nobody
    retryListener("udp", err, () => openUdp(null));
  });
  // A socket that closes while it is still the listener was not closed by this
  // module (every close here clears the handle first, or is part of a stop).
  // Whatever closed it, the port is open again a moment later.
  sock.on("close", () => {
    if (udpServer !== sock || _stopping) return;
    udpServer = null;
    _listen.udp.state = "off";
    if (early) forgetStoredSyslogSocket();
    retryListener("udp", new Error("the socket closed"), () => openUdp(null));
  });

  const onUdpBound = () => {
    listenerUp("udp");
    // With workers, the early socket is in the primary: ask for it.
    if (cluster.isWorker) { try { process.send?.({ type: "syslog-intake-open" }); } catch { /* the primary is gone */ } }
    // The kernel CLAMPS SO_RCVBUF to net.core.rmem_max without raising anything:
    // the setsockopt succeeds, returns no error, and quietly hands back a smaller
    // buffer. Asking for 64 MB inside a bare `try {} catch {}` therefore proved
    // nothing — measured on a stock box (rmem_max=4 MiB) the request for 64 MiB
    // was granted as 8 MiB, an 87.5% shortfall, silently.
    //
    // That shortfall is invisible everywhere else in this file: datagrams the
    // kernel discards on a full socket queue never reach `message`, so `received`
    // never counts them, and `bwDropped`/`gateDropped` stay at zero. The syslog
    // diag line reports a perfectly healthy pipeline while most of the traffic is
    // already gone. For a SIEM that is the worst shape a loss can take — silent,
    // and absent from its own telemetry. Measured here: at 5,000 EPS against a
    // default-tuned box, ~97% of datagrams never reached the application.
    //
    // So: read back what was actually granted and say so, with the exact sysctl.
    const WANT_RCVBUF = 64 * 1024 * 1024;
    let grantedRcvBuf = 0;
    try {
      (udpServer as any).setRecvBufferSize?.(WANT_RCVBUF);
      grantedRcvBuf = (udpServer as any).getRecvBufferSize?.() ?? 0;
    } catch (err: any) {
      sysLog.warn(`[Syslog] could not size the UDP receive buffer: ${err?.message ?? String(err)}`);
    }
    if (grantedRcvBuf > 0 && grantedRcvBuf < WANT_RCVBUF) {
      // The kernel reports back double what it reserves (bookkeeping overhead),
      // so quote rmem_max at half the target to keep the advice actionable.
      sysLog.warn(
        `[Syslog] UDP receive buffer CLAMPED: asked for ${(WANT_RCVBUF / 1048576).toFixed(0)} MiB, ` +
        `kernel granted ${(grantedRcvBuf / 1048576).toFixed(1)} MiB. Datagrams that arrive faster than ` +
        `this node drains them are discarded BY THE KERNEL — they never reach ExSIEM, so they appear in ` +
        `no ingest counter and in no dropped-event stat; the only symptom is logs that never arrive. ` +
        `Raise it with: sysctl -w net.core.rmem_max=${WANT_RCVBUF / 2} ` +
        `(persist in /etc/sysctl.d/), then restart ExSIEM.`,
      );
    }
    sysLog.info(
      `[Syslog] UDP listener on port ${SYSLOG_PORT} ` +
      `(fast_lane=${FAST_LANE} workers=${WORKER_COUNT} drain=${DRAIN_MS}ms ` +
      `rcvbuf=${grantedRcvBuf > 0 ? (grantedRcvBuf / 1048576).toFixed(1) + "MiB" : "unknown"} ` +
      `ipLimit=${UDP_IP_RATE_LIMIT === 0 ? 'disabled' : UDP_IP_RATE_LIMIT + '/s'})`
    );
    if (FAST_LANE) {
      sysLog.info(
        '[Syslog] 500K EPS env: SYSLOG_FAST_LANE=true SYSLOG_STAGING_TABLE=true ' +
        'SYSLOG_IP_RATE_LIMIT=0 CLUSTER_WORKERS=4 (net.core.rmem_max=134217728)'
      );
    }
  };
  // The early intake keeps its own copy of these lines until told they are in this journal.
  if (early) { onUdpBound(); if (adoptEarlyLinesDurably(early.lines)) early.stored(); }
  else sock.bind(SYSLOG_PORT, "0.0.0.0", onUdpBound);
  };
  openUdp(earlyTaken);


  // ── TCP ──────────────────────────────────────────────────────────────────
  const openTcp = () => {
  tcpServer = net.createServer({ allowHalfOpen: false }, (socket) => {
    const clientIp = socket.remoteAddress ?? "unknown";
    if (!acquireTcpIpSlot(clientIp)) { socket.destroy(); return; }
    noteSyslogProtocol(clientIp, "syslog_tcp");
    _tcpSockets.add(socket);
    socket.on("close", () => { releaseTcpIpSlot(clientIp); _tcpSockets.delete(socket); });
    socket.setNoDelay(true);
    // Cap the partial-line buffer. Without this a client that never sends a
    // newline (or sends a 1 GB line) would let it grow unbounded and OOM the
    // worker. Any line over MAX_MSG_BYTES is discarded anyway, so the retained
    // partial never needs more than one message plus slack: 10,000 sockets ×
    // 256 KB of newline-free trickle from 100 source IPs was up to 5 GB of JS
    // strings.
    const TCP_BUF_MAX_BYTES = MAX_MSG_BYTES + 4096;
    // Newline framing or RFC 6587 octet counting, decided per connection from
    // its first bytes (syslogTcpFraming.ts). The newline path is what it was:
    // a StringDecoder so a multibyte character split across two chunks is not
    // corrupted, and a scan of only the bytes each chunk appended (a whole-
    // buffer re-split cost O(n²) on a client dribbling one long line).
    const framer = new SyslogTcpFramer(MAX_MSG_BYTES, TCP_BUF_MAX_BYTES);
    let framingErrorLogged = false;

    socket.on("data", (chunk: Buffer) => {
      const { lines, oversized, overflow, framingError } = framer.push(chunk);
      // An octet-counted frame over the limit was skipped by its count, not buffered.
      for (let i = 0; i < oversized; i++) { syslogDropStats.oversizedMessages++; ledgerRefuse(clientIp, "oversized"); }
      if (framingError && !framingErrorLogged) {
        framingErrorLogged = true;
        sysLog.warn(`[Syslog] ${clientIp} stopped octet-counting mid-stream — reading the rest of the connection as newline-framed`);
      }
      if (overflow) {
        // Slow-loris guard: a client sending data without newlines.
        sysLog.warn(`[Syslog] TCP buffer overflow from ${clientIp} — closing connection`);
        // The line being sent is lost with the connection, and was counted nowhere.
        syslogDropStats.oversizedMessages++; ledgerRefuse(clientIp, "oversized");
        socket.destroy();
        return;
      }
      if (lines.length === 0) return;
      const valid = lines.filter(l => {
        const t = l.trim();
        if (!t) return false;
        if (t.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; ledgerRefuse(clientIp, "oversized"); return false; }
        return true;
      });
      if (valid.length > 0) addToAccBuf(valid, clientIp);
    });

    socket.on("error", () => socket.destroy());
    socket.setTimeout(120_000, () => socket.destroy());
  });

  tcpServer.maxConnections = 10_000;
  const server = tcpServer;
  // Bind the CONFIGURED TCP port. This used to bind SYSLOG_PORT, so the
  // documented SYSLOG_TCP_PORT setting was silently ignored and TCP clients
  // pointed at it got ECONNREFUSED (audit DEF-001).
  (server as any).listen({ port: SYSLOG_TCP_PORT, host: "0.0.0.0", reusePort: REUSE_PORT }, () => {
    listenerUp("tcp");
    sysLog.info(`[Syslog] TCP listener on port ${SYSLOG_TCP_PORT}${SYSLOG_TCP_PORT !== SYSLOG_PORT ? ` (UDP on ${SYSLOG_PORT})` : ""}`);
  });

  server.on("error", (err) => {
    sysLog.error(`[Syslog] TCP error: ${err.message}`);
    // A listener that is not listening after an error (the bind failed, or the
    // server was closed under it) used to stay that way until the process was
    // restarted, with nothing but this log line to say so.
    if (server.listening) return;
    if (tcpServer === server) tcpServer = null;
    try { server.close(); } catch { /* not listening */ }
    retryListener("tcp", err, openTcp);
  });
  // As for UDP: a listener that closes while it is still the listener is reopened.
  server.on("close", () => {
    if (tcpServer !== server || _stopping) return;
    tcpServer = null;
    _listen.tcp.state = "off";
    retryListener("tcp", new Error("the listener closed"), openTcp);
  });
  };
  openTcp();
}

// ── A listener that could not bind is tried again ────────────────────────────
// 2 s, doubling to 10 s, for as long as the process runs and is not stopping.
// The state is reported (getSyslogListenerState → the node's ingest health), so
// "the server is up and nothing is listening for syslog" is visible while it
// lasts instead of being one line in a log.
type ListenerName = "udp" | "tcp";
interface ListenerState { state: "off" | "listening" | "retrying"; since: number; failures: number; lastError: string | null; recoveries: number }
const _listen: Record<ListenerName, ListenerState> = {
  udp: { state: "off", since: 0, failures: 0, lastError: null, recoveries: 0 },
  tcp: { state: "off", since: 0, failures: 0, lastError: null, recoveries: 0 },
};
let _listenersStarted = false;
const _listenRetryTimers: Partial<Record<ListenerName, NodeJS.Timeout>> = {};
const LISTEN_RETRY_MIN_MS = Math.max(50, parseInt(process.env.SYSLOG_LISTEN_RETRY_MS ?? "2000", 10) || 2000);
const LISTEN_RETRY_MAX_MS = 10_000;

function listenerUp(which: ListenerName): void {
  const l = _listen[which];
  if (l.state === "retrying") {
    l.recoveries++;
    sysLog.warn(`[Syslog] the ${which.toUpperCase()} listener is open again after ${l.failures} failed attempt(s) over ${Math.round((Date.now() - l.since) / 1000)} s`);
  }
  l.state = "listening"; l.since = Date.now(); l.failures = 0; l.lastError = null;
  setHealthFact(`listener_down:syslog-${which}`, 0);
}

function retryListener(which: ListenerName, err: Error, open: () => void): void {
  const l = _listen[which];
  if (_stopping) { l.state = "off"; setHealthFact(`listener_down:syslog-${which}`, 0); return; }
  if (l.state !== "retrying") { l.state = "retrying"; l.since = Date.now(); l.failures = 0; }
  setHealthFact(`listener_down:syslog-${which}`, 1);
  l.failures++;
  l.lastError = (err as NodeJS.ErrnoException).code ?? err.message;
  const wait = Math.min(LISTEN_RETRY_MAX_MS, LISTEN_RETRY_MIN_MS * 2 ** Math.min(10, l.failures - 1));
  sysLog.error(`[Syslog] the ${which.toUpperCase()} listener is NOT open (${l.lastError}) — nothing is accepted on it; trying again in ${Math.round(wait / 100) / 10} s (attempt ${l.failures})`);
  if (_listenRetryTimers[which]) clearTimeout(_listenRetryTimers[which]);
  const t = setTimeout(() => { delete _listenRetryTimers[which]; if (!_stopping) open(); }, wait);
  t.unref();
  _listenRetryTimers[which] = t;
}

/** Whether each syslog listener is open, and since when — for health, metrics and tests. */
export function getSyslogListenerState(): { started: boolean; udp: ListenerState; tcp: ListenerState; down: ListenerName[] } {
  const down = _listenersStarted && !_stopping ? (["udp", "tcp"] as ListenerName[]).filter((k) => _listen[k].state !== "listening") : [];
  return { started: _listenersStarted, udp: { ..._listen.udp }, tcp: { ..._listen.tcp }, down };
}

// Established TCP sessions (rsyslog / syslog-ng keep one open for hours).
// net.Server.close() only stops ACCEPTING; these must be ended on stop or they
// keep delivering into a pipeline that is being torn down.
const _tcpSockets = new Set<net.Socket>();

// ── Accepting while the process stops ────────────────────────────────────────
// The stop used to close the UDP socket FIRST and then spend seconds draining,
// flushing and stopping engines. Measured across one restart at ~185 lines/s:
// 3.0 s between SIGTERM and exit, and every datagram of those seconds refused
// by the kernel — a UDP sender has no retry and is told nothing.
//
// The socket now stays open until the process is about to exit. A datagram
// that arrives after the stop began is not processed (the pipeline behind it
// is being taken down); it is written to the line journal, and the next start
// replays it like any other line the previous process had accepted. TCP still
// closes at once: a TCP sender sees the close, keeps its queue and reconnects.
//
// Without a journal (INGEST_JOURNAL=off) there is nowhere to keep them, and the
// socket closes at the start of the stop as before.
let _stopping = false;
/** How long the stop waits for batches that were already running. The whole stop is force-ended at 30 s. */
const STOP_IN_FLIGHT_MS = 8_000;
const _stopStats = { keptForNextStart: 0, notKept: 0 };

/** What was accepted after the stop began, for health and tests. */
export function getSyslogStopStats() { return { stopping: _stopping, ..._stopStats }; }

function keepForNextStart(data: Buffer, sourceIp: string): void {
  if (!checkUdpIpRate(sourceIp)) return;
  const journal = rawJournal();
  const items: JournaledLine[] = [];
  for (const l of data.toString("utf8").split(/\r?\n/)) {
    const t = l.trim();
    if (!t) continue;
    if (t.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; ledgerRefuse(sourceIp, "oversized"); continue; }
    items.push({ ip: sourceIp, l: t });
  }
  if (items.length === 0) return;
  if (!journal) { _stopStats.notKept += items.length; return; }
  // Never marked done here: that is what makes the next start replay them.
  const tokens = journal.append(items);
  for (const k of tokens) { if (k === -1) _stopStats.notKept++; else _stopStats.keptForNextStart++; }
}

/**
 * Close the UDP socket that stopSyslogServer() left open, and put what it
 * accepted on disk. Called as the last thing before the process exits.
 *
 * The stop is mostly synchronous work, so datagrams are usually still queued
 * in the kernel when it ends, and closing discards whatever is unread. They
 * are read first: until two event-loop turns in a row bring nothing, or 300 ms.
 */
export async function closeSyslogIntake(): Promise<void> {
  await leaveSyslogPortGroup();
  if ((udpServer || udpAdopted) && _stopping) {
    const deadline = Date.now() + 300;
    let quiet = 0;
    while (quiet < 2 && Date.now() < deadline) {
      const before = _stopStats.keptForNextStart + _stopStats.notKept;
      await new Promise<void>((r) => setImmediate(r));
      quiet = _stopStats.keptForNextStart + _stopStats.notKept === before ? quiet + 1 : 0;
    }
  }
  closeSyslogIntakeNow();
}

/**
 * A worker's own socket leaves the port's group before it is closed, and is
 * read until it is quiet. What the kernel hands a socket between its last read
 * and its close is lost with it; taken out of the group first, it is handed
 * nothing more, and the lines go to the socket the workers share — which the
 * next process reads, or the service manager keeps (lib/udpPortGroup.ts has
 * the measurement).
 *
 * Only for a worker, only for the socket it created itself, and only while the
 * shared socket is there to take what follows. In one process there is no
 * other socket: leaving the group would refuse lines that are read and
 * journaled today.
 */
export async function leaveSyslogPortGroup(): Promise<void> {
  const own = udpServer;
  if (!cluster.isWorker || !own || !udpAdopted || !_ownUdp.has(own) || _leftGroup.has(own)) return;
  _leftGroup.add(own);
  if (!(await detachFromPortGroup(own))) return;
  const deadline = Date.now() + 100;
  let quiet = 0;
  while (quiet < 2 && Date.now() < deadline) {
    const before = _udpRead;
    await new Promise<void>((r) => setImmediate(r));
    quiet = _udpRead === before ? quiet + 1 : 0;
  }
}

/** The same without reading what is queued — for the forced exit, which cannot wait. */
export function closeSyslogIntakeNow(): void {
  try { udpServer?.close(); } catch { /* already closed */ }
  try { udpAdopted?.close(); } catch { /* already closed */ }
  udpServer = null; udpAdopted = null;
  // Close the last segment, then cut every partly-done segment down to what is
  // not done — a segment is replayed whole, and its done lines must not be
  // stored again by the next start.
  try { _rawJournal?.checkpoint(); _rawJournal?.compact(); } catch { /* reported by the journal's own stats */ }
  if (_listenersStarted) giveSyslogAccount();
  if (_stopStats.keptForNextStart > 0 || _stopStats.notKept > 0) {
    sysLog.info(`[Syslog] ${_stopStats.keptForNextStart} line(s) arrived while stopping and are journaled for the next start` +
      (_stopStats.notKept > 0 ? `; ${_stopStats.notKept} could not be journaled and are lost` : ""));
  }
}

// ── Lines that arrived before this module was loaded ────────────────────────
// server/syslogEarlyIntake.ts opens the port at the top of the process and
// keeps what arrives. Once the listener below is bound, they come here: in one
// process directly, in a cluster as messages from the primary.
const _earlyStats = { adopted: 0, leftoverFiles: 0, leftoverLines: 0, leftoverTorn: 0, leftoverKept: 0 };
export function getSyslogEarlyAdoptStats() { return { ..._earlyStats }; }

/**
 * Adopt early lines and say whether they are durably this listener's: journaled,
 * and the journal's write landed. With no journal (the fast lane, or a
 * development run) there is nothing more durable to wait for.
 */
function adoptEarlyLinesDurably(items: EarlyLine[]): boolean {
  const journal = rawJournal();
  const before = journal?.stats().unjournaled ?? 0;
  adoptEarlyLines(items);
  return journal ? journal.flush() && journal.stats().unjournaled === before : true;
}

/**
 * Early lines a previous process received and never handed on
 * (syslogEarlyLeftovers.ts): replayed at start, and looked for again every
 * 30 s — a file in another instance's directory is taken only after a lease,
 * and one that could not be read is tried again.
 */
let _earlyLeftoverTimer: ReturnType<typeof setInterval> | null = null;
function replayEarlyLeftovers(): void {
  const { root, own } = earlyJournalDir();
  const r = adoptEarlyLeftovers({ root, own, live: process.env[EARLY_FILE_ENV] || null, leaseMs: spoolLeaseTtlMs() },
    (lines) => adoptEarlyLinesDurably(lines), (m) => sysLog.warn(`[Syslog] ${m}`));
  _earlyStats.leftoverFiles += r.files; _earlyStats.leftoverLines += r.lines; _earlyStats.leftoverTorn += r.torn; _earlyStats.leftoverKept = r.kept;
  if (r.files > 0) sysLog.warn(`[Syslog] ${r.lines} line(s) the previous process had received before its listeners opened, and never handed on, were on disk in ${r.files} file(s) — replaying them` +
    (r.torn ? ` (${r.torn} line(s) were torn by the stop that left them and could not be read)` : ""));
}

function adoptEarlyLines(items: EarlyLine[]): void {
  const byIp = new Map<string, string[]>();
  for (const it of items) {
    if (!it || typeof it.d !== "string" || typeof it.ip !== "string") continue;
    for (const l of it.d.split(/\r?\n/)) {
      const t = l.trim();
      if (!t) continue;
      if (t.length > MAX_MSG_BYTES) { syslogDropStats.oversizedMessages++; ledgerRefuse(it.ip, "oversized"); continue; }
      const a = byIp.get(it.ip); if (a) a.push(t); else byIp.set(it.ip, [t]);
    }
  }
  let n = 0;
  for (const [ip, lines] of byIp) {
    n += lines.length;
    noteSyslogProtocol(ip, "syslog_udp");
    if (_stopping) {   // too late to process: journaled, for the next start
      const j = rawJournal();
      if (j) { j.append(lines.map((l) => ({ ip, l }))); _stopStats.keptForNextStart += lines.length; } else _stopStats.notKept += lines.length;
      continue;
    }
    if (_held) { addToAccBuf(lines, ip); continue; }
    // The hold is over: journal them and feed them at the held pace, so several
    // seconds of a source's lines do not arrive as one burst.
    const journal = rawJournal();
    const tokens = journal ? journal.append(lines.map((l) => ({ ip, l }))) : undefined;
    _heldQueue.push({ ip, lines, tokens });
  }
  _earlyStats.adopted += n;
  if (n > 0) sysLog.info(`[Syslog] ${n} line(s) arrived before the listeners were open and were kept`);
  if (!_held && _heldQueue.length > 0 && !_heldFeedTimer) void feedHeld();
}

/** Datagrams this process read off a syslog UDP socket — for the account it gives when it stops. */
let _udpRead = 0;
let _accountLogged = false;
/**
 * One line, on the way out, saying what this process read off the wire and
 * what became of it. A restart is judged by comparing what was SENT with what
 * is stored; that cannot tell "never read by any process" (the port was
 * closed) from "read and let go" (a defect). With this, what each process read
 * can be added up and set beside what is stored (restart investigation,
 * section 4). Written to stdout directly: the logger's file may not be flushed
 * by the time the process leaves.
 */
function giveSyslogAccount(): void {
  if (_accountLogged) return;
  _accountLogged = true;
  const j = _rawJournal?.stats();
  try {
    process.stdout.write(`[Syslog] account: listener read ${_udpRead} datagram(s) off the socket; ${_earlyStats.adopted} early line(s) taken over, ${_earlyStats.leftoverLines} replayed from a previous process's early file; ` +
      `journaled ${j?.appended ?? 0}, done ${j?.done ?? 0}, not journaled ${j?.unjournaled ?? 0}; ${_stopStats.keptForNextStart} kept for the next start, ${_stopStats.notKept} not kept\n`);
  } catch { /* stdout is gone */ }
}

function onUdpMessage(msg: Buffer, rinfo: dgram.RemoteInfo): void {
  _udpRead++;
  // Remember which socket this sender used, for source auto-discovery —
  // by the time processBatch resolves the tenant, the protocol is gone.
  noteSyslogProtocol(rinfo.address, "syslog_udp");
  if (_stopping) { keepForNextStart(msg, rinfo.address); return; }
  handleRawMessage(msg, rinfo.address);
}

/** Cluster: the socket the primary opened at the top of the process, read here next to this worker's own. */
function adoptEarlySocket(s: dgram.Socket): void {
  if (udpAdopted || (_stopping && !rawJournal())) {
    try { s.close(); } catch { /* already closed */ }
    // Not read here, and the primary has closed its copy: if the service
    // manager is keeping this socket, it must stop. (A stop keeps it: the next
    // process reads it.)
    if (!_stopping) forgetStoredSyslogSocket();
    return;
  }
  udpAdopted = s;
  s.on("message", onUdpMessage);
  s.on("error", (err) => sysLog.error(`[Syslog] UDP error on the socket opened at start: ${err.message}`));
  s.on("close", () => { if (udpAdopted === s && !_stopping) { udpAdopted = null; forgetStoredSyslogSocket(); } });
}
if (cluster.isWorker) {
  process.on("message", (msg: any, handle: any) => {
    if (!msg) return;
    if (msg.type === "syslog-early-socket" && handle && typeof handle.on === "function") adoptEarlySocket(handle as dgram.Socket);
    else if (msg.type === "syslog-early-lines" && Array.isArray(msg.items)) {
      // Acknowledged only once they are in this worker's journal: until then the primary keeps them.
      if (adoptEarlyLinesDurably(msg.items) && msg.ack) { try { process.send?.({ type: "syslog-early-ack", n: msg.items.length }); } catch { /* the primary is gone; it kept them on disk */ } }
    }
  });
}

/**
 * Stop without processing anything — for a stop that arrives while the process
 * is still starting and the rest of the pipeline is not there to stop
 * properly. What was accepted is in the line journal (a held line is a
 * journaled line); the sockets close and the journal is put on disk, for the
 * next start to replay. Synchronous: the caller exits straight after.
 */
export function stopSyslogServerKeepingEverything(): void {
  _rawJournal?.checkpoint();
  _stopping = true;
  _held = false;
  if (_heldFeedTimer) { clearTimeout(_heldFeedTimer); _heldFeedTimer = null; }
  if (_accTimer) { clearTimeout(_accTimer); _accTimer = null; }
  try { tcpServer?.close(); } catch { /* not listening */ }
  tcpServer = null;
  for (const sk of _tcpSockets) { try { sk.destroy(); } catch { /* already gone */ } }
  _tcpSockets.clear();
  // Not marked done, so they are replayed; dropped from memory, so nothing
  // tries to process them on the way out.
  _accBuf.clear(); _accTok.clear(); _heldQueue = [];
  closeSyslogIntakeNow();
}

export async function stopSyslogServer(): Promise<void> {
  // Close the journal segment that holds the lines already in the pipeline
  // BEFORE the first line that will only be journaled. A segment is replayed
  // whole or not at all: one that mixed the two would stay on disk for the
  // lines that were never processed, and the next start would store the ones
  // that were a second time (measured: 84 duplicates across one restart).
  _rawJournal?.checkpoint();
  _stopping = true;
  // The UDP socket stays open only if the journal can keep what arrives on it.
  if (!rawJournal()) { udpServer?.close(); udpServer = null; udpAdopted?.close(); udpAdopted = null; }
  tcpServer?.close();
  // Null the handle so the double-start guard in startSyslogServer doesn't
  // read a closed socket as "already running".
  tcpServer = null;
  // Order matters — the old stop was close() then pool.destroy(): established
  // TCP sessions kept delivering, their lines landed in _accBuf, the 10 ms
  // drain fired AFTER the Piscina pool was destroying and every processBatch
  // was rejected ("queue is being terminated") — dropped, un-acked to nobody
  // (syslog TCP has no application ack, so the sender considered them
  // delivered), and not counted anywhere. Now: end every session first (the
  // sender re-queues and reconnects to the new process), then drain what is
  // buffered THROUGH the still-live pool, then destroy it.
  for (const s of _tcpSockets) { try { s.end(); s.destroy(); } catch { /* already gone */ } }
  _tcpSockets.clear();
  // Lines still held, or still being fed after a release, are processed now
  // with everything else; what cannot finish stays journaled for the next start.
  _held = false;
  if (_heldFeedTimer) { clearTimeout(_heldFeedTimer); _heldFeedTimer = null; }
  if (_heldQueue.length > 0) await feedHeld(true);
  if (_accTimer) { clearTimeout(_accTimer); _accTimer = null; }
  if (_accBuf.size > 0) {
    const snapshot = [..._accBuf.entries()];
    const stopTokens = new Map(_accTok);
    _accBuf.clear();
    _accTok.clear();
    await Promise.allSettled(snapshot.map(([ip, lines]) =>
      processBatch(lines, ip, stopTokens.get(ip)).catch((err: any) => {
        sysLog.error(`[Syslog] processBatch error during shutdown drain from ${ip}: ${err?.message ?? err}`);
      }),
    ));
  }
  // Batches that were already running when the stop began — the 10 ms drains,
  // a held feed — are not in the snapshot above, and destroying the pool under
  // them rejects them ("Terminating worker thread"). Their lines stay journaled
  // and are replayed, which loses nothing; but a journal segment is replayed
  // whole, so every line that shared a segment with one of them was stored a
  // second time by the next start (measured: 245 to 433 lines across one
  // restart of a two-worker node that had just released its hold). They are
  // given a bounded time to finish first.
  const inFlightDeadline = Date.now() + STOP_IN_FLIGHT_MS;
  while (_inFlight.size > 0 && Date.now() < inFlightDeadline) {
    await Promise.race([Promise.allSettled([..._inFlight]), new Promise<void>((r) => setTimeout(r, Math.max(1, inFlightDeadline - Date.now())).unref?.())]);
  }
  if (_inFlight.size > 0) sysLog.warn(`[Syslog] ${_inFlight.size} batch(es) were still running ${STOP_IN_FLIGHT_MS} ms into the stop — their lines stay journaled and are replayed at the next start`);
  // Whatever could not finish is still journaled; make sure it is on disk
  // before the pool goes, so the next start finds it.
  _rawJournal?.checkpoint();
  await pool.destroy().catch(() => {});
}
