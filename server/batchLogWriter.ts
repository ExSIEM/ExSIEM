/**
 * High-Throughput Batch Log Writer
 *
 * Architecture for 500K+ EPS:
 *  - Logs from syslog/HTTP/file are enqueued into an in-process ring buffer
 *    split into 4 priority lanes (critical / high / medium / low)
 *  - A periodic flush timer (10–100 ms depending on lane) drains the buffer
 *    using a SINGLE bulk INSERT per flush, rather than one INSERT per log
 *  - At 500K EPS with a 50 ms flush: 25,000 rows per INSERT statement
 *    vs. 25,000 individual round-trips — roughly 500x fewer DB calls
 *  - Back-pressure: if any queue exceeds its soft cap the caller receives
 *    a "dropped" signal so upstream can sample or shed load
 *  - EPS is tracked with a 1-second sliding window
 *
 * GPU / CPU AI analysis is handled by AIAnalysisSampler (ai-sampler.ts),
 * which decides which logs to forward to the AI pipeline based on severity,
 * threat score, and a per-tenant rate cap.
 *
 * #StumpIndustriesLLC;)
 */

import { ledgerNote, ledgerNoteEntries } from "./ingestLedger";
import { noteClockSample, clockCorrectionMs } from "./sourceClock";
import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { randomUUID } from "crypto";
import { createChildLogger } from "./logger";
const writerLog = createChildLogger("batch-writer");
import { storage } from "./storage";
import type { InsertSecurityLog } from "@shared/schema";
import { clickhouse } from "./clickhouseClient";
import { publishLog, hasAnyLiveLogSubscribers, hasLiveLogSubscribers } from "./liveLogBus";
import { db } from "./db";
import { logIngestionSources } from "@shared/schema";
import { eq, and, sql, inArray } from "drizzle-orm";
import { createIngestSpool, fsyncPolicyFromEnv, fsyncIntervalFromEnv, type IngestSpool, type FsyncPolicy } from "./ingestSpool";
import { createSpoolOwnership, spoolOwnerFromEnv, spoolLeaseTtlMs } from "./spoolOwnership";
import { createIngestJournal, type IngestJournal, type IngestJournalStats } from "./ingestJournal";
import path from "path";
import fs from "node:fs";
import { foldLogCategory } from "@shared/logCategory";
import { noteStoredLogs, startObservedValuesWriter, stopObservedValuesWriter } from "./observedValues";

/** Event timestamps before this (1990-01-01) are treated as a broken clock. */
export const MIN_PLAUSIBLE_EVENT_MS = Date.UTC(1990, 0, 1);
/** ...and more than this far ahead of the writer's clock likewise. */
export const MAX_FUTURE_SKEW_MS = 24 * 60 * 60 * 1000;
// ── NUL sanitation, shared by the writer and the durable queue ───────────────
//
// PostgreSQL text/jsonb/text[] cannot hold U+0000. One NUL anywhere in a row
// aborts the COPY, then the unnest insert; the writer then bisects and
// dead-letters the row (anti-forensics: a crafted %00 deletes its own event).
// The writer's normalize() stripped it; the durable ingest queue
// (INGEST_QUEUE_MODE=pg) bypassed normalize() and forwarded raw strings, so
// in queue mode a NUL-bearing message, IOC or payload reached Postgres
// unchanged and the whole queue batch failed — which, with no dead-letter
// tier on that path, stalls the source's retries (audit 110 ING-16). Both
// paths now call the same functions below.

/** Past this nesting depth the walk stops and the remaining subtree is cleaned by a serialisation pass. */
export const NUL_STRIP_DEPTH = 24;

// A JSON NUL escape that is not itself an escaped backslash followed by "u0000".
const JSON_NUL_ESCAPE = /(?<=(?:^|[^\\])(?:\\\\)*)\\u0000/g;

/**
 * Strip NUL from a value and everything nested in it (values AND keys),
 * mutating containers in place. Within NUL_STRIP_DEPTH it walks; a subtree
 * deeper than that is cleaned whole through its JSON form — never left with a
 * NUL that would poison the batch — and an unserialisable deep subtree is
 * replaced by an explicit marker rather than passed through.
 */
export function stripNulDeep(v: any, depth: number = NUL_STRIP_DEPTH): any {
  if (typeof v === "string") return v.includes("\u0000") ? v.replace(/\u0000/g, "") : v;
  if (v === null || typeof v !== "object") return v;
  if (depth <= 0) {
    if (v instanceof Date || Buffer.isBuffer(v)) return v;
    let text: string;
    try { text = JSON.stringify(v); } catch { return "[exsiem: unserialisable nested value removed]"; }
    if (text === undefined || !text.includes("\\u0000")) return v;
    try { return JSON.parse(text.replace(JSON_NUL_ESCAPE, "")); } catch { return "[exsiem: unserialisable nested value removed]"; }
  }
  if (Array.isArray(v)) {
    for (let i = 0; i < v.length; i++) {
      const c = v[i];
      if (c !== null && (typeof c === "string" || typeof c === "object")) v[i] = stripNulDeep(c, depth - 1);
    }
    return v;
  }
  for (const k in v) {
    const c = (v as any)[k];
    const cleaned = (c !== null && (typeof c === "string" || typeof c === "object")) ? stripNulDeep(c, depth - 1) : c;
    if (k.includes("\u0000")) {
      // A NUL inside a jsonb KEY is just as fatal as one inside a value.
      delete (v as any)[k];
      (v as any)[k.replace(/\u0000/g, "")] = cleaned;
    } else {
      (v as any)[k] = cleaned;
    }
  }
  return v;
}

/** Strip NUL from every field of one row — top-level strings, payloads, IOC arrays. Mutates and returns the row. */
export function stripNulFromRow<T extends Record<string, any>>(row: T): T {
  for (const k in row) {
    const v = (row as any)[k];
    if (typeof v === "string") { if (v.includes("\u0000")) (row as any)[k] = v.replace(/\u0000/g, ""); }
    else if (v !== null && typeof v === "object" && !(v instanceof Date)) (row as any)[k] = stripNulDeep(v, NUL_STRIP_DEPTH);
  }
  return row;
}

/** The plausibility clamp, exported for the paths that bypass normalize() (ingest queue mode). */
export function clampEventTimestamp(d: Date, now = Date.now()): Date {
  const ms = d.getTime();
  return isNaN(ms) || ms < MIN_PLAUSIBLE_EVENT_MS || ms > now + MAX_FUTURE_SKEW_MS ? new Date(now) : d;
}

// ── Durable ingest spool (zero-drop) ─────────────────────────────────────────
// When a lane is saturated or a flush fails, valid logs are spilled to a durable
// on-disk spool instead of being dropped, then replayed once capacity frees.
//
// B42-P1-01: ON BY DEFAULT IN PRODUCTION. The Build 42 sustained-load audit
// SIGTERM'd a node mid-ingest: 65,697 events were ACKNOWLEDGED over HTTP but
// only 65,497 persisted — flushAll()'s bounded drain hit its deadline and
// spillAllLanes() was a no-op because the spool was off, so 200 acked events
// died in the lane buffers. An ack is a durability promise; production keeps
// the spool as its backstop unless the operator EXPLICITLY opts out with
// INGEST_SPOOL_ENABLED=false. Outside production the old default stands
// (unset ⇒ off — dev/test byte-compat); "true" enables it anywhere.
const SPOOL_ENABLED = process.env.INGEST_SPOOL_ENABLED === "true"
  || (process.env.INGEST_SPOOL_ENABLED === undefined && process.env.NODE_ENV === "production");
const SPOOL_DIR = process.env.INGEST_SPOOL_DIR || path.join(process.cwd(), ".ingest-spool");
const SPOOL_MAX_DISK_MB = parseInt(process.env.INGEST_SPOOL_MAX_DISK_MB ?? "10240", 10); // 10 GB
const SPOOL_SEGMENT_MB = parseInt(process.env.INGEST_SPOOL_SEGMENT_MB ?? "64", 10);
const SPOOL_FSYNC: FsyncPolicy = fsyncPolicyFromEnv();
// Write-ahead journal for entries waiting in the lanes (ingestJournal.ts). On
// wherever the spool is on — it hands what a killed process left to the spool —
// unless INGEST_JOURNAL=off. FAST_LANE trades durability for throughput already
// and does not journal.
const JOURNAL_ENABLED = SPOOL_ENABLED
  && (process.env.INGEST_JOURNAL === "on" || (process.env.INGEST_JOURNAL !== "off" && process.env.SYSLOG_FAST_LANE !== "true"));
const JOURNAL_MAX_DISK_MB = parseInt(process.env.INGEST_JOURNAL_MAX_DISK_MB ?? "2048", 10);


// Adaptive batching: don't flush tiny batches. Wait until MIN_BATCH_SIZE is
// reached OR MAX_WAIT_MS passes since the last actual flush, whichever comes first.
// Critical/high lanes bypass MIN_BATCH_SIZE (time-sensitive alerts).
const MIN_BATCH_SIZE = parseInt(process.env.BATCH_MIN_SIZE    ?? "500",  10);
const MAX_WAIT_MS    = parseInt(process.env.BATCH_MAX_WAIT_MS ?? "200",  10);

// FAST_LANE mode: skip publishLog, source health updates, and AI callback.
// These consume O(N) CPU and DB connections after every flush, which limits EPS.
// In FAST_LANE mode only raw ingest throughput matters — live-log streaming and
// AI enrichment are deferred until the operator re-enables them.
const FAST_LANE = process.env.SYSLOG_FAST_LANE === "true";

/**
 * Fan a persisted batch out to the live-log SSE tail.
 *
 * Two cheap gates keep this off the hot path when nobody is watching: a single
 * map-size check per batch, then publishLog's own exact per-tenant predicate.
 * Neither can drop a publish that would otherwise happen.
 *
 * B48-UI-P1-03: this is called from the normal flush AND from spool replay.
 * Events that spilled to the durable spool during a back-pressure episode were
 * accepted, persisted, and then replayed with NO publish call — every one of
 * them was invisible to the live tail. The live tail is lossy by design, so a
 * best-effort publish on replay (occasionally a few seconds late, never a
 * duplicate of a publish that already happened — spilled events skip the flush
 * publish) is the correct treatment.
 */
function publishBatchToLiveTail(batch: BatchLogEntry[]): void {
  if (FAST_LANE || !hasAnyLiveLogSubscribers()) return;
  for (const log of batch) {
    const tenantId = (log as any).tenantId;
    if (tenantId && hasLiveLogSubscribers(tenantId)) {
      publishLog(tenantId, {
        timestamp: (log.timestamp ?? new Date()).toISOString(),
        level: log.level ?? "info",
        category: log.category ?? "general",
        source: log.source ?? "unknown",
        message: log.message ?? "",
        sourceIp: (log as any).sourceIp ?? undefined,
        score: typeof log._liveScore === "number" ? log._liveScore : undefined,
        // Log source TYPE: the vendor parser that recognized the event (stored
        // in rawPayload by every ingest path), falling back to the transport.
        sourceType: (log.rawPayload as any)?.parserUsed || (log as any).sourceAgentType || undefined,
        tenantId,
      });
    }
  }
}

// Source-health write coalescing. sourceHealthMonitor runs every 5 minutes and
// its thresholds are in minutes, so lastEventAt needs minute granularity at
// worst; writing it per 50 ms flush was pure row churn on a small hot table.
// The window is the exposure: an UNCLEAN crash loses at most this much
// eventsReceived (a health statistic, drained on graceful shutdown).
const SOURCE_HEALTH_FLUSH_MS = Math.max(1000, parseInt(process.env.SOURCE_HEALTH_FLUSH_MS ?? "10000", 10) || 10000);
// Bounded by tenants x ~8 agent types in practice; the cap is a runaway guard.
const SOURCE_HEALTH_MAX_KEYS = Math.max(64, parseInt(process.env.SOURCE_HEALTH_MAX_KEYS ?? "5000", 10) || 5000);

/**
 * One coalesced source-health count. `sourceId` is the Log Sources row the
 * events named (a matched syslog sender, or /log-sources/:id/ingest);
 * `senderIp` is the address a syslog batch arrived from. Either one pins the
 * count to one source.
 */
export interface SourceHealthCount {
  tenantId: string;
  agentType: string;
  count: number;
  sourceId?: string;
  senderIp?: string;
}

/** The accumulator key: the bare (tenant, agentType) group, narrowed to one source when the entry named it. */
export function sourceHealthKey(tenantId: string, agentType: string, sourceId?: string, senderIp?: string): string {
  const base = `${tenantId}::${agentType}`;
  if (sourceId) return `${base}::id:${sourceId}`;
  if (senderIp) return `${base}::ip:${senderIp}`;
  return base;
}

export type LogPriority = "critical" | "high" | "medium" | "low";

export interface BatchLogEntry extends Omit<InsertSecurityLog, "id"> {
  id?: string;
  priority?: LogPriority;
  _pgOnly?: boolean; // Internal: retry PG write after CH success without re-sending to CH
  /**
   * Internal, never persisted: the gate's security score for this entry, when
   * the producing path computed one (syslog worker scoring). Rides the queue
   * object so the live tail can offer threat-level filtering; both the COPY
   * and drizzle insert paths serialize explicit columns, so it never reaches
   * the database (same contract as priority/_pgOnly above).
   */
  _liveScore?: number;
  /**
   * Internal, never persisted (same contract as _liveScore): the address a
   * syslog batch arrived from, and the Log Sources row that matched it. The
   * source-health drain credits exactly that source with the count, instead
   * of every syslog source in the tenant.
   */
  _syslogSender?: string;
  _logSourceId?: string;
}

interface PriorityLane {
  buffer: BatchLogEntry[];
  maxSize: number;
  flushIntervalMs: number;
  timer: NodeJS.Timeout | null;
  lastFlushedAt: number;
  /** A flush for this lane is running. See the guard in flush(). */
  flushing: boolean;
  /** Ticks skipped because a flush was still running — a live backpressure signal. */
  skippedTicks: number;
}

interface BatchWriterStats {
  /** Flush ticks skipped because that lane's previous flush was still running. */
  flushSkippedTicks?: number;
  /**
   * Flushes that failed outright (database down, restarting, out of connections)
   * and had their batch re-queued or spilled.
   *
   * Exposed as a metric because the log line alone is not reachable by anything
   * that reports on the writer: a health endpoint, a capacity monitor, or a soak
   * harness could see a run where every event eventually landed and conclude the
   * database never wobbled — while the write path had been failing and retrying
   * throughout. "Everything arrived" and "nothing went wrong" are different
   * claims, and only the second one needs this counter to be honest.
   */
  flushErrors: number;
  /** ISO timestamp of the most recent flush failure, or "" if there has been none. */
  lastFlushErrorAt: string;
  /** Message of the most recent flush failure, truncated. */
  lastFlushError: string;
  /**
   * Batches whose ClickHouse insert failed and fell back to Postgres-primary.
   *
   * The fallback below is correct — rawPayload is kept in Postgres, so nothing is
   * lost — which is exactly why the failure needed a counter. A ClickHouse that
   * has been unreachable for a week produces no alert, no metric and no visible
   * symptom: every write still succeeds, and the only trace is a warn line per
   * batch. Meanwhile the long-range fan-out is quietly answering 90-day searches
   * out of a 7-day Postgres window.
   */
  clickhouseWriteFailures: number;
  /**
   * Events dropped from the ClickHouse tier during SPOOL REPLAY.
   *
   * Kept separate from clickhouseWriteFailures on purpose. That counter tracks
   * a RECOVERABLE failure: the flush falls back to Postgres-primary, keeps
   * rawPayload, and nothing is lost. This one is PERMANENT. The replay writes to
   * Postgres first and treats ClickHouse as best-effort — deliberately, because
   * throwing would replay the same batch forever and the spool is finite — so
   * the cursor advances and those events are absent from the raw store of record
   * for good. Conflating the two would report a permanent loss at the severity
   * of a retry.
   */
  clickhouseSpoolReplayDropped: number;
  /** Source-health aggregation keys dropped by the runaway-cardinality cap. */
  sourceHealthKeysDropped: number;
  /** Epoch ms of the most recent ClickHouse insert failure, 0 if never. */
  clickhouseLastFailureAt: number;
  totalEnqueued: number;
  totalWritten: number;
  totalDropped: number;
  /** PG-only retry rows released at lane capacity (data is in ClickHouse; PG metadata lost). */
  pgMetadataRetriesReleased: number;
  /** Timestamps outside the plausible window (before 1990 / >1 day ahead) coerced to now. */
  implausibleTimestampsClamped: number;
  totalBatches: number;
  avgBatchSize: number;
  eventsPerSecond: number;
  peakEps: number;
  lastFlushMs: number;
  queueDepths: Record<LogPriority, number>;
  // Zero-drop spool: events durably spilled to disk instead of dropped, and the
  // ONLY sanctioned loss — events evicted when the spool disk cap is physically
  // full. When the spool is enabled and disk is sufficient, totalDropped stays 0.
  totalSpooled: number;
  spoolDroppedDiskFull: number;
  /** Events that could not be JSON-serialized and so were never written. A real,
   *  permanent loss — retrying cannot help — and previously invisible: append()
   *  skipped them and reported success for the rest. (EX63-009) */
  spoolDroppedUnserializable: number;
  /** Journal segments a process left behind (it was killed) that were handed to the spool for replay. */
  journalSegmentsRecovered: number;
  /** Bytes of accepted-but-not-yet-stored events held in the write-ahead journal. */
  journalBytes: number;
  /** Events that could not be journaled (journal full or unwritable). Still processed, but a kill would lose them. */
  journalUnjournaled: number;
  spoolBytes: number;
  spoolEnabled: boolean;
}

/**
 * One entry -> one ClickHouse row.
 *
 * Extracted so the SPOOL REPLAY path writes the identical shape. It previously
 * did not write to ClickHouse at all: index.ts replayed durably-spooled events
 * through `storage.createSecurityLogBatch` (Postgres only), while the normal
 * flush below dual-writes. Every event that passed through the spool — i.e.
 * every event in flight during a crash, a restart, or a backpressure episode —
 * was therefore permanently absent from ClickHouse, which is the raw store of
 * record. Postgres keeps metadata and ages out fast, so those events vanished
 * for good, and the code above the replay call described it as "Zero-drop".
 *
 * Anything added here reaches both paths by construction, which is the point.
 */
// Custom-field map for the ClickHouse row. Sourced from normalizedPayload.labels
// — where the normalizer lands every parser-extracted custom field under the
// parser's own name (plus the residual k=v harvest) — because that is the one
// place both the direct-parse and the punt-lane entries agree on. Bounded like
// every other custom-field sink (32 keys, 512-char values); non-scalar values
// are dropped rather than stringified into "[object Object]".
export function toCustomFieldsMap(log: any): Record<string, string> {
  const labels = log?.normalizedPayload?.labels;
  const out: Record<string, string> = {};
  if (!labels || typeof labels !== "object") return out;
  let n = 0;
  for (const k of Object.keys(labels)) {
    if (n >= 32) break;
    const v = (labels as Record<string, unknown>)[k];
    if (typeof v !== "string" && typeof v !== "number") continue;
    const s = String(v);
    if (!s) continue;
    out[k] = s.slice(0, 512);
    n++;
  }
  return out;
}

/**
 * The normalized document as JSON text for the ClickHouse `normalized_payload`
 * column; '' when the entry has none. The hot tier stores the same object as
 * JSONB; this is what lets a document predicate (`where process.name = …`)
 * hold on the long-range tier instead of being dropped there.
 */
export function toNormalizedPayloadText(log: any): string {
  const np = log?.normalizedPayload;
  if (np == null || typeof np !== "object") return "";
  try { return JSON.stringify(np); } catch { return ""; }
}

export function toClickHouseRow(log: any) {
  return {
            // Carry the entry's id into ClickHouse so post-hoc AI enrichment can
            // target this exact row (enqueue() assigns a UUID id to every entry).
            id:          (log as any).id,
            tenant_id:   (log as any).tenantId ?? "",
            timestamp:   log.timestamp ?? new Date(),
            source:      log.source ?? "unknown",
            level:       log.level ?? "info",
            category:    log.category ?? "general",
            message:     log.message ?? "",
            source_ip:   (log as any).sourceIp ?? "",
            dest_ip:     (log as any).destinationIp ?? "",
            // Carry parsed port/protocol into ClickHouse. Once the CH insert
            // succeeds the PG rawPayload is nulled (CH becomes the store of
            // record), so omitting these here permanently lost the parsed network
            // fields — queries served from the CH tier returned port=0/protocol=''.
            port:        (log as any).port ?? 0,
            protocol:    (log as any).protocol ?? "",
            user:        (log as any).user ?? "",
            action:      (log as any).action ?? "",
            hostname:    log.source ?? "",
            raw_line:    JSON.stringify((log as any).rawPayload ?? {}),
            parser_used: (log as any).rawPayload?.parserUsed ?? "raw",
            custom_fields: toCustomFieldsMap(log),
            normalized_payload: toNormalizedPayloadText(log),
          };
}

/**
 * Group a flush batch for the ClickHouse insert by dedup token, stamping a
 * fresh token on entries that have never been sent (roadmap item 8).
 *
 * The token IS the batch id: one random UUID per first attempt, stamped on
 * every entry of that attempt as `_chToken`. A later flush that finds the
 * stamp re-sends exactly that group under exactly that token, so the engine's
 * insert_deduplication_token collapses the retry to a no-op — regardless of
 * row order and of the fresh rows that have since been queued around it. A
 * flush batch is normally one group (all fresh); after a re-queue it is two.
 *
 * `_chToken` rides the entry object like `_pgOnly` and `_liveScore`: the PG
 * writers serialize explicit columns, so it never reaches the database. It
 * also survives a spool spill, so the replay can honor it (see
 * replayFromSpoolDualWrite). Exported for the gate.
 */
export function groupByChDedupToken(entries: BatchLogEntry[]): Map<string, BatchLogEntry[]> {
  const groups = new Map<string, BatchLogEntry[]>();
  let fresh: string | null = null;
  for (const e of entries) {
    let tok = (e as any)._chToken as string | undefined;
    if (typeof tok !== "string" || !tok) {
      fresh ??= randomUUID();
      tok = fresh;
      (e as any)._chToken = tok;
    }
    const list = groups.get(tok);
    if (list) list.push(e); else groups.set(tok, [e]);
  }
  return groups;
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_spool_replay = cycleWatch("spool-replay", { limitMs: LONG_CYCLE_LIMIT_MS });
class BatchLogWriter {
  private static instance: BatchLogWriter;

  // In FAST_LANE mode: larger buffers (absorb multi-second bursts) and larger flush
  // intervals (accumulate 50k-200k row batches for maximum COPY throughput).
  // GLOBAL_QUEUE_MAX gates total in-memory usage across all lanes.
  private lanes: Record<LogPriority, PriorityLane> = {
    critical: { buffer: [], maxSize: FAST_LANE ? 200_000 : 50_000,  flushIntervalMs: FAST_LANE ? 100  : 10,  timer: null, lastFlushedAt: 0, flushing: false, skippedTicks: 0 },
    high:     { buffer: [], maxSize: FAST_LANE ? 400_000 : 100_000, flushIntervalMs: FAST_LANE ? 200  : 25,  timer: null, lastFlushedAt: 0, flushing: false, skippedTicks: 0 },
    medium:   { buffer: [], maxSize: FAST_LANE ? 800_000 : 250_000, flushIntervalMs: FAST_LANE ? 500  : 50,  timer: null, lastFlushedAt: 0, flushing: false, skippedTicks: 0 },
    low:      { buffer: [], maxSize: FAST_LANE ? 800_000 : 500_000, flushIntervalMs: FAST_LANE ? 1000 : 100, timer: null, lastFlushedAt: 0, flushing: false, skippedTicks: 0 },
  };

  private stats: BatchWriterStats = {
    totalEnqueued: 0,
    totalWritten: 0,
    totalDropped: 0,
    pgMetadataRetriesReleased: 0,
    implausibleTimestampsClamped: 0,
    totalBatches: 0,
    avgBatchSize: 0,
    eventsPerSecond: 0,
    peakEps: 0,
    lastFlushMs: 0,
    queueDepths: { critical: 0, high: 0, medium: 0, low: 0 },
    totalSpooled: 0,
    spoolDroppedDiskFull: 0,
    spoolDroppedUnserializable: 0,
    journalSegmentsRecovered: 0,
    journalBytes: 0,
    journalUnjournaled: 0,
    spoolBytes: 0,
    spoolEnabled: SPOOL_ENABLED,
    flushErrors: 0,
    lastFlushErrorAt: "",
    lastFlushError: "",
    clickhouseWriteFailures: 0,
    clickhouseSpoolReplayDropped: 0,
    sourceHealthKeysDropped: 0,
    clickhouseLastFailureAt: 0,
  };

  // ── Write-ahead journal ────────────────────────────────────────────────────
  // An entry in a lane is in memory only until its insert returns. A killed
  // process (SIGKILL, the OOM killer) used to take every lane with it. Each
  // queued entry is journaled, and marked done when it is stored or spooled;
  // what a dead process left is adopted by the spool on the next start and
  // replayed through the usual idempotent path (the entry already has its id).
  private journal: IngestJournal<BatchLogEntry> | null | undefined;
  private journalTokens = new WeakMap<object, number>();
  private journalToAdopt: string[] = [];
  private getJournal(): IngestJournal<BatchLogEntry> | null {
    if (this.journal !== undefined) return this.journal;
    this.journal = null;
    if (!JOURNAL_ENABLED) return null;
    const spool = this.getSpool();
    if (!spool) return null;
    const wid = parseInt(process.env.WORKER_INDEX ?? "0", 10) || 0;
    const ownership = createSpoolOwnership({
      root: path.join(SPOOL_DIR, "journal"), owner: spoolOwnerFromEnv(), workerId: wid, ttlMs: spoolLeaseTtlMs(),
      log: { info: (m) => writerLog.info(m), warn: (m) => writerLog.warn(m) },
    });
    const journal = createIngestJournal<BatchLogEntry>({ dir: ownership.dir, maxDiskMb: JOURNAL_MAX_DISK_MB, fsync: SPOOL_FSYNC === "always" ? "always" : "os" });
    this.journal = journal;
    // A journal directory whose instance is gone (shared volume) goes straight
    // to this spool: its segments are spool segments.
    ownership.start(spool);
    this.journalToAdopt = journal.takeLeftovers();
    if (this.journalToAdopt.length) {
      writerLog.warn(`[BatchWriter] ${this.journalToAdopt.length} journal segment(s) were left by a process that did not stop cleanly — replaying the events it had accepted and not yet stored`);
    }
    this.adoptJournalFiles();
    const t = setInterval(() => {
      // No in-process "stale" retry here: an entry that is neither stored nor
      // spooled is still in its lane, being retried on every tick, and handing
      // a second copy to the spool would store it twice in ClickHouse. What
      // this process never manages to store stays journaled for the next start.
      this.adoptJournalFiles();
      const st = journal.stats();
      if (st.lastError && st.lastError !== this.lastJournalError) writerLog.warn(`[BatchWriter] ingest journal: ${st.lastError} (${st.unjournaled} event(s) not journaled so far; they are still processed)`);
      this.lastJournalError = st.lastError;
    }, 30_000);
    t.unref?.();
    return journal;
  }
  private lastJournalError: string | null = null;
  /** Hand journal files to the spool. One that does not fit yet stays on disk and is tried again. */
  private adoptJournalFiles(): void {
    const spool = this.getSpool();
    if (!spool || this.journalToAdopt.length === 0) return;
    const waiting: string[] = [];
    let adopted = 0;
    for (const f of this.journalToAdopt) {
      if (spool.adoptSegment(f)) adopted++;
      else if (fs.existsSync(f)) waiting.push(f);
    }
    this.journalToAdopt = waiting;
    if (adopted) this.stats.journalSegmentsRecovered += adopted;
  }
  private journalDone(entries: readonly object[]): void {
    const j = this.journal;
    if (!j) return;
    for (const e of entries) {
      const t = this.journalTokens.get(e);
      if (t !== undefined) { j.done(t); this.journalTokens.delete(e); }
    }
  }
  /** What the journal holds, for the health surface. */
  journalStats(): IngestJournalStats | null { return this.journal ? this.journal.stats() : null; }

  // Lazily-created durable spool (per-worker dir to avoid SO_REUSEPORT races).
  private spool: IngestSpool<BatchLogEntry> | null = null;
  private lastSpoolHealthError: string | null = null;
  private getSpool(): IngestSpool<BatchLogEntry> | null {
    if (!SPOOL_ENABLED) return null;
    if (!this.spool) {
      const wid = parseInt(process.env.WORKER_INDEX ?? "0", 10) || 0;
      // On a volume several instances share (the Helm chart), the directory is
      // this instance's own — and a backlog whose instance is gone is adopted
      // here instead of being stranded (spoolOwnership.ts).
      const ownership = createSpoolOwnership({
        root: SPOOL_DIR, owner: spoolOwnerFromEnv(), workerId: wid, ttlMs: spoolLeaseTtlMs(),
        log: { info: (m) => writerLog.info(m), warn: (m) => writerLog.warn(m) },
      });
      this.spool = createIngestSpool<BatchLogEntry>({
        dir: ownership.dir,
        maxDiskMb: SPOOL_MAX_DISK_MB,
        segmentMaxBytes: SPOOL_SEGMENT_MB * 1024 * 1024,
        fsync: SPOOL_FSYNC,
        fsyncIntervalMs: fsyncIntervalFromEnv(),
      });
      ownership.start(this.spool);
    }
    return this.spool;
  }

  /**
   * Spill entries to the durable spool. Returns true if EVERY entry is durably
   * held; false when the spool is off, the append failed, or any entry was lost.
   *
   * The old contract was "true if appended > 0", which collapsed a PARTIAL
   * append to a whole-batch success. append() skips events JSON cannot
   * serialize, so a mixed batch returned {appended: 2, unserializable: 1} and
   * this reported `true` — after which callers cleared their buffers, and
   * shutdown/outage paths recorded the whole batch as durable. The events were
   * gone and no counter said so. The sibling forward-spool path
   * (ingestForwarder.shedOverflow) already checked `appended < overflow.length`
   * and counted the difference, which is the accounting model this now matches.
   * (EX63-009)
   */
  private spill(entries: BatchLogEntry[]): boolean {
    const spool = this.getSpool();
    if (!spool) return false;
    const { appended, dropped, unserializable } = spool.append(entries);
    if (dropped > 0) this.stats.spoolDroppedDiskFull += dropped;
    if (appended > 0) this.stats.totalSpooled += appended;
    // The spool does not say WHICH lines it refused, so a batch it took any of
    // is counted as spooled in the per-source ledger; the refusals are the
    // node-wide counters above (see server/ingestLedger.ts, what it cannot say).
    if (appended > 0) ledgerNoteEntries(entries, "spooled");
    if (unserializable > 0) {
      // A genuine, counted loss: the event cannot be represented on disk, so no
      // amount of retrying will spool it. Surfaced rather than swallowed.
      this.stats.spoolDroppedUnserializable += unserializable;
      writerLog.error(
        `${unserializable} event(s) in a ${entries.length}-event batch could not be serialized and were NOT spooled ` +
        `(${appended} were). These are lost; the batch is not fully durable.`,
      );
    }
    // Only "all of it reached the disk" is a durable spill. A caller that clears
    // its buffer on true must not do so while part of the batch never landed.
    // Unserializable events count AGAINST durability here (unlike the forward
    // spool, which has a per-tenant drop counter to record them against): this
    // returns a single boolean and it must not say "durable" about a batch that
    // lost an event.
    // In the spool is durable: the journal's copy of these is no longer needed.
    if (appended === entries.length) this.journalDone(entries);
    return appended === entries.length;
  }

  /**
   * Best-effort SYNCHRONOUS drain of every in-memory lane to the durable spool.
   * Called from the fatal uncaughtException path (index.ts) so a worker that is
   * about to exit(1) doesn't take its un-flushed, un-spilled batches down with it —
   * they replay on the next boot. The spool append is synchronous (appendFileSync),
   * so this completes before the process dies. No-op (returns 0) when the spool is
   * disabled — without it, in-memory data is inherently volatile by design.
   * Bounded and fully guarded: a crash handler must never itself throw or hang, so
   * it caps how much it writes and swallows any error.
   */
  spillPendingToSpoolSync(maxEvents = 500_000): number {
    try {
      if (!SPOOL_ENABLED) return 0;
      let pending: BatchLogEntry[] = [];
      for (const [priority, lane] of Object.entries(this.lanes) as [LogPriority, PriorityLane][]) {
        if (lane.buffer.length) {
          // concat, NOT push(...spread): lanes hold up to 800k entries and the
          // spread form throws RangeError above ~130k args (see the sibling
          // concat fixes in flush()). Inside this crash-drain the throw was caught
          // by the outer try→return 0, but splice(0) had ALREADY emptied the lane,
          // so every drained event was silently LOST — the exact opposite of this
          // method's purpose. Swap the buffer by reference and concat instead.
          const drained = lane.buffer;
          lane.buffer = [];
          this.stats.queueDepths[priority] = 0; // keep the depth stat honest after the drain
          pending = pending.length === 0 ? drained : pending.concat(drained);
        }
        if (pending.length >= maxEvents) break;
      }
      if (!pending.length) return 0;
      const slice = pending.length > maxEvents ? pending.slice(0, maxEvents) : pending;
      return this.spill(slice) ? slice.length : 0;
    } catch {
      return 0; // a crash handler must never throw
    }
  }

  // Sliding-window EPS counter (last 60 buckets × 1 s each)
  private epsBuckets: number[] = new Array(60).fill(0);
  private currentBucket = 0;
  private epsTimer!: NodeJS.Timeout;

  private running = false;

  private constructor() {
    this.startEpsCounter();
  }

  static getInstance(): BatchLogWriter {
    if (!BatchLogWriter.instance) {
      BatchLogWriter.instance = new BatchLogWriter();
    }
    return BatchLogWriter.instance;
  }

  /** Start periodic flush timers for all priority lanes */
  start(): void {
    if (this.running) return;
    this.running = true;
    for (const [priority, lane] of Object.entries(this.lanes) as [LogPriority, PriorityLane][]) {
      lane.timer = setInterval(() => {
        this.flush(priority).catch(err => writerLog.error(`[BatchWriter] setInterval flush error (${priority}): ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack }));
      }, lane.flushIntervalMs);
      if (lane.timer.unref) lane.timer.unref();
    }
    writerLog.info("[BatchWriter] Started — flush intervals: critical=10ms high=25ms medium=50ms low=100ms");
    // Before anything is queued: what a killed process left in its journal goes
    // to the spool now, so the boot replay that follows start() stores it.
    this.getJournal();
    // The host and user names Log Search suggests (server/observedValues.ts):
    // written on their own interval, never inside a flush.
    startObservedValuesWriter();
  }

  stop(): void {
    if (this.sourceHealthTimer) { clearTimeout(this.sourceHealthTimer); this.sourceHealthTimer = null; }
    this.running = false;
    for (const lane of Object.values(this.lanes)) {
      if (lane.timer) { clearInterval(lane.timer); lane.timer = null; }
    }
    if (this.epsTimer) clearInterval(this.epsTimer);
    stopObservedValuesWriter();
  }

  /**
   * Enqueue a log entry.
   * Returns true if accepted, false if the lane is at capacity (dropped).
   */
  private get totalQueueDepth(): number {
    return Object.values(this.lanes).reduce((sum, l) => sum + l.buffer.length, 0);
  }

  // In FAST_LANE mode, allow a larger global queue to absorb bursts while COPY
  // drains catch up. At 500k EPS the medium lane fills in ~3s at this limit.
  private static readonly GLOBAL_QUEUE_MAX = FAST_LANE ? 3_000_000 : 900_000;

  // Recursively strip NUL (U+0000) from a nested container. Returns the value,
  // mutating arrays/objects in place (same ownership contract as the rest of
  // normalize()). Depth-bounded so a pathological/self-referential payload can
  // never spin the hot path; Date/Buffer and other exotic objects enumerate to
  // nothing and pass straight through.
  private static stripNul(v: any, depth: number): any {
    return stripNulDeep(v, depth);
  }

  // Assign a stable id and coerce poison fields (timestamp/port). Run BEFORE the
  // capacity check so a spilled copy has a stable id (dedup on replay) and can't
  // sink a batch on replay.
  private normalize(entry: BatchLogEntry): void {
    if (!entry.id) (entry as any).id = randomUUID();
    // One spelling per category concept, whatever produced the row. The parser
    // folds `ai-platform` → `ai_platform` on the way out, but nine agent
    // categories (file-integrity, agent-tamper, compliance-sca, …) and every
    // server-built row reached this sink UNFOLDED, so the store held two
    // buckets per concept on the agent path and a filter for one missed the
    // other. This is the single point every such row passes through — the
    // parser path has already folded, so the call is idempotent there.
    if (typeof entry.category === "string") {
      const folded = foldLogCategory(entry.category);
      if (folded && folded !== entry.category) entry.category = folded;
    }
    // NUL-byte strip. PostgreSQL text/jsonb cannot store a NUL (\u0000), so a
    // NUL-bearing row aborts the fast COPY path, then the unnest insert, and is
    // finally DROPPED (dead-lettered) by the bisect isolator. An attacker who gets a
    // log line ingested with an embedded NUL (a crafted username/filename/URL with
    // %00) therefore silently deletes THAT exact event from the SIEM (anti-forensics),
    // and a NUL stream collapses ingest throughput for co-located logs. Strip NUL from
    // every top-level string field at this common sink so the data is kept and the
    // fast COPY path is preserved. The .includes() guard skips the replace for the
    // overwhelmingly-common clean line (cheap at high EPS).
    // NESTED containers count too. rawPayload / normalizedPayload are jsonb and
    // iocs is text[]: a NUL anywhere inside them is rejected by PostgreSQL just
    // as hard as a top-level one (jsonb: "unsupported Unicode escape sequence"
    // for the escape JSON.stringify emits; text[]: "invalid byte sequence
    // for encoding UTF8"). Stripping only the TOP-LEVEL string fields therefore
    // left the exact anti-forensics hole this guard exists to close — a crafted
    // %00 in a parsed field that the parser stashes under rawPayload still killed
    // COPY, then unnest, and the row was dead-lettered by the bisect isolator
    // while totalWritten counted it as persisted. Walk containers as well.
    stripNulFromRow(entry as any);
    // Timestamp guard. A missing timestamp defaults to now; an Invalid Date
    // (e.g. new Date("garbage") from a malformed agent/log timestamp) is truthy
    // but throws RangeError at Date.toISOString() during the bulk INSERT, failing
    // the ENTIRE batch. Coerce any unparseable timestamp to now.
    if (!entry.timestamp) {
      entry.timestamp = new Date();
    } else if (entry.timestamp instanceof Date) {
      if (isNaN(entry.timestamp.getTime())) entry.timestamp = new Date();
    } else {
      const d = new Date(entry.timestamp as any);
      entry.timestamp = isNaN(d.getTime()) ? new Date() : d;
    }
    // Plausibility window, enforced at the ONE place every receiver converges.
    // A valid-but-absurd timestamp is worse than an invalid one: ClickHouse
    // partitions by month and expires by `timestamp + TTL`, so a 1970 row (a
    // shipper with an unset clock) was deleted on the next TTL merge — after the
    // flush had already nulled its PG rawPayload — and a year-2200 row never
    // expires. The Beats receiver clamped the future only; Azure, CloudTrail and
    // the cloud API poller clamped nothing.
    {
      let ms = (entry.timestamp as Date).getTime();
      const now = Date.now();
      // Before the clamp below: what the source SAYS the time is, against now.
      noteClockSample(entry.tenantId, entry.source, ms, now);
      // A correction an administrator applied to this source (server/sourceClock.ts):
      // the time is shifted, and the time the source gave is kept with the event.
      const shift = clockCorrectionMs(entry.tenantId, entry.source, ms, now);
      if (shift !== 0) {
        (entry as any).rawPayload = { ...((entry as any).rawPayload ?? {}), originalTimestamp: new Date(ms).toISOString(), clockCorrectionSeconds: shift / 1000 };
        ms += shift; entry.timestamp = new Date(ms);
      }
      if (ms < MIN_PLAUSIBLE_EVENT_MS || ms > now + MAX_FUTURE_SKEW_MS) {
        this.stats.implausibleTimestampsClamped++;
        entry.timestamp = new Date(now);
      }
    }
    // Port int-overflow guard: a port beyond PG `integer` max (e.g. Palo Alto's
    // 2147483648 sentinel) fails the whole batch INSERT. Keep a valid in-range
    // port; drop only genuinely invalid values.
    const p = (entry as any).port;
    if (p !== undefined && p !== null) {
      const pn = Number(p);
      (entry as any).port = (Number.isFinite(pn) && pn >= 0 && pn <= 65535) ? pn : undefined;
    }
  }

  enqueue(entry: BatchLogEntry): boolean {
    const priority = this.classifyPriority(entry);
    const lane = this.lanes[priority];

    // Normalize FIRST so a spilled copy is stable + insertable on replay.
    this.normalize(entry);

    if (lane.buffer.length >= lane.maxSize || this.totalQueueDepth >= BatchLogWriter.GLOBAL_QUEUE_MAX) {
      // Zero-drop: spill this valid log to the durable spool rather than drop it.
      // A drop happens ONLY when the spool is disabled or physically out of disk.
      if (this.spill([entry])) { ledgerNote(entry.tenantId, entry.source, "accepted"); return true; }
      this.stats.totalDropped++;
      ledgerNote(entry.tenantId, entry.source, "accepted"); ledgerNote(entry.tenantId, entry.source, "dropped");
      return false;
    }

    // Pre-write hook: fires immediately for streaming correlation (sub-100ms detection).
    // Skipped in FAST_LANE — at 500k EPS the correlation overhead (even early-return)
    // would consume a meaningful fraction of the event loop budget.
    if (!FAST_LANE && this.preWriteCallback) this.preWriteCallback(entry);

    lane.buffer.push(entry);
    const journal = this.getJournal();
    if (journal) {
      const token = journal.append([entry])[0];
      if (token >= 0) this.journalTokens.set(entry, token);
    }
    this.stats.totalEnqueued++;
    ledgerNote(entry.tenantId, entry.source, "accepted");
    this.stats.queueDepths[priority] = lane.buffer.length;
    this.epsBuckets[this.currentBucket]++;

    // Eager flush when buffer hits half capacity to avoid tail-latency spikes
    if (lane.buffer.length >= lane.maxSize * 0.5) {
      setImmediate(() => this.flush(priority).catch(err => writerLog.error(`[BatchWriter] eager flush error (${priority}): ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack })));
    }

    return true;
  }

  /** Enqueue multiple entries at once (more efficient for batch HTTP ingest) */
  enqueueMany(entries: BatchLogEntry[]): { accepted: number; dropped: number } {
    let accepted = 0;
    let dropped = 0;
    for (const entry of entries) {
      if (this.enqueue(entry)) accepted++;
      else dropped++;
    }
    return { accepted, dropped };
  }

  private async flush(priority: LogPriority, force = false): Promise<void> {
    const lane = this.lanes[priority];
    if (lane.buffer.length === 0) return;

    // ONE flush per lane at a time.
    //
    // The lane timers fire on a fixed interval — 10ms for `critical` — and
    // flush() awaits BOTH the ClickHouse insert and the Postgres write. Any
    // latency above the interval (a merge storm, a slow disk, a failover, an
    // ordinary p99) means the next tick starts a second flush while the first
    // is still in its awaits, then a third, and so on without bound. Each
    // in-flight flush holds a batch and a connection, so the response to the
    // database being slow was to point MORE concurrency at it — the classic
    // feedback loop, and it tightens exactly during the incident traffic this
    // system exists to record.
    //
    // Skipping is safe and lossless: the buffer is not drained here, so the
    // rows simply stay queued for the next tick, and the enqueue path's own
    // caps and spool still bound growth. This mirrors `replayInFlight` below —
    // the same hazard, already solved once in this file for the spool.
    if (lane.flushing) { lane.skippedTicks++; return; }
    lane.flushing = true;
    try {
      await this.flushInner(priority, force, lane);
    } finally {
      lane.flushing = false;
    }
  }

  private async flushInner(priority: LogPriority, force: boolean, lane: PriorityLane): Promise<void> {

    // Adaptive batching: for medium/low lanes, defer flush if batch is too small
    // and we haven't waited too long. Critical/high lanes always flush immediately
    // (time-sensitive detection). This keeps batch sizes large for COPY efficiency.
    // `force` bypasses the deferral (graceful shutdown): otherwise a lane holding
    // <MIN_BATCH_SIZE entries flushed <MAX_WAIT_MS ago returns without writing and
    // those buffered logs are lost when the process exits — most likely during the
    // low-traffic windows when deploys are scheduled.
    if (!force && (priority === 'medium' || priority === 'low')) {
      const waitedMs = Date.now() - lane.lastFlushedAt;
      if (lane.buffer.length < MIN_BATCH_SIZE && waitedMs < MAX_WAIT_MS) {
        return; // keep accumulating — next interval will check again
      }
    }
    lane.lastFlushedAt = Date.now();

    // Atomic buffer swap — no splice, no array copy, zero GC pressure
    const batch = lane.buffer;
    lane.buffer = [];
    this.stats.queueDepths[priority] = 0;

    if (batch.length === 0) return;

    const t0 = Date.now();
    try {
      // Dual-write: ClickHouse for raw log storage (when enabled), PostgreSQL for metadata
      // Isolation: CH and PG failures are handled independently to prevent duplicates on retry.
      let chWritten = false;

      // _pgOnly is a PER-ENTRY flag: a prior flush already wrote these rows to
      // ClickHouse and only the PG metadata write must be retried. Retry
      // entries are PREPENDED onto the still-growing lane buffer (see the PG
      // failure path below), so a flush batch is routinely MIXED —
      // [pgOnly retries…, fresh logs…]. Sampling batch[0] misclassified the
      // whole batch: fresh logs sitting behind a pgOnly retry were skipped from
      // ClickHouse AND had their rawPayload nulled in PG, permanently losing the
      // raw log line (CH is the raw store; PG keeps metadata only). Partition by
      // the flag so only genuine retries skip CH.
      const freshEntries = batch.filter(log => (log as any)._pgOnly !== true);

      // One insert per dedup-token group (see groupByChDedupToken). A first
      // attempt is one group; a re-queued batch is its original group — sent
      // again under its original token, so the engine collapses it if the
      // first attempt actually landed — plus one group of genuinely new rows.
      // Success is tracked PER GROUP (`_chStored`), because with two groups the
      // first can land and the second fail: only rows that are actually in
      // ClickHouse may have their PG rawPayload nulled below.
      if (clickhouse.isEnabled && freshEntries.length > 0) {
        let storedGroups = 0, failedGroups = 0;
        for (const [token, group] of groupByChDedupToken(freshEntries)) {
          try {
            await clickhouse.insertLogs(group.map(log => toClickHouseRow(log)), { dedupToken: token });
            for (const e of group) (e as any)._chStored = true;
            storedGroups++;
          } catch (chErr: any) {
            failedGroups++;
            this.stats.clickhouseWriteFailures++;
            this.stats.clickhouseLastFailureAt = Date.now();
            writerLog.warn(`[BatchWriter] ClickHouse write failed (${priority}, ${group.length} rows), falling back to PG primary: ${chErr?.message}`);
          }
        }
        chWritten = storedGroups > 0 && failedGroups === 0;
      }

      // PostgreSQL write: null rawPayload only for rows whose raw line is
      // already durably in ClickHouse — the pgOnly retries (already there) and
      // the fresh rows whose group insert above succeeded. If CH is disabled or
      // a group's insert failed, those rows keep their payload so PG serves as
      // the raw store; genuine _pgOnly rows are still nulled since CH already
      // holds them. `_chToken`/`_chStored` are internal and never persisted.
      const pgBatch = batch.map(log =>
        ((log as any)._pgOnly === true || (log as any)._chStored === true)
          ? { ...log, rawPayload: null, _pgOnly: undefined, _chStored: undefined }
          : log
      );

      try {
        await (storage as any).createSecurityLogBatch(pgBatch);
      } catch (pgErr: any) {
        if (chWritten) {
          // Data is in CH but PG metadata lost — requeue with pgOnly flag so retry
          // writes to PG only and doesn't re-send to CH (no duplicates)
          writerLog.warn(`[BatchWriter] PG metadata sync failed after CH success (${priority}), requeueing for PG-only retry: ${pgErr?.message}`);
          let retryEntries: BatchLogEntry[] = pgBatch.map((log, i) => {
            const copy = { ...log, _pgOnly: true, priority } as BatchLogEntry;
            // The copy is what stays queued, so it carries the journal token.
            const t = this.journalTokens.get(batch[i]);
            if (t !== undefined) { this.journalTokens.set(copy, t); this.journalTokens.delete(batch[i]); }
            return copy;
          });
          // Bounded. This prepend used to be uncapped and skipped the spool: with
          // Postgres down and ClickHouse up, every flush swapped the whole lane out,
          // enqueue() refilled it during the await, PG failed again and the lot was
          // prepended — the lane grew by up to GLOBAL_QUEUE_MAX per failed cycle.
          // The rows ARE in ClickHouse; what is at risk is PG metadata only, so the
          // OLDEST retries beyond the lane's headroom are released and counted,
          // never fresh (un-persisted) events.
          const headroom = Math.max(0, lane.maxSize - lane.buffer.length);
          if (retryEntries.length > headroom) {
            const released = retryEntries.length - headroom;
            this.journalDone(retryEntries.slice(0, released));   // in ClickHouse: nothing left to recover
            retryEntries = retryEntries.slice(released);
            this.stats.pgMetadataRetriesReleased += released;
            writerLog.warn(`[BatchWriter] released ${released} PG-only retry row(s) (${priority}) — rows are in ClickHouse, PG metadata for them is lost; lane at capacity`);
          }
          // concat, not unshift(...spread): medium/low lanes routinely exceed the
          // ~65-125k-arg spread limit, and a RangeError here would escape to the
          // OUTER catch, which re-queues the ORIGINAL (un-tagged) batch → the next
          // flush re-sends it to ClickHouse (MergeTree, no id dedup) and PERMANENTLY
          // duplicates every row. Same fix already applied to the outer catch.
          lane.buffer = retryEntries.concat(lane.buffer);
          this.stats.queueDepths[priority] = lane.buffer.length;
          // These rows are NOT yet in PG — the _pgOnly retry will persist them on a
          // later flush. Return before the success accounting below, or totalWritten,
          // the SSE publishLog fan-out, source-health eventsReceived, and the AI
          // onFlushCallback all run now AND AGAIN when the retry lands — double-counting
          // every event and double-firing enrichment for PG-fail-after-CH-success.
          return;
        } else {
          throw pgErr; // PG-only path — propagate to outer catch for re-queue
        }
      }
      const elapsed = Date.now() - t0;

      this.stats.totalWritten += batch.length;
      ledgerNoteEntries(batch, "stored");
      this.journalDone(batch);
      this.stats.totalBatches++;
      this.stats.lastFlushMs = elapsed;

      // Running average batch size
      this.stats.avgBatchSize =
        (this.stats.avgBatchSize * (this.stats.totalBatches - 1) + batch.length) /
        this.stats.totalBatches;

      if (batch.length > 100) {
        writerLog.info(`[BatchWriter] Flushed ${batch.length} ${priority} logs in ${elapsed}ms`);
      }

      // Publish to the live log bus for SSE streaming.
      //
      // The old comment claimed this ran "only if subscribers exist". That was
      // true of the EMIT and false of the WORK: publishLog discards a
      // non-subscribed entry, but this loop had already allocated the object and
      // called Date.toISOString() to build it — per log, per batch, forever. The
      // steady state of a SIEM is that nobody is watching the live tail, so at
      // 500k EPS that was 500k wasted date-formats a second plus the garbage they
      // generate, on the hottest path in the product.
      //
      // Two gates, both cheap: one map-size check per FLUSH to skip the loop
      // entirely when no tenant is streaming, and the exact per-tenant predicate
      // publishLog itself applies before building each entry. Neither can drop a
      // publish that would previously have happened — hasLiveLogSubscribers IS
      // publishLog's own condition, and the global gate is an over-approximation.
      //
      // Still skipped entirely in FAST_LANE mode.
      publishBatchToLiveTail(batch);

      // The host and user names these logs carry, for Log Search's suggestions.
      // In memory only — a few property reads per log; the write is batched on
      // its own timer (server/observedValues.ts).
      noteStoredLogs(batch);

      // Source health tracking: update lastEventAt + eventsReceived for the sources
      // that contributed logs in this batch. Deferred via setImmediate — never blocks flush.
      // We group by (tenantId, sourceAgentType) because log.source is the originating
      // hostname (e.g. "web-server-01"), not the configured source name. We then map
      // sourceAgentType → the matching sourceType enum values on log_ingestion_sources.
      // Map sourceAgentType values to log_ingestion_sources.source_type enum values.
      // Keys cover both the "logical" agent type names set by syslogServer/routes
      // and the source_type values themselves (set by the API ingest endpoint).
      const AGENT_TO_SOURCE_TYPES: Record<string, string[]> = {
        // Logical names from syslogServer.ts
        syslog:      ["syslog_udp", "syslog_tcp", "syslog_tls"],
        // Source type names used by API ingest (/log-sources/:id/ingest)
        webhook:     ["webhook"],
        cloud_api:   ["cloud_api"],
        agent:       ["agent"],
        kafka:       ["kafka"],
        beats:       ["beats"],
        file_watch:  ["file_watch"],
        file:        ["file_watch"],
        // /api/logs/ingest uses "direct_api" — update all push-type sources
        direct_api:  ["webhook", "cloud_api", "agent"],
      };

      // Group by (tenantId, sourceAgentType, and the exact source when the
      // entry says which one it came from). A syslog row carries the address
      // that delivered it and the Log Sources row that matched that address
      // (syslogServer.stampSender); a /log-sources/:id/ingest row carries its
      // source id. With that, a count is credited to the device that sent it
      // — not to every source of the type (see flushSourceHealth).
      const agentCounts = new Map<string, SourceHealthCount>();
      for (const log of batch) {
        const agentType = (log as any).sourceAgentType ?? "unknown";
        const tid = (log as any).tenantId;
        if (!tid) continue;
        const sourceId: string | undefined = (log as any)._logSourceId ?? (log as any).sourceAgentId ?? undefined;
        const senderIp: string | undefined = agentType === "syslog" ? ((log as any)._syslogSender ?? undefined) : undefined;
        const key = sourceHealthKey(tid, agentType, sourceId, senderIp);
        const existing = agentCounts.get(key);
        if (existing) existing.count++;
        else agentCounts.set(key, { tenantId: tid, agentType, count: 1, ...(sourceId ? { sourceId } : {}), ...(senderIp ? { senderIp } : {}) });
      }

      // Accumulate; do NOT write per flush.
      //
      // This block used to issue a Postgres UPDATE on log_ingestion_sources on
      // EVERY flush, per (tenant, agentType) group. The critical lane flushes at
      // 50 ms, so that is up to 20 writes/sec per group per worker, multiplied by
      // worker count — continuous row churn on a small, hot table, with the bloat
      // and constant autovacuum that implies.
      //
      // Nothing consumes it at that resolution. sourceHealthMonitor runs every
      // FIVE MINUTES and its silence/dead thresholds are in minutes, so
      // lastEventAt needs minute granularity at worst. eventsReceived is a health
      // statistic; its only delta-reader is the cloud_api manual-poll path, and
      // cloud_api is liveness-only here (ENDPOINT_COUNTED), so the flush path
      // never touches that counter at all.
      //
      // Counts are summed in memory and written once per SOURCE_HEALTH_FLUSH_MS,
      // which preserves the total exactly while collapsing ~200 writes into one.
      // The window's cost is honest and bounded: an UNCLEAN crash loses up to
      // that window of eventsReceived increments. A graceful shutdown drains it.
      if (!FAST_LANE) {
        for (const v of agentCounts.values()) {
          const k = sourceHealthKey(v.tenantId, v.agentType, v.sourceId, v.senderIp);
          const acc = this.sourceHealthPending.get(k);
          if (acc) acc.count += v.count;
          // A count for a configured row is always kept: those keys are bounded
          // by the rows themselves. The cap is for the per-sender keys, which a
          // flood of spoofed UDP addresses could otherwise multiply.
          else if (this.sourceHealthPending.size < SOURCE_HEALTH_MAX_KEYS || v.sourceId) this.sourceHealthPending.set(k, { ...v });
          else this.stats.sourceHealthKeysDropped++;
        }
        this.armSourceHealthFlush();
      }

      // Post-write: feed high-value logs to AI analysis pipeline (async, non-blocking).
      // Skipped in FAST_LANE mode — the correlation engine would saturate the DB pool
      // with concurrent threshold checks at 500k EPS, which is already rate-limited
      // by _pendingThresholdChecks in realtimePipeline.ts.
      if (!FAST_LANE && this.onFlushCallback) {
        setImmediate(() => {
          Promise.resolve(this.onFlushCallback!(batch, priority)).catch(err =>
            writerLog.error(`[BatchWriter] onFlushCallback error (${priority}): ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack })
          );
        });
      }
    } catch (err: any) {
      const _cause = (err as any)?.cause?.message ?? '';
      this.stats.flushErrors++;
      this.stats.lastFlushErrorAt = new Date().toISOString();
      this.stats.lastFlushError = String(err?.message ?? err).slice(0, 200);
      writerLog.error(`[BatchWriter] Flush error (${priority}): ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
      // Re-queue failed batch (best-effort, capped to prevent memory explosion).
      // Math.max(0, ...) is load-bearing: lane.buffer can EXCEED maxSize (the
      // PG-fail-after-CH-success path prepends the whole retry batch uncapped),
      // making the headroom negative. A negative `requeued` skipped the requeue
      // AND turned `batch.slice(requeued)` into a "last N" slice, so the head of
      // the batch was neither requeued nor spooled — silent event loss in exactly
      // the DB-outage case the zero-drop design exists to cover. It also inflated
      // `overflow` past batch.length, over-reporting totalDropped and spuriously
      // tripping capacity->critical (readiness 503 + scale-out webhook).
      const requeued = Math.max(0, Math.min(batch.length, lane.maxSize - lane.buffer.length));
      if (requeued > 0) {
        // concat, not unshift(...spread): lanes hold up to 800k entries and the
        // spread form throws RangeError above ~65-125k args — inside this catch
        // that would lose the whole batch precisely during a DB outage.
        lane.buffer = batch.slice(0, requeued).concat(lane.buffer);
      }
      // Re-publish the depth. flush() zeroed queueDepths when it swapped the
      // buffer out; the requeue above puts the batch BACK, so leaving the stat at
      // 0 makes getStats() report an empty lane while it actually holds up to
      // maxSize un-persisted events — and during a DB outage that is exactly when
      // the lane is full, so enqueue() takes its early spill/drop return and never
      // refreshes the stat either. The observability dashboard and the /api SSE
      // ingest feed then show queueDepth 0 for the entire outage: the backlog that
      // is at risk is invisible precisely when an operator needs to see it.
      this.stats.queueDepths[priority] = lane.buffer.length;
      const overflow = batch.length - requeued;
      if (overflow > 0) {
        // Zero-drop: spill the remainder that didn't fit back into the lane to the
        // durable spool (this IS the DB-outage case) instead of dropping it.
        const tail = batch.slice(requeued);
        if (!this.spill(tail)) { this.stats.totalDropped += overflow; ledgerNoteEntries(tail, "dropped"); }
      }
    }
  }

  /** Register a callback for post-flush AI analysis. Called with the written batch. */
  onFlush(callback: (batch: BatchLogEntry[], priority: LogPriority) => void): void {
    if (this.onFlushCallback) {
      writerLog.warn("onFlushCallback overwritten — check for duplicate pipeline registrations");
    }
    this.onFlushCallback = callback;
  }
  
  private onFlushCallback: ((batch: BatchLogEntry[], priority: LogPriority) => void) | null = null;
  /** Per-(tenant, agentType) counts awaiting a coalesced source-health write. */
  private sourceHealthPending = new Map<string, SourceHealthCount>();
  private sourceHealthTimer: NodeJS.Timeout | null = null;

  /** Called synchronously for each log immediately when enqueued — before any batching delay. */
  onPreWrite(callback: (entry: BatchLogEntry) => void): void {
    this.preWriteCallback = callback;
  }
  private preWriteCallback: ((entry: BatchLogEntry) => void) | null = null;

  /** Flush all lanes immediately (e.g. on graceful shutdown) — force past the
   * medium/low adaptive-batch deferral so nothing buffered is left unwritten.
   *
   * Must WAIT OUT an in-flight timer flush, not skip past it: the lane timers
   * fire until stop(), so under load a lane is very likely mid-flush when
   * gracefulShutdown calls this — and flush()'s single-flight guard would
   * return immediately without draining the buffer. "The rows stay queued for
   * the next tick" is false at shutdown: there is no next tick, stop() and
   * process.exit follow, and with the spool disabled (the default) the skipped
   * lane's buffer was simply lost. Loop until the buffer is empty (requeues
   * from a failed flush included), bounded so a wedged DB can't hang shutdown. */
  async flushAll(): Promise<void> {
    const deadline = Date.now() + 10_000;
    await Promise.all(
      (Object.keys(this.lanes) as LogPriority[]).map(async (p) => {
        const lane = this.lanes[p];
        while ((lane.flushing || lane.buffer.length > 0) && Date.now() < deadline) {
          if (lane.flushing) {
            await new Promise((r) => setTimeout(r, 25));
            continue;
          }
          try {
            await this.flush(p, true);
          } catch (err: any) {
            writerLog.warn(`[BatchWriter] shutdown flush failed for ${p}: ${err?.message ?? String(err)}`);
            break; // rows stay buffered; spillAllLanes may still persist them
          }
        }
        if (lane.buffer.length > 0) {
          writerLog.warn(`[BatchWriter] shutdown left ${lane.buffer.length} ${p} rows buffered (flush deadline/failed) — spool spill is their last chance`);
        }
      })
    );
    // Drain the coalesced source-health counters too, so the only way to lose a
    // window's worth of eventsReceived is an UNCLEAN exit. flushAll is what
    // gracefulShutdown calls, and the lane flushes above may have just added to
    // this map — draining after them, not before, is what makes it complete.
    await this.flushSourceHealth().catch((e: any) =>
      writerLog.warn(`source-health drain failed on shutdown: ${e?.message ?? String(e)}`));
    // Everything that was stored is done in the journal; close its open segment
    // so a clean stop leaves nothing for the next start to replay. Entries the
    // drain could not store stay journaled.
    this.journal?.checkpoint();
    // …and what the stop spilled to the spool reaches the disk before the process ends.
    this.spool?.sync();
  }

  /**
   * Record events the spool replay could not put into ClickHouse.
   *
   * The replay calls clickhouse.insertLogs() directly rather than going through
   * flush(), so it never reached the counter in the flush catch — the ONE path
   * where a ClickHouse failure is permanent was the one path with no metric.
   */
  recordSpoolReplayClickHouseLoss(events: number): void {
    if (!Number.isFinite(events) || events <= 0) return;
    this.stats.clickhouseSpoolReplayDropped += events;
    this.stats.clickhouseLastFailureAt = Date.now();
  }

  /**
   * Write the accumulated source-health counters.
   *
   * Runs on a timer rather than per flush; `count` is the SUM over the window,
   * so the totals land identically with a fraction of the writes. A count
   * that names its source (a syslog sender or matched row, an /:id/ingest
   * source) updates that source only; the self-counted / liveness-only split
   * and the disabled/paused guards hold for the rest.
   */
  private async flushSourceHealth(): Promise<void> {
    if (this.sourceHealthTimer) { clearTimeout(this.sourceHealthTimer); this.sourceHealthTimer = null; }
    if (this.sourceHealthPending.size === 0) return;
    const drained = this.sourceHealthPending;
    this.sourceHealthPending = new Map();

    const AGENT_TO_SOURCE_TYPES: Record<string, string[]> = {
      syslog:      ["syslog_udp", "syslog_tcp", "syslog_tls"],
      webhook:     ["webhook"],
      cloud_api:   ["cloud_api"],
      agent:       ["agent"],
      kafka:       ["kafka"],
      beats:       ["beats"],
      file_watch:  ["file_watch"],
      file:        ["file_watch"],
      direct_api:  ["webhook", "cloud_api", "agent"],
    };

      // eventsReceived is incremented PER SOURCE ID at ingest time by the API/poller
      // paths. The /api/siem/log-sources/:id/ingest endpoint counts eventsReceived for
      // the exact sourceId for ANY source type and tags the entries with
      // sourceAgentType = the source's exact sourceType (webhook/cloud_api/agent/kafka/
      // beats/file_watch). For those "self-counted" aggregation KEYS the flush must be
      // liveness-only — otherwise eventsReceived is double-counted AND fanned across
      // every sibling source of the type (previously only webhook/cloud_api were
      // excluded, so beats/kafka/file_watch/agent ingesting via /ingest were counted
      // twice). The generic push keys (direct_api → /api/logs/ingest, syslog) do NOT
      // count at ingest, so their fanned types ARE flush-counted here — except the
      // members that self-count via their own /ingest (webhook/cloud_api), which stay
      // liveness-only within those buckets (this is why the split is by sourceType for
      // the non-self-counted keys, not a blanket exclude — a blanket exclude of "agent"
      // would zero direct_api's legitimate agent count).
      const SELF_COUNTED_KEYS = new Set(["webhook", "cloud_api", "agent", "kafka", "beats", "file_watch"]);
      const ENDPOINT_COUNTED = new Set(["webhook", "cloud_api"]);
      // AWAITED: flushAll() relies on this function completing its UPDATEs —
      // gracefulShutdown calls process.exit right after, so a fire-and-forget
      // Promise.all here lost up to a full coalescing window of eventsReceived
      // on a CLEAN shutdown (the comments elsewhere claim only an unclean crash
      // can do that). The .catch keeps failure behavior identical.
      await Promise.all(
        Array.from(drained.values()).flatMap(({ tenantId, agentType, count, sourceId, senderIp }) => {
          const sourceTypes = AGENT_TO_SOURCE_TYPES[agentType];
          if (!sourceTypes?.length) return [];
          const at = new Date();
          const enabledHere = and(
            eq(logIngestionSources.tenantId, tenantId),
            eq(logIngestionSources.isEnabled, true),
            sql`${logIngestionSources.status} != 'paused'`,
          );

          // Syslog: the device that sent these events, and only it. Its batch
          // named the Log Sources row that matched the sender (sourceId) or,
          // with no row matching yet, the sender's address — the address an
          // auto-discovered or registered syslog row carries. This used to
          // add the count to EVERY enabled syslog source in the tenant and
          // mark all of them active: five devices meant five rows each
          // claiming the tenant's whole syslog volume, and a device that had
          // gone silent kept reading "active" while its neighbours spoke.
          // A count that names no source credits none.
          if (agentType === "syslog") {
            if (!sourceId && !senderIp) return [];
            const target = sourceId
              ? eq(logIngestionSources.id, sourceId)
              : and(inArray(logIngestionSources.sourceType as any, sourceTypes), eq(logIngestionSources.sourceIp, senderIp!));
            // The rolling hour the list's events-per-second is read from
            // (GET /log-sources: eventsLastHour over the window's age), kept
            // the way the HTTP ingest paths keep it.
            const windowOpen = sql`${logIngestionSources.hourlyWindowStart} IS NOT NULL AND ${logIngestionSources.hourlyWindowStart} > ${new Date(at.getTime() - 3_600_000)}`;
            return [db.update(logIngestionSources)
              .set({
                lastEventAt: at,
                eventsReceived: sql`COALESCE(${logIngestionSources.eventsReceived}, 0) + ${count}`,
                eventsLastHour: sql`CASE WHEN ${windowOpen} THEN COALESCE(${logIngestionSources.eventsLastHour}, 0) + ${count} ELSE ${count} END`,
                hourlyWindowStart: sql`CASE WHEN ${windowOpen} THEN ${logIngestionSources.hourlyWindowStart} ELSE ${at} END`,
                status: "active",
                errorMessage: null,
                updatedAt: at,
              })
              .where(and(enabledHere, target))];
          }

          // An entry that named its row (/log-sources/:id/ingest) was counted
          // for that row at ingest; storing it confirms THAT row is alive —
          // not its siblings of the same type.
          if (sourceId && SELF_COUNTED_KEYS.has(agentType)) {
            return [db.update(logIngestionSources)
              .set({ lastEventAt: at, status: "active", errorMessage: null, updatedAt: at })
              .where(and(enabledHere, eq(logIngestionSources.id, sourceId)))];
          }

          const selfCounted = SELF_COUNTED_KEYS.has(agentType);
          const counted = selfCounted ? [] : sourceTypes.filter((t) => !ENDPOINT_COUNTED.has(t));
          const livenessOnly = selfCounted ? sourceTypes : sourceTypes.filter((t) => ENDPOINT_COUNTED.has(t));
          // Never light up a DISABLED source (audit F8): a disabled source must not
          // transition to 'active' or accrue counters just because another source of
          // the same type ingested. Only enabled, non-paused sources get updates.
          const whereFor = (types: string[]) => and(
            eq(logIngestionSources.tenantId, tenantId),
            inArray(logIngestionSources.sourceType as any, types),
            eq(logIngestionSources.isEnabled, true),
            sql`${logIngestionSources.status} != 'paused'`,
          );
          const updates: Array<Promise<unknown>> = [];
          if (counted.length) {
            updates.push(db.update(logIngestionSources)
              .set({
                lastEventAt: new Date(),
                eventsReceived: sql`COALESCE(${logIngestionSources.eventsReceived}, 0) + ${count}`,
                status: "active",
                errorMessage: null,
                updatedAt: new Date(),
              })
              .where(whereFor(counted)));
          }
          if (livenessOnly.length) {
            updates.push(db.update(logIngestionSources)
              .set({
                lastEventAt: new Date(),
                status: "active",
                errorMessage: null,
                updatedAt: new Date(),
              })
              .where(whereFor(livenessOnly)));
          }
          return updates;
        })
      ).catch((healthErr: any) => {
        writerLog.warn(`Source health update failed: ${healthErr?.message ?? String(healthErr)}`, { stack: healthErr?.stack });
      });
  }

  /** Arm the coalescing timer if it is not already running. */
  private armSourceHealthFlush(): void {
    if (this.sourceHealthTimer) return;
    this.sourceHealthTimer = setTimeout(() => { void this.flushSourceHealth(); }, SOURCE_HEALTH_FLUSH_MS);
    this.sourceHealthTimer.unref?.();
  }

  getStats(): BatchWriterStats {
    // Refresh live spool depth (cheap — cached in the spool, no fs touch).
    this.stats.spoolBytes = this.spool ? this.spool.sizeBytes() : 0;
    const js = this.journal ? this.journal.stats() : null;
    this.stats.journalBytes = js ? js.bytes : 0;
    this.stats.journalUnjournaled = js ? js.unjournaled : 0;
    // Skipped flush ticks are the earliest honest signal that the write path is
    // slower than its own cadence. Surfaced rather than kept internal: a lane
    // silently skipping ticks looks identical to a healthy idle lane from the
    // outside, and the difference is whether the database is keeping up.
    this.stats.flushSkippedTicks =
      (Object.values(this.lanes) as PriorityLane[]).reduce((n, l) => n + l.skippedTicks, 0);
    return { ...this.stats };
  }

  /** True when there are durably-spooled events awaiting replay. */
  hasSpooledData(): boolean {
    const spool = this.getSpool();
    return !!spool && spool.hasData();
  }

  /**
   * Drain all in-heap lanes to the durable spool. Called on graceful shutdown so
   * queued-but-unwritten logs survive the restart (replayed at boot). No-op when
   * the spool is disabled — in that case the caller should flush to the DB first.
   */
  spillAllLanes(): number {
    if (!SPOOL_ENABLED) return 0;
    let spilled = 0;
    for (const lane of Object.values(this.lanes)) {
      if (lane.buffer.length === 0) continue;
      const batch = lane.buffer;
      lane.buffer = [];
      if (this.spill(batch)) spilled += batch.length;
      else lane.buffer = batch; // spill failed (disk full) — keep in heap for the flush
    }
    return spilled;
  }

  /** Acknowledged events still held in lane buffers — the shutdown backlog.
   *  Non-zero AFTER flushAll()+spillAllLanes() means those acked events are
   *  about to be lost; the graceful-shutdown path uses this to refuse a clean
   *  exit code (B42-P1-01). */
  pendingBufferedCount(): number {
    return this.totalQueueDepth;
  }

  /**
   * Replay durably-spooled events into storage via the provided idempotent
   * writer (must use ON CONFLICT (id) DO NOTHING so a crash mid-replay can't
   * create duplicate rows). Writes straight to storage — NEVER back through
   * enqueue() — so a saturated lane can't block its own drain. At-least-once:
   * a segment is ack'd (and deleted) only after its write succeeds.
   */
  async replayFromSpool(
    writeBatch: (logs: BatchLogEntry[]) => Promise<void>,
    opts?: { batchSize?: number; maxBatches?: number },
  ): Promise<{ replayed: number }> {
    // Serialized against itself. nextBatch() reads at the spool cursor WITHOUT
    // advancing it — only ack() advances — so two overlapping replays hand the
    // SAME events to the writer twice and then both ack, jumping the cursor by
    // two batch-widths and skipping everything in between before the segment is
    // deleted. The idempotent writer makes the duplicate harmless; the SKIP is
    // silent data loss.
    //
    // The callers are independent and cannot see each other: boot replay
    // (index.ts, unbounded) and the capacity monitor's freed-capacity edge
    // (every CAPACITY_SAMPLE_MS, default 5s). A node recovering a large spool at
    // boot is therefore all but guaranteed to have a capacity tick land mid-
    // replay — precisely the crash-recovery path this spool exists to serve. The
    // guard belongs here rather than in each caller, so a future third caller is
    // safe by construction.
    if (_watch_spool_replay.busy(this.replayInFlight)) return { replayed: 0 };
    this.replayInFlight = true;
    try {
      return await this.replayFromSpoolInner(writeBatch, opts);
    } finally {
      this.replayInFlight = false;
    }
  }

  private replayInFlight = false;

  /**
   * The canonical spool-replay writer — DUAL-write, exactly like the normal
   * flush path. Both callers (boot replay in index.ts and the capacity
   * monitor's freed-capacity edge) must use THIS, not a hand-rolled writer:
   * the capacity path used to replay into Postgres only, so every event that
   * spilled during an ordinary backpressure episode (no restart involved) was
   * permanently absent from ClickHouse — and once hot→warm nulled rawPayload,
   * the raw line existed nowhere.
   *
   * Postgres first: it carries the idempotent ON CONFLICT id, so a partially
   * applied replay re-presents the same rows harmlessly. ClickHouse after, and
   * best-effort: a CH outage must not stall spool drain (the spool is finite
   * and back-pressures ingest) — but it IS counted, because the cursor advances
   * and those events are then permanently absent from the CH tier.
   *
   * `_pgOnly` entries are excluded from the ClickHouse leg: they are
   * PG-fail-after-CH-success retries whose rows are ALREADY in ClickHouse, and
   * MergeTree has no id dedup — re-inserting them duplicates rows permanently.
   */
  async replayFromSpoolDualWrite(opts?: { batchSize?: number; maxBatches?: number }): Promise<{ replayed: number }> {
    return this.replayFromSpool(async (logs) => {
      await (storage as any).createSecurityLogBatch(logs, { idempotent: true });
      // `_chStored` rows landed in ClickHouse before they were spilled (a
      // group whose insert succeeded, then re-queued and overflowed); a replay
      // may run hours later, past the engine's dedup window, so they are
      // excluded outright rather than trusted to the token. The rest go in
      // under their original token when they carry one (a group whose insert
      // never got an answer), else under a fresh one per replay batch.
      const chLogs = logs.filter((l: any) => l._pgOnly !== true && l._chStored !== true);
      if (clickhouse.isEnabled && chLogs.length) {
        for (const [token, group] of groupByChDedupToken(chLogs)) {
          await clickhouse.insertLogs(group.map((l) => toClickHouseRow(l)), { dedupToken: token }).catch((e: any) => {
            this.recordSpoolReplayClickHouseLoss(group.length);
            writerLog.error(`Spool replay: ClickHouse write failed for ${group.length} events — they are PERMANENTLY absent from the ClickHouse tier (Postgres has them): ${e?.message ?? String(e)}`);
          });
        }
      }
    }, opts);
  }

  private async replayFromSpoolInner(
    writeBatch: (logs: BatchLogEntry[]) => Promise<void>,
    opts?: { batchSize?: number; maxBatches?: number },
  ): Promise<{ replayed: number }> {
    const spool = this.getSpool();
    if (!spool || !spool.hasData()) return { replayed: 0 };
    const size = opts?.batchSize && opts.batchSize > 0 ? opts.batchSize : 5000;
    // Bound the number of segments drained per call. Boot replay leaves this
    // unset (drain everything at once), but the runtime capacity-monitor trigger
    // caps it so a large spool is replayed GRADUALLY across sample ticks rather
    // than in one burst that competes with live ingest.
    const maxBatches = opts?.maxBatches && opts.maxBatches > 0 ? opts.maxBatches : Infinity;
    let replayed = 0;
    let batches = 0;
    while (spool.hasData() && batches < maxBatches) {
      const b = spool.nextBatch(size);
      if (!b) break;
      if (b.events.length === 0) { b.ack(); continue; }
      // If this throws (DB still down), we do NOT ack → the same segment is
      // retried next call. No loss.
      await writeBatch(b.events);
      ledgerNoteEntries(b.events as any, "replayed");
      b.ack();
      // Replayed events never went through the flush publish (they spilled to
      // the spool instead), so publish them to the live tail here — otherwise
      // every event accepted during a back-pressure episode is silently absent
      // from Live Logs (B48-UI-P1-03).
      publishBatchToLiveTail(b.events);
      replayed += b.events.length;
      batches++;
    }
    if (replayed > 0) writerLog.info(`[BatchWriter] replayed ${replayed} spooled events into storage`);
    // A segment the disk would not read, or would not delete, is kept and
    // retried by the spool; say so — once per distinct error — rather than let
    // "nothing left to replay" stand for it.
    const health = spool.health();
    if (health.lastError && health.lastError !== this.lastSpoolHealthError && (health.unreadableSegments > 0 || health.undeletedSegments > 0)) {
      this.lastSpoolHealthError = health.lastError;
      writerLog.error(`[BatchWriter] ingest spool I/O problem — ${health.unreadableSegments} segment(s) unreadable (kept, will be retried), ${health.undeletedSegments} delivered segment(s) not yet deleted (${health.undeletedBytes} bytes): ${health.lastError}`);
    }
    return { replayed };
  }

  // ── Private helpers ────────────────────────────────────────────────────

  private classifyPriority(entry: BatchLogEntry): LogPriority {
    if (entry.priority) return entry.priority;
    switch (entry.level) {
      case "error":  return "critical";
      case "warn":   return "high";
      case "info":   return "medium";
      default:       return "low";
    }
  }

  private startEpsCounter(): void {
    this.epsTimer = setInterval(() => {
      this.currentBucket = (this.currentBucket + 1) % 60;
      this.epsBuckets[this.currentBucket] = 0;

      const eps = this.epsBuckets.reduce((a, b) => a + b, 0) / 60;
      this.stats.eventsPerSecond = Math.round(eps);
      if (eps > this.stats.peakEps) this.stats.peakEps = Math.round(eps);
    }, 1000);
    if (this.epsTimer.unref) this.epsTimer.unref();
  }
}

export const batchLogWriter = BatchLogWriter.getInstance();
