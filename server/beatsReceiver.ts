/**
 * Elastic Beats receiver — native Lumberjack v2 (and v1) protocol server.
 *
 * `beats` has been a first-class value in the log-source enum (shared/schema.ts)
 * and in the EPS accounting map (batchLogWriter.ts AGENT_TO_SOURCE_TYPES) since
 * the beginning — but nothing in the tree ever bound a Lumberjack socket. The
 * label existed only in the demo seeders. A Filebeat/Winlogbeat/Metricbeat user
 * had to abandon their existing `output.logstash` block and reconfigure to an
 * HTTP output, which loses the two things Beats users actually depend on:
 * at-least-once delivery via the ACK handshake, and the registry-based resume
 * that the ACK drives. This module implements the real protocol.
 *
 * WIRE FORMAT (each frame is [version:1][type:1][payload]):
 *   'W' window   payload = uint32 window size — the client announces how many
 *                events it will push before it expects an ACK.
 *   'C' compressed
 *                payload = uint32 compressed length + zlib-DEFLATE bytes that
 *                inflate to A STREAM OF MORE FRAMES (parsed recursively). This
 *                is the common case: libbeat compresses by default
 *                (`compression_level: 3` in the logstash output).
 *   'J' json     payload = uint32 seq + uint32 json length + the JSON document.
 *   'D' data     v1 legacy key/value: uint32 seq + uint32 pair count, then
 *                (uint32 keylen, key, uint32 vallen, value) pairs. Still emitted
 *                by old shippers and by anything speaking the original
 *                lumberjack (jordansissel) protocol.
 *   'A' ack      SERVER→CLIENT: [version]['A'][uint32 highest seq processed].
 *
 * THE ACK IS THE WHOLE CONTRACT. libbeat BLOCKS the publisher pipeline until the
 * batch is acked (see logstash/async.go / sync.go) — so:
 *   - a missing or short ACK stalls the shipper permanently (the file's registry
 *     offset never advances; the operator sees "connection ok, no data");
 *   - an ACK sent BEFORE the events are durably handed to the pipeline is a
 *     silent-loss bug: Filebeat advances its registry and deletes/rotates past
 *     data we never persisted. There is no way to get it back.
 * Therefore we ACK strictly AFTER processIngestedLogs() resolves, and on ANY
 * failure we destroy the connection WITHOUT acking so the shipper reconnects and
 * replays the batch. Never a silent no-op that looks like it worked.
 *
 * STREAMING PARSER. TCP hands us arbitrary chunk boundaries: a frame is routinely
 * split across two `data` events, and one `data` event routinely carries several
 * frames plus half of the next. The parser therefore consumes only COMPLETE
 * frames from a per-connection buffer and leaves the tail for the next chunk.
 * Every declared uint32 length is bounded before it is used to slice or allocate
 * — a corrupt/hostile length field (0xFFFFFFFF) must not turn into a 4 GiB
 * allocation, and a 1 KB zlib payload must not be allowed to inflate to 10 GiB.
 * Inflation is capped with zlib's own `maxOutputLength` (a hard zip-bomb stop),
 * and the connection buffer itself is capped so a client that never completes a
 * frame is disconnected instead of growing our heap.
 *
 * TRUST BOUNDARY. This listener accepts unauthenticated TCP by default, exactly
 * like the syslog listener, and resolves the tenant the same way (Log Sources row
 * matched by device IP/CIDR → that row's tenant; otherwise the default tenant).
 * On top of that it supports optional TLS (server cert, optional mTLS client-CA)
 * and an optional shared token carried in a Beats `fields.*` entry, which may be
 * an ExSIEM API key or agent token (resolving the tenant directly, the same
 * credential /api/logs/ingest and the HEC receiver accept). The token is STRIPPED
 * from the document before it becomes rawPayload — otherwise every ingested event
 * would contain a live credential in the searchable log store.
 *
 * Env:
 *   BEATS_ENABLED=false        disable the listener entirely (default: enabled)
 *   BEATS_PORT=5044            listen port (Logstash's canonical beats port)
 *   BEATS_BIND=0.0.0.0
 *   BEATS_TLS=true             wrap in TLS
 *   BEATS_TLS_CERT_PATH / BEATS_TLS_KEY_PATH   (default: server/tlsCert paths)
 *   BEATS_TLS_CLIENT_CA        path to a CA bundle → require + verify client certs (mTLS)
 *   BEATS_SHARED_TOKEN         static token; implies BEATS_REQUIRE_TOKEN=1
 *   BEATS_REQUIRE_TOKEN=1      reject connections whose events carry no valid token
 *   BEATS_TOKEN_FIELD          field name carrying the token (default exsiem_token)
 *   BEATS_REQUIRE_SOURCE_MATCH=1  reject shippers with no Log Sources row (mirrors
 *                              SYSLOG_REQUIRE_SOURCE_MATCH)
 *   BEATS_MAX_CONNS / BEATS_MAX_CONNS_PER_IP
 *
 * #StumpIndustriesLLC;)
 */

import { setHealthFact } from "./nodeHealth";
import net from "net";
import tls from "tls";
import zlib from "zlib";
import { readFileSync } from "fs";
import { createHash, randomUUID, timingSafeEqual } from "crypto";
import { createChildLogger } from "./logger";
import { storage } from "./storage";
import { cachedIngestLookup } from "./ingestAuthCache";
import { batchLogWriter } from "./batchLogWriter";
import { lookupSourceConfig, startSourceConfigCache } from "./sourceConfigCache";
import { resolveCertPaths } from "./tlsCert";
import { DEFAULT_TENANT_ID } from "@shared/schema";
import { structuredRecordFields } from "./lib/structuredRecord";
import { processIngestedLogs, authorizeIngestApiKey, type IngestableLog } from "./routes";
import { normalizeLevel } from "./parsers/common";
import { REUSE_PORT } from "./lib/reusePort";

const log = createChildLogger("beats");

// ── Protocol constants ───────────────────────────────────────────────────────

const VER_1 = 0x31; // '1' — original lumberjack
const VER_2 = 0x32; // '2' — lumberjack v2 (everything modern)

const FRAME_WINDOW = 0x57; // 'W'
const FRAME_COMPRESSED = 0x43; // 'C'
const FRAME_JSON = 0x4a; // 'J'
const FRAME_DATA = 0x44; // 'D'
const FRAME_ACK = 0x41; // 'A'

// ── Bounds ───────────────────────────────────────────────────────────────────
// Every one of these exists because the corresponding field is an attacker- (or
// corruption-) controlled uint32 read straight off the wire. Without them a
// single 6-byte frame header can request a multi-gigabyte allocation.

/** Largest compressed 'C' payload we will buffer. libbeat's default bulk_max_size
 *  is 2048 events; even at 8 KB/event that compresses far below this. */
const MAX_COMPRESSED_BYTES = 16 * 1024 * 1024;
/** Hard zip-bomb stop: zlib refuses to produce more than this from one frame. */
const MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024;
/** Per-connection accumulation cap. Must exceed MAX_COMPRESSED_BYTES + a frame
 *  header, otherwise a legitimate maximum-size compressed frame could never be
 *  assembled across chunks and we would disconnect a well-behaved shipper. */
const MAX_CONN_BUFFER = MAX_COMPRESSED_BYTES + 8 * 1024 * 1024;
/**
 * Frame-assembly memory summed across EVERY connection.
 *
 * MAX_CONN_BUFFER alone is a per-connection limit, and the connection caps are
 * generous by design (2000 global / 64 per IP), so the per-connection bound
 * multiplies out to ~48 GiB of legal heap on a listener that accepts
 * unauthenticated TCP by default. Nothing has to be malformed to get there:
 * 2000 peers each half-way through a large compressed frame is enough. This is
 * the ceiling that actually protects the process; a connection that would push
 * the total over it is closed (without an ack, so its batch is replayed) rather
 * than served.
 */
const MAX_TOTAL_BUFFER = Math.max(
  MAX_CONN_BUFFER,
  (parseInt(process.env.BEATS_MAX_TOTAL_BUFFER_MB ?? "", 10) || 512) * 1024 * 1024,
);
/** Largest single JSON document / KV value. */
const MAX_EVENT_BYTES = 16 * 1024 * 1024;
/** Cap on the announced window. libbeat never exceeds a few thousand. */
const MAX_WINDOW_SIZE = 200_000;
/** v1 'D' frames: bound the pair count and key size before looping on them. */
const MAX_KV_PAIRS = 4096;
const MAX_KV_KEY_BYTES = 4096;
/** A decompressed stream of minimal frames could otherwise yield millions of
 *  events from one 16 MB frame; bound what a single parse round may produce. */
const MAX_EVENTS_PER_PARSE = 200_000;
/**
 * Frame and batch caps for ONE parse round.
 *
 * MAX_EVENTS_PER_PARSE alone does not bound this parser, because the cheapest
 * frames carry no events at all. A 'W' frame is six bytes and a 64 MiB inflated
 * payload therefore holds ~11 million of them — and every one allocates a fresh
 * ParsedBatch ({events: [], window, version}) that MAX_EVENTS_PER_PARSE never
 * sees, because ctx.totalEvents stays at zero the whole time. Sixty-four MiB of
 * repeated `32 57 00 00 00 01` compresses to roughly two kilobytes, so a single
 * small 'C' frame from an unauthenticated peer turns into a multi-gigabyte heap
 * of empty batch objects. The same shape holds for 'A' frames (six bytes, no
 * event, no allocation but ~11M loop iterations). Bound the frame count and the
 * batch count directly; a real shipper sends a handful of windows and at most a
 * few thousand frames per TCP read.
 */
const MAX_FRAMES_PER_PARSE = 250_000;
const MAX_BATCHES_PER_PARSE = 4_096;
/**
 * Total v1 'D' key/value pairs one parse round may materialize. MAX_KV_PAIRS
 * bounds a single frame; without a round-level budget a 64 MiB inflated buffer
 * can still hold ~2,000 maximal 'D' frames and mint ~8 million object
 * properties from a payload that compressed to a few kilobytes.
 */
const MAX_KV_PAIRS_PER_PARSE = 200_000;
/**
 * 'C' inside 'C' is not a thing libbeat (or go-lumber) does — the window frame
 * is sent uncompressed and the data frames live inside exactly one 'C'. Allowing
 * a second level is a decompression-amplification chain: each nesting level may
 * inflate to MAX_DECOMPRESSED_BYTES, and one 64 MiB inflated buffer can hold
 * thousands of further 'C' frames, so 16 MiB on the wire becomes terabytes of
 * synchronous inflate work. Depth 1 means "the top-level stream may contain
 * compressed frames; their contents may not".
 */
const MAX_FRAME_NESTING = 1;
/** Chunk size handed to processIngestedLogs, with a setImmediate yield between
 *  chunks — the same courtesy the HTTP ingest path pays the event loop. */
const PIPELINE_BATCH = 2_000;
/** Truncate a synthesized message (metric documents with no `message` field). */
const MAX_MESSAGE_CHARS = 32_768;
/** Largest document retained VERBATIM as rawPayload; larger ones keep the
 *  first-class fields plus a size marker (see jsonToDoc). */
const MAX_RAW_PAYLOAD_CHARS = (parseInt(process.env.BEATS_MAX_RAW_PAYLOAD_KB ?? "", 10) || 256) * 1024;
const OVERSIZED_MARK = "@exsiem_oversized_bytes";

const BEATS_PORT = parseInt(process.env.BEATS_PORT ?? "5044", 10);
const BEATS_BIND = process.env.BEATS_BIND ?? "0.0.0.0";
const BEATS_ENABLED = process.env.BEATS_ENABLED !== "false";
const MAX_CONNS = Math.max(1, parseInt(process.env.BEATS_MAX_CONNS ?? "2000", 10) || 2000);
const MAX_CONNS_PER_IP = Math.max(1, parseInt(process.env.BEATS_MAX_CONNS_PER_IP ?? "64", 10) || 64);
/** Reap dead sockets. Beats connections are legitimately idle for long stretches
 *  (a quiet log file), so this is deliberately generous; TCP keepalive catches
 *  the half-open cases much sooner. */
const IDLE_TIMEOUT_MS = Math.max(60_000, parseInt(process.env.BEATS_IDLE_TIMEOUT_MS ?? "1800000", 10) || 1_800_000);

const TOKEN_FIELD = process.env.BEATS_TOKEN_FIELD ?? "exsiem_token";
const SHARED_TOKEN = process.env.BEATS_SHARED_TOKEN ?? "";
const REQUIRE_TOKEN = process.env.BEATS_REQUIRE_TOKEN === "1" || SHARED_TOKEN.length > 0;
const REQUIRE_SOURCE_MATCH = process.env.BEATS_REQUIRE_SOURCE_MATCH === "1";

// ── Stats (surfaced via getBeatsStats(); mirrors syslogDropStats' intent) ─────

export const beatsStats = {
  connectionsTotal: 0,
  connectionsActive: 0,
  connectionsRejected: 0, // over the global/per-IP cap
  /** Closed because the SUM of all connections' frame-assembly buffers hit
   *  MAX_TOTAL_BUFFER. Unacked, so nothing is lost — but it means the listener
   *  is memory-bound and the operator should see it. */
  bufferPressureDisconnects: 0,
  framesParsed: 0,
  compressedFrames: 0,
  eventsReceived: 0,
  eventsAccepted: 0,
  eventsDropped: 0, // dropped by the gate (policy), not lost
  /** Events the batch writer could NOT hold (lane full, spool off). These are the
   *  only real losses on this path, and they are never acked — the batch is
   *  refused so the shipper replays it. An operator seeing this climb needs
   *  INGEST_SPOOL_ENABLED=true or more ingest capacity, and should be told so. */
  eventsLostToBackpressure: 0,
  malformedEvents: 0,
  oversizedDocuments: 0, // JSON that didn't parse — ingested as raw text, never discarded
  acksSent: 0,
  protocolErrors: 0,
  authFailures: 0,
  flushFailures: 0, // pipeline threw → connection closed WITHOUT ack → shipper replays
  futureTimestampsClamped: 0,
  bytesIn: 0,
  lastEventAt: null as string | null,
  listening: false,
  /** How many times the listener has been reopened after failing to bind or erroring. */
  bindRetries: 0,
  tls: false,
  port: BEATS_PORT,
};

export function getBeatsStats() {
  return { ...beatsStats };
}

// ── Errors ───────────────────────────────────────────────────────────────────

/** A frame we cannot trust. Always fatal for the connection: once the stream is
 *  desynchronized every subsequent "length" is garbage, so continuing would be
 *  guessing. Close and let the shipper reconnect at a frame boundary. */
class BeatsProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BeatsProtocolError";
  }
}

// ── Frame parser ─────────────────────────────────────────────────────────────

interface PendingEvent {
  seq: number;
  doc: Record<string, unknown>;
}

/**
 * Events belonging to ONE announced window.
 *
 * Batch identity is not bookkeeping — it is an ACK correctness requirement.
 * Sequence numbers restart at 1 for every window, and libbeat's async
 * (`pipelining`) client keeps several windows outstanding at once, matching each
 * ACK it reads to the OLDEST outstanding batch. If two windows arrive in one TCP
 * read and we collapse them into a single ack, the second window is never
 * acknowledged: the shipper blocks until its client timeout, tears down the
 * connection and resends — permanent duplicates plus a stalled pipeline that
 * looks like a network problem. So a 'W' frame always starts a new batch, and
 * every batch gets its own ACK.
 */
interface ParsedBatch {
  events: PendingEvent[];
  /** Announced window size (0 when the peer sent data without a 'W' frame). */
  window: number;
  /** Version byte to echo on this batch's ACK. */
  version: number;
}

interface ParseCtx {
  batches: ParsedBatch[];
  current: ParsedBatch | null;
  totalEvents: number;
  /** Version byte of the most recent frame — echoed back on the ACK so a v1
   *  client isn't handed a v2 ack it will not recognize. */
  version: number;
  depth: number;
  /** Frames decoded in this round (INCLUDING zero-event frames — see
   *  MAX_FRAMES_PER_PARSE, which is the bound MAX_EVENTS_PER_PARSE cannot give). */
  frames: number;
  /** v1 'D' key/value pairs materialized in this round. */
  kvPairs: number;
}

function newParseCtx(version: number): ParseCtx {
  return { batches: [], current: null, totalEvents: 0, version, depth: 0, frames: 0, kvPairs: 0 };
}

/** Open a new ack batch, refusing to mint an unbounded number of them. */
function openBatch(ctx: ParseCtx, window: number, version: number): ParsedBatch {
  if (ctx.batches.length >= MAX_BATCHES_PER_PARSE) {
    throw new BeatsProtocolError(
      `frame stream opened more than ${MAX_BATCHES_PER_PARSE} windows in one parse round`,
    );
  }
  const b: ParsedBatch = { events: [], window, version };
  ctx.batches.push(b);
  ctx.current = b;
  return b;
}

/** Append to the open batch, opening an implicit one for peers that send data
 *  frames without a preceding window frame (legacy v1 shippers do this). */
function pushEvent(ctx: ParseCtx, ev: PendingEvent): void {
  if (!ctx.current) openBatch(ctx, 0, ctx.version);
  ctx.current!.events.push(ev);
  ctx.totalEvents++;
}

/**
 * Decode one v1 'D' (key/value) frame body starting at `start` (which points at
 * the uint32 sequence number).
 *
 * Returns null when the frame is not yet fully buffered — the caller decides
 * whether that means "wait for more TCP" (top level) or "malformed" (inside an
 * already-complete decompressed buffer). Throws when a declared length is out of
 * bounds: an unbounded klen/vlen here is the same allocation hazard as the top
 * level, just one nesting deeper where it is easy to forget.
 */
function parseDataFrameBody(
  buf: Buffer,
  start: number,
  ctx: ParseCtx,
): { seq: number; doc: Record<string, unknown>; end: number } | null {
  if (buf.length - start < 8) return null;
  const seq = buf.readUInt32BE(start);
  const pairCount = buf.readUInt32BE(start + 4);
  if (pairCount > MAX_KV_PAIRS) {
    throw new BeatsProtocolError(`'D' frame declares ${pairCount} key/value pairs (cap ${MAX_KV_PAIRS})`);
  }
  if (ctx.kvPairs + pairCount > MAX_KV_PAIRS_PER_PARSE) {
    throw new BeatsProtocolError(
      `'D' frames declared more than ${MAX_KV_PAIRS_PER_PARSE} key/value pairs in one parse round`,
    );
  }
  let p = start + 8;
  // Null-prototype: the keys come straight off the wire, so `__proto__`,
  // `constructor` and friends must land as ordinary own properties instead of
  // hitting Object.prototype's accessors — where `__proto__` assignment is
  // silently swallowed (the field would vanish from the stored event with no
  // error) and every other inherited name shadows something downstream code may
  // read. The result is JSON-serialized into rawPayload, so a null prototype
  // costs nothing.
  const doc: Record<string, unknown> = Object.create(null);
  for (let i = 0; i < pairCount; i++) {
    if (buf.length - p < 4) return null;
    const klen = buf.readUInt32BE(p);
    if (klen > MAX_KV_KEY_BYTES) {
      throw new BeatsProtocolError(`'D' frame key length ${klen} exceeds ${MAX_KV_KEY_BYTES}`);
    }
    if (buf.length - (p + 4) < klen) return null;
    const key = buf.toString("utf8", p + 4, p + 4 + klen);
    p = p + 4 + klen;

    if (buf.length - p < 4) return null;
    const vlen = buf.readUInt32BE(p);
    if (vlen > MAX_EVENT_BYTES) {
      throw new BeatsProtocolError(`'D' frame value length ${vlen} exceeds ${MAX_EVENT_BYTES}`);
    }
    if (buf.length - (p + 4) < vlen) return null;
    doc[key] = buf.toString("utf8", p + 4, p + 4 + vlen);
    p = p + 4 + vlen;
  }
  ctx.kvPairs += pairCount;
  return { seq, doc, end: p };
}

/**
 * Consume every COMPLETE frame in `buf`, appending decoded events to ctx.events.
 * Returns the number of bytes consumed; the caller keeps the unconsumed tail for
 * the next TCP chunk.
 *
 * `nested` distinguishes the two callers, and the distinction matters:
 *   - top level (nested=false): a truncated trailing frame is NORMAL (the rest is
 *     still in flight) → stop and return what we consumed.
 *   - inside a decompressed 'C' payload (nested=true): the buffer is by definition
 *     complete, so a truncated trailing frame means the peer lied about a length
 *     or the stream is corrupt → protocol error, not a silent trailing-byte drop.
 *     Swallowing it there would silently discard real events.
 */
function parseFrames(buf: Buffer, ctx: ParseCtx, nested: boolean): number {
  let off = 0;

  frames: for (;;) {
    const remaining = buf.length - off;
    if (remaining === 0) break;
    if (remaining < 2) {
      if (nested) throw new BeatsProtocolError("truncated frame header inside a compressed payload");
      break;
    }

    // Counted BEFORE the frame is decoded, and counted for every frame type —
    // including the zero-event 'W'/'A' frames that MAX_EVENTS_PER_PARSE is blind
    // to. Without this a few kilobytes of DEFLATE expands into millions of
    // iterations and batch objects (see MAX_FRAMES_PER_PARSE).
    if (++ctx.frames > MAX_FRAMES_PER_PARSE) {
      throw new BeatsProtocolError(
        `frame stream contained more than ${MAX_FRAMES_PER_PARSE} frames in one parse round`,
      );
    }

    const ver = buf[off];
    const type = buf[off + 1];
    if (ver !== VER_1 && ver !== VER_2) {
      throw new BeatsProtocolError(
        `unsupported lumberjack version byte 0x${ver.toString(16)} (expected '1' or '2') — stream desynchronized`,
      );
    }
    ctx.version = ver;
    const body = off + 2;

    switch (type) {
      case FRAME_WINDOW: {
        if (buf.length - body < 4) {
          if (nested) throw new BeatsProtocolError("truncated 'W' frame inside a compressed payload");
          break frames;
        }
        const w = buf.readUInt32BE(body);
        if (w > MAX_WINDOW_SIZE) {
          throw new BeatsProtocolError(`window size ${w} exceeds cap ${MAX_WINDOW_SIZE}`);
        }
        // A window frame delimits a batch. Everything that follows belongs to a
        // NEW ack unit (see ParsedBatch). We may still ack it in pieces — a
        // partial ack is legal and is exactly how Logstash keeps a slow pipeline
        // from tripping the client's ack timeout — but we never merge it with the
        // previous window.
        openBatch(ctx, w, ver);
        beatsStats.framesParsed++;
        off = body + 4;
        break;
      }

      case FRAME_COMPRESSED: {
        if (buf.length - body < 4) {
          if (nested) throw new BeatsProtocolError("truncated 'C' frame inside a compressed payload");
          break frames;
        }
        const clen = buf.readUInt32BE(body);
        if (clen > MAX_COMPRESSED_BYTES) {
          throw new BeatsProtocolError(`compressed frame length ${clen} exceeds cap ${MAX_COMPRESSED_BYTES}`);
        }
        if (buf.length - (body + 4) < clen) {
          if (nested) throw new BeatsProtocolError("truncated 'C' payload inside a compressed payload");
          break frames;
        }
        if (ctx.depth >= MAX_FRAME_NESTING) {
          throw new BeatsProtocolError(`compressed frames nested deeper than ${MAX_FRAME_NESTING}`);
        }
        const payload = buf.subarray(body + 4, body + 4 + clen);
        let inflated: Buffer;
        try {
          // maxOutputLength is the zip-bomb stop: without it a few KB of
          // attacker-chosen DEFLATE expands to gigabytes inside a single
          // synchronous call and takes the whole ingest process with it.
          inflated = zlib.inflateSync(payload, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
        } catch (err: any) {
          throw new BeatsProtocolError(
            `zlib inflate failed (or exceeded the ${MAX_DECOMPRESSED_BYTES}-byte output cap): ${err?.message ?? String(err)}`,
          );
        }
        beatsStats.compressedFrames++;
        beatsStats.framesParsed++;
        ctx.depth++;
        try {
          parseFrames(inflated, ctx, true);
        } finally {
          ctx.depth--;
        }
        off = body + 4 + clen;
        break;
      }

      case FRAME_JSON: {
        if (buf.length - body < 8) {
          if (nested) throw new BeatsProtocolError("truncated 'J' frame inside a compressed payload");
          break frames;
        }
        const seq = buf.readUInt32BE(body);
        const jlen = buf.readUInt32BE(body + 4);
        if (jlen > MAX_EVENT_BYTES) {
          throw new BeatsProtocolError(`'J' document length ${jlen} exceeds cap ${MAX_EVENT_BYTES}`);
        }
        if (buf.length - (body + 8) < jlen) {
          if (nested) throw new BeatsProtocolError("truncated 'J' document inside a compressed payload");
          break frames;
        }
        const raw = buf.toString("utf8", body + 8, body + 8 + jlen);
        pushEvent(ctx, { seq, doc: jsonToDoc(raw) });
        beatsStats.framesParsed++;
        off = body + 8 + jlen;
        break;
      }

      case FRAME_DATA: {
        const parsed = parseDataFrameBody(buf, body, ctx);
        if (parsed === null) {
          if (nested) throw new BeatsProtocolError("truncated 'D' frame inside a compressed payload");
          break frames;
        }
        pushEvent(ctx, { seq: parsed.seq, doc: parsed.doc });
        beatsStats.framesParsed++;
        off = parsed.end;
        break;
      }

      case FRAME_ACK: {
        // Clients never send acks. Tolerate (skip) rather than kill the
        // connection: some proxies/relays echo frames, and an ack carries no
        // data we could lose by ignoring it.
        if (buf.length - body < 4) {
          if (nested) throw new BeatsProtocolError("truncated 'A' frame inside a compressed payload");
          break frames;
        }
        off = body + 4;
        break;
      }

      default:
        throw new BeatsProtocolError(
          `unknown lumberjack frame type 0x${type.toString(16)} ('${String.fromCharCode(type)}')`,
        );
    }

    if (ctx.totalEvents > MAX_EVENTS_PER_PARSE) {
      throw new BeatsProtocolError(
        `frame stream produced more than ${MAX_EVENTS_PER_PARSE} events in one parse round`,
      );
    }
  }

  return off;
}

/**
 * A JSON document that doesn't parse is NOT discarded. Filebeat would replay the
 * identical bytes forever if we refused the batch, and dropping it silently is
 * exactly the "capability the operator believes in and does not have" failure
 * this project exists to avoid. Keep the raw text as the message and mark it, so
 * it is searchable and visibly flagged.
 */
function jsonToDoc(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      // The wire cap (MAX_EVENT_BYTES) bounds what one frame may DECLARE; it does
      // not bound what is RETAINED. `message` is truncated to 32K but the whole
      // document became rawPayload, so a shipper (or an unauthenticated peer —
      // Beats has no auth by default) could enqueue multi-megabyte documents at
      // parse speed while the count-capped writer lanes drained them at DB
      // speed: memory grew at line rate until the process died. Mark oversized
      // documents; beatsDocToLog keeps the first-class fields and drops the tree.
      if (raw.length > MAX_RAW_PAYLOAD_CHARS) {
        beatsStats.oversizedDocuments++;
        (parsed as Record<string, unknown>)[OVERSIZED_MARK] = raw.length;
      }
      return parsed as Record<string, unknown>;
    }
    return { message: typeof parsed === "string" ? parsed : JSON.stringify(parsed) };
  } catch {
    beatsStats.malformedEvents++;
    return { message: raw, "@metadata": { exsiem_parse_error: "lumberjack 'J' payload was not a JSON object" } };
  }
}

// ── ACK ──────────────────────────────────────────────────────────────────────

/**
 * [version]['A'][uint32 seq]. Written ONLY after the batch is in the pipeline.
 * Echo the peer's own version byte: a v1 shipper's ack reader checks it.
 */
function writeAck(socket: net.Socket, version: number, seq: number): void {
  if (socket.destroyed) return;
  const frame = Buffer.allocUnsafe(6);
  frame[0] = version === VER_1 ? VER_1 : VER_2;
  frame[1] = FRAME_ACK;
  // Sequence numbers are uint32 on the wire and restart per window in libbeat;
  // mask defensively so a pathological value can't throw inside writeUInt32BE
  // and abort a delivery we already completed.
  frame.writeUInt32BE(seq >>> 0, 2);
  socket.write(frame);
  beatsStats.acksSent++;
}

// ── Tenant / identity resolution (mirrors syslogServer.ts) ───────────────────

let cachedTenantId: string | null = null;
let tenantCacheTs = 0;
const TENANT_CACHE_TTL = 60_000;
let tenantResolutionPromise: Promise<string | null> | null = null;

async function resolveDefaultTenantId(): Promise<string | null> {
  if (cachedTenantId && Date.now() - tenantCacheTs < TENANT_CACHE_TTL) return cachedTenantId;
  try {
    const tenants = await (storage as any).getTenants?.();
    if (tenants && tenants.length > 0) {
      // Same reasoning as syslogServer: prefer the canonical default tenant, so
      // ungated network ingest lands where a superadmin's default dashboard
      // actually looks. An arbitrary tenants[0] silently hides the data.
      const def = (tenants as Array<{ id: string }>).find((t) => t.id === DEFAULT_TENANT_ID);
      cachedTenantId = def?.id ?? tenants[0].id;
      tenantCacheTs = Date.now();
      return cachedTenantId;
    }
  } catch {
    /* fall through — caller treats null as "cannot attribute" */
  }
  return null;
}

function getOrResolveDefaultTenantId(): Promise<string | null> {
  if (cachedTenantId && Date.now() - tenantCacheTs < TENANT_CACHE_TTL) return Promise.resolve(cachedTenantId);
  if (!tenantResolutionPromise) {
    tenantResolutionPromise = resolveDefaultTenantId().finally(() => {
      tenantResolutionPromise = null;
    });
  }
  return tenantResolutionPromise;
}

/** Constant-time compare for the static shared token (avoids a byte-by-byte oracle). */
function tokensMatch(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  try {
    return timingSafeEqual(ba, bb);
  } catch {
    return false;
  }
}

/**
 * Pull the shared token out of a Beats document. Filebeat can be configured
 * either way, so accept both shapes:
 *   fields: { exsiem_token: "..." }                 → doc.fields.exsiem_token
 *   fields: { ... } + fields_under_root: true       → doc.exsiem_token
 * `@metadata` is also honored because processors can stash values there.
 */
function extractToken(doc: Record<string, unknown>): string | null {
  const fields = doc.fields;
  if (fields && typeof fields === "object") {
    const v = (fields as Record<string, unknown>)[TOKEN_FIELD];
    if (typeof v === "string" && v) return v;
  }
  const top = doc[TOKEN_FIELD];
  if (typeof top === "string" && top) return top;
  const meta = doc["@metadata"];
  if (meta && typeof meta === "object") {
    const v = (meta as Record<string, unknown>)[TOKEN_FIELD];
    if (typeof v === "string" && v) return v;
  }
  return null;
}

/**
 * Remove the token from the document IN PLACE before it becomes rawPayload.
 * Without this every single ingested event carries a live ingest credential into
 * the searchable log store (and into exports, and into any downstream forwarder)
 * — a credential-in-logs disclosure created by the very mechanism meant to
 * secure the listener.
 */
function stripToken(doc: Record<string, unknown>): void {
  if (doc[TOKEN_FIELD] !== undefined) delete doc[TOKEN_FIELD];
  const fields = doc.fields;
  if (fields && typeof fields === "object" && (fields as Record<string, unknown>)[TOKEN_FIELD] !== undefined) {
    delete (fields as Record<string, unknown>)[TOKEN_FIELD];
  }
  const meta = doc["@metadata"];
  if (meta && typeof meta === "object" && (meta as Record<string, unknown>)[TOKEN_FIELD] !== undefined) {
    delete (meta as Record<string, unknown>)[TOKEN_FIELD];
  }
}

interface Identity {
  tenantId: string;
  via: string;
}

/**
 * Resolve the tenant for this connection, once, from the first batch.
 *
 * Order: API key → agent token → static shared token → device IP/CIDR match →
 * default tenant. Returns null when the connection must be refused; the caller
 * then closes WITHOUT acking, which is the only honest outcome (the shipper keeps
 * the data and retries rather than believing we stored it).
 */
async function resolveIdentity(peerIp: string, firstDoc: Record<string, unknown>): Promise<Identity | null> {
  const token = extractToken(firstDoc);

  if (token) {
    const hash = createHash("sha256").update(token).digest("hex");
    // Synthesize the minimal request shape authorizeIngestApiKey reads (ip,
    // socket.remoteAddress, headers) so the API key's IP allowlist, scope
    // (write:logs), expiry, revocation and per-minute rate limit are enforced
    // for Lumberjack exactly as they are for HTTP ingest — one policy, not two.
    const pseudoReq = { ip: peerIp, socket: { remoteAddress: peerIp }, headers: {} };
    try {
      // Rides the ingest auth cache (server/ingestAuthCache.ts) like the HTTP
      // ingest paths — policy still runs per-batch in authorizeIngestApiKey.
      const key = await cachedIngestLookup("apiKey", hash, () => (storage as any).getApiKeyByHash?.(hash));
      if (key) {
        const verdict = authorizeIngestApiKey(key, pseudoReq);
        if ("tenantId" in verdict) return { tenantId: verdict.tenantId, via: "api_key" };
        log.warn(`[Beats] API key rejected for ${peerIp}: ${verdict.message}`);
        return null;
      }
    } catch {
      /* fall through to the next credential type */
    }
    try {
      const agentCfg = await cachedIngestLookup("agentToken", hash, () => storage.getAgentByTokenHash?.(hash));
      if (agentCfg?.tenantId) return { tenantId: agentCfg.tenantId, via: "agent_token" };
    } catch {
      /* fall through */
    }
    if (SHARED_TOKEN && tokensMatch(token, SHARED_TOKEN)) {
      const cfg = lookupSourceConfig(peerIp);
      if (cfg) return { tenantId: cfg.tenantId, via: `shared_token+source:${cfg.name}` };
      const def = await getOrResolveDefaultTenantId();
      return def ? { tenantId: def, via: "shared_token+default_tenant" } : null;
    }
    log.warn(`[Beats] rejecting ${peerIp}: token in '${TOKEN_FIELD}' did not match any API key, agent token, or the shared token`);
    return null;
  }

  if (REQUIRE_TOKEN) {
    log.warn(
      `[Beats] rejecting ${peerIp}: BEATS_REQUIRE_TOKEN is set but no '${TOKEN_FIELD}' field was present ` +
        `(add \`fields: { ${TOKEN_FIELD}: "<api-key>" }\` to the beat's config)`,
    );
    return null;
  }

  // Unauthenticated path, identical in spirit to the syslog listener: attribute
  // to the Log Sources row that claims this device IP/CIDR, else the default
  // tenant. lookupSourceConfig already REFUSES an IP claimed by two tenants, so
  // an ambiguous device can never be misattributed across the tenant boundary —
  // it falls through to the default tenant instead.
  const cfg = lookupSourceConfig(peerIp);
  if (cfg) return { tenantId: cfg.tenantId, via: `source:${cfg.name}` };
  if (REQUIRE_SOURCE_MATCH) {
    log.warn(`[Beats] rejecting ${peerIp}: BEATS_REQUIRE_SOURCE_MATCH is set and no Log Sources row claims this address`);
    return null;
  }
  const def = await getOrResolveDefaultTenantId();
  return def ? { tenantId: def, via: "default_tenant" } : null;
}

// ── Beats document → IngestableLog ───────────────────────────────────────────

/**
 * Read `a.b.c` from a document that may be nested (ECS objects) OR flattened to
 * dotted keys. Beats emits both shapes depending on the processor chain
 * (`decode_json_fields` with keys_under_root, Winlogbeat's flattening, the
 * dotted output of some modules), so a naive nested-only walk silently misses
 * host.name on a real fleet.
 */
function dig(doc: Record<string, unknown> | undefined, path: string): unknown {
  if (!doc || typeof doc !== "object") return undefined;
  const flat = (doc as Record<string, unknown>)[path];
  if (flat !== undefined) return flat;
  let cur: unknown = doc;
  for (const seg of path.split(".")) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[seg];
  }
  return cur;
}

function firstString(...vals: unknown[]): string | undefined {
  for (const v of vals) {
    if (typeof v === "string" && v.length > 0) return v;
    if (Array.isArray(v) && typeof v[0] === "string" && v[0].length > 0) return v[0];
  }
  return undefined;
}

/**
 * ONE level vocabulary. This was a fourth hand-kept table beside the HEC, OTLP
 * and auto-normalizer ones, and the four disagreed with the parsers' own
 * (`notice` was warn here and info over OTLP; `crit` was error here and info
 * over HEC; `err` was error here and info over OTLP; `panic`, `severe` and the
 * X.733 words were unknown to all four) — so the level a record was stored
 * under depended on which listener it arrived on. The parsers' normalizeLevel
 * is the table 1,097 parsers already use; the Go lane's normalizeLevel is held
 * to it by tests/loglevel-go-node-parity.test.ts, and the receivers by
 * tests/every-ingest-path-grades-a-level-the-same.test.ts. Exported for that gate.
 */
export function levelFrom(v: unknown): "error" | "warn" | "info" | "debug" {
  return normalizeLevel(v);
}

/**
 * @timestamp is RFC3339 in every modern beat. Guard the two ways it goes wrong:
 * unparseable (→ arrival time) and absurdly far in the future (a clock-skewed or
 * hostile shipper otherwise parks events at the top of every time-ordered view
 * and poisons retention math). A clamp is counted, never silent.
 */
function beatsTimestamp(v: unknown): Date {
  if (v == null || v === "") return new Date();
  let ms: number;
  if (typeof v === "number") ms = v > 1e12 ? v : v * 1000;
  else ms = Date.parse(String(v));
  if (!Number.isFinite(ms)) return new Date();
  const now = Date.now();
  if (ms > now + 86_400_000) {
    beatsStats.futureTimestampsClamped++;
    return new Date(now);
  }
  return new Date(ms);
}

/**
 * Map one Beats document onto the pipeline's IngestableLog.
 *
 * The WHOLE document becomes rawPayload so the ECS tree survives end to end —
 * winlog.event_data, log.file.path, kubernetes.*, fields.*, tags — and remains
 * queryable. Only the first-class columns are extracted here; the gate/normalizer
 * downstream does the deeper ECS work.
 */
export function beatsDocToLog(doc: Record<string, unknown>, peerIp: string): IngestableLog {
  stripToken(doc);

  // v1 'D' frames are flat strings: { line, file, host, offset, type }.
  const v1Line = typeof doc.line === "string" ? doc.line : undefined;
  const v1File = typeof doc.file === "string" ? doc.file : undefined;
  const v1Host = typeof doc.host === "string" ? doc.host : undefined;

  // Lift the v1 flat `file` onto ECS log.file.path (keeping the original key), so
  // a query for log.file.path returns events from BOTH a modern Filebeat and a
  // legacy lumberjack shipper. Without this the same physical log file is
  // searchable under two different field names depending on shipper vintage —
  // the exact fragmentation that makes "which host wrote /var/log/auth.log"
  // unanswerable in a mixed fleet.
  if (v1File && dig(doc, "log.file.path") === undefined) {
    const existingLog = (doc.log && typeof doc.log === "object" ? doc.log : {}) as Record<string, unknown>;
    doc.log = { ...existingLog, file: { path: v1File } };
  }

  let message =
    firstString(dig(doc, "message"), dig(doc, "event.original"), v1Line) ?? "";
  if (!message) {
    // Metricbeat (and any metricset document) carries no `message`; the document
    // IS the event. Serializing it keeps the data searchable instead of storing
    // an empty row that looks like ingest succeeded but shows nothing.
    try {
      message = JSON.stringify(doc) ?? "";
    } catch {
      // NOT String(doc): a v1 'D' document has a null prototype (see
      // parseDataFrameBody), and String() on a null-prototype object throws
      // "Cannot convert object to primitive value" — turning an unserializable
      // document into a thrown error that kills the whole connection's batch.
      message = `[unserializable beats document: ${Object.keys(doc).slice(0, 20).join(",")}]`;
    }
  }
  if (message.length > MAX_MESSAGE_CHARS) message = message.slice(0, MAX_MESSAGE_CHARS) + "…[truncated]";

  const source =
    firstString(
      dig(doc, "host.name"),
      dig(doc, "host.hostname"),
      dig(doc, "agent.hostname"),
      dig(doc, "agent.name"),
      dig(doc, "beat.hostname"), // Beats 6.x shape
      dig(doc, "beat.name"),
      v1Host,
    ) ?? "beats";

  const category =
    firstString(
      dig(doc, "event.dataset"),
      dig(doc, "event.module"),
      dig(doc, "service.type"),
      dig(doc, "input.type"),
      dig(doc, "@metadata.beat"),
      dig(doc, "agent.type"),
      typeof doc.type === "string" ? doc.type : undefined,
    ) ?? "beats";

  const level = levelFrom(
    firstString(
      dig(doc, "log.level"),
      dig(doc, "level"),
      dig(doc, "winlog.level"),
      dig(doc, "event.severity_name"),
      dig(doc, "syslog.severity_label"),
    ),
  );

  // The document's own ECS fields — destination.port, network.protocol,
  // process.*, url.*, host.* and the rest — read by the shared normalizer and
  // handed on as typed fields AND an ExNorm document (audit 110 ING-05). Only
  // the address/user columns were read here, so an explicit destination.port
  // 8443 lost to the 22 the message text mentioned and process.name was gone
  // from every canonical field. Skipped for an oversized document, whose body
  // was dropped above.
  const sf = (doc as any)[OVERSIZED_MARK] ? {} as ReturnType<typeof structuredRecordFields> : structuredRecordFields(doc);
  return {
    timestamp: beatsTimestamp(dig(doc, "@timestamp") ?? dig(doc, "timestamp") ?? dig(doc, "event.created")),
    source,
    level,
    category,
    message,
    port: sf.port,
    protocol: sf.protocol,
    action: sf.action,
    normalizedPayload: sf.normalizedPayload,
    // The complete ECS document. log.file.path, fields.*, tags[] and everything
    // else the shipper sent are preserved verbatim — the point of speaking the
    // native protocol instead of forcing an HTTP reformat.
    rawPayload: (doc as any)[OVERSIZED_MARK]
      ? { "@metadata": { exsiem_oversized_bytes: (doc as any)[OVERSIZED_MARK], exsiem_raw_dropped: true, keys: Object.keys(doc).slice(0, 50) } }
      : doc,
    // ECS source.ip is the network peer the EVENT describes (e.g. an SSH client),
    // which is the analytically useful address. The beat's own TCP address is only
    // a fallback, carried as posterIp so the pipeline applies it behind the
    // record's and the parser's addresses (Ingest D4) — it used to sit in
    // sourceIp, where a record-first merge would have labelled every event the
    // shipper forwarded with the shipper host and destroyed source-IP analytics.
    sourceIp: firstString(dig(doc, "source.ip"), dig(doc, "client.ip")) ?? sf.sourceIp,
    posterIp: peerIp,
    destinationIp: firstString(dig(doc, "destination.ip"), dig(doc, "server.ip")) ?? sf.destinationIp,
    user: firstString(
      dig(doc, "user.name"),
      dig(doc, "winlog.event_data.SubjectUserName"),
      dig(doc, "winlog.event_data.TargetUserName"),
      dig(doc, "related.user"),
    ) ?? sf.user,
  } as IngestableLog;
}

// ── Connection handling ──────────────────────────────────────────────────────

interface ConnState {
  peerIp: string;
  /** View over store[0, len) — what the parser sees. */
  buf: Buffer;
  /** Backing allocation; grows by doubling so appends are amortized O(1). */
  store: Buffer;
  len: number;
  /** FIFO of window-delimited batches awaiting delivery; each gets its own ACK. */
  queue: ParsedBatch[];
  version: number;
  /** Last window size the peer announced — diagnostics only; the authoritative
   *  ack unit is ParsedBatch, not this. */
  windowSize: number;
  flushing: boolean;
  closed: boolean;
  tenantId: string | null;
  identityVia: string;
  /** Lifetime events accepted off this connection (diagnostics only). */
  eventsIn: number;
}

/** Shared zero-length buffer so a fully-consumed connection buffer releases its
 *  backing store instead of retaining a 24 MB allocation per idle connection. */
const EMPTY_BUFFER = Buffer.alloc(0);

const _connsPerIp = new Map<string, number>();
let _server: net.Server | tls.Server | null = null;
const _sockets = new Set<net.Socket>();

/** Sum of every connection's frame-assembly buffer (see MAX_TOTAL_BUFFER). */
let _bufferedBytes = 0;

/**
 * Frame-assembly buffer, amortized. The previous shape was
 * `Buffer.concat([st.buf, chunk])` on every 'data' event: while a declared
 * 16 MiB frame was still arriving, each TCP segment re-allocated and re-copied
 * the whole assembly (up to 24 MiB) — O(n²), and one unauthenticated peer
 * sending a large header followed by 1-byte segments pinned a core. The store
 * now grows by doubling, consumed bytes are memmoved in place, and a small
 * tail shrinks the store so it cannot pin a large allocation.
 *
 * These three are the ONLY writers of st.store/len/buf, so the global
 * accounting (_bufferedBytes, see MAX_TOTAL_BUFFER) cannot drift.
 */
const INITIAL_STORE_BYTES = 16 * 1024;
function appendConnBuffer(st: ConnState, chunk: Buffer): void {
  const need = st.len + chunk.length;
  if (need > st.store.length) {
    const cap = Math.max(need, Math.min(st.store.length * 2, MAX_CONN_BUFFER + chunk.length), INITIAL_STORE_BYTES);
    const next = Buffer.allocUnsafe(cap);
    if (st.len > 0) st.store.copy(next, 0, 0, st.len);
    st.store = next;
  }
  chunk.copy(st.store, st.len);
  st.len = need;
  st.buf = st.store.subarray(0, st.len);
  _bufferedBytes += chunk.length;
}
function consumeConnBuffer(st: ConnState, consumed: number): void {
  if (consumed <= 0) return;
  if (consumed >= st.len) { releaseConnBuffer(st); return; }
  const remain = st.len - consumed;
  _bufferedBytes -= consumed;
  if (st.store.length > 4 * INITIAL_STORE_BYTES && remain < st.store.length / 4) {
    // A few trailing bytes must not keep a multi-megabyte store alive per
    // idle connection.
    const next = Buffer.allocUnsafe(Math.max(remain, INITIAL_STORE_BYTES));
    st.store.copy(next, 0, consumed, st.len);
    st.store = next;
  } else {
    st.store.copy(st.store, 0, consumed, st.len); // memmove semantics: overlap is safe
  }
  st.len = remain;
  st.buf = st.store.subarray(0, remain);
}
function releaseConnBuffer(st: ConnState): void {
  _bufferedBytes -= st.len;
  // A negative total can only come from double-releasing a connection (e.g. a
  // 'close' after stopBeatsReceiver already tore the socket down). Clamp rather
  // than carry a negative baseline forward, which would quietly RAISE the
  // effective cap for every connection that follows.
  if (_bufferedBytes < 0) _bufferedBytes = 0;
  st.store = EMPTY_BUFFER;
  st.len = 0;
  st.buf = EMPTY_BUFFER;
}

function acquireIpSlot(ip: string): boolean {
  const c = (_connsPerIp.get(ip) ?? 0) + 1;
  if (c > MAX_CONNS_PER_IP) return false;
  _connsPerIp.set(ip, c);
  return true;
}

function releaseIpSlot(ip: string): void {
  const c = (_connsPerIp.get(ip) ?? 1) - 1;
  if (c <= 0) _connsPerIp.delete(ip);
  else _connsPerIp.set(ip, c);
}

/**
 * Events the batch writer has irrecoverably lost so far on this worker. Used as
 * a before/after sample around processIngestedLogs to tell a gate policy drop
 * (fine, ack it) from a saturation drop (NOT held, must not be acked).
 */
function writerLossCounter(): number {
  try {
    const s = batchLogWriter.getStats();
    return (s.totalDropped ?? 0) + (s.spoolDroppedDiskFull ?? 0);
  } catch {
    // If the writer can't report, assume no loss rather than refusing every ack
    // — a stuck shipper is its own outage. The throw path above still covers
    // every case where the pipeline itself fails.
    return 0;
  }
}

/**
 * Hand one batch to the pipeline and ACK only on success.
 *
 * Throws on failure — deliberately. The caller turns that into "destroy the
 * socket without an ack", which makes libbeat replay the batch on reconnect.
 * Any other behavior (ack-anyway, or swallow-and-continue) converts a transient
 * DB outage into permanent, invisible data loss, because Filebeat's registry has
 * already moved past the file offset by then.
 */
async function deliverBatch(st: ConnState, socket: net.Socket, batch: ParsedBatch): Promise<void> {
  const events = batch.events;
  if (events.length === 0) return;

  if (!st.tenantId) {
    const id = await resolveIdentity(st.peerIp, events[0].doc);
    if (!id) {
      beatsStats.authFailures++;
      st.closed = true;
      socket.destroy();
      return;
    }
    st.tenantId = id.tenantId;
    st.identityVia = id.via;
    log.info(`[Beats] ${st.peerIp} authenticated via ${id.via} → tenant ${id.tenantId}`);
  }

  let maxSeq = 0;
  const logs: IngestableLog[] = new Array(events.length);
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (e.seq > maxSeq) maxSeq = e.seq;
    logs[i] = beatsDocToLog(e.doc, st.peerIp);
  }

  for (let i = 0; i < logs.length; i += PIPELINE_BATCH) {
    const chunk = logs.slice(i, i + PIPELINE_BATCH);
    // processIngestedLogs' `dropped` conflates two very different outcomes: a
    // gate POLICY drop (the operator asked for that event to be discarded — a
    // normal result that must still be acked, or the shipper resends it forever)
    // and a batch-writer SATURATION drop (the ingest lane was full and the
    // durable spool is off, so the event was NOT held — processIngestedLogs'
    // own comment says the caller must let the source retry). Acking the second
    // case is the exact silent-loss bug the ACK contract exists to prevent:
    // Filebeat advances its registry and the file rotates away underneath us.
    // The writer's global totalDropped/spoolDroppedDiskFull counters are the only
    // signal that separates them, so sample them across the call and treat "our
    // chunk reported drops AND the writer's loss counter moved" as a failure.
    // The counters are process-wide, so a concurrent surface's drop can make us
    // refuse an ack we could have sent — that costs a replay (duplicates are
    // deduplicated by id on the write path and are in any case what at-least-once
    // means), whereas the inverse costs the events.
    const before = writerLossCounter();
    const result = await processIngestedLogs(chunk, st.tenantId, randomUUID(), "beats");
    const lost = writerLossCounter() - before;
    beatsStats.eventsAccepted += result.accepted;
    beatsStats.eventsDropped += result.dropped;
    // Two "not held" signals: the writer's loss counter moved (a saturated lane
    // with the spool off), or the pipeline itself reported backpressureDropped —
    // which is how ingest-forward mode says "the manager was unreachable and,
    // with no spool, these were not buffered". Either way the shipper still
    // owns the events, so the ACK is refused and it replays.
    const notHeld = result.backpressureDropped > 0
      ? result.backpressureDropped
      : (result.dropped > 0 && lost > 0 ? Math.min(result.dropped, lost) : 0);
    if (notHeld > 0) {
      beatsStats.eventsLostToBackpressure += notHeld;
      throw new Error(
        `ingest lane saturated: ${notHeld} of ${chunk.length} event(s) were not held ` +
          `(dropped or not forwarded, and INGEST_SPOOL_ENABLED is not on). Refusing to ACK so the shipper replays.`,
      );
    }
    if (i + PIPELINE_BATCH < logs.length) {
      // Yield between chunks so a 200k-event window can't monopolize the loop —
      // the same courtesy the HTTP ingest path pays.
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
  }

  beatsStats.lastEventAt = new Date().toISOString();
  // Everything above resolved: the batch is in the pipeline (gated, enqueued to
  // the batch writer or the durable ingest queue). NOW the shipper may advance.
  // The ack carries THIS window's highest sequence and this window's version
  // byte — never a value merged across windows.
  writeAck(socket, batch.version, maxSeq);
}

/**
 * Drain pending events, applying TCP backpressure while the pipeline works.
 *
 * socket.pause() is not cosmetic: without it a fast shipper keeps filling
 * st.pending while a slow DB is being awaited, and the per-connection buffer
 * becomes an unbounded queue in front of a bounded pipeline. Paused, the kernel
 * window closes and libbeat naturally slows down — which is exactly what the ACK
 * protocol is designed to let us do.
 */
function scheduleFlush(st: ConnState, socket: net.Socket): void {
  if (st.flushing || st.closed || st.queue.length === 0) return;
  st.flushing = true;
  socket.pause();
  void (async () => {
    try {
      // Strictly one batch at a time, in arrival order: the client matches ACKs
      // to outstanding windows positionally, so delivering (and acking) out of
      // order would credit the wrong batch.
      while (st.queue.length > 0 && !st.closed) {
        const batch = st.queue.shift()!;
        await deliverBatch(st, socket, batch);
      }
    } catch (err: any) {
      beatsStats.flushFailures++;
      log.error(
        `[Beats] pipeline failure for ${st.peerIp} — closing WITHOUT ack so the shipper replays this batch: ` +
          `${err?.message ?? String(err)}`,
        { stack: err?.stack },
      );
      st.closed = true;
      st.queue = [];
      socket.destroy();
    } finally {
      st.flushing = false;
      if (!st.closed && !socket.destroyed) socket.resume();
    }
  })();
}

function handleConnection(socket: net.Socket): void {
  const peerIp = (socket.remoteAddress ?? "unknown").replace(/^::ffff:/, "");

  if (_sockets.size >= MAX_CONNS || !acquireIpSlot(peerIp)) {
    beatsStats.connectionsRejected++;
    log.warn(`[Beats] refusing connection from ${peerIp} (global cap ${MAX_CONNS}, per-IP cap ${MAX_CONNS_PER_IP})`);
    socket.destroy();
    return;
  }

  _sockets.add(socket);
  beatsStats.connectionsTotal++;
  beatsStats.connectionsActive = _sockets.size;

  const st: ConnState = {
    peerIp,
    buf: EMPTY_BUFFER,
    store: EMPTY_BUFFER,
    len: 0,
    queue: [],
    version: VER_2,
    windowSize: 0,
    flushing: false,
    closed: false,
    tenantId: null,
    identityVia: "",
    eventsIn: 0,
  };

  socket.setNoDelay(true);
  socket.setKeepAlive(true, 30_000);
  socket.setTimeout(IDLE_TIMEOUT_MS, () => {
    log.debug(
      `[Beats] idle timeout for ${peerIp} after ${IDLE_TIMEOUT_MS}ms (last window ${st.windowSize}) — ` +
        `closing; the shipper will reconnect`,
    );
    st.closed = true;
    socket.destroy();
  });

  socket.on("data", (chunk: Buffer) => {
    if (st.closed) return;
    beatsStats.bytesIn += chunk.length;
    appendConnBuffer(st, chunk);

    if (st.buf.length > MAX_CONN_BUFFER) {
      // A client that never completes a frame (slow-loris, or a corrupt length
      // that will never be satisfiable) would otherwise grow this buffer until
      // the process dies. Reject the connection instead — with no ack, so a
      // legitimate-but-oversized batch is retried rather than lost.
      beatsStats.protocolErrors++;
      log.warn(
        `[Beats] ${peerIp} exceeded the ${MAX_CONN_BUFFER}-byte frame-assembly buffer without completing a frame — closing`,
      );
      st.closed = true;
      socket.destroy();
      return;
    }

    if (_bufferedBytes > MAX_TOTAL_BUFFER) {
      // Every connection is individually within its limit; collectively they are
      // not. Shed the connection that crossed the line — it has not been acked,
      // so libbeat still owns the batch and replays it once we have room.
      beatsStats.bufferPressureDisconnects++;
      log.warn(
        `[Beats] total frame-assembly buffer across ${_sockets.size} connection(s) reached ${_bufferedBytes} bytes ` +
          `(cap ${MAX_TOTAL_BUFFER}) — closing ${peerIp} unacked; it will replay. ` +
          `Raise BEATS_MAX_TOTAL_BUFFER_MB or lower BEATS_MAX_CONNS if this is steady state.`,
      );
      st.closed = true;
      socket.destroy();
      return;
    }

    // Parse into a FRESH context rather than straight into the delivery queue:
    // the flusher shifts batches out from under us, and the per-round event cap
    // (MAX_EVENTS_PER_PARSE) is only meaningful against what THIS round produced.
    // On a protocol error the round's events are discarded unacked — no loss, the
    // shipper still owns them.
    //
    // A window split across two TCP reads yields two batches here. That is
    // correct: the first is acked with the highest seq we actually processed (a
    // partial ack, which every lumberjack client handles), the second with the
    // rest. What must never happen is the reverse — two windows collapsed into
    // one ack — which is why 'W' always opens a new batch.
    const ctx = newParseCtx(st.version);
    let consumed = 0;
    try {
      consumed = parseFrames(st.buf, ctx, false);
    } catch (err: any) {
      beatsStats.protocolErrors++;
      log.warn(`[Beats] protocol error from ${peerIp}: ${err?.message ?? String(err)} — closing connection`);
      st.closed = true;
      socket.destroy();
      return;
    }
    st.version = ctx.version;
    if (ctx.current) st.windowSize = ctx.current.window;

    consumeConnBuffer(st, consumed);

    if (ctx.totalEvents > 0) {
      beatsStats.eventsReceived += ctx.totalEvents;
      st.eventsIn += ctx.totalEvents;
      for (const b of ctx.batches) {
        if (b.events.length > 0) st.queue.push(b);
      }
    }

    scheduleFlush(st, socket);
  });

  socket.on("error", (err: any) => {
    // ECONNRESET on a shipper restart is routine; log at debug to avoid noise.
    log.debug(`[Beats] socket error from ${peerIp}: ${err?.message ?? String(err)}`);
    st.closed = true;
    socket.destroy();
  });

  socket.on("close", () => {
    st.closed = true;
    // Release this connection's share of the global frame-assembly budget. Missing
    // this leaks the budget on every disconnect until the listener refuses every
    // new connection — a slow, self-inflicted outage.
    releaseConnBuffer(st);
    // Anything still queued was never acked, so the shipper still owns it and
    // will replay it on reconnect. Dropping it here loses nothing.
    if (st.queue.length > 0) {
      const unacked = st.queue.reduce((n, b) => n + b.events.length, 0);
      log.debug(`[Beats] ${peerIp} disconnected with ${unacked} unacked event(s) — shipper will replay them`);
      st.queue = [];
    }
    _sockets.delete(socket);
    releaseIpSlot(peerIp);
    beatsStats.connectionsActive = _sockets.size;
  });
}

// ── TLS ──────────────────────────────────────────────────────────────────────

/**
 * Build TLS options, or return null to fall back to plain TCP.
 *
 * Returning null on a read failure (rather than throwing) is deliberate for the
 * *disabled* case only — when BEATS_TLS is explicitly requested we hard-fail
 * instead, because silently downgrading an operator's TLS listener to cleartext
 * is precisely the kind of "looks configured, isn't" failure that gets telemetry
 * (and any embedded credentials) sniffed off the wire.
 */
function buildTlsOptions(): tls.TlsOptions | null {
  const want = process.env.BEATS_TLS === "true" || process.env.BEATS_TLS === "1";
  if (!want) return null;

  const defaults = resolveCertPaths();
  const certPath = process.env.BEATS_TLS_CERT_PATH || defaults.certPath;
  const keyPath = process.env.BEATS_TLS_KEY_PATH || defaults.keyPath;
  const cert = readFileSync(certPath);
  const key = readFileSync(keyPath);

  const opts: tls.TlsOptions = { cert, key, minVersion: "TLSv1.2" };

  const clientCa = process.env.BEATS_TLS_CLIENT_CA;
  if (clientCa) {
    // mTLS: the shipper's certificate IS the credential. requestCert alone only
    // asks; rejectUnauthorized is what actually enforces it — without both, an
    // operator who configured a client CA would still accept anonymous clients.
    opts.ca = readFileSync(clientCa);
    opts.requestCert = true;
    opts.rejectUnauthorized = true;
  }
  return opts;
}

// ── Lifecycle ────────────────────────────────────────────────────────────────

const BEATS_RETRY_MIN_MS = Math.max(50, parseInt(process.env.BEATS_LISTEN_RETRY_MS ?? "5000", 10) || 5000);
let _beatsRetryMs = 0;
let _beatsRetryTimer: NodeJS.Timeout | null = null;
let _beatsStopped = false;

export function startBeatsReceiver(): void {
  if (_server) return; // idempotent; a second listener would double-ingest
  _beatsStopped = false;
  if (!BEATS_ENABLED) {
    log.info("[Beats] receiver disabled (BEATS_ENABLED=false)");
    return;
  }

  // Tenant routing by device IP/CIDR comes from the same cache the syslog
  // listener uses. Idempotent.
  startSourceConfigCache();

  let tlsOpts: tls.TlsOptions | null;
  try {
    tlsOpts = buildTlsOptions();
  } catch (err: any) {
    // Explicit TLS request + unreadable material = refuse to listen. Falling
    // back to cleartext here would be a silent security downgrade.
    log.error(
      `[Beats] TLS was requested (BEATS_TLS) but the certificate/key could not be read: ${err?.message ?? String(err)}. ` +
        `Receiver NOT started — fix BEATS_TLS_CERT_PATH/BEATS_TLS_KEY_PATH or unset BEATS_TLS.`,
    );
    return;
  }

  _server = tlsOpts
    ? tls.createServer(tlsOpts, (socket) => handleConnection(socket as unknown as net.Socket))
    : net.createServer({ allowHalfOpen: false }, handleConnection);
  beatsStats.tls = !!tlsOpts;

  _server.maxConnections = MAX_CONNS;

  // A listener that closes while it is still the listener — not by stop(), not
  // by the error path below, which clears the handle first — is opened again.
  const opened = _server;
  opened.on("close", () => {
    if (_server !== opened || _beatsStopped) return;
    _server = null;
    beatsStats.listening = false;
    setHealthFact("listener_down:beats", 1);
    beatsStats.bindRetries++;
    log.error("[Beats] the listener closed unexpectedly — opening it again");
    if (_beatsRetryTimer) clearTimeout(_beatsRetryTimer);
    _beatsRetryTimer = setTimeout(() => { _beatsRetryTimer = null; if (!_beatsStopped) startBeatsReceiver(); }, 1_000);
    _beatsRetryTimer.unref();
  });

  _server.on("error", (err: any) => {
    if (err?.code === "EADDRINUSE") {
      // Port 5044 is Logstash's. On a host that already runs Logstash this is a
      // configuration collision, not a bug — say so explicitly rather than
      // crashing the whole ingest process.
      log.error(
        `[Beats] port ${BEATS_PORT} is already in use (Logstash also defaults to 5044). ` +
          `Beats ingest is NOT open. Set BEATS_PORT to a free port, or BEATS_ENABLED=false to silence this.`,
      );
    } else {
      log.error(`[Beats] listener error: ${err?.message ?? String(err)}`);
    }
    const wasListening = beatsStats.listening;
    beatsStats.listening = false;
    setHealthFact("listener_down:beats", _beatsStopped ? 0 : 1);
    const failed = _server;
    _server = null;
    try {
      failed?.close();
    } catch {
      /* already closing */
    }
    // It used to stay closed until the process was restarted. Whatever held
    // the port may be gone in a minute; try again, 5 s doubling to 60 s.
    if (_beatsStopped) return;
    _beatsRetryMs = wasListening ? BEATS_RETRY_MIN_MS : Math.min(60_000, Math.max(BEATS_RETRY_MIN_MS, _beatsRetryMs * 2));
    beatsStats.bindRetries++;
    log.warn(`[Beats] trying to open the listener again in ${Math.round(_beatsRetryMs / 100) / 10} s`);
    if (_beatsRetryTimer) clearTimeout(_beatsRetryTimer);
    _beatsRetryTimer = setTimeout(() => { _beatsRetryTimer = null; if (!_beatsStopped) startBeatsReceiver(); }, _beatsRetryMs);
    _beatsRetryTimer.unref();
  });

  if (tlsOpts) {
    (_server as tls.Server).on("tlsClientError", (err: any, sock) => {
      log.debug(`[Beats] TLS handshake failed from ${(sock as any)?.remoteAddress ?? "unknown"}: ${err?.message ?? String(err)}`);
    });
  }

  // reusePort mirrors the syslog listener so every cluster worker can bind on
  // kernels that support it; elsewhere Node refuses the option (ENOTSUP), so it
  // is off there and the cluster module's shared handle distributes instead.
  (_server as any).listen({ port: BEATS_PORT, host: BEATS_BIND, reusePort: REUSE_PORT }, () => {
    beatsStats.listening = true;
    _beatsRetryMs = 0;
    setHealthFact("listener_down:beats", 0);
    log.info(
      `[Beats] Lumberjack receiver listening on ${BEATS_BIND}:${BEATS_PORT} ` +
        `(tls=${!!tlsOpts} mtls=${!!process.env.BEATS_TLS_CLIENT_CA} token=${REQUIRE_TOKEN ? "required" : "optional"} ` +
        `maxConns=${MAX_CONNS})`,
    );
  });
}

export async function stopBeatsReceiver(): Promise<void> {
  _beatsStopped = true;
  setHealthFact("listener_down:beats", 0);
  if (_beatsRetryTimer) { clearTimeout(_beatsRetryTimer); _beatsRetryTimer = null; }
  const srv = _server;
  _server = null;
  beatsStats.listening = false;
  // Destroy live sockets: an in-flight batch that has NOT been acked stays owned
  // by the shipper and is replayed on reconnect, so a hard close loses nothing.
  // Waiting on them instead would hang shutdown for the full idle timeout.
  for (const s of Array.from(_sockets)) {
    try {
      s.destroy();
    } catch {
      /* already gone */
    }
  }
  _sockets.clear();
  _connsPerIp.clear();
  beatsStats.connectionsActive = 0;
  if (!srv) return;
  await new Promise<void>((resolve) => {
    try {
      srv.close(() => resolve());
    } catch {
      resolve();
    }
    // Never let a stuck close() wedge graceful shutdown.
    setTimeout(resolve, 3_000).unref?.();
  });
  log.info("[Beats] receiver stopped");
}

// ── Test hooks ───────────────────────────────────────────────────────────────

/** Parse a raw frame buffer the way a connection would. Exported for tests and
 *  for the /api/beats/decode diagnostic an operator can use to prove a shipper's
 *  frames are well-formed without standing up a listener. */
export function _parseFramesForTest(buf: Buffer): {
  events: PendingEvent[];
  batches: ParsedBatch[];
  consumed: number;
  version: number;
  windowSize: number;
} {
  const ctx = newParseCtx(VER_2);
  const consumed = parseFrames(buf, ctx, false);
  const events = ctx.batches.flatMap((b) => b.events);
  return { events, batches: ctx.batches, consumed, version: ctx.version, windowSize: ctx.current?.window ?? 0 };
}

/** Build the 6-byte ack frame (test helper — the exact bytes libbeat expects). */
export function _buildAckForTest(seq: number, version: number = VER_2): Buffer {
  const frame = Buffer.allocUnsafe(6);
  frame[0] = version;
  frame[1] = FRAME_ACK;
  frame.writeUInt32BE(seq >>> 0, 2);
  return frame;
}
