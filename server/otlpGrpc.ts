/**
 * OpenTelemetry (OTLP/gRPC) receiver — the `:4317` half of native OTEL ingest.
 *
 * A real OTel SDK or Collector `otlp` exporter (as opposed to `otlphttp`) speaks
 * **gRPC** — HTTP/2 framing carrying the *same* protobuf messages the HTTP
 * receivers already decode. This module stands up a gRPC server on `:4317` that
 * reuses the existing decoders (`./otlpProtobuf`), flatteners (`./otlpIngest`),
 * and the shared machine-ingest path (`processIngestedLogs`, injected), so gRPC
 * ingest lands in the identical gate→write→correlate→AI pipeline as `/v1/logs`.
 *
 * LICENSE-CLEAN, DEPENDENCY-FREE. gRPC is implemented directly on Node's built-in
 * `http2` — **no `@grpc/grpc-js`**. (Written while the project was GPL-2.0-only,
 * with which Apache-2.0 is FSF-incompatible. Under AGPL-3.0-only Apache-2.0
 * would be compatible, but the dependency-free reader stays: it is smaller.) The
 * gRPC wire contract used here is small and stable:
 *   - unary call: HTTP/2 POST to `/<package>.<Service>/Export`, `content-type:
 *     application/grpc(+proto)`, body = one length-prefixed message
 *     (`[1-byte compressed-flag][4-byte big-endian length][protobuf bytes]`).
 *   - response: HTTP status is always 200; the real status rides in the HTTP/2
 *     **trailer** `grpc-status` (0 = OK). Body (for OK) is one length-prefixed
 *     `Export*ServiceResponse` — empty message = full success, or a
 *     `partial_success{ rejected_*, error_message }` when the noise filter drops.
 *
 * TRANSPORT NOTE: this binds **h2c** (cleartext HTTP/2), matching how ExSIEM's
 * other ingest listeners run behind a TLS-terminating proxy/load-balancer. Point
 * an exporter at it with `tls: { insecure: true }` (or terminate TLS upstream).
 *
 * OPT-IN: a new listening port is off by default. Enable with `ENABLE_OTLP_GRPC=
 * true` (`OTLP_GRPC_PORT` 4317, `OTLP_GRPC_BIND` 0.0.0.0, `OTLP_GRPC_MAX_BODY_MB`
 * 16). Auth is identical to the HTTP path — Bearer agent token or `x-api-key`
 * gRPC metadata; no anonymous ingest.
 *
 * #StumpIndustriesLLC;)
 */
import http2 from "http2";
import zlib from "zlib";
import { randomUUID } from "crypto";
import { createChildLogger } from "./logger";
import {
  otlpLogsToEntries, countOtlpLogRecords,
  otlpMetricsToEntries, countOtlpMetricDataPoints,
  otlpTracesToEntries, countOtlpSpans,
} from "./otlpIngest";
import { decodeOtlpLogs, decodeOtlpMetrics, decodeOtlpTraces } from "./otlpProtobuf";

import { otlpAckOutcome, INGEST_BUSY_RETRY_AFTER_SECONDS, type IngestAckInput, type OtlpSignal } from "./lib/ingestAckContract";
import { REUSE_PORT } from "./lib/reusePort";

const grpcLog = createChildLogger("otlp-grpc");

// gRPC status codes (subset used here) — https://grpc.io/docs/guides/status-codes/
const GRPC = {
  OK: 0, INVALID_ARGUMENT: 3, RESOURCE_EXHAUSTED: 8,
  UNIMPLEMENTED: 12, INTERNAL: 13, UNAVAILABLE: 14, UNAUTHENTICATED: 16,
} as const;

const MAX_RECORDS_PER_REQUEST = 10_000;

// ── injected dependencies (routes.ts internals kept private) ────────────────────
type IngestFn = (entries: any[], tenantId: string, batchId: string, source: string) => Promise<Partial<IngestAckInput> & { dropped: number }>;
type ResolveTenantFn = (req: any) => Promise<string | null>;

interface OtlpGrpcDeps {
  resolveTenant: ResolveTenantFn;
  ingest: IngestFn;
}

// Each OTLP signal → its gRPC method path + decode/flatten/count triplet. The
// rejected-count field inside every partial_success submessage is field 1, and
// error_message is field 2, so one response encoder covers all three.
const SERVICES: Record<string, {
  decode: (b: Buffer) => any; flatten: (b: any) => any[]; count: (b: any) => number; source: string;
}> = {
  "/opentelemetry.proto.collector.logs.v1.LogsService/Export":
    { decode: decodeOtlpLogs, flatten: otlpLogsToEntries, count: countOtlpLogRecords, source: "logs" },
  "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export":
    { decode: decodeOtlpMetrics, flatten: otlpMetricsToEntries, count: countOtlpMetricDataPoints, source: "metrics" },
  "/opentelemetry.proto.collector.trace.v1.TraceService/Export":
    { decode: decodeOtlpTraces, flatten: otlpTracesToEntries, count: countOtlpSpans, source: "traces" },
};

// ── minimal protobuf encoder for the Export*ServiceResponse ─────────────────────
function varint(n: number): Buffer {
  const out: number[] = [];
  let v = n;
  while (v > 0x7f) { out.push((v & 0x7f) | 0x80); v = Math.floor(v / 128); }
  out.push(v & 0x7f);
  return Buffer.from(out);
}
const tag = (field: number, wire: number) => varint((field << 3) | wire);

// Empty message = full success. With drops, encode partial_success (field 1) →
// { rejected_* = 1 (varint), error_message = 2 (string) }.
//
// The reason is a PARAMETER, not a constant. It used to read "records dropped
// by ExSIEM noise filter" for every drop, including the ones the writer shed
// under backpressure — and partial_success at grpc-status OK means "rejected
// on purpose, resending will not help", so an exporter was told to discard
// telemetry ExSIEM wanted back, blamed on a filter that never ran. This is the
// same defect the HTTP lanes carried (2.1339.0 audit, M-03); only that half
// was fixed with it. lib/ingestAckContract.ts is the one place the decision
// is made, for gRPC as for HTTP.
function encodeResponse(rejected: number, reason: string): Buffer {
  if (!rejected || rejected <= 0) return Buffer.alloc(0);
  const msg = Buffer.from(reason, "utf8");
  const sub = Buffer.concat([
    tag(1, 0), varint(rejected),
    tag(2, 2), varint(msg.length), msg,
  ]);
  return Buffer.concat([tag(1, 2), varint(sub.length), sub]);
}

// Wrap a protobuf message in one gRPC length-prefixed frame (identity encoding).
function grpcFrame(msg: Buffer): Buffer {
  const header = Buffer.alloc(5);
  header[0] = 0; // not compressed
  header.writeUInt32BE(msg.length, 1);
  return Buffer.concat([header, msg]);
}

const lenField = (field: number, body: Buffer) => Buffer.concat([tag(field, 2), varint(body.length), body]);
const strField = (field: number, s: string) => lenField(field, Buffer.from(s, "utf8"));

// ── standard gRPC infrastructure services (health + reflection) ─────────────────
// So the endpoint is deployable behind k8s/gRPC load balancers (Check) and
// discoverable with `grpcurl … list` (reflection list_services). Full
// file-descriptor reflection (grpcurl describe/call) is intentionally not
// provided — OTLP collectors don't need it, and it would require shipping
// compiled descriptors.
const HEALTH_CHECK_PATH = "/grpc.health.v1.Health/Check";
const REFLECTION_PATHS = new Set([
  "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
  "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
]);

// grpc.health.v1 HealthCheckResponse { ServingStatus status = 1 }; 1 = SERVING.
function encodeHealthResponse(): Buffer { return Buffer.concat([tag(1, 0), varint(1)]); }

// The service names we advertise via reflection: the three OTLP services (derived
// from the method paths) plus health + reflection itself.
const ADVERTISED_SERVICES = [
  ...Object.keys(SERVICES).map((p) => p.slice(1, p.lastIndexOf("/"))),
  "grpc.health.v1.Health",
  "grpc.reflection.v1.ServerReflection",
];

// ServerReflectionResponse { ListServiceResponse list_services_response = 6 }
//   ListServiceResponse { repeated ServiceResponse service = 1 }
//     ServiceResponse { string name = 1 }
function encodeReflectionListResponse(): Buffer {
  const list = Buffer.concat(ADVERTISED_SERVICES.map((name) => lenField(1, strField(1, name))));
  return lenField(6, list);
}
// ServerReflectionResponse { ErrorResponse error_response = 7 }
//   ErrorResponse { int32 error_code = 1; string error_message = 2 }
function encodeReflectionError(): Buffer {
  const err = Buffer.concat([tag(1, 0), varint(GRPC.UNIMPLEMENTED), strField(2, "only list_services is supported")]);
  return lenField(7, err);
}

// Does the FIRST gRPC message frame in `raw` carry protobuf top-level field `field`?
// Used to detect a ServerReflectionRequest.list_services (field 6) without a full
// decoder. Tolerant of a malformed frame (returns false).
function firstFrameHasField(raw: Buffer, field: number): boolean {
  if (raw.length < 5) return false;
  const len = raw.readUInt32BE(1);
  const msg = raw.subarray(5, Math.min(5 + len, raw.length));
  let p = 0;
  const readVarint = (): number => {
    let shift = 0, val = 0, b: number;
    do { if (p >= msg.length) throw new Error("eof"); b = msg[p++]; val += (b & 0x7f) * Math.pow(2, shift); shift += 7; } while (b & 0x80);
    return val;
  };
  try {
    while (p < msg.length) {
      const t = readVarint();
      const f = Math.floor(t / 8), w = t & 7;
      if (f === field) return true;
      if (w === 0) readVarint();
      else if (w === 2) { const l = readVarint(); p += l; }
      else if (w === 1) p += 8;
      else if (w === 5) p += 4;
      else return false;
    }
  } catch { return false; }
  return false;
}

// ── server singleton ────────────────────────────────────────────────────────────
let server: http2.Http2Server | null = null;

/**
 * Start the OTLP/gRPC listener (no-op unless ENABLE_OTLP_GRPC=true).
 * Reuses the injected tenant resolver + ingest path so gRPC behaves identically
 * to the HTTP OTLP endpoints. Idempotent.
 */
export function startOtlpGrpcServer(deps: OtlpGrpcDeps): void {
  if (server) return; // idempotent double-start guard
  if (process.env.ENABLE_OTLP_GRPC !== "true") return;

  const port = parseInt(process.env.OTLP_GRPC_PORT ?? "4317", 10) || 4317;
  const bind = process.env.OTLP_GRPC_BIND ?? "0.0.0.0";
  const maxBody = Math.max(1, parseInt(process.env.OTLP_GRPC_MAX_BODY_MB ?? "16", 10) || 16) * 1024 * 1024;

  const srv = http2.createServer();

  // Reply on a stream with a gRPC status; body frame only for OK. Uses HTTP/2
  // trailers (waitForTrailers) so grpc-status lands after the (optional) DATA.
  function reply(stream: http2.ServerHttp2Stream, status: number, message?: string, body?: Buffer): void {
    if (stream.destroyed || stream.closed) return;
    try {
      stream.respond({ ":status": 200, "content-type": "application/grpc" }, { waitForTrailers: true });
      stream.once("wantTrailers", () => {
        const trailers: Record<string, string> = { "grpc-status": String(status) };
        // grpc-message must be percent-encoded (it rides in an HTTP/2 header).
        if (message) trailers["grpc-message"] = encodeURIComponent(message);
        try { stream.sendTrailers(trailers); } catch { /* stream gone */ }
      });
      if (status === GRPC.OK && body) stream.end(grpcFrame(body));
      else stream.end();
    } catch {
      try { stream.destroy(); } catch { /* ignore */ }
    }
  }

  srv.on("stream", (stream, headers) => {
    stream.on("error", () => { /* client reset / broken pipe — nothing to do */ });

    const path = String(headers[":path"] || "");
    const method = String(headers[":method"] || "");
    const ctype = String(headers["content-type"] || "").toLowerCase();

    if (method !== "POST") { reply(stream, GRPC.UNIMPLEMENTED, "gRPC requires POST"); return; }
    if (!ctype.startsWith("application/grpc")) { reply(stream, GRPC.INVALID_ARGUMENT, "expected content-type application/grpc"); return; }
    if (ctype.includes("+json")) { reply(stream, GRPC.UNIMPLEMENTED, "only application/grpc+proto is supported"); return; }
    const svc = SERVICES[path];
    const kind: "otlp" | "health" | "reflection" | null =
      svc ? "otlp" : (path === HEALTH_CHECK_PATH ? "health" : REFLECTION_PATHS.has(path) ? "reflection" : null);
    if (!kind) { reply(stream, GRPC.UNIMPLEMENTED, `unknown gRPC method: ${path}`); return; }

    const chunks: Buffer[] = [];
    let size = 0;
    let aborted = false;
    // Auth from the gRPC metadata (HTTP/2 headers) BEFORE a single body byte is
    // retained: h2c on 0.0.0.0 with no limiter let an anonymous peer cost 16 MB
    // of buffering + gunzip + protobuf decode per stream. The stream is paused
    // (HTTP/2 flow control bounds what the peer can push meanwhile) until the
    // verdict is in; health/reflection need no credential.
    const remoteIp = String((stream.session?.socket as any)?.remoteAddress || "").replace(/^::ffff:/, "");
    const pseudoReq = { headers, ip: remoteIp, socket: { remoteAddress: remoteIp } };
    let authedTenant: string | null = null;
    stream.pause();
    const authP: Promise<string | null> = kind === "otlp"
      ? deps.resolveTenant(pseudoReq).catch(() => null)
      : Promise.resolve("n/a");
    // The two @typescript-eslint findings this file carries are both here and
    // both were checked, in September 2026, when correcting the lint ratchet's
    // type-aware under-count made them visible for the first time (they had been
    // reported as zero long enough for the committed baseline to record zero).
    // Neither is a live defect, and the reasoning is written down so the next
    // reader does not have to redo it — or, worse, "fix" working code in an
    // unauthenticated ingest path:
    //
    //   - no-floating-promises on this .then(). A throw inside the callback
    //     would be the serious version — the stream is PAUSED here, so an
    //     escaping error would leave it paused until the peer gave up. It
    //     cannot happen: reply() returns early when the stream is destroyed or
    //     closed, wraps stream.respond() in try/catch and destroys the stream
    //     if that throws, and stream.resume() on a destroyed Readable is a
    //     no-op. Both statements below are non-throwing by construction.
    //   - no-misused-promises on the async "end" listener further down. Its
    //     whole body is inside a try/catch whose handler replies INTERNAL, so
    //     the await is settled.
    //
    // If either is ever cleaned up, do it as part of the general
    // no-misused-promises burn-down, not as a bug fix.
    authP.then((t) => {
      if (kind === "otlp" && !t) {
        aborted = true;
        // reply() responds with the trailers and ends the stream; body bytes
        // that still arrive are dropped by the `aborted` guard below.
        reply(stream, GRPC.UNAUTHENTICATED, "valid agent token (Bearer) or x-api-key metadata required");
        return;
      }
      authedTenant = t;
      stream.resume();
    });
    stream.on("data", (c: Buffer) => {
      if (aborted) return;
      size += c.length;
      if (size > maxBody + 5) {
        aborted = true;
        reply(stream, GRPC.RESOURCE_EXHAUSTED, "OTLP gRPC message too large");
        try { stream.close(); } catch { /* already gone */ }
      }
      else chunks.push(c);
    });

    stream.on("end", async () => {
      if (aborted) return;
      try {
        const raw = Buffer.concat(chunks, size);

        // Health check: liveness/readiness probes send HealthCheckRequest (service
        // name optional). The process is up if we're here → SERVING.
        if (kind === "health") { reply(stream, GRPC.OK, undefined, encodeHealthResponse()); return; }

        // Reflection: answer `list_services` (grpcurl list) with our service list;
        // any other request kind (file-descriptor lookup) → an ErrorResponse.
        if (kind === "reflection") {
          const body = firstFrameHasField(raw, 6) ? encodeReflectionListResponse() : encodeReflectionError();
          reply(stream, GRPC.OK, undefined, body);
          return;
        }

        // One length-prefixed frame: [flag][uint32 BE len][message].
        if (raw.length < 5) { reply(stream, GRPC.INVALID_ARGUMENT, "truncated gRPC frame"); return; }
        const compressed = raw[0] === 1;
        const len = raw.readUInt32BE(1);
        if (5 + len > raw.length) { reply(stream, GRPC.INVALID_ARGUMENT, "gRPC frame length exceeds payload"); return; }
        let message = raw.subarray(5, 5 + len);
        if (compressed) {
          // Flag=1 → the message-encoding named in grpc-encoding (gzip is the
          // only widely-used one); decompress before decoding.
          //
          // BOUND THE OUTPUT: without maxOutputLength, gunzipSync fully inflates a
          // decompression bomb (gzip ratio up to ~1032:1, so a ~16 MB frame → ~16 GB)
          // in ONE synchronous allocation before the post-inflate size check below can
          // reject it — an unauthenticated (this runs before resolveTenant) memory-
          // exhaustion + event-loop-stall DoS. maxOutputLength makes zlib abort with
          // ERR_BUFFER_TOO_LARGE the moment the inflated size would exceed the cap,
          // before the large allocation happens. A genuine non-gzip payload throws a
          // different error → still reported as unsupported compression.
          try { message = zlib.gunzipSync(message, { maxOutputLength: maxBody }); }
          catch (e: any) {
            if (e?.code === "ERR_BUFFER_TOO_LARGE" || e instanceof RangeError) {
              reply(stream, GRPC.RESOURCE_EXHAUSTED, "decompressed OTLP message too large"); return;
            }
            reply(stream, GRPC.UNIMPLEMENTED, "unsupported gRPC compression (only gzip)"); return;
          }
          // Redundant now that maxOutputLength caps the inflate, but kept as a
          // defensive backstop in case the zlib bound ever regresses.
          if (message.length > maxBody) { reply(stream, GRPC.RESOURCE_EXHAUSTED, "decompressed OTLP message too large"); return; }
        }

        if (!svc) { reply(stream, GRPC.INTERNAL, "no OTLP service"); return; } // unreachable: kind==='otlp' ⇒ svc set

        let body: any;
        try { body = svc.decode(message); }
        catch (e: any) { reply(stream, GRPC.INVALID_ARGUMENT, `malformed OTLP protobuf: ${e?.message ?? String(e)}`); return; }

        // The verdict was resolved from the metadata at stream open (above).
        const tenantId = authedTenant && authedTenant !== "n/a" ? authedTenant : null;
        if (!tenantId) { reply(stream, GRPC.UNAUTHENTICATED, "valid agent token (Bearer) or x-api-key metadata required"); return; }

        const total = svc.count(body);
        if (total > MAX_RECORDS_PER_REQUEST) {
          reply(stream, GRPC.RESOURCE_EXHAUSTED, `too many records (${total}); cap is ${MAX_RECORDS_PER_REQUEST} per request`);
          return;
        }

        let entries: any[];
        try { entries = svc.flatten(body); }
        catch (e: any) { reply(stream, GRPC.INVALID_ARGUMENT, `malformed OTLP payload: ${e?.message ?? String(e)}`); return; }

        if (entries.length === 0) { reply(stream, GRPC.OK, undefined, encodeResponse(0, "")); return; }

        const batchId = randomUUID();
        // The exporter's own address is a fallback (posterIp), never the record's source (D6, Ingest D4).
        const withIp = entries.map((e) => ({ ...e, posterIp: remoteIp }));
        const result = await deps.ingest(withIp, tenantId, batchId, "otlp");
        // Same contract as the HTTP lanes: backpressure loss is a RETRYABLE
        // refusal (UNAVAILABLE, which is what an OTLP exporter retries), policy
        // loss is a deliberate partial_success the exporter must not re-send.
        const dropped = result?.dropped ?? 0;
        const ack = otlpAckOutcome({
          accepted: result?.accepted ?? Math.max(0, entries.length - dropped),
          dropped,
          policyDropped: result?.policyDropped ?? dropped,
          backpressureDropped: result?.backpressureDropped ?? 0,
          total: result?.total ?? entries.length,
        }, svc.source as OtlpSignal);
        if (ack.status === 503) {
          grpcLog.warn(`[OTLP/gRPC] refusing ${ack.body.rejected} unheld ${svc.source} record(s) retryably (tenant ${tenantId})`);
          reply(stream, GRPC.UNAVAILABLE, `${ack.body.message} Retry after ${INGEST_BUSY_RETRY_AFTER_SECONDS}s.`);
          return;
        }
        const ps = ack.body?.partialSuccess ?? {};
        const rejected = Number(ps.rejectedLogRecords ?? ps.rejectedDataPoints ?? ps.rejectedSpans ?? 0);
        reply(stream, GRPC.OK, undefined, encodeResponse(rejected, String(ps.errorMessage ?? "")));
      } catch (e: any) {
        grpcLog.error(`[OTLP/gRPC] ingestion error: ${e?.message ?? String(e)}`, { stack: e?.stack });
        reply(stream, GRPC.INTERNAL, "OTLP gRPC ingestion failed");
      }
    });
  });

  srv.on("session", (session) => { session.on("error", () => { /* transport reset */ }); });
  srv.on("error", (err) => {
    grpcLog.error(`[OTLP/gRPC] server error: ${err.message}`);
    try { srv.close(); } catch { /* ignore */ }
    if (server === srv) server = null;
  });

  // reusePort so every cluster worker can bind :4317 (matches the main server).
  srv.listen({ port, host: bind, reusePort: REUSE_PORT }, () => {
    grpcLog.info(`OTLP/gRPC receiver on ${bind}:${port} (h2c — terminate TLS upstream or use exporter tls.insecure; + health/reflection)`);
  });
  server = srv;
}

/** Stop the OTLP/gRPC listener (no-op if not running). */
export function stopOtlpGrpcServer(): void {
  if (!server) return;
  try { server.close(); } catch { /* ignore */ }
  server = null;
}
