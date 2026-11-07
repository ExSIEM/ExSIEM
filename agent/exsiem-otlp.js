/**
 * Embedded OpenTelemetry (OTLP/HTTP) receiver for the ExSIEM endpoint agent.
 *
 * Turns the agent into a local OTLP collector: point any OTel SDK or an
 * `otlphttp` exporter at http://<agent-host>:4318/v1/{logs,metrics,traces} and
 * the records flow through the agent's existing durable spool → /api/agents/logs,
 * exactly like the syslog forwarder (see startSyslogForwarder in exsiem-agent.js).
 * This lets applications on the same host emit native OpenTelemetry with no extra
 * sidecar, and the agent's offline buffering / at-least-once delivery / edge log
 * pipeline all apply for free.
 *
 * WHY A SECOND COPY OF THE OTLP LOGIC. The server has the same decode + flatten in
 * server/otlpProtobuf.ts and server/otlpIngest.ts, but the agent is a standalone
 * CommonJS artifact shipped to endpoints — it cannot import server (TS/ESM) code.
 * So the protobuf reader and the resource→scope→record flatteners are ported here
 * byte-for-byte. A parity test (tests/otlp-agent-parity.test.ts) pins the two
 * copies together so a change on one side that isn't mirrored fails CI.
 *
 * Accepts BOTH wire forms an exporter may send:
 *   - application/json                 (proto-JSON — camelCase or snake_case)
 *   - application/x-protobuf | /protobuf | /octet-stream (the OTel default)
 * and answers with the matching Export*ServiceResponse (JSON {partialSuccess:{}}
 * or an empty protobuf message = full success), so exporters report success.
 *
 * Full success means the records were QUEUED. When enqueue refuses them the
 * answer is 503 + Retry-After, not a full-success message with an internal
 * counter nobody sees (audit 2.1339.0 M-03) — see the export handler below.
 *
 * Self-contained: no external dependency, only Node's http. Binds loopback by
 * default (like the syslog forwarder) — a non-loopback bind is opt-in and warned.
 *
 * #StumpIndustriesLLC;)
 */
const http = require("http");
const crypto = require("crypto");

/** Loopback binds are reachable only from this host; anything else is off-host exposure. */
function isLoopbackBind(b) {
  const s = String(b || "").trim().toLowerCase();
  return s === "127.0.0.1" || s === "localhost" || s === "::1" || s === "[::1]" || s.startsWith("127.");
}

/** Constant-time compare of a presented credential against the configured one. */
function tokenMatches(presented, expected) {
  if (typeof presented !== "string" || typeof expected !== "string" || !presented || !expected) return false;
  const a = Buffer.from(presented);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false; // length is not secret here; avoids a throw
  return crypto.timingSafeEqual(a, b);
}

// ────────────────────────────────────────────────────────────────────────────
// PART 1 — OTLP/HTTP protobuf reader (port of server/otlpProtobuf.ts).
// Field numbers + wire types come straight from the OTLP protocol
// (opentelemetry.proto.{logs,metrics,trace,common,resource}.v1).
// ────────────────────────────────────────────────────────────────────────────

// A cursor over a Buffer. Every read advances `p` and is bounds-checked so a
// truncated/hostile body throws (→ 400) rather than looping.
class Reader {
  constructor(buf, start = 0, end = buf.length) {
    this.buf = buf;
    this.p = start;
    this.end = end;
  }
  get atEnd() { return this.p >= this.end; }

  varint() {
    let shift = 0, result = 0;
    while (true) {
      if (this.p >= this.end) throw new Error("OTLP protobuf: varint overran buffer");
      const b = this.buf[this.p++];
      result += (b & 0x7f) * Math.pow(2, shift);
      if ((b & 0x80) === 0) break;
      shift += 7;
      if (shift > 70) throw new Error("OTLP protobuf: varint too long");
    }
    return result;
  }

  varintBig() {
    let shift = 0n, result = 0n;
    while (true) {
      if (this.p >= this.end) throw new Error("OTLP protobuf: varint64 overran buffer");
      const b = this.buf[this.p++];
      result |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7n;
      if (shift > 70n) throw new Error("OTLP protobuf: varint64 too long");
    }
    return result;
  }

  u64() {
    if (this.p + 8 > this.end) throw new Error("OTLP protobuf: fixed64 overran buffer");
    const lo = this.buf.readUInt32LE(this.p);
    const hi = this.buf.readUInt32LE(this.p + 4);
    this.p += 8;
    return (BigInt(hi) << 32n) | BigInt(lo);
  }
  double() {
    if (this.p + 8 > this.end) throw new Error("OTLP protobuf: double overran buffer");
    const v = this.buf.readDoubleLE(this.p);
    this.p += 8;
    return v;
  }

  lenBounds() {
    const len = this.varint();
    const s = this.p;
    const e = s + len;
    if (e > this.end) throw new Error("OTLP protobuf: length-delimited field overran buffer");
    this.p = e;
    return [s, e];
  }
  string() {
    const [s, e] = this.lenBounds();
    return this.buf.toString("utf8", s, e);
  }
  bytesHex() {
    const [s, e] = this.lenBounds();
    return this.buf.toString("hex", s, e);
  }

  sub(fn) {
    const [s, e] = this.lenBounds();
    const savedEnd = this.end;
    this.p = s;
    this.end = e;
    const v = fn(this, e);
    this.p = e;
    this.end = savedEnd;
    return v;
  }
  packed(each) {
    const [s, e] = this.lenBounds();
    const savedEnd = this.end;
    this.p = s;
    this.end = e;
    const out = [];
    while (this.p < e) out.push(each(this));
    this.p = e;
    this.end = savedEnd;
    return out;
  }

  skip(wire) {
    switch (wire) {
      case 0: this.varint(); break;
      case 1: this.p += 8; break;
      case 5: this.p += 4; break;
      case 2: { const [, e] = this.lenBounds(); this.p = e; break; }
      default: throw new Error(`OTLP protobuf: unsupported wire type ${wire}`);
    }
    if (this.p > this.end) throw new Error("OTLP protobuf: skip overran buffer");
  }
}

const u64ToDecimal = (v) => v.toString();
const s64ToNumber = (v) => Number(v >= (1n << 63n) ? v - (1n << 64n) : v);

function eachField(r, _end, on) {
  while (!r.atEnd) {
    const tag = r.varint();
    const field = tag >>> 3;
    const wire = tag & 0x7;
    if (!on(field, wire)) r.skip(wire);
  }
}

// ── common types ──
function readAnyValue(r, end) {
  const out = {};
  eachField(r, end, (field) => {
    switch (field) {
      case 1: out.stringValue = r.string(); return true;
      case 2: out.boolValue = r.varint() !== 0; return true;
      case 3: out.intValue = Number(r.varintBig()); return true;
      case 4: out.doubleValue = r.double(); return true;
      case 5: out.arrayValue = { values: r.sub(readAnyValueArray) }; return true;
      case 6: out.kvlistValue = { values: r.sub(readKeyValueList) }; return true;
      case 7: out.bytesValue = r.bytesHex(); return true;
      default: return false;
    }
  });
  return out;
}
function readAnyValueArray(r, end) {
  const vals = [];
  eachField(r, end, (field) => {
    if (field === 1) { vals.push(r.sub(readAnyValue)); return true; }
    return false;
  });
  return vals;
}
function readKeyValue(r, end) {
  const kv = {};
  eachField(r, end, (field) => {
    if (field === 1) { kv.key = r.string(); return true; }
    if (field === 2) { kv.value = r.sub(readAnyValue); return true; }
    return false;
  });
  return kv;
}
function readKeyValueList(r, end) {
  const kvs = [];
  eachField(r, end, (field) => {
    if (field === 1) { kvs.push(r.sub(readKeyValue)); return true; }
    return false;
  });
  return kvs;
}
function readResource(r, end) {
  const attributes = [];
  eachField(r, end, (field) => {
    if (field === 1) { attributes.push(r.sub(readKeyValue)); return true; }
    return false;
  });
  return { attributes };
}
function readScope(r, end) {
  const scope = {};
  const attrs = [];
  eachField(r, end, (field) => {
    if (field === 1) { scope.name = r.string(); return true; }
    if (field === 2) { scope.version = r.string(); return true; }
    if (field === 3) { attrs.push(r.sub(readKeyValue)); return true; }
    return false;
  });
  if (attrs.length) scope.attributes = attrs;
  return scope;
}

// ── logs ──
function readLogRecord(r, end) {
  const rec = {};
  const attrs = [];
  eachField(r, end, (field) => {
    switch (field) {
      case 1: rec.timeUnixNano = u64ToDecimal(r.u64()); return true;
      case 2: rec.severityNumber = r.varint(); return true;
      case 3: rec.severityText = r.string(); return true;
      case 5: rec.body = r.sub(readAnyValue); return true;
      case 6: attrs.push(r.sub(readKeyValue)); return true;
      case 9: rec.traceId = r.bytesHex(); return true;
      case 10: rec.spanId = r.bytesHex(); return true;
      case 11: rec.observedTimeUnixNano = u64ToDecimal(r.u64()); return true;
      default: return false;
    }
  });
  if (attrs.length) rec.attributes = attrs;
  return rec;
}
function readScopeLogs(r, end) {
  const sl = {};
  const records = [];
  eachField(r, end, (field) => {
    if (field === 1) { sl.scope = r.sub(readScope); return true; }
    if (field === 2) { records.push(r.sub(readLogRecord)); return true; }
    return false;
  });
  sl.logRecords = records;
  return sl;
}
function readResourceLogs(r, end) {
  const rl = {};
  const scopeLogs = [];
  eachField(r, end, (field) => {
    if (field === 1) { rl.resource = r.sub(readResource); return true; }
    if (field === 2) { scopeLogs.push(r.sub(readScopeLogs)); return true; }
    return false;
  });
  rl.scopeLogs = scopeLogs;
  return rl;
}
/** Decode an OTLP ExportLogsServiceRequest protobuf into { resourceLogs: [...] }. */
function decodeOtlpLogs(buf) {
  const r = new Reader(buf);
  const resourceLogs = [];
  eachField(r, buf.length, (field) => {
    if (field === 1) { resourceLogs.push(r.sub(readResourceLogs)); return true; }
    return false;
  });
  return { resourceLogs };
}

// ── traces ──
function readStatus(r, end) {
  const st = {};
  eachField(r, end, (field) => {
    if (field === 2) { st.message = r.string(); return true; }
    if (field === 3) { st.code = r.varint(); return true; }
    return false;
  });
  return st;
}
function readSpan(r, end) {
  const sp = {};
  const attrs = [];
  eachField(r, end, (field) => {
    switch (field) {
      case 1: sp.traceId = r.bytesHex(); return true;
      case 2: sp.spanId = r.bytesHex(); return true;
      case 4: sp.parentSpanId = r.bytesHex(); return true;
      case 5: sp.name = r.string(); return true;
      case 6: sp.kind = r.varint(); return true;
      case 7: sp.startTimeUnixNano = u64ToDecimal(r.u64()); return true;
      case 8: sp.endTimeUnixNano = u64ToDecimal(r.u64()); return true;
      case 9: attrs.push(r.sub(readKeyValue)); return true;
      case 15: sp.status = r.sub(readStatus); return true;
      default: return false;
    }
  });
  if (attrs.length) sp.attributes = attrs;
  return sp;
}
function readScopeSpans(r, end) {
  const ss = {};
  const spans = [];
  eachField(r, end, (field) => {
    if (field === 1) { ss.scope = r.sub(readScope); return true; }
    if (field === 2) { spans.push(r.sub(readSpan)); return true; }
    return false;
  });
  ss.spans = spans;
  return ss;
}
function readResourceSpans(r, end) {
  const rs = {};
  const scopeSpans = [];
  eachField(r, end, (field) => {
    if (field === 1) { rs.resource = r.sub(readResource); return true; }
    if (field === 2) { scopeSpans.push(r.sub(readScopeSpans)); return true; }
    return false;
  });
  rs.scopeSpans = scopeSpans;
  return rs;
}
/** Decode an OTLP ExportTraceServiceRequest protobuf into { resourceSpans: [...] }. */
function decodeOtlpTraces(buf) {
  const r = new Reader(buf);
  const resourceSpans = [];
  eachField(r, buf.length, (field) => {
    if (field === 1) { resourceSpans.push(r.sub(readResourceSpans)); return true; }
    return false;
  });
  return { resourceSpans };
}

// ── metrics ──
function readNumberDataPoint(r, end) {
  const dp = {};
  const attrs = [];
  eachField(r, end, (field) => {
    switch (field) {
      case 2: dp.startTimeUnixNano = u64ToDecimal(r.u64()); return true;
      case 3: dp.timeUnixNano = u64ToDecimal(r.u64()); return true;
      case 4: dp.asDouble = r.double(); return true;
      case 6: dp.asInt = s64ToNumber(r.u64()); return true;
      case 7: attrs.push(r.sub(readKeyValue)); return true;
      default: return false;
    }
  });
  if (attrs.length) dp.attributes = attrs;
  return dp;
}
function readHistogramDataPoint(r, end) {
  const dp = {};
  const attrs = [];
  eachField(r, end, (field) => {
    switch (field) {
      case 2: dp.startTimeUnixNano = u64ToDecimal(r.u64()); return true;
      case 3: dp.timeUnixNano = u64ToDecimal(r.u64()); return true;
      case 4: dp.count = u64ToDecimal(r.u64()); return true;
      case 5: dp.sum = r.double(); return true;
      case 6: dp.bucketCounts = r.packed((rr) => u64ToDecimal(rr.u64())); return true;
      case 7: dp.explicitBounds = r.packed((rr) => rr.double()); return true;
      case 9: attrs.push(r.sub(readKeyValue)); return true;
      case 11: dp.min = r.double(); return true;
      case 12: dp.max = r.double(); return true;
      default: return false;
    }
  });
  if (attrs.length) dp.attributes = attrs;
  return dp;
}
function readExpHistOrSummaryDataPoint(r, end, isSummary) {
  const dp = {};
  const attrs = [];
  const quantiles = [];
  eachField(r, end, (field) => {
    if (field === 1) { attrs.push(r.sub(readKeyValue)); return true; }
    switch (field) {
      case 2: dp.startTimeUnixNano = u64ToDecimal(r.u64()); return true;
      case 3: dp.timeUnixNano = u64ToDecimal(r.u64()); return true;
      case 4: dp.count = u64ToDecimal(r.u64()); return true;
      case 5: dp.sum = r.double(); return true;
      case 6:
        if (isSummary) { quantiles.push(r.sub(readValueAtQuantile)); return true; }
        return false;
      default: return false;
    }
  });
  if (attrs.length) dp.attributes = attrs;
  if (quantiles.length) dp.quantileValues = quantiles;
  return dp;
}
function readValueAtQuantile(r, end) {
  const q = {};
  eachField(r, end, (field) => {
    if (field === 1) { q.quantile = r.double(); return true; }
    if (field === 2) { q.value = r.double(); return true; }
    return false;
  });
  return q;
}
function readDataPointList(r, end, kind) {
  const dataPoints = [];
  const wrap = { dataPoints };
  eachField(r, end, (field) => {
    if (field === 1) {
      if (kind === "gauge" || kind === "sum") dataPoints.push(r.sub(readNumberDataPoint));
      else if (kind === "histogram") dataPoints.push(r.sub(readHistogramDataPoint));
      else if (kind === "exponentialHistogram") dataPoints.push(r.sub((rr, e) => readExpHistOrSummaryDataPoint(rr, e, false)));
      else dataPoints.push(r.sub((rr, e) => readExpHistOrSummaryDataPoint(rr, e, true)));
      return true;
    }
    if (field === 2 && (kind === "sum" || kind === "histogram" || kind === "exponentialHistogram")) { wrap.aggregationTemporality = r.varint(); return true; }
    if (field === 3 && kind === "sum") { wrap.isMonotonic = r.varint() !== 0; return true; }
    return false;
  });
  return wrap;
}
function readMetric(r, end) {
  const m = {};
  eachField(r, end, (field) => {
    switch (field) {
      case 1: m.name = r.string(); return true;
      case 2: m.description = r.string(); return true;
      case 3: m.unit = r.string(); return true;
      case 5: m.gauge = r.sub((rr, e) => readDataPointList(rr, e, "gauge")); return true;
      case 7: m.sum = r.sub((rr, e) => readDataPointList(rr, e, "sum")); return true;
      case 9: m.histogram = r.sub((rr, e) => readDataPointList(rr, e, "histogram")); return true;
      case 10: m.exponentialHistogram = r.sub((rr, e) => readDataPointList(rr, e, "exponentialHistogram")); return true;
      case 11: m.summary = r.sub((rr, e) => readDataPointList(rr, e, "summary")); return true;
      default: return false;
    }
  });
  return m;
}
function readScopeMetrics(r, end) {
  const sm = {};
  const metrics = [];
  eachField(r, end, (field) => {
    if (field === 1) { sm.scope = r.sub(readScope); return true; }
    if (field === 2) { metrics.push(r.sub(readMetric)); return true; }
    return false;
  });
  sm.metrics = metrics;
  return sm;
}
function readResourceMetrics(r, end) {
  const rm = {};
  const scopeMetrics = [];
  eachField(r, end, (field) => {
    if (field === 1) { rm.resource = r.sub(readResource); return true; }
    if (field === 2) { scopeMetrics.push(r.sub(readScopeMetrics)); return true; }
    return false;
  });
  rm.scopeMetrics = scopeMetrics;
  return rm;
}
/** Decode an OTLP ExportMetricsServiceRequest protobuf into { resourceMetrics: [...] }. */
function decodeOtlpMetrics(buf) {
  const r = new Reader(buf);
  const resourceMetrics = [];
  eachField(r, buf.length, (field) => {
    if (field === 1) { resourceMetrics.push(r.sub(readResourceMetrics)); return true; }
    return false;
  });
  return { resourceMetrics };
}

// ────────────────────────────────────────────────────────────────────────────
// PART 2 — flatten OTLP proto-JSON → normalized agent log entries
// (port of server/otlpIngest.ts). Output shape:
//   { timestamp, source, level, category, message, sourceIp?, user?, rawPayload }
// ────────────────────────────────────────────────────────────────────────────

const OTLP_MAX_DEPTH = 32;

function anyValueToJs(v, depth = 0) {
  if (depth > OTLP_MAX_DEPTH) return null;
  if (v == null || typeof v !== "object") return v;
  if ("stringValue" in v) return v.stringValue;
  if ("intValue" in v) return typeof v.intValue === "string" ? Number(v.intValue) : v.intValue;
  if ("doubleValue" in v) return v.doubleValue;
  if ("boolValue" in v) return v.boolValue;
  if ("bytesValue" in v) return v.bytesValue;
  if ("arrayValue" in v) return (v.arrayValue?.values ?? []).map((x) => anyValueToJs(x, depth + 1));
  if ("kvlistValue" in v) return attrsToObject(v.kvlistValue?.values ?? [], depth + 1);
  return v;
}

function attrsToObject(attrs, depth = 0) {
  const o = {};
  for (const a of attrs ?? []) {
    if (a?.key != null) o[String(a.key)] = anyValueToJs(a.value, depth + 1);
  }
  return o;
}

function severityToLevel(num, text) {
  const n = typeof num === "number" ? num : (typeof num === "string" ? Number(num) : NaN);
  if (Number.isFinite(n) && n > 0) {
    if (n >= 17) return "error";
    if (n >= 13) return "warn";
    if (n >= 9) return "info";
    return "debug";
  }
  const t = (text ?? "").toLowerCase();
  if (/fatal|error|crit|emerg|alert|severe/.test(t)) return "error";
  if (/warn/.test(t)) return "warn";
  if (/debug|trace/.test(t)) return "debug";
  return "info";
}

function bodyToMessage(body) {
  if (body == null) return "";
  const v = anyValueToJs(body);
  return typeof v === "string" ? v : JSON.stringify(v);
}

function nanoToDate(nano) {
  if (nano == null) return new Date();
  const n = typeof nano === "string" ? Number(nano) : nano;
  if (!Number.isFinite(n) || n <= 0) return new Date();
  return new Date(Math.floor(n / 1e6));
}

const first = (o, keys) => {
  for (const k of keys) if (o[k] != null && o[k] !== "") return o[k];
  return undefined;
};

// The peer that connected. server.address is the DESTINATION — the server stopped
// reading it as the source on 2026-10-14 (D5); the agent's copy now agrees, so a
// record carrying only the server it reached is not filed as coming from it.
const IP_KEYS = ["client.address", "source.address", "source.ip", "net.peer.ip", "net.sock.peer.addr"];
const USER_KEYS = ["enduser.id", "user.name", "user.id"];
const SOURCE_KEYS = ["service.name", "host.name", "host.hostname", "k8s.pod.name"];

/** Flatten an OTLP logs payload into normalized agent log entries. */
// Dot-free mirror of the queryable semconv resource attributes, kept in exact
// parity with server/otlpIngest.ts otelProjection() — the agent-side and
// server-side flatteners must emit identical entries (tests/otlp-agent-parity),
// so an ExQL query over rp.otel.* behaves the same whichever path ingested.
const OTEL_PROJECTION = [
  ["service_name", ["service.name"]],
  ["service_namespace", ["service.namespace"]],
  ["service_version", ["service.version"]],
  ["service_instance_id", ["service.instance.id"]],
  ["deployment_environment", ["deployment.environment.name", "deployment.environment"]],
  ["host_name", ["host.name", "host.hostname"]],
  ["host_id", ["host.id"]],
  ["os_type", ["os.type"]],
  ["k8s_namespace", ["k8s.namespace.name"]],
  ["k8s_pod", ["k8s.pod.name"]],
  ["k8s_cluster", ["k8s.cluster.name"]],
  ["k8s_node", ["k8s.node.name"]],
  ["container_name", ["container.name"]],
  ["cloud_provider", ["cloud.provider"]],
  ["cloud_account_id", ["cloud.account.id"]],
  ["cloud_region", ["cloud.region"]],
  ["telemetry_distro", ["telemetry.distro.name"]],
  ["telemetry_sdk", ["telemetry.sdk.name"]],
];

function otelProjection(resourceAttrs) {
  const out = {};
  for (const [key, sources] of OTEL_PROJECTION) {
    for (const attr of sources) {
      const v = resourceAttrs ? resourceAttrs[attr] : undefined;
      if (v != null && v !== "") { out[key] = String(v).slice(0, 512); break; }
    }
  }
  return out;
}

function otlpLogsToEntries(body) {
  const out = [];
  const resourceLogs = body?.resourceLogs ?? body?.resource_logs ?? [];
  if (!Array.isArray(resourceLogs)) return out;

  for (const rl of resourceLogs) {
    const resourceAttrs = attrsToObject(rl?.resource?.attributes ?? []);
    const source = first(resourceAttrs, SOURCE_KEYS) ?? "otlp";
    const scopeLogs = rl?.scopeLogs ?? rl?.scope_logs ?? [];
    if (!Array.isArray(scopeLogs)) continue;

    for (const sl of scopeLogs) {
      const scopeName = sl?.scope?.name;
      const records = sl?.logRecords ?? sl?.log_records ?? [];
      if (!Array.isArray(records)) continue;

      for (const r of records) {
        const attrs = attrsToObject(r?.attributes ?? []);
        const merged = { ...resourceAttrs, ...attrs };
        const sourceIp = first(merged, IP_KEYS);
        const user = first(merged, USER_KEYS);
        const traceId = r?.traceId ?? r?.trace_id;
        const spanId = r?.spanId ?? r?.span_id;

        out.push({
          timestamp: nanoToDate(r?.timeUnixNano ?? r?.time_unix_nano ?? r?.observedTimeUnixNano ?? r?.observed_time_unix_nano),
          source: String(source).slice(0, 255),
          level: severityToLevel(r?.severityNumber ?? r?.severity_number, r?.severityText ?? r?.severity_text),
          category: scopeName ? String(scopeName).slice(0, 255) : "otlp",
          message: bodyToMessage(r?.body),
          sourceIp: sourceIp != null ? String(sourceIp) : undefined,
          user: user != null ? String(user) : undefined,
          rawPayload: {
            otlp: true,
            resource: resourceAttrs,
            ...(Object.keys(otelProjection(resourceAttrs)).length ? { otel: otelProjection(resourceAttrs) } : {}),
            attributes: attrs,
            severityNumber: r?.severityNumber ?? r?.severity_number,
            severityText: r?.severityText ?? r?.severity_text,
            ...(traceId ? { traceId } : {}),
            ...(spanId ? { spanId } : {}),
            ...(scopeName ? { scope: scopeName } : {}),
          },
        });
      }
    }
  }
  return out;
}

const METRIC_TYPES = [
  { key: "gauge", snake: "gauge", type: "gauge" },
  { key: "sum", snake: "sum", type: "sum" },
  { key: "histogram", snake: "histogram", type: "histogram" },
  { key: "exponentialHistogram", snake: "exponential_histogram", type: "exponentialHistogram" },
  { key: "summary", snake: "summary", type: "summary" },
];

function numberDataPointValue(dp) {
  const d = dp?.asDouble ?? dp?.as_double;
  if (typeof d === "number") return d;
  const i = dp?.asInt ?? dp?.as_int;
  if (i != null) return typeof i === "string" ? Number(i) : i;
  return undefined;
}

function metricPointMessage(name, unit, type, dp) {
  const u = unit ? ` ${unit}` : "";
  if (type === "gauge" || type === "sum") {
    const v = numberDataPointValue(dp);
    return `${name} = ${v ?? "?"}${u}`;
  }
  const count = dp?.count != null ? (typeof dp.count === "string" ? dp.count : String(dp.count)) : "?";
  const sum = dp?.sum;
  return sum != null ? `${name} count=${count} sum=${sum}${u}` : `${name} count=${count}${u}`;
}

/** Flatten an OTLP metrics payload into normalized entries (one per data point). */
function otlpMetricsToEntries(body) {
  const out = [];
  const resourceMetrics = body?.resourceMetrics ?? body?.resource_metrics ?? [];
  if (!Array.isArray(resourceMetrics)) return out;

  for (const rm of resourceMetrics) {
    const resourceAttrs = attrsToObject(rm?.resource?.attributes ?? []);
    const source = first(resourceAttrs, SOURCE_KEYS) ?? "otlp";
    const scopeMetrics = rm?.scopeMetrics ?? rm?.scope_metrics ?? [];
    if (!Array.isArray(scopeMetrics)) continue;

    for (const sm of scopeMetrics) {
      const scopeName = sm?.scope?.name;
      const metrics = sm?.metrics ?? [];
      if (!Array.isArray(metrics)) continue;

      for (const m of metrics) {
        const name = String(m?.name ?? "").slice(0, 255);
        const unit = String(m?.unit ?? "");
        const desc = m?.description;
        const spec = METRIC_TYPES.find((t) => m?.[t.key] != null || m?.[t.snake] != null);
        if (!spec) continue;
        const data = m[spec.key] ?? m[spec.snake];
        const points = data?.dataPoints ?? data?.data_points ?? [];
        if (!Array.isArray(points)) continue;

        const temporality = data?.aggregationTemporality ?? data?.aggregation_temporality;
        const isMonotonic = data?.isMonotonic ?? data?.is_monotonic;

        for (const dp of points) {
          const attrs = attrsToObject(dp?.attributes ?? []);
          const merged = { ...resourceAttrs, ...attrs };
          const sourceIp = first(merged, IP_KEYS);
          const user = first(merged, USER_KEYS);

          out.push({
            timestamp: nanoToDate(dp?.timeUnixNano ?? dp?.time_unix_nano ?? dp?.startTimeUnixNano ?? dp?.start_time_unix_nano),
            source: String(source).slice(0, 255),
            level: "info",
            category: scopeName ? String(scopeName).slice(0, 255) : "otlp.metric",
            message: metricPointMessage(name, unit, spec.type, dp),
            sourceIp: sourceIp != null ? String(sourceIp) : undefined,
            user: user != null ? String(user) : undefined,
            rawPayload: {
              otlp: true,
              signal: "metric",
              metricType: spec.type,
              name,
              ...(unit ? { unit } : {}),
              ...(desc ? { description: desc } : {}),
              ...(spec.type === "gauge" || spec.type === "sum" ? { value: numberDataPointValue(dp) } : {}),
              ...(dp?.count != null ? { count: dp.count } : {}),
              ...(dp?.sum != null ? { sum: dp.sum } : {}),
              ...(dp?.bucketCounts ?? dp?.bucket_counts ? { bucketCounts: dp.bucketCounts ?? dp.bucket_counts } : {}),
              ...(dp?.explicitBounds ?? dp?.explicit_bounds ? { explicitBounds: dp.explicitBounds ?? dp.explicit_bounds } : {}),
              ...(dp?.quantileValues ?? dp?.quantile_values ? { quantileValues: dp.quantileValues ?? dp.quantile_values } : {}),
              ...(temporality != null ? { aggregationTemporality: temporality } : {}),
              ...(isMonotonic != null ? { isMonotonic } : {}),
              resource: resourceAttrs,
              ...(Object.keys(otelProjection(resourceAttrs)).length ? { otel: otelProjection(resourceAttrs) } : {}),
              attributes: attrs,
              ...(scopeName ? { scope: scopeName } : {}),
            },
          });
        }
      }
    }
  }
  return out;
}

const SPAN_KINDS = { 0: "unspecified", 1: "internal", 2: "server", 3: "client", 4: "producer", 5: "consumer" };

function spanKindName(kind) {
  if (kind == null) return undefined;
  if (typeof kind === "number") return SPAN_KINDS[kind] ?? String(kind);
  const s = String(kind).replace(/^SPAN_KIND_/, "").toLowerCase();
  return s || undefined;
}

function spanIsError(status) {
  const c = status?.code;
  if (c === 2 || c === "2") return true;
  return typeof c === "string" && /error/i.test(c);
}

/** Flatten an OTLP traces payload into normalized entries (one per span). */
function otlpTracesToEntries(body) {
  const out = [];
  const resourceSpans = body?.resourceSpans ?? body?.resource_spans ?? [];
  if (!Array.isArray(resourceSpans)) return out;

  for (const rs of resourceSpans) {
    const resourceAttrs = attrsToObject(rs?.resource?.attributes ?? []);
    const source = first(resourceAttrs, SOURCE_KEYS) ?? "otlp";
    const scopeSpans = rs?.scopeSpans ?? rs?.scope_spans ?? [];
    if (!Array.isArray(scopeSpans)) continue;

    for (const ss of scopeSpans) {
      const scopeName = ss?.scope?.name;
      const spans = ss?.spans ?? [];
      if (!Array.isArray(spans)) continue;

      for (const sp of spans) {
        const attrs = attrsToObject(sp?.attributes ?? []);
        const merged = { ...resourceAttrs, ...attrs };
        const sourceIp = first(merged, IP_KEYS);
        const user = first(merged, USER_KEYS);
        const status = sp?.status;
        const isError = spanIsError(status);
        const name = String(sp?.name ?? "span");
        const statusMsg = status?.message ? ` — ${status.message}` : "";
        const start = sp?.startTimeUnixNano ?? sp?.start_time_unix_nano;
        const end = sp?.endTimeUnixNano ?? sp?.end_time_unix_nano;
        // Nanosecond epochs exceed 2^53, so subtract as BigInt to keep full
        // precision (a 250 ms span must not read as 249 ms), then reduce to ms.
        let durationMs;
        if (start != null && end != null) {
          try {
            const s = BigInt(typeof start === "string" ? start : Math.trunc(Number(start)));
            const e = BigInt(typeof end === "string" ? end : Math.trunc(Number(end)));
            if (e >= s) durationMs = Number((e - s) / 1000000n);
          } catch { /* non-integer bound → leave duration unset */ }
        }
        const kind = spanKindName(sp?.kind);

        out.push({
          timestamp: nanoToDate(start ?? end),
          source: String(source).slice(0, 255),
          level: isError ? "error" : "info",
          category: scopeName ? String(scopeName).slice(0, 255) : "otlp.trace",
          message: `${name}${isError ? " [ERROR]" : ""}${statusMsg}`,
          sourceIp: sourceIp != null ? String(sourceIp) : undefined,
          user: user != null ? String(user) : undefined,
          rawPayload: {
            otlp: true,
            signal: "trace",
            name,
            ...(sp?.traceId ?? sp?.trace_id ? { traceId: sp.traceId ?? sp.trace_id } : {}),
            ...(sp?.spanId ?? sp?.span_id ? { spanId: sp.spanId ?? sp.span_id } : {}),
            ...(sp?.parentSpanId ?? sp?.parent_span_id ? { parentSpanId: sp.parentSpanId ?? sp.parent_span_id } : {}),
            ...(kind ? { kind } : {}),
            ...(durationMs != null ? { durationMs } : {}),
            ...(status != null ? { status: { code: status?.code, ...(status?.message ? { message: status.message } : {}) } } : {}),
            resource: resourceAttrs,
            ...(Object.keys(otelProjection(resourceAttrs)).length ? { otel: otelProjection(resourceAttrs) } : {}),
            attributes: attrs,
            ...(scopeName ? { scope: scopeName } : {}),
          },
        });
      }
    }
  }
  return out;
}

// ────────────────────────────────────────────────────────────────────────────
// PART 3 — the embedded HTTP receiver.
// ────────────────────────────────────────────────────────────────────────────

// Content-types the OTel exporter uses for the binary protobuf wire form. The
// JSON wire form is application/json. Anything else → 415 Unsupported Media Type.
const PROTOBUF_TYPES = ["application/x-protobuf", "application/protobuf", "application/octet-stream"];

// The three OTLP signal endpoints, plus the /api and /api/otlp prefixes the
// server also accepts, so an exporter config that works against the server's
// /v1/logs works unchanged against the agent.
const SIGNAL_BY_PATH = {
  logs: { decode: decodeOtlpLogs, flatten: otlpLogsToEntries },
  metrics: { decode: decodeOtlpMetrics, flatten: otlpMetricsToEntries },
  traces: { decode: decodeOtlpTraces, flatten: otlpTracesToEntries },
};

function signalForPath(pathname) {
  // Strip the optional /api or /api/otlp prefix, then match /v1/<signal>.
  const m = /^(?:\/api(?:\/otlp)?)?\/v1\/(logs|metrics|traces)\/?$/.exec(pathname);
  return m ? m[1] : null;
}

/**
 * Create the embedded OTLP receiver.
 *
 * @param {object} deps
 * @param {(entry:{message,source,level,category,metadata})=>void} deps.enqueue
 *        The agent's enqueue() — same sink the syslog forwarder uses.
 * @param {(line:string, source:string)=>void} [deps.feedDetectionLog]
 *        Optional: feed OTLP *log* messages to local detection (parity with syslog).
 * @param {(m:string)=>void} [deps.log]  Logger (defaults to console).
 * @param {number} [deps.port=4318]      OTLP/HTTP port.
 * @param {string} [deps.bind="127.0.0.1"] Bind address. Non-loopback is warned.
 * @param {number} [deps.maxBodyBytes=16*1024*1024] Per-request body cap (bytes).
 * @param {number} [deps.maxRecords=10000] Per-request record cap. Bytes alone are not a
 *        bound: an OTLP record can be ~2 bytes, so a body inside maxBodyBytes can still
 *        flatten to millions of entries and block the agent's event loop. Mirrors the
 *        server's MAX_LOGS_PER_REQUEST.
 */
function createOtlpReceiver(deps) {
  const {
    enqueue,
    feedDetectionLog,
    log = (m) => console.log("[otlp] " + m),
    port = 4318,
    bind = "127.0.0.1",
    maxBodyBytes = 16 * 1024 * 1024,
    maxRecords = 10_000,
    authToken = null,
  } = deps || {};

  // Anything this receiver accepts becomes SIEM telemetry attributed to this host, so an
  // unauthenticated off-host listener lets the whole network inject forged events (log
  // injection / detection poisoning / spoofed provenance). On loopback the sender is
  // already a local process, which is the normal OTLP posture and is left unauthenticated
  // so existing local exporters keep working. Off loopback, a token is REQUIRED — start()
  // refuses to listen without one rather than merely warning.
  const bindIsLoopback = isLoopbackBind(bind);
  const requireAuth = !!authToken;

  if (typeof enqueue !== "function") throw new Error("createOtlpReceiver requires an enqueue function");

  let server = null;
  const stats = { logs: 0, metrics: 0, traces: 0, rejected: 0, bad: 0 };

  // Map one flattened OTLP entry to the agent event shape. enqueue() stamps its
  // own arrival timestamp on every event (as the syslog path does), so the
  // record's own event-time is preserved in metadata.otlpTimestamp rather than
  // lost. sourceIp/user ride alongside for downstream enrichment.
  function toEvent(entry, remote) {
    const metadata = {
      ...entry.rawPayload,
      otlpTimestamp: entry.timestamp instanceof Date ? entry.timestamp.toISOString() : undefined,
      ...(entry.sourceIp ? { sourceIp: entry.sourceIp } : {}),
      ...(entry.user ? { user: entry.user } : {}),
      ...(remote ? { remote } : {}),
    };
    return {
      message: entry.message,
      source: `otlp:${entry.source}`,
      level: entry.level,
      category: entry.category,
      metadata,
    };
  }

  function handle(req, res) {
    // Credential check first — cheapest rejection, and it must not depend on the request
    // being otherwise well-formed. Accepts either `Authorization: Bearer <t>` or
    // `x-api-key: <t>` (the two shapes OTLP exporters commonly support).
    if (requireAuth) {
      const auth = String(req.headers["authorization"] || "");
      const presented = auth.toLowerCase().startsWith("bearer ")
        ? auth.slice(7).trim()
        : String(req.headers["x-api-key"] || "");
      if (!tokenMatches(presented, authToken)) {
        stats.bad++;
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: "OTLP receiver requires a valid token" }));
        return;
      }
    }
    // OTLP is POST-only. A GET (e.g. a health probe hitting the port) → 405.
    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json", Allow: "POST" });
      res.end(JSON.stringify({ message: "OTLP receiver accepts POST only" }));
      return;
    }

    let pathname;
    try { pathname = new URL(req.url, "http://localhost").pathname; }
    catch { pathname = req.url || ""; }
    const signal = signalForPath(pathname);
    if (!signal) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ message: "Not an OTLP signal endpoint (use /v1/logs, /v1/metrics, /v1/traces)" }));
      return;
    }

    const ctype = String(req.headers["content-type"] || "").toLowerCase();
    const isProto = PROTOBUF_TYPES.some((t) => ctype.includes(t));
    const isJson = ctype.includes("application/json") || ctype.includes("application/x-ndjson");
    if (!isProto && !isJson) {
      res.writeHead(415, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ message: `Unsupported OTLP content-type: ${ctype || "(none)"}` }));
      return;
    }

    const chunks = [];
    let size = 0;
    let aborted = false;
    req.on("data", (c) => {
      if (aborted) return;
      size += c.length;
      if (size > maxBodyBytes) {
        aborted = true;
        stats.bad++;
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: "OTLP payload too large" }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("error", () => { aborted = true; });
    req.on("end", () => {
      if (aborted) return;
      const raw = Buffer.concat(chunks, size);
      const remote = req.socket?.remoteAddress;
      const spec = SIGNAL_BY_PATH[signal];

      let body;
      try {
        body = isProto ? spec.decode(raw) : JSON.parse(raw.toString("utf8"));
      } catch (e) {
        stats.bad++;
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: `Malformed OTLP ${isProto ? "protobuf " : ""}${signal} payload: ${e?.message ?? String(e)}` }));
        return;
      }

      let entries;
      try { entries = spec.flatten(body); }
      catch (e) {
        stats.bad++;
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: `Malformed OTLP ${signal} payload: ${e?.message ?? String(e)}` }));
        return;
      }

      // Cap the RECORD COUNT, not just the byte size. maxBodyBytes bounds the payload,
      // but OTLP records can be ~2 bytes each (an empty LogRecord), so a body within the
      // 16 MB cap still flattens to MILLIONS of entries — and the loop below runs
      // synchronously on the agent's single event loop (enqueue + local detection feed
      // per entry), blocking it for tens of seconds and driving a fatal OOM. The
      // server-side equivalent already enforces exactly this (MAX_LOGS_PER_REQUEST =
      // 10_000, 413 "split into smaller batches" — server/routes.ts); the agent port
      // dropped it. Reject rather than truncate so the sender learns to batch instead of
      // silently losing the tail.
      if (entries.length > maxRecords) {
        stats.bad++;
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          message: `Too many OTLP ${signal} records (${entries.length}); cap is ${maxRecords} per request. Split into smaller batches.`,
        }));
        return;
      }

      let notHeld = 0;
      let lastReason = "";
      for (const entry of entries) {
        try {
          // enqueue() returns undefined normally; an explicit `false` is read as
          // a refusal too, so a future back-pressure return value cannot become
          // a silent success here.
          const held = enqueue(toEvent(entry, remote));
          if (held === false) { notHeld++; lastReason = "the agent queue refused the event"; continue; }
          stats[signal]++;
          // Parity with the syslog forwarder: run OTLP *log* lines through local
          // detection too. Metrics/traces carry synthetic summary messages, so
          // they aren't fed (they'd add noise, not signal).
          if (signal === "logs" && typeof feedDetectionLog === "function" && entry.message) {
            feedDetectionLog(entry.message, `otlp:${entry.source}`);
          }
        } catch (e) {
          notHeld++;
          lastReason = (e && e.message) || String(e);
        }
      }

      // An enqueue that threw meant the record was NOT queued and will never be
      // forwarded — and this used to increment a counter that reached the agent's
      // stdout and nowhere else, then answer the OTLP FULL-SUCCESS message
      // (audit M-03). The exporter advanced past data the agent had dropped.
      //
      // OTLP's retryable answer is a non-2xx status, not a 200 partialSuccess
      // (partialSuccess means "rejected on purpose; a retry will not help"), so
      // unheld work gets 503 + Retry-After with the real count and reason. Every
      // OTLP exporter retries 503 and honours Retry-After. The protobuf lane
      // answers with the same status: the agent has a protobuf DECODER only, and
      // the spec allows a non-2xx to carry any body — exporters key on the code.
      if (notHeld > 0) {
        stats.rejected += notHeld;
        log(`REFUSED ${notHeld}/${entries.length} OTLP ${signal} record(s): not queued (${lastReason}) — answering 503 so the exporter re-sends`);
        res.writeHead(503, { "Content-Type": "application/json", "Retry-After": "5" });
        res.end(JSON.stringify({
          code: 14, // gRPC UNAVAILABLE, the status OTLP maps a retryable refusal to
          message:
            `The ExSIEM agent did not queue ${notHeld} of ${entries.length} ${signal} record(s) (${lastReason}). ` +
            `This is not a filtering decision — re-send this export.`,
          retryable: true,
          rejected: notHeld,
          accepted: entries.length - notHeld,
        }));
        return;
      }

      // Respond with the matching Export*ServiceResponse. Full success is an
      // empty message: JSON {partialSuccess:{}} or a zero-byte protobuf body.
      if (isProto) {
        res.writeHead(200, { "Content-Type": "application/x-protobuf" });
        res.end(Buffer.alloc(0));
      } else {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ partialSuccess: {} }));
      }
    });
  }

  function start() {
    if (server) return; // idempotent (defense-in-depth double-start guard)
    // FAIL CLOSED on off-host exposure without a credential. Previously this was only a
    // post-listen WARNING, so an unauthenticated port could sit open to the network and
    // accept forged telemetry attributed to this host. Refusing to listen is the safe
    // direction: no receiver is strictly better than an open one, and the message names
    // exactly what to set.
    if (!bindIsLoopback && !requireAuth) {
      log(
        `REFUSING to start: bind ${bind} is not loopback and no otlpAuthToken is configured. An off-host OTLP port ` +
        `without a credential lets anyone on the network inject telemetry attributed to this host. Set otlpAuthToken ` +
        `(OTLP_AUTH_TOKEN), or bind to 127.0.0.1.`,
      );
      return;
    }
    server = http.createServer(handle);
    server.on("error", (err) => {
      log(`HTTP server error: ${err.message}`);
      try { server.close(); } catch { /* ignore */ }
      server = null;
    });
    server.listen(port, bind, () => {
      log(`OTLP/HTTP receiver on ${bind}:${port} (/v1/logs, /v1/metrics, /v1/traces)`);
      if (bind !== "127.0.0.1" && bind !== "localhost" && bind !== "::1") {
        log(`WARNING: bound to non-loopback ${bind} — the OTLP port is reachable off-host; ensure it is firewalled.`);
      }
    });
  }

  function stop() {
    if (!server) return;
    try { server.close(); } catch { /* ignore */ }
    server = null;
  }

  return { start, stop, stats: () => ({ ...stats }) };
}

module.exports = {
  createOtlpReceiver,
  // Pure helpers exported for the parity + unit tests and reuse.
  decodeOtlpLogs,
  decodeOtlpMetrics,
  decodeOtlpTraces,
  otlpLogsToEntries,
  otlpMetricsToEntries,
  otlpTracesToEntries,
  attrsToObject,
  severityToLevel,
  signalForPath,
};
