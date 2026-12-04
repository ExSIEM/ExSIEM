/**
 * OTLP/HTTP **protobuf** → the same proto-JSON object shape the JSON receivers
 * in ./otlpIngest.ts already consume ({ resourceLogs } / { resourceMetrics } /
 * { resourceSpans }). A real OTel SDK or Collector exporter defaults to
 * `application/x-protobuf`, so accepting only JSON meant most exporters couldn't
 * reach us without an explicit `encoding: json`.
 *
 * This is a small, self-contained protobuf **reader** — no external dependency,
 * no generated code, no vendored .proto (written while the project was
 * GPL-2.0-only, with which the upstream Apache-2.0 opentelemetry-proto was
 * FSF-incompatible; the project is now AGPL-3.0-only). Field numbers and wire types are
 * taken directly from the OTLP protocol (opentelemetry.proto.{logs,metrics,
 * trace,common,resource}.v1) and are asserted byte-for-byte in the test suite
 * against the official OTel serializer used as a dev-only oracle.
 *
 * Decoded output matches the proto-JSON conventions otlpIngest expects: KeyValue
 * pairs as { key, value: AnyValue }, AnyValue as { stringValue } / { intValue } /
 * …, trace/span ids as lowercase hex strings, and 64-bit unix-nano timestamps as
 * decimal strings (so precision survives past 2^53).
 *
 * #StumpIndustriesLLC;)
 */

// ── low-level wire reader ───────────────────────────────────────────────────────
// A cursor over a Buffer. Every read advances `p`. Guards against running off the
// end so a truncated/hostile body throws (→ caller returns 400) rather than looping.
class Reader {
  buf: Buffer;
  p: number;
  end: number;
  constructor(buf: Buffer, start = 0, end = buf.length) {
    this.buf = buf;
    this.p = start;
    this.end = end;
  }
  get atEnd(): boolean { return this.p >= this.end; }

  // base-128 varint (unsigned), returned as a JS number. Used for tags, enums,
  // int32/uint32 (dropped-counts, severityNumber, kind, aggregationTemporality).
  varint(): number {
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

  // varint as BigInt (for 64-bit varint fields like AnyValue.int_value).
  varintBig(): bigint {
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

  // 8 raw bytes as an unsigned little-endian BigInt (fixed64 / sfixed64 wire form).
  u64(): bigint {
    if (this.p + 8 > this.end) throw new Error("OTLP protobuf: fixed64 overran buffer");
    const lo = this.buf.readUInt32LE(this.p);
    const hi = this.buf.readUInt32LE(this.p + 4);
    this.p += 8;
    return (BigInt(hi) << 32n) | BigInt(lo);
  }
  // IEEE-754 double from 8 LE bytes.
  double(): number {
    if (this.p + 8 > this.end) throw new Error("OTLP protobuf: double overran buffer");
    const v = this.buf.readDoubleLE(this.p);
    this.p += 8;
    return v;
  }

  // Length prefix → [start, end); leaves p at end (past the region).
  private lenBounds(): [number, number] {
    const len = this.varint();
    const s = this.p;
    const e = s + len;
    if (e > this.end) throw new Error("OTLP protobuf: length-delimited field overran buffer");
    this.p = e;
    return [s, e];
  }
  string(): string {
    const [s, e] = this.lenBounds();
    return this.buf.toString("utf8", s, e);
  }
  bytesHex(): string {
    const [s, e] = this.lenBounds();
    return this.buf.toString("hex", s, e);
  }

  // Read a length-delimited sub-message: position at its start, run `fn(this,end)`
  // over exactly its bytes, then restore p to just past the region. This is the
  // single place the "start vs end" cursor is handled, so every nested reader is
  // correct by construction.
  sub<T>(fn: (r: Reader, end: number) => T): T {
    const [s, e] = this.lenBounds();
    const savedEnd = this.end;
    this.p = s;
    this.end = e;
    const v = fn(this, e);
    this.p = e;
    this.end = savedEnd;
    return v;
  }
  // A packed repeated field: run `each` repeatedly until the region is consumed.
  packed<T>(each: (r: Reader) => T): T[] {
    const [s, e] = this.lenBounds();
    const savedEnd = this.end;
    this.p = s;
    this.end = e;
    const out: T[] = [];
    while (this.p < e) out.push(each(this));
    this.p = e;
    this.end = savedEnd;
    return out;
  }

  // Skip an unknown field by wire type so forward-compatible payloads don't break us.
  skip(wire: number): void {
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

const u64ToDecimal = (v: bigint): string => v.toString();
// sfixed64 (NumberDataPoint.as_int) is two's-complement signed.
const s64ToNumber = (v: bigint): number => Number(v >= (1n << 63n) ? v - (1n << 64n) : v);

// Iterate the (field-number, wire-type) tags of the current region (bounded by
// r.end, which sub() has already set), calling `on` for each. `on` must consume
// exactly the field's value or return false to have the unknown field skipped.
function eachField(r: Reader, _end: number, on: (field: number, wire: number) => boolean): void {
  while (!r.atEnd) {
    const tag = r.varint();
    const field = tag >>> 3;
    const wire = tag & 0x7;
    if (!on(field, wire)) r.skip(wire);
  }
}

// ── OTLP common types ───────────────────────────────────────────────────────────
// AnyValue → { stringValue } / { boolValue } / { intValue } / { doubleValue } /
// { bytesValue } / { arrayValue:{values} } / { kvlistValue:{values} }.
function readAnyValue(r: Reader, end: number): any {
  const out: any = {};
  eachField(r, end, (field) => {
    switch (field) {
      case 1: out.stringValue = r.string(); return true;            // string_value
      case 2: out.boolValue = r.varint() !== 0; return true;        // bool_value
      case 3: out.intValue = Number(r.varintBig()); return true;    // int_value (varint)
      case 4: out.doubleValue = r.double(); return true;            // double_value (fixed64)
      case 5: out.arrayValue = { values: r.sub(readAnyValueArray) }; return true; // array_value
      case 6: out.kvlistValue = { values: r.sub(readKeyValueList) }; return true; // kvlist_value
      case 7: out.bytesValue = r.bytesHex(); return true;           // bytes_value
      default: return false;
    }
  });
  return out;
}
function readAnyValueArray(r: Reader, end: number): any[] {
  const vals: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { spend("array elements"); vals.push(r.sub(readAnyValue)); return true; } // ArrayValue.values
    return false;
  });
  return vals;
}
// Attribute breadth cap, per decode. The route caps the body (16 MB) and the
// LogRecord COUNT (10 000), but one record may carry any number of KeyValues:
// a 16 MB body of ~1.9 M minimal attributes on a single record passed both
// caps and cost ~600 ms of main-thread decode plus ~255 MB of transient heap
// per request, then landed as a 1.9 M-key `rawPayload.attributes`. Deep
// NESTING already fails safe (RangeError → 400); this bounds width the same way.
export const MAX_KEY_VALUES_PER_DECODE = 200_000;
let _kvBudget = MAX_KEY_VALUES_PER_DECODE;
function resetKvBudget(): void { _kvBudget = MAX_KEY_VALUES_PER_DECODE; }
// The same budget bounds every repeated message, not only attributes: a 16 MB
// body of empty 2-byte LogRecords allocated ~8 M objects before the post-decode
// record count ever ran.
function spend(what: string): void {
  if (--_kvBudget < 0) throw new RangeError(`OTLP payload exceeds ${MAX_KEY_VALUES_PER_DECODE} ${what}`);
}

// A single KeyValue { key(1), value(2):AnyValue } → { key, value }.
function readKeyValue(r: Reader, end: number): any {
  if (--_kvBudget < 0) {
    throw new RangeError(`OTLP payload exceeds ${MAX_KEY_VALUES_PER_DECODE} attributes`);
  }
  const kv: any = {};
  eachField(r, end, (field) => {
    if (field === 1) { kv.key = r.string(); return true; }
    if (field === 2) { kv.value = r.sub(readAnyValue); return true; }
    return false;
  });
  return kv;
}
// KeyValueList.values (repeated KeyValue at field 1) → [{key,value}].
function readKeyValueList(r: Reader, end: number): any[] {
  const kvs: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { kvs.push(r.sub(readKeyValue)); return true; }
    return false;
  });
  return kvs;
}

// Resource { attributes(1) } → { attributes: [...] }
function readResource(r: Reader, end: number): any {
  const attributes: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { attributes.push(r.sub(readKeyValue)); return true; }
    return false;
  });
  return { attributes };
}
// InstrumentationScope { name(1), version(2), attributes(3) } → { name, ... }
function readScope(r: Reader, end: number): any {
  const scope: any = {};
  const attrs: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { scope.name = r.string(); return true; }
    if (field === 2) { scope.version = r.string(); return true; }
    if (field === 3) { attrs.push(r.sub(readKeyValue)); return true; }
    return false;
  });
  if (attrs.length) scope.attributes = attrs;
  return scope;
}

// ── logs ────────────────────────────────────────────────────────────────────────
function readLogRecord(r: Reader, end: number): any {
  const rec: any = {};
  const attrs: any[] = [];
  eachField(r, end, (field) => {
    switch (field) {
      case 1: rec.timeUnixNano = u64ToDecimal(r.u64()); return true;         // time_unix_nano (fixed64)
      case 2: rec.severityNumber = r.varint(); return true;                  // severity_number
      case 3: rec.severityText = r.string(); return true;                    // severity_text
      case 5: rec.body = r.sub(readAnyValue); return true;                   // body (AnyValue)
      case 6: attrs.push(r.sub(readKeyValue)); return true;                  // attributes (repeated KeyValue)
      case 9: rec.traceId = r.bytesHex(); return true;                       // trace_id (bytes)
      case 10: rec.spanId = r.bytesHex(); return true;                       // span_id (bytes)
      case 11: rec.observedTimeUnixNano = u64ToDecimal(r.u64()); return true; // observed_time_unix_nano (fixed64)
      default: return false;
    }
  });
  if (attrs.length) rec.attributes = attrs;
  return rec;
}
function readScopeLogs(r: Reader, end: number): any {
  const sl: any = {};
  const records: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { sl.scope = r.sub(readScope); return true; }
    if (field === 2) { spend("log records"); records.push(r.sub(readLogRecord)); return true; }
    return false;
  });
  sl.logRecords = records;
  return sl;
}
function readResourceLogs(r: Reader, end: number): any {
  const rl: any = {};
  const scopeLogs: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { rl.resource = r.sub(readResource); return true; }
    if (field === 2) { scopeLogs.push(r.sub(readScopeLogs)); return true; }
    return false;
  });
  rl.scopeLogs = scopeLogs;
  return rl;
}
/** Decode an OTLP ExportLogsServiceRequest protobuf into { resourceLogs: [...] }. */
export function decodeOtlpLogs(buf: Buffer): any {
  resetKvBudget();
  const r = new Reader(buf);
  const resourceLogs: any[] = [];
  eachField(r, buf.length, (field) => {
    if (field === 1) { resourceLogs.push(r.sub(readResourceLogs)); return true; }
    return false;
  });
  return { resourceLogs };
}

// ── traces ──────────────────────────────────────────────────────────────────────
function readStatus(r: Reader, end: number): any {
  const st: any = {};
  eachField(r, end, (field) => {
    if (field === 2) { st.message = r.string(); return true; } // message
    if (field === 3) { st.code = r.varint(); return true; }    // code
    return false;
  });
  return st;
}
function readSpan(r: Reader, end: number): any {
  const sp: any = {};
  const attrs: any[] = [];
  eachField(r, end, (field) => {
    switch (field) {
      case 1: sp.traceId = r.bytesHex(); return true;                         // trace_id (bytes)
      case 2: sp.spanId = r.bytesHex(); return true;                          // span_id (bytes)
      case 4: sp.parentSpanId = r.bytesHex(); return true;                    // parent_span_id (bytes)
      case 5: sp.name = r.string(); return true;                             // name
      case 6: sp.kind = r.varint(); return true;                            // kind (enum: 1=internal..5=consumer)
      case 7: sp.startTimeUnixNano = u64ToDecimal(r.u64()); return true;      // start_time_unix_nano (fixed64)
      case 8: sp.endTimeUnixNano = u64ToDecimal(r.u64()); return true;        // end_time_unix_nano (fixed64)
      case 9: attrs.push(r.sub(readKeyValue)); return true;                  // attributes (repeated KeyValue)
      case 15: sp.status = r.sub(readStatus); return true;                   // status
      default: return false;
    }
  });
  if (attrs.length) sp.attributes = attrs;
  return sp;
}
function readScopeSpans(r: Reader, end: number): any {
  const ss: any = {};
  const spans: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { ss.scope = r.sub(readScope); return true; }
    if (field === 2) { spend("spans"); spans.push(r.sub(readSpan)); return true; }
    return false;
  });
  ss.spans = spans;
  return ss;
}
function readResourceSpans(r: Reader, end: number): any {
  const rs: any = {};
  const scopeSpans: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { rs.resource = r.sub(readResource); return true; }
    if (field === 2) { scopeSpans.push(r.sub(readScopeSpans)); return true; }
    return false;
  });
  rs.scopeSpans = scopeSpans;
  return rs;
}
/** Decode an OTLP ExportTraceServiceRequest protobuf into { resourceSpans: [...] }. */
export function decodeOtlpTraces(buf: Buffer): any {
  resetKvBudget();
  const r = new Reader(buf);
  const resourceSpans: any[] = [];
  eachField(r, buf.length, (field) => {
    if (field === 1) { resourceSpans.push(r.sub(readResourceSpans)); return true; }
    return false;
  });
  return { resourceSpans };
}

// ── metrics ─────────────────────────────────────────────────────────────────────
// NumberDataPoint: start(2)/time(3) fixed64, as_double(4) / as_int(6, sfixed64),
// attributes(7).
function readNumberDataPoint(r: Reader, end: number): any {
  const dp: any = {};
  const attrs: any[] = [];
  eachField(r, end, (field) => {
    switch (field) {
      case 2: dp.startTimeUnixNano = u64ToDecimal(r.u64()); return true;
      case 3: dp.timeUnixNano = u64ToDecimal(r.u64()); return true;
      case 4: dp.asDouble = r.double(); return true;             // as_double (double)
      case 6: dp.asInt = s64ToNumber(r.u64()); return true;      // as_int (sfixed64)
      case 7: attrs.push(r.sub(readKeyValue)); return true;      // attributes
      default: return false;
    }
  });
  if (attrs.length) dp.attributes = attrs;
  return dp;
}
// HistogramDataPoint: start(2)/time(3) fixed64, count(4) fixed64, sum(5) double,
// bucket_counts(6) packed fixed64, explicit_bounds(7) packed double, attributes(9),
// min(11)/max(12) double.
function readHistogramDataPoint(r: Reader, end: number): any {
  const dp: any = {};
  const attrs: any[] = [];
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
// ExponentialHistogramDataPoint / SummaryDataPoint: attributes at field 1;
// count(4) fixed64, sum(5) double; SummaryDataPoint.quantile_values at field 6.
function readExpHistOrSummaryDataPoint(r: Reader, end: number, isSummary: boolean): any {
  const dp: any = {};
  const attrs: any[] = [];
  const quantiles: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { attrs.push(r.sub(readKeyValue)); return true; }
    switch (field) {
      case 2: dp.startTimeUnixNano = u64ToDecimal(r.u64()); return true;
      case 3: dp.timeUnixNano = u64ToDecimal(r.u64()); return true;
      case 4: dp.count = u64ToDecimal(r.u64()); return true;
      case 5: dp.sum = r.double(); return true;
      case 6:
        if (isSummary) { quantiles.push(r.sub(readValueAtQuantile)); return true; } // quantile_values
        return false;
      default: return false;
    }
  });
  if (attrs.length) dp.attributes = attrs;
  if (quantiles.length) dp.quantileValues = quantiles;
  return dp;
}
function readValueAtQuantile(r: Reader, end: number): any {
  const q: any = {};
  eachField(r, end, (field) => {
    if (field === 1) { q.quantile = r.double(); return true; }
    if (field === 2) { q.value = r.double(); return true; }
    return false;
  });
  return q;
}
function readDataPointList(r: Reader, end: number, kind: string): any {
  const dataPoints: any[] = [];
  const wrap: any = { dataPoints };
  eachField(r, end, (field) => {
    if (field === 1) {
      spend("data points");
      if (kind === "gauge" || kind === "sum") dataPoints.push(r.sub(readNumberDataPoint));
      else if (kind === "histogram") dataPoints.push(r.sub(readHistogramDataPoint));
      else if (kind === "exponentialHistogram") dataPoints.push(r.sub((rr, e) => readExpHistOrSummaryDataPoint(rr, e, false)));
      else dataPoints.push(r.sub((rr, e) => readExpHistOrSummaryDataPoint(rr, e, true))); // summary
      return true;
    }
    if (field === 2 && (kind === "sum" || kind === "histogram" || kind === "exponentialHistogram")) { wrap.aggregationTemporality = r.varint(); return true; }
    if (field === 3 && kind === "sum") { wrap.isMonotonic = r.varint() !== 0; return true; }
    return false;
  });
  return wrap;
}
function readMetric(r: Reader, end: number): any {
  const m: any = {};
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
function readScopeMetrics(r: Reader, end: number): any {
  const sm: any = {};
  const metrics: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { sm.scope = r.sub(readScope); return true; }
    if (field === 2) { metrics.push(r.sub(readMetric)); return true; }
    return false;
  });
  sm.metrics = metrics;
  return sm;
}
function readResourceMetrics(r: Reader, end: number): any {
  const rm: any = {};
  const scopeMetrics: any[] = [];
  eachField(r, end, (field) => {
    if (field === 1) { rm.resource = r.sub(readResource); return true; }
    if (field === 2) { scopeMetrics.push(r.sub(readScopeMetrics)); return true; }
    return false;
  });
  rm.scopeMetrics = scopeMetrics;
  return rm;
}
/** Decode an OTLP ExportMetricsServiceRequest protobuf into { resourceMetrics: [...] }. */
export function decodeOtlpMetrics(buf: Buffer): any {
  resetKvBudget();
  const r = new Reader(buf);
  const resourceMetrics: any[] = [];
  eachField(r, buf.length, (field) => {
    if (field === 1) { resourceMetrics.push(r.sub(readResourceMetrics)); return true; }
    return false;
  });
  return { resourceMetrics };
}
