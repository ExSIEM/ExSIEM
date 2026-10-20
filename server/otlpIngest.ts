/**
 * OpenTelemetry (OTLP) logs → ExSIEM normalized log entries.
 *
 * Accepts an OTLP/HTTP **JSON** logs payload (the body an OpenTelemetry
 * Collector `otlphttp` exporter or an OTel SDK sends to /v1/logs):
 *
 *   { resourceLogs: [ { resource:{attributes:[…]},
 *                       scopeLogs:[ { scope:{name}, logRecords:[ {…} ] } ] } ] }
 *
 * and flattens every LogRecord into the shape ExSIEM's ingest pipeline expects.
 * Pure (its one import is the shared level vocabulary) so it can be unit-tested in isolation. Tolerant of both
 * the proto-JSON camelCase form (resourceLogs, timeUnixNano, severityNumber) and
 * the snake_case form some encoders emit.
 *
 * #StumpIndustriesLLC;)
 */

// The one import: the level vocabulary every ingest path shares (pure, no I/O).
import { normalizeLevel } from "./parsers/common";

export interface OtlpLogEntry {
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  user?: string;
  rawPayload: any;
}

// Cap on OTLP AnyValue nesting depth. A hostile record can nest arrayValue/kvlistValue
// arbitrarily within the 16 MB body cap (the per-request cap counts records, not depth),
// so unbounded recursion would stack-overflow. 32 is far beyond any real OTLP payload.
const OTLP_MAX_DEPTH = 32;

// OTLP AnyValue → plain JS value.
function anyValueToJs(v: any, depth = 0): any {
  if (depth > OTLP_MAX_DEPTH) return null;
  if (v == null || typeof v !== "object") return v;
  if ("stringValue" in v) return v.stringValue;
  if ("intValue" in v) return typeof v.intValue === "string" ? Number(v.intValue) : v.intValue;
  if ("doubleValue" in v) return v.doubleValue;
  if ("boolValue" in v) return v.boolValue;
  if ("bytesValue" in v) return v.bytesValue;
  if ("arrayValue" in v) return (v.arrayValue?.values ?? []).map((x: any) => anyValueToJs(x, depth + 1));
  if ("kvlistValue" in v) return attrsToObject(v.kvlistValue?.values ?? [], depth + 1);
  return v;
}

// OTLP KeyValue[] → { key: value } object.
export function attrsToObject(attrs: any[], depth = 0): Record<string, any> {
  const o: Record<string, any> = {};
  for (const a of attrs ?? []) {
    if (a?.key != null) o[String(a.key)] = anyValueToJs(a.value, depth + 1);
  }
  return o;
}

/**
 * A DOT-FREE, searchable projection of the OpenTelemetry semantic-convention
 * resource attributes that matter operationally.
 *
 * Resource attributes are stored verbatim in `rawPayload.resource` as a FLAT map
 * whose keys are the semconv names — and every semconv name contains dots
 * (`service.namespace`, `deployment.environment.name`, `k8s.namespace.name`, …).
 * ExQL addresses JSONB by turning each `.` in an `rp.`/`np.` path into a path
 * separator:
 *
 *     rp.resource.service.namespace  →  raw_payload #>> '{resource,service,namespace}'
 *
 * which looks for a NESTED `service` object that does not exist — and the path
 * guard (`/^[a-zA-Z0-9_,]+$/`) rejects a dot anyway, so the key cannot be
 * expressed at all. Net effect: every OTel resource attribute was captured and
 * permanently unsearchable. An analyst could not filter by environment, by
 * Kubernetes namespace, by cloud account, or by the service namespace that
 * identifies a team or customer.
 *
 * This mirrors the handful that are worth querying into `rawPayload.otel` under
 * snake_case keys, which contain no dots and are therefore addressable today
 * (`rp.otel.service_namespace`) with no change to the ExQL grammar. The verbatim
 * map stays exactly as it was, so nothing is lost and nothing existing moves.
 *
 * Only attributes actually present are emitted — an absent key must not become a
 * null that looks like a real, empty value.
 */
const OTEL_PROJECTION: Array<[string, string[]]> = [
  // [searchable key, semconv source attributes in priority order]
  ["service_name", ["service.name"]],
  ["service_namespace", ["service.namespace"]],
  ["service_version", ["service.version"]],
  ["service_instance_id", ["service.instance.id"]],
  // `deployment.environment` is the older name; both are seen in the wild.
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
  // How the telemetry was produced — the semconv home for a collector distro.
  ["telemetry_distro", ["telemetry.distro.name"]],
  ["telemetry_sdk", ["telemetry.sdk.name"]],
];

export function otelProjection(resourceAttrs: Record<string, any>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, sources] of OTEL_PROJECTION) {
    for (const attr of sources) {
      const v = resourceAttrs?.[attr];
      if (v != null && v !== "") { out[key] = String(v).slice(0, 512); break; }
    }
  }
  return out;
}

/**
 * Best-effort collector-distro identification, for `sourceAgentType`.
 *
 * security_logs.source_agent_type has carried a `bindplane` enum value all
 * along, and nothing ever set it: the OTLP route passes its ingestSource
 * ("otlp") straight through, so BindPlane-managed telemetry was
 * indistinguishable from every other OTLP producer.
 *
 * `telemetry.distro.name` is the semantic-convention home for a distribution to
 * name itself, so that is what is read — no sniffing of unrelated fields, and no
 * guess when the attribute is absent. Returns null when the distro is unknown so
 * the caller keeps its existing value rather than inventing one.
 */
export function detectCollectorDistro(resourceAttrs: Record<string, any>): "bindplane" | "fluentbit" | null {
  const distro = String(
    resourceAttrs?.["telemetry.distro.name"] ?? resourceAttrs?.["telemetry.sdk.name"] ?? "",
  ).toLowerCase();
  if (!distro) return null;
  // observIQ's distribution ships as the Bindplane Distro for OpenTelemetry.
  if (distro.includes("bindplane") || distro.includes("bdot") || distro.includes("observiq")) return "bindplane";
  if (distro.includes("fluent")) return "fluentbit";
  return null;
}

// OTLP severityNumber (1-24) / severityText → ExSIEM level.
export function severityToLevel(num?: number, text?: string): "error" | "warn" | "info" | "debug" {
  const n = typeof num === "number" ? num : (typeof num === "string" ? Number(num) : NaN);
  if (Number.isFinite(n) && n > 0) {
    if (n >= 17) return "error"; // ERROR (17-20) + FATAL (21-24)
    if (n >= 13) return "warn";  // WARN (13-16)
    if (n >= 9) return "info";   // INFO (9-12)
    return "debug";              // TRACE (1-4) + DEBUG (5-8)
  }
  // The numeric OTLP scale above is this format's own. A severityText is a
  // vendor word, and it takes the ONE level vocabulary every ingest path uses
  // (parsers/common normalizeLevel): this branch matched `/error|crit|…/` as
  // substrings and knew no `err`, `notice`, `panic` or `verbose`, so a record
  // whose text said `err` was stored as info over OTLP and as error over Beats.
  return normalizeLevel(text ?? "");
}

function bodyToMessage(body: any): string {
  if (body == null) return "";
  const v = anyValueToJs(body);
  return typeof v === "string" ? v : JSON.stringify(v);
}

// OTLP timestamps are unix nanoseconds (string to avoid 53-bit loss). → Date(ms).
function nanoToDate(nano?: string | number): Date {
  if (nano == null) return new Date();
  const n = typeof nano === "string" ? Number(nano) : nano;
  if (!Number.isFinite(n) || n <= 0) return new Date();
  return new Date(Math.floor(n / 1e6));
}

const first = (o: Record<string, any>, keys: string[]): any => {
  for (const k of keys) if (o[k] != null && o[k] !== "") return o[k];
  return undefined;
};

/** Flatten an OTLP logs payload into normalized ExSIEM log entries. */
export function otlpLogsToEntries(body: any): OtlpLogEntry[] {
  const out: OtlpLogEntry[] = [];
  const resourceLogs = body?.resourceLogs ?? body?.resource_logs ?? [];
  if (!Array.isArray(resourceLogs)) return out;

  for (const rl of resourceLogs) {
    const resourceAttrs = attrsToObject(rl?.resource?.attributes ?? []);
    const source = first(resourceAttrs, ["service.name", "host.name", "host.hostname", "k8s.pod.name"]) ?? "otlp";
    const scopeLogs = rl?.scopeLogs ?? rl?.scope_logs ?? [];

    for (const sl of scopeLogs) {
      const scopeName = sl?.scope?.name;
      const records = sl?.logRecords ?? sl?.log_records ?? [];

      for (const r of records) {
        const attrs = attrsToObject(r?.attributes ?? []);
        const merged = { ...resourceAttrs, ...attrs };
        // Semconv: client.* / source.* / net.peer.* is the peer that connected;
        // server.address is the DESTINATION. It used to be read as the source
        // when nothing else was present, so a record carrying only the server it
        // reached was filed as coming from it (D5, 2026-10-14).
        const sourceIp = first(merged, ["client.address", "source.address", "source.ip", "net.peer.ip", "net.sock.peer.addr"]);
        const destinationIp = first(merged, ["server.address", "destination.address", "destination.ip", "net.sock.host.addr"]);
        const user = first(merged, ["enduser.id", "user.name", "user.id"]);
        const traceId = r?.traceId ?? r?.trace_id;
        const spanId = r?.spanId ?? r?.span_id;

        out.push({
          timestamp: nanoToDate(r?.timeUnixNano ?? r?.time_unix_nano ?? r?.observedTimeUnixNano ?? r?.observed_time_unix_nano),
          source: String(source).slice(0, 255),
          level: severityToLevel(r?.severityNumber ?? r?.severity_number, r?.severityText ?? r?.severity_text),
          category: scopeName ? String(scopeName).slice(0, 255) : "otlp",
          message: bodyToMessage(r?.body),
          sourceIp: sourceIp != null ? String(sourceIp) : undefined,
          destinationIp: destinationIp != null ? String(destinationIp) : undefined,
          user: user != null ? String(user) : undefined,
          rawPayload: {
            otlp: true,
            resource: resourceAttrs,
            // Dot-free mirror of the semconv attributes, so they are addressable
            // as rp.otel.* — the verbatim map above cannot be queried because
            // every semconv key contains dots. See otelProjection().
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

/** Count of log records in an OTLP payload (without full transform). */
export function countOtlpLogRecords(body: any): number {
  let n = 0;
  // Guard every level against a non-array (e.g. {"resourceLogs":5}); this runs
  // before otlpLogsToEntries, so an unguarded for..of here would throw and 500
  // instead of letting the handler return a clean 400 "Malformed OTLP".
  const resourceLogs = body?.resourceLogs ?? body?.resource_logs ?? [];
  if (!Array.isArray(resourceLogs)) return 0;
  for (const rl of resourceLogs) {
    const scopeLogs = rl?.scopeLogs ?? rl?.scope_logs ?? [];
    if (!Array.isArray(scopeLogs)) continue;
    for (const sl of scopeLogs) {
      const records = sl?.logRecords ?? sl?.log_records ?? [];
      if (Array.isArray(records)) n += records.length;
    }
  }
  return n;
}

// ── OTLP metrics → ExSIEM entries ──────────────────────────────────────────────
// An OTLP metrics payload is resourceMetrics→scopeMetrics→metrics, where each
// metric carries exactly one of gauge / sum / histogram / exponentialHistogram /
// summary, and each of those carries a dataPoints[] array. We flatten every data
// point to one entry so security-relevant counters (auth failures, dropped packets,
// process spawns, egress bytes, …) land as searchable rows with their labels intact.
const METRIC_TYPES: Array<{ key: string; snake: string; type: string }> = [
  { key: "gauge", snake: "gauge", type: "gauge" },
  { key: "sum", snake: "sum", type: "sum" },
  { key: "histogram", snake: "histogram", type: "histogram" },
  { key: "exponentialHistogram", snake: "exponential_histogram", type: "exponentialHistogram" },
  { key: "summary", snake: "summary", type: "summary" },
];

// Numeric value of a NumberDataPoint (gauge/sum). asInt arrives as a string to
// avoid 53-bit loss; keep the number for the message but the raw string in rawPayload.
function numberDataPointValue(dp: any): number | undefined {
  const d = dp?.asDouble ?? dp?.as_double;
  if (typeof d === "number") return d;
  const i = dp?.asInt ?? dp?.as_int;
  if (i != null) return typeof i === "string" ? Number(i) : i;
  return undefined;
}

// One-line human summary of any data-point kind, for the entry message.
function metricPointMessage(name: string, unit: string, type: string, dp: any): string {
  const u = unit ? ` ${unit}` : "";
  if (type === "gauge" || type === "sum") {
    const v = numberDataPointValue(dp);
    return `${name} = ${v ?? "?"}${u}`;
  }
  // histogram / exponentialHistogram / summary all expose count (+ optional sum).
  const count = dp?.count != null ? (typeof dp.count === "string" ? dp.count : String(dp.count)) : "?";
  const sum = dp?.sum;
  return sum != null ? `${name} count=${count} sum=${sum}${u}` : `${name} count=${count}${u}`;
}

/** Flatten an OTLP metrics payload into normalized ExSIEM entries (one per data point). */
export function otlpMetricsToEntries(body: any): OtlpLogEntry[] {
  const out: OtlpLogEntry[] = [];
  const resourceMetrics = body?.resourceMetrics ?? body?.resource_metrics ?? [];
  if (!Array.isArray(resourceMetrics)) return out;

  for (const rm of resourceMetrics) {
    const resourceAttrs = attrsToObject(rm?.resource?.attributes ?? []);
    const source = first(resourceAttrs, ["service.name", "host.name", "host.hostname", "k8s.pod.name"]) ?? "otlp";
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

        // aggregationTemporality / isMonotonic are what tell a rate from a running
        // total downstream — preserve them so a Sum isn't misread as a Gauge.
        const temporality = data?.aggregationTemporality ?? data?.aggregation_temporality;
        const isMonotonic = data?.isMonotonic ?? data?.is_monotonic;

        for (const dp of points) {
          const attrs = attrsToObject(dp?.attributes ?? []);
          const merged = { ...resourceAttrs, ...attrs };
          // Semconv: client.* / source.* / net.peer.* is the peer that connected;
          // server.address is the DESTINATION. It used to be read as the source
          // when nothing else was present, so a record carrying only the server it
          // reached was filed as coming from it (D5, 2026-10-14).
          const sourceIp = first(merged, ["client.address", "source.address", "source.ip", "net.peer.ip", "net.sock.peer.addr"]);
          const destinationIp = first(merged, ["server.address", "destination.address", "destination.ip", "net.sock.host.addr"]);
          const user = first(merged, ["enduser.id", "user.name", "user.id"]);

          out.push({
            timestamp: nanoToDate(dp?.timeUnixNano ?? dp?.time_unix_nano ?? dp?.startTimeUnixNano ?? dp?.start_time_unix_nano),
            source: String(source).slice(0, 255),
            level: "info", // metric data points carry no severity of their own
            category: scopeName ? String(scopeName).slice(0, 255) : "otlp.metric",
            message: metricPointMessage(name, unit, spec.type, dp),
            sourceIp: sourceIp != null ? String(sourceIp) : undefined,
            destinationIp: destinationIp != null ? String(destinationIp) : undefined,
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
              // Dot-free mirror of the semconv attributes, so they are addressable
              // as rp.otel.* — the verbatim map above cannot be queried because
              // every semconv key contains dots. See otelProjection().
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

/** Count of metric data points in an OTLP payload (without full transform). */
export function countOtlpMetricDataPoints(body: any): number {
  let n = 0;
  const resourceMetrics = body?.resourceMetrics ?? body?.resource_metrics ?? [];
  if (!Array.isArray(resourceMetrics)) return 0;
  for (const rm of resourceMetrics) {
    const scopeMetrics = rm?.scopeMetrics ?? rm?.scope_metrics ?? [];
    if (!Array.isArray(scopeMetrics)) continue;
    for (const sm of scopeMetrics) {
      const metrics = sm?.metrics ?? [];
      if (!Array.isArray(metrics)) continue;
      for (const m of metrics) {
        const spec = METRIC_TYPES.find((t) => m?.[t.key] != null || m?.[t.snake] != null);
        if (!spec) continue;
        const data = m[spec.key] ?? m[spec.snake];
        const points = data?.dataPoints ?? data?.data_points ?? [];
        if (Array.isArray(points)) n += points.length;
      }
    }
  }
  return n;
}

// ── OTLP traces → ExSIEM entries ────────────────────────────────────────────────
// An OTLP traces payload is resourceSpans→scopeSpans→spans. Each span becomes one
// entry: an ERROR status (code 2) surfaces as level=error so failed calls light up
// the way a log line would, and traceId/spanId/parentSpanId are preserved so spans
// stitch back into their trace for causality/attack-path work.
const SPAN_KINDS: Record<number, string> = {
  0: "unspecified", 1: "internal", 2: "server", 3: "client", 4: "producer", 5: "consumer",
};

function spanKindName(kind: any): string | undefined {
  if (kind == null) return undefined;
  if (typeof kind === "number") return SPAN_KINDS[kind] ?? String(kind);
  // proto-JSON may emit the enum name string (e.g. "SPAN_KIND_SERVER").
  const s = String(kind).replace(/^SPAN_KIND_/, "").toLowerCase();
  return s || undefined;
}

// status.code: 0 UNSET, 1 OK, 2 ERROR — proto-JSON may send the enum name instead.
function spanIsError(status: any): boolean {
  const c = status?.code;
  if (c === 2 || c === "2") return true;
  return typeof c === "string" && /error/i.test(c);
}

/** Flatten an OTLP traces payload into normalized ExSIEM entries (one per span). */
export function otlpTracesToEntries(body: any): OtlpLogEntry[] {
  const out: OtlpLogEntry[] = [];
  const resourceSpans = body?.resourceSpans ?? body?.resource_spans ?? [];
  if (!Array.isArray(resourceSpans)) return out;

  for (const rs of resourceSpans) {
    const resourceAttrs = attrsToObject(rs?.resource?.attributes ?? []);
    const source = first(resourceAttrs, ["service.name", "host.name", "host.hostname", "k8s.pod.name"]) ?? "otlp";
    const scopeSpans = rs?.scopeSpans ?? rs?.scope_spans ?? [];
    if (!Array.isArray(scopeSpans)) continue;

    for (const ss of scopeSpans) {
      const scopeName = ss?.scope?.name;
      const spans = ss?.spans ?? [];
      if (!Array.isArray(spans)) continue;

      for (const sp of spans) {
        const attrs = attrsToObject(sp?.attributes ?? []);
        const merged = { ...resourceAttrs, ...attrs };
        // Semconv: client.* / source.* / net.peer.* is the peer that connected;
        // server.address is the DESTINATION. It used to be read as the source
        // when nothing else was present, so a record carrying only the server it
        // reached was filed as coming from it (D5, 2026-10-14).
        const sourceIp = first(merged, ["client.address", "source.address", "source.ip", "net.peer.ip", "net.sock.peer.addr"]);
        const destinationIp = first(merged, ["server.address", "destination.address", "destination.ip", "net.sock.host.addr"]);
        const user = first(merged, ["enduser.id", "user.name", "user.id"]);
        const status = sp?.status;
        const isError = spanIsError(status);
        const name = String(sp?.name ?? "span");
        const statusMsg = status?.message ? ` — ${status.message}` : "";
        const start = sp?.startTimeUnixNano ?? sp?.start_time_unix_nano;
        const end = sp?.endTimeUnixNano ?? sp?.end_time_unix_nano;
        // Duration in ms. Nanosecond epochs exceed 2^53, so a Number subtraction
        // rounds (a 250 ms span reads as 249 ms). Subtract as BigInt to keep the
        // full-precision nanosecond delta, then reduce to ms.
        let durationMs: number | undefined;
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
          destinationIp: destinationIp != null ? String(destinationIp) : undefined,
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
            // Dot-free mirror of the semconv attributes, so they are addressable
            // as rp.otel.* — the verbatim map above cannot be queried because
            // every semconv key contains dots. See otelProjection().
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

/** Count of spans in an OTLP payload (without full transform). */
export function countOtlpSpans(body: any): number {
  let n = 0;
  const resourceSpans = body?.resourceSpans ?? body?.resource_spans ?? [];
  if (!Array.isArray(resourceSpans)) return 0;
  for (const rs of resourceSpans) {
    const scopeSpans = rs?.scopeSpans ?? rs?.scope_spans ?? [];
    if (!Array.isArray(scopeSpans)) continue;
    for (const ss of scopeSpans) {
      const spans = ss?.spans ?? [];
      if (Array.isArray(spans)) n += spans.length;
    }
  }
  return n;
}
