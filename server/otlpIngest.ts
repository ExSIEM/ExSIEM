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
 * Pure + dependency-free so it can be unit-tested in isolation. Tolerant of both
 * the proto-JSON camelCase form (resourceLogs, timeUnixNano, severityNumber) and
 * the snake_case form some encoders emit.
 */

export interface OtlpLogEntry {
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  sourceIp?: string;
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

// OTLP severityNumber (1-24) / severityText → ExSIEM level.
export function severityToLevel(num?: number, text?: string): "error" | "warn" | "info" | "debug" {
  const n = typeof num === "number" ? num : (typeof num === "string" ? Number(num) : NaN);
  if (Number.isFinite(n) && n > 0) {
    if (n >= 17) return "error"; // ERROR (17-20) + FATAL (21-24)
    if (n >= 13) return "warn";  // WARN (13-16)
    if (n >= 9) return "info";   // INFO (9-12)
    return "debug";              // TRACE (1-4) + DEBUG (5-8)
  }
  const t = (text ?? "").toLowerCase();
  if (/fatal|error|crit|emerg|alert|severe/.test(t)) return "error";
  if (/warn/.test(t)) return "warn";
  if (/debug|trace/.test(t)) return "debug";
  return "info";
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
        const sourceIp = first(merged, ["client.address", "source.address", "source.ip", "net.peer.ip", "net.sock.peer.addr", "server.address"]);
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
          user: user != null ? String(user) : undefined,
          rawPayload: {
            otlp: true,
            resource: resourceAttrs,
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
