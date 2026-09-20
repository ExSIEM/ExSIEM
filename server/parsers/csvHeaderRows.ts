/**
 * Headered-CSV context for bulk uploads (file-level, cross-line).
 *
 * Per-line parsing is stateless by design, so a generic CSV export whose schema
 * is declared ONCE in a header row used to parse as garbage: the header line
 * became a (nonsense) event and each data row hit whatever positional vendor
 * CSV parser happened to shape-match. parseLogFile now detects a header row and
 * binds its column names to every subsequent row — the file-level context a
 * stream can't have but a bulk upload does.
 *
 * Lifted verbatim out of server/logParsers.ts under the module-size ratchet
 * (tests/module-size-ratchet.test.ts, M-15): parseLogFile there is the only
 * caller, and tests/security-regression.test.ts reads the parser corpus, so its
 * pins follow the code here.
 */
import { NormalizedLog, parseCsvLine, safeIp, safePort, safeProto, safeUser } from "./common";

const _CSV_FIELD_SYNONYMS: Record<string, string> = {
  src: "sourceIp", srcip: "sourceIp", src_ip: "sourceIp", source_ip: "sourceIp", sourceip: "sourceIp", client_ip: "sourceIp", clientip: "sourceIp",
  dst: "destinationIp", dstip: "destinationIp", dst_ip: "destinationIp", destination_ip: "destinationIp", dest_ip: "destinationIp", server_ip: "destinationIp",
  user: "user", username: "user", user_name: "user", account: "user",
  action: "action", verdict: "action", disposition: "action", outcome: "action",
  port: "port", dst_port: "port", dport: "port", dest_port: "port",
  protocol: "protocol", proto: "protocol",
  host: "hostname", hostname: "hostname", device: "hostname", computer: "hostname",
  message: "message", msg: "message", description: "message", event: "message",
  timestamp: "timestamp", time: "timestamp", date: "timestamp", datetime: "timestamp", event_time: "timestamp", "@timestamp": "timestamp",
  severity: "level", level: "level", priority: "level",
};

/** The canonical field a header column maps to, or undefined. Own keys only:
 *  a plain-object lookup answers `constructor`, `toString` and `valueOf` with
 *  a prototype member, which counted as a "known field" and let a data row of
 *  JS/Java method names pass for a header. */
function canonicalField(column: string): string | undefined {
  const k = column.toLowerCase().replace(/\s+/g, "_");
  return Object.hasOwn(_CSV_FIELD_SYNONYMS, k) ? _CSV_FIELD_SYNONYMS[k] : undefined;
}

export function _detectCsvHeader(first: string, second: string | undefined): string[] | null {
  if (!first.includes(",") || first.length > 4096) return null;
  const cols = parseCsvLine(first).map(c => c.trim());
  if (cols.length < 3 || cols.length > 128) return null;
  // Header columns are identifier-ish (letters/underscores/dots/@, no long digits)
  // and at least one is a known field synonym — otherwise it's a data row.
  const identifierish = cols.filter(c => /^[A-Za-z@_][\w .@/-]{0,63}$/.test(c) && !/\d{3,}/.test(c));
  if (identifierish.length < cols.length - 1) return null;
  const known = cols.filter(c => canonicalField(c) !== undefined).length;
  if (known < 2) return null;
  // The next row must agree on column count (±1 for ragged trailing commas).
  if (second && second.includes(",")) {
    const n = parseCsvLine(second).length;
    if (Math.abs(n - cols.length) > 1) return null;
  }
  return cols;
}

export function _parseCsvRowWithHeader(row: string, header: string[], rawLine: string): NormalizedLog | null {
  const vals = parseCsvLine(row);
  if (vals.length < 2) return null;
  const out: Record<string, string> = {};
  for (let i = 0; i < Math.min(vals.length, header.length); i++) {
    const v = vals[i]?.trim();
    if (v) out[header[i]] = v;
  }
  const get = (canon: string): string | undefined => {
    for (const [col, val] of Object.entries(out)) {
      if (canonicalField(col) === canon) return val;
    }
    return undefined;
  };
  const tsRaw = get("timestamp");
  const ts = tsRaw ? new Date(tsRaw) : null;
  const levelRaw = (get("level") ?? "").toLowerCase();
  const level = /crit|error|fatal|high/.test(levelRaw) ? "error"
              : /warn|medium/.test(levelRaw) ? "warn"
              : /debug|trace/.test(levelRaw) ? "debug" : "info";
  const action = get("action");
  const kvPairs = Object.entries(out).map(([k, v]) => `${k}=${v}`).join(" ");
  return {
    timestamp: ts && !isNaN(ts.getTime()) ? ts : new Date(),
    source: get("hostname") ?? "csv",
    level,
    category: action && /deny|block|reject|drop/i.test(action) ? "firewall" : "general",
    message: get("message") ?? kvPairs.slice(0, 2000),
    sourceIp: safeIp(get("sourceIp")),
    destinationIp: safeIp(get("destinationIp")),
    user: safeUser(get("user")),
    action,
    port: safePort(get("port")),
    protocol: safeProto(get("protocol")),
    hostname: get("hostname"),
    rawLine,
    parserUsed: "csv-header",
  } as NormalizedLog;
}
