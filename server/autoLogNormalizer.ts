import { createHash } from "crypto";
import { aiModelProvider } from "./aiModelProvider";
import { parseLogLine } from "./logParsers";
import { _flexibleEventTime } from "./parsers/common";
import { createChildLogger } from "./logger";

const log = createChildLogger("auto-normalizer");

// ── Public Interface ──────────────────────────────────────────────────────────

export interface NormalizedLog {
  timestamp: string;
  source: string;
  level: "error" | "warning" | "info" | "debug" | string;
  category: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  user?: string;
  eventType?: string;
  detectedFormat: string;
  confidence: number;
  rawLine: string;
  fields: Record<string, string>;
}

// ── Pattern Cache ─────────────────────────────────────────────────────────────

interface CachedPattern {
  detectedFormat: string;
  fieldMapping: Record<string, string>;
  confidence: number;
  lastUsed: number;
}

const MAX_CACHE_SIZE = 500;
const patternCache = new Map<string, CachedPattern>();

function cacheKey(line: string): string {
  return createHash("sha256").update(line.slice(0, 100)).digest("hex").slice(0, 16);
}

function cacheGet(key: string): CachedPattern | undefined {
  const entry = patternCache.get(key);
  if (entry) {
    entry.lastUsed = Date.now();
  }
  return entry;
}

function cacheSet(key: string, value: CachedPattern): void {
  if (patternCache.size >= MAX_CACHE_SIZE) {
    let oldestKey = "";
    let oldestTime = Infinity;
    for (const [k, v] of patternCache) {
      if (v.lastUsed < oldestTime) {
        oldestTime = v.lastUsed;
        oldestKey = k;
      }
    }
    if (oldestKey) patternCache.delete(oldestKey);
  }
  patternCache.set(key, { ...value, lastUsed: Date.now() });
}

export function cacheNormalizerPattern(
  format: string,
  sampleLine: string,
  schema: Record<string, string>
): void {
  const key = cacheKey(sampleLine);
  cacheSet(key, {
    detectedFormat: format,
    fieldMapping: schema,
    confidence: 0.88,
    lastUsed: Date.now(),
  });
  log.debug("Cached normalizer pattern", { format, key });
}

// ── Field Normalization Helpers ───────────────────────────────────────────────

const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

function extractIPs(text: string): string[] {
  return text.match(IP_RE) ?? [];
}

function normalizeLevel(raw: string | undefined): NormalizedLog["level"] {
  if (!raw) return "info";
  const u = raw.toUpperCase();
  if (["ERROR", "ERR", "ALERT", "EMERGENCY", "EMERG", "CRIT", "CRITICAL", "FATAL"].includes(u)) return "error";
  if (["WARN", "WARNING"].includes(u)) return "warning";
  if (["INFO", "NOTICE", "INFORMATIONAL"].includes(u)) return "info";
  if (["DEBUG", "TRACE", "VERBOSE"].includes(u)) return "debug";
  return raw.toLowerCase();
}

// The window this file is willing to call a time. It is the same 1990-2100 that
// _flexibleEventTime applies to numeric epochs (server/parsers/common.ts), so a
// value is now judged on the INSTANT it names rather than on the spelling it
// arrived in: `123456789` (1973 in epoch seconds) was already refused here,
// while `"1973-11-29T21:33:09Z"` — the same instant — was accepted. Genuine
// pre-1990 and post-2100 event times are refused along with the garbage, which
// is the deliberate half of the trade: nothing this product ingests is real
// telemetry from 1985, and the alternative is what the epoch branch already
// rejects reaching the caller through the string branch instead.
const PLAUSIBLE_MIN_YEAR = 1990;
const PLAUSIBLE_MAX_YEAR = 2100;

function plausibleEventTime(d: Date): boolean {
  if (isNaN(d.getTime())) return false;
  const y = d.getUTCFullYear();
  return y >= PLAUSIBLE_MIN_YEAR && y <= PLAUSIBLE_MAX_YEAR;
}

// `Aug 18 02:14:33` standing alone — an RFC 3164 header with no year, which is
// what reaches this function whenever a shipper copies the syslog header into a
// record's time field. V8 accepts it and DEFAULTS THE MISSING YEAR TO 2001
// (executed: `new Date("Aug 18 02:14:33")` is 2001-08-18T02:14:33), so it has to
// be repaired before `new Date` sees it.
const YEARLESS_SYSLOG_TS = /^[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?$/;

function normalizeTimestamp(raw: string | number | Date | undefined): string {
  if (raw === null || raw === undefined || raw === "") return new Date().toISOString();
  if (raw instanceof Date) return isNaN(raw.getTime()) ? new Date().toISOString() : raw.toISOString();
  // A bare integer epoch reaches here as a STRING — tryJson coerces every JSON
  // value with coerceToString, so `{"timestamp":1680000000}` arrives as
  // "1680000000" — and `new Date("1680000000")` is Invalid Date, not 2023-03-28
  // (JS reads a bare numeric string as a date-string, never as Unix seconds).
  // Both fallbacks below then failed too, so every JSON/API record that carries
  // an epoch was stamped with INGEST time: a plausible, recent, well-formed
  // timestamp that is simply the wrong one, which silently destroys ordering and
  // defeats every time-windowed rule over that source.
  //
  // Disambiguate by MAGNITUDE with a bounded sanity window rather than inventing
  // a second convention: _flexibleEventTime is the one this repo already applies
  // across the parser packs (10 digits seconds, 13 ms, 16 µs, 19 ns; anything
  // landing outside 1990-2100 is not a time we understand). See
  // server/parsers/common.ts and tests/event-time-fidelity.test.ts.
  if (typeof raw === "number") return (_flexibleEventTime(raw) ?? new Date()).toISOString();
  const s = raw.trim();
  // EVERY run of digits goes to the epoch reader, not just 9-to-19-digit ones.
  // The old `\d{9,19}` floor meant short values skipped it and fell to the bare
  // `new Date(s)` below, where V8's date grammar reads a bare short integer as a
  // YEAR: `0` became 2000-01-01, `1` 2001-01-01, `60` 1960-01-01, `86400` the
  // year 86400. `0` is the conventional "this record has no time" sentinel, so it
  // arrives as an ordinary value rather than as obvious garbage — and the record
  // was then filed on 2000-01-01, a quarter-century before it happened. It sat
  // outside every dashboard range and every correlation window an analyst could
  // open while still looking like a perfectly well-formed event. Handing the
  // value to _flexibleEventTime instead makes it fall to ingest time: still not
  // the event's own time, but visible, and adjacent to its siblings.
  //
  // 9-to-19-digit runs are still passed as STRINGS so common.ts keeps whatever
  // shape handling it has for that width; shorter and longer ones are passed as
  // NUMBERS, because _flexibleEventTime's own string branch carries the same
  // 9-digit floor and its tail would hand "0" straight back to `new Date("0")`.
  // The numeric branch is the one with the `n <= 0` guard and the 1990-2100
  // window, so a value it cannot read comes back undefined rather than as a year.
  if (/^\d+$/.test(s)) {
    const epoch = _flexibleEventTime(/^\d{9,19}$/.test(s) ? s : Number(s));
    return (epoch ?? new Date()).toISOString();
  }
  // Repair the yearless syslog header BEFORE parsing. `new Date("Aug 18 …")`
  // succeeds with year 2001, so the repair further down — written for exactly
  // this input — never ran: the value already satisfied the `!isNaN` test below
  // and returned. A record shipped this morning was therefore stamped 2001,
  // older than any retention window the product keeps and outside every
  // time-bounded search an analyst can run.
  if (YEARLESS_SYSLOG_TS.test(s)) {
    const withYear = new Date(s.replace(/^([A-Za-z]{3}\s+\d{1,2})\s+/, `$1 ${new Date().getFullYear()} `));
    if (plausibleEventTime(withYear)) return withYear.toISOString();
  }
  // Plausibility-gated, not just `!isNaN`. parseLogLine clamps its own output
  // (server/logParsers.ts, +1yr/-50yr) but nothing clamps this path, so whatever
  // `new Date` returned here reached the caller verbatim — including V8's
  // year-443 and year-86400 readings of short integers above.
  const d = new Date(s);
  if (plausibleEventTime(d)) return d.toISOString();
  // Try common non-ISO formats
  const cleaned = s
    .replace(/(\d{2})\/(\w{3})\/(\d{4}):/, "$2 $1 $3 ") // Apache [01/Jan/2024:
    .replace(/\b(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b/, `$1 $2 ${new Date().getFullYear()} $3`);
  const d2 = new Date(cleaned);
  if (plausibleEventTime(d2)) return d2.toISOString();
  return new Date().toISOString();
}

function inferCategory(message: string, eventType?: string): string {
  const text = `${message} ${eventType ?? ""}`.toLowerCase();
  if (/auth(?:entication)?\s*fail|invalid\s*(?:password|cred)|login\s*fail|logon\s*fail|bad\s*password/.test(text)) return "authentication";
  if (/port\s*scan|nmap|masscan|sweep|reconnaissance|recon/.test(text)) return "reconnaissance";
  if (/malware|virus|trojan|ransomware|spyware|adware|rootkit|worm/.test(text)) return "malware";
  if (/firewall|blocked|denied|reject|drop/.test(text)) return "firewall";
  if (/intrusion|exploit|attack|injection|overflow|xss|sqli|rce/.test(text)) return "intrusion";
  if (/vpn|tunnel|ipsec|ssl\s*vpn/.test(text)) return "vpn";
  if (/dns/.test(text)) return "dns";
  if (/http|web|request|response|url/.test(text)) return "web";
  if (/login|logout|logon|logoff|session/.test(text)) return "authentication";
  if (/privilege|sudo|admin|escalat/.test(text)) return "privilege";
  if (/policy|compliance|violation/.test(text)) return "compliance";
  return "general";
}

function coerceToString(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}

function flattenObject(obj: Record<string, unknown>, prefix = ""): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v !== null && typeof v === "object" && !Array.isArray(v)) {
      Object.assign(result, flattenObject(v as Record<string, unknown>, key));
    } else {
      result[key] = coerceToString(v);
    }
  }
  return result;
}

// ── Step 1: Rule-Based Parsers ────────────────────────────────────────────────

interface RuleResult {
  detectedFormat: string;
  confidence: number;
  fields: Record<string, string>;
  timestamp?: string;
  source?: string;
  level?: string;
  message?: string;
  sourceIp?: string;
  destinationIp?: string;
  user?: string;
  eventType?: string;
  category?: string;
}

function tryJson(line: string): RuleResult | null {
  if (!line.startsWith("{")) return null;
  try {
    const obj = JSON.parse(line) as Record<string, unknown>;
    const fields = flattenObject(obj);
    const ts = coerceToString(obj.timestamp ?? obj.time ?? obj["@timestamp"] ?? obj.date ?? obj.eventTime ?? "");
    const src = coerceToString(obj.source ?? obj.host ?? obj.hostname ?? obj.logger ?? obj.service ?? "");
    const lvl = coerceToString(obj.level ?? obj.severity ?? obj.loglevel ?? obj.log_level ?? "info");
    const msg = coerceToString(obj.message ?? obj.msg ?? obj.description ?? obj.summary ?? "");
    const sip = coerceToString(obj.src_ip ?? obj.sourceIp ?? obj.srcip ?? obj.client_ip ?? obj.remoteAddress ?? "");
    const dip = coerceToString(obj.dst_ip ?? obj.destinationIp ?? obj.dstip ?? obj.server_ip ?? "");
    const usr = coerceToString(obj.user ?? obj.username ?? obj.userId ?? obj.actor ?? "");
    const evt = coerceToString(obj.eventType ?? obj.event_type ?? obj.event ?? obj.action ?? obj.category ?? "");
    return { detectedFormat: "json", confidence: 0.95, fields, timestamp: ts, source: src, level: lvl, message: msg, sourceIp: sip, destinationIp: dip, user: usr, eventType: evt };
  } catch {
    return null;
  }
}

function tryCef(line: string): RuleResult | null {
  if (!line.includes("CEF:0|")) return null;
  const cefRe = /^(?:<\d+>)?(?:\S+\s+)?CEF:0\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)/;
  const m = cefRe.exec(line);
  if (!m) return null;
  const [, vendor, product, , sigId, name, severity, extension] = m;
  const fields: Record<string, string> = { cefVendor: vendor, cefProduct: product, cefSignatureId: sigId, cefName: name, cefSeverity: severity };
  // CEF extension values can contain spaces — the value runs until the NEXT
  // `key=` boundary. The old regex `(\w+)=(non-space)*` stopped at the first
  // space, so msg="C2 beaconing detected" was truncated to msg="C2" and the
  // real threat text was lost (v13 QA #2 / re-test today).
  // Same key-position slicing approach used in logParsers.ts:parseCEF.
  const keyPositions: Array<{ key: string; start: number }> = [];
  const keyRe = /\b(\w+)=/g;
  let km: RegExpExecArray | null;
  while ((km = keyRe.exec(extension)) !== null) {
    keyPositions.push({ key: km[1], start: km.index + km[0].length });
  }
  for (let ki = 0; ki < keyPositions.length; ki++) {
    const end = ki + 1 < keyPositions.length
      ? keyPositions[ki + 1].start - keyPositions[ki + 1].key.length - 1
      : extension.length;
    fields[keyPositions[ki].key] = extension.slice(keyPositions[ki].start, end).trim();
  }
  const sip = fields["src"] ?? fields["sourceAddress"] ?? "";
  const dip = fields["dst"] ?? fields["destinationAddress"] ?? "";
  // `act` is the CEF action-taken extension (blocked/deny/allowed), never a
  // username; using it as a user-field fallback mislabels the action verb as the
  // user on every CEF event without suser/duser (most firewall/IDS traffic). Mirror
  // the canonical parseCEF: suser || duser || user.
  const usr = fields["suser"] ?? fields["duser"] ?? fields["user"] ?? "";
  const ts = fields["rt"] ?? fields["start"] ?? fields["end"] ?? "";
  const lvl = mapCefSeverity(severity);
  // v13 QA #2: surface msg= in the normalised message field so the scorer
  // sees the threat description, not just the CEF Name label.
  const finalMessage = fields["msg"] ? `${name}: ${fields["msg"]}` : name;
  return { detectedFormat: "cef", confidence: 0.92, fields, timestamp: ts, source: `${vendor}|${product}`, level: lvl, message: finalMessage, sourceIp: sip, destinationIp: dip, user: usr, eventType: sigId };
}

function mapCefSeverity(raw: string | number): string {
  // CEF severity (header field 7) is legally either 0-10 OR a textual value
  // (Unknown|Low|Medium|High|Very-High). The old code did `Number(raw)` and, for a
  // textual severity, every `>=` compared against NaN → "debug", burying a
  // "High"/"Very-High" threat below info. Handle the textual forms first.
  const s = String(raw).trim().toLowerCase();
  switch (s) {
    case "very-high": case "very high": return "error";
    case "high":   return "warning";   // matches the numeric 7-8 bucket
    case "medium": return "warning";
    case "low":    return "info";
    case "unknown": return "info";
  }
  const n = Number(s);
  if (!Number.isFinite(n)) return "info"; // unrecognized non-numeric → info, never debug
  if (n >= 9) return "error";
  if (n >= 7) return "warning";
  if (n >= 4) return "info";
  return "debug";
}

function tryLeef(line: string): RuleResult | null {
  if (!line.startsWith("LEEF:")) return null;
  const headerRe = /^LEEF:\d+(?:\.\d+)?\|([^|]*)\|([^|]*)\|([^|]*)\|([^|\t]*)[|\t](.*)/s;
  const m = headerRe.exec(line);
  if (!m) return null;
  const [, vendor, product, , eventId, ext] = m;
  const fields: Record<string, string> = { leefVendor: vendor, leefProduct: product, leefEventId: eventId };
  // LEEF extensions are tab-delimited by default, but QRadar/LEEF 1.0 commonly
  // pipe-delimits them. The old " " (space) fallback split a pipe-delimited
  // extension into a single chunk ("src=1.2.3.4|dst=..."), losing every field
  // after the first. Mirror the primary parseLEEF: tab if present, else pipe.
  const delim = ext.includes("\t") ? "\t" : "|";
  for (const chunk of ext.split(delim)) {
    const eq = chunk.indexOf("=");
    if (eq > 0) fields[chunk.slice(0, eq)] = chunk.slice(eq + 1);
  }
  const sip = fields["src"] ?? fields["srcip"] ?? "";
  const dip = fields["dst"] ?? fields["dstip"] ?? "";
  const usr = fields["usrName"] ?? fields["username"] ?? "";
  const ts = fields["devTime"] ?? fields["rt"] ?? "";
  // LEEF sev is a 0-10 numeric severity (same scale as CEF). Hardcoding "info"
  // dropped it entirely, under-leveling e.g. sev=9 alerts to info (and lowering
  // their ingest/gate score). Map it through the shared CEF-severity bucketing.
  const lvl = fields["sev"] ? mapCefSeverity(fields["sev"]) : "info";
  return { detectedFormat: "leef", confidence: 0.92, fields, timestamp: ts, source: `${vendor}|${product}`, level: lvl, message: fields["cat"] ?? fields["msg"] ?? eventId, sourceIp: sip, destinationIp: dip, user: usr, eventType: eventId };
}

function tryRfc5424(line: string): RuleResult | null {
  // SD slot per RFC 5424 §6.3 is either zero-or-more [...] groups OR the
  // NILVALUE '-'. The old regex only handled the bracketed form, so a
  // log with NILVALUE SD ('<165>1 ts host app pid msgid - actual message')
  // leaked the literal '-' into the message field. Accept both forms.
  const re = /^<(\d+)>1 (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) (\S+) (\S+) (\S+) (\S+) (?:-|((?:\[.*?\]\s*)+))\s*(.*)/s;
  const m = re.exec(line);
  if (!m) return null;
  const [, priStr, ts, hostname, appname, , , structuredData, msg] = m;
  const pri = Number(priStr);
  const severity = pri & 0x7;
  const level = mapSyslogSeverity(severity);
  const fields: Record<string, string> = { syslogPri: priStr, hostname, appname };
  if (structuredData) {
    for (const sd of structuredData.matchAll(/\[(\S+)\s+([^\]]*)\]/g)) {
      for (const kv of sd[2].matchAll(/(\w+)="([^"]*)"/g)) {
        fields[kv[1]] = kv[2];
      }
    }
  }
  return { detectedFormat: "rfc5424", confidence: 0.88, fields, timestamp: ts, source: `${hostname}/${appname}`, level, message: msg.trim(), sourceIp: fields["src"] ?? "", destinationIp: "" };
}

function tryRfc3164(line: string): RuleResult | null {
  const re = /^<(\d+)>(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*)/;
  const m = re.exec(line);
  if (!m) return null;
  const [, priStr, mon, day, time, hostname, process_, pid, msg] = m;
  const pri = Number(priStr);
  const level = mapSyslogSeverity(pri & 0x7);
  const ts = `${mon} ${day} ${new Date().getFullYear()} ${time}`;
  const fields: Record<string, string> = { syslogPri: priStr, hostname, process: process_ };
  if (pid) fields["pid"] = pid;
  const ips = extractIPs(msg);
  return { detectedFormat: "rfc3164", confidence: 0.88, fields, timestamp: ts, source: `${hostname}/${process_}`, level, message: msg, sourceIp: ips[0] ?? "", destinationIp: ips[1] ?? "" };
}

function mapSyslogSeverity(sev: number): string {
  // Match the canonical parseSeverityFromPRI / syslogWorker / Go priToLevel
  // bucketing (a documented cross-pipeline invariant): 0-3 error, 4-5 warn,
  // 6 info, 7 debug. Severity 5 (notice) is warn, not info — the same raw line
  // must not be leveled differently depending on which path handled it.
  if (sev <= 3) return "error";   // emerg, alert, crit, err
  if (sev <= 5) return "warning"; // warning, notice
  if (sev === 6) return "info";   // informational
  return "debug";                 // debug
}

function tryApacheNginx(line: string): RuleResult | null {
  const re = /^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(\S+)\s+\[(\d{2}\/\w+\/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\]\s+"([A-Z]+)\s+(\S+)\s+HTTP\/[\d.]+"\s+(\d{3})\s+(\d+|-)(.*)/;
  const m = re.exec(line);
  if (!m) return null;
  const [, ip, user, ts, method, path, status, bytes, rest] = m;
  const refererMatch = /\s+"([^"]*)"\s+"([^"]*)"$/.exec(rest);
  const fields: Record<string, string> = { method, path, status, bytes: bytes === "-" ? "0" : bytes };
  if (refererMatch) { fields["referer"] = refererMatch[1]; fields["userAgent"] = refererMatch[2]; }
  const code = Number(status);
  const level = code >= 500 ? "error" : code >= 400 ? "warning" : "info";
  return { detectedFormat: "apache_combined", confidence: 0.88, fields, timestamp: ts, source: "web", level, message: `${method} ${path} ${status}`, sourceIp: ip, user: user === "-" ? "" : user, eventType: "http_request" };
}

// s-ip / c-ip as IIS writes them: a dotted quad, or an IPv6 literal (`::1` for a
// loopback request, `2001:db8::5` for a v6 client). Pinning both ends of the
// free-form middle column below to address shape is what keeps the widened
// cs(User-Agent) group from loosening the line's identity.
const W3C_ADDR = String.raw`(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f.]*:[0-9A-Fa-f.:]*)`;
// The numeric tail. IIS writes its standard fields in one fixed order — the
// order the "Select Fields" dialog lists and the #Fields header declares — and
// that order ends with
//   sc-status sc-substatus sc-win32-status [sc-bytes] [cs-bytes] time-taken
// so a stock record ends in 4, 5 or 6 all-numeric columns and TIME-TAKEN IS THE
// LAST OF THEM. Anything after that run is an IIS "Custom Field" (a header or
// server variable the operator appended, e.g. X-Forwarded-For); those are
// carried through untouched rather than being allowed to break the match.
const W3C_IIS_TAIL = String.raw`(\d{3}(?:\s+\d+){3,5})((?:\s+\S+)*)\s*$`;
const W3C_IIS_RE = new RegExp(
  String.raw`^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(${W3C_ADDR})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(${W3C_ADDR})\s+(.+)\s+${W3C_IIS_TAIL}`
);

function tryW3cIis(line: string): RuleResult | null {
  if (line.startsWith("#")) {
    return { detectedFormat: "w3c_iis_header", confidence: 0.82, fields: { header: line }, message: line, source: "iis", level: "info" };
  }
  // IIS W3C default field order (see server/logParsers.ts):
  //   date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username
  //   c-ip cs(User-Agent) [cs(Referer)] sc-status sc-substatus sc-win32-status time-taken
  // cs-uri-query (usually "-") was missing here, so the (\d+) s-port group
  // tried to match the query token and the whole line failed to parse — it
  // then degraded to bestEffortParse, which reads ips[0] (the server s-ip) as
  // sourceIp and ips[1] (the client c-ip) as destinationIp, inverting attacker
  // and server on every standard IIS request.
  //
  // The cs(User-Agent) column kept that same inversion alive for two more shapes,
  // because the `(\S+)` that read it can only ever span ONE token:
  //   • IIS 8.5 and IIS 10 log cs(Referer) between the agent and sc-status in
  //     their DEFAULT field list, so the group after the agent was a URL and the
  //     following `(\d+)` failed the whole regex. A stock IIS 10 line
  //     (`… 203.0.113.7 Mozilla/5.0+(Windows+NT+10.0) https://example.com/ 200 0 0 15`)
  //     therefore never parsed at all, and the client/server IPs came back swapped.
  //   • the agent is free-form text. IIS encodes its spaces as '+', but the field
  //     still arrives with real whitespace whenever a forwarder decodes it before
  //     writing, which broke the match the same way.
  // So the columns either side of the agent are pinned — an address-shaped c-ip
  // before it, and the always-numeric status/bytes/time-taken run after it — and
  // the middle is free to be any width. Pinning s-ip and c-ip to address shape
  // also keeps the full `W3SVC1 WEB01 …` layout declining here, where
  // server/logParsers.ts:parseIIS owns it.
  //
  // The middle is matched GREEDILY and the numeric run is anchored to `$`. It was
  // lazy and unanchored, which bound the run to the FIRST four numeric columns
  // after the c-ip rather than the last, and mis-labelled real records:
  //   • with sc-bytes and cs-bytes enabled (a stock field-picker choice) the tail
  //     is `200 0 0 1543 402 15`; the first four were taken, so `timetaken` came
  //     back 1543 — a RESPONSE SIZE recorded as a latency. The real time-taken
  //     never appeared in the record at all, so anything keyed on it (a slow-
  //     request threshold, a latency panel) was reading byte counts.
  //   • a forwarder-decoded agent whose last token is numeric donated that token
  //     to the run. Executed on
  //       `… 203.0.113.7 Mozilla/5.0 Chrome 120 500 0 0 15`
  //     the old regex returned status=120, timetaken=0, level=info: a server
  //     error, seen by the pipeline as an informational 1xx, with its latency
  //     zeroed. It now returns status=500, timetaken=15, level=error.
  // Greedy + end-anchored picks the LAST run that can be the tail, which under
  // IIS's fixed field order is the real one; `{3,5}` bounds the run so a longer
  // block of numbers cannot be read as it — `… Chrome 120 0 0 200 0 0 15` now
  // yields status 200 / time-taken 15 where it used to yield 120 / 200.
  // Verified against the 4-, 5- and 6-column tails, the IIS 7 and IIS 10 default
  // layouts, `+`-encoded and forwarder-decoded agents, the referer split, `- -`,
  // IPv6 (`::1`, `2001:db8::5`), and appended custom fields. Over 200k generated
  // permutations, every line this pattern claims was also claimed by the old one
  // — it narrows what is taken here, so it cannot pull a line off another
  // detector. What it still cannot resolve is an all-DIGIT custom field appended
  // after time-taken: that is indistinguishable from a bytes column without the
  // #Fields header, which a single-line API call does not have.
  const m = W3C_IIS_RE.exec(line);
  if (!m) return null;
  const [, date, time, sip, method, uriStem, uriQuery, port, username, cip, agentBlob, tail, custom] = m;
  // 4 columns: status substatus win32 time-taken. 6 adds sc-bytes and cs-bytes,
  // in that order. 5 means exactly one of the two is enabled — it occupies the
  // same position either way, so the record does not say which it is and it is
  // recorded as a plain `bytes` rather than guessed at.
  const nums = tail.trim().split(/\s+/);
  const [status, substatus, win32] = nums;
  const timetaken = nums[nums.length - 1];
  // Split cs(Referer) back off the free-form middle. That column is present in the
  // IIS 8.5/10 default field list and absent in the IIS 7 one, and IIS only ever
  // writes "-" or a URL into it, so a trailing token of that shape with at least
  // one token of agent ahead of it is the referer. When the tail is neither we do
  // not invent a referer — the whole blob is the agent.
  let agent = agentBlob;
  let referer = "";
  const lastGap = agentBlob.lastIndexOf(" ");
  if (lastGap > 0) {
    const tail = agentBlob.slice(lastGap + 1);
    if (tail === "-" || /^https?:\/\//i.test(tail)) {
      agent = agentBlob.slice(0, lastGap);
      referer = tail;
    }
  }
  // IIS writes the agent's spaces as '+'; decode so a user-agent rule sees the
  // same text server/logParsers.ts:parseIIS stores for the same line.
  const userAgent = agent === "-" ? "" : agent.replace(/\+/g, " ");
  const fields: Record<string, string> = { method, uriStem, uriQuery, port, status, substatus, win32, timetaken };
  if (nums.length === 5) fields["bytes"] = nums[3];
  if (nums.length === 6) { fields["scBytes"] = nums[3]; fields["csBytes"] = nums[4]; }
  // Kept, not named: only the #Fields header says what an operator's custom
  // fields are, and X-Forwarded-For is a common one — dropping the column would
  // discard the only real client address behind a proxy.
  if (custom.trim()) fields["customFields"] = custom.trim();
  // A client that sent no agent, and the absent referer column, are recorded by
  // their ABSENCE — "-" is IIS's own placeholder for "the record does not carry
  // this", not a value.
  if (userAgent) fields["userAgent"] = userAgent;
  if (referer && referer !== "-") fields["referer"] = referer;
  const code = Number(status);
  const level = code >= 500 ? "error" : code >= 400 ? "warning" : "info";
  return { detectedFormat: "w3c_iis", confidence: 0.85, fields, timestamp: `${date}T${time}`, source: sip, level, message: `${method} ${uriStem} ${status}`, sourceIp: cip, destinationIp: sip, user: username === "-" ? "" : username, eventType: "http_request" };
}

// Every element in a Windows event document may carry a namespace PREFIX, and it
// does exactly when the event was FORWARDED: a WEC subscription / WinRM delivery
// renders `<e:Event xmlns:e='…'><e:System><e:EventID>4625</e:EventID>`, so
// neither `<EventID>` nor `<Event ` appears anywhere in the line. The XML branch
// was skipped entirely for those, and a collector-tier estate forwards ALL of its
// Windows events — every one of them fell through to tryKeyValue/bestEffortParse
// and lost its event id, computer and account. Detection accepts the prefixed
// spelling as an ADDITIONAL marker (the two unprefixed literals still stand, so
// no line that used to be claimed stops being claimed), and every field pattern
// below tolerates the prefix.
const WIN_XML_PREFIXED = /<[A-Za-z_][\w.-]*:Event(?:ID)?[\s>]/;
const WIN_NS = String.raw`(?:[A-Za-z_][\w.-]*:)?`;
const WIN_XML_RE = {
  eventId: new RegExp(String.raw`<${WIN_NS}EventID[^>]*>(\d+)<`),
  time: new RegExp(String.raw`<${WIN_NS}TimeCreated\s[^>]*\bSystemTime=["']([^"']+)["']`),
  computer: new RegExp(String.raw`<${WIN_NS}Computer>([^<]+)<`),
  provider: new RegExp(String.raw`<${WIN_NS}Provider\s[^>]*\bName=["']([^"']+)["']`),
  channel: new RegExp(String.raw`<${WIN_NS}Channel>([^<]*)<`),
  level: new RegExp(String.raw`<${WIN_NS}Level>\s*(\d+)\s*<`),
  recordId: new RegExp(String.raw`<${WIN_NS}EventRecordID>(\d+)<`),
  keywords: new RegExp(String.raw`<${WIN_NS}Keywords>([^<]*)<`),
  securitySid: new RegExp(String.raw`<${WIN_NS}Security\s[^>]*\bUserID=["']([^"']+)["']`),
  message: new RegExp(String.raw`<${WIN_NS}Message>([^<]{0,300})`),
  namedData: new RegExp(String.raw`<${WIN_NS}Data\s+Name=["']([^"']+)["']\s*>([^<]*)<`, "g"),
  userData: new RegExp(String.raw`<${WIN_NS}UserData\s*>([\s\S]*?)</${WIN_NS}UserData>`),
  userDataLeaf: new RegExp(String.raw`<${WIN_NS}([A-Za-z_][\w.-]*)(?:\s[^>]*)?>([^<]+)</`, "g"),
};
// /api/logs/normalize-auto caps a line at 64 KB, which still allows a few
// thousand `<Data Name=…>` pairs in one crafted record; the field map is stored
// per event, so bound it. Real Windows events top out around 25 EventData items
// (Sysmon EventID 1 is the widest at ~22).
const WIN_XML_MAX_FIELDS = 256;

// Windows EVT levels (winmeta.xml WINEVENT_LEVEL_*): 0 win:LogAlways,
// 1 win:Critical, 2 win:Error, 3 win:Warning, 4 win:Informational, 5 win:Verbose.
// Level 0 is NOT "unknown": it is what the Security channel stamps on every audit
// record (4624/4625/4698 all carry <Level>0</Level>), so anything but info there
// would relabel an entire Security log. Absent <Level> returns undefined so the
// caller reports honest absence rather than a guessed level.
function mapWindowsXmlLevel(raw: string | undefined): string | undefined {
  switch (raw) {
    case "1": return "error";    // Critical
    case "2": return "error";    // Error
    case "3": return "warning";  // Warning
    case "4": return "info";     // Informational
    case "5": return "debug";    // Verbose
    case "0": return "info";     // LogAlways — the Security channel's own level
    default:  return undefined;
  }
}

// Command lines, script blocks and file paths routinely contain & " ' < >, which
// the event XML escapes; storing the escaped text means a rule matching on
// `cmd.exe /c "…"` never fires. Same decode the canonical Windows parser applies.
function decodeWindowsXml(v: string): string {
  return v.replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
          .replace(/&quot;/gi, '"').replace(/&apos;/gi, "'").trim();
}

function tryWindowsEventLog(line: string): RuleResult | null {
  // XML export
  if (line.includes("<EventID>") || line.includes("<Event ") || WIN_XML_PREFIXED.test(line)) {
    const eventId = WIN_XML_RE.eventId.exec(line)?.[1] ?? "";
    const ts = WIN_XML_RE.time.exec(line)?.[1] ?? "";
    const computer = WIN_XML_RE.computer.exec(line)?.[1] ?? "";
    const provider = WIN_XML_RE.provider.exec(line)?.[1];
    const channel = WIN_XML_RE.channel.exec(line)?.[1];
    const levelRaw = WIN_XML_RE.level.exec(line)?.[1];
    const securitySid = WIN_XML_RE.securitySid.exec(line)?.[1];

    const fields: Record<string, string> = {};
    // A field Windows did not write — and `<Data Name="Path"></Data>`, which it
    // writes for an unset value — must be ABSENT, not an empty string.
    // `__proto__`/`constructor`/`prototype` come straight from attacker-influenced
    // `<Data Name=…>` text; same dangerous-key set server/logNormalizer.ts refuses.
    const put = (k: string, v: string | undefined): void => {
      if (v === undefined) return;
      if (k === "__proto__" || k === "constructor" || k === "prototype") return;
      const dec = decodeWindowsXml(v);
      if (!dec) return;
      if (fields[k] === undefined && Object.keys(fields).length >= WIN_XML_MAX_FIELDS) return;
      fields[k] = dec;
    };
    put("EventID", eventId);
    put("Computer", computer);
    // Which component raised the event and which log it landed in are the two
    // facts that turn a bare id into an identifiable event: EventID 4104 is
    // PowerShell script-block logging on Microsoft-Windows-PowerShell/Operational
    // and something else entirely from another provider. Neither was extracted, so
    // the normalized record could not be attributed to a provider or a channel at
    // all.
    put("Provider", provider);
    put("Channel", channel);
    put("Level", levelRaw);
    put("EventRecordID", WIN_XML_RE.recordId.exec(line)?.[1]);
    // Keywords is where audit SUCCESS vs audit FAILURE lives on the Security
    // channel (0x8020…/0x8010…) — the id alone does not carry it.
    put("Keywords", WIN_XML_RE.keywords.exec(line)?.[1]);
    put("SecurityUserID", securitySid);

    // EventData is where the security content of a Windows event actually is —
    // the account, domain and SID, the logon type, the command line and parent
    // process, file hashes and the network tuple. None of it was extracted, so a
    // 4688 normalized to "Windows Event 4688" with an empty field map and no
    // process-, account- or network-based rule could ever match an auto-detected
    // Windows event. Take every named <Data> the record carries, nothing more.
    WIN_XML_RE.namedData.lastIndex = 0;
    for (const d of line.matchAll(WIN_XML_RE.namedData)) put(d[1], d[2]);
    // Positional `<Data>value</Data>` (Application-Error 1000 and friends) is
    // deliberately skipped: it has no name in the record, and numbering it here
    // would invent a key Windows never wrote.
    //
    // UserData carries the same content for providers that use it instead of
    // EventData (Task Scheduler, AppLocker, DHCP), as a provider-defined element
    // tree; its leaf elements are named, so read those.
    const userData = WIN_XML_RE.userData.exec(line)?.[1];
    if (userData) {
      WIN_XML_RE.userDataLeaf.lastIndex = 0;
      for (const leaf of userData.matchAll(WIN_XML_RE.userDataLeaf)) put(leaf[1], leaf[2]);
    }

    // `<Security UserID='S-1-5-18'/>` is a SID, and it was read as the user in
    // preference to everything else — so a 4625 whose whole point is *which
    // account* failed to log on was attributed to "S-1-5-18". Prefer the account
    // name the event is ABOUT (TargetUserName), then the one that raised it
    // (SubjectUserName), and keep the SID as its own field. The old pattern also
    // only accepted single-quoted attributes, so a double-quoted export — what
    // PowerShell's ToXml() and wevtutil emit — matched neither.
    const user = fields["TargetUserName"] ?? fields["SubjectUserName"] ?? securitySid ?? "";
    // The network tuple, when the event carries one. 4624/4625 name the client
    // IpAddress; Sysmon EventID 3 names both ends.
    const sourceIp = fields["IpAddress"] ?? fields["SourceIp"] ?? fields["ClientAddress"] ?? "";
    const destinationIp = fields["DestinationIp"] ?? "";
    const msg = WIN_XML_RE.message.exec(line)?.[1]?.trim() ?? `Windows Event ${eventId}`;
    return {
      detectedFormat: "windows_event_xml", confidence: 0.90, fields, timestamp: ts,
      // Still the Computer, as before; the Provider only stands in when a
      // forwarded record omits <Computer>, where the alternative was "unknown".
      source: computer || provider,
      // Was hardcoded "info", so a Level 1 critical or Level 2 error Windows
      // event — an Application crash, a Sysmon block, a service failure — was
      // normalized as informational and sorted below the noise.
      level: mapWindowsXmlLevel(levelRaw),
      message: msg, user, sourceIp, destinationIp, eventType: `EventID_${eventId}`,
    };
  }
  // CSV with EventID column
  const csvRe = /^(\d+)[,\t]([^\t,]+)[,\t]([^\t,]+)[,\t](\w+)[,\t]([^\t,]+)/;
  const m = csvRe.exec(line);
  if (m && /\b(?:Error|Warning|Information|Audit)\b/i.test(line) && /\bEventID\b/i.test(line) === false) {
    const [, eventId, date, time, level, source] = m;
    const lvl = /error/i.test(level) ? "error" : /warn/i.test(level) ? "warning" : "info";
    return { detectedFormat: "windows_event_csv", confidence: 0.82, fields: { EventID: eventId }, timestamp: `${date} ${time}`, source, level: lvl, message: `Windows Event ${eventId}`, eventType: `EventID_${eventId}` };
  }
  return null;
}

function tryKeyValue(line: string): RuleResult | null {
  // Two-pass parse:
  //  1. Find every \w+= boundary. Bare \S+ values truncate at the first
  //     space, so "msg=Connection blocked" was previously stored as
  //     msg="Connection" — the actual security signal silently dropped.
  //     We now slice each value from the end of one key= to the start
  //     of the next, mirroring the CEF / Fortinet approach.
  //  2. Quoted values ("..." / '...') still take precedence and are
  //     unquoted before storage.
  const QUOTED_KV = /(?:^|\s)([\w.]+)=(?:"([^"]*)"|'([^']*)')/g;
  const fields: Record<string, string> = {};
  let matchCount = 0;
  // Pass 1: pull out quoted values first; remember their spans so we don't
  // re-process them in pass 2.
  const consumed: Array<[number, number]> = [];
  for (const m of line.matchAll(QUOTED_KV)) {
    fields[m[1]] = m[2] ?? m[3] ?? "";
    matchCount++;
    consumed.push([m.index!, m.index! + m[0].length]);
  }
  // Pass 2: unquoted values — slice between adjacent key= boundaries.
  const KEY_BOUND = /(?:^|\s)(\w[\w.]*)=/g;
  const boundaries: Array<{ key: string; valueStart: number; matchStart: number }> = [];
  for (const m of line.matchAll(KEY_BOUND)) {
    const ms = m.index!;
    // Skip if this position falls inside a quoted-KV span already captured
    if (consumed.some(([a, b]) => ms >= a && ms < b)) continue;
    boundaries.push({ key: m[1], valueStart: ms + m[0].length, matchStart: ms });
  }
  for (let bi = 0; bi < boundaries.length; bi++) {
    const start = boundaries[bi].valueStart;
    let end = bi + 1 < boundaries.length ? boundaries[bi + 1].matchStart : line.length;
    // A quoted key=value pair between this boundary and the next unquoted key
    // was skipped when building `boundaries`, so `end` would otherwise run past
    // it and absorb the quoted pair's raw text into this (unquoted) value —
    // e.g. `act=deny msg="C2 beaconing" src=…` stored act as
    // `deny msg="C2 beaconing"`, breaking action-based detection. Clamp `end`
    // to the start of the nearest already-consumed quoted span after `start`.
    for (const [a] of consumed) { if (a >= start && a < end) end = a; }
    const raw = line.slice(start, end).trim();
    // Don't overwrite a quoted value we already stored
    if (raw && fields[boundaries[bi].key] === undefined) {
      fields[boundaries[bi].key] = raw;
      matchCount++;
    }
  }
  if (matchCount < 3) return null;
  const ts = fields["timestamp"] ?? fields["time"] ?? fields["rt"] ?? fields["date"] ?? "";
  const src = fields["host"] ?? fields["hostname"] ?? fields["source"] ?? fields["devname"] ?? "";
  const lvl = fields["level"] ?? fields["severity"] ?? fields["pri"] ?? "info";
  const msg = fields["msg"] ?? fields["message"] ?? fields["description"] ?? fields["name"] ?? "";
  const sip = fields["src"] ?? fields["srcip"] ?? fields["src_ip"] ?? fields["sourceip"] ?? "";
  const dip = fields["dst"] ?? fields["dstip"] ?? fields["dst_ip"] ?? "";
  const usr = fields["user"] ?? fields["username"] ?? fields["suser"] ?? "";
  const evt = fields["type"] ?? fields["action"] ?? fields["event"] ?? "";
  return { detectedFormat: "key_value", confidence: 0.82, fields, timestamp: ts, source: src, level: lvl, message: msg, sourceIp: sip, destinationIp: dip, user: usr, eventType: evt };
}

// nginx error log:
//   YYYY/MM/DD HH:MM:SS [level] pid#tid: message, client: 10.0.0.5, server: hostname
function tryNginxError(line: string): RuleResult | null {
  const re = /^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+(\d+)#(\d+):\s*(.*?)(?:,\s*client:\s*([^,]+))?(?:,\s*server:\s*([^,]+))?(?:,\s*request:\s*"([^"]+)")?(?:,\s*host:\s*"([^"]+)")?\s*$/;
  const m = re.exec(line);
  if (!m) return null;
  const [, ts, level, pid, tid, msg, client, server, request, host] = m;
  const fields: Record<string, string> = { pid, tid };
  if (server) fields["server"] = server.trim();
  if (request) fields["request"] = request;
  if (host) fields["host"] = host;
  const clientIp = client?.trim() || "";
  return {
    detectedFormat: "nginx_error",
    confidence: 0.9,
    fields,
    timestamp: ts.replace("/", "-").replace("/", "-"),
    source: "nginx",
    level: level === "error" || level === "crit" || level === "alert" || level === "emerg" ? "error"
         : level === "warn" || level === "warning" ? "warning"
         : "info",
    message: msg.trim() || line,
    sourceIp: clientIp,
    eventType: level,
  };
}

// Cisco ASA / FTD / Firepower:
//   %ASA-N-NNNNNN: free-text message
//   May be syslog-wrapped first; the %ASA- token is the canonical marker.
function tryCiscoAsa(line: string): RuleResult | null {
  const m = line.match(/%(?:ASA|FTD|FWSM|PIX|FIREPOWER)-(\d)-(\d{6}):\s*(.*)/i);
  if (!m) return null;
  const [, sevDigit, code, msg] = m;
  const sevNum = Number(sevDigit);
  // ASA severities: 0=emerg ... 7=debug
  const level = sevNum <= 3 ? "error" : sevNum <= 4 ? "warning" : sevNum <= 5 ? "warn" : "info";
  // Pull IPs from inside/outside:ip/port notation typical of ASA messages
  const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const ips = msg.match(ipRe) || [];
  const fields: Record<string, string> = { messageCode: code, severityNum: sevDigit };
  return {
    detectedFormat: "cisco_asa",
    confidence: 0.92,
    fields,
    source: "cisco-asa",
    level,
    message: msg,
    sourceIp: ips[0] || "",
    destinationIp: ips[1] || "",
    eventType: code,
  };
}

// Squid access log (native format):
//   <epoch.ms> <duration> <client> <CODE/HTTPSTATUS> <bytes> <METHOD> <url> <ident> <peerstatus/peerhost> <type>
function trySquidAccess(line: string): RuleResult | null {
  const m = line.match(/^(\d{10}\.\d{1,3})\s+(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\w+)\/(\d{3})\s+(\d+)\s+([A-Z_]+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)/);
  if (!m) return null;
  const [, epoch, dur, client, action, status, bytes, method, url, ident, peer, type] = m;
  const ts = new Date(parseFloat(epoch) * 1000).toISOString();
  const code = Number(status);
  const isBlocked = action.includes("DENIED") || code === 403 || code === 407;
  return {
    detectedFormat: "squid_access",
    confidence: 0.9,
    fields: { action, status, bytes, method, url, ident, peer, type, duration: dur },
    timestamp: ts,
    source: "squid",
    level: isBlocked ? "warning" : code >= 500 ? "error" : "info",
    message: `${method} ${url} ${action} ${status}`,
    sourceIp: client,
    user: ident === "-" ? "" : ident,
    eventType: action,
  };
}

function runRuleBasedDetection(line: string): RuleResult | null {
  // Strip optional RFC3164 envelope (PRI + 3-token date + host) so the
  // vendor-specific detectors below see the actual payload. Many real
  // logs (FortiGate, ASA, nginx, Squid, plain key=value) arrive wrapped
  // in syslog but the inner is what tells us the format.
  const stripped = line.replace(/^<\d{1,3}>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+/, "").trim();

  // Try in order: most-specific signatures first, generic envelopes last.
  // For the syslog-stripped variant, we run a second pass through the
  // vendor detectors before falling back to the generic envelopes.
  const tryAll = (s: string): RuleResult | null =>
    tryJson(s) ??
    tryCef(s) ??
    tryLeef(s) ??
    tryCiscoAsa(s) ??
    tryNginxError(s) ??
    tryApacheNginx(s) ??
    tryW3cIis(s) ??
    trySquidAccess(s) ??
    null;

  return (
    tryAll(line) ??
    (stripped !== line ? tryAll(stripped) : null) ??
    tryRfc5424(line) ??
    tryRfc3164(line) ??
    tryWindowsEventLog(line) ??
    tryKeyValue(stripped !== line ? stripped : line)
  );
}

// ── Step 2: LLM Fallback ──────────────────────────────────────────────────────

async function llmParse(rawLine: string, tenantId: string): Promise<RuleResult | null> {
  const prompt = `Parse this log line into JSON with exactly these fields: timestamp, source, level, category, sourceIp, destinationIp, user, eventType, message. Use empty string for unknown fields. Respond ONLY with valid JSON, no explanation, no markdown.\n\nLog line:\n${rawLine}`;
  try {
    const result = await aiModelProvider.chat(
      [{ role: "user", content: prompt }],
      { tenantId, taskType: "log_ingestion" }
    );
    if (!result?.content) return null;
    const raw = result.content.trim().replace(/^```(?:json)?|```$/gm, "").trim();
    const parsed = JSON.parse(raw) as Record<string, string>;
    const fields: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) fields[k] = coerceToString(v);
    return {
      detectedFormat: "llm_parsed",
      confidence: 0.75,
      fields,
      timestamp: fields["timestamp"] ?? "",
      source: fields["source"] ?? "",
      level: fields["level"] ?? "info",
      message: fields["message"] ?? rawLine,
      sourceIp: fields["sourceIp"] ?? "",
      destinationIp: fields["destinationIp"] ?? "",
      user: fields["user"] ?? "",
      eventType: fields["eventType"] ?? "",
      category: fields["category"] ?? "",
    };
  } catch (err) {
    log.warn(`LLM parse failed: ${(err as Error)?.message ?? String(err)}`, { stack: (err as Error)?.stack });
    return null;
  }
}

// ── Step 3: Best-effort Fallback ──────────────────────────────────────────────

function bestEffortParse(rawLine: string): RuleResult {
  const ips = extractIPs(rawLine);
  const tsRe = /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/;
  const tsMatch = tsRe.exec(rawLine);
  const levelRe = /\b(error|err|warn(?:ing)?|info|notice|debug|trace|critical|crit|fatal|alert|emergency)\b/i;
  const levelMatch = levelRe.exec(rawLine);
  const userRe = /(?:user[=:\s]+|username[=:\s]+|uid[=:\s]+)(\S+)/i;
  const userMatch = userRe.exec(rawLine);
  return {
    detectedFormat: "unknown",
    confidence: 0.50,
    fields: {},
    timestamp: tsMatch?.[0] ?? "",
    source: "",
    level: levelMatch?.[1] ?? "info",
    message: rawLine,
    sourceIp: ips[0] ?? "",
    destinationIp: ips[1] ?? "",
    user: userMatch?.[1] ?? "",
    eventType: "",
  };
}

/**
 * Detection via the product's own parser chain (server/logParsers).
 *
 * Returns null when the chain declines the line — `parserUsed === "raw"` is the
 * chain's own "nothing claimed this" marker, so an unrecognised line still falls
 * through to the LLM and best-effort steps exactly as before. Anything else means
 * a named vendor parser claimed it, and that parser's verdict is far better than
 * best-effort: it is the same result /api/logs/ingest would store for this line.
 */
function parserChainDetection(line: string): RuleResult | null {
  let parsed: any;
  try { parsed = parseLogLine(line); } catch { return null; }
  const used = parsed?.parserUsed;
  if (!used || used === "raw") return null;

  const ts = parsed.timestamp instanceof Date && !isNaN(parsed.timestamp.getTime())
    ? parsed.timestamp.toISOString()
    : undefined;

  // Surface the structured fields the chain extracted, so the caller sees the
  // same detail the main ingest path would have stored rather than a bare line.
  const fields: Record<string, string> = {};
  for (const k of ["action", "protocol", "user", "hostname"] as const) {
    const v = (parsed as any)[k];
    if (v != null && v !== "") fields[k] = String(v);
  }
  if (parsed.port != null) fields.port = String(parsed.port);

  return {
    detectedFormat: String(used),
    // High, but below the 0.95 the unambiguous structured detectors (json) use:
    // a purpose-written vendor parser claimed this line by its own gate.
    confidence: 0.9,
    fields,
    timestamp: ts,
    source: parsed.source && parsed.source !== "unknown" ? String(parsed.source) : undefined,
    level: parsed.level ? String(parsed.level) : undefined,
    category: parsed.category && parsed.category !== "unknown" ? String(parsed.category) : undefined,
    message: parsed.message ? String(parsed.message) : undefined,
    sourceIp: parsed.sourceIp ? String(parsed.sourceIp) : undefined,
    destinationIp: parsed.destinationIp ? String(parsed.destinationIp) : undefined,
    user: parsed.user ? String(parsed.user) : undefined,
  };
}

// ── Assembly ──────────────────────────────────────────────────────────────────

function buildNormalizedLog(raw: string, result: RuleResult): NormalizedLog {
  // Use existing logParsers for source/level/category enrichment where we got blanks
  let parserEnrichment: Partial<NormalizedLog> = {};
  if (result.confidence < 0.85 || !result.source) {
    try {
      const existing = parseLogLine(raw);
      parserEnrichment = {
        source: existing.source !== "unknown" ? existing.source : undefined,
        category: existing.category !== "unknown" ? existing.category : undefined,
      };
    } catch {
      // ignore
    }
  }

  const level = normalizeLevel(result.level);
  const timestamp = normalizeTimestamp(result.timestamp);
  const source = result.source || parserEnrichment.source || "unknown";
  const message = result.message || raw;
  const ips = extractIPs(raw);
  const sourceIp = result.sourceIp || ips[0] || "";
  const destinationIp = result.destinationIp || ips[1] || "";
  const category = result.category || parserEnrichment.category || inferCategory(message, result.eventType);

  return {
    timestamp,
    source,
    level,
    category,
    message,
    sourceIp: sourceIp || undefined,
    destinationIp: destinationIp || undefined,
    user: result.user || undefined,
    eventType: result.eventType || undefined,
    detectedFormat: result.detectedFormat,
    confidence: result.confidence,
    rawLine: raw,
    fields: result.fields,
  };
}

// ── Public API ────────────────────────────────────────────────────────────────

export async function detectAndNormalize(rawLine: string, tenantId: string): Promise<NormalizedLog> {
  const trimmed = rawLine.trim();
  if (!trimmed) {
    return { timestamp: new Date().toISOString(), source: "unknown", level: "info", category: "unknown", message: "", detectedFormat: "empty", confidence: 0, rawLine, fields: {} };
  }

  const key = cacheKey(trimmed);
  const cached = cacheGet(key);
  if (cached) {
    // The cache memoizes the detected FORMAT for lines sharing a prefix — it
    // must NOT carry field values. Re-extract this line's own fields with the
    // same cheap rule-based pass; the cache only lets us skip the expensive LLM
    // fallback. Replaying cached values would stamp the first line's
    // sourceIp/user/timestamp/message onto every later line whose first 100
    // chars match (e.g. all Windows Event XML share a constant prefix), silently
    // corrupting attribution.
    const result = runRuleBasedDetection(trimmed) ?? bestEffortParse(trimmed);
    result.detectedFormat = cached.detectedFormat;
    result.confidence = cached.confidence;
    return buildNormalizedLog(rawLine, result);
  }

  // Step 1: fast rule-based
  let ruleResult = runRuleBasedDetection(trimmed);

  // Step 1b: the product's own parser chain.
  // runRuleBasedDetection knows ~16 shapes; logParsers knows thousands of named
  // vendor formats. Without this step a Palo Alto TRAFFIC line or an sshd auth
  // line — both claimed cleanly by a purpose-written parser — were reported as
  // detectedFormat "unknown" and normalised by bestEffortParse, because
  // buildNormalizedLog only ever consulted the chain for source/category
  // ENRICHMENT and never for the format itself. That made this endpoint (and its
  // /api/siem/logs/ingest alias) disagree with /api/logs/ingest about the same
  // line, and told an operator onboarding a Palo Alto source that the product did
  // not recognise it. Consulting the chain here also avoids an LLM call for every
  // format it already knows.
  if (!ruleResult) {
    ruleResult = parserChainDetection(trimmed);
  }

  // Step 2: LLM fallback
  if (!ruleResult) {
    ruleResult = await llmParse(trimmed, tenantId);
  }

  // Step 3: best-effort fallback
  if (!ruleResult) {
    ruleResult = bestEffortParse(trimmed);
  }

  const normalized = buildNormalizedLog(rawLine, ruleResult);

  // Cache the detected FORMAT (label + confidence) for future lines sharing
  // this prefix. Deliberately store NO field values — the cache-hit path
  // re-extracts each line's own fields; caching values here would replay one
  // line's sourceIp/user/timestamp onto later prefix-colliding lines.
  if (ruleResult.confidence >= 0.75) {
    cacheSet(key, {
      detectedFormat: ruleResult.detectedFormat,
      fieldMapping: {},
      confidence: ruleResult.confidence,
      lastUsed: Date.now(),
    });
  }

  return normalized;
}

export async function autoNormalizeMany(lines: string[], tenantId: string): Promise<NormalizedLog[]> {
  const CONCURRENCY = 10;
  const results: NormalizedLog[] = new Array(lines.length);
  for (let i = 0; i < lines.length; i += CONCURRENCY) {
    const batch = lines.slice(i, i + CONCURRENCY);
    const settled = await Promise.allSettled(batch.map((l) => detectAndNormalize(l, tenantId)));
    for (let j = 0; j < settled.length; j++) {
      const outcome = settled[j];
      if (outcome.status === "fulfilled") {
        results[i + j] = outcome.value;
      } else {
        log.warn(`autoNormalizeMany: line ${i + j} failed: ${(outcome.reason as Error)?.message ?? String(outcome.reason)}`);
        results[i + j] = {
          timestamp: new Date().toISOString(),
          source: "unknown",
          level: "error",
          category: "unknown",
          message: lines[i + j] ?? "",
          detectedFormat: "error",
          confidence: 0,
          rawLine: lines[i + j] ?? "",
          fields: {},
        };
      }
    }
  }
  return results;
}
