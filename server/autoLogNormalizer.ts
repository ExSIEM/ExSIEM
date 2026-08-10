import { createHash } from "crypto";
import { aiModelProvider } from "./aiModelProvider";
import { parseLogLine } from "./logParsers";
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

function normalizeTimestamp(raw: string | Date | undefined): string {
  if (!raw) return new Date().toISOString();
  if (raw instanceof Date) return raw.toISOString();
  const d = new Date(raw);
  if (!isNaN(d.getTime())) return d.toISOString();
  // Try common non-ISO formats
  const cleaned = raw
    .replace(/(\d{2})\/(\w{3})\/(\d{4}):/, "$2 $1 $3 ") // Apache [01/Jan/2024:
    .replace(/\b(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b/, `$1 $2 ${new Date().getFullYear()} $3`);
  const d2 = new Date(cleaned);
  if (!isNaN(d2.getTime())) return d2.toISOString();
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

function tryW3cIis(line: string): RuleResult | null {
  if (line.startsWith("#")) {
    return { detectedFormat: "w3c_iis_header", confidence: 0.82, fields: { header: line }, message: line, source: "iis", level: "info" };
  }
  // IIS W3C default field order (see server/logParsers.ts):
  //   date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username
  //   c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken
  // cs-uri-query (usually "-") was missing here, so the (\d+) s-port group
  // tried to match the query token and the whole line failed to parse — it
  // then degraded to bestEffortParse, which reads ips[0] (the server s-ip) as
  // sourceIp and ips[1] (the client c-ip) as destinationIp, inverting attacker
  // and server on every standard IIS request.
  const re = /^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/;
  const m = re.exec(line);
  if (!m) return null;
  const [, date, time, sip, method, uriStem, uriQuery, port, username, cip, userAgent, status, substatus, win32, timetaken] = m;
  const fields: Record<string, string> = { method, uriStem, uriQuery, port, userAgent, status, substatus, win32, timetaken };
  const code = Number(status);
  const level = code >= 500 ? "error" : code >= 400 ? "warning" : "info";
  return { detectedFormat: "w3c_iis", confidence: 0.85, fields, timestamp: `${date}T${time}`, source: sip, level, message: `${method} ${uriStem} ${status}`, sourceIp: cip, destinationIp: sip, user: username === "-" ? "" : username, eventType: "http_request" };
}

function tryWindowsEventLog(line: string): RuleResult | null {
  // XML export
  if (line.includes("<EventID>") || line.includes("<Event ")) {
    const eventId = /<EventID[^>]*>(\d+)<\/EventID>/.exec(line)?.[1] ?? "";
    const ts = /<TimeCreated\s+SystemTime='([^']+)'/.exec(line)?.[1] ?? /<TimeCreated\s+SystemTime="([^"]+)"/.exec(line)?.[1] ?? "";
    const computer = /<Computer>([^<]+)<\/Computer>/.exec(line)?.[1] ?? "";
    const user = /<Security\s+UserID='([^']+)'/.exec(line)?.[1] ?? /<Data\s+Name='SubjectUserName'>([^<]+)/.exec(line)?.[1] ?? "";
    const msg = /<Message>([^<]{0,300})/.exec(line)?.[1]?.trim() ?? `Windows Event ${eventId}`;
    return { detectedFormat: "windows_event_xml", confidence: 0.90, fields: { EventID: eventId, Computer: computer }, timestamp: ts, source: computer, level: "info", message: msg, user, eventType: `EventID_${eventId}` };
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
