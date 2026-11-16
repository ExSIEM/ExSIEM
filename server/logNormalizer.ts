// NO SERVER IMPORTS ON PURPOSE (like logParsers.ts): this module is loaded inside
// the syslog Piscina worker threads, so it must not pull the logger or the storage
// layer in. The one warn call uses console directly. The single import below is
// the dependency-free ExNorm model (shared/exnorm.ts) — the same one logParsers.ts
// already loads @shared/logCategory through — which is where this file's key
// lists now live, so a spelling added to the model is read at ingest too.
import { EXNORM_INGEST as I, EXNORM_PASSTHROUGH_FIELDS, resolveExNormField } from "@shared/exnorm";
import { normalizeAction as canonicalAction } from "./parsers/common";
import { endpointIp } from "./lib/ipAddress";
import { ecsCategoriesForHouseCategory } from "@shared/logCategory";
import { firstDnsRcode, firstDnsRrType } from "./dnsRegistries";
import { cloudProjectId as guardCloudProjectId, cvssBaseScore, dnsQuestionName, firstUserId,
  networkDirection as canonicalDirection, networkTransport, ecsEventTypes,
  eventOutcome, httpRequestMethod, syslogFacilityName, CANONICAL_BY_FIELD } from "./ingestValueGuards";

const normLog = { warn: (msg: string, meta?: unknown) => console.warn(`[logNormalizer] ${msg}`, meta ?? "") };

export interface NormalizedPayload {
  /** The service the event is about: a Windows service installed or started. */
  service?: { name?: string };
  event?: {
    id?: string;
    code?: string;
    action?: string;
    outcome?: string;
    category?: string[];
    type?: string[];
    severity?: number;
    dataset?: string;
    module?: string;
    provider?: string;
    created?: string;
    duration?: number;
    risk_score?: number;
  };
  user?: {
    name?: string;
    domain?: string;
    id?: string;
    email?: string;
    full_name?: string;
    effective?: { name?: string; domain?: string; id?: string };
    target?: { name?: string; domain?: string; id?: string };
  };
  source?: {
    ip?: string;
    port?: number;
    mac?: string;
    hostname?: string;
    domain?: string;
    geo?: { country_iso_code?: string; city_name?: string };
    bytes?: number;
    packets?: number;
  };
  destination?: {
    ip?: string;
    port?: number;
    mac?: string;
    hostname?: string;
    domain?: string;
    bytes?: number;
    packets?: number;
    geo?: { country_iso_code?: string };
  };
  network?: {
    protocol?: string;
    transport?: string;
    direction?: string;
    bytes?: number;
    packets?: number;
    community_id?: string;
    type?: string;
    vlan?: { id?: string };
    interface?: { name?: string };
  };
  process?: {
    name?: string;
    pid?: number;
    ppid?: number;
    executable?: string;
    command_line?: string;
    args?: string[];
    args_count?: number;
    working_directory?: string;
    hash?: { sha256?: string; md5?: string; sha1?: string };
    parent?: { name?: string; pid?: number; executable?: string; command_line?: string };
    entity_id?: string;
    start?: string;
  };
  file?: {
    path?: string;
    name?: string;
    directory?: string;
    extension?: string;
    size?: number;
    hash?: { sha256?: string; md5?: string; sha1?: string; imphash?: string };
    pe?: { imphash?: string; original_file_name?: string; company?: string };
    created?: string;
    mtime?: string;
    owner?: string;
    attributes?: string[];
  };
  registry?: {
    key?: string;
    path?: string;
    hive?: string;
    value?: string;
    data?: { type?: string; strings?: string[] };
  };
  dns?: {
    question?: { name?: string; type?: string; class?: string };
    answers?: Array<{ name?: string; type?: string; data?: string; ttl?: number }>;
    response_code?: string;
    id?: number;
    type?: string;
  };
  http?: {
    request?: {
      method?: string;
      body?: { bytes?: number };
      bytes?: number;
      headers?: Record<string, string>;
      referrer?: string;
    };
    response?: { status_code?: number; body?: { bytes?: number }; bytes?: number };
    version?: string;
  };
  url?: {
    original?: string;
    full?: string;
    domain?: string;
    path?: string;
    query?: string;
    scheme?: string;
    port?: number;
    /** The file extension of the last path segment — see _urlExtension. */
    extension?: string;
  };
  user_agent?: { original?: string; name?: string; os?: { name?: string } };
  threat?: {
    indicator?: {
      type?: string;
      ip?: string;
      domain?: string;
      url?: { original?: string };
      file?: { hash?: { sha256?: string; md5?: string } };
      name?: string;
      confidence?: string;
      description?: string;
      scanner_stats?: number;
      reference?: string;
    };
    framework?: string;
    tactic?: { name?: string; id?: string; reference?: string };
    technique?: { name?: string; id?: string; reference?: string; subtechnique?: { name?: string; id?: string } };
  };
  winlog?: {
    event_id?: number;
    channel?: string;
    computer_name?: string;
    record_id?: number;
    logon_type?: number;
    logon_type_name?: string;
    keywords?: string[];
    task?: string;
    opcode?: string;
    provider_name?: string;
    provider_guid?: string;
    activity_id?: string;
    process?: { pid?: number; thread?: { id?: number } };
    event_data?: Record<string, string>;
  };
  cloud?: {
    provider?: string;
    region?: string;
    account?: { id?: string; name?: string };
    instance?: { id?: string; name?: string };
    service?: { name?: string };
    resource?: { id?: string; type?: string; name?: string };
    project?: { id?: string };
  };
  container?: {
    id?: string;
    name?: string;
    image?: { name?: string; tag?: string[] };
    runtime?: string;
  };
  vulnerability?: {
    id?: string;
    severity?: string;
    score?: { base?: number; temporal?: number };
    description?: string;
    reference?: string[];
    category?: string;
  };
  rule?: {
    id?: string;
    name?: string;
    category?: string;
    description?: string;
    version?: string;
    author?: string[];
    reference?: string[];
  };
  host?: {
    name?: string;
    hostname?: string;
    ip?: string[];
    mac?: string[];
    os?: { name?: string; version?: string; family?: string; type?: string };
    type?: string;
    uptime?: number;
    id?: string;
    architecture?: string;
  };
  log?: {
    level?: string;
    logger?: string;
    origin?: { file?: { name?: string; line?: number }; function?: string };
    syslog?: {
      facility?: { name?: string; code?: number };
      severity?: { name?: string; code?: number };
      priority?: number;
      hostname?: string;
    };
  };
  email?: {
    from?: { address?: string[] };
    to?: { address?: string[] };
    subject?: string;
    message_id?: string;
    sender?: { address?: string };
    attachments?: Array<{ file?: { name?: string; hash?: { sha256?: string } } }>;
    direction?: string;
  };
  database?: {
    name?: string;
    statement?: string;
    /** The same statement under the catalogued name (database.query). */
    query?: string;
    user?: { name?: string };
    instance?: string;
    type?: string;
    /** The same engine under the catalogued name (database.system). */
    system?: string;
    rows_affected?: number;
  };
  // ECS labels: residual structured pairs a vendor parser matched but did not
  // extract into first-class fields (the shallow-parse remainder — see
  // normalizeParsedLine's residual harvest).
  labels?: Record<string, string>;
}

export interface NormalizedLogResult {
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  threatScore?: number;
  iocs?: string[];
  rawPayload: Record<string, unknown>;
  normalizedPayload: NormalizedPayload;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function pick(obj: Record<string, unknown>, keys: readonly string[] | undefined): unknown {
  // A model name with no ingest list must read as "nothing found", never throw
  // on the ingest hot path; tests/exnorm-model.test.ts proves every list used here exists.
  if (!keys) return undefined;
  for (const k of keys) {
    const val = getNestedValue(obj, k);
    if (val === undefined || val === null || val === "") continue;
    // "-" is how nginx, IIS and Windows write "no value" (an anonymous
    // request's user, referrer and agent; a 4625's SubjectUserName). It was
    // stored as the value and became a user grouping key (XN7-03, 2026-10-14).
    if (val === "-") continue;
    // A plain OBJECT is never a value: `{ process: { name: "x" } }` carries the
    // process under a key this list also names (`process`), and taking the
    // object here turned it into the string "[object Object]" and shadowed the
    // canonical `process.name` further down the list (XNR-003). Arrays stay —
    // host.ip, email addresses and registry data are lists by definition and
    // their readers handle them.
    if (typeof val === "object" && !Array.isArray(val)) continue;
    return val;
  }
  return undefined;
}

/** The first of `keys` holding a valid endpoint address (lib/ipAddress endpointIp), canonicalised. */
function pickEndpointIp(obj: Record<string, unknown>, keys: readonly string[] | undefined): string | undefined {
  if (!keys) return undefined;
  for (const k of keys) {
    const ip = endpointIp(getNestedValue(obj, k));
    if (ip !== undefined) return ip;
  }
  return undefined;
}

// ── The record's keys, indexed once per normalize ────────────────────────────
// One normalize asks ~750 times "does the record have this key?" — every
// spelling of every field, in order — of a record that typically has ten to
// thirty keys. Nearly every answer is no, and each no was a property lookup
// (and, for the ~150 dotted spellings, a split() into a fresh array). That was
// half of normalize's cost, and normalize costs more than parsing the line.
//
// doNormalize stamps each of the record's keys into a 256-slot table, by the
// part of the key before its first dot (so the literal key `host.name` and the
// nested `host: { name }` land in the same slot as the spelling `host.name`).
// A spelling whose slot is empty cannot be on the record, and is answered
// without touching it. A stamped slot only means "possibly": the real lookup
// below still decides, so a collision costs time and never changes an answer.
//
// The index describes ONE object at ONE moment. doNormalize sets it after the
// record is in its final shape and clears it on the way out; any other object,
// and any call outside a normalize, takes the plain lookup.
const _keySlots = new Uint32Array(256);
let _keyGen = 0;
let _indexedRecord: Record<string, unknown> | null = null;
let _keyIndexOn = true;
let _lookupsSkipped = 0;
let _lookupsMade = 0;
function _slotOf(key: string, end: number): number {
  return (end * 31 + key.charCodeAt(0) * 7 + key.charCodeAt(end - 1)) & 255;
}
function _indexRecordKeys(obj: Record<string, unknown>): void {
  if (!_keyIndexOn) { _indexedRecord = null; return; }
  _keyGen = (_keyGen + 1) >>> 0;
  if (_keyGen === 0) { _keySlots.fill(0); _keyGen = 1; }
  for (const k in obj) {
    const dot = k.indexOf(".");
    _keySlots[_slotOf(k, dot === -1 ? k.length : dot)] = _keyGen;
  }
  _indexedRecord = obj;
}
/** Test hooks: turn the key index off (the plain lookup answers everything), and count. */
export function _setRecordKeyIndexForTest(on: boolean): void { _keyIndexOn = on; _indexedRecord = null; }
export function _recordKeyLookupsForTest(reset = false): { skipped: number; made: number } {
  const r = { skipped: _lookupsSkipped, made: _lookupsMade };
  if (reset) { _lookupsSkipped = 0; _lookupsMade = 0; }
  return r;
}
// A dotted spelling, split once.
const _pathParts = new Map<string, string[]>();

function getNestedValue(obj: Record<string, unknown>, path: string): unknown {
  const dot = path.indexOf(".");
  if (obj === _indexedRecord && _keySlots[_slotOf(path, dot === -1 ? path.length : dot)] !== _keyGen) {
    _lookupsSkipped++;
    return undefined;
  }
  _lookupsMade++;
  // Most spellings are undotted — a direct property read.
  if (dot === -1) return obj[path];
  // A literal dotted key (e.g. an ECS-style flat record {"host.name": …}) wins
  // over nested traversal — flat producers outnumber nested ones at ingest.
  const literal = obj[path];
  if (literal !== undefined) return literal;
  let parts = _pathParts.get(path);
  if (parts === undefined) {
    parts = path.split(".");
    if (_pathParts.size < 8192) _pathParts.set(path, parts);
  }
  let cur: unknown = obj;
  for (let i = 0; i < parts.length; i++) {
    if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[parts[i]];
  }
  return cur;
}

function str(v: unknown): string | undefined {
  if (v === null || v === undefined) return undefined;
  // Only a scalar has a text form. An object or array stringified is a
  // fabricated value — "[object Object]", "a,b" — that reads as evidence
  // (XNR-003); a reader that wants a list takes it from pick() itself.
  if (typeof v === "object") return undefined;
  const s = String(v).trim();
  return s === "" ? undefined : s;
}

/** A string or a list of strings — ECS writes host.ip, email addresses and registry data as lists. */
function strList(v: unknown): string[] | undefined {
  if (Array.isArray(v)) {
    const out = v.map((x) => str(x)).filter((x): x is string => x !== undefined);
    return out.length > 0 ? out : undefined;
  }
  const s = str(v);
  return s !== undefined ? [s] : undefined;
}

function num(v: unknown): number | undefined {
  if (v === null || v === undefined) return undefined;
  const n = Number(v);
  return isNaN(n) ? undefined : n;
}

function toInt(v: unknown): number | undefined {
  const n = num(v);
  return n !== undefined ? Math.trunc(n) : undefined;
}

/** A TCP/UDP port, or nothing: 70000 is not a port, and the column already refused it while the document kept it. */
function toPort(v: unknown): number | undefined {
  const n = toInt(v);
  return n !== undefined && n >= 0 && n <= 65535 ? n : undefined;
}

/** IANA protocol numbers a firewall writes instead of the name; everything else lower-cased, as the parsers emit it. */
const PROTOCOL_NUMBERS: Record<string, string> = { "1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "51": "ah", "58": "ipv6-icmp", "89": "ospf", "132": "sctp" };
function canonicalProtocol(v: string | undefined): string | undefined {
  if (!v) return undefined;
  return PROTOCOL_NUMBERS[v] ?? v.toLowerCase();
}

/**
 * `DOMAIN\user` is two fields. Only the backslash form is split: a UPN or
 * email (`jdoe@corp.local`) IS the identity for Okta, Google and Entra, and
 * splitting it would merge jdoe@a.com with jdoe@b.com under one user.
 */
function splitDomainUser(v: string | undefined): { name?: string; domain?: string } {
  if (!v) return {};
  const bs = v.indexOf("\\");
  if (bs > 0 && bs < v.length - 1) return { name: v.slice(bs + 1), domain: v.slice(0, bs) };
  return { name: v };
}

/**
 * ECS: process.executable is the full path, process.name its basename. A
 * record may name either or both under keys the model reads as the name
 * (Windows 4688's ProcessName is a path; Splunk's process_name is a name), so
 * the value decides: a path is the executable and yields the name.
 */
function splitProcessPath(nameRaw: string | undefined, exeRaw: string | undefined): { name?: string; executable?: string } {
  const isPath = (x: string) => /[\\/]/.test(x);
  const base = (x: string) => x.split(/[\\/]/).filter(Boolean).pop();
  const executable = exeRaw ?? (nameRaw && isPath(nameRaw) ? nameRaw : undefined);
  const name = nameRaw && !isPath(nameRaw) ? nameRaw : (executable ? base(executable) : nameRaw);
  return { name: name || undefined, executable };
}

/**
 * Winlogbeat and the Elastic Agent nest a Windows event's data under
 * `winlog.event_data` (NXLog and the Windows parsers flatten it). The ingest
 * lists read flat keys, so a nested record lost its TargetUserName, LogonType
 * and IpAddress entirely (2026-10-14). The nested keys are read as fallbacks:
 * the record's own top-level keys win on a collision.
 */
function hoistWindowsEventData(raw: Record<string, unknown>): Record<string, unknown> {
  const ed = (getNestedValue(raw, "winlog.event_data") ?? raw.event_data ?? raw.EventData) as unknown;
  if (!ed || typeof ed !== "object" || Array.isArray(ed)) return raw;
  const merged: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(ed as Record<string, unknown>)) if (!_DANGEROUS_KEYS.has(k)) merged[k] = v;
  return Object.assign(merged, raw);
}

const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
const MD5_RE = /\b[0-9a-fA-F]{32}\b/g;
const SHA1_RE = /\b[0-9a-fA-F]{40}\b/g;
const SHA256_RE = /\b[0-9a-fA-F]{64}\b/g;
// The label group is bounded to the DNS maximum (127 labels) rather than an
// unbounded `+`. The unbounded form is quadratic-backtracking on a hostile line of
// many single-char dotted labels with no valid TLD (each start position scans all
// remaining labels, fails the trailing TLD, backtracks) → O(n²) event-loop stall on
// the ingest hot path. {1,127} caps per-start work at the real DNS limit; legitimate
// domains (≤127 labels) match identically.
const DOMAIN_RE = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.){1,127}[a-zA-Z]{2,}\b/g;
const URL_RE = /https?:\/\/[^\s"'<>]+/g;

function extractHashFromHashes(raw: unknown): { sha256?: string; md5?: string; sha1?: string } {
  const s = str(raw);
  if (!s) return {};
  const result: { sha256?: string; md5?: string; sha1?: string } = {};
  const sha256m = s.match(/SHA256=([0-9a-fA-F]{64})/i);
  if (sha256m) result.sha256 = sha256m[1].toLowerCase();
  const md5m = s.match(/MD5=([0-9a-fA-F]{32})/i);
  if (md5m) result.md5 = md5m[1].toLowerCase();
  const sha1m = s.match(/SHA1=([0-9a-fA-F]{40})/i);
  if (sha1m) result.sha1 = sha1m[1].toLowerCase();
  return result;
}

type HashSet = { sha256?: string; md5?: string; sha1?: string };

/** A row that states what a process RAN states its image's hash. */
const _EXEC_EVIDENCE_KEYS = [
  "CommandLine", "command_line", "commandLine", "process.command_line",
  "ProcessCommandLine", "processCommandLine", "cmdline", "cmd_line", "cmd", "arguments", "args",
] as const;

/**
 * …unless the row names a DIFFERENT file as the hash's subject. Sysmon's
 * FileCreate (11), FileCreateStreamHash (15), FileDelete (23) and ImageLoad (7)
 * all hash the object named here, not the image doing the naming.
 */
const _OTHER_FILE_SUBJECT_KEYS = [
  "TargetFilename", "target_filename", "TargetObject", "TargetImage", "ImageLoaded",
  "target_path", "targetPath", "destination_path", "dest_path", "new_file_path",
] as const;

/**
 * The hashes for ONE section. `own` is "process" or "file": the model's list
 * for process.hash.* starts with the explicit process key and never names a
 * file.hash.* key, and vice versa, so an explicit key reaches its own section
 * only (XN-004).
 *
 * EXSIEM-106-004: the BARE spellings — sha256, md5, Sysmon's `Hashes=` — used
 * to fill BOTH sections unconditionally, on the reasoning that a bare hash
 * "names the image that ran, which is both the process and a file on disk".
 * That is true of a process-execution record and false of every other record
 * that names a process: a file-create row carries the acting process AND the
 * created file's hash, so `{ sha256, TargetFilename, Image }` stated that
 * Image's process has the dropped file's hash — a process that did not run, in
 * the column every reputation lookup and intel join reads.
 *
 * A bare hash is therefore unscoped evidence. It still fills file.hash.* as it
 * always did; it reaches process.hash.* only when the row itself scopes it —
 * an explicitly process-named key, or a row that states a command line and
 * names no other file as the subject. The same rule, read from the record's own
 * words, is applied to raw log LINES by _rawHashFields in
 * server/parsers/common.ts.
 */
function resolveHash(raw: Record<string, unknown>, own: "process" | "file"): HashSet {
  // Every key on process.hash.*'s ingest list NAMES the process, so the list
  // does the scoping. Sysmon's `Hashes=` is the one bare form left, and it is
  // the FileCreate/FileDelete/ImageLoad case too — so for the process section
  // it needs the row to state what ran, and to name no other file as subject.
  const bareIsProcessScoped = own === "file"
    || (pick(raw, _EXEC_EVIDENCE_KEYS) !== undefined && pick(raw, _OTHER_FILE_SUBJECT_KEYS) === undefined);
  const fromHashes = bareIsProcessScoped ? extractHashFromHashes(pick(raw, ["Hashes"])) : {};
  const sha256 = str(pick(raw, I[`${own}.hash.sha256`])) ?? fromHashes.sha256;
  const md5 = str(pick(raw, I[`${own}.hash.md5`])) ?? fromHashes.md5;
  const sha1 = str(pick(raw, I[`${own}.hash.sha1`])) ?? fromHashes.sha1;
  const result: HashSet = {};
  if (sha256) result.sha256 = sha256.toLowerCase();
  if (md5) result.md5 = md5.toLowerCase();
  if (sha1) result.sha1 = sha1.toLowerCase();
  return result;
}

// ── A bare `query` key (XN-002) ──────────────────────────────────────────────
// Zeek dns.log, dnsmasq and Suricata call the DNS question `query`; pgAudit,
// MySQL and MongoDB call the statement `query`. Reading it into both sections
// made a SQL statement look like a DNS question. ExNorm therefore declares
// `query` for neither field, and it is read here only when the RECORD says
// which it is: a DNS sibling key or a hostname-shaped value makes it the
// question; a database sibling key or a SQL-shaped value makes it the
// statement; a record that says both, or neither, keeps it in the raw payload
// unlifted — an empty field cannot be counted, a fabricated one is.
const _DNS_CONTEXT_KEYS = ["qtype", "qtype_name", "query_type", "query_type_name", "queryType", "rrtype", "record_type", "rcode", "dns_rcode", "rrname", "dns_query",
  "dns_name", "query_name", "queryName", "answers", "answer", "rdata", "qclass", "dns.question.name", "dns.question.type",
  "dns.response_code", "dns.answers"];
const _DB_CONTEXT_KEYS = ["database", "db_name", "dbName", "database_name", "db", "sql", "statement", "db_statement",
  "sql_statement", "db_type", "db_system", "database_type", "db_engine", "db_user", "database_user", "rows_affected",
  "database.name", "database.query", "database.statement", "database.type", "database.system"];
const _HOSTNAME_SHAPE = /^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}\.)+[A-Za-z0-9-]{2,63}\.?$/;
const _SQL_SHAPE = /^\s*(?:select|insert|update|delete|create|drop|alter|grant|revoke|truncate|exec|execute|call|with|merge|begin|commit|rollback|show|use|set|explain|describe|copy|analyze|vacuum)\b/i;

function _hasAny(raw: Record<string, unknown>, keys: readonly string[]): boolean {
  for (const k of keys) {
    if (Object.prototype.hasOwnProperty.call(raw, k)) return true;
    if (k.indexOf(".") !== -1 && getNestedValue(raw, k) !== undefined) return true;
  }
  return false;
}

// ── Canonical passthrough (XNF-004) ──────────────────────────────────────────
// Every ExNorm field accepts its own canonical ECS name as raw input. The
// fields with ingest lists are read above by every spelling they declare; the
// rest — url.path, file.extension, user.email, event.dataset, tags, … — are read
// here by their canonical name only, flat (`"url.path"`) or nested
// (`{ url: { path } }`), typed by the model, and never over a value a reader
// above already set. An object where a scalar belongs is skipped, not invented.
function coerceForField(v: unknown, type: string): unknown {
  switch (type) {
    case "integer": return toInt(v);
    case "float": case "duration": return num(v);
    case "boolean": return typeof v === "boolean" ? v : v === "true" ? true : v === "false" ? false : undefined;
    case "array": return strList(v);
    case "object": {
      if (v === null || typeof v !== "object" || Array.isArray(v)) return undefined;
      const out: Record<string, string> = {};
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        if (_DANGEROUS_KEYS.has(k)) continue;
        const sx = str(x);
        if (sx !== undefined) out[k] = sx;
      }
      return Object.keys(out).length > 0 ? out : undefined;
    }
    default: return str(v);
  }
}

function setPathIfUnset(np: Record<string, unknown>, path: string, value: unknown): void {
  const segs = path.split(".");
  let node: Record<string, unknown> = np;
  for (let i = 0; i < segs.length - 1; i++) {
    const seg = segs[i];
    if (_DANGEROUS_KEYS.has(seg)) return;
    const next = node[seg];
    if (next === undefined) { const o: Record<string, unknown> = {}; node[seg] = o; node = o; }
    else if (next !== null && typeof next === "object" && !Array.isArray(next)) node = next as Record<string, unknown>;
    else return; // a scalar sits where the family would go — a reader above owns it
  }
  const leaf = segs[segs.length - 1];
  if (_DANGEROUS_KEYS.has(leaf) || node[leaf] !== undefined) return;
  node[leaf] = value;
}

function applyCanonicalPassthrough(raw: Record<string, unknown>, np: Record<string, unknown>): void {
  for (const f of EXNORM_PASSTHROUGH_FIELDS) {
    const v = getNestedValue(raw, f.name);
    if (v === undefined || v === null || v === "") continue;
    const typed = coerceForField(v, f.type);
    if (typed === undefined) continue;
    setPathIfUnset(np, f.name, typed);
  }
}

export function resolveBareQuery(raw: Record<string, unknown>): { dns?: string; statement?: string } {
  const q = str(raw.query);
  if (!q) return {};
  const dnsContext = _hasAny(raw, _DNS_CONTEXT_KEYS) || _HOSTNAME_SHAPE.test(q);
  const dbContext = _hasAny(raw, _DB_CONTEXT_KEYS) || _SQL_SHAPE.test(q);
  if (dnsContext && !dbContext) return { dns: q };
  if (dbContext && !dnsContext) return { statement: q };
  return {};
}

const LOGON_TYPE_NAMES: Record<number, string> = {
  1: "Interactive",
  2: "Interactive",
  3: "Network",
  4: "Batch",
  5: "Service",
  7: "Unlock",
  8: "NetworkCleartext",
  9: "NewCredentials",
  10: "RemoteInteractive",
  11: "CachedInteractive",
};

const IOC_SCAN_MAX = 500;
const IOC_TEXT_MAX = 65_536; // 64KB — cap JSON scan size to prevent memory exhaustion

function scanIocs(raw: Record<string, unknown>): string[] {
  const collected = new Set<string>();
  const rawText = JSON.stringify(raw);
  const text = rawText.length > IOC_TEXT_MAX ? rawText.slice(0, IOC_TEXT_MAX) : rawText;

  for (const m of text.matchAll(IPV4_RE)) { collected.add(m[0]); if (collected.size >= IOC_SCAN_MAX) break; }
  for (const m of text.matchAll(SHA256_RE)) { collected.add(m[0].toLowerCase()); if (collected.size >= IOC_SCAN_MAX) break; }
  for (const m of text.matchAll(SHA1_RE)) {
    if (collected.size >= IOC_SCAN_MAX) break;
    const candidate = m[0].toLowerCase();
    let alreadyCovered = false;
    for (const existing of collected) {
      if (existing.length === 64 && existing.includes(candidate)) { alreadyCovered = true; break; }
    }
    if (!alreadyCovered) collected.add(candidate);
  }
  for (const m of text.matchAll(MD5_RE)) {
    const candidate = m[0].toLowerCase();
    let skip = false;
    for (const existing of collected) {
      // Only skip when the MD5 is genuinely contained in a longer hash — mirror
      // the SHA1 loop above. Skipping on raw length (>=40) dropped every MD5 in
      // any event that also carried a SHA1/SHA256 (e.g. Sysmon ProcessCreate
      // hashes), losing the MD5 IOC even though it was present.
      if (existing.length > 32 && existing.includes(candidate)) { skip = true; break; }
    }
    if (!skip) collected.add(candidate);
  }
  for (const m of text.matchAll(URL_RE)) {
    collected.add(m[0]);
    if (collected.size >= IOC_SCAN_MAX) break;
  }
  for (const m of text.matchAll(DOMAIN_RE)) {
    if (collected.size >= IOC_SCAN_MAX) break;
    const d = m[0].toLowerCase();
    let dominated = false;
    for (const existing of collected) {
      if (existing.includes(d)) { dominated = true; break; }
    }
    if (!dominated) collected.add(d);
  }

  return [...collected].slice(0, IOC_SCAN_MAX);
}

function clampThreatScore(v: unknown): number | undefined {
  const n = num(v);
  if (n === undefined) return undefined;
  return Math.min(100, Math.max(0, Math.round(n)));
}

function resolveFilePath(raw: Record<string, unknown>): { path?: string; name?: string; directory?: string; extension?: string } {
  // The trailing spellings are the CLOUD-STORAGE object identifier: S3 emits
  // `object_key`, Azure Blob `blob_name`, GCS audit `resource_name`, Netwrix and
  // pgAudit `object_name`. Without them a bucket record normalized to no
  // `file.*` at all, so a rule counting DISTINCT objects downloaded (the mass-
  // exfil signal) resolved every candidate to "" — a distinct count of zero, and
  // a rule that cannot fire however many objects are pulled. Appended, not
  // reordered: the existing keys keep priority, so no record changes meaning.
  // The list lives in ExNorm (shared/exnorm.ts, file.path → ingest), in this order.
  const first = str(pick(raw, I["file.path"]));
  if (!first) return {};
  // That list has `filename` ahead of `file_path`, and everything below is
  // derived from the ONE value it returns — so a parser that emitted both a
  // name and a path (pack16's PAM and EDR readers, the ECS reader, nine CEF
  // paths) had `file.path` set to a bare basename and `file.directory` left
  // empty. ECS defines file.path as the full path, and the directory is exactly
  // what a staging- or exfil-location rule groups by, so both were wrong rather
  // than merely short: a search for file.path = "C:\\Users\\Public\\x.exe"
  // matched nothing while the record was stored under "x.exe".
  //
  // Resolved on the VALUE, not by reordering ExNorm's list — the order there is
  // a published contract, and a value-level rule holds whatever order it grows
  // into. A value containing a path separator IS a path and outranks one that
  // is not; a `filename` that happens to carry a full path still wins, and a
  // `file_path` carrying only a basename changes nothing.
  const qualified = /[\\/]/.test(first) ? undefined
    : str(pick(raw, ["file_path", "file.path", "filePath", "FilePath", "TargetFilename",
        "target_filename", "full_path", "ObjectName", "path", "object_key", "objectKey"]));
  let fp = first;
  if (qualified && /[\\/]/.test(qualified)) {
    const sep = qualified.includes("\\") ? "\\" : "/";
    const tail = qualified.slice(qualified.lastIndexOf(sep) + 1);
    if (tail.toLowerCase() === first.toLowerCase()) {
      // Same file, stated twice — once bare, once with its directory.
      fp = qualified;
    } else if (!tail.includes(".")) {
      // The qualified value is the CONTAINING DIRECTORY, which is how
      // CrowdStrike Falcon, CrowdStrike LogScale and Defender XDR all spell
      // `FilePath` — `\Device\HarddiskVolume3\Users\amcguire\Downloads`, with
      // `FileName` holding `procdump64.exe` separately. Joining them states
      // what the record states; taking the directory alone would have renamed
      // the file to "Downloads" and dropped its extension, and taking the name
      // alone (the old behaviour) threw the directory away.
      fp = qualified.replace(/[\\/]+$/, "") + sep + first;
    }
    // Otherwise the two name DIFFERENT files — a tail with an extension that is
    // not this file. Synthesising a path from two disagreeing values would
    // invent one, so the bare name stands, exactly as before.
  }
  const lastSlash = Math.max(fp.lastIndexOf("/"), fp.lastIndexOf("\\"));
  const name = lastSlash >= 0 ? fp.slice(lastSlash + 1) : fp;
  const directory = lastSlash >= 0 ? fp.slice(0, lastSlash) : undefined;
  const dotIdx = name.lastIndexOf(".");
  const extension = dotIdx > 0 ? name.slice(dotIdx + 1).toLowerCase() : undefined;
  return { path: fp, name, directory, extension };
}

/**
 * ONE ENTITY, ONE SPELLING — for the identifiers whose SPECIFICATION says case
 * does not distinguish them.
 *
 * Swept across every string column, 47 concepts in the corpus are stored under
 * more than one spelling. They are the defect this repo has already fixed six
 * times one column at a time, and `canonicalDirection` below records the same
 * reasoning for `network.direction`: "`Incoming` and `inbound` were two
 * grouping keys for one direction".
 *
 * WHAT IS FOLDED, and the rule that makes it safe:
 *
 *   · HOSTNAMES. RFC 4343: DNS is case-insensitive, so `WEB01` and `web01` are
 *     the same host by specification, as are `FIN-WS-2214.corp.example` and its
 *     lower-cased twin. 2 concepts, 20 records — an asset view showing one
 *     machine twice, and a host-keyed correlation that joins neither half.
 *   · WINDOWS DOMAINS. An AD/NetBIOS domain is case-insensitive. `CORP` and
 *     `corp` are one domain; 2 concepts, 51 records.
 *   · THE DOMAIN HALF OF AN EMAIL PRINCIPAL. RFC 5321 §2.4: the domain is
 *     case-insensitive, the local part is NOT. `jdoe@example.com` and
 *     `jdoe@EXAMPLE.COM` are one person; 2 concepts, 34 records. The local part
 *     is left exactly as stated, which is why this is not a lower-case of the
 *     whole value.
 *   · FILE EXTENSIONS, matching what `url.extension` already does — `exe` and
 *     `EXE` are one type; 1 concept, 29 records.
 *
 * WHAT IS NOT FOLDED, and why each refusal is deliberate:
 *
 *   · A BARE USERNAME. `APPUSER` and `appuser` differ on 18 records, but a Unix
 *     account is case-SENSITIVE and those may be two accounts. The house
 *     already folds case when it builds a GROUP KEY (`resolveGroupKey` lower-
 *     cases), so grouping is unaffected; what splits is the distinct count and
 *     the display, and merging two real accounts to fix that is the worse
 *     trade.
 *   · `event.action`. 8 concepts differ there, but the column holds TWO kinds
 *     of thing: the house verdict vocabulary, and 49 distinct cloud API names
 *     where the casing IS the identifier — `ConsoleLogin`, `AssumeRole`,
 *     `GetObject`, `MailItemsAccessed`, `MICROSOFT.COMPUTE/VIRTUALMACHINES/
 *     WRITE`. Lower-casing those destroys the identifier and breaks any rule
 *     matching one. Collapsing separators as well would be worse still: the
 *     Windows event-id table deliberately writes hyphenated action names
 *     (`dns-query`, `logon-failed`, `ntlm-authentication`) that gates pin by
 *     literal. The split is real and it stays, because every available fix
 *     costs more than it buys.
 */
function foldHostname(v: string | undefined): string | undefined {
  return v === undefined ? undefined : v.toLowerCase();
}

/** Lower-cases the domain half of an email-form principal, never the local part. */
function foldPrincipalDomain(v: string | undefined): string | undefined {
  if (v === undefined) return undefined;
  const at = v.lastIndexOf("@");
  if (at <= 0 || at === v.length - 1) return v;
  return v.slice(0, at) + "@" + v.slice(at + 1).toLowerCase();
}

/** The file extension of a URL path's last segment, where it has one. */
function _urlExtension(pathname: string): string | undefined {
  const last = pathname.split("/").pop() ?? "";
  const m = /\.([A-Za-z0-9]{1,8})$/.exec(last);
  if (!m) return undefined;
  const ext = m[1].toLowerCase();
  return /^\d+$/.test(ext) ? undefined : ext;
}

function resolveUrl(raw: Record<string, unknown>): NormalizedPayload["url"] {
  const original = str(pick(raw, I["url.original"]));
  if (!original) return undefined;
  if (original.length > 8000) return { original: original.slice(0, 8000) };
  // A schemeless value was turned into `http://placeholder${original}` so that
  // `new URL()` would accept it and the fake host could be recognised and
  // dropped. That only works when the value starts with `/`. A WAF states the
  // request as HOST plus path — Incapsula sends `www.example.com/login.php` —
  // and concatenation then produced the host `placeholderwww.example.com`,
  // which went into `url.domain`: a hostname that exists nowhere, in the column
  // a domain blocklist, a threat-intel lookup and every "requests to <domain>"
  // rule reads. A fabricated domain is worse than an absent one, because a
  // lookup against it silently finds nothing instead of nothing being asked.
  //
  // Separate the two shapes instead of papering over both. A leading `/` is a
  // path and gets the placeholder host; a hostname-shaped first segment is a
  // host and gets a bare `http://`; anything else — a Windows path misfiled as
  // a URL, a bare token — derives nothing at all rather than a guess.
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(original);
  const looksHostFirst = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?::\d{1,5})?(?:[/?#]|$)/.test(original)
    && /^[^/?#]*\./.test(original);
  const base = hasScheme ? original
    : original.startsWith("/") ? `http://placeholder${original}`
    : looksHostFirst ? `http://${original}`
    : undefined;
  if (!base) return { original };
  try {
    const parsed = new URL(base);
    return {
      original,
      // `full` and `scheme` say what the RECORD stated, so neither is invented
      // for a value that named no scheme.
      full: hasScheme ? original : undefined,
      domain: parsed.hostname !== "placeholder" ? parsed.hostname : undefined,
      path: parsed.pathname !== "/" ? parsed.pathname : undefined,
      query: parsed.search ? parsed.search.slice(1) : undefined,
      scheme: hasScheme ? parsed.protocol.replace(":", "") : undefined,
      port: parsed.port ? parseInt(parsed.port, 10) : undefined,
      // WHAT WAS REQUESTED, by type. `url.extension` was empty on all 3,255
      // records while 35 of the 89 URLs name one, and it is the column that
      // answers a whole class of question on its own: executables fetched over
      // HTTP (`payload.exe`, `setup.exe`, `x.exe` — three records each here),
      // `.php` requested on a static site, `wp-login.php` probed across a
      // fleet, a `.csv` or `.pdf` leaving through a proxy. Asking any of those
      // without the column means a substring scan over the URL, which is
      // neither groupable nor indexable.
      //
      // Derived from the last PATH segment, after the query and fragment are
      // gone — `/pay.php?id=1` is a `php` request, and a `.` inside the query
      // string is not an extension. Guarded: 1-8 alphanumerics, and never a
      // purely numeric one, so `/api/v1.2` yields nothing rather than `2`.
      //
      // RECORDED, NOT GUARDED AGAINST: a path whose last segment is a dotted
      // NAME rather than a filename — `/users/john.doe` would yield `doe`. No
      // corpus URL has that shape (all 35 candidates are php, html, exe, pdf,
      // jsp, csv, cgi, gif, aspx), and the alternative is a pass-list of file
      // extensions, which is thousands long and would drop the real ones it
      // does not know. The trade is the one the protocol pass-list makes in
      // reverse, and it is stated here rather than left to look accidental.
      extension: _urlExtension(parsed.pathname),
    };
  } catch {
    return { original };
  }
}

// ── Windows EventID inference ─────────────────────────────────────────────────

interface EventInference {
  category: string[];
  type: string[];
  outcome?: string;
  action?: string;
  dataset?: string;
  module?: string;
  /**
   * True when the id matched NO entry in the table and this is the `default`
   * fallback. The category it carries (`["host"]`) is not a recognition — it is
   * "a Windows record whose code this table does not know" — and the whole
   * table is keyed on WINDOWS codes, so a record carrying a vendor's own event
   * number lands here too: OneLogin's `event_type_id: 5`, FortiNAC's
   * `eventID: 3021`, McAfee ePO's `EventID: 1027`. On those four corpus records
   * the fallback outranked a house category that was RIGHT — `authentication`
   * for the two sign-in records, `malware` for the ePO threat detection — and
   * filed each one as a generic host event instead.
   */
  fallback?: true;
}

/**
 * `isSysmon` was decided from the CHANNEL alone, and most Sysmon records do not
 * carry one this normalizer can see.
 *
 * The Sysmon branch below knows ids 1, 3, 11, 12, 13 and 22 — process creation,
 * network connection, file creation, registry writes, DNS query — the whole
 * reason anyone deploys Sysmon. It is reached only when
 * `channel.includes("sysmon")`, which means a winlogbeat-shaped record carrying
 * `Microsoft-Windows-Sysmon/Operational`. Measured over the corpus: of ten
 * records on a Sysmon-range id, EIGHT came from a parser that had already
 * identified them as Sysmon (`sysmon` six times, `parseSysmonJson` twice) and
 * every one of them normalised as `category: ["host"], dataset:
 * windows.security` — the "no idea" placeholder — because none carried a
 * channel. The classification existed and the record could not reach it.
 *
 * So the parser's own answer is the second witness. It is the RIGHT
 * discriminator rather than a convenient one, and the other two of those ten
 * records are the proof: OneLogin events 5 and 6 sit squarely in the Sysmon id
 * range and are not Sysmon at all. Deciding from the id alone would have called
 * a OneLogin event a Sysmon process creation; deciding from the parser keeps
 * them where they belong, which is why the previous release recorded this
 * rather than guessing at it.
 *
 * A provider name is accepted too — `Microsoft-Windows-Sysmon` is what the
 * Windows event log itself states, and a record that names its provider should
 * not need a channel as well.
 */
function inferFromEventId(eventId: number, channel?: string, witness?: { parser?: string; provider?: string }): EventInference {
  const isSysmon = channel?.toLowerCase().includes("sysmon")
    || /sysmon/i.test(witness?.parser ?? "")
    || /sysmon/i.test(witness?.provider ?? "");

  if (isSysmon) {
    switch (eventId) {
      case 1:  return { category: ["process"], type: ["start"], action: "process-created", dataset: "sysmon.process", module: "sysmon" };
      case 3:  return { category: ["network"], type: ["connection"], action: "network-connection", dataset: "sysmon.network", module: "sysmon" };
      case 11: return { category: ["file"], type: ["creation"], action: "file-created", dataset: "sysmon.file", module: "sysmon" };
      case 12: return { category: ["registry"], type: ["creation", "deletion"], action: "registry-object-created-deleted", dataset: "sysmon.registry", module: "sysmon" };
      case 13: return { category: ["registry"], type: ["change"], action: "registry-value-set", dataset: "sysmon.registry", module: "sysmon" };
      // `dns` is NOT a member of ECS's `event.category` vocabulary — the list
      // is api, authentication, configuration, database, driver, email, file,
      // host, iam, intrusion_detection, library, malware, network, package,
      // process, registry, session, threat, vulnerability, web. A DNS query is
      // `network`, and that it was DNS is said by `event.action: dns-query`,
      // `event.dataset: sysmon.dns` and the `dns.*` fields this record already
      // fills. The invented member made this one record the only value in the
      // column outside the vocabulary, which a filter built from the ECS list
      // cannot select and a reader comparing against it cannot match.
      case 22: return { category: ["network"], type: ["info"], action: "dns-query", dataset: "sysmon.dns", module: "sysmon" };
      // The rest of the Sysmon ids whose meaning is fixed by Sysmon's own
      // documentation. Same justification as the Kerberos failures added to the
      // Windows table last release: this is a SPECIFICATION table, filled from
      // the specification rather than from whichever ids the corpus happens to
      // contain — 4726 and 4733 have no corpus record either.
      //
      // 10 is the one that matters most: ProcessAccess is how LSASS credential
      // theft looks, and it was reaching the Windows table's "no idea"
      // placeholder with `dataset: windows.security`, which is not even the
      // right dataset.
      case 2:  return { category: ["file"], type: ["change"], action: "file-creation-time-changed", dataset: "sysmon.file", module: "sysmon" };
      case 5:  return { category: ["process"], type: ["end"], action: "process-terminated", dataset: "sysmon.process", module: "sysmon" };
      case 8:  return { category: ["process"], type: ["change"], action: "create-remote-thread", dataset: "sysmon.process", module: "sysmon" };
      case 10: return { category: ["process"], type: ["access"], action: "process-access", dataset: "sysmon.process", module: "sysmon" };
      case 14: return { category: ["registry"], type: ["change"], action: "registry-key-renamed", dataset: "sysmon.registry", module: "sysmon" };
      case 15: return { category: ["file"], type: ["creation"], action: "alternate-data-stream-created", dataset: "sysmon.file", module: "sysmon" };
      case 23:
      case 26: return { category: ["file"], type: ["deletion"], action: "file-deleted", dataset: "sysmon.file", module: "sysmon" };
      case 25: return { category: ["process"], type: ["change"], action: "process-tampering", dataset: "sysmon.process", module: "sysmon" };
      // A driver load (6) and an image load (7) are `type: ["info"]` rather
      // than a guess. ECS has a `library` category for exactly these, and it
      // would be the precise answer — but this table has never emitted that
      // value, and introducing one it has never used is the same decision the
      // previous release declined for `configuration`. The dataset is the win
      // here either way: these were landing on `windows.security`, which is not
      // where a Sysmon record comes from.
      case 6:  return { category: ["process"], type: ["info"], action: "driver-loaded", dataset: "sysmon.process", module: "sysmon" };
      case 7:  return { category: ["process"], type: ["info"], action: "image-loaded", dataset: "sysmon.process", module: "sysmon" };
    }
  }

  switch (eventId) {
    case 4624: return { category: ["authentication"], type: ["start", "info"], outcome: "success", action: "logged-in", dataset: "windows.security", module: "windows" };
    case 4625: return { category: ["authentication"], type: ["info"], outcome: "failure", action: "logon-failed", dataset: "windows.security", module: "windows" };
    case 4648: return { category: ["authentication"], type: ["info"], outcome: "unknown", action: "explicit-credentials-logon", dataset: "windows.security", module: "windows" };
    // NO `action` ON ANY ENTRY ADDED BELOW, deliberately. resolveAction prefers
    // the inference over whatever the source said (`inference?.action ??
    // actionRaw`), so giving one of these an action OVERWRITES the parser's —
    // and the parser's is the house verdict vocabulary a rule matches on. 5157
    // is the case that showed it: the parser reports `block`, and an inferred
    // `wfp-connection-blocked` would have replaced it, so a rule keyed on
    // `action=block` would stop matching a Windows Filtering Platform denial.
    // The categories, types and outcomes below were genuinely absent or wrong;
    // the actions were not, so they are left alone.
    //
    // THE KERBEROS HALF OF A FAILED LOGON, which this table did not have. 4625
    // is the NTLM failure and was mapped from the start; its Kerberos siblings
    // were not, so they fell to the `default` below — `category: ["host"]`,
    // no outcome — and a domain brute force, which is 4771 with failure code
    // 0x18 and is what every detection guide names beside 4625, normalised as a
    // generic host event. Two corpus records sit on 4771 today.
    //
    // All four exist ONLY for the failure case: 4771 is "Kerberos
    // pre-authentication failed", 4772 "a Kerberos authentication ticket
    // request failed", 4773 "a Kerberos service ticket request failed", 4777
    // "the domain controller failed to validate the credentials". So the
    // outcome is in the event id itself and needs no status code to read.
    // 4768/4769 above are deliberately left without one: those fire for both
    // outcomes and only their result code says which.
    case 4771:
    case 4772:
    case 4773:
    case 4777: return { category: ["authentication"], type: ["info"], outcome: "failure", dataset: "windows.security", module: "windows" };
    // A logoff is neither a success nor a failure, so it carries no outcome —
    // only the end of the session 4624 started.
    case 4634:
    case 4647: return { category: ["authentication"], type: ["end"], dataset: "windows.security", module: "windows" };
    // The lockout itself SUCCEEDED; what failed was the logon attempts that
    // caused it, and those are their own events. No outcome, for the same
    // reason a firewall deny has none.
    case 4740: return { category: ["iam"], type: ["change"], dataset: "windows.security", module: "windows" };
    // "Special privileges assigned to new logon" — the administrative-logon
    // signal, three corpus records, and it was a generic host event.
    case 4672: return { category: ["iam"], type: ["info"], dataset: "windows.security", module: "windows" };
    case 4656:
    case 4663: return { category: ["file"], type: ["access"], action: "object-access", dataset: "windows.security", module: "windows" };
    case 4688: return { category: ["process"], type: ["start"], action: "process-created", dataset: "windows.security", module: "windows" };
    case 4720: return { category: ["iam"], type: ["creation"], action: "user-account-created", dataset: "windows.security", module: "windows" };
    case 4726: return { category: ["iam"], type: ["deletion"], action: "user-account-deleted", dataset: "windows.security", module: "windows" };
    case 4732: return { category: ["iam"], type: ["change"], action: "group-member-added", dataset: "windows.security", module: "windows" };
    case 4733: return { category: ["iam"], type: ["change"], action: "group-member-removed", dataset: "windows.security", module: "windows" };
    // 4732/4733 are the LOCAL group pair. The global (4728/4729) and universal
    // (4756/4757) pairs are the same event for the groups that actually matter
    // — Domain Admins is a global group — and only the local pair was mapped,
    // so adding an account to Domain Admins normalised as a host event while
    // adding it to a local group normalised as iam. Two corpus records are
    // 4728.
    case 4728:
    case 4756: return { category: ["iam"], type: ["change"], dataset: "windows.security", module: "windows" };
    case 4729:
    case 4757: return { category: ["iam"], type: ["change"], dataset: "windows.security", module: "windows" };
    // The Security-log siblings of 7045 (below) and of Sysmon's task events.
    // Persistence lands on these, and both were generic host events.
    case 4697: return { category: ["process"], type: ["change"], dataset: "windows.security", module: "windows" };
    case 4698: return { category: ["process"], type: ["creation"], dataset: "windows.security", module: "windows" };
    case 4699: return { category: ["process"], type: ["deletion"], dataset: "windows.security", module: "windows" };
    // The Windows Filtering Platform's own block record. Network, denied, and
    // NO outcome: the block succeeded and the connection failed, and ECS does
    // not say which one event.outcome means.
    case 5157: return { category: ["network"], type: ["denied"], dataset: "windows.security", module: "windows" };
    case 4768: return { category: ["authentication"], type: ["start"], action: "kerberos-tgt-request", dataset: "windows.security", module: "windows" };
    case 4769: return { category: ["authentication"], type: ["start"], action: "kerberos-service-ticket-request", dataset: "windows.security", module: "windows" };
    case 4776: return { category: ["authentication"], type: ["info"], action: "ntlm-authentication", dataset: "windows.security", module: "windows" };
    case 7045: return { category: ["process"], type: ["change"], action: "service-installed", dataset: "windows.system", module: "windows" };
    default:  return { category: ["host"], type: ["info"], dataset: "windows.security", module: "windows", fallback: true };
  }
}

// ── Main normalizer ───────────────────────────────────────────────────────────

export function normalizeLog(raw: Record<string, unknown>): NormalizedLogResult {
  try {
    return doNormalize(raw);
  } catch (err: any) {
    if (process.env.NODE_ENV !== 'test') {
      normLog.warn(`normalize error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
    return {
      rawPayload: raw,
      normalizedPayload: {},
    };
  }
}

// ── Hot-path normalizer: parsed line → ECS tree ──────────────────────────────
// Historically the ECS `normalizedPayload` tree was only built on the two
// /api/siem/log-sources push endpoints; syslog, agent, OTLP, and the main
// /api/logs/ingest all stored normalized_payload = NULL, so schema-based
// detection grouping (`process.name`, `winlog.event_id`, `url.original`, …)
// silently degraded to bare columns for the bulk of real traffic. This helper
// closes that gap CHEAPLY: instead of re-scanning raw text, it feeds
// doNormalize a small flat alias record built from what parseLogLine already
// extracted (its flat columns + the detection-fields sweep), so the cost is
// alias picks over ~a dozen keys — not a re-parse.
//
// The parser's `fields` map (eventId/processName/commandLine/httpStatus/…) was
// previously computed and then DISCARDED by every ingest path; mapping it into
// doNormalize's alias keys is what finally lands it in storage.
//
// NORMALIZE_HOT_PATH=off disables this (returns undefined → normalized_payload
// stays NULL, exactly the old behavior).
const _HOT_NORM_ON = !/^(off|0|false)$/i.test(process.env.NORMALIZE_HOT_PATH ?? "");

// Structural view of parseLogLine's result (logParsers is not imported here —
// that would create a require cycle; the shape is what matters).
/**
 * Which ECS fields read a given alias spelling, built once from the ingest
 * lists so the answer is the field table's and not a copy of it.
 */
const _INGEST_OWNERS: Map<string, string[]> = (() => {
  const m = new Map<string, string[]>();
  for (const [field, spellings] of Object.entries(I as Record<string, readonly string[]>)) {
    for (const sp of spellings ?? []) {
      const a = m.get(sp);
      if (a) a.push(field);
      else m.set(sp, [field]);
    }
  }
  return m;
})();

/**
 * True when `value` already sits in a column that reads `key`.
 *
 * Case-folded, because a column may have normalised the spelling on the way in
 * (`Success` stored as `success`), and list-aware, because several ECS fields
 * are arrays. A field the ingest lists do not read at all returns false, which
 * keeps every genuinely custom parser field in the label bag.
 */
export function _labelValueAlreadyStored(np: NormalizedPayload, key: string, value: unknown): boolean {
  if (value === undefined || value === null || value === "") return false;
  const fields = _INGEST_OWNERS.get(key);
  if (!fields) return false;
  // AND THE QUERY SIDE MUST BE ABLE TO REACH IT BY THIS NAME. An ingest list is
  // for reading a raw record; `resolveExNormField` is what a rule condition, a
  // groupBy and ExQL resolve a field name through, and the two lists are not the
  // same — `ingest` holds the vendor spellings, `aliases` holds the query ones.
  //
  // Measured, this is the difference between a safe de-duplication and silent
  // detection loss. Dropping a label on the value test alone changed
  // resolveEntryField's answer on 17 corpus records: a rule naming `domain`
  // ("CORP", "CONTOSO"), `recipients`, `disposition` or `destinationHost`
  // resolved to a value before and to "" after, because those spellings are
  // ingest-only and the label was their ONLY resolution path. A detector that
  // cannot fire looks exactly like a quiet network — which is the lesson
  // shared/logCategory.ts was written to record — so the label stays wherever
  // the name is the only way to it.
  const queryable = resolveExNormField(key);
  if (!queryable || !fields.includes(queryable.name)) return false;
  // An ARRAY field is still only reachable through the label for a groupBy or a
  // uniqueField, which resolve through scalarKey — and scalarKey rejects arrays
  // on purpose, because a group key must be an entity. So on an array field the
  // label IS the scalar resolution: dropping it changed resolveEntryField's
  // answer for `recipients` on three records, from the recipient address to "".
  // (Conditions have resolveEntryNonScalar, which reads the array; grouping has
  // nothing else.) Three records, and a silently ungroupable field is exactly
  // what this de-duplication must not buy.
  if (queryable.type === "array") return false;
  // A field WITH a flat column is reachable through the payload only if the
  // resolver reads the payload for it — and resolveViaExNorm deliberately does
  // not (`en && !en.column`), leaving such a field to the flat-column tier. When
  // the parser filled the payload but not the flat column, that tier has
  // nothing: `accountName` reached `user.name` on a SentinelOne record whose
  // parser set no flat `user`, so dropping the label took the only resolution
  // the name had. One record, and it would have been silent.
  if (queryable.column) return false;
  const want = String(value).toLowerCase();
  for (const field of fields) {
    // COMPARED CANONICALLY WHERE THE COLUMN CANONICALISES. Otherwise the label
    // keeps the vendor's spelling of a value the column already holds in its
    // canonical form — `Incoming` beside `network.direction: inbound` — which is
    // a second spelling of one fact, the thing these guards remove. A value the
    // canonicaliser refuses is unaffected: it is not in the column, so the
    // comparison still fails and the label stays as the only copy.
    const canon = CANONICAL_BY_FIELD[field]?.(value);
    const canonWant = canon === undefined ? undefined : String(canon).toLowerCase();
    let cur: unknown = np;
    for (const seg of field.split(".")) {
      if (cur === null || typeof cur !== "object") { cur = undefined; break; }
      cur = (cur as Record<string, unknown>)[seg];
    }
    if (cur === undefined || cur === null || cur === "") continue;
    const seen = Array.isArray(cur) ? cur : [cur];
    for (const one of seen) {
      const got = String(one).toLowerCase();
      if (got === want || (canonWant !== undefined && got === canonWant)) return true;
    }
  }
  return false;
}

export interface ParsedLineLike {
  /** Which parser read the line. Not a field of the event — see doNormalize. */
  parserUsed?: string;
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  /** Which end `port` is, when the parser says (NormalizedLog.portIs); unset is destination. */
  portIs?: "source" | "destination";
  protocol?: string;
  action?: string;
  user?: string;
  hostname?: string;
  application?: string;
  /** The HOUSE category, mapped to `event.category` where the name determines one. */
  category?: string;
  fields?: Record<string, string | number | undefined>;
}

const _NORM_FIELD_ALIASES: Record<string, string> = {
  // parser fields-map key → doNormalize pick alias
  eventId: "EventID",
  logonType: "LogonType",
  processName: "process_name",
  commandLine: "CommandLine",
  parentProcess: "ParentProcessName",
  httpStatus: "status_code",
  httpMethod: "request_method",
  requestUrl: "url",
  userAgent: "user_agent",
  fileName: "filename",
  filePath: "file_path",
  targetUser: "TargetUserName",
  outcome: "outcome",
  mitreTechniqueId: "mitre_technique_id",
};

// Keys never copied from a caller-supplied raw record into the alias record:
// bulky text duplicates that would bloat winlog.event_data / IOC scans.
const _NORM_SKIP_KEYS = new Set(["raw", "rawLine", "originalMessage", "message", "parserUsed", "gateReason"]);

// Prototype-pollution guard. A log record can arrive as parsed JSON (JSON.parse
// materializes an OWN enumerable `__proto__` key), and copying such a key into a
// plain object via bracket assignment (`obj[k] = v`) triggers the `[[Set]]`
// prototype trap — poisoning that object's prototype chain, which the alias-probe
// reads (getNestedValue/pick) then surface as spoofed normalized fields (a fake
// src_ip / user / action injected into the stored event). We never treat these
// names as data keys, so skip them wherever attacker-controlled keys are copied.
const _DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

// Keys already represented by first-class columns/sections — never duplicated
// into labels by the residual harvest.
const _RESIDUAL_SKIP = new Set([
  "src", "srcip", "src_ip", "source_ip", "sourceip", "dst", "dstip", "dst_ip", "destination_ip",
  "user", "username", "user_name", "action", "act", "status", "outcome", "port", "dstport",
  "dst_port", "srcport", "src_port", "proto", "protocol", "host", "hostname", "devname",
  "msg", "message", "date", "time", "timestamp", "level", "severity", "eventtime", "logid",
]);
const _RESIDUAL_MAX = 24;
const _RESIDUAL_KEY_RE = /\b([A-Za-z_][\w.-]{0,63})=("[^"]{1,256}"|[^\s"]{1,256})/g;

export function normalizeParsedLine(
  parsed: ParsedLineLike,
  extraRaw?: Record<string, unknown>,
  rawText?: string,
): NormalizedPayload | undefined {
  if (!_HOT_NORM_ON) return undefined;
  try {
    const flat: Record<string, unknown> = {};
    // Caller-supplied raw record first (e.g. a JSON ingest body) — parser wins on conflict.
    if (extraRaw && typeof extraRaw === "object") {
      const keys = Object.keys(extraRaw);
      if (keys.length <= 200) {
        for (const k of keys) {
          if (!_NORM_SKIP_KEYS.has(k) && !_DANGEROUS_KEYS.has(k) && extraRaw[k] != null) flat[k] = extraRaw[k];
        }
      }
    }
    if (parsed.sourceIp) flat["src_ip"] = parsed.sourceIp;
    if (parsed.destinationIp) flat["dst_ip"] = parsed.destinationIp;
    // A parser's port is the DESTINATION unless the parser says otherwise: the
    // Windows logon parsers read IpPort, the client's port, and it was filed
    // here as dst_port — so `where source.port = …` missed every 4624 and
    // destination.port named a port nothing listened on (F6/G2, 2026-10-14).
    if (parsed.port !== undefined) flat[parsed.portIs === "source" ? "src_port" : "dst_port"] = parsed.port;
    // "syslog" is a transport marker, not a network protocol — keep it out of network.*
    if (parsed.protocol && parsed.protocol !== "syslog") flat["protocol"] = parsed.protocol;
    if (parsed.action) flat["action"] = parsed.action;
    if (parsed.user) flat["user"] = parsed.user;
    if (parsed.hostname) flat["hostname"] = parsed.hostname;
    if (parsed.fields) {
      // 1. Canonical alias map: parser keys whose spelling differs from what
      //    doNormalize's pick() lists expect (eventId→EventID, requestUrl→url, …).
      for (const [k, alias] of Object.entries(_NORM_FIELD_ALIASES)) {
        const v = parsed.fields[k];
        if (v !== undefined && v !== null && v !== "" && flat[alias] === undefined) flat[alias] = v;
      }
      // 2. Pass through the parser's FULL field surface under each key's own name,
      //    so doNormalize's extensive pick lists (process_name/ProcessName/cmdline/
      //    dns.question.name/sc-status/user_agent/awsRegion/rule_name/Hashes/…) can
      //    recognize any field the parser emitted — not just the ~dozen aliased
      //    above. This is what finally lands the parser's whole extracted field set
      //    (previously computed then discarded) into the ECS tree. Guarded exactly
      //    like the extraRaw copy: skip bulky/duplicate keys, prototype-pollution
      //    keys, empties, and cap the fan-out.
      const fkeys = Object.keys(parsed.fields);
      if (fkeys.length <= 200) {
        for (const k of fkeys) {
          const v = parsed.fields[k];
          if (v === undefined || v === null || v === "") continue;
          if (_NORM_SKIP_KEYS.has(k) || _DANGEROUS_KEYS.has(k)) continue;
          if (flat[k] === undefined) flat[k] = v; // never clobber a first-class/aliased value
        }
      }
    }
    if (Object.keys(flat).length === 0 && !rawText) return undefined;
    // `parser` travels as an OPTION, not as a key in `flat`: everything in
    // `flat` is data and reaches winlog.event_data, and which parser read the
    // line is not a field of the event.
    // `houseCategory` travels as an OPTION, not as a key in `flat`, for the
    // same reason `parser` does — and for one more: bare `category` is in the
    // ingest list for `rule.category`, so putting the house category in `flat`
    // would file it as the RULE's category on every one of the 3,255 records.
    const np = doNormalize(flat, {
      skipIocScan: true, parser: parsed.parserUsed, houseCategory: parsed.category,
    }).normalizedPayload;
    // Residual harvest: structured k=v pairs present in the raw line that the
    // parser did NOT lift into first-class fields land in ECS labels — so a
    // shallow vendor parse still surfaces ALL the device's structured data for
    // search/pivot (and the extraction-depth metric can see what remains).
    if (rawText && rawText.length <= 16_384) {
      let labels: Record<string, string> | undefined;
      let n = 0;
      _RESIDUAL_KEY_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while (n < _RESIDUAL_MAX && (m = _RESIDUAL_KEY_RE.exec(rawText)) !== null) {
        const key = m[1].toLowerCase();
        if (_RESIDUAL_SKIP.has(key) || _DANGEROUS_KEYS.has(m[1])) continue;
        let v = m[2];
        if (v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1);
        if (!v) continue;
        (labels ??= {})[m[1]] = v;
        n++;
      }
      if (labels) np.labels = { ...labels, ...(np.labels ?? {}) };
      // Vulnerability scanners (trivy, grype, clair, Nessus, Qualys) write the CVE
      // id as bare TEXT — "acme/api:1.4.2 CRITICAL: CVE-2024-21626 runc" — not as a
      // cve= pair, so the k=v harvest above never sees it and vulnerability.id
      // stayed empty on every scanner line. That made the id unusable as a
      // grouping/distinct-count entity, so a rule counting DISTINCT critical CVEs
      // per image resolved every candidate to "" and could not fire. A CVE id is
      // unambiguous, so lifting it from text is safe; the indexOf gate keeps the
      // regex off the hot path for the ~all logs that mention no CVE.
      if (!np.vulnerability?.id && rawText.length >= 13 && rawText.toUpperCase().includes("CVE-")) {
        const cve = rawText.match(/\bCVE-\d{4}-\d{4,7}\b/i)?.[0];
        if (cve) np.vulnerability = { ...(np.vulnerability ?? {}), id: cve.toUpperCase() };
      }
    }
    // Parser-field label backstop. Custom fields a parser extracted — including
    // AI-generated custom parsers, whose whole point is arbitrary field names —
    // otherwise VANISH unless doNormalize's pick lists happen to know the name:
    // `flat` feeds only the ECS pick lists, and the k=v residual harvest above
    // reads the RAW line, so it misses JSON events entirely (no `key=` pairs)
    // and stores the vendor's raw spelling rather than the parser's field name.
    // Rule conditions, groupBy and uniqueField resolve non-column fields through
    // np.labels (resolveEntryField's last tier, case/separator-folded), so a
    // custom field that never reaches labels can never match a rule or group an
    // offense — the extraction would be write-only. Store each parser field
    // under its OWN name, skipping names the alias map already routes to
    // first-class ECS homes. Ordering keeps this the least-authoritative tier:
    // resolveEntryField consults labels last, and existing labels are never
    // clobbered (`np.labels` spread wins on conflict).
    if (parsed.fields) {
      let labels: Record<string, string> | undefined;
      let n = 0;
      for (const k of Object.keys(parsed.fields)) {
        if (n >= _RESIDUAL_MAX) break;
        if (_NORM_SKIP_KEYS.has(k) || _DANGEROUS_KEYS.has(k)) continue;
        if (_NORM_FIELD_ALIASES[k] !== undefined || _RESIDUAL_SKIP.has(k.toLowerCase())) continue;
// THE VALUE IS ALREADY IN A COLUMN. This tier exists for "custom fields a
        // parser extracted" that the pick lists do not know — a field already
        // filed under its ECS name is not one of those, and copying it here
        // stores the same value twice, once in the column that means it and once
        // in the bag for fields with no column.
        //
        // The test is the VALUE, not the key name, and that distinction is the
        // whole fix. Measured over the corpus, 1,059 label entries use a key
        // some ingest list reads — but only 716 are duplicates. On 186 the
        // column holds a DIFFERENT value, because the ingest pick stops at the
        // first spelling it finds: a record with `action=blocked result=failure`
        // files `blocked` and the label is the only copy of `failure` (151
        // records in that shape alone). On another 157 the column is EMPTY and
        // the label is the only copy at all — `method`, `from`, `to`,
        // `duration`, `mac`, `subject`, each named by a record whose column
        // never got it. Dropping a label by key name would have discarded all
        // 343 of those; dropping it only when the owning column already holds
        // THIS value discards none.
        if (_labelValueAlreadyStored(np, k, parsed.fields[k])) continue;
        const v = parsed.fields[k];
        if (v === undefined || v === null || v === "") continue;
        (labels ??= {})[k] = String(v).slice(0, 256);
        n++;
      }
      if (labels) np.labels = { ...labels, ...(np.labels ?? {}) };
    }
    // The residual harvest above reads `key=value` straight off the raw line
    // and runs BEFORE the parser's own fields are compared with the columns, so
    // a key the parser also lifted (`filePath=` on a CEF record, `url=` on a
    // Juniper one) was stored twice: once in its column, once as a label under
    // the same name. Same test as the label pass, applied to what the harvest
    // left: the name must resolve to the column and the column must hold this
    // value — otherwise the label is the only copy and it stays.
    if (np.labels && parsed.fields) {
      for (const k of Object.keys(np.labels)) {
        if (parsed.fields[k] !== undefined && _labelValueAlreadyStored(np, k, parsed.fields[k])) delete np.labels[k];
      }
      if (Object.keys(np.labels).length === 0) delete np.labels;
    }
    return Object.keys(np).length > 0 ? np : undefined;
  } catch {
    return undefined; // enrichment is best-effort; never fail ingest over it
  }
}

// user.name's ingest keys minus the Windows subject/target pair, which have
// their own precedence (target, then subject) below an explicitly stated user.
const USER_NAME_EXPLICIT_KEYS: readonly string[] = (I["user.name"] ?? []).filter((k) => k !== "SubjectUserName" && k !== "TargetUserName");

function doNormalize(rawIn: Record<string, unknown>, opts?: { skipIocScan?: boolean; parser?: string; houseCategory?: string }): NormalizedLogResult {
  try { return doNormalizeIndexed(rawIn, opts); } finally { _indexedRecord = null; }
}
function doNormalizeIndexed(rawIn: Record<string, unknown>, opts?: { skipIocScan?: boolean; parser?: string; houseCategory?: string }): NormalizedLogResult {
  // The record as the readers see it; `rawIn` is what is stored as raw_payload.
  const raw = hoistWindowsEventData(rawIn);
  _indexRecordKeys(raw);
  // pick() is CASE-SENSITIVE — getNestedValue does a plain `obj[path]` — so every
  // spelling a producer might send has to appear here literally. The source list
  // carried camelCase `sourceIp`; the destination list did not, and neither
  // carried camelCase ports. A JSON producer using the obvious camelCase pair
  // therefore had its source address extracted and its destination address
  // silently left in raw_payload: `destinationIp:` returned nothing while
  // `sourceIp:` worked, which reads as a search bug rather than an ingest one.
  //
  // Build 57's pipeline audit (PIPE-001) found it and repaired the two webhook
  // mappers. The asymmetry is HERE, in the normalizer every ingest path shares —
  // syslog, OTLP, HEC, agent and the two webhook paths — so fixing it at two
  // call sites left the rest of them losing the same field.
  //
  // EVERY KEY LIST BELOW COMES FROM EXNORM (shared/exnorm.ts, each field's
  // `ingest`), in the order it declares — the first present key wins. The model
  // is the one place a spelling is added; tests/exnorm-model.test.ts executes
  // each declared key through this function and proves it lands.
  // An endpoint address is an ADDRESS (audit 110 ING-08): the first spelling
  // that holds a valid one wins, and a spelling holding `not-an-ip`,
  // `999.999.999.999` or a CIDR is passed over rather than string-coerced into
  // the typed column and the document. The record as sent stays in raw_payload.
  const sourceIp = pickEndpointIp(raw, I["source.ip"]);
  const destinationIp = pickEndpointIp(raw, I["destination.ip"]);
  const srcPort = toPort(pick(raw, I["source.port"]));
  const dstPort = toPort(pick(raw, I["destination.port"]));
  const port = dstPort ?? srcPort;
  const protocol = canonicalProtocol(str(pick(raw, I["network.protocol"])));
  // A stated transport (Zeek, FortiGate) outranks one derived from the protocol.
  const transportRaw = str(pick(raw, I["network.transport"]));

  // The verdict vocabulary the parsers already emit (allow / block / fail /
  // detect / quarantine / challenge): deny, denied, DENY, drop, reject and
  // blocked were six stored values for one verdict on a JSON record while the
  // same words on a text line became `block` (2026-10-14). A value the
  // vocabulary does not know passes through as written.
  const actionRaw = canonicalAction(str(pick(raw, I["event.action"])));
  // An explicit outcome, when the source states one. `outcome` also feeds the
  // action above (it always has); this is the same value under the ECS name
  // an analyst searching `outcome = failure` reads.
  // ECS's THREE values, case folded — `Success`, `success` and `SUCCESS` were
  // three grouping keys for one outcome, and the inference below writes the
  // lower-case form. A verdict word (`allowed`, `blocked`) is not an outcome
  // and is refused here; it still reaches `event.action` and the `action`
  // column from this same key, which is where ECS puts it.
  const outcomeRaw = eventOutcome(pick(raw, I["event.outcome"]));
  // THE ACTOR FAMILY. Google Workspace, Okta and Dropbox all name the person in
  // an `actor` object and nowhere else — `actor.email`, `actor.alternateId`,
  // `actor.user.email` — so a record POSTed to the ingest API resolved `user`
  // to "" and every rule grouping or counting by user over those products put
  // the whole tenant in one bucket. Measured on a real Drive sharing record:
  // `file_id` resolved through the raw-payload tier and the person who shared
  // the document did not. Last in the list, so a record carrying both an
  // explicit `user` and an `actor` still prefers the explicit one.
  const userRaw = foldPrincipalDomain(str(pick(raw, I["user.name"])));
  // The user the record STATES under a key that is not the Windows pair: an
  // ECS `user.name` beside a `user.target.name` is the user, not the target.
  // Folded as userRaw is: the domain half of an email principal is
  // case-insensitive (RFC 5321 §2.4), the local part is not.
  const userExplicit = foldPrincipalDomain(str(pick(raw, USER_NAME_EXPLICIT_KEYS)));

  const threatScoreRaw = pick(raw, ["threat_score", "risk_score", "severity_score", "priority"]);
  const threatScore = clampThreatScore(threatScoreRaw);

  // Hot-path callers (normalizeParsedLine) already carry parser-extracted IOCs
  // on the entry's iocs column — the JSON.stringify + multi-regex sweep here
  // would be pure duplicate work for them.
  const iocs = opts?.skipIocScan ? [] : scanIocs(raw);

  const eventIdRaw = toInt(pick(raw, I["winlog.event_id"]));
  const channel = str(pick(raw, I["winlog.channel"]));
  const logonTypeRaw = toInt(pick(raw, I["winlog.logon_type"]));
  const logonTypeName = logonTypeRaw !== undefined ? LOGON_TYPE_NAMES[logonTypeRaw] : undefined;

  // `event.provider` is the catalogued name whose ingest list carries the
  // provider spellings (ProviderName / provider_name / winlog.provider_name).
  // `winlog.provider_name` is defined in ExNorm WITHOUT an ingest list, so
  // EXNORM_INGEST has no entry for it and reading through it came back
  // undefined — a witness that silently never fired.
  const eventProvider = str(pick(raw, I["event.provider"]));
  const inference = eventIdRaw !== undefined
    ? inferFromEventId(eventIdRaw, channel, { parser: opts?.parser, provider: eventProvider })
    : undefined;

  const { name: processName, executable: processExecutable } =
    splitProcessPath(str(pick(raw, I["process.name"])), str(pick(raw, I["process.executable"])));
  const processPid = toInt(pick(raw, I["process.pid"]));
  const processParentPid = toInt(pick(raw, I["process.parent.pid"]));
  const processCommandLineRaw = pick(raw, I["process.command_line"]);
  const processCommandLine = str(processCommandLineRaw);
  const processArgs = Array.isArray(processCommandLineRaw)
    ? (processCommandLineRaw as unknown[]).map((a) => String(a))
    : processCommandLine ? [processCommandLine] : undefined;
  const { name: processParentName, executable: processParentExe } =
    splitProcessPath(str(pick(raw, I["process.parent.name"])), str(pick(raw, I["process.parent.executable"])));
  const processParentCmd = str(pick(raw, I["process.parent.command_line"]));
  const processCwd = str(pick(raw, I["process.working_directory"]));
  const processHashes = resolveHash(raw, "process");
  const processHash = Object.keys(processHashes).length > 0 ? processHashes : undefined;

  const fileParts = resolveFilePath(raw);
  const fileHashes = resolveHash(raw, "file");
  const fileHash = Object.keys(fileHashes).length > 0 ? fileHashes : undefined;
  const fileSize = num(pick(raw, I["file.size"]));

  const regKey = str(pick(raw, I["registry.key"]));
  const regValue = strList(pick(raw, I["registry.data.strings"]));
  const regValueName = str(pick(raw, I["registry.value"]));

  const bareQuery = resolveBareQuery(raw);
  // SHAPED, as the harvest shapes it (server/ingestValueGuards.ts): lower-cased,
  // root dot removed, and dotted — `query_name=jdoe` is the synthetic
  // template's USER, and `Suspicious-Domain.Example.com.` was three grouping
  // keys for one question across the two read paths. `bareQuery.dns` is already
  // shape-checked by resolveBareQuery.
  const dnsQueryName = dnsQuestionName(pick(raw, I["dns.question.name"])) ?? bareQuery.dns;
  // A DNS QUERY TYPE HAS A CLOSED VOCABULARY, and this column's ingest list
  // reads the bare spelling `record_type` — which on a Keeper Security record
  // is `record_type=login_credential`, a vault entry kind. The RR types are a
  // registry, not free text, so a value outside it is not a query type however
  // it arrived. (Latent today: no parser emits `record_type` into `fields`, so
  // the column is empty rather than wrong — stated here because the guard is
  // what keeps it that way, not because the defect reproduced.) The registry
  // itself is server/dnsRegistries.ts, shared with the raw harvest's copy of this
  // same guard — it was written twice and the two could drift.
  //
  // EVERY SPELLING IS CONSIDERED, not just the first one present. One record
  // carries the query type twice — Zeek writes `qtype: 28` beside
  // `qtype_name: "AAAA"` — and `pick` stops at the first non-empty value, so a
  // NUMERIC code point under a spelling earlier in the list refuses the whole
  // read and the field comes back empty on a record that named its type in
  // full (`{query_type: 28, rrtype: "AAAA"}` → nothing). Putting `qtype_name`
  // first in the list fixes Zeek's own shape and nothing else; taking the first
  // candidate the registry RECOGNISES does not depend on the order at all.
  const dnsQueryType = firstDnsRrType((I["dns.question.type"] ?? []).map((k) => getNestedValue(raw, k)));
  // AND THE SAME CLOSED VOCABULARY, which this read site did not apply at all.
  // The raw harvest checked the rcode registry and refused everything else;
  // here a bare `str(pick(...))` stored whatever arrived under `rcode`, so an
  // Azure AD sign-in error (`50126`, `AccessDenied`, `0x534`) and Zeek's
  // numeric `3` all became DNS response codes — the field whose own
  // description is "NOERROR, NXDOMAIN, SERVFAIL". `NXDOMAIN` and `3` were two
  // grouping keys for one answer.
  const dnsRcode = firstDnsRcode((I["dns.response_code"] ?? []).map((k) => getNestedValue(raw, k)));
  const dnsAnswersRaw = pick(raw, ["dns.answers", "answer", "rdata"]);
  const dnsAnswers = Array.isArray(dnsAnswersRaw)
    ? (dnsAnswersRaw as unknown[]).map((a) => {
        if (typeof a === "object" && a !== null) return a as { name?: string; type?: string; data?: string; ttl?: number };
        return { data: String(a) };
      })
    : dnsAnswersRaw ? [{ data: str(dnsAnswersRaw) }] : undefined;

  // The IANA method registry, upper-cased: `GET`/`get`/`Get` were three keys,
  // and the bare `method` key this list reads carries `tools/call` on an MCP
  // record and `google.cloud.…InsertJob` on a GCP one.
  const httpMethod = httpRequestMethod(pick(raw, I["http.request.method"]));
  // An HTTP response status is a three-digit code in 100..599, and the ingest
  // list that fills this integer column includes the bare spelling `statusCode`.
  // On a Windows 4776 credential-validation record that key is an NTSTATUS:
  // `Status: "0xC000006A"` (STATUS_WRONG_PASSWORD) went through toInt's hex
  // parse and stored 3221225578 as the HTTP response status of an event that
  // made no HTTP request — in a column the field catalogue scopes to `["web"]`.
  // An Istio record sent `response_code: 1`, which is not a status either.
  //
  // Nothing is lost by refusing them: the NTSTATUS stays verbatim in
  // `labels.statusCode`, and the record's verdict is already in
  // `event.outcome: failure`. Refusing here rather than trimming the ingest
  // list keeps every web parser's spelling working — `statusCode` is what four
  // of them send — and catches the next source that reuses the name.
  const httpStatusRaw = toInt(pick(raw, I["http.response.status_code"]));
  const httpStatusCode =
    httpStatusRaw !== undefined && httpStatusRaw >= 100 && httpStatusRaw <= 599 ? httpStatusRaw : undefined;
  const httpUserAgent = str(pick(raw, I["user_agent.original"]));
  const httpReferrer = str(pick(raw, I["http.request.referrer"]));
  const urlParsed = resolveUrl(raw);

  // `awsRegion` is a REGION, not a provider — leaving it in the provider
  // candidate list meant a CloudTrail event (whose only cloud signal is
  // `awsRegion: "us-east-1"`) set cloud.provider = "us-east-1", so every filter/
  // dashboard keyed on `cloud.provider = 'aws'` missed it and the provider facet
  // showed region strings. Resolve provider from real provider keys, and infer
  // "aws" when only an AWS region is present.
  const cloudRegion = str(pick(raw, I["cloud.region"]));
  const cloudProvider = str(pick(raw, I["cloud.provider"])) ?? (raw.awsRegion != null ? "aws" : undefined);
  const cloudAccountId = str(pick(raw, I["cloud.account.id"]));
  const cloudInstanceId = str(pick(raw, I["cloud.instance.id"]));
  // A cloud service name is a DOTTED API identifier — s3.amazonaws.com,
  // compute.googleapis.com, aiplatform.googleapis.com — and the ingest list for
  // this column includes the bare spelling `serviceName`, which on a Windows
  // 7045 record is a WINDOWS SERVICE: `ServiceName: "PSEXESVC"` was stored as
  // the cloud service of a service-installation event on a domain controller.
  // That is the PsExec lateral-movement signal, so it was not only in the wrong
  // column but in a column that made it invisible to the cloud facets it landed
  // in and absent from everything that reads a service name. Requiring the
  // dotted form admits every real value in the corpus and refuses the bare word.
  const cloudServiceNameRaw = str(pick(raw, I["cloud.service.name"]));
  const cloudServiceName =
    cloudServiceNameRaw && /^[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+){1,5}$/.test(cloudServiceNameRaw)
      ? cloudServiceNameRaw : undefined;
  // Shaped, as the harvest shapes it: `project_id={` is a JSON opener and
  // `project_id=42` is not an identifier.
  const cloudProjectId = guardCloudProjectId(pick(raw, I["cloud.project.id"]));
  const cloudResourceId = str(pick(raw, ["resource_id", "cloud.resource.id"]));
  const cloudResourceType = str(pick(raw, ["resourceType", "cloud.resource.type"]));

  const ruleId = str(pick(raw, I["rule.id"]));
  const ruleName = str(pick(raw, I["rule.name"]));
  const ruleCategory = str(pick(raw, I["rule.category"]));
  const mitreTechnique = str(pick(raw, I["threat.technique.id"]));
  const mitreTactic = str(pick(raw, I["threat.tactic.id"]));

  const providerName = eventProvider;
  const computerName = str(pick(raw, ["ComputerName", "computer_name", "winlog.computer_name", "hostname", "host"]));
  const recordId = toInt(pick(raw, I["winlog.record_id"]));
  const activityId = str(pick(raw, I["winlog.activity_id"]));

  const targetUserName = str(pick(raw, I["user.target.name"]));
  // The TARGET's domain folds with the subject's: both are AD/NetBIOS domains
  // and case does not distinguish either. Folding one and not the other left
  // `CORP` and `corp` as one domain on the subject side and two on the target
  // side — an inconsistency in this very change, which the identity gate caught.
  const targetUserDomain = foldHostname(str(pick(raw, I["user.target.domain"])));
  const subjectUserName = str(pick(raw, ["SubjectUserName"]));
  const subjectUserDomain = str(pick(raw, ["SubjectDomainName"]));
  // KEY-AWARE (see firstUserId): the NULL SID `S-1-0-0` is Windows saying there
  // was no subject, and storing it manufactures one user that groups every
  // failed logon on the estate; `user_sid=jdoe@corp.example` is a mis-mapped
  // field. A non-SID under the canonical `user.id` still lands — ECS `user.id`
  // is a generic identifier.
  const subjectUserSid = firstUserId((I["user.id"] ?? []).map((k) => [k, getNestedValue(raw, k)] as const));
  const targetUserSid = str(pick(raw, ["TargetUserSid"]));
  const userDomain = foldHostname(str(pick(raw, I["user.domain"])));

  const srcMac = str(pick(raw, I["source.mac"]));
  const dstMac = str(pick(raw, I["destination.mac"]));
  // The PEER hostnames get the same fold as the asset's, and for the same
  // reason: DNS does not distinguish case, so `WIN10-ENG-05` reaching
  // `source.domain` from one sensor and `win10-eng-05` from another is one
  // machine filed as two. Two corpus values carry upper case today and nothing
  // is split yet — folding here closes the class rather than a known loss,
  // which is the same trade `_USER_PLACEHOLDER` records for its own list.
  const srcHostname = foldHostname(str(pick(raw, I["source.domain"])));
  const dstHostname = foldHostname(str(pick(raw, I["destination.domain"])));
  const srcBytes = num(pick(raw, I["source.bytes"]));
  const dstBytes = num(pick(raw, I["destination.bytes"]));
  const networkBytes = num(pick(raw, I["network.bytes"]));
  const networkPackets = num(pick(raw, I["network.packets"]));
  // Canonicalised, not stored verbatim: `dir` is usually a DIRECTORY, and
  // `Incoming` and `inbound` were two grouping keys for one direction.
  const networkDirection = canonicalDirection(pick(raw, I["network.direction"]));
  const communityId = str(pick(raw, I["network.community_id"]));
  const vlanId = str(pick(raw, I["network.vlan.id"]));
  const networkInterface = str(pick(raw, I["network.interface.name"]));

  const containerId = str(pick(raw, I["container.id"]));
  const containerName = str(pick(raw, I["container.name"]));
  const containerImage = str(pick(raw, I["container.image.name"]));
  const containerRuntime = str(pick(raw, I["container.runtime"]));

  const hostName = str(pick(raw, I["host.name"]));
  const hostId = str(pick(raw, I["host.id"]));
  // ECS host.ip is a list; a producer that sends two addresses keeps two.
  const hostIp = strList(pick(raw, I["host.ip"]));
  const hostOs = str(pick(raw, I["host.os.name"]));

  const vulnId = str(pick(raw, I["vulnerability.id"]));
  const vulnSeverity = str(pick(raw, I["vulnerability.severity"]));
  // A CVSS base score is on the 0.0–10.0 scale; `base_score=50126` is an error
  // code and `CVSS=3.1/AV:N/…` is a vector string, both refused by the harvest.
  const vulnScore = cvssBaseScore(pick(raw, I["vulnerability.score.base"]));

  const eventSeverity = num(pick(raw, I["event.severity"]));
  const eventCreated = str(pick(raw, ["timestamp", "event.created", "@timestamp", "time", "EventTime"]));
  const eventRiskScore = num(pick(raw, ["risk_score", "event.risk_score"]));
  const eventDuration = num(pick(raw, I["event.duration"]));
  const eventId = str(eventIdRaw);
  const eventCode = str(pick(raw, I["event.code"]));

  // AN ADDRESS LIST IS A LIST. `email.from.address` and `email.to.address` are
  // ECS arrays because a message has more than one recipient, and "count
  // distinct recipients of this subject" is the question the array answers —
  // but `strList` wraps a string in a one-element array rather than splitting
  // it, so a `To:` naming three people arrived as one value that matched none
  // of them. RFC 5322 separates an address list with commas, and semicolons
  // are what several gateways write, so both are read.
  //
  // AND AN ADDRESS IS NOT ITS QUOTES. proofpoint-tap-syslog extracts
  // `sender="billing@invoice-secure.example"` keeping the quote characters, so
  // the column held `"billing@invoice-secure.example"` on two records while
  // every other product spells the same sender without them — one sender, two
  // grouping keys, which is the split this repo has fixed in five other
  // columns. Trimmed here rather than in that parser because the next one to
  // keep its delimiters would otherwise do the same, and because it is the
  // same chokepoint the splitting needs.
  const addressList = (v: unknown): string[] | undefined => {
    const raw0 = strList(v);
    if (!raw0) return undefined;
    const out: string[] = [];
    for (const one of raw0) {
      for (const part of String(one).split(/[,;]/)) {
        const t = part.trim().replace(/^["'<]+|[">']+$/g, "").trim();
        if (t && !out.includes(t)) out.push(t);
      }
    }
    return out.length > 0 ? out : undefined;
  };
  const emailFrom = addressList(pick(raw, I["email.from.address"]));
  const emailTo = addressList(pick(raw, I["email.to.address"]));
  const emailSubject = str(pick(raw, I["email.subject"]));
  const emailMsgId = str(pick(raw, I["email.message_id"]));

  const dbName = str(pick(raw, I["database.name"]));
  const dbStatement = str(pick(raw, I["database.query"])) ?? bareQuery.statement;
  const dbType = str(pick(raw, I["database.system"]));

  const serviceName = str(pick(raw, I["service.name"]));
  const syslogFacility = syslogFacilityName(pick(raw, I["log.syslog.facility.name"]));
  const syslogSeverity = str(pick(raw, I["log.syslog.severity.name"]));
  const syslogPriority = toInt(pick(raw, I["log.syslog.priority"]));

  const eventData: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v !== null && v !== undefined && typeof v !== "object" && !_DANGEROUS_KEYS.has(k)) {
      eventData[k] = String(v);
    }
  }

  const np: NormalizedPayload = {};

  const eventSection: NormalizedPayload["event"] = {};
  if (eventId) eventSection.id = eventId;
  // …and when the source states no code under its own name, the Windows/Sysmon
  // EVENT ID is one. ECS's definition of event.code is "Identification code for
  // this event … to identify messages unambiguously, regardless of message
  // language or wording adjustments over time. An example of this is the
  // Windows Event ID", and its documented example value is `4648`. This column
  // was empty on all 1,277 non-synthetic corpus records while 109 of them state
  // an identification code, because the Windows id resolves to `event.id` —
  // which the ExNorm model does not declare at all, and which ECS defines as a
  // UNIQUE per-event id, not a class code. A rule asking the documented
  // question, `event.code = "4625"`, matched nothing; `eventId = "4625"` found
  // the five records.
  //
  // event.id KEEPS the value as well. Moving it would be the correct ECS
  // reading and a breaking one: `eventId`, `EventID` and `event.id` resolve on
  // 68 records today and are what the shipped rules and the field picker have
  // been using. Re-pointing them needs the false-positive bench, which needs a
  // live database this container does not have. This fills the column ECS says
  // the question belongs in and leaves the existing answer working.
  if (eventCode || eventId) eventSection.code = eventCode ?? eventId;
  if (inference?.action ?? actionRaw) eventSection.action = inference?.action ?? actionRaw;
  if (inference?.outcome ?? outcomeRaw) eventSection.outcome = inference?.outcome ?? outcomeRaw;
  // The Windows/Sysmon event-id table was the ONLY thing that ever wrote this
  // column — 66 of 3,255 corpus records — while every record carries a house
  // `category` that reached it on none. See ecsCategoriesForHouseCategory for
  // the table, for why the house NAME is mapped rather than the record's
  // populated sections (1,048 of the 1,164 `security` records are one synthetic
  // fixture's boilerplate, so inferring from field presence would categorise
  // the template), and for what the table refuses.
  //
  // The inference WINS where it has an answer: it reads a specific event id and
  // knows that 4624 is authentication and Sysmon 1 is a process start, which is
  // strictly more than "this came from a product the house files under
  // endpoint". The house category only fills an empty column.
  // …and the inference only outranks it where the inference RECOGNISED the id.
  // Its `default` branch is not a recognition (see EventInference.fallback): the
  // table is keyed on Windows codes, so a record carrying a vendor's own event
  // number falls through it and was filed `["host"]` — a generic host event —
  // over a house category that named the right thing.
  const inferredCategory = inference?.category && !inference.fallback ? inference.category : undefined;
  const houseEcsCategory = inferredCategory ? undefined : ecsCategoriesForHouseCategory(opts?.houseCategory);
  if (inferredCategory) eventSection.category = inferredCategory;
  else if (houseEcsCategory) eventSection.category = [...houseEcsCategory];
  else if (inference?.category) eventSection.category = inference.category;
  if (inference?.type) eventSection.type = inference.type;
  // …and where the event-id table did not recognise the event, the verdict the
  // record already stated. See ecsEventTypes: the column was filled on 65 of
  // 1,277 corpus records by that table alone, while `denied` — a value the
  // field picker offers — was stored on one. Reads the CANONICALISED action
  // (eventSection.action above), so the vendor's spelling has already been
  // folded, and the category list this same block just resolved.
  else {
    const ecsTypes = ecsEventTypes(
      eventSection.action,
      eventSection.category,
      !!sourceIp && !!destinationIp,
    );
    if (ecsTypes) eventSection.type = ecsTypes;
  }
  if (eventSeverity !== undefined) eventSection.severity = eventSeverity;
  if (inference?.dataset) eventSection.dataset = inference.dataset;
  if (inference?.module) eventSection.module = inference.module;
  if (providerName) eventSection.provider = providerName;
  if (eventCreated) eventSection.created = eventCreated;
  if (eventDuration !== undefined) eventSection.duration = eventDuration;
  if (eventRiskScore !== undefined) eventSection.risk_score = eventRiskScore;
  if (Object.keys(eventSection).length > 0) np.event = eventSection;

  const userSection: NormalizedPayload["user"] = {};
  // ONE USER, ON BOTH PATHS. user.name is the account the event is about: the
  // target account on a Windows record (the logon, the account created), else
  // the subject, else the record's user key — the same choice the typed `user`
  // column makes below. The document used to prefer the SUBJECT, so `user`
  // and `user.name` held different people on one 4624 row and a 4625's "-"
  // became a user (XN7-03, D4, F5, 2026-10-14). The acting account, when it
  // is not the user, is user.effective.name; DOMAIN\user is split so the
  // domain is user.domain, as it is for every other Windows spelling.
  const userIdentity = splitDomainUser(userExplicit ?? targetUserName ?? subjectUserName ?? userRaw);
  const userFromTarget = !userExplicit && !!targetUserName;
  // The domain split off a DOMAIN\user spelling folds like every other
  // AD/NetBIOS domain here (foldHostname): case does not distinguish it.
  const userDomainResolved = (userFromTarget ? targetUserDomain : undefined) ?? foldHostname(userIdentity.domain) ?? userDomain;
  if (userIdentity.name) userSection.name = userIdentity.name;
  if (userDomainResolved) userSection.domain = userDomainResolved;
  if (subjectUserSid) userSection.id = subjectUserSid;
  if (targetUserName || targetUserDomain || targetUserSid) {
    userSection.target = {
      name: targetUserName,
      domain: targetUserDomain,
      id: targetUserSid,
    };
  }
  if (subjectUserName && subjectUserName !== userIdentity.name && (targetUserName || userRaw)) {
    userSection.effective = {
      name: subjectUserName,
      domain: foldHostname(subjectUserDomain),
    };
  }
  if (Object.keys(userSection).length > 0) np.user = userSection;

  if (sourceIp || srcPort || srcMac || srcHostname || srcBytes) {
    np.source = {
      ip: sourceIp,
      port: srcPort,
      mac: srcMac,
      hostname: srcHostname,
      // The catalogued (ECS) name for the same value; `hostname` stays for
      // everything that already reads it.
      domain: srcHostname,
      bytes: srcBytes,
    };
  }

  if (destinationIp || dstPort || dstMac || dstHostname || dstBytes) {
    np.destination = {
      ip: destinationIp,
      port: dstPort,
      mac: dstMac,
      hostname: dstHostname,
      domain: dstHostname,
      bytes: dstBytes,
    };
  }

  if (protocol || transportRaw || networkDirection || networkBytes || networkPackets || communityId || vlanId || networkInterface) {
    np.network = {
      protocol,
      // NOT `protocol` — see networkTransport. The two were the same value, so
      // this column held `http`, `kerberos` and `modbus` as transports.
      transport: networkTransport(transportRaw) ?? networkTransport(protocol),
      direction: networkDirection,
      bytes: networkBytes,
      packets: networkPackets,
      community_id: communityId,
      vlan: vlanId ? { id: vlanId } : undefined,
      interface: networkInterface ? { name: networkInterface } : undefined,
    };
  }

  if (processName || processPid || processCommandLine || processHash
      || processParentName || processParentExe || processParentPid || processParentCmd || processCwd) {
    np.process = {
      name: processName,
      pid: processPid,
      ppid: processParentPid,
      executable: processExecutable,
      command_line: processCommandLine,
      args: processArgs,
      args_count: processArgs?.length,
      working_directory: processCwd,
      hash: processHash,
      parent: (processParentName || processParentExe || processParentPid || processParentCmd)
        ? { name: processParentName, executable: processParentExe, pid: processParentPid, command_line: processParentCmd }
        : undefined,
    };
  }

  if (fileParts.path || fileHash || fileSize !== undefined) {
    np.file = {
      ...fileParts,
      size: fileSize,
      hash: fileHash,
    };
  }

  if (regKey || regValue || regValueName) {
    const hive = regKey ? regKey.split("\\")[0] : undefined;
    np.registry = {
      key: regKey,
      path: regKey,
      hive,
      value: regValueName,
      data: regValue ? { strings: regValue } : undefined,
    };
  }

  if (dnsQueryName || dnsAnswers || dnsQueryType || dnsRcode) {
    np.dns = {
      question: (dnsQueryName || dnsQueryType) ? { name: dnsQueryName, type: dnsQueryType } : undefined,
      answers: dnsAnswers as NonNullable<NormalizedPayload["dns"]>["answers"],
      response_code: dnsRcode,
    };
  }

  if (httpMethod || httpStatusCode || httpUserAgent || httpReferrer) {
    np.http = {
      request: (httpMethod || httpReferrer) ? { method: httpMethod, referrer: httpReferrer } : undefined,
      response: httpStatusCode ? { status_code: httpStatusCode } : undefined,
    };
  }

  if (urlParsed && Object.keys(urlParsed).length > 0) {
    np.url = urlParsed;
  }

  if (httpUserAgent) {
    np.user_agent = { original: httpUserAgent };
  }

  if (ruleId || ruleName || ruleCategory) {
    np.rule = { id: ruleId, name: ruleName, category: ruleCategory };
  }

  // The ATT&CK mapping a source states on the record itself (an EDR's
  // technique id, a Sigma-tagged alert). Absent otherwise — nothing is inferred.
  if (mitreTechnique || mitreTactic) {
    np.threat = {
      framework: "MITRE ATT&CK",
      technique: mitreTechnique ? { id: mitreTechnique } : undefined,
      tactic: mitreTactic ? { id: mitreTactic } : undefined,
    };
  }

  // Requires a REAL Windows signal (event id / channel / logon type) — a bare
  // hostname must not fabricate a winlog{} section (every syslog line carries a
  // hostname; it lands in host.name instead). computer_name still rides along
  // when a genuine Windows event triggers the section.
  if (eventIdRaw !== undefined || channel || logonTypeRaw !== undefined) {
    np.winlog = {
      event_id: eventIdRaw,
      channel,
      computer_name: computerName,
      record_id: recordId,
      logon_type: logonTypeRaw,
      logon_type_name: logonTypeName,
      provider_name: providerName,
      activity_id: activityId,
      event_data: Object.keys(eventData).length > 0 ? eventData : undefined,
    };
  }

  if (cloudProvider || cloudRegion || cloudAccountId || cloudResourceId || cloudInstanceId || cloudServiceName || cloudProjectId) {
    np.cloud = {
      provider: cloudProvider,
      region: cloudRegion,
      account: cloudAccountId ? { id: cloudAccountId } : undefined,
      instance: cloudInstanceId ? { id: cloudInstanceId } : undefined,
      service: cloudServiceName ? { name: cloudServiceName } : undefined,
      project: cloudProjectId ? { id: cloudProjectId } : undefined,
      resource: (cloudResourceId || cloudResourceType)
        ? { id: cloudResourceId, type: cloudResourceType }
        : undefined,
    };
  }

  if (containerId || containerName || containerImage || containerRuntime) {
    np.container = {
      id: containerId,
      name: containerName,
      image: containerImage ? { name: containerImage } : undefined,
      runtime: containerRuntime,
    };
  }

  if (hostName || hostOs || hostId || hostIp) {
    np.host = {
      name: foldHostname(hostName),
      hostname: foldHostname(hostName),
      id: hostId,
      ip: hostIp,
      os: hostOs ? { name: hostOs } : undefined,
    };
  }

  if (vulnId || vulnSeverity || vulnScore !== undefined) {
    np.vulnerability = {
      id: vulnId,
      severity: vulnSeverity,
      score: vulnScore !== undefined ? { base: vulnScore } : undefined,
    };
  }

  if (emailFrom || emailTo || emailSubject || emailMsgId) {
    np.email = {
      from: emailFrom ? { address: emailFrom } : undefined,
      to: emailTo ? { address: emailTo } : undefined,
      subject: emailSubject,
      message_id: emailMsgId,
    };
  }

  if (dbName || dbStatement || dbType) {
    np.database = {
      name: dbName,
      statement: dbStatement,
      query: dbStatement,
      type: dbType,
      system: dbType,
    };
  }

  if (syslogFacility || syslogSeverity || syslogPriority !== undefined) {
    np.log = {
      syslog: {
        facility: syslogFacility ? { name: syslogFacility } : undefined,
        severity: syslogSeverity ? { name: syslogSeverity } : undefined,
        priority: syslogPriority,
      },
    };
  }

  if (serviceName) np.service = { name: serviceName };

  // Whatever the readers above did not fill, by canonical ECS name (XNF-004).
  applyCanonicalPassthrough(raw, np as unknown as Record<string, unknown>);

  const resolvedAction = inference?.action ?? actionRaw;
  const resolvedUser = userIdentity.name;

  return {
    sourceIp,
    destinationIp,
    port,
    protocol,
    action: resolvedAction,
    user: resolvedUser,
    threatScore,
    iocs: iocs.length > 0 ? iocs : undefined,
    rawPayload: rawIn,
    normalizedPayload: np,
  };
}
