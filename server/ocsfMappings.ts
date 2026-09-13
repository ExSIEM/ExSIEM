/**
 * OCSF 1.1 class mappings — the real mapping layer behind server/ocsf.ts.
 *
 * WHY THIS MODULE EXISTS
 * ----------------------
 * The original exporter mapped an ExSIEM `category` string to a class_uid and
 * emitted `activity_id: 0` for everything. Two consequences, both of which only
 * show up AFTER the data has left the building:
 *
 *   1. Anything whose category was not one of ~15 known strings landed on 2004
 *      Detection Finding. A CloudTrail record, an nginx access line and a Sysmon
 *      file-create all arrived in AWS Security Lake / Snowflake / Panther as
 *      "generic finding", so every downstream query that keys on class_uid (which
 *      is how the whole security-data-lake architecture is partitioned) missed
 *      them. The semantics were stripped at the door.
 *   2. `activity_id: 0` on every event makes `type_uid` a constant per class, and
 *      type_uid is the field Security Lake partitions and Panther rules match on.
 *      A conformant-LOOKING event that says "Authentication: Unknown" for a failed
 *      4625 is worse than no export, because a detection written against
 *      type_uid 300201 silently never fires.
 *
 * So this module does the work the shim skipped: per-class mappings that source
 * from BOTH the flat security_logs columns AND the ECS `normalizedPayload` tree
 * that server/logNormalizer.ts now builds on every ingest path.
 *
 * DESIGN RULES
 * ------------
 *   - PURE. No DB, no I/O, no clock reads outside of what the caller passes in.
 *     Every function here is a total function of its arguments so the mapping can
 *     be unit-tested exhaustively — the mapping IS the product here, not the
 *     plumbing around it.
 *   - NEVER FABRICATE. If we do not know a value we omit the field and let
 *     `validateOcsfEvent` report it as missing. A fabricated `time: Date.now()`
 *     or a guessed `logon_type_id` is indistinguishable from real data once it is
 *     in someone else's lake, and that is a worse failure than an incomplete
 *     record that says so.
 *   - LOSSLESS. Everything OCSF has no home for goes to `unmapped` so
 *     toOcsfEvent → fromOcsfEvent round-trips without dropping ExSIEM semantics,
 *     and an event that was IMPORTED from OCSF re-exports with its original
 *     class and its original `unmapped` payload intact.
 *   - EPOCH MILLIS. OCSF timestamps are milliseconds. Emitting seconds is the
 *     classic silent bug (everything lands in January 1970 and nobody notices
 *     until a retention job deletes it), so `toEpochMs` up-converts anything that
 *     is obviously seconds/micros/nanos and `validateOcsfEvent` fails an event
 *     whose `time` is too small to be millis.
 *
 * A NOTE ON 2002 vs 2001 (deliberate deviation from the brief)
 * -----------------------------------------------------------
 * Vulnerability Finding is class_uid **2002** in OCSF 1.1. 2001 is Security
 * Finding, which OCSF 1.1 DEPRECATED. Emitting 2001 would put every vulnerability
 * export into a deprecated table that Security Lake's 1.1 schema no longer
 * defines — precisely the "conformant-looking but rejected" failure this module
 * exists to prevent. We emit 2002 and still ACCEPT 2001 on import (with a
 * validator warning) so events from older producers are not dropped.
 *
 * #StumpIndustriesLLC;)
 */

import { BRAND_PRODUCT, BRAND_VENDOR } from "@shared/brand";
import type { NormalizedPayload } from "./logNormalizer";
import { foldLogCategory } from "@shared/logCategory";

// ─────────────────────────────────────────────────────────────────────────────
// Schema constants
// ─────────────────────────────────────────────────────────────────────────────

export const OCSF_SCHEMA_VERSION = "1.1.0";

/** OCSF category_uid → caption. class_uid / 1000 is the category by construction. */
export const OCSF_CATEGORY_NAMES: Record<number, string> = {
  1: "System Activity",
  2: "Findings",
  3: "Identity & Access Management",
  4: "Network Activity",
  5: "Discovery",
  6: "Application Activity",
  7: "Remediation",
};

export interface OcsfClassDef {
  classUid: number;
  className: string;
  categoryUid: number;
  categoryName: string;
  /** OCSF 1.1 deprecated the class; we accept it on import but never emit it. */
  deprecated?: string;
}

function classDef(classUid: number, className: string, deprecated?: string): OcsfClassDef {
  const categoryUid = Math.floor(classUid / 1000);
  return { classUid, className, categoryUid, categoryName: OCSF_CATEGORY_NAMES[categoryUid] ?? "Unknown", deprecated };
}

/** Every class this module can emit or recognise, keyed by class_uid. */
export const OCSF_CLASSES: Record<number, OcsfClassDef> = {
  1001: classDef(1001, "File System Activity"),
  1002: classDef(1002, "Kernel Activity"),
  1007: classDef(1007, "Process Activity"),
  2001: classDef(2001, "Security Finding", "deprecated in OCSF 1.1 — use 2002 Vulnerability Finding or 2004 Detection Finding"),
  2002: classDef(2002, "Vulnerability Finding"),
  2003: classDef(2003, "Compliance Finding"),
  2004: classDef(2004, "Detection Finding"),
  2005: classDef(2005, "Incident Finding"),
  3001: classDef(3001, "Account Change"),
  3002: classDef(3002, "Authentication"),
  4001: classDef(4001, "Network Activity"),
  4002: classDef(4002, "HTTP Activity"),
  4003: classDef(4003, "DNS Activity"),
  6003: classDef(6003, "API Activity"),
};

export const CLASS_FILE_ACTIVITY = 1001;
export const CLASS_KERNEL_ACTIVITY = 1002;
export const CLASS_PROCESS_ACTIVITY = 1007;
export const CLASS_VULNERABILITY_FINDING = 2002;
export const CLASS_DETECTION_FINDING = 2004;
export const CLASS_ACCOUNT_CHANGE = 3001;
export const CLASS_AUTHENTICATION = 3002;
export const CLASS_NETWORK_ACTIVITY = 4001;
export const CLASS_HTTP_ACTIVITY = 4002;
export const CLASS_DNS_ACTIVITY = 4003;
export const CLASS_API_ACTIVITY = 6003;

/**
 * activity_id enums, per class, straight from the OCSF 1.1 class definitions.
 * `activity_name` is the caption and `type_uid = class_uid * 100 + activity_id`,
 * so getting this table wrong silently corrupts the one field consumers route on.
 */
export const OCSF_ACTIVITIES: Record<number, Record<number, string>> = {
  1001: { 0: "Unknown", 1: "Create", 2: "Read", 3: "Update", 4: "Delete", 5: "Rename", 6: "Set Attributes", 7: "Set Security", 8: "Get Attributes", 9: "Get Security", 10: "Encrypt", 11: "Decrypt", 12: "Mount", 13: "Unmount", 14: "Open", 99: "Other" },
  1002: { 0: "Unknown", 1: "Create", 2: "Read", 3: "Delete", 4: "Invoke", 99: "Other" },
  1007: { 0: "Unknown", 1: "Launch", 2: "Terminate", 3: "Open", 4: "Inject", 5: "Set User ID", 99: "Other" },
  2001: { 0: "Unknown", 1: "Create", 2: "Update", 3: "Close", 99: "Other" },
  2002: { 0: "Unknown", 1: "Create", 2: "Update", 3: "Close", 99: "Other" },
  2003: { 0: "Unknown", 1: "Create", 2: "Update", 3: "Close", 99: "Other" },
  2004: { 0: "Unknown", 1: "Create", 2: "Update", 3: "Close", 99: "Other" },
  2005: { 0: "Unknown", 1: "Create", 2: "Update", 3: "Close", 99: "Other" },
  3001: { 0: "Unknown", 1: "Create", 2: "Enable", 3: "Password Change", 4: "Password Reset", 5: "Disable", 6: "Delete", 7: "Attach Policy", 8: "Detach Policy", 9: "Lock", 10: "MFA Factor Enable", 11: "MFA Factor Disable", 12: "Unlock", 99: "Other" },
  3002: { 0: "Unknown", 1: "Logon", 2: "Logoff", 3: "Authentication Ticket", 4: "Service Ticket Request", 5: "Service Ticket Renew", 6: "Preauth", 99: "Other" },
  4001: { 0: "Unknown", 1: "Open", 2: "Close", 3: "Reset", 4: "Fail", 5: "Refuse", 6: "Traffic", 99: "Other" },
  4002: { 0: "Unknown", 1: "Connect", 2: "Delete", 3: "Get", 4: "Head", 5: "Options", 6: "Post", 7: "Put", 8: "Trace", 9: "Patch", 99: "Other" },
  4003: { 0: "Unknown", 1: "Query", 2: "Response", 6: "Traffic", 99: "Other" },
  6003: { 0: "Unknown", 1: "Create", 2: "Read", 3: "Update", 4: "Delete", 99: "Other" },
};

/** OCSF profiles. Declared in metadata.profiles whenever we emit their attributes. */
const PROFILE_SECURITY_CONTROL = "security_control";
const PROFILE_HOST = "host";
const PROFILE_CLOUD = "cloud";

// severity_id: 0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal.
const SEVERITY_NAMES: Record<number, string> = {
  0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical", 6: "Fatal",
};

/**
 * Build a lookup table with a NULL PROTOTYPE.
 *
 * Every table below is indexed by a string that came out of a log record — a
 * `level`, a `category`, an HTTP method, a protocol name, a DNS rcode. On an
 * ordinary object literal those lookups also resolve the Object PROTOTYPE chain,
 * so a record carrying `level: "constructor"` or an HTTP request line of
 * `constructor / HTTP/1.1` does not miss the table: it returns a FUNCTION.
 *
 * That is not a theoretical nit. Measured against the previous version of this
 * file:
 *   - `level: "constructor"` produced `severity_id: [Function: Object]`, which
 *     JSON.stringify drops entirely — the exported event silently lost a REQUIRED
 *     OCSF attribute.
 *   - an HTTP method of `constructor` produced
 *     `type_uid: "400200function Object() { [native code] }"` — attacker-chosen
 *     text injected into the single field Security Lake partitions and Panther
 *     rules match on.
 *   - a DNS `response_code` of `constructor` resolved truthy and stamped the
 *     event `status_id: 2 (Failure)` for a lookup that never failed.
 *
 * A null-prototype table has no inherited keys, so an unknown key is simply
 * `undefined` and every `?? fallback` below behaves as its author intended. It is
 * applied at the table rather than at each call site on purpose: the next lookup
 * someone adds is then safe by construction.
 */
function strDict<T>(entries: Record<string, T>): Record<string, T> {
  return Object.assign(Object.create(null) as Record<string, T>, entries);
}

/**
 * ExSIEM `level` → OCSF severity_id.
 *
 * "warning" is the CANONICAL level normalizeLevel() writes to security_logs; the
 * original map only keyed "warn", so every stored warning exported as severity 0
 * ("Unknown"). Both spellings are keyed here and a regression test pins it.
 * The extra keys (critical/fatal/…) exist because HEC, syslog and EDR pollers can
 * carry vendor level strings that never pass through normalizeLevel().
 */
const LEVEL_SEVERITY: Record<string, number> = strDict({
  trace: 1, debug: 1, info: 1, informational: 1, notice: 2, low: 2,
  warn: 3, warning: 3, medium: 3,
  error: 4, err: 4, high: 4,
  critical: 5, crit: 5, alert: 5, severe: 5,
  fatal: 6, emergency: 6, emerg: 6,
});

/** Alert/finding `severity` word → OCSF severity_id (alerts have no `level`). */
const ALERT_SEVERITY: Record<string, number> = strDict({
  informational: 1, info: 1, low: 2, medium: 3, moderate: 3, high: 4, critical: 5, fatal: 6,
});

/**
 * OCSF severity_id → ExSIEM level. Lossy by construction (6 → 4 buckets), which
 * is exactly why toOcsfEvent also stashes the original level in
 * `unmapped.exsiem_level` and fromOcsfEvent prefers it.
 */
const SEVERITY_LEVEL: Record<number, "debug" | "info" | "warn" | "error"> = {
  0: "info", 1: "info", 2: "info", 3: "warn", 4: "error", 5: "error", 6: "error",
};

const EXSIEM_LEVELS = new Set(["debug", "info", "warn", "error"]);

/** status_id: 0 Unknown, 1 Success, 2 Failure, 99 Other. */
const STATUS_NAMES: Record<number, string> = { 0: "Unknown", 1: "Success", 2: "Failure", 99: "Other" };

/**
 * Observable type_id. Deliberately restricted to the primitive types OCSF has
 * carried since 1.0 (1-10 + 99 Other). The shim used type_id 21 with the caption
 * "Other" for user names; 21 is Fingerprint and "Other" is 99, so the pair was
 * wrong twice — a consumer that filters observables by type_id got nothing.
 */
const OBS = {
  HOSTNAME: { id: 1, name: "Hostname" },
  IP: { id: 2, name: "IP Address" },
  MAC: { id: 3, name: "MAC Address" },
  USER_NAME: { id: 4, name: "User Name" },
  EMAIL: { id: 5, name: "Email Address" },
  URL: { id: 6, name: "URL String" },
  FILE_NAME: { id: 7, name: "File Name" },
  FILE_HASH: { id: 8, name: "File Hash" },
  PROCESS_NAME: { id: 9, name: "Process Name" },
  RESOURCE_UID: { id: 10, name: "Resource UID" },
  OTHER: { id: 99, name: "Other" },
} as const;

/** Fingerprint.algorithm_id (OCSF): 1 MD5, 2 SHA-1, 3 SHA-256, 4 SHA-512. */
const HASH_ALGOS: Array<{ key: "md5" | "sha1" | "sha256" | "sha512"; id: number; name: string }> = [
  { key: "sha256", id: 3, name: "SHA-256" },
  { key: "sha1", id: 2, name: "SHA-1" },
  { key: "md5", id: 1, name: "MD5" },
  { key: "sha512", id: 4, name: "SHA-512" },
];

/** Device.os.type_id (OCSF): 100 Windows, 200 Linux, 300 Android, 400 macOS, … */
const OS_TYPE_IDS: Array<[RegExp, number, string]> = [
  [/windows/i, 100, "Windows"],
  [/(linux|ubuntu|debian|centos|rhel|red\s?hat|fedora|suse|amazon linux)/i, 200, "Linux"],
  [/android/i, 300, "Android"],
  [/(mac ?os|osx|darwin)/i, 400, "macOS"],
  [/ipados/i, 402, "iPadOS"],
  [/ios/i, 401, "iOS"],
  [/solaris|sunos/i, 500, "Solaris"],
  [/aix/i, 501, "AIX"],
  [/hp-?ux/i, 502, "HP-UX"],
];

/** IANA protocol numbers for connection_info.protocol_num. */
const PROTOCOL_NUMS: Record<string, number> = strDict({
  icmp: 1, igmp: 2, ipv4: 4, tcp: 6, egp: 8, udp: 17, ipv6: 41, rsvp: 46, gre: 47,
  esp: 50, ah: 51, icmpv6: 58, "ipv6-icmp": 58, eigrp: 88, ospf: 89, sctp: 132,
});
const PROTOCOL_BY_NUM: Record<number, string> = (() => {
  const out: Record<number, string> = {};
  for (const [name, num] of Object.entries(PROTOCOL_NUMS)) if (out[num] === undefined) out[num] = name;
  return out;
})();

/**
 * ExSIEM `category` → class_uid. This is the LOWEST-precedence signal in
 * classifyOcsf (a free-text column beats nothing, but loses to actual evidence),
 * kept because it is the only signal a bare log row from a legacy ingest path has.
 */
const _CATEGORY_CLASS_RAW: Record<string, number> = strDict({
  authentication: CLASS_AUTHENTICATION, auth: CLASS_AUTHENTICATION, login: CLASS_AUTHENTICATION,
  logon: CLASS_AUTHENTICATION, signin: CLASS_AUTHENTICATION, "sign-in": CLASS_AUTHENTICATION,
  ssh: CLASS_AUTHENTICATION, sshd: CLASS_AUTHENTICATION, "credential-access": CLASS_AUTHENTICATION,
  identity: CLASS_ACCOUNT_CHANGE, iam: CLASS_ACCOUNT_CHANGE, account: CLASS_ACCOUNT_CHANGE,
  useradmin: CLASS_ACCOUNT_CHANGE, "account-change": CLASS_ACCOUNT_CHANGE,
  network: CLASS_NETWORK_ACTIVITY, firewall: CLASS_NETWORK_ACTIVITY, flow: CLASS_NETWORK_ACTIVITY,
  netflow: CLASS_NETWORK_ACTIVITY, connection: CLASS_NETWORK_ACTIVITY, vpn: CLASS_NETWORK_ACTIVITY,
  dns: CLASS_DNS_ACTIVITY,
  http: CLASS_HTTP_ACTIVITY, https: CLASS_HTTP_ACTIVITY, web: CLASS_HTTP_ACTIVITY,
  waf: CLASS_HTTP_ACTIVITY, proxy: CLASS_HTTP_ACTIVITY,
  process: CLASS_PROCESS_ACTIVITY, sysmon: CLASS_PROCESS_ACTIVITY,
  kernel: CLASS_KERNEL_ACTIVITY, driver: CLASS_KERNEL_ACTIVITY,
  "file-integrity": CLASS_FILE_ACTIVITY, file: CLASS_FILE_ACTIVITY, filesystem: CLASS_FILE_ACTIVITY,
  fim: CLASS_FILE_ACTIVITY,
  cloud: CLASS_API_ACTIVITY, cloudtrail: CLASS_API_ACTIVITY, audit: CLASS_API_ACTIVITY,
  "cloud-audit": CLASS_API_ACTIVITY, api: CLASS_API_ACTIVITY,
  vulnerability: CLASS_VULNERABILITY_FINDING, vuln: CLASS_VULNERABILITY_FINDING, cve: CLASS_VULNERABILITY_FINDING,
  malware: CLASS_DETECTION_FINDING, cryptominer: CLASS_DETECTION_FINDING, persistence: CLASS_DETECTION_FINDING,
  rootcheck: CLASS_DETECTION_FINDING, detection: CLASS_DETECTION_FINDING, intrusion: CLASS_DETECTION_FINDING,
  phishing: CLASS_DETECTION_FINDING, threat: CLASS_DETECTION_FINDING, ids: CLASS_DETECTION_FINDING,
  ips: CLASS_DETECTION_FINDING, alert: CLASS_DETECTION_FINDING, offense: CLASS_DETECTION_FINDING,
  data_exfil: CLASS_DETECTION_FINDING, reconnaissance: CLASS_DETECTION_FINDING, dos: CLASS_DETECTION_FINDING,
  policy_violation: CLASS_DETECTION_FINDING,
});
// Keyed canonically — see server/ocsf.ts for why.
const CATEGORY_CLASS: Record<string, number> = strDict(
  Object.fromEntries(Object.entries(_CATEGORY_CLASS_RAW).map(([k, v]) => [foldLogCategory(k), v])),
);

/**
 * class_uid → an ExSIEM category, for import. Only classes we can name sensibly
 * appear; anything else falls back to "general" (fromOcsfEvent), which is honest:
 * we know the OCSF class but have no ExSIEM taxonomy word for it.
 */
export const CLASS_TO_EXSIEM_CATEGORY: Record<number, string> = {
  1001: "file-integrity", 1002: "kernel", 1007: "process",
  2001: "detection", 2002: "vulnerability", 2003: "compliance", 2004: "detection", 2005: "detection",
  3001: "identity", 3002: "authentication",
  4001: "network", 4002: "http", 4003: "dns",
  6003: "cloud",
};

// ─────────────────────────────────────────────────────────────────────────────
// Small total helpers. Everything below tolerates junk input — these run over
// attacker-influenced log content, so a thrown TypeError here is an ingest outage.
// ─────────────────────────────────────────────────────────────────────────────

type Json = Record<string, any>;

function isObj(v: unknown): v is Json {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

/** Non-empty string, or undefined. Numbers stringify (winlog ids arrive both ways). */
function s(v: unknown): string | undefined {
  if (typeof v === "string") { const t = v.trim(); return t.length ? t : undefined; }
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return undefined;
}

function num(v: unknown): number | undefined {
  if (typeof v === "number") return Number.isFinite(v) ? v : undefined;
  if (typeof v === "string" && v.trim().length) { const x = Number(v); return Number.isFinite(x) ? x : undefined; }
  return undefined;
}

function int(v: unknown): number | undefined {
  const x = num(v);
  return x === undefined ? undefined : Math.trunc(x);
}

function lc(v: unknown): string {
  return typeof v === "string" ? v.toLowerCase() : "";
}

function arr(v: unknown): any[] {
  return Array.isArray(v) ? v : [];
}

/** Read a dotted path without throwing on a missing/primitive intermediate. */
function at(o: unknown, path: string): unknown {
  let cur: any = o;
  for (const part of path.split(".")) {
    if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
    cur = cur[part];
  }
  return cur;
}

/**
 * Strip undefined/null/""/empty containers, recursively.
 *
 * OCSF consumers (Athena over Security Lake in particular) treat a present-but-
 * empty object as a real value and materialise a column for it, so emitting
 * `{"file": {}}` for an event with no file is not harmless noise — it changes the
 * inferred table schema. 0 and false are values and are preserved.
 *
 * Depth-capped: most input here is objects this module just built, but `unmapped`
 * merges the `unmapped` block of an event we IMPORTED, which came off the wire.
 * A self-referential or pathologically deep object there would otherwise recurse
 * until the stack blew — and an ingest surface must not be crashable by its own
 * payload. Beyond the cap the branch is dropped rather than passed through,
 * because passing a cycle through would only move the failure to JSON.stringify
 * inside express, where it turns into a 500 instead of a truncated field.
 */
const PRUNE_MAX_DEPTH = 24;

function prune<T>(value: T, depth = 0): T {
  if (depth > PRUNE_MAX_DEPTH) return undefined as unknown as T;
  if (Array.isArray(value)) {
    const out = value.map((v) => prune(v, depth + 1)).filter((v) => v !== undefined && v !== null);
    return out as unknown as T;
  }
  if (isObj(value)) {
    const out: Json = {};
    for (const [k, v] of Object.entries(value)) {
      const pv = prune(v, depth + 1);
      if (pv === undefined || pv === null) continue;
      if (typeof pv === "string" && pv.length === 0) continue;
      if (Array.isArray(pv) && pv.length === 0) continue;
      if (isObj(pv) && Object.keys(pv).length === 0) continue;
      out[k] = pv;
    }
    return out as unknown as T;
  }
  return value;
}

/**
 * Normalise any timestamp shape to epoch MILLIS.
 *
 * OCSF `time` is milliseconds. Producers hand us seconds (syslog, HEC, most
 * cloud audit trails), micros (some agents) and nanos (OTLP) — and a seconds
 * value silently renders as 1970 in the lake, which nobody notices until a
 * retention sweep deletes "50-year-old" data. Anything below 1e11 (≈1973 in
 * millis, ≈5138 in seconds) is unambiguously not millis, so up-convert.
 */
export function toEpochMs(t: unknown): number | undefined {
  if (t === null || t === undefined || t === "") return undefined;
  if (t instanceof Date) { const v = t.getTime(); return Number.isFinite(v) ? v : undefined; }
  if (typeof t === "number") return normalizeEpochScale(t);
  if (typeof t === "string") {
    const trimmed = t.trim();
    if (!trimmed) return undefined;
    if (/^-?\d+(\.\d+)?$/.test(trimmed)) return normalizeEpochScale(Number(trimmed));
    const v = new Date(trimmed).getTime();
    return Number.isFinite(v) ? v : undefined;
  }
  return undefined;
}

/**
 * The largest magnitude a JS Date can represent: ±8.64e15 ms (±273,790 years).
 *
 * Anything beyond it produces an Invalid Date, and an Invalid Date is not an
 * inert value here — it is a live grenade. `fromOcsfEvent` hands its `timestamp`
 * straight to the ingest pipeline, where `.toISOString()` throws "Invalid time
 * value" and a parameterised insert rejects the row; an imported OCSF document
 * with `"time": 1e300` therefore took down the whole import BATCH, not just its
 * own event. A timestamp we cannot represent is a timestamp we do not have, so
 * it is reported as absent (the validator then flags the missing `time`) instead
 * of being passed on to explode somewhere with no context.
 */
const MAX_EPOCH_MS = 8.64e15;

function normalizeEpochScale(v: number): number | undefined {
  if (!Number.isFinite(v)) return undefined;
  let ms: number;
  if (v <= 0) ms = v;
  else if (v >= 1e17) ms = v / 1e6;      // nanoseconds
  else if (v >= 1e14) ms = v / 1e3;      // microseconds
  else if (v < 1e11) ms = v * 1000;      // seconds
  else ms = v;
  if (!Number.isFinite(ms) || Math.abs(ms) > MAX_EPOCH_MS) return undefined;
  return Math.trunc(ms);
}

// ─────────────────────────────────────────────────────────────────────────────
// Input shape
// ─────────────────────────────────────────────────────────────────────────────

/**
 * What the mappers accept. A superset of a `security_logs` row and an `alerts`
 * row — the index signature keeps it drop-in for the `any` rows storage returns,
 * and keeps this module from having to import shared/schema (which would drag
 * drizzle into a pure mapping unit).
 */
export interface OcsfSourceRow {
  id?: string | null;
  timestamp?: Date | string | number | null;
  createdAt?: Date | string | number | null;
  detectedAt?: Date | string | number | null;
  source?: string | null;
  level?: string | null;
  severity?: string | null;
  message?: string | null;
  title?: string | null;
  description?: string | null;
  category?: string | null;
  sourceIp?: string | null;
  destinationIp?: string | null;
  port?: number | null;
  protocol?: string | null;
  action?: string | null;
  user?: string | null;
  threatScore?: number | null;
  confidenceScore?: number | null;
  iocs?: unknown;
  mitreTechniqueIds?: string[] | null;
  alertNumber?: number | null;
  status?: string | null;
  ruleName?: string | null;
  sourceRuleId?: string | null;
  correlationRuleId?: string | null;
  rawPayload?: unknown;
  normalizedPayload?: NormalizedPayload | unknown;
  [key: string]: unknown;
}

/** Cloud-audit facts probed out of a raw CloudTrail / Azure / GCP record. */
interface CloudAuditView {
  provider: string;
  operation?: string;
  service?: string;
  version?: string;
  region?: string;
  accountUid?: string;
  projectUid?: string;
  zone?: string;
  actorName?: string;
  actorUid?: string;
  actorType?: string;
  /**
   * The role/identity a temporary credential was issued FOR (CloudTrail's
   * sessionContext.sessionIssuer). OCSF's Session object has a first-class
   * `issuer` attribute for exactly this; calling it a session uid — which is
   * what a naive mapping does — would make every assumed-role event look like it
   * had a session id it does not have.
   */
  actorSessionIssuer?: string;
  srcIp?: string;
  userAgent?: string;
  errorCode?: string;
  errorMessage?: string;
  /**
   * True only when the record's own schema lets "no error" MEAN success.
   * CloudTrail and GCP audit logs always stamp a failure (errorCode /
   * protoPayload.status.code), so their silence is a positive success signal.
   * Azure does not: plenty of activity/diagnostic records carry no resultType at
   * all, and treating those as successes reports an outcome the record never
   * stated — the difference between "the deletion succeeded" and "we do not know
   * whether the deletion succeeded".
   */
  successAsserted?: boolean;
  requestUid?: string;
  resources: Json[];
  readOnly?: boolean;
  /**
   * The principal the operation ACTS ON (CreateUser's new user, not the admin who
   * ran it). Account Change requires `user`, and without this a cloud IAM event
   * would export naming only the actor — which reads as "the admin changed
   * themselves" and is exactly backwards for the investigation it exists for.
   */
  targetPrincipal?: string;
}

/** The merged view every mapper reads: flat columns + ECS tree + raw payload. */
interface RowView {
  row: OcsfSourceRow;
  np: NormalizedPayload;
  raw: Json;
  /** The `unmapped` block of the OCSF event this row was imported from, if any. */
  importedOcsf?: Json;
  timeMs?: number;
  message: string;
  /** Lowercased, length-capped copy of the message used for text heuristics. */
  probe: string;
  categoryRaw: string;
  levelRaw: string;
  action?: string;
  outcome?: string;
  eventId?: number;
  channel?: string;
  ecsCategories: string[];
  ecsTypes: string[];
  srcIp?: string;
  dstIp?: string;
  srcPort?: number;
  dstPort?: number;
  protocol?: string;
  userName?: string;
  userDomain?: string;
  targetUser?: string;
  targetDomain?: string;
  hostName?: string;
  iocs: string[];
  mitre: string[];
  cloud?: CloudAuditView;
  alertLike: boolean;
}

/**
 * Message-heuristic budget. Regex scanning is the LAST resort signal (a raw sshd
 * or PAM syslog line carries no structured fields at all), but a 10 MB message
 * from a misbehaving shipper must not turn the exporter into a CPU sink — every
 * heuristic runs against this capped prefix only.
 */
const PROBE_MAX = 512;

function buildView(row: OcsfSourceRow): RowView {
  const np: NormalizedPayload = (isObj(row.normalizedPayload) ? row.normalizedPayload : {}) as NormalizedPayload;
  const raw: Json = isObj(row.rawPayload) ? (row.rawPayload as Json) : {};
  const importedOcsf = isObj(raw.ocsf) ? (raw.ocsf as Json) : undefined;

  const message = s(row.message) ?? s(row.title) ?? "";
  const probe = message.length > PROBE_MAX ? message.slice(0, PROBE_MAX).toLowerCase() : message.toLowerCase();

  const action = lc(s(row.action) ?? s(np.event?.action)) || undefined;
  const outcome = lc(s(np.event?.outcome)) || undefined;

  const eventId = int(np.winlog?.event_id) ?? int(np.event?.code) ?? int(raw.EventID) ?? int(raw.event_id);
  const ecsCategories = arr(np.event?.category).map((c) => lc(String(c))).filter(Boolean);
  const ecsTypes = arr(np.event?.type).map((t) => lc(String(t))).filter(Boolean);

  const iocsRaw = Array.isArray(row.iocs) ? row.iocs : [];
  const iocs = iocsRaw.map((x) => s(x)).filter((x): x is string => !!x);

  const mitre = arr(row.mitreTechniqueIds).map((x) => s(x)).filter((x): x is string => !!x);
  const treeTechnique = s(np.threat?.technique?.id);
  if (treeTechnique && !mitre.includes(treeTechnique)) mitre.push(treeTechnique);
  const treeSub = s(np.threat?.technique?.subtechnique?.id);
  if (treeSub && !mitre.includes(treeSub)) mitre.push(treeSub);

  return {
    row,
    np,
    raw,
    importedOcsf,
    timeMs: toEpochMs(row.timestamp ?? row.detectedAt ?? row.createdAt),
    message,
    probe,
    categoryRaw: lc(s(row.category)),
    levelRaw: lc(s(row.level)),
    action,
    outcome,
    eventId,
    channel: s(np.winlog?.channel),
    ecsCategories,
    ecsTypes,
    srcIp: s(row.sourceIp) ?? s(np.source?.ip),
    dstIp: s(row.destinationIp) ?? s(np.destination?.ip),
    srcPort: int(np.source?.port),
    dstPort: int(np.destination?.port) ?? int(row.port),
    protocol: s(row.protocol) ?? s(np.network?.protocol) ?? s(np.network?.transport),
    userName: s(np.user?.name) ?? s(row.user),
    userDomain: s(np.user?.domain),
    targetUser: s(np.user?.target?.name),
    targetDomain: s(np.user?.target?.domain),
    hostName: s(np.host?.name) ?? s(np.host?.hostname) ?? s(np.winlog?.computer_name),
    iocs,
    mitre,
    cloud: probeCloudAudit(raw, np),
    alertLike: isAlertShaped(row),
  };
}

/**
 * Is this row an alert/offense record rather than a raw log?
 *
 * This gate is what keeps 2004 Detection Finding an EVIDENCE-BASED choice rather
 * than a dumping ground: a row only becomes a Finding because it carries finding
 * machinery (an alert number, a firing rule, MITRE techniques, a title), not
 * because we failed to recognise it.
 */
function isAlertShaped(row: OcsfSourceRow): boolean {
  if (row.alertNumber !== undefined && row.alertNumber !== null) return true;
  if (arr(row.mitreTechniqueIds).length > 0) return true;
  if (s(row.sourceRuleId) || s(row.correlationRuleId)) return true;
  if (s(row.title) && s(row.severity)) return true;
  if (row.isFinding === true) return true;
  return false;
}

/**
 * Probe a raw payload for cloud control-plane audit shape.
 *
 * The ECS tree has cloud.provider/region/account but NOT the operation name —
 * logNormalizer has no alias for `eventName`/`operationName`/`methodName`,
 * because those are audit-trail-specific. API Activity is meaningless without the
 * operation, so we read the three real-world audit shapes directly. Everything is
 * a bounded, shallow read: no recursion into attacker-controlled request bodies.
 */
function probeCloudAudit(raw: Json, np: NormalizedPayload): CloudAuditView | undefined {
  // ── AWS CloudTrail ────────────────────────────────────────────────────────
  const eventName = s(raw.eventName);
  if (eventName && (s(raw.eventSource) || s(raw.awsRegion) || isObj(raw.userIdentity))) {
    const identity: Json = isObj(raw.userIdentity) ? raw.userIdentity : {};
    const sessionIssuer: Json = isObj(at(identity, "sessionContext.sessionIssuer")) ? (at(identity, "sessionContext.sessionIssuer") as Json) : {};
    return {
      provider: "aws",
      operation: eventName,
      service: s(raw.eventSource),
      version: s(raw.eventVersion),
      region: s(raw.awsRegion),
      accountUid: s(raw.recipientAccountId) ?? s(identity.accountId),
      actorName: s(identity.userName) ?? s(sessionIssuer.userName) ?? s(identity.arn) ?? s(identity.principalId),
      actorUid: s(identity.principalId) ?? s(identity.arn),
      actorType: s(identity.type),
      actorSessionIssuer: s(at(identity, "sessionContext.sessionIssuer.arn")) ?? s(at(identity, "sessionContext.sessionIssuer.userName")),
      srcIp: s(raw.sourceIPAddress),
      userAgent: s(raw.userAgent),
      errorCode: s(raw.errorCode),
      errorMessage: s(raw.errorMessage),
      successAsserted: !s(raw.errorCode),
      requestUid: s(raw.requestID) ?? s(raw.eventID),
      readOnly: typeof raw.readOnly === "boolean" ? raw.readOnly : undefined,
      targetPrincipal: s(at(raw, "requestParameters.userName"))
        ?? s(at(raw, "requestParameters.roleName"))
        ?? s(at(raw, "requestParameters.groupName"))
        ?? s(at(raw, "responseElements.user.userName")),
      // OCSF `cloud_partition` is the AWS PARTITION ("aws", "aws-cn",
      // "aws-us-gov"), not an account id — putting CloudTrail's
      // resources[].accountId there published a 12-digit number in a field
      // consumers filter with the string "aws", so every partition-scoped query
      // over the export returned nothing and any grouping by it was noise. Resource
      // Details has no attribute for the owning account, and a wrong value in a
      // real field is worse than an absent one, so it is dropped here; the
      // account is still carried on `cloud.account.uid` and the untouched
      // CloudTrail record stays in the row's rawPayload.
      resources: arr(raw.resources).slice(0, 32).map((r: any) => prune({
        uid: s(r?.ARN) ?? s(r?.arn) ?? s(r?.resourceName),
        type: s(r?.type) ?? s(r?.resourceType),
      })).filter((r) => Object.keys(r).length > 0),
    };
  }

  // ── Azure Activity / Diagnostic logs ──────────────────────────────────────
  const azureOp = s(raw.operationName) ?? s(at(raw, "operationName.value"));
  if (azureOp && (s(raw.resourceId) || s(raw.tenantId) || s(raw.correlationId) || s(raw.callerIpAddress))) {
    const resourceId = s(raw.resourceId);
    // /subscriptions/<sub>/resourceGroups/... — the subscription is the account.
    const subscription = s(raw.subscriptionId) ?? (resourceId ? /\/subscriptions\/([^/]+)/i.exec(resourceId)?.[1] : undefined);
    return {
      provider: "azure",
      operation: azureOp,
      service: s(raw.category) ?? s(raw.resourceProvider),
      region: s(raw.location) ?? s(np.cloud?.region),
      accountUid: subscription,
      actorName: s(at(raw, "identity.claims.name")) ?? s(at(raw, "identity.claims.upn")) ?? s(raw.caller),
      actorUid: s(at(raw, "identity.claims.oid")) ?? s(raw.caller),
      srcIp: s(raw.callerIpAddress),
      errorCode: lc(s(raw.resultType)) && lc(s(raw.resultType)) !== "success" ? s(raw.resultType) : undefined,
      errorMessage: s(raw.resultDescription),
      // Only an explicit "Success" resultType asserts success — see successAsserted.
      successAsserted: lc(s(raw.resultType)) === "success",
      requestUid: s(raw.correlationId),
      resources: resourceId ? [{ uid: resourceId, name: resourceId.split("/").pop() }] : [],
      targetPrincipal: s(at(raw, "properties.targetResources.0.userPrincipalName")) ?? s(at(raw, "properties.targetUser")),
    };
  }

  // ── Google Cloud audit logs ───────────────────────────────────────────────
  const gcpMethod = s(at(raw, "protoPayload.methodName"));
  if (gcpMethod) {
    const pp: Json = isObj(raw.protoPayload) ? raw.protoPayload : {};
    const res: Json = isObj(raw.resource) ? raw.resource : {};
    const labels: Json = isObj(res.labels) ? res.labels : {};
    return {
      provider: "gcp",
      operation: gcpMethod,
      service: s(pp.serviceName) ?? s(res.type),
      region: s(labels.location) ?? s(labels.zone) ?? s(np.cloud?.region),
      accountUid: s(labels.project_id) ?? s(np.cloud?.project?.id),
      projectUid: s(labels.project_id),
      zone: s(labels.zone),
      actorName: s(at(pp, "authenticationInfo.principalEmail")),
      actorUid: s(at(pp, "authenticationInfo.principalSubject")),
      srcIp: s(at(pp, "requestMetadata.callerIp")),
      userAgent: s(at(pp, "requestMetadata.callerSuppliedUserAgent")),
      // protoPayload.status.code is an rpc Code: absent or 0 is OK, non-zero is
      // the failure — so GCP, like CloudTrail, does assert success by silence.
      errorCode: int(at(pp, "status.code")) ? String(int(at(pp, "status.code"))) : undefined,
      errorMessage: s(at(pp, "status.message")),
      successAsserted: !int(at(pp, "status.code")),
      requestUid: s(raw.insertId),
      resources: s(pp.resourceName) ? [{ uid: s(pp.resourceName), name: s(pp.resourceName)!.split("/").pop(), type: s(res.type) }] : [],
      // GCP names the affected principal only inside the resource path
      // ("projects/p/serviceAccounts/svc@p.iam.gserviceaccount.com").
      targetPrincipal: s(at(pp, "request.account.name"))
        ?? (s(pp.resourceName) && /\/(serviceAccounts|users|groups)\//i.test(String(pp.resourceName))
          ? String(pp.resourceName).split("/").pop()
          : undefined),
    };
  }

  return undefined;
}

/**
 * CloudTrail/Entra operations that are AUTHENTICATION, not control-plane API
 * calls. AWS's own OCSF guidance maps ConsoleLogin and the STS credential-
 * vending calls to 3002; classifying them as 6003 would hide every console login
 * from an identity-focused detection.
 */
const CLOUD_AUTH_OPERATIONS = new Set([
  "consolelogin", "assumerole", "assumerolewithsaml", "assumerolewithwebidentity",
  "getsessiontoken", "getfederationtoken", "checkmfa", "switchrole",
  "signin", "usersignin", "sign-in activity", "userloggedin", "userloginfailed",
]);

/** Cloud operations that create/modify/delete a PRINCIPAL — Account Change (3001). */
const CLOUD_ACCOUNT_OPERATIONS: Array<[RegExp, number]> = [
  [/^(create|add)(user|serviceaccount|account|loginprofile)/i, 1],
  [/^(delete|remove)(user|serviceaccount|account|loginprofile)/i, 6],
  [/^(update|modify|change)(user|loginprofile)/i, 99],
  [/^(enable|activate)mfadevice/i, 10],
  [/^(deactivate|disable|delete)(virtual)?mfadevice/i, 11],
  [/^(attach|put)(user|role|group)policy/i, 7],
  [/^(detach|delete)(user|role|group)policy/i, 8],
];

// ─────────────────────────────────────────────────────────────────────────────
// Classification
// ─────────────────────────────────────────────────────────────────────────────

export interface OcsfClassification {
  classUid: number;
  className: string;
  categoryUid: number;
  categoryName: string;
  activityId: number;
  activityName: string;
  typeUid: number;
  typeName: string;
  /** Which precedence rule fired, e.g. "P5.winlog-4625". Carried into unmapped. */
  rule: string;
  /** Rule index; lower = more specific evidence. 99 is the last-resort fallback. */
  precedence: number;
  /**
   * false ONLY when nothing in the row identified a class and we fell back to
   * Detection Finding. Consumers can filter on this to see exactly how much of an
   * export is genuinely classified — the honesty knob the old shim lacked.
   */
  confident: boolean;
}

interface ClassPick { classUid: number; rule: string; precedence: number; confident: boolean; }

/**
 * OCSF class_uid space: <category><3-digit class>, so 1001-7999 in 1.1 plus room
 * for extension classes. Anything outside this cannot be a class_uid at all.
 */
const MIN_CLASS_UID = 1000;
const MAX_CLASS_UID = 999999;

/**
 * Resolve a class_uid to a definition, INCLUDING classes this module carries no
 * mapper for.
 *
 * OCSF 1.1 has ~40 classes; we map 14 of them. The other 26 still arrive here —
 * an operator who imports Security Lake data into ExSIEM and exports it back
 * round-trips events of classes we never emit. Rejecting an unrecognised class
 * (the previous behaviour) meant P0 fell through to the heuristics and a
 * Device Inventory Info (5001) event came back out of ExSIEM as a 2004 Detection
 * Finding: silently reclassifying someone else's data, which is precisely the
 * failure P0 exists to prevent, and worse than the old shim because the rewrite
 * looks deliberate.
 *
 * category_uid is class_uid/1000 by construction, so the envelope stays
 * arithmetically valid even for a class whose caption we do not know; the caption
 * is taken from the imported document when it supplied one.
 */
function resolveClassDef(classUid: number | undefined, importedName?: string): OcsfClassDef | undefined {
  if (classUid === undefined || !Number.isInteger(classUid)) return undefined;
  const known = OCSF_CLASSES[classUid];
  if (known) return known;
  if (classUid < MIN_CLASS_UID || classUid > MAX_CLASS_UID) return undefined;
  const categoryUid = Math.floor(classUid / 1000);
  return {
    classUid,
    className: importedName?.slice(0, 128) ?? `Class ${classUid}`,
    categoryUid,
    categoryName: OCSF_CATEGORY_NAMES[categoryUid] ?? "Other",
  };
}

/** Account Change activity_id for a cloud operation, or undefined if it is not one. */
function cloudAccountActivity(operation: string): number | undefined {
  for (const candidate of operationVerbCandidates(operation)) {
    for (const [re, id] of CLOUD_ACCOUNT_OPERATIONS) if (re.test(candidate)) return id;
  }
  return undefined;
}

/**
 * Pick the OCSF class for a row.
 *
 * PRECEDENCE (deterministic, evaluated top to bottom; first match wins):
 *
 *   P0  the row was IMPORTED from OCSF and carries its original class_uid
 *   P1  vulnerability evidence (a CVE / vulnerability object)        → 2002
 *   P2  the row IS a finding record (alert-shaped, see isAlertShaped) → 2004
 *   P3  cloud audit whose operation is an authentication             → 3002
 *   P4  cloud audit whose operation manages a principal              → 3001
 *   P5  cloud audit (any other control-plane operation)              → 6003
 *   P6  authentication evidence (winlog 46xx/47xx, ECS category,
 *       sshd/Okta/Entra text, or an auth-family ExSIEM category)     → 3002
 *   P7  account-change evidence (winlog 47xx, ECS "iam", verbs)      → 3001
 *   P8  DNS evidence (a question or answers)                         → 4003
 *   P9  HTTP evidence (method / status code / url+user-agent)        → 4002
 *   P10 file evidence — a file PATH or NAME, not merely a hash       → 1001
 *   P11 process evidence (name / pid / command line)                 → 1007
 *   P12 network evidence (an endpoint pair, ports, or traffic)       → 4001
 *   P13 the ExSIEM `category` column via CATEGORY_CLASS
 *   P99 last resort                                                  → 2004
 *
 * Two orderings are load-bearing and were chosen deliberately:
 *
 *   - FILE BEFORE PROCESS (P10 < P11). Every file event carries the process that
 *     touched it (Sysmon 11 has Image + TargetFilename), so ranking process first
 *     would turn every file-integrity event into Process Activity. The file test
 *     demands a path/name because logNormalizer also populates `file` from a bare
 *     `Hashes` field on process-create events — a hash alone is not a file event.
 *   - IDENTITY BEFORE NETWORK (P6/P7 < P12). An sshd or Okta record has a full
 *     5-tuple; classifying it as Network Activity would drop the user, the logon
 *     type and the outcome, which is the entire value of the record.
 */
export function classifyOcsf(row: OcsfSourceRow, viewIn?: RowView): OcsfClassification {
  const view = viewIn ?? buildView(row);
  const pick = pickClass(view);
  const def = resolveClassDef(pick.classUid, s(view.importedOcsf?.class_name)) ?? OCSF_CLASSES[CLASS_DETECTION_FINDING];
  const activities = OCSF_ACTIVITIES[def.classUid];
  let activityId = pickActivity(view, def.classUid);
  let activityName = activities?.[activityId] ?? "Unknown";

  // Round-trip fidelity for an IMPORTED event (P0). Our own derivation reads the
  // ExSIEM columns, which for a foreign event were themselves reconstructed from
  // this same OCSF document — so when it comes back "Unknown" the original
  // activity_id is strictly better information than a zero we just invented. It is
  // only adopted when it is a real member of the class's enum (or the class is one
  // we carry no enum for), so a foreign producer's bad value is still rejected.
  if (pick.precedence === 0 && (activityId === 0 || activities === undefined)) {
    const imported = int(view.importedOcsf?.activity_id);
    const importedIsValid = imported !== undefined && imported >= 0 && imported <= 99999
      && (activities ? activities[imported] !== undefined : true);
    if (importedIsValid) {
      activityId = imported!;
      // Length-capped like className: the caption is free text from a foreign
      // document and it is echoed into `type_name` as well.
      activityName = activities?.[activityId] ?? s(view.importedOcsf?.activity_name)?.slice(0, 128) ?? "Unknown";
    }
  }

  return {
    classUid: def.classUid,
    className: def.className,
    categoryUid: def.categoryUid,
    categoryName: def.categoryName,
    activityId,
    activityName,
    typeUid: def.classUid * 100 + activityId,
    typeName: `${def.className}: ${activityName}`,
    rule: pick.rule,
    precedence: pick.precedence,
    confident: pick.confident,
  };
}

function pickClass(v: RowView): ClassPick {
  // P0 — round-trip fidelity. An event imported from a foreign OCSF producer and
  // re-exported must keep the class it arrived with; re-deriving it from our own
  // heuristics would quietly rewrite someone else's data. This holds for classes
  // we have no mapper for too (see resolveClassDef) — those are exactly the ones
  // our heuristics would get most wrong.
  const importedDef = resolveClassDef(int(v.importedOcsf?.class_uid), s(v.importedOcsf?.class_name));
  if (importedDef) {
    return { classUid: importedDef.classUid, rule: "P0.imported-class", precedence: 0, confident: true };
  }

  // P1 — a CVE is unambiguous, regardless of what else the row carries.
  if (s(v.np.vulnerability?.id) || num(v.np.vulnerability?.score?.base) !== undefined) {
    return { classUid: CLASS_VULNERABILITY_FINDING, rule: "P1.vulnerability-evidence", precedence: 1, confident: true };
  }
  if (/^cve-\d{4}-\d{4,}$/i.test(s(v.row.cve) ?? "")) {
    return { classUid: CLASS_VULNERABILITY_FINDING, rule: "P1.cve-column", precedence: 1, confident: true };
  }

  // P2 — the row IS a finding. Vulnerability findings were already taken above.
  if (v.alertLike) {
    return { classUid: CLASS_DETECTION_FINDING, rule: "P2.alert-record", precedence: 2, confident: true };
  }

  // P3/P4/P5 — cloud control plane.
  const cloud = v.cloud;
  if (cloud?.operation) {
    // Azure and GCP path-qualify their operation names, so every check below runs
    // against the trailing segment as well as the whole string.
    const candidates = operationVerbCandidates(cloud.operation);
    if (candidates.some((c) => CLOUD_AUTH_OPERATIONS.has(c.toLowerCase()))) {
      return { classUid: CLASS_AUTHENTICATION, rule: `P3.cloud-auth-op:${cloud.operation}`, precedence: 3, confident: true };
    }
    if (cloudAccountActivity(cloud.operation) !== undefined) {
      return { classUid: CLASS_ACCOUNT_CHANGE, rule: `P4.cloud-account-op:${cloud.operation}`, precedence: 4, confident: true };
    }
    return { classUid: CLASS_API_ACTIVITY, rule: `P5.cloud-audit:${cloud.provider}`, precedence: 5, confident: true };
  }

  // P6 — authentication.
  const authRule = authEvidence(v);
  if (authRule) return { classUid: CLASS_AUTHENTICATION, rule: `P6.${authRule}`, precedence: 6, confident: true };

  // P7 — account change.
  const acctRule = accountChangeEvidence(v);
  if (acctRule) return { classUid: CLASS_ACCOUNT_CHANGE, rule: `P7.${acctRule}`, precedence: 7, confident: true };

  // P8 — DNS.
  if (s(v.np.dns?.question?.name) || arr(v.np.dns?.answers).length > 0 || v.ecsCategories.includes("dns")) {
    return { classUid: CLASS_DNS_ACTIVITY, rule: "P8.dns-evidence", precedence: 8, confident: true };
  }

  // P9 — HTTP. A URL alone is not enough (a threat-intel indicator carries one);
  // we need a request method, a response code, or a URL paired with a user agent.
  const httpMethod = s(v.np.http?.request?.method);
  const httpStatus = int(v.np.http?.response?.status_code);
  if (httpMethod || httpStatus !== undefined || (s(v.np.url?.original) && s(v.np.user_agent?.original))) {
    return { classUid: CLASS_HTTP_ACTIVITY, rule: "P9.http-evidence", precedence: 9, confident: true };
  }

  // P10 — file (path/name required; see the doc comment above).
  if (s(v.np.file?.path) || s(v.np.file?.name) || v.ecsCategories.includes("file")) {
    return { classUid: CLASS_FILE_ACTIVITY, rule: "P10.file-evidence", precedence: 10, confident: true };
  }

  // P11 — process.
  if (s(v.np.process?.name) || s(v.np.process?.command_line) || int(v.np.process?.pid) !== undefined || v.ecsCategories.includes("process")) {
    return { classUid: CLASS_PROCESS_ACTIVITY, rule: "P11.process-evidence", precedence: 11, confident: true };
  }

  // P12 — network. Needs a genuine pair/port/traffic signal: a lone source IP is
  // present on nearly every log we ingest (we stamp the shipper's address on it),
  // so treating that as network evidence would reclassify the whole corpus.
  const hasPair = !!(v.srcIp && v.dstIp);
  const hasPort = v.srcPort !== undefined || v.dstPort !== undefined;
  const hasTraffic = num(v.np.network?.bytes) !== undefined || num(v.np.network?.packets) !== undefined;
  if (hasPair || (v.dstIp && hasPort) || hasTraffic || v.ecsCategories.includes("network")) {
    return { classUid: CLASS_NETWORK_ACTIVITY, rule: "P12.network-evidence", precedence: 12, confident: true };
  }

  // P13 — the free-text category column.
  const byCategory = CATEGORY_CLASS[v.categoryRaw];
  if (byCategory) {
    return { classUid: byCategory, rule: `P13.category:${v.categoryRaw}`, precedence: 13, confident: true };
  }

  // P99 — honest last resort. `confident: false` says so out loud.
  return { classUid: CLASS_DETECTION_FINDING, rule: "P99.unclassified", precedence: 99, confident: false };
}

/** Windows Security event ids that are authentication events, → activity_id. */
const WINLOG_AUTH_ACTIVITY: Record<number, number> = {
  4624: 1, // An account was successfully logged on
  4625: 1, // An account failed to log on (still a Logon activity; status_id says Failure)
  4634: 2, // An account was logged off
  4647: 2, // User initiated logoff
  4648: 1, // Logon using explicit credentials
  4768: 3, // Kerberos TGT requested (Authentication Ticket)
  4771: 6, // Kerberos pre-authentication failed
  4769: 4, // Kerberos service ticket requested
  4770: 5, // Kerberos service ticket renewed
  4776: 1, // NTLM credential validation
  4778: 1, // Session reconnected
  4779: 2, // Session disconnected
};

/** Windows Security event ids that change an account, → 3001 activity_id. */
const WINLOG_ACCOUNT_ACTIVITY: Record<number, number> = {
  4720: 1,  // user account created
  4722: 2,  // user account enabled
  4723: 3,  // password change attempted by the user
  4724: 4,  // password reset attempted by an administrator
  4725: 5,  // user account disabled
  4726: 6,  // user account deleted
  4738: 99, // user account changed (no "Modify" in the OCSF enum → Other)
  4740: 9,  // user account locked out
  4767: 12, // user account unlocked
  4732: 99, // member added to a security-enabled local group
  4733: 99, // member removed from a security-enabled local group
  4728: 99, // member added to a security-enabled global group
  4729: 99, // member removed from a security-enabled global group
};

const SSH_AUTH_RE = /(failed password|accepted (password|publickey|keyboard-interactive)|authentication failure|invalid user|session (opened|closed) for user|pam_unix|sshd\[|failed to authenticate|login failed|logon failed|successful login|user login)/;

function authEvidence(v: RowView): string | undefined {
  if (v.eventId !== undefined && WINLOG_AUTH_ACTIVITY[v.eventId] !== undefined) return `winlog-${v.eventId}`;
  if (v.ecsCategories.includes("authentication") || v.ecsCategories.includes("session")) return "ecs-category-authentication";
  if (int(v.np.winlog?.logon_type) !== undefined) return "winlog-logon-type";
  const cat = v.categoryRaw;
  if (cat && CATEGORY_CLASS[cat] === CLASS_AUTHENTICATION) return `category:${cat}`;
  // Okta / Entra sign-in datasets name themselves in event.dataset or provider.
  const dataset = lc(s(v.np.event?.dataset) ?? s(v.np.event?.module) ?? s(v.np.event?.provider));
  if (/(okta\.system|azure\.signinlogs|signinlogs|entra|auth0|duo|onelogin)/.test(dataset)) return `dataset:${dataset}`;
  if (/(^|[^a-z])(login|logon|signin|authent)/.test(lc(s(v.np.event?.action) ?? "")) ) return "ecs-action-auth";
  if (SSH_AUTH_RE.test(v.probe)) return "message-heuristic";
  return undefined;
}

const ACCOUNT_VERB_RE = /(account|user|principal|service.?account)/;

function accountChangeEvidence(v: RowView): string | undefined {
  if (v.eventId !== undefined && WINLOG_ACCOUNT_ACTIVITY[v.eventId] !== undefined) return `winlog-${v.eventId}`;
  if (v.ecsCategories.includes("iam")) return "ecs-category-iam";
  const cat = v.categoryRaw;
  if (cat && CATEGORY_CLASS[cat] === CLASS_ACCOUNT_CHANGE) return `category:${cat}`;
  const action = v.action ?? "";
  if (action && ACCOUNT_VERB_RE.test(action) && /(create|add|delete|remove|disable|enable|lock|unlock|modif|change|reset|provision|deprovision)/.test(action)) {
    return `action:${action}`;
  }
  return undefined;
}

// ── activity_id derivation, per class ────────────────────────────────────────

function pickActivity(v: RowView, classUid: number): number {
  switch (classUid) {
    case CLASS_FILE_ACTIVITY: return fileActivity(v);
    case CLASS_PROCESS_ACTIVITY: return processActivity(v);
    case CLASS_KERNEL_ACTIVITY: return kernelActivity(v);
    case CLASS_ACCOUNT_CHANGE: return accountActivity(v);
    case CLASS_AUTHENTICATION: return authActivity(v);
    case CLASS_NETWORK_ACTIVITY: return networkActivity(v);
    case CLASS_HTTP_ACTIVITY: return httpActivity(v);
    case CLASS_DNS_ACTIVITY: return dnsActivity(v);
    case CLASS_API_ACTIVITY: return apiActivity(v);
    case CLASS_VULNERABILITY_FINDING:
    case CLASS_DETECTION_FINDING:
    case 2001: case 2003: case 2005:
      return findingActivity(v);
    default: return 0;
  }
}

function actionText(v: RowView): string {
  // event.action carries the normalizer's inferred verb ("file-created"), the
  // `action` column carries the vendor's raw one ("DELETE"); both matter.
  return `${v.action ?? ""} ${lc(s(v.np.event?.action) ?? "")} ${v.ecsTypes.join(" ")}`.trim();
}

function fileActivity(v: RowView): number {
  const t = actionText(v);
  if (/(rename|moved|move)/.test(t)) return 5;
  if (/(delete|deletion|remov|unlink|wipe)/.test(t)) return 4;
  if (/(creat|written)/.test(t) || boundedWord("added", "add", "new").test(t)) return 1;
  if (/(chown|acl|permission|set.?security|owner)/.test(t)) return 7;
  if (/(chmod|attrib)/.test(t)) return 6;
  if (/(decrypt)/.test(t)) return 11;
  if (/(encrypt)/.test(t)) return 10;
  if (/(unmount|umount)/.test(t)) return 13;
  if (/(mount)/.test(t)) return 12;
  if (/(modif|updat|chang|write|wrote)/.test(t)) return 3;
  if (/(open)/.test(t)) return 14;
  if (/(read|access)/.test(t)) return 2;
  return 0;
}

function processActivity(v: RowView): number {
  const t = actionText(v);
  const isSysmon = lc(v.channel ?? "").includes("sysmon") || lc(s(v.np.event?.module) ?? "") === "sysmon";
  if (isSysmon && v.eventId === 8) return 4;  // CreateRemoteThread
  if (isSysmon && v.eventId === 10) return 3; // ProcessAccess
  if (isSysmon && v.eventId === 5) return 2;  // Process terminated
  if (v.eventId === 4689) return 2;           // Windows: a process has exited
  if (v.eventId === 4688 || (isSysmon && v.eventId === 1)) return 1;
  if (/(inject)/.test(t)) return 4;
  if (/(terminat|kill)/.test(t) || boundedWord("exit", "exited", "stop", "stopped", "end", "ended").test(t)) return 2;
  if (/(launch|start|creat|spawn|exec)/.test(t) || boundedWord("run", "ran").test(t)) return 1;
  if (/(setuid|set.?user.?id|seteuid)/.test(t)) return 5;
  if (/(open|access)/.test(t)) return 3;
  return 0;
}

function kernelActivity(v: RowView): number {
  const t = actionText(v);
  if (/(delete|unload|remov)/.test(t)) return 3;
  if (/(creat|load|install)/.test(t)) return 1;
  if (/(invoke|call|ioctl)/.test(t)) return 4;
  if (/(read|query)/.test(t)) return 2;
  return 0;
}

function accountActivity(v: RowView): number {
  if (v.eventId !== undefined && WINLOG_ACCOUNT_ACTIVITY[v.eventId] !== undefined) return WINLOG_ACCOUNT_ACTIVITY[v.eventId];
  const op = v.cloud?.operation;
  if (op) { const id = cloudAccountActivity(op); if (id !== undefined) return id; }
  const t = actionText(v);
  if (/mfa/.test(t)) return /(disable|deactivat|remov|delete)/.test(t) ? 11 : 10;
  if (/(password.?reset|reset.?password|force.?change)/.test(t)) return 4;
  if (/(password.?chang|chang.?password)/.test(t)) return 3;
  if (/(unlock)/.test(t)) return 12;
  // "lock" and "add" need word boundaries. Unbounded, `lock` matched "blocked" —
  // so a DENIED account operation ("block-user", "user-account-blocked") exported
  // as activity 9 "Lock", asserting a lockout that never happened — and `add`
  // matched "address", so "update-address" exported as "Create". Both are false
  // statements about what happened to an account, which is the one thing this
  // class exists to record.
  if (boundedWord("lock", "locked", "locks", "lockout", "lockedout").test(t)) return 9;
  if (/(disable|deactivat|suspend)/.test(t)) return 5;
  if (/(enable|activat|reinstat)/.test(t)) return 2;
  if (/(delete|deprovision|remov)/.test(t)) return 6;
  if (/(creat|provision)/.test(t) || boundedWord("add", "added", "adds").test(t)) return 1;
  if (/(attach|grant).*(policy|permission|role)/.test(t)) return 7;
  if (/(detach|revoke).*(policy|permission|role)/.test(t)) return 8;
  if (/(modif|updat|chang)/.test(t)) return 99;
  return 0;
}

function authActivity(v: RowView): number {
  if (v.eventId !== undefined && WINLOG_AUTH_ACTIVITY[v.eventId] !== undefined) return WINLOG_AUTH_ACTIVITY[v.eventId];
  const t = actionText(v);
  if (/(logoff|logout|log.?out|sign.?out|session closed|disconnect)/.test(t)) return 2;
  if (/(logon|login|log.?in|sign.?in|authenticat|session opened)/.test(t)) return 1;
  if (/(logoff|logout|sign.?out|session closed for user)/.test(v.probe)) return 2;
  if (SSH_AUTH_RE.test(v.probe)) return 1;
  // Match the SAME way P3 matched when it chose this class: against the trailing
  // path/dotted segment as well as the whole string. Testing only the raw string
  // here meant an Azure sign-in ("Microsoft.aadiam/signin/Sign-in activity") was
  // classified as Authentication by P3 and then emitted with activity_id 0
  // "Unknown" — type_uid 300200, which no consumer's logon detection matches.
  if (v.cloud?.operation) {
    const candidates = operationVerbCandidates(v.cloud.operation).map((c) => c.toLowerCase());
    if (candidates.some((c) => CLOUD_AUTH_OPERATIONS.has(c))) {
      // A vendor "sign-out"/"logout" operation is a Logoff, not a Logon.
      return candidates.some((c) => /(sign.?out|log.?out|logoff)/.test(c)) ? 2 : 1;
    }
  }
  // We know it is an Authentication event but not which activity. 0 (Unknown) is
  // the schema's own answer for that, and is more useful downstream than guessing
  // "Logon" and being wrong about a logoff.
  return 0;
}

function networkActivity(v: RowView): number {
  const t = actionText(v);
  if (/(refus|reject)/.test(t)) return 5;
  if (boundedWord("reset", "rst").test(t)) return 3;
  if (/(fail|timeout|unreach)/.test(t)) return 4;
  if (/(close|teardown|disconnect)/.test(t) || boundedWord("end", "ended").test(t)) return 2;
  if (/(open|connect|establish|start|initiat)/.test(t)) return 1;
  if (num(v.np.network?.bytes) !== undefined || num(v.np.network?.packets) !== undefined ||
      num(v.np.source?.bytes) !== undefined || num(v.np.destination?.bytes) !== undefined) return 6;
  if (/(allow|accept|permit|deny|drop|block)/.test(t)) return 6; // a firewall verdict on traffic
  return 0;
}

const HTTP_METHOD_ACTIVITY: Record<string, number> = strDict({
  connect: 1, delete: 2, get: 3, head: 4, options: 5, post: 6, put: 7, trace: 8, patch: 9,
});

function httpActivity(v: RowView): number {
  const m = lc(s(v.np.http?.request?.method) ?? "");
  if (m && HTTP_METHOD_ACTIVITY[m] !== undefined) return HTTP_METHOD_ACTIVITY[m];
  if (m) return 99; // a real but non-standard method (e.g. PROPFIND) is "Other"
  return 0;
}

function dnsActivity(v: RowView): number {
  if (arr(v.np.dns?.answers).length > 0 || s(v.np.dns?.response_code)) return 2;
  if (s(v.np.dns?.question?.name)) return 1;
  return 0;
}

/**
 * The verb of a cloud operation.
 *
 * The three providers name operations three different ways and only AWS puts the
 * verb first:
 *   AWS    "DeleteBucket"
 *   Azure  "Microsoft.Compute/virtualMachines/delete"
 *   GCP    "google.iam.admin.v1.CreateServiceAccount"
 * Matching the raw string against a leading-verb pattern therefore classified
 * every Azure and GCP call as 99 "Other" — i.e. it silently threw away the
 * create/read/update/delete signal that API Activity exists to carry. Take the
 * last path/dotted segment first, and fall back to the whole string.
 */
function operationVerbCandidates(op: string): string[] {
  const out = [op];
  const lastSlash = op.split("/").pop();
  if (lastSlash && lastSlash !== op) out.unshift(lastSlash);
  const lastDot = (lastSlash ?? op).split(".").pop();
  if (lastDot && !out.includes(lastDot)) out.unshift(lastDot);
  return out;
}

function apiActivity(v: RowView): number {
  const op = v.cloud?.operation ?? s(v.np.event?.action) ?? "";
  if (!op) return 0;
  const candidates = operationVerbCandidates(op);
  const any = (re: RegExp) => candidates.some((c) => re.test(c));
  if (any(/^(create|add|put|run|start|launch|register|import|attach|invite|generate|allocate|request|insert|write)/i)) return 1;
  if (any(/^(get|list|describe|head|read|lookup|query|search|select|download|batchget)/i)) return 2;
  if (any(/^(update|modify|set|change|patch|enable|disable|associate|disassociate|detach|replace|tag|untag|restore|copy)/i)) return 3;
  if (any(/^(delete|remove|terminate|destroy|revoke|deregister|purge|cancel|stop|release)/i)) return 4;
  return 99;
}

function findingActivity(v: RowView): number {
  const st = lc(s(v.row.status));
  if (!st) return 1; // a finding we are exporting for the first time is a Create
  if (/(closed|resolved|false_positive|dismissed|suppressed)/.test(st)) return 3;
  if (/(acknowledged|investigating|escalated|in_progress|triaged)/.test(st)) return 2;
  return 1;
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared object builders
// ─────────────────────────────────────────────────────────────────────────────

/** Collects observables with name+value dedupe (an IP is often both a field and an IOC). */
class Observables {
  private seen = new Set<string>();
  private out: Json[] = [];

  add(name: string, value: unknown, type: { id: number; name: string }): void {
    const val = s(value);
    if (!val) return;
    const key = `${name}\u0000${val}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    this.out.push({ name, type: type.name, type_id: type.id, value: val });
  }

  list(): Json[] { return this.out; }
}

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const HEX_HASH_RE = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$|^[a-f0-9]{128}$/i;
const URL_LIKE_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const DOMAIN_LIKE_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i;

/** Type an IOC by its own shape rather than dumping every one into "Other". */
function iocObservableType(value: string): { id: number; name: string } {
  if (IPV4_RE.test(value) || value.includes(":") && /^[0-9a-f:]+$/i.test(value)) return OBS.IP;
  if (HEX_HASH_RE.test(value)) return OBS.FILE_HASH;
  if (URL_LIKE_RE.test(value)) return OBS.URL;
  if (DOMAIN_LIKE_RE.test(value)) return OBS.HOSTNAME;
  return OBS.OTHER;
}

/** OCSF Fingerprint[] from an ECS hash object. */
function fingerprints(hash: unknown): Json[] {
  if (!isObj(hash)) return [];
  const out: Json[] = [];
  for (const algo of HASH_ALGOS) {
    const val = s((hash as Json)[algo.key]);
    if (val) out.push({ algorithm: algo.name, algorithm_id: algo.id, value: val });
  }
  return out;
}

/**
 * OCSF File object. `name` and `type_id` are required by the schema, so derive
 * the name from the path when a producer only gave us a path — a File object
 * with a path and no name fails validation at the consumer, which is exactly the
 * kind of silent rejection this module exists to stop.
 */
function buildFile(np: NormalizedPayload): Json | undefined {
  const f = np.file;
  if (!isObj(f)) return undefined;
  const path = s(f.path);
  const name = s(f.name) ?? (path ? path.split(/[\\/]/).pop() : undefined);
  const hashes = fingerprints(f.hash);
  if (!name && !path && hashes.length === 0) return undefined;
  return prune({
    name,
    path,
    parent_folder: s(f.directory),
    // 1 = Regular File. We only ever emit this from a real file event, so the
    // assertion is that it is a file — not what KIND of special file it might be.
    type_id: 1,
    type: "Regular File",
    size: num(f.size),
    hashes,
    owner: s(f.owner) ? { name: s(f.owner) } : undefined,
    modified_time: toEpochMs(f.mtime),
    created_time: toEpochMs(f.created),
    ext: s(f.extension),
  });
}

/**
 * Ancestry cap for buildProcess.
 *
 * `process.parent.parent…` is walked out of `normalizedPayload`, which is stored
 * JSON from an ingest surface — its nesting depth is whatever a shipper sent, not
 * whatever a real process tree looks like (a real one is a handful deep; 8 is
 * already generous). Without a cap a shipper that sends a self-similar parent
 * chain overflows the stack, and because toOcsfEvent catches everything that
 * throws, the RESULT is not a crash but something worse: the whole record
 * collapses to the "mapping failed" envelope and every mapped field is lost. A
 * truncated ancestry is a far better answer than a discarded event.
 */
const PROCESS_ANCESTRY_MAX = 8;

/** OCSF Process object from the ECS process tree (or its `parent` sub-tree). */
function buildProcess(p: unknown, np?: NormalizedPayload, depth = 0): Json | undefined {
  if (!isObj(p) || depth > PROCESS_ANCESTRY_MAX) return undefined;
  const name = s(p.name) ?? (s(p.executable) ? String(s(p.executable)).split(/[\\/]/).pop() : undefined);
  const pid = int(p.pid);
  const cmd = s(p.command_line);
  const exe = s(p.executable);
  if (!name && pid === undefined && !cmd && !exe) return undefined;
  const hashes = fingerprints(p.hash);
  return prune({
    name,
    pid,
    uid: s(p.entity_id),
    cmd_line: cmd,
    path: exe,
    created_time: toEpochMs(p.start),
    file: exe || hashes.length ? prune({ name, path: exe, type_id: 1, type: "Regular File", hashes }) : undefined,
    user: np && s(np.user?.name) ? prune({ name: s(np.user?.name), domain: s(np.user?.domain) }) : undefined,
    parent_process: isObj(p.parent) ? buildProcess(p.parent, undefined, depth + 1) : undefined,
  });
}

/**
 * OCSF Device object. `type_id` is required; 0/"Unknown" is the schema's own
 * value for "we do not know", which is the honest answer for a syslog line that
 * gave us nothing but a hostname.
 */
function buildDevice(v: RowView): Json | undefined {
  const h = v.np.host;
  const hostname = v.hostName ?? s(h?.hostname);
  const ips = arr(h?.ip).map((x) => s(x)).filter((x): x is string => !!x);
  const macs = arr(h?.mac).map((x) => s(x)).filter((x): x is string => !!x);
  const osName = s(h?.os?.name) ?? s(h?.os?.family);
  if (!hostname && ips.length === 0 && !osName && !s(h?.id)) return undefined;
  let osTypeId = 0;
  let osTypeName = "Unknown";
  if (osName) {
    for (const [re, id, caption] of OS_TYPE_IDS) {
      if (re.test(osName)) { osTypeId = id; osTypeName = caption; break; }
    }
  }
  return prune({
    type_id: 0,
    type: "Unknown",
    hostname,
    uid: s(h?.id),
    ip: ips[0],
    mac: macs[0],
    os: osName ? { name: osName, version: s(h?.os?.version), type_id: osTypeId, type: osTypeName } : undefined,
  });
}

/** OCSF User object. `name` is what every consumer joins on; keep domain/uid. */
function buildUser(name?: string, domain?: string, uid?: string, extra?: Json): Json | undefined {
  if (!name && !uid && !extra) return undefined;
  const u: Json = { name, domain, uid, ...(extra ?? {}) };
  const pruned = prune(u);
  return Object.keys(pruned).length ? pruned : undefined;
}

/**
 * OCSF Actor — WHO performed the action.
 *
 * For Windows the actor is SubjectUserName (ECS user.name / user.effective) and
 * the OBJECT is TargetUserName (ECS user.target); conflating the two is the most
 * common mapping bug in the wild, and it inverts every "who touched this account"
 * investigation.
 */
function buildActor(v: RowView, opts?: { includeProcess?: boolean }): Json | undefined {
  const np = v.np;
  const actorName = s(np.user?.effective?.name) ?? s(np.user?.name) ?? s(v.row.user) ?? v.cloud?.actorName;
  const actorDomain = s(np.user?.effective?.domain) ?? s(np.user?.domain);
  const actorUid = s(np.user?.id) ?? v.cloud?.actorUid;
  const user = buildUser(actorName, actorDomain, actorUid, s(np.user?.email) ? { email_addr: s(np.user?.email) } : undefined);
  const proc = opts?.includeProcess === false ? undefined : buildProcess(np.process?.parent ?? np.process, np);
  const actor = prune({
    user,
    process: proc,
    session: v.cloud?.actorSessionIssuer ? { issuer: v.cloud.actorSessionIssuer } : undefined,
  });
  return Object.keys(actor).length ? actor : undefined;
}

/**
 * Which endpoint owns the flat `security_logs.port` column?
 *
 * logNormalizer fills that column with `dstPort ?? srcPort` — it is the
 * DESTINATION port whenever the source gave us one, which is nearly always. The
 * original shim always attached it to src_endpoint, so an ssh event to port 22
 * exported as "source port 22": a lake query for traffic TO 22 missed it and a
 * query for traffic FROM 22 falsely matched it. Attach it to the destination
 * when we have a destination to attach it to, and only fall back to the source
 * endpoint when the destination is entirely unknown (then it is the only
 * endpoint in the record, and dropping the port would lose it outright).
 */
function flatPortOwner(v: RowView): "src" | "dst" | null {
  if (int(v.row.port) === undefined) return null;
  if (v.np.destination?.port !== undefined || v.np.source?.port !== undefined) return null; // the tree already said
  return v.dstIp ? "dst" : "src";
}

function buildSrcEndpoint(v: RowView): Json | undefined {
  const ep = prune({
    ip: v.srcIp,
    port: v.srcPort ?? (flatPortOwner(v) === "src" ? int(v.row.port) : undefined),
    hostname: s(v.np.source?.hostname),
    domain: s(v.np.source?.domain),
    mac: s(v.np.source?.mac),
    location: s(v.np.source?.geo?.country_iso_code)
      ? prune({ country: s(v.np.source?.geo?.country_iso_code), city: s(v.np.source?.geo?.city_name) })
      : undefined,
  });
  return Object.keys(ep).length ? ep : undefined;
}

function buildDstEndpoint(v: RowView): Json | undefined {
  const ep = prune({
    ip: v.dstIp,
    port: int(v.np.destination?.port) ?? (flatPortOwner(v) === "dst" ? int(v.row.port) : undefined),
    hostname: s(v.np.destination?.hostname),
    domain: s(v.np.destination?.domain),
    mac: s(v.np.destination?.mac),
    location: s(v.np.destination?.geo?.country_iso_code)
      ? prune({ country: s(v.np.destination?.geo?.country_iso_code) })
      : undefined,
  });
  return Object.keys(ep).length ? ep : undefined;
}

const DIRECTION_IDS: Record<string, { id: number; name: string }> = strDict({
  inbound: { id: 1, name: "Inbound" }, ingress: { id: 1, name: "Inbound" }, in: { id: 1, name: "Inbound" },
  outbound: { id: 2, name: "Outbound" }, egress: { id: 2, name: "Outbound" }, out: { id: 2, name: "Outbound" },
  internal: { id: 3, name: "Lateral" }, lateral: { id: 3, name: "Lateral" }, east_west: { id: 3, name: "Lateral" },
});

function buildConnectionInfo(v: RowView): Json | undefined {
  const proto = lc(v.protocol);
  const dir = DIRECTION_IDS[lc(s(v.np.network?.direction))];
  const ci = prune({
    uid: s(v.np.network?.community_id),
    protocol_name: proto || undefined,
    protocol_num: proto ? PROTOCOL_NUMS[proto] : undefined,
    // 4 = IPv4, 6 = IPv6 (OCSF reuses the IP version numbers).
    protocol_ver_id: v.srcIp || v.dstIp ? ((v.srcIp ?? v.dstIp ?? "").includes(":") ? 6 : 4) : undefined,
    direction_id: dir?.id,
    direction: dir?.name,
  });
  return Object.keys(ci).length ? ci : undefined;
}

function buildTraffic(v: RowView): Json | undefined {
  const t = prune({
    bytes: num(v.np.network?.bytes),
    packets: num(v.np.network?.packets),
    bytes_out: num(v.np.source?.bytes),
    bytes_in: num(v.np.destination?.bytes),
    packets_out: num(v.np.source?.packets),
    packets_in: num(v.np.destination?.packets),
  });
  return Object.keys(t).length ? t : undefined;
}

/**
 * Short verbs need an explicit boundary or they match inside longer words, and a
 * mis-fired disposition is a false statement about whether traffic was blocked.
 * Real examples this prevents: "create-account" matching `count` → "Count",
 * "login" matching `log` → "Logged", "advantage" matching `tag` → "Tagged".
 *
 * The boundary is [^a-z] rather than \b because vendor action strings are full of
 * underscores and hyphens ("TCP_DENIED", "fw-action"); \b treats "_" as a word
 * character and would fail to match the very strings we care most about.
 */
function boundedWord(...words: string[]): RegExp {
  return new RegExp(`(?:^|[^a-z])(?:${words.join("|")})(?:[^a-z]|$)`);
}

// action_id: 0 Unknown, 1 Allowed, 2 Denied, 99 Other (security_control profile).
// disposition_id is the fine-grained verdict from the same profile.
const DISPOSITIONS: Array<[RegExp, number, string, number]> = [
  // [match, disposition_id, disposition caption, action_id]
  [/(quarantin)/, 3, "Quarantined", 2],
  [/(isolat)/, 4, "Isolated", 2],
  [/(delete|remov)/, 5, "Deleted", 2],
  [/(drop|discard)/, 6, "Dropped", 2],
  [/(restor)/, 9, "Restored", 1],
  [boundedWord("reset", "rst"), 21, "Reset", 2],
  [/(challenge|captcha)/, 23, "Challenge", 2],
  [/(revoke)/, 24, "Access Revoked", 2],
  [/(reject|refus)/, 25, "Rejected", 2],
  [/(unauthoriz|forbidden)/, 26, "Unauthorized", 2],
  [/(deny|denied|block|blocked|prevent)/, 2, "Blocked", 2],
  [/(alert)/, 19, "Alert", 99],
  [/(detect)/, 15, "Detected", 99],
  [boundedWord("tag", "tagged"), 18, "Tagged", 99],
  [boundedWord("count", "counted"), 20, "Count", 99],
  [/(no.?action|none)/, 16, "No Action", 99],
  [boundedWord("log", "logged", "logging", "audit", "audited", "monitor", "monitored"), 17, "Logged", 99],
  [/(allow|accept|permit|success|granted)/, 1, "Allowed", 1],
  [boundedWord("pass", "passed", "open", "opened"), 1, "Allowed", 1],
];

const ACTION_NAMES: Record<number, string> = { 0: "Unknown", 1: "Allowed", 2: "Denied", 99: "Other" };

function buildDisposition(v: RowView): { disposition_id: number; disposition: string; action_id: number; action: string } | undefined {
  const t = `${v.action ?? ""} ${lc(s(v.np.event?.action) ?? "")}`.trim();
  if (!t) return undefined;
  for (const [re, dispId, dispName, actionId] of DISPOSITIONS) {
    if (re.test(t)) {
      return { disposition_id: dispId, disposition: dispName, action_id: actionId, action: ACTION_NAMES[actionId] };
    }
  }
  return undefined;
}

// ── status ───────────────────────────────────────────────────────────────────

interface StatusPick { status_id: number; status: string; status_code?: string; status_detail?: string; }

const STATUS_OK_WORDS = boundedWord("ok", "pass", "passed");

/**
 * status_id: Success / Failure / Unknown.
 *
 * Order matters: an explicit ECS outcome beats a Windows event id beats the
 * vendor's action word beats a text heuristic. Never returns "Success" as a
 * default — an unknown outcome recorded as success is how a failed-logon storm
 * disappears from a dashboard.
 */
function deriveStatus(v: RowView): StatusPick | undefined {
  const eventData = isObj(v.np.winlog?.event_data) ? (v.np.winlog!.event_data as Record<string, string>) : {};
  const detail = s(eventData.FailureReason) ?? s(eventData.Status) ?? s(eventData.SubStatus);

  const outcome = v.outcome;
  if (outcome === "success") return { status_id: 1, status: "Success", status_detail: detail };
  if (outcome === "failure") return { status_id: 2, status: "Failure", status_code: s(eventData.Status), status_detail: detail };

  if (v.eventId !== undefined) {
    if ([4624, 4634, 4647, 4648, 4672, 4768, 4769, 4770, 4776].includes(v.eventId)) return { status_id: 1, status: "Success" };
    if ([4625, 4771, 4777, 4820, 4822, 4823].includes(v.eventId)) {
      return { status_id: 2, status: "Failure", status_code: s(eventData.Status), status_detail: detail };
    }
  }

  if (v.cloud) {
    if (v.cloud.errorCode) return { status_id: 2, status: "Failure", status_code: v.cloud.errorCode, status_detail: v.cloud.errorMessage };
    // Only when the provider's own schema makes silence mean success (CloudTrail,
    // GCP audit). For a provider that does not, we fall through and leave the
    // status off rather than claiming an outcome the record never carried.
    if (v.cloud.operation && v.cloud.successAsserted) return { status_id: 1, status: "Success" };
  }

  const t = `${v.action ?? ""} ${lc(s(v.np.event?.action) ?? "")}`.trim();
  if (t) {
    if (/(fail|denied|deny|block|reject|refus|error|invalid|unauthoriz|forbidden|drop)/.test(t)) return { status_id: 2, status: "Failure" };
    // "ok" and "pass" need boundaries: they live inside "revoked", "token" and
    // "bypassed", and reporting a revocation as a SUCCESS status inverts it.
    if (/(success|allow|accept|permit|granted)/.test(t) || STATUS_OK_WORDS.test(t)) return { status_id: 1, status: "Success" };
  }

  if (/(failed password|authentication failure|invalid user|failed to authenticate|login failed|logon failed|access denied)/.test(v.probe)) {
    return { status_id: 2, status: "Failure" };
  }
  if (/(accepted (password|publickey|keyboard-interactive)|session opened for user|successful login)/.test(v.probe)) {
    return { status_id: 1, status: "Success" };
  }
  return undefined;
}

// ── auth protocol / logon type ───────────────────────────────────────────────

// auth_protocol_id (OCSF): 1 NTLM, 2 Kerberos, 3 Digest, 4 OpenID, 5 SAML,
// 6 OAUTH 2.0, 7 PAP, 8 CHAP, 9 EAP, 10 RADIUS, 99 Other.
const AUTH_PROTOCOLS: Record<string, { id: number; name: string }> = {
  ntlm: { id: 1, name: "NTLM" }, ntlmssp: { id: 1, name: "NTLM" },
  kerberos: { id: 2, name: "Kerberos" },
  digest: { id: 3, name: "Digest" },
  openid: { id: 4, name: "OpenID" }, oidc: { id: 4, name: "OpenID" },
  saml: { id: 5, name: "SAML" },
  oauth: { id: 6, name: "OAUTH 2.0" }, oauth2: { id: 6, name: "OAUTH 2.0" }, "oauth 2.0": { id: 6, name: "OAUTH 2.0" },
  pap: { id: 7, name: "PAP" }, chap: { id: 8, name: "CHAP" }, eap: { id: 9, name: "EAP" },
  radius: { id: 10, name: "RADIUS" },
};

/** Word-bounded matcher per protocol key, precomputed (deriveAuthProtocol is hot). */
const AUTH_PROTOCOL_PATTERNS: Record<string, RegExp> = (() => {
  const out: Record<string, RegExp> = {};
  for (const key of Object.keys(AUTH_PROTOCOLS)) {
    out[key] = new RegExp(`(?:^|[^a-z0-9])${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:[^a-z0-9]|$)`);
  }
  return out;
})();

function deriveAuthProtocol(v: RowView): { auth_protocol_id: number; auth_protocol?: string } | undefined {
  const eventData = isObj(v.np.winlog?.event_data) ? (v.np.winlog!.event_data as Record<string, string>) : {};
  const pkg = lc(s(eventData.AuthenticationPackageName) ?? s(eventData.LmPackageName) ?? s(eventData.PackageName));
  for (const [key, val] of Object.entries(AUTH_PROTOCOLS)) {
    if (pkg.includes(key)) return { auth_protocol_id: val.id, auth_protocol: val.name };
  }
  if (v.eventId !== undefined) {
    if ([4768, 4769, 4770, 4771].includes(v.eventId)) return { auth_protocol_id: 2, auth_protocol: "Kerberos" };
    if (v.eventId === 4776) return { auth_protocol_id: 1, auth_protocol: "NTLM" };
  }
  // Free-text scan, LAST and word-bounded. "pap", "chap" and "eap" are three,
  // four and three letters long and occur inside "papercut", "chapter" and
  // "cheap"; an unbounded `includes` over a log message labelled ordinary English
  // prose as a PAP authentication.
  const hay = `${lc(v.protocol)} ${lc(s(v.np.event?.dataset) ?? "")} ${v.probe}`;
  for (const [key, val] of Object.entries(AUTH_PROTOCOLS)) {
    if (AUTH_PROTOCOL_PATTERNS[key].test(hay)) return { auth_protocol_id: val.id, auth_protocol: val.name };
  }
  // SSH is not in the OCSF enum. 99 "Other" WITH the free-text name is the
  // schema-sanctioned way to say so; inventing a nearby id would be a lie.
  if (/(^|\W)(ssh|sshd)(\W|$)/.test(hay)) return { auth_protocol_id: 99, auth_protocol: "SSH" };
  if (/(^|\W)(ldap)(\W|$)/.test(hay)) return { auth_protocol_id: 99, auth_protocol: "LDAP" };
  return undefined;
}

/** OCSF logon_type_id reuses the Windows numbering for 2-13. */
const OCSF_LOGON_TYPES: Record<number, string> = {
  0: "Unknown", 2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock",
  8: "NetworkCleartext", 9: "NewCredentials", 10: "RemoteInteractive",
  11: "CachedInteractive", 12: "CachedRemoteInteractive", 13: "CachedUnlock", 99: "Other",
};

function deriveLogonType(v: RowView): { logon_type_id: number; logon_type?: string } | undefined {
  const raw = int(v.np.winlog?.logon_type);
  if (raw === undefined) return undefined;
  const caption = OCSF_LOGON_TYPES[raw];
  if (caption) return { logon_type_id: raw, logon_type: caption };
  // Windows type 1 ("System"/legacy) has no OCSF id. Preserve the vendor's own
  // label under 99 rather than snapping it to a neighbouring type.
  return { logon_type_id: 99, logon_type: s(v.np.winlog?.logon_type_name) ?? `Windows type ${raw}` };
}

// ── MITRE ATT&CK ─────────────────────────────────────────────────────────────

const TECHNIQUE_RE = /^(T\d{4})(?:\.(\d{3}))?$/i;

/**
 * OCSF Attack objects from ExSIEM technique ids ("T1566", "T1566.001").
 *
 * OCSF splits technique and sub-technique into separate objects; emitting
 * `technique.uid = "T1566.001"` (the naive mapping) means a consumer grouping by
 * technique sees a distinct bucket per sub-technique and every ATT&CK heat map is
 * wrong. Names are only attached when the id we hold matches the id the name came
 * from — an unverified name is worse than none.
 */
export function buildAttacks(techniqueIds: string[], np?: NormalizedPayload): Json[] {
  const out: Json[] = [];
  const seen = new Set<string>();
  const tacticName = s(np?.threat?.tactic?.name);
  const tacticUid = s(np?.threat?.tactic?.id);
  const knownTechId = s(np?.threat?.technique?.id)?.toUpperCase();
  const knownTechName = s(np?.threat?.technique?.name);
  const knownSubId = s(np?.threat?.technique?.subtechnique?.id)?.toUpperCase();
  const knownSubName = s(np?.threat?.technique?.subtechnique?.name);

  // Collapse a bare parent id that is already covered by one of its own
  // sub-techniques. ExSIEM assembles the id list from two sources (the alert's
  // mitreTechniqueIds column and threat.technique in the ECS tree), so "T1059"
  // and "T1059.001" routinely both appear — and since an OCSF Attack object for
  // T1059.001 ALREADY carries technique.uid "T1059", emitting the bare one too
  // produces a duplicate that double-counts the technique in every ATT&CK
  // coverage rollup built on the export.
  const coveredBases = new Set<string>();
  for (const raw of techniqueIds) {
    const m = TECHNIQUE_RE.exec(String(raw).trim());
    if (m && m[2]) coveredBases.add(m[1].toUpperCase());
  }

  for (const raw of techniqueIds) {
    const m = TECHNIQUE_RE.exec(String(raw).trim());
    if (!m) continue;
    const base = m[1].toUpperCase();
    const sub = m[2];
    const full = sub ? `${base}.${sub}` : base;
    if (seen.has(full)) continue;
    if (!sub && coveredBases.has(base)) continue;
    seen.add(full);

    const attack: Json = {
      technique: prune({
        uid: base,
        name: knownTechId === base ? knownTechName : (knownTechId === full ? knownTechName : undefined),
        src_url: `https://attack.mitre.org/techniques/${base}/`,
      }),
    };
    if (sub) {
      attack.sub_technique = prune({
        uid: full,
        name: knownSubId === full ? knownSubName : (knownTechId === full ? knownTechName : undefined),
        src_url: `https://attack.mitre.org/techniques/${base}/${sub}/`,
      });
    }
    if (tacticName || tacticUid) {
      attack.tactic = prune({
        uid: tacticUid,
        name: tacticName,
        src_url: tacticUid ? `https://attack.mitre.org/tactics/${tacticUid}/` : undefined,
      });
    }
    // `version` is the ATT&CK catalogue version. We do not track it, and guessing
    // it would let a consumer resolve an id against the wrong catalogue.
    out.push(attack);
  }
  return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// The mapper
// ─────────────────────────────────────────────────────────────────────────────

export interface ToOcsfOptions {
  /**
   * Also emit the flat top-level aliases the original shim produced
   * (`url`, `query`, `process`, `file`, `http_request`, `device`, `cloud`) on
   * classes where OCSF nests them. Default TRUE: existing ExSIEM consumers and
   * the pinned export tests read those paths. Set false for a strict,
   * schema-only document destined for a validating lake.
   */
  legacyAliases?: boolean;
  /** Pre-computed classification (skips re-deriving it). */
  classification?: OcsfClassification;
  productName?: string;
  vendorName?: string;
  /** Epoch millis the record was written by ExSIEM, for metadata.logged_time. */
  loggedTimeMs?: number;
}

/**
 * Map one ExSIEM row (security log, alert, or offense) to an OCSF 1.1 event.
 * Total: never throws, whatever shape the row is in.
 */
export function toOcsfEvent(row: OcsfSourceRow, opts: ToOcsfOptions = {}): Json {
  try {
    return buildEvent(row, opts);
  } catch {
    // A mapping bug must not take down an export of 10k records. Emit the base
    // envelope with what we can read without touching the tree, so the record is
    // still accounted for downstream rather than vanishing.
    const cls = OCSF_CLASSES[CLASS_DETECTION_FINDING];
    const r = (row ?? {}) as Json;
    const timeMs = toEpochMs(r.timestamp ?? r.detectedAt ?? r.createdAt);
    // severity_id is a required attribute and a plain table lookup on a column we
    // have already read cannot be what threw, so read it here rather than
    // publishing "Unknown" for a record whose severity we do know. A degraded
    // record that still triages correctly is worth a great deal more than one
    // that lands at the bottom of every severity-ordered queue.
    const sevId = LEVEL_SEVERITY[lc(s(r.level))] ?? ALERT_SEVERITY[lc(s(r.severity))] ?? 0;
    return prune({
      class_uid: cls.classUid, class_name: cls.className,
      category_uid: cls.categoryUid, category_name: cls.categoryName,
      activity_id: 0, activity_name: "Unknown",
      type_uid: cls.classUid * 100, type_name: `${cls.className}: Unknown`,
      severity_id: sevId, severity: SEVERITY_NAMES[sevId] ?? "Unknown",
      status_id: 99, status: "Other",
      status_detail: "ExSIEM OCSF mapping failed for this record; fields other than the envelope are unavailable.",
      time: timeMs,
      message: s(r.message) ?? "",
      metadata: { version: OCSF_SCHEMA_VERSION, product: { name: BRAND_PRODUCT, vendor_name: BRAND_VENDOR }, uid: s(r.id) },
      observables: [],
      finding_info: { uid: s(r.id), title: s(r.message)?.slice(0, 256) ?? "Unmapped ExSIEM record" },
      // Without this the degraded record ALSO loses its ExSIEM identity: re-import
      // would file it under "detection" at severity Unknown and the operator would
      // have no way to find the rows that hit this path. `unmapped` is read
      // straight back by fromOcsfEvent, and the classification string is the
      // marker to search the lake for ("exsiem_classification":"P99.mapping-error").
      unmapped: prune({
        exsiem_category: s(r.category),
        exsiem_level: s(r.level),
        exsiem_classification: "P99.mapping-error",
        threat_score: num(r.threatScore),
        protocol: s(r.protocol),
        action: s(r.action),
      }),
    });
  }
}

function buildEvent(row: OcsfSourceRow, opts: ToOcsfOptions): Json {
  const legacy = opts.legacyAliases !== false;
  const v = buildView(row);
  const cls = opts.classification ?? classifyOcsf(row, v);
  const obs = new Observables();
  const profiles = new Set<string>();

  const sev = deriveSeverity(v);
  const status = deriveStatus(v);

  const ev: Json = {
    class_uid: cls.classUid,
    class_name: cls.className,
    category_uid: cls.categoryUid,
    category_name: cls.categoryName,
    activity_id: cls.activityId,
    activity_name: cls.activityName,
    type_uid: cls.typeUid,
    type_name: cls.typeName,
    severity_id: sev.id,
    severity: sev.name,
    message: v.message,
    count: int(row.count),
  };
  if (v.timeMs !== undefined) ev.time = v.timeMs;
  if (status) Object.assign(ev, status);

  // Class-specific mapping fills in the primary objects and may declare profiles.
  switch (cls.classUid) {
    case CLASS_FILE_ACTIVITY: mapFileActivity(ev, v, obs, profiles); break;
    case CLASS_PROCESS_ACTIVITY: mapProcessActivity(ev, v, obs, profiles); break;
    case CLASS_KERNEL_ACTIVITY: mapKernelActivity(ev, v, obs, profiles); break;
    case CLASS_ACCOUNT_CHANGE: mapAccountChange(ev, v, obs, profiles); break;
    case CLASS_AUTHENTICATION: mapAuthentication(ev, v, obs, profiles); break;
    case CLASS_NETWORK_ACTIVITY: mapNetworkActivity(ev, v, obs, profiles); break;
    case CLASS_HTTP_ACTIVITY: mapHttpActivity(ev, v, obs, profiles, legacy); break;
    case CLASS_DNS_ACTIVITY: mapDnsActivity(ev, v, obs, profiles); break;
    case CLASS_API_ACTIVITY: mapApiActivity(ev, v, obs, profiles); break;
    case CLASS_VULNERABILITY_FINDING: mapVulnerabilityFinding(ev, v, obs, profiles); break;
    default:
      // Category 2 is Findings — 2001/2003/2005 share Detection Finding's shape.
      // Anything else here is a class we preserved from an import (P0) and have no
      // mapper for; it must NOT be given finding_info, because inventing a finding
      // around someone else's Device Inventory or Discovery event is the same lie
      // as reclassifying it.
      if (cls.categoryUid === 2) mapDetectionFinding(ev, v, obs, profiles);
      else mapGenericActivity(ev, v, obs, profiles);
      break;
  }

  // ── Cross-class enrichment ────────────────────────────────────────────────
  // IOCs have no first-class OCSF home outside a finding, but they are the whole
  // point of an ExSIEM record, so they always ride along as typed observables and
  // in `unmapped` (which is what fromOcsfEvent reads back).
  for (const ioc of v.iocs) obs.add("ioc", ioc, iocObservableType(ioc));

  // MITRE on a non-finding class comes from the security_control profile.
  if (cls.categoryUid !== 2 && v.mitre.length) {
    const attacks = buildAttacks(v.mitre, v.np);
    if (attacks.length) { ev.attacks = attacks; profiles.add(PROFILE_SECURITY_CONTROL); }
  }

  // Cloud context outside API Activity is the `cloud` profile.
  if (cls.classUid !== CLASS_API_ACTIVITY) {
    const cloud = buildCloudObject(v);
    if (cloud) { ev.cloud = cloud; profiles.add(PROFILE_CLOUD); }
  }

  // `device` on a class outside System Activity is the `host` profile.
  if (!ev.device) {
    const device = buildDevice(v);
    if (device) {
      ev.device = device;
      if (cls.categoryUid !== 1) profiles.add(PROFILE_HOST);
      obs.add("device.hostname", device.hostname, OBS.HOSTNAME);
    }
  }

  // Endpoint/user observables are added by the class mappers where they are
  // primary; this catches the classes where they are merely present.
  if (ev.src_endpoint?.ip) obs.add("src_endpoint.ip", ev.src_endpoint.ip, OBS.IP);
  if (ev.dst_endpoint?.ip) obs.add("dst_endpoint.ip", ev.dst_endpoint.ip, OBS.IP);
  if (ev.actor?.user?.name) obs.add("actor.user.name", ev.actor.user.name, OBS.USER_NAME);
  if (ev.user?.name) obs.add("user.name", ev.user.name, OBS.USER_NAME);

  ev.metadata = prune({
    version: OCSF_SCHEMA_VERSION,
    // OCSF `vendor_name` is the ORGANISATION that publishes the product, not the
    // product. It carried "ExSIEM" for both, so every exported event named ExSIEM
    // as its own vendor and no consumer could group by publisher.
    product: {
      name: opts.productName ?? BRAND_PRODUCT,
      vendor_name: opts.vendorName ?? BRAND_VENDOR,
      feature: s(row.source) ? { name: s(row.source) } : undefined,
    },
    uid: s(row.id),
    log_name: s(row.source),
    log_provider: s(v.np.event?.provider) ?? s(v.np.event?.module),
    original_time: typeof row.timestamp === "string" ? row.timestamp : undefined,
    logged_time: opts.loggedTimeMs ?? toEpochMs(row.createdAt),
    profiles: profiles.size ? [...profiles] : undefined,
    event_code: s(v.np.event?.code) ?? (v.eventId !== undefined ? String(v.eventId) : undefined),
  });

  ev.unmapped = buildUnmapped(v, cls);
  const pruned = prune(ev) as Json;
  // observables is emitted even when empty: consumers (and ExSIEM's own import
  // path) index it unconditionally, and an absent array is a runtime TypeError
  // for them where an empty one is simply "no indicators".
  pruned.observables = obs.list();
  return pruned;
}

function deriveSeverity(v: RowView): { id: number; name: string } {
  // `level` is the security_logs column; `severity` is the alerts column. Neither
  // is authoritative for the other, so try them in that order and fall to 0.
  const byLevel = LEVEL_SEVERITY[v.levelRaw];
  if (byLevel !== undefined) return { id: byLevel, name: SEVERITY_NAMES[byLevel] };
  const bySeverity = ALERT_SEVERITY[lc(s(v.row.severity))];
  if (bySeverity !== undefined) return { id: bySeverity, name: SEVERITY_NAMES[bySeverity] };
  return { id: 0, name: SEVERITY_NAMES[0] };
}

function buildCloudObject(v: RowView): Json | undefined {
  const c = v.cloud;
  const npc = v.np.cloud;
  const provider = c?.provider ?? s(npc?.provider);
  if (!provider) return undefined;
  return prune({
    provider,
    region: c?.region ?? s(npc?.region),
    account: (c?.accountUid ?? s(npc?.account?.id)) ? { uid: c?.accountUid ?? s(npc?.account?.id), name: s(npc?.account?.name) } : undefined,
    project_uid: c?.projectUid ?? s(npc?.project?.id),
    zone: c?.zone,
  });
}

/**
 * Everything OCSF has no home for. This block is what makes the round trip
 * loss-free, and it is also the audit trail for HOW an event was classified —
 * `exsiem_classification` names the precedence rule that fired, so an operator
 * looking at a surprising class_uid in their lake can see why without re-running
 * anything.
 */
function buildUnmapped(v: RowView, cls: OcsfClassification): Json {
  const imported = isObj(v.importedOcsf?.unmapped) ? (v.importedOcsf!.unmapped as Json) : {};
  const out: Json = {
    ...imported,
    exsiem_category: s(v.row.category),
    exsiem_level: EXSIEM_LEVELS.has(v.levelRaw) ? v.levelRaw : (s(v.row.level) ?? undefined),
    exsiem_classification: cls.rule,
    threat_score: num(v.row.threatScore),
    iocs: v.iocs.length ? v.iocs : undefined,
    protocol: s(v.row.protocol),
    action: s(v.row.action),
  };
  if (v.np.winlog?.event_id !== undefined) out.winlog_event_id = int(v.np.winlog.event_id);
  if (s(v.np.registry?.key)) out.registry_key = s(v.np.registry?.key);
  if (s(v.np.rule?.id) && !out.rule_id) out.rule_id = s(v.np.rule?.id);
  return prune(out);
}

// ── Per-class mappers ────────────────────────────────────────────────────────

type Mapper = (ev: Json, v: RowView, obs: Observables, profiles: Set<string>) => void;

const addSecurityControl: Mapper = (ev, v, _obs, profiles) => {
  const disp = buildDisposition(v);
  if (disp) { Object.assign(ev, disp); profiles.add(PROFILE_SECURITY_CONTROL); }
};

const mapFileActivity: Mapper = (ev, v, obs, profiles) => {
  const file = buildFile(v.np);
  if (file) {
    ev.file = file;
    obs.add("file.name", file.name, OBS.FILE_NAME);
    obs.add("file.path", file.path, OBS.FILE_NAME);
    for (const fp of arr(file.hashes)) obs.add("file.hashes.value", fp?.value, OBS.FILE_HASH);
  }
  ev.actor = buildActor(v);
  ev.device = buildDevice(v);
  if (ev.actor?.process?.name) obs.add("actor.process.name", ev.actor.process.name, OBS.PROCESS_NAME);
  addSecurityControl(ev, v, obs, profiles);
};

const mapProcessActivity: Mapper = (ev, v, obs, profiles) => {
  // OCSF splits the two processes: `process` is the one this event is ABOUT,
  // `actor.process` is the one that caused it (the parent, for a Launch).
  const target = buildProcess(v.np.process, v.np);
  if (target) {
    ev.process = target;
    obs.add("process.name", target.name, OBS.PROCESS_NAME);
    obs.add("process.cmd_line", target.cmd_line, OBS.OTHER);
    for (const fp of arr(target.file?.hashes)) obs.add("process.file.hashes.value", fp?.value, OBS.FILE_HASH);
  }
  const parent = buildProcess(v.np.process?.parent, v.np);
  ev.actor = prune({
    user: buildUser(s(v.np.user?.effective?.name) ?? s(v.np.user?.name) ?? s(v.row.user), s(v.np.user?.domain), s(v.np.user?.id)),
    process: parent,
  });
  if (!Object.keys(ev.actor).length) delete ev.actor;
  ev.device = buildDevice(v);
  addSecurityControl(ev, v, obs, profiles);
};

const mapKernelActivity: Mapper = (ev, v, obs, profiles) => {
  // OCSF Kernel Activity is about a kernel OBJECT (driver, module, mutex…). We
  // only ever have the thing the vendor named, so populate name/path from the
  // best available source and leave `type_id` off rather than guessing a kind —
  // validateOcsfEvent will report the gap honestly instead of us papering it over.
  const name = s(v.np.file?.name) ?? s(v.np.process?.name) ?? s(v.np.registry?.key);
  const path = s(v.np.file?.path) ?? s(v.np.process?.executable) ?? s(v.np.registry?.path);
  if (name || path) ev.kernel = prune({ name, path });
  ev.actor = buildActor(v);
  ev.device = buildDevice(v);
  addSecurityControl(ev, v, obs, profiles);
};

/** Windows Security event ids whose TargetUserName is a GROUP, not an account. */
const WINLOG_GROUP_MEMBERSHIP_IDS = [4732, 4733, 4728, 4729, 4756, 4757];

/**
 * The account named by a Windows group-membership record.
 *
 * On 4732/4728 (and friends) Windows inverts its usual convention: TargetUserName
 * is the GROUP and MemberName is the account that was added or removed —
 * typically as a distinguished name, "CN=jdoe,CN=Users,DC=corp,DC=local".
 *
 * The previous mapping read MemberName only as a boolean gate and then emitted
 * the GROUP as `user.name` AND as `user.groups[0].name`, so the exported event
 * said "the group Domain Admins was changed, and it is a member of itself" and
 * the account that was actually added to Domain Admins — the only fact anyone
 * exports this event for — was dropped on the floor.
 */
function winlogGroupMember(v: RowView): { name?: string; dn?: string; uid?: string } | undefined {
  if (v.eventId === undefined || !WINLOG_GROUP_MEMBERSHIP_IDS.includes(v.eventId)) return undefined;
  const raw = s(v.np.winlog?.event_data?.MemberName);
  const uid = s(v.np.winlog?.event_data?.MemberSid);
  if (!raw && !uid) return undefined;
  // "CN=jdoe,CN=Users,DC=…" → "jdoe". A DN is not a user name, and joining a lake
  // table on the DN form never matches the same account seen through any other
  // record, so keep the DN too (User.ldap_person.ldap_dn) rather than discarding it.
  const cn = raw && /^cn=/i.test(raw) ? raw.split(",")[0].slice(3).trim() : undefined;
  return { name: cn || raw, dn: cn ? raw : undefined, uid };
}

const mapAccountChange: Mapper = (ev, v, obs, _profiles) => {
  // `user` is the account being CHANGED (Windows TargetUserName), `actor.user` is
  // who changed it (SubjectUserName). Inverting these breaks every "who created
  // this account" query, and it is the single most common OCSF mapping error.
  const member = winlogGroupMember(v);
  const groupName = member ? s(v.np.winlog?.event_data?.TargetUserName) ?? v.targetUser : undefined;
  // On a group-membership record `v.targetUser` is the GROUP (it comes from
  // TargetUserName), so it must NOT be the fallback when the member could not be
  // named — a member we only have a SID for is recorded by SID, not by silently
  // substituting the group and re-creating the inversion this branch fixes.
  const targetName = member
    ? member.name
    : (v.targetUser ?? v.cloud?.targetPrincipal ?? v.cloud?.resources?.[0]?.name ?? s(v.row.user));
  const extra: Json = {};
  if (groupName) extra.groups = [prune({ name: groupName })];
  if (member?.dn) extra.ldap_person = { ldap_dn: member.dn };
  ev.user = buildUser(
    targetName,
    member ? undefined : v.targetDomain,
    member?.uid ?? s(v.np.user?.target?.id),
    Object.keys(extra).length ? extra : undefined,
  );
  ev.actor = buildActor(v, { includeProcess: false });
  ev.device = buildDevice(v);
  obs.add("user.name", ev.user?.name, OBS.USER_NAME);
  const src = buildSrcEndpoint(v);
  if (src) ev.src_endpoint = src;
};

const mapAuthentication: Mapper = (ev, v, obs, _profiles) => {
  // The authenticating principal. Windows puts it in TargetUserName for 4624/4625
  // (the SUBJECT there is the machine account requesting the logon), which is why
  // target wins over user.name for this class specifically.
  const principal = v.targetUser ?? v.userName ?? v.cloud?.actorName ?? s(v.row.user);
  ev.user = buildUser(principal, v.targetDomain ?? v.userDomain, s(v.np.user?.target?.id) ?? s(v.np.user?.id),
    s(v.np.user?.email) ? { email_addr: s(v.np.user?.email) } : undefined);
  obs.add("user.name", ev.user?.name, OBS.USER_NAME);

  const actor = buildActor(v, { includeProcess: true });
  if (actor) ev.actor = actor;

  const src = buildSrcEndpoint(v);
  if (src) { ev.src_endpoint = src; obs.add("src_endpoint.ip", src.ip, OBS.IP); }
  const dst = buildDstEndpoint(v);
  if (dst) { ev.dst_endpoint = dst; obs.add("dst_endpoint.ip", dst.ip, OBS.IP); }

  const proto = deriveAuthProtocol(v);
  if (proto) Object.assign(ev, proto);
  const logon = deriveLogonType(v);
  if (logon) Object.assign(ev, logon);

  // is_cleartext: Windows logon type 8 is by definition a cleartext credential on
  // the wire — a fact worth surfacing rather than leaving encoded in an integer.
  if (logon?.logon_type_id === 8) ev.is_cleartext = true;
  if (v.eventId === 4648) ev.is_remote = true;

  const svc = s(v.np.winlog?.event_data?.ServiceName) ?? s(v.np.winlog?.event_data?.TargetServerName);
  if (svc) ev.service = { name: svc };
  const session = s(v.np.winlog?.event_data?.LogonGuid) ?? s(v.np.winlog?.event_data?.LogonId);
  if (session || v.cloud?.actorSessionIssuer) ev.session = prune({ uid: session, issuer: v.cloud?.actorSessionIssuer });
  const auth = s(v.np.winlog?.event_data?.LogonProcessName);
  if (auth) ev.logon_process = { name: auth };
};

const mapNetworkActivity: Mapper = (ev, v, obs, profiles) => {
  const src = buildSrcEndpoint(v);
  if (src) { ev.src_endpoint = src; obs.add("src_endpoint.ip", src.ip, OBS.IP); }
  const dst = buildDstEndpoint(v);
  if (dst) { ev.dst_endpoint = dst; obs.add("dst_endpoint.ip", dst.ip, OBS.IP); }
  const ci = buildConnectionInfo(v);
  if (ci) ev.connection_info = ci;
  const traffic = buildTraffic(v);
  if (traffic) ev.traffic = traffic;
  const actor = buildActor(v);
  if (actor) ev.actor = actor;
  addSecurityControl(ev, v, obs, profiles);
};

const mapHttpActivity = (ev: Json, v: RowView, obs: Observables, profiles: Set<string>, legacy: boolean): void => {
  const u = v.np.url;
  const urlObj = u ? prune({
    url_string: s(u.original) ?? s(u.full),
    hostname: s(u.domain) ?? s(v.np.destination?.domain) ?? s(v.np.destination?.hostname),
    path: s(u.path),
    query_string: s(u.query),
    scheme: s(u.scheme),
    port: int(u.port),
  }) : undefined;

  const req = prune({
    http_method: s(v.np.http?.request?.method)?.toUpperCase(),
    url: urlObj && Object.keys(urlObj).length ? urlObj : undefined,
    user_agent: s(v.np.user_agent?.original),
    referrer: s(v.np.http?.request?.referrer),
    version: s(v.np.http?.version),
    length: num(v.np.http?.request?.bytes) ?? num(v.np.http?.request?.body?.bytes),
  });
  if (Object.keys(req).length) ev.http_request = req;

  const code = int(v.np.http?.response?.status_code);
  if (code !== undefined) {
    ev.http_response = prune({ code, length: num(v.np.http?.response?.bytes) ?? num(v.np.http?.response?.body?.bytes) });
    // A 4xx/5xx IS the failure record for an HTTP transaction; deriveStatus has
    // no visibility into that, so set it here where the code is in hand.
    if (ev.status_id === undefined) {
      ev.status_id = code >= 400 ? 2 : 1;
      ev.status = STATUS_NAMES[ev.status_id];
    }
  }

  const src = buildSrcEndpoint(v);
  if (src) { ev.src_endpoint = src; obs.add("src_endpoint.ip", src.ip, OBS.IP); }
  const dst = buildDstEndpoint(v);
  if (dst) { ev.dst_endpoint = dst; obs.add("dst_endpoint.ip", dst.ip, OBS.IP); }
  const actor = buildActor(v);
  if (actor) ev.actor = actor;
  obs.add("http_request.url.url_string", urlObj?.url_string, OBS.URL);
  obs.add("http_request.url.hostname", urlObj?.hostname, OBS.HOSTNAME);

  // Backwards-compatible alias: the original shim published the URL at the top
  // level and ExSIEM's own consumers (and the pinned export test) read it there.
  // OCSF 1.1 nests it under http_request.url, which is what a validating lake
  // wants — so we emit both unless the caller asks for strict output.
  if (legacy && urlObj && Object.keys(urlObj).length) ev.url = urlObj;
  addSecurityControl(ev, v, obs, profiles);
};

// DNS RCODEs. OCSF spells some of them differently from the RFC mnemonics
// (SERVFAIL → ServError, FORMERR → FormError), so accept both spellings.
const DNS_RCODES: Record<string, { id: number; name: string }> = strDict({
  noerror: { id: 0, name: "NoError" }, "0": { id: 0, name: "NoError" },
  formerr: { id: 1, name: "FormError" }, formerror: { id: 1, name: "FormError" }, "1": { id: 1, name: "FormError" },
  servfail: { id: 2, name: "ServError" }, serverror: { id: 2, name: "ServError" }, "2": { id: 2, name: "ServError" },
  nxdomain: { id: 3, name: "NXDomain" }, "3": { id: 3, name: "NXDomain" },
  notimp: { id: 4, name: "NotImp" }, notimpl: { id: 4, name: "NotImp" }, "4": { id: 4, name: "NotImp" },
  refused: { id: 5, name: "Refused" }, "5": { id: 5, name: "Refused" },
  yxdomain: { id: 6, name: "YXDomain" }, "6": { id: 6, name: "YXDomain" },
  yxrrset: { id: 7, name: "YXRRSet" }, "7": { id: 7, name: "YXRRSet" },
  nxrrset: { id: 8, name: "NXRRSet" }, "8": { id: 8, name: "NXRRSet" },
  notauth: { id: 9, name: "NotAuth" }, "9": { id: 9, name: "NotAuth" },
  notzone: { id: 10, name: "NotZone" }, "10": { id: 10, name: "NotZone" },
});

const mapDnsActivity: Mapper = (ev, v, obs, profiles) => {
  const q = v.np.dns?.question;
  const hostname = s(q?.name);
  if (hostname || s(q?.type)) {
    ev.query = prune({ hostname, type: s(q?.type), class: s(q?.class) });
    obs.add("query.hostname", hostname, OBS.HOSTNAME);
  }

  const answers = arr(v.np.dns?.answers).slice(0, 64).map((a: any) => prune({
    // `rdata` is the required attribute of the OCSF DNS Answer object — the
    // answer's payload. ECS calls it `data`.
    rdata: s(a?.data) ?? s(a?.name),
    type: s(a?.type),
    class: s(a?.class),
    ttl: int(a?.ttl),
  })).filter((a) => Object.keys(a).length > 0);
  if (answers.length) {
    ev.answers = answers;
    for (const a of answers) obs.add("answers.rdata", a.rdata, iocObservableType(String(a.rdata ?? "")));
  }

  const rcodeRaw = lc(s(v.np.dns?.response_code) ?? "");
  const rcode = rcodeRaw ? DNS_RCODES[rcodeRaw] : undefined;
  if (rcode) {
    ev.rcode_id = rcode.id;
    ev.rcode = rcode.name;
    // OCSF's rcode enum has no "Unknown" member (0 is NoError), so a response
    // code we cannot resolve is left off entirely rather than defaulted to 0 —
    // defaulting would turn every unparsed failure into a successful lookup.
    if (ev.status_id === undefined) {
      ev.status_id = rcode.id === 0 ? 1 : 2;
      ev.status = STATUS_NAMES[ev.status_id];
    }
  } else if (rcodeRaw) {
    ev.rcode_id = 99;
    ev.rcode = s(v.np.dns?.response_code);
  }

  const src = buildSrcEndpoint(v);
  if (src) { ev.src_endpoint = src; obs.add("src_endpoint.ip", src.ip, OBS.IP); }
  const dst = buildDstEndpoint(v);
  if (dst) { ev.dst_endpoint = dst; obs.add("dst_endpoint.ip", dst.ip, OBS.IP); }
  const ci = buildConnectionInfo(v);
  if (ci) ev.connection_info = ci;
  const actor = buildActor(v);
  if (actor) ev.actor = actor;
  addSecurityControl(ev, v, obs, profiles);
};

const mapApiActivity: Mapper = (ev, v, obs, _profiles) => {
  const c = v.cloud;
  const operation = c?.operation ?? s(v.np.event?.action);
  ev.api = prune({
    operation,
    version: c?.version,
    service: (c?.service ?? s(v.np.cloud?.service?.name)) ? { name: c?.service ?? s(v.np.cloud?.service?.name) } : undefined,
    request: c?.requestUid ? { uid: c.requestUid } : undefined,
    response: (c?.errorCode || c?.errorMessage)
      ? prune({ error: c?.errorCode, message: c?.errorMessage })
      : undefined,
  });

  ev.actor = prune({
    user: buildUser(c?.actorName ?? v.userName, v.userDomain, c?.actorUid, c?.actorType ? { type: c.actorType } : undefined),
    session: c?.actorSessionIssuer ? { issuer: c.actorSessionIssuer } : undefined,
  });
  if (!Object.keys(ev.actor).length) delete ev.actor;

  // `cloud` is a REQUIRED attribute of API Activity (not the cloud profile).
  const cloud = buildCloudObject(v);
  if (cloud) ev.cloud = cloud;

  const resources = (c?.resources ?? []).map((r) => prune(r)).filter((r) => Object.keys(r).length > 0);
  const treeResource = v.np.cloud?.resource;
  if (!resources.length && isObj(treeResource) && (s(treeResource.id) || s(treeResource.name))) {
    resources.push(prune({ uid: s(treeResource.id), name: s(treeResource.name), type: s(treeResource.type) }));
  }
  if (resources.length) {
    ev.resources = resources;
    for (const r of resources) obs.add("resources.uid", r.uid, OBS.RESOURCE_UID);
  }

  const srcIp = c?.srcIp ?? v.srcIp;
  if (srcIp) {
    ev.src_endpoint = prune({ ip: srcIp, domain: s(v.np.source?.domain) });
    obs.add("src_endpoint.ip", srcIp, OBS.IP);
  }
  const ua = c?.userAgent ?? s(v.np.user_agent?.original);
  if (ua) ev.http_request = { user_agent: ua };
  obs.add("actor.user.name", ev.actor?.user?.name, OBS.USER_NAME);
};

/** Shared finding_info builder for 2002/2004. */
function buildFindingInfo(v: RowView, defaultTitle: string): Json {
  const title = s(v.row.title) ?? s(v.np.rule?.name) ?? s(v.row.ruleName) ?? (v.message ? v.message.slice(0, 256) : undefined) ?? defaultTitle;
  const ruleId = s(v.row.sourceRuleId) ?? s(v.row.correlationRuleId) ?? s(v.np.rule?.id);
  const ruleName = s(v.np.rule?.name) ?? s(v.row.ruleName);
  const attacks = buildAttacks(v.mitre, v.np);
  return prune({
    // `uid` is required. We never mint one: a synthetic uid would break dedupe on
    // the consumer side (the same finding re-exported would look like a new one).
    uid: s(v.row.id),
    title,
    desc: s(v.row.description) ?? (v.message && v.message !== title ? v.message : undefined),
    types: [s(v.row.category), s(v.np.rule?.category)].filter(Boolean),
    // Analytic type_id 1 = "Rule". That is literally what fired here.
    analytic: (ruleId || ruleName) ? prune({ uid: ruleId, name: ruleName, type_id: 1, type: "Rule" }) : undefined,
    attacks: attacks.length ? attacks : undefined,
    created_time: v.timeMs,
    first_seen_time: toEpochMs(v.row.firstSeenAt),
    last_seen_time: toEpochMs(v.row.lastSeenAt),
    related_events: arr(v.row.sourceLogIds).slice(0, 64).map((id) => prune({ uid: s(id) })).filter((e) => Object.keys(e).length),
    src_url: s(v.row.srcUrl),
  });
}

/**
 * Evidence artefacts for a finding: the telemetry the detection fired on. A
 * finding with no evidence forces the analyst back into the SIEM, which defeats
 * the point of exporting findings to a lake in the first place.
 */
function buildEvidences(v: RowView): Json[] {
  const e = prune({
    src_endpoint: buildSrcEndpoint(v),
    dst_endpoint: buildDstEndpoint(v),
    process: buildProcess(v.np.process, v.np),
    file: buildFile(v.np),
    actor: buildActor(v),
    query: s(v.np.dns?.question?.name) ? { hostname: s(v.np.dns?.question?.name) } : undefined,
    connection_info: buildConnectionInfo(v),
  });
  return Object.keys(e).length ? [e] : [];
}

/** confidence_id: 0 Unknown, 1 Low, 2 Medium, 3 High. */
function confidenceFrom(score: number | undefined): Json | undefined {
  if (score === undefined) return undefined;
  const pct = score <= 1 ? score * 100 : score;
  const id = pct >= 80 ? 3 : pct >= 50 ? 2 : pct > 0 ? 1 : 0;
  return { confidence_id: id, confidence: ["Unknown", "Low", "Medium", "High"][id], confidence_score: Math.round(pct) };
}

/** risk_level_id: 0 Info, 1 Low, 2 Medium, 3 High, 4 Critical. */
function riskFrom(threatScore: number | undefined): Json | undefined {
  if (threatScore === undefined) return undefined;
  // ExSIEM carries threat scores on two scales: security_logs.threat_score is
  // 0-100, alerts.threat_score is 0-10. Normalise before bucketing, or every
  // alert lands in "Info" and the whole risk column is useless.
  const pct = threatScore <= 10 ? threatScore * 10 : threatScore;
  const id = pct >= 90 ? 4 : pct >= 70 ? 3 : pct >= 40 ? 2 : pct >= 10 ? 1 : 0;
  return { risk_level_id: id, risk_level: ["Info", "Low", "Medium", "High", "Critical"][id], risk_score: Math.round(pct) };
}

const mapDetectionFinding: Mapper = (ev, v, obs, _profiles) => {
  ev.finding_info = buildFindingInfo(v, "ExSIEM detection");
  const evidences = buildEvidences(v);
  if (evidences.length) ev.evidences = evidences;
  Object.assign(ev, confidenceFrom(num(v.row.confidenceScore)) ?? {});
  Object.assign(ev, riskFrom(num(v.row.threatScore)) ?? {});
  const device = buildDevice(v);
  if (device) ev.device = device;
  const src = buildSrcEndpoint(v);
  if (src) { ev.src_endpoint = src; obs.add("src_endpoint.ip", src.ip, OBS.IP); }
  const dst = buildDstEndpoint(v);
  if (dst) { ev.dst_endpoint = dst; obs.add("dst_endpoint.ip", dst.ip, OBS.IP); }
  const actor = buildActor(v);
  if (actor) { ev.actor = actor; obs.add("actor.user.name", actor.user?.name, OBS.USER_NAME); }
  const proc = buildProcess(v.np.process, v.np);
  if (proc) { ev.process = proc; obs.add("process.name", proc.name, OBS.PROCESS_NAME); }
  const malwareName = s(v.np.threat?.indicator?.name);
  if (malwareName) ev.malware = [prune({ name: malwareName, classification_ids: undefined })];
  obs.add("finding_info.title", ev.finding_info?.title, OBS.OTHER);
};

/**
 * Fallback for a class we preserved from an import but carry no mapper for.
 *
 * Projects only the entities every OCSF class shares, and invents nothing. The
 * class-specific attributes of the original document (5001's `devices[]`, say)
 * are NOT reconstructed — ExSIEM's columns never stored them — so this is a
 * lossy re-export, but it is lossy in a way an operator can see (the class and
 * activity are intact and `unmapped.exsiem_classification` says P0.imported-class)
 * rather than one that rewrites the event into something it is not.
 */
const mapGenericActivity: Mapper = (ev, v, obs, profiles) => {
  const src = buildSrcEndpoint(v);
  if (src) { ev.src_endpoint = src; obs.add("src_endpoint.ip", src.ip, OBS.IP); }
  const dst = buildDstEndpoint(v);
  if (dst) { ev.dst_endpoint = dst; obs.add("dst_endpoint.ip", dst.ip, OBS.IP); }
  const actor = buildActor(v);
  if (actor) ev.actor = actor;
  const proc = buildProcess(v.np.process, v.np);
  if (proc) { ev.process = proc; obs.add("process.name", proc.name, OBS.PROCESS_NAME); }
  const file = buildFile(v.np);
  if (file) { ev.file = file; obs.add("file.name", file.name, OBS.FILE_NAME); }
  const device = buildDevice(v);
  if (device) ev.device = device;
  addSecurityControl(ev, v, obs, profiles);
};

const mapVulnerabilityFinding: Mapper = (ev, v, obs, _profiles) => {
  ev.finding_info = buildFindingInfo(v, "Vulnerability finding");
  const vuln = v.np.vulnerability;
  const cve = s(vuln?.id) ?? s(v.row.cve);
  const base = num(vuln?.score?.base);
  const entry = prune({
    cve: cve ? prune({
      uid: cve,
      cvss: base !== undefined ? [{ base_score: base, version: "3.1" }] : undefined,
    }) : undefined,
    title: s(v.row.title) ?? cve,
    desc: s(vuln?.description) ?? s(v.row.description),
    severity: s(vuln?.severity) ?? s(v.row.severity),
    references: arr(vuln?.reference).map((r) => s(r)).filter(Boolean),
    is_fix_available: typeof v.row.fixAvailable === "boolean" ? v.row.fixAvailable : undefined,
    vendor_name: s(v.np.rule?.author?.[0]),
  });
  // `vulnerabilities` is required for this class. We emit it only when we have
  // something real to put in it; an empty array would assert "no vulnerabilities"
  // on a vulnerability finding, which is worse than a validator warning.
  if (Object.keys(entry).length) ev.vulnerabilities = [entry];
  Object.assign(ev, riskFrom(num(v.row.threatScore)) ?? {});
  const device = buildDevice(v);
  if (device) ev.device = device;
  const resources = arr(v.cloud?.resources).map((r) => prune(r)).filter((r) => Object.keys(r).length);
  if (resources.length) ev.resources = resources;
  obs.add("vulnerabilities.cve.uid", cve, OBS.OTHER);
};

// ─────────────────────────────────────────────────────────────────────────────
// Import: OCSF → ExSIEM
// ─────────────────────────────────────────────────────────────────────────────

export interface ExsiemFromOcsf {
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  threatScore?: number;
  iocs?: string[];
  rawPayload: any;
  /**
   * ECS tree rebuilt from the OCSF entities. Optional on the wire, but it means
   * an imported OCSF event lands with the same shape as a natively-ingested one,
   * so detections and the UEBA/correlation engines see it identically.
   */
  normalizedPayload?: NormalizedPayload;
}

/**
 * Parse one OCSF event into an ExSIEM-normalized log. Never throws: a malformed
 * event still yields a usable (if sparse) record, because silently dropping an
 * event on import is the failure mode that loses data without telling anyone.
 */
export function fromOcsfEvent(input: unknown): ExsiemFromOcsf {
  const o: Json = isObj(input) ? input : {};
  const unmapped: Json = isObj(o.unmapped) ? o.unmapped : {};
  const classUid = int(o.class_uid);

  const category = s(unmapped.exsiem_category)
    ?? (classUid !== undefined ? CLASS_TO_EXSIEM_CATEGORY[classUid] : undefined)
    ?? "general";

  // Prefer the exact ExSIEM level we stashed on export (6 severity ids collapse
  // into 4 levels, so severity alone cannot round-trip warn vs. info reliably).
  // A stored level that is not one of the four canonical words is still real
  // information — "warning" (what normalizeLevel actually writes), "critical",
  // "emerg" — so it is bucketed through the same table the exporter used before
  // we fall back to severity_id. Without that step an event whose severity_id is
  // absent or 0 (the mapping-failure envelope, or a producer that omitted it)
  // imported as "info" while its own unmapped block said "warning": a silent
  // severity downgrade on exactly the records that already went wrong once.
  const storedLevel = lc(s(unmapped.exsiem_level));
  const sevId = int(o.severity_id);
  const storedSeverity = LEVEL_SEVERITY[storedLevel];
  const level: "error" | "warn" | "info" | "debug" = EXSIEM_LEVELS.has(storedLevel)
    ? (storedLevel as "error" | "warn" | "info" | "debug")
    : storedSeverity !== undefined
      ? SEVERITY_LEVEL[storedSeverity]
      : (SEVERITY_LEVEL[sevId !== undefined && sevId >= 0 && sevId <= 6 ? sevId : 0] ?? "info");

  const timeMs = toEpochMs(o.time) ?? toEpochMs(at(o, "metadata.logged_time"));

  const srcIp = s(at(o, "src_endpoint.ip"));
  const dstIp = s(at(o, "dst_endpoint.ip"));
  // The flat `port` column means `dstPort ?? srcPort` everywhere else in ExSIEM
  // (logNormalizer:648) — it is the DESTINATION port whenever one is known, which
  // is why the exporter attaches it to dst_endpoint. Reading src first inverted
  // that on the way back in: import an event with both ports and the ephemeral
  // client port landed in the column every "traffic to port N" query reads, and a
  // re-export then moved it onto the destination endpoint. Same order as native
  // ingest, so an imported row is indistinguishable from a shipped one.
  const port = int(at(o, "dst_endpoint.port")) ?? int(at(o, "src_endpoint.port"));

  const user = s(at(o, "actor.user.name")) ?? s(at(o, "user.name")) ?? s(at(o, "actor.user.email_addr"));

  const message = s(o.message)
    ?? s(at(o, "finding_info.title"))
    ?? s(at(o, "api.operation"))
    ?? s(at(o, "query.hostname"))
    ?? "";

  const protocol = s(unmapped.protocol)
    ?? s(at(o, "connection_info.protocol_name"))
    ?? (int(at(o, "connection_info.protocol_num")) !== undefined ? PROTOCOL_BY_NUM[int(at(o, "connection_info.protocol_num"))!] : undefined)
    ?? s(o.auth_protocol);

  const action = s(unmapped.action) ?? s(o.disposition) ?? s(o.action);

  const ts = num(unmapped.threat_score) ?? num(o.risk_score);

  // Belt and braces on top of toEpochMs's range guard: an Invalid Date must never
  // leave this function, because every caller treats `timestamp instanceof Date`
  // as proof it is usable and only finds out otherwise at the INSERT.
  const parsedTime = timeMs !== undefined && timeMs > 0 ? new Date(timeMs) : undefined;

  return {
    timestamp: parsedTime && Number.isFinite(parsedTime.getTime()) ? parsedTime : new Date(),
    source: s(at(o, "metadata.log_name")) ?? s(at(o, "metadata.product.name")) ?? "ocsf",
    level,
    category,
    message,
    sourceIp: srcIp,
    destinationIp: dstIp,
    port,
    protocol,
    action,
    user,
    threatScore: ts,
    iocs: recoverIocs(o, unmapped),
    // Identity-preserving on purpose: callers (and the pinned test) compare
    // rawPayload.ocsf against the object they passed in, and re-exporting reads
    // the original class_uid and unmapped block straight back out of it.
    rawPayload: { ocsf: o },
    normalizedPayload: rebuildEcs(o),
  };
}

/**
 * An observable is an EXTRACTED ENTITY, not an indicator of compromise.
 *
 * The previous version fell back to "every observable whose type_id is an IP,
 * hostname, hash or URL is an IOC" when the producer used no `ioc` naming
 * convention. Every OCSF event carries those: exporting an ordinary internal
 * connection and importing it straight back produced
 * `iocs: ["10.0.0.1","10.0.0.2","web01"]` — the source host, the destination host
 * and the device's own name, all now indicators. In ExSIEM `iocs` is not a
 * descriptive column: it feeds threat scoring, IOC correlation and the threat-
 * intel views, so that fallback MANUFACTURES threat intelligence from benign
 * telemetry, and the analyst has no way to tell the invented indicators from the
 * real ones. An imported event with no indicators must import with no indicators.
 *
 * We therefore accept only values the producer EXPLICITLY marked as indicators:
 * our own `ioc` observable name, an equivalent name from another producer, or an
 * observable whose Reputation says it is malicious/suspicious (OCSF
 * reputation.score_id ≥ 5 is "Suspicious"; 1-4 are benign-to-neutral).
 */
const IOC_OBSERVABLE_NAME_RE = /(^|[._])(ioc|iocs|indicator|indicators|threat_indicator)([._]|$)/i;
const REPUTATION_SUSPICIOUS_MIN = 5;

function isIndicatorObservable(x: any): boolean {
  if (!isObj(x)) return false;
  const name = s(x.name);
  if (name && IOC_OBSERVABLE_NAME_RE.test(name)) return true;
  const score = int(at(x, "reputation.score_id"));
  return score !== undefined && score >= REPUTATION_SUSPICIOUS_MIN && score !== 99;
}

function recoverIocs(o: Json, unmapped: Json): string[] | undefined {
  if (Array.isArray(unmapped.iocs)) {
    const out = unmapped.iocs.map((x: unknown) => s(x)).filter((x): x is string => !!x);
    if (out.length) return [...new Set(out)];
  }
  const marked = arr(o.observables)
    .filter(isIndicatorObservable)
    .map((x: any) => s(x?.value))
    .filter((x): x is string => !!x);
  return marked.length ? [...new Set(marked)] : undefined;
}

/** Rebuild as much of the ECS tree as the OCSF event actually carries. */
function rebuildEcs(o: Json): NormalizedPayload | undefined {
  const np: Json = {};

  const activityName = s(o.activity_name);
  const event: Json = prune({
    code: s(at(o, "metadata.event_code")),
    action: activityName,
    outcome: int(o.status_id) === 1 ? "success" : int(o.status_id) === 2 ? "failure" : undefined,
    provider: s(at(o, "metadata.log_provider")),
    severity: int(o.severity_id),
    risk_score: num(o.risk_score),
  });
  if (Object.keys(event).length) np.event = event;

  const user = prune({
    name: s(at(o, "actor.user.name")),
    domain: s(at(o, "actor.user.domain")),
    id: s(at(o, "actor.user.uid")),
    email: s(at(o, "actor.user.email_addr")),
    target: prune({ name: s(at(o, "user.name")), domain: s(at(o, "user.domain")), id: s(at(o, "user.uid")) }),
  });
  if (Object.keys(user).length) np.user = user;

  const source = prune({
    ip: s(at(o, "src_endpoint.ip")),
    port: int(at(o, "src_endpoint.port")),
    hostname: s(at(o, "src_endpoint.hostname")),
    domain: s(at(o, "src_endpoint.domain")),
    mac: s(at(o, "src_endpoint.mac")),
    bytes: num(at(o, "traffic.bytes_out")),
  });
  if (Object.keys(source).length) np.source = source;

  const destination = prune({
    ip: s(at(o, "dst_endpoint.ip")),
    port: int(at(o, "dst_endpoint.port")),
    hostname: s(at(o, "dst_endpoint.hostname")),
    domain: s(at(o, "dst_endpoint.domain")),
    bytes: num(at(o, "traffic.bytes_in")),
  });
  if (Object.keys(destination).length) np.destination = destination;

  const protoNum = int(at(o, "connection_info.protocol_num"));
  const network = prune({
    protocol: s(at(o, "connection_info.protocol_name")) ?? (protoNum !== undefined ? PROTOCOL_BY_NUM[protoNum] : undefined),
    direction: lc(s(at(o, "connection_info.direction"))) || undefined,
    community_id: s(at(o, "connection_info.uid")),
    bytes: num(at(o, "traffic.bytes")),
    packets: num(at(o, "traffic.packets")),
  });
  if (Object.keys(network).length) np.network = network;

  const proc = isObj(o.process) ? o.process : (isObj(at(o, "actor.process")) ? (at(o, "actor.process") as Json) : undefined);
  if (proc) {
    const process = prune({
      name: s(proc.name),
      pid: int(proc.pid),
      executable: s(proc.path),
      command_line: s(proc.cmd_line),
      entity_id: s(proc.uid),
      hash: hashesToEcs(arr(proc.file?.hashes)),
      parent: isObj(proc.parent_process)
        ? prune({ name: s(proc.parent_process.name), pid: int(proc.parent_process.pid), executable: s(proc.parent_process.path) })
        : undefined,
    });
    if (Object.keys(process).length) np.process = process;
  }

  if (isObj(o.file)) {
    const file = prune({
      path: s(o.file.path),
      name: s(o.file.name),
      directory: s(o.file.parent_folder),
      size: num(o.file.size),
      hash: hashesToEcs(arr(o.file.hashes)),
    });
    if (Object.keys(file).length) np.file = file;
  }

  const url = isObj(at(o, "http_request.url")) ? (at(o, "http_request.url") as Json) : (isObj(o.url) ? o.url : undefined);
  if (url) {
    const u = prune({
      original: s(url.url_string), full: s(url.url_string), domain: s(url.hostname),
      path: s(url.path), query: s(url.query_string), scheme: s(url.scheme), port: int(url.port),
    });
    if (Object.keys(u).length) np.url = u;
  }

  const http = prune({
    request: prune({ method: s(at(o, "http_request.http_method")), referrer: s(at(o, "http_request.referrer")), bytes: num(at(o, "http_request.length")) }),
    response: prune({ status_code: int(at(o, "http_response.code")), bytes: num(at(o, "http_response.length")) }),
    version: s(at(o, "http_request.version")),
  });
  if (Object.keys(http).length) np.http = http;

  const ua = s(at(o, "http_request.user_agent"));
  if (ua) np.user_agent = { original: ua };

  const dnsQuestion = s(at(o, "query.hostname"));
  const answers = arr(o.answers).map((a: any) => prune({ data: s(a?.rdata), type: s(a?.type), ttl: int(a?.ttl), class: s(a?.class) }))
    .filter((a) => Object.keys(a).length);
  if (dnsQuestion || answers.length) {
    np.dns = prune({
      question: dnsQuestion ? { name: dnsQuestion, type: s(at(o, "query.type")) } : undefined,
      answers: answers.length ? answers : undefined,
      response_code: s(o.rcode),
    });
  }

  if (isObj(o.cloud)) {
    const cloud = prune({
      provider: s(o.cloud.provider),
      region: s(o.cloud.region),
      account: s(at(o, "cloud.account.uid")) ? { id: s(at(o, "cloud.account.uid")), name: s(at(o, "cloud.account.name")) } : undefined,
      project: s(o.cloud.project_uid) ? { id: s(o.cloud.project_uid) } : undefined,
      service: s(at(o, "api.service.name")) ? { name: s(at(o, "api.service.name")) } : undefined,
      resource: isObj(arr(o.resources)[0])
        ? prune({ id: s(arr(o.resources)[0].uid), name: s(arr(o.resources)[0].name), type: s(arr(o.resources)[0].type) })
        : undefined,
    });
    if (Object.keys(cloud).length) np.cloud = cloud;
  }

  const host = prune({
    name: s(at(o, "device.hostname")),
    hostname: s(at(o, "device.hostname")),
    id: s(at(o, "device.uid")),
    ip: s(at(o, "device.ip")) ? [s(at(o, "device.ip"))] : undefined,
    os: s(at(o, "device.os.name")) ? { name: s(at(o, "device.os.name")), version: s(at(o, "device.os.version")) } : undefined,
  });
  if (Object.keys(host).length) np.host = host;

  const ruleName = s(at(o, "finding_info.analytic.name"));
  const ruleId = s(at(o, "finding_info.analytic.uid"));
  if (ruleName || ruleId) np.rule = prune({ id: ruleId, name: ruleName });

  const attack = arr(at(o, "finding_info.attacks"))[0] ?? arr(o.attacks)[0];
  if (isObj(attack)) {
    np.threat = prune({
      framework: "MITRE ATT&CK",
      technique: prune({ id: s(at(attack, "technique.uid")), name: s(at(attack, "technique.name")), reference: s(at(attack, "technique.src_url")),
        subtechnique: prune({ id: s(at(attack, "sub_technique.uid")), name: s(at(attack, "sub_technique.name")) }) }),
      tactic: prune({ id: s(at(attack, "tactic.uid")), name: s(at(attack, "tactic.name")) }),
    });
  }

  const cve = s(at(o, "vulnerabilities.0.cve.uid"));
  if (cve) {
    np.vulnerability = prune({
      id: cve,
      severity: s(at(o, "vulnerabilities.0.severity")),
      score: num(at(o, "vulnerabilities.0.cve.cvss.0.base_score")) !== undefined
        ? { base: num(at(o, "vulnerabilities.0.cve.cvss.0.base_score")) }
        : undefined,
      description: s(at(o, "vulnerabilities.0.desc")),
    });
  }

  const pruned = prune(np) as NormalizedPayload;
  return Object.keys(pruned).length ? pruned : undefined;
}

function hashesToEcs(hashes: any[]): Json | undefined {
  const out: Json = {};
  for (const h of hashes) {
    const val = s(h?.value);
    if (!val) continue;
    const algoId = int(h?.algorithm_id);
    const algo = HASH_ALGOS.find((a) => a.id === algoId) ?? HASH_ALGOS.find((a) => a.name.toLowerCase() === lc(s(h?.algorithm)));
    if (algo) out[algo.key] = val;
  }
  return Object.keys(out).length ? out : undefined;
}

// ─────────────────────────────────────────────────────────────────────────────
// Validation
// ─────────────────────────────────────────────────────────────────────────────

export interface OcsfValidationIssue {
  /** Dotted attribute path, e.g. "metadata.product.vendor_name". */
  path: string;
  code: "missing" | "invalid" | "mismatch" | "deprecated" | "unknown_class";
  message: string;
  severity: "error" | "warning";
}

export interface OcsfValidationResult {
  /** True when there are no ERRORS. Warnings do not invalidate an event. */
  valid: boolean;
  classUid?: number;
  className?: string;
  errors: OcsfValidationIssue[];
  warnings: OcsfValidationIssue[];
  /** errors ++ warnings, in the order they were found. */
  issues: OcsfValidationIssue[];
}

/**
 * Attributes each class must carry, per the OCSF 1.1 class definitions.
 *
 * Deliberately conservative: only the attributes the schema marks REQUIRED and
 * whose requirement we are certain of. Anything we merely believe is expected
 * goes in RECOMMENDED_BY_CLASS and surfaces as a warning. Reporting a valid event
 * as invalid destroys trust in the checker faster than missing a field does — and
 * a checker nobody believes is worth nothing.
 */
const REQUIRED_BY_CLASS: Record<number, string[]> = {
  1001: ["file"],
  1002: ["kernel"],
  1007: ["process"],
  2001: ["finding_info"],
  2002: ["finding_info", "vulnerabilities"],
  2003: ["finding_info"],
  2004: ["finding_info"],
  2005: ["finding_info"],
  3001: ["user"],
  3002: ["user"],
  4001: [],
  4002: ["http_request", "http_response"],
  4003: [],
  6003: ["api", "api.operation", "actor", "cloud", "cloud.provider"],
};

const RECOMMENDED_BY_CLASS: Record<number, string[]> = {
  1001: ["file.name", "actor", "device"],
  1002: ["actor", "device"],
  1007: ["process.name", "actor", "device"],
  2002: ["finding_info.uid", "finding_info.title", "vulnerabilities.0.cve.uid"],
  2004: ["finding_info.uid", "finding_info.title"],
  3001: ["user.name", "actor"],
  3002: ["user.name", "src_endpoint", "status_id"],
  4001: ["src_endpoint", "dst_endpoint", "connection_info"],
  4002: ["http_request.http_method", "http_response.code", "src_endpoint"],
  4003: ["query", "query.hostname"],
  6003: ["actor.user.name", "src_endpoint"],
};

/**
 * Epoch-millis floor for the `time` sanity check: 1e11 ms ≈ 1973-03-03. Any
 * positive value below it is epoch SECONDS that someone forgot to scale, the
 * single most common OCSF integration bug — and one that produces a perfectly
 * well-formed document that silently files every event under 1970.
 */
const MIN_PLAUSIBLE_EPOCH_MS = 1e11;

/**
 * Structurally validate an OCSF event and report exactly what is missing or
 * wrong. This is what lets ExSIEM claim conformance with evidence: run it over an
 * export and you get a per-field list, not an assertion.
 *
 * It checks structure — required attributes, enum membership, the type_uid /
 * category_uid arithmetic, timestamp scale — not the full OCSF dictionary. It
 * does not fetch or embed the schema, so it cannot catch an unknown attribute
 * name; that is stated here rather than implied by silence.
 */
export function validateOcsfEvent(input: unknown): OcsfValidationResult {
  const errors: OcsfValidationIssue[] = [];
  const warnings: OcsfValidationIssue[] = [];
  const err = (path: string, code: OcsfValidationIssue["code"], message: string) =>
    errors.push({ path, code, message, severity: "error" });
  const warn = (path: string, code: OcsfValidationIssue["code"], message: string) =>
    warnings.push({ path, code, message, severity: "warning" });

  if (!isObj(input)) {
    err("", "invalid", "Not an object — an OCSF event must be a JSON object.");
    return { valid: false, errors, warnings, issues: [...errors] };
  }
  const o: Json = input;

  // ── class / category / type arithmetic ────────────────────────────────────
  const classUid = int(o.class_uid);
  if (classUid === undefined) {
    err("class_uid", "missing", "class_uid is required.");
  }
  const def = classUid !== undefined ? OCSF_CLASSES[classUid] : undefined;
  if (classUid !== undefined && !def) {
    warn("class_uid", "unknown_class", `class_uid ${classUid} is not a class this mapper knows; class-specific attributes were not checked.`);
  }
  if (def?.deprecated) {
    warn("class_uid", "deprecated", `class_uid ${classUid} (${def.className}) is ${def.deprecated}.`);
  }

  const categoryUid = int(o.category_uid);
  if (categoryUid === undefined) {
    err("category_uid", "missing", "category_uid is required.");
  } else if (classUid !== undefined && categoryUid !== Math.floor(classUid / 1000)) {
    err("category_uid", "mismatch", `category_uid ${categoryUid} does not match class_uid ${classUid} (expected ${Math.floor(classUid / 1000)}).`);
  }

  const activityId = int(o.activity_id);
  if (activityId === undefined) {
    err("activity_id", "missing", "activity_id is required by every OCSF event class.");
  } else if (def && OCSF_ACTIVITIES[def.classUid] && OCSF_ACTIVITIES[def.classUid][activityId] === undefined) {
    err("activity_id", "invalid", `activity_id ${activityId} is not defined for ${def.className} (${def.classUid}).`);
  }

  const typeUid = int(o.type_uid);
  if (typeUid === undefined) {
    err("type_uid", "missing", "type_uid is required.");
  } else if (classUid !== undefined && activityId !== undefined && typeUid !== classUid * 100 + activityId) {
    err("type_uid", "mismatch", `type_uid ${typeUid} != class_uid * 100 + activity_id (${classUid * 100 + activityId}).`);
  }

  // ── severity / status ─────────────────────────────────────────────────────
  const severityId = int(o.severity_id);
  if (severityId === undefined) {
    err("severity_id", "missing", "severity_id is required.");
  } else if (severityId < 0 || severityId > 6) {
    err("severity_id", "invalid", `severity_id ${severityId} is outside the OCSF range 0-6.`);
  } else if (s(o.severity) && s(o.severity) !== SEVERITY_NAMES[severityId]) {
    warn("severity", "mismatch", `severity "${s(o.severity)}" does not match severity_id ${severityId} ("${SEVERITY_NAMES[severityId]}").`);
  }

  const statusId = int(o.status_id);
  if (statusId !== undefined && STATUS_NAMES[statusId] === undefined) {
    err("status_id", "invalid", `status_id ${statusId} is not one of 0 (Unknown), 1 (Success), 2 (Failure), 99 (Other).`);
  }

  // ── time ──────────────────────────────────────────────────────────────────
  const time = o.time;
  if (time === undefined || time === null) {
    err("time", "missing", "time is required and must be epoch milliseconds.");
  } else if (typeof time !== "number" || !Number.isFinite(time)) {
    err("time", "invalid", "time must be a finite number of epoch milliseconds.");
  } else if (!Number.isInteger(time)) {
    err("time", "invalid", "time must be an integer number of epoch milliseconds.");
  } else if (time > 0 && time < MIN_PLAUSIBLE_EPOCH_MS) {
    err("time", "invalid", `time ${time} is too small to be epoch milliseconds — this looks like epoch seconds (≈${new Date(time * 1000).toISOString()}).`);
  } else if (time <= 0) {
    err("time", "invalid", `time ${time} is not a valid epoch timestamp.`);
  }

  // ── metadata ──────────────────────────────────────────────────────────────
  if (!isObj(o.metadata)) {
    err("metadata", "missing", "metadata is required.");
  } else {
    const version = s(o.metadata.version);
    if (!version) err("metadata.version", "missing", "metadata.version is required (the OCSF schema version).");
    else if (!/^\d+\.\d+\.\d+$/.test(version)) err("metadata.version", "invalid", `metadata.version "${version}" is not a semantic version.`);
    if (!isObj(o.metadata.product)) {
      err("metadata.product", "missing", "metadata.product is required.");
    } else {
      if (!s(o.metadata.product.vendor_name)) {
        err("metadata.product.vendor_name", "missing", "metadata.product.vendor_name is required (the organisation publishing the product).");
      }
      if (!s(o.metadata.product.name)) {
        warn("metadata.product.name", "missing", "metadata.product.name is recommended.");
      }
    }
    if (o.metadata.profiles !== undefined && !Array.isArray(o.metadata.profiles)) {
      err("metadata.profiles", "invalid", "metadata.profiles must be an array of profile names.");
    }
  }

  // ── observables ───────────────────────────────────────────────────────────
  if (o.observables !== undefined && !Array.isArray(o.observables)) {
    err("observables", "invalid", "observables must be an array.");
  } else {
    arr(o.observables).forEach((ob: any, idx: number) => {
      if (!isObj(ob)) { warn(`observables.${idx}`, "invalid", "observable entries must be objects."); return; }
      if (!s(ob.name)) warn(`observables.${idx}.name`, "missing", "observable.name (the attribute path) is recommended.");
      if (int(ob.type_id) === undefined) warn(`observables.${idx}.type_id`, "missing", "observable.type_id is required by the Observable object.");
      if (ob.value === undefined || ob.value === null || ob.value === "") warn(`observables.${idx}.value`, "missing", "observable.value is empty.");
    });
  }

  // ── class-specific attributes ─────────────────────────────────────────────
  if (def) {
    for (const path of REQUIRED_BY_CLASS[def.classUid] ?? []) {
      if (isEmptyAt(o, path)) err(path, "missing", `${path} is required by ${def.className} (${def.classUid}).`);
    }
    for (const path of RECOMMENDED_BY_CLASS[def.classUid] ?? []) {
      if (isEmptyAt(o, path)) warn(path, "missing", `${path} is recommended for ${def.className} (${def.classUid}).`);
    }
  }

  return { valid: errors.length === 0, classUid, className: def?.className, errors, warnings, issues: [...errors, ...warnings] };
}

function isEmptyAt(o: Json, path: string): boolean {
  const v = at(o, path);
  if (v === undefined || v === null || v === "") return true;
  if (Array.isArray(v)) return v.length === 0;
  if (isObj(v)) return Object.keys(v).length === 0;
  return false;
}

/**
 * True when an object looks like an OCSF event. Intentionally cheap and
 * permissive — it gates the import route, where the job is to separate "an OCSF
 * event we should try to parse" from "arbitrary JSON someone POSTed"; the
 * detailed verdict is validateOcsfEvent's job.
 */
export function isOcsfEvent(o: unknown): boolean {
  return isObj(o) && int(o.class_uid) !== undefined && o.metadata !== null && o.metadata !== undefined;
}

/** The OCSF class the legacy `category`-only mapping would pick. Exported for ocsf.ts. */
export function ocsfClassForCategory(category: string | null | undefined): OcsfClassDef {
  const uid = CATEGORY_CLASS[foldLogCategory(s(category))] ?? CLASS_DETECTION_FINDING;
  return OCSF_CLASSES[uid] ?? OCSF_CLASSES[CLASS_DETECTION_FINDING];
}

/** ExSIEM level → OCSF severity_id (exported so other exporters stay consistent). */
export function severityIdForLevel(level: string | null | undefined): number {
  return LEVEL_SEVERITY[lc(s(level))] ?? 0;
}

/** OCSF severity_id → ExSIEM level. */
export function levelForSeverityId(severityId: unknown): "error" | "warn" | "info" | "debug" {
  const id = int(severityId);
  return SEVERITY_LEVEL[id !== undefined && id >= 0 && id <= 6 ? id : 0] ?? "info";
}
