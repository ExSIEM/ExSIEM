/**
 * OCSF (Open Cybersecurity Schema Framework) import/export — Tier 4 interop.
 *
 * Maps ExSIEM security_logs ⇆ OCSF 1.1 events so the platform can export to and
 * ingest from the growing OCSF ecosystem (AWS Security Lake, Splunk, Snowflake,
 * Panther, …). Pure, dependency-free, total (never throws) — the mapping is the
 * valuable, testable core; routes.ts wires the HTTP surface.
 *
 * DELEGATION (this file is now a thin, stable facade):
 *   The real mapping lives in server/ocsfMappings.ts. This module used to derive
 *   class_uid from ExSIEM's `category` alone and drop EVERYTHING it did not
 *   recognise onto Detection Finding (2004) with activity_id 0 — so an export
 *   into AWS Security Lake / Snowflake / Panther arrived as a pile of generic
 *   findings with the semantics stripped: an SSH login, a firewall deny and a DNS
 *   query were indistinguishable once they left the product.
 *
 *   ocsfMappings classifies against the flat columns AND the ECS
 *   `normalizedPayload` tree (populated on every ingest path since the hot-path
 *   normalizer work), emitting real Authentication (3002), Network Activity
 *   (4001), HTTP (4002), DNS (4003), Process (1007), File System (1001), Account
 *   Change (3001) and API Activity (6003) events with correct activity_id /
 *   type_uid / severity_id / observables — and keeps 2004 as a genuine last
 *   resort rather than the default.
 *
 *   The exported signatures here are UNCHANGED so every existing caller and the
 *   OCSF import/export routes keep working; only the fidelity of the output
 *   improves. Fields OCSF has no first-class home for still go to `unmapped`, so
 *   the round-trip stays loss-free.
 *
 * #StumpIndustriesLLC;)
 */

import { BRAND_PRODUCT, BRAND_VENDOR } from "@shared/brand";
import { toOcsfEvent, fromOcsfEvent } from "./ocsfMappings";
import { foldLogCategory } from "@shared/logCategory";

export const OCSF_VERSION = "1.1.0";

// severity_id per OCSF: 0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High,
// 5 Critical, 6 Fatal. ExSIEM levels map onto the informational→high band.
const LEVEL_SEVERITY: Record<string, { id: number; name: string }> = {
  debug:   { id: 1, name: "Informational" },
  info:    { id: 1, name: "Informational" },
  warn:    { id: 3, name: "Medium" },
  // "warning" is the CANONICAL level normalizeLevel() writes to security_logs for
  // every warning-class event (WARN/WARNING inputs, HTTP 4xx, blocked firewall
  // hits, medium/high-severity syslog, …). Only "warn" was keyed here, so every
  // stored "warning" log missed this map and exported with severity_id 0
  // ("Unknown") — a systematic severity mislabel on the OCSF feed (AWS Security
  // Lake / Splunk / Panther), and on round-trip fromOcsf downgraded it to "info".
  warning: { id: 3, name: "Medium" },
  error:   { id: 4, name: "High" },
};
const SEVERITY_LEVEL: Record<number, "debug" | "info" | "warn" | "error"> = {
  0: "info", 1: "info", 2: "info", 3: "warn", 4: "error", 5: "error", 6: "error",
};

interface OcsfClass { classUid: number; className: string; categoryUid: number; categoryName: string; }

// ExSIEM category → OCSF class. Keys are lowercased ExSIEM categories.
const _CATEGORY_CLASS_RAW: Record<string, OcsfClass> = {
  authentication:     { classUid: 3002, className: "Authentication",        categoryUid: 3, categoryName: "Identity & Access Management" },
  auth:               { classUid: 3002, className: "Authentication",        categoryUid: 3, categoryName: "Identity & Access Management" },
  identity:           { classUid: 3001, className: "Account Change",         categoryUid: 3, categoryName: "Identity & Access Management" },
  "credential-access":{ classUid: 3002, className: "Authentication",        categoryUid: 3, categoryName: "Identity & Access Management" },
  network:            { classUid: 4001, className: "Network Activity",       categoryUid: 4, categoryName: "Network Activity" },
  firewall:           { classUid: 4001, className: "Network Activity",       categoryUid: 4, categoryName: "Network Activity" },
  dns:                { classUid: 4003, className: "DNS Activity",           categoryUid: 4, categoryName: "Network Activity" },
  http:               { classUid: 4002, className: "HTTP Activity",          categoryUid: 4, categoryName: "Network Activity" },
  process:            { classUid: 1007, className: "Process Activity",       categoryUid: 1, categoryName: "System Activity" },
  kernel:             { classUid: 1002, className: "Kernel Activity",        categoryUid: 1, categoryName: "System Activity" },
  "file-integrity":   { classUid: 1001, className: "File System Activity",   categoryUid: 1, categoryName: "System Activity" },
  malware:            { classUid: 2004, className: "Detection Finding",      categoryUid: 2, categoryName: "Findings" },
  cryptominer:        { classUid: 2004, className: "Detection Finding",      categoryUid: 2, categoryName: "Findings" },
  persistence:        { classUid: 2004, className: "Detection Finding",      categoryUid: 2, categoryName: "Findings" },
  rootcheck:          { classUid: 2004, className: "Detection Finding",      categoryUid: 2, categoryName: "Findings" },
  detection:          { classUid: 2004, className: "Detection Finding",      categoryUid: 2, categoryName: "Findings" },
};
// Keyed canonically: the hyphenated keys above (credential-access,
// file-integrity) could never match a stored category once the store folded
// separators. Folding here keeps the readable spelling and makes the lookup
// correct for either.
const CATEGORY_CLASS: Record<string, OcsfClass> = Object.fromEntries(
  Object.entries(_CATEGORY_CLASS_RAW).map(([k, v]) => [foldLogCategory(k), v]),
);
const DEFAULT_CLASS: OcsfClass = { classUid: 2004, className: "Detection Finding", categoryUid: 2, categoryName: "Findings" };

// Reverse: OCSF class_uid → an ExSIEM category. Only the classes we emit need a
// mapping; anything else falls back to "general" on import.
const CLASS_CATEGORY: Record<number, string> = {
  3002: "authentication", 3001: "identity",
  4001: "network", 4002: "http", 4003: "dns",
  1007: "process", 1002: "kernel", 1001: "file-integrity",
  2004: "detection", 2001: "detection",
};

export interface ExsiemLogLike {
  id?: string;
  timestamp?: Date | string | number;
  source?: string;
  level?: string;
  message?: string;
  category?: string;
  sourceIp?: string | null;
  destinationIp?: string | null;
  port?: number | null;
  protocol?: string | null;
  action?: string | null;
  user?: string | null;
  threatScore?: number | null;
  iocs?: string[] | null;
}

function toEpochMs(t: any): number {
  if (t == null) return 0;
  if (typeof t === "number") return t;
  const d = t instanceof Date ? t : new Date(t);
  const n = d.getTime();
  return Number.isFinite(n) ? n : 0;
}

/**
 * Map one ExSIEM security log to an OCSF 1.1 event object. Never throws.
 * Delegates to ocsfMappings for real per-class fidelity (see the file header);
 * the legacy category-only implementation is kept below as `toOcsfLegacy` for
 * reference and as a fallback if the richer mapper ever returns nothing usable.
 */
export function toOcsf(log: ExsiemLogLike): Record<string, any> {
  try {
    const ev = toOcsfEvent(log as any);
    // Guard the delegation rather than trusting it: a mapper that returned a
    // classless object would silently produce non-conformant exports. Fall back
    // to the legacy shape instead, which is always at least well-formed.
    if (ev && typeof ev === "object" && Number.isFinite(Number((ev as any).class_uid))) return ev as Record<string, any>;
  } catch { /* fall through to the legacy mapping */ }
  return toOcsfLegacy(log);
}

function toOcsfLegacy(log: ExsiemLogLike): Record<string, any> {
  const cat = foldLogCategory(log.category);
  const cls = CATEGORY_CLASS[cat] ?? DEFAULT_CLASS;
  const level = String(log.level ?? "info").toLowerCase();
  const sev = LEVEL_SEVERITY[level] ?? { id: 0, name: "Unknown" };
  const activityId = 0; // 0 = Unknown/Other; ExSIEM logs aren't activity-typed
  const timeMs = toEpochMs(log.timestamp) || undefined;

  const observables: Array<Record<string, any>> = [];
  if (log.sourceIp) observables.push({ name: "src_endpoint.ip", type: "IP Address", type_id: 2, value: log.sourceIp });
  if (log.destinationIp) observables.push({ name: "dst_endpoint.ip", type: "IP Address", type_id: 2, value: log.destinationIp });
  if (log.user) observables.push({ name: "actor.user.name", type: "User", type_id: 21, value: log.user });
  for (const ioc of (Array.isArray(log.iocs) ? log.iocs : [])) {
    if (ioc) observables.push({ name: "ioc", type: "Other", type_id: 0, value: String(ioc) });
  }

  const ev: Record<string, any> = {
    class_uid: cls.classUid,
    class_name: cls.className,
    category_uid: cls.categoryUid,
    category_name: cls.categoryName,
    activity_id: activityId,
    type_uid: cls.classUid * 100 + activityId,
    severity_id: sev.id,
    severity: sev.name,
    message: log.message ?? "",
    metadata: {
      version: OCSF_VERSION,
      // OCSF `vendor_name` is the ORGANISATION that makes the product, not the
      // product itself — it carried "ExSIEM" for both, so every exported event
      // named ExSIEM as its own vendor.
      product: { name: BRAND_PRODUCT, vendor_name: BRAND_VENDOR },
      uid: log.id,
      log_name: log.source,
    },
    observables,
    // OCSF has no first-class field for these; `unmapped` keeps a round-trip loss-free.
    unmapped: {
      exsiem_category: log.category,
      threat_score: log.threatScore ?? undefined,
      iocs: Array.isArray(log.iocs) && log.iocs.length ? log.iocs : undefined,
      protocol: log.protocol ?? undefined,
      action: log.action ?? undefined,
    },
  };
  if (timeMs !== undefined) ev.time = timeMs;
  if (log.sourceIp || log.port != null) {
    ev.src_endpoint = { ...(log.sourceIp ? { ip: log.sourceIp } : {}), ...(log.port != null ? { port: log.port } : {}) };
  }
  if (log.destinationIp) ev.dst_endpoint = { ip: log.destinationIp };
  if (log.user) ev.actor = { user: { name: log.user } };

  // ECS→OCSF bridge: with universal normalization every ingest path now stores
  // the ECS tree, so exports can carry the rich entities instead of bare columns.
  const np: any = (log as any).normalizedPayload;
  if (np && typeof np === "object") {
    if (np.process?.name || np.process?.command_line) {
      const proc: Record<string, any> = {};
      if (np.process.name) proc.name = np.process.name;
      if (np.process.command_line) proc.cmd_line = np.process.command_line;
      if (np.process.pid != null) proc.pid = np.process.pid;
      if (np.process.parent?.name) proc.parent_process = { name: np.process.parent.name };
      ev.process = proc;
    }
    if (np.file?.path || np.file?.name) {
      ev.file = { ...(np.file.path ? { path: np.file.path } : {}), ...(np.file.name ? { name: np.file.name } : {}) };
    }
    if (np.url?.original) ev.url = { url_string: np.url.original, ...(np.url.domain ? { hostname: np.url.domain } : {}) };
    if (np.http?.request?.method || np.http?.response?.status_code) {
      ev.http_request = np.http.request?.method ? { http_method: np.http.request.method } : undefined;
      if (np.http.response?.status_code != null) ev.http_response = { code: np.http.response.status_code };
    }
    if (np.dns?.question?.name) ev.query = { hostname: np.dns.question.name };
    if (np.host?.name && !ev.device) ev.device = { hostname: np.host.name };
    if (np.user?.target?.name) {
      ev.user = { name: np.user.target.name, ...(np.user.target.domain ? { domain: np.user.target.domain } : {}) };
    }
    if (np.winlog?.event_id != null) (ev.unmapped as any).winlog_event_id = np.winlog.event_id;
    if (np.cloud?.provider) ev.cloud = { provider: np.cloud.provider, ...(np.cloud.region ? { region: np.cloud.region } : {}) };
  }
  return ev;
}

export interface NormalizedFromOcsf {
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
  /** The ECS document rebuilt from the OCSF entities (ocsfMappings.rebuildEcs). */
  normalizedPayload?: Record<string, unknown>;
}

/** Parse one OCSF event into an ExSIEM-normalized log. Never throws; a malformed
 *  event still yields a usable (if sparse) record so nothing is silently lost. */
export function fromOcsf(ev: any): NormalizedFromOcsf {
  // Delegate: ocsfMappings additionally rebuilds the ECS normalizedPayload tree
  // from the OCSF entities, so an IMPORTED event lands with the same shape as a
  // natively-ingested one and the correlation/UEBA engines see it identically.
  try {
    const r = fromOcsfEvent(ev);
    if (r && r.timestamp instanceof Date && typeof r.message === "string") return r as NormalizedFromOcsf;
  } catch { /* fall through to the legacy mapping */ }
  return fromOcsfLegacy(ev);
}

function fromOcsfLegacy(ev: any): NormalizedFromOcsf {
  const o = ev && typeof ev === "object" ? ev : {};
  const classUid = Number(o.class_uid);
  const unmapped = (o.unmapped && typeof o.unmapped === "object") ? o.unmapped : {};

  const category = (typeof unmapped.exsiem_category === "string" && unmapped.exsiem_category)
    || CLASS_CATEGORY[classUid]
    || "general";

  const sevId = Number(o.severity_id);
  const level = SEVERITY_LEVEL[Number.isFinite(sevId) ? sevId : 0] ?? "info";

  const timeMs = toEpochMs(o.time);
  const timestamp = timeMs ? new Date(timeMs) : new Date();

  const srcIp = o.src_endpoint?.ip ?? undefined;
  const dstIp = o.dst_endpoint?.ip ?? undefined;
  const port = o.src_endpoint?.port ?? o.dst_endpoint?.port ?? undefined;
  const user = o.actor?.user?.name ?? undefined;

  const iocs = Array.isArray(unmapped.iocs) ? unmapped.iocs.map(String)
    : (Array.isArray(o.observables) ? o.observables.filter((x: any) => x?.name === "ioc").map((x: any) => String(x.value)) : []);

  const ts = Number(unmapped.threat_score);

  return {
    timestamp,
    source: o.metadata?.log_name ?? o.metadata?.product?.name ?? "ocsf",
    level: level as any,
    category,
    message: typeof o.message === "string" ? o.message : "",
    sourceIp: srcIp,
    destinationIp: dstIp,
    port: Number.isFinite(Number(port)) ? Number(port) : undefined,
    protocol: typeof unmapped.protocol === "string" ? unmapped.protocol : undefined,
    action: typeof unmapped.action === "string" ? unmapped.action : undefined,
    user,
    threatScore: Number.isFinite(ts) ? ts : undefined,
    iocs: iocs.length ? iocs : undefined,
    rawPayload: { ocsf: o },
  };
}

/** True when an object looks like an OCSF event (has the required class_uid). */
export function isOcsfEvent(o: any): boolean {
  return !!o && typeof o === "object" && Number.isFinite(Number(o.class_uid)) && o.metadata != null;
}
