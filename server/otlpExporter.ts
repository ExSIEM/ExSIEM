/**
 * Detection egress exporter — forward ExSIEM detection **alerts** OUT to external
 * systems. (Filename is historical: this started as the OTLP exporter and now
 * carries every outbound detection drain, since they need identical delivery
 * guarantees and it would be a mistake to run three parallel delivery stacks.)
 *
 * THREE WIRE FORMATS, ONE DELIVERY PATH (`kind`):
 *   otlp    — OTLP/HTTP logs. ExSIEM becomes a *source* in an OTEL pipeline
 *             (Grafana/Loki, Tempo, a downstream Collector, a managed backend),
 *             so detections land next to the rest of an org's telemetry.
 *   webhook — a JSON batch, optionally HMAC-SHA256 signed (X-ExSIEM-Signature).
 *   hec     — Splunk HTTP Event Collector (newline-delimited events, `Splunk`
 *             token auth carried in the destination's headers).
 * Only the payload shape and auth differ; buffering, retry, spool, severity
 * floors, SSRF guarding and metrics are shared.
 *
 * WHERE DESTINATIONS COME FROM:
 *   1. A single **env** destination (ENABLE_OTLP_EXPORT + OTLP_EXPORT_ENDPOINT …)
 *      — simplest, one collector for the whole install. Always kind=otlp.
 *   2. Per-tenant **drains** in `data_export_otlp` / `data_export_webhooks` /
 *      `data_export_hec`, managed via /api/data-export/* (see dataExportRoutes).
 *      Loaded here by a refresher that calls setAllOtlpDestinations() — so this
 *      file stays free of a db import (and unit-testable). Each drain has its own
 *      endpoint, credentials, and minimum-severity floor.
 * All fan out from the same live tap (realtimePipeline's createAlertFromRule).
 *
 * BEST-EFFORT + NON-BLOCKING. Alerts enqueue into per-destination bounded buffers
 * and a timer flushes each as one batch. The detection hot path only does a cheap
 * enqueue and never touches the network; a slow/broken destination can't
 * back-pressure ingest or grow memory.
 *
 * RETRY WITH BACKOFF. A failed batch is re-queued with exponential backoff (not
 * dropped on the first miss), so a transient outage — a network blip or a brief
 * 5xx — doesn't lose detections. Retries are bounded by the shared memory cap and
 * by a max-attempt count, after which the batch is dropped + counted.
 *
 * RESTART-DURABLE SPOOL (optional). With OTLP_EXPORT_SPOOL_DIR set, each pending
 * retry batch is also mirrored to a file in that directory and replayed on the
 * next startup — so a process restart *during* an outage doesn't lose the
 * in-flight batches (without the spool, retry is in-process only). The spool
 * stores the batch + routing metadata but NEVER a destination's CREDENTIALS (auth
 * headers, webhook signing secret); those are rehydrated from the live
 * destination by id at delivery time, so nothing sensitive is written to disk and
 * a rotated token/secret is picked up automatically.
 * Best-effort: a crash mid-write loses at most the one batch being written (the
 * detection itself is still in the DB — egress is only a mirror).
 *
 * SSRF-SAFE. Delivery goes through `safeFetchJson` (pins the guard-resolved IP,
 * refuses 3xx redirects, blocks private/loopback/metadata hosts).
 *
 * #StumpIndustriesLLC;)
 */
import { mkdirSync, writeFileSync, renameSync, readdirSync, readFileSync, unlinkSync } from "fs";
import { join } from "path";
import { createHmac } from "crypto";
import { safeFetchJson } from "./lib/ssrfGuard";
import { createChildLogger } from "./logger";
import { BRAND_PRODUCT, BRAND_VENDOR } from "@shared/brand";

const expLog = createChildLogger("otlp-export");

export interface ExportableAlert {
  ruleId?: string;
  ruleName?: string;
  severity?: string;
  message?: string;
  source?: string;
  timestamp?: string; // ISO
  tenantId?: string;
}

/**
 * Wire format a destination speaks. All three ride the SAME buffering, retry,
 * spool and metrics machinery — only the payload shape and auth differ.
 *   otlp    — OTLP/HTTP logs (the env endpoint + data_export_otlp drains)
 *   webhook — a JSON batch with an optional HMAC signature (data_export_webhooks)
 *   hec     — Splunk HTTP Event Collector, newline-delimited events (data_export_hec)
 */
export type ExportKind = "otlp" | "webhook" | "hec";

/** Wire encoding for a webhook drain (data_export_webhooks.format). */
export type WebhookFormat = "json" | "cef" | "leef";

/** A resolved delivery target. `env` (the install-wide endpoint) or a tenant drain. */
export interface OtlpDestination {
  id: string;                 // "env" or the drain row id
  kind?: ExportKind;          // defaults to "otlp" (the original destination type)
  tenantId?: string;          // undefined for the env destination (applies to all)
  endpoint: string;
  headers: Record<string, string>;
  /**
   * webhook only — HMAC-SHA256 signing secret. A credential, so it is handled
   * exactly like `headers`: never written to the disk spool, rehydrated from the
   * live destination by id at delivery time.
   */
  secret?: string;
  /** webhook only — body encoding (json object, or CEF/LEEF text records). */
  webhookFormat?: WebhookFormat;
  /** hec only — Splunk target index / sourcetype (non-secret routing metadata). */
  hecIndex?: string;
  hecSourceType?: string;
  timeoutMs: number;
  minSeverityNumber: number;  // only alerts at/above this OTLP severity are sent
}

// Lightweight startup validation — the REAL SSRF enforcement happens per-request
// inside safeFetchJson, so this only checks the URL is well-formed http(s).
export function isValidExportEndpoint(raw: string): boolean {
  try { const u = new URL(raw); return u.protocol === "https:" || u.protocol === "http:"; }
  catch { return false; }
}

// ── severity mapping: ExSIEM severity → OTLP severityNumber ─────────────────────
// OTLP bands: TRACE 1-4, DEBUG 5-8, INFO 9-12, WARN 13-16, ERROR 17-20, FATAL 21-24.
export function severityNumber(sev?: string): number {
  switch (String(sev ?? "").toLowerCase()) {
    case "critical": return 21; // FATAL band — highest
    case "high": return 17;     // ERROR band
    case "medium": return 13;   // WARN band
    case "low": return 9;       // INFO band
    default: return 9;          // info / unknown → INFO
  }
}

// ISO ms → unix nanoseconds as a decimal STRING. ms*1e6 exceeds 2^53, so multiply
// as BigInt to keep full nanosecond precision (mirrors the receiver's nanoToDate).
function toUnixNano(iso?: string): string {
  const ms = iso ? Date.parse(iso) : NaN;
  const safeMs = Number.isFinite(ms) ? ms : 0;
  return (BigInt(safeMs) * 1_000_000n).toString();
}

const kv = (key: string, value: string) => ({ key, value: { stringValue: value } });

/** One alert → an OTLP LogRecord (proto-JSON shape). Pure + exported for tests. */
export function alertToLogRecord(a: ExportableAlert): any {
  const attrs = [
    a.ruleId ? kv("exsiem.rule.id", String(a.ruleId)) : null,
    a.ruleName ? kv("exsiem.rule.name", String(a.ruleName)) : null,
    a.source ? kv("exsiem.source", String(a.source)) : null,
    a.tenantId ? kv("exsiem.tenant_id", String(a.tenantId)) : null,
  ].filter(Boolean);
  return {
    timeUnixNano: toUnixNano(a.timestamp),
    severityNumber: severityNumber(a.severity),
    severityText: String(a.severity ?? "info").toUpperCase(),
    body: { stringValue: a.message || a.ruleName || "ExSIEM detection" },
    attributes: attrs,
  };
}

/** A batch of alerts → an OTLP ExportLogsServiceRequest. Pure + exported for tests. */
export function alertsToOtlpLogs(alerts: ExportableAlert[]): any {
  return {
    resourceLogs: [{
      resource: { attributes: [kv("service.name", "exsiem"), kv("telemetry.sdk.name", "exsiem-siem")] },
      scopeLogs: [{
        scope: { name: "exsiem.detection" },
        logRecords: alerts.map(alertToLogRecord),
      }],
    }],
  };
}

/** One alert → the flat event shape the webhook + HEC drains publish. Pure. */
export function alertToExportEvent(a: ExportableAlert): Record<string, unknown> {
  return {
    type: "detection",
    ruleId: a.ruleId ?? null,
    ruleName: a.ruleName ?? null,
    severity: String(a.severity ?? "info").toLowerCase(),
    message: a.message || a.ruleName || "ExSIEM detection",
    source: a.source ?? null,
    tenantId: a.tenantId ?? null,
    timestamp: a.timestamp ?? null,
  };
}

/** ExSIEM severity → CEF severity (0–10). */
export function cefSeverity(sev?: string): number {
  switch (String(sev ?? "").toLowerCase()) {
    case "critical": return 10;
    case "high": return 8;
    case "medium": return 5;
    case "low": return 3;
    default: return 1;
  }
}

// CEF escaping: `\` and `|` in header fields; `\` and `=` in extension values.
// Newlines would split the record, so they're escaped too.
const cefHeader = (v: string) => String(v).replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
const cefExt = (v: string) => String(v).replace(/\\/g, "\\\\").replace(/=/g, "\\=").replace(/[\r\n]+/g, " ");
// LEEF attributes are tab-delimited, so a literal tab in a value would corrupt
// the record's field boundaries.
const leefVal = (v: string) => String(v).replace(/[\t\r\n]+/g, " ");
// LEEF HEADER fields are pipe-delimited (like CEF's): an unescaped `|` in the
// rule id would inject extra header fields and shift the attribute section.
const leefHeader = (v: string) => String(v).replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/[\t\r\n]+/g, " ");

/** One alert → a CEF:0 record. Pure + exported for tests. */
export function alertToCef(a: ExportableAlert): string {
  const e = alertToExportEvent(a);
  // CEF header is `CEF:Version|Device Vendor|Device Product|Device Version|…`.
  // Field 2 is the VENDOR (the company); it carried the product name, so ExSIEM
  // announced itself downstream as its own vendor. Escaped like any other
  // header field even though the constants contain no delimiter today.
  const head = ["CEF:0", cefHeader(BRAND_VENDOR), cefHeader(BRAND_PRODUCT), "1.0",
    cefHeader(String(e.ruleId ?? "detection")), cefHeader(String(e.ruleName ?? "ExSIEM detection")),
    String(cefSeverity(a.severity))].join("|");
  const rtMs = a.timestamp ? Date.parse(a.timestamp) : NaN;
  const ext = [
    Number.isFinite(rtMs) ? `rt=${rtMs}` : "",
    `msg=${cefExt(String(e.message))}`,
    e.source ? `cs1Label=source cs1=${cefExt(String(e.source))}` : "",
    e.tenantId ? `cs2Label=tenant cs2=${cefExt(String(e.tenantId))}` : "",
    `cs3Label=severity cs3=${cefExt(String(e.severity))}`,
  ].filter(Boolean).join(" ");
  return `${head}|${ext}`;
}

/** One alert → a LEEF:1.0 record (tab-delimited attributes). Pure + exported for tests. */
export function alertToLeef(a: ExportableAlert): string {
  const e = alertToExportEvent(a);
  // LEEF header is `LEEF:Version|Vendor|Product|Version|EventID` — same split.
  const head = ["LEEF:1.0", leefHeader(BRAND_VENDOR), leefHeader(BRAND_PRODUCT), "1.0",
    leefHeader(String(e.ruleId ?? "detection"))].join("|");
  const attrs = [
    a.timestamp ? `devTime=${leefVal(a.timestamp)}` : "",
    a.timestamp ? `devTimeFormat=yyyy-MM-dd'T'HH:mm:ss.SSS'Z'` : "",
    `sev=${cefSeverity(a.severity)}`,
    `cat=${leefVal(String(e.severity))}`,
    `msg=${leefVal(String(e.message))}`,
    e.source ? `src=${leefVal(String(e.source))}` : "",
    e.tenantId ? `tenant=${leefVal(String(e.tenantId))}` : "",
    e.ruleName ? `ruleName=${leefVal(String(e.ruleName))}` : "",
  ].filter(Boolean).join("\t");
  return `${head}|${attrs}`;
}

/**
 * A batch of alerts → a webhook body in the drain's configured format.
 * `json` returns an object (serialized by the sender); `cef`/`leef` return
 * newline-delimited text records. Pure + exported for tests.
 */
export function alertsToWebhookPayload(alerts: ExportableAlert[], format: WebhookFormat = "json"): any {
  if (format === "cef") return alerts.map(alertToCef).join("\n");
  if (format === "leef") return alerts.map(alertToLeef).join("\n");
  return { source: "exsiem", count: alerts.length, events: alerts.map(alertToExportEvent) };
}

/**
 * A batch of alerts → a Splunk HEC body: newline-delimited event objects (NOT a
 * JSON array — HEC's /services/collector/event endpoint reads concatenated
 * objects, and sending an array makes it reject the whole batch).
 * Pure + exported for tests.
 */
export function alertsToHecPayload(alerts: ExportableAlert[], index: string, sourceType: string): string {
  return alerts.map((a) => JSON.stringify({
    time: Math.floor(Date.parse(a.timestamp ?? "") / 1000) || Math.floor(Date.now() / 1000),
    host: "exsiem",
    sourcetype: sourceType,
    index,
    event: alertToExportEvent(a),
  })).join("\n");
}

/** Build the wire payload a destination expects. Pure dispatch on `kind`. */
export function buildExportPayload(dest: OtlpDestination, alerts: ExportableAlert[]): any {
  switch (dest.kind ?? "otlp") {
    case "webhook": return alertsToWebhookPayload(alerts, dest.webhookFormat ?? "json");
    case "hec": return alertsToHecPayload(alerts, dest.hecIndex ?? "main", dest.hecSourceType ?? "exsiem");
    default: return alertsToOtlpLogs(alerts);
  }
}

// ── destinations ────────────────────────────────────────────────────────────────
let envDest: OtlpDestination | null = null;                       // from env (id "env")
const tenantDests = new Map<string, OtlpDestination[]>();          // tenantId → drains

/** Replace the per-tenant OTLP drains for one tenant (called by the DB refresher). */
export function setOtlpDestinations(tenantId: string, dests: OtlpDestination[]): void {
  if (dests.length) tenantDests.set(tenantId, dests);
  else tenantDests.delete(tenantId);
}
/** Replace ALL per-tenant drains at once (full refresh). */
export function setAllOtlpDestinations(byTenant: Map<string, OtlpDestination[]>): void {
  tenantDests.clear();
  for (const [t, d] of byTenant) if (d.length) tenantDests.set(t, d);
}

/** Which destinations should receive this alert? env (always) + matching drains. Pure. */
export function resolveTargets(alert: ExportableAlert): OtlpDestination[] {
  const out: OtlpDestination[] = [];
  const sev = severityNumber(alert.severity);
  if (envDest && sev >= envDest.minSeverityNumber) out.push(envDest);
  const drains = tenantDests.get(alert.tenantId ?? "") ?? []; // only enabled drains are loaded
  for (const d of drains) if (sev >= d.minSeverityNumber) out.push(d);
  return out;
}

/** Active if there's an env destination OR any per-tenant drain. Cheap for the hot path. */
export function isOtlpExportActive(): boolean { return envDest !== null || tenantDests.size > 0; }

// ── per-destination bounded buffers + retry queue + flush ───────────────────────
const MAX_QUEUE = 10_000;   // hard memory bound across buffers AND the retry queue
const buffers = new Map<string, { dest: OtlpDestination; alerts: ExportableAlert[] }>();
let queuedTotal = 0;        // alerts across ALL live buffers AND the retry queue
let timer: NodeJS.Timeout | null = null;
let batchMax = 100;
let flushMs = 2000;
const flushingIds = new Set<string>();

// Retry queue: a batch that fails delivery is re-queued here with an attempt
// count and a not-before time (exponential backoff), instead of being dropped.
interface RetryEntry { dest: OtlpDestination; alerts: ExportableAlert[]; attempts: number; nextAt: number; spoolId: string; deferredSince?: number; }
const retryQueue: RetryEntry[] = [];
let retryMaxAttempts = 5;      // max retry attempts after the initial send (0 disables retry)
let retryBaseMs = 2000;        // backoff base; delay = base * 2^(attempt-1), capped below
const RETRY_MAX_BACKOFF_MS = 60_000;
let deferMaxMs = 15 * 60_000;  // max time a batch may defer waiting for its drain kind to load
let nowFn: () => number = () => Date.now(); // injectable clock for deterministic retry tests

// ── restart-durable spool (optional) ────────────────────────────────────────────
// Persisted form of a retry entry. Carries a LEAN dest (no auth headers — those are
// rehydrated by id at send time) so no secrets are written to disk.
interface LeanDest { id: string; kind?: ExportKind; tenantId?: string; endpoint: string; timeoutMs: number; minSeverityNumber: number; webhookFormat?: WebhookFormat; hecIndex?: string; hecSourceType?: string; }
export interface SpooledEntry { spoolId: string; dest: LeanDest; alerts: ExportableAlert[]; attempts: number; nextAt: number; }
export interface SpoolStore {
  append(entry: SpooledEntry): void;  // persist (or replace) one entry by spoolId
  remove(spoolId: string): void;      // delete one entry (delivered, exhausted, or dropped)
  loadAll(): SpooledEntry[];          // read every persisted entry (startup replay)
}
let spool: SpoolStore | null = null;
let spoolSeq = 0;              // monotonic id source; seeded past any replayed ids to avoid collisions

const leanDest = (d: OtlpDestination): LeanDest =>
  ({ id: d.id, kind: d.kind, tenantId: d.tenantId, endpoint: d.endpoint, timeoutMs: d.timeoutMs,
    minSeverityNumber: d.minSeverityNumber, webhookFormat: d.webhookFormat,
    hecIndex: d.hecIndex, hecSourceType: d.hecSourceType });

// Rehydrate a destination's CREDENTIALS by id (env or a live tenant drain): the
// auth headers and, for a webhook, the HMAC signing secret. Neither is ever written
// to the spool, so a replayed batch picks these up here — which also means a rotated
// token/secret is used automatically. Returns undefined if the destination no longer
// exists (operator removed it) — the caller then drops the batch rather than looping
// on a dead target.
// Which kinds' DB-backed drains have been successfully loaded at least once this
// process (the loader calls markDrainKindsLoaded after each table read succeeds).
// Until a kind is warm, a retry entry whose destination can't be resolved is
// DEFERRED, never orphan-dropped: the boot-time spool replay races the first
// drain refresh (spool loads synchronously in startOtlpExporter; drains arrive
// ≥2s later via an async DB read), and dropping in that window would destroy
// exactly the batches the restart-durable spool exists to preserve. The env
// destination is exempt — it is configured synchronously before any flush, so
// "missing" genuinely means "operator disabled it".
const loadedDrainKinds = new Set<ExportKind>();
export function markDrainKindsLoaded(kinds: ExportKind[]): void {
  for (const k of kinds) loadedDrainKinds.add(k);
}

// Returns the LIVE destination object, not just its credentials: a retried batch
// must go to the drain's CURRENT endpoint/format/config, not the copy captured at
// failure time — an operator who moves a drain off a decommissioned (or
// compromised) host must not have pending retries keep posting the fresh token
// to the old URL.
function currentLiveDest(dest: OtlpDestination): OtlpDestination | undefined {
  return dest.id === "env"
    ? (envDest ?? undefined)
    : (tenantDests.get(dest.tenantId ?? "") ?? []).find((d) => d.id === dest.id);
}

const stats = { enqueued: 0, delivered: 0, droppedOverflow: 0, droppedDelivery: 0, failures: 0, retryScheduled: 0 };

// A pluggable sender so tests can assert payloads without real egress. Defaults to
// the SSRF-guarded fetch against the destination's endpoint. Returns 2xx-ness.
type Sender = (payload: any, dest: OtlpDestination) => Promise<boolean>;
let sender: Sender | null = null;
const send = (payload: any, dest: OtlpDestination) => (sender ? sender(payload, dest) : defaultSend(payload, dest));

/** Enqueue one alert for export. Non-blocking; fans out to matching destinations. */
export function exportAlert(alert: ExportableAlert): void {
  const targets = resolveTargets(alert);
  if (targets.length === 0) return;
  for (const dest of targets) {
    if (queuedTotal >= MAX_QUEUE) { stats.droppedOverflow++; continue; }
    let buf = buffers.get(dest.id);
    if (!buf) { buf = { dest, alerts: [] }; buffers.set(dest.id, buf); }
    else { buf.dest = dest; } // refresh in case endpoint/headers changed
    buf.alerts.push(alert);
    queuedTotal++;
    stats.enqueued++;
    if (buf.alerts.length >= batchMax) { void flushDestination(dest.id); }
  }
}

// Re-queue a failed batch for a later retry (exponential backoff). Drops + counts
// when retries are exhausted (attempts > retryMaxAttempts) or the shared memory
// bound would be exceeded — so a persistently-down collector can't grow memory.
// `spoolId` is passed through when re-scheduling an entry that came from the retry
// queue (or the disk spool), so its durable copy is reused/updated rather than
// orphaned; a fresh failure gets a new id.
function scheduleRetry(dest: OtlpDestination, batch: ExportableAlert[], attempts: number, spoolId?: string): void {
  if (attempts > retryMaxAttempts) { stats.droppedDelivery += batch.length; if (spoolId) removeFromSpool(spoolId); return; }
  if (queuedTotal + batch.length > MAX_QUEUE) { stats.droppedOverflow += batch.length; if (spoolId) removeFromSpool(spoolId); return; }
  const backoff = Math.min(retryBaseMs * Math.pow(2, attempts - 1), RETRY_MAX_BACKOFF_MS);
  const id = spoolId ?? `${nowFn()}-${spoolSeq++}`;
  const entry: RetryEntry = { dest, alerts: batch, attempts, nextAt: nowFn() + backoff, spoolId: id };
  retryQueue.push(entry);
  queuedTotal += batch.length;
  stats.retryScheduled++;
  persistToSpool(entry);
}

function persistToSpool(entry: RetryEntry): void {
  if (!spool) return;
  try { spool.append({ spoolId: entry.spoolId, dest: leanDest(entry.dest), alerts: entry.alerts, attempts: entry.attempts, nextAt: entry.nextAt }); }
  catch (e: any) { expLog.warn(`OTLP export spool write failed (in-memory retry still active): ${e?.message ?? String(e)}`); }
}
function removeFromSpool(spoolId: string): void {
  if (!spool) return;
  try { spool.remove(spoolId); } catch { /* best-effort cleanup */ }
}

async function flushDestination(destId: string): Promise<void> {
  if (flushingIds.has(destId)) return;
  const buf = buffers.get(destId);
  if (!buf || buf.alerts.length === 0) return;
  flushingIds.add(destId);
  const batch = buf.alerts.splice(0, Math.min(buf.alerts.length, 10_000)); // receiver per-request cap
  queuedTotal -= batch.length;
  try {
    const ok = await send(buildExportPayload(buf.dest, batch), buf.dest);
    if (ok) stats.delivered += batch.length;
    else { stats.failures++; scheduleRetry(buf.dest, batch, 1); }
  } catch (e: any) {
    stats.failures++;
    expLog.warn(`OTLP export to ${buf.dest.id} failed (will retry): ${e?.message ?? String(e)}`);
    scheduleRetry(buf.dest, batch, 1);
  } finally {
    flushingIds.delete(destId);
  }
}

// Re-attempt retry entries whose backoff has elapsed — one attempt per entry per
// call; on renewed failure the attempt count grows (longer backoff) until it
// exhausts and the batch is dropped + counted.
async function processRetries(): Promise<void> {
  if (retryQueue.length === 0) return;
  const now = nowFn();
  const due: RetryEntry[] = [];
  for (let i = retryQueue.length - 1; i >= 0; i--) {
    if (retryQueue[i].nextAt <= now) { due.push(retryQueue[i]); retryQueue.splice(i, 1); }
  }
  for (const entry of due) {
    queuedTotal -= entry.alerts.length;
    // Rehydrate the LIVE destination by id (a replayed entry has no headers on
    // disk; a live one may have had its token or endpoint rotated). A missing
    // destination means the operator removed it — drop the batch rather than
    // loop on a dead target.
    const live = currentLiveDest(entry.dest);
    if (live === undefined) {
      // Distinguish "drain removed by the operator" (drop) from "drain cache not
      // warm yet" (defer). Orphan-dropping while the cache is cold destroys the
      // spooled batches a restart is supposed to preserve — and deletes their
      // durable copies. Deferral does not burn an attempt — but it IS bounded:
      // a kind whose table never becomes readable would otherwise pin these
      // entries in the shared MAX_QUEUE budget forever and starve healthy
      // destinations into droppedOverflow. Past the deferral window the entry
      // is evicted from memory; its spool file is KEPT (not removed) so a later
      // restart — after the operator fixes the table — still replays it.
      if (entry.dest.id !== "env" && !loadedDrainKinds.has(entry.dest.kind ?? "otlp")) {
        const since = entry.deferredSince ?? now;
        if (now - since <= deferMaxMs) {
          retryQueue.push({ ...entry, deferredSince: since, nextAt: now + Math.max(retryBaseMs, 1000) });
          queuedTotal += entry.alerts.length;
        } else if (spool) {
          expLog.warn(`OTLP export: drain kind "${entry.dest.kind ?? "otlp"}" never loaded after ${Math.round(deferMaxMs / 1000)}s — parking batch ${entry.spoolId} to the durable spool (will replay on restart)`);
        } else {
          stats.droppedDelivery += entry.alerts.length;
          expLog.warn(`OTLP export: drain kind "${entry.dest.kind ?? "otlp"}" never loaded after ${Math.round(deferMaxMs / 1000)}s and no spool is configured — dropping batch ${entry.spoolId}`);
        }
        continue;
      }
      stats.droppedDelivery += entry.alerts.length; removeFromSpool(entry.spoolId); continue;
    }
    // Send with the live destination and the payload IT expects: dispatching on
    // the live `kind` here (not a hardcoded OTLP envelope) is what keeps a
    // webhook/HEC batch retryable at all — an OTLP body POSTed at a Splunk HEC
    // endpoint is rejected on every attempt until the batch burns out.
    try {
      const ok = await send(buildExportPayload(live, entry.alerts), live);
      if (ok) { stats.delivered += entry.alerts.length; removeFromSpool(entry.spoolId); }
      else { stats.failures++; scheduleRetry(live, entry.alerts, entry.attempts + 1, entry.spoolId); }
    } catch {
      stats.failures++;
      scheduleRetry(live, entry.alerts, entry.attempts + 1, entry.spoolId);
    }
  }
}

// Replay any spooled retry batches into the in-memory queue at startup, so a
// restart during a collector outage resumes delivery. `nextAt` is absolute
// wall-clock ms, so an entry whose backoff already elapsed is immediately due.
function loadSpool(): void {
  if (!spool) return;
  let loaded: SpooledEntry[];
  try { loaded = spool.loadAll(); } catch (e: any) { expLog.warn(`OTLP export spool load failed: ${e?.message ?? String(e)}`); return; }
  let maxSeq = spoolSeq;
  let replayed = 0;
  for (const e of loaded) {
    if (!e || !Array.isArray(e.alerts) || !e.alerts.length || !e.dest || !e.spoolId) { removeFromSpool(e?.spoolId); continue; }
    if (queuedTotal + e.alerts.length > MAX_QUEUE) { stats.droppedOverflow += e.alerts.length; removeFromSpool(e.spoolId); continue; }
    // Rehydrate headers lazily at send time; the in-memory dest starts header-less.
    retryQueue.push({ dest: { ...e.dest, headers: {} }, alerts: e.alerts, attempts: e.attempts, nextAt: e.nextAt, spoolId: e.spoolId });
    queuedTotal += e.alerts.length;
    replayed++;
    const n = parseInt(String(e.spoolId).split("-").pop() ?? "", 10); // continue the id counter past replayed ids
    if (Number.isFinite(n) && n >= maxSeq) maxSeq = n + 1;
  }
  spoolSeq = maxSeq;
  if (replayed) expLog.info(`OTLP export spool: replayed ${replayed} pending batch(es) from durable storage`);
}

// Filesystem-backed spool: one file per batch (`<spoolId>.json`), written via a
// tmp+rename so a reader never sees a half-written file; removed on delivery.
function createFsSpoolStore(dir: string): SpoolStore {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return {
    append(entry) {
      const tmp = join(dir, `${entry.spoolId}.tmp`);
      writeFileSync(tmp, JSON.stringify(entry), { mode: 0o600 });
      renameSync(tmp, join(dir, `${entry.spoolId}.json`));
    },
    remove(spoolId) { try { unlinkSync(join(dir, `${spoolId}.json`)); } catch { /* already gone */ } },
    loadAll() {
      const out: SpooledEntry[] = [];
      for (const f of readdirSync(dir)) {
        // A crash between writeFileSync and renameSync orphans a `.tmp`; a
        // corrupt `.json` can never be replayed. Both would otherwise be
        // re-read and re-skipped on every boot forever — delete them.
        if (f.endsWith(".tmp")) { try { unlinkSync(join(dir, f)); } catch { /* best-effort */ } continue; }
        if (!f.endsWith(".json")) continue;
        try { const e = JSON.parse(readFileSync(join(dir, f), "utf8")); if (e && Array.isArray(e.alerts)) out.push(e); }
        catch { try { unlinkSync(join(dir, f)); } catch { /* best-effort */ } }
      }
      return out;
    },
  };
}

/** Flush every destination buffer, then process any due retries (best-effort). */
export async function flushOtlpExport(): Promise<void> {
  await Promise.all([...buffers.keys()].map((id) => flushDestination(id)));
  await processRetries();
}

async function defaultSend(payload: any, dest: OtlpDestination): Promise<boolean> {
  // HEC bodies are already newline-delimited JSON text; the others serialize here.
  const body = typeof payload === "string" ? payload : JSON.stringify(payload);
  const isText = (dest.kind ?? "otlp") === "webhook" && (dest.webhookFormat ?? "json") !== "json";
  const headers: Record<string, string> = {
    "Content-Type": isText ? "text/plain; charset=utf-8" : "application/json",
    ...dest.headers,
  };
  // A webhook batch is signed over the EXACT bytes on the wire, so the HMAC is
  // computed here (after serialization) rather than at payload-build time.
  if ((dest.kind ?? "otlp") === "webhook" && dest.secret) {
    headers["X-ExSIEM-Signature"] = `sha256=${createHmac("sha256", dest.secret).update(body).digest("hex")}`;
  }
  const res = await safeFetchJson(dest.endpoint, {
    method: "POST",
    headers,
    body,
    timeoutMs: dest.timeoutMs,
  });
  return res.ok;
}

function ensureTimer(): void {
  if (timer) return;
  timer = setInterval(() => { void flushOtlpExport(); }, flushMs);
  timer.unref?.();
}

let exporterStarted = false;

/** Start the exporter: read the env destination (if any) and begin the flush timer. */
export function startOtlpExporter(): void {
  // Guard the spool replay: a double-start without an intervening stop would
  // replay every spool file a second time (duplicate retry entries + inflated
  // queuedTotal). Config re-reads are harmless; the replay is not.
  const firstStart = !exporterStarted;
  exporterStarted = true;
  batchMax = Math.max(1, parseInt(process.env.OTLP_EXPORT_BATCH_MAX ?? "100", 10) || 100);
  flushMs = Math.max(250, parseInt(process.env.OTLP_EXPORT_FLUSH_MS ?? "2000", 10) || 2000);
  const rMax = parseInt(process.env.OTLP_EXPORT_RETRY_MAX ?? "5", 10);
  retryMaxAttempts = Number.isFinite(rMax) && rMax >= 0 ? rMax : 5; // 0 disables retry
  // Floor at 100ms: base 0 would make a failed batch due again within the SAME
  // flush call (flushDestination fails → processRetries re-attempts), burning two
  // attempts per tick and hammering a down endpoint with no spacing.
  const rBase = parseInt(process.env.OTLP_EXPORT_RETRY_BASE_MS ?? "2000", 10);
  retryBaseMs = Number.isFinite(rBase) && rBase >= 100 ? rBase : 2000;
  const dMax = parseInt(process.env.OTLP_EXPORT_DEFER_MAX_MS ?? "", 10);
  deferMaxMs = Number.isFinite(dMax) && dMax >= 1000 ? dMax : 15 * 60_000;

  if (process.env.ENABLE_OTLP_EXPORT === "true") {
    const endpoint = process.env.OTLP_EXPORT_ENDPOINT ?? "";
    if (!endpoint || !isValidExportEndpoint(endpoint)) {
      expLog.warn(`OTLP export enabled but OTLP_EXPORT_ENDPOINT is missing or not a valid http(s) URL — env destination NOT configured`);
    } else {
      let headers: Record<string, string> = {};
      const raw = process.env.OTLP_EXPORT_HEADERS;
      if (raw) {
        try {
          const parsed = JSON.parse(raw);
          if (parsed && typeof parsed === "object") for (const [k, v] of Object.entries(parsed)) headers[String(k)] = String(v);
        } catch { expLog.warn("OTLP_EXPORT_HEADERS is not valid JSON — ignoring"); }
      }
      envDest = {
        id: "env", endpoint, headers,
        timeoutMs: Math.max(1000, parseInt(process.env.OTLP_EXPORT_TIMEOUT_MS ?? "5000", 10) || 5000),
        minSeverityNumber: 0,
      };
      expLog.info(`OTLP exporter env destination → ${endpoint}`);
    }
  }
  // Restart-durable spool (opt-in). When a dir is set and retry is enabled, mirror
  // pending retry batches to disk and replay whatever a prior process left behind.
  const spoolDir = process.env.OTLP_EXPORT_SPOOL_DIR;
  if (spoolDir && retryMaxAttempts > 0 && firstStart) {
    try { spool = createFsSpoolStore(spoolDir); loadSpool(); expLog.info(`OTLP export spool → ${spoolDir}`); }
    catch (e: any) { spool = null; expLog.warn(`OTLP export spool init failed (${spoolDir}): ${e?.message ?? String(e)} — continuing in-memory only`); }
  }
  // The timer runs even with only per-tenant drains (added later via the DB
  // refresher); it's a cheap unref'd no-op when all buffers are empty.
  ensureTimer();
}

/** Stop the exporter, flush what remains (best-effort), and clear all state. */
export function stopOtlpExporter(): void {
  if (timer) { clearInterval(timer); timer = null; }
  void flushOtlpExport();
  envDest = null;
  tenantDests.clear();
  // Account for what we're discarding from memory — clearing the queue without
  // decrementing would leak `queuedTotal` and shrink the MAX_QUEUE budget for
  // any in-process restart.
  for (const e of retryQueue) queuedTotal -= e.alerts.length;
  retryQueue.length = 0;
  for (const b of buffers.values()) queuedTotal -= b.alerts.length;
  buffers.clear();
  flushingIds.clear();
  // Reset kind-warmth: after a restart the drain cache is cold again, and a
  // still-warm kind would let replayed spool batches orphan-drop before the DB
  // refresher repopulates the drains — the exact race the warmth gate prevents.
  loadedDrainKinds.clear();
  exporterStarted = false;
  // The spool reference is deliberately KEPT (not nulled): the shutdown flush
  // above is still in flight, and a batch that succeeds late must remove its
  // spool file (else the next process re-delivers it), while one that fails
  // late must persist (else it's lost despite the spool being configured).
  // Undelivered files remain on disk for the next process to replay.
}

export function getOtlpExportStats() {
  const retrying = retryQueue.reduce((n, e) => n + e.alerts.length, 0);
  let drainCount = envDest ? 1 : 0;
  for (const list of tenantDests.values()) drainCount += list.length;
  return { ...stats, queued: queuedTotal, retrying, spoolActive: spool !== null, destinations: drainCount, active: isOtlpExportActive() };
}

// ── test hooks — configure without env/network ──────────────────────────────────
export function __setSenderForTest(fn: Sender | null): void { sender = fn; }
export function __configureEnvForTest(overrides?: Partial<OtlpDestination>): void {
  envDest = { id: "env", endpoint: "https://collector.test/v1/logs", headers: {}, timeoutMs: 5000, minSeverityNumber: 0, ...overrides };
}
export function __setBatchMaxForTest(n: number): void { batchMax = n; }
export function __setRetryConfigForTest(cfg: { maxAttempts?: number; baseMs?: number; deferMaxMs?: number }): void {
  if (cfg.maxAttempts !== undefined) retryMaxAttempts = cfg.maxAttempts;
  if (cfg.baseMs !== undefined) retryBaseMs = cfg.baseMs;
  if (cfg.deferMaxMs !== undefined) deferMaxMs = cfg.deferMaxMs;
}
export function __setNowForTest(fn: (() => number) | null): void { nowFn = fn ?? (() => Date.now()); }
export function __setSpoolForTest(store: SpoolStore | null): void { spool = store; }
export function __loadSpoolForTest(): void { loadSpool(); }
export function __resetForTest(): void {
  if (timer) { clearInterval(timer); timer = null; }
  envDest = null; tenantDests.clear(); buffers.clear(); queuedTotal = 0; sender = null; flushingIds.clear();
  retryQueue.length = 0; retryMaxAttempts = 5; retryBaseMs = 2000; nowFn = () => Date.now();
  spool = null; spoolSeq = 0; loadedDrainKinds.clear(); exporterStarted = false; deferMaxMs = 15 * 60_000;
  batchMax = 100; flushMs = 2000;
  stats.enqueued = stats.delivered = stats.droppedOverflow = stats.droppedDelivery = stats.failures = stats.retryScheduled = 0;
}
