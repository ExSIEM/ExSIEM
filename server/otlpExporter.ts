/**
 * OTLP exporter (egress) — forward ExSIEM detection **alerts** OUT to external
 * OpenTelemetry collectors/backends as OTLP/HTTP **logs**. The mirror of the OTLP
 * receivers: with this on, ExSIEM becomes a *source* in an OTEL pipeline
 * (Grafana/Loki, Tempo, a downstream Collector, a managed backend), so detections
 * land next to the rest of an org's telemetry.
 *
 * TWO WAYS TO CONFIGURE A DESTINATION:
 *   1. A single **env** destination (ENABLE_OTLP_EXPORT + OTLP_EXPORT_ENDPOINT …)
 *      — simplest, one collector for the whole install.
 *   2. Per-tenant **drains** stored in the `data_export_otlp` table and managed via
 *      /api/data-export/otlp (see dataExportRoutes). Loaded into this module by a
 *      refresher that calls setOtlpDestinations() — so this file stays free of a
 *      db import (and unit-testable). Each drain has its own endpoint, headers,
 *      and a minimum-severity floor.
 * Both fan out from the same live tap (realtimePipeline's RULE_MATCH_IMMEDIATE).
 *
 * BEST-EFFORT + NON-BLOCKING. Alerts enqueue into per-destination bounded buffers
 * and a timer flushes each as one `ExportLogsServiceRequest`. The detection hot
 * path only does a cheap enqueue and never touches the network; a slow/broken
 * collector can't back-pressure ingest or grow memory.
 *
 * RETRY WITH BACKOFF. A failed batch is re-queued with exponential backoff (not
 * dropped on the first miss), so a transient collector outage — a network blip or
 * a brief 5xx — doesn't lose detections. Retries are bounded by the shared memory
 * cap and by a max-attempt count, after which the batch is dropped + counted.
 * NOTE: this is IN-PROCESS retry — it survives transient failures, NOT a process
 * restart; a restart-durable disk spool is a further follow-on.
 *
 * SSRF-SAFE. Delivery goes through `safeFetchJson` (pins the guard-resolved IP,
 * refuses 3xx redirects, blocks private/loopback/metadata hosts).
 */
import { safeFetchJson } from "./lib/ssrfGuard";
import { createChildLogger } from "./logger";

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

/** A resolved delivery target. `env` (the install-wide endpoint) or a tenant drain. */
export interface OtlpDestination {
  id: string;                 // "env" or the data_export_otlp row id
  tenantId?: string;          // undefined for the env destination (applies to all)
  endpoint: string;
  headers: Record<string, string>;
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
interface RetryEntry { dest: OtlpDestination; alerts: ExportableAlert[]; attempts: number; nextAt: number; }
const retryQueue: RetryEntry[] = [];
let retryMaxAttempts = 5;      // max retry attempts after the initial send (0 disables retry)
let retryBaseMs = 2000;        // backoff base; delay = base * 2^(attempt-1), capped below
const RETRY_MAX_BACKOFF_MS = 60_000;
let nowFn: () => number = () => Date.now(); // injectable clock for deterministic retry tests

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
function scheduleRetry(dest: OtlpDestination, batch: ExportableAlert[], attempts: number): void {
  if (attempts > retryMaxAttempts) { stats.droppedDelivery += batch.length; return; }
  if (queuedTotal + batch.length > MAX_QUEUE) { stats.droppedOverflow += batch.length; return; }
  const backoff = Math.min(retryBaseMs * Math.pow(2, attempts - 1), RETRY_MAX_BACKOFF_MS);
  retryQueue.push({ dest, alerts: batch, attempts, nextAt: nowFn() + backoff });
  queuedTotal += batch.length;
  stats.retryScheduled++;
}

async function flushDestination(destId: string): Promise<void> {
  if (flushingIds.has(destId)) return;
  const buf = buffers.get(destId);
  if (!buf || buf.alerts.length === 0) return;
  flushingIds.add(destId);
  const batch = buf.alerts.splice(0, Math.min(buf.alerts.length, 10_000)); // receiver per-request cap
  queuedTotal -= batch.length;
  try {
    const ok = await send(alertsToOtlpLogs(batch), buf.dest);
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
    try {
      const ok = await send(alertsToOtlpLogs(entry.alerts), entry.dest);
      if (ok) stats.delivered += entry.alerts.length;
      else { stats.failures++; scheduleRetry(entry.dest, entry.alerts, entry.attempts + 1); }
    } catch {
      stats.failures++;
      scheduleRetry(entry.dest, entry.alerts, entry.attempts + 1);
    }
  }
}

/** Flush every destination buffer, then process any due retries (best-effort). */
export async function flushOtlpExport(): Promise<void> {
  await Promise.all([...buffers.keys()].map((id) => flushDestination(id)));
  await processRetries();
}

async function defaultSend(payload: any, dest: OtlpDestination): Promise<boolean> {
  const res = await safeFetchJson(dest.endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...dest.headers },
    body: JSON.stringify(payload),
    timeoutMs: dest.timeoutMs,
  });
  return res.ok;
}

function ensureTimer(): void {
  if (timer) return;
  timer = setInterval(() => { void flushOtlpExport(); }, flushMs);
  timer.unref?.();
}

/** Start the exporter: read the env destination (if any) and begin the flush timer. */
export function startOtlpExporter(): void {
  batchMax = Math.max(1, parseInt(process.env.OTLP_EXPORT_BATCH_MAX ?? "100", 10) || 100);
  flushMs = Math.max(250, parseInt(process.env.OTLP_EXPORT_FLUSH_MS ?? "2000", 10) || 2000);
  const rMax = parseInt(process.env.OTLP_EXPORT_RETRY_MAX ?? "5", 10);
  retryMaxAttempts = Number.isFinite(rMax) && rMax >= 0 ? rMax : 5; // 0 disables retry
  const rBase = parseInt(process.env.OTLP_EXPORT_RETRY_BASE_MS ?? "2000", 10);
  retryBaseMs = Number.isFinite(rBase) && rBase >= 0 ? rBase : 2000;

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
  retryQueue.length = 0;
}

export function getOtlpExportStats() {
  const retrying = retryQueue.reduce((n, e) => n + e.alerts.length, 0);
  return { ...stats, queued: queuedTotal, retrying, destinations: (envDest ? 1 : 0) + tenantDests.size, active: isOtlpExportActive() };
}

// ── test hooks — configure without env/network ──────────────────────────────────
export function __setSenderForTest(fn: Sender | null): void { sender = fn; }
export function __configureEnvForTest(overrides?: Partial<OtlpDestination>): void {
  envDest = { id: "env", endpoint: "https://collector.test/v1/logs", headers: {}, timeoutMs: 5000, minSeverityNumber: 0, ...overrides };
}
export function __setBatchMaxForTest(n: number): void { batchMax = n; }
export function __setRetryConfigForTest(cfg: { maxAttempts?: number; baseMs?: number }): void {
  if (cfg.maxAttempts !== undefined) retryMaxAttempts = cfg.maxAttempts;
  if (cfg.baseMs !== undefined) retryBaseMs = cfg.baseMs;
}
export function __setNowForTest(fn: (() => number) | null): void { nowFn = fn ?? (() => Date.now()); }
export function __resetForTest(): void {
  if (timer) { clearInterval(timer); timer = null; }
  envDest = null; tenantDests.clear(); buffers.clear(); queuedTotal = 0; sender = null; flushingIds.clear();
  retryQueue.length = 0; retryMaxAttempts = 5; retryBaseMs = 2000; nowFn = () => Date.now();
  batchMax = 100; flushMs = 2000;
  stats.enqueued = stats.delivered = stats.droppedOverflow = stats.droppedDelivery = stats.failures = stats.retryScheduled = 0;
}
