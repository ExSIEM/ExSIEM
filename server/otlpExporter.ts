/**
 * OTLP exporter (egress) — forward ExSIEM detection **alerts** OUT to an external
 * OpenTelemetry collector/backend as OTLP/HTTP **logs** (JSON). The mirror image
 * of the OTLP receivers: with this on, ExSIEM becomes a *source* in an OTEL
 * pipeline (Grafana/Loki, Tempo, a downstream Collector, a managed observability
 * backend), so detections land next to the rest of an org's telemetry.
 *
 * BEST-EFFORT + NON-BLOCKING. Alerts enqueue into a bounded in-memory buffer and
 * a timer flushes them as ONE `ExportLogsServiceRequest` — the detection hot path
 * (realtimePipeline's RULE_MATCH_IMMEDIATE) only does a cheap enqueue and never
 * blocks on the network. On buffer overflow or a delivery failure the batch is
 * dropped and counted (no retry in this increment — at-least-once delivery with a
 * durable spool is a follow-on), so a slow/broken collector can never back-pressure
 * or grow memory without bound.
 *
 * SSRF-SAFE. Delivery goes through `safeFetchJson` (pins the guard-resolved IP,
 * refuses 3xx redirects, blocks private/loopback/metadata hosts) — the same guard
 * the data-export webhooks use.
 *
 * OFF BY DEFAULT, env-gated (per-tenant DB config is a deliberate follow-on):
 *   ENABLE_OTLP_EXPORT=true
 *   OTLP_EXPORT_ENDPOINT=https://collector.example.com/v1/logs
 *   OTLP_EXPORT_HEADERS={"authorization":"Bearer <token>"}   (JSON object, optional)
 *   OTLP_EXPORT_TIMEOUT_MS=5000   OTLP_EXPORT_BATCH_MAX=100   OTLP_EXPORT_FLUSH_MS=2000
 *
 * Scope: this increment forwards the streaming single-event detection alerts
 * (the live RULE_MATCH_IMMEDIATE signal). Threshold/batch-created alerts and
 * per-tenant destination config are follow-ons.
 */
import { safeFetchJson } from "./lib/ssrfGuard";
import { createChildLogger } from "./logger";

// Lightweight startup validation — reject an obviously-bad endpoint early with a
// clear log. The REAL SSRF enforcement (private/metadata-host block, IP pinning,
// redirect refusal) happens per-request inside safeFetchJson, so this only checks
// the URL is well-formed http(s) — no need to pull in the db-backed integration
// allowlist here.
function isValidExportEndpoint(raw: string): boolean {
  try { const u = new URL(raw); return u.protocol === "https:" || u.protocol === "http:"; }
  catch { return false; }
}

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

// ── config (read at start) ──────────────────────────────────────────────────────
let cfg: {
  endpoint: string;
  headers: Record<string, string>;
  timeoutMs: number;
  batchMax: number;
  flushMs: number;
} | null = null;

// ── bounded buffer + stats ──────────────────────────────────────────────────────
const MAX_QUEUE = 10_000; // hard memory bound; excess is dropped + counted
let queue: ExportableAlert[] = [];
let timer: NodeJS.Timeout | null = null;
let flushing = false;
const stats = { enqueued: 0, delivered: 0, droppedOverflow: 0, droppedDelivery: 0, failures: 0 };

// A pluggable sender so tests can assert the payload without real egress. Defaults
// to the SSRF-guarded fetch. Returns whether the batch was accepted (2xx).
type Sender = (payload: any) => Promise<boolean>;
let sender: Sender | null = null;

// ── severity mapping: ExSIEM rule severity → OTLP severityNumber ────────────────
// OTLP bands: TRACE 1-4, DEBUG 5-8, INFO 9-12, WARN 13-16, ERROR 17-20, FATAL 21-24.
function severityNumber(sev?: string): number {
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

/** Is the exporter active (enabled + configured)? Cheap boolean for the hot path. */
export function isOtlpExportActive(): boolean { return cfg !== null; }

/** Enqueue one alert for export. Non-blocking; drops + counts on overflow. */
export function exportAlert(alert: ExportableAlert): void {
  if (!cfg) return;
  if (queue.length >= MAX_QUEUE) { stats.droppedOverflow++; return; }
  queue.push(alert);
  stats.enqueued++;
  if (queue.length >= cfg.batchMax) { void flushOtlpExport(); }
}

/** Flush the current buffer as one OTLP export request. Best-effort. */
export async function flushOtlpExport(): Promise<void> {
  if (!cfg || flushing || queue.length === 0) return;
  flushing = true;
  // Cap a single request at the receiver's per-request record limit.
  const batch = queue.splice(0, Math.min(queue.length, 10_000));
  try {
    const payload = alertsToOtlpLogs(batch);
    const ok = sender ? await sender(payload) : await defaultSend(payload);
    if (ok) stats.delivered += batch.length;
    else { stats.droppedDelivery += batch.length; stats.failures++; }
  } catch (e: any) {
    stats.droppedDelivery += batch.length; stats.failures++;
    // Rate-limited by the logger's own dedupe; a slow collector shouldn't spam.
    expLog.warn(`OTLP export flush failed (dropped ${batch.length}): ${e?.message ?? String(e)}`);
  } finally {
    flushing = false;
  }
}

async function defaultSend(payload: any): Promise<boolean> {
  const res = await safeFetchJson(cfg!.endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...cfg!.headers },
    body: JSON.stringify(payload),
    timeoutMs: cfg!.timeoutMs,
  });
  return res.ok;
}

/** Start the exporter (no-op unless ENABLE_OTLP_EXPORT=true + a valid endpoint). */
export function startOtlpExporter(): void {
  if (cfg) return; // idempotent
  if (process.env.ENABLE_OTLP_EXPORT !== "true") return;

  const endpoint = process.env.OTLP_EXPORT_ENDPOINT ?? "";
  if (!endpoint || !isValidExportEndpoint(endpoint)) {
    expLog.warn(`OTLP export enabled but OTLP_EXPORT_ENDPOINT is missing or not a valid http(s) URL — exporter NOT started`);
    return;
  }
  let headers: Record<string, string> = {};
  const rawHeaders = process.env.OTLP_EXPORT_HEADERS;
  if (rawHeaders) {
    try {
      const parsed = JSON.parse(rawHeaders);
      if (parsed && typeof parsed === "object") {
        for (const [k, v] of Object.entries(parsed)) headers[String(k)] = String(v);
      }
    } catch { expLog.warn("OTLP_EXPORT_HEADERS is not valid JSON — ignoring"); }
  }
  cfg = {
    endpoint,
    headers,
    timeoutMs: Math.max(1000, parseInt(process.env.OTLP_EXPORT_TIMEOUT_MS ?? "5000", 10) || 5000),
    batchMax: Math.max(1, parseInt(process.env.OTLP_EXPORT_BATCH_MAX ?? "100", 10) || 100),
    flushMs: Math.max(250, parseInt(process.env.OTLP_EXPORT_FLUSH_MS ?? "2000", 10) || 2000),
  };
  timer = setInterval(() => { void flushOtlpExport(); }, cfg.flushMs);
  timer.unref?.();
  expLog.info(`OTLP exporter → ${endpoint} (batch ${cfg.batchMax}/${cfg.flushMs}ms, forwarding detection alerts as OTLP logs)`);
}

/** Stop the exporter and flush what remains (best-effort). */
export function stopOtlpExporter(): void {
  if (timer) { clearInterval(timer); timer = null; }
  const wasActive = cfg !== null;
  if (wasActive) { void flushOtlpExport(); }
  cfg = null;
  queue = [];
}

export function getOtlpExportStats() { return { ...stats, queued: queue.length, active: cfg !== null }; }

// Test hooks — configure the exporter and inject a sender without env/network.
export function __setSenderForTest(fn: Sender | null): void { sender = fn; }
export function __configureForTest(overrides?: Partial<NonNullable<typeof cfg>>): void {
  cfg = { endpoint: "https://collector.test/v1/logs", headers: {}, timeoutMs: 5000, batchMax: 100, flushMs: 2000, ...overrides };
}
export function __resetForTest(): void {
  if (timer) { clearInterval(timer); timer = null; }
  cfg = null; queue = []; sender = null; flushing = false;
  stats.enqueued = stats.delivered = stats.droppedOverflow = stats.droppedDelivery = stats.failures = 0;
}
