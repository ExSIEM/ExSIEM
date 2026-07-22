/**
 * Runtime per-source configuration — makes log_ingestion_sources ENFORCED, not
 * informational.
 *
 * The Log Sources table has always carried parserType, parserConfig,
 * maxEventsPerSecond/burstLimit and a device sourceIp — but the ingest runtime
 * never read them (the schema literally said "for display and future routing").
 * This cache closes that gap, Splunk-props.conf-style but UI-driven:
 *
 *   - parserType pin      → validated at parse time; a pinned source whose
 *                           traffic stops matching its pin surfaces as a
 *                           parse-health signal instead of silently drifting
 *   - parserConfig extras → { timezoneOffsetMinutes } per-source RFC3164
 *                           interpretation (device-local fleets), and
 *                           { multiline: { enabled, startPattern?, maxLines?,
 *                           maxBytes?, flushMs? } } for stack-trace joining
 *   - maxEventsPerSecond/burstLimit → per-source ingest ceiling enforced in the
 *                           syslog path (was config-only)
 *
 * Refreshes every 30s from Postgres; lookups are O(1) by exact device IP with
 * a bounded linear scan for CIDR entries. Fail-open: no row / refresh failure
 * means "no per-source overrides", never dropped traffic.
 */
import { db } from "./db";
import { logIngestionSources } from "@shared/schema";
import { eq } from "drizzle-orm";
import { createChildLogger } from "./logger";

const scLog = createChildLogger("source-config");

const REFRESH_MS = 30_000;
const MAX_CIDR_ENTRIES = 512; // linear-scan bound; exact-IP entries are unbounded map lookups

export interface ResolvedSourceConfig {
  id: string;
  tenantId: string;
  name: string;
  parserType: string;             // "auto" | "syslog_rfc3164" | "json" | "cef" | "leef" | ...
  tzOffsetMinutes?: number;       // parserConfig.timezoneOffsetMinutes — device-local RFC3164 senders
  multiline?: {
    enabled: boolean;
    startPattern?: string;        // regex: a line MATCHING this starts a new event
    maxLines?: number;
    maxBytes?: number;
    flushMs?: number;
  };
  maxEventsPerSecond?: number;
  burstLimit?: number;
}

let _byIp = new Map<string, ResolvedSourceConfig>();
let _cidrs: Array<{ base: number; mask: number; cfg: ResolvedSourceConfig }> = [];
let _timer: NodeJS.Timeout | null = null;
let _lastRefresh = 0;
let _refreshing = false;

function ipv4ToInt(ip: string): number | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = [+m[1], +m[2], +m[3], +m[4]];
  if (parts.some(p => p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function toResolved(row: any): ResolvedSourceConfig {
  const pc = (row.parserConfig ?? {}) as any;
  const tzRaw = Number(pc.timezoneOffsetMinutes);
  const ml = pc.multiline && typeof pc.multiline === "object" ? pc.multiline : undefined;
  return {
    id: row.id,
    tenantId: row.tenantId,
    name: row.name,
    parserType: row.parserType ?? "auto",
    tzOffsetMinutes: Number.isFinite(tzRaw) && Math.abs(tzRaw) <= 14 * 60 ? tzRaw : undefined,
    multiline: ml?.enabled ? {
      enabled: true,
      startPattern: typeof ml.startPattern === "string" ? ml.startPattern : undefined,
      maxLines: Number.isFinite(+ml.maxLines) ? Math.min(500, Math.max(2, +ml.maxLines)) : 50,
      maxBytes: Number.isFinite(+ml.maxBytes) ? Math.min(262_144, Math.max(1024, +ml.maxBytes)) : 32_768,
      flushMs: Number.isFinite(+ml.flushMs) ? Math.min(10_000, Math.max(100, +ml.flushMs)) : 1_500,
    } : undefined,
    maxEventsPerSecond: row.maxEventsPerSecond > 0 ? row.maxEventsPerSecond : undefined,
    burstLimit: row.burstLimit > 0 ? row.burstLimit : undefined,
  };
}

export async function refreshSourceConfigs(): Promise<void> {
  if (_refreshing) return;
  _refreshing = true;
  try {
    const rows = await db.select().from(logIngestionSources)
      .where(eq(logIngestionSources.isEnabled, true))
      .limit(10_000);
    const byIp = new Map<string, ResolvedSourceConfig>();
    const cidrs: typeof _cidrs = [];
    for (const row of rows) {
      const sip = (row as any).sourceIp?.trim();
      if (!sip) continue; // no device address → nothing to route by
      const cfg = toResolved(row);
      const slash = sip.indexOf("/");
      if (slash === -1) {
        byIp.set(sip, cfg);
        continue;
      }
      if (cidrs.length >= MAX_CIDR_ENTRIES) continue;
      const base = ipv4ToInt(sip.slice(0, slash));
      const bits = parseInt(sip.slice(slash + 1), 10);
      if (base === null || !Number.isFinite(bits) || bits < 0 || bits > 32) continue;
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      cidrs.push({ base: (base & mask) >>> 0, mask, cfg });
    }
    _byIp = byIp;
    _cidrs = cidrs;
    _lastRefresh = Date.now();
  } catch (err: any) {
    // Fail-open: keep serving the previous snapshot.
    scLog.debug(`source-config refresh failed (keeping previous snapshot): ${err?.message ?? String(err)}`);
  } finally {
    _refreshing = false;
  }
}

/** O(1) exact-IP lookup, bounded CIDR fallback. Returns undefined = no overrides. */
export function lookupSourceConfig(ip: string | undefined): ResolvedSourceConfig | undefined {
  if (!ip) return undefined;
  if (Date.now() - _lastRefresh > REFRESH_MS && !_refreshing) {
    refreshSourceConfigs().catch(() => {});
  }
  const exact = _byIp.get(ip);
  if (exact) return exact;
  if (_cidrs.length > 0) {
    const n = ipv4ToInt(ip);
    if (n !== null) {
      for (const c of _cidrs) {
        if (((n & c.mask) >>> 0) === c.base) return c.cfg;
      }
    }
  }
  return undefined;
}

export function startSourceConfigCache(): void {
  if (_timer) return;
  refreshSourceConfigs().catch(() => {});
  _timer = setInterval(() => { refreshSourceConfigs().catch(() => {}); }, REFRESH_MS);
  _timer.unref();
  scLog.info(`Per-source config cache started (refresh ${REFRESH_MS / 1000}s) — parser pins, timezones, and rate limits from Log Sources are now ENFORCED at ingest`);
}

export function stopSourceConfigCache(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}

export function getSourceConfigCacheStats() {
  return { exactIps: _byIp.size, cidrs: _cidrs.length, lastRefresh: _lastRefresh ? new Date(_lastRefresh).toISOString() : null };
}

/** Test hook: inject a snapshot without a DB. */
export function _setSourceConfigsForTest(rows: any[]): void {
  _byIp = new Map();
  _cidrs = [];
  for (const row of rows) {
    const sip = row.sourceIp?.trim();
    if (!sip) continue;
    const cfg = toResolved(row);
    const slash = sip.indexOf("/");
    if (slash === -1) { _byIp.set(sip, cfg); continue; }
    const base = ipv4ToInt(sip.slice(0, slash));
    const bits = parseInt(sip.slice(slash + 1), 10);
    if (base === null || bits < 0 || bits > 32) continue;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    _cidrs.push({ base: (base & mask) >>> 0, mask, cfg });
  }
  _lastRefresh = Date.now();
}
