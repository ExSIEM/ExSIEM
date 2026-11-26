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
 *
 * #StumpIndustriesLLC;)
 */
import { cycleWatch } from "./cycleWatch";
import { db } from "./db";
import { logIngestionSources, DEFAULT_TENANT_ID } from "@shared/schema";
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
/** Narrowest IPv4 prefix a non-default tenant may route by (env SOURCE_CIDR_MIN_PREFIX, default /16). */
export const SOURCE_CIDR_MIN_PREFIX = Math.min(32, Math.max(0, parseInt(process.env.SOURCE_CIDR_MIN_PREFIX ?? "16", 10) || 16));
let _timer: NodeJS.Timeout | null = null;
let _lastRefresh = 0;
let _refreshing = false;
let _ambiguous = 0; // count of device IPs / identical CIDRs claimed by >1 tenant (refused)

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

/**
 * Build the exact-IP map + CIDR list from Log Source rows, REFUSING to route a device
 * IP (or an identical CIDR) that is claimed by more than one tenant. A raw syslog
 * packet carries only its source IP, so this cache is what ASSIGNS the tenant — a plain
 * last-wins map would let two tenants that register the same sourceIp (shared NAT
 * egress, or one tenant claiming another's device IP — nothing enforces uniqueness)
 * silently route one tenant's traffic into the OTHER's partition, a cross-tenant data
 * exposure. A cross-tenant collision is dropped entirely so lookupSourceConfig returns
 * undefined and the ingest path falls back to its normal tenant resolution (or a
 * SYSLOG_REQUIRE_SOURCE_MATCH drop) instead of misattributing. Same-tenant duplicate
 * IPs keep the first entry (unchanged). NOTE: only exact-IP and identical-CIDR
 * collisions are detected; overlapping-but-different CIDRs across tenants are a rarer
 * misconfiguration left to source-registration validation.
 */
function buildIpIndex(rows: any[]): { byIp: Map<string, ResolvedSourceConfig>; cidrs: typeof _cidrs; ambiguous: number } {
  const byIp = new Map<string, ResolvedSourceConfig>();
  const ipOwner = new Map<string, string>();      // exact ip -> first-claiming tenantId
  const ambiguousIps = new Set<string>();
  const cidrOwner = new Map<string, string>();     // "normBase/mask" -> first-claiming tenantId
  const ambiguousCidrs = new Set<string>();
  const cidrs: typeof _cidrs = [];
  let wideRefused = 0;
  for (const row of rows) {
    const sip = (row as any).sourceIp?.trim();
    if (!sip) continue; // no device address → nothing to route by
    const cfg = toResolved(row);
    const slash = sip.indexOf("/");
    if (slash === -1) {
      if (ambiguousIps.has(sip)) continue; // already a known cross-tenant collision
      const owner = ipOwner.get(sip);
      if (owner === undefined) { ipOwner.set(sip, cfg.tenantId); byIp.set(sip, cfg); }
      else if (owner !== cfg.tenantId) { ambiguousIps.add(sip); byIp.delete(sip); }
      // else: same tenant re-claiming the IP → keep the first entry
      continue;
    }
    if (cidrs.length >= MAX_CIDR_ENTRIES) continue;
    const base = ipv4ToInt(sip.slice(0, slash));
    const bits = parseInt(sip.slice(slash + 1), 10);
    if (base === null || !Number.isFinite(bits) || bits < 0 || bits > 32) continue;
    // A tenant admin could register 0.0.0.0/0 (or 10.0.0.0/8 ahead of another
    // tenant's 10.1.0.0/16) and claim every sender no exact row matched —
    // including public senders the trust gate would have refused. Prefixes
    // shorter than the floor route nothing unless the row is the default
    // tenant's; overlaps across tenants are resolved longest-prefix below and
    // an identical-prefix cross-tenant claim stays ambiguous.
    if (bits < SOURCE_CIDR_MIN_PREFIX && cfg.tenantId !== DEFAULT_TENANT_ID) { wideRefused++; continue; }
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    const norm = (base & mask) >>> 0;
    const key = `${norm}/${mask}`;
    if (ambiguousCidrs.has(key)) continue;
    const owner = cidrOwner.get(key);
    if (owner === undefined) { cidrOwner.set(key, cfg.tenantId); cidrs.push({ base: norm, mask, cfg }); }
    else if (owner !== cfg.tenantId) {
      ambiguousCidrs.add(key);
      for (let i = cidrs.length - 1; i >= 0; i--) if (cidrs[i].base === norm && cidrs[i].mask === mask) cidrs.splice(i, 1);
    }
  }
  // Longest prefix wins: the lookup takes the first match, so order by
  // specificity instead of insertion (row order was non-deterministic).
  cidrs.sort((a, b) => b.mask - a.mask || a.base - b.base);
  if (wideRefused > 0) scLog.warn(`source-config: ${wideRefused} Log Source CIDR(s) wider than /${SOURCE_CIDR_MIN_PREFIX} refused for routing (only the default tenant may register a catch-all prefix)`);
  return { byIp, cidrs, ambiguous: ambiguousIps.size + ambiguousCidrs.size };
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_source_config_refresh = cycleWatch("source-config-refresh");
export async function refreshSourceConfigs(): Promise<void> {
  if (_watch_source_config_refresh.busy(_refreshing)) return;
  _refreshing = true;
  try {
    const rows = await db.select().from(logIngestionSources)
      .where(eq(logIngestionSources.isEnabled, true))
      .limit(10_000);
    if (rows.length >= 10_000) scLog.warn("source-config: 10,000 enabled Log Sources loaded — rows beyond the cap are NOT routed (they fall back to default-tenant resolution)");
    const { byIp, cidrs, ambiguous } = buildIpIndex(rows as any[]);
    _byIp = byIp;
    _cidrs = cidrs;
    if (ambiguous !== _ambiguous && ambiguous > 0) {
      scLog.warn(`source-config: ${ambiguous} device IP/CIDR(s) claimed by more than one tenant — refusing to route them (falling back to default tenant resolution) to prevent cross-tenant log misattribution`);
    }
    _ambiguous = ambiguous;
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
  return { exactIps: _byIp.size, cidrs: _cidrs.length, ambiguous: _ambiguous, lastRefresh: _lastRefresh ? new Date(_lastRefresh).toISOString() : null };
}

/** Test hook: inject a snapshot without a DB. Uses the SAME collision-aware builder
 * as refreshSourceConfigs so tests exercise the real routing/ambiguity logic. */
export function _setSourceConfigsForTest(rows: any[]): void {
  const { byIp, cidrs, ambiguous } = buildIpIndex(rows);
  _byIp = byIp;
  _cidrs = cidrs;
  _ambiguous = ambiguous;
  _lastRefresh = Date.now();
}
