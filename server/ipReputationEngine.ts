/**
 * Multi-source IP reputation scoring
 * Aggregates data from multiple threat intel sources and internal DB
 *
 * #StumpIndustriesLLC;)
 */

import { db } from './db';
import { sql, eq, and } from 'drizzle-orm';
import { iocEntries, securityLogs, alerts } from '@shared/schema';
import { createChildLogger } from './logger';
import * as maxmind from './maxmindService';

const log = createChildLogger('ip-reputation');

export interface IpReputationScore {
  ip: string;
  overallScore: number;      // 0-100, higher = more malicious
  classification: 'clean' | 'suspicious' | 'malicious' | 'unknown';
  sources: IpReputationSource[];
  geolocation: GeoData | null;
  /**
   * True when geolocation enrichment was deferred (a public GeoIP lookup is
   * warming in the background and its answer is not in this response). Lets a
   * consumer tell "no geo data exists" apart from "geo has not landed yet"
   * rather than reading the gap as a clean verdict.
   */
  geolocationPending?: boolean;
  iocMatches: IocMatch[];
  internalActivity: InternalActivity;
  lastUpdated: string;
}

export interface IpReputationSource {
  name: string;
  score: number;      // 0-100
  categories: string[];
  confidence: number; // 0-1
  rawData?: unknown;
}

export interface GeoData {
  country: string;
  countryCode: string;
  region?: string;
  city?: string;
  isp?: string;
  org?: string;
  lat?: number;
  lon?: number;
  timezone?: string;
}

export interface IocMatch {
  id: string;
  type: string;
  severity: string;
  description: string;
  tags: string[];
}

export interface InternalActivity {
  firstSeen: string | null;
  lastSeen: string | null;
  totalEvents: number;
  alertCount: number;
  topCategories: string[];
  offenseCount: number;
}

// REMOVED: a hardcoded KNOWN_BAD_RANGES list ('185.220.', '45.142.') that added
// +40 to the reputation score — enough, on its own, to classify an address
// 'suspicious' (overallScore 40) and return that verdict to analysts via
// GET /api/reputation/ip/:ip and through batchIpReputation alert enrichment.
//
// This is the identical fabrication the sibling iocEnrichmentService.ts already
// deleted (see its SUSPICIOUS_PREFIXES removal note): nothing sourced or dated
// those prefixes, nothing kept them current, and a /8-style string prefix match
// (ip.startsWith) is not a CIDR test — it also catches addresses outside the
// intended allocations. A 'suspicious' verdict is what an analyst pivots and
// blocks on; this one was manufactured from a comment that even said "examples".
// The genuine signals in this file remain: the tenant's own IOC DB, its own
// alert/offense history, and disclosed geo risk. Tor exit nodes are a legitimate
// indicator — the honest way to use them is to ingest the published exit-node
// list as real threat intel, not to hardcode a partial prefix guess.

const GEO_HIGH_RISK_COUNTRIES = new Set(['KP', 'IR', 'RU', 'CN', 'SY', 'CU']); // Simplified — for scoring only

// Cache: avoid re-fetching GeoIP for same IP within 1 hour
// Size-capped at 10k entries to prevent unbounded memory growth
const GEO_CACHE_MAX = 10_000;
const geoCache = new Map<string, { data: GeoData | null; ts: number }>();
const GEO_CACHE_TTL_MS = 3_600_000;

// Drop cached geo (including negative "not found" entries) whenever a MaxMind
// sync lands new data, so freshly-synced networks resolve immediately instead
// of waiting out the cache TTL.
maxmind.onSyncComplete(() => geoCache.clear());

// Validate IPv4/IPv6 format before embedding in a URL path
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;
function isValidIpForGeo(ip: string): boolean {
  if (!ip || ip.length > 45) return false;
  return IPV4_RE.test(ip) || IPV6_RE.test(ip);
}

// ── Public GeoIP fallback controls (Build 50 audit, B50-UI-017) ──────────────
//
// The public ip-api.com fallback used to be awaited inline on the reputation
// response path with a 3s timeout and NOTHING else: no coalescing, no global
// concurrency bound, no breaker, no off switch. A page rendering one badge per
// IP therefore paid up to 3s per previously-unseen public IP, N concurrent
// lookups for the SAME cold IP each issued their own request, and a down or
// rate-limiting provider cost the full timeout every time. Measured in the
// audit: a single request at 3,020 ms, a ten-IP burst at 3,058 ms.
//
// Controls below, in the order they take effect:
//   GEOIP_PUBLIC_FALLBACK=off  — never call the public provider at all
//                                (air-gapped / privacy-sensitive deployments;
//                                local MaxMind then answers or geo is absent).
//   GEOIP_FALLBACK_TIMEOUT_MS  — per-request abort budget (default 1500ms).
//   in-flight coalescing       — one outbound request per IP, ever concurrent.
//   bounded concurrency        — at most GEOIP_MAX_CONCURRENCY outbound at once.
//   circuit breaker            — after repeated failures, stop calling for a
//                                cooldown instead of paying the timeout per IP.
const GEO_PUBLIC_FALLBACK_ENABLED = !/^(0|off|false|no)$/i.test(process.env.GEOIP_PUBLIC_FALLBACK ?? "on");
const GEO_FALLBACK_TIMEOUT_MS = Math.max(250, parseInt(process.env.GEOIP_FALLBACK_TIMEOUT_MS ?? "1500", 10) || 1500);
const GEO_MAX_CONCURRENCY = Math.max(1, parseInt(process.env.GEOIP_MAX_CONCURRENCY ?? "4", 10) || 4);
const GEO_BREAKER_THRESHOLD = 5;      // consecutive failures before opening
const GEO_BREAKER_COOLDOWN_MS = 60_000;

let geoInflightCount = 0;
let geoConsecutiveFailures = 0;
let geoBreakerOpenUntil = 0;

/** One shared promise per IP, so concurrent callers never duplicate a lookup. */
const geoInflight = new Map<string, Promise<GeoData | null>>();

function geoBreakerOpen(): boolean {
  return Date.now() < geoBreakerOpenUntil;
}

function noteGeoFailure(): void {
  if (++geoConsecutiveFailures >= GEO_BREAKER_THRESHOLD && !geoBreakerOpen()) {
    geoBreakerOpenUntil = Date.now() + GEO_BREAKER_COOLDOWN_MS;
    log.warn(`Public GeoIP provider failing — breaker open for ${GEO_BREAKER_COOLDOWN_MS / 1000}s (set GEOIP_PUBLIC_FALLBACK=off to disable it entirely, or sync a local MaxMind database)`);
  }
}

function cacheGeo(ip: string, data: GeoData | null): void {
  if (geoCache.size >= GEO_CACHE_MAX) {
    geoCache.delete(geoCache.keys().next().value!);
  }
  geoCache.set(ip, { data, ts: Date.now() });
}

/** Cache/MaxMind only — never touches the network. Used by the non-blocking path. */
async function geoFromLocalTiers(ip: string): Promise<{ hit: true; data: GeoData | null } | { hit: false }> {
  const cached = geoCache.get(ip);
  if (cached && Date.now() - cached.ts < GEO_CACHE_TTL_MS) return { hit: true, data: cached.data };

  // Prefer the locally-synced MaxMind database when it's enabled + populated:
  // no per-lookup network call, no ip-api.com rate limit, and it works offline.
  if (await maxmind.isDbGeoAvailable().catch(() => false)) {
    const m = await maxmind.lookup(ip).catch(() => null);
    if (m && (m.countryCode || m.city)) {
      const geo: GeoData = {
        country: m.countryName || m.countryCode || '',
        countryCode: m.countryCode || '',
        city: m.city || undefined,
        lat: m.latitude ?? undefined,
        lon: m.longitude ?? undefined,
      };
      cacheGeo(ip, geo);
      return { hit: true, data: geo };
    }
  }
  return { hit: false };
}

async function fetchGeoFromProvider(ip: string): Promise<GeoData | null> {
  try {
    const resp = await fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,isp,org,lat,lon,timezone`, {
      signal: AbortSignal.timeout(GEO_FALLBACK_TIMEOUT_MS),
    });
    if (!resp.ok) { noteGeoFailure(); cacheGeo(ip, null); return null; }
    const d = await resp.json() as Record<string, unknown>;
    // A well-formed "this IP has no data" answer is a SUCCESS for breaker
    // purposes — the provider is up, it just has nothing. Only transport
    // failures and non-OK statuses count against it.
    geoConsecutiveFailures = 0;
    if (d['status'] !== 'success') { cacheGeo(ip, null); return null; }
    const geo: GeoData = {
      country: d['country'] as string,
      countryCode: d['countryCode'] as string,
      region: d['regionName'] as string | undefined,
      city: d['city'] as string | undefined,
      isp: d['isp'] as string | undefined,
      org: d['org'] as string | undefined,
      lat: d['lat'] as number | undefined,
      lon: d['lon'] as number | undefined,
      timezone: d['timezone'] as string | undefined,
    };
    cacheGeo(ip, geo);
    return geo;
  } catch {
    noteGeoFailure();
    cacheGeo(ip, null);
    return null;
  }
}

/**
 * Full lookup: local tiers, then the public provider when permitted. Callers
 * that genuinely need coordinates (the threat map) await this; the reputation
 * response path does NOT — see geoIpNonBlocking.
 */
async function fetchGeoIp(ip: string): Promise<GeoData | null> {
  if (!isValidIpForGeo(ip) || isPrivateIp(ip)) return null;

  const local = await geoFromLocalTiers(ip);
  if (local.hit) return local.data;

  if (!GEO_PUBLIC_FALLBACK_ENABLED || geoBreakerOpen()) return null;

  // Coalesce: one outbound request per IP no matter how many badges ask.
  const existing = geoInflight.get(ip);
  if (existing) return existing;

  if (geoInflightCount >= GEO_MAX_CONCURRENCY) {
    // Over budget — answer "unknown" now rather than queueing behind a burst.
    // The IP stays uncached, so a later request retries it.
    return null;
  }

  geoInflightCount++;
  const p = fetchGeoFromProvider(ip).finally(() => {
    geoInflightCount--;
    geoInflight.delete(ip);
  });
  geoInflight.set(ip, p);
  return p;
}

/**
 * Geo for the REPUTATION path: returns whatever is available without ever
 * waiting on the network, and warms the cache in the background so the next
 * request for this IP has it. `deferred` is true when a lookup was started but
 * its answer is not in this response — the caller surfaces that rather than
 * letting a missing geo signal read as a confirmed clean verdict.
 */
async function geoIpNonBlocking(ip: string): Promise<{ geo: GeoData | null; deferred: boolean }> {
  if (!isValidIpForGeo(ip) || isPrivateIp(ip)) return { geo: null, deferred: false };
  const local = await geoFromLocalTiers(ip);
  if (local.hit) return { geo: local.data, deferred: false };
  if (!GEO_PUBLIC_FALLBACK_ENABLED || geoBreakerOpen()) return { geo: null, deferred: false };
  // Fire and forget: warm the cache without holding this response.
  void fetchGeoIp(ip).catch(() => {});
  return { geo: null, deferred: true };
}

function isPrivateIp(ipRaw: string): boolean {
  // IPv6 is case-insensitive and legally upper/mixed-case; lowercase once so
  // FE80::1 / FC00::1 aren't misclassified as public and leaked to ip-api.com.
  const ip = String(ipRaw || "").toLowerCase();
  // IPv6 loopback / link-local (fe80::/10 = fe8/fe9/fea/feb) / unique-local (fc00::/7)
  if (ip === '::1' || /^fe[89ab][0-9a-f]:/.test(ip) || ip.startsWith('fc') || ip.startsWith('fd')) return true;
  return ip.startsWith('10.') || ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||   // 172.16.0.0/12
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip) || // CGNAT 100.64.0.0/10
    ip.startsWith('169.254.') ||   // link-local
    ip.startsWith('127.') ||       // loopback /8 (was 127.0.0.1 only)
    ip === '0.0.0.0' || ip === '255.255.255.255';
}

export async function getIpReputation(ip: string, tenantId: string): Promise<IpReputationScore> {
  const sources: IpReputationSource[] = [];
  let totalScore = 0;
  let totalWeight = 0;
  // Resolved once, below, from the non-blocking geo path and reused for both the
  // heuristic and the response body — the old code awaited a full GeoIP lookup
  // TWICE per call (once for scoring, once to populate `geolocation`).
  let geoData: GeoData | null = null;
  let geoDeferred = false;

  // 1. Check internal IOC database
  const iocMatches: IocMatch[] = [];
  try {
    const iocs = await db.select({
      id: iocEntries.id,
      type: iocEntries.type,
      threatLevel: iocEntries.threatLevel,
      description: iocEntries.description,
      tags: iocEntries.tags,
    }).from(iocEntries)
      .where(and(
        eq(iocEntries.tenantId, tenantId),
        eq(iocEntries.value, ip),
        // Guard the lookup to IP-typed IOCs: without it a Domain/Hash/Email IOC
        // whose value string coincidentally equals the IP would match. IP IOCs are
        // stored with type "IP" everywhere (socOperations block-ip, agenticAI,
        // the watchlist type-normaliser).
        eq(iocEntries.type, "IP" as any),
        eq(iocEntries.isActive, true),
      ))
      .limit(5);

    for (const ioc of iocs) {
      iocMatches.push({
        id: ioc.id,
        type: ioc.type,
        severity: ioc.threatLevel ?? 'medium',
        description: ioc.description ?? '',
        tags: (ioc.tags as string[]) ?? [],
      });
    }

    if (iocMatches.length > 0) {
      const maxSev = iocMatches.some(i => i.severity === 'critical') ? 90 :
                     iocMatches.some(i => i.severity === 'high') ? 75 :
                     iocMatches.some(i => i.severity === 'medium') ? 55 : 35;
      sources.push({ name: 'ExSIEM IOC Database', score: maxSev, categories: iocMatches.map(i => i.type), confidence: 1.0 });
      totalScore += maxSev * 3; // High weight for internal IOC hits
      totalWeight += 3;
    }
  } catch (err) {
    log.warn('IOC lookup failed', { ip, err });
  }

  // 2. Pattern-based heuristic scoring
  if (!isPrivateIp(ip)) {
    let heuristicScore = 0;
    const heuristicCategories: string[] = [];

    // Geo risk scoring (a disclosed, confidence-0.5 geopolitical heuristic — NOT
    // fabricated intel like the removed prefix list). This is the only remaining
    // heuristic signal; the prefix guess that used to sit here is gone.
    //
    // Non-blocking (B50-UI-017): the reputation verdict is built from this
    // tenant's OWN IOC/alert/log evidence, which is all local. Holding that
    // whole response for up to 3s of public GeoIP per unseen IP made
    // badge-dense timeline and table views stall. Local tiers (cache/MaxMind)
    // still answer inline; a cold public lookup is warmed in the background and
    // lands on the next request.
    const geoResult = await geoIpNonBlocking(ip);
    const geo = geoResult.geo;
    geoData = geo;
    geoDeferred = geoResult.deferred;
    if (geo && GEO_HIGH_RISK_COUNTRIES.has(geo.countryCode)) {
      heuristicScore += 15;
      heuristicCategories.push('high-risk-country');
    }

    if (heuristicScore > 0) {
      sources.push({ name: 'Heuristic Analysis', score: heuristicScore, categories: heuristicCategories, confidence: 0.5 });
      totalScore += heuristicScore * 1;
      totalWeight += 1;
    }
  }

  // 3. Internal activity scoring
  let internalActivity: InternalActivity = {
    firstSeen: null, lastSeen: null, totalEvents: 0,
    alertCount: 0, topCategories: [], offenseCount: 0,
  };

  try {
    const since30d = new Date(Date.now() - 30 * 86_400_000);

    const logStats = await db.execute(sql`
      SELECT
        COUNT(*) as total,
        MIN(timestamp) as first_seen,
        MAX(timestamp) as last_seen,
        MODE() WITHIN GROUP (ORDER BY category) as top_category
      FROM security_logs
      WHERE tenant_id = ${tenantId}
        AND source_ip = ${ip}
        AND timestamp >= ${since30d}
    `).then((r: any) => (r.rows ?? r)[0]).catch(() => null);

    const alertStats = await db.execute(sql`
      SELECT COUNT(*) as n FROM alerts
      WHERE tenant_id = ${tenantId}
        AND metadata->>'sourceIp' = ${ip}
        AND created_at >= ${since30d}
    `).then((r: any) => (r.rows ?? r)[0]).catch(() => null);

    // Offenses have no IP column; an IP is tied to an offense through
    // offense_artifacts (artifact_type='ip_address'), which the stitching engine
    // populates. The prior query referenced non-existent offenses.source_ip /
    // raw_data columns, so it raised 42703 every call, the .catch swallowed it, and
    // offenseCount was permanently 0 — silently zeroing out the highest-weighted
    // scoring signal (Internal Offense History, ×3 weight).
    const offenseStats = await db.execute(sql`
      SELECT COUNT(DISTINCT o.id) as n
      FROM offenses o
      JOIN offense_artifacts oa ON oa.offense_id = o.id
      WHERE o.tenant_id = ${tenantId}
        AND oa.artifact_type = 'ip_address'
        AND oa.value = ${ip}
        AND o.created_at >= ${since30d}
    `).then((r: any) => (r.rows ?? r)[0]).catch(() => null);

    if (logStats) {
      internalActivity = {
        firstSeen: logStats.first_seen ? new Date(logStats.first_seen as string).toISOString() : null,
        lastSeen: logStats.last_seen ? new Date(logStats.last_seen as string).toISOString() : null,
        totalEvents: Number(logStats.total ?? 0),
        alertCount: Number(alertStats?.n ?? 0),
        topCategories: logStats.top_category ? [logStats.top_category as string] : [],
        offenseCount: Number(offenseStats?.n ?? 0),
      };

      // Score based on internal alerts
      if (internalActivity.alertCount > 0) {
        const alertScore = Math.min(70, internalActivity.alertCount * 10);
        sources.push({ name: 'Internal Alert History', score: alertScore, categories: ['alert-history'], confidence: 0.9 });
        totalScore += alertScore * 2;
        totalWeight += 2;
      }
      if (internalActivity.offenseCount > 0) {
        const offenseScore = Math.min(85, internalActivity.offenseCount * 20);
        sources.push({ name: 'Internal Offense History', score: offenseScore, categories: ['offense-history'], confidence: 1.0 });
        totalScore += offenseScore * 3;
        totalWeight += 3;
      }
    }
  } catch (err) {
    log.warn('Internal activity lookup failed', { ip, err });
  }

  // Compute overall score
  const overallScore = totalWeight > 0 ? Math.round(totalScore / totalWeight) : 0;
  const classification: IpReputationScore['classification'] =
    isPrivateIp(ip) ? 'clean' :
    overallScore >= 70 ? 'malicious' :
    overallScore >= 40 ? 'suspicious' :
    // An ACTIVE entry in the tenant's OWN IOC database must never be reported
    // 'clean' — the headline verdict would contradict the match in iocMatches[].
    // A low-severity IOC scored 35 (< 40) and fell straight through to 'clean'
    // before; floor it (and any IOC hit) at 'suspicious'.
    iocMatches.length > 0 ? 'suspicious' :
    sources.length === 0 ? 'unknown' : 'clean';

  return {
    ip,
    overallScore,
    classification,
    sources,
    geolocation: geoData,
    // True when a public GeoIP lookup was started but is not reflected here.
    // Stated rather than silent: without it, a missing geo signal is
    // indistinguishable from "this IP has no geolocation", and the
    // high-risk-country heuristic being absent would read as a confirmed clean
    // verdict instead of an enrichment that has not landed yet (B50-UI-017).
    geolocationPending: geoDeferred,
    iocMatches,
    internalActivity,
    lastUpdated: new Date().toISOString(),
  };
}

/**
 * Geolocation only — no IOC / alert / offense scoring queries. For callers
 * (like the threat-map stream) that need coordinates, not a verdict: a full
 * getIpReputation costs ~4 DB round-trips per IP, while this is a cache hit
 * or a single MaxMind/ip-api lookup.
 */
export async function lookupGeo(ip: string): Promise<GeoData | null> {
  return fetchGeoIp(ip);
}

// Batch reputation for multiple IPs (used by alert enrichment)
export async function batchIpReputation(
  ips: string[],
  tenantId: string
): Promise<Map<string, IpReputationScore>> {
  const uniqueIps = [...new Set(ips)].filter(Boolean).slice(0, 50);
  const results = new Map<string, IpReputationScore>();

  // Bounded worker pool rather than Promise.allSettled over the whole slice:
  // each getIpReputation runs ~4 tenant-scoped DB round-trips, so an unbounded
  // fan-out of 50 put 200 concurrent queries on the shared pool from a single
  // enrichment call (B50-UI-017 flagged the same fan-out for its outbound
  // lookups; those are now separately capped by GEO_MAX_CONCURRENCY).
  const BATCH_CONCURRENCY = 8;
  let cursor = 0;
  const worker = async () => {
    while (cursor < uniqueIps.length) {
      const ip = uniqueIps[cursor++];
      try {
        results.set(ip, await getIpReputation(ip, tenantId));
      } catch {
        // One bad IP must not drop the rest of the batch.
      }
    }
  };
  await Promise.all(
    Array.from({ length: Math.min(BATCH_CONCURRENCY, uniqueIps.length) }, worker),
  );

  return results;
}
