/**
 * IOC Enrichment Service
 *
 * Asynchronously enriches indicators of compromise (IPs, domains, hashes)
 * using VirusTotal and AbuseIPDB when API keys are configured.
 * Falls back to local heuristics when keys are absent.
 *
 * Design goals:
 * - NEVER blocks the ingest hot path
 * - In-process LRU cache with 1-hour TTL (max 10,000 entries)
 * - Semaphore-limited external API concurrency (max 4 concurrent)
 * - Graceful degradation with no API keys configured
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { db } from './db';
import { sql } from 'drizzle-orm';
import { createChildLogger } from './logger';
import { isPrivateOrReservedIp } from "./ipScope";

const log = createChildLogger('ioc-enrichment');

// ── Types ─────────────────────────────────────────────────────────────────────

export interface EnrichmentResult {
  indicator: string;
  type: 'ip' | 'domain' | 'hash' | 'url';
  malicious: boolean;
  confidence: number;     // 0-100
  sources: string[];      // e.g. ["VirusTotal", "AbuseIPDB"]
  tags: string[];         // e.g. ["botnet", "scanner", "tor-exit", "ransomware"]
  country?: string;
  asn?: string;
  lastSeen?: Date;
  cachedAt: Date;
}

// ── LRU Cache ─────────────────────────────────────────────────────────────────

const CACHE_MAX = 10_000;
const CACHE_TTL_MS = 3_600_000; // 1 hour
// A DEGRADED verdict — external feeds were configured but every call failed
// transiently (429 rate-limit / 5xx / timeout), so the result is only the local
// heuristic, NOT an authoritative feed answer — must NOT be pinned for the full hour.
// queryVirusTotal/queryAbuseIPDB return null on failure (indistinguishable from
// "clean"), so caching that fallback at CACHE_TTL_MS would report a genuinely
// malicious indicator clean for an hour after a single 429. Cache it briefly so the
// next lookup re-queries once the feed recovers.
const DEGRADED_CACHE_TTL_MS = 60_000; // 1 minute

interface CacheEntry {
  result: EnrichmentResult;
  expiresAt: number;
}

// Simple LRU: Map preserves insertion order; we delete oldest when at capacity
const enrichmentCache = new Map<string, CacheEntry>();

function cacheGet(key: string): EnrichmentResult | null {
  const entry = enrichmentCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    enrichmentCache.delete(key);
    return null;
  }
  // Move to end (most recently used)
  enrichmentCache.delete(key);
  enrichmentCache.set(key, entry);
  return entry.result;
}

function cacheSet(key: string, result: EnrichmentResult, ttlMs: number = CACHE_TTL_MS): void {
  // Evict oldest if at capacity
  if (enrichmentCache.size >= CACHE_MAX) {
    enrichmentCache.delete(enrichmentCache.keys().next().value!);
  }
  enrichmentCache.set(key, { result, expiresAt: Date.now() + ttlMs });
}

// ── Semaphore (max 4 concurrent external API calls) ───────────────────────────

let activeApiCalls = 0;
const MAX_CONCURRENT = 4;
const semaphoreQueue: Array<() => void> = [];

async function acquireSemaphore(): Promise<void> {
  if (activeApiCalls < MAX_CONCURRENT) {
    activeApiCalls++;
    return;
  }
  return new Promise<void>(resolve => {
    semaphoreQueue.push(resolve);
  });
}

function releaseSemaphore(): void {
  const next = semaphoreQueue.shift();
  if (next) {
    next();
  } else {
    activeApiCalls--;
  }
}

// ── API call counters (for stats) ─────────────────────────────────────────────

let vtCallCount = 0;
let abuseCallCount = 0;
let totalEnriched = 0;
let totalMalicious = 0;
let workerInterval: ReturnType<typeof setInterval> | null = null;
let workerRunning = false;

// ── Validators ────────────────────────────────────────────────────────────────

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
// Must contain at least one colon. A bare hex run (no colon) is NOT IPv6 — it's
// a hash. Without the colon requirement this matched every 32/40/64-char MD5/
// SHA1/SHA256 (all hex), so hash IOCs were classified as IPs and enriched via
// the IP path (AbuseIPDB / VT-IP) instead of VT file lookup — a silent miss.
const IPV6_RE = /^[0-9a-fA-F:]*:[0-9a-fA-F:]*$/;
// Every label (not just the leftmost) may contain hyphens/digits; only the TLD is
// letters-only. The old form applied the hyphen/digit class to the FIRST label only
// and matched later labels with [a-zA-Z]{2,}, so any subdomain with a hyphen/digit in
// a non-leftmost label (login.evil-corp.com, api.web-mail.com, web.srv-01.example.com)
// failed detectType → enrichIndicator bailed before caching or calling any feed, so
// that whole class of hosts was perpetually {pending} and never enriched. This now
// matches the sibling detector in threatIntelHub.ts (which the comment there claims).
const DOMAIN_RE = /^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
const HASH_RE = /^[0-9a-fA-F]{32,64}$/;

function detectType(indicator: string): 'ip' | 'domain' | 'hash' | 'url' | null {
  if (IPV4_RE.test(indicator) || IPV6_RE.test(indicator)) return 'ip';
  if (HASH_RE.test(indicator)) return 'hash';
  if (indicator.startsWith('http://') || indicator.startsWith('https://')) return 'url';
  if (DOMAIN_RE.test(indicator)) return 'domain';
  return null;
}

// Delegates to the single definition in ipScope.ts. This file used to carry
// its own copy with a comment reading "must match the hardened siblings" —
// three files kept in step by hand, and a note asking the next person to keep
// doing it. Five other copies had drifted. (EX63-006)
const isPrivateIp = (ipRaw: string): boolean => isPrivateOrReservedIp(ipRaw);

// REMOVED: a hardcoded SUSPICIOUS_PREFIXES list ('185.220.', '45.142.',
// '194.165.', '89.248.', '80.82.') that stamped confidence 60 — and therefore a
// malicious verdict — on any address merely STARTING with one of those strings.
//
// Nothing sourced those five prefixes, nothing dated them, and nothing kept them
// current: network allocations move, and a /8-style string prefix match is not a
// CIDR test, so it also caught addresses outside the intended ranges. A verdict
// of "malicious, 60% confidence" carries a real cost — it is what an analyst
// blocks on — and this one was manufactured from a comment.
//
// The genuine signals in this file remain and are unchanged: AbuseIPDB (when an
// API key is configured) and the tenant's OWN security_logs scan/brute-force
// history. Tor exit nodes are a legitimate indicator; the honest way to use them
// is to ingest the published exit-node list as real threat intel, not to hardcode
// a partial prefix guess here.

// ── AbuseIPDB integration ─────────────────────────────────────────────────────

async function queryAbuseIPDB(ip: string): Promise<Partial<EnrichmentResult> | null> {
  const apiKey = process.env.ABUSEIPDB_API_KEY;
  if (!apiKey) return null;

  await acquireSemaphore();
  try {
    abuseCallCount++;
    const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
    const resp = await fetch(url, {
      headers: {
        Key: apiKey,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(8000),
    });

    if (!resp.ok) {
      log.warn('AbuseIPDB request failed', { ip, status: resp.status });
      return null;
    }

    const body = await resp.json() as { data?: Record<string, unknown> };
    const data = body.data;
    if (!data) return null;

    const score = Number(data['abuseConfidenceScore'] ?? 0);
    const country = (data['countryCode'] as string | undefined) ?? undefined;
    const tags: string[] = [];

    if (score >= 80) tags.push('high-abuse');
    if (score >= 50) tags.push('reported-abuse');
    // Whitelisted is an AUTHORITATIVE clean answer, not a transient failure —
    // null here means "429/5xx/timeout, re-query soon" and triggered the 60s
    // degraded TTL, so every whitelisted IP (CDN/corporate egress, exactly what
    // the background worker sees most) was re-queried roughly once a minute
    // forever. Return a clean success so it caches for the full TTL.
    if ((data['isWhitelisted'] as boolean)) {
      return { malicious: false, confidence: 0, sources: ['AbuseIPDB'], tags: ['whitelisted'], country };
    }

    return {
      malicious: score >= 50,
      confidence: score,
      sources: ['AbuseIPDB'],
      tags,
      country,
    };
  } catch (err: any) {
    log.warn(`AbuseIPDB query error for ${ip}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return null;
  } finally {
    releaseSemaphore();
  }
}

// ── VirusTotal integration ────────────────────────────────────────────────────

async function queryVirusTotal(indicator: string, type: 'ip' | 'domain' | 'hash' | 'url'): Promise<Partial<EnrichmentResult> | null> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) return null;

  const pathMap: Record<string, string> = {
    ip: `ip_addresses/${encodeURIComponent(indicator)}`,
    domain: `domains/${encodeURIComponent(indicator)}`,
    hash: `files/${encodeURIComponent(indicator)}`,
    // VT v3 /urls/{id} takes the URL *identifier* — unpadded URL-safe base64 of
    // the URL — never the percent-encoded URL itself, which VT 404s for EVERY
    // input. Since 404 is read as "not in VT → not malicious" below, the old
    // path reported known-bad URLs clean, and the doomed call was re-issued on
    // each 60s degraded-TTL expiry, burning quota forever.
    url: `urls/${Buffer.from(indicator, 'utf8').toString('base64url')}`,
  };

  const path = pathMap[type];
  if (!path) return null;

  await acquireSemaphore();
  try {
    vtCallCount++;
    const resp = await fetch(`https://www.virustotal.com/api/v3/${path}`, {
      headers: { 'x-apikey': apiKey },
      signal: AbortSignal.timeout(10000),
    });

    if (resp.status === 404) return null; // Not found in VT — not malicious
    if (!resp.ok) {
      log.warn('VirusTotal request failed', { indicator, status: resp.status });
      return null;
    }

    const body = await resp.json() as { data?: { attributes?: Record<string, unknown> } };
    const attrs = body.data?.attributes;
    if (!attrs) return null;

    const stats = attrs['last_analysis_stats'] as Record<string, number> | undefined;
    const maliciousCount = stats?.['malicious'] ?? 0;
    const totalEngines = Object.values(stats ?? {}).reduce((a, b) => a + b, 0);
    const confidence = totalEngines > 0 ? Math.round((maliciousCount / totalEngines) * 100) : 0;

    const tags: string[] = [];
    // Extract popular threat categories from VT
    const categories = attrs['categories'] as Record<string, string> | undefined;
    if (categories) {
      const catValues = Object.values(categories).map(c => c.toLowerCase());
      if (catValues.some(c => c.includes('botnet'))) tags.push('botnet');
      if (catValues.some(c => c.includes('ransomware'))) tags.push('ransomware');
      if (catValues.some(c => c.includes('phishing'))) tags.push('phishing');
      if (catValues.some(c => c.includes('scanner') || c.includes('scan'))) tags.push('scanner');
      if (catValues.some(c => c.includes('tor'))) tags.push('tor-exit');
      if (catValues.some(c => c.includes('spam'))) tags.push('spam');
    }

    const country = attrs['country'] as string | undefined;
    const asn = attrs['asn'] ? `AS${attrs['asn']}` : undefined;

    return {
      malicious: maliciousCount > 0,
      confidence,
      sources: ['VirusTotal'],
      tags,
      country,
      asn,
    };
  } catch (err: any) {
    log.warn(`VirusTotal query error for ${indicator}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return null;
  } finally {
    releaseSemaphore();
  }
}

// ── Local heuristic fallback ──────────────────────────────────────────────────

async function localHeuristic(indicator: string, type: 'ip' | 'domain' | 'hash' | 'url', tenantId?: string): Promise<Partial<EnrichmentResult>> {
  const tags: string[] = [];
  let confidence = 0;

  if (type === 'ip') {
    if (isPrivateIp(indicator)) {
      return { malicious: false, confidence: 0, sources: ['Local'], tags: ['private'] };
    }

    // Check our own security_logs for high port-scan activity from this IP.
    // STRICTLY tenant-scoped: only run when a tenant is known, and always with
    // the tenant predicate. Running unscoped would count another tenant's events
    // and leak (via the returned "scanner" tag) that a different tenant observed
    // scan/brute-force activity from this IP.
    try {
      const res = tenantId ? await db.execute(sql`
        SELECT COUNT(*) as cnt
        FROM security_logs
        WHERE source_ip = ${indicator}
          AND category IN ('port-scan', 'scan', 'recon', 'brute-force')
          AND timestamp >= NOW() - INTERVAL '7 days'
          AND tenant_id = ${tenantId}
        LIMIT 1
      `).then((r: any) => (r.rows ?? r)[0]).catch(() => null) : null;

      const scanCount = Number(res?.cnt ?? 0);
      if (scanCount >= 10) {
        confidence = Math.max(confidence, 70);
        tags.push('scanner');
      } else if (scanCount > 0) {
        confidence = Math.max(confidence, 40);
        tags.push('scan-activity');
      }
    } catch (err: any) {
      log.debug(`IOC heuristic scan-count query failed (non-fatal): ${err?.message ?? String(err)}`);
    }
  }

  return {
    malicious: confidence >= 50,
    confidence,
    sources: ['Local Heuristic'],
    tags,
  };
}

/**
 * The tenant's OWN threat-intel feeds. ioc_entries holds what the subscribed
 * feeds ingested (and what analysts added by hand); until now enrichment never
 * looked at it, so an address on a subscribed feed was reported clean on any
 * install without external keys, and merely "as the feed says" on the rest.
 * STRICTLY tenant-scoped, active rows only, case-insensitive on the value.
 */
async function localFeedMatch(indicator: string, tenantId: string): Promise<Partial<EnrichmentResult> | null> {
  try {
    const res = await db.execute(sql`
      SELECT threat_level, source, tags, confidence
      FROM ioc_entries
      WHERE tenant_id = ${tenantId}
        AND is_active = true
        AND lower(value) = lower(${indicator})
      LIMIT 5
    `).then((r: any) => (r.rows ?? r) as Array<{ threat_level: string | null; source: string; tags: string[] | null; confidence: number | null }>)
      .catch(() => null);
    if (!res || res.length === 0) return null;
    const levelConfidence: Record<string, number> = { critical: 95, high: 85, medium: 65, low: 30 };
    let confidence = 0;
    let malicious = false;
    const sources = new Set<string>();
    const tags = new Set<string>();
    for (const row of res) {
      const level = (row.threat_level ?? "medium").toLowerCase();
      confidence = Math.max(confidence, levelConfidence[level] ?? 50);
      if (level === "medium" || level === "high" || level === "critical") malicious = true;
      sources.add(`Threat intel: ${row.source}`);
      for (const t of row.tags ?? []) tags.add(t);
      tags.add(level);
    }
    return { malicious, confidence, sources: [...sources], tags: [...tags] };
  } catch (err: any) {
    log.debug(`IOC feed match failed (non-fatal): ${err?.message ?? String(err)}`);
    return null;
  }
}

// ── Core enrichment function ──────────────────────────────────────────────────

export async function enrichIndicator(indicator: string, tenantId?: string): Promise<EnrichmentResult | null> {
  if (!indicator || indicator.length > 512) return null;
  // Strip control chars up front. The indicator reaches us from req.params (which
  // the global query/body sanitizer doesn't cover) and a URL-type IOC isn't
  // charset-validated, so a CR/LF-bearing value would forge log lines when
  // interpolated into the error logs below. A real IP/domain/hash/URL never
  // legitimately contains a control character.
  indicator = indicator.replace(/[\u0000-\u001f\u007f]/g, "");

  // Cache key is tenant-scoped. The local-heuristic branch reads THIS tenant's
  // security_logs, so its verdict is tenant-specific — a single global cache
  // would serve one tenant's "scanner" verdict (and the fact that some other
  // tenant saw scan activity from the IP) to every other tenant.
  const cacheKey = `${tenantId ?? "global"}:${indicator}`;

  const cached = cacheGet(cacheKey);
  if (cached) return cached;

  const type = detectType(indicator);
  if (!type) return null;

  // The tenant's own feeds first, and BEFORE the private/reserved shortcut: a
  // feed that lists an internal host, or a documentation-range address, is a
  // verdict about this estate, not an address to file under "private".
  const feed = tenantId ? await localFeedMatch(indicator, tenantId) : null;

  // Skip enrichment for private IPs (no external calls needed) — unless a feed
  // has something to say about it.
  if (type === 'ip' && isPrivateIp(indicator) && !feed) {
    const result: EnrichmentResult = {
      indicator,
      type,
      malicious: false,
      confidence: 0,
      sources: ['Local'],
      tags: ['private-ip'],
      cachedAt: new Date(),
    };
    cacheSet(cacheKey, result);
    return result;
  }

  const hasVT = !!process.env.VIRUSTOTAL_API_KEY;
  const hasAbuse = !!process.env.ABUSEIPDB_API_KEY && type === 'ip';

  let merged: Partial<EnrichmentResult> = {
    indicator,
    type,
    malicious: false,
    confidence: 0,
    sources: [],
    tags: [],
  };

  // True when external feeds were CONFIGURED but every call failed transiently, so
  // the verdict below is only the local heuristic — an unverified fallback that must
  // not be pinned for the full hour (a single 429 would otherwise report a malicious
  // indicator clean until the TTL expires). The no-keys-configured heuristic below is
  // the INTENDED steady state, not degraded, so it keeps the full TTL.
  let degraded = false;

  if (!hasVT && !hasAbuse) {
    // No external APIs configured — use local heuristics
    const heuristic = await localHeuristic(indicator, type, tenantId);
    merged = { ...merged, ...heuristic };
  } else {
    // Query configured APIs in parallel
    const queries: Array<Promise<Partial<EnrichmentResult> | null>> = [];

    if (hasVT) queries.push(queryVirusTotal(indicator, type));
    if (hasAbuse) queries.push(queryAbuseIPDB(indicator));

    const results = await Promise.allSettled(queries);
    const successful = results
      .filter((r): r is PromiseFulfilledResult<Partial<EnrichmentResult> | null> => r.status === 'fulfilled')
      .map(r => r.value)
      .filter((r): r is Partial<EnrichmentResult> => r !== null);

    if (successful.length === 0) {
      // Every configured feed call returned null (rate-limit / 5xx / timeout, or an
      // authoritative 404 — the null return can't tell them apart). Fall back to the
      // heuristic but mark the result degraded so it is cached only briefly and the
      // next lookup re-queries the feed once it recovers, instead of pinning an
      // unverified "clean" verdict for a full hour.
      degraded = true;
      const heuristic = await localHeuristic(indicator, type, tenantId);
      merged = { ...merged, ...heuristic };
    } else {
      // Merge results: take highest confidence, but OR the malicious verdict across
      // sources. VirusTotal and AbuseIPDB use INCOMPATIBLE confidence scales — VT's
      // is a detection ratio (2/80 engines → confidence 3, malicious:true) while
      // AbuseIPDB's is a 0-100 community score. Binding `malicious` to the
      // max-confidence source let AbuseIPDB's higher-numbered score (malicious:false)
      // silently override a real VT detection → a flagged indicator reported clean.
      for (const r of successful) {
        if ((r.confidence ?? 0) > (merged.confidence ?? 0)) {
          merged.confidence = r.confidence;
        }
        if (r.malicious) merged.malicious = true;
        merged.sources = [...new Set([...(merged.sources ?? []), ...(r.sources ?? [])])];
        merged.tags = [...new Set([...(merged.tags ?? []), ...(r.tags ?? [])])];
        if (r.country && !merged.country) merged.country = r.country;
        if (r.asn && !merged.asn) merged.asn = r.asn;
      }
    }
  }

  // The feed hit, under EITHER branch: OR-ed into the verdict the way a
  // VirusTotal detection is, never overridden by a clean score elsewhere.
  if (feed) {
    merged.malicious = merged.malicious || feed.malicious;
    merged.confidence = Math.max(merged.confidence ?? 0, feed.confidence ?? 0);
    merged.sources = [...new Set([...(merged.sources ?? []), ...(feed.sources ?? [])])];
    merged.tags = [...new Set([...(merged.tags ?? []), ...(feed.tags ?? [])])];
  }

  const result: EnrichmentResult = {
    indicator,
    type,
    malicious: merged.malicious ?? false,
    confidence: merged.confidence ?? 0,
    sources: merged.sources ?? [],
    tags: merged.tags ?? [],
    country: merged.country,
    asn: merged.asn,
    cachedAt: new Date(),
  };

  cacheSet(cacheKey, result, degraded ? DEGRADED_CACHE_TTL_MS : CACHE_TTL_MS);

  // Update stats
  totalEnriched++;
  if (result.malicious) totalMalicious++;

  return result;
}

// ── Public accessors ──────────────────────────────────────────────────────────

/** Get cached enrichment without triggering new API calls (tenant-scoped key). */
export function getEnrichment(indicator: string, tenantId?: string): EnrichmentResult | null {
  return cacheGet(`${tenantId ?? "global"}:${indicator}`);
}

/**
 * Test-only: read the raw cache entry's remaining TTL (ms) so a test can assert that a
 * DEGRADED verdict (feeds configured but all failed) is cached briefly, not for the
 * full hour, without waiting for expiry. Returns null if absent. Not part of the
 * public API — used by tests/ioc-enrichment-degraded-cache-ttl.test.ts.
 */
export function __peekCacheTtlMsForTest(indicator: string, tenantId?: string): number | null {
  const entry = enrichmentCache.get(`${tenantId ?? "global"}:${indicator}`);
  return entry ? entry.expiresAt - Date.now() : null;
}

/** Return snapshot of cache & API stats for the /api/ioc/enrichment-stats endpoint */
export function getEnrichmentStats(tenantId?: string) {
  const cacheSize = enrichmentCache.size;
  const hasVT = !!process.env.VIRUSTOTAL_API_KEY;
  const hasAbuse = !!process.env.ABUSEIPDB_API_KEY;

  return {
    cacheSize,
    cacheMaxSize: CACHE_MAX,
    totalEnriched,
    totalMalicious,
    maliciousPct: totalEnriched > 0 ? Math.round((totalMalicious / totalEnriched) * 100) : 0,
    vtCallCount,
    abuseCallCount,
    apiKeysConfigured: {
      virusTotal: hasVT,
      abuseIPDB: hasAbuse,
    },
    activeApiCalls,
    // Top 5 most recent malicious indicators from cache
    // Top 5 most recent malicious indicators for the requesting tenant. The
    // cache is a process-global Map keyed `${tenantId}:${indicator}`, so this
    // MUST filter by the caller's tenant prefix — otherwise tenant B sees the
    // raw IOC values (IPs/domains/hashes) and tags that tenant A enriched
    // (cross-tenant disclosure). No tenant → only platform-shared (`global:`).
    topMalicious: [...enrichmentCache.entries()]
      .filter(([k, v]) => v.result.malicious && k.startsWith(`${tenantId ?? "global"}:`))
      .sort(([, a], [, b]) => b.result.cachedAt.getTime() - a.result.cachedAt.getTime())
      .slice(0, 5)
      .map(([, v]) => ({ indicator: v.result.indicator, confidence: v.result.confidence, tags: v.result.tags })),
  };
}

// ── Background enrichment worker ──────────────────────────────────────────────

/**
 * Starts a background interval that picks up the 20 most recent security_logs
 * with a sourceIp that hasn't been enriched yet, and enriches them.
 *
 * Call this from server/index.ts after the server starts.
 * Only runs on worker 1 (or non-cluster mode) to avoid duplicate work.
 */
// Discovery-cycle interval. Each tick runs the DISTINCT ON (source_ip) candidate
// query below, which must sort the entire 1-hour slice of security_logs every
// time — at a 10s cadence that was a permanent recurring load at high EPS. 60s
// finds the same candidates (the global-cache dedup makes ticks idempotent) at
// 1/6 the cost; there is no separate in-memory backlog on this tick, so slowing
// the tick slows only the DB discovery query.
const DISCOVERY_INTERVAL_MS = Math.max(
  10_000,
  parseInt(process.env.IOC_ENRICH_DISCOVERY_MS ?? "", 10) || 60_000,
);

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_ioc_enrichment = cycleWatch("ioc-enrichment", { limitMs: LONG_CYCLE_LIMIT_MS });
export function startEnrichmentWorker(): void {
  if (workerInterval) return; // Idempotent

  log.info(`IOC enrichment worker started (${Math.round(DISCOVERY_INTERVAL_MS / 1000)}s cycle)`);

  workerInterval = setInterval(async () => {
    // Reentrancy guard: when the upstream feeds (VirusTotal/AbuseIPDB) are slow, a
    // batch takes far longer than the tick to drain, and the DISTINCT-recent
    // query returns essentially the same IPs each tick. Without this, overlapping
    // cycles re-enqueue the same IPs — the unbounded semaphore queue and promise
    // closures pile up without bound and rate-limit quota is burned on duplicates.
    if (_watch_ioc_enrichment.busy(workerRunning)) return;
    workerRunning = true;
    try {
      // Fetch distinct sourceIps from the last hour only — without the
      // time bound the planner can't use the (source_ip, timestamp)
      // index efficiently and ends up scanning a huge slice of
      // security_logs every 10 s (which on a busy install translates
      // to multi-second worker latency and serialisable lock pressure).
      const recentCutoff = new Date(Date.now() - 60 * 60 * 1000);
      // DISTINCT ON (source_ip) — a plain `SELECT DISTINCT source_ip ... ORDER BY
      // timestamp` is invalid in Postgres (42P10: "for SELECT DISTINCT, ORDER BY
      // expressions must appear in select list"), so this threw on EVERY 10s tick
      // and the .catch swallowed it → the background enrichment worker was
      // permanently inert. DISTINCT ON keeps the newest row per source_ip.
      // Per (tenant, source_ip): the worker used to enrich with no tenant and
      // cache under `global:`, which no request path ever read — the
      // VirusTotal/AbuseIPDB quota was burned for results nobody could see.
      const rows = await db.execute(sql`
        SELECT DISTINCT ON (tenant_id, source_ip) tenant_id, source_ip, timestamp
        FROM security_logs
        WHERE source_ip IS NOT NULL
          AND source_ip != ''
          AND tenant_id IS NOT NULL
          AND timestamp >= ${recentCutoff}
        ORDER BY tenant_id, source_ip, timestamp DESC
        LIMIT 40
      `).then((r: any) => r.rows ?? r).catch(() => [] as any[]);

      if (!rows.length) return;

      const pending = (rows as Array<{ tenant_id: string; source_ip: string }>)
        .filter(r => r.source_ip && r.tenant_id && !cacheGet(`${r.tenant_id}:${r.source_ip}`))
        .slice(0, 20);

      if (pending.length === 0) return;

      // Enrich in parallel (semaphore controls concurrency)
      await Promise.allSettled(pending.map(r => enrichIndicator(r.source_ip, r.tenant_id)));

      if (pending.length > 0) {
        log.debug(`Enrichment worker processed ${pending.length} indicators`);
      }
    } catch (err: any) {
      log.warn(`Enrichment worker cycle error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    } finally {
      workerRunning = false;
    }
  }, DISCOVERY_INTERVAL_MS);

  // Prevent the interval from keeping the process alive if nothing else is running
  workerInterval.unref?.();
}

export function stopEnrichmentWorker(): void {
  if (workerInterval) {
    clearInterval(workerInterval);
    workerInterval = null;
  }
}
