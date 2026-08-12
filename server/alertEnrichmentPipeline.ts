/**
 * Automatic Alert Enrichment Pipeline
 *
 * Enriches newly created alerts with:
 * - GeoIP data for source/destination IPs
 * - IOC database matches
 * - Related alert context (recent alerts from same source)
 * - MITRE ATT&CK technique mapping from categories
 * - Threat actor attribution hints
 * - Risk score calculation
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { sql, eq, and, desc } from "drizzle-orm";
import { alerts, iocEntries, securityLogs } from "@shared/schema";
import { createChildLogger } from "./logger";
import * as maxmind from "./maxmindService";

const log = createChildLogger("alert-enrichment");

interface EnrichmentResult {
  alertId: string;
  enriched: boolean;
  metadata: Record<string, any>;
}

// Lightweight GeoIP fetch (3s timeout, cached in memory 1h)
const geoCache = new Map<string, { data: any; ts: number }>();
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of geoCache) {
    if (now - v.ts > 3_600_000) geoCache.delete(k);
  }
}, 10 * 60 * 1000).unref();
// Drop cached geo (incl. negative entries) on a MaxMind sync so newly-synced
// networks resolve immediately rather than after the cache TTL.
maxmind.onSyncComplete(() => geoCache.clear());

async function geoLookup(ip: string): Promise<any | null> {
  if (!ip || ip === "N/A" || isPrivateIp(ip)) return null;
  const cached = geoCache.get(ip);
  if (cached && Date.now() - cached.ts < 3_600_000) return cached.data;
  // Prefer the locally-synced MaxMind DB (no external call, no rate limit).
  if (await maxmind.isDbGeoAvailable().catch(() => false)) {
    const m = await maxmind.lookup(ip).catch(() => null);
    if (m && (m.countryCode || m.city)) {
      const data = {
        country: m.countryName, countryCode: m.countryCode,
        city: m.city, isp: null, org: null, lat: m.latitude, lon: m.longitude,
      };
      geoCache.set(ip, { data, ts: Date.now() });
      return data;
    }
  }
  try {
    // http, not https: ip-api.com's free tier does not serve /json over TLS
    // (SSL is paid-plan-only), so the https form failed on every call, landed
    // in the catch, and negative-cached each IP for an hour — geolocation and
    // the highRiskCountries threat-score boost were silently dead whenever the
    // MaxMind DB wasn't synced. Same deliberate choice as ipReputationEngine.
    const resp = await fetch(
      `http://ip-api.com/json/${ip}?fields=status,country,countryCode,city,isp,org,lat,lon`,
      { signal: AbortSignal.timeout(3000) }
    );
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const d = await resp.json() as any;
    const data = d.status === "success" ? {
      country: d.country, countryCode: d.countryCode,
      city: d.city, isp: d.isp, org: d.org,
      lat: d.lat, lon: d.lon,
    } : null;
    geoCache.set(ip, { data, ts: Date.now() });
    if (geoCache.size > 5000) {
      geoCache.delete(geoCache.keys().next().value!);
    }
    return data;
  } catch {
    geoCache.set(ip, { data: null, ts: Date.now() });
    return null;
  }
}

function isPrivateIp(ipRaw: string): boolean {
  // IPv6 lowercased for case-insensitive matching (FE80::1 must classify private
  // so it isn't enriched via a third party). Covers full fe80::/10 + fc00::/7 ULA.
  const ip = String(ipRaw || "").toLowerCase();
  if (ip === "::1" || /^fe[89ab][0-9a-f]:/.test(ip) || ip.startsWith("fc") || ip.startsWith("fd")) return true;
  return ip.startsWith("10.") || ip.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    ip === "127.0.0.1" || ip.startsWith("127.") || ip === "0.0.0.0" || ip === "255.255.255.255" ||
    ip.startsWith("169.254.") ||
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip) || // full CGNAT 100.64.0.0/10
    ip.startsWith("224.") ||
    ip.startsWith("240.");
}

// High-risk country codes for geolocation checks
const HIGH_RISK_COUNTRIES = new Set(["KP", "IR", "RU", "CN", "SY"]);

// MITRE ATT&CK technique hints by alert category. Keyed by the actual
// alerts.category enum values (shared/schema.ts) — lowercase codes, NOT
// Title-Case ATT&CK tactic names. The previous map used display names like
// "Malware"/"Authentication", so CATEGORY_TO_MITRE[alert.category] was undefined
// for every alert: MITRE enrichment was dead for 100% of alerts and the +0.5
// threat-score boost below never fired.
const CATEGORY_TO_MITRE: Record<string, string[]> = {
  malware:          ["T1204", "T1059", "T1486"], // User Execution, Cmd/Scripting, Data Encrypted for Impact
  intrusion:        ["T1190", "T1078", "T1021"], // Exploit Public-Facing App, Valid Accounts, Remote Services
  phishing:         ["T1566", "T1598"],          // Phishing, Phishing for Information
  dos:              ["T1498", "T1499"],          // Network DoS, Endpoint DoS
  data_exfil:       ["T1041", "T1048"],          // Exfil over C2, Exfil over Alternative Protocol
  policy_violation: ["T1078"],                   // Valid Accounts
  reconnaissance:   ["T1595", "T1046", "T1082"], // Active Scanning, Network Service Discovery, System Info Discovery
  other:            [],
};

export async function enrichAlert(alertId: string, tenantId: string): Promise<EnrichmentResult> {
  const startMs = Date.now();
  const enrichedMetadata: Record<string, any> = {};

  try {
    // 1. Fetch the alert
    const [alert] = await db.select().from(alerts)
      .where(and(eq(alerts.id, alertId), eq(alerts.tenantId, tenantId)))
      .limit(1);

    if (!alert) return { alertId, enriched: false, metadata: {} };

    // Extract IPs from alert description/title
    const ipPattern = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
    const allText = `${alert.title || ""} ${alert.description || ""}`;
    // Cap the extracted IP set. Alert text is attacker-influenced (ingested log
    // fields flow into title/description), so an alert packed with thousands of
    // distinct IP-like tokens would otherwise expand into an IOC IN(...) list and
    // a WHERE (... OR description ILIKE '%ip%' OR ...) with tens of thousands of
    // non-sargable predicates — one crafted alert becomes a DB-crushing query.
    const MAX_ENRICH_IPS = 20;
    const ips = [...new Set(allText.match(ipPattern) || [])].filter(ip => {
      if (ip.split(".").some(o => parseInt(o) > 255)) return false;
      return !isPrivateIp(ip);
    }).slice(0, MAX_ENRICH_IPS);

    // 2. GeoIP enrichment for extracted IPs (parallel, max 3 IPs)
    if (ips.length > 0) {
      const geoResults = await Promise.allSettled(
        ips.slice(0, 3).map(async ip => ({ ip, geo: await geoLookup(ip) }))
      );
      const geoData: Record<string, any> = {};
      for (const result of geoResults) {
        if (result.status === "fulfilled" && result.value.geo) {
          geoData[result.value.ip] = result.value.geo;
        }
      }
      if (Object.keys(geoData).length > 0) {
        enrichedMetadata.geolocation = geoData;
        // Check for high-risk countries
        const highRiskCountries = Object.values(geoData)
          .filter((g: any) => g && HIGH_RISK_COUNTRIES.has(g.countryCode))
          .map((g: any) => g.country);
        if (highRiskCountries.length > 0) {
          enrichedMetadata.highRiskCountries = highRiskCountries;
        }
      }
    }

    // 3. IOC database match
    if (ips.length > 0) {
      const iocMatches = await db.select({
        id: iocEntries.id, value: iocEntries.value,
        type: iocEntries.type, severity: iocEntries.threatLevel,
        description: iocEntries.description,
      }).from(iocEntries)
        .where(and(
          // Include global (tenant-NULL) feed entries, matching the SOAR
          // enrichment executor and realtimePipeline.refreshIocCache — this
          // path alone dropped globally-synced indicators, so a known-bad IP
          // from a global feed got no iocMatches entry and no threat bump.
          sql`(${iocEntries.tenantId} = ${tenantId} OR ${iocEntries.tenantId} IS NULL)`,
          eq(iocEntries.isActive, true),
          sql`${iocEntries.value} IN (${sql.join(ips.map((ip: string) => sql`${ip}`), sql`, `)})`,
        ))
        .limit(5);

      if (iocMatches.length > 0) {
        enrichedMetadata.iocMatches = iocMatches;
        enrichedMetadata.iocMatchCount = iocMatches.length;
      }
    }

    // 4. Related alerts from same source (last 24h). Gate on a non-empty IP set:
    // with no IPs, sql.join([]) renders an empty predicate → `AND ()` which is a
    // Postgres syntax error every call (previously swallowed by the .catch, which
    // also masked genuine failures as "no related alerts").
    const relatedAlerts = ips.length > 0 ? await db.select({
      id: alerts.id, title: alerts.title,
      severity: alerts.severity, createdAt: alerts.createdAt,
    }).from(alerts)
      .where(and(
        eq(alerts.tenantId, tenantId),
        sql`${alerts.id} != ${alertId}`,
        sql`${alerts.createdAt} >= NOW() - INTERVAL '24 hours'`,
        sql`(${sql.join(ips.map((ip: string) => sql`${alerts.description} ILIKE ${`%${ip}%`}`), sql` OR `)})`
      ))
      .orderBy(desc(alerts.createdAt))
      .limit(5)
      .catch(() => [] as any[]) : [] as any[];

    if (relatedAlerts.length > 0) {
      enrichedMetadata.relatedAlerts = relatedAlerts.map((a: (typeof relatedAlerts)[number]) => ({
        id: a.id, title: a.title, severity: a.severity,
        createdAt: a.createdAt,
      }));
    }

    // 5. MITRE ATT&CK technique mapping from category
    const category = (alert as any).category || "";
    const techniques = CATEGORY_TO_MITRE[category] || [];
    if (techniques.length > 0) {
      enrichedMetadata.mitreTechniques = techniques;
    }

    // 6. Enhanced threat score calculation
    let threatScore = ((alert as any).threatScore as number) || 5.0;
    if (enrichedMetadata.iocMatchCount > 0) threatScore = Math.min(10, threatScore + 2);
    if (enrichedMetadata.highRiskCountries?.length > 0) threatScore = Math.min(10, threatScore + 1);
    if (relatedAlerts.length > 2) threatScore = Math.min(10, threatScore + 1);
    if (enrichedMetadata.mitreTechniques?.length > 0) threatScore = Math.min(10, threatScore + 0.5);
    enrichedMetadata.enrichedThreatScore = Math.round(threatScore * 10) / 10;

    // 7. Merge with existing metadata and update
    const existing = ((alert as any).metadata as Record<string, any>) || {};
    const merged = {
      ...existing,
      ...enrichedMetadata,
      enrichedAt: new Date().toISOString(),
      enrichmentDurationMs: Date.now() - startMs,
    };

    await db.execute(sql`
      UPDATE alerts
      SET metadata = ${JSON.stringify(merged)}::jsonb,
          threat_score = ${enrichedMetadata.enrichedThreatScore}
      WHERE id = ${alertId} AND tenant_id = ${tenantId}
    `);

    log.debug("Alert enriched", { alertId, durationMs: Date.now() - startMs });
    return { alertId, enriched: true, metadata: merged };
  } catch (err: any) {
    log.error(`Alert enrichment failed for alert ${alertId}: ${err.message ?? String(err)}`, { stack: err.stack });
    return { alertId, enriched: false, metadata: enrichedMetadata };
  }
}

// Enqueue enrichment (called after alert creation, non-blocking)
const MAX_ENRICHMENT_QUEUE = 1_000;
let enrichmentQueue: Array<{ alertId: string; tenantId: string }> = [];
let enrichmentRunning = false;

export function enqueueAlertEnrichment(alertId: string, tenantId: string): void {
  if (enrichmentQueue.length >= MAX_ENRICHMENT_QUEUE) {
    log.warn("Enrichment queue full, dropping alert", { alertId });
    return;
  }
  enrichmentQueue.push({ alertId, tenantId });
  if (!enrichmentRunning) processEnrichmentQueue().catch(e => log.error(`Enrichment queue error: ${(e as any)?.message ?? String(e)}`, { stack: (e as any)?.stack }));
}

async function processEnrichmentQueue(): Promise<void> {
  if (enrichmentRunning || enrichmentQueue.length === 0) return;
  enrichmentRunning = true;
  try {
    while (enrichmentQueue.length > 0) {
      const batch = enrichmentQueue.splice(0, 5); // Process 5 at a time
      await Promise.allSettled(
        batch.map(item => enrichAlert(item.alertId, item.tenantId))
      );
      // Small delay between batches to avoid hammering GeoIP API
      if (enrichmentQueue.length > 0) await new Promise(r => setTimeout(r, 100));
    }
  } finally {
    enrichmentRunning = false;
  }
}
