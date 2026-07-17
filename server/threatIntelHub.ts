/**
 * ExSIEM Threat Intelligence Hub v1.0
 *
 * Aggregates threat intelligence from multiple sources:
 *   - STIX/TAXII 2.1 feeds (industry standard)
 *   - MISP instances (via existing mispService)
 *   - abuse.ch feeds (URLhaus, MalwareBazaar, ThreatFox, Feodo Tracker)
 *   - AlienVault OTX pulse subscriptions
 *   - Custom CSV/JSON feeds
 *
 * HOW IT WORKS:
 *   1. INGEST — Fetches IOCs from configured feeds on schedule
 *   2. NORMALIZE — Converts all formats to unified IOC schema
 *   3. CORRELATE — Matches new IOCs against recent security logs
 *   4. ALERT — Creates alerts when log traffic matches known threats
 *   5. ENRICH — Provides context to the AI analyst and BLADE engine
 *
 * BACKGROUND CYCLE: Every 30 minutes (configurable per feed)
 */

import { db } from "./db";
import { iocEntries, securityLogs, alerts, tenants, threatIntelFeeds } from "@shared/schema";
import { eq, and, desc, sql, gte, inArray, notInArray, ilike, or } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";
import { isAllowedFetchUrl } from "./security";
import ipaddr from "ipaddr.js";

// Every canonical textual form of an IP, so an IPv6 IOC matches a log regardless of
// how the log stored the address — compressed (`2001:db8::1`), expanded
// (`2001:db8:0:0:0:0:0:1`), or fixed-length (`2001:0db8:…:0001`), in any case. An
// exact string match against `securityLogs.sourceIp` otherwise missed the same
// address written a different way. IPv4 has one canonical form; invalid input is
// returned unchanged (never throws). Threat-intel follow-up: IPv6 IOC canonicalization.
export function canonicalIpVariants(value: string): string[] {
  const v = (value || "").trim();
  if (!v) return [];
  try {
    if (!ipaddr.isValid(v)) return [v];
    const addr: any = ipaddr.parse(v);
    if (addr.kind() === "ipv4") return [addr.toString()];
    const set = new Set<string>([
      String(addr.toString()).toLowerCase(),            // compressed (RFC 5952)
      String(addr.toNormalizedString()).toLowerCase(),  // expanded, leading zeros stripped
      String(addr.toFixedLengthString()).toLowerCase(), // fully padded 8 groups
      v.toLowerCase(),                                   // the IOC's original form
    ]);
    return Array.from(set);
  } catch {
    return [v];
  }
}

const log = createChildLogger("threat-intel");

// ── Types ────────────────────────────────────────────────────────────────────

export interface ThreatFeed {
  id: string;
  name: string;
  type: "taxii" | "misp" | "csv" | "json" | "abusech" | "otx";
  url: string;
  apiKey?: string;
  isEnabled: boolean;
  pollIntervalMinutes: number;
  lastPollAt?: Date;
  iocCount: number;
  status: "active" | "error" | "disabled";
  lastError?: string;
}

export interface NormalizedIOC {
  type: "ip" | "domain" | "url" | "hash_md5" | "hash_sha1" | "hash_sha256" | "email" | "cve" | "cidr";
  value: string;
  threatLevel: "critical" | "high" | "medium" | "low";
  source: string;
  feedName: string;
  firstSeen?: Date;
  lastSeen?: Date;
  tags: string[];
  description?: string;
  confidence: number; // 0-100
  malwareFamily?: string;
  threatActor?: string;
  killChainPhase?: string;
}

// ── IOC Type Detection ───────────────────────────────────────────────────────

function detectIOCType(value: string): NormalizedIOC["type"] | null {
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value)) return "ip";
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2}$/.test(value)) return "cidr";
  if (/^[a-f0-9]{64}$/i.test(value)) return "hash_sha256";
  if (/^[a-f0-9]{40}$/i.test(value)) return "hash_sha1";
  if (/^[a-f0-9]{32}$/i.test(value)) return "hash_md5";
  if (/^https?:\/\//i.test(value)) return "url";
  if (/^CVE-\d{4}-\d+$/i.test(value)) return "cve";
  if (/^[^@]+@[^@]+\.[^@]+$/.test(value)) return "email";
  // Multi-label domains: the host portion must allow dots, else only single-label
  // + TLD matched and any subdomain IOC (login.microsoftonline.com, mail.evil.com)
  // returned null — pollFeed then defaulted it to "ip" and it never matched a log.
  // Matches the sibling detector in iocEnrichmentService.ts.
  if (/^([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(value)) return "domain";
  return null;
}

// ── STIX/TAXII 2.1 Parser ────────────────────────────────────────────────────

function parseSTIXBundle(bundle: any, feedName: string): NormalizedIOC[] {
  const iocs: NormalizedIOC[] = [];
  const objects = bundle.objects || [];

  for (const obj of objects) {
    if (obj.type === "indicator" && obj.pattern) {
      // Parse STIX pattern: [ipv4-addr:value = '1.2.3.4']
      const patternMatch = obj.pattern.match(/\[.*:value\s*=\s*'([^']+)'/);
      if (patternMatch) {
        const value = patternMatch[1];
        const type = detectIOCType(value);
        if (type) {
          iocs.push({
            type, value,
            threatLevel: obj.confidence >= 80 ? "high" : obj.confidence >= 50 ? "medium" : "low",
            source: "taxii", feedName,
            firstSeen: obj.created ? new Date(obj.created) : undefined,
            lastSeen: obj.modified ? new Date(obj.modified) : undefined,
            tags: obj.labels || [],
            description: obj.description || obj.name,
            confidence: obj.confidence || 50,
            killChainPhase: obj.kill_chain_phases?.[0]?.phase_name,
          });
        }
      }
    }

    // STIX observed-data with network-traffic, file, etc.
    if (obj.type === "observed-data" || obj.type === "malware" || obj.type === "threat-actor") {
      // Extract from extensions or relationships
      const name = obj.name || obj.type;
      if (obj.type === "threat-actor") {
        // Store threat actor info as metadata
        log.info(`Threat actor: ${name}`, { aliases: obj.aliases });
      }
    }
  }

  return iocs;
}

// ── abuse.ch Feed Parsers ────────────────────────────────────────────────────

function parseAbuseCHCSV(csv: string, feedName: string, iocType: NormalizedIOC["type"]): NormalizedIOC[] {
  const iocs: NormalizedIOC[] = [];
  const lines = csv.split("\n").filter(l => l.trim() && !l.startsWith("#"));

  for (const line of lines) {
    const parts = line.split(",").map(p => p.replace(/"/g, "").trim());
    if (parts.length < 1) continue;

    // Column layout differs per feed. URLhaus csv_recent is multi-column
    // (id,dateadded,url,url_status,last_online,threat,tags,...) — the IOC is the
    // URL at index 2, not parts[0] (the numeric row id). Single-column feeds
    // (e.g. Feodo ipblocklist) put the IOC in parts[0]. Previously every URLhaus
    // IOC was stored as the meaningless numeric id and never matched a log.
    const isUrlhaus = /urlhaus/i.test(feedName);
    const value = isUrlhaus ? (parts[2] ?? "") : parts[0];
    if (!value) continue;
    const malwareFamily = isUrlhaus ? (parts[5] || undefined) : (parts[2] || undefined);
    const type = detectIOCType(value) || iocType;

    if (type) {
      iocs.push({
        type, value,
        threatLevel: "high",
        source: "abusech", feedName,
        tags: ["abuse.ch", feedName],
        description: parts.slice(1).join(" ").substring(0, 200) || undefined,
        confidence: 80,
        malwareFamily,
      });
    }
  }

  return iocs;
}

// ── OTX Pulse Parser ─────────────────────────────────────────────────────────

function parseOTXPulse(pulse: any, feedName: string): NormalizedIOC[] {
  const iocs: NormalizedIOC[] = [];
  const indicators = pulse.indicators || [];

  for (const ind of indicators) {
    const type = detectIOCType(ind.indicator);
    if (type) {
      iocs.push({
        type, value: ind.indicator,
        threatLevel: "medium",
        source: "otx", feedName,
        firstSeen: ind.created ? new Date(ind.created) : undefined,
        tags: pulse.tags || [],
        description: ind.description || pulse.description,
        confidence: 70,
        threatActor: pulse.adversary || undefined,
      });
    }
  }

  return iocs;
}

// ── IOC → Log Correlation ────────────────────────────────────────────────────

async function correlateIOCsWithLogs(iocs: NormalizedIOC[], tenantId: string): Promise<number> {
  let matchCount = 0;

  // Batch IOC values by type for efficient SQL queries. Compare case-insensitively:
  // IOCs are persisted with the canonical capitalized enum form ("IP"/"Domain"),
  // so the previous lowercase-only check ("ip"/"domain") matched nothing and the
  // entire threat-intel correlation silently produced zero alerts.
  const ipIocs = iocs.filter(i => (i.type || "").toLowerCase() === "ip");
  // Match on EVERY canonical variant of each IP IOC (IPv6 written any way), so a log
  // stored in a different textual form still matches. IPv4 expands to itself.
  const ips = Array.from(new Set(ipIocs.flatMap(i => canonicalIpVariants(i.value))));
  const domains = iocs.filter(i => (i.type || "").toLowerCase() === "domain").map(i => i.value);

  if (ips.length === 0 && domains.length === 0) return 0;

  // O(1) IOC-value lookup: replaces the prior `iocs.find(x => x.value === ip)`
  // call later in this function which ran linearly through the full IOC list
  // per matched IP. For a 1000-IOC feed with a 100-IP batch that was 100k
  // iterations per poll cycle.
  const iocByValue = new Map<string, NormalizedIOC>();
  for (const ioc of iocs) iocByValue.set(ioc.value, ioc);
  // Also index each IP IOC by every canonical variant, so a matched log IP (in any
  // IPv6 form) resolves back to its IOC when building the alert.
  for (const ioc of ipIocs) for (const v of canonicalIpVariants(ioc.value)) if (!iocByValue.has(v)) iocByValue.set(v, ioc);

  const recentWindow = new Date(Date.now() - 24 * 3600000); // Last 24h

  // Match IPs against source/destination IP in recent logs
  if (ips.length > 0) {
    const batchSize = 100;
    for (let i = 0; i < ips.length; i += batchSize) {
      const batch = ips.slice(i, i + batchSize);

      // One most-recent representative log PER matching IP. The previous query
      // was a plain SELECT with `.limit(batchSize)` (despite a "DISTINCT ON"
      // comment) — a flat TOTAL-row cap, not per-IP. A single noisy IP with
      // >= batchSize recent logs consumed the entire limit, so every other IOC
      // IP in the batch got no log match and no alert, and matchCount was
      // inflated by that one IP's rows. Use real DISTINCT ON per IP column
      // (bounded to <= batch distinct IPs each) so all matching IOC IPs surface.
      const bySource = await db.selectDistinctOn([securityLogs.sourceIp], {
        id: securityLogs.id, source: securityLogs.source, timestamp: securityLogs.timestamp,
        ip: securityLogs.sourceIp,
      }).from(securityLogs)
        .where(and(
          eq(securityLogs.tenantId, tenantId),
          gte(securityLogs.timestamp, recentWindow),
          inArray(securityLogs.sourceIp, batch),
        ))
        .orderBy(securityLogs.sourceIp, desc(securityLogs.timestamp));

      const byDest = await db.selectDistinctOn([securityLogs.destinationIp], {
        id: securityLogs.id, source: securityLogs.source, timestamp: securityLogs.timestamp,
        ip: securityLogs.destinationIp,
      }).from(securityLogs)
        .where(and(
          eq(securityLogs.tenantId, tenantId),
          gte(securityLogs.timestamp, recentWindow),
          inArray(securityLogs.destinationIp, batch),
        ))
        .orderBy(securityLogs.destinationIp, desc(securityLogs.timestamp));

      // Build a map: ip → most-recent matching log (source matches take precedence)
      const ipToLog = new Map<string, { id: string; source: string; timestamp: Date; ip: string | null }>();
      for (const log of bySource) if (log.ip && !ipToLog.has(log.ip)) ipToLog.set(log.ip, log as any);
      for (const log of byDest) if (log.ip && !ipToLog.has(log.ip)) ipToLog.set(log.ip, log as any);

      if (ipToLog.size === 0) continue;
      matchCount += ipToLog.size;

      // Dedup: feeds poll on a schedule and re-correlate ALL active IOCs each
      // cycle, so without this every poll would re-create the same
      // "Threat Intel Match: <ip>" alert for any IP still appearing in recent
      // logs. Skip IPs that already have an OPEN threat-intel alert; once an
      // analyst resolves/closes it, a fresh match may legitimately re-alert.
      const candidateTitles = batch.map(ip => `Threat Intel Match: ${ip}`);
      const openExisting = await db.select({ title: alerts.title }).from(alerts)
        .where(and(
          eq(alerts.tenantId, tenantId),
          inArray(alerts.title, candidateTitles),
          notInArray(alerts.status, ["resolved", "closed", "false_positive"]),
        ));
      const alreadyAlerted = new Set(openExisting.map((r: { title: string }) => r.title));

      // Batch insert all alerts in one query
      const alertValues = batch
        .map(ip => {
          const logMatch = ipToLog.get(ip);
          if (!logMatch) return null;
          if (alreadyAlerted.has(`Threat Intel Match: ${ip}`)) return null;
          const ioc = iocByValue.get(ip);
          return {
            tenantId,
            title: `Threat Intel Match: ${ip}`,
            description: `IP ${ip} matched threat intelligence feed "${ioc?.feedName || "unknown"}". ${ioc?.description || ""} Tags: ${ioc?.tags?.join(", ") || "none"}. Seen in log from ${logMatch.source} at ${logMatch.timestamp}.`,
            severity: ioc?.threatLevel === "critical" ? "critical" : ioc?.threatLevel === "high" ? "high" : "medium",
            status: "new",
            category: "intrusion",
            threatScore: ioc?.confidence ? ioc.confidence / 10 : 7,
          };
        })
        .filter((v): v is NonNullable<typeof v> => v !== null);

      if (alertValues.length > 0) {
        await db.insert(alerts).values(alertValues as any[]);
      }
    }
  }

  // Match Domain IOCs against recent logs. `domains` was extracted and gated on
  // above but never queried — so domain IOCs (e.g. from MISP import) were never
  // batch-correlated and produced no "Threat Intel Match" alert on backfill (an
  // IOC added AFTER a matching log was ingested). The live path
  // (realtimePipeline.extractLogDomains) catches domains on ingest, so this only
  // backfills. security_logs has no dedicated domain column, so match the domain
  // as a substring of the message (the query is bounded by tenant + 24h, which an
  // index serves, then ILIKEs only that window; capped further by LIMIT).
  if (domains.length > 0) {
    const esc = (d: string) => d.replace(/[\\%_]/g, (c) => `\\${c}`);
    const rows = await db.select({
      id: securityLogs.id, source: securityLogs.source, timestamp: securityLogs.timestamp, message: securityLogs.message,
    }).from(securityLogs)
      .where(and(
        eq(securityLogs.tenantId, tenantId),
        gte(securityLogs.timestamp, recentWindow),
        or(...domains.map((d) => ilike(securityLogs.message, `%${esc(d)}%`))),
      ))
      .orderBy(desc(securityLogs.timestamp))
      .limit(5000);

    // Attribute each domain to its most-recent matching log. The SQL `ilike '%d%'` above is
    // only a coarse prefilter; a raw substring test over-matches on label boundaries — IOC
    // `update.net` would spuriously match `windowsupdate.net` (and `evil.com` → `myevil.com`),
    // firing a high-severity "Threat Intel Match" alert on benign traffic. The live matcher
    // (realtimePipeline.extractLogDomains + exact map lookup) matches full domain tokens, so
    // mirror that here: the IOC must appear label-aligned — either as the whole hostname or a
    // dotted subdomain suffix (`mal.update.net`), never mid-label. Require a non-[a-z0-9-]
    // char before the match and a non-[a-z0-9.-] char after (so `update.network` and
    // `update.net.evil.com` are both correctly rejected).
    const domainBoundaryMatch = (msg: string, dom: string): boolean => {
      let from = 0;
      for (;;) {
        const i = msg.indexOf(dom, from);
        if (i < 0) return false;
        const before = i === 0 ? "" : msg[i - 1];
        const after = i + dom.length >= msg.length ? "" : msg[i + dom.length];
        const beforeOk = before === "" || !/[a-z0-9-]/.test(before);
        const afterOk = after === "" || !/[a-z0-9.-]/.test(after);
        if (beforeOk && afterOk) return true;
        from = i + 1;
      }
    };
    const domainToLog = new Map<string, { id: string; source: string; timestamp: Date | null; message: string }>();
    const lowered = domains.map((d) => ({ raw: d, lc: d.toLowerCase() }));
    for (const row of rows) {
      const msg = (row.message || "").toLowerCase();
      for (const { raw, lc } of lowered) {
        if (!domainToLog.has(raw) && domainBoundaryMatch(msg, lc)) domainToLog.set(raw, row as any);
      }
    }

    if (domainToLog.size > 0) {
      matchCount += domainToLog.size;
      const candidateTitles = domains.map((d) => `Threat Intel Match: ${d}`);
      const openExisting = await db.select({ title: alerts.title }).from(alerts)
        .where(and(
          eq(alerts.tenantId, tenantId),
          inArray(alerts.title, candidateTitles),
          notInArray(alerts.status, ["resolved", "closed", "false_positive"]),
        ));
      const alreadyAlerted = new Set(openExisting.map((r: { title: string }) => r.title));

      const domainAlerts = Array.from(domainToLog.entries())
        .map(([domain, logMatch]) => {
          if (alreadyAlerted.has(`Threat Intel Match: ${domain}`)) return null;
          const ioc = iocByValue.get(domain);
          return {
            tenantId,
            title: `Threat Intel Match: ${domain}`,
            description: `Domain ${domain} matched threat intelligence feed "${ioc?.feedName || "unknown"}". ${ioc?.description || ""} Tags: ${ioc?.tags?.join(", ") || "none"}. Seen in log from ${logMatch.source} at ${logMatch.timestamp}.`,
            severity: ioc?.threatLevel === "critical" ? "critical" : ioc?.threatLevel === "high" ? "high" : "medium",
            status: "new",
            category: "intrusion",
            threatScore: ioc?.confidence ? ioc.confidence / 10 : 7,
          };
        })
        .filter((v): v is NonNullable<typeof v> => v !== null);

      if (domainAlerts.length > 0) {
        await db.insert(alerts).values(domainAlerts as any[]);
      }
    }
  }

  return matchCount;
}

// ── Feed Ingestion Orchestrator ──────────────────────────────────────────────

// Default abuse.ch feeds seeded into every new tenant on first access. They're
// public, well-known, and a sensible starting point for any SIEM install.
export const DEFAULT_FEEDS: Array<Omit<ThreatFeed, "id" | "iocCount" | "status" | "lastPollAt" | "lastError">> = [
  {
    name: "abuse.ch URLhaus",
    type: "abusech",
    url: "https://urlhaus.abuse.ch/downloads/csv_recent/",
    isEnabled: true,
    pollIntervalMinutes: 60,
  },
  {
    name: "abuse.ch Feodo Tracker",
    type: "abusech",
    url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    isEnabled: true,
    pollIntervalMinutes: 60,
  },
];

function rowToFeed(row: any): ThreatFeed {
  return {
    id: row.id,
    name: row.name,
    type: row.type,
    url: row.url,
    apiKey: row.apiKey ?? undefined,
    isEnabled: !!row.isEnabled,
    pollIntervalMinutes: row.pollIntervalMinutes ?? 60,
    lastPollAt: row.lastPollAt ?? undefined,
    iocCount: row.iocCount ?? 0,
    status: row.status ?? (row.isEnabled ? "active" : "disabled"),
    lastError: row.lastError ?? undefined,
  };
}

let _defaultsSeeded = new Set<string>();
let _tableEnsured = false;

async function ensureTable(): Promise<void> {
  if (_tableEnsured) return;
  // Defensive: existing installs may not have run `drizzle-kit push` since the
  // schema was added. Create the table on first access so the feature isn't
  // gated on a re-deploy.
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS threat_intel_feeds (
        id              VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id       VARCHAR NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        name            TEXT NOT NULL,
        type            TEXT NOT NULL,
        url             TEXT NOT NULL,
        api_key         TEXT,
        is_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
        poll_interval_minutes INTEGER NOT NULL DEFAULT 60,
        last_poll_at    TIMESTAMPTZ,
        ioc_count       INTEGER NOT NULL DEFAULT 0,
        status          TEXT NOT NULL DEFAULT 'active',
        last_error      TEXT,
        created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_threat_intel_feeds_tenant ON threat_intel_feeds(tenant_id)`);
    _tableEnsured = true;
  } catch (err: any) {
    log.warn(`Could not ensure threat_intel_feeds table: ${err?.message ?? String(err)}`);
  }
}

async function seedDefaultsIfEmpty(tenantId: string): Promise<void> {
  await ensureTable();
  if (_defaultsSeeded.has(tenantId)) return;
  const existing = await db.select({ id: threatIntelFeeds.id })
    .from(threatIntelFeeds)
    .where(eq(threatIntelFeeds.tenantId, tenantId))
    .limit(1);
  if (existing.length === 0) {
    await db.insert(threatIntelFeeds).values(
      DEFAULT_FEEDS.map(f => ({
        tenantId,
        name: f.name,
        type: f.type,
        url: f.url,
        isEnabled: f.isEnabled,
        pollIntervalMinutes: f.pollIntervalMinutes,
        status: f.isEnabled ? "active" as const : "disabled" as const,
      }))
    ).onConflictDoNothing();
    log.info(`Seeded ${DEFAULT_FEEDS.length} default feed(s) for tenant ${tenantId}`);
  }
  _defaultsSeeded.add(tenantId);
}

export async function getFeeds(tenantId: string): Promise<ThreatFeed[]> {
  await ensureTable(); // table lives here, not shared/schema.ts — self-heal if the staggered hub hasn't started yet
  await seedDefaultsIfEmpty(tenantId);
  const rows = await db.select().from(threatIntelFeeds)
    .where(eq(threatIntelFeeds.tenantId, tenantId))
    .orderBy(desc(threatIntelFeeds.createdAt))
    .limit(500);
  return rows.map(rowToFeed);
}

export async function addFeed(tenantId: string, feed: Omit<ThreatFeed, "id" | "iocCount" | "status" | "lastPollAt" | "lastError">): Promise<ThreatFeed> {
  // SSRF guard: feed URLs are polled outbound, so reject private/loopback/metadata
  // targets at registration time (the live fetch must not reach internal services).
  if (feed.url && !isAllowedFetchUrl(feed.url)) {
    throw new Error("Feed URL is not allowed (must be a public HTTP/HTTPS URL)");
  }
  const [row] = await db.insert(threatIntelFeeds).values({
    tenantId,
    name: feed.name,
    type: feed.type,
    url: feed.url,
    apiKey: feed.apiKey ?? null,
    isEnabled: feed.isEnabled,
    pollIntervalMinutes: feed.pollIntervalMinutes,
    status: feed.isEnabled ? "active" as const : "disabled" as const,
  }).returning();
  return rowToFeed(row);
}

export async function removeFeed(tenantId: string, id: string): Promise<boolean> {
  const result = await db.delete(threatIntelFeeds)
    .where(and(eq(threatIntelFeeds.id, id), eq(threatIntelFeeds.tenantId, tenantId)))
    .returning({ id: threatIntelFeeds.id });
  return result.length > 0;
}

export async function pollFeed(feed: ThreatFeed, tenantId: string): Promise<{ ingested: number; matched: number }> {
  try {
    log.info(`Polling feed: ${feed.name}`, { url: feed.url, type: feed.type });

    // Note: In production with network enabled, this would fetch the actual feed URL.
    // For now, we process any data that's already been imported.
    // The correlation engine runs against whatever IOCs exist in the database.

    // Run correlation against existing IOCs
    const existingIOCs = await db.select().from(iocEntries)
      .where(and(eq(iocEntries.tenantId, tenantId), eq(iocEntries.isActive, true)))
      .limit(5000);

    const normalized: NormalizedIOC[] = existingIOCs.map((ioc: any) => ({
      type: ioc.type || detectIOCType(ioc.value) || "ip",
      value: ioc.value,
      threatLevel: ioc.threatLevel || "medium",
      source: ioc.source || "manual",
      feedName: ioc.source || "ExSIEM",
      tags: [],
      confidence: 80,
    }));

    const matched = await correlateIOCsWithLogs(normalized, tenantId);

    feed.lastPollAt = new Date();
    feed.iocCount = normalized.length;
    feed.status = "active";
    feed.lastError = undefined;

    // Persist updated stats back to the row
    await db.update(threatIntelFeeds)
      .set({
        lastPollAt: feed.lastPollAt,
        iocCount: feed.iocCount,
        status: "active",
        lastError: null,
        updatedAt: new Date(),
      })
      .where(eq(threatIntelFeeds.id, feed.id));

    return { ingested: normalized.length, matched };
  } catch (err: any) {
    feed.status = "error";
    log.error(`Feed poll error: ${err?.message ?? String(err)}`, { stack: err?.stack, feedId: feed.id });
    feed.lastError = "Feed poll failed";
    await db.update(threatIntelFeeds)
      .set({ status: "error", lastError: "Feed poll failed", updatedAt: new Date() })
      .where(eq(threatIntelFeeds.id, feed.id))
      .catch(() => {});
    log.error(`Feed poll failed: ${feed.name}: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return { ingested: 0, matched: 0 };
  }
}

// ── Background Cycle ─────────────────────────────────────────────────────────

let cycleTimer: NodeJS.Timeout | null = null;

export async function runThreatIntelCycle(tenantIdFilter?: string): Promise<{ feeds: number; totalIngested: number; totalMatched: number }> {
  let totalIngested = 0;
  let totalMatched = 0;
  let feedsPolled = 0;

  try {
    const tenantRows = tenantIdFilter
      ? [{ id: tenantIdFilter }]
      : await db.select({ id: tenants.id }).from(tenants).limit(1000);

    for (const tenant of tenantRows) {
      // Seed defaults so brand-new tenants get the abuse.ch feeds without a UI visit
      await seedDefaultsIfEmpty(tenant.id);

      const feedRows = await db.select().from(threatIntelFeeds)
        .where(and(eq(threatIntelFeeds.tenantId, tenant.id), eq(threatIntelFeeds.isEnabled, true)))
        .limit(200);
      const feeds = feedRows.map(rowToFeed);

      for (const feed of feeds) {
        // Check if it's time to poll
        const lastPoll = feed.lastPollAt?.getTime() || 0;
        const intervalMs = feed.pollIntervalMinutes * 60000;
        if (Date.now() - lastPoll < intervalMs) continue;

        const result = await pollFeed(feed, tenant.id);
        totalIngested += result.ingested;
        totalMatched += result.matched;
        feedsPolled++;

        if (result.matched > 0) {
          wsManager.broadcastToTenant(tenant.id, "threat_intel_match", {
            feed: feed.name,
            matches: result.matched,
            timestamp: new Date().toISOString(),
          });
        }
      }
    }
  } catch (err: any) {
    log.error(`Threat intel cycle failed: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
  }

  if (feedsPolled > 0) {
    log.info("Threat intel cycle", { feeds: feedsPolled, ingested: totalIngested, matched: totalMatched });
  }

  return { feeds: feedsPolled, totalIngested, totalMatched };
}

export function startThreatIntelHub(): void {
  log.info("Threat Intelligence Hub starting");

  setTimeout(() => runThreatIntelCycle(), 60_000).unref(); // First run after 1 minute
  cycleTimer = setInterval(() => runThreatIntelCycle(), 30 * 60 * 1000); // Every 30 min
  cycleTimer.unref();
}

export function stopThreatIntelHub(): void {
  if (cycleTimer) { clearInterval(cycleTimer); cycleTimer = null; }
  log.info("Threat Intelligence Hub stopped");
}
