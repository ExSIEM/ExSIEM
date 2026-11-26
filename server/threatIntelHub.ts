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
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { db } from "./db";
import { iocEntries, securityLogs, alerts, tenants, threatIntelFeeds } from "@shared/schema";
import { eq, and, desc, sql, gte, inArray, notInArray, ilike, or } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";
import { isAllowedFetchUrl, encryptField, decryptField, isEncrypted } from "./security";
import { guardedFetch } from "./lib/ssrfGuard";
import ipaddr from "ipaddr.js";
import { probe, takeCapped } from "./sweepCoverage";
import { FEED_CATALOGUE, catalogueFeedByUrl, defaultCatalogueFeeds } from "./threatFeedCatalogue";
import { isUnsafeIocValue } from "./mispService";
import { invalidateIocList } from "./iocListCache";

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
  type: "taxii" | "misp" | "csv" | "json" | "abusech" | "otx" | "plaintext";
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

const IPV4_OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4_RE = new RegExp(`^${IPV4_OCTET}(?:\\.${IPV4_OCTET}){3}$`);
const IPV4_CIDR_RE = new RegExp(`^${IPV4_OCTET}(?:\\.${IPV4_OCTET}){3}\\/(?:3[0-2]|[12]?\\d)$`);

function detectIOCType(value: string): NormalizedIOC["type"] | null {
  // Bounded octets (999.1.1.1 used to classify as an IP), and IPv6 — every feed
  // format dropped IPv6 indicators because this function had no branch for
  // them, while the cache and the backfill matcher already handle every
  // IPv6 spelling. A /32 is a single address, not a prefix.
  if (IPV4_RE.test(value)) return "ip";
  if (/\/32$/.test(value) && IPV4_RE.test(value.slice(0, -3))) return "ip";
  if (IPV4_CIDR_RE.test(value)) return "cidr";
  if (value.includes(":") && !/[\s/]/.test(value) && ipaddr.IPv6.isValid(value)) return "ip";
  if (/^[0-9a-f:]+\/(?:12[0-8]|1[01]\d|[1-9]?\d)$/i.test(value) && ipaddr.IPv6.isValid(value.split("/")[0])) return "cidr";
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
      const patternMatch = (typeof obj.pattern === "string" ? obj.pattern.slice(0, 4096) : "").match(/\[[^\]]*:value\s*=\s*'([^']+)'/);
      if (patternMatch) {
        const value = patternMatch[1];
        if (typeof value !== "string") continue;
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

// Split one CSV line respecting double-quoted fields. URLhaus quotes fields that
// contain commas (URLs with query strings, the multi-value tags column) — the old
// strip-all-quotes-then-split shifted every later column for such rows, so the
// "URL" extracted was a fragment of the real one.
function splitCsvLine(line: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { cur += '"'; i++; } // escaped quote
      else inQuotes = !inQuotes;
    } else if (ch === "," && !inQuotes) {
      parts.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  parts.push(cur.trim());
  return parts;
}

function parseAbuseCHCSV(csv: string, feedName: string, iocType: NormalizedIOC["type"], feedUrl?: string): NormalizedIOC[] {
  const iocs: NormalizedIOC[] = [];
  const lines = csv.split("\n").filter(l => l.trim() && !l.startsWith("#"));

  // Column layout differs per feed. URLhaus csv_recent is multi-column
  // (id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter)
  // — the IOC is the URL at index 2, not parts[0] (the numeric row id).
  // Single-column feeds (e.g. Feodo ipblocklist) put the IOC in parts[0].
  // Recognize URLhaus by the feed name OR its URL OR the file's own commented
  // header — keying off the display name alone meant a URLhaus feed added under
  // a custom name parsed parts[0] (the row id) and ingested 0 indicators.
  const isUrlhaus = /urlhaus/i.test(feedName) || /urlhaus/i.test(feedUrl ?? "")
    || /^#+\s*"?id"?\s*,\s*"?dateadded"?\s*,\s*"?url"?/m.test(csv);

  for (const line of lines) {
    const parts = splitCsvLine(line);
    if (parts.length < 1) continue;

    const value = isUrlhaus ? (parts[2] ?? "") : parts[0];
    if (!value) continue;
    // URLhaus column 5 is `threat` — the constant "malware_download", not a
    // family. The family-ish signal is the tags column (6), e.g. "elf,mozi".
    const malwareFamily = isUrlhaus ? (parts[6] || undefined) : (parts[2] || undefined);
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

// ── Plain-list Parser ────────────────────────────────────────────────────────

/**
 * One indicator per line — the format most free reputation feeds actually use.
 *
 * Before this existed, every text feed was pushed through parseAbuseCHCSV, which
 * works on the shape but lies about the substance: it stamps every indicator
 * `source: "abusech"`, tags it `["abuse.ch", …]`, and assigns a flat
 * confidence of 80 and threat level "high". Registering Blocklist.de or
 * Spamhaus through it would have filed their indicators under abuse.ch's name —
 * so an analyst filtering by source, or judging how much an alert is worth,
 * would be reading a fabricated provenance. For a SIEM that is not cosmetic:
 * provenance IS the evidence.
 *
 * It also handles the comment conventions the CSV parser does not. abuse.ch uses
 * `#`; Spamhaus DROP writes `1.2.3.0/24 ; SBL123`; FireHOL netsets and several
 * others use `#` mid-line. A `;` or `//` comment left attached turns a perfectly
 * good CIDR into a string that classifies as nothing.
 */
export function parsePlainList(
  text: string,
  attribution: {
    feedName: string;
    source: string;
    indicator: NormalizedIOC["type"];
    confidence: number;
    threatLevel: NormalizedIOC["threatLevel"];
    tags: string[];
  },
): NormalizedIOC[] {
  const iocs: NormalizedIOC[] = [];
  const seen = new Set<string>();

  for (const rawLine of String(text).split(/\r?\n/)) {
    // Strip comments in every convention these feeds use — but ONLY where a
    // comment can actually start: at the beginning of the line, or after
    // whitespace. Splitting on the bare delimiters destroys the data:
    // `//` is the scheme separator in every URL a URL feed publishes
    // (`https://host/path` became `https:`), `#` is a URL fragment, and `;`
    // appears inside path parameters. This gate caught exactly that — a URL list
    // parsed as a column of unclassifiable stubs that then inherited the feed's
    // fallback type and were ingested as bogus "IP" indicators.
    const line = rawLine
      .replace(/^\s*(?:#|;|\/\/).*$/, "")      // a whole-line comment
      .replace(/\s+(?:#|;|\/\/).*$/, "")       // a trailing comment after whitespace
      .trim();
    if (!line) continue;
    const cols = line.split(/[\s,]+/);
    let value = cols[0]?.trim();
    if (!value) continue;
    // Hosts-file convention (URLhaus hostfile export, StevenBlack, MalwareDomainList):
    // `0.0.0.0 evil.example` / `127.0.0.1 evil.example`. Column 0 is the sinkhole,
    // column 1 is the indicator. Taking column 0 ingested 0.0.0.0 and 127.0.0.1
    // as "high" IP indicators — an IOC alert on every loopback event — and
    // dropped every domain the feed actually published.
    if ((value === "0.0.0.0" || value === "127.0.0.1" || value === "::1") && cols[1] && detectIOCType(cols[1].trim()) === "domain") {
      value = cols[1].trim();
    }
    // A header row ("ip_address", "# url") classifies as nothing and is dropped
    // by detectIOCType; only fall back to the feed's declared kind for values
    // that at least look like data.
    const type = detectIOCType(value) ?? attribution.indicator;
    const dedupeKey = `${type}|${value}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    iocs.push({
      type,
      value,
      threatLevel: attribution.threatLevel,
      // The PUBLISHER, not the parser that happened to read it.
      source: attribution.source,
      feedName: attribution.feedName,
      tags: attribution.tags.slice(0, 20),
      confidence: attribution.confidence,
    });
  }

  return iocs;
}

// ── OTX Pulse Parser ─────────────────────────────────────────────────────────

function parseOTXPulse(pulse: any, feedName: string): NormalizedIOC[] {
  const iocs: NormalizedIOC[] = [];
  const indicators = pulse.indicators || [];

  for (const ind of indicators) {
    if (typeof ind?.indicator !== "string") continue;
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

// ── Feed fetch + ingest ──────────────────────────────────────────────────────
//
// pollFeed used to never fetch anything. It re-correlated IOCs that were ALREADY
// in the database, then wrote back `status: "active"` with
// `iocCount = <existing IOC count>` and returned that same number as `ingested` —
// so a configured feed reported healthy, freshly-ingested intelligence while no
// byte was ever fetched from its URL. The three parsers below (STIX, abuse.ch
// CSV, OTX) were dead code, and the stored per-feed apiKey was never sent
// anywhere. An operator adding the abuse.ch feeds saw "active, N ingested" and
// reasonably believed they had live threat intel.

const FEED_FETCH_TIMEOUT_MS = 30_000;
const FEED_MAX_BYTES = 20 * 1024 * 1024;   // hard cap on a feed response body
const FEED_MAX_IOCS = 100_000;             // hard cap on indicators taken per poll
const IOC_UPSERT_CHUNK = 500;

/** Air-gapped installs configure EXSIEM_OFFLINE=true (same flag updateService uses). */
function isOffline(): boolean {
  return process.env.EXSIEM_OFFLINE === "true";
}

/** Auth headers for a feed. Each provider family expects a different shape. */
export function feedAuthHeaders(type: ThreatFeed["type"], apiKey?: string): Record<string, string> {
  const h: Record<string, string> = { Accept: "application/json, text/csv, text/plain;q=0.9, */*;q=0.8" };
  if (!apiKey) return h;
  if (type === "otx") h["X-OTX-API-KEY"] = apiKey;
  else if (type === "misp") h["Authorization"] = apiKey;   // MISP takes the raw key
  // abuse.ch authenticates downloads with its OWN header. Sending the key as a
  // Bearer token means the request is indistinguishable from an unauthenticated
  // one: the operator pastes a valid key, the feed still fails, and nothing says
  // the key was never presented.
  else if (type === "abusech") h["Auth-Key"] = apiKey;
  else h["Authorization"] = `Bearer ${apiKey}`;
  return h;
}

/**
 * Fetch a feed body with a timeout and a hard size cap. The SSRF guard is
 * re-applied HERE, not just at registration: a row can predate the guard, and the
 * URL is polled on a schedule long after it was accepted.
 */
// Within one cycle the same public catalogue feed is polled once per tenant;
// the body is byte-identical, so it is downloaded once and reused (memo keyed
// by url + credential, cleared at cycle boundaries).
const feedBodyMemo = new Map<string, Promise<string>>();
export async function fetchFeedBody(feed: ThreatFeed): Promise<string> {
  const memoKey = `${feed.url}\u0000${feed.apiKey ?? ""}`;
  const memo = feedBodyMemo.get(memoKey);
  if (memo) return memo;
  const p = fetchFeedBodyUncached(feed);
  feedBodyMemo.set(memoKey, p);
  p.catch(() => feedBodyMemo.delete(memoKey));
  return p;
}
async function fetchFeedBodyUncached(feed: ThreatFeed): Promise<string> {
  if (!isAllowedFetchUrl(feed.url)) {
    throw new Error("Feed URL is not allowed (must be a public HTTP/HTTPS URL)");
  }
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), FEED_FETCH_TIMEOUT_MS);
  try {
    // guardedFetch (not bare fetch): the literal-hostname check above cannot see
    // a public name that RESOLVES to an internal/metadata address, nor a 302 that
    // bounces to one. guardedFetch pins the connect-time IP and refuses redirects,
    // matching the other DB-URL fetch sites (communityThreatNetwork, edrCollectors).
    const res = await guardedFetch(feed.url, { headers: feedAuthHeaders(feed.type, feed.apiKey), signal: ac.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);

    // Stream with a byte budget so a hostile/huge feed can't exhaust memory.
    const reader = (res.body as any)?.getReader?.();
    if (!reader) {
      const text = await res.text();
      if (text.length > FEED_MAX_BYTES) throw new Error(`Feed body exceeds ${FEED_MAX_BYTES} bytes`);
      return text;
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > FEED_MAX_BYTES) { try { await reader.cancel(); } catch { } throw new Error(`Feed body exceeds ${FEED_MAX_BYTES} bytes`); }
      chunks.push(value);
    }
    return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
  } finally {
    clearTimeout(timer);
  }
}

/** abuse.ch feeds are single-purpose; infer the indicator type from the URL. */
function abuseChTypeHint(url: string): NormalizedIOC["type"] {
  const u = String(url || "").toLowerCase();
  if (u.includes("urlhaus")) return "url";
  if (u.includes("domain")) return "domain";
  if (u.includes("hash") || u.includes("malwarebazaar")) return "hash_sha256";
  return "ip";
}

/**
 * Last line of defence before untrusted feed content becomes an IOC: the value
 * must independently classify as the type it claims. parseAbuseCHCSV falls back
 * to a per-feed type HINT for anything detectIOCType cannot classify, which is
 * right for a known single-purpose abuse.ch list but would happily turn an HTML
 * error page or a truncated body into a pile of bogus indicators now that real
 * network content flows through here.
 */
function isPlausibleIndicator(i: NormalizedIOC): boolean {
  if (!i || typeof i.value !== "string") return false;
  const v = i.value.trim();
  if (!v || v.length > 2048) return false;
  const detected = detectIOCType(v);
  if (detected) return true;
  // A hinted URL is the one case detectIOCType is legitimately stricter than the
  // feed (URLhaus serves scheme-less entries); require a host-ish shape.
  return i.type === "url" && /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(v);
}

/** Dispatch a fetched body to the right parser. Never throws on shape. */
export function parseFeedBody(feed: Pick<ThreatFeed, "type" | "url" | "name">, body: string): NormalizedIOC[] {
  const text = String(body || "");
  if (!text.trim()) return [];

  if (feed.type === "plaintext") {
    // A catalogue entry carries the publisher's own confidence, threat level and
    // tags. A hand-registered feed the catalogue does not know still parses —
    // with deliberately modest defaults and its own name as the source, because
    // inventing a high confidence for a list nobody has assessed is exactly the
    // fabricated provenance this parser exists to stop.
    const known = catalogueFeedByUrl(feed.url);
    return parsePlainList(text, {
      feedName: feed.name,
      source: known?.publisher ?? feed.name,
      indicator: known?.indicator ?? abuseChTypeHint(feed.url),
      confidence: known?.confidence ?? 50,
      threatLevel: known?.threatLevel ?? "medium",
      tags: known?.tags ?? ["custom-feed"],
    }).filter(isPlausibleIndicator);
  }

  if (feed.type === "abusech" || feed.type === "csv") {
    return parseAbuseCHCSV(text, feed.name, abuseChTypeHint(feed.url), feed.url).filter(isPlausibleIndicator);
  }

  let doc: any;
  try { doc = JSON.parse(text); } catch {
    // A JSON/STIX/OTX feed that does not serve JSON is misconfigured or broken.
    // Do NOT fall back to line parsing: parseAbuseCHCSV forces the hinted type on
    // anything it cannot classify, so an HTML error page would be ingested as a
    // pile of bogus "IP" indicators. Return nothing; pollFeed marks the feed
    // error with "parsed 0 indicators — check the feed type/format".
    return [];
  }

  if (feed.type === "otx") {
    // OTX subscribed-pulses returns { results: [pulse, ...] }; a single pulse
    // endpoint returns the pulse itself.
    const pulses: any[] = Array.isArray(doc?.results) ? doc.results : [doc];
    return pulses.flatMap((p) => parseOTXPulse(p, feed.name)).filter(isPlausibleIndicator);
  }

  if (doc?.type === "bundle" || Array.isArray(doc?.objects)) return parseSTIXBundle(doc, feed.name).filter(isPlausibleIndicator);
  if (Array.isArray(doc?.results)) return doc.results.flatMap((p: any) => parseOTXPulse(p, feed.name)).filter(isPlausibleIndicator);

  // Generic JSON: an array of strings, or of { value | indicator | ioc } objects.
  const rows: any[] = Array.isArray(doc) ? doc : Array.isArray(doc?.data) ? doc.data : [];
  const out: NormalizedIOC[] = [];
  for (const r of rows) {
    const value = typeof r === "string" ? r : String(r?.value ?? r?.indicator ?? r?.ioc ?? "");
    if (!value) continue;
    const type = detectIOCType(value);
    if (!type) continue;
    out.push({
      type, value, threatLevel: "medium", source: feed.type, feedName: feed.name,
      tags: Array.isArray(r?.tags) ? r.tags.map(String) : [], confidence: 60,
      description: typeof r?.description === "string" ? r.description.substring(0, 200) : undefined,
    });
  }
  return out.filter(isPlausibleIndicator);
}

// NormalizedIOC types are finer-grained than the ioc_entries enum.
const IOC_TYPE_TO_DB: Record<NormalizedIOC["type"], "IP" | "Domain" | "URL" | "Hash" | "Email" | null> = {
  ip: "IP", cidr: "IP", domain: "Domain", url: "URL",
  hash_md5: "Hash", hash_sha1: "Hash", hash_sha256: "Hash",
  email: "Email", cve: null, // ioc_entries has no CVE class — skip rather than mislabel
};

/**
 * Persist normalized IOCs for a tenant. Returns the number of GENUINELY NEW
 * indicators — `ingested` used to report the count of rows that already existed.
 * ON CONFLICT DO NOTHING against ioc_entries_tenant_type_value_unique, then one
 * bulk last_seen refresh so re-seen indicators still age correctly.
 */
async function upsertIOCs(iocs: NormalizedIOC[], tenantId: string): Promise<number> {
  let inserted = 0;
  const seen = new Set<string>();
  const rows: any[] = [];
  let poison = 0;
  for (let i of iocs) {
    const dbType = IOC_TYPE_TO_DB[i.type];
    if (!dbType || !i.value) continue;
    // A single-address prefix is that address: stored as `1.2.3.4/32` under type
    // IP it could never match a log (the hot path is an exact lookup on the
    // bare address).
    if (i.type === "cidr" && /\/32$/.test(i.value)) i = { ...i, value: i.value.slice(0, -3) };
    if (i.type === "cidr" && /\/128$/.test(i.value)) i = { ...i, value: i.value.slice(0, -4) };
    // Poison filter on EVERY feed path, not only MISP: private, loopback and
    // unspecified addresses, and the big benign apex domains. Without it a
    // hosts-format or misparsed feed put 0.0.0.0 / 127.0.0.1 / RFC1918 into
    // the cache and fireIocAlert raised "IOC Match: high" on internal traffic.
    if (isUnsafeIocValue(dbType, i.value)) { poison++; continue; }
    const k = `${dbType}|${i.value}`;
    if (seen.has(k)) continue;          // dedupe within the batch — ON CONFLICT
    seen.add(k);                         // cannot arbitrate twice in one statement
    rows.push({
      tenantId, type: dbType, value: i.value,
      confidence: Math.max(0, Math.min(100, Math.round(i.confidence ?? 50))),
      source: i.source || i.feedName || "threat-intel",
      tags: Array.isArray(i.tags) ? i.tags.slice(0, 20).map(String) : [],
      description: i.description ? String(i.description).substring(0, 500) : null,
      threatLevel: i.threatLevel || "medium",
      isActive: true,
      firstSeen: i.firstSeen instanceof Date ? i.firstSeen : new Date(),
      lastSeen: new Date(),
    });
    if (rows.length >= FEED_MAX_IOCS) break;
  }
  if (poison > 0) log.warn(`Dropped ${poison} private/reserved/benign indicator value(s) from a feed batch (tenant ${tenantId})`);

  for (let i = 0; i < rows.length; i += IOC_UPSERT_CHUNK) {
    const chunk = rows.slice(i, i + IOC_UPSERT_CHUNK);
    const got = await db.insert(iocEntries).values(chunk as any)
      .onConflictDoNothing({ target: [iocEntries.tenantId, iocEntries.type, iocEntries.value] })
      .returning({ id: iocEntries.id });
    inserted += got.length;
    // Refresh last_seen for the ones that already existed — matched on the SAME
    // (tenantId, type, value) key as the conflict target. Matching on value
    // alone kept unrelated rows of another type (same value string under a
    // different IOC class) artificially fresh against age-out.
    const valuesByType = new Map<"IP" | "Domain" | "URL" | "Hash" | "Email", string[]>();
    for (const c of chunk) {
      const list = valuesByType.get(c.type) ?? [];
      list.push(c.value);
      valuesByType.set(c.type, list);
    }
    for (const [type, values] of valuesByType) {
      await db.update(iocEntries)
        .set({ lastSeen: new Date() })
        .where(and(eq(iocEntries.tenantId, tenantId), eq(iocEntries.type, type), inArray(iocEntries.value, values)));
    }
  }
  invalidateIocList(tenantId); // a feed poll is a write the Threat Intel page must see
  return inserted;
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

    // Attribute each domain to its most-recent matching log. The SQL `ilike '%d%'` below is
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

    // Chunked like the IP path above. This used to be ONE query with an ILIKE
    // predicate (one bind parameter) per domain over the whole list — bounded
    // only by FEED_MAX_IOCS (100k), so a domain-heavy feed blew past Postgres's
    // 65,535 bind-parameter limit and errored on every poll (and well below
    // that, a single statement carrying thousands of %...% scans ran for
    // minutes). Each batch also bounds the alert-dedup inArray the same way.
    const DOMAIN_BATCH = 100;
    for (let dbi = 0; dbi < domains.length; dbi += DOMAIN_BATCH) {
      const domainBatch = domains.slice(dbi, dbi + DOMAIN_BATCH);
      const rows = await db.select({
        id: securityLogs.id, source: securityLogs.source, timestamp: securityLogs.timestamp, message: securityLogs.message,
      }).from(securityLogs)
        .where(and(
          eq(securityLogs.tenantId, tenantId),
          gte(securityLogs.timestamp, recentWindow),
          or(...domainBatch.map((d) => ilike(securityLogs.message, `%${esc(d)}%`))),
        ))
        .orderBy(desc(securityLogs.timestamp))
        .limit(5000);

      const domainToLog = new Map<string, { id: string; source: string; timestamp: Date | null; message: string }>();
      const lowered = domainBatch.map((d) => ({ raw: d, lc: d.toLowerCase() }));
      for (const row of rows) {
        const msg = (row.message || "").toLowerCase();
        for (const { raw, lc } of lowered) {
          if (!domainToLog.has(raw) && domainBoundaryMatch(msg, lc)) domainToLog.set(raw, row as any);
        }
      }

      if (domainToLog.size === 0) continue;
      matchCount += domainToLog.size;
      const candidateTitles = domainBatch.map((d) => `Threat Intel Match: ${d}`);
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

// Feeds seeded into every new tenant on first access, taken from the catalogue
// rather than written out here — one list to keep current, and every seeded feed
// carries the publisher, confidence and licence the catalogue records.
//
// The seeded set is deliberately the no-key, unambiguously-redistributable
// subset. A feed whose licence distinguishes commercial use (Spamhaus DROP,
// OpenPhish community) is in the catalogue and one click away, but choosing it
// is the operator's call to make knowingly — not a default someone inherits.
export const DEFAULT_FEEDS: Array<Omit<ThreatFeed, "id" | "iocCount" | "status" | "lastPollAt" | "lastError">> =
  defaultCatalogueFeeds().map((f) => ({
    name: f.name,
    type: f.type,
    url: f.url,
    isEnabled: true,
    pollIntervalMinutes: 60,
  }));

/** The full catalogue, for the UI's "add a free feed" picker. */
export { FEED_CATALOGUE };

/** Feed API keys are stored encrypted; tolerate legacy plaintext rows on read. */
function safeDecryptKey(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  try { return isEncrypted(value) ? decryptField(value) : value; }
  catch { return undefined; }   // key rotation — the feed will fail auth loudly
}

function rowToFeed(row: any): ThreatFeed {
  return {
    id: row.id,
    name: row.name,
    type: row.type,
    url: row.url,
    apiKey: safeDecryptKey(row.apiKey),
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

/**
 * Opportunistically encrypt any legacy PLAINTEXT api_key in place. Rows written
 * before feed keys were encrypted would otherwise stay plaintext forever — there
 * is no updateFeed path that would rewrite them. Best-effort: a failure here must
 * never break a listing or a poll cycle.
 */
async function migratePlaintextKeys(rows: Array<{ id: string; apiKey: string | null }>): Promise<void> {
  for (const r of rows) {
    if (!r.apiKey || isEncrypted(r.apiKey)) continue;
    try {
      await db.update(threatIntelFeeds)
        .set({ apiKey: encryptField(r.apiKey), updatedAt: new Date() })
        .where(eq(threatIntelFeeds.id, r.id));
      log.info(`Encrypted a legacy plaintext threat-feed api_key at rest (feed ${r.id})`);
    } catch (e: any) {
      log.warn(`Could not encrypt legacy threat-feed api_key (feed ${r.id}): ${e?.message ?? String(e)}`);
    }
  }
}

/** Estate-wide feed totals. getFeeds() caps at 500 (createdAt DESC), and the
 *  console folded "Active Feeds" / "Total IOCs" over that array — so the IOC
 *  headline summed only the 500 most recently added feeds. */
export async function getFeedStats(tenantId: string): Promise<{ total: number; active: number; error: number; totalIocs: number }> {
  const empty = { total: 0, active: 0, error: 0, totalIocs: 0 };
  try {
    await ensureTable();
    const rows: any = await db.execute(sql`
      SELECT
        COUNT(*)::int                                  AS total,
        COUNT(*) FILTER (WHERE is_enabled)::int        AS active,
        COUNT(*) FILTER (WHERE status = 'error')::int  AS error,
        COALESCE(SUM(ioc_count), 0)::bigint            AS total_iocs
      FROM threat_intel_feeds
      WHERE tenant_id = ${tenantId}
    `);
    const r = ((rows as any).rows ?? rows)[0] ?? {};
    return {
      total: Number(r.total) || 0,
      active: Number(r.active) || 0,
      error: Number(r.error) || 0,
      totalIocs: Number(r.total_iocs) || 0,
    };
  } catch {
    return empty;
  }
}

export async function getFeeds(tenantId: string): Promise<ThreatFeed[]> {
  await ensureTable(); // table lives here, not shared/schema.ts — self-heal if the staggered hub hasn't started yet
  await seedDefaultsIfEmpty(tenantId);
  const rows = await db.select().from(threatIntelFeeds)
    .where(eq(threatIntelFeeds.tenantId, tenantId))
    .orderBy(desc(threatIntelFeeds.createdAt))
    .limit(500);
  await migratePlaintextKeys(rows as any);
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
    apiKey: feed.apiKey ? encryptField(feed.apiKey) : null,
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

/**
 * Injectable seam for tests. Production always uses the real fetchFeedBody, which
 * re-applies the SSRF guard — the guard is NOT bypassable from a request, only by
 * a caller inside the process (i.e. the test harness), which is the same
 * dependency-injection shape the agent modules use.
 */
export interface PollFeedDeps { fetchBody?: (feed: ThreatFeed) => Promise<string> }

export async function pollFeed(feed: ThreatFeed, tenantId: string, deps: PollFeedDeps = {}): Promise<{ ingested: number; matched: number }> {
  // Air-gapped installs cannot poll. Say so instead of reporting "active" —
  // a feed that is never fetched must never look healthy.
  if (isOffline()) {
    await db.update(threatIntelFeeds)
      .set({
        status: "error", lastPollAt: new Date(), updatedAt: new Date(),
        lastError: "Not polled: EXSIEM_OFFLINE=true (air-gapped install — feeds cannot be fetched)",
      })
      .where(eq(threatIntelFeeds.id, feed.id))
      .catch(() => {});
    return { ingested: 0, matched: 0 };
  }

  try {
    log.info(`Polling feed: ${feed.name}`, { url: feed.url, type: feed.type });

    const body = await (deps.fetchBody ?? fetchFeedBody)(feed);
    const parsed = parseFeedBody(feed, body);
    if (parsed.length === 0) {
      // A reachable feed that yields nothing parseable is NOT a healthy feed.
      await db.update(threatIntelFeeds)
        .set({
          status: "error", lastPollAt: new Date(), iocCount: 0, updatedAt: new Date(),
          lastError: `Fetched ${body.length} bytes but parsed 0 indicators — check the feed type/format`,
        })
        .where(eq(threatIntelFeeds.id, feed.id));
      return { ingested: 0, matched: 0 };
    }

    const capped = parsed.slice(0, FEED_MAX_IOCS);
    if (parsed.length > capped.length) {
      log.warn(`Feed ${feed.name}: ${parsed.length} indicators exceeded the ${FEED_MAX_IOCS} per-poll cap — ${parsed.length - capped.length} not taken this cycle`);
    }

    // `ingested` is now the count of GENUINELY NEW indicators, not a restatement
    // of how many were already in the table.
    const ingested = await upsertIOCs(capped, tenantId);

    // Correlate the freshly fetched set against recent logs — that is where new
    // signal comes from. (Previously this ran over every pre-existing IOC.)
    //
    // Correlation failing must NOT erase an ingest that already succeeded: those
    // indicators are durably in ioc_entries, and reporting `ingested: 0` with a
    // failed feed would be exactly the kind of untrue status this whole change
    // exists to remove. Surface it as a warning on an otherwise-successful poll.
    let matched = 0;
    let correlationError: string | null = null;
    try {
      matched = await correlateIOCsWithLogs(capped, tenantId);
    } catch (e: any) {
      correlationError = String(e?.message ?? e).substring(0, 300);
      log.error(`Feed ${feed.name}: ingested ${ingested} indicator(s) but correlation failed: ${correlationError}`, { stack: e?.stack });
    }

    await db.update(threatIntelFeeds)
      .set({
        lastPollAt: new Date(),
        iocCount: capped.length,
        status: "active",
        lastError: correlationError ? `Ingested ${ingested} indicator(s); log correlation failed: ${correlationError}` : null,
        updatedAt: new Date(),
      })
      .where(eq(threatIntelFeeds.id, feed.id));

    log.info(`Feed ${feed.name}: ${capped.length} indicators, ${ingested} new, ${matched} matched`);
    return { ingested, matched };
  } catch (err: any) {
    // Never let a feed URL or credential reach the persisted error string.
    const reason = String(err?.name === "AbortError" ? `timed out after ${FEED_FETCH_TIMEOUT_MS}ms` : (err?.message ?? err));
    log.error(`Feed poll failed: ${feed.name}: ${reason}`, { stack: err?.stack, feedId: feed.id });
    await db.update(threatIntelFeeds)
      .set({ status: "error", lastPollAt: new Date(), lastError: `Feed poll failed: ${reason}`.substring(0, 500), updatedAt: new Date() })
      .where(eq(threatIntelFeeds.id, feed.id))
      .catch(() => {});
    return { ingested: 0, matched: 0 };
  }
}

// ── Background Cycle ─────────────────────────────────────────────────────────

let cycleTimer: NodeJS.Timeout | null = null;

let _cycleRunning = false;
/**
 * What a cycle did. `skipped` counts feeds left alone because their interval
 * has not elapsed; `busy` says the cycle never ran because one was already
 * running. Both used to be invisible: the manual "Poll All Feeds" answered
 * { feeds: 0 } for either, and the page called it "Poll Complete".
 */
export interface ThreatIntelCycleResult { feeds: number; totalIngested: number; totalMatched: number; skipped: number; busy: boolean }
/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_threat_intel_refresh = cycleWatch("threat-intel-refresh", { limitMs: LONG_CYCLE_LIMIT_MS });
export async function runThreatIntelCycle(tenantIdFilter?: string, opts: { force?: boolean } = {}): Promise<ThreatIntelCycleResult> {
  let totalIngested = 0;
  let totalMatched = 0;
  let feedsPolled = 0;
  let skipped = 0;
  // A multi-tenant estate routinely outran the 30-minute interval; the next
  // tick then fetched the same feeds again and the alert dedup raced.
  if (_watch_threat_intel_refresh.busy(_cycleRunning)) { log.warn("Threat intel cycle skipped — previous cycle still running"); return { feeds: 0, totalIngested: 0, totalMatched: 0, skipped: 0, busy: true }; }
  _cycleRunning = true;
  feedBodyMemo.clear();

  try {
    const tenantRows = tenantIdFilter
      ? [{ id: tenantIdFilter }]
      : takeCapped(
          await db.select({ id: tenants.id }).from(tenants).limit(probe(1000)),
          1000, "threat-intel:tenants", "tenant",
        );

    for (const tenant of tenantRows) {
      // Seed defaults so brand-new tenants get the abuse.ch feeds without a UI visit
      await seedDefaultsIfEmpty(tenant.id);

      const feedRows = await db.select().from(threatIntelFeeds)
        .where(and(eq(threatIntelFeeds.tenantId, tenant.id), eq(threatIntelFeeds.isEnabled, true)))
        .limit(200);
      await migratePlaintextKeys(feedRows as any);
      const feeds = feedRows.map(rowToFeed);

      for (const feed of feeds) {
        // Check if it's time to poll. A manual poll (opts.force) is an explicit
        // ask and polls regardless; the scheduler honours the feed's interval.
        const lastPoll = feed.lastPollAt?.getTime() || 0;
        const intervalMs = feed.pollIntervalMinutes * 60000;
        if (!opts.force && Date.now() - lastPoll < intervalMs) { skipped++; continue; }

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

  _cycleRunning = false;
  feedBodyMemo.clear();
  if (feedsPolled > 0) {
    log.info("Threat intel cycle", { feeds: feedsPolled, ingested: totalIngested, matched: totalMatched });
  }

  return { feeds: feedsPolled, totalIngested, totalMatched, skipped, busy: false };
}

export function startThreatIntelHub(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopThreatIntelHub can only clear the most-recent handle.
  if (cycleTimer) return;
  log.info("Threat Intelligence Hub starting");

  setTimeout(() => runThreatIntelCycle(), 60_000).unref(); // First run after 1 minute
  cycleTimer = setInterval(() => runThreatIntelCycle(), 30 * 60 * 1000); // Every 30 min
  cycleTimer.unref();
}

export function stopThreatIntelHub(): void {
  if (cycleTimer) { clearInterval(cycleTimer); cycleTimer = null; }
  log.info("Threat Intelligence Hub stopped");
}
