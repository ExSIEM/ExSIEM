import type { MispConfiguration } from "@shared/schema";
import { createChildLogger } from "./logger";
import { isPublicFetchUrlSafe, safeFetchJson, privateOutboundAllowed, isMetadataHost } from "./lib/ssrfGuard";
const mispLog = createChildLogger("misp");

// Feed-poisoning guard for ingested IOC values. A hostile/spoofed/compromised MISP
// instance can push private/reserved IPs, the SIEM's own ranges, or ubiquitous
// domains as high-confidence (to_ids) IOCs — which then auto-generate a flood of
// "Threat Intel Match" alerts against normal traffic (alert-queue self-DoS / mass
// false positives). Reject clearly-unsafe values at import instead of storing them.
const PRIVATE_OR_RESERVED_IP = /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|255\.255\.255\.255$|::1$|::$|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:)/i;
// Ubiquitous provider/CDN apexes that would match a huge share of benign traffic.
const COMMON_BENIGN_DOMAINS = new Set([
  "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "gmail.com",
  "microsoft.com", "windows.com", "windowsupdate.com", "office.com", "office365.com", "live.com", "outlook.com",
  "azure.com", "azureedge.net", "apple.com", "icloud.com", "amazon.com", "amazonaws.com", "cloudfront.net",
  "cloudflare.com", "akamai.net", "akamaihd.net", "fastly.net", "github.com", "facebook.com", "fbcdn.net",
]);
export function isUnsafeIocValue(type: string, value: string | null | undefined): boolean {
  const v = (value ?? "").trim();
  if (!v || v.length > 2048) return true;
  if (type === "IP") return PRIVATE_OR_RESERVED_IP.test(v) || v === "0.0.0.0";
  if (type === "Domain" || type === "URL") {
    let host = v.toLowerCase();
    try { if (host.includes("://")) host = new URL(v).hostname.toLowerCase(); } catch { /* not a parseable URL — treat the raw value as the host */ }
    host = host.replace(/^\*\./, "").replace(/\.$/, "").replace(/:\d+$/, "");
    for (const apex of COMMON_BENIGN_DOMAINS) {
      if (host === apex || host.endsWith("." + apex)) return true;
    }
  }
  return false;
}

interface MispAttribute {
  id: string;
  event_id: string;
  object_id: string;
  category: string;
  type: string;
  value: string;
  comment: string;
  to_ids: boolean;
  uuid: string;
  timestamp: string;
  distribution: string;
  sharing_group_id: string;
  deleted: boolean;
  disable_correlation: boolean;
  first_seen: string | null;
  last_seen: string | null;
  Event?: MispEvent;
}

interface MispEvent {
  id: string;
  org_id: string;
  date: string;
  info: string;
  uuid: string;
  published: boolean;
  analysis: string;
  attribute_count: string;
  orgc_id: string;
  timestamp: string;
  distribution: string;
  sharing_group_id: string;
  threat_level_id: string;
  Org?: { name: string };
  Orgc?: { name: string };
  Tag?: Array<{ name: string }>;
}

interface MispSearchParams {
  limit?: number;
  page?: number;
  type?: string[];
  tags?: string[];
  from?: string;
  to?: string;
  last?: string;
  eventid?: string;
  threat_level_id?: string[];
  to_ids?: boolean;
  published?: boolean;
  enforce_warninglist?: boolean;
}

interface MispResponse<T> {
  response: T;
}

// Validate MISP URL to prevent SSRF via admin-configured instance URL
function isAllowedMispUrl(raw: string): boolean {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
  const rawH = url.hostname.toLowerCase();
  const h = rawH.startsWith('[') ? rawH.slice(1, -1) : rawH; // strip IPv6 brackets
  if (h === 'localhost' || h === '::1' || h === '0.0.0.0') return false;
  if (h.endsWith('.local') || h.endsWith('.internal')) return false;
  // Decimal/hex integer IP notation (e.g. http://2130706433/ = 127.0.0.1)
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return false;
  const privateRanges = [
    /^10\.\d+\.\d+\.\d+$/,
    /^127\.\d+\.\d+\.\d+$/,               // full loopback subnet
    /^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/,
    /^192\.168\.\d+\.\d+$/,
    /^169\.254\.\d+\.\d+$/,               // link-local / IMDS
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$/, // CGNAT RFC6598
    /^::ffff:/i,                           // IPv6-mapped IPv4
    /^fe[89ab][0-9a-f]:/i,                // IPv6 link-local
    /^fc[0-9a-f]{2}:/i,                   // IPv6 ULA fc00::/7
    /^fd[0-9a-f]{2}:/i,                   // IPv6 ULA fd00::/8
  ];
  if (h === 'metadata.google.internal' || h === '169.254.169.254') return false;
  // EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS is honoured by the fetch layer; an
  // on-prem MISP at 10.x could never be configured because this lexical
  // pre-check rejected it unconditionally. Metadata hosts stay refused.
  if (privateOutboundAllowed()) return !isMetadataHost(h);
  if (privateRanges.some(p => p.test(h))) return false;
  return true;
}

export class MispService {
  private config: MispConfiguration;

  constructor(config: MispConfiguration) {
    this.config = config;
  }

  private async validateUrl(): Promise<void> {
    // isPublicFetchUrlSafe resolves the hostname and re-checks every A/AAAA
    // record, closing the DNS-rebinding hole the lexical isAllowedMispUrl leaves
    // open (a public name resolving to 169.254.169.254 / an internal IP). The
    // lexical check stays as a cheap first gate.
    if (!isAllowedMispUrl(this.config.url) || !(await isPublicFetchUrlSafe(this.config.url))) {
      throw new Error(`MISP URL is not allowed: ${this.config.url}`);
    }
  }

  /**
   * Test connection to MISP instance
   */
  async testConnection() {
    try {
      await this.validateUrl();
      const response = await safeFetchJson(`${this.config.url}/servers/getPyMISPVersion.json`, {
        method: 'GET',
        headers: {
          'Authorization': this.config.apiKey,
          'Accept': 'application/json',
          'Content-Type': 'application/json'
        },
        timeoutMs: 15_000, maxBytes: 64 * 1024 * 1024,
      });

      if (!response.ok) {
        throw new Error(`MISP server responded with status: ${response.status}`);
      }

      const data = response.json();

      return {
        success: true,
        message: "Successfully connected to MISP",
        mispVersion: data.version || 'Unknown',
        connectionTime: Date.now()
      };
    } catch (error: any) {
      return {
        success: false,
        message: `Failed to connect to MISP: ${error instanceof Error ? error.message : String(error)}`,
        error: error instanceof Error ? error.message : String(error)
      };
    }
  }

  /**
   * Search for attributes in MISP
   */
  async searchAttributes(params: MispSearchParams): Promise<MispAttribute[]> {
    try {
      await this.validateUrl();
      const response = await safeFetchJson(`${this.config.url}/attributes/restSearch`, {
        method: 'POST',
        headers: {
          'Authorization': this.config.apiKey,
          'Accept': 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          returnFormat: 'json',
          limit: params.limit || 100,
          page: params.page || 1,
          type: params.type || ['ip-src', 'ip-dst', 'domain', 'hostname', 'url', 'md5', 'sha1', 'sha256', 'email-src', 'email-dst'],
          tags: params.tags,
          from: params.from,
          to: params.to,
          last: params.last,
          eventid: params.eventid,
          threat_level_id: params.threat_level_id,
          to_ids: params.to_ids !== undefined ? params.to_ids : true,
          published: params.published !== undefined ? params.published : true,
          enforce_warninglist: params.enforce_warninglist !== undefined ? params.enforce_warninglist : true,
          includeEventTags: true
        }),
        timeoutMs: 30_000, maxBytes: 64 * 1024 * 1024,
      });

      if (!response.ok) {
        throw new Error(`MISP server responded with status: ${response.status}`);
      }

      const data: MispResponse<{ Attribute: MispAttribute[] }> = response.json();
      return data.response?.Attribute || [];
    } catch (error: any) {
      mispLog.error(`Error searching MISP attributes: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      throw error;
    }
  }

  /**
   * Get events from MISP
   */
  async searchEvents(params: MispSearchParams): Promise<MispEvent[]> {
    try {
      await this.validateUrl();
      const response = await safeFetchJson(`${this.config.url}/events/restSearch`, {
        method: 'POST',
        headers: {
          'Authorization': this.config.apiKey,
          'Accept': 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          returnFormat: 'json',
          limit: params.limit || 50,
          page: params.page || 1,
          tags: params.tags,
          from: params.from,
          to: params.to,
          last: params.last,
          threat_level_id: params.threat_level_id,
          published: params.published !== undefined ? params.published : true,
          metadata: true
        }),
        timeoutMs: 30_000, maxBytes: 64 * 1024 * 1024,
      });

      if (!response.ok) {
        throw new Error(`MISP server responded with status: ${response.status}`);
      }

      // /events/restSearch wraps each element: {"response": [{"Event": {...}}, ...]}
      // — unlike /attributes/restSearch ({response: {Attribute: [...]}}) and
      // /events/view/:id ({Event: {...}}), both already handled. Returning the
      // wrappers as MispEvent[] gave the UI undefined id/info/attribute_count for
      // every event, so the Browse MISP Events panel rendered blank cards whose
      // clicks fetched /events/undefined.
      const data: MispResponse<Array<MispEvent | { Event: MispEvent }>> = response.json();
      return (data.response || []).map((w) => (w as { Event: MispEvent }).Event ?? (w as MispEvent));
    } catch (error: any) {
      mispLog.error(`Error searching MISP events: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      throw error;
    }
  }

  /**
   * Get a specific event with all attributes
   */
  async getEvent(eventId: string): Promise<MispEvent | null> {
    try {
      await this.validateUrl();
      // MISP event IDs are always integers; validate to prevent path traversal
      if (!/^\d+$/.test(eventId)) throw new Error(`Invalid MISP event ID: ${eventId}`);
      const response = await safeFetchJson(`${this.config.url}/events/view/${encodeURIComponent(eventId)}`, {
        method: 'GET',
        headers: {
          'Authorization': this.config.apiKey,
          'Accept': 'application/json',
          'Content-Type': 'application/json'
        },
        timeoutMs: 30_000, maxBytes: 64 * 1024 * 1024,
      });

      if (!response.ok) {
        throw new Error(`MISP server responded with status: ${response.status}`);
      }

      const data: { Event: MispEvent } = response.json();
      return data.Event || null;
    } catch (error: any) {
      mispLog.error(`Error getting MISP event: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      throw error;
    }
  }

  /**
   * Get attributes for a specific event
   */
  async getEventAttributes(eventId: string): Promise<MispAttribute[]> {
    try {
      await this.validateUrl();
      const response = await safeFetchJson(`${this.config.url}/attributes/restSearch`, {
        method: 'POST',
        headers: {
          'Authorization': this.config.apiKey,
          'Accept': 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          returnFormat: 'json',
          eventid: eventId,
          includeEventTags: true
        }),
        timeoutMs: 30_000, maxBytes: 64 * 1024 * 1024,
      });

      if (!response.ok) {
        throw new Error(`MISP server responded with status: ${response.status}`);
      }

      const data: MispResponse<{ Attribute: MispAttribute[] }> = response.json();
      return data.response?.Attribute || [];
    } catch (error: any) {
      mispLog.error(`Error getting event attributes: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      throw error;
    }
  }

  /**
   * Convert MISP attribute to IOC format
   * Returns null if attribute type is not supported
   */
  static mispAttributeToIoc(attribute: MispAttribute, tenantId: string, userId: string) {
    // Map MISP types to our IOC types
    const typeMapping: Record<string, 'IP' | 'Domain' | 'URL' | 'Hash' | 'Email' | 'File' | 'Registry'> = {
      'ip-src': 'IP',
      'ip-dst': 'IP',
      'domain': 'Domain',
      'hostname': 'Domain',
      'url': 'URL',
      'md5': 'Hash',
      'sha1': 'Hash',
      'sha256': 'Hash',
      'sha512': 'Hash',
      'ssdeep': 'Hash',
      'imphash': 'Hash',
      'authentihash': 'Hash',
      'email-src': 'Email',
      'email-dst': 'Email',
      'email-subject': 'Email',
      'filename': 'File',
      'filename|md5': 'File',
      'filename|sha1': 'File',
      'filename|sha256': 'File',
      'mutex': 'File',
      'regkey': 'Registry',
      'regkey|value': 'Registry'
    };

    // Map MISP threat level to our threat level
    const threatLevelMapping: Record<string, 'low' | 'medium' | 'high' | 'critical'> = {
      '1': 'high',     // High in MISP
      '2': 'medium',   // Medium in MISP
      '3': 'low',      // Low in MISP
      '4': 'low'       // Undefined in MISP
    };

    const iocType = typeMapping[attribute.type];

    // Skip unsupported attribute types
    if (!iocType) {
      return null;
    }
    // Feed-poisoning guard: never store a private/reserved IP, the SIEM's own
    // ranges, an over-long value, or a ubiquitous benign domain as an IOC — those
    // would flood the alert queue against normal traffic. Skip like an unsupported
    // type (the callers already handle a null return).
    if (isUnsafeIocValue(iocType, attribute.value)) {
      mispLog.warn(`MISP import: skipped unsafe IOC value (type=${iocType}) — private/reserved/common-domain poison filter`);
      return null;
    }
    const eventInfo = attribute.Event?.info || 'MISP Event';
    const eventTags = attribute.Event?.Tag?.map(t => t.name) || [];
    const threatLevel = attribute.Event?.threat_level_id 
      ? threatLevelMapping[attribute.Event.threat_level_id] || 'medium'
      : 'medium';

    // Normalize a Domain IOC's stored value so it can actually match. MISP domain
    // attributes may carry a leading "*." wildcard (isUnsafeIocValue already
    // anticipates this — it strips "^\*\." before its poison check) or a trailing
    // "." (FQDN root). Stored verbatim, "*.evil.com" / "evil.com." never
    // string-equals a log host, so the indicator would silently never fire in the
    // live matcher or the backfill correlator — an imported known-bad zone that
    // detects nothing. Strip the wildcard/trailing dot (Domain only; a URL value
    // is a full URL and matched differently); the live matcher (matchDomainIocs)
    // then covers the whole zone including subdomains.
    const iocValue = iocType === 'Domain' && typeof attribute.value === 'string'
      ? attribute.value.trim().replace(/^\*\./, '').replace(/\.$/, '')
      : attribute.value;

    return {
      type: iocType,
      value: iocValue,
      confidence: attribute.to_ids ? 90 : 70, // Higher confidence for to_ids attributes
      source: 'MISP',
      description: attribute.comment || `${eventInfo} (${attribute.type})`,
      threatLevel: threatLevel,
      mispEventId: attribute.event_id,
      mispUuid: attribute.uuid,
      tags: [...eventTags, `misp-${attribute.type}`, 'misp-import'],
      tenantId,
      createdBy: userId,
      firstSeen: attribute.first_seen,
      lastSeen: attribute.last_seen
    };
  }

  /**
   * Get enrichment data for an IOC from MISP
   */
  async enrichIoc(iocValue: string, iocType: string): Promise<any> {
    try {
      await this.validateUrl();
      const typeMapping: Record<string, string[]> = {
        'IP': ['ip-src', 'ip-dst'],
        'Domain': ['domain', 'hostname'],
        'URL': ['url'],
        'Hash': ['md5', 'sha1', 'sha256', 'sha512', 'ssdeep', 'imphash', 'authentihash'],
        'Email': ['email-src', 'email-dst'],
        'File': ['filename', 'mutex'],
        'Registry': ['regkey']
      };

      const mispTypes = typeMapping[iocType] || [];

      // Search MISP for this specific IOC value
      const response = await safeFetchJson(`${this.config.url}/attributes/restSearch`, {
        method: 'POST',
        headers: {
          'Authorization': this.config.apiKey,
          'Accept': 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          returnFormat: 'json',
          value: [iocValue], // MISP REST API expects value as an array
          type: mispTypes,
          limit: 50,
          includeEventTags: true,
          to_ids: true,
          published: true
        }),
        timeoutMs: 30_000, maxBytes: 64 * 1024 * 1024,
      });

      if (!response.ok) {
        throw new Error(`MISP server responded with status: ${response.status}`);
      }

      const data: MispResponse<{ Attribute: MispAttribute[] }> = response.json();
      const matchingAttributes = data.response?.Attribute || [];

      return {
        found: matchingAttributes.length > 0,
        matches: matchingAttributes.length,
        events: matchingAttributes.map(attr => ({
          eventId: attr.event_id,
          eventInfo: attr.Event?.info,
          category: attr.category,
          comment: attr.comment,
          tags: attr.Event?.Tag?.map(t => t.name) || [],
          firstSeen: attr.first_seen,
          lastSeen: attr.last_seen,
          toIds: attr.to_ids,
          threatLevelId: attr.Event?.threat_level_id
        }))
      };
    } catch (error: any) {
      mispLog.error(`Error enriching IOC from MISP: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
      return { found: false, error: error instanceof Error ? error.message : String(error) };
    }
  }
}

export default MispService;
