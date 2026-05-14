/**
 * ExQL — ExSIEM Query Language v2.0
 *
 * Security-optimized query language that compiles to SQL.
 * Every major SIEM has one (Splunk=SPL, QRadar=AQL, Sentinel=KQL,
 * Palo Alto=XQL, Elastic=EQL). This is ours — and it's free.
 *
 * SYNTAX:
 *   source=firewall level=error | where sourceIp = "10.0.0.1" | top 10 category
 *   auth failures last 24h | where user != "system" | count by sourceIp
 *   mitre:T1059 | where severity >= high | timeline
 *   blade:anomalies entity="admin" | sort severity desc
 *   ip:10.0.0.1 | enrich | timeline
 *   cve:CVE-2024-1234 last 7d | count by sourceIp
 *   assets | where criticality = high | sort lastSeen desc
 *   rules | where outputSeverity = critical | sort triggerCount desc
 *
 * SOURCES:
 *   logs (default)  alerts  offenses  iocs
 *   blade:anomalies  blade:profiles
 *   assets / network  rules / correlations
 *   users  playbooks  agents
 *
 * SHORTCUTS:
 *   ip:X.X.X.X       user:name         hostname:name     port:N
 *   hash:MD5/SHA256  mitre:TXXXX       cve:CVE-XXXX-N    proto:tcp
 *   severity:high    category:malware  action:block      net:10.0.0.0/24
 *   app:nginx        A OR B            A AND B
 *
 * PIPES:
 *   where <field> <op> <value>    top N <field>         rare N <field>
 *   count by <field>              stats <fn> by <field> sort <field> [asc|desc]
 *   head N / tail N / limit N    timeline               dedup <field>
 *   table <f1,f2,...>             fields - f1 f2         eval newField=expr
 *   rename old as new             search "keyword"       enrich
 *   sample N                      fillnull value=X       extract "regex" from field as name
 *   timechart span=1h count       format json|csv
 *
 * TIME RANGES:
 *   last 1m / 30m / 1h / 24h / 7d / 30d / 90d
 *   today / yesterday / this week / this month
 *   after YYYY-MM-DD / before YYYY-MM-DD
 *   between YYYY-MM-DD and YYYY-MM-DD
 */

import { db } from "./db";
import {
  securityLogs, alerts, offenses, uebaAnomalies, uebaUserProfiles, iocEntries,
  networkAssets, correlationRules, users, soarPlaybooks, agents,
} from "@shared/schema";
import { eq, and, or, desc, asc, sql, gte, lte, ne, ilike, not, inArray } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { escapeLike } from "./storage";

const log = createChildLogger("exql");

// ── Types ────────────────────────────────────────────────────────────────────

export interface ExQLResult {
  success: boolean;
  query: string;
  compiledSQL?: string;
  rows: any[];
  totalCount: number;
  executionMs: number;
  columns: string[];
  aggregation?: { groupBy: string; values: Record<string, number> };
  timechart?: { buckets: Array<{ _bucket: string | null; count: number; [key: string]: any }> };
  format?: "table" | "json" | "csv";
  error?: string;
}

type ExQLSource =
  | "logs" | "alerts" | "offenses" | "anomalies" | "profiles" | "iocs"
  | "assets" | "rules" | "users" | "playbooks" | "agents";

interface ParsedQuery {
  source: ExQLSource;
  filters: Filter[];
  pipes: Pipe[];
  timeRange?: { start?: Date; end?: Date };
  limit: number;
}

interface Filter {
  field: string;
  operator: "=" | "!=" | ">" | "<" | ">=" | "<=" | "contains" | "not_contains" | "in" | "regex";
  value: string;
}

type PipeType =
  | "where" | "top" | "rare" | "count" | "sort" | "head" | "tail" | "timeline"
  | "stats" | "enrich" | "dedup" | "table" | "eval" | "search" | "rename"
  | "sample" | "fillnull" | "fields" | "extract" | "timechart" | "format";

interface Pipe {
  type: PipeType;
  args: Record<string, any>;
}

// ── Time Parsing ─────────────────────────────────────────────────────────────

function parseTimeRange(query: string): { start?: Date; end?: Date; cleaned: string } {
  let start: Date | undefined;
  let end: Date | undefined;
  let cleaned = query;

  // Named ranges: today, yesterday, this week, this month
  const namedMatch = cleaned.match(/\b(today|yesterday|this\s+week|this\s+month)\b/i);
  if (namedMatch) {
    const now = new Date();
    const name = namedMatch[1].toLowerCase().replace(/\s+/, " ");
    if (name === "today") {
      start = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      end = now;
    } else if (name === "yesterday") {
      const d = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      start = new Date(d.getTime() - 86400000);
      end = d;
    } else if (name === "this week") {
      const day = now.getDay(); // 0=Sunday
      const offset = day === 0 ? 6 : day - 1; // Monday start
      start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - offset);
      end = now;
    } else if (name === "this month") {
      start = new Date(now.getFullYear(), now.getMonth(), 1);
      end = now;
    }
    cleaned = cleaned.replace(namedMatch[0], "").trim();
  }

  // "last Nh" / "last Nd" / "last Nm" / "last Nw"
  if (!start) {
    const lastMatch = cleaned.match(/\blast\s+(\d+)\s*(h|hr|hour|hours|d|day|days|m|min|minute|minutes|w|week|weeks)\b/i);
    if (lastMatch) {
      const n = parseInt(lastMatch[1]);
      if (n <= 0 || n > 10000) throw new Error(`Invalid time range value: ${n}. Must be between 1 and 10000.`);
      const unit = lastMatch[2].charAt(0).toLowerCase();
      const ms = unit === "h" ? n * 3600000 : unit === "d" ? n * 86400000 : unit === "w" ? n * 604800000 : n * 60000;
      start = new Date(Date.now() - ms);
      cleaned = cleaned.replace(lastMatch[0], "").trim();
    }
  }

  // "after YYYY-MM-DD[[ T]HH:MM[:SS][Z|±HH:MM]]"
  const afterMatch = cleaned.match(/\bafter\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (afterMatch) {
    const d = new Date(afterMatch[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) start = d;
    cleaned = cleaned.replace(afterMatch[0], "").trim();
  }

  // "before YYYY-MM-DD[[ T]HH:MM[:SS][Z|±HH:MM]]"
  const beforeMatch = cleaned.match(/\bbefore\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (beforeMatch) {
    const d = new Date(beforeMatch[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) end = d;
    cleaned = cleaned.replace(beforeMatch[0], "").trim();
  }

  // "between YYYY-MM-DD[T...] and YYYY-MM-DD[T...]"
  const betweenMatch = cleaned.match(/\bbetween\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)\s+and\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (betweenMatch) {
    const ds = new Date(betweenMatch[1].replace(" ", "T"));
    const de = new Date(betweenMatch[2].replace(" ", "T"));
    if (!isNaN(ds.getTime())) start = ds;
    if (!isNaN(de.getTime())) end = de;
    cleaned = cleaned.replace(betweenMatch[0], "").trim();
  }

  return { start, end, cleaned };
}

// ── Query Parser ─────────────────────────────────────────────────────────────

function parseExQL(rawQuery: string): ParsedQuery {
  const { start, end, cleaned } = parseTimeRange(rawQuery);

  const normalised = cleaned.startsWith("|") ? cleaned.slice(1).trim() : cleaned;
  const segments = normalised.split("|").map(s => s.trim()).filter(Boolean);

  if (segments.length === 0) {
    return { source: "logs", filters: [], pipes: [], timeRange: (start || end) ? { start, end } : undefined, limit: 1000 };
  }

  const baseSegment = cleaned.startsWith("|") ? "" : segments[0];
  const pipeSegments = cleaned.startsWith("|") ? segments : segments.slice(1);

  // ── Determine source table ──
  let source: ExQLSource = "logs";

  if (/^alerts?\b/i.test(baseSegment))              { source = "alerts"; }
  else if (/^offenses?\b/i.test(baseSegment))        { source = "offenses"; }
  else if (/^blade:anomal/i.test(baseSegment))       { source = "anomalies"; }
  else if (/^blade:profile/i.test(baseSegment))      { source = "profiles"; }
  else if (/^iocs?\b/i.test(baseSegment))            { source = "iocs"; }
  else if (/^assets?\b|^network\b/i.test(baseSegment)) { source = "assets"; }
  else if (/^rules?\b|^correlations?\b/i.test(baseSegment)) { source = "rules"; }
  else if (/^users?\b(?!:)/i.test(baseSegment))      { source = "users"; }
  else if (/^playbooks?\b/i.test(baseSegment))       { source = "playbooks"; }
  else if (/^agents?\b/i.test(baseSegment))          { source = "agents"; }

  const filters: Filter[] = [];

  // ── Shortcuts ──

  // mitre:TXXXX
  if (/mitre:(T\d{4})/i.test(baseSegment)) {
    const m = baseSegment.match(/mitre:(T\d{4}(?:\.\d{3})?)/i)!;
    filters.push({ field: "mitreTechnique", operator: "contains", value: m[1] });
  }

  // ip:X.X.X.X (source or destination OR)
  const ipShortcut = baseSegment.match(/\bip:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:\/\d+)?)/);
  if (ipShortcut) {
    filters.push({ field: "sourceIp", operator: "=", value: ipShortcut[1] });
    filters.push({ field: "destinationIp", operator: "=", value: ipShortcut[1] });
  }

  // net:10.0.0.0/24 — CIDR match on source or destination IP
  const netShortcut = baseSegment.match(/\bnet:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})/);
  if (netShortcut) {
    filters.push({ field: "_cidr", operator: "=", value: netShortcut[1] });
  }

  // user:name
  const userShortcut = baseSegment.match(/\buser:(\S+)/);
  if (userShortcut) {
    filters.push({ field: "user", operator: "=", value: userShortcut[1] });
  }

  // hostname:name
  const hostShortcut = baseSegment.match(/\bhostname?:(\S+)/i);
  if (hostShortcut) {
    filters.push({ field: "hostname", operator: "contains", value: hostShortcut[1] });
  }

  // port:N
  const portShortcut = baseSegment.match(/\bport:(\d+)/i);
  if (portShortcut) {
    filters.push({ field: "port", operator: "=", value: portShortcut[1] });
  }

  // hash:MD5orSHA256
  const hashShortcut = baseSegment.match(/\bhash:([a-fA-F0-9]{32,64})/i);
  if (hashShortcut) {
    filters.push({ field: "message", operator: "contains", value: hashShortcut[1] });
  }

  // cve:CVE-YYYY-N
  const cveShortcut = baseSegment.match(/\bcve:(CVE-\d{4}-\d+)/i);
  if (cveShortcut) {
    filters.push({ field: "message", operator: "contains", value: cveShortcut[1].toUpperCase() });
  }

  // proto:tcp/udp/http/dns
  const protoShortcut = baseSegment.match(/\bproto(?:col)?:(\S+)/i);
  if (protoShortcut) {
    filters.push({ field: "protocol", operator: "=", value: protoShortcut[1] });
  }

  // severity:critical/high/medium/low
  const sevShortcut = baseSegment.match(/\bsev(?:erity)?:(critical|high|medium|low|informational|info)\b/i);
  if (sevShortcut) {
    filters.push({ field: "severity", operator: "=", value: sevShortcut[1] });
  }

  // category:malware/intrusion/...
  const catShortcut = baseSegment.match(/\bcat(?:egory)?:(\S+)/i);
  if (catShortcut) {
    filters.push({ field: "category", operator: "=", value: catShortcut[1] });
  }

  // action:block/allow/deny/permit
  const actionShortcut = baseSegment.match(/\baction:(block|allow|deny|permit|drop|pass|reject)\b/i);
  if (actionShortcut) {
    filters.push({ field: "action", operator: "=", value: actionShortcut[1] });
  }

  // app:nginx/apache/sshd — matches source field
  const appShortcut = baseSegment.match(/\bapp:(\S+)/i);
  if (appShortcut) {
    filters.push({ field: "source", operator: "contains", value: appShortcut[1] });
  }

  // ── key=value filters ──
  const kvMatches = baseSegment.matchAll(/(\w+)\s*(=|!=|>=|<=|>|<)\s*"?([^"\s|]+)"?/g);
  for (const m of kvMatches) {
    const field = m[1].toLowerCase();
    const allowedKv = [
      "source", "level", "category", "sourceip", "destinationip", "user", "action",
      "protocol", "hostname", "severity", "status", "entity", "port", "type",
      "criticality", "riskLevel", "assignedTo", "ruleType",
    ];
    if (allowedKv.includes(field)) {
      filters.push({ field: normalizeField(field), operator: m[2] as any, value: m[3] });
    }
  }

  // ── Keyword search (OR / AND) ──
  const keywordPart = baseSegment
    .replace(/\b(alerts?|offenses?|blade:\w+|iocs?|assets?|network|rules?|correlations?|users?|playbooks?|agents?|mitre:T\d+)\b/gi, "")
    .replace(/\w+\s*[=!><]+\s*"?[^"\s|]+"?/g, "")
    .replace(/\bip:\S+/g, "")
    .replace(/\bnet:\S+/g, "")
    .replace(/\buser:\S+/g, "")
    .replace(/\bhostname?:\S+/ig, "")
    .replace(/\bport:\d+/g, "")
    .replace(/\bhash:[a-fA-F0-9]+/g, "")
    .replace(/\bcve:CVE-[\d-]+/gi, "")
    .replace(/\bproto(?:col)?:\S+/gi, "")
    .replace(/\bsev(?:erity)?:\S+/gi, "")
    .replace(/\bcat(?:egory)?:\S+/gi, "")
    .replace(/\baction:\S+/gi, "")
    .replace(/\bapp:\S+/gi, "")
    .replace(/\b(today|yesterday|this week|this month)\b/gi, "")
    .replace(/\blast\s+\d+\s*\w+/g, "")
    .trim();

  if (keywordPart.length > 1) {
    if (/\bOR\b/i.test(keywordPart)) {
      const terms = keywordPart.split(/\s+OR\s+/i).map(t => t.trim()).filter(Boolean);
      filters.push({ field: "message", operator: "in", value: terms.join("|") });
    } else if (/\bAND\b/i.test(keywordPart)) {
      const terms = keywordPart.split(/\s+AND\s+/i).map(t => t.trim()).filter(Boolean);
      for (const term of terms) filters.push({ field: "message", operator: "contains", value: term });
    } else {
      filters.push({ field: "message", operator: "contains", value: keywordPart });
    }
  }

  // ── Parse pipes ──
  const pipes: Pipe[] = [];
  for (const seg of pipeSegments) {
    const parts = seg.trim().split(/\s+/);
    const cmd = parts[0].toLowerCase();

    switch (cmd) {
      case "where": {
        const whereMatch = seg.match(/where\s+(\w+)\s*(=|!=|>=|<=|>|<|contains|not_contains|regex|in)\s*"?([^"]+)"?/i);
        if (whereMatch) {
          pipes.push({ type: "where", args: { field: normalizeField(whereMatch[1]), operator: whereMatch[2].toLowerCase(), value: whereMatch[3].trim() } });
        }
        break;
      }
      case "top": {
        const n = Math.min(Math.max(1, parseInt(parts[1]) || 10), 1000);
        const field = normalizeField(parts[2] || "source");
        pipes.push({ type: "top", args: { n, field } });
        break;
      }
      case "rare": {
        const n = Math.min(Math.max(1, parseInt(parts[1]) || 10), 1000);
        const field = normalizeField(parts[2] || "source");
        pipes.push({ type: "rare", args: { n, field } });
        break;
      }
      case "count": {
        const byField = parts[1] === "by" ? normalizeField(parts[2] || "source") : normalizeField(parts[1] || "source");
        pipes.push({ type: "count", args: { field: byField } });
        break;
      }
      case "sort": {
        const field = normalizeField(parts[1] || "timestamp");
        const direction = (parts[2] || "desc").toLowerCase();
        pipes.push({ type: "sort", args: { field, direction } });
        break;
      }
      case "head":   pipes.push({ type: "head",   args: { n: Math.max(1, parseInt(parts[1]) || 10) } }); break;
      case "tail":   pipes.push({ type: "tail",   args: { n: Math.max(1, parseInt(parts[1]) || 10) } }); break;
      case "limit":  pipes.push({ type: "head",   args: { n: Math.max(1, parseInt(parts[1]) || 10) } }); break;
      case "sample": pipes.push({ type: "sample", args: { n: Math.max(1, parseInt(parts[1]) || 100) } }); break;
      case "timeline": pipes.push({ type: "timeline", args: {} }); break;
      case "enrich":   pipes.push({ type: "enrich",   args: {} }); break;
      case "dedup":    pipes.push({ type: "dedup",    args: { field: normalizeField(parts[1] || "message") } }); break;
      case "table":    pipes.push({ type: "table",    args: { fields: parts.slice(1).join(",").split(",").map(f => f.trim()).filter(Boolean) } }); break;
      case "stats": {
        const byIdx = parts.indexOf("by");
        const fnPart = parts.slice(1, byIdx > 0 ? byIdx : undefined).join(" ") || "count";
        const field = byIdx > 0 ? normalizeField(parts[byIdx + 1]) : "source";
        const fnMatch = fnPart.match(/^(\w+)(?:\((\w+)\))?$/);
        const fn = fnMatch?.[1] || "count";
        const fnField = fnMatch?.[2] ? normalizeField(fnMatch[2]) : undefined;
        pipes.push({ type: "stats", args: { fn, field, fnField } });
        break;
      }
      case "eval": {
        const evalMatch = seg.match(/eval\s+(\w+)\s*=\s*(.+)/i);
        if (evalMatch) {
          pipes.push({ type: "eval", args: { name: evalMatch[1], expression: evalMatch[2].trim() } });
        }
        break;
      }
      case "search": {
        const searchTerm = parts.slice(1).join(" ").replace(/^"|"$/g, "");
        if (searchTerm) pipes.push({ type: "where", args: { field: "message", operator: "contains", value: searchTerm } });
        break;
      }
      case "rename": {
        const renameMatch = seg.match(/rename\s+(\w+)\s+as\s+(\w+)/i);
        if (renameMatch) {
          pipes.push({ type: "eval", args: { name: renameMatch[2], expression: renameMatch[1], rename: true } });
        }
        break;
      }
      case "fillnull": {
        // fillnull value=0  OR  fillnull 0
        const valMatch = seg.match(/fillnull\s+(?:value=)?(.+)/i);
        const fillValue = valMatch?.[1]?.replace(/^["']|["']$/g, "") ?? "";
        pipes.push({ type: "fillnull", args: { value: fillValue } });
        break;
      }
      case "fields": {
        // fields f1,f2  OR  fields - f1 f2  (exclude)
        const exclude = parts[1] === "-";
        const fieldList = exclude
          ? parts.slice(2).join(",").split(",").map(f => f.trim()).filter(Boolean)
          : parts.slice(1).join(",").split(",").map(f => f.trim()).filter(Boolean);
        pipes.push({ type: "fields", args: { fields: fieldList, exclude } });
        break;
      }
      case "extract": {
        // extract "regex" from field as newField
        const extractMatch = seg.match(/extract\s+"([^"]+)"\s+from\s+(\w+)(?:\s+as\s+(\w+))?/i);
        if (extractMatch) {
          pipes.push({ type: "extract", args: {
            pattern: extractMatch[1],
            field: normalizeField(extractMatch[2]),
            as: extractMatch[3] || "extracted",
          }});
        }
        break;
      }
      case "timechart": {
        // timechart span=1h count  OR  timechart span=15m count by source
        const spanMatch = seg.match(/span=(\d+)(h|m|d)/i);
        const byIdx = parts.indexOf("by");
        const fn = parts.find(p => ["count", "avg", "sum", "min", "max"].includes(p.toLowerCase())) || "count";
        const byField = byIdx > 0 ? normalizeField(parts[byIdx + 1]) : undefined;
        const spanMinutes = spanMatch
          ? (spanMatch[2].toLowerCase() === "h" ? parseInt(spanMatch[1]) * 60
           : spanMatch[2].toLowerCase() === "d" ? parseInt(spanMatch[1]) * 1440
           : parseInt(spanMatch[1]))
          : 60;
        pipes.push({ type: "timechart", args: { spanMinutes, fn, byField } });
        break;
      }
      case "format": {
        const fmt = (parts[1] || "table").toLowerCase() as "table" | "json" | "csv";
        pipes.push({ type: "format", args: { fmt } });
        break;
      }
    }
  }

  return {
    source,
    filters,
    pipes,
    timeRange: (start || end) ? { start, end } : undefined,
    limit: 1000,
  };
}

// ── Field normalization ───────────────────────────────────────────────────────

function normalizeField(field: string): string {
  const map: Record<string, string> = {
    sourceip: "sourceIp", src: "sourceIp", src_ip: "sourceIp", srcip: "sourceIp",
    destinationip: "destinationIp", dst: "destinationIp", dst_ip: "destinationIp",
    dest: "destinationIp", dstip: "destinationIp", destip: "destinationIp",
    severity: "severity", level: "level", sev: "severity",
    source: "source", src_host: "source",
    category: "category", cat: "category",
    user: "user", username: "user", account: "user", uname: "user",
    action: "action", act: "action",
    hostname: "hostname", host: "hostname", fqdn: "hostname",
    message: "message", msg: "message", log: "message", description: "message",
    timestamp: "timestamp", time: "timestamp", ts: "timestamp", datetime: "timestamp",
    status: "status", state: "status",
    entity: "username",
    protocol: "protocol", proto: "protocol",
    port: "port", dstport: "port", dst_port: "port",
    riskscore: "riskScore", risk: "riskScore", score: "threatScore",
    threatscore: "threatScore",
    isactive: "isActive",
    confidence: "confidence",
    type: "type",
    criticality: "criticality",
    department: "department",
    owner: "owner",
    assignedto: "assignedTo",
    name: "name",
    ip: "sourceIp",
    ipaddress: "ipAddress",
    ostype: "operatingSystem",
    os: "operatingSystem",
  };
  return map[field.toLowerCase()] || field;
}

// ── Allowed fields whitelist ──────────────────────────────────────────────────

const ALLOWED_EXQL_FIELDS = new Set([
  // log fields
  "id", "timestamp", "source", "level", "message", "sourceIp", "destinationIp",
  "port", "protocol", "action", "user", "category", "threatScore", "tenantId",
  "storageTier", "aiPriorityScore", "isSecurityRelevant", "createdAt",
  "username", "severity", "hostname", "status",
  // offense / alert fields
  "title", "riskScore", "assignedTo", "description",
  // IOC / alert fields
  "type", "threatLevel", "value", "confidence", "isActive",
  // asset fields
  "name", "assetType", "ipAddress", "macAddress", "operatingSystem", "criticality",
  "department", "owner", "lastSeen", "discoveredAt",
  // rule fields
  "ruleType", "outputSeverity", "isEnabled", "triggerCount", "lastTriggered",
  // user fields
  "email", "firstName", "lastName", "role", "mfaEnabled", "lastLoginAt", "loginAttempts",
  // playbook fields
  "category", "triggerType", "priority", "executionCount", "successCount", "failureCount",
  // agent fields
  "agentVersion",
]);

const FIELD_TO_DB_COL: Record<string, string> = {
  sourceIp:           "source_ip",
  destinationIp:      "destination_ip",
  threatScore:        "threat_score",
  aiPriorityScore:    "ai_priority_score",
  isSecurityRelevant: "is_security_relevant",
  storageTier:        "storage_tier",
  tenantId:           "tenant_id",
  createdAt:          "created_at",
  riskScore:          "risk_score",
  assignedTo:         "assigned_to",
  threatLevel:        "threat_level",
  isActive:           "is_active",
  isEnabled:          "is_enabled",
  ruleType:           "rule_type",
  outputSeverity:     "output_severity",
  triggerCount:       "trigger_count",
  lastTriggered:      "last_triggered",
  assetType:          "asset_type",
  ipAddress:          "ip_address",
  macAddress:         "mac_address",
  operatingSystem:    "operating_system",
  lastSeen:           "last_seen",
  discoveredAt:       "discovered_at",
  firstName:          "first_name",
  lastName:           "last_name",
  mfaEnabled:         "mfa_enabled",
  lastLoginAt:        "last_login_at",
  loginAttempts:      "login_attempts",
  triggerType:        "trigger_type",
  executionCount:     "execution_count",
  successCount:       "success_count",
  failureCount:       "failure_count",
  lastExecutedAt:     "last_executed_at",
  agentVersion:       "agent_version",
};

function safeField(field: string, fallback = "timestamp"): string {
  if (!ALLOWED_EXQL_FIELDS.has(field)) {
    log.warn(`ExQL: unknown field '${field}', falling back to '${fallback}'`);
  }
  return ALLOWED_EXQL_FIELDS.has(field) ? field : fallback;
}

function dbColName(field: string): string {
  return FIELD_TO_DB_COL[field] ?? field;
}

// ── Query Executor ───────────────────────────────────────────────────────────

export async function executeExQL(query: string, tenantId: string): Promise<ExQLResult> {
  const t0 = Date.now();

  if (!query || query.trim().length === 0 || query.length > 4000) {
    return { success: false, query, rows: [], totalCount: 0, executionMs: 0, columns: [], error: "Query too long or empty" };
  }

  try {
    const parsed = parseExQL(query);
    let rows: any[] = [];
    let totalCount = 0;

    switch (parsed.source) {

      // ── LOGS ──────────────────────────────────────────────────────────────
      case "logs": {
        const conditions: any[] = [eq(securityLogs.tenantId, tenantId)];
        if (parsed.timeRange?.start) conditions.push(gte(securityLogs.timestamp, parsed.timeRange.start));
        if (parsed.timeRange?.end)   conditions.push(lte(securityLogs.timestamp, parsed.timeRange.end));

        // ip: shortcut uses OR between sourceIp and destinationIp
        const ipFilters = parsed.filters.filter(f => f.field === "sourceIp" || f.field === "destinationIp");
        const cidrFilter = parsed.filters.find(f => f.field === "_cidr");

        if (ipFilters.length >= 2 && ipFilters[0].value === ipFilters[1].value) {
          conditions.push(or(
            eq(securityLogs.sourceIp, ipFilters[0].value),
            sql`${securityLogs.destinationIp} = ${ipFilters[0].value}`
          ));
        } else {
          for (const f of parsed.filters.filter(f => f.field !== "_cidr")) {
            conditions.push(buildCondition(securityLogs, f));
          }
        }

        // CIDR filter using PostgreSQL inet operators
        if (cidrFilter) {
          try {
            conditions.push(sql`(${securityLogs.sourceIp}::inet << ${cidrFilter.value}::inet OR ${securityLogs.destinationIp}::inet << ${cidrFilter.value}::inet)`);
          } catch { /* invalid CIDR — skip */ }
        }

        // Pipe where conditions
        for (const pipe of parsed.pipes) {
          if (pipe.type === "where") conditions.push(buildCondition(securityLogs, pipe.args as Filter));
        }

        const where = conditions.length > 1 ? and(...conditions) : conditions[0];

        // Aggregation pipes
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, securityLogs, where, aggPipe, t0);

        // Timechart pipe
        const tcPipe = parsed.pipes.find(p => p.type === "timechart");
        if (tcPipe) return await executeTimechart(query, securityLogs, where, tcPipe, t0);

        // Count
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(securityLogs).where(where);
        totalCount = cnt?.count || 0;

        // Sort
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const sortField = sortPipe?.args.field ? safeField(sortPipe.args.field) : "timestamp";
        const orderCol = sortPipe?.type === "timeline" ? desc(securityLogs.timestamp) :
          sortPipe ? (sortPipe.args.direction === "asc" ? asc(sql.raw(`"${sortField}"`)) : desc(sql.raw(`"${sortField}"`))) :
          desc(securityLogs.timestamp);

        // Limit
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const limit = Math.min(headPipe?.args.n || parsed.limit, 500);

        rows = await db.select().from(securityLogs).where(where).orderBy(orderCol).limit(limit);
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── ALERTS ───────────────────────────────────────────────────────────
      case "alerts": {
        const conditions: any[] = [eq(alerts.tenantId, tenantId)];
        if (parsed.timeRange?.start) conditions.push(gte(alerts.createdAt, parsed.timeRange.start));
        if (parsed.timeRange?.end)   conditions.push(lte(alerts.createdAt, parsed.timeRange.end));
        for (const f of parsed.filters) conditions.push(buildAlertCondition(f));
        for (const p of parsed.pipes) { if (p.type === "where") conditions.push(buildAlertCondition(p.args as Filter)); }
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, alerts, where, aggPipe, t0);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(alerts).where(where);
        totalCount = cnt?.count || 0;
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(alerts.createdAt) : desc(alerts.createdAt);
        rows = await db.select().from(alerts).where(where).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── OFFENSES ─────────────────────────────────────────────────────────
      case "offenses": {
        const conditions: any[] = [eq(offenses.tenantId, tenantId)];
        if (parsed.timeRange?.start) conditions.push(gte(offenses.createdAt, parsed.timeRange.start));
        if (parsed.timeRange?.end)   conditions.push(lte(offenses.createdAt, parsed.timeRange.end));

        const allFilters = [
          ...parsed.filters,
          ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter),
        ];
        for (const f of allFilters) {
          if (f.field === "severity")   conditions.push(eq(offenses.severity, f.value as any));
          else if (f.field === "status") conditions.push(eq(offenses.status, f.value as any));
          else if (f.field === "source") conditions.push(ilike(offenses.source, `%${escapeLike(f.value)}%`));
          else if (f.field === "category") conditions.push(ilike(offenses.category, `%${escapeLike(f.value)}%`));
          else if (f.field === "title")  conditions.push(ilike(offenses.title, `%${escapeLike(f.value)}%`));
          else if (f.field === "assignedTo") conditions.push(ilike(offenses.assignedTo, `%${escapeLike(f.value)}%`));
          else if (f.field === "message") conditions.push(or(
            ilike(offenses.title, `%${escapeLike(f.value)}%`),
            ilike(offenses.description, `%${escapeLike(f.value)}%`),
          ));
          else if (f.field === "riskScore") {
            const val = parseFloat(f.value);
            if (!isNaN(val)) {
              if (f.operator === ">")  conditions.push(sql`${offenses.riskScore} > ${val}`);
              else if (f.operator === "<")  conditions.push(sql`${offenses.riskScore} < ${val}`);
              else if (f.operator === ">=") conditions.push(sql`${offenses.riskScore} >= ${val}`);
              else if (f.operator === "<=") conditions.push(sql`${offenses.riskScore} <= ${val}`);
              else conditions.push(eq(offenses.riskScore, val));
            }
          }
        }

        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, offenses, where, aggPipe, t0);

        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(offenses).where(where);
        totalCount = cnt?.count || 0;

        const OFFENSE_SORT: Record<string, any> = {
          severity: offenses.severity, status: offenses.status, source: offenses.source,
          category: offenses.category, title: offenses.title,
          riskScore: offenses.riskScore, createdAt: offenses.createdAt,
        };
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const sortColRef = (sortPipe?.args.field && OFFENSE_SORT[sortPipe.args.field]) || offenses.createdAt;
        const orderCol = sortPipe?.type === "timeline" ? desc(offenses.createdAt) :
          sortPipe?.args.direction === "asc" ? asc(sortColRef) : desc(sortColRef);
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        rows = await db.select().from(offenses).where(where).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── UEBA ANOMALIES ────────────────────────────────────────────────────
      case "anomalies": {
        const conditions: any[] = [eq(uebaAnomalies.tenantId, tenantId)];
        if (parsed.timeRange?.start) conditions.push(gte(uebaAnomalies.detectedAt, parsed.timeRange.start));
        if (parsed.timeRange?.end)   conditions.push(lte(uebaAnomalies.detectedAt, parsed.timeRange.end));
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          if (f.field === "severity") conditions.push(eq(uebaAnomalies.severity, f.value));
          else if (f.field === "sourceIp") conditions.push(eq(uebaAnomalies.sourceIp, f.value));
          else if (f.field === "status")   conditions.push(eq(uebaAnomalies.status, f.value as any));
          else if (f.field === "username" || f.field === "entity" || f.field === "user") {
            conditions.push(sql`EXISTS (SELECT 1 FROM ueba_user_profiles p WHERE p.id = ${uebaAnomalies.userProfileId} AND p.username ILIKE ${"%" + escapeLike(f.value) + "%"})`);
          }
          else if (f.field === "message") conditions.push(ilike(uebaAnomalies.description, `%${escapeLike(f.value)}%`));
          else if (f.field === "type")    conditions.push(ilike(uebaAnomalies.anomalyType, `%${escapeLike(f.value)}%`));
        }
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, uebaAnomalies, where, aggPipe, t0);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(uebaAnomalies).where(where);
        totalCount = cnt?.count || 0;
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        rows = await db.select().from(uebaAnomalies).where(where).orderBy(desc(uebaAnomalies.detectedAt)).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── UEBA PROFILES ─────────────────────────────────────────────────────
      case "profiles": {
        const conditions: any[] = [eq(uebaUserProfiles.tenantId, tenantId)];
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          if (f.field === "username" || f.field === "user" || f.field === "entity" || f.field === "message") {
            conditions.push(ilike(uebaUserProfiles.username, `%${escapeLike(f.value)}%`));
          }
          else if (f.field === "severity" || f.field === "riskLevel") conditions.push(eq(uebaUserProfiles.riskLevel, f.value));
          else if (f.field === "department") conditions.push(ilike(uebaUserProfiles.department, `%${escapeLike(f.value)}%`));
          else if (f.field === "riskScore") {
            const val = parseFloat(f.value);
            if (!isNaN(val)) {
              if (f.operator === ">")  conditions.push(sql`${uebaUserProfiles.riskScore} > ${val}`);
              else if (f.operator === ">=") conditions.push(sql`${uebaUserProfiles.riskScore} >= ${val}`);
              else if (f.operator === "<")  conditions.push(sql`${uebaUserProfiles.riskScore} < ${val}`);
              else if (f.operator === "<=") conditions.push(sql`${uebaUserProfiles.riskScore} <= ${val}`);
              else conditions.push(eq(uebaUserProfiles.riskScore, val));
            }
          }
        }
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(uebaUserProfiles.riskScore) : desc(uebaUserProfiles.riskScore);
        rows = await db.select().from(uebaUserProfiles).where(and(...conditions)).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        totalCount = rows.length;
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── IOCs ──────────────────────────────────────────────────────────────
      case "iocs": {
        const conditions: any[] = [eq(iocEntries.tenantId, tenantId)];
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          if (f.field === "message" || f.field === "value") conditions.push(ilike(iocEntries.value, `%${escapeLike(f.value)}%`));
          else if (f.field === "type")   conditions.push(eq(iocEntries.type, f.value as any));
          else if (f.field === "severity" || f.field === "threatLevel") conditions.push(eq(iocEntries.threatLevel, f.value as any));
          else if (f.field === "source") conditions.push(ilike(iocEntries.source, `%${escapeLike(f.value)}%`));
          else if (f.field === "isActive") conditions.push(eq(iocEntries.isActive, f.value === "true" || f.value === "1"));
          else if (f.field === "confidence") {
            const val = parseInt(f.value);
            if (!isNaN(val)) {
              if (f.operator === ">")  conditions.push(sql`${iocEntries.confidence} > ${val}`);
              else if (f.operator === ">=") conditions.push(sql`${iocEntries.confidence} >= ${val}`);
              else if (f.operator === "<")  conditions.push(sql`${iocEntries.confidence} < ${val}`);
              else if (f.operator === "<=") conditions.push(sql`${iocEntries.confidence} <= ${val}`);
              else conditions.push(eq(iocEntries.confidence, val));
            }
          }
        }
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare");
        if (aggPipe) return await executeAggregation(query, tenantId, iocEntries, where, aggPipe, t0);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(iocEntries).where(where);
        totalCount = cnt?.count || 0;
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(iocEntries.createdAt) : desc(iocEntries.createdAt);
        rows = await db.select().from(iocEntries).where(where).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── ASSETS ────────────────────────────────────────────────────────────
      case "assets": {
        const conditions: any[] = [eq(networkAssets.tenantId, tenantId)];
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          if (f.field === "message" || f.field === "name")   conditions.push(ilike(networkAssets.name, `%${escapeLike(f.value)}%`));
          else if (f.field === "hostname")   conditions.push(ilike(networkAssets.hostname, `%${escapeLike(f.value)}%`));
          else if (f.field === "sourceIp" || f.field === "ipAddress") conditions.push(eq(networkAssets.ipAddress, f.value));
          else if (f.field === "status")     conditions.push(eq(networkAssets.status, f.value));
          else if (f.field === "type" || f.field === "assetType") conditions.push(eq(networkAssets.assetType, f.value));
          else if (f.field === "criticality") conditions.push(eq(networkAssets.criticality, f.value));
          else if (f.field === "department")  conditions.push(ilike(networkAssets.department, `%${escapeLike(f.value)}%`));
          else if (f.field === "owner")       conditions.push(ilike(networkAssets.owner, `%${escapeLike(f.value)}%`));
          else if (f.field === "operatingSystem" || f.field === "os") conditions.push(ilike(networkAssets.operatingSystem, `%${escapeLike(f.value)}%`));
        }
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, networkAssets, where, aggPipe, t0);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(networkAssets).where(where);
        totalCount = cnt?.count || 0;
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const ASSET_SORT: Record<string, any> = {
          name: networkAssets.name, status: networkAssets.status,
          criticality: networkAssets.criticality, lastSeen: networkAssets.lastSeen,
        };
        const sortColRef = (sortPipe?.args.field && ASSET_SORT[sortPipe.args.field]) || networkAssets.lastSeen;
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(sortColRef) : desc(sortColRef);
        rows = await db.select({
          id: networkAssets.id, name: networkAssets.name, assetType: networkAssets.assetType,
          ipAddress: networkAssets.ipAddress, hostname: networkAssets.hostname,
          operatingSystem: networkAssets.operatingSystem, criticality: networkAssets.criticality,
          status: networkAssets.status, department: networkAssets.department,
          owner: networkAssets.owner, lastSeen: networkAssets.lastSeen,
          discoveredAt: networkAssets.discoveredAt,
        }).from(networkAssets).where(where).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── CORRELATION RULES ─────────────────────────────────────────────────
      case "rules": {
        const conditions: any[] = [eq(correlationRules.tenantId, tenantId)];
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          if (f.field === "message" || f.field === "name" || f.field === "title") conditions.push(ilike(correlationRules.name, `%${escapeLike(f.value)}%`));
          else if (f.field === "severity" || f.field === "outputSeverity") conditions.push(eq(correlationRules.outputSeverity, f.value as any));
          else if (f.field === "status" || f.field === "isEnabled") {
            conditions.push(eq(correlationRules.isEnabled, f.value === "true" || f.value === "enabled" || f.value === "1"));
          }
          else if (f.field === "type" || f.field === "ruleType") conditions.push(eq(correlationRules.ruleType, f.value as any));
          else if (f.field === "category") conditions.push(ilike(correlationRules.outputCategory, `%${escapeLike(f.value)}%`));
          else if (f.field === "triggerCount") {
            const val = parseInt(f.value);
            if (!isNaN(val)) {
              if (f.operator === ">")  conditions.push(sql`${correlationRules.triggerCount} > ${val}`);
              else if (f.operator === ">=") conditions.push(sql`${correlationRules.triggerCount} >= ${val}`);
              else conditions.push(eq(correlationRules.triggerCount, val));
            }
          }
        }
        const where = and(...conditions);
        const aggPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "rare" || p.type === "stats");
        if (aggPipe) return await executeAggregation(query, tenantId, correlationRules, where, aggPipe, t0);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(correlationRules).where(where);
        totalCount = cnt?.count || 0;
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const RULE_SORT: Record<string, any> = {
          triggerCount: correlationRules.triggerCount, name: correlationRules.name,
          outputSeverity: correlationRules.outputSeverity, lastTriggered: correlationRules.lastTriggered,
          createdAt: correlationRules.createdAt,
        };
        const sortColRef = (sortPipe?.args.field && RULE_SORT[sortPipe.args.field]) || correlationRules.triggerCount;
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(sortColRef) : desc(sortColRef);
        rows = await db.select({
          id: correlationRules.id, name: correlationRules.name, ruleType: correlationRules.ruleType,
          outputSeverity: correlationRules.outputSeverity, isEnabled: correlationRules.isEnabled,
          triggerCount: correlationRules.triggerCount, lastTriggered: correlationRules.lastTriggered,
          falsePositiveCount: correlationRules.falsePositiveCount, createdAt: correlationRules.createdAt,
        }).from(correlationRules).where(where).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── USERS (never expose credentials) ─────────────────────────────────
      case "users": {
        const conditions: any[] = [eq(users.tenantId, tenantId)];
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          if (f.field === "user" || f.field === "username" || f.field === "message") {
            conditions.push(or(
              ilike(users.email, `%${escapeLike(f.value)}%`),
              ilike(users.firstName, `%${escapeLike(f.value)}%`),
              ilike(users.lastName, `%${escapeLike(f.value)}%`),
            ));
          }
          else if (f.field === "role" || f.field === "level") conditions.push(eq(users.role, f.value));
          else if (f.field === "status") {
            if (f.value === "locked") conditions.push(sql`${users.lockedUntil} > now()`);
            else if (f.value === "active") conditions.push(sql`(${users.lockedUntil} IS NULL OR ${users.lockedUntil} <= now())`);
          }
          else if (f.field === "mfaEnabled") conditions.push(eq(users.mfaEnabled, f.value === "true" || f.value === "1"));
        }
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(users).where(and(...conditions));
        totalCount = cnt?.count || 0;
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(users.lastLoginAt) : desc(users.lastLoginAt);
        // SECURITY: never return passwordHash, mfaSecret, backupCodes
        rows = await db.select({
          id: users.id, email: users.email, firstName: users.firstName, lastName: users.lastName,
          role: users.role, mfaEnabled: users.mfaEnabled, lastLoginAt: users.lastLoginAt,
          loginAttempts: users.loginAttempts, createdAt: users.createdAt,
        }).from(users).where(and(...conditions)).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── SOAR PLAYBOOKS ────────────────────────────────────────────────────
      case "playbooks": {
        const conditions: any[] = [eq(soarPlaybooks.tenantId, tenantId)];
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          if (f.field === "message" || f.field === "name" || f.field === "title") conditions.push(ilike(soarPlaybooks.name, `%${escapeLike(f.value)}%`));
          else if (f.field === "category") conditions.push(ilike(soarPlaybooks.category, `%${escapeLike(f.value)}%`));
          else if (f.field === "status" || f.field === "isEnabled") {
            conditions.push(eq(soarPlaybooks.isEnabled, f.value === "true" || f.value === "enabled" || f.value === "1"));
          }
          else if (f.field === "type" || f.field === "triggerType") conditions.push(eq(soarPlaybooks.triggerType, f.value as any));
          else if (f.field === "priority") {
            const val = parseInt(f.value);
            if (!isNaN(val)) {
              if (f.operator === ">=") conditions.push(sql`${soarPlaybooks.priority} >= ${val}`);
              else if (f.operator === "<=") conditions.push(sql`${soarPlaybooks.priority} <= ${val}`);
              else conditions.push(eq(soarPlaybooks.priority, val));
            }
          }
        }
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(soarPlaybooks).where(and(...conditions));
        totalCount = cnt?.count || 0;
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const PB_SORT: Record<string, any> = {
          name: soarPlaybooks.name, priority: soarPlaybooks.priority,
          executionCount: soarPlaybooks.executionCount, updatedAt: soarPlaybooks.updatedAt,
        };
        const sortColRef = (sortPipe?.args.field && PB_SORT[sortPipe.args.field]) || soarPlaybooks.updatedAt;
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(sortColRef) : desc(sortColRef);
        rows = await db.select({
          id: soarPlaybooks.id, name: soarPlaybooks.name, category: soarPlaybooks.category,
          triggerType: soarPlaybooks.triggerType, isEnabled: soarPlaybooks.isEnabled,
          priority: soarPlaybooks.priority, executionCount: soarPlaybooks.executionCount,
          successCount: soarPlaybooks.successCount, failureCount: soarPlaybooks.failureCount,
          lastExecutedAt: soarPlaybooks.lastExecutedAt, updatedAt: soarPlaybooks.updatedAt,
        }).from(soarPlaybooks).where(and(...conditions)).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }

      // ── AGENTS ────────────────────────────────────────────────────────────
      case "agents": {
        const conditions: any[] = [eq(agents.tenantId, tenantId)];
        for (const f of [...parsed.filters, ...parsed.pipes.filter(p => p.type === "where").map(p => p.args as Filter)]) {
          if (f.field === "message" || f.field === "name") conditions.push(ilike(agents.name, `%${escapeLike(f.value)}%`));
          else if (f.field === "hostname")   conditions.push(ilike(agents.hostname, `%${escapeLike(f.value)}%`));
          else if (f.field === "sourceIp" || f.field === "ipAddress") conditions.push(eq(agents.ipAddress, f.value));
          else if (f.field === "status")     conditions.push(eq(agents.status, f.value));
          else if (f.field === "type")       conditions.push(eq(agents.type, f.value));
        }
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(agents).where(and(...conditions));
        totalCount = cnt?.count || 0;
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const orderCol = sortPipe?.args?.direction === "asc" ? asc(agents.lastSeen) : desc(agents.lastSeen);
        // SECURITY: never expose apiKey or apiKeyHash
        rows = await db.select({
          id: agents.id, name: agents.name, type: agents.type, description: agents.description,
          hostname: agents.hostname, ipAddress: agents.ipAddress, operatingSystem: agents.operatingSystem,
          agentVersion: agents.agentVersion, status: agents.status,
          lastSeen: agents.lastSeen, lastIpAddress: agents.lastIpAddress, createdAt: agents.createdAt,
        }).from(agents).where(and(...conditions)).orderBy(orderCol).limit(Math.min(headPipe?.args.n || 200, 500));
        rows = applyPostProcessing(rows, parsed.pipes);
        break;
      }
    }

    const formatPipe = parsed.pipes.find(p => p.type === "format");
    const columns = rows.length > 0 ? Object.keys(rows[0]) : [];
    const executionMs = Date.now() - t0;

    log.info("ExQL executed", {
      query: query.substring(0, 200), source: parsed.source,
      rows: rows.length, total: totalCount, ms: executionMs,
    });

    return {
      success: true, query, rows, totalCount, executionMs, columns,
      format: (formatPipe?.args.fmt ?? "table") as any,
    };

  } catch (err: any) {
    log.error("ExQL error", { query: query.substring(0, 200), error: err instanceof Error ? err.message : String(err) });
    return {
      success: false, query, rows: [], totalCount: 0,
      executionMs: Date.now() - t0, columns: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// ── Post-processing pipes ─────────────────────────────────────────────────────

function applyPostProcessing(rows: any[], pipes: Pipe[]): any[] {
  let result = rows;

  // dedup
  const dedupPipe = pipes.find(p => p.type === "dedup");
  if (dedupPipe) {
    const seen = new Set<string>();
    result = result.filter(r => {
      const key = String(r[dedupPipe.args.field] ?? "");
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  // sample — random subset
  const samplePipe = pipes.find(p => p.type === "sample");
  if (samplePipe) {
    result = [...result].sort(() => Math.random() - 0.5).slice(0, samplePipe.args.n);
  }

  // eval / rename
  for (const pipe of pipes) {
    if (pipe.type === "eval") {
      if (pipe.args.rename) {
        result = result.map(r => {
          const out = { ...r, [pipe.args.name]: r[pipe.args.expression] };
          delete out[pipe.args.expression];
          return out;
        });
      } else {
        result = result.map(r => ({
          ...r,
          [pipe.args.name]: r[pipe.args.expression] ?? pipe.args.expression,
        }));
      }
    }
  }

  // fillnull
  const fillnullPipe = pipes.find(p => p.type === "fillnull");
  if (fillnullPipe) {
    result = result.map(r => {
      const out = { ...r };
      for (const key of Object.keys(out)) {
        if (out[key] === null || out[key] === undefined) out[key] = fillnullPipe.args.value;
      }
      return out;
    });
  }

  // extract — regex capture group → new field
  for (const pipe of pipes) {
    if (pipe.type === "extract") {
      try {
        const regex = new RegExp(pipe.args.pattern);
        result = result.map(r => {
          const fieldVal = String(r[pipe.args.field] ?? "");
          const match = fieldVal.match(regex);
          return { ...r, [pipe.args.as]: match?.[1] ?? null };
        });
      } catch { /* invalid regex — skip */ }
    }
  }

  // fields (include or exclude)
  for (const pipe of pipes) {
    if (pipe.type === "fields") {
      if (pipe.args.exclude) {
        result = result.map(r => {
          const out = { ...r };
          for (const f of pipe.args.fields) delete out[f];
          return out;
        });
      } else {
        result = result.map(r => {
          const out: any = {};
          for (const f of pipe.args.fields) out[f] = r[f];
          return out;
        });
      }
    }
  }

  // table (field selection)
  const tablePipe = pipes.find(p => p.type === "table");
  if (tablePipe && tablePipe.args.fields?.length > 0) {
    result = result.map(r => {
      const out: any = {};
      for (const f of tablePipe.args.fields) out[f] = r[f];
      return out;
    });
  }

  // timechart (bucket rows by time)
  const tcPipe = pipes.find(p => p.type === "timechart");
  if (tcPipe) {
    const spanMs = tcPipe.args.spanMinutes * 60000;
    result = result.map(r => {
      const ts = r.timestamp || r.createdAt || r.detectedAt || r.lastSeen;
      const bucket = ts ? new Date(Math.floor(new Date(ts).getTime() / spanMs) * spanMs).toISOString() : null;
      return { ...r, _timeBucket: bucket };
    });
  }

  return result;
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function buildCondition(table: any, filter: Filter): any {
  const validField = safeField(filter.field);
  const col = table[validField] || sql.raw(`"${validField}"`);
  switch (filter.operator) {
    case "=":          return eq(col, filter.value);
    case "!=":         return ne(col, filter.value);
    case ">":          return sql`${col} > ${filter.value}`;
    case "<":          return sql`${col} < ${filter.value}`;
    case ">=":         return sql`${col} >= ${filter.value}`;
    case "<=":         return sql`${col} <= ${filter.value}`;
    case "contains":   return ilike(col, `%${escapeLike(filter.value)}%`);
    case "not_contains": return not(ilike(col, `%${escapeLike(filter.value)}%`));
    case "regex": {
      try { new RegExp(filter.value); } catch { return sql`1=0`; }
      return sql`${col} ~* ${filter.value}`;
    }
    case "in": {
      const sep = filter.value.includes("|") ? "|" : ",";
      const terms = filter.value.split(sep).map(t => t.trim()).filter(Boolean);
      if (terms.length === 0) return sql`1=1`;
      return or(...terms.map(term => ilike(col, `%${escapeLike(term)}%`)));
    }
    default: return eq(col, filter.value);
  }
}

function buildAlertCondition(filter: Filter): any {
  if (filter.field === "severity")   return eq(alerts.severity, filter.value as any);
  if (filter.field === "status")     return eq(alerts.status, filter.value as any);
  if (filter.field === "category")   return eq(alerts.category, filter.value as any);
  if (filter.field === "message")    return ilike(alerts.description, `%${escapeLike(filter.value)}%`);
  if (filter.field === "title")      return ilike(alerts.title, `%${escapeLike(filter.value)}%`);
  if (filter.field === "assignedTo") return ilike(alerts.assignedTo, `%${escapeLike(filter.value)}%`);
  return sql`1=1`;
}

async function executeAggregation(
  query: string, tenantId: string, table: any, where: any, pipe: Pipe, t0: number,
): Promise<ExQLResult> {
  const groupField = safeField(pipe.args.field || "source", "source");
  const groupDbCol = dbColName(groupField);
  const aggFn: string = (pipe.args.fn || "count").toLowerCase();
  const aggField = pipe.args.fnField ? safeField(pipe.args.fnField, groupField) : groupField;
  const aggDbCol = dbColName(aggField);
  const limit = Math.min(Math.max(1, pipe.args.n || 50), 1000);
  const isRare = pipe.type === "rare";

  let aggExpr: any;
  let aggLabel: string;
  switch (aggFn) {
    case "avg":      aggExpr = sql<number>`avg("${sql.raw(aggDbCol)}")::numeric(10,2)`; aggLabel = `avg_${aggField}`; break;
    case "sum":      aggExpr = sql<number>`sum("${sql.raw(aggDbCol)}")::bigint`;         aggLabel = `sum_${aggField}`; break;
    case "min":      aggExpr = sql<number>`min("${sql.raw(aggDbCol)}")`;                 aggLabel = `min_${aggField}`; break;
    case "max":      aggExpr = sql<number>`max("${sql.raw(aggDbCol)}")`;                 aggLabel = `max_${aggField}`; break;
    case "distinct": aggExpr = sql<number>`count(distinct "${sql.raw(aggDbCol)}")::int`; aggLabel = `distinct_${aggField}`; break;
    case "dc":       aggExpr = sql<number>`count(distinct "${sql.raw(aggDbCol)}")::int`; aggLabel = `dc_${aggField}`; break;
    default:         aggExpr = sql<number>`count(*)::int`;                               aggLabel = "count"; break;
  }

  const orderExpr = isRare ? asc(aggExpr) : desc(aggExpr);
  const results = await db
    .select({ key: sql.raw(`"${groupDbCol}"`), value: aggExpr })
    .from(table).where(where)
    .groupBy(sql.raw(`"${groupDbCol}"`))
    .orderBy(orderExpr)
    .limit(limit);

  const values: Record<string, number> = {};
  for (const r of results) {
    values[String((r as any).key ?? "null")] = Number((r as any).value);
  }

  return {
    success: true, query,
    rows: results.map((r: any) => ({ [groupField]: r.key, [aggLabel]: r.value })),
    totalCount: results.length,
    executionMs: Date.now() - t0,
    columns: [groupField, aggLabel],
    aggregation: { groupBy: groupField, values },
  };
}

async function executeTimechart(
  query: string, table: any, where: any, pipe: Pipe, t0: number,
): Promise<ExQLResult> {
  const spanMinutes = Math.max(1, pipe.args.spanMinutes || 60);
  const spanSeconds = spanMinutes * 60;
  const byField = pipe.args.byField ? safeField(pipe.args.byField) : undefined;
  const byDbCol = byField ? dbColName(byField) : undefined;

  let results: any[];
  if (byField && byDbCol) {
    results = await db
      .select({
        bucket: sql<string>`to_timestamp(floor(extract(epoch from timestamp) / ${spanSeconds}) * ${spanSeconds})`,
        groupValue: sql.raw(`"${byDbCol}"`),
        count: sql<number>`count(*)::int`,
      })
      .from(table).where(where)
      .groupBy(sql`1`, sql.raw(`"${byDbCol}"`))
      .orderBy(sql`1`).limit(500);
  } else {
    results = await db
      .select({
        bucket: sql<string>`to_timestamp(floor(extract(epoch from timestamp) / ${spanSeconds}) * ${spanSeconds})`,
        count: sql<number>`count(*)::int`,
      })
      .from(table).where(where)
      .groupBy(sql`1`)
      .orderBy(sql`1`).limit(500);
  }

  const rows = results.map((r: any) => ({
    _bucket: r.bucket ? new Date(r.bucket).toISOString() : null,
    ...(byField ? { [byField]: r.groupValue } : {}),
    count: r.count,
  }));

  return {
    success: true, query, rows,
    totalCount: rows.length,
    executionMs: Date.now() - t0,
    columns: ["_bucket", ...(byField ? [byField] : []), "count"],
    timechart: { buckets: rows },
  };
}

// ── Syntax Help ──────────────────────────────────────────────────────────────

export const EXQL_SYNTAX_HELP = {
  version: "2.0",
  examples: [
    // Threat Hunting
    { category: "Threat Hunting", query: "source=firewall action=block last 1h | count by sourceIp | head 20", description: "Top 20 IPs blocked by firewall in last hour" },
    { category: "Threat Hunting", query: "cve:CVE-2024 last 7d | count by sourceIp | head 10", description: "IPs attempting known CVE exploits this week" },
    { category: "Threat Hunting", query: "ssh OR sftp last 24h | where level = error | count by sourceIp | head 10", description: "Top SSH/SFTP brute-force sources" },
    { category: "Threat Hunting", query: "port:22 last 24h | where level = error | count by sourceIp | head 10", description: "SSH brute-force by source IP" },
    { category: "Threat Hunting", query: "port:3389 last 12h | dedup sourceIp | table sourceIp,user,timestamp,level", description: "Unique RDP connection sources" },
    { category: "Threat Hunting", query: "proto:dns | where message contains txt last 24h | count by sourceIp", description: "Potential DNS TXT exfiltration" },
    { category: "Threat Hunting", query: "net:10.0.0.0/8 | where level = critical last 4h | timeline", description: "Critical internal network events (CIDR hunt)" },
    { category: "Threat Hunting", query: "hash:e99a18c428cb38d5f260853678922e03 last 30d | timeline", description: "File hash hunt across all logs" },
    { category: "Threat Hunting", query: "hostname:web-server | where message regex \"CVE-[0-9]+\" | timeline", description: "CVE exploit attempts on web servers" },
    { category: "Threat Hunting", query: "source=proxy last 24h | where message contains powershell | count by sourceIp", description: "PowerShell download via proxy" },
    // Incident Response
    { category: "Incident Response", query: "offenses status=open | sort riskScore desc | head 20", description: "Top priority open offenses" },
    { category: "Incident Response", query: "offenses severity=critical last 24h | timeline", description: "Today's critical offense timeline" },
    { category: "Incident Response", query: "alerts severity=critical last 1h | where status = new | count by category", description: "Unacknowledged critical alerts by category" },
    { category: "Incident Response", query: "ip:192.168.1.100 last 4h | sort timestamp desc | table timestamp,source,level,message", description: "All activity for a specific IP (IR pivot)" },
    { category: "Incident Response", query: "user:john.doe last 7d | timeline", description: "Full user activity timeline for investigation" },
    { category: "Incident Response", query: "blade:anomalies severity=high last 24h | count by anomalyType", description: "UEBA anomaly type breakdown" },
    { category: "Incident Response", query: "mitre:T1059 last 7d | count by user", description: "Command execution technique usage by user" },
    { category: "Incident Response", query: "mitre:T1566 OR mitre:T1190 last 48h | timeline", description: "Phishing and exploit attempts timeline" },
    // User Behavior
    { category: "User Behavior", query: "blade:profiles | where riskLevel = critical | sort riskScore desc | head 10", description: "Highest-risk users (UEBA)" },
    { category: "User Behavior", query: "blade:profiles | where riskScore >= 80 | table username,riskScore,riskLevel,anomalyCount", description: "Users with risk score ≥ 80" },
    { category: "User Behavior", query: "blade:anomalies | where anomalyType contains login last 7d | count by sourceIp", description: "Unusual login locations this week" },
    { category: "User Behavior", query: "users | where role = admin | table email,firstName,lastName,mfaEnabled,lastLoginAt", description: "Admin user inventory with MFA status" },
    { category: "User Behavior", query: "users | where status = locked | table email,loginAttempts", description: "Currently locked accounts" },
    { category: "User Behavior", query: "users | where mfaEnabled = false | table email,role,lastLoginAt", description: "Users without MFA enabled" },
    { category: "User Behavior", query: "user:admin | stats distinct(sourceIp) by user", description: "Unique source IPs for admin account" },
    // Network Analysis
    { category: "Network Analysis", query: "assets | where criticality = high | sort lastSeen desc | table name,ipAddress,hostname,status,lastSeen", description: "High-criticality asset inventory" },
    { category: "Network Analysis", query: "assets | where status = inactive | sort lastSeen asc | head 20", description: "Stale/inactive assets (old lastSeen)" },
    { category: "Network Analysis", query: "assets | where os contains windows | count by criticality", description: "Windows asset count by criticality" },
    { category: "Network Analysis", query: "level=error protocol=tcp last 6h | count by destinationIp | head 10", description: "TCP error destinations (scan/DoS detection)" },
    { category: "Network Analysis", query: "action:block last 24h | count by source | head 10", description: "Top blocking log sources" },
    { category: "Network Analysis", query: "source=proxy last 24h | count by category | head 10", description: "Web proxy traffic by category" },
    // Detection Engineering
    { category: "Detection Engineering", query: "rules | where isEnabled = true | sort triggerCount desc | head 20", description: "Most triggered correlation rules" },
    { category: "Detection Engineering", query: "rules | where outputSeverity = critical | table name,ruleType,triggerCount,lastTriggered", description: "Critical-severity rules with trigger history" },
    { category: "Detection Engineering", query: "rules | where triggerCount = 0 | table name,ruleType,outputSeverity", description: "Rules that have never triggered (review)" },
    { category: "Detection Engineering", query: "playbooks | where isEnabled = true | sort priority asc | table name,category,triggerType,priority", description: "Active playbooks by priority" },
    { category: "Detection Engineering", query: "playbooks | where failureCount >= 5 | table name,executionCount,successCount,failureCount", description: "Failing playbooks needing attention" },
    // IOC / Threat Intel
    { category: "IOC / Threat Intel", query: "iocs type=ip threatLevel=critical | where isActive = true | head 50", description: "Active critical IP IOCs" },
    { category: "IOC / Threat Intel", query: "iocs | where confidence >= 90 | sort createdAt desc | head 20", description: "High-confidence IOCs added recently" },
    { category: "IOC / Threat Intel", query: "iocs type=hash | where source contains virustotal | table value,threatLevel,confidence", description: "VirusTotal hash hits" },
    { category: "IOC / Threat Intel", query: "iocs | count by type", description: "IOC count breakdown by type" },
    // Infrastructure
    { category: "Infrastructure", query: "agents | where status = active | table name,type,hostname,lastSeen,agentVersion", description: "Active log agents and versions" },
    { category: "Infrastructure", query: "agents | where status != active | table name,type,hostname,status,lastSeen", description: "Inactive or revoked agents" },
    // Compliance / Audit
    { category: "Compliance", query: "source=auth last 24h | where level = error | count by user | head 20", description: "Failed authentication by user (24h)" },
    { category: "Compliance", query: "last 30d | count by level", description: "Log volume by severity level (30 days)" },
    { category: "Compliance", query: "last 7d | stats distinct(sourceIp) by user | sort distinct_sourceIp desc | head 20", description: "Users accessing from many IPs" },
    { category: "Compliance", query: "last 7d | timechart span=1h count", description: "Hourly log volume histogram (last 7 days)" },
  ],
  pipes: [
    { name: "where",      syntax: "where <field> <op> <value>",                     description: "Filter rows — ops: =, !=, >, <, >=, <=, contains, not_contains, regex, in" },
    { name: "top",        syntax: "top N <field>",                                   description: "Top N most frequent values for a field" },
    { name: "rare",       syntax: "rare N <field>",                                  description: "Rarest N values for a field (opposite of top)" },
    { name: "count",      syntax: "count by <field>",                                description: "Count rows grouped by field" },
    { name: "stats",      syntax: "stats [count|avg|sum|min|max|distinct|dc](<field>) by <groupField>", description: "Aggregate with function per group" },
    { name: "sort",       syntax: "sort <field> [asc|desc]",                         description: "Order results by field" },
    { name: "head/tail",  syntax: "head N  /  tail N",                              description: "First or last N results" },
    { name: "limit",      syntax: "limit N",                                         description: "Alias for head N" },
    { name: "sample",     syntax: "sample N",                                        description: "Random sample of N rows" },
    { name: "timeline",   syntax: "timeline",                                        description: "Sort chronologically (timestamp desc)" },
    { name: "timechart",  syntax: "timechart span=1h count [by field]",              description: "Time-bucketed histogram (add _timeBucket column)" },
    { name: "dedup",      syntax: "dedup <field>",                                   description: "Remove duplicate rows by field value" },
    { name: "table",      syntax: "table f1,f2,f3",                                  description: "Select only specified fields" },
    { name: "fields",     syntax: "fields f1,f2  /  fields - f1 f2",                description: "Include or exclude specific fields" },
    { name: "eval",       syntax: "eval newField=expression",                        description: "Compute or copy a field value" },
    { name: "rename",     syntax: "rename oldField as newField",                     description: "Rename a field in output" },
    { name: "fillnull",   syntax: "fillnull value=X",                               description: "Replace null/undefined values with X" },
    { name: "extract",    syntax: 'extract "regex" from field as newField',          description: "Extract regex capture group into new field" },
    { name: "search",     syntax: 'search "keyword"',                               description: "Global keyword search on message field" },
    { name: "enrich",     syntax: "enrich",                                          description: "Enrich IPs and users via BLADE + IOC DB" },
    { name: "format",     syntax: "format json|csv|table",                           description: "Hint output format (table is default)" },
  ],
  operators: [
    { op: "=",            description: "Exact match" },
    { op: "!=",           description: "Not equal" },
    { op: "> / < / >= / <=", description: "Numeric or date comparison" },
    { op: "contains",     description: "Case-insensitive substring match" },
    { op: "not_contains", description: "Does not contain substring" },
    { op: "regex",        description: "PostgreSQL case-insensitive regex (~*)" },
    { op: "in",           description: "Match any value from comma-separated list" },
  ],
  shortcuts: [
    { shortcut: "ip:X.X.X.X",        description: "Filter sourceIp OR destinationIp (any direction)" },
    { shortcut: "net:10.0.0.0/24",   description: "CIDR filter — source or destination in subnet" },
    { shortcut: "user:name",          description: "Filter by user/username field" },
    { shortcut: "hostname:name",      description: "Filter by hostname (partial match)" },
    { shortcut: "port:N",             description: "Filter by destination port number" },
    { shortcut: "proto:tcp",          description: "Filter by protocol (tcp/udp/icmp/http/dns/etc)" },
    { shortcut: "hash:MD5orSHA256",   description: "Search for file hash in log messages" },
    { shortcut: "cve:CVE-2024-XXXX",  description: "Search for CVE identifier in log messages" },
    { shortcut: "severity:critical",  description: "Filter by severity level" },
    { shortcut: "category:malware",   description: "Filter by event category" },
    { shortcut: "action:block",       description: "Filter by firewall/policy action" },
    { shortcut: "app:nginx",          description: "Filter by application/service name in source" },
    { shortcut: "mitre:TXXXX",        description: "Filter by MITRE ATT&CK technique ID" },
    { shortcut: "blade:anomalies",    description: "Query BLADE UEBA anomaly table" },
    { shortcut: "blade:profiles",     description: "Query BLADE UEBA user profile table" },
    { shortcut: "alerts",             description: "Query alerts table" },
    { shortcut: "offenses",           description: "Query offenses table" },
    { shortcut: "assets / network",   description: "Query network asset inventory" },
    { shortcut: "rules / correlations", description: "Query correlation detection rules" },
    { shortcut: "users",              description: "Query user accounts (sensitive fields hidden)" },
    { shortcut: "playbooks",          description: "Query SOAR playbook library" },
    { shortcut: "agents",             description: "Query log collection agents" },
    { shortcut: "iocs",               description: "Query IOC / threat intelligence entries" },
    { shortcut: "A OR B",             description: "OR keyword search in log messages" },
    { shortcut: "A AND B",            description: "AND keyword search (both terms required)" },
    { shortcut: "last Nh/Nd/Nw/Nm",  description: "Relative time range (hours/days/weeks/minutes)" },
    { shortcut: "today / yesterday",  description: "Named day time range" },
    { shortcut: "this week / this month", description: "Named period time range" },
    { shortcut: "after / before YYYY-MM-DD", description: "Absolute date boundary" },
    { shortcut: "between DATE and DATE", description: "Absolute date range" },
  ],
  sources: [
    { source: "logs",            description: "Security log events (default source)" },
    { source: "alerts",          description: "SIEM alert records" },
    { source: "offenses",        description: "Offense/case records" },
    { source: "blade:anomalies", description: "UEBA behavioral anomalies" },
    { source: "blade:profiles",  description: "UEBA user risk profiles" },
    { source: "iocs",            description: "IOC / threat intelligence entries" },
    { source: "assets",          description: "Network asset inventory" },
    { source: "rules",           description: "Correlation detection rules" },
    { source: "users",           description: "User accounts (safe fields only)" },
    { source: "playbooks",       description: "SOAR automation playbooks" },
    { source: "agents",          description: "Log collection agents" },
  ],
};
