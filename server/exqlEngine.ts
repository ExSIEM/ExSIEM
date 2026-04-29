/**
 * ExQL — ExSIEM Query Language v1.0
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
 *
 * PIPES:
 *   where <condition>    — filter rows
 *   top N <field>        — group by field, show top N
 *   count by <field>     — aggregate count grouped by field
 *   sort <field> [asc|desc] — order results
 *   head N / tail N      — limit results
 *   timeline             — order by timestamp
 *   stats <fn> by <field> — aggregate (count, sum, avg, min, max)
 *   enrich               — enrich IPs/users/domains via BLADE + IOCs
 *   dedup <field>        — deduplicate by field
 *   table <f1>,<f2>,...  — select specific fields
 *
 * TIME RANGES:
 *   last 1h / last 24h / last 7d / last 30d
 *   after 2026-03-20 / before 2026-03-25
 *   between 2026-03-20 and 2026-03-25
 *
 * SHORTCUTS:
 *   mitre:<technique_id>  — filter by MITRE ATT&CK technique
 *   blade:anomalies       — query BLADE anomaly table
 *   blade:profiles        — query BLADE user profiles
 *   alerts                — query alerts table
 *   offenses              — query offenses table
 *   ip:<addr>             — filter sourceIp or destinationIp
 *   user:<name>           — filter by user field
 */

import { db } from "./db";
import { securityLogs, alerts, offenses, uebaAnomalies, uebaUserProfiles, iocEntries } from "@shared/schema";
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
  error?: string;
}

interface ParsedQuery {
  source: "logs" | "alerts" | "offenses" | "anomalies" | "profiles" | "iocs";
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

interface Pipe {
  type: "where" | "top" | "count" | "sort" | "head" | "tail" | "timeline" | "stats" | "enrich" | "dedup" | "table";
  args: Record<string, any>;
}

// ── Time Parsing ─────────────────────────────────────────────────────────────

function parseTimeRange(query: string): { start?: Date; end?: Date; cleaned: string } {
  let start: Date | undefined;
  let end: Date | undefined;
  let cleaned = query;

  // "last Nh" / "last Nd" / "last Nm"
  const lastMatch = query.match(/\blast\s+(\d+)\s*(h|hr|hour|hours|d|day|days|m|min|minute|minutes|w|week|weeks)\b/i);
  if (lastMatch) {
    const n = parseInt(lastMatch[1]);
    const unit = lastMatch[2].charAt(0).toLowerCase();
    const ms = unit === "h" ? n * 3600000 : unit === "d" ? n * 86400000 : unit === "w" ? n * 604800000 : n * 60000;
    start = new Date(Date.now() - ms);
    cleaned = cleaned.replace(lastMatch[0], "").trim();
  }

  // "after YYYY-MM-DD"
  const afterMatch = query.match(/\bafter\s+(\d{4}-\d{2}-\d{2}(?:T[\d:]+)?)/i);
  if (afterMatch) {
    start = new Date(afterMatch[1]);
    cleaned = cleaned.replace(afterMatch[0], "").trim();
  }

  // "before YYYY-MM-DD"
  const beforeMatch = query.match(/\bbefore\s+(\d{4}-\d{2}-\d{2}(?:T[\d:]+)?)/i);
  if (beforeMatch) {
    end = new Date(beforeMatch[1]);
    cleaned = cleaned.replace(beforeMatch[0], "").trim();
  }

  // "between X and Y"
  const betweenMatch = query.match(/\bbetween\s+(\d{4}-\d{2}-\d{2})\s+and\s+(\d{4}-\d{2}-\d{2})/i);
  if (betweenMatch) {
    start = new Date(betweenMatch[1]);
    end = new Date(betweenMatch[2]);
    cleaned = cleaned.replace(betweenMatch[0], "").trim();
  }

  return { start, end, cleaned };
}

// ── Query Parser ─────────────────────────────────────────────────────────────

function parseExQL(rawQuery: string): ParsedQuery {
  const { start, end, cleaned } = parseTimeRange(rawQuery);

  // Split on pipes
  const segments = cleaned.split("|").map(s => s.trim()).filter(Boolean);
  if (segments.length === 0) throw new Error("Empty query");

  const baseSegment = segments[0];
  const pipeSegments = segments.slice(1);

  // Determine source table
  let source: ParsedQuery["source"] = "logs";
  const filters: Filter[] = [];

  // Shortcuts
  if (/^alerts?\b/i.test(baseSegment)) { source = "alerts"; }
  else if (/^offenses?\b/i.test(baseSegment)) { source = "offenses"; }
  else if (/^blade:anomal/i.test(baseSegment)) { source = "anomalies"; }
  else if (/^blade:profile/i.test(baseSegment)) { source = "profiles"; }
  else if (/^iocs?\b/i.test(baseSegment)) { source = "iocs"; }
  else if (/^mitre:(T\d{4})/i.test(baseSegment)) {
    const m = baseSegment.match(/mitre:(T\d{4}(?:\.\d{3})?)/i)!;
    filters.push({ field: "mitreTechnique", operator: "contains", value: m[1] });
  }

  // ip:X shortcut
  const ipShortcut = baseSegment.match(/\bip:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
  if (ipShortcut) {
    filters.push({ field: "sourceIp", operator: "=", value: ipShortcut[1] });
    filters.push({ field: "destinationIp", operator: "=", value: ipShortcut[1] });
  }

  // user:X shortcut
  const userShortcut = baseSegment.match(/\buser:(\S+)/);
  if (userShortcut) {
    filters.push({ field: "user", operator: "=", value: userShortcut[1] });
  }

  // Parse key=value filters from base segment
  const kvMatches = baseSegment.matchAll(/(\w+)\s*(=|!=|>=|<=|>|<)\s*"?([^"\s|]+)"?/g);
  for (const m of kvMatches) {
    const field = m[1].toLowerCase();
    if (["source", "level", "category", "sourceip", "destinationip", "user", "action", "protocol", "hostname", "severity", "status", "entity"].includes(field)) {
      filters.push({ field: normalizeField(field), operator: m[2] as any, value: m[3] });
    }
  }

  // Keyword search (anything that's not a kv pair or shortcut)
  const keywordPart = baseSegment
    .replace(/\b(alerts?|offenses?|blade:\w+|iocs?|mitre:T\d+)\b/gi, "")
    .replace(/\w+\s*[=!><]+\s*"?[^"\s|]+"?/g, "")
    .replace(/\bip:\S+/g, "")
    .replace(/\buser:\S+/g, "")
    .replace(/\blast\s+\d+\s*\w+/g, "")
    .trim();

  if (keywordPart.length > 1) {
    filters.push({ field: "message", operator: "contains", value: keywordPart });
  }

  // Parse pipes
  const pipes: Pipe[] = [];
  for (const seg of pipeSegments) {
    const parts = seg.trim().split(/\s+/);
    const cmd = parts[0].toLowerCase();

    switch (cmd) {
      case "where": {
        const whereMatch = seg.match(/where\s+(\w+)\s*(=|!=|>=|<=|>|<|contains|not_contains)\s*"?([^"]+)"?/i);
        if (whereMatch) {
          pipes.push({ type: "where", args: { field: normalizeField(whereMatch[1]), operator: whereMatch[2], value: whereMatch[3].trim() } });
        }
        break;
      }
      case "top": {
        const n = parseInt(parts[1]) || 10;
        const field = normalizeField(parts[2] || "source");
        pipes.push({ type: "top", args: { n, field } });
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
      case "head": pipes.push({ type: "head", args: { n: parseInt(parts[1]) || 10 } }); break;
      case "tail": pipes.push({ type: "tail", args: { n: parseInt(parts[1]) || 10 } }); break;
      case "timeline": pipes.push({ type: "timeline", args: {} }); break;
      case "enrich": pipes.push({ type: "enrich", args: {} }); break;
      case "dedup": pipes.push({ type: "dedup", args: { field: normalizeField(parts[1] || "message") } }); break;
      case "table": pipes.push({ type: "table", args: { fields: parts.slice(1).join(",").split(",").map(f => f.trim()) } }); break;
      case "stats": {
        const fn = parts[1] || "count";
        const byIdx = parts.indexOf("by");
        const field = byIdx > 0 ? normalizeField(parts[byIdx + 1]) : "source";
        pipes.push({ type: "stats", args: { fn, field } });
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

function normalizeField(field: string): string {
  const map: Record<string, string> = {
    sourceip: "sourceIp", src: "sourceIp", src_ip: "sourceIp",
    destinationip: "destinationIp", dst: "destinationIp", dst_ip: "destinationIp", dest: "destinationIp",
    severity: "severity", level: "level", sev: "severity",
    source: "source", src_host: "source",
    category: "category", cat: "category",
    user: "user", username: "user", account: "user",
    action: "action", act: "action",
    hostname: "hostname", host: "hostname",
    message: "message", msg: "message",
    timestamp: "timestamp", time: "timestamp", ts: "timestamp",
    status: "status", state: "status",
    entity: "username",
    protocol: "protocol", proto: "protocol",
    port: "port", dstport: "port",
  };
  return map[field.toLowerCase()] || field;
}

// Whitelist of allowed column names for ExQL field references
const ALLOWED_EXQL_FIELDS = new Set([
  "id", "timestamp", "source", "level", "message", "sourceIp", "destinationIp",
  "port", "protocol", "action", "user", "category", "threatScore", "tenantId",
  "storageTier", "aiPriorityScore", "isSecurityRelevant", "createdAt",
  "username", "severity", "hostname", "status",
]);

function safeField(field: string, fallback = "timestamp"): string {
  return ALLOWED_EXQL_FIELDS.has(field) ? field : fallback;
}

// ── Query Executor ───────────────────────────────────────────────────────────

export async function executeExQL(query: string, tenantId: string): Promise<ExQLResult> {
  const t0 = Date.now();

  if (!query || query.length > 4000) {
    return { success: false, query, rows: [], totalCount: 0, executionMs: 0, columns: [], error: "Query too long or empty" };
  }

  try {
    const parsed = parseExQL(query);

    // Build base query based on source
    let rows: any[] = [];
    let totalCount = 0;

    switch (parsed.source) {
      case "logs": {
        const conditions: any[] = [eq(securityLogs.tenantId, tenantId)];
        if (parsed.timeRange?.start) conditions.push(gte(securityLogs.timestamp, parsed.timeRange.start));
        if (parsed.timeRange?.end) conditions.push(lte(securityLogs.timestamp, parsed.timeRange.end));

        // Apply base filters (ip: shortcut uses OR)
        const ipFilters = parsed.filters.filter(f => f.field === "sourceIp" || f.field === "destinationIp");
        const otherFilters = parsed.filters.filter(f => f.field !== "sourceIp" || ipFilters.length <= 1);

        if (ipFilters.length >= 2 && ipFilters[0].value === ipFilters[1].value) {
          // ip:X shortcut — match either source or destination
          conditions.push(or(
            eq(securityLogs.sourceIp, ipFilters[0].value),
            sql`${securityLogs.destinationIp} = ${ipFilters[0].value}`
          ));
        } else {
          for (const f of parsed.filters) {
            conditions.push(buildCondition(securityLogs, f));
          }
        }

        // Apply pipe filters
        for (const pipe of parsed.pipes) {
          if (pipe.type === "where") {
            conditions.push(buildCondition(securityLogs, pipe.args as Filter));
          }
        }

        const where = conditions.length > 1 ? and(...conditions) : conditions[0];

        // Check for aggregation pipes
        const countPipe = parsed.pipes.find(p => p.type === "count" || p.type === "top" || p.type === "stats");
        if (countPipe) {
          return await executeAggregation(query, tenantId, securityLogs, where, countPipe, t0);
        }

        // Get count
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(securityLogs).where(where);
        totalCount = cnt?.count || 0;

        // Determine sort
        const sortPipe = parsed.pipes.find(p => p.type === "sort" || p.type === "timeline");
        const sortField = sortPipe?.args.field ? safeField(sortPipe.args.field) : "timestamp";
        const orderCol = sortPipe?.type === "timeline" ? desc(securityLogs.timestamp) :
          sortPipe ? (sortPipe.args.direction === "asc" ? asc(sql.raw(`"${sortField}"`)) : desc(sql.raw(`"${sortField}"`))) :
          desc(securityLogs.timestamp);

        // Determine limit
        const headPipe = parsed.pipes.find(p => p.type === "head" || p.type === "tail");
        const limit = Math.min(headPipe?.args.n || parsed.limit, 500);

        rows = await db.select().from(securityLogs).where(where).orderBy(orderCol).limit(limit);

        // Dedup pipe
        const dedupPipe = parsed.pipes.find(p => p.type === "dedup");
        if (dedupPipe) {
          const seen = new Set<string>();
          rows = rows.filter(r => {
            const key = String((r as any)[dedupPipe.args.field] || "");
            if (seen.has(key)) return false;
            seen.add(key);
            return true;
          });
        }

        // Table pipe (field selection)
        const tablePipe = parsed.pipes.find(p => p.type === "table");
        if (tablePipe) {
          rows = rows.map(r => {
            const out: any = {};
            for (const f of tablePipe.args.fields) {
              out[f] = (r as any)[f];
            }
            return out;
          });
        }

        break;
      }

      case "alerts": {
        const conditions: any[] = [eq(alerts.tenantId, tenantId)];
        if (parsed.timeRange?.start) conditions.push(gte(alerts.createdAt, parsed.timeRange.start));
        for (const f of parsed.filters) conditions.push(buildAlertCondition(f));
        for (const p of parsed.pipes) { if (p.type === "where") conditions.push(buildAlertCondition(p.args as Filter)); }
        const where = and(...conditions);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(alerts).where(where);
        totalCount = cnt?.count || 0;
        rows = await db.select().from(alerts).where(where).orderBy(desc(alerts.createdAt)).limit(200);
        break;
      }

      case "offenses": {
        const conditions: any[] = [eq(offenses.tenantId, tenantId)];
        if (parsed.timeRange?.start) conditions.push(gte(offenses.createdAt, parsed.timeRange.start));
        for (const f of parsed.filters) {
          if (f.field === "severity") conditions.push(eq(offenses.severity, f.value as any));
          else if (f.field === "status") conditions.push(eq(offenses.status, f.value as any));
          else if (f.field === "message") conditions.push(ilike(offenses.description, `%${escapeLike(f.value)}%`));
        }
        const where = and(...conditions);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(offenses).where(where);
        totalCount = cnt?.count || 0;
        rows = await db.select().from(offenses).where(where).orderBy(desc(offenses.createdAt)).limit(200);
        break;
      }

      case "anomalies": {
        const conditions: any[] = [eq(uebaAnomalies.tenantId, tenantId)];
        if (parsed.timeRange?.start) conditions.push(gte(uebaAnomalies.detectedAt, parsed.timeRange.start));
        for (const f of parsed.filters) {
          if (f.field === "severity") conditions.push(eq(uebaAnomalies.severity, f.value));
          else if (f.field === "sourceIp") conditions.push(eq(uebaAnomalies.sourceIp, f.value));
          else if (f.field === "username" || f.field === "entity") {
            conditions.push(sql`EXISTS (SELECT 1 FROM ueba_user_profiles p WHERE p.id = ${uebaAnomalies.userProfileId} AND p.username = ${f.value})`);
          }
          else if (f.field === "message") conditions.push(ilike(uebaAnomalies.description, `%${escapeLike(f.value)}%`));
        }
        const where = and(...conditions);
        const [cnt] = await db.select({ count: sql<number>`count(*)::int` }).from(uebaAnomalies).where(where);
        totalCount = cnt?.count || 0;
        rows = await db.select().from(uebaAnomalies).where(where).orderBy(desc(uebaAnomalies.detectedAt)).limit(200);
        break;
      }

      case "profiles": {
        const conditions: any[] = [eq(uebaUserProfiles.tenantId, tenantId)];
        for (const f of parsed.filters) {
          if (f.field === "username" || f.field === "user" || f.field === "entity") conditions.push(eq(uebaUserProfiles.username, f.value));
          else if (f.field === "riskLevel") conditions.push(eq(uebaUserProfiles.riskLevel, f.value));
        }
        rows = await db.select().from(uebaUserProfiles).where(and(...conditions)).orderBy(desc(uebaUserProfiles.riskScore)).limit(200);
        totalCount = rows.length;
        break;
      }

      case "iocs": {
        const conditions: any[] = [eq(iocEntries.tenantId, tenantId)];
        for (const f of parsed.filters) {
          if (f.field === "message") conditions.push(ilike(iocEntries.value, `%${escapeLike(f.value)}%`));
        }
        rows = await db.select().from(iocEntries).where(and(...conditions)).limit(200);
        totalCount = rows.length;
        break;
      }
    }

    const columns = rows.length > 0 ? Object.keys(rows[0]) : [];
    const executionMs = Date.now() - t0;

    log.info("ExQL executed", { query: query.substring(0, 200), source: parsed.source, rows: rows.length, total: totalCount, ms: executionMs });

    return { success: true, query, rows, totalCount, executionMs, columns };

  } catch (err: any) {
    log.error("ExQL error", { query: query.substring(0, 200), error: err.message });
    return { success: false, query, rows: [], totalCount: 0, executionMs: Date.now() - t0, columns: [], error: err.message };
  }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function buildCondition(table: any, filter: Filter): any {
  const validField = safeField(filter.field);
  const col = table[validField] || sql.raw(`"${validField}"`);
  switch (filter.operator) {
    case "=": return eq(col, filter.value);
    case "!=": return ne(col, filter.value);
    case ">": return sql`${col} > ${filter.value}`;
    case "<": return sql`${col} < ${filter.value}`;
    case ">=": return sql`${col} >= ${filter.value}`;
    case "<=": return sql`${col} <= ${filter.value}`;
    case "contains": return ilike(col, `%${escapeLike(filter.value)}%`);
    case "not_contains": return not(ilike(col, `%${escapeLike(filter.value)}%`));
    default: return eq(col, filter.value);
  }
}

function buildAlertCondition(filter: Filter): any {
  if (filter.field === "severity") return eq(alerts.severity, filter.value as any);
  if (filter.field === "status") return eq(alerts.status, filter.value as any);
  if (filter.field === "message") return ilike(alerts.description, `%${escapeLike(filter.value)}%`);
  if (filter.field === "title") return ilike(alerts.title, `%${escapeLike(filter.value)}%`);
  return sql`1=1`;
}

async function executeAggregation(query: string, tenantId: string, table: any, where: any, pipe: Pipe, t0: number): Promise<ExQLResult> {
  const field = safeField(pipe.args.field || "source", "source");
  const limit = pipe.args.n || 20;

  const results = await db.select({
    key: sql.raw(`"${field}"`),
    count: sql<number>`count(*)::int`,
  }).from(table).where(where).groupBy(sql.raw(`"${field}"`)).orderBy(desc(sql`count(*)`)).limit(limit);

  const values: Record<string, number> = {};
  for (const r of results) {
    values[String((r as any).key || "null")] = (r as any).count;
  }

  return {
    success: true, query,
    rows: results.map((r: any) => ({ [field]: (r as any).key, count: (r as any).count })),
    totalCount: results.length,
    executionMs: Date.now() - t0,
    columns: [field, "count"],
    aggregation: { groupBy: field, values },
  };
}

// ── Syntax Help ──────────────────────────────────────────────────────────────

export const EXQL_SYNTAX_HELP = {
  examples: [
    { query: 'source=firewall level=error last 24h', description: 'Error logs from firewalls in the last 24 hours' },
    { query: 'ip:10.0.0.1 | timeline', description: 'All activity for an IP, chronological' },
    { query: 'auth failures last 7d | count by sourceIp | head 20', description: 'Top 20 IPs with auth failures this week' },
    { query: 'level=error | top 10 source', description: 'Top 10 error sources' },
    { query: 'blade:anomalies severity=critical | timeline', description: 'Critical BLADE anomalies timeline' },
    { query: 'blade:profiles | where riskLevel = high', description: 'High-risk user profiles' },
    { query: 'alerts severity=critical last 1h', description: 'Critical alerts in the last hour' },
    { query: 'offenses status=open | sort riskScore desc', description: 'Open offenses by risk score' },
    { query: 'mitre:T1059 last 7d | count by user', description: 'Command execution technique by user' },
    { query: 'ssh OR rdp last 24h | dedup sourceIp | table sourceIp,user,timestamp', description: 'Unique remote access sessions' },
  ],
  pipes: [
    { name: 'where', syntax: 'where <field> <op> <value>', description: 'Filter rows' },
    { name: 'top', syntax: 'top N <field>', description: 'Top N by field frequency' },
    { name: 'count', syntax: 'count by <field>', description: 'Count grouped by field' },
    { name: 'sort', syntax: 'sort <field> [asc|desc]', description: 'Order results' },
    { name: 'head/tail', syntax: 'head N', description: 'First/last N results' },
    { name: 'timeline', syntax: 'timeline', description: 'Order by timestamp' },
    { name: 'dedup', syntax: 'dedup <field>', description: 'Deduplicate by field' },
    { name: 'table', syntax: 'table f1,f2,f3', description: 'Select specific fields' },
    { name: 'stats', syntax: 'stats count by <field>', description: 'Aggregate statistics' },
    { name: 'enrich', syntax: 'enrich', description: 'Enrich IPs/users via BLADE' },
  ],
  shortcuts: [
    { shortcut: 'ip:X.X.X.X', description: 'Filter by IP (source or destination)' },
    { shortcut: 'user:name', description: 'Filter by username' },
    { shortcut: 'mitre:TXXXX', description: 'Filter by MITRE technique' },
    { shortcut: 'blade:anomalies', description: 'Query BLADE anomaly table' },
    { shortcut: 'blade:profiles', description: 'Query BLADE user profiles' },
    { shortcut: 'alerts', description: 'Query alerts table' },
    { shortcut: 'offenses', description: 'Query offenses table' },
    { shortcut: 'last Nh/Nd/Nw', description: 'Time range (hours/days/weeks)' },
  ],
};
