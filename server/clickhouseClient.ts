/**
 * ExSIEM ClickHouse Client
 *
 * Drop-in replacement for PostgreSQL security_logs reads/writes.
 * Handles 500K+ EPS via:
 *   - Batch inserts (never single-row)
 *   - Connection pool reuse
 *   - Async non-blocking writes (fire-and-forget with error capture)
 *   - Materialized views for pre-aggregated dashboards
 *
 * Falls back gracefully to PostgreSQL if ClickHouse is not configured.
 */

import { createClient, type ClickHouseClient } from "@clickhouse/client";
import { createChildLogger } from "./logger";

const chLog = createChildLogger("clickhouse");

export interface CHSecurityLog {
  id?: string;
  tenant_id: string;
  timestamp: Date;
  source: string;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  message: string;
  source_ip?: string;
  dest_ip?: string;
  port?: number;
  protocol?: string;
  action?: string;
  user?: string;
  hostname?: string;
  application?: string;
  raw_line?: string;
  parser_used?: string;
  ai_threat_score?: number;
  ai_category?: string;
  ai_mitre_technique?: string;
  ai_confidence?: number;
  ai_action?: string;
}

export interface CHQueryOptions {
  tenantId: string;
  since?: Date;
  until?: Date;
  level?: string;
  source?: string;
  search?: string;
  sourceIp?: string;
  limit?: number;
  offset?: number;
  orderBy?: "timestamp" | "ai_threat_score";
  orderDir?: "ASC" | "DESC";
}

export interface CHTimeSeriesPoint {
  minute: Date;
  count: number;
  level: string;
}

export interface CHSourceBreakdown {
  source: string;
  count: number;
  errorCount: number;
}

class ClickHouseService {
  private client: ClickHouseClient | null = null;
  private enabled = false;

  constructor() {
    const url = process.env.CLICKHOUSE_URL;
    if (!url) {
      chLog.info("CLICKHOUSE_URL not set — ClickHouse disabled, using PostgreSQL for logs");
      return;
    }
    try {
      this.client = createClient({
        url,
        username: process.env.CLICKHOUSE_USER || "default",
        password: process.env.CLICKHOUSE_PASSWORD || "",
        database: process.env.CLICKHOUSE_DB || "exsiem",
        request_timeout: 30_000,
        compression: { request: true, response: true },
        clickhouse_settings: {
          async_insert: 1,
          wait_for_async_insert: 0,
          async_insert_max_data_size: "10000000",
          async_insert_busy_timeout_ms: 200,
        },
      });
      this.enabled = true;
      chLog.info("ClickHouse client initialized", { url });
    } catch (err: any) {
      chLog.error("ClickHouse init failed", { error: err.message });
    }
  }

  get isEnabled(): boolean {
    return this.enabled && this.client !== null;
  }

  async insertLogs(logs: CHSecurityLog[]): Promise<void> {
    if (!this.client || !logs.length) return;
    try {
      await this.client.insert({
        table: "security_logs",
        values: logs.map(l => ({
          tenant_id:          l.tenant_id,
          timestamp:          l.timestamp.toISOString(),
          source:             l.source || "unknown",
          level:              l.level || "info",
          category:           l.category || "general",
          message:            l.message || "",
          source_ip:          l.source_ip || "",
          dest_ip:            l.dest_ip || "",
          port:               l.port || 0,
          protocol:           l.protocol || "",
          action:             l.action || "",
          user:               l.user || "",
          hostname:           l.hostname || "",
          application:        l.application || "",
          raw_line:           l.raw_line || "",
          parser_used:        l.parser_used || "raw",
          ai_threat_score:    l.ai_threat_score || 0,
          ai_category:        l.ai_category || "",
          ai_mitre_technique: l.ai_mitre_technique || "",
          ai_confidence:      l.ai_confidence || 0,
          ai_action:          l.ai_action || "",
        })),
        format: "JSONEachRow",
      });
    } catch (err: any) {
      chLog.error("ClickHouse insert failed", { error: err.message, count: logs.length });
      throw err;
    }
  }

  async queryLogs(opts: CHQueryOptions): Promise<{ rows: any[]; total: number }> {
    if (!this.client) throw new Error("ClickHouse not enabled");

    const conditions: string[] = ["tenant_id = {tenantId:String}"];
    const params: Record<string, any> = { tenantId: opts.tenantId };

    if (opts.since) {
      conditions.push("timestamp >= {since:DateTime64(3)}");
      params.since = opts.since.toISOString();
    }
    if (opts.until) {
      conditions.push("timestamp <= {until:DateTime64(3)}");
      params.until = opts.until.toISOString();
    }
    if (opts.level) {
      conditions.push("level = {level:String}");
      params.level = opts.level;
    }
    if (opts.source) {
      conditions.push("source = {source:String}");
      params.source = opts.source;
    }
    if (opts.sourceIp) {
      conditions.push("source_ip = {sourceIp:String}");
      params.sourceIp = opts.sourceIp;
    }
    if (opts.search) {
      // Use token bloom filter index
      conditions.push("hasToken(message, {search:String})");
      params.search = opts.search;
    }

    const where = conditions.join(" AND ");
    const limit = Math.min(opts.limit || 100, 10_000);
    const offset = opts.offset || 0;
    const orderBy = opts.orderBy || "timestamp";
    const orderDir = opts.orderDir || "DESC";

    const [rowsResult, countResult] = await Promise.all([
      this.client.query({
        query: `
          SELECT id, tenant_id, timestamp, source, level, category, message,
                 source_ip, dest_ip, port, protocol, action, user, hostname,
                 application, parser_used, ai_threat_score, ai_category,
                 ai_mitre_technique, ai_confidence, ai_action
          FROM security_logs
          WHERE ${where}
          ORDER BY ${orderBy} ${orderDir}
          LIMIT {limit:UInt32} OFFSET {offset:UInt32}
        `,
        query_params: { ...params, limit, offset },
        format: "JSONEachRow",
      }),
      this.client.query({
        query: `SELECT count() AS total FROM security_logs WHERE ${where}`,
        query_params: params,
        format: "JSONEachRow",
      }),
    ]);

    const rows = await rowsResult.json<any>();
    const countRows = await countResult.json<{ total: string }>();
    const total = parseInt((countRows as any)[0]?.total || "0");

    return { rows, total };
  }

  async getTimeSeries(tenantId: string, since: Date, until: Date): Promise<CHTimeSeriesPoint[]> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const result = await this.client.query({
      query: `
        SELECT minute, level, count
        FROM eps_counters
        WHERE tenant_id = {tenantId:String}
          AND minute >= {since:DateTime}
          AND minute <= {until:DateTime}
        ORDER BY minute ASC
      `,
      query_params: {
        tenantId,
        since: since.toISOString().substring(0, 16).replace("T", " "),
        until: until.toISOString().substring(0, 16).replace("T", " "),
      },
      format: "JSONEachRow",
    });
    const rows = (await result.json<any>()) as any[];
    return rows.map(r => ({ minute: new Date(r.minute), count: Number(r.count), level: r.level }));
  }

  async getSourceBreakdown(tenantId: string, since: Date): Promise<CHSourceBreakdown[]> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const result = await this.client.query({
      query: `
        SELECT
          source,
          sum(count)                                       AS count,
          sumIf(count, level = 'error')                    AS errorCount
        FROM source_hourly
        WHERE tenant_id = {tenantId:String} AND hour >= {since:DateTime}
        GROUP BY source
        ORDER BY count DESC
        LIMIT 20
      `,
      query_params: {
        tenantId,
        since: since.toISOString().substring(0, 16).replace("T", " "),
      },
      format: "JSONEachRow",
    });
    const rows = (await result.json<any>()) as any[];
    return rows.map(r => ({ source: r.source, count: Number(r.count), errorCount: Number(r.errorCount) }));
  }

  async getEPS(tenantId: string): Promise<number> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const result = await this.client.query({
      query: `
        SELECT count() / 60 AS eps
        FROM security_logs
        WHERE tenant_id = {tenantId:String}
          AND timestamp >= now() - INTERVAL 60 SECOND
      `,
      query_params: { tenantId },
      format: "JSONEachRow",
    });
    const rows = (await result.json<{ eps: string }>()) as any[];
    return parseFloat(rows[0]?.eps || "0");
  }

  async getThreatSummary(tenantId: string, since: Date): Promise<any[]> {
    if (!this.client) throw new Error("ClickHouse not enabled");
    const result = await this.client.query({
      query: `
        SELECT
          ai_category,
          mitre_technique,
          sum(count)      AS total,
          avg(avg_score)  AS avgScore
        FROM threat_hourly
        WHERE tenant_id = {tenantId:String} AND hour >= {since:DateTime}
        GROUP BY ai_category, mitre_technique
        ORDER BY total DESC
        LIMIT 50
      `,
      query_params: {
        tenantId,
        since: since.toISOString().substring(0, 16).replace("T", " "),
      },
      format: "JSONEachRow",
    });
    return (await result.json<any>()) as any[];
  }

  async updateAIEnrichment(ids: string[], enrichment: {
    ai_threat_score: number;
    ai_category: string;
    ai_mitre_technique: string;
    ai_confidence: number;
    ai_action: string;
  }): Promise<void> {
    if (!this.client) return;
    // ClickHouse updates via ALTER TABLE UPDATE (async mutation)
    const idList = ids.map(id => `'${id}'`).join(",");
    await this.client.command({
      query: `
        ALTER TABLE security_logs UPDATE
          ai_threat_score    = ${enrichment.ai_threat_score},
          ai_category        = '${enrichment.ai_category.replace(/'/g, "\\'")}',
          ai_mitre_technique = '${enrichment.ai_mitre_technique.replace(/'/g, "\\'")}',
          ai_confidence      = ${enrichment.ai_confidence},
          ai_action          = '${enrichment.ai_action.replace(/'/g, "\\'")}'
        WHERE id IN (${idList})
      `,
    });
  }

  async ping(): Promise<boolean> {
    if (!this.client) return false;
    try {
      const result = await this.client.query({ query: "SELECT 1", format: "JSONEachRow" });
      await result.json();
      return true;
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    if (this.client) await this.client.close();
  }
}

export const clickhouse = new ClickHouseService();
