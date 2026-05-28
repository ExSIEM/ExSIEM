/**
 * ExSIEM SOC Operations API v1.0
 *
 * API-first endpoints for SOC automation:
 *   - Bulk alert operations (acknowledge, close, escalate)
 *   - Bulk offense operations (update status, assign, merge)
 *   - Direct response actions (block IP, isolate host, quarantine)
 *   - Log ingestion REST API (JSON + batch)
 *   - Engine & pipeline stats
 *   - IOC bulk import/export
 *
 * Designed for: curl, Python scripts, Ansible, Terraform, SOAR tools,
 * custom integrations, CI/CD pipelines, and SOC automation platforms.
 */

import { Router, Request, Response } from "express";
import { db } from "../db";
import {
  alerts, offenses, iocEntries, securityLogs, networkAssets,
  uebaUserProfiles, uebaAnomalies, tenants,
} from "@shared/schema";
import { eq, and, or, desc, sql, ilike, inArray, gte } from "drizzle-orm";
import { isAuthenticated } from "../auth";
import { enforceTenantIsolation, apiLimiter } from "../security";
import { batchLogWriter } from "../batchLogWriter";
import { parseLogLine } from "../logParsers";
import { gateLog } from "../logGate";
import { getPipelineStats } from "../realtimePipeline";
import { createChildLogger } from "../logger";

const router = Router();
const log = createChildLogger("soc-api");

// Apply rate limiting to all SOC operation routes
router.use(apiLimiter);

// ══════════════════════════════════════════════════════════════════════════════
// BULK ALERT OPERATIONS
// ══════════════════════════════════════════════════════════════════════════════

// Bulk acknowledge alerts
router.post("/alerts/bulk/acknowledge", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { alertIds, filter } = req.body;

    if (alertIds && Array.isArray(alertIds) && alertIds.length > 1000)
      return res.status(400).json({ error: "Max 1000 alerts per request" });

    let updated = 0;
    if (alertIds && Array.isArray(alertIds) && alertIds.length > 0) {
      const result = await db.update(alerts)
        .set({ status: "acknowledged", acknowledgedAt: new Date() })
        .where(and(eq(alerts.tenantId, tenantId), inArray(alerts.id, alertIds), eq(alerts.status, "new")));
      updated = alertIds.length;
    } else if (filter) {
      // Acknowledge by filter: severity, status, age
      const conditions: any[] = [eq(alerts.tenantId, tenantId), eq(alerts.status, "new")];
      if (filter.severity) conditions.push(eq(alerts.severity, filter.severity));
      if (filter.olderThanHours) {
        const _hrs = Math.max(0, parseInt(String(filter.olderThanHours), 10) || 0);
        conditions.push(sql`${alerts.createdAt} < NOW() - (${_hrs} * INTERVAL '1 hour')`);
      }
      await db.update(alerts).set({ status: "acknowledged", acknowledgedAt: new Date() }).where(and(...conditions));
      const [count] = await db.select({ count: sql<number>`count(*)::int` }).from(alerts).where(and(eq(alerts.tenantId, tenantId), eq(alerts.status, "acknowledged")));
      updated = count?.count || 0;
    }

    log.info("Bulk acknowledge", { tenantId, updated });
    res.json({ success: true, updated });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Bulk acknowledge failed" });
  }
});

// Bulk close alerts
router.post("/alerts/bulk/close", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { alertIds, filter, resolution } = req.body;

    if (alertIds && Array.isArray(alertIds) && alertIds.length > 1000)
      return res.status(400).json({ error: "Max 1000 alerts per request" });

    if (alertIds && Array.isArray(alertIds)) {
      await db.update(alerts)
        .set({ status: "closed", resolvedAt: new Date() })
        .where(and(eq(alerts.tenantId, tenantId), inArray(alerts.id, alertIds)));
      res.json({ success: true, closed: alertIds.length });
    } else if (filter) {
      const conditions: any[] = [eq(alerts.tenantId, tenantId)];
      if (filter.severity) conditions.push(eq(alerts.severity, filter.severity));
      if (filter.status) conditions.push(eq(alerts.status, filter.status));
      if (filter.olderThanHours) {
        const _hrs = Math.max(0, parseInt(String(filter.olderThanHours), 10) || 0);
        conditions.push(sql`${alerts.createdAt} < NOW() - (${_hrs} * INTERVAL '1 hour')`);
      }
      await db.update(alerts).set({ status: "closed", resolvedAt: new Date() }).where(and(...conditions));
      res.json({ success: true, filter });
    } else {
      res.status(400).json({ error: "Provide alertIds array or filter object" });
    }
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Bulk close failed" });
  }
});

// Bulk escalate alerts
router.post("/alerts/bulk/escalate", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { alertIds, escalateTo } = req.body;

    if (!alertIds || !Array.isArray(alertIds)) return res.status(400).json({ error: "alertIds array required" });
    if (alertIds.length > 1000) return res.status(400).json({ error: "Max 1000 alerts per request" });

    await db.update(alerts)
      .set({ status: "escalated", escalatedTo: escalateTo, escalatedAt: new Date() })
      .where(and(eq(alerts.tenantId, tenantId), inArray(alerts.id, alertIds)));

    res.json({ success: true, escalated: alertIds.length, escalateTo });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Bulk escalate failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// BULK OFFENSE OPERATIONS
// ══════════════════════════════════════════════════════════════════════════════

// Bulk update offense status
router.post("/offenses/bulk/update", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { offenseIds, status, assignedTo, severity } = req.body;

    if (!offenseIds || !Array.isArray(offenseIds)) return res.status(400).json({ error: "offenseIds array required" });
    if (offenseIds.length > 1000) return res.status(400).json({ error: "Max 1000 offenses per request" });

    const VALID_STATUSES = ["open", "closed", "investigating", "escalated"];
    const VALID_SEVERITIES = ["critical", "high", "medium", "low", "informational"];
    if (status && !VALID_STATUSES.includes(status)) return res.status(400).json({ error: "Invalid status" });
    if (severity && !VALID_SEVERITIES.includes(severity)) return res.status(400).json({ error: "Invalid severity" });

    const updates: any = { lastUpdated: new Date() };
    if (status) updates.status = status;
    if (assignedTo) updates.assignedTo = String(assignedTo).slice(0, 255);
    if (severity) updates.severity = severity;

    await db.update(offenses).set(updates)
      .where(and(eq(offenses.tenantId, tenantId), inArray(offenses.id, offenseIds)));

    res.json({ success: true, updated: offenseIds.length, changes: updates });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Bulk update failed" });
  }
});

// Bulk close offenses
router.post("/offenses/bulk/close", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { offenseIds, resolution } = req.body;

    if (!offenseIds || !Array.isArray(offenseIds)) return res.status(400).json({ error: "offenseIds array required" });
    if (offenseIds.length > 1000) return res.status(400).json({ error: "Max 1000 offenses per request" });

    await db.update(offenses)
      .set({ status: "closed", resolvedAt: new Date(), lastUpdated: new Date() })
      .where(and(eq(offenses.tenantId, tenantId), inArray(offenses.id, offenseIds)));

    res.json({ success: true, closed: offenseIds.length });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Bulk close failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// DIRECT RESPONSE ACTIONS (no AI needed)
// ══════════════════════════════════════════════════════════════════════════════

// Block IP — adds to IOC blocklist
router.post("/response/block-ip", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { ip, reason, duration, source } = req.body;

    if (!ip) return res.status(400).json({ error: "ip required" });

    const [ioc] = await db.insert(iocEntries).values({
      tenantId, value: ip, type: "ip",
      threatLevel: "high", source: source || "soc-api",
      isActive: true,
      description: `Blocked via API: ${reason || "manual block"}`,
      expiresAt: duration ? new Date(Date.now() + duration * 3600000) : undefined,
    } as any).returning();

    // Also create containment alert
    await db.insert(alerts).values({
      tenantId, title: `IP Blocked: ${ip}`,
      description: `IP ${ip} blocked via SOC API. Reason: ${reason || "manual"}`,
      severity: "high", status: "new", category: "other",
    } as any);

    log.info("IP blocked via API", { tenantId, ip, reason });
    res.json({ success: true, iocId: ioc.id, ip, blockedAt: new Date() });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Block failed" });
  }
});

// Unblock IP — deactivates IOC
router.post("/response/unblock-ip", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { ip } = req.body;
    if (!ip) return res.status(400).json({ error: "ip required" });

    await db.update(iocEntries)
      .set({ isActive: false } as any)
      .where(and(eq(iocEntries.tenantId, tenantId), eq(iocEntries.value, ip), eq(iocEntries.type, "ip" as any)));

    log.info("IP unblocked via API", { tenantId, ip });
    res.json({ success: true, ip, unblockedAt: new Date() });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Unblock failed" });
  }
});

// Isolate host — creates containment alert + marks asset
router.post("/response/isolate-host", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { hostname, ip, reason } = req.body;
    if (!hostname && !ip) return res.status(400).json({ error: "hostname or ip required" });

    await db.insert(alerts).values({
      tenantId, title: `Host Isolation: ${hostname || ip}`,
      description: `Isolation requested via SOC API. Target: ${hostname || ip}. Reason: ${reason || "manual isolation"}`,
      severity: "critical", status: "new", category: "intrusion",
    } as any);

    log.info("Host isolation requested", { tenantId, hostname, ip, reason });
    res.json({ success: true, target: hostname || ip, isolatedAt: new Date() });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Isolation failed" });
  }
});

// Watch user — flags for enhanced BLADE monitoring
router.post("/response/watch-user", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req.user as any)?.claims?.sub;
    const { username, reason } = req.body;
    if (!username) return res.status(400).json({ error: "username required" });
    const safeReason = reason ? String(reason).slice(0, 500) : "SOC API";

    const [profile] = await db.select().from(uebaUserProfiles)
      .where(and(eq(uebaUserProfiles.tenantId, tenantId), eq(uebaUserProfiles.username, username)));

    if (profile) {
      await db.update(uebaUserProfiles).set({
        isWatched: true, watchReason: safeReason,
        watchedBy: userId, watchedAt: new Date(), updatedAt: new Date(),
      }).where(and(eq(uebaUserProfiles.id, profile.id), eq(uebaUserProfiles.tenantId, tenantId)));
    } else {
      await db.insert(uebaUserProfiles).values({
        tenantId, username, riskScore: 0, riskLevel: "low",
        isWatched: true, watchReason: reason || "SOC API",
        watchedBy: userId, watchedAt: new Date(),
      } as any);
    }

    log.info("User watch set", { tenantId, username, reason });
    res.json({ success: true, username, watched: true });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Watch failed" });
  }
});

// Unwatch user
router.post("/response/unwatch-user", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { username } = req.body;
    if (!username) return res.status(400).json({ error: "username required" });

    await db.update(uebaUserProfiles).set({ isWatched: false, watchReason: null, watchedBy: null, watchedAt: null } as any)
      .where(and(eq(uebaUserProfiles.tenantId, tenantId), eq(uebaUserProfiles.username, username)));

    res.json({ success: true, username, watched: false });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Unwatch failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// LOG INGESTION REST API
// ══════════════════════════════════════════════════════════════════════════════

// Ingest a single log line or array of log objects (parsed automatically)
router.post("/logs/ingest", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const body = req.body;

    // Normalize any level value to valid enum (critical/fatal/high → error, etc.)
    const normLevel = (v: string): "error"|"warn"|"info"|"debug" => {
      const s = (v ?? "").toLowerCase();
      if (["emergency","alert","critical","fatal","severe","high","error"].includes(s)) return "error";
      if (["warn","warning","notice","medium"].includes(s)) return "warn";
      if (["debug","trace","verbose","low"].includes(s)) return "debug";
      return "info";
    };

    // Handle array payloads (Elastic/Logstash style batch)
    if (Array.isArray(body)) {
      let accepted = 0, dropped = 0;
      await Promise.all(body.map(async (item: any) => {
        const raw = item.raw || item.message || item.msg || JSON.stringify(item);
        const lvl = normLevel(item.level || item.severity || "info");
        const src = item.source || item.host?.name || item.hostname || "api";
        const gate = await gateLog(raw, src, lvl, item.category || item.type || "ingested");
        if (gate.action === 'drop') { dropped++; return; }
        accepted++;
        const rp = { ...item, parserUsed: gate.parserUsed, gateReason: gate.reason, originalMessage: (gate.message && raw && gate.message !== raw) ? raw : undefined };
        batchLogWriter.enqueue({
          tenantId,
          source:        src,
          level:         gate.level,
          category:      gate.category,
          message:       gate.message,
          sourceIp:      gate.parsedFields.sourceIp ?? item.sourceIp ?? item.source_ip ?? item.src_ip ?? item.host?.ip,
          destinationIp: gate.parsedFields.destinationIp ?? item.destinationIp ?? item.destination_ip ?? item.dst_ip,
          port:          gate.parsedFields.port ?? (item.port != null ? Number(item.port) : undefined),
          protocol:      gate.parsedFields.protocol ?? item.protocol,
          user:          gate.parsedFields.user ?? item.user,
          action:        gate.parsedFields.action ?? item.action,
          timestamp:     item.timestamp || item["@timestamp"] ? new Date(item.timestamp || item["@timestamp"]) : new Date(),
          rawPayload:    rp,
          normalizedPayload: {
            hostname:    gate.parsedFields.hostname ?? item.hostname,
            application: gate.parsedFields.application ?? item.application,
          },
        } as any);
      }));
      return res.json({ success: true, accepted, dropped, total: body.length });
    }

    const { message, source, level, category, sourceIp, timestamp } = body;
    if (!message && !body.raw) return res.status(400).json({ error: "message or raw log required" });

    const raw = body.raw || message;
    const lvl = normLevel((level as any) || "info");
    const cat: string = category || "general";

    const gate = await gateLog(raw, source || "api", lvl, cat);
    if (gate.action === 'drop') {
      return res.json({ success: true, action: 'dropped', reason: gate.reason, parser: gate.parserUsed || 'none' });
    }

    const rp = { ...body, parserUsed: gate.parserUsed, gateReason: gate.reason, originalMessage: (gate.message && raw && gate.message !== raw) ? raw : undefined };
    batchLogWriter.enqueue({
      tenantId,
      source:        source || "api",
      level:         gate.level,
      category:      gate.category,
      message:       gate.message,
      sourceIp:      gate.parsedFields.sourceIp ?? sourceIp ?? body.source_ip ?? body.src_ip,
      destinationIp: gate.parsedFields.destinationIp ?? body.destinationIp ?? body.destination_ip ?? body.dst_ip,
      port:          gate.parsedFields.port ?? (body.port != null ? Number(body.port) : undefined),
      protocol:      gate.parsedFields.protocol ?? body.protocol,
      user:          gate.parsedFields.user ?? body.user,
      action:        gate.parsedFields.action ?? body.action,
      timestamp:     timestamp ? new Date(timestamp) : new Date(),
      rawPayload:    rp,
      normalizedPayload: {
        hostname:    gate.parsedFields.hostname ?? body.hostname,
        application: gate.parsedFields.application ?? body.application,
      },
    } as any);

    res.json({ success: true, action: 'stored', parser: gate.parserUsed || 'raw', reason: gate.reason });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Ingest failed" });
  }
});

// Ingest batch of log lines — gate-filtered
router.post("/logs/ingest/batch", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { logs } = req.body;

    if (!Array.isArray(logs)) return res.status(400).json({ error: "logs array required" });
    if (logs.length > 10000) return res.status(400).json({ error: "Max 10,000 logs per batch" });

    const normLvl = (v: string): "error"|"warn"|"info"|"debug" => {
      const s = (v ?? "").toLowerCase();
      if (["emergency","alert","critical","fatal","severe","high","error"].includes(s)) return "error";
      if (["warn","warning","notice","medium"].includes(s)) return "warn";
      if (["debug","trace","verbose","low"].includes(s)) return "debug";
      return "info";
    };

    // Gate all entries in parallel (AI batch window groups them efficiently)
    const results = await Promise.all(logs.map(async (entry: any) => {
      const raw = entry.raw || entry.message || "";
      if (!raw) return 'skip';
      const lvl = normLvl(entry.level || "info");
      const gate = await gateLog(raw, entry.source || "api-batch", lvl, entry.category || "general");
      if (gate.action === 'drop') return 'drop';
      const rp = { ...entry, parserUsed: gate.parserUsed, gateReason: gate.reason, originalMessage: (gate.message && raw && gate.message !== raw) ? raw : undefined };
      batchLogWriter.enqueue({
        tenantId,
        source:        entry.source || "api-batch",
        level:         gate.level,
        category:      gate.category,
        message:       gate.message,
        sourceIp:      gate.parsedFields.sourceIp ?? entry.sourceIp ?? entry.source_ip ?? entry.src_ip,
        destinationIp: gate.parsedFields.destinationIp ?? entry.destinationIp ?? entry.destination_ip ?? entry.dst_ip,
        port:          gate.parsedFields.port ?? (entry.port != null ? Number(entry.port) : undefined),
        protocol:      gate.parsedFields.protocol ?? entry.protocol,
        user:          gate.parsedFields.user ?? entry.user,
        action:        gate.parsedFields.action ?? entry.action,
        timestamp:     entry.timestamp ? new Date(entry.timestamp) : new Date(),
        rawPayload:    rp,
        normalizedPayload: {
          hostname:    gate.parsedFields.hostname ?? entry.hostname,
          application: gate.parsedFields.application ?? entry.application,
        },
      } as any);
      return 'store';
    }));

    const accepted = results.filter(r => r === 'store').length;
    const dropped  = results.filter(r => r === 'drop').length;
    res.json({ success: true, accepted, dropped, total: logs.length });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Batch ingest failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// IOC BULK OPERATIONS
// ══════════════════════════════════════════════════════════════════════════════

// Bulk import IOCs
router.post("/iocs/bulk/import", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { iocs } = req.body;

    if (!Array.isArray(iocs)) return res.status(400).json({ error: "iocs array required" });
    if (iocs.length > 50000) return res.status(400).json({ error: "Max 50,000 IOCs per batch" });

    // Filter valid entries and build rows
    const validRows = iocs
      .filter((ioc: any) => ioc.value && ioc.type)
      .map((ioc: any) => ({
        tenantId, value: ioc.value, type: ioc.type,
        threatLevel: ioc.threatLevel || "medium",
        source: ioc.source || "bulk-import",
        isActive: true,
        description: ioc.description,
        tags: ioc.tags,
      } as any));

    // Insert in batches of 1000 to stay within PG parameter limits
    const CHUNK = 1000;
    let imported = 0;
    for (let i = 0; i < validRows.length; i += CHUNK) {
      const chunk = validRows.slice(i, i + CHUNK);
      const result = await db.insert(iocEntries).values(chunk).onConflictDoNothing();
      imported += Number((result as any).rowCount ?? chunk.length);
    }

    log.info("Bulk IOC import", { tenantId, imported, total: iocs.length });
    res.json({ success: true, imported, skipped: iocs.length - imported });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Bulk import failed" });
  }
});

// Export all active IOCs
router.get("/iocs/export", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const format = req.query.format as string || "json";

    const iocs = await db.select().from(iocEntries)
      .where(and(eq(iocEntries.tenantId, tenantId), eq(iocEntries.isActive, true)))
      .orderBy(desc(iocEntries.createdAt))
      .limit(100_000);

    if (format === "csv") {
      const header = "type,value,threatLevel,source,description\n";
      const rows = iocs.map((i: any) => `${i.type},${i.value},${i.threatLevel},${i.source},"${(i.description || '').replace(/"/g, '""')}"`).join("\n");
      res.setHeader("Content-Type", "text/csv");
      res.setHeader("Content-Disposition", "attachment; filename=exsiem-iocs.csv");
      return res.send(header + rows);
    }

    if (format === "stix") {
      // STIX 2.1 bundle
      const bundle = {
        type: "bundle",
        id: `bundle--${Date.now()}`,
        objects: iocs.map((i: any) => ({
          type: "indicator",
          id: `indicator--${i.id}`,
          created: i.createdAt,
          name: `${i.type}: ${i.value}`,
          description: i.description || "",
          pattern: `[${i.type === 'ip' ? 'ipv4-addr' : i.type === 'domain' ? 'domain-name' : i.type}:value = '${i.value}']`,
          pattern_type: "stix",
          valid_from: i.createdAt,
          labels: [i.threatLevel, i.source],
        })),
      };
      res.setHeader("Content-Type", "application/json");
      return res.json(bundle);
    }

    res.json(iocs);
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Export failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// ENGINE & PIPELINE STATS
// ══════════════════════════════════════════════════════════════════════════════

// Pipeline stats (EPS, throughput, errors)
router.get("/stats/pipeline", isAuthenticated, async (req: Request, res: Response) => {
  try {
    const stats = getPipelineStats();
    res.json(stats);
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Stats failed" });
  }
});

// Engine health overview
router.get("/stats/engines", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const { DETECTORS, BLADE_CONFIG } = await import("../uebaEngine");
    const { getFeeds } = await import("../threatIntelHub");
    const tenantId = (req as any).tenantId;
    const feeds = tenantId ? await getFeeds(tenantId) : [];

    res.json({
      pipeline: getPipelineStats(),
      blade: {
        detectors: DETECTORS.length,
        tactics: [...new Set(DETECTORS.map((d: any) => d.tactic))].length,
        cycleIntervalMs: BLADE_CONFIG.CYCLE_INTERVAL_MS,
        baselineWindowDays: BLADE_CONFIG.BASELINE_WINDOW_DAYS,
      },
      threatIntel: {
        feeds: feeds.length,
        activeFeeds: feeds.filter((f: any) => f.isEnabled).length,
      },
      ingestion: batchLogWriter.getStats(),
    });
  } catch (error: any) {
    log.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Engine stats failed" });
  }
});

// Log ingestion stats
router.get("/stats/ingestion", isAuthenticated, async (req: Request, res: Response) => {
  res.json(batchLogWriter.getStats());
});

export default router;

// ══════════════════════════════════════════════════════════════════════════════
// UNIFIED OFFENSE TIMELINE — The Single Pane of Glass
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/offenses/:id/timeline — unified timeline from ALL sources
router.get("/offenses/:id/timeline", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const offenseId = req.params.id;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

    // Get the offense
    const [offense] = await db.select().from(offenses)
      .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId)));
    if (!offense) return res.status(404).json({ error: "Offense not found" });

    // Extract entity identifiers from the offense
    const ips = new Set<string>();
    const users = new Set<string>();
    if (offense.source) ips.add(offense.source);
    const descIps = (offense.description || "").match(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g);
    if (descIps) descIps.forEach((ip: any) => ips.add(ip));

    const timeline: any[] = [];
    const since = new Date(Date.now() - 7 * 24 * 3600000); // Last 7 days

    // 1. Alerts linked to this offense
    const linkedAlerts = await db.select().from(alerts)
      .where(and(eq(alerts.tenantId, tenantId), eq(alerts.offenseId, offenseId)))
      .orderBy(desc(alerts.createdAt))
      .limit(100);

    for (const a of linkedAlerts) {
      timeline.push({
        type: "alert",
        id: a.id,
        timestamp: a.createdAt,
        title: a.title,
        description: (a.description || "").substring(0, 300),
        severity: a.severity,
        category: a.category,
        sourceIp: null,
        mitreTactic: a.category,
      });
    }

    // 2. BLADE anomalies for same entities
    if (ips.size > 0) {
      const anomalies = await db.select().from(uebaAnomalies)
        .where(and(
          eq(uebaAnomalies.tenantId, tenantId),
          inArray(uebaAnomalies.sourceIp, [...ips]),
          gte(uebaAnomalies.detectedAt, since),
        ))
        .orderBy(desc(uebaAnomalies.detectedAt))
        .limit(50);

      for (const a of anomalies) {
        timeline.push({
          type: "anomaly",
          id: a.id,
          timestamp: a.detectedAt,
          title: `BLADE: ${(a.anomalyType || "").replace(/_/g, " ")}`,
          description: (a.description || "").substring(0, 300),
          severity: a.severity,
          category: a.anomalyCategory,
          sourceIp: a.sourceIp,
          mitreTactic: a.anomalyCategory,
        });
      }
    }

    // 3. Threat intel IOC matches for same IPs
    if (ips.size > 0) {
      const iocMatches = await db.select().from(iocEntries)
        .where(and(
          eq(iocEntries.tenantId, tenantId),
          eq(iocEntries.isActive, true),
          inArray(iocEntries.value, [...ips]),
        ))
        .limit(20);

      for (const ioc of iocMatches) {
        timeline.push({
          type: "ioc_match",
          id: ioc.id,
          timestamp: ioc.createdAt,
          title: `IOC Match: ${ioc.value}`,
          description: `${ioc.type} indicator matched threat intel. Source: ${ioc.source}. Level: ${ioc.threatLevel}.`,
          severity: ioc.threatLevel === "critical" ? "critical" : ioc.threatLevel === "high" ? "high" : "medium",
          category: "threat_intelligence",
          sourceIp: ioc.type === "ip" ? ioc.value : null,
          mitreTactic: null,
        });
      }
    }

    // 4. Supporting logs (high severity, matching IPs)
    if (ips.size > 0) {
      const relatedLogs = await db.select().from(securityLogs)
        .where(and(
          eq(securityLogs.tenantId, tenantId),
          gte(securityLogs.timestamp, since),
          or(inArray(securityLogs.sourceIp, [...ips]), inArray(securityLogs.destinationIp, [...ips])),
          sql`COALESCE(${securityLogs.threatScore}, 0) >= 5`,
        ))
        .orderBy(desc(securityLogs.timestamp))
        .limit(50);

      for (const l of relatedLogs) {
        timeline.push({
          type: "log",
          id: l.id,
          timestamp: l.timestamp,
          title: `${l.source}: ${l.category || "event"}`,
          description: (l.message || "").substring(0, 300),
          severity: l.level === "error" ? "high" : l.level === "warn" ? "medium" : "low",
          category: l.category,
          sourceIp: l.sourceIp,
          mitreTactic: null,
        });
      }
    }

    // Sort entire timeline chronologically
    timeline.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

    // Build summary stats
    const summary = {
      totalEvents: timeline.length,
      alerts: timeline.filter((e: any) => e.type === "alert").length,
      anomalies: timeline.filter((e: any) => e.type === "anomaly").length,
      iocMatches: timeline.filter((e: any) => e.type === "ioc_match").length,
      logs: timeline.filter((e: any) => e.type === "log").length,
      entities: { ips: [...ips], users: [...users] },
      highestSeverity: timeline.some((e: any) => e.severity === "critical") ? "critical"
        : timeline.some((e: any) => e.severity === "high") ? "high"
        : timeline.some((e: any) => e.severity === "medium") ? "medium" : "low",
      timespan: timeline.length > 0 ? {
        start: timeline[timeline.length - 1].timestamp,
        end: timeline[0].timestamp,
      } : null,
    };

    res.json({ offense, timeline, summary });
  } catch (error: any) {
    log.error(`Unified timeline failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Timeline failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// OFFENSE EXPORT — Generate complete incident report as JSON
// ══════════════════════════════════════════════════════════════════════════════

router.get("/offenses/:id/export", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const offenseId = req.params.id;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

    const [offense] = await db.select().from(offenses)
      .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId)));
    if (!offense) return res.status(404).json({ error: "Offense not found" });

    // Pull all related data
    const linkedAlerts = await db.select().from(alerts)
      .where(and(eq(alerts.tenantId, tenantId), eq(alerts.offenseId, offenseId)))
      .limit(500);

    // Extract entities from offense
    const ips = new Set<string>();
    if (offense.source) ips.add(offense.source);
    const descIps = (offense.description || "").match(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g);
    if (descIps) descIps.forEach((ip: any) => ips.add(ip));

    let relatedAnomalies: any[] = [];
    let iocMatches: any[] = [];

    if (ips.size > 0) {
      const ipList = [...ips];
      relatedAnomalies = await db.select().from(uebaAnomalies)
        .where(and(
          eq(uebaAnomalies.tenantId, tenantId),
          inArray(uebaAnomalies.sourceIp, ipList),
        ))
        .limit(100);

      iocMatches = await db.select().from(iocEntries)
        .where(and(
          eq(iocEntries.tenantId, tenantId),
          eq(iocEntries.isActive, true),
          inArray(iocEntries.value, ipList),
        ))
        .limit(500);
    }

    const report = {
      reportType: "ExSIEM Incident Report",
      generatedAt: new Date().toISOString(),
      generatedBy: (req.user as any)?.claims?.sub || "system",
      tenant: tenantId,
      offense: {
        id: offense.id,
        title: offense.title,
        description: offense.description,
        severity: offense.severity,
        status: offense.status,
        riskScore: offense.riskScore,
        category: offense.category,
        firstSeen: offense.firstSeen,
        lastUpdated: offense.lastUpdated,
        assignedTo: offense.assignedTo,
        resolvedAt: offense.resolvedAt,
      },
      summary: {
        totalAlerts: linkedAlerts.length,
        relatedAnomalies: relatedAnomalies.length,
        iocMatches: iocMatches.length,
        affectedEntities: [...ips],
      },
      alerts: linkedAlerts.map((a: any) => ({
        id: a.id,
        title: a.title,
        description: a.description,
        severity: a.severity,
        status: a.status,
        category: a.category,
        sourceIp: a.sourceIp,
        createdAt: a.createdAt,
        mitreTechniques: a.mitreTechniqueIds,
      })),
      bladeAnomalies: relatedAnomalies.map((a: any) => ({
        id: a.id,
        type: a.anomalyType,
        category: a.anomalyCategory,
        severity: a.severity,
        description: a.description,
        sourceIp: a.sourceIp,
        baselineDeviation: a.baselineDeviation,
        detectedAt: a.detectedAt,
      })),
      threatIntelligence: iocMatches.map((i: any) => ({
        id: i.id,
        type: i.type,
        value: i.value,
        threatLevel: i.threatLevel,
        source: i.source,
        firstSeen: i.firstSeen,
        lastSeen: i.lastSeen,
      })),
      mitre: {
        tactics: [...new Set(relatedAnomalies.map((a: any) => a.anomalyCategory).filter(Boolean))],
        techniques: [...new Set(linkedAlerts.flatMap((a: any) => (a.mitreTechniqueIds as any) || []))],
      },
    };

    // Set headers for download
    const filename = `exsiem-incident-${offenseId.substring(0, 8)}-${new Date().toISOString().split("T")[0]}.json`;
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.json(report);
  } catch (error: any) {
    log.error(`Offense export failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Export failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// IOC ENRICHMENT — Lookup IP/domain in local threat intel + IOC database
// ══════════════════════════════════════════════════════════════════════════════

router.get("/enrich/:type/:value", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { type, value } = req.params;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    // Escape LIKE wildcards so user-supplied value is treated as a literal pattern
    const likeValue = value.replace(/[%_\\]/g, c => `\\${c}`);

    const result: any = {
      type,
      value,
      timestamp: new Date().toISOString(),
      enrichments: {} as any,
    };

    // 1. Check local IOC database
    const localIocs = await db.select().from(iocEntries)
      .where(and(
        eq(iocEntries.tenantId, tenantId),
        eq(iocEntries.value, value),
        eq(iocEntries.isActive, true),
      ))
      .limit(10);
    result.enrichments.localIocs = localIocs.map((i: any) => ({
      threatLevel: i.threatLevel,
      source: i.source,
      tags: i.tags,
      firstSeen: i.firstSeen,
    }));

    // 2. Count alerts associated with this value
    const alertsByValue = await db.select({ count: sql<number>`count(*)::int` }).from(alerts)
      .where(and(
        eq(alerts.tenantId, tenantId),
        ilike(alerts.description, `%${likeValue}%`),
      ));
    result.enrichments.alertCount = alertsByValue[0]?.count || 0;

    // 3. Find related BLADE anomalies (if it's an IP)
    if (type === "ip") {
      const anomalies = await db.select().from(uebaAnomalies)
        .where(and(
          eq(uebaAnomalies.tenantId, tenantId),
          eq(uebaAnomalies.sourceIp, value),
        ))
        .limit(10);
      result.enrichments.bladeAnomalies = anomalies.map((a: any) => ({
        type: a.anomalyType,
        severity: a.severity,
        detectedAt: a.detectedAt,
      }));
    }

    // 4. Risk score calculation
    let riskScore = 0;
    if (localIocs.length > 0) riskScore += 40;
    if (localIocs.some((i: any) => i.threatLevel === "critical")) riskScore += 30;
    if (localIocs.some((i: any) => i.threatLevel === "high")) riskScore += 20;
    if (result.enrichments.alertCount > 5) riskScore += 20;
    if (result.enrichments.bladeAnomalies?.length > 0) riskScore += 10;
    result.riskScore = Math.min(100, riskScore);
    result.verdict = riskScore >= 70 ? "malicious" : riskScore >= 40 ? "suspicious" : riskScore > 0 ? "low_risk" : "unknown";

    res.json(result);
  } catch (error: any) {
    log.error(`Enrichment failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Enrichment failed" });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
// IOC IMPORT FROM TEXT — Paste a list, auto-detect types, bulk insert
// ══════════════════════════════════════════════════════════════════════════════

router.post("/iocs/quick-import", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { text, source, threatLevel } = req.body;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    if (!text || typeof text !== "string") return res.status(400).json({ error: "text is required" });

    const lines = text.split(/[\n,;\s]+/).map((s: any) => s.trim()).filter(Boolean);

    // Pattern matchers for auto-detection
    const ipv4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    const sha256 = /^[a-f0-9]{64}$/i;
    const md5 = /^[a-f0-9]{32}$/i;
    const sha1 = /^[a-f0-9]{40}$/i;
    const domain = /^([a-z0-9-]+\.)+[a-z]{2,}$/i;
    const url = /^https?:\/\//i;
    const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    let imported = 0;
    let skipped = 0;
    const errors: string[] = [];

    for (const line of lines) {
      let type: string | null = null;
      if (ipv4.test(line)) type = "ip";
      else if (sha256.test(line)) type = "hash_sha256";
      else if (sha1.test(line)) type = "hash_sha1";
      else if (md5.test(line)) type = "hash_md5";
      else if (url.test(line)) type = "url";
      else if (email.test(line)) type = "email";
      else if (domain.test(line)) type = "domain";

      if (!type) {
        skipped++;
        continue;
      }

      try {
        await db.insert(iocEntries).values({
          tenantId,
          type,
          value: line,
          source: source || "quick-import",
          threatLevel: threatLevel || "medium",
          confidence: 75,
          isActive: true,
          firstSeen: new Date(),
          lastSeen: new Date(),
        } as any).onConflictDoNothing();
        imported++;
      } catch (e: any) {
        errors.push(`${line}: ${e.message}`);
      }
    }

    res.json({
      success: true,
      imported,
      skipped,
      total: lines.length,
      errors: errors.slice(0, 10),
    });
  } catch (error: any) {
    log.error(`Quick IOC import failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Import failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// DEMO SEEDER — Quick evaluation without setting up real log sources
// ══════════════════════════════════════════════════════════════════════════════

router.post("/demo/seed", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

    const { seedDemoData } = await import("../demoSeeder");
    const result = await seedDemoData({
      tenantId,
      scenario: req.body?.scenario || "all",
    });

    res.json({
      success: true,
      message: `Demo data seeded: ${result.scenarios.join(", ")}`,
      ...result,
    });
  } catch (error: any) {
    log.error(`Demo seed failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Demo seed failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// LOG SOURCE HEALTH — Detect silent sources (SOC failure mode #1)
// ══════════════════════════════════════════════════════════════════════════════

router.get("/log-sources/health", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

    const { logIngestionSources } = await import("@shared/schema");

    const sources = await db.select().from(logIngestionSources)
      .where(eq(logIngestionSources.tenantId, tenantId))
      .limit(1000);

    const now = Date.now();
    const silentThresholdMs = 15 * 60 * 1000;    // 15 min = silent warning
    const deadThresholdMs = 60 * 60 * 1000;      // 1 hour = dead

    const summary = {
      total: sources.length,
      active: 0,
      silent: 0,
      dead: 0,
      disabled: 0,
      errored: 0,
    };

    const health = sources.map((s: any) => {
      const lastSeen = s.lastEventAt ? new Date(s.lastEventAt).getTime() : 0;
      const silentForMs = lastSeen ? now - lastSeen : Infinity;

      let healthStatus: "active" | "silent" | "dead" | "disabled" | "error";
      if (!s.isEnabled) {
        healthStatus = "disabled";
        summary.disabled++;
      } else if (s.status === "error") {
        healthStatus = "error";
        summary.errored++;
      } else if (lastSeen === 0 || silentForMs >= deadThresholdMs) {
        healthStatus = "dead";
        summary.dead++;
      } else if (silentForMs >= silentThresholdMs) {
        healthStatus = "silent";
        summary.silent++;
      } else {
        healthStatus = "active";
        summary.active++;
      }

      return {
        id: s.id,
        name: s.name,
        sourceType: s.sourceType,
        healthStatus,
        lastEventAt: s.lastEventAt,
        silentForMs: silentForMs === Infinity ? null : silentForMs,
        silentForHuman: silentForMs === Infinity ? "never" :
          silentForMs < 60000 ? `${Math.round(silentForMs / 1000)}s` :
          silentForMs < 3600000 ? `${Math.round(silentForMs / 60000)}m` :
          silentForMs < 86400000 ? `${Math.round(silentForMs / 3600000)}h` :
          `${Math.round(silentForMs / 86400000)}d`,
        eventsReceived: s.eventsReceived || 0,
        eventsDropped: s.eventsDropped || 0,
        errorMessage: s.errorMessage,
      };
    });

    // Sort: unhealthy first
    const healthOrder: Record<string, number> = { dead: 0, error: 1, silent: 2, active: 3, disabled: 4 };
    health.sort((a: any, b: any) => (healthOrder[a.healthStatus] ?? 99) - (healthOrder[b.healthStatus] ?? 99));

    res.json({
      summary,
      sources: health,
      thresholds: {
        silentMinutes: silentThresholdMs / 60000,
        deadMinutes: deadThresholdMs / 60000,
      },
    });
  } catch (error: any) {
    log.error(`Source health check failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Health check failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// ENTITY PIVOT — Click an IP/user, see everything ExSIEM knows about it
// ══════════════════════════════════════════════════════════════════════════════

router.get("/entities/:type/:value/dossier", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const tenantId = (req as any).tenantId;
    const { type, value } = req.params;
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const likeValue = value.replace(/[%_\\]/g, c => `\\${c}`);

    const since = new Date(Date.now() - 30 * 24 * 3600000); // Last 30 days

    const dossier: any = {
      type,
      value,
      lookedUpAt: new Date().toISOString(),
    };

    if (type === "ip") {
      // All alerts where this IP was source or destination
      const relatedAlerts = await db.select().from(alerts)
        .where(and(
          eq(alerts.tenantId, tenantId),
          or(eq((alerts as any).sourceIp, value), eq((alerts as any).destinationIp, value), ilike(alerts.description, `%${likeValue}%`)),
        ))
        .orderBy(desc(alerts.createdAt))
        .limit(50);

      dossier.alerts = {
        total: relatedAlerts.length,
        bySeverity: {
          critical: relatedAlerts.filter((a: any) => a.severity === "critical").length,
          high: relatedAlerts.filter((a: any) => a.severity === "high").length,
          medium: relatedAlerts.filter((a: any) => a.severity === "medium").length,
          low: relatedAlerts.filter((a: any) => a.severity === "low").length,
        },
        recent: relatedAlerts.slice(0, 10).map((a: any) => ({
          id: a.id,
          title: a.title,
          severity: a.severity,
          createdAt: a.createdAt,
          offenseId: a.offenseId,
        })),
      };

      // Offenses linked via the alerts
      const offenseIds = [...new Set(relatedAlerts.map((a: any) => a.offenseId).filter(Boolean))] as string[];
      if (offenseIds.length > 0) {
        const relatedOffenses = await db.select().from(offenses)
          .where(and(
            eq(offenses.tenantId, tenantId),
            inArray(offenses.id, offenseIds),
          ))
          .limit(100);
        dossier.offenses = {
          total: relatedOffenses.length,
          list: relatedOffenses.map((o: any) => ({
            id: o.id,
            title: o.title,
            severity: o.severity,
            status: o.status,
            riskScore: o.riskScore,
          })),
        };
      } else {
        dossier.offenses = { total: 0, list: [] };
      }

      // BLADE anomalies
      const anomalies = await db.select().from(uebaAnomalies)
        .where(and(
          eq(uebaAnomalies.tenantId, tenantId),
          eq(uebaAnomalies.sourceIp, value),
          gte(uebaAnomalies.detectedAt, since),
        ))
        .orderBy(desc(uebaAnomalies.detectedAt))
        .limit(30);

      dossier.bladeAnomalies = {
        total: anomalies.length,
        byTactic: anomalies.reduce((acc: any, a: any) => {
          const tactic = a.anomalyCategory || "unknown";
          acc[tactic] = (acc[tactic] || 0) + 1;
          return acc;
        }, {}),
        recent: anomalies.slice(0, 10).map((a: any) => ({
          id: a.id,
          type: a.anomalyType,
          severity: a.severity,
          tactic: a.anomalyCategory,
          detectedAt: a.detectedAt,
        })),
      };

      // Threat intel matches
      const iocs = await db.select().from(iocEntries)
        .where(and(
          eq(iocEntries.tenantId, tenantId),
          eq(iocEntries.value, value),
          eq(iocEntries.isActive, true),
        ))
        .limit(10);

      dossier.threatIntel = {
        matched: iocs.length > 0,
        entries: iocs.map((i: any) => ({
          source: i.source,
          threatLevel: i.threatLevel,
          confidence: i.confidence,
          firstSeen: i.firstSeen,
          tags: i.tags,
        })),
      };

      // Log volume — how many logs involve this IP
      const [logCount] = await db.select({ count: sql<number>`count(*)::int` })
        .from(securityLogs)
        .where(and(
          eq(securityLogs.tenantId, tenantId),
          sql`(${securityLogs.sourceIp} = ${value} OR ${securityLogs.destinationIp} = ${value})`,
          gte(securityLogs.timestamp, since),
        ));

      dossier.logVolume = {
        total: logCount?.count || 0,
        timeRange: "30d",
      };

      // Risk score
      let riskScore = 0;
      if (dossier.threatIntel.matched) riskScore += 40;
      if (dossier.threatIntel.entries.some((i: any) => i.threatLevel === "critical")) riskScore += 20;
      if (dossier.alerts.bySeverity.critical > 0) riskScore += 20;
      if (dossier.alerts.bySeverity.high > 2) riskScore += 15;
      if (dossier.bladeAnomalies.total > 5) riskScore += 15;
      if (dossier.offenses.list.some((o: any) => o.severity === "critical")) riskScore += 10;
      dossier.riskScore = Math.min(100, riskScore);
      dossier.verdict = riskScore >= 70 ? "HIGH RISK" : riskScore >= 40 ? "SUSPICIOUS" : riskScore > 0 ? "LOW RISK" : "CLEAN";
    } else if (type === "user") {
      // User dossier
      const relatedAlerts = await db.select().from(alerts)
        .where(and(
          eq(alerts.tenantId, tenantId),
          ilike(alerts.description, `%${likeValue}%`),
        ))
        .orderBy(desc(alerts.createdAt))
        .limit(50);

      dossier.alerts = {
        total: relatedAlerts.length,
        recent: relatedAlerts.slice(0, 10).map((a: any) => ({
          id: a.id,
          title: a.title,
          severity: a.severity,
          createdAt: a.createdAt,
        })),
      };

      // User profile from UEBA
      const { uebaUserProfiles } = await import("@shared/schema");
      const [profile] = await db.select().from(uebaUserProfiles)
        .where(and(
          eq(uebaUserProfiles.tenantId, tenantId),
          eq(uebaUserProfiles.username, value),
        ));

      if (profile) {
        dossier.userProfile = {
          riskScore: profile.riskScore,
          riskLevel: profile.riskLevel,
          anomalyCount30Days: profile.anomalyCount30Days,
          lastAnomalyAt: profile.lastAnomalyAt,
        };
      }

      dossier.riskScore = profile?.riskScore || 0;
      dossier.verdict = dossier.riskScore >= 70 ? "HIGH RISK" : dossier.riskScore >= 40 ? "SUSPICIOUS" : "LOW RISK";
    }

    res.json(dossier);
  } catch (error: any) {
    log.error(`Entity dossier failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Dossier failed" });
  }
});


// ══════════════════════════════════════════════════════════════════════════════
// SECURE BACKUP — Encrypted backup/restore with passphrase protection
// ══════════════════════════════════════════════════════════════════════════════

router.post("/backups/secure/create", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    // Only admin role can create secure backups
    if (user?.role !== "admin" && user?.claims?.role !== "admin") {
      return res.status(403).json({ error: "Admin role required for secure backups" });
    }

    const { passphrase } = req.body;
    if (!passphrase || typeof passphrase !== "string" || passphrase.length < 12) {
      return res.status(400).json({
        error: "Passphrase required (minimum 12 characters). Store it securely — it cannot be recovered.",
      });
    }

    const { createSecureBackup } = await import("../secureBackupService");
    const metadata = await createSecureBackup(
      passphrase,
      user?.claims?.sub,
      (req as any).tenantId,
    );

    // Never return the passphrase
    res.json({
      success: metadata.status === "completed",
      backupId: metadata.id,
      timestamp: metadata.timestamp,
      totalRecords: metadata.totalRecords,
      sensitiveRecords: metadata.sensitiveRecords,
      sizeBytes: metadata.sizeBytes,
      tables: metadata.tables,
      warning: "Store your passphrase securely. It cannot be recovered and is required to restore this backup.",
    });
  } catch (error: any) {
    log.error(`Secure backup failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Backup failed" });
  }
});

router.get("/backups/secure/history", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    if (user?.role !== "admin" && user?.claims?.role !== "admin") {
      return res.status(403).json({ error: "Admin role required" });
    }

    const { getSecureBackupHistory } = await import("../secureBackupService");
    const history = await getSecureBackupHistory();

    // Strip verification hash and salt from public response
    const sanitized = history.map((h: any) => ({
      id: h.id,
      timestamp: h.timestamp,
      formatVersion: h.formatVersion,
      tables: h.tables,
      totalRecords: h.totalRecords,
      sensitiveRecords: h.sensitiveRecords,
      sizeBytes: h.sizeBytes,
      status: h.status,
      createdBy: h.createdBy,
    }));

    res.json({ backups: sanitized });
  } catch (error: any) {
    log.error(`Backup history fetch failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Failed to fetch backup history" });
  }
});

router.post("/backups/secure/verify", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    if (user?.role !== "admin" && user?.claims?.role !== "admin") {
      return res.status(403).json({ error: "Admin role required" });
    }

    const { backupId, passphrase } = req.body;
    if (!backupId || !passphrase) {
      return res.status(400).json({ error: "backupId and passphrase required" });
    }

    const { getSecureBackupHistory, verifyBackupPassphrase } = await import("../secureBackupService");
    const history = await getSecureBackupHistory();
    const backup = history.find((b: any) => b.id === backupId);
    if (!backup || !backup.storagePath) {
      return res.status(404).json({ error: "Backup not found" });
    }

    const result = await verifyBackupPassphrase(backup.storagePath, passphrase);
    res.json(result);
  } catch (error: any) {
    log.error(`Backup verification failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Verification failed" });
  }
});

router.delete("/backups/secure/:id", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
  try {
    const user: any = req.user;
    if (user?.role !== "admin" && user?.claims?.role !== "admin") {
      return res.status(403).json({ error: "Admin role required" });
    }

    const { deleteSecureBackup } = await import("../secureBackupService");
    const deleted = await deleteSecureBackup(req.params.id);
    if (!deleted) return res.status(404).json({ error: "Backup not found" });
    res.json({ success: true });
  } catch (error: any) {
    log.error(`Backup deletion failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    res.status(500).json({ error: "Deletion failed" });
  }
});

