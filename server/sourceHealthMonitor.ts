/**
 * ExSIEM Source Health Monitor
 *
 * Runs every 5 minutes. Checks all enabled log sources and creates alerts
 * when a source goes silent (no events in >15 min) or dead (>1 hour).
 *
 * This catches a critical SOC failure mode: an attacker disabling logging
 * on a compromised host, or a misconfigured forwarder silently failing.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { logIngestionSources, alerts } from "@shared/schema";
import { eq, and, isNotNull, ne, sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";
import { sweepParserDrift } from "./parserHealth";

const log = createChildLogger("source-health-monitor");

const CHECK_INTERVAL_MS = 5 * 60 * 1000;         // 5 minutes
const SILENT_THRESHOLD_MS = 15 * 60 * 1000;      // 15 min = silent warning
const DEAD_THRESHOLD_MS = 60 * 60 * 1000;        // 1 hour = dead alert

// Track sources we've already alerted on to avoid duplicate alerts
const alertedSources = new Map<string, { status: string; alertedAt: number }>();
const ALERT_COOLDOWN_MS = 60 * 60 * 1000; // Don't re-alert for 1 hour

let monitorTimer: NodeJS.Timeout | null = null;

async function checkSourceHealth(): Promise<void> {
  try {
    const enabledSources = await db.select().from(logIngestionSources)
      .where(and(
        eq(logIngestionSources.isEnabled, true),
        isNotNull(logIngestionSources.lastEventAt),
      ))
      .limit(5000);

    const now = Date.now();

    for (const source of enabledSources) {
      if (!source.lastEventAt) continue;
      const silentForMs = now - new Date(source.lastEventAt).getTime();

      let newStatus: "active" | "silent" | "dead" | null = null;
      if (silentForMs >= DEAD_THRESHOLD_MS) newStatus = "dead";
      else if (silentForMs >= SILENT_THRESHOLD_MS) newStatus = "silent";
      else newStatus = "active";

      const previous = alertedSources.get(source.id);
      // Alert on a genuine status TRANSITION (silent→dead is a real escalation) OR
      // when the cooldown has elapsed for the same status. AND-ing the cooldown in
      // suppressed the critical silent→dead escalation for ~15-20 min: the `silent`
      // alert set alertedAt, and the later `dead` transition — though a new status
      // — was blocked until now-alertedAt exceeded the 1h cooldown.
      const shouldAlert =
        (newStatus === "dead" || newStatus === "silent") &&
        (!previous || previous.status !== newStatus || now - previous.alertedAt > ALERT_COOLDOWN_MS);

      if (shouldAlert && newStatus !== "active") {
        const severity = newStatus === "dead" ? "critical" : "high";
        const humanTime = silentForMs < 3600000
          ? `${Math.round(silentForMs / 60000)} minutes`
          : `${(silentForMs / 3600000).toFixed(1)} hours`;
        const alertTitle = `Log Source ${newStatus === "dead" ? "DEAD" : "Silent"}: ${source.name}`;

        try {
          // Cross-node dedup: the in-memory alertedSources map is per-process, so
          // in a multi-node cluster each node would raise its own duplicate alert
          // (and a worker restart re-alerts every still-dead source). Skip if an
          // unresolved alert with this title already exists for the tenant within
          // the cooldown window.
          const existing = await db.select({ id: alerts.id }).from(alerts)
            .where(and(
              eq(alerts.tenantId, source.tenantId),
              eq(alerts.title, alertTitle),
              ne(alerts.status, "resolved"),
              sql`${alerts.createdAt} > NOW() - interval '1 hour'`,
            ))
            .limit(1);
          if (existing.length > 0) {
            alertedSources.set(source.id, { status: newStatus, alertedAt: now });
            continue;
          }

          await db.insert(alerts).values({
            tenantId: source.tenantId,
            title: alertTitle,
            description: `Log source "${source.name}" (${source.sourceType}) has not received any events for ${humanTime}. This may indicate: (1) attacker disabled logging on a compromised host, (2) forwarder misconfiguration or crash, (3) network connectivity issue, or (4) legitimate maintenance. Last event: ${source.lastEventAt?.toISOString()}.`,
            severity: severity as any,
            status: "new",
            category: "other",
            sourceLogIds: [],
            mitreTechniqueIds: ["T1562.006"], // Indicator Blocking
          } as any);

          alertedSources.set(source.id, { status: newStatus, alertedAt: now });

          log.warn(`Source ${source.name} is ${newStatus} (silent for ${humanTime})`, {
            sourceId: source.id,
            tenantId: source.tenantId,
            silentForMs,
          });

          // Broadcast to real-time dashboard
          wsManager.broadcastToTenant(source.tenantId, "alert_created", {
            title: `Log Source ${newStatus === "dead" ? "DEAD" : "Silent"}: ${source.name}`,
            severity,
          });
        } catch (err: any) {
          log.error(`Failed to create source health alert: ${err?.message ?? String(err)}`, { stack: err?.stack });
        }
      }

      // Clear alert tracking if source recovered
      if (newStatus === "active" && previous) {
        alertedSources.delete(source.id);
        log.info(`Source ${source.name} recovered`, { sourceId: source.id });
      }
    }

    // Cleanup stale entries in alertedSources (1+ day old)
    const dayAgo = now - 86400000;
    for (const [id, entry] of alertedSources) {
      if (entry.alertedAt < dayAgo) alertedSources.delete(id);
    }
  } catch (err: any) {
    const _cause = (err as any)?.cause?.message ?? '';
    log.error(`Source health check failed: ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
  }

  // ── Parse-drift sweep ──────────────────────────────────────────────────────
  // Liveness (above) catches a source going SILENT; this catches the sneakier
  // failure — the source keeps sending but we've silently stopped UNDERSTANDING
  // it (fallback-parse spike or dominant-parser flip after a firmware/config
  // change). Events keep flowing while field extraction and detection coverage
  // quietly evaporate — the classic legacy-SIEM misparse blind spot.
  try {
    const findings = sweepParserDrift();
    for (const f of findings) {
      if (!f.tenantId) continue; // can't attribute an alert without a tenant
      const alertTitle = f.kind === "fallback-spike"
        ? `Log Source Parse Degraded: ${f.source}`
        : `Log Source Parser Changed: ${f.source}`;
      // Cross-node dedup, same pattern as the liveness alerts above.
      const existing = await db.select({ id: alerts.id }).from(alerts)
        .where(and(
          eq(alerts.tenantId, f.tenantId),
          eq(alerts.title, alertTitle),
          ne(alerts.status, "resolved"),
          sql`${alerts.createdAt} > NOW() - interval '6 hours'`,
        ))
        .limit(1);
      if (existing.length > 0) continue;
      await db.insert(alerts).values({
        tenantId: f.tenantId,
        title: alertTitle,
        description: `Parse drift on log source "${f.source}": ${f.detail}`,
        severity: "high",
        status: "new",
        category: "other",
        sourceLogIds: [],
        mitreTechniqueIds: ["T1562.006"], // Indicator Blocking — same class as silent-source
      } as any);
      log.warn(`Parse drift alert raised for ${f.source} (${f.kind})`, { tenantId: f.tenantId });
      wsManager.broadcastToTenant(f.tenantId, "alert_created", { title: alertTitle, severity: "high" });
    }
  } catch (err: any) {
    log.error(`Parse-drift sweep failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

export function startSourceHealthMonitor(): void {
  if (monitorTimer) return;
  log.info(`Starting source health monitor (interval: ${CHECK_INTERVAL_MS / 60000}m, silent: ${SILENT_THRESHOLD_MS / 60000}m, dead: ${DEAD_THRESHOLD_MS / 60000}m)`);
  // First check after 2 min (let sources warm up)
  setTimeout(() => checkSourceHealth(), 2 * 60 * 1000).unref();
  monitorTimer = setInterval(() => checkSourceHealth(), CHECK_INTERVAL_MS);
  monitorTimer.unref();
}

export function stopSourceHealthMonitor(): void {
  if (monitorTimer) {
    clearInterval(monitorTimer);
    monitorTimer = null;
    log.info("Source health monitor stopped");
  }
}
