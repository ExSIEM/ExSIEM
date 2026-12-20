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
import { eq, and, ne, sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";
import { sweepParserDrift } from "./parserHealth";
import { readSourceClocks } from "./sourceClock";
import { probe, takeCapped } from "./sweepCoverage";

const log = createChildLogger("source-health-monitor");

// The monitor whose entire purpose is to notice a log source that went dark must
// not itself go dark on an arbitrary subset. One seeded tenant carries 300
// ingestion sources, so seventeen tenants cross this cap — and past it, sources
// were dropped from monitoring with no signal whatsoever: never silent, never
// dead, never alerted, exactly the blind spot this file exists to close.
const SOURCE_SWEEP_CAP = Math.max(100, parseInt(process.env.SOURCE_HEALTH_SOURCE_CAP ?? "5000", 10) || 5000);

const CHECK_INTERVAL_MS = 5 * 60 * 1000;         // 5 minutes
export const SILENT_THRESHOLD_MS = 15 * 60 * 1000;      // 15 min = silent warning
export const DEAD_THRESHOLD_MS = 60 * 60 * 1000;        // 1 hour = dead alert

// Track sources we've already alerted on to avoid duplicate alerts
const alertedSources = new Map<string, { status: string; alertedAt: number }>();
const ALERT_COOLDOWN_MS = 60 * 60 * 1000; // Don't re-alert for 1 hour

let monitorTimer: NodeJS.Timeout | null = null;

async function checkSourceHealth(): Promise<void> {
  try {
    const enabledSources = takeCapped(await db.select().from(logIngestionSources)
      .where(and(
        eq(logIngestionSources.isEnabled, true),
        // Respect an explicit operator PAUSE. The Log Sources page's Pause button
        // sets status='paused' and leaves is_enabled true, and batchLogWriter
        // already honours `status != 'paused'` — but this monitor ignored status
        // entirely, so a deliberately paused source kept raising a CRITICAL "Log
        // Source DEAD" alert every hour, forever. Alert fatigue on precisely the
        // alert class that must not be ignored.
        // IS DISTINCT FROM, not `!=`: `status` is nullable, and `NULL != 'paused'`
        // is NULL — a plain inequality would silently drop every null-status
        // source out of monitoring, re-creating the blind spot below.
        sql`${logIngestionSources.status} IS DISTINCT FROM 'paused'`,
      ))
      .limit(probe(SOURCE_SWEEP_CAP)),
      SOURCE_SWEEP_CAP, "source-health:enabled-sources", "log source");

    const now = Date.now();

    for (const source of enabledSources) {
      // A source that has NEVER delivered an event has lastEventAt = NULL. The
      // query used to require `lastEventAt IS NOT NULL`, so such a source was
      // permanently invisible: never silent, never dead, never alerted — no matter
      // how long it had been enabled. That is the single most common real
      // onboarding failure (a firewall or DC pointed at the wrong port/collector),
      // and the monitor that exists to catch a dark source said nothing about it
      // for its entire life. Fall back to createdAt as the clock, which also gives
      // a freshly-added source a natural grace period.
      const neverReported = !source.lastEventAt;
      const reference = source.lastEventAt ?? source.createdAt;
      if (!reference) continue;
      const silentForMs = now - new Date(reference).getTime();

      let newStatus: "active" | "silent" | "dead" | "never" | null = null;
      if (neverReported) {
        // Only escalate once it has been configured longer than the dead
        // threshold — below that it is still plausibly mid-onboarding, and
        // `null` means "no opinion yet" so it neither alerts nor counts as a
        // recovery.
        newStatus = silentForMs >= DEAD_THRESHOLD_MS ? "never" : null;
      } else if (silentForMs >= DEAD_THRESHOLD_MS) newStatus = "dead";
      else if (silentForMs >= SILENT_THRESHOLD_MS) newStatus = "silent";
      else newStatus = "active";
      if (newStatus === null) continue;

      const previous = alertedSources.get(source.id);
      // Alert on a genuine status TRANSITION (silent→dead is a real escalation) OR
      // when the cooldown has elapsed for the same status. AND-ing the cooldown in
      // suppressed the critical silent→dead escalation for ~15-20 min: the `silent`
      // alert set alertedAt, and the later `dead` transition — though a new status
      // — was blocked until now-alertedAt exceeded the 1h cooldown.
      const shouldAlert =
        (newStatus === "dead" || newStatus === "silent" || newStatus === "never") &&
        (!previous || previous.status !== newStatus || now - previous.alertedAt > ALERT_COOLDOWN_MS);

      if (shouldAlert && newStatus !== "active") {
        const severity = newStatus === "dead" ? "critical" : "high";
        const humanTime = silentForMs < 3600000
          ? `${Math.round(silentForMs / 60000)} minutes`
          : silentForMs < 86400000
            ? `${(silentForMs / 3600000).toFixed(1)} hours`
            : `${Math.round(silentForMs / 86400000)} days`;
        // A distinct title for the never-reported case: it is a different failure
        // with a different fix (the device was never sending, vs it stopped), it
        // must triage separately, and the cross-node dedup below keys on the title
        // so conflating them would let one suppress the other.
        const alertTitle = newStatus === "never"
          ? `Log Source Never Reported: ${source.name}`
          : `Log Source ${newStatus === "dead" ? "DEAD" : "Silent"}: ${source.name}`;
        const alertDescription = newStatus === "never"
          ? `Log source "${source.name}" (${source.sourceType}) has been enabled for ${humanTime} and has NEVER received a single event. This almost always means the source was never successfully onboarded: the device is pointed at the wrong collector/port, the forwarder was never started, or a firewall rule is dropping the traffic. Until it is fixed, every detection that depends on this source is silently uncovered. Configured: ${new Date(source.createdAt).toISOString()}.`
          : `Log source "${source.name}" (${source.sourceType}) has not received any events for ${humanTime}. This may indicate: (1) attacker disabled logging on a compromised host, (2) forwarder misconfiguration or crash, (3) network connectivity issue, or (4) legitimate maintenance. Last event: ${source.lastEventAt?.toISOString()}.`;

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
            description: alertDescription,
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
          // Reuse the same title the alert row carries — this was independently
          // rebuilt, so the dashboard toast and the stored alert could disagree.
          wsManager.broadcastToTenant(source.tenantId, "alert_created", { title: alertTitle, severity });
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
        : f.kind === "field-loss"
        ? `Log Source Stopped Extracting Fields: ${f.source}`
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
  // ── Clock sweep: a source whose event times disagree with arrival ──
  // Readings come from every worker through the source_clock table
  // (server/sourceClock.ts). One alert per source per day while it is wrong.
  try {
    for (const c of await readSourceClocks(null, true)) {
      if (c.applied) continue;   // an administrator has applied the correction: it is known, and handled
      const alertTitle = `Log Source Clock Wrong: ${c.source}`;
      const existing = await db.select({ id: alerts.id }).from(alerts)
        .where(and(eq(alerts.tenantId, c.tenantId), eq(alerts.title, alertTitle), ne(alerts.status, "resolved"), sql`${alerts.createdAt} > NOW() - interval '24 hours'`))
        .limit(1);
      if (existing.length > 0) continue;
      await db.insert(alerts).values({
        tenantId: c.tenantId, title: alertTitle,
        description: `${c.detail} Median difference ${c.offsetSeconds} s over ${c.samples} events. Until it is fixed, time-window correlation between this source and others is unreliable.`,
        severity: "medium", status: "new", category: "other", sourceLogIds: [], mitreTechniqueIds: ["T1070.006"], // Timestomp — same effect on the timeline, whatever the cause
      } as any);
      log.warn(`Clock alert raised for ${c.source} (${c.kind}, ${c.offsetSeconds}s)`, { tenantId: c.tenantId });
      wsManager.broadcastToTenant(c.tenantId, "alert_created", { title: alertTitle, severity: "medium" });
    }
  } catch (err: any) {
    log.error(`Clock sweep failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

/** Test-only entry point: run one health-check cycle against a real database. */
export const _checkSourceHealthForTest = checkSourceHealth;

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
