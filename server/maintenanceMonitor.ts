/**
 * Maintenance / operational health alerting.
 *
 * Commercial SIEMs alert well on *security* events but poorly on their own
 * *operational* health — a stalled ingest, a full disk, a dead database, an
 * unreachable ClickHouse. This engine periodically probes the platform's own
 * health and, on a state transition (healthy → problem, or problem → recovered),
 * opens/resolves a maintenance alert and pushes it to operators remotely via the
 * same notification channels + email used for security alerts.
 *
 * Design notes:
 *  - Alerts fire on TRANSITIONS only (open, escalate, resolve) — never every
 *    cycle — so channels don't get spammed. State lives in maintenance_alerts.
 *  - Platform-level: alerts go to operators (superadmin/admin users) — their
 *    tenants' notification channels + their emails — not to customer tenants.
 *  - Fail-safe: a probe that throws is caught; a notification error never stops
 *    the cycle; the table is created with CREATE TABLE IF NOT EXISTS.
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { clickhouse } from "./clickhouseClient";
import { storage } from "./storage";
import { sendNotificationToAllIntegrations } from "./integrationService";
import { sendMaintenanceAlertEmail } from "./emailService";

const log = createChildLogger("maintenance");

type Status = "ok" | "warning" | "critical";
interface ProbeResult { status: Status; title: string; message: string; details: Record<string, any> }
interface Probe { key: string; run: () => Promise<ProbeResult> }

let _ready = false;
export async function ensureMaintenanceTable(): Promise<void> {
  if (_ready) return;
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS maintenance_alerts (
        id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        check_key       TEXT NOT NULL,
        status          TEXT NOT NULL,            -- 'warning' | 'critical'
        title           TEXT NOT NULL,
        message         TEXT NOT NULL,
        details         JSONB NOT NULL DEFAULT '{}'::jsonb,
        first_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_seen       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        resolved_at     TIMESTAMPTZ,
        acknowledged_at TIMESTAMPTZ,
        acknowledged_by VARCHAR,
        created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )`);
    // One OPEN alert per check at a time.
    await db.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS idx_maint_open_key ON maintenance_alerts(check_key) WHERE resolved_at IS NULL`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_maint_created ON maintenance_alerts(created_at DESC)`);
    _ready = true;
  } catch (e: any) {
    log.warn(`ensureMaintenanceTable failed: ${e?.message ?? String(e)}`);
  }
}

// ── Probes ──────────────────────────────────────────────────────────────────

const PROBES: Probe[] = [
  {
    key: "database",
    run: async () => {
      try {
        await db.execute(sql`SELECT 1`);
        return { status: "ok", title: "Database", message: "PostgreSQL reachable", details: {} };
      } catch (e: any) {
        return { status: "critical", title: "Database unreachable", message: `PostgreSQL ping failed: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "clickhouse",
    run: async () => {
      if (!clickhouse.isEnabled) return { status: "ok", title: "ClickHouse", message: "Not configured", details: { enabled: false } };
      try {
        const alive = await clickhouse.ping();
        return alive
          ? { status: "ok", title: "ClickHouse", message: "Reachable", details: { enabled: true } }
          : { status: "critical", title: "ClickHouse unreachable", message: "ClickHouse ping returned false — warm-tier search and rollups are degraded", details: { enabled: true } };
      } catch (e: any) {
        return { status: "critical", title: "ClickHouse unreachable", message: `ClickHouse ping failed: ${e?.message ?? String(e)}`, details: { enabled: true } };
      }
    },
  },
  {
    key: "disk",
    run: async () => {
      try {
        const fsp = await import("fs");
        const st: any = await fsp.promises.statfs(process.cwd());
        const total = Number(st.blocks) * Number(st.bsize);
        const free = Number(st.bavail) * Number(st.bsize);
        const freePct = total > 0 ? (free / total) * 100 : 100;
        const freeGB = free / 1e9;
        const details = { freePct: Math.round(freePct), freeGB: Math.round(freeGB * 10) / 10, path: process.cwd() };
        if (freePct < 5 || freeGB < 1)
          return { status: "critical", title: "Disk almost full", message: `Only ${details.freePct}% free (${details.freeGB} GB) on ${details.path} — ingestion may stop soon`, details };
        if (freePct < 10 || freeGB < 5)
          return { status: "warning", title: "Disk space low", message: `${details.freePct}% free (${details.freeGB} GB) on ${details.path}`, details };
        return { status: "ok", title: "Disk", message: `${details.freePct}% free`, details };
      } catch (e: any) {
        // Can't measure → don't alert (fail safe to ok).
        return { status: "ok", title: "Disk", message: `statfs unavailable: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "ingestion",
    run: async () => {
      try {
        const cur: any = await db.execute(sql`SELECT COUNT(*)::int AS n FROM security_logs WHERE timestamp >= NOW() - INTERVAL '10 minutes'`);
        const prev: any = await db.execute(sql`SELECT COUNT(*)::int AS n FROM security_logs WHERE timestamp >= NOW() - INTERVAL '20 minutes' AND timestamp < NOW() - INTERVAL '10 minutes'`);
        const c = Number((cur.rows ?? [])[0]?.n ?? 0);
        const p = Number((prev.rows ?? [])[0]?.n ?? 0);
        const details = { last10m: c, prev10m: p };
        // Only alert if the platform WAS ingesting and then stopped — avoids
        // false alarms on quiet/new installs.
        if (p >= 10 && c === 0)
          return { status: "warning", title: "Log ingestion stalled", message: `No logs received platform-wide in the last 10 min (was ${p} in the prior 10 min)`, details };
        return { status: "ok", title: "Ingestion", message: `${c} logs in the last 10 min`, details };
      } catch (e: any) {
        return { status: "ok", title: "Ingestion", message: `probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
];

// ── Dispatch ────────────────────────────────────────────────────────────────

async function operatorTargets(): Promise<{ tenantIds: string[]; emails: string[] }> {
  try {
    const users = await storage.getAllUsers();
    const ops = (users as any[]).filter((u) => u.role === "superadmin" || u.role === "admin");
    const tenantIds = Array.from(new Set(ops.map((u) => u.tenantId).filter(Boolean))) as string[];
    const emails = Array.from(new Set(ops.map((u) => u.email).filter(Boolean))) as string[];
    return { tenantIds, emails };
  } catch {
    return { tenantIds: [], emails: [] };
  }
}

type Kind = "opened" | "escalated" | "resolved";

async function dispatch(a: { checkKey: string; status: Status; title: string; message: string; details: Record<string, any> }, kind: Kind): Promise<void> {
  try {
    const { tenantIds, emails } = await operatorTargets();
    const critical = a.status === "critical";
    const sev: "critical" | "high" | "medium" | "low" | "info" =
      kind === "resolved" ? "info" : critical ? "critical" : "medium";
    const prefix = kind === "resolved" ? "✅ Recovered" : kind === "escalated" ? "⏫ Escalated" : critical ? "⛔" : "⚠️";
    const title = `${prefix} Maintenance: ${a.title}`;
    const message = kind === "resolved" ? `Recovered — ${a.message}` : a.message;

    for (const t of tenantIds) {
      void sendNotificationToAllIntegrations(t, {
        title,
        message,
        severity: sev,
        source: "ExSIEM Maintenance",
        timestamp: new Date().toISOString(),
        metadata: { checkKey: a.checkKey, status: a.status, kind, ...a.details },
      }).catch(() => {});
    }
    if (emails.length) {
      void sendMaintenanceAlertEmail(emails, { checkKey: a.checkKey, status: a.status, title: a.title, message: a.message, kind }).catch(() => {});
    }
    log.info(`maintenance ${kind}: ${a.checkKey} (${a.status}) → ${tenantIds.length} tenant channel set(s), ${emails.length} email(s)`);
  } catch (e: any) {
    log.warn(`dispatch failed: ${e?.message ?? String(e)}`);
  }
}

// ── Reconcile loop ──────────────────────────────────────────────────────────

async function reconcile(r: ProbeResult & { key: string }): Promise<void> {
  const openRes: any = await db.execute(sql`SELECT id, status FROM maintenance_alerts WHERE check_key = ${r.key} AND resolved_at IS NULL LIMIT 1`);
  const open = (openRes.rows ?? [])[0];

  if (r.status === "ok") {
    if (open) {
      await db.execute(sql`UPDATE maintenance_alerts SET resolved_at = NOW(), last_seen = NOW() WHERE id = ${open.id}`);
      void dispatch({ checkKey: r.key, status: open.status as Status, title: r.title, message: r.message, details: r.details }, "resolved");
    }
    return;
  }

  // Problem state.
  if (!open) {
    await db.execute(sql`
      INSERT INTO maintenance_alerts (check_key, status, title, message, details)
      VALUES (${r.key}, ${r.status}, ${r.title}, ${r.message}, ${JSON.stringify(r.details)}::jsonb)
      ON CONFLICT DO NOTHING`);
    void dispatch({ checkKey: r.key, status: r.status, title: r.title, message: r.message, details: r.details }, "opened");
  } else {
    const escalated = open.status === "warning" && r.status === "critical";
    await db.execute(sql`
      UPDATE maintenance_alerts
      SET status = ${r.status}, title = ${r.title}, message = ${r.message},
          details = ${JSON.stringify(r.details)}::jsonb, last_seen = NOW()
      WHERE id = ${open.id}`);
    if (escalated) void dispatch({ checkKey: r.key, status: r.status, title: r.title, message: r.message, details: r.details }, "escalated");
  }
}

export async function runMaintenanceChecks(): Promise<void> {
  await ensureMaintenanceTable();
  for (const probe of PROBES) {
    let result: ProbeResult;
    try {
      result = await probe.run();
    } catch (e: any) {
      result = { status: "critical", title: `${probe.key} check failed`, message: `Probe threw: ${e?.message ?? String(e)}`, details: {} };
    }
    try {
      await reconcile({ key: probe.key, ...result });
    } catch (e: any) {
      log.warn(`reconcile(${probe.key}) failed: ${e?.message ?? String(e)}`);
    }
  }
}

let _timer: NodeJS.Timeout | null = null;
/** Start the maintenance monitor. Default: first run after 90s, then every 3 min. */
export function startMaintenanceMonitor(intervalMs = 3 * 60 * 1000): void {
  if (_timer) return;
  log.info(`Starting maintenance monitor (interval: ${Math.round(intervalMs / 1000)}s)`);
  const tick = () => { void runMaintenanceChecks(); };
  setTimeout(tick, 90_000);
  _timer = setInterval(tick, intervalMs);
}
