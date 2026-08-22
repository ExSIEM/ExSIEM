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
 *
 * #StumpIndustriesLLC;)
 */
import { db, pool } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { clickhouse } from "./clickhouseClient";
import { storage } from "./storage";
import { sendNotificationToAllIntegrations } from "./integrationService";
import { sendMaintenanceAlertEmail } from "./emailService";
import { getBackupHistory } from "./backupService";
import { getActiveLicense } from "./licenseService";

const log = createChildLogger("maintenance");

// "disabled" = an OPTIONAL component that is intentionally not configured. It is
// non-alerting (reconcile treats it like "ok"), but it is reported distinctly so
// the health UI doesn't show a green "OK" tile for something that isn't installed
// (an operator could otherwise believe cold-tier storage is active when it isn't).
// "unknown" = health could not be determined — either the probe itself FAILED,
// or it ran and found nothing to judge health from (the ingestion probe on a
// platform that has never received a single event: green there would assert a
// working log pipeline nobody has verified).
//
// Five probes used to return `status: "ok"` with a message like
// `probe error: …`. "ok" means verified healthy, and nothing downstream reads
// the message — reconcile takes the ok branch, no alert opens, and the health
// page renders green. A monitor whose probe is broken looked identical to a
// monitor reporting a healthy system, which is the single failure this file
// exists to prevent: the disk probe going blind is not evidence the disk is
// fine. "unknown" alerts at warning, because not knowing is a condition an
// operator must be told about, and it is distinct from "disabled" (an optional
// component intentionally off, which really is non-alerting).
type Status = "ok" | "warning" | "critical" | "disabled" | "unknown";
interface ProbeResult { status: Status; title: string; message: string; details: Record<string, any> }
interface Probe { key: string; label: string; run: () => Promise<ProbeResult> }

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
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS maintenance_check_config (
        check_key  TEXT PRIMARY KEY,
        enabled    BOOLEAN NOT NULL DEFAULT TRUE,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )`);
    _ready = true;
  } catch (e: any) {
    log.warn(`ensureMaintenanceTable failed: ${e?.message ?? String(e)}`);
  }
}

// ── Probes ──────────────────────────────────────────────────────────────────

const PROBES: Probe[] = [
  {
    key: "database",
    label: "Database connectivity",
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
    label: "ClickHouse connectivity",
    run: async () => {
      if (!clickhouse.isEnabled) return { status: "disabled", title: "ClickHouse", message: "Not configured — cold-tier log storage is OFF (Postgres serves all tiers). Set CLICKHOUSE_URL to enable.", details: { enabled: false } };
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
    label: "Disk space",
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
        // Can't measure. That is NOT "fail safe to ok": disk exhaustion is a
        // top cause of ingest outage, and a blind probe reporting green is how
        // it arrives unannounced.
        return { status: "unknown", title: "Disk check failed", message: `Cannot measure free space — statfs unavailable: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "ingestion",
    label: "Log ingestion",
    run: async () => {
      try {
        const cur: any = await db.execute(sql`SELECT COUNT(*)::int AS n FROM security_logs WHERE timestamp >= NOW() - INTERVAL '10 minutes'`);
        const prev: any = await db.execute(sql`SELECT COUNT(*)::int AS n FROM security_logs WHERE timestamp >= NOW() - INTERVAL '20 minutes' AND timestamp < NOW() - INTERVAL '10 minutes'`);
        const c = Number((cur.rows ?? [])[0]?.n ?? 0);
        const p = Number((prev.rows ?? [])[0]?.n ?? 0);
        const details: Record<string, unknown> = { last10m: c, prev10m: p };
        // Only alert if the platform WAS ingesting and then stopped — avoids
        // false alarms on quiet installs.
        if (p >= 10 && c === 0)
          return { status: "warning", title: "Log ingestion stalled", message: `No logs received platform-wide in the last 10 min (was ${p} in the prior 10 min)`, details };
        // "Quiet" and "never observed a single event" are not the same status.
        // A fresh install that has ingested nothing at all reported green here,
        // which told a new administrator their log sources were working before
        // any source had been connected. Only the empty-window case pays for
        // this extra query.
        if (c === 0 && p === 0) {
          const ever: any = await db.execute(sql`SELECT EXISTS (SELECT 1 FROM security_logs) AS present`);
          const present = Boolean((ever.rows ?? [])[0]?.present);
          details.everIngested = present;
          if (!present)
            return {
              status: "unknown",
              title: "No logs ever received",
              message: "No events have ever reached this platform — no log source is verified. Connect a source under Log Sources.",
              details,
            };
        }
        return { status: "ok", title: "Ingestion", message: `${c} logs in the last 10 min`, details };
      } catch (e: any) {
        return { status: "unknown", title: "Ingestion check failed", message: `Cannot tell whether logs are arriving — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "ai_failures",
    label: "AI model health",
    run: async () => {
      try {
        const r: any = await db.execute(sql`
          SELECT COUNT(*) FILTER (WHERE error IS NOT NULL)::int AS errs, COUNT(*)::int AS total
          FROM ai_inference_events WHERE created_at >= NOW() - INTERVAL '15 minutes'`);
        const row = (r.rows ?? [])[0] ?? {};
        const errs = Number(row.errs) || 0;
        const total = Number(row.total) || 0;
        const details = { errors: errs, total, windowMin: 15 };
        if (total >= 3 && errs / total >= 0.5)
          return { status: "warning", title: "AI model failures", message: `${errs}/${total} AI inferences failed in the last 15 min — check model endpoints / API keys`, details };
        return { status: "ok", title: "AI models", message: total ? `${total - errs}/${total} ok in last 15 min` : "no recent inferences", details };
      } catch (e: any) {
        // The old comment said ai_inference_events "may not exist yet". It is
        // declared in shared/schema.ts, so on any migrated install it does — a
        // throw here means something is actually wrong, not that the install is
        // young.
        return { status: "unknown", title: "AI model check failed", message: `Cannot tell whether inferences are failing — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "db_pool",
    label: "Database connection pool",
    run: async () => {
      try {
        const waiting = Number((pool as any)?.waitingCount ?? 0);
        const total = Number((pool as any)?.totalCount ?? 0);
        const details = { waiting, total };
        if (waiting >= 10)
          return { status: "warning", title: "Database pool saturated", message: `${waiting} queries waiting for a DB connection (pool size ${total}) — queries may be slow`, details };
        return { status: "ok", title: "Database pool", message: `${waiting} waiting / ${total} open`, details };
      } catch (e: any) {
        return { status: "unknown", title: "Database pool check failed", message: `Cannot read pool saturation — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "backups",
    label: "Database backups",
    run: async () => {
      try {
        const history = await getBackupHistory();
        if (!Array.isArray(history) || history.length === 0)
          return { status: "ok", title: "Backups", message: "No backups recorded yet", details: {} };
        const byNewest = (a: any, b: any) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
        const latest: any = history.slice().sort(byNewest)[0];
        const ageH = (Date.now() - new Date(latest.timestamp).getTime()) / 3_600_000;
        const details = { latestStatus: latest.status, latestAt: latest.timestamp, ageHours: Math.round(ageH) };
        if (latest.status === "failed")
          return { status: "warning", title: "Backup failed", message: `The most recent database backup failed (${new Date(latest.timestamp).toLocaleString()})`, details };
        const lastGood: any = history.filter((b: any) => b.status === "completed").sort(byNewest)[0];
        if (lastGood) {
          const goodAgeH = (Date.now() - new Date(lastGood.timestamp).getTime()) / 3_600_000;
          if (goodAgeH > 48)
            return { status: "warning", title: "Backup overdue", message: `No successful backup in ${Math.round(goodAgeH)}h`, details: { ...details, lastGoodAt: lastGood.timestamp } };
        }
        return { status: "ok", title: "Backups", message: `Last backup ${latest.status} ${Math.round(ageH)}h ago`, details };
      } catch (e: any) {
        return { status: "unknown", title: "Backup check failed", message: `Cannot tell whether backups are running — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "license",
    label: "License",
    run: async () => {
      try {
        const lic = await getActiveLicense();
        if (!lic || lic.type === "none" || !lic.expiresAt)
          return { status: "ok", title: "License", message: lic?.expiresAt ? "valid" : "perpetual or unlicensed", details: { type: lic?.type ?? "none" } };
        const daysLeft = (lic.expiresAt.getTime() - Date.now()) / 86_400_000;
        const details = { type: lic.type, expiresAt: lic.expiresAt.toISOString(), daysLeft: Math.round(daysLeft) };
        if (!lic.valid || daysLeft <= 0)
          return { status: "critical", title: "License expired", message: `License expired on ${lic.expiresAt.toLocaleDateString()}`, details };
        if (daysLeft <= 14)
          return { status: "warning", title: "License expiring soon", message: `License expires in ${Math.ceil(daysLeft)} day(s) (${lic.expiresAt.toLocaleDateString()})`, details };
        return { status: "ok", title: "License", message: `valid, ${Math.round(daysLeft)} days left`, details };
      } catch (e: any) {
        // The sixth instance of the defect the five above were fixed for, missed
        // because that sweep matched on the wording `probe error:` and this one
        // said `probe skipped:`. An unlicensed install does NOT reach here —
        // getActiveLicense swallows its own DB error and returns type "none",
        // which the ok path above handles by name — so anything that throws out
        // to this block is a probe that could not determine license state at all.
        return { status: "unknown", title: "License check failed", message: `Cannot tell whether the license is valid — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "certificate",
    label: "TLS certificate",
    run: async () => {
      const certPath = process.env.SSL_CERT_PATH;
      if (!certPath)
        // Say the assumption out loud. This probe cannot see a reverse proxy, so
        // "no SSL_CERT_PATH" means only that this process is not terminating TLS
        // — on a local first-run install nothing is terminating it at all.
        return { status: "ok", title: "TLS certificate", message: "No SSL_CERT_PATH set — this process is not terminating TLS. Assumed terminated upstream (not verified from here).", details: { configured: false } };
      try {
        const fsp = await import("fs");
        const cryptoMod = await import("crypto");
        const pem = await fsp.promises.readFile(certPath, "utf8");
        const x509 = new (cryptoMod as any).X509Certificate(pem);
        const validTo = new Date(x509.validTo);
        const daysLeft = (validTo.getTime() - Date.now()) / 86_400_000;
        const details = { subject: x509.subject, validTo: validTo.toISOString(), daysLeft: Math.round(daysLeft), path: certPath };
        if (daysLeft <= 0)
          return { status: "critical", title: "TLS certificate expired", message: `Certificate expired on ${validTo.toLocaleDateString()}`, details };
        if (daysLeft <= 14)
          return { status: "warning", title: "TLS certificate expiring", message: `Certificate expires in ${Math.ceil(daysLeft)} day(s) (${validTo.toLocaleDateString()})`, details };
        return { status: "ok", title: "TLS certificate", message: `valid, ${Math.round(daysLeft)} days left`, details };
      } catch (e: any) {
        // SSL_CERT_PATH is explicitly set, so the operator INTENDS TLS termination
        // here — a missing/unreadable cert is a real problem, not a "probe skipped".
        // Returning ok here made the health badge green while the card said "no
        // certificate installed" (a false-OK that hides a broken TLS config).
        if (e?.code === "ENOENT")
          return { status: "critical", title: "TLS certificate missing",
                   message: `SSL_CERT_PATH is set to ${certPath} but no certificate is present there`,
                   details: { configured: true, path: certPath } };
        return { status: "warning", title: "TLS certificate unreadable",
                 message: `Could not read certificate at ${certPath}: ${e?.message ?? String(e)}`,
                 details: { path: certPath } };
      }
    },
  },
];

/** The set of checks this engine runs (for the System Health UI). */
export const MAINTENANCE_CHECKS = PROBES.map((p) => ({ key: p.key, label: p.label }));

// ── Dispatch ────────────────────────────────────────────────────────────────

async function operatorTargets(): Promise<{ tenantIds: string[]; emails: string[] }> {
  try {
    const users = await storage.getAllUsers();
    // Platform maintenance alerts carry platform-internal operational detail
    // (absolute install paths, TLS cert subject/CN, DB/ClickHouse health,
    // license + backup status). Only `superadmin` is a cross-tenant platform
    // operator (rbac.ts); `admin` is per-tenant, so including admins would leak
    // shared-infrastructure detail to individual customer tenants in a
    // multi-tenant deployment. Target true platform operators only.
    // Exclude DEACTIVATED operators. getAllUsers applies no isActive filter, and
    // deactivating a user (isActive=false) is meant to cut off all access — but an
    // offboarded superadmin was still emailed every maintenance/escalation alert
    // and had it pushed to their tenant's channels, leaking the platform-internal
    // detail above (install paths, TLS CN, DB/license/backup status) to an account
    // that was intentionally shut out. `!== false` matches how auth rejects a
    // deactivated account (isActive === false), leaving legacy NULL rows included.
    const ops = (users as any[]).filter((u) => u.role === "superadmin" && u.isActive !== false);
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

async function reconcile(r0: ProbeResult & { key: string }): Promise<void> {
  // "unknown" (the probe failed) is ALERTING. It is persisted at warning
  // severity because that is the vocabulary maintenance_alerts.status and the
  // health page already understand — inventing a fifth badge would leave the
  // condition unrendered, which is the problem being fixed. The title carries
  // "check failed", so the operator can tell "this is unhealthy" from "we cannot
  // tell whether this is healthy".
  const r: ProbeResult & { key: string } =
    r0.status === "unknown" ? { ...r0, status: "warning" as Status } : r0;
  const openRes: any = await db.execute(sql`SELECT id, status FROM maintenance_alerts WHERE check_key = ${r.key} AND resolved_at IS NULL LIMIT 1`);
  const open = (openRes.rows ?? [])[0];

  // "disabled" (optional component intentionally off) is non-alerting, exactly
  // like "ok" — it never opens an alert and resolves any that was open.
  if (r.status === "ok" || r.status === "disabled") {
    if (open) {
      // Make the resolve UPDATE authoritative for dispatch (same multi-node race
      // as the opened path): only the node whose UPDATE actually flips
      // resolved_at from NULL wins the RETURNING row and dispatches, so the
      // recovery notification isn't sent once per cluster node.
      const upd: any = await db.execute(sql`
        UPDATE maintenance_alerts SET resolved_at = NOW(), last_seen = NOW()
        WHERE id = ${open.id} AND resolved_at IS NULL
        RETURNING id`);
      if ((upd.rows ?? []).length > 0) {
        void dispatch({ checkKey: r.key, status: open.status as Status, title: r.title, message: r.message, details: r.details }, "resolved");
      }
    }
    return;
  }

  // Problem state.
  if (!open) {
    // Make the INSERT authoritative for dispatch: in a multi-node cluster
    // sharing one Postgres, several leader workers can each read "no open
    // alert" and race to INSERT. The unique index lets exactly one win; only
    // that winner gets a row back from RETURNING, so only it notifies. Without
    // this every racing node would send a duplicate "opened" alert.
    const ins: any = await db.execute(sql`
      INSERT INTO maintenance_alerts (check_key, status, title, message, details)
      VALUES (${r.key}, ${r.status}, ${r.title}, ${r.message}, ${JSON.stringify(r.details)}::jsonb)
      ON CONFLICT DO NOTHING
      RETURNING id`);
    const won = (ins.rows ?? []).length > 0;
    if (won) {
      void dispatch({ checkKey: r.key, status: r.status, title: r.title, message: r.message, details: r.details }, "opened");
    }
  } else {
    const escalated = open.status === "warning" && r.status === "critical";
    // On escalation, gate the UPDATE on the pre-transition status so exactly one
    // node flips warning→critical and dispatches; the losing nodes' UPDATE
    // matches no row (status already critical) and returns nothing. Non-escalation
    // updates (status refresh / last_seen touch) never dispatch, so they don't
    // need the guard and run unconditionally.
    if (escalated) {
      const upd: any = await db.execute(sql`
        UPDATE maintenance_alerts
        SET status = ${r.status}, title = ${r.title}, message = ${r.message},
            details = ${JSON.stringify(r.details)}::jsonb, last_seen = NOW()
        WHERE id = ${open.id} AND status = 'warning'
        RETURNING id`);
      if ((upd.rows ?? []).length > 0) {
        void dispatch({ checkKey: r.key, status: r.status, title: r.title, message: r.message, details: r.details }, "escalated");
      }
    } else {
      await db.execute(sql`
        UPDATE maintenance_alerts
        SET status = ${r.status}, title = ${r.title}, message = ${r.message},
            details = ${JSON.stringify(r.details)}::jsonb, last_seen = NOW()
        WHERE id = ${open.id}`);
    }
  }
}

/** Per-check enabled map (defaults to enabled for any check without a row). */
export async function getCheckConfig(): Promise<Record<string, boolean>> {
  await ensureMaintenanceTable();
  const out: Record<string, boolean> = {};
  for (const c of MAINTENANCE_CHECKS) out[c.key] = true;
  try {
    const r: any = await db.execute(sql`SELECT check_key, enabled FROM maintenance_check_config`);
    for (const row of (r.rows ?? [])) out[row.check_key] = !!row.enabled;
  } catch (e: any) {
    log.warn(`getCheckConfig failed: ${e?.message ?? String(e)}`);
  }
  return out;
}

/** Enable/disable a check. Disabling resolves any open alert for it. */
export async function setCheckEnabled(key: string, enabled: boolean): Promise<void> {
  if (!MAINTENANCE_CHECKS.some((c) => c.key === key)) return;
  await ensureMaintenanceTable();
  try {
    await db.execute(sql`
      INSERT INTO maintenance_check_config (check_key, enabled, updated_at)
      VALUES (${key}, ${enabled}, NOW())
      ON CONFLICT (check_key) DO UPDATE SET enabled = ${enabled}, updated_at = NOW()`);
    if (!enabled) {
      await db.execute(sql`UPDATE maintenance_alerts SET resolved_at = NOW(), last_seen = NOW() WHERE check_key = ${key} AND resolved_at IS NULL`);
    }
  } catch (e: any) {
    log.warn(`setCheckEnabled failed: ${e?.message ?? String(e)}`);
  }
}

export async function runMaintenanceChecks(): Promise<void> {
  await ensureMaintenanceTable();
  const cfg = await getCheckConfig();
  for (const probe of PROBES) {
    if (cfg[probe.key] === false) continue; // muted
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
let _firstRunTimer: NodeJS.Timeout | null = null;
/** Start the maintenance monitor. Default: first run after 90s, then every 3 min. */
export function startMaintenanceMonitor(intervalMs = 3 * 60 * 1000): void {
  if (_timer) return;
  log.info(`Starting maintenance monitor (interval: ${Math.round(intervalMs / 1000)}s)`);
  const tick = () => { void runMaintenanceChecks(); };
  // unref both timers so they never keep the event loop alive on their own —
  // matches every sibling scheduler (rollupRefresher, node health monitor).
  _firstRunTimer = setTimeout(tick, 90_000);
  _firstRunTimer.unref();
  _timer = setInterval(tick, intervalMs);
  _timer.unref();
}

/** Stop the maintenance monitor (graceful shutdown / tests). */
export function stopMaintenanceMonitor(): void {
  if (_firstRunTimer) { clearTimeout(_firstRunTimer); _firstRunTimer = null; }
  if (_timer) { clearInterval(_timer); _timer = null; }
}
