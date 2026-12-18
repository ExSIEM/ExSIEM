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
import { resolveCertPaths } from "./tlsCert";
import { getCodeSigningSummary, getInternalCa, summarise } from "./certificates";
import { existsSync } from "fs";

const log = createChildLogger("maintenance");

// THE VOCABULARY. Every one of these is a different answer to "is this healthy?",
// and collapsing any of them into "ok" is how a clean install claims to be
// production-ready:
//
//   ok            VERIFIED OPERATING CAPABILITY. The probe measured the thing
//                 working. Not "we found no evidence it is broken" — evidence it
//                 works. This is the only status that earns a green tile.
//   not_verified  The capability is expected here but has NEVER been
//                 demonstrated: no log has ever been ingested, no backup has
//                 ever been taken, no inference has ever run. Non-alerting (an
//                 install on its first day is not broken), but it is emphatically
//                 not "healthy" — nothing has proven it works.
//   disabled      An OPTIONAL component intentionally not configured here
//                 (ClickHouse cold tier, externally-terminated TLS). Non-alerting.
//   warning       Measured, and degraded.
//   critical      Measured, and broken.
//   unknown       The probe itself FAILED, so health could not be determined.
//                 Alerting at warning: not knowing is a condition an operator
//                 must be told about.
//
// The history behind each of the three non-"ok" green-adjacent states:
//
//   "unknown" — five probes used to return `status: "ok"` with a message like
//   `probe error: …`. Nothing downstream reads the message, so a monitor whose
//   probe was broken looked identical to a monitor reporting a healthy system.
//   The disk probe going blind is not evidence the disk is fine.
//
//   "disabled" — a green "OK" tile for something that is not installed lets an
//   operator believe cold-tier storage is active when it isn't.
//
//   "not_verified" — a clean Build 60 deployment with zero EPS, no AI model, no
//   ClickHouse and no TLS certificate reported "All systems healthy", with
//   ingestion, AI, backups and TLS all listed OK, before and after an explicit
//   Run checks now. Every one of those probes was reporting the absence of
//   evidence as evidence of health: `0 logs in the last 10 min` is "ok" because
//   the stall rule needs prior traffic to compare against; `no backups recorded
//   yet` is "ok" because there is no failed backup to find; `no recent
//   inferences` is "ok" because zero of zero inferences errored. Process and
//   database liveness were being presented as deployment readiness. A probe that
//   has measured nothing must say so.
type Status = "ok" | "not_verified" | "warning" | "critical" | "disabled" | "unknown";
/** Statuses that open no alert. They are still not "healthy" — see above. */
const NON_ALERTING: ReadonlySet<Status> = new Set<Status>(["ok", "not_verified", "disabled"]);
/** The only status that means a capability was measured working. */
export const isVerified = (s: Status | string): boolean => s === "ok";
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
    // The LAST RESULT of every probe, alerting or not.
    //
    // maintenance_alerts only ever held problems, so the System Health page had
    // no way to ask "did this check pass, or did it just not fail?" — it derived
    // each tile from "is there an open alert for this key", which renders a green
    // OK for ok, not_verified and disabled alike. That is the whole bug: the
    // green tile was the absence of a row, not the presence of evidence.
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS maintenance_check_state (
        check_key  TEXT PRIMARY KEY,
        status     TEXT NOT NULL,
        title      TEXT NOT NULL,
        message    TEXT NOT NULL,
        details    JSONB NOT NULL DEFAULT '{}'::jsonb,
        checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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
    // A database in SQL_ASCII, or in UTF8 with the C character classes, does
    // not fold the case of non-ASCII letters: lower('Ü') stays 'Ü', so a
    // case-insensitive search for an accented or non-Latin term misses events
    // that contain it — silently, with nothing in any log. install.sh now creates
    // UTF8 / C.UTF-8; an install made before, on a server with no
    // locale set, is SQL_ASCII and stays so until it is moved (DEPLOYMENT.md).
    key: "database_encoding",
    label: "Database character encoding",
    run: async () => {
      try {
        const r: any = await db.execute(sql`SELECT current_setting('server_encoding') AS enc, (SELECT datctype FROM pg_database WHERE datname = current_database()) AS ctype`);
        const row = (r?.rows ?? r)?.[0] ?? {};
        const enc = String(row.enc ?? "");
        const ctype = String(row.ctype ?? "");
        const details = { encoding: enc, lcCtype: ctype };
        const howTo = "Move it to a UTF8 database: DEPLOYMENT.md → Troubleshooting → Database encoding.";
        if (enc !== "UTF8") {
          return { status: "warning", title: `Database is ${enc || "not UTF8"}`, message: `Searches for accented or non-Latin text can miss events: PostgreSQL does not fold the case of non-ASCII letters in a ${enc} database. ${howTo}`, details };
        }
        if (/^(C|POSIX)$/i.test(ctype)) {
          return { status: "warning", title: "Database folds only ASCII case", message: `The database is UTF8, so every character is stored correctly, but its character classes are ${ctype}: case-insensitive search matches non-ASCII letters only in their exact case. ${howTo}`, details };
        }
        return { status: "ok", title: "Database encoding", message: `UTF8 (${ctype})`, details };
      } catch (e: any) {
        return { status: "unknown", title: "Database encoding not checked", message: `Could not read the encoding: ${e?.message ?? String(e)}`, details: {} };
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
        if (c > 0)
          return { status: "ok", title: "Ingestion", message: `${c} logs in the last 10 min`, details };

        // "Quiet", "quiet for a long time" and "never observed a single event"
        // are three different answers, and only the empty window pays for the
        // extra query that tells them apart.
        //
        // A fresh install that has ingested nothing at all reported green here,
        // which told a new administrator their log sources were working before
        // any source had been connected. But a low-volume install with a real
        // event this morning is not unproven either — ten minutes is too short a
        // sample to conclude anything from on its own, so the evidence window is
        // 24 hours: one event inside it is proof the path works; none, ever, is
        // proof of nothing.
        const ever: any = await db.execute(sql`SELECT timestamp AS last_at FROM security_logs ORDER BY timestamp DESC LIMIT 1`);
        const lastAtRaw = (ever.rows ?? [])[0]?.last_at ?? null;
        const lastAt = lastAtRaw ? new Date(lastAtRaw) : null;
        const ageH = lastAt ? (Date.now() - lastAt.getTime()) / 3_600_000 : null;
        details.lastEventAt = lastAt ? lastAt.toISOString() : null;
        details.everIngested = lastAt !== null;
        if (lastAt && ageH !== null && ageH <= 24)
          return { status: "ok", title: "Ingestion", message: `quiet now; last event ${ageH < 1 ? `${Math.round(ageH * 60)} min` : `${Math.round(ageH)}h`} ago`, details };
        if (lastAt)
          return { status: "not_verified", title: "Ingestion unproven", message: `No logs in the last 10 min and none in the last 24h — the most recent event was ${Math.round(ageH ?? 0)}h ago. The ingestion path is not currently demonstrated.`, details };
        return { status: "not_verified", title: "No logs ever received", message: "No event has ever reached this platform — no log source is verified. Connect a source under Log Sources; a source's built-in test event proves the transport, not the source.", details };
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
        if (total > 0)
          return { status: "ok", title: "AI models", message: `${total - errs}/${total} ok in last 15 min`, details };

        // Zero inferences. That is not "AI is healthy" — it is either no model at
        // all, or a configured model that has never been asked anything. The
        // deployment that reported "AI model health: OK" with no endpoint
        // configured was reading zero-of-zero-errored as a pass.
        const m: any = await db.execute(sql`SELECT COUNT(*)::int AS n FROM ai_models WHERE is_enabled = TRUE`);
        const enabled = Number((m.rows ?? [])[0]?.n) || 0;
        if (enabled === 0)
          return { status: "disabled", title: "AI models", message: "No AI model is configured or enabled — AI triage, narrative and natural-language search fall back to deterministic paths.", details: { ...details, enabledModels: 0 } };
        const evr: any = await db.execute(sql`SELECT MAX(created_at) AS last_at FROM ai_inference_events`);
        const lastAt = (evr.rows ?? [])[0]?.last_at ?? null;
        return { status: "not_verified", title: "AI models unproven", message: lastAt
          ? `${enabled} model(s) enabled but no inference in the last 15 min (most recent ${new Date(lastAt).toLocaleString()}). Endpoint reachability is not currently demonstrated.`
          : `${enabled} model(s) enabled but no inference has ever run — the endpoint has never been exercised.`, details: { ...details, enabledModels: enabled, lastInferenceAt: lastAt } };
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
          // "No backups recorded yet" is the definition of unproven recovery. It
          // was reported OK, so a deployment with no backup at all showed a green
          // tile next to a green "All systems healthy".
          return { status: "not_verified", title: "Backups unproven", message: "No backup has ever been taken — recovery is undemonstrated. Take one and validate a restore before go-live.", details: { backupCount: 0 } };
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
      // SSL_CERT_PATH when set; otherwise the default path nginx serves and
      // System → Certificates writes (tlsCert.resolveCertPaths). install.sh never
      // sets SSL_CERT_PATH, so reading only the variable left the certificate a
      // default install actually serves unwatched: "disabled" until it expired.
      const defaultPath = resolveCertPaths().certPath;
      const certPath = process.env.SSL_CERT_PATH || (existsSync(defaultPath) ? defaultPath : undefined);
      if (!certPath)
        // "TLS terminated externally" is an assumption, not a measurement — this
        // probe cannot see a reverse proxy, and on a local first-run install
        // nothing is terminating TLS at all. Reporting it OK is how the health
        // page showed a green TLS tile on the same screen that said "No
        // certificate installed". Saying the assumption out loud is necessary
        // but not sufficient: an operator reads the badge, not the sentence. It
        // is genuinely non-alerting (terminating upstream is a legitimate
        // topology), so it is "not configured", which is neither a fault nor a
        // green tile.
        return { status: "disabled", title: "TLS certificate", message: `SSL_CERT_PATH is not set and there is no certificate at ${defaultPath} — this process is not terminating TLS. If it is terminated upstream, verify it there; this check cannot.`, details: { configured: false } };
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
  // ── The internal CA and the code-signing certificate (System → Certificates) ──
  // Both have fixed lifetimes (10 and 3 years) and nothing renews them on its
  // own. The CA warns 90 days out: replacing it means redeploying trust to every
  // machine. The code-signing certificate warns 30 days out: re-issuing it is
  // one click, but installers signed after it expires are rejected by Windows.
  {
    key: "signing_certificates",
    label: "Internal CA and installer signing",
    run: async () => {
      try {
        const [ca, signing] = await Promise.all([getInternalCa(), getCodeSigningSummary()]);
        if (!ca && !signing)
          return { status: "disabled", title: "Internal CA and installer signing", message: "No internal CA or code-signing certificate on this server (System → Certificates).", details: { configured: false } };
        type Verdict = { status: Status; text: string };
        const judge = (what: string, daysLeft: number, notAfter: string, warnDays: number, expired: string): Verdict => {
          const on = new Date(notAfter).toLocaleDateString();
          if (daysLeft < 0) return { status: "critical", text: `${what} expired on ${on} — ${expired}` };
          if (daysLeft <= warnDays) return { status: "warning", text: `${what} expires in ${daysLeft} day(s) (${on})` };
          return { status: "ok", text: `${what} is valid, ${daysLeft} days left` };
        };
        const verdicts: Verdict[] = [];
        const details: Record<string, any> = {};
        if (ca) {
          const c = summarise(ca.certPem);
          details.internalCa = { notAfter: c.notAfter, daysLeft: c.daysLeft };
          verdicts.push(judge("The internal CA", c.daysLeft, c.notAfter, 90, "certificates it issued no longer validate"));
        }
        if (signing) {
          const c = signing.summary;
          details.codeSigning = { source: signing.source, notAfter: c.notAfter, daysLeft: c.daysLeft };
          verdicts.push(judge("The code-signing certificate", c.daysLeft, c.notAfter, 30, "Windows rejects installers signed with it"));
        }
        const rank: Record<string, number> = { ok: 0, warning: 1, critical: 2 };
        const worst = verdicts.reduce((a, v) => (rank[v.status] > rank[a.status] ? v : a)).status;
        const message = verdicts.map((v) => v.text).join("; ") + (worst === "ok" ? "" : ". Renew in System → Certificates.");
        const title = worst === "critical" ? "Certificate expired" : worst === "warning" ? "Certificate expiring" : "Internal CA and installer signing";
        return { status: worst, title, message, details };
      } catch (e: any) {
        return { status: "unknown", title: "Certificate check failed", message: `Cannot tell whether the internal CA or code-signing certificate is valid — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  // ── Does this server need to grow? (server/growthAdvisor.ts) ──────────────
  // Three checks over the node's last hour. "Grow now" is a warning — an alert,
  // sent the way every other one is. "Getting tight" and "has room" are both
  // ok, with the measurement in the message. Fewer than fifteen minutes of
  // measurements is not_verified: a server that has just started has not shown
  // that it has room.
  ...(["cpu", "memory", "ingest"] as const).map((resource): Probe => ({
    key: `capacity_${resource}`,
    label: resource === "cpu" ? "Capacity: CPU" : resource === "memory" ? "Capacity: memory" : "Capacity: ingest keeping up",
    run: async () => {
      try {
        const { getClusterStats, getNodeHealthFacts } = await import("./cluster");
        const { growthAdviceFrom } = await import("./growthAdvisor");
        const stats = getClusterStats();
        const { withTrend } = await import("./growthAdvisor");
        const { readCapacityTrends } = await import("./growthHistory");
        const hour = growthAdviceFrom(getNodeHealthFacts(), { workers: stats.workerCount || 1 }).find((a) => a.resource === resource)!;
        // The last hour, then what the weeks behind it add: how long the room lasts.
        const advice = withTrend(hour, hour.level === "measuring" || resource === "ingest" ? null : await readCapacityTrends());
        const details = { resource, level: advice.level, action: advice.action, workers: stats.workerCount || 1 };
        if (advice.level === "measuring") return { status: "not_verified", title: advice.headline, message: advice.evidence, details };
        if (advice.level === "act") return { status: "warning", title: advice.headline, message: `${advice.evidence} What to do: ${advice.action}`, details };
        return { status: "ok", title: advice.headline, message: advice.level === "watch" ? `${advice.evidence} ${advice.action}` : advice.evidence, details };
      } catch (e: any) {
        return { status: "unknown", title: "Capacity check failed", message: `Cannot tell whether this server needs to grow — probe error: ${e?.message ?? String(e)}`, details: { resource } };
      }
    },
  })),
  // Every node's figures read together (server/growthFleet.ts): more nodes,
  // bigger nodes, or the database? One node is a fleet of one, and says so.
  {
    key: "capacity_fleet",
    label: "Capacity: the whole fleet",
    run: async () => {
      try {
        const { readFleet } = await import("./growthFleet");
        const fleet = await readFleet();
        if (!fleet) return { status: "unknown", title: "Fleet check failed", message: "Cannot read the nodes' capacity figures from the database.", details: {} };
        const a = fleet.advice;
        const details = { nodes: a.nodes, needing: a.needing, moreNodesHelp: a.moreNodesHelp, action: a.action, level: a.level };
        if (a.level === "measuring") return { status: "not_verified", title: a.headline, message: a.evidence, details };
        if (a.level === "act") return { status: "warning", title: a.headline, message: `${a.evidence} What to do: ${a.action}`, details };
        return { status: "ok", title: a.headline, message: a.action ? `${a.evidence} ${a.action}` : a.evidence, details };
      } catch (e: any) {
        return { status: "unknown", title: "Fleet check failed", message: `Cannot tell whether the fleet needs to grow — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  // How old the local GeoIP database is, and whether anything is keeping it
  // current (server/geoipAutoSync.ts).
  {
    key: "geoip_freshness",
    label: "IP geolocation: age of the MaxMind database",
    run: async () => {
      try {
        const { readGeoipFacts, geoipFreshness } = await import("./geoipAutoSync");
        const facts = await readGeoipFacts();
        const f = geoipFreshness(facts);
        return { status: f.level, title: f.title, message: f.message, details: { lastSyncAt: facts.lastSyncAt, lastCheckedAt: facts.lastCheckedAt, everyDays: facts.everyDays, networks: facts.networkCount } };
      } catch (e: any) {
        return { status: "unknown", title: "GeoIP check failed", message: `Cannot tell how old the GeoIP database is — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  // Disk that deleted logs left behind and PostgreSQL has not given back
  // (server/tableReclaim.ts): said with the figures, and what happens next.
  {
    key: "storage_reclaim",
    label: "Storage: space left behind by deleted logs",
    run: async () => {
      try {
        const { tableReclaimStatus } = await import("./tableReclaim");
        const s = tableReclaimStatus();
        if (s.mode === "off") return { status: "not_verified", title: "Not checked", message: "TABLE_RECLAIM=off: tables are not checked for space left behind by deleted rows.", details: { mode: s.mode } };
        if (s.checkedAt === null) return { status: "not_verified", title: "Not yet checked", message: "Tables are checked for space left behind by deleted rows a few minutes after start-up, then every ten minutes.", details: { mode: s.mode } };
        const done = s.reclaimed.filter((r) => r.ok);
        const gave = done.length ? ` Given back since start-up: ${done.map((r) => `${r.table} ${((r.beforeBytes - r.afterBytes) / 1024 ** 3).toFixed(1)} GB`).join(", ")}.` : "";
        const details = { mode: s.mode, tables: s.reports.map((r) => ({ table: r.table, action: r.decision.action, totalBytes: r.assessment.totalBytes, wastedBytes: r.assessment.wastedBytes })), reclaimed: done.length };
        if (s.reports.length === 0) return { status: "ok", title: "No table is holding space it does not use", message: `No table over 1 GB is mostly empty.${gave}`, details };
        const needsOperator = s.reports.some((r) => r.decision.action === "advise");
        return {
          status: needsOperator ? "warning" : "ok",
          title: needsOperator ? "A table is mostly empty space and needs a maintenance window" : "A table is mostly empty space; it will be given back automatically",
          message: `${s.reports.map((r) => r.sentence).join(" ")}${gave}`,
          details,
        };
      } catch (e: any) {
        return { status: "unknown", title: "Storage check failed", message: `Cannot tell whether tables are holding unused space — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  // How fast the install itself is growing — tenants and the database — from
  // the same hourly record. Information for planning: it never alerts.
  // When the disk PostgreSQL writes to will be full, from its free space and
  // the measured growth of the database (server/dbDiskForecast.ts).
  {
    key: "database_disk",
    label: "Capacity: when the database's disk fills",
    run: async () => {
      try {
        const { readDbDiskForecast } = await import("./dbDiskForecast");
        const f = await readDbDiskForecast();
        return { status: f.status, title: f.title, message: f.message, details: { path: f.path, daysToFull: f.daysToFull === null ? null : Math.round(f.daysToFull) } };
      } catch (e: any) {
        return { status: "unknown", title: "Database disk check failed", message: `Cannot forecast the database's disk — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
  {
    key: "capacity_growth",
    label: "Capacity: growth of the install",
    run: async () => {
      try {
        const { readCapacityTrends, TREND_MIN_DAYS } = await import("./growthHistory");
        const t = await readCapacityTrends();
        if (!t || !t.latest || t.database.status === "short") {
          return { status: "not_verified", title: "Not yet measured", message: `How fast this install is growing is worked out from ${TREND_MIN_DAYS} days of hourly records; it has ${t?.database.status === "short" ? t.database.haveDays : 0}.`, details: {} };
        }
        const gbOf = (mb: number) => (mb / 1024).toFixed(1);
        const db = t.database.status === "rising" ? `growing by about ${gbOf(t.database.perDay)} GB a day (${gbOf(t.database.perDay * 30)} GB a month)` : "not growing measurably";
        const tenants = t.tenants.status === "rising" ? `tenants are being added at about ${(t.tenants.perDay * 30).toFixed(1)} a month` : "the number of tenants is steady";
        return {
          status: "ok", title: "Growth of the install",
          message: `The database is ${gbOf(t.latest.dbMb)} GB and ${db} over the last ${t.database.haveDays} days; there are ${t.latest.tenants} tenants and ${tenants}. Size the database's disk for the first and this server's memory for the second (about 2 GB per worker per thousand tenants).`,
          details: { dbMb: t.latest.dbMb, dbMbPerDay: t.database.perDay, tenants: t.latest.tenants },
        };
      } catch (e: any) {
        return { status: "unknown", title: "Growth check failed", message: `Cannot read the capacity history — probe error: ${e?.message ?? String(e)}`, details: {} };
      }
    },
  },
];

/** The set of checks this engine runs (for the System Health UI). */
export const MAINTENANCE_CHECKS = PROBES.map((p) => ({ key: p.key, label: p.label }));
/** Exported so a probe's verdict can be asserted directly, without a health page. */
export const MAINTENANCE_PROBES: ReadonlyArray<Probe> = PROBES;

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

  // "disabled" (optional component intentionally off) and "not_verified" (never
  // demonstrated) are non-alerting, exactly like "ok" — neither opens an alert,
  // and either resolves one that was open. They are NOT healthy, which is what
  // the persisted check state below is for: alerting and health are different
  // questions, and this file previously only answered the first one.
  if (NON_ALERTING.has(r.status)) {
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

/** The last result of one probe, exactly as it was measured (never flattened). */
export interface CheckState {
  key: string;
  status: Status;
  title: string;
  message: string;
  details: Record<string, any>;
  checkedAt: string;
}

async function recordCheckState(key: string, r: ProbeResult): Promise<void> {
  try {
    await db.execute(sql`
      INSERT INTO maintenance_check_state (check_key, status, title, message, details, checked_at)
      VALUES (${key}, ${r.status}, ${r.title}, ${r.message}, ${JSON.stringify(r.details)}::jsonb, NOW())
      ON CONFLICT (check_key) DO UPDATE
        SET status = EXCLUDED.status, title = EXCLUDED.title, message = EXCLUDED.message,
            details = EXCLUDED.details, checked_at = EXCLUDED.checked_at`);
  } catch (e: any) {
    log.warn(`recordCheckState(${key}) failed: ${e?.message ?? String(e)}`);
  }
}

/**
 * The last measured status of every check, for the health UI.
 *
 * A check with no row has NOT RUN YET (fresh boot — the first cycle is 90s in),
 * and is reported "not_verified" rather than omitted, so a page rendered in that
 * window cannot show green for a probe that has never executed.
 */
export async function getCheckStates(): Promise<Record<string, CheckState>> {
  await ensureMaintenanceTable();
  const out: Record<string, CheckState> = {};
  for (const c of MAINTENANCE_CHECKS) {
    out[c.key] = {
      key: c.key, status: "not_verified", title: c.label,
      message: "This check has not run yet since the server started.",
      details: {}, checkedAt: "",
    };
  }
  try {
    const r: any = await db.execute(sql`SELECT check_key, status, title, message, details, checked_at FROM maintenance_check_state`);
    for (const row of (r.rows ?? [])) {
      if (!out[row.check_key]) continue; // a retired check's leftover row
      out[row.check_key] = {
        key: row.check_key,
        status: row.status as Status,
        title: row.title,
        message: row.message,
        details: row.details ?? {},
        checkedAt: row.checked_at ? new Date(row.checked_at).toISOString() : "",
      };
    }
  } catch (e: any) {
    log.warn(`getCheckStates failed: ${e?.message ?? String(e)}`);
  }
  return out;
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
      // Drop the last measured state too. A muted check stops being probed, so
      // keeping its final reading would show an ever-staler status as fact —
      // and re-enabling it would flash that stale reading until the next cycle.
      await db.execute(sql`DELETE FROM maintenance_check_state WHERE check_key = ${key}`);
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
    // Record the measured status BEFORE reconcile. reconcile decides whether to
    // alert; this decides what the operator is shown, and the two are not the
    // same question — "not_verified" and "disabled" alert on nothing and must
    // still never render as healthy.
    await recordCheckState(probe.key, result);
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
