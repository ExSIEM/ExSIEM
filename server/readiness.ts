/**
 * Readiness: is this tenant actually monitoring anything?
 *
 * The setup wizard's completion used to be the only "you are set up" signal
 * the product gave, and it meant nothing operationally — it recorded an
 * organisation profile. Nothing answered the question a new administrator
 * actually has. ADM-01 (docs/FIRST_RUN_BACKLOG.md).
 *
 * This is a small set of NAMED, INDEPENDENTLY VERIFIED conditions, each with
 * its own probe and its own page that can make it true. It is built on the
 * same honesty rules as the maintenance monitor: a condition is "verified"
 * only when something was MEASURED — an event that arrived, a test message a
 * channel delivered, a backup that completed — never because something was
 * configured. Absence of evidence is "unverified", never green.
 *
 * Demo data does not count. The demo seeder writes every row it creates to
 * demo_seed_ledger precisely so nothing can mistake a seeded ransomware
 * scenario for a firewall that is really sending; the source condition
 * excludes those rows.
 *
 * Required conditions decide `ready`: a real source has delivered, alert
 * delivery has passed a send test, a backup has completed, every active
 * administrator has MFA. Optional ones (an AI model has answered, a second
 * team member exists) are shown but do not gate — a SIEM without AI is a
 * SIEM; a SIEM nobody is alerted by is not.
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { getBackupHistory } from "./backupService";
import { createChildLogger } from "./logger";

const log = createChildLogger("readiness");

export type ReadinessStatus = "verified" | "unverified" | "attention";

export interface ReadinessCondition {
  key: "source" | "alerting" | "backup" | "admin_mfa" | "ai_model" | "team" | "vuln_data";
  label: string;
  required: boolean;
  status: ReadinessStatus;
  message: string;
  /** The page that can make this condition true. */
  href: string;
  verifiedAt: string | null;
  detail: Record<string, unknown>;
}

export interface ReadinessReport {
  tenantId: string;
  ready: boolean;
  requiredTotal: number;
  requiredVerified: number;
  conditions: ReadinessCondition[];
  computedAt: string;
}

const CACHE_MS = 20_000;
const cache = new Map<string, { at: number; report: ReadinessReport }>();

export function invalidateReadiness(tenantId?: string): void {
  if (tenantId) cache.delete(tenantId); else cache.clear();
}

function isUndefinedTable(e: any): boolean {
  return (e?.code ?? e?.cause?.code) === "42P01";
}

async function sourceCondition(tenantId: string): Promise<ReadinessCondition> {
  const base = { key: "source" as const, label: "A real log source has delivered events", required: true, href: "/log-sources?tab=add" };
  try {
    let row: any = null;
    let demoRows = 0;
    try {
      const r: any = await db.execute(sql`
        SELECT to_char(l.timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS at, l.source
        FROM security_logs l
        WHERE l.tenant_id = ${tenantId}
          AND NOT EXISTS (
            SELECT 1 FROM demo_seed_ledger d
            WHERE d.tenant_id = ${tenantId} AND d.table_name = 'security_logs' AND d.row_id = l.id)
        ORDER BY l.timestamp DESC LIMIT 1`);
      row = (r.rows ?? r)[0] ?? null;
      const d: any = await db.execute(sql`
        SELECT count(*)::int AS n FROM demo_seed_ledger WHERE tenant_id = ${tenantId} AND table_name = 'security_logs'`);
      demoRows = Number((d.rows ?? d)[0]?.n ?? 0);
    } catch (e: any) {
      if (!isUndefinedTable(e)) throw e;
      // No demo ledger table yet means no demo data has ever been seeded.
      const r: any = await db.execute(sql`
        SELECT to_char(l.timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS at, l.source
        FROM security_logs l WHERE l.tenant_id = ${tenantId} ORDER BY l.timestamp DESC LIMIT 1`);
      row = (r.rows ?? r)[0] ?? null;
    }
    const s: any = await db.execute(sql`
      SELECT count(*)::int AS n FROM log_ingestion_sources WHERE tenant_id = ${tenantId} AND last_event_at IS NOT NULL`);
    const deliveringSources = Number((s.rows ?? s)[0]?.n ?? 0);
    if (row) {
      return {
        ...base, status: "verified", verifiedAt: String(row.at),
        message: `Last real event ${String(row.at)} from "${String(row.source ?? "unknown")}"${deliveringSources ? ` · ${deliveringSources} source${deliveringSources === 1 ? "" : "s"} delivering` : ""}.`,
        detail: { lastEventAt: row.at, source: row.source, deliveringSources, demoRows },
      };
    }
    return {
      ...base, status: "unverified", verifiedAt: null,
      message: demoRows > 0
        ? `No real event has reached this tenant yet — ${demoRows.toLocaleString()} demo events are present and do not count. Point a source at the listener addresses on Log Sources.`
        : "No event has reached this tenant yet. Point a source at the listener addresses on Log Sources; the first event proves the transport.",
      detail: { lastEventAt: null, deliveringSources, demoRows },
    };
  } catch (e: any) {
    log.warn(`source condition failed: ${e?.message ?? String(e)}`);
    return { ...base, status: "unverified", verifiedAt: null, message: `Could not measure ingestion: ${e?.message ?? String(e)}`, detail: {} };
  }
}

async function alertingCondition(tenantId: string): Promise<ReadinessCondition> {
  const base = { key: "alerting" as const, label: "Alert delivery has passed a send test", required: true, href: "/notifications" };
  try {
    const r: any = await db.execute(sql`
      SELECT id, name, type, is_enabled, last_test_ok,
             to_char(last_test_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS last_test_at, last_test_error
      FROM notification_channels WHERE tenant_id = ${tenantId}
      ORDER BY last_test_at DESC NULLS LAST`);
    const rows: any[] = r.rows ?? r;
    const passed = rows.find((c) => c.is_enabled !== false && c.last_test_ok === true);
    if (passed) {
      return {
        ...base, status: "verified", verifiedAt: String(passed.last_test_at),
        message: `"${passed.name}" (${passed.type}) delivered a test message at ${passed.last_test_at}.`,
        detail: { channels: rows.length, passedChannel: passed.name, channelType: passed.type },
      };
    }
    const failed = rows.find((c) => c.last_test_ok === false);
    if (failed) {
      return {
        ...base, status: "attention", verifiedAt: null,
        message: `"${failed.name}" (${failed.type}) failed its last test${failed.last_test_error ? `: ${String(failed.last_test_error).slice(0, 160)}` : ""}. Fix it and send a test again.`,
        detail: { channels: rows.length, failedChannel: failed.name },
      };
    }
    return {
      ...base, status: "unverified", verifiedAt: null,
      message: rows.length
        ? `${rows.length} channel${rows.length === 1 ? " is" : "s are"} configured but none has passed a send test yet. Open a channel and send a test.`
        : "No notification channel exists. Until one is configured AND passes a send test, no alert reaches anyone.",
      detail: { channels: rows.length },
    };
  } catch (e: any) {
    log.warn(`alerting condition failed: ${e?.message ?? String(e)}`);
    return { ...base, status: "unverified", verifiedAt: null, message: `Could not read notification channels: ${e?.message ?? String(e)}`, detail: {} };
  }
}

async function backupCondition(tenantId: string): Promise<ReadinessCondition> {
  const base = { key: "backup" as const, label: "A backup has completed", required: true, href: "/backup-dashboard" };
  try {
    const history = await getBackupHistory(tenantId);
    const byNewest = (a: any, b: any) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
    const completed: any = history.filter((b: any) => b.status === "completed").sort(byNewest)[0];
    const latest: any = history.slice().sort(byNewest)[0];
    if (completed) {
      const at = new Date(completed.timestamp).toISOString();
      return {
        ...base, status: "verified", verifiedAt: at,
        message: `Last completed backup ${at}. A completed backup proves the write path; a restore is proven only by restoring one — do that before go-live.`,
        detail: { backups: history.length, lastCompletedAt: at, latestStatus: latest?.status },
      };
    }
    if (latest && latest.status === "failed") {
      return { ...base, status: "attention", verifiedAt: null, message: `The most recent backup failed (${new Date(latest.timestamp).toISOString()}). No completed backup exists.`, detail: { backups: history.length, latestStatus: "failed" } };
    }
    return { ...base, status: "unverified", verifiedAt: null, message: "No backup has ever completed for this tenant — recovery is undemonstrated. Take one on the Backup page.", detail: { backups: history.length } };
  } catch (e: any) {
    log.warn(`backup condition failed: ${e?.message ?? String(e)}`);
    return { ...base, status: "unverified", verifiedAt: null, message: `Could not read backup history: ${e?.message ?? String(e)}`, detail: {} };
  }
}

async function adminMfaCondition(tenantId: string): Promise<ReadinessCondition> {
  const base = { key: "admin_mfa" as const, label: "Every active administrator has MFA enabled", required: true, href: "/mfa-setup" };
  try {
    const r: any = await db.execute(sql`
      SELECT count(*)::int AS admins,
             count(*) FILTER (WHERE mfa_enabled = true)::int AS with_mfa,
             array_remove(array_agg(CASE WHEN mfa_enabled IS DISTINCT FROM true THEN email END), NULL) AS without_mfa
      FROM users WHERE tenant_id = ${tenantId} AND is_active = true AND role IN ('admin', 'superadmin')`);
    const row = (r.rows ?? r)[0] ?? { admins: 0, with_mfa: 0, without_mfa: [] };
    const admins = Number(row.admins ?? 0), withMfa = Number(row.with_mfa ?? 0);
    const without: string[] = Array.isArray(row.without_mfa) ? row.without_mfa.slice(0, 5) : [];
    if (admins > 0 && withMfa === admins) {
      return { ...base, status: "verified", verifiedAt: null, message: `${admins} administrator${admins === 1 ? "" : "s"}, all with MFA.`, detail: { admins, withMfa } };
    }
    if (admins === 0) {
      return { ...base, status: "unverified", verifiedAt: null, message: "No active administrator belongs to this tenant.", detail: { admins: 0 } };
    }
    return {
      ...base, status: "attention", verifiedAt: null,
      message: `${admins - withMfa} of ${admins} administrator${admins === 1 ? "" : "s"} without MFA: ${without.join(", ")}${admins - withMfa > without.length ? ", …" : ""}. An account with full control of a security platform needs a second factor.`,
      detail: { admins, withMfa, withoutMfa: without },
    };
  } catch (e: any) {
    log.warn(`admin_mfa condition failed: ${e?.message ?? String(e)}`);
    return { ...base, status: "unverified", verifiedAt: null, message: `Could not read administrators: ${e?.message ?? String(e)}`, detail: {} };
  }
}

async function aiModelCondition(tenantId: string): Promise<ReadinessCondition> {
  const base = { key: "ai_model" as const, label: "An AI model has answered a test", required: false, href: "/ai-models" };
  try {
    const r: any = await db.execute(sql`
      SELECT m.id, m.name, s.status, s.success_count,
             to_char(s.last_health_check AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS last_health_check
      FROM ai_models m LEFT JOIN ai_model_status s ON s.model_id = m.id
      WHERE (m.tenant_id = ${tenantId} OR m.tenant_id IS NULL) AND m.is_enabled = true
      ORDER BY s.last_health_check DESC NULLS LAST`);
    const rows: any[] = r.rows ?? r;
    const answered = rows.find((m) => m.status === "active" && Number(m.success_count ?? 0) > 0);
    if (answered) {
      return { ...base, status: "verified", verifiedAt: answered.last_health_check ? String(answered.last_health_check) : null, message: `"${answered.name}" answered (${answered.success_count} successful inference${Number(answered.success_count) === 1 ? "" : "s"}).`, detail: { models: rows.length, model: answered.name } };
    }
    if (rows.length === 0) {
      return { ...base, status: "unverified", verifiedAt: null, message: "No AI model is enabled. Triage, narratives and natural-language search fall back to deterministic paths — that is allowed, and it is labelled as such.", detail: { models: 0 } };
    }
    const errored = rows.find((m) => m.status === "error");
    if (errored) {
      return { ...base, status: "attention", verifiedAt: null, message: `"${errored.name}" is in error. Run its test on AI Models.`, detail: { models: rows.length, model: errored.name } };
    }
    return { ...base, status: "unverified", verifiedAt: null, message: `${rows.length} model${rows.length === 1 ? " is" : "s are"} configured but none has answered a test yet. Run the test on AI Models.`, detail: { models: rows.length } };
  } catch (e: any) {
    log.warn(`ai_model condition failed: ${e?.message ?? String(e)}`);
    return { ...base, status: "unverified", verifiedAt: null, message: `Could not read AI models: ${e?.message ?? String(e)}`, detail: {} };
  }
}

/**
 * The vulnerability database: is the manager READY to detect, not merely
 * configured to? Optional, because a SIEM without vulnerability data is a SIEM —
 * but "ready to detect vulnerabilities" is a thing an administrator asks of a
 * fresh install, and the honest answer while the starter set downloads is "not
 * yet, N of M archives are". The data is global (public advisories), so the
 * answer is the same for every tenant.
 */
async function vulnDataCondition(): Promise<ReadinessCondition> {
  const base = { key: "vuln_data" as const, label: "The vulnerability database is downloaded", required: false, href: "/vulnerability-overview" };
  try {
    const { describeMirror, mirrorReadiness } = await import("./osvMirrorRoutes");
    const status = await describeMirror();
    const r = mirrorReadiness(status);
    return { ...base, status: r.status, verifiedAt: null, message: r.message, detail: { expected: r.expected, ready: r.ready } };
  } catch (e: any) {
    log.warn(`vuln_data condition failed: ${e?.message ?? String(e)}`);
    return { ...base, status: "unverified", verifiedAt: null, message: `Could not read the vulnerability database state: ${e?.message ?? String(e)}`, detail: {} };
  }
}

async function teamCondition(tenantId: string): Promise<ReadinessCondition> {
  const base = { key: "team" as const, label: "More than one person can sign in", required: false, href: "/users" };
  try {
    const r: any = await db.execute(sql`SELECT count(*)::int AS n FROM users WHERE tenant_id = ${tenantId} AND is_active = true`);
    const n = Number((r.rows ?? r)[0]?.n ?? 0);
    if (n > 1) return { ...base, status: "verified", verifiedAt: null, message: `${n} active users.`, detail: { users: n } };
    return { ...base, status: "unverified", verifiedAt: null, message: "Only one active user. Invite the team so alerts have more than one pair of eyes.", detail: { users: n } };
  } catch (e: any) {
    return { ...base, status: "unverified", verifiedAt: null, message: `Could not count users: ${e?.message ?? String(e)}`, detail: {} };
  }
}

export async function computeReadiness(tenantId: string, opts: { fresh?: boolean } = {}): Promise<ReadinessReport> {
  const hit = cache.get(tenantId);
  if (!opts.fresh && hit && Date.now() - hit.at < CACHE_MS) return hit.report;
  const conditions = await Promise.all([
    sourceCondition(tenantId),
    alertingCondition(tenantId),
    backupCondition(tenantId),
    adminMfaCondition(tenantId),
    aiModelCondition(tenantId),
    teamCondition(tenantId),
    vulnDataCondition(),
  ]);
  const required = conditions.filter((c) => c.required);
  const requiredVerified = required.filter((c) => c.status === "verified").length;
  const report: ReadinessReport = {
    tenantId,
    ready: requiredVerified === required.length,
    requiredTotal: required.length,
    requiredVerified,
    conditions,
    computedAt: new Date().toISOString(),
  };
  cache.set(tenantId, { at: Date.now(), report });
  return report;
}
