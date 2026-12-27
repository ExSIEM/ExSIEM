/**
 * ExSIEM Scheduled Report Delivery v1.0.0
 *
 * Cron-based report scheduler using node-cron.
 * Manages scheduled_reports table and executes report generation on schedule.
 *
 * #StumpIndustriesLLC;)
 */

import { isMalformedInputError } from "./lib/requestInputGuard";
import cron from "node-cron";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { generateReport, ReportDataUnavailable } from "./reportGenerator";
import { buildComplianceReport } from "./routes/productionSiem";
import { COMPLIANCE_FRAMEWORKS, normalizeComplianceFramework, renderComplianceReportPdf } from "./complianceReportRender";
import { storage } from "./storage";
import { nextCronRun } from "./cronNextRun";
import type { ScheduledReportEmailResult } from "./emailService";
import { buildTenantHealthReport, renderTenantHealthPdf, isTenantHealthType, tenantHealthSummaryOf } from "./tenantHealthReport";

export { nextCronRun };

const log = createChildLogger("report-scheduler");

// Persist a scheduled run as a retrievable artifact in the `reports` table so it
// shows up in the Reports UI and is downloadable via /api/reports/:id/download.
// Without this the generated buffer was discarded and a "scheduled report" left
// nothing an analyst could retrieve. Returns the download URL, or null on failure
// (non-fatal — the run is still logged).
/**
 * A schedule that cannot produce the document it names. Its run is withheld
 * with the reason recorded (last_status / last_error), not replaced by a
 * different document.
 */
export class ScheduleMisconfigured extends Error {
  constructor(message: string) { super(message); this.name = "ScheduleMisconfigured"; }
}

/** True for a schedule whose type is "compliance" (the dialog's default type). */
export function isComplianceSchedule(sched: any): boolean {
  return /^compliance$/i.test(String(sched?.report_type ?? "").trim());
}

/**
 * The PDF a schedule's run attaches to its e-mail. Every type rendered the
 * executive briefing, whatever the schedule was called; a "vulnerability"
 * schedule now renders the vulnerability report (server/vulnerabilityReport.ts)
 * over the same period the schedule's cadence implies, and a "compliance"
 * schedule renders its framework's control attestation — the same document
 * the Compliance page shows — or is withheld when the framework it names is
 * one nothing can render.
 */
export async function renderScheduledPdf(sched: any, tenantId: string, tenantName: string, periodDays: number, generatedBy: string): Promise<Buffer> {
  if (/vulnerab/i.test(String(sched?.report_type ?? ""))) {
    const { buildVulnerabilityReport, renderVulnerabilityReportPdf } = await import("./vulnerabilityReport");
    const model = await buildVulnerabilityReport(storage, { tenantId, tenantName, periodDays, generatedBy });
    return renderVulnerabilityReportPdf(model);
  }
  if (isTenantHealthType(sched?.report_type)) {
    // This tenant and every tenant below it, as of now: the period does not apply.
    return renderTenantHealthPdf(await buildTenantHealthReport(tenantId, { generatedBy }));
  }
  if (isComplianceSchedule(sched)) {
    const framework = normalizeComplianceFramework(sched?.framework);
    if (!framework) {
      throw new ScheduleMisconfigured(`This compliance schedule names no framework the report can render (${JSON.stringify(sched?.framework ?? null)}). Edit it and choose one of ${COMPLIANCE_FRAMEWORKS.join(", ")}. Nothing was generated or delivered.`);
    }
    return renderComplianceReportPdf(await buildComplianceReport(tenantId, framework), { tenantName, generatedBy });
  }
  return generateReport({ tenantId, tenantName, periodDays, generatedBy });
}

async function persistReportArtifact(sched: any, periodDays: number, generatedBy: string): Promise<string | null> {
  try {
    const now = new Date();
    const start = new Date(now.getTime() - periodDays * 24 * 60 * 60 * 1000);
    // csv/json/pdf are all served now (the /download routes render PDF via
    // reportGenerator); default to csv for an unrecognized configured format.
    // Tenant health is a document, not a table of rows: its link is always the PDF.
    const fmt = isTenantHealthType(sched.report_type) ? "pdf"
      : ["csv", "json", "pdf"].includes(String(sched.format || "").toLowerCase())
      ? String(sched.format).toLowerCase()
      : "csv";
    const report = await storage.createReport({
      title: sched.name || "Scheduled Report",
      type: sched.report_type || "summary",
      dateRange: `${start.toISOString()} to ${now.toISOString()}`,
      format: fmt,
      downloadUrl: "",
      tenantId: sched.tenant_id,
      userId: null,
    } as any);
    // A compliance artifact's link carries its framework: the reports row has no
    // column for it, and the download route renders the attestation only when
    // told which one (otherwise a legacy link falls back to the briefing).
    const framework = isComplianceSchedule(sched) ? normalizeComplianceFramework(sched.framework) : null;
    const url = publicUrlFor(`/api/reports/${(report as any).id}/download.${fmt}${framework ? `?framework=${framework}` : ""}`);
    // Backfill the real download URL now that the row has an ID.
    await db.execute(sql`UPDATE reports SET download_url = ${url} WHERE id = ${(report as any).id}`);
    const recipients: string[] = Array.isArray(sched.recipients) ? sched.recipients : [];
    log.info("Scheduled report artifact persisted", {
      reportId: (report as any).id,
      generatedBy,
      recipients: recipients.length,
    });
    return url;
  } catch (err: any) {
    log.error(`Failed to persist report artifact (schedule=${sched.id}): ${err?.message ?? String(err)}`, { stack: err?.stack });
    return null;
  }
}

// ── Schema ────────────────────────────────────────────────────────────────────

const ENSURE_TABLE = sql`
  CREATE TABLE IF NOT EXISTS scheduled_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    report_type TEXT NOT NULL,
    framework TEXT,
    schedule TEXT NOT NULL,
    recipients TEXT[] NOT NULL DEFAULT '{}',
    format TEXT NOT NULL DEFAULT 'json',
    last_run_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )
`;

/**
 * Run outcome, added because `last_run_at` alone could not tell a delivered
 * report from a withheld one.
 *
 * The run is CLAIMED by stamping last_run_at before generation (the claim is
 * what stops two replicas firing the same schedule). So when generation then
 * threw — a report-critical query failing, say — the schedule's row still read
 * "last run: a moment ago", the operator's list showed it as current, and the
 * only trace was a line in the server log. A schedule that has silently
 * produced nothing for a month looked identical to one working perfectly.
 * Withholding the artifact is right; withholding it invisibly is not.
 *
 * ADD COLUMN IF NOT EXISTS: this table is created by the module's own DDL rather
 * than by the drizzle schema, so an existing deployment gains the columns on the
 * next boot without a migration step.
 */
const ENSURE_RUN_STATUS_COLUMNS = sql`
  ALTER TABLE scheduled_reports
    ADD COLUMN IF NOT EXISTS last_status TEXT,
    ADD COLUMN IF NOT EXISTS last_error TEXT,
    ADD COLUMN IF NOT EXISTS last_error_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_artifact_url TEXT
`;

/**
 * Record how a run ended, so the schedule list can show it. Best-effort.
 * Also stamps the artifact the run produced (so Last Run can link it) and the
 * next firing time, which nothing but the demo seeder ever wrote before.
 */
async function recordRunOutcome(
  id: string,
  status: "ok" | "failed",
  error?: string,
  extra: { downloadUrl?: string | null; nextRunAt?: Date | null } = {},
): Promise<void> {
  try {
    await db.execute(sql`
      UPDATE scheduled_reports
         SET last_status = ${status},
             last_error = ${error ?? null},
             last_error_at = ${status === "failed" ? sql`NOW()` : sql`NULL`},
             last_artifact_url = COALESCE(${extra.downloadUrl ?? null}, last_artifact_url),
             next_run_at = COALESCE(${extra.nextRunAt ?? null}, next_run_at)
       WHERE id = ${id}
    `);
  } catch (err: any) {
    log.warn(`Could not record run outcome for schedule ${id}: ${err?.message ?? String(err)}`);
  }
}

// ── One run, for both paths ───────────────────────────────────────────────────

/** The pieces of a run a test can stand in for: the renderer, the artifact store and the mailer. */
export interface ScheduleRunDeps {
  render: (sched: any, tenantId: string, tenantName: string, periodDays: number, generatedBy: string) => Promise<Buffer>;
  persist: (sched: any, periodDays: number, generatedBy: string) => Promise<string | null>;
  mail: (recipients: string[], opts: { reportName: string; tenantName?: string; format?: string | null; pdfBuffer?: Buffer; downloadUrl?: string | null; periodDays?: number; summary?: { headline: string; lines: string[]; more: string | null } }) => Promise<ScheduledReportEmailResult>;
}

const defaultDeps: ScheduleRunDeps = {
  render: renderScheduledPdf,
  persist: persistReportArtifact,
  mail: async (recipients, opts) => {
    const { sendScheduledReportEmailDetailed } = await import("./emailService");
    return sendScheduledReportEmailDetailed(recipients, opts);
  },
};

export interface ScheduleRunResult {
  /** The report was generated and, when recipients are configured, e-mailed. */
  success: boolean;
  message: string;
  downloadUrl: string | null;
  /** How delivery went: `emailed` false with a reason is a FAILED run on the row. */
  delivery: { recipients: number; emailed: boolean; reason: string | null };
  nextRunAt: Date | null;
}

/**
 * Generate, persist, deliver and RECORD one run of a schedule — the single step
 * both the cron task and Run now take.
 *
 * WHAT WAS WRONG. The cron path e-mailed, logged any failure, and then recorded
 * "ok" regardless — a run whose mail never left (SENDGRID_API_KEY unset, a
 * provider error) was indistinguishable from a delivered one. Run now never
 * e-mailed at all, so it proved nothing about delivery. Neither wrote
 * next_run_at or kept the artifact's URL on the row.
 *
 * WHAT IT IS NOW. With recipients configured, a run whose e-mail did not go out
 * is recorded as FAILED with the reason ("Report generated but NOT emailed to
 * N recipient(s): …") — the artifact is still kept and linked, because it
 * exists. With no recipients the run is "ok" and says so. Every outcome stamps
 * last_artifact_url and next_run_at.
 */
export async function executeSchedule(sched: any, trigger: "cron" | "on-demand", deps: ScheduleRunDeps = defaultDeps): Promise<ScheduleRunResult> {
  const id: string = sched.id;
  const tenantId: string = sched.tenant_id;
  const nextRunAt = nextCronRun(sched.schedule);
  const fail = (message: string): ScheduleRunResult =>
    ({ success: false, message, downloadUrl: null, delivery: { recipients: 0, emailed: false, reason: null }, nextRunAt });
  try {
    const tenantRow = await db.execute(sql`SELECT name FROM tenants WHERE id = ${tenantId} LIMIT 1`);
    const tenantName = ((tenantRow as any).rows ?? tenantRow)[0]?.name ?? tenantId;
    const periodDays = periodDaysForSchedule(sched.schedule);
    const generatedBy = trigger === "cron" ? `scheduler:${sched.name}` : `on-demand:${sched.name}`;

    const pdfBuffer = await deps.render(sched, tenantId, tenantName, periodDays, generatedBy);
    // Persist a retrievable artifact so the run actually delivers something.
    const downloadUrl = await deps.persist(sched, periodDays, generatedBy);

    // Deliver to the configured recipients — the piece that was missing from
    // Run now, and the piece whose failure the cron path used to record as ok.
    const recipients: string[] = Array.isArray(sched.recipients) ? sched.recipients : [];
    let emailed = false;
    let reason: string | null = null;
    if (recipients.length > 0) {
      try {
        const sent = await deps.mail(recipients, {
          reportName: sched.name, tenantName, format: sched.format, pdfBuffer, downloadUrl, periodDays,
          // Tenant health: the mail itself says who needs a look — the reader should not have to open a PDF to learn that nobody does.
          summary: tenantHealthSummaryOf(pdfBuffer),
        });
        emailed = sent.sent;
        reason = sent.sent ? null : (sent.reason ?? "e-mail not sent");
        log.info("Scheduled report delivery", { id, name: sched.name, trigger, recipients: recipients.length, emailed });
      } catch (mailErr: any) {
        reason = String(mailErr?.message ?? mailErr).slice(0, 300);
        log.warn(`Scheduled report email failed (id=${id}): ${reason}`);
      }
    }

    if (recipients.length > 0 && !emailed) {
      const message = `Report generated but NOT emailed to ${recipients.length} recipient(s): ${reason}`;
      await recordRunOutcome(id, "failed", message.slice(0, 500), { downloadUrl, nextRunAt });
      log.error(`Scheduled report ${trigger} run (id=${id}, name=${sched.name}): ${message}`);
      return { success: false, message, downloadUrl, delivery: { recipients: recipients.length, emailed: false, reason }, nextRunAt };
    }
    await recordRunOutcome(id, "ok", undefined, { downloadUrl, nextRunAt });
    log.info("Scheduled report completed", { id, name: sched.name, trigger, bytes: pdfBuffer.length, downloadUrl, emailed });
    const message = recipients.length > 0
      ? `Report generated and emailed to ${recipients.length} recipient(s)`
      : "Report generated (no recipients configured, so nothing was e-mailed)";
    return { success: true, message, downloadUrl, delivery: { recipients: recipients.length, emailed, reason: null }, nextRunAt };
  } catch (err: any) {
    // generateReport THROWS when a required input cannot be read, so this path
    // withholds the artifact and the email rather than delivering a fabricated
    // one. It used to return all-zero metrics, and the run went on to persist,
    // email executives, and log "Scheduled report completed" — a blackout was
    // indistinguishable from a quiet month, on the way to a board.
    if (err instanceof ReportDataUnavailable) {
      const reason = `Required input "${err.input}" could not be read; no report was generated or delivered.`;
      await recordRunOutcome(id, "failed", reason, { nextRunAt });
      log.error(`Scheduled report WITHHELD (id=${id}, name=${sched.name}): required input "${err.input}" could not be read — nothing was persisted or emailed. ${err.message}`);
      return fail(`This report cannot be generated: the "${err.input}" input could not be read. No report was produced and nothing was delivered.`);
    }
    if (err instanceof ScheduleMisconfigured) {
      await recordRunOutcome(id, "failed", err.message.slice(0, 500), { nextRunAt });
      log.error(`Scheduled report WITHHELD (id=${id}, name=${sched.name}): ${err.message}`);
      return fail(err.message);
    }
    await recordRunOutcome(id, "failed", (err?.message ?? String(err)).slice(0, 500), { nextRunAt });
    log.error(`Scheduled report failed (id=${id}): ${err?.message ?? String(err)}`, { stack: err?.stack });
    return fail("Report execution failed. See server logs for details.");
  }
}

// ── Active cron tasks registry ────────────────────────────────────────────────

import type { ScheduledTask } from "node-cron";
import { publicUrlFor } from "./lib/publicUrl";
const activeTasks = new Map<string, ScheduledTask>();

/**
 * node-cron 4's ScheduledTask.stop() is `void | Promise<void>` — a background
 * task stops asynchronously — and every caller here is synchronous. A bare
 * `task.stop()` left that promise floating: a rejection would have surfaced as
 * an unhandled rejection at process level, or nowhere, while the caller went
 * on as if the task were gone. Settle it here and say so if it fails.
 */
function stopTask(task: { stop(): void | Promise<void> }, what: string): void {
  try {
    void Promise.resolve(task.stop()).catch((e: any) => log.warn(`${what}: stop failed: ${e?.message ?? String(e)}`));
  } catch (e: any) {
    log.warn(`${what}: stop threw: ${e?.message ?? String(e)}`);
  }
}

// ── Initialize ────────────────────────────────────────────────────────────────

export async function initReportScheduler(): Promise<void> {
  try {
    await db.execute(ENSURE_TABLE);
    await db.execute(ENSURE_RUN_STATUS_COLUMNS);
    await rescheduleAll();
    log.info("Report scheduler initialized");
  } catch (err: any) {
    const _cause = (err as any)?.cause?.message ?? '';
    log.error(`Report scheduler init failed: ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
  }
}

// ── Reschedule all active reports from DB ─────────────────────────────────────

async function rescheduleAll(): Promise<void> {
  try {
    const result = await db.execute(sql`
      SELECT id, tenant_id, name, schedule, report_type, framework, recipients, format, is_active
      FROM scheduled_reports WHERE is_active = true LIMIT 10000
    `);
    const schedules = ((result as any).rows ?? result) as any[];
    let count = 0;
    for (const sched of schedules) {
      scheduleReport(sched);
      count++;
    }
    if (count > 0) {
      log.info(`Rescheduled ${count} active report(s) on startup`);
    }
  } catch (err: any) {
    log.warn(`Failed to reschedule reports on startup: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

// ── Schedule a single report ──────────────────────────────────────────────────

export function scheduleReport(sched: any): void {
  const id: string = sched.id;

  // Cancel any existing task for this id
  const existing = activeTasks.get(id);
  if (existing) {
    stopTask(existing, `scheduled report ${id}`);
    activeTasks.delete(id);
  }

  if (!sched.is_active) return;

  // Use the cadence-floored validator (not raw cron.validate): a stored sub-hourly
  // schedule (e.g. a row that predates the floor, or a direct DB write) must NOT be
  // registered as a runaway per-minute/per-second cron task.
  if (!validateCronExpression(sched.schedule)) {
    log.warn("Invalid or too-frequent cron expression — report not scheduled", {
      id,
      schedule: sched.schedule,
    });
    return;
  }

  const task = cron.schedule(
    sched.schedule,
    async () => {
      log.info("Running scheduled report", { id, name: sched.name });
      try {
        // Atomically claim this run before generating. On a multi-replica
        // deployment each pod's worker-1 registers its own cron task, so without
        // a claim every replica fires the same report at the scheduled time →
        // duplicate persisted artifacts and duplicate recipient deliveries.
        //
        // Single time-guarded CAS — exactly one replica wins regardless of read
        // interleaving. The old read-then-CAS (SELECT last_run_at, then UPDATE
        // WHERE last_run_at IS NOT DISTINCT FROM the value read) could double-fire:
        // if replica B's SELECT landed AFTER replica A's UPDATE committed, B read
        // A's freshly-written last_run_at as its own baseline, so B's CAS also
        // matched and B ran the report a second time. Claiming in one statement
        // guarded on "not run in the last 50s" collapses same-tick firings to one
        // while still admitting the next scheduled interval (reports run
        // daily/weekly/monthly — never sub-minute).
        const claim = await db.execute(
          sql`UPDATE scheduled_reports SET last_run_at = NOW()
              WHERE id = ${id} AND tenant_id = ${sched.tenant_id}
                AND (last_run_at IS NULL OR last_run_at < NOW() - INTERVAL '50 seconds')
              RETURNING id`
        );
        const claimList = ((claim as any).rows ?? claim) as any[];
        if (claimList.length === 0) {
          log.debug("Scheduled report already claimed (or ran <50s ago) by another replica; skipping", { id });
          return;
        }
        // last_run_at was stamped by the claim above; executeSchedule records
        // everything else — outcome, reason, artifact, next run — and never
        // throws, so the task cannot die with the row half-written.
        await executeSchedule(sched, "cron");
      } catch (err: any) {
        await recordRunOutcome(id, "failed", (err?.message ?? String(err)).slice(0, 500));
        log.error(`Scheduled report failed before it could run (id=${id}): ${err?.message ?? String(err)}`, { stack: err?.stack });
      }
    },
    { timezone: "UTC" }
  );

  activeTasks.set(id, task);
}

/**
 * How many days of data does one run of this schedule cover?
 *
 * The period used to come from `sched.report_type === "weekly" ? 7 : 30` — but
 * `report_type` is the *kind* of report, and the UI's only choices are
 * `compliance` / `executive` / `threat`. It is never "weekly", so the comparison
 * was dead and EVERY scheduled report covered 30 days regardless of cadence.
 * Measured against the live API — three schedules, three cadences, one period:
 *
 *   RPT-probe-DAILY    0 8 * * *   executive    period_days = 30
 *   RPT-probe-WEEKLY   0 8 * * 1   executive    period_days = 30
 *   RPT-probe-MONTHLY  0 8 1 * *   compliance   period_days = 30
 *
 * A customer promised a daily briefing got a 30-day one every morning, each
 * overlapping the last by 29 days — so a single incident reappeared in thirty
 * consecutive reports and a genuinely quiet day was indistinguishable from a busy
 * one. The period must come from the CADENCE: consecutive runs should tile the
 * timeline, not overlap it.
 *
 * Derived from the cron fields, which is exactly how the UI's presets encode
 * cadence (`0 8 * * *` daily, `0 8 * * 1` weekly, `0 8 1 * *` monthly). A custom
 * expression degrades to the same rule: pinned day-of-month → monthly, pinned
 * day-of-week → weekly, otherwise daily.
 */
export function periodDaysForSchedule(expr: unknown): number {
  const fields = String(expr ?? "").trim().split(/\s+/);
  if (fields.length < 5) return 30;                 // unparseable → the old default
  const [, , dom, , dow] = fields;
  const unpinned = (f: string) => f === "*" || f === "?";
  if (!unpinned(dom)) return 30;                    // "1st of the month" → monthly
  if (!unpinned(dow)) return 7;                     // "every Monday"     → weekly
  return 1;                                         // every day          → daily
}

export function validateCronExpression(expr: string): boolean {
  if (!cron.validate(expr)) return false;
  // Cadence floor. A scheduled report runs a full tenant offense/alert scan +
  // PDF generation + a persisted `reports` artifact (730-day default retention) +
  // an email to up to MAX_REPORT_RECIPIENTS on EVERY fire. node-cron accepts both
  // `* * * * *` (every minute) and the 6-field `* * * * * *` (every second) as valid
  // syntax, so a syntax-only check let an analyst set a sub-minute cadence — a
  // mail-bomb / DB-load DoS that also defeats the 50s cross-replica dedup CAS below
  // (which is explicitly built on the assumption that reports are never sub-minute).
  // Require a 5-field expression whose minute field is a small set of FIXED literals, so
  // a report fires at most a few times an hour. Reports are daily/weekly/monthly by
  // design; sub-hourly bursts are not a supported use. Rejecting only `*` / `*/N` was
  // insufficient: a minute RANGE (`0-59`) or a long LIST (`0,1,2,…,59`) also passes
  // cron.validate and node-cron expands BOTH to every-minute — the same mail-bomb /
  // DB-load DoS, still 60s apart so it defeats the 50s dedup CAS. Each minute token must
  // be a bare 0-59 literal (rejects `*`, `*/N` steps, and ranges `-`), and the list is
  // capped so a fixed set like "0,30" stays valid but a 60-entry list can't emulate
  // every-minute. A capped literal set floors the cadence regardless of the hour/day
  // fields.
  const fields = String(expr).trim().split(/\s+/);
  if (fields.length !== 5) return false;                       // 6-field = per-second
  const MAX_MINUTE_FIRES = 6;                                  // at most a few times an hour
  const tokens = fields[0].split(",");
  if (tokens.length > MAX_MINUTE_FIRES) return false;          // long list ≈ every-minute
  if (!tokens.every((t) => /^([0-9]|[1-5][0-9])$/.test(t))) return false; // `*` / step / range / non-literal
  return true;
}

// Scheduled reports email the tenant's executive PDF (offense/alert data) to every
// recipient on every run. The recipient list is analyst-controlled, so without
// validation it becomes a sanctioned exfiltration/mail-abuse channel: an analyst
// could set recipients to arbitrary external addresses and have the platform mail
// the tenant briefing out, bypassing DLP, and an unbounded list turns sender
// reputation into a spam vector. Constrain to well-formed addresses and a bounded
// count. A strict addr-spec (no quotes/backslashes/commas/whitespace) also means
// the values are safe to embed in the hand-built PG `text[]` array literal.
export const MAX_REPORT_RECIPIENTS = 50;
// Deliberately strict: single @, no quoting, no comment syntax, bounded lengths.
const REPORT_EMAIL_RE = /^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}$/;

export interface RecipientValidation {
  ok: boolean;
  recipients?: string[];
  error?: string;
}

export function validateReportRecipients(raw: unknown): RecipientValidation {
  if (raw === undefined || raw === null) return { ok: true, recipients: [] };
  if (!Array.isArray(raw)) return { ok: false, error: "recipients must be an array of email addresses" };
  if (raw.length > MAX_REPORT_RECIPIENTS) {
    return { ok: false, error: `recipients cannot exceed ${MAX_REPORT_RECIPIENTS} addresses` };
  }
  const out: string[] = [];
  for (const r of raw) {
    const s = typeof r === "string" ? r.trim() : "";
    if (!s) continue; // skip empty entries silently
    if (s.length > 320 || s.includes("..") || !REPORT_EMAIL_RE.test(s)) {
      return { ok: false, error: `invalid recipient email address: ${s.slice(0, 80)}` };
    }
    out.push(s.toLowerCase());
  }
  return { ok: true, recipients: Array.from(new Set(out)) };
}

// ── Stop a scheduled report ───────────────────────────────────────────────────

/** Stop every cron task — called when this node loses cluster leadership so a
 *  demoted ex-leader does not keep generating reports (and losing the claim). */
export function stopReportScheduler(): void {
  let n = 0;
  for (const [id, task] of activeTasks) { stopTask(task, `scheduled report ${id}`); activeTasks.delete(id); n++; }
  if (n > 0) log.info(`Report scheduler stopped (${n} task(s) cancelled)`);
}

export function cancelScheduledReport(id: string): void {
  const task = activeTasks.get(id);
  if (task) {
    stopTask(task, `scheduled report ${id}`);
    activeTasks.delete(id);
    log.info("Scheduled report cancelled", { id });
  }
}

// ── Trigger a report immediately ─────────────────────────────────────────────

/**
 * Run now: the same executeSchedule the cron task takes — so it e-mails, and
 * a failed e-mail is recorded on the row — on the schedule the caller names.
 * `found` false is the only 404: a run that happened, however it went, is
 * reported as what it was.
 */
export async function runReportNow(
  id: string,
  tenantId: string,
  deps: ScheduleRunDeps = defaultDeps,
): Promise<{ success: boolean; found: boolean; message: string; downloadUrl?: string; delivery?: ScheduleRunResult["delivery"]; nextRunAt?: string | null }> {
  try {
    const result = await db.execute(
      // Include `format` (and `recipients`) so persistReportArtifact honors the schedule's
      // configured format — omitting them made every on-demand run fall back to csv even for
      // a json-configured report (the cron path selects them via rescheduleAll).
      // `schedule` is selected because the report PERIOD is derived from the
      // cadence (periodDaysForSchedule). Omitting it made the helper see undefined
      // and fall back to 30 days, so an on-demand run of a daily report still
      // covered a month while the cron run of the same schedule covered a day.
      sql`SELECT id, name, report_type, framework, format, recipients, tenant_id, schedule FROM scheduled_reports
          WHERE id = ${id} AND tenant_id = ${tenantId} LIMIT 1`
    );
    const rows = ((result as any).rows ?? result) as any[];
    if (!rows.length) {
      return { success: false, found: false, message: "Scheduled report not found" };
    }

    const sched = rows[0];
    await db.execute(
      sql`UPDATE scheduled_reports SET last_run_at = NOW() WHERE id = ${id} AND tenant_id = ${tenantId}`
    );
    const run = await executeSchedule(sched, "on-demand", deps);
    return {
      success: run.success,
      found: true,
      message: run.message,
      ...(run.downloadUrl ? { downloadUrl: run.downloadUrl } : {}),
      delivery: run.delivery,
      nextRunAt: run.nextRunAt ? run.nextRunAt.toISOString() : null,
    };
  } catch (err: any) {
    // An id the column cannot hold is "no such schedule", not a run that failed.
    if (isMalformedInputError(err)) return { success: false, found: false, message: "Scheduled report not found" };
    await recordRunOutcome(id, "failed", (err?.message ?? String(err)).slice(0, 500));
    log.error(`On-demand report failed before it could run (id=${id}): ${err?.message ?? String(err)}`, { stack: err?.stack });
    return { success: false, found: true, message: "Report execution failed. See server logs for details." };
  }
}
