import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { createComplianceRun, evaluateComplianceRun } from "./routes/productionSiem";
import { sendScheduledReportEmail } from "./emailService";
import { publicUrlFor } from "./lib/publicUrl";

const clog = createChildLogger("compliance-scheduler");

// Scheduled compliance-report dispatch. compliance_reports.isScheduled / scheduleFrequency
// / nextScheduledRun were persisted (and shown in the UI as "scheduled") but NOTHING ever
// read them — a report marked "monthly" never auto-generated or emailed. This leader-gated
// sweep advances nextScheduledRun and generates + emails each report when it comes due.

const SWEEP_INTERVAL_MS = 60_000;
let sweepTimer: ReturnType<typeof setInterval> | null = null;

// Period covered by a report of a given frequency (used as the evaluation window + email note).
const FREQ_PERIOD_DAYS: Record<string, number> = {
  daily: 1, weekly: 7, monthly: 30, quarterly: 90, annually: 365,
};

// A valid day-of-month anchor (1-31) or null. schedule_day_of_month is the user's
// intended run day; anything out of range is ignored.
function validAnchorDay(v: any): number | null {
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= 31 ? n : null;
}

// Add n months in UTC, clamping the day to the target month's last day so a schedule
// anchored on the 31st doesn't overflow (Jan 31 + 1mo → Feb 28/29, not Mar 3).
//
// anchorDay is the STABLE intended day-of-month. Passing it is what prevents permanent
// drift: without it the day is re-derived from `from` (the previous, already-clamped
// run), so once February clamps a day-31 schedule down to the 28th every later month
// re-uses 28 and the schedule collapses to the 28th forever. With the anchor, February
// still clamps to 28 but March re-expands to 31. When anchorDay is null (no configured
// schedule_day_of_month) we fall back to `from`'s day — the legacy behavior.
function addMonthsUTC(from: Date, n: number, anchorDay?: number | null): Date {
  const day = anchorDay ?? from.getUTCDate();
  const x = new Date(from.getTime());
  x.setUTCDate(1);
  x.setUTCMonth(x.getUTCMonth() + n);
  const lastDay = new Date(Date.UTC(x.getUTCFullYear(), x.getUTCMonth() + 1, 0)).getUTCDate();
  x.setUTCDate(Math.min(day, lastDay));
  return x;
}

// Advance a date by one interval of the given frequency using calendar arithmetic (UTC),
// not fixed millisecond addition, so month/quarter/year boundaries don't drift. anchorDay
// (schedule_day_of_month) keeps month-based advances pinned to the intended day.
function advance(from: Date, freq: string, anchorDay?: number | null): Date {
  const d = new Date(from.getTime());
  switch (freq) {
    case "daily": d.setUTCDate(d.getUTCDate() + 1); return d;
    case "weekly": d.setUTCDate(d.getUTCDate() + 7); return d;
    case "monthly": return addMonthsUTC(from, 1, anchorDay);
    case "quarterly": return addMonthsUTC(from, 3, anchorDay);
    case "annually": return addMonthsUTC(from, 12, anchorDay);
    default: return addMonthsUTC(from, 1, anchorDay); // default monthly
  }
}

// Next run STRICTLY in the future — loops past any slots missed during downtime so a
// long outage fires the report once (catching up to the next future slot), not N times.
// anchorDay is threaded through every step so the catch-up loop can't drift either.
function computeNext(from: Date, freq: string, now: Date, anchorDay?: number | null): Date {
  let d = advance(from, freq, anchorDay);
  let guard = 0;
  while (d.getTime() <= now.getTime() && guard++ < 10_000) d = advance(d, freq, anchorDay);
  return d;
}

// On first run, backfill nextScheduledRun for any scheduled report that never had one
// (every template-created report — the create route never set it). Without this a NULL
// would either be treated as due-now (firing everything at once) or never fire.
async function backfillNextRuns(): Promise<void> {
  try {
    const rows: any = await db.execute(sql`
      SELECT id, schedule_frequency, schedule_day_of_month FROM compliance_reports
      WHERE is_scheduled = true AND next_scheduled_run IS NULL AND schedule_frequency IS NOT NULL
    `);
    const now = new Date();
    for (const r of (rows.rows ?? [])) {
      const next = computeNext(now, r.schedule_frequency, now, validAnchorDay(r.schedule_day_of_month));
      await db.execute(sql`UPDATE compliance_reports SET next_scheduled_run = ${next} WHERE id = ${r.id}`);
    }
    if ((rows.rows ?? []).length > 0) clog.info(`Backfilled next-run for ${(rows.rows).length} scheduled compliance report(s)`);
  } catch (err: any) {
    clog.warn(`Compliance next-run backfill failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

let sweepInFlight = false;
async function sweep(): Promise<void> {
  // One sweep at a time: a 60 s interval with no in-flight guard let a slow
  // sweep (500 due reports x five count queries each) overlap the next tick.
  if (sweepInFlight) { clog.warn("Compliance report sweep skipped — previous sweep still running"); return; }
  sweepInFlight = true;
  try {
    // Candidates that are due. We claim each atomically below so a second leader/tick
    // can't double-fire.
    const due: any = await db.execute(sql`
      SELECT id, tenant_id, name, framework, schedule_frequency, schedule_day_of_month,
             email_recipients, export_format, next_scheduled_run
      FROM compliance_reports
      WHERE is_scheduled = true AND next_scheduled_run IS NOT NULL AND next_scheduled_run <= NOW()
      LIMIT 500
    `);
    const now = new Date();
    for (const r of (due.rows ?? [])) {
      const freq = r.schedule_frequency || "monthly";
      const next = computeNext(new Date(r.next_scheduled_run), freq, now, validAnchorDay(r.schedule_day_of_month));
      // Atomic claim: advance next_scheduled_run only if it's STILL due. If another
      // node already advanced it, this matches 0 rows → skip (no double-send).
      const claimed: any = await db.execute(sql`
        UPDATE compliance_reports
           SET next_scheduled_run = ${next},
               last_generated_at  = NOW(),
               generation_count   = COALESCE(generation_count, 0) + 1
         WHERE id = ${r.id} AND is_scheduled = true AND next_scheduled_run <= NOW()
        RETURNING id
      `);
      if (!(claimed.rows ?? []).length) continue; // lost the race

      // Claim succeeded — generate + email. Isolated so one bad report never aborts the sweep.
      try {
        const periodDays = FREQ_PERIOD_DAYS[freq] ?? 30;
        const periodEnd = new Date();
        const periodStart = new Date(periodEnd.getTime() - periodDays * 24 * 60 * 60 * 1000);
        const run = await createComplianceRun(r.id, r.tenant_id, null, periodStart, periodEnd);
        const result = await evaluateComplianceRun(run.id, r.tenant_id, periodStart, periodEnd);

        // Resolve tenant name for the email (best-effort).
        let tenantName: string | undefined;
        try {
          const t: any = await db.execute(sql`SELECT name FROM tenants WHERE id = ${r.tenant_id} LIMIT 1`);
          tenantName = t.rows?.[0]?.name;
        } catch { /* non-fatal */ }

        // Email the recipients (no PDF artifact is produced by the compliance generator —
        // send a link to the run + the score summary). sendScheduledReportEmail already
        // no-ops safely on empty recipients / SENDGRID unset, and never throws.
        const recipients: string[] = Array.isArray(r.email_recipients) ? r.email_recipients : [];
        await sendScheduledReportEmail(recipients, {
          reportName: `${r.name}${result ? ` — score ${result.overallScore}%` : ""}`,
          tenantName,
          format: r.export_format,
          // Absolute (PUBLIC_BASE_URL) and pointing at a page that exists: the
          // SPA has /compliance, not /compliance-reports/:id/runs, and a
          // root-relative href resolves to nothing in a mail client.
          downloadUrl: publicUrlFor(`/compliance?report=${encodeURIComponent(r.id)}`),
          periodDays,
        });
        clog.info(`Dispatched scheduled compliance report "${r.name}" (tenant=${r.tenant_id}, runId=${run.id}, next=${next.toISOString()})`);
      } catch (genErr: any) {
        clog.error(`Scheduled compliance report ${r.id} generation/email failed: ${genErr?.message ?? String(genErr)}`, { stack: genErr?.stack });
        // The claim already stamped last_generated_at / generation_count, so a
        // failed run looked freshly generated. Retry in an hour instead of
        // waiting a whole period, and take the phantom generation back.
        await db.execute(sql`
          UPDATE compliance_reports
             SET next_scheduled_run = NOW() + INTERVAL '1 hour',
                 generation_count   = GREATEST(COALESCE(generation_count, 1) - 1, 0)
           WHERE id = ${r.id}
        `).catch(() => {});
      }
    }
  } catch (err: any) {
    clog.error(`Compliance report sweep failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  } finally {
    sweepInFlight = false;
  }
}

export async function initComplianceReportScheduler(): Promise<void> {
  await backfillNextRuns();
  await sweep(); // immediate first pass
  sweepTimer = setInterval(() => { sweep().catch(() => {}); }, SWEEP_INTERVAL_MS);
  sweepTimer.unref?.();
  clog.info("Compliance report scheduler started (60s sweep)");
}

export function stopComplianceReportScheduler(): void {
  if (sweepTimer) { clearInterval(sweepTimer); sweepTimer = null; }
}

// Exported for tests.
export const __test = { advance, computeNext, addMonthsUTC, validAnchorDay, backfillNextRuns, sweep };
