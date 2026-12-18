import { cycleWatch } from "./cycleWatch";
import cron from "node-cron";
import type { ScheduledTask } from "node-cron";
import { and, eq } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { soarPlaybookExecutions, soarPlaybooks } from "@shared/schema";
import { executePlaybook, playbookCooldownActive } from "./soarEngine";

const log = createChildLogger("soar-scheduler");

interface RegisteredSchedule {
  task: ScheduledTask;
  expression: string;
  timezone: string;
}

const tasks = new Map<string, RegisteredSchedule>();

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
let reconcileTimer: NodeJS.Timeout | null = null;
let reconciling = false;

/**
 * How often a scheduled playbook may fire, at most.
 *
 * A syntax check is not a cadence check. `cron.validate` accepts the six-field,
 * per-second form AND three separate five-field spellings of every-minute: a
 * bare star, a step of one, the range 0-59, and a sixty-entry list. This
 * module's first version rejected only the six-field case, so the other three
 * passed — and the thing on the other side of this schedule executes RESPONSE
 * ACTIONS: block an address, isolate a host, notify. Sixty containment runs an
 * hour is the response storm cooldown exists to prevent.
 *
 * Cooldown is not a floor either. `cooldownMinutes` defaults to 5, but the
 * create schema accepts 0 and playbookCooldownActive() returns false for 0 —
 * so `{ schedule: "* * * * *", cooldownMinutes: 0 }` is reachable and unthrottled.
 *
 * server/reportScheduler.ts learned this for scheduled reports and floors them
 * hard (a handful of fixed literal minutes). Response automation legitimately
 * wants "every 15 minutes", which that rule rejects, so this counts the minute
 * field's ACTUAL fires per hour instead of pattern-matching its spelling: a
 * step, a range and a list are all expanded and measured the same way.
 *
 * (Spellings are described in words above rather than shown: a cron step written
 * literally inside a block comment closes it.)
 *
 * The hour/day fields deliberately do not enter into it. `* 3 * * *` still fires
 * sixty times, just all inside one hour.
 */
export const MAX_SCHEDULE_FIRES_PER_HOUR = 12;   // i.e. no faster than every 5 minutes

/** Expand one cron minute field to the set of minutes it fires on, or null if unparseable. */
export function minuteFieldFires(field: string): number | null {
  const minutes = new Set<number>();
  for (const token of field.split(",")) {
    const m = /^(\*|\d{1,2}(?:-\d{1,2})?)(?:\/(\d{1,2}))?$/.exec(token.trim());
    if (!m) return null;
    const step = m[2] ? Number(m[2]) : 1;
    if (!Number.isInteger(step) || step < 1 || step > 59) return null;
    let lo = 0, hi = 59;
    if (m[1] !== "*") {
      const [a, b] = m[1].split("-").map(Number);
      lo = a; hi = b === undefined ? a : b;
      if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo > 59 || hi > 59 || lo > hi) return null;
    }
    for (let v = lo; v <= hi; v += step) minutes.add(v);
  }
  return minutes.size || null;
}

/** True when the expression is a standard five-field cron no faster than the floor. */
export function scheduleCadenceOk(expression: string): boolean {
  const fields = expression.trim().split(/\s+/);
  if (fields.length !== 5) return false;          // six fields = per-second
  if (!cron.validate(expression)) return false;
  const fires = minuteFieldFires(fields[0]);
  return fires !== null && fires <= MAX_SCHEDULE_FIRES_PER_HOUR;
}

const warnedUnusable = new Set<string>();
function scheduleConfig(playbook: any): { expression: string; timezone: string } | null {
  const raw = playbook?.triggerConditions;
  const conditions = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const expression = typeof conditions.schedule === "string" ? conditions.schedule.trim() : "";
  const timezone = typeof conditions.timezone === "string" && conditions.timezone.trim()
    ? conditions.timezone.trim()
    : "UTC";

  if (!scheduleCadenceOk(expression)) {
    // Said once per playbook and expression, not on every reconcile: three of
    // the shipped scheduled playbooks once had no schedule (they have one now —
    // outOfBoxPlaybooks.fillMissingShippedSchedules), every tenant held a copy,
    // and at 100 tenants this was 600 warnings a minute saying the same thing.
    const key = `${playbook?.id}\u0000${expression}`;
    if (!warnedUnusable.has(key)) {
      if (warnedUnusable.size >= 20_000) warnedUnusable.clear();
      warnedUnusable.add(key);
      log.warn("Skipping scheduled SOAR playbook with an unusable cron expression", { playbookId: playbook?.id, expression });
    }
    return null;
  }
  try {
    Intl.DateTimeFormat("en-US", { timeZone: timezone }).format();
  } catch {
    log.warn("Skipping scheduled SOAR playbook with invalid timezone", { playbookId: playbook?.id, timezone });
    return null;
  }
  return { expression, timezone };
}

async function hasPendingApproval(playbookId: string): Promise<boolean> {
  const [pending] = await db.select({ id: soarPlaybookExecutions.id })
    .from(soarPlaybookExecutions)
    .where(and(
      eq(soarPlaybookExecutions.playbookId, playbookId),
      eq(soarPlaybookExecutions.status, "waiting_approval"),
    ))
    .limit(1);
  return !!pending;
}

async function dispatchScheduledPlaybook(playbookId: string, expression: string): Promise<void> {
  try {
    // Re-read the playbook instead of trusting the object captured when this cron
    // task was registered. Reconciliation only re-registers a task when the
    // EXPRESSION or TIMEZONE changes, so a captured row keeps its original
    // requiresApproval, cooldownMinutes and isEnabled for as long as the schedule
    // text is untouched: an operator who switches a containment playbook to
    // approval-required, lengthens its cooldown, or disables it would watch the
    // old settings keep firing. It also closes the window between a delete and
    // the next 60-second reconcile.
    const [playbook] = await db.select().from(soarPlaybooks)
      .where(eq(soarPlaybooks.id, playbookId))
      .limit(1);
    if (!playbook) {
      log.info("Skipping scheduled SOAR run for a playbook that no longer exists", { playbookId });
      return;
    }
    if (!(playbook as any).isEnabled || (playbook as any).triggerType !== "scheduled") {
      log.info("Skipping scheduled SOAR run for a playbook that is no longer an enabled schedule", { playbookId, name: (playbook as any).name });
      return;
    }

    // A scheduled, approval-gated run must not create one new pending approval on
    // every cron tick. The next schedule can queue only after the analyst has
    // approved, rejected, or timed out the preceding execution.
    if ((playbook as any).requiresApproval && await hasPendingApproval(playbookId)) {
      log.info("Skipping scheduled SOAR run with existing pending approval", { playbookId, name: (playbook as any).name });
      return;
    }

    if (await playbookCooldownActive(playbookId, (playbook as any).cooldownMinutes)) {
      log.info("Skipping scheduled SOAR run during cooldown", { playbookId, name: (playbook as any).name });
      return;
    }

    await executePlaybook(
      playbookId,
      null,
      "scheduled",
      undefined,
      undefined,
      {
        schedule: expression,
        scheduledAt: new Date().toISOString(),
      },
    );
  } catch (err: any) {
    log.error(`Scheduled SOAR execution failed for ${playbookId}: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_soar_schedule_reconcile = cycleWatch("soar-schedule-reconcile");
async function reconcileSchedules(): Promise<void> {
  if (_watch_soar_schedule_reconcile.busy(reconciling)) return;
  reconciling = true;
  try {
    const playbooks = await db.select().from(soarPlaybooks)
      .where(and(
        eq(soarPlaybooks.triggerType, "scheduled"),
        eq(soarPlaybooks.isEnabled, true),
      ));
    const desired = new Set<string>();

    for (const playbook of playbooks as any[]) {
      const config = scheduleConfig(playbook);
      if (!config) continue;
      desired.add(playbook.id);
      const existing = tasks.get(playbook.id);
      if (existing && existing.expression === config.expression && existing.timezone === config.timezone) continue;
      if (existing) stopTask(existing.task, `scheduled playbook ${playbook.id}`);

      const task = cron.schedule(
        config.expression,
        () => { void dispatchScheduledPlaybook(playbook.id, config.expression); },
        { timezone: config.timezone },
      );
      tasks.set(playbook.id, { task, expression: config.expression, timezone: config.timezone });
      log.info("Registered scheduled SOAR playbook", { playbookId: playbook.id, name: playbook.name, schedule: config.expression, timezone: config.timezone });
    }

    for (const [id, registered] of tasks) {
      if (!desired.has(id)) {
        stopTask(registered.task, `scheduled playbook ${id}`);
        tasks.delete(id);
        log.info("Removed inactive scheduled SOAR playbook", { playbookId: id });
      }
    }
  } catch (err: any) {
    log.error(`SOAR scheduler reconciliation failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  } finally {
    reconciling = false;
  }
}

/** Start only from the elected leader. Reconciliation picks up create/edit/disable changes. */
export function startSoarScheduler(): void {
  if (reconcileTimer) return;
  void reconcileSchedules();
  reconcileTimer = setInterval(() => { void reconcileSchedules(); }, 60_000);
  reconcileTimer.unref?.();
  log.info("SOAR scheduler started (60-second reconciliation)");
}

/** Stop on leadership loss so a demoted worker cannot keep dispatching shared playbooks. */
export function stopSoarScheduler(): void {
  if (reconcileTimer) {
    clearInterval(reconcileTimer);
    reconcileTimer = null;
  }
  for (const [id, registered] of tasks) stopTask(registered.task, `scheduled playbook ${id}`);
  tasks.clear();
  log.info("SOAR scheduler stopped");
}
