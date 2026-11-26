/**
 * Case SLA sweeper — the background half of the SLA contract.
 *
 * `cases.sla_breached` is a cached derivation of the one shared predicate
 * (SLA_BREACHED_SQL in caseRoutes). Before this module, the cache was only
 * reconciled when someone happened to open the case (GET /:id) or write to it
 * (PATCH) — so a breach on an untouched case was invisible: no timeline entry,
 * no notification, wrong queue counts until a human wandered past.
 *
 * The sweeper runs leader-only, once a minute, and does three things for every
 * case that has NEWLY crossed its deadline (flag still false, predicate true):
 *
 *   1. Latch the flag — one atomic UPDATE … RETURNING, so each case breaches
 *      exactly once even across sweeps and racing reconcile paths (both gate on
 *      the false→true transition).
 *   2. Write the durable `sla_breach` timeline entry — the same wording as the
 *      on-read reconcile, so the record is identical however the breach was
 *      noticed.
 *   3. Tell someone: a `case:sla-breached` WebSocket event per case (live queue
 *      badge), and ONE digest notification per tenant per sweep through the
 *      configured integrations (Slack/Teams/email/…) — per-case fan-out during
 *      a mass breach would be a notification storm.
 *   4. Tell the OWNER: a personal-inbox row for each breached case that has an
 *      assignee (server/userNotifications.ts), and — every tick, breach or no
 *      breach — one warning per assigned case inside the queue's own at-risk
 *      window (SLA_AT_RISK, under four hours to go). Both deduped per case,
 *      so a warning the analyst has read is not raised again next minute.
 *
 * Bounded: at most MAX_FLIPS_PER_SWEEP cases latch per pass and at most
 * SLA_WARNINGS_PER_SWEEP warnings are written; a larger backlog drains over
 * subsequent minutes rather than hammering one tick.
 */
import { cycleWatch } from "./cycleWatch";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { wsManager } from "./websocket";
import { SLA_BREACHED_SQL } from "./caseRoutes";
import { sendNotificationToAllIntegrations } from "./integrationService";
import { rescoreStaleBatch, RESCORE_BATCH } from "./caseTriage";
import { notifyAssigneesOfSlaBreach, warnAssigneesOfSlaRisk, SLA_WARNINGS_PER_SWEEP } from "./userNotifications";

const sweepLog = createChildLogger("case-sla-sweeper");

const SWEEP_INTERVAL_MS = 60_000;
const MAX_FLIPS_PER_SWEEP = 200;
const MAX_TITLES_PER_DIGEST = 5;

interface BreachedRow {
  id: string;
  tenant_id: string | null;
  title: string;
  severity: string;
  status: string;
  sla_deadline: string | Date;
  assigned_to: string | null;
}

let sweepTimer: NodeJS.Timeout | null = null;
let sweepInFlight = false;

/** One pass. Exported so the gate test can drive it against a live DB. */
export async function sweepCaseSlaBreaches(): Promise<{ flipped: number }> {
  // Atomic latch: only rows whose flag is still false and whose deadline has
  // passed (the shared predicate) flip, and RETURNING hands back exactly the
  // rows THIS pass latched — the once-per-breach guarantee.
  const res: any = await db.execute(sql`
    UPDATE cases SET sla_breached = true, updated_at = NOW()
    WHERE id IN (
      SELECT id FROM cases
      WHERE ${SLA_BREACHED_SQL} AND sla_breached = false
      LIMIT ${MAX_FLIPS_PER_SWEEP}
    )
    RETURNING id, tenant_id, title, severity, status, sla_deadline, assigned_to
  `);
  const rows: BreachedRow[] = (res.rows ?? []) as BreachedRow[];
  if (rows.length === 0) return { flipped: 0 };

  // Durable timeline entries — same wording as the on-read reconcile in
  // caseRoutes, so the record reads identically however the breach surfaced.
  // Batched insert + one counter bump per case; write first, then announce.
  try {
    await db.execute(sql`
      INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, old_value, new_value, performed_by, created_at)
      VALUES ${sql.join(rows.map((r) => sql`(
        ${randomUUID()}, ${r.id}, ${r.tenant_id},
        'sla_breach',
        ${`SLA breached — deadline ${new Date(r.sla_deadline).toISOString()} passed with the case still ${r.status}`},
        'false', 'true', NULL, NOW()
      )`), sql`, `)}
    `);
    await db.execute(sql`
      UPDATE cases SET activity_count = COALESCE(activity_count, 0) + 1
      WHERE id IN (${sql.join(rows.map((r) => sql`${r.id}`), sql`, `)})
    `);
  } catch (err: any) {
    sweepLog.warn(`Breach timeline write failed (flags already latched; next reads stay correct): ${err?.message ?? String(err)}`);
  }

  // The owner's inbox, one row per assigned case, once (write first, then announce).
  await notifyAssigneesOfSlaBreach(rows);

  // Live events per case, digest notification per tenant.
  const byTenant = new Map<string, BreachedRow[]>();
  for (const r of rows) {
    if (!r.tenant_id) continue;
    try {
      wsManager.notifyCaseSlaBreached(r.tenant_id, {
        id: r.id, title: r.title, severity: r.severity, slaDeadline: r.sla_deadline, assignedTo: r.assigned_to,
      });
    } catch { /* live updates are best-effort */ }
    const list = byTenant.get(r.tenant_id) ?? [];
    list.push(r);
    byTenant.set(r.tenant_id, list);
  }

  for (const [tenantId, breached] of Array.from(byTenant.entries())) {
    const titles = breached.slice(0, MAX_TITLES_PER_DIGEST).map((r) => `• ${r.title} (${r.severity})`);
    const more = breached.length > MAX_TITLES_PER_DIGEST ? `\n…and ${breached.length - MAX_TITLES_PER_DIGEST} more` : "";
    sendNotificationToAllIntegrations(tenantId, {
      title: `Case SLA breached — ${breached.length} case${breached.length === 1 ? "" : "s"}`,
      message: `${titles.join("\n")}${more}\n\nOpen the case queue's SLA Breached tab to triage.`,
      severity: "high",
      source: "case-sla-sweeper",
      timestamp: new Date().toISOString(),
      metadata: { caseIds: breached.map((r) => r.id) },
      link: "/cases",
    }).catch((err: any) =>
      sweepLog.warn(`SLA-breach notification for tenant ${tenantId} failed: ${err?.message ?? String(err)}`));
  }

  sweepLog.info(`SLA sweep latched ${rows.length} newly breached case(s) across ${byTenant.size} tenant(s)`);
  return { flipped: rows.length };
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_case_sla_sweep = cycleWatch("case-sla-sweep");
/** Leader-only: started from index.ts's onBecomeLeader block. */
export function startCaseSlaSweeper(): void {
  if (sweepTimer) return;
  sweepTimer = setInterval(() => {
    if (_watch_case_sla_sweep.busy(sweepInFlight)) return; // a slow pass must not stack another behind it
    sweepInFlight = true;
    // The triage score shares this tick because it shares this tick's reason to
    // exist: half of it is the clock (SLA runway, staleness, age), so a stored
    // score with nothing refreshing it would drift until someone edited the
    // case — the same "only reconciled when a human wanders past" failure the
    // breach flag had before this sweeper existed. Latch breaches FIRST, then
    // rescore: a case that just breached should be scored as breached this
    // tick, not next one.
    // The at-risk warning runs on the same tick for the same reason the
    // rescore does: it is the clock, not an edit, that moves a case into the
    // four-hour window. Its own catch, so a failed warning pass never costs
    // the rescore behind it.
    sweepCaseSlaBreaches()
      .then(() => warnAssigneesOfSlaRisk().catch((err: any) =>
        sweepLog.warn(`SLA at-risk warnings skipped this tick: ${err?.message ?? String(err)}`)))
      .then(() => rescoreStaleBatch())
      .catch((err: any) => sweepLog.error(`Case SLA sweep failed: ${err?.message ?? String(err)}`, { stack: err?.stack }))
      .finally(() => { sweepInFlight = false; });
  }, SWEEP_INTERVAL_MS);
  sweepLog.info(`Case SLA sweeper started (every ${SWEEP_INTERVAL_MS / 1000}s, ≤${MAX_FLIPS_PER_SWEEP} latches, ≤${SLA_WARNINGS_PER_SWEEP} SLA warnings and ≤${RESCORE_BATCH} triage rescores/pass)`);
}

export function stopCaseSlaSweeper(): void {
  if (sweepTimer) {
    clearInterval(sweepTimer);
    sweepTimer = null;
  }
}
