/**
 * The Response Center and the run view — what automation is doing, read for a
 * person who has to decide something.
 *
 * The SOAR page was a playbook library with an execution table behind a tab: an
 * approval request was one yellow row among hundreds, showed a playbook name
 * and a status, and said nothing about what approving it would DO. Analysts —
 * the people who approve — could not open the page at all (it is a content
 * developer's page).
 *
 * This module builds the two read models those screens need, from rows that
 * already exist. Nothing here is estimated or invented:
 *   - an approval says what started it (the alert or offense, by title), which
 *     steps will run, which of them act on production (the engine's own
 *     ACTION_SURFACE classification), when the request expires (the playbook's
 *     approvalTimeoutMinutes) and whether THIS user may approve it (the
 *     engine's separation-of-duties rule: not the person who requested it);
 *   - a run is its steps in order, each with what the engine recorded for it.
 *
 * Every query is tenant-scoped by the caller's tenant; `undefined` is the
 * superadmin's cross-tenant view, as on the existing SOAR routes.
 */
import { RETRYABLE_STATUSES, firstFailedStepId, planRetry, rerunsOnRetry, retryRequestOf } from "./soarRetry";
import { listContainments, type ContainmentRecord } from "./containmentDispatch";
import { listHeldActions, listProtectedAssets, type HeldAction } from "./soarProtectedAssets";
import { and, desc, eq, inArray, sql } from "drizzle-orm";
import { db } from "./db";
import { alerts, offenses, soarPlaybookExecutions, soarPlaybookSteps, soarPlaybooks, users } from "@shared/schema";
import { surfaceOf, type ExecutionSurface } from "./soarExecutionSurface";
import { redactActionConfigSecrets } from "./soarEngine";

const DAY_MS = 24 * 60 * 60 * 1000;
const ACTIVE = ["pending", "running", "approved"] as const;
const OUTPUT_PREVIEW_CHARS = 2_000;

export interface TriggerSummary {
  source: string;                      // manual | alert | offense | schedule | api
  entityType: string | null;
  entityId: string | null;
  title: string | null;
  severity: string | null;
  /** Facts the trigger carries that say what will be acted on. */
  facts: { label: string; value: string }[];
}
export interface PlannedStep { id: string; order: number; name: string; actionType: string; surface: ExecutionSurface }
export interface ApprovalItem {
  id: string; playbookId: string; playbookName: string;
  waitingSince: string | null; expiresAt: string | null;
  trigger: TriggerSummary;
  requestedBy: string | null;          // a person's name, or null when a trigger queued it
  canApprove: boolean; cannotApproveReason: string | null;
  steps: PlannedStep[]; containmentSteps: number; externalSteps: number;
  caseId: string | null;
}
export interface RunningItem {
  id: string; playbookId: string; playbookName: string; status: string;
  currentStep: number; totalSteps: number; startedAt: string | null; trigger: TriggerSummary;
}

type ExecRow = typeof soarPlaybookExecutions.$inferSelect;
const iso = (d: Date | string | null | undefined): string | null => (d ? new Date(d).toISOString() : null);
const personName = (u: { firstName: string | null; lastName: string | null; email: string | null } | undefined): string | null =>
  u ? ([u.firstName, u.lastName].filter(Boolean).join(" ") || u.email || null) : null;

async function namesOf(ids: (string | null | undefined)[]): Promise<Map<string, string>> {
  const want = [...new Set(ids.filter((x): x is string => !!x))];
  const out = new Map<string, string>();
  if (!want.length) return out;
  const rows = await db.select({ id: users.id, firstName: users.firstName, lastName: users.lastName, email: users.email }).from(users).where(inArray(users.id, want));
  for (const r of rows) { const n = personName(r); if (n) out.set(r.id, n); }
  return out;
}

/** What started each run, by title — one query per entity kind, tenant-checked. */
async function triggersOf(rows: ExecRow[], tenantId: string | undefined): Promise<Map<string, TriggerSummary>> {
  const alertIds = rows.filter((r) => r.triggerEntityType === "alert" && r.triggerEntityId).map((r) => r.triggerEntityId!);
  const offenseIds = rows.filter((r) => r.triggerEntityType === "offense" && r.triggerEntityId).map((r) => r.triggerEntityId!);
  const [alertRows, offenseRows] = await Promise.all([
    alertIds.length ? db.select().from(alerts).where(tenantId ? and(inArray(alerts.id, alertIds), eq(alerts.tenantId, tenantId)) : inArray(alerts.id, alertIds)) : [],
    offenseIds.length ? db.select().from(offenses).where(tenantId ? and(inArray(offenses.id, offenseIds), eq(offenses.tenantId, tenantId)) : inArray(offenses.id, offenseIds)) : [],
  ]);
  const byAlert = new Map((alertRows as any[]).map((a) => [a.id as string, a]));
  const byOffense = new Map((offenseRows as any[]).map((o) => [o.id as string, o]));
  const fact = (facts: TriggerSummary["facts"], label: string, v: unknown) => { if (v !== null && v !== undefined && String(v).trim() !== "") facts.push({ label, value: String(v).slice(0, 200) }); };
  const out = new Map<string, TriggerSummary>();
  for (const r of rows) {
    const e: any = r.triggerEntityType === "alert" ? byAlert.get(r.triggerEntityId ?? "") : r.triggerEntityType === "offense" ? byOffense.get(r.triggerEntityId ?? "") : undefined;
    const facts: TriggerSummary["facts"] = [];
    if (e) {
      // An alert carries the matched event's fields in `metadata`; an offense
      // names its source address in its description (the engine reads the same
      // line when it hydrates {{triggerData.sourceIp}}).
      const m: any = e.metadata && typeof e.metadata === "object" ? e.metadata : {};
      const fromText = /Source IP:\s*([0-9a-fA-F:.]+)/.exec(String(e.description ?? ""))?.[1];
      fact(facts, "Source address", m.sourceIp ?? m.source_ip ?? fromText);
      fact(facts, "Destination address", m.destinationIp ?? m.destination_ip);
      fact(facts, "User", m.user ?? m.username);
      fact(facts, "Host", m.hostname ?? m.host);
    }
    out.set(r.id, {
      source: r.triggerSource, entityType: r.triggerEntityType ?? null, entityId: r.triggerEntityId ?? null,
      title: e ? String(e.title ?? "").slice(0, 300) || null : null, severity: e?.severity ?? null, facts,
    });
  }
  return out;
}

async function stepsOf(playbookIds: string[]): Promise<Map<string, PlannedStep[]>> {
  const out = new Map<string, PlannedStep[]>();
  const want = [...new Set(playbookIds)];
  if (!want.length) return out;
  const rows = await db.select().from(soarPlaybookSteps).where(inArray(soarPlaybookSteps.playbookId, want)).orderBy(soarPlaybookSteps.stepOrder);
  for (const s of rows) {
    const list = out.get(s.playbookId) ?? [];
    list.push({ id: s.id, order: s.stepOrder, name: s.name, actionType: s.actionType, surface: surfaceOf(s.actionType, s.actionConfig as any) });
    out.set(s.playbookId, list);
  }
  return out;
}

const scope = (tenantId: string | undefined) => (tenantId ? sql`tenant_id = ${tenantId}` : sql`TRUE`);

export type ContainmentItem = ContainmentRecord & { requestedByName: string | null; liftedByName: string | null };
export type HeldItem = HeldAction & { requestedByName: string | null; decidedByName: string | null; canApprove: boolean; cannotApproveReason: string | null };

export async function buildResponseCenter(tenantId: string | undefined, userId: string | undefined) {
  const execWhere = (statuses: readonly string[]) => tenantId
    ? and(eq(soarPlaybookExecutions.tenantId, tenantId), inArray(soarPlaybookExecutions.status, statuses as string[]))
    : inArray(soarPlaybookExecutions.status, statuses as string[]);
  // The JSONB columns are left out: an execution log runs to megabytes.
  const cols = {
    id: soarPlaybookExecutions.id, playbookId: soarPlaybookExecutions.playbookId, triggeredBy: soarPlaybookExecutions.triggeredBy,
    triggerSource: soarPlaybookExecutions.triggerSource, triggerEntityId: soarPlaybookExecutions.triggerEntityId,
    triggerEntityType: soarPlaybookExecutions.triggerEntityType, caseId: soarPlaybookExecutions.caseId, status: soarPlaybookExecutions.status,
    startedAt: soarPlaybookExecutions.startedAt, currentStep: soarPlaybookExecutions.currentStep, totalSteps: soarPlaybookExecutions.totalSteps,
    createdAt: soarPlaybookExecutions.createdAt, tenantId: soarPlaybookExecutions.tenantId,
  };
  type Lite = Pick<ExecRow, "id" | "playbookId" | "triggeredBy" | "triggerSource" | "triggerEntityId" | "triggerEntityType" | "caseId" | "status" | "startedAt" | "currentStep" | "totalSteps" | "createdAt" | "tenantId">;
  const [waiting, active]: [Lite[], Lite[]] = await Promise.all([
    db.select(cols).from(soarPlaybookExecutions).where(execWhere(["waiting_approval"])).orderBy(soarPlaybookExecutions.createdAt).limit(200),
    db.select(cols).from(soarPlaybookExecutions).where(execWhere(ACTIVE)).orderBy(desc(soarPlaybookExecutions.createdAt)).limit(100),
  ]);
  const both = [...waiting, ...active] as unknown as ExecRow[];
  const pbIds = [...new Set(both.map((r) => r.playbookId))];
  type PbRow = { id: string; name: string; approvalTimeoutMinutes: number | null };
  const [pbRows, steps, triggers, names] = await Promise.all([
    pbIds.length
      ? db.select({ id: soarPlaybooks.id, name: soarPlaybooks.name, approvalTimeoutMinutes: soarPlaybooks.approvalTimeoutMinutes }).from(soarPlaybooks).where(inArray(soarPlaybooks.id, pbIds)) as Promise<PbRow[]>
      : Promise.resolve([] as PbRow[]),
    stepsOf(waiting.map((r) => r.playbookId)),
    triggersOf(both, tenantId),
    namesOf(waiting.map((r) => r.triggeredBy)),
  ]);
  const pb = new Map(pbRows.map((p) => [p.id, p]));

  const approvals: ApprovalItem[] = waiting.map((r) => {
    const p = pb.get(r.playbookId);
    const planned = steps.get(r.playbookId) ?? [];
    const timeout = Number(p?.approvalTimeoutMinutes ?? 60);
    const own = !!r.triggeredBy && r.triggeredBy === userId;
    return {
      id: r.id, playbookId: r.playbookId, playbookName: p?.name ?? "(deleted playbook)",
      waitingSince: iso(r.createdAt), expiresAt: r.createdAt && timeout > 0 ? new Date(new Date(r.createdAt).getTime() + timeout * 60_000).toISOString() : null,
      trigger: triggers.get(r.id)!, requestedBy: r.triggeredBy ? names.get(r.triggeredBy) ?? null : null,
      canApprove: !own, cannotApproveReason: own ? "You requested this run. Someone else has to approve it." : null,
      steps: planned,
      containmentSteps: planned.filter((s) => s.surface === "containment").length,
      externalSteps: planned.filter((s) => s.surface === "external_notification" || s.surface === "external_integration").length,
      caseId: r.caseId ?? null,
    };
  });
  const running: RunningItem[] = active.map((r) => ({
    id: r.id, playbookId: r.playbookId, playbookName: pb.get(r.playbookId)?.name ?? "(deleted playbook)", status: r.status,
    currentStep: Number(r.currentStep ?? 0), totalSteps: Number(r.totalSteps ?? 0), startedAt: iso(r.startedAt), trigger: triggers.get(r.id)!,
  }));

  // ── The last 24 hours ────────────────────────────────────────────────────
  const since = new Date(Date.now() - DAY_MS);
  const [statusRes, failRes, alertRes, coverageRes, actionRes] = await Promise.all([
    db.execute(sql`SELECT status, COUNT(*)::int AS n FROM soar_playbook_executions WHERE ${scope(tenantId)} AND created_at >= ${since} GROUP BY status`),
    db.execute(sql`
      SELECT LEFT(error_message, 200) AS message, COUNT(*)::int AS n FROM soar_playbook_executions
      WHERE ${scope(tenantId)} AND created_at >= ${since} AND status IN ('failed', 'completed_with_errors') AND error_message IS NOT NULL
      GROUP BY 1 ORDER BY n DESC LIMIT 3`),
    // Alerts of the last day, and how many of them a playbook ran for — on the
    // alert itself or on the offense it was folded into.
    db.execute(sql`
      SELECT COUNT(*)::int AS total,
             COUNT(*) FILTER (WHERE EXISTS (
               SELECT 1 FROM soar_playbook_executions e
               WHERE e.tenant_id IS NOT DISTINCT FROM a.tenant_id
                 AND ((e.trigger_entity_type = 'alert' AND e.trigger_entity_id = a.id)
                   OR (a.offense_id IS NOT NULL AND e.trigger_entity_type = 'offense' AND e.trigger_entity_id = a.offense_id))
             ))::int AS with_run
      FROM alerts a WHERE ${tenantId ? sql`a.tenant_id = ${tenantId}` : sql`TRUE`} AND a.created_at >= ${since}`),
    // Where automation is missing: the kinds of alert, over a week, that no
    // playbook has run for.
    db.execute(sql`
      SELECT a.title, COUNT(*)::int AS n, MAX(a.severity) AS severity FROM alerts a
      WHERE ${tenantId ? sql`a.tenant_id = ${tenantId}` : sql`TRUE`} AND a.created_at >= ${new Date(Date.now() - 7 * DAY_MS)}
        AND NOT EXISTS (
          SELECT 1 FROM soar_playbook_executions e
          WHERE e.tenant_id IS NOT DISTINCT FROM a.tenant_id
            AND ((e.trigger_entity_type = 'alert' AND e.trigger_entity_id = a.id)
              OR (a.offense_id IS NOT NULL AND e.trigger_entity_type = 'offense' AND e.trigger_entity_id = a.offense_id)))
      GROUP BY a.title ORDER BY n DESC, a.title LIMIT 6`),
    // What each kind of action did in the last day, read from the step results
    // the engine recorded (bounded to the newest 300 runs).
    db.execute(sql`
      WITH recent AS (
        SELECT id, execution_log FROM soar_playbook_executions
        WHERE ${scope(tenantId)} AND created_at >= ${since} AND jsonb_typeof(execution_log) = 'array'
        ORDER BY created_at DESC LIMIT 300)
      SELECT s.action_type,
             COUNT(*) FILTER (WHERE l->>'status' = 'success')::int AS ok,
             COUNT(*) FILTER (WHERE l->>'status' = 'failed')::int AS failed,
             (ARRAY_AGG(LEFT(l->>'error', 200)) FILTER (WHERE l->>'status' = 'failed'))[1] AS last_error
      FROM recent r, jsonb_array_elements(r.execution_log) l
      JOIN soar_playbook_steps s ON s.id = l->>'stepId'
      GROUP BY s.action_type ORDER BY failed DESC, ok DESC`),
  ]);
  const rowsOf = (r: unknown) => ((r as any).rows ?? r ?? []) as any[];
  const byStatus: Record<string, number> = {};
  for (const r of rowsOf(statusRes)) byStatus[String(r.status)] = Number(r.n);
  const alertRow = rowsOf(alertRes)[0] ?? { total: 0, with_run: 0 };

  // Containments held because they landed on a protected asset. A tenant is
  // required: the hold and the list are both per tenant.
  let held: HeldItem[] = [], heldRecent: HeldItem[] = [], protectedAssets = 0;
  if (tenantId) {
    const [h, assets] = await Promise.all([listHeldActions(tenantId), listProtectedAssets(tenantId)]);
    const who = await namesOf([...h.open, ...h.recent].flatMap((x) => [x.requestedBy, x.decidedBy]));
    const shape = (x: HeldAction): HeldItem => ({
      ...x,
      requestedByName: x.requestedBy ? who.get(x.requestedBy) ?? null : null,
      decidedByName: x.decidedBy ? who.get(x.decidedBy) ?? null : null,
      canApprove: !!userId && x.requestedBy !== userId,
      cannotApproveReason: !userId ? "Sign in to decide this." : x.requestedBy === userId ? "You asked for this action, so someone else has to approve it." : null,
    });
    held = h.open.map(shape); heldRecent = h.recent.map(shape); protectedAssets = assets.length;
  }

  // What containment is in force right now, and what was lifted lately.
  let containments: ContainmentItem[] = [], containmentsLifted: ContainmentItem[] = [];
  if (tenantId) {
    const c = await listContainments(tenantId);
    const who = await namesOf([...c.active, ...c.lifted].flatMap((x) => [x.requestedBy, x.liftedBy]));
    const shape = (x: ContainmentRecord): ContainmentItem => ({
      ...x, requestedByName: x.requestedBy ? who.get(x.requestedBy) ?? null : null, liftedByName: x.liftedBy ? who.get(x.liftedBy) ?? null : null,
    });
    containments = c.active.map(shape); containmentsLifted = c.lifted.map(shape);
  }

  return {
    generatedAt: new Date().toISOString(),
    approvals, running, held, heldRecent, protectedAssets, containments, containmentsLifted,
    day: {
      since: since.toISOString(),
      runs: {
        total: Object.values(byStatus).reduce((a, b) => a + b, 0),
        completed: byStatus.completed ?? 0,
        failed: (byStatus.failed ?? 0) + (byStatus.completed_with_errors ?? 0),
        cancelled: byStatus.cancelled ?? 0,
        rejected: byStatus.rejected ?? 0,
      },
      failures: rowsOf(failRes).map((r) => ({ message: String(r.message), count: Number(r.n) })),
      alerts: { total: Number(alertRow.total ?? 0), withRun: Number(alertRow.with_run ?? 0) },
    },
    coverage: rowsOf(coverageRes).map((r) => ({ title: String(r.title), count: Number(r.n), severity: r.severity ? String(r.severity) : null })),
    actions: rowsOf(actionRes).map((r) => ({
      actionType: String(r.action_type), surface: surfaceOf(String(r.action_type)),
      ok: Number(r.ok), failed: Number(r.failed), lastError: r.last_error ? String(r.last_error) : null,
    })),
  };
}

export type StepState = "success" | "failed" | "skipped" | "waiting_approval" | "running" | "not_run";
export interface RunStep extends PlannedStep {
  state: StepState;
  durationMs: number | null;
  error: string | null;
  /** The engine's recorded output, as text, cut to a preview. */
  output: string | null; outputTruncated: boolean;
  /** Why a step was withheld (execution policy, a condition), when it was. */
  note: string | null;
  /** The step's configuration with secrets redacted. */
  config: Record<string, unknown>;
}

function retryOffer(run: ExecRow, stepRows: (typeof soarPlaybookSteps.$inferSelect)[]): { fromStepId: string; fromStepName: string; reuses: number } | { unavailable: string } | null {
  if (!(RETRYABLE_STATUSES as readonly string[]).includes(String(run.status))) return null;
  const fromStepId = firstFailedStepId(run.executionLog);
  if (!fromStepId) return { unavailable: "No step of this run failed, so there is nowhere to retry from — run the playbook from the start." };
  const planned = planRetry({ of: run.id, fromStepId }, run.executionLog, stepRows as any);
  if (!planned.ok) return { unavailable: `Cannot retry from the failed step: ${planned.reason}.` };
  const before = stepRows.slice(0, planned.plan.fromIndex);
  return {
    fromStepId,
    fromStepName: stepRows[planned.plan.fromIndex]?.name ?? "the failed step",
    reuses: before.filter((st) => !rerunsOnRetry(st.actionType) && planned.plan.prior.get(st.id)?.status === "success").length,
  };
}

export async function buildRunDetail(id: string, tenantId: string | undefined, userId: string | undefined) {
  const [run] = await db.select().from(soarPlaybookExecutions)
    .where(tenantId ? and(eq(soarPlaybookExecutions.id, id), eq(soarPlaybookExecutions.tenantId, tenantId)) : eq(soarPlaybookExecutions.id, id)).limit(1);
  if (!run) return null;
  const [playbook] = await db.select().from(soarPlaybooks).where(eq(soarPlaybooks.id, run.playbookId)).limit(1);
  const stepRows: (typeof soarPlaybookSteps.$inferSelect)[] = await db.select().from(soarPlaybookSteps).where(eq(soarPlaybookSteps.playbookId, run.playbookId)).orderBy(soarPlaybookSteps.stepOrder);
  const [triggers, names] = await Promise.all([triggersOf([run], tenantId), namesOf([run.triggeredBy, run.approvedBy])]);
  const log: any[] = Array.isArray(run.executionLog) ? (run.executionLog as any[]) : [];
  // A step can appear more than once in a log (a goto loop); the last entry is
  // where it ended up.
  const lastByStep = new Map<string, any>();
  for (const l of log) if (l && typeof l.stepId === "string") lastByStep.set(l.stepId, l);
  const finished = ["completed", "completed_with_errors", "failed", "cancelled", "rejected"].includes(run.status);
  const waiting = run.status === "waiting_approval";
  const current = Number(run.currentStep ?? 0);

  const steps: RunStep[] = stepRows.map((s, i) => {
    const l = lastByStep.get(s.id);
    let state: StepState = "not_run";
    if (l) state = l.status === "success" ? "success" : l.status === "failed" ? "failed" : "skipped";
    else if (waiting && i === 0) state = "waiting_approval";
    else if (!finished && !waiting && i === current) state = "running";
    const raw = l?.output === undefined || l?.output === null ? null : typeof l.output === "string" ? l.output : JSON.stringify(l.output, null, 2);
    return {
      id: s.id, order: s.stepOrder, name: s.name, actionType: s.actionType, surface: surfaceOf(s.actionType, s.actionConfig as any),
      state, durationMs: l ? Number(l.durationMs ?? 0) : null, error: l?.error ? String(l.error).slice(0, 1000) : null,
      output: raw ? raw.slice(0, OUTPUT_PREVIEW_CHARS) : null, outputTruncated: !!raw && raw.length > OUTPUT_PREVIEW_CHARS,
      note: l?.output && typeof l.output === "object" && typeof l.output.reason === "string" ? String(l.output.reason).slice(0, 400) : null,
      config: (redactActionConfigSecrets(s.actionConfig as any) ?? {}) as Record<string, unknown>,
    };
  });
  const timeout = Number(playbook?.approvalTimeoutMinutes ?? 60);
  const own = !!run.triggeredBy && run.triggeredBy === userId;
  return {
    id: run.id, status: run.status,
    playbook: { id: run.playbookId, name: playbook?.name ?? "(deleted playbook)", description: playbook?.description ?? null },
    trigger: triggers.get(run.id)!,
    requestedBy: run.triggeredBy ? names.get(run.triggeredBy) ?? null : null,
    approvedBy: run.approvedBy ? names.get(run.approvedBy) ?? null : null, approvedAt: iso(run.approvedAt),
    createdAt: iso(run.createdAt), startedAt: iso(run.startedAt), completedAt: iso(run.completedAt), durationMs: run.duration ?? null,
    caseId: run.caseId ?? null, errorMessage: run.errorMessage ?? null,
    approval: waiting ? {
      expiresAt: run.createdAt && timeout > 0 ? new Date(new Date(run.createdAt).getTime() + timeout * 60_000).toISOString() : null,
      canApprove: !own, cannotApproveReason: own ? "You requested this run. Someone else has to approve it." : null,
    } : null,
    canStop: run.status === "running",
    // Retry from the failed step (server/soarRetry.ts): offered when the run
    // failed and the retry can actually be planned against the playbook as it
    // is now; otherwise the reason is given instead of a button that 409s.
    retry: retryOffer(run, stepRows),
    retryOf: retryRequestOf(run.inputData)?.of ?? null,
    totals: { steps: steps.length, done: steps.filter((s) => s.state === "success").length, failed: steps.filter((s) => s.state === "failed").length, skipped: steps.filter((s) => s.state === "skipped").length },
    steps,
  };
}
