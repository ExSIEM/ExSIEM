/**
 * Retry a failed playbook run from the step that failed.
 *
 * A run that failed at step 4 of 6 could only be run again from step 1 — which
 * sends the notification again, opens the ticket again and blocks the address
 * again. So people did not re-run; they finished by hand.
 *
 * A retry is a NEW run of the same playbook on the same trigger. For the steps
 * before the one it starts from:
 *
 *   - a step that succeeded in the earlier run is NOT run again. Its recorded
 *     result is put back where later steps read it ({{step_N_output…}} and its
 *     storeAs alias), and the new run's log says so.
 *   - `set_variable` and `condition` ARE run again: they touch nothing outside
 *     the run, and running them is what rebuilds the variables and branch flags
 *     the later steps depend on. So are `query_logs` and `collect_evidence`,
 *     which only read stored logs.
 *
 * From the chosen step on, the run is an ordinary run: same policy, same
 * approval (a playbook that needs approval needs it again), same protections.
 *
 * WHAT IS REFUSED, and said so rather than guessed at:
 *   - the playbook's steps changed since the earlier run (a step of that run no
 *     longer exists) — the recorded results no longer describe this playbook;
 *   - a step before the starting point jumps (`goto_step`) — order is then not
 *     "the steps before", and replaying it would be a guess;
 *   - the earlier run is not finished-and-failed, or is another playbook's or
 *     another tenant's.
 *
 * The plan is built from the EARLIER RUN'S STORED LOG, read here by id — never
 * from results supplied by the caller, which would let a request skip a step by
 * claiming it had already succeeded.
 */
import { and, eq } from "drizzle-orm";
import { db } from "./db";
import { soarPlaybookExecutions } from "@shared/schema";

export interface RetryRequest { of: string; fromStepId: string }
export interface PriorResult { stepId: string; status: string; output?: any }
export interface RetryPlan {
  of: string;
  fromIndex: number;
  /** Earlier results by step id — only the successful ones are reused. */
  prior: Map<string, PriorResult>;
  /** Steps already handled in this run, so a later jump back runs them for real. */
  used: Set<string>;
}

export const RETRYABLE_STATUSES = ["failed", "completed_with_errors"] as const;
/**
 * Run again on a retry. set_variable and condition are pure to the run and are
 * what rebuild its variables and branch flags; query_logs and collect_evidence
 * only READ stored logs, and put rows in the run that their recorded result
 * does not hold — re-reading is the only way later steps see them.
 */
const RERUN_ON_RETRY = new Set(["set_variable", "condition", "query_logs", "collect_evidence"]);
export const rerunsOnRetry = (actionType: string): boolean => RERUN_ON_RETRY.has(actionType);

/**
 * Some steps hand their result to later steps through a named slot in the run
 * as well as through {{step_N_output}} — the block_ip that targets "the address
 * the enrichment found", the steps that address "the case this run opened".
 * When such a step is reused instead of run, its slot is filled from the
 * recorded result, so the later steps find what they would have found.
 */
export function restoreStepContext(actionType: string, output: any, context: Record<string, any>): void {
  if (!output || typeof output !== "object") return;
  switch (actionType) {
    case "enrichment": context.enrichmentResult = output; break;
    case "ai_triage": context.triage = output; if (output.stopPlaybook) context._endPlaybook = true; break;
    case "ai_investigate": context.investigation = output; break;
    case "ai_agent": context.agent = output; break;
    case "create_case": if (typeof output.caseId === "string" && !context.caseId) context.caseId = output.caseId; break;
    case "add_to_watchlist":
      if (output.persisted === false && output.ioc) context.watchlist = [...(context.watchlist || []), { ioc: output.ioc, iocType: output.iocType }];
      break;
  }
}

const jumps = (step: any): boolean =>
  step?.onSuccess === "goto_step" || step?.onFailure === "goto_step"
  || step?.actionConfig?.trueAction === "goto_step" || step?.actionConfig?.falseAction === "goto_step";

/** The step of `log` a retry should start from by default: the first that failed. */
export function firstFailedStepId(log: unknown): string | null {
  if (!Array.isArray(log)) return null;
  const f = log.find((r: any) => r?.status === "failed" && r?.stepId);
  return f ? String(f.stepId) : null;
}

/**
 * Check a retry against the playbook as it is now. Pure — the stored log and
 * the current steps go in, a plan or the reason there cannot be one comes out.
 */
export function planRetry(req: RetryRequest, sourceLog: unknown, steps: Array<{ id: string; name?: string; actionType: string; onSuccess?: any; onFailure?: any; actionConfig?: any }>):
  { ok: true; plan: RetryPlan } | { ok: false; reason: string } {
  if (!Array.isArray(sourceLog) || sourceLog.length === 0) return { ok: false, reason: "the earlier run recorded no steps to continue from" };
  const fromIndex = steps.findIndex((s) => s.id === req.fromStepId);
  if (fromIndex < 0) return { ok: false, reason: "the step to start from is not in this playbook any more" };
  const ids = new Set(steps.map((s) => s.id));
  const gone = (sourceLog as any[]).find((r) => r?.stepId && !ids.has(String(r.stepId)));
  if (gone) return { ok: false, reason: `the playbook changed since that run (its step "${gone.stepName ?? gone.stepId}" no longer exists) — run it from the start` };
  const jumper = steps.slice(0, fromIndex).find(jumps);
  if (jumper) return { ok: false, reason: `the step "${jumper.name ?? jumper.id}" jumps to another step, so "the steps before" is not a fixed list — run it from the start` };
  const prior = new Map<string, PriorResult>();
  // Later entries win: a step a jump ran twice is described by its last result.
  for (const r of sourceLog as any[]) if (r?.stepId) prior.set(String(r.stepId), { stepId: String(r.stepId), status: String(r.status), output: r.output });
  // Starting past a step that never succeeded would silently drop it.
  const skipped = steps.slice(0, fromIndex).find((s) => !rerunsOnRetry(s.actionType) && prior.get(s.id)?.status === "failed");
  if (skipped) return { ok: false, reason: `the earlier step "${skipped.name ?? skipped.id}" failed in that run — start from it instead` };
  return { ok: true, plan: { of: req.of, fromIndex, prior, used: new Set() } };
}

/** A copy of a run's input without the retry marker — for every door except the retry route. */
export function stripRetryMarker(inputData: unknown): Record<string, any> {
  if (!inputData || typeof inputData !== "object" || Array.isArray(inputData)) return inputData as any;
  const { _retry: _dropped, ...rest } = inputData as Record<string, any>;
  void _dropped;
  return rest;
}

/** Read `_retry` from a run's input. Anything malformed is "not a retry". */
export function retryRequestOf(inputData: any): RetryRequest | null {
  const r = inputData?._retry;
  return r && typeof r.of === "string" && typeof r.fromStepId === "string" ? { of: r.of, fromStepId: r.fromStepId } : null;
}

/**
 * Load the plan for a run that carries `_retry`. Throws with the reason when
 * the earlier run cannot be continued — the engine fails the new run with it.
 */
export async function loadRetryPlan(inputData: any, playbook: { id: string; tenantId?: string | null }, steps: any[]): Promise<RetryPlan | null> {
  const req = retryRequestOf(inputData);
  if (!req) return null;
  const [src] = await db.select({
    id: soarPlaybookExecutions.id, playbookId: soarPlaybookExecutions.playbookId, tenantId: soarPlaybookExecutions.tenantId,
    status: soarPlaybookExecutions.status, executionLog: soarPlaybookExecutions.executionLog,
  }).from(soarPlaybookExecutions).where(and(eq(soarPlaybookExecutions.id, req.of), eq(soarPlaybookExecutions.playbookId, playbook.id)));
  if (!src || (src.tenantId ?? null) !== (playbook.tenantId ?? null)) throw new Error("Retry refused: the earlier run was not found for this playbook");
  if (!(RETRYABLE_STATUSES as readonly string[]).includes(String(src.status))) throw new Error(`Retry refused: the earlier run is ${src.status}, not a failed run`);
  const planned = planRetry(req, src.executionLog, steps);
  if (!planned.ok) throw new Error(`Retry refused: ${planned.reason}`);
  return planned.plan;
}
