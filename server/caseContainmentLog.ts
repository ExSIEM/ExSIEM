/**
 * A containment dispatched from a case is written onto the case.
 *
 * The case page's Artifacts panel posts block_ip / isolate_host /
 * disable_user to POST /api/soar/execute, and that route wrote only
 * soar_actions. The case's timeline, its Automation panel and its "To
 * containment" tile all said nothing ran — the one action with real
 * consequences left no trace on the record it was taken for. The panel now
 * sends caseId; the route checks the case is this tenant's BEFORE
 * dispatching (an analyst must not contain on behalf of a case they cannot
 * open), and afterwards writes a `containment` activity carrying the
 * action, the target and the outcome — failed containments included, since
 * "we tried and no effector could carry it out" is part of the record.
 */
import { and, eq } from "drizzle-orm";
import { db } from "./db";
import { cases, logCaseActivity } from "./caseRoutes";

export type ContainmentCase = { ok: true; caseId: string | null } | { ok: false; error: string };

/** Validate the optional caseId: absent is fine, foreign or unknown is refused. */
export async function resolveContainmentCase(tenantId: string, caseId: unknown): Promise<ContainmentCase> {
  if (caseId === undefined || caseId === null || caseId === "") return { ok: true, caseId: null };
  if (typeof caseId !== "string") return { ok: false, error: "caseId must be a case id in this tenant" };
  const [row] = await db.select({ id: cases.id }).from(cases)
    .where(and(eq(cases.id, caseId), eq(cases.tenantId, tenantId))).limit(1);
  if (!row) return { ok: false, error: "caseId must be a case id in this tenant" };
  return { ok: true, caseId: row.id };
}

/** The row's wording: action, target, outcome. Exported for the gate. */
export function containmentContent(actionType: string, target: string, status: string, result: string): string {
  return `${actionType} ${target} — ${status}: ${result}`;
}

/**
 * Write the containment onto the case. Never throws: the action has already
 * been dispatched and recorded in soar_actions, and a timeline failure must
 * not turn that into a 500 for the caller.
 */
export async function recordCaseContainment(opts: {
  tenantId: string;
  caseId: string | null;
  userId: string | null;
  actionType: string;
  target: string;
  status: string;
  result: string;
}): Promise<boolean> {
  if (!opts.caseId) return false;
  try {
    await logCaseActivity(opts.caseId, opts.tenantId, "containment",
      containmentContent(opts.actionType, opts.target, opts.status, opts.result),
      opts.userId, opts.actionType, opts.status);
    return true;
  } catch {
    return false;
  }
}
