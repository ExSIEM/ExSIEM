/**
 * Per-user AI task access control (granular allowlist).
 *
 * A user with one or more rows in ai_task_user_access may invoke AI ONLY for
 * those task types (e.g. "log_search" but not "anomaly_detection"); a user with
 * no rows may use every task (default-allow, backward compatible). Enforced in
 * aiModelProvider.chat() and managed via /api/users/:id/task-access.
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { ACL_UNRESTRICTED, aclPermits, type AclState } from "./aiAclState";

const log = createChildLogger("ai-task-acl");

/**
 * This user's task authorization: unrestricted, restricted to a set, or
 * UNAVAILABLE because the lookup failed. See server/aiAclState.ts — the previous
 * `Set | null` contract spelled "no rows" and "the query threw" the same way, and
 * isTaskAllowedForUser read that shared value as ALLOWED.
 *
 * Never throws.
 */
export async function getTaskAclState(userId?: string | null): Promise<AclState> {
  if (!userId) return ACL_UNRESTRICTED;
  try {
    const res: any = await db.execute(sql`SELECT task_type FROM ai_task_user_access WHERE user_id = ${userId}`);
    const rows = res.rows ?? [];
    if (!rows.length) return ACL_UNRESTRICTED;
    return { status: "restricted", allowed: new Set(rows.map((r: any) => r.task_type)) };
  } catch (e: any) {
    const reason = e?.message ?? String(e);
    log.error(`task ACL lookup failed for ${userId} — denying (fail closed): ${reason}`);
    return { status: "unavailable", reason };
  }
}

/**
 * True if the user may invoke AI for this task.
 *
 * An unrestricted user may; a restricted user may for tasks in their grant; a
 * user whose ACL could not be read may NOT. That last clause is the fix: the
 * function returned true on a database error, so a user confined to `log_search`
 * could invoke every task exactly while the table that says so was unreachable.
 *
 * An ABSENT taskType is no longer an automatic yes. It used to short-circuit to
 * `true` alongside the missing-userId case, which made "this call names no task"
 * indistinguishable from "there is nobody to check" — the same conflation
 * aiAclState.ts exists to prevent, one level up. A caller that never asks the
 * authorization question was therefore permitted, and that is exactly how
 * aiDashboardGenerator reached a model for an analyst restricted to `log_search`
 * (v79 V79-CR-002). An unnamed task now falls through to the ACL like any other:
 * an unrestricted user still passes, a restricted user does not, because no
 * grant can name a task that was never named.
 */
export async function isTaskAllowedForUser(userId: string | null | undefined, taskType?: string | null): Promise<boolean> {
  if (!userId) return true;
  return aclPermits(await getTaskAclState(userId), taskType ?? "");
}

/**
 * List a user's allowed task types for the management UI.
 *
 * THROWS when the ACL cannot be read — an empty array is how this product spells
 * "unrestricted", so rendering an unreadable ACL as one would show an
 * administrator a user with no restrictions who in fact has some.
 */
export async function listUserTaskAccess(userId: string): Promise<string[]> {
  const state = await getTaskAclState(userId);
  if (state.status === "unavailable") throw new Error(`task ACL unavailable: ${state.reason}`);
  return state.status === "restricted" ? [...state.allowed] : [];
}

/** Replace a user's task allowlist. Empty array clears the restriction. */
export async function setUserTaskAccess(userId: string, tenantId: string | null, taskTypes: string[]): Promise<void> {
  // ONE TRANSACTION — see setUserModelAccess. No rows means unrestricted, so a
  // delete that commits before a failing insert does not merely fail: it removes
  // the restriction it was replacing.
  const unique = Array.from(new Set(taskTypes.filter(Boolean)));
  await db.transaction(async (tx: typeof db) => {
    await tx.execute(sql`DELETE FROM ai_task_user_access WHERE user_id = ${userId}`);
    for (const taskType of unique) {
      await tx.execute(sql`
        INSERT INTO ai_task_user_access (user_id, tenant_id, task_type)
        VALUES (${userId}, ${tenantId}, ${taskType})
        ON CONFLICT (user_id, task_type) DO NOTHING`);
    }
  });
}
