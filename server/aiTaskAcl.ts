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

const log = createChildLogger("ai-task-acl");

/** Allowed task types for a user, or null if unrestricted (no rows). */
export async function getAllowedTaskTypes(userId?: string | null): Promise<Set<string> | null> {
  if (!userId) return null;
  try {
    const res: any = await db.execute(sql`SELECT task_type FROM ai_task_user_access WHERE user_id = ${userId}`);
    const rows = res.rows ?? [];
    if (!rows.length) return null;
    return new Set(rows.map((r: any) => r.task_type));
  } catch (e: any) { log.warn(`getAllowedTaskTypes failed: ${e?.message ?? String(e)}`); return null; }
}

/** True if the user may invoke AI for this task (unrestricted users always may). */
export async function isTaskAllowedForUser(userId: string | null | undefined, taskType?: string | null): Promise<boolean> {
  if (!userId || !taskType) return true;
  const allowed = await getAllowedTaskTypes(userId);
  return allowed == null || allowed.has(taskType);
}

export async function listUserTaskAccess(userId: string): Promise<string[]> {
  const set = await getAllowedTaskTypes(userId);
  return set ? [...set] : [];
}

/** Replace a user's task allowlist. Empty array clears the restriction. */
export async function setUserTaskAccess(userId: string, tenantId: string | null, taskTypes: string[]): Promise<void> {
  await db.execute(sql`DELETE FROM ai_task_user_access WHERE user_id = ${userId}`);
  for (const taskType of Array.from(new Set(taskTypes.filter(Boolean)))) {
    await db.execute(sql`
      INSERT INTO ai_task_user_access (user_id, tenant_id, task_type)
      VALUES (${userId}, ${tenantId}, ${taskType})
      ON CONFLICT (user_id, task_type) DO NOTHING`);
  }
}
