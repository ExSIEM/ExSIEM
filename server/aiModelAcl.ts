/**
 * Per-user AI model access control (granular allowlist).
 *
 * A user with one or more rows in ai_model_user_access may use ONLY those
 * models; a user with no rows inherits the full tenant model set
 * (default-allow, backward compatible). Enforced in aiModelProvider at the
 * model-selection chokepoint, and managed via /api/users/:id/model-access.
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-model-acl");

/**
 * The set of model ids a user is restricted to, or null if unrestricted (no ACL
 * rows → inherit tenant). Returns null on any error (fail-open to tenant scope —
 * tenant isolation still applies; this layer only narrows further).
 */
export async function getAllowedModelIds(userId?: string | null): Promise<Set<string> | null> {
  if (!userId) return null;
  try {
    const res: any = await db.execute(sql`SELECT model_id FROM ai_model_user_access WHERE user_id = ${userId}`);
    const rows = res.rows ?? [];
    if (!rows.length) return null;
    return new Set(rows.map((r: any) => r.model_id));
  } catch (e: any) { log.warn(`getAllowedModelIds failed: ${e?.message ?? String(e)}`); return null; }
}

/** List a user's allowed model ids (empty array = unrestricted). */
export async function listUserModelAccess(userId: string): Promise<string[]> {
  const set = await getAllowedModelIds(userId);
  return set ? [...set] : [];
}

/**
 * Replace a user's model allowlist. modelIds must already be validated as
 * visible to the tenant by the caller. An empty array clears the ACL (user
 * becomes unrestricted within the tenant).
 */
export async function setUserModelAccess(userId: string, tenantId: string | null, modelIds: string[]): Promise<void> {
  await db.execute(sql`DELETE FROM ai_model_user_access WHERE user_id = ${userId}`);
  const unique = Array.from(new Set(modelIds.filter(Boolean)));
  for (const modelId of unique) {
    await db.execute(sql`
      INSERT INTO ai_model_user_access (user_id, tenant_id, model_id)
      VALUES (${userId}, ${tenantId}, ${modelId})
      ON CONFLICT (user_id, model_id) DO NOTHING`);
  }
}
