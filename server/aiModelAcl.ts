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
import { ACL_UNRESTRICTED, type AclState } from "./aiAclState";

const log = createChildLogger("ai-model-acl");

/**
 * This user's model authorization: unrestricted, restricted to a set, or
 * UNAVAILABLE because the lookup failed.
 *
 * The previous contract returned `Set | null` and used `null` for both "no rows,
 * therefore unrestricted" and "the query threw". Its docstring called that
 * "fail-open to tenant scope — tenant isolation still applies; this layer only
 * narrows further", which is true about tenancy and beside the point: the
 * boundary that failed was the per-user one, and it failed open. An
 * administrator's restriction to one approved model evaporated during an
 * ACL-table error and the request went to the whole tenant model set.
 *
 * Never throws — an unreadable ACL is a state, not an exception, so a caller
 * cannot accidentally route it into an error path that resumes.
 */
export async function getModelAclState(userId?: string | null): Promise<AclState> {
  if (!userId) return ACL_UNRESTRICTED;
  try {
    const res: any = await db.execute(sql`SELECT model_id FROM ai_model_user_access WHERE user_id = ${userId}`);
    const rows = res.rows ?? [];
    if (!rows.length) return ACL_UNRESTRICTED;
    return { status: "restricted", allowed: new Set(rows.map((r: any) => r.model_id)) };
  } catch (e: any) {
    // error, not warn: this denies AI to the user, so it must be visible as a
    // condition rather than buried as a routine warning.
    const reason = e?.message ?? String(e);
    log.error(`model ACL lookup failed for ${userId} — denying (fail closed): ${reason}`);
    return { status: "unavailable", reason };
  }
}

/**
 * List a user's allowed model ids for the management UI.
 *
 * THROWS when the ACL cannot be read. The management read must not render an
 * unreadable ACL as an empty array, because an empty array is how this product
 * spells "unrestricted" — an administrator would be shown a user with no
 * restrictions who in fact has some.
 */
export async function listUserModelAccess(userId: string): Promise<string[]> {
  const state = await getModelAclState(userId);
  if (state.status === "unavailable") throw new Error(`model ACL unavailable: ${state.reason}`);
  return state.status === "restricted" ? [...state.allowed] : [];
}

/**
 * Replace a user's model allowlist. modelIds must already be validated as
 * visible to the tenant by the caller. An empty array clears the ACL (user
 * becomes unrestricted within the tenant).
 */
export async function setUserModelAccess(userId: string, tenantId: string | null, modelIds: string[]): Promise<void> {
  // ONE TRANSACTION. The delete and the inserts used to be separate
  // autocommitted statements, and no rows means unrestricted here — so an insert
  // that failed after the delete had already committed left the user with NO
  // restriction at all, or with only the prefix of the new grant that made it in.
  // The route returned an error while the authorization state had already been
  // widened; a reliability failure became an access expansion.
  const unique = Array.from(new Set(modelIds.filter(Boolean)));
  await db.transaction(async (tx: typeof db) => {
    await tx.execute(sql`DELETE FROM ai_model_user_access WHERE user_id = ${userId}`);
    for (const modelId of unique) {
      await tx.execute(sql`
        INSERT INTO ai_model_user_access (user_id, tenant_id, model_id)
        VALUES (${userId}, ${tenantId}, ${modelId})
        ON CONFLICT (user_id, model_id) DO NOTHING`);
    }
  });
}
