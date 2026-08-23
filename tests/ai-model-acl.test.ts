/**
 * Per-user AI model access control (granular allowlist). Verifies the enforcement
 * at the model-selection chokepoint: a restricted user can only use models on
 * their allowlist; an unrestricted user inherits the tenant's models; and the
 * allowlist can't grant a model the tenant can't see.
 *
 * Usage: DATABASE_URL=... npx tsx tests/ai-model-acl.test.ts
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { aiModelProvider } from "../server/aiModelProvider";
// getAllowedModelIds is gone: its `Set | null` contract spelled "unrestricted"
// and "the lookup failed" the same way, and every consumer read that shared
// value as unrestricted. getModelAclState answers with a named state instead.
import { setUserModelAccess, listUserModelAccess, getModelAclState } from "../server/aiModelAcl";

const T = "acl11111-2222-3333-4444-555566660000";
const U = "acluser1-0000-0000-0000-000000000001";
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  delete process.env.ANTHROPIC_API_KEY; delete process.env.OPENAI_API_KEY;
  process.env.EXSIEM_PREFER_LOCAL_AI = "false"; // make selection purely priority-driven for determinism

  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'acl', 'a@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO users (id, email, role, tenant_id) VALUES (${U}, ${"acl-" + Date.now() + "@test"}, 'analyst', ${T}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ai_model_user_access WHERE user_id = ${U}`).catch(() => {});
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});

  // Two enabled tenant models. modelA is highest priority (default winner).
  const idA = randomUUID(), idB = randomUUID();
  await db.execute(sql`INSERT INTO ai_models (id, name, display_name, model_type, api_key, is_enabled, priority, tenant_id) VALUES (${idA}, 'model-a', 'Model A', 'openai', 'sk-a', true, 1, ${T})`);
  await db.execute(sql`INSERT INTO ai_models (id, name, display_name, model_type, api_key, is_enabled, priority, tenant_id) VALUES (${idB}, 'model-b', 'Model B', 'openai', 'sk-b', true, 2, ${T})`);

  // 1. unrestricted user → inherits tenant default (highest priority = model-a)
  check((await getModelAclState(U)).status === "unrestricted", "no ACL rows → unrestricted");
  let c = await aiModelProvider.getFallbackClient(T, U);
  check(!!c && c.model === "model-a", "unrestricted user gets tenant default (model-a)", `got ${c?.model}`);

  // 2. restrict user to model-b only → selection must yield model-b, not the higher-priority model-a
  await setUserModelAccess(U, T, [idB]);
  check((await listUserModelAccess(U)).length === 1, "ACL persisted (1 model)");
  c = await aiModelProvider.getFallbackClient(T, U);
  check(!!c && c.model === "model-b", "restricted user gets ONLY their allowed model (model-b)", `got ${c?.model}`);

  // 3. restricted to model-b, but model-b is disabled → no usable allowed model → denied
  await setUserModelAccess(U, T, [idB]);
  await db.execute(sql`UPDATE ai_models SET is_enabled = false WHERE id = ${idB}`);
  c = await aiModelProvider.getFallbackClient(T, U);
  check(c === null, "restricted user whose only allowed model is disabled → no client (denied)", `got ${c?.model}`);
  await db.execute(sql`UPDATE ai_models SET is_enabled = true WHERE id = ${idB}`);
  // and the FK prevents granting a model that doesn't exist at all
  let fkRejected = false;
  try { await setUserModelAccess(U, T, [randomUUID()]); } catch { fkRejected = true; }
  check(fkRejected, "granting a non-existent model id is rejected (FK)");

  // …and the REJECTED replacement left the prior restriction standing.
  //
  // This is the behavioural half of the transaction fix. The DELETE and the
  // INSERTs used to autocommit separately, over a model where no rows means
  // UNRESTRICTED — so an insert failing after the delete had committed did not
  // merely fail, it removed the restriction it was replacing. The route returned
  // an error while the user's authorization had already widened to the whole
  // tenant model set. The gate for this was a source-shape check that
  // `db.transaction(...)` wraps both statements; that cannot tell a real
  // transaction from one whose statements escaped it, which is what this does.
  const afterFailure = await listUserModelAccess(U);
  check(afterFailure.length === 1 && afterFailure[0] === idB,
    "a failed replacement rolls back — the prior restriction survives rather than being cleared",
    `got ${JSON.stringify(afterFailure)}`);
  check((await getModelAclState(U)).status === "restricted",
    "…so the user is still RESTRICTED, not silently promoted to unrestricted");

  await setUserModelAccess(U, T, []); // reset after the failed grant

  // 4. clearing the ACL restores tenant default
  await setUserModelAccess(U, T, []);
  check((await getModelAclState(U)).status === "unrestricted", "empty ACL clears restriction");
  c = await aiModelProvider.getFallbackClient(T, U);
  check(!!c && c.model === "model-a", "cleared ACL → back to tenant default", `got ${c?.model}`);

  // 5. a DIFFERENT user with no ACL is unaffected by U's restriction
  await setUserModelAccess(U, T, [idB]);
  c = await aiModelProvider.getFallbackClient(T, "someone-else-no-acl");
  check(!!c && c.model === "model-a", "other users unaffected by one user's ACL", `got ${c?.model}`);

  // cleanup
  await db.execute(sql`DELETE FROM ai_model_user_access WHERE user_id = ${U}`).catch(() => {});
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  delete process.env.EXSIEM_PREFER_LOCAL_AI;

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  AI model ACL: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
