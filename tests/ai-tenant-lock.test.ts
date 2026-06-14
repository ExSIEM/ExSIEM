/**
 * AI tenant lock — a tenant's AI selection must never reach another tenant's
 * private model (its endpoint/key), while platform-wide (null-tenant) models
 * stay shared. Covers fallback selection, available-models listing, and the
 * getClientForTask runtime guard against a cross-tenant assignment.
 *
 * Usage: DATABASE_URL=... npx tsx tests/ai-tenant-lock.test.ts
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { aiModelProvider } from "../server/aiModelProvider";

const A = "a1a1a1a1-0000-0000-0000-000000000001";
const B = "b2b2b2b2-0000-0000-0000-000000000002";
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

async function addModel(id: string, name: string, tenantId: string | null) {
  await db.execute(sql`
    INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id)
    VALUES (${id}, ${name}, ${name}, 'vllm', ${"http://127.0.0.1:9/" + name}, true, 1, ${tenantId})`);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  delete process.env.ANTHROPIC_API_KEY; delete process.env.OPENAI_API_KEY;
  for (const t of [A, B]) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${"tl-" + t.slice(0,4)}, 'x@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ai_task_assignments WHERE tenant_id IN (${A}, ${B})`).catch(() => {});
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id IN (${A}, ${B}) OR name LIKE 'tl-model-%'`).catch(() => {});

  const aModelId = randomUUID(), bModelId = randomUUID(), globalId = randomUUID();
  await addModel(aModelId, "tl-model-A", A);
  await addModel(bModelId, "tl-model-B", B);
  await addModel(globalId, "tl-model-global", null);

  // 1. each tenant sees its own + global, NOT the other's private model
  const aModels = await aiModelProvider.getAvailableModels(A);
  const bModels = await aiModelProvider.getAvailableModels(B);
  check(aModels.some(m => m.id === aModelId) && aModels.some(m => m.id === globalId), "tenant A sees its own + global models");
  check(!aModels.some(m => m.id === bModelId), "tenant A does NOT see tenant B's private model");
  check(!bModels.some(m => m.id === aModelId), "tenant B does NOT see tenant A's private model");

  // 2. fallback selection never returns another tenant's private model
  const aFb = await aiModelProvider.getFallbackClient(A);
  check(!!aFb && aFb.model !== "tl-model-B", "fallback for A never selects B's model", `got ${aFb?.model}`);

  // 3. runtime guard: an assignment for A that (maliciously) points at B's model
  //    must be refused at selection time → falls back, never uses B's model.
  await db.execute(sql`
    INSERT INTO ai_task_assignments (id, tenant_id, model_id, task_type, system_prompt, priority, is_enabled)
    VALUES (${randomUUID()}, ${A}, ${bModelId}, 'anomaly_detection', 'x', 1, true)`);
  const client = await aiModelProvider.getClientForTask(A, "anomaly_detection");
  check(!client || client.model !== "tl-model-B", "getClientForTask refuses A's assignment that references B's model", `got ${client?.model}`);

  // 4. a legitimate assignment to A's own model is honored
  await db.execute(sql`DELETE FROM ai_task_assignments WHERE tenant_id = ${A}`);
  await db.execute(sql`
    INSERT INTO ai_task_assignments (id, tenant_id, model_id, task_type, system_prompt, priority, is_enabled)
    VALUES (${randomUUID()}, ${A}, ${aModelId}, 'anomaly_detection', 'x', 1, true)`);
  const ok = await aiModelProvider.getClientForTask(A, "anomaly_detection");
  check(!!ok && ok.model === "tl-model-A", "getClientForTask honors A's own-model assignment", `got ${ok?.model}`);

  await db.execute(sql`DELETE FROM ai_task_assignments WHERE tenant_id IN (${A}, ${B})`).catch(() => {});
  await db.execute(sql`DELETE FROM ai_models WHERE name LIKE 'tl-model-%'`).catch(() => {});
  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  AI tenant lock: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
