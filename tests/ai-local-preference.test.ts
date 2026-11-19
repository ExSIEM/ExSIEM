/**
 * AI model auto-selection: when a local model is installed, the default fallback
 * should prefer it over remote/cloud models (free, private, offline). Overridable
 * via EXSIEM_PREFER_LOCAL_AI=false. Explicit task assignments are unaffected
 * (getClientForTask checks those first).
 *
 * ISOLATION. getFallbackClient(T) resolves through getAiModels(T), which unions
 * the tenant's models with the PLATFORM-WIDE ones (tenant_id IS NULL) — that is
 * the product behaviour, not a bug. But it means any enabled platform-wide row
 * sitting in the database is a candidate here, and case 4 ("no local installed →
 * remote still works") is decided by whether one exists. Reproduced against a
 * checkout holding a single ambient row (llama3.2:1b, tenant_id NULL, enabled):
 *
 *     ✗ no local installed → remote still works — got llama3.2:1b
 *
 * A gate that passes or fails on what happens to be in the developer's database
 * is not testing the code. Ambient enabled platform-wide models are parked for
 * the duration of the run and restored in a finally — the same pattern
 * tests/ai-model-ordering.test.ts uses, for the same reason.
 *
 * Usage: DATABASE_URL=... npx tsx tests/ai-local-preference.test.ts
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { aiModelProvider } from "../server/aiModelProvider";

const T = "dddd1111-2222-3333-4444-555566667777";
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

async function reset(models: Array<{ type: string; endpoint?: string; apiKey?: string; priority: number; name: string }>) {
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  for (const m of models) {
    await db.execute(sql`
      INSERT INTO ai_models (id, name, display_name, model_type, endpoint, api_key, is_enabled, priority, tenant_id)
      VALUES (${randomUUID()}, ${m.name}, ${m.name}, ${m.type}, ${m.endpoint ?? null}, ${m.apiKey ?? null}, true, ${m.priority}, ${T})`);
  }
}

let parkedAmbient: string[] = [];
async function isolate() {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'ai-pref', 'p@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  const r: any = await db.execute(
    sql`UPDATE ai_models SET is_enabled = false WHERE tenant_id IS NULL AND is_enabled = true RETURNING id`,
  ).catch(() => null);
  parkedAmbient = (r?.rows ?? []).map((x: any) => String(x.id));
}
async function deisolate() {
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  for (const id of parkedAmbient) {
    await db.execute(sql`UPDATE ai_models SET is_enabled = true WHERE id = ${id}`).catch(() => {});
  }
  parkedAmbient = [];
  await db.execute(sql`DELETE FROM tenants WHERE id = ${T}`).catch(() => {});
}

async function body() {

  // Remote model at the HIGHEST priority (1) + a local model at LOW priority (10),
  // mirroring how auto-discovery registers local models (priority 10).
  const remote = { type: "openai", apiKey: "sk-remote", priority: 1, name: "remote-gpt" };
  const local = { type: "vllm", endpoint: "http://127.0.0.1:11434/v1", priority: 10, name: "local-llama" };

  // 1. default: local is auto-selected despite worse priority number
  delete process.env.EXSIEM_PREFER_LOCAL_AI;
  await reset([remote, local]);
  let c = await aiModelProvider.getFallbackClient(T);
  check(!!c && c.model === "local-llama", "default: local model auto-selected over remote", `got ${c?.model}`);

  // 2. order-independence: same result if rows inserted in the other order
  await reset([local, remote]);
  c = await aiModelProvider.getFallbackClient(T);
  check(!!c && c.model === "local-llama", "local preference is order-independent", `got ${c?.model}`);

  // 3. opt-out: EXSIEM_PREFER_LOCAL_AI=false falls back strictly by priority
  process.env.EXSIEM_PREFER_LOCAL_AI = "false";
  await reset([remote, local]);
  c = await aiModelProvider.getFallbackClient(T);
  check(!!c && c.model === "remote-gpt", "opt-out: strict priority selects remote (priority 1)", `got ${c?.model}`);
  delete process.env.EXSIEM_PREFER_LOCAL_AI;

  // 4. only remote installed → remote is used (no local to prefer)
  await reset([remote]);
  c = await aiModelProvider.getFallbackClient(T);
  check(!!c && c.model === "remote-gpt", "no local installed → remote still works", `got ${c?.model}`);

  // 5. multiple locals → best priority among locals wins
  await reset([
    { type: "ollama", endpoint: "http://127.0.0.1:11434", priority: 5, name: "ollama-a" },
    { type: "vllm", endpoint: "http://127.0.0.1:8000/v1", priority: 2, name: "vllm-b" },
    remote,
  ]);
  c = await aiModelProvider.getFallbackClient(T);
  check(!!c && c.model === "vllm-b", "among locals, best priority wins (still beats remote)", `got ${c?.model}`);

}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  delete process.env.ANTHROPIC_API_KEY; delete process.env.OPENAI_API_KEY;
  // finally, not a trailing statement: a failed assertion used to leave this
  // tenant's rows behind for the NEXT run to trip over.
  try {
    await isolate();
    await body();
  } finally {
    await deisolate();
  }
  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  AI local-preference: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch(async (e) => { await deisolate().catch(() => {}); console.error("FATAL", e); process.exit(1); });
