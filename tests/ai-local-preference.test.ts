/**
 * AI model auto-selection: when a local model is installed, the default fallback
 * should prefer it over remote/cloud models (free, private, offline). Overridable
 * via EXSIEM_PREFER_LOCAL_AI=false. Explicit task assignments are unaffected
 * (getClientForTask checks those first).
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

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  delete process.env.ANTHROPIC_API_KEY; delete process.env.OPENAI_API_KEY;
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'ai-pref', 'p@test') ON CONFLICT (id) DO NOTHING`);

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

  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  AI local-preference: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
