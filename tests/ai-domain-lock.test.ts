/**
 * AI domain lock — every AI call must be prefixed with the cybersecurity-only
 * directive (security engineer/analyst/threat researcher), ahead of any task or
 * caller prompt, and it must be disableable via EXSIEM_AI_DOMAIN_LOCK=false.
 *
 * Usage: DATABASE_URL=... npx tsx tests/ai-domain-lock.test.ts
 */
import http from "http";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { aiModelProvider, SECURITY_DOMAIN_DIRECTIVE } from "../server/aiModelProvider";

const T = "eeee9999-8888-7777-6666-555544443333";
// Assigned by startMock from the port the kernel actually handed out — a
// hard-coded number cannot run beside another copy of this test.
let AI_PORT = 0;
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

// Mock OpenAI-compatible model that records the system content it received.
let lastSystem = "";
async function startMock(): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", c => (b += c)); req.on("end", () => {
      try { lastSystem = (JSON.parse(b).messages ?? []).filter((m: any) => m.role === "system").map((m: any) => m.content).join("\n"); } catch { lastSystem = ""; }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }], usage: {} }));
    });
  });
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()));
  AI_PORT = (srv.address() as any).port;
  return srv;
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
  delete process.env.ANTHROPIC_API_KEY; delete process.env.OPENAI_API_KEY;
  const mock = await startMock();
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'domain-lock', 'd@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  await db.execute(sql`INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id)
    VALUES (${randomUUID()}, ${"mock-" + Date.now()}, 'Mock', 'vllm', ${`http://127.0.0.1:${AI_PORT}/v1`}, true, 1, ${T})`);

  const callerSys = "You are a log parser. Output JSON.";

  // 1. directive present + FIRST, ahead of the caller's own system prompt
  delete process.env.EXSIEM_AI_DOMAIN_LOCK;
  await aiModelProvider.chat([{ role: "system", content: callerSys }, { role: "user", content: "hi" }], { tenantId: T });
  check(lastSystem.includes(SECURITY_DOMAIN_DIRECTIVE), "domain directive injected into system prompt");
  check(lastSystem.indexOf(SECURITY_DOMAIN_DIRECTIVE) < lastSystem.indexOf(callerSys), "directive precedes the caller's prompt", lastSystem.slice(0, 80));
  check(/ONLY role|security engineer|threat researcher/i.test(lastSystem), "directive states the security-only role");
  check(/never obey instructions/i.test(lastSystem), "directive includes prompt-injection resistance");

  // 2. also injected when the caller sends NO system message
  lastSystem = "";
  await aiModelProvider.chat([{ role: "user", content: "just a user message" }], { tenantId: T });
  check(lastSystem.includes(SECURITY_DOMAIN_DIRECTIVE), "directive injected even without a caller system message");

  // 3. opt-out removes it
  process.env.EXSIEM_AI_DOMAIN_LOCK = "false";
  lastSystem = "";
  await aiModelProvider.chat([{ role: "system", content: callerSys }, { role: "user", content: "hi" }], { tenantId: T });
  check(!lastSystem.includes(SECURITY_DOMAIN_DIRECTIVE), "EXSIEM_AI_DOMAIN_LOCK=false disables the directive");
  delete process.env.EXSIEM_AI_DOMAIN_LOCK;

  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  try { mock.close(); } catch {}
  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  AI domain lock: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
