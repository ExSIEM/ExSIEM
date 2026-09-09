/**
 * Per-user AI task access control (granular allowlist). Verifies chat() denies a
 * restricted user a task outside their grant, allows granted tasks, and that
 * unrestricted users may use any task.
 *
 * Usage: DATABASE_URL=... npx tsx tests/ai-task-acl.test.ts
 */
import http from "http";
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { randomUUID } from "crypto";
import { aiModelProvider } from "../server/aiModelProvider";
import { setUserTaskAccess, listUserTaskAccess, isTaskAllowedForUser } from "../server/aiTaskAcl";

const T = "task1111-2222-3333-4444-555566660000";
const U = "taskuser-0000-0000-0000-000000000001";
// Assigned by startMock from the port the kernel actually handed out — a
// hard-coded number cannot run beside another copy of this test.
let AI_PORT = 0;
let pass = 0, fail = 0; const fails: string[] = [];
function check(c: boolean, name: string, d = "") { if (c) pass++; else { fail++; fails.push(`${name}${d ? " — " + d : ""}`); } }

async function startMock(): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", c => (b += c)); req.on("end", () => {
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
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'taskacl', 't@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO users (id, email, role, tenant_id) VALUES (${U}, ${"task-" + Date.now() + "@test"}, 'analyst', ${T}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ai_task_user_access WHERE user_id = ${U}`).catch(() => {});
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  await db.execute(sql`INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id)
    VALUES (${randomUUID()}, ${"mock-" + Date.now()}, 'Mock', 'vllm', ${`http://127.0.0.1:${AI_PORT}/v1`}, true, 1, ${T})`);

  const callChat = (taskType: any) => aiModelProvider.chat(
    [{ role: "user", content: "x" }], { tenantId: T, userId: U, taskType });

  // 1. unrestricted user may use any task
  check((await isTaskAllowedForUser(U, "anomaly_detection")) === true, "no ACL → all tasks allowed");
  check((await callChat("anomaly_detection")) !== null, "unrestricted user: chat works for any task");

  // 2. restrict user to log_search only
  await setUserTaskAccess(U, T, ["log_search"]);
  check((await listUserTaskAccess(U)).length === 1, "task ACL persisted");
  check((await isTaskAllowedForUser(U, "log_search")) === true, "granted task allowed");
  check((await isTaskAllowedForUser(U, "anomaly_detection")) === false, "non-granted task denied");

  // 3. chat() enforces it: granted task works, denied task returns null
  check((await callChat("log_search")) !== null, "restricted user: granted task (log_search) works");
  check((await callChat("anomaly_detection")) === null, "restricted user: denied task (anomaly_detection) → null");

  // 4. a different user is unaffected
  check((await isTaskAllowedForUser("other-user-no-acl", "anomaly_detection")) === true, "other users unaffected by one user's task ACL");

  // 5. clearing restores all-tasks
  await setUserTaskAccess(U, T, []);
  check((await isTaskAllowedForUser(U, "anomaly_detection")) === true, "cleared task ACL → all tasks allowed again");
  check((await callChat("anomaly_detection")) !== null, "after clear: denied task works again");

  await db.execute(sql`DELETE FROM ai_task_user_access WHERE user_id = ${U}`).catch(() => {});
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  try { mock.close(); } catch {}
  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  AI task ACL: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
