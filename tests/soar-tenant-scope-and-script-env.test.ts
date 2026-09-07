/**
 * Two SOAR boundaries:
 *
 * 1. `create_ticket` resolves `assignTo` within the calling tenant. The lookup
 *    was `SELECT id FROM users WHERE id=… OR lower(email)=… OR display-name=…`
 *    with no tenant predicate, so a playbook author in tenant B could probe
 *    tenant A's directory by email (resolved vs `ownerUnresolved` in the
 *    execution log) and point an offense's assigned_to at a foreign user.
 *
 * 2. `run_script` children get an allow-listed environment. `...process.env`
 *    handed every script DATABASE_URL, FIELD_ENCRYPTION_KEY (the key that signs
 *    agent actions and upgrade manifests), SESSION_SECRET and every provider
 *    credential — invocable by any tenant admin, with operands built from log
 *    fields.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

async function main() {
  const src = readFileSync(new URL("../server/soarEngine.ts", import.meta.url), "utf8").replace(/\/\/[^\n]*/g, "");

  console.log("\n── create_ticket assignee lookup is tenant-scoped ──");
  const lookup = src.slice(src.indexOf("SELECT id FROM users"), src.indexOf("LIMIT 1`", src.indexOf("SELECT id FROM users")));
  ok(/WHERE tenant_id = \$\{context\.tenantId\}/.test(lookup), "assignTo lookup carries WHERE tenant_id = context.tenantId");
  ok(/AND \(id = \$\{wantedOwner\}/.test(lookup), "…with the id/email/name match nested under it");

  console.log("\n── run_script environment is allow-listed ──");
  const { scriptEnvironment } = await import("../server/soarEngine");
  process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost/db";
  process.env.FIELD_ENCRYPTION_KEY = "test-master-key-must-not-leak";
  process.env.ANTHROPIC_API_KEY = "sk-test-must-not-leak";
  const env = scriptEnvironment({ executionId: "exec-1", tenantId: "tenant-a" });
  ok(env.SOAR_EXEC_ID === "exec-1", "SOAR_EXEC_ID passed");
  ok(env.SOAR_TENANT_ID === "tenant-a", "SOAR_TENANT_ID passed so a script can scope its own side effects");
  ok(!("DATABASE_URL" in env), "DATABASE_URL is NOT inherited");
  ok(!("FIELD_ENCRYPTION_KEY" in env), "FIELD_ENCRYPTION_KEY is NOT inherited");
  ok(!("ANTHROPIC_API_KEY" in env), "provider API keys are NOT inherited");
  ok(typeof env.PATH === "string" || !process.env.PATH, "PATH is passed through (scripts need to find their tools)");
  ok(/env: scriptEnvironment\(context\)/.test(src), "execFile is called with scriptEnvironment(context)");
  ok(!/env: \{ \.\.\.process\.env/.test(src), "no `...process.env` spread reaches a child process");

  console.log(`\n  SOAR tenant scope + script env: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });
