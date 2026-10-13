/** ExSIEM — release regression test. */
/**
 * Four AI-plane findings from the 2026-10-12 audit, fixed 2026-10-13.
 *
 *  1. chat()'s self-heal appended EVERY enabled model as an escalation target,
 *     so an assignment an operator had disabled to stop traffic to a cloud
 *     model (data residency, a compromised key) was still reached on
 *     escalation. The assignments of a task are now an ordered list
 *     (assignedConfigsForTask); getClientForTask takes the first and self-heal
 *     escalates along the rest and no further.
 *  2. /api/logs/ai-search-available checked the per-user MODEL restriction but
 *     not the TASK restriction, so Ask AI lit up for a user chat() then denied.
 *  3. The task test route reported a budget or task-restriction denial as "No
 *     model answered… check the endpoint / API key".
 *  4. The environment fallback labelled the model "Claude Sonnet 4.6" even when
 *     CLAUDE_MODEL overrode it, so modelUsed and provenance named the wrong model.
 *
 * Run: npx tsx tests/ai-plane-escalation-and-availability.test.ts   (no DB:
 * storage is stubbed for the behavioural checks)
 */
import { randomBytes } from "crypto";
process.env.SESSION_SECRET ||= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { storage } = await import("../server/storage");
  const { aiModelProvider } = await import("../server/aiModelProvider");

  console.log("\n=== 1. a task's assignments are an ordered list, and escalation stays inside it ===");
  {
    const models: Record<string, any> = {
      A: { id: "A", name: "a-model", displayName: "A", modelType: "ollama", endpoint: "http://127.0.0.1:11434/v1", apiKey: null, isEnabled: false, tenantId: "t1" },
      B: { id: "B", name: "b-model", displayName: "B", modelType: "ollama", endpoint: "http://127.0.0.1:11434/v1", apiKey: null, isEnabled: true, tenantId: "t1" },
      C: { id: "C", name: "c-model", displayName: "C", modelType: "openai", endpoint: null, apiKey: "sk-x", isEnabled: true, tenantId: "t1" },
      D: { id: "D", name: "d-model", displayName: "D", modelType: "openai", endpoint: null, apiKey: "sk-y", isEnabled: true, tenantId: "t1" },
      X: { id: "X", name: "x-model", displayName: "X", modelType: "openai", endpoint: null, apiKey: "sk-z", isEnabled: true, tenantId: "OTHER" },
    };
    (storage as any).getAiTaskAssignments = async () => [
      { modelId: "A", priority: 1, isEnabled: true },   // model disabled → skipped, not "fall to any model"
      { modelId: "C", priority: 3, isEnabled: false },  // assignment DISABLED → never a target
      { modelId: "B", priority: 2, isEnabled: true },
      { modelId: "X", priority: 4, isEnabled: true },   // another tenant's model → never a target
      { modelId: "D", priority: 5, isEnabled: true },
    ];
    (storage as any).getAiModel = async (id: string) => models[id];
    const list = await aiModelProvider.assignedConfigsForTask("t1", "log_search", {});
    ok(Array.isArray(list) && list.map((c) => c.model).join(",") === "b-model,d-model",
      `the usable assignments in priority order are B then D (got ${list === null ? "null" : list.map((c) => c.model).join(",")}): the disabled model, the disabled assignment and the other tenant's model are all skipped`);
    const first = await aiModelProvider.getClientForTask("t1", "log_search", { allowEnvironmentFallback: false });
    ok(first?.model === "b-model" && first?.modelId === "B", "getClientForTask takes the first of them");
    (storage as any).getAiTaskAssignments = async () => [];
    const none = await aiModelProvider.assignedConfigsForTask("t1", "log_search", {});
    ok(Array.isArray(none) && none.length === 0, "a task with no assignment has an empty list (the generic fallback applies to it, and to it alone)");
    const src = read("server/aiModelProvider.ts");
    const heal = src.slice(src.indexOf("if (options?.selfHeal) {"), src.indexOf("const maxAttempts = Math.max(1"));
    ok(/assignedConfigsForTask\(options\.tenantId, options\.taskType/.test(heal) && /const extra = assigned\.length > 0 \? assigned : await this\.listEnabledConfigs\(/.test(heal),
      "self-heal escalates along the task's assignments and falls to every enabled model only when the task has none");
    ok(/const assigned = await this\.assignedConfigsForTask\(tenantId, taskType, options\);\s*if \(assigned === null\) return null;\s*if \(assigned\.length > 0\) return assigned\[0\];/.test(src),
      "…and getClientForTask is the same list's head, so Test, inference and escalation agree on the order");
  }

  console.log("\n=== 2. Ask AI availability honours the task restriction ===");
  {
    const am = read("server/routes/aiModels.ts");
    const route = am.slice(am.indexOf('"/api/logs/ai-search-available"'), am.indexOf("res.json({ available })"));
    ok(/isTaskAllowedForUser\(userId, "log_search"\)/.test(route) && /available: false, reason: "task-restricted"/.test(route),
      "a user whose grant omits log_search is told Ask AI is unavailable (it lit up and then fell back)");
    ok(/getClientForTask\(tenantId, "log_search", \{ userId \}\)/.test(route), "…and the model restriction is still checked after it");
  }

  console.log("\n=== 3. the task test says why no model was called ===");
  {
    const ps = read("server/routes/productionSiem.ts");
    const route = ps.slice(ps.indexOf('router.post("/ai-task-assignments/:taskType/test"'), ps.indexOf('router.post("/ai-task-assignments/:taskType/test"') + 3000);
    ok(/isTaskAllowedForUser\(userId, taskType\)/.test(route) && /isOverBudget\(tenantId\)/.test(route) && /No model was called: \$\{denied\}/.test(route),
      "a task restriction or an exhausted budget is reported as such, not as a dead endpoint or a bad key");
  }

  console.log("\n=== 4. the environment fallback names the model it uses ===");
  {
    const src = read("server/aiModelProvider.ts");
    ok((src.match(/modelName: `\$\{process\.env\.CLAUDE_MODEL \|\| 'Claude Sonnet 4\.6'\} \((Environment|Fallback)\)`/g) ?? []).length === 2,
      "both environment-key configs label the model from CLAUDE_MODEL when it is set (they said \"Claude Sonnet 4.6\" regardless)");
    ok(!/modelName: 'Claude Sonnet 4\.6 \((Environment|Fallback)\)'/.test(src), "…and the fixed label is gone");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} ai-plane-escalation-and-availability: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error("crash:", e); process.exit(2); });
