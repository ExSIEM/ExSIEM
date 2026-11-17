/** ExSIEM — release regression test. */
/**
 * A local model is found without configuration and the AI harness works on it
 * — against a REAL model, not a scripted one.
 *
 * Every other AI test in this repository scripts the model. That proves the
 * harness's own logic and nothing about whether a real endpoint is discovered,
 * spoken to correctly, and answers in a form the harness can use. This one
 * runs in .github/workflows/ai-live-model.yml, which starts Ollama on the
 * runner, pulls a small open model, and boots the real server with NO AI
 * configuration at all (no key, no assignment, no endpoint setting).
 *
 * WHAT IT HOLDS
 *   1. FOUND WITHOUT BEING TOLD. Discovery finds the Ollama server on its
 *      well-known port and the model is in ai_models, enabled. (The workflow
 *      separately proves the SERVER did this at boot before this file runs —
 *      EXSIEM_LIVE_AI_BOOT_REGISTERED carries what it saw.)
 *   2. A PLAIN CALL ANSWERS. chat() for a tenant with no assignment resolves to
 *      the discovered model and returns text, recorded as a valid inference.
 *   3. SELF-HEALING, FOR REAL. A task whose first assignment points at a dead
 *      endpoint and whose second is the live model is answered by the second.
 *   4. AN AGENT RUN FINISHES. A read-only agent run on that model calls a tool
 *      and reaches a structured finish.
 *
 * It reports what a small CPU model actually did — latency per call, turns,
 * the finish — because that is the part nobody could see before.
 *
 * Outside that workflow (no EXSIEM_LIVE_AI_MODEL) it verifies nothing and says
 * so; in CI without it, it fails rather than pass unrun.
 *
 * Run: EXSIEM_LIVE_AI_MODEL=qwen2.5:1.5b npx tsx tests/ai-local-model-works-out-of-the-box.test.ts
 */
const MODEL = (process.env.EXSIEM_LIVE_AI_MODEL || "").trim();
if (!MODEL) {
  if (process.env.EXSIEM_LIVE_AI_REQUIRED === "true") {
    console.log("\n  ✗ FAIL: the live-model lane ran without EXSIEM_LIVE_AI_MODEL — refusing to pass unrun.\n");
    process.exit(1);
  }
  console.log("\n  NOT VERIFIED: no EXSIEM_LIVE_AI_MODEL — this needs a real local model (see .github/workflows/ai-live-model.yml).\n");
  process.exit(0);
}
import { randomBytes, randomUUID } from "node:crypto";
process.env.SESSION_SECRET ||= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");

const { pool } = await import("../server/db");
const { aiModelProvider } = await import("../server/aiModelProvider");
const { autoDiscoverLocalAi } = await import("../server/localAiDiscovery");
const rt = await import("../server/aiAgentRuntime");

let passed = 0, failed = 0;
const check = (name: string, ok: unknown, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}${detail ? "  [" + detail + "]" : ""}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};
const timed = async <T,>(f: () => Promise<T>): Promise<[T | null, number, string | null]> => {
  const t = Date.now();
  try { return [await f(), Date.now() - t, null]; } catch (e: any) { return [null, Date.now() - t, e?.message ?? String(e)]; }
};
const one = async (q: string, p: unknown[] = []) => (await pool.query(q, p)).rows[0];

const TENANT = `live-ai-${randomUUID().slice(0, 8)}`;
const DEAD = `dead-box-${randomUUID().slice(0, 8)}`;
await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1::text, $1::text, 'live-ai@example.invalid') ON CONFLICT (id) DO NOTHING`, [TENANT]);

try {
  console.log(`\n1. the local model is found without being told (model: ${MODEL})`);
  const bootSaw = process.env.EXSIEM_LIVE_AI_BOOT_REGISTERED;
  if (bootSaw !== undefined) check("the server registered it at boot, with no AI configuration", bootSaw === "true", `workflow saw: ${bootSaw}`);
  const [disc, discMs, discErr] = await timed(() => autoDiscoverLocalAi());
  check("discovery finds a local AI server", !!disc && disc.serversFound >= 1, discErr ?? `${disc?.serversFound} server(s) in ${discMs} ms: ${disc?.servers.map((s) => `${s.serverType}@${s.endpoint}`).join(", ")}`);
  check("…offering the model that was pulled", !!disc?.servers.some((s) => s.models.includes(MODEL)), disc?.servers.map((s) => s.models.join("|")).join(" ; ") ?? "");
  const row = await one(`SELECT id, name, model_type, endpoint, is_enabled, tenant_id, tier FROM ai_models WHERE name = $1`, [MODEL]);
  check("it is in ai_models, enabled, platform-wide", row && row.is_enabled === true && row.tenant_id === null, JSON.stringify(row ?? null));

  console.log("\n2. a plain call answers, with nothing assigned");
  const [plain, plainMs, plainErr] = await timed(() => aiModelProvider.chat(
    [{ role: "user", content: "Reply with the single word: ready" }],
    { tenantId: TENANT, taskType: "log_search" as any, maxTokens: 20, temperature: 0 },
  ));
  check("chat() returns text from the discovered model", !!plain && plain.content.trim().length > 0, plainErr ?? `${plainMs} ms via "${plain?.modelUsed}": ${JSON.stringify(plain?.content.slice(0, 80))}`);
  check("…and names that model as the one used", !!plain && plain.modelUsed.includes(MODEL), String(plain?.modelUsed));
  await new Promise((r) => setTimeout(r, 1500)); // the inference record is written after the answer returns
  const ev = await one(`SELECT valid, selected_model, error FROM ai_inference_events WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1`, [TENANT]);
  check("the call is recorded as a valid inference", ev && ev.valid === true, JSON.stringify(ev ?? null));

  console.log("\n3. self-healing against a real dead endpoint");
  const dead = await one(
    `INSERT INTO ai_models (name, display_name, model_type, endpoint, is_enabled, priority, tenant_id) VALUES ($1, $1, 'ollama', 'http://127.0.0.1:9', true, 1, $2) RETURNING id`, [DEAD, TENANT]);
  for (const [modelId, priority] of [[dead.id, 1], [row?.id, 2]] as Array<[string, number]>) {
    await pool.query(`INSERT INTO ai_task_assignments (tenant_id, model_id, task_type, system_prompt, priority, is_enabled) VALUES ($1, $2, 'incident_response', 'You are a concise security assistant.', $3, true)`, [TENANT, modelId, priority]);
  }
  const [healed, healMs, healErr] = await timed(() => aiModelProvider.chat(
    [{ role: "user", content: "Reply with the single word: recovered" }],
    { tenantId: TENANT, taskType: "incident_response" as any, maxTokens: 20, temperature: 0, selfHeal: true },
  ));
  check("the first assignment is dead; the live model answers", !!healed && healed.content.trim().length > 0 && healed.modelUsed.includes(MODEL), healErr ?? `${healMs} ms via "${healed?.modelUsed}"`);
  const [single, , singleErr] = await timed(() => aiModelProvider.chat(
    [{ role: "user", content: "Reply with the single word: x" }],
    { tenantId: TENANT, taskType: "incident_response" as any, maxTokens: 20, temperature: 0 },
  ));
  check("without selfHeal the same call fails on the dead endpoint — the recovery above was the harness, not luck", single === null && !!singleErr, singleErr ?? `answered via ${single?.modelUsed}`);
  await new Promise((r) => setTimeout(r, 1500));
  const esc = await one(`SELECT escalated, previous_models FROM ai_inference_events WHERE tenant_id = $1 AND valid = true AND escalated = true ORDER BY created_at DESC LIMIT 1`, [TENANT]);
  check("the recovery is recorded as an escalation from the dead model", esc && JSON.stringify(esc.previous_models).includes(DEAD), JSON.stringify(esc ?? null));
  await pool.query(`DELETE FROM ai_task_assignments WHERE tenant_id = $1`, [TENANT]);
  await pool.query(`DELETE FROM ai_models WHERE id = $1`, [dead.id]);

  console.log("\n4. an agent run on the real model");
  // Every real answer is printed: what a small model actually says is the evidence.
  const defaults = rt.defaultAgentRuntimeDeps();
  const said: string[] = [];
  const loggingChat = (async (messages: any, o: any) => {
    const t = Date.now();
    const r = await defaults.chat(messages, o);
    said.push(`${Date.now() - t} ms: ${JSON.stringify(String(r?.content ?? null).slice(0, 400))}`);
    return r;
  }) as typeof defaults.chat;
  const [run, runMs, runErr] = await timed(() => rt.runAgentTask(
    {
      goal: "Use the query_logs tool once to search the logs for the keyword \"ssh\", then finish and say how many events it returned.",
      tools: ["query_logs", "list_alerts"],
      limits: { maxSteps: 4, maxSeconds: 420, maxTokens: 60_000 },
    },
    { tenantId: TENANT, userId: null, role: "analyst", source: "api" },
    { chat: loggingChat },
  ));
  said.forEach((line, i) => console.log(`     turn ${i + 1}: ${line}`));
  console.log(`     run: ${JSON.stringify(run ? { status: run.status, because: run.stoppedBecause, turns: run.turns, steps: run.steps.map((s) => `${s.tool}:${s.outcome}`), model: run.model, tokens: run.tokensApprox, ms: runMs, finish: run.result?.summary?.slice(0, 200) } : { error: runErr })}`);
  check("the run reached the model (not no_model, not a failed call)", !!run && run.status !== "no_model" && !/model call failed/.test(String(run.stoppedBecause)), runErr ?? `${run?.status}: ${run?.stoppedBecause ?? ""}`);
  check("the model spoke the tool protocol: at least one tool call was made and ran", !!run && run.steps.some((s) => s.outcome === "ran"), run?.steps.map((s) => `${s.tool}:${s.outcome}`).join(",") ?? "");
  check("the run completed with a structured finish", !!run && run.status === "completed" && !!run.result?.summary, `${run?.status}: ${run?.stoppedBecause ?? run?.result?.summary?.slice(0, 120) ?? ""}`);
} finally {
  await pool.query(`DELETE FROM ai_task_assignments WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await pool.query(`DELETE FROM ai_models WHERE name = $1`, [DEAD]).catch(() => {});
  await pool.query(`DELETE FROM ai_inference_events WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => {});
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ai-local-model-works-out-of-the-box: ${passed} passed, ${failed} failed`);
await pool.end();
process.exit(failed === 0 ? 0 : 1);
