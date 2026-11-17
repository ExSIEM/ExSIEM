/** ExSIEM — release regression test. */
/**
 * The AI harness's self-healing recovers — exercised, not read.
 *
 * aiModelProvider.chat({ selfHeal: true }) is what keeps a high-value AI task
 * (an agent run, BLADE triage, an incident narrative) alive when a model fails.
 * Until 2026-11-16 its tests read the source; nothing drove a failure through
 * it. Driving it found three things:
 *
 *   1. THE CHAIN WAS DE-DUPLICATED BY MODEL NAME. Two rows cannot share a
 *      name today (ai_models.name is unique), so no operator could hit this —
 *      a standby box has to serve its copy under its own name. The chain is
 *      now one candidate per model row, so it no longer leans on that
 *      constraint. Stated here as what it is: a latent defect, not an outage.
 *   2. A LONE ASSIGNMENT HAD NO SECOND CHANCE. With one model assigned (the
 *      usual setup) self-heal had nothing to escalate to, so a single timeout —
 *      a local model still loading — or one empty answer lost the call, and an
 *      agent run with it. It is now tried once more.
 *   3. THE README PROMISED MORE THAN THE CODE DID: "if the box is down the
 *      harness's self-healing escalates the turn to the next enabled model".
 *      Escalation stays inside the task's assignments, on purpose (an operator
 *      disables an assignment to stop traffic to a model). The README now says
 *      that, and what to do about it: assign a second model.
 *
 * WHAT IT HOLDS — each by making the first model fail and watching what answers:
 *   A. an error, a timeout or an empty answer on the first assigned model is
 *      answered by the second, in priority order;
 *   B. two model rows are two candidates even if they carry the same model name
 *      (not configurable today: names are unique — see 1);
 *   C. a lone assignment is retried once after a timeout or an empty answer,
 *      and NOT after an error that a retry cannot fix (a rejected key);
 *   D. escalation never leaves the task's assignments: an enabled model that
 *      is not assigned to the task is not reached;
 *   E. without selfHeal nothing is retried or escalated — hot paths stay
 *      single-shot;
 *   F. when every candidate fails the caller is told, with what was tried;
 *   G. an agent run survives a failing first model, and when nothing answers
 *      it ends as failed with the steps it had completed, not as a guess.
 *
 * No database: storage and the provider call are stubbed.
 *
 * Run: npx tsx tests/ai-self-heal-recovers.test.ts
 */
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
process.env.SESSION_SECRET ||= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { aiModelProvider } = await import("../server/aiModelProvider");
const { storage } = await import("../server/storage");
const rt = await import("../server/aiAgentRuntime");

let passed = 0, failed = 0;
const check = (name: string, ok: unknown, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};

type Row = { id: string; name: string; endpoint: string; priority: number; assigned: boolean };
const model = (r: Row) => ({ id: r.id, tenantId: "t1", name: r.name, displayName: `${r.name} @ ${r.endpoint}`, modelType: "ollama", endpoint: `http://${r.endpoint}:11434`, apiKey: null, isEnabled: true, priority: r.priority, maxTokens: 512, temperature: 0.1, headers: null });

/** What each endpoint does, call by call: a string answers, an Error throws, "" is an empty completion. */
function world(rows: Row[], behaviour: Record<string, Array<string | Error>>) {
  const calls: string[] = [];
  (storage as any).getAiTaskAssignments = async () => rows.filter((r) => r.assigned).map((r) => ({ modelId: r.id, priority: r.priority, isEnabled: true }));
  (storage as any).getAiModel = async (id: string) => { const r = rows.find((x) => x.id === id); return r ? model(r) : undefined; };
  (storage as any).getAiModels = async () => rows.map(model);
  (aiModelProvider as any).invokeOnce = async (config: { modelName: string }) => {
    const endpoint = config.modelName.split(" @ ")[1];
    calls.push(endpoint);
    const next = (behaviour[endpoint] ?? []).shift();
    if (next === undefined) throw new Error(`unscripted call to ${endpoint}`);
    if (next instanceof Error) throw next;
    return next;
  };
  return calls;
}
const ask = (opts: Record<string, unknown> = {}) =>
  aiModelProvider.chat([{ role: "user", content: "q" }], { tenantId: "t1", taskType: "agent_run" as any, selfHeal: true, ...opts } as any);
const outcome = async (p: Promise<{ content: string; modelUsed: string } | null>) => { try { const r = await p; return r ? `${r.content} via ${r.modelUsed.split(" @ ")[1]}` : "null"; } catch (e: any) { return `THROW ${e?.message ?? e}`; } };
const rejectedKey = Object.assign(new Error("401 invalid api key"), { status: 401 });

const two: Row[] = [
  { id: "m1", name: "llama3.1", endpoint: "gpu-a", priority: 1, assigned: true },
  { id: "m2", name: "qwen2.5", endpoint: "gpu-b", priority: 2, assigned: true },
];

console.log("\nA. the first assigned model fails; the second answers");
for (const [label, first] of [["an error", new Error("ECONNREFUSED")], ["a timeout", new Error("inference_timeout")], ["an empty answer", ""]] as Array<[string, string | Error]>) {
  const calls = world(two, { "gpu-a": [first], "gpu-b": ["answer"] });
  const got = await outcome(ask());
  check(`${label} on the first model is answered by the second`, got === "answer via gpu-b" && calls.join() === "gpu-a,gpu-b", `${got} [${calls.join()}]`);
}
{
  const calls = world(two, { "gpu-a": ["fine"], "gpu-b": [] });
  const got = await outcome(ask());
  check("a healthy first model answers and the second is never called", got === "fine via gpu-a" && calls.join() === "gpu-a", `${got} [${calls.join()}]`);
}

console.log("\nB. two model rows are two candidates, whatever they are named");
{
  const sameName: Row[] = [
    { id: "m1", name: "llama3.1", endpoint: "gpu-a", priority: 1, assigned: true },
    { id: "m2", name: "llama3.1", endpoint: "standby", priority: 2, assigned: true },
  ];
  const calls = world(sameName, { "gpu-a": [new Error("ECONNREFUSED")], standby: ["answer"] });
  const got = await outcome(ask());
  check("a second row with the same model name is still tried (latent: names are unique today)", got === "answer via standby" && calls.join() === "gpu-a,standby", `${got} [${calls.join()}]`);
}

console.log("\nC. a lone assignment gets one more try — when a retry can help");
const lone: Row[] = [{ id: "m1", name: "llama3.1", endpoint: "gpu-a", priority: 1, assigned: true }];
{
  const calls = world(lone, { "gpu-a": [new Error("inference_timeout"), "answer"] });
  const got = await outcome(ask());
  check("after a timeout (a local model still loading) the same model is tried once more", got === "answer via gpu-a" && calls.join() === "gpu-a,gpu-a", `${got} [${calls.join()}]`);
}
{
  const calls = world(lone, { "gpu-a": ["", "answer"] });
  const got = await outcome(ask());
  check("after an empty answer the same model is tried once more", got === "answer via gpu-a" && calls.join() === "gpu-a,gpu-a", `${got} [${calls.join()}]`);
}
{
  const calls = world(lone, { "gpu-a": [new Error("inference_timeout"), new Error("inference_timeout"), "never reached"] });
  const got = await outcome(ask());
  check("…once, not for ever: two timeouts end the call", /^THROW/.test(got) && calls.length === 2, `${got} [${calls.join()}]`);
}
{
  const calls = world(lone, { "gpu-a": [rejectedKey, "never reached"] });
  const got = await outcome(ask());
  check("a rejected key is not retried — the same key would be rejected again", /^THROW/.test(got) && calls.length === 1, `${got} [${calls.join()}]`);
}
{
  const calls = world(lone, { "gpu-a": [new Error("inference_timeout"), "answer"] });
  const got = await outcome(ask({ maxAttempts: 1 }));
  check("a caller that asked for one attempt gets one", /^THROW/.test(got) && calls.length === 1, `${got} [${calls.join()}]`);
}

console.log("\nD. escalation never leaves the task's assignments");
{
  const rows: Row[] = [
    { id: "m1", name: "llama3.1", endpoint: "gpu-a", priority: 1, assigned: true },
    { id: "m3", name: "cloud-model", endpoint: "cloud", priority: 1, assigned: false },
  ];
  const calls = world(rows, { "gpu-a": [new Error("ECONNREFUSED")], cloud: ["leaked"] });
  const got = await outcome(ask());
  check("an enabled model that is NOT assigned to the task is not reached", /^THROW/.test(got) && !calls.includes("cloud"), `${got} [${calls.join()}]`);
}

console.log("\nE. without selfHeal, one call");
{
  const calls = world(two, { "gpu-a": [new Error("inference_timeout")], "gpu-b": ["answer"] });
  const got = await outcome(ask({ selfHeal: false }));
  check("no retry and no escalation unless the caller asked for self-healing", /^THROW inference_timeout/.test(got) && calls.join() === "gpu-a", `${got} [${calls.join()}]`);
}

console.log("\nF. when nothing answers, the caller is told what was tried");
{
  const calls = world(two, { "gpu-a": [new Error("ECONNREFUSED")], "gpu-b": [new Error("boom")] });
  const got = await outcome(ask());
  check("every candidate failing throws the last error", /^THROW boom/.test(got) && calls.join() === "gpu-a,gpu-b", `${got} [${calls.join()}]`);
}

console.log("\nG. an agent run rides through it");
const TOOL = JSON.stringify({ thought: "look", tool: "query_logs", params: { keyword: "x" } });
const FINISH = JSON.stringify({ thought: "done", finish: { summary: "Established.", verdict: "n/a", findings: [], recommended_actions: [] } });
const agentDeps = {
  catalog: () => [{ name: "query_logs", description: "Search logs", parameters: "keyword?: string", sideEffect: false }],
  runReadOnly: async (name: string) => ({ actionName: name, success: true, summary: "3 rows", data: {}, duration: 1 }),
  recordProvenance: async () => {}, audit: async () => {},
};
const principal = { tenantId: "t1", userId: null, role: "analyst", source: "api" as const };
{
  const calls = world(two, { "gpu-a": [new Error("ECONNREFUSED"), new Error("ECONNREFUSED")], "gpu-b": [TOOL, FINISH] });
  const out = await rt.runAgentTask({ goal: "g" }, principal, agentDeps as any);
  check("the first model down for the whole run: the run completes on the second", out.status === "completed" && out.steps.length === 1 && /gpu-b/.test(String(out.model)), `${out.status} steps=${out.steps.length} model=${out.model} because=${out.stoppedBecause} [${calls.join()}]`);
}
{
  world(lone, { "gpu-a": [TOOL, new Error("inference_timeout"), FINISH] });
  const out = await rt.runAgentTask({ goal: "g" }, principal, agentDeps as any);
  check("one model, one timeout mid-run: the turn is retried and the run completes", out.status === "completed" && out.steps.length === 1, `${out.status} steps=${out.steps.length} because=${out.stoppedBecause}`);
}
{
  world(lone, { "gpu-a": [TOOL, new Error("inference_timeout"), new Error("inference_timeout")] });
  const out = await rt.runAgentTask({ goal: "g" }, principal, agentDeps as any);
  check("nothing answering ends the run as failed, saying why, with the step it had completed", out.status === "failed" && /model call failed/.test(String(out.stoppedBecause)) && out.steps.length === 1 && out.result === null, `${out.status} steps=${out.steps.length} because=${out.stoppedBecause}`);
}

console.log("\nH. the README says what the code does");
{
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  check("it no longer promises escalation to 'the next enabled model' for an agent turn", !/escalates the turn to the next enabled model/.test(readme));
  check("it says escalation stays inside the task's assignments, and to assign a second model", /assign a second model/i.test(readme) && /tried once more/i.test(readme));
  check("it does not claim a same-named standby can be assigned — a model name is registered once", !/standby box serving the same\s+model counts/.test(readme) && /name can be registered\s+only once/.test(readme));
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ai-self-heal-recovers: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
