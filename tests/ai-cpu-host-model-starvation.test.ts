/** ExSIEM — release regression test. */
/**
 * A CPU-only host with a working local model must be able to route to it.
 *
 * An operator running Ollama with `llama3.2:1b` on a laptop (Intel i7-1255U,
 * integrated graphics, 0 GB VRAM, 31 GB RAM) registered and enabled the model
 * and the harness still reported that nothing could be served. The discovery
 * side is a separate fault; this gate covers the routing side.
 *
 * Two facts combine:
 *
 *   1. A 1B model sizes to `cpu_small` — the BOTTOM of the tier scale — because
 *      a model a GPU-less box can hold must not be excluded from a GPU-less box.
 *   2. Seven of the nine built-in task policies declare `minimumTier` of
 *      `gpu_small` or higher, and `routeTask` clamped only the CEILING to the
 *      host's tier. On a `cpu_small` host that produced windows like
 *      [gpu_small … cpu_small] — min ABOVE max, an interval with no members at
 *      all, so no local model of ANY tier could be selected.
 *
 * Measured against the real functions before the fix: 7 of 9 task types
 * returned zero candidates for a registered, enabled, correctly-sized
 * llama3.2:1b. Those tasks were then served anyway by `getFallbackClient`,
 * which ignores tiers — so the harness discarded its own routing decision on
 * every call and wrote an audit line claiming the model had been
 * "Selected … as preferred tier (remote_managed)", of a `cpu_small` model that
 * had not been selected by tier at all.
 *
 * DB-free by construction: `resolveTierWindow` and `buildRoutingReason` are
 * pure, and `getModelsForTask` is driven over an injected model list so the
 * REAL filter and sort run without a database.
 *
 * Usage: npx tsx tests/ai-cpu-host-model-starvation.test.ts
 */
import { TIER_ORDER, tierIndex } from "../server/aiHardwareTiers";
import { DEFAULT_TASK_POLICIES } from "../server/aiTaskPolicies";
import { resolveTierWindow, buildRoutingReason } from "../server/aiSmallFirstRouter";
import { aiModelProvider } from "../server/aiModelProvider";
import { storage } from "../server/storage";
import type { AiModel } from "@shared/schema";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

const TASKS = Object.keys(DEFAULT_TASK_POLICIES);

function model(name: string, tier: string, priority = 1): AiModel {
  return {
    id: `id-${name}`, name, displayName: name, modelType: "ollama",
    endpoint: "http://127.0.0.1:11434/v1", apiKey: null, isEnabled: true,
    priority, tier, tenantId: "t", supportedTasks: [], headers: null,
    maxTokens: 4096, temperature: 0.3,
  } as unknown as AiModel;
}

/** Drive the REAL getModelsForTask over an injected model list (no database). */
const realGetAiModels = storage.getAiModels.bind(storage);
async function candidatesFor(models: AiModel[], taskType: string, minTier: string, maxTier: string): Promise<string[]> {
  (storage as any).getAiModels = async () => models;
  try {
    const got = await aiModelProvider.getModelsForTask(taskType, minTier, maxTier, "t", null);
    return got.map((m) => m.name);
  } finally {
    (storage as any).getAiModels = realGetAiModels;
  }
}

// ── 1. The tier window is never empty, on any host, for any built-in policy ──
// This is the defect in its purest form: clamping one end of an interval to a
// bound the other end already violates leaves nothing inside it.
for (const host of TIER_ORDER) {
  for (const task of TASKS) {
    const p = DEFAULT_TASK_POLICIES[task];
    const w = resolveTierWindow(p.minimumTier, p.maxTier, host);
    ok(
      tierIndex(w.minTier) <= tierIndex(w.maxTier),
      `EMPTY TIER WINDOW: task ${task} on a ${host} host resolved to [${w.minTier} … ${w.maxTier}] ` +
      `(min index ${tierIndex(w.minTier)} > max index ${tierIndex(w.maxTier)}) — no model of any local tier can satisfy it`,
    );
    // The ceiling must still respect the hardware: relaxing the floor must not
    // let a 70B model be offered to a laptop.
    ok(
      tierIndex(w.maxTier) <= tierIndex(host),
      `TIER CEILING EXCEEDED: task ${task} on a ${host} host allows up to ${w.maxTier}`,
    );
  }
}

// ── 2. The operator's box: one enabled cpu_small model, every task reaches it ─
const OPERATOR_HOST = "cpu_small";   // no GPU → classifyTier(false, 0, false)
const llama = model("llama3.2:1b", "cpu_small");
const starved: string[] = [];
for (const task of TASKS) {
  const p = DEFAULT_TASK_POLICIES[task];
  const w = resolveTierWindow(p.minimumTier, p.maxTier, OPERATOR_HOST);
  const got = await candidatesFor([llama], task, w.minTier, w.maxTier);
  if (!got.includes("llama3.2:1b")) starved.push(`${task} (window [${w.minTier} … ${w.maxTier}])`);
}
ok(
  starved.length === 0,
  `STARVED ON A CPU-ONLY HOST: ${starved.length}/${TASKS.length} task types found no candidate for a ` +
  `registered, enabled llama3.2:1b at tier cpu_small — ${starved.join(", ")}`,
);

// ── 3. The floor is relaxed ONLY when the host cannot reach it ───────────────
// On a capable host the policy's quality floor still excludes a tiny model.
{
  const w = resolveTierWindow(DEFAULT_TASK_POLICIES.mitre_map.minimumTier, DEFAULT_TASK_POLICIES.mitre_map.maxTier, "gpu_large");
  ok(w.minTier === "gpu_medium" && !w.belowPolicyFloor,
    `POLICY FLOOR LOST: mitre_map on a gpu_large host resolved to [${w.minTier} … ${w.maxTier}] ` +
    `(belowPolicyFloor=${w.belowPolicyFloor}); a capable host must still honour minimumTier`);
  const got = await candidatesFor([model("tiny", "cpu_small"), model("big", "gpu_large", 2)], "mitre_map", w.minTier, w.maxTier);
  ok(!got.includes("tiny"),
    `POLICY FLOOR LOST: a cpu_small model was offered for mitre_map on a gpu_large host (${got.join(", ")})`);
}

// ── 4. A model AT the policy floor is selectable on a host below it ──────────
// This is what the harness health note tells the operator to do — "assign a
// CPU-capable or remote managed model for those tasks" — and the inverted
// window rejected even that.
{
  const w = resolveTierWindow(DEFAULT_TASK_POLICIES.severity_score.minimumTier, DEFAULT_TASK_POLICIES.severity_score.maxTier, "cpu_small");
  const got = await candidatesFor([model("floor-model", "gpu_small")], "severity_score", w.minTier, w.maxTier);
  // A gpu_small model is above a cpu_small host's ceiling, so it is correctly
  // out of the window — but a remote_managed one must always be reachable.
  ok(got.length === 0,
    `CEILING LOST: a gpu_small model was offered to a cpu_small host for severity_score (${got.join(", ")})`);
  const remote = await candidatesFor([model("cloud", "remote_managed")], "severity_score", w.minTier, w.maxTier);
  ok(remote.includes("cloud"),
    `REMOTE EXEMPTION LOST: a remote_managed model must be reachable from any host, got [${remote.join(", ")}]`);
}

// ── 5. The audit line must not invent a tier for the untiered fallback ───────
{
  const w = resolveTierWindow("gpu_small", "gpu_large", "cpu_small");
  const reason = buildRoutingReason({
    modelLabel: "Ollama: llama3.2:1b", modelTier: null, escalated: false,
    previousModels: [], lastEscalationReason: undefined, taskType: "severity_score",
    window: w, servedByUnboundedFallback: true,
  });
  ok(!/preferred tier \(remote_managed\)/.test(reason),
    `FABRICATED TIER: the unbounded-fallback audit line claims a preferred tier — ${reason}`);
  ok(/fallback/i.test(reason),
    `SILENT FALLBACK: the audit line does not say the tier window was bypassed — ${reason}`);
}

// ── 6. A host below the floor must SAY the answer is under-specified ─────────
{
  const w = resolveTierWindow("gpu_medium", "gpu_large", "cpu_small");
  ok(w.belowPolicyFloor, "belowPolicyFloor must be true when the host is under the policy minimum");
  const reason = buildRoutingReason({
    modelLabel: "Ollama: llama3.2:1b", modelTier: "cpu_small", escalated: false,
    previousModels: [], lastEscalationReason: undefined, taskType: "mitre_map",
    window: w, servedByUnboundedFallback: false,
  });
  ok(reason.includes("gpu_medium") && /floor was lowered/.test(reason),
    `SILENT DOWNGRADE: routing reason does not disclose that the policy floor was not met — ${reason}`);
}

console.log(`\nai-cpu-host-model-starvation: ${passed} passed, ${fails.length} failed`);
for (const f of fails) console.error(`  FAIL: ${f}`);
process.exit(fails.length === 0 ? 0 : 1);
