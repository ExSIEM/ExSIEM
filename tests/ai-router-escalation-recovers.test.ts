/** ExSIEM — release regression test. */
/**
 * The small-first router's self-healing recovers — exercised, not read.
 *
 * server/aiSmallFirstRouter.ts routes a harness task to the smallest capable
 * model and escalates when that model times out, errors, answers nothing, or
 * answers something the task's validator rejects. Its tests read the source.
 * On 2026-11-16 every one of those failures was driven through the real
 * routeWithFallback against a live database, and every one recovered; this
 * keeps it that way.
 *
 * WHAT IT HOLDS — two candidate models, the first made to fail:
 *   1. a timeout, an endpoint error, an empty answer and an invalid answer on
 *      the first model are each answered by the second, and the result says it
 *      escalated, from which model and why;
 *   2. a healthy first model answers and the second is never called;
 *   3. when every model fails the caller gets a marked failure — success false,
 *      no result, the models tried — never an invented answer, and the failure
 *      is recorded as an inference event.
 *
 * Needs a database (task policy, hardware profile, inference events).
 *
 * Run: npx tsx --env-file=.env tests/ai-router-escalation-recovers.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("the small-first router's escalation")) process.exit(0);
import { randomBytes, randomUUID } from "node:crypto";
process.env.SESSION_SECRET ||= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

const { aiModelProvider } = await import("../server/aiModelProvider");
const { routeWithFallback } = await import("../server/aiSmallFirstRouter");
const { pool } = await import("../server/db");

let passed = 0, failed = 0;
const check = (name: string, ok: unknown, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};

const TENANT = `rtr-${randomUUID().slice(0, 8)}`;
await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1::text, $1::text, 'rtr@example.invalid') ON CONFLICT (id) DO NOTHING`, [TENANT]);
const A = { id: null, name: "small", displayName: "Small", tier: "cpu_small" };
const B = { id: null, name: "large", displayName: "Large", tier: "gpu_small" };
const GOOD = "The attacker authenticated from an unusual address and then moved laterally to the file server, where a scheduled task was created to keep access. ".repeat(3) + "confidence: 0.9";

async function route(script: Record<string, Array<string | Error>>) {
  const calls: string[] = [];
  (aiModelProvider as any).getModelsForTask = async () => [A, B];
  (aiModelProvider as any).chatWithModel = async (m: { displayName: string }) => {
    calls.push(m.displayName);
    const next = script[m.displayName]?.shift();
    if (next === undefined) throw new Error(`unscripted call to ${m.displayName}`);
    if (next instanceof Error) throw next;
    return { content: next };
  };
  const r = await routeWithFallback({ taskType: "attack_chain_reasoning", input: { q: randomUUID() }, tenantId: TENANT } as any);
  return { r, calls: calls.join(",") };
}

try {
  console.log("\n1. the first model fails; the second answers, and the result says so");
  const failures: Array<[string, string | Error, RegExp]> = [
    ["a timeout", new Error("inference_timeout"), /^timeout$/],
    ["an endpoint error", new Error("ECONNREFUSED"), /^error:ECONNREFUSED/],
    // The router names WHY the output was rejected (describeValidationFailure):
    // invalid_json — the model cannot hold the format; schema_mismatch — well
    // formed, wrong content; invalid_output — rejected with no stated error.
    // It used to call all three "invalid_json_after_retry".
    ["an empty answer", "", /^(invalid_json|schema_mismatch|invalid_output)\b/],
    ["an answer the validator rejects", "too short", /^(invalid_json|schema_mismatch|invalid_output)\b/],
  ];
  for (const [label, first, why] of failures) {
    const { r, calls } = await route({ Small: [first], Large: [GOOD] });
    check(`${label} on the first model is answered by the second`, r.success && r.valid && r.selectedModel === "Large" && calls === "Small,Large", `${JSON.stringify({ s: r.success, m: r.selectedModel })} [${calls}]`);
    check(`…marked escalated, from Small, because of it`, r.escalated === true && r.previousModels.join() === "Small" && why.test(String(r.escalationReason)), `${r.escalated} ${r.previousModels} ${r.escalationReason}`);
  }

  console.log("\n2. a healthy first model answers alone");
  {
    const { r, calls } = await route({ Small: [GOOD], Large: [] });
    check("the second model is never called and nothing is marked escalated", r.success && r.selectedModel === "Small" && calls === "Small" && r.escalated === false, `${r.selectedModel} [${calls}] ${r.escalated}`);
  }

  console.log("\n3. every model fails: a marked failure, never an invented answer");
  {
    const { r, calls } = await route({ Small: [new Error("x")], Large: [new Error("y")] });
    check("success is false, there is no result, and both models are named as tried", r.success === false && r.result === null && r.valid === false && r.previousModels.join() === "Small,Large" && calls === "Small,Large", JSON.stringify({ s: r.success, res: r.result, prev: r.previousModels }));
    const row = r.inferenceEventId ? (await pool.query(`SELECT valid, selected_model FROM ai_inference_events WHERE id = $1`, [r.inferenceEventId])).rows[0] : null;
    check("the failure is recorded as an inference event that says no model answered", row && row.valid === false && row.selected_model === "none", JSON.stringify(row));
  }
} finally {
  await pool.query(`DELETE FROM ai_inference_events WHERE tenant_id = $1`, [TENANT]).catch(() => {});
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => {});
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ai-router-escalation-recovers: ${passed} passed, ${failed} failed`);
await pool.end();
process.exit(failed === 0 ? 0 : 1);
