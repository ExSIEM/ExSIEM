/** ExSIEM — release regression test. */
/**
 * Two ways the harness router let its own diary change the story.
 *
 * DEFECT 1 — well-formed JSON reported as malformed.
 *   `validateOutput` tells the two apart exactly: an unparseable response returns
 *   `["output is not valid JSON"]`, a well-formed one with the wrong keys returns
 *   `["missing required field: tactics", …]`. `routeTask` discarded that list and
 *   wrote the constant `"invalid_json_after_retry"` into
 *   ai_inference_events.escalation_reason, with a health event of type
 *   `invalid_json` reading `Schema retry failed for <task>`. Measured: a daemon
 *   answering `{"summary":…,"confidence":…,"technique":…}` for `mitre_map` — valid
 *   JSON, wrong shape — produced `escalation_reason = invalid_json_after_retry`.
 *   The two faults need opposite repairs: a schema mismatch is a prompt or
 *   task-mapping problem you fix in place; malformed JSON is a model that cannot
 *   hold the format and has to be swapped. The right answer was already computed
 *   one frame down.
 *
 * DEFECT 2 — a telemetry write deciding the outcome of an inference.
 *   Both `db.insert(aiInferenceEvents)` calls were awaited bare.
 *     - The SUCCESS insert sits inside the per-model try, so a failed telemetry
 *       write was caught by the model-failure handler, logged as "Model X
 *       failed", and ESCALATED — throwing away a valid answer and paying for
 *       another inference.
 *     - The "all candidates exhausted" insert sits between the failure and the
 *       AiHarnessError that names it, so its exception propagated instead:
 *       `Failed query: insert into "ai_inference_events" …` where working
 *       telemetry gave `All models exhausted for task log_parse. Tried: …`.
 *
 * DB-free: `db.insert` and `storage.getAiModels` are replaced, task policies fall
 * back to the built-in defaults when the policy table cannot be read, and the
 * model is a local HTTP daemon speaking the OpenAI-compatible dialect.
 *
 * Usage: npx tsx tests/ai-router-telemetry-does-not-decide.test.ts
 */
process.env.EXSIEM_HARDWARE_TIER_OVERRIDE = "cpu_small";
import http from "node:http";
import { db } from "../server/db";
import { storage } from "../server/storage";
import { aiInferenceEvents, aiHealthEvents } from "@shared/schema";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

// ── A model that answers with well-formed JSON ───────────────────────────────
// `shape` decides whether the JSON matches the task schema or merely parses.
let shape: "wrong" | "log_parse" = "wrong";
const srv = http.createServer((req, res) => {
  let b = ""; req.on("data", (c) => (b += c));
  req.on("end", () => {
    const payload = shape === "log_parse"
      ? { timestamp: "2026-09-22T06:00:00Z", event_type: "auth_failure", confidence: 0.95 }
      // Valid JSON. Wrong keys for every task schema. NOT malformed.
      : { summary: "some analysis", confidence: 0.9, technique: "T1110" };
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ choices: [{ message: { role: "assistant", content: JSON.stringify(payload) }, finish_reason: "stop" }], usage: { total_tokens: 20 } }));
  });
});
await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
const port = (srv.address() as any).port;

(storage as any).getAiModels = async () => ([{
  id: "m1", name: "llama3.2:1b", displayName: "Ollama: llama3.2:1b", modelType: "ollama",
  endpoint: `http://127.0.0.1:${port}/v1`, apiKey: null, isEnabled: true, priority: 1,
  tier: "cpu_small", tenantId: "t", supportedTasks: [], headers: null, maxTokens: 4096, temperature: 0.3,
}]);

// ── Stand in for the two telemetry tables ────────────────────────────────────
type Row = { table: unknown; values: any };
let recorded: Row[] = [];
let inferenceInsertThrows = false;
let healthInsertThrows = false;
(db as any).insert = (table: unknown) => ({
  values: (values: any) => {
    const p: any = Promise.resolve().then(() => {
      if (table === aiInferenceEvents && inferenceInsertThrows) {
        throw new Error('Failed query: insert into "ai_inference_events" ("id", "tenant_id", "user_id") values ($1, $2, $3)');
      }
      if (table === aiHealthEvents && healthInsertThrows) {
        throw new Error('Failed query: insert into "ai_health_events" ("id", "model_id") values ($1, $2)');
      }
      recorded.push({ table, values });
      return [{ id: "evt-1" }];
    });
    p.returning = () => p;
    return p;
  },
});

const { routeTask, routeWithFallback, AiHarnessError, describeValidationFailure } =
  await import("../server/aiSmallFirstRouter");

const inferenceRows = () => recorded.filter((r) => r.table === aiInferenceEvents).map((r) => r.values);
const healthRows = () => recorded.filter((r) => r.table === aiHealthEvents).map((r) => r.values);

// ── 1. The two validation failures are named apart ───────────────────────────
ok(describeValidationFailure(["output is not valid JSON"]).kind === "invalid_json",
  "an unparseable response must be named invalid_json");
{
  const d = describeValidationFailure(["missing required field: tactics", "missing required field: techniques"]);
  ok(d.kind === "schema_mismatch",
    `MISLABELLED: well-formed JSON with missing fields was named '${d.kind}', not schema_mismatch`);
  ok(d.detail.includes("tactics") && d.detail.includes("techniques"),
    `FIELDS LOST: the validator's field list did not reach the reason — '${d.detail}'`);
}

// ── 2. End to end: valid JSON, wrong shape, must not be called malformed ─────
shape = "wrong"; recorded = []; inferenceInsertThrows = false;
try {
  await routeTask({ taskType: "mitre_map", input: { activity: "psexec" }, tenantId: "t" });
  fails.push("mitre_map with wrong-shaped output should have exhausted its candidates");
} catch (err: any) {
  ok(err instanceof AiHarnessError, `expected AiHarnessError, got ${err?.constructor?.name}: ${err?.message}`);
  const row = inferenceRows().at(-1);
  const reason = String(row?.escalationReason ?? "");
  ok(reason !== "invalid_json_after_retry",
    `MALFORMED-JSON LIBEL: the model returned well-formed JSON and ai_inference_events.escalation_reason reads '${reason}'`);
  ok(/schema_mismatch/.test(reason),
    `WRONG DIAGNOSIS: escalation_reason '${reason}' does not name the failure as a schema mismatch`);
  ok(/tactics|techniques/.test(reason),
    `FIELDS LOST: escalation_reason '${reason}' does not name a single missing field`);
  const health = healthRows().at(-1);
  ok(String(health?.status) !== "invalid_json",
    `MALFORMED-JSON LIBEL: the health event is typed '${health?.status}' for well-formed JSON`);
  ok(/tactics|techniques/.test(String(health?.errorDetail ?? "")),
    `FIELDS LOST: the health event detail '${health?.errorDetail}' names no missing field`);
}

// ── 3. A failing telemetry write must not replace the diagnosis ──────────────
shape = "wrong"; recorded = []; inferenceInsertThrows = true;
try {
  await routeTask({ taskType: "mitre_map", input: { activity: "psexec" }, tenantId: "t" });
  fails.push("mitre_map with wrong-shaped output should have exhausted its candidates");
} catch (err: any) {
  ok(/All models exhausted/.test(String(err?.message)),
    `DIAGNOSIS REPLACED BY THE DIARY: a failed ai_inference_events write surfaced as the caller's error — ` +
    `"${String(err?.message).slice(0, 140)}"`);
  ok(err instanceof AiHarnessError,
    `DIAGNOSIS REPLACED BY THE DIARY: expected AiHarnessError, got ${err?.constructor?.name}`);
}

// ── 4. A failing telemetry write must not throw away a VALID answer ──────────
shape = "log_parse"; recorded = []; inferenceInsertThrows = true;
{
  const result = await routeTask({ taskType: "log_parse", input: { line: "Failed password for root" }, tenantId: "t" })
    .catch((e: any) => ({ threw: e }) as any);
  ok(!("threw" in result),
    `VALID ANSWER DISCARDED: a failed telemetry write turned a successful inference into ` +
    `"${String((result as any).threw?.message).slice(0, 140)}"`);
  ok((result as any).success === true && (result as any).selectedModel === "Ollama: llama3.2:1b",
    `VALID ANSWER DISCARDED: got ${JSON.stringify(result).slice(0, 160)}`);
  ok((result as any).escalated === false,
    `WASTED INFERENCE: a telemetry failure made the router escalate past a model that had already answered`);
  ok((result as any).inferenceEventId === "",
    "an unrecorded inference must report an empty event id rather than inventing one");
}

// ── 5. routeWithFallback's "never throws" contract holds on that path too ────
shape = "wrong"; recorded = []; inferenceInsertThrows = true;
{
  const r = await routeWithFallback({ taskType: "mitre_map", input: { activity: "psexec" }, tenantId: "t" });
  ok(r.success === false, "routeWithFallback must report failure, not throw");
  ok(/All models exhausted/.test(String(r.escalationReason)),
    `SQL LEAKED TO THE API: routeWithFallback reported escalationReason "${String(r.escalationReason).slice(0, 140)}"`);
}

// ── 6. A failing HEALTH-event write must not replace the diagnosis either ────
// `logHealthEvent` swallows its own write failure today, which is the only
// reason the bare `await logHealthEvent(...)` inside the per-model CATCH block
// is safe: a throw there is caught by nothing, so it would leave routeTask in
// place of the AiHarnessError. This case drives a validation failure so both
// logHealthEvent call sites actually run, and pins the guard.
shape = "wrong"; recorded = []; inferenceInsertThrows = false; healthInsertThrows = true;
try {
  await routeTask({ taskType: "log_parse", input: { line: "Failed password for root" }, tenantId: "t" });
  fails.push("log_parse with wrong-shaped output should have exhausted its candidates");
} catch (err: any) {
  ok(/All models exhausted/.test(String(err?.message)),
    `HEALTH TELEMETRY REPLACED THE DIAGNOSIS: a failed ai_health_events write surfaced as the caller's error — ` +
    `"${String(err?.message).slice(0, 140)}"`);
  ok(err instanceof AiHarnessError,
    `HEALTH TELEMETRY REPLACED THE DIAGNOSIS: expected AiHarnessError, got ${err?.constructor?.name}`);
  const row = inferenceRows().at(-1);
  ok(String(row?.selectedModel) === "none",
    "the exhausted-candidates row must still be written when health telemetry is failing");
}
healthInsertThrows = false;

srv.close();
console.log(`\nai-router-telemetry-does-not-decide: ${passed} passed, ${fails.length} failed`);
for (const f of fails) console.error(`  FAIL: ${f}`);
process.exit(fails.length === 0 ? 0 : 1);
