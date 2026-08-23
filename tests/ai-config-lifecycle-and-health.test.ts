/**
 * Three ways the AI configuration surfaces told an administrator something
 * that was not true (Build 55: B55-CONFIG-005, -006, -007).
 *
 *   • A model saved with a BLANK identifier, answered 201, and toasted "AI
 *     model added successfully". `ai_models.name` is the string sent to the
 *     provider as `{"model": …}`; the column is `text().notNull().unique()`,
 *     and NOT NULL is satisfied by "". The insert schema derived from the
 *     table inherited exactly that. The record could never serve an inference.
 *     The custom-name input made it easy to hit: it rendered on the condition
 *     `field.value === ""` and its own onChange set field.value, so the first
 *     keystroke unmounted the input from under the cursor.
 *   • No way to REMOVE a model configuration — the card offered a toggle, a
 *     test and a configure, and `DELETE /api/ai-models/:id` fell through to
 *     the SPA catch-all as a 404. A malformed or superseded model was
 *     permanent. Disabling is not removal: it stays selectable and one
 *     accidental toggle from live.
 *   • The AI Harness page decided health from `recs.length === 0` and rendered
 *     "The harness is performing well" above its own metrics reading 9
 *     inferences, 9 failed, 0 valid, 0.0% confidence. Recommendations come from
 *     patterns in SUCCESSFUL routing, so a total failure generates none — the
 *     worse it got, the healthier the page claimed to be.
 *
 * The health verdict is a pure function and is exercised directly, over the
 * exact numbers from the audit and the boundaries around them. The schema
 * invariant is exercised against the real zod schema. The route and UI
 * behaviour is pinned at the source, since neither runs without a database.
 *
 * Usage: npx tsx tests/ai-config-lifecycle-and-health.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { assessHarnessHealth, HARNESS_DEGRADED_FAILURE_RATE } = await import("../shared/aiHarnessHealth");
const { insertAiModelSchema } = await import("../shared/schema");

// ── B55-CONFIG-007 ──────────────────────────────────────────────────────────
console.log("\n=== the harness reports the state the audit actually saw ===");
{
  // The audit's tenant, exactly: 9 inferences, 9 failed, 0 valid, 0.0% confidence.
  const h = assessHarnessHealth({ totalInferences24h: 9, failedInferences24h: 9, avgConfidence: 0 });
  ok(h.status === "failing", `9/9 failed → "failing"  [${h.status}]`);
  ok(h.ok === false, "…and NOT ok — no green check may be rendered from this");
  ok(/All 9 recent inferences failed/.test(h.headline), `…with a headline that says so  [${h.headline}]`);
  ok(h.actions.length > 0 && h.actions.some((a) => a.href === "/ai-models"),
    "…and a route to the model configuration, which is where the fix lives");
  ok(h.failureRate === 1, "…and a failure rate of 100%");
}

console.log("\n=== an empty recommendation list is not an input to health ===");
{
  // The defect in one assertion: the old predicate was `recs.length === 0`,
  // and recommendations are not part of this calculation at all.
  const src = readFileSync(join(ROOT, "shared", "aiHarnessHealth.ts"), "utf8");
  const fn = src.slice(src.indexOf("export function assessHarnessHealth"));
  ok(!/recommendation/i.test(fn.split("\n").filter((l) => !l.trim().startsWith("*") && !l.trim().startsWith("//")).join("\n")),
    "assessHarnessHealth does not read a recommendation count — it never was evidence of health");
  const page = readFileSync(join(ROOT, "client", "src", "pages", "ai-harness.tsx"), "utf8");
  ok(!/recs\.length === 0[\s\S]{0,400}performing well/.test(page),
    "the page no longer concludes 'performing well' from an empty recommendation list");
  ok(page.includes("data-testid=\"harness-health\""), "…it renders the computed verdict instead");
  ok(/metrics\.health \?\?/.test(page),
    "…preferring the server's verdict, with the same shared function as the fallback");
}

console.log("\n=== every other state is judged on its own terms ===");
{
  const cases: Array<[string, any, string, boolean]> = [
    ["no enabled model at all", { totalInferences24h: 0, failedInferences24h: 0, avgConfidence: 0, enabledModelCount: 0 }, "unconfigured", false],
    ["enabled model, nothing asked of it", { totalInferences24h: 0, failedInferences24h: 0, avgConfidence: 0, enabledModelCount: 2 }, "idle", true],
    ["a quarter failing", { totalInferences24h: 100, failedInferences24h: 25, avgConfidence: 0.8 }, "degraded", false],
    ["just under the threshold", { totalInferences24h: 100, failedInferences24h: 24, avgConfidence: 0.8 }, "healthy", true],
    ["everything valid", { totalInferences24h: 40, failedInferences24h: 0, avgConfidence: 0.9 }, "healthy", true],
    ["a single failed inference", { totalInferences24h: 1, failedInferences24h: 1, avgConfidence: 0 }, "failing", false],
  ];
  for (const [label, input, expected, expectOk] of cases) {
    const h = assessHarnessHealth(input);
    ok(h.status === expected, `${label} → ${expected}  [${h.status}]`);
    ok(h.ok === expectOk, `…ok=${expectOk}`);
  }
  ok(HARNESS_DEGRADED_FAILURE_RATE > 0 && HARNESS_DEGRADED_FAILURE_RATE < 1,
    `the degraded threshold is a real share  [${HARNESS_DEGRADED_FAILURE_RATE}]`);

  // "idle" is ok, but it must not claim the harness is working.
  const idle = assessHarnessHealth({ totalInferences24h: 0, failedInferences24h: 0, avgConfidence: 0, enabledModelCount: 1 });
  ok(!/performing well|healthy/i.test(idle.headline),
    `an idle harness is not described as performing well  [${idle.headline}]`);
  ok(/not evidence that AI is working/i.test(idle.detail), "…it says plainly that there is nothing to judge yet");

  // Unknown model count must never be read as "fine".
  const unknown = assessHarnessHealth({ totalInferences24h: 4, failedInferences24h: 4, avgConfidence: 0, enabledModelCount: null });
  ok(unknown.status === "failing", "an unknown model count does not soften a total failure");
}

console.log("\n=== a CPU-only node running GPU-tier policies is explained, not guessed at ===");
{
  const h = assessHarnessHealth({
    totalInferences24h: 9, failedInferences24h: 9, avgConfidence: 0,
    hardwareTier: "cpu_small", requiredTiers: ["gpu_medium", "gpu_medium", "cpu_small"],
  });
  ok(/cpu_small/.test(h.detail) && /gpu_medium/.test(h.detail),
    "the failure detail names the detected tier and what the policies want");
  const noHw = assessHarnessHealth({ totalInferences24h: 9, failedInferences24h: 9, avgConfidence: 0 });
  ok(!/tier/i.test(noHw.detail.split(".")[2] ?? ""), "…and says nothing about tiers when it does not know them");
}

// ── B55-CONFIG-005 ──────────────────────────────────────────────────────────
console.log("\n=== a model identifier cannot be blank ===");
{
  const base = { displayName: "Audit model", modelType: "local" as const };
  const blank = insertAiModelSchema.safeParse({ ...base, name: "" });
  ok(blank.success === false, 'name: "" is rejected — NOT NULL on the column accepted it, which is how it shipped');
  const spaces = insertAiModelSchema.safeParse({ ...base, name: "   " });
  ok(spaces.success === false, 'name: "   " is rejected too — whitespace is as unusable as empty');
  const blankDisplay = insertAiModelSchema.safeParse({ name: "b55-audit-local-model", displayName: "", modelType: "local" });
  ok(blankDisplay.success === false, "a blank display name is rejected");
  const good = insertAiModelSchema.safeParse({ name: "b55-audit-local-model", displayName: "Audit model", modelType: "local" });
  ok(good.success === true, "the audit's intended configuration is accepted");
  ok(good.success && good.data.name === "b55-audit-local-model",
    `…and the identifier survives unchanged  [${good.success ? good.data.name : "n/a"}]`);
  const padded = insertAiModelSchema.safeParse({ name: "  spaced-model  ", displayName: " Padded ", modelType: "local" });
  ok(padded.success && padded.data.name === "spaced-model", "a padded identifier is trimmed, not rejected");
}

console.log("\n=== the create/update routes hold the same line ===");
{
  const routes = readFileSync(join(ROOT, "server", "routes.ts"), "utf8");
  const create = routes.slice(routes.indexOf('app.post("/api/ai-models"'), routes.indexOf('app.get("/api/ai-models/:id"'));
  ok(/name: b\.name \|\| b\.displayName/.test(create),
    "the create route treats an empty string as missing (`||`) — with `??` a blank name skipped the fallback and reached the database");
  const patch = routes.slice(routes.indexOf('app.patch("/api/ai-models/:id"'), routes.indexOf('app.delete("/api/ai-models/:id"'));
  ok(/cannot be blank/.test(patch), "an update cannot empty out the identifier either");
}

console.log("\n=== the custom-name input no longer unmounts as you type ===");
{
  const page = readFileSync(join(ROOT, "client", "src", "pages", "ai-models.tsx"), "utf8");
  ok(page.includes("useCustomModelName"),
    "which input is showing is an explicit mode, not a function of what has been typed");
  ok(!/\{field\.value === "" && currentProvider/.test(page),
    "…so the render condition is no longer falsified by the field's own onChange");
  ok(/isEnabled: false,/.test(page.slice(0, page.indexOf("createModelMutation"))),
    "a new model starts disabled — an untested model that is immediately routable is how every inference comes to fail");
  ok(/disabled=\{testingModel === model\.id\}/.test(page),
    "…and a disabled model can still be TESTED, or 'test before enabling' would be impossible");
  ok(/deploymentType', value === 'local' \? 'local_server' : 'cloud_api'/.test(page),
    "choosing a local provider stops persisting a cloud_api deployment");
}

console.log("\n=== an unreachable model says what to do about it ===");
{
  const routes = readFileSync(join(ROOT, "server", "routes.ts"), "utf8");
  ok(routes.includes("function describeModelTestFailure"),
    "the test failure is described from the error CHAIN — undici hangs ECONNREFUSED off error.cause and reports only 'fetch failed' itself");
  const fn = routes.slice(routes.indexOf("function describeModelTestFailure"));
  ok(/ECONNREFUSED/.test(fn) && /ollama serve/.test(fn),
    "…a refused local runtime is told what to start");
  ok(/ENOTFOUND/.test(fn) && /Timed out/.test(fn), "…DNS and timeout failures are distinguished");
  ok(!/apiKey|api_key/i.test(fn.slice(0, fn.indexOf("\n}\n"))), "…and no credential is interpolated into the message");
  // Ignore comment lines: the fix's own note quotes the string it replaced.
  const routeCode = routes.split("\n").filter((l) => !/^\s*(\*|\/\/|\/\*)/.test(l)).join("\n");
  ok(!/`Connection failed: \$\{error/.test(routeCode),
    "the old 'Connection failed: ' + empty message is gone from the code — that string is what the audit was shown");
}

// ── B55-CONFIG-006 ──────────────────────────────────────────────────────────
console.log("\n=== a model configuration can be retired ===");
{
  const routes = readFileSync(join(ROOT, "server", "routes.ts"), "utf8");
  const at = routes.indexOf('app.delete("/api/ai-models/:id"');
  ok(at > 0, "DELETE /api/ai-models/:id exists — it used to fall through to the SPA catch-all as a 404");
  const handler = routes.slice(at, at + 3500);
  for (const guard of ["isAuthenticated", "requireAdmin", 'requireScope("manage:ai")', "enforceTenantIsolation"]) {
    ok(handler.includes(guard), `…guarded by ${guard}, like every other mutating model route`);
  }
  ok(handler.includes("assertTenantAccess"), "…and a model belonging to another tenant cannot be deleted");
  ok(/status\(409\)/.test(handler) && /assignedTasks/.test(handler),
    "a model still assigned to tasks returns 409 naming them, instead of stranding the assignment");
  ok(/force/.test(handler), "…with an explicit force path for when removing both IS the intent");
  ok(/invalidateAiModelCache/.test(handler) && /delete\('query', `ai-models:/.test(handler),
    "…and every cache that could keep offering the deleted model is invalidated");
  ok(/auditLog\(SecurityEvents\.AI_CONFIG_CHANGE[\s\S]{0,200}ai_model_deleted/.test(handler),
    "…and the deletion is audited — which model processes a tenant's security logs is a security-relevant configuration");

  const page = readFileSync(join(ROOT, "client", "src", "pages", "ai-models.tsx"), "utf8");
  ok(/button-delete-model-/.test(page), "the model card offers a Delete action");
  ok(/AlertDialog/.test(page) && /confirm-delete-model/.test(page), "…behind an explicit confirmation that names the model");
  ok(/deleteModelMutation[\s\S]{0,900}invalidateQueries\({ queryKey: \["\/api\/ai-model-status"\] }\)/.test(page),
    "…and the model list, status panel and task assignments all refresh without a manual reload");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
