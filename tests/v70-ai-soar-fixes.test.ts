/**
 * The four V70 external-validation defects, pinned.
 *
 * The V70 first-user validation (which also confirmed the V69 fixes working:
 * the degraded empty-completion detection and the executable query grammar)
 * reproduced four defects:
 *
 *  V70-SOAR-001 (High) — an AI-generated, offense-seeded playbook saved with
 *      {{triggerData.*}} templates the ordinary offense /execute request never
 *      hydrates; the run died at its first step ("No IOC specified for
 *      enrichment") AFTER review, enablement, and two-person approval — and
 *      its tag_entity explicitly targeted "alert" on an offense-triggered run.
 *  V70-AI-001 (Medium) — the model health test sent max_tokens to
 *      GPT-5-family endpoints, which spend that budget on reasoning and
 *      return an empty completion: a healthy model looked unusable.
 *  V70-AI-002 (Medium) — the assignment schema accepted report_generation /
 *      triage; the provider's hand-copied narrower registry rejected them as
 *      "Unknown task type": persistable-but-dead configuration.
 *  V70-SOAR-002 (Medium) — /execute on a DISABLED playbook minted a
 *      waiting_approval row; approval returned 200; the async resume's
 *      rejection was only logged, leaving the record parked at "approved"
 *      forever with no permitted transition out.
 *
 * Run: npx tsx tests/v70-ai-soar-fixes.test.ts   (no DB needed)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { AI_TASK_TYPES as SHARED_TYPES } from "../shared/schema";
// The route corpus (routes.ts + server/routes/*.ts): the code this file pins
// moved into a split module and a read of routes.ts alone could not see it.
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const routes = readRouteSource();
const engine = readFileSync(join(ROOT, "server", "soarEngine.ts"), "utf8");
const gen = readFileSync(join(ROOT, "server", "soarPlaybookGenerator.ts"), "utf8");
const provider = readFileSync(join(ROOT, "server", "aiModelProvider.ts"), "utf8");

console.log("\n=== V70-SOAR-001: offense-triggered runs hydrate triggerData from the offense ===");
{
  const hydrateIdx = engine.indexOf('triggerEntityType === "offense"');
  // DET-03 appended `...identityKeys`: the entity's id/offenseId/alertId are the
  // tenant-verified ones; every other key the caller sent still wins.
  const ctxIdx = engine.search(/triggerData: \{ \.\.\.hydrated, \.\.\.\(inputData \|\| \{\}\)(?:, \.\.\.identityKeys)? \}/);
  ok(hydrateIdx >= 0 && ctxIdx >= 0 && hydrateIdx < ctxIdx,
    "runPlaybookSteps loads the trigger offense and spreads its normalized fields into triggerData (caller inputData still wins per key)");
  ok(/Source IP:\\s\*\(\[0-9a-fA-F:.\]\+\)/.test(engine) || engine.includes("Source IP:\\s*([0-9a-fA-F:.]+)"),
    "…including sourceIp recovered from the offense description (offense rows carry no sourceIp column)");
  ok(engine.includes('triggerEntityType === "alert"'),
    "…and alert-triggered runs hydrate from the alert row the same way");
}

console.log("\n=== V70-SOAR-001: the generator can no longer target the wrong entity ===");
{
  ok(/seedEntityType\?: "offense" \| "alert"/.test(gen),
    "validateDraft accepts the seed trigger entity type");
  const norm = /actionType === "tag_entity"[\s\S]{0,900}actionConfig\.entityType = seed/.exec(gen);
  ok(!!norm, "an explicit tag_entity entityType that contradicts the seed is normalized to the seeded trigger entity (with a warning)");
  // Trailing [,)] rather than a hard ")": what this pins is that the SEED TYPE
  // reaches validation, not that validateDraft takes exactly three arguments.
  // The hard paren made every later argument a breaking change to an unrelated
  // gate — 2.1171.0 added an execution-policy argument and turned this red while
  // the behaviour it guards was untouched. Removing or changing the seed-type
  // argument still fails it.
  ok(/validateDraft\(raw, \(response as any\)\?\.modelUsed, opts\.offense \? "offense" : undefined[,)]/.test(gen),
    "the offense-seeded generation path passes its seed type into validation");
}

console.log("\n=== V70-SOAR-001: dry run blocks on unresolved templates instead of footnoting them ===");
{
  ok(routes.includes("context.triggerData = {") && /Source IP:\\s\*\(\[0-9a-fA-F:.\]\+\)/.test(routes.replace(/\\\\/g, "\\")) || routes.includes("mirror the EXECUTOR's trigger hydration"),
    "the dry run hydrates context.triggerData exactly like execution, so its verdict predicts real behavior");
  ok(routes.includes("blockingErrors") && /ok: blockingErrors\.length === 0/.test(routes),
    "unresolved templates produce ok:false with per-step blockingErrors — a preflight error, not merely a warning");
  ok(routes.includes("BLOCKING: one or more steps have unresolved template parameters"),
    "…and the notes say plainly that execution would fail at those steps");
}

console.log("\n=== V70-AI-001: the model test speaks the GPT-5 dialect ===");
{
  const start = routes.indexOf("async function testAiModel");
  // Scope to the FUNCTION, not to a magic byte count. This was
  // `routes.slice(start, start + 14000)`, and when testAiModel grew by a few
  // hundred characters the `degraded: true` pin below fell 790 bytes outside
  // the window and went red — for a behaviour that was still there, untouched.
  // An assertion whose scope is an arbitrary offset reports on the size of its
  // neighbours, not on the thing it claims to protect.
  const nextFn = routes.indexOf("\nasync function ", start + 1);
  const body = routes.slice(start, nextFn > start ? nextFn : start + 14000);
  const helperUses = (body.match(/\.\.\.buildOpenAIChatTokenParams\(modelName, 64\)/g) ?? []).length;
  ok(helperUses >= 2,
    `the Azure and OpenAI-compatible test branches build their token budget via the shared dialect helper (${helperUses}/2) — GPT-5/o-series names get max_completion_tokens`);
  ok(!/requestBody = \{[\s\S]{0,300}max_tokens: 64,[\s\S]{0,120}temperature: 0\.1/.test(body.slice(body.indexOf("} else if (isAzure)"))),
    "no OpenAI-dialect test branch hand-writes max_tokens anymore (Anthropic/Google/Ollama keep their own correct native fields)");
  ok(/degraded: true/.test(body), "the V69 empty-completion degraded result is preserved");
}

console.log("\n=== V70-AI-002: one task registry, incapable of drifting ===");
{
  ok(provider.includes("AI_TASK_TYPES: readonly AiTaskType[] = SHARED_AI_TASK_TYPES"),
    "the provider re-exports shared/schema's AI_TASK_TYPES — the hand-copied narrower list is gone");
  ok(!/AI_TASK_TYPES: AiTaskType\[\] = \[\s*'log_ingestion'/.test(provider),
    "…and the old literal list no longer exists to drift");
  ok((SHARED_TYPES as readonly string[]).includes("report_generation") && (SHARED_TYPES as readonly string[]).includes("triage"),
    "report_generation and triage — the two persistable-but-unroutable assignments — are in the shared registry the provider now serves");
}

console.log("\n=== V70-SOAR-002: disabled playbooks are refused before any execution row exists ===");
{
  const execRoute = routes.indexOf('app.post("/api/soar/playbooks/:id/execute"');
  const routeBody = routes.slice(execRoute, execRoute + 4000);
  const enabledCheck = routeBody.indexOf("isEnabled === false");
  const approvalRow = routeBody.indexOf('status: "waiting_approval"');
  ok(execRoute >= 0 && enabledCheck >= 0 && approvalRow >= 0 && enabledCheck < approvalRow,
    "/execute rejects a disabled playbook BEFORE the waiting_approval row is created — the approval-gated path included");
  ok(routeBody.includes("No execution was created"),
    "…and says so in the response, so the operator knows nothing is pending");
  const patchRoute = routes.indexOf('app.patch("/api/soar/executions/:id"');
  const patchBody = routes.slice(patchRoute, patchRoute + 7000);
  ok(/updateSoarPlaybookExecutionIfStatus\(\s*req\.params\.id,\s*"approved",\s*\{\s*status: "failed"/.test(patchBody),
    "an approval-resume failure atomically marks the execution terminal failed (guarded on it still being 'approved', so a promoted run is never clobbered)");
  ok(patchBody.includes("Approval resume failed before execution started"),
    "…with a diagnostic errorMessage the operator can read");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
