/**
 * SOAR execution-engine MEDIUM fix — a run that CONTINUED past a failed step is
 * no longer recorded as a clean success.
 *
 * Before: `finalStatus` is initialized "completed" and the onFailure:'continue'
 * branch (also 'retry' with retries exhausted, and unknown directives treated as
 * continue) does `stepsFailed++` but never touches finalStatus. So a playbook
 * whose block_ip / isolate_host / enrichment step FAILED but was configured to
 * continue finished with status "completed", incremented the playbook's
 * success_count, and rendered a green check in the UI — telling the operator "the
 * playbook worked" when a containment action actually failed.
 *
 * Fix (server/soarEngine.ts, after the step loop): if finalStatus is still
 * "completed" but stepsFailed > 0, downgrade it to "completed_with_errors". The
 * terminal stats write keys success_count strictly on `finalStatus === "completed"`,
 * so a partial run now correctly counts toward failure_count. Runs that STOPPED on
 * failure are already "failed"; CANCELLED runs are already "cancelled" — untouched.
 *
 * The finalize step is a tiny pure rule inlined in DB-bound executePlaybook; it is
 * proven here by a faithful reimplementation (rule + the exact success/failure
 * count routing) plus a step-loop simulation, and the engine/schema/client are
 * pinned to the tested semantics with source invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Faithful reimplementation of the engine's post-loop finalize rule.
function finalizeStatus(loopStatus: string, stepsFailed: number): string {
  if (loopStatus === "completed" && stepsFailed > 0) return "completed_with_errors";
  return loopStatus;
}
// Exact success/failure routing from the terminal stats write.
const countsAsSuccess = (finalStatus: string) => finalStatus === "completed";

console.log("\n=== finalize rule ===");
{
  ok(finalizeStatus("completed", 0) === "completed", "all steps succeeded → completed");
  ok(finalizeStatus("completed", 1) === "completed_with_errors", "continued past 1 failed step → completed_with_errors");
  ok(finalizeStatus("completed", 5) === "completed_with_errors", "continued past several failures → completed_with_errors");
  ok(finalizeStatus("failed", 3) === "failed", "stopped on failure stays failed (not downgraded)");
  ok(finalizeStatus("cancelled", 2) === "cancelled", "cancelled run stays cancelled (never resurrected as partial)");
}

console.log("\n=== stats routing: only a clean run counts as success ===");
{
  ok(countsAsSuccess(finalizeStatus("completed", 0)) === true, "clean completed → success_count++");
  ok(countsAsSuccess(finalizeStatus("completed", 2)) === false, "completed_with_errors → NOT success_count (→ failure_count)");
  ok(countsAsSuccess(finalizeStatus("failed", 1)) === false, "failed → failure_count");
  ok(countsAsSuccess(finalizeStatus("cancelled", 0)) === false, "cancelled → not success (terminal write guards it separately)");
}

console.log("\n=== step-loop simulation: onFailure='continue' past a failed containment step ===");
{
  // step 2 (block_ip) fails but is configured onFailure:'continue'; step 3 runs.
  const steps = [
    { name: "Triage", result: "success", onFailure: "stop" },
    { name: "Block IP", result: "failed", onFailure: "continue" },
    { name: "Notify SOC", result: "success", onFailure: "stop" },
  ];
  let stepsCompleted = 0, stepsFailed = 0, loopStatus = "completed", stopped = false;
  for (const s of steps) {
    if (s.result === "success") { stepsCompleted++; continue; }
    stepsFailed++;
    if (s.onFailure === "stop") { loopStatus = "failed"; stopped = true; break; }
    // 'continue' → keep going, loopStatus untouched (the bug: stayed "completed")
  }
  const finalStatus = finalizeStatus(loopStatus, stepsFailed);
  ok(!stopped, "the run did not stop (block step was continue)");
  ok(stepsCompleted === 2 && stepsFailed === 1, `2 completed / 1 failed (got ${stepsCompleted}/${stepsFailed})`);
  ok(loopStatus === "completed", "pre-finalize the loop status is still 'completed' (this is the trap)");
  ok(finalStatus === "completed_with_errors", "post-finalize it is 'completed_with_errors' — NOT a false success");
  ok(countsAsSuccess(finalStatus) === false, "the playbook's success_count is NOT incremented for this run");
}

console.log("\n=== step-loop simulation: onFailure='stop' still fails outright ===");
{
  const steps = [
    { name: "Triage", result: "success", onFailure: "stop" },
    { name: "Block IP", result: "failed", onFailure: "stop" },
    { name: "Notify SOC", result: "success", onFailure: "stop" },
  ];
  let stepsCompleted = 0, stepsFailed = 0, loopStatus = "completed";
  for (const s of steps) {
    if (s.result === "success") { stepsCompleted++; continue; }
    stepsFailed++;
    if (s.onFailure === "stop") { loopStatus = "failed"; break; }
  }
  const finalStatus = finalizeStatus(loopStatus, stepsFailed);
  ok(finalStatus === "failed", "a stop-on-failure run is 'failed', not 'completed_with_errors'");
  ok(stepsCompleted === 1, "the step after the stopped one never ran");
}

console.log("\n=== source invariants: engine, schema, client ===");
{
  const eng = read("server/soarEngine.ts");
  ok(/if \(finalStatus === "completed" && stepsFailed > 0\)\s*\{\s*finalStatus = "completed_with_errors";/.test(eng),
    "engine downgrades a continued-past-failure run to completed_with_errors");
  ok(/finalStatus === "completed" \? sql`success_count/.test(eng),
    "success_count is keyed strictly on 'completed' — so completed_with_errors routes to failure_count");
  // The downgrade must run BEFORE the terminal stats write consults finalStatus.
  const downgradeIdx = eng.indexOf('finalStatus = "completed_with_errors"');
  const successCountIdx = eng.indexOf("success_count = COALESCE");
  ok(downgradeIdx > 0 && successCountIdx > downgradeIdx, "the downgrade happens before the success/failure count is written");

  const schema = read("shared/schema.ts");
  ok(/completed_with_errors/.test(schema), "schema status comment documents completed_with_errors");

  const client = read("client/src/pages/soar-playbooks.tsx");
  ok(/case "completed_with_errors":/.test(client), "client getStatusColor handles completed_with_errors");
  ok(/execution\.status === "completed_with_errors"/.test(client), "client renders a distinct icon for completed_with_errors");
}

console.log(`\n=== soar-completed-with-errors: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ a run that continued past a failed step is 'completed_with_errors' and counts as a failure, not a success.");
process.exit(0);
