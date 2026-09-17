/**
 * The AI analyst must not show its action plan as the investigation.
 *
 * REPORTED: asked to "brief me", the analyst was shown
 *
 *   [{"action":"list_alerts","params":{"limit":10,"severity":"critical"}},
 *    {"action":"get_blade_anomalies","params":{"limit":10}},
 *    {"action":"get_offense_details","params":{"limit":5}},
 *    {"action":"get_mitre_coverage","params":{}}]
 *
 * as the answer, under "OpenAI-compatible server: gpt-4o".
 *
 * CAUSE: agenticAI.ts Phase 3 accepted the synthesis response with
 * `if (synth?.content) { synthesizedReport = synth.content; }` — the entire
 * acceptance test was "is it non-empty". When the model returned its plan
 * instead of a narrative, the plan became the report. Whitespace and a one-line
 * refusal got through identically. A deterministic report built from the real
 * action results (buildFallbackReport) already existed and is strictly better
 * than any of those; the only thing missing was noticing.
 *
 * Two things are pinned here:
 *   1. isUsableSynthesis rejects what is demonstrably not prose, and — just as
 *      importantly — does NOT reject real reports that merely contain a JSON
 *      block or open with a bracket. A guard that eats good reports would push
 *      every investigation onto the fallback.
 *   2. investigate() actually consults it, reports which source wrote the
 *      narrative, and the UI says so. `modelUsed` names the model that PLANNED
 *      the run and stays set even when its write-up is refused, so without an
 *      explicit source a deterministic report carries the model's name.
 *
 * Pure — no database, no network. The guard lives in server/synthesisGuard.ts
 * precisely so it can be exercised without standing up server/db.
 *
 * Run: npx tsx tests/ai-investigation-report-guard.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { isUsableSynthesis, MIN_SYNTHESIS_CHARS } from "../server/synthesisGuard";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// The literal payload from the bug report.
const REPORTED_PLAN_ECHO =
  '[{"action":"list_alerts","params":{"limit":10,"severity":"critical"}},' +
  '{"action":"get_blade_anomalies","params":{"limit":10}},' +
  '{"action":"get_offense_details","params":{"limit":5}},' +
  '{"action":"get_mitre_coverage","params":{}}]';

console.log("\n=== the exact reported payload is refused ===");
{
  const r = isUsableSynthesis(REPORTED_PLAN_ECHO);
  ok(!r.ok, "the action plan the analyst was shown is NOT accepted as a report");
  ok(/action plan/i.test(r.reason), `the reason names what happened (got "${r.reason}")`);

  // The old acceptance test, reproduced, so the defect is visible in the gate.
  const oldWouldAccept = Boolean(REPORTED_PLAN_ECHO);
  ok(oldWouldAccept, "…and the OLD test (`if (synth?.content)`) DID accept it — the defect, reproduced");
}

console.log("\n=== everything else that is not a report ===");
for (const [content, label] of [
  ["", "an empty string"],
  ["   \n\t  ", "whitespace only"],
  ['{"summary":"x"}', "a bare JSON object"],
  ['```json\n[{"action":"list_alerts","params":{}}]\n```', "a plan hidden inside a ```json fence"],
  ["I am sorry, I cannot help.", "a one-line refusal"],
  ["OK", "a two-character answer"],
] as [string, string][]) {
  const r = isUsableSynthesis(content);
  ok(!r.ok, `${label} is refused (reason: ${r.reason || "—"})`);
}
ok(!isUsableSynthesis(null).ok && !isUsableSynthesis(undefined).ok, "null/undefined are refused");

console.log("\n=== a guard that eats good reports is worse than no guard ===");
{
  const real = "## Summary\nThree critical alerts originated from 10.0.0.5 in the last 24 hours, " +
    "all matching T1110 brute force.\n\n## Risk Assessment\nHIGH\n\n## Recommended Actions\n- Block the source IP";
  ok(isUsableSynthesis(real).ok, "a normal report is accepted");

  const withJson = "## Summary\nThe offending payload was:\n```json\n{\"action\":\"list_alerts\"}\n```\n" +
    "That is quoted evidence, not a plan, and the analysis continues for several more sentences here.";
  ok(isUsableSynthesis(withJson).ok,
    "a report CONTAINING a JSON block is accepted — only a whole-string parse counts as a plan echo");

  const bracketProse = "[CRITICAL] Three alerts from 10.0.0.5 matched T1110 in the last 24 hours; " +
    "the source has been seen before and should be blocked promptly.";
  ok(isUsableSynthesis(bracketProse).ok,
    "prose that merely OPENS with a bracket is accepted — it does not parse as JSON");

  const jsonArrayOfStrings = JSON.stringify(["not", "a", "plan"]);
  ok(!isUsableSynthesis(jsonArrayOfStrings).ok,
    "a JSON array with no action objects is still not a narrative");

  ok(isUsableSynthesis("x".repeat(MIN_SYNTHESIS_CHARS)).ok &&
     !isUsableSynthesis("x".repeat(MIN_SYNTHESIS_CHARS - 1)).ok,
    `the length floor is exactly MIN_SYNTHESIS_CHARS (${MIN_SYNTHESIS_CHARS}), not an arbitrary inline number`);
}

console.log("\n=== investigate() consults the guard and reports the source ===");
{
  const src = readFileSync(join(root, "server", "agenticAI.ts"), "utf8");
  ok(/import \{ isUsableSynthesis \} from "\.\/synthesisGuard"/.test(src),
    "agenticAI imports the guard rather than re-implementing the check");
  ok(/const usable = isUsableSynthesis\(synth\?\.content\)/.test(src),
    "Phase 3 runs the model's response through it");
  ok(!/if \(synth\?\.content\) \{ synthesizedReport = synth\.content;/.test(src),
    "the old accept-anything-non-empty branch is gone");
  ok(/reportSource: "model" \| "deterministic"/.test(src),
    "the result names who wrote the narrative");
  ok(/reportSource = "deterministic"/.test(src),
    "…and it is set to deterministic on the fallback path");
  ok(/synthesisRejected = usable\.reason/.test(src),
    "the refusal reason is carried out, not just logged");
  ok(/synthesisRejected = `synthesis call failed/.test(src),
    "a synthesis call that THREW is also recorded as a refusal, not silently reported as model-written");
  // A provider that returns NOTHING without throwing must record a reason too,
  // or the UI renders its notice with nothing to explain it.
  ok(!/\} else if \(synth\) \{\n\s*\/\/ Recorded/.test(src) && /\} else \{\n\s*\/\/ Recorded whether/.test(src),
    "a provider that returns nothing at all is recorded with a reason, not silently");
  ok(isUsableSynthesis(undefined).reason.length > 0,
    "…and the guard supplies one for that case (no content returned)");

  // The deterministic report must still be reachable — a guard that rejects
  // everything and has nothing to fall back to would leave a blank answer.
  ok(/synthesizedReport = buildFallbackReport\(query, results\)/.test(src),
    "the deterministic report remains the fallback, so a refusal never yields a blank answer");
}

console.log("\n=== the UI says which one the analyst is reading ===");
{
  const ui = readFileSync(join(root, "client", "src", "pages", "ai-analyst.tsx"), "utf8");
  ok(/reportSource\?: 'model' \| 'deterministic'/.test(ui), "the client type carries the source");
  ok(/reportSource: result\.reportSource/.test(ui), "…and the response's value reaches it");
  ok(/data-testid="deterministic-report-notice"/.test(ui),
    "a notice is rendered when the narrative is deterministic");
  ok(/currentResult\.reportSource === 'deterministic'/.test(ui),
    "…shown only in that case, so a model-written report is not mislabelled");
  ok(/not by the model/i.test(ui),
    "the notice states plainly that the model did not write it");
}

console.log("\n=== the offense AI summary carries the same guard ===");
{
  // The analyst-facing offense summary had the identical shape —
  // `prose.length > 0` — with the same deterministic template already sitting
  // behind it. A model that answers a narrative prompt with its action plan
  // would have had that shown as the offense analysis too.
  const routes = readRouteSource();
  ok(!/\} else if \(prose\.length > 0\) \{/.test(routes),
    "the old accept-any-non-empty-prose branch is gone");

  // The branch moved out of routes.ts into server/offenseSummarySelection.ts,
  // which is why this assertion now reads the module rather than the handler.
  // The move is the point: a regex over the handler would still have matched a
  // branch that had been rewired never to run, and this file's own history is
  // the example — the pin here went red the moment the logic moved, having
  // proved nothing about whether it still worked. The behaviour is now driven
  // for real by tests/v78-offense-summary-selection.test.ts.
  const selection = readFileSync(join(root, "server", "offenseSummarySelection.ts"), "utf8");
  ok(/import \{ isUsableSynthesis \} from "\.\/synthesisGuard"/.test(selection),
    "the offense summary selection uses the same guard rather than its own rule");
  ok(/const usable = isUsableSynthesis\(prose\);/.test(selection) && /if \(usable\.ok\)/.test(selection),
    "…and accepts model prose only when it is a report");
  ok(/return \{ \.\.\.opts\.template\(\), branch: "template"/.test(selection),
    "the deterministic template remains behind it, so a refusal is never a blank summary");
  ok(/selectOffenseSummary/.test(routes),
    "routes.ts calls that selection instead of carrying its own copy");
  ok(!/import \{ isUsableSynthesis \} from '\.\/synthesisGuard'/.test(routes),
    "…and no longer imports the guard directly — the extraction moved its only use, and a dead import invites a second copy growing back beside it");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
