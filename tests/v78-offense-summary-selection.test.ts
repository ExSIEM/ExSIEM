/**
 * Which offense summary an analyst gets, and who it says wrote it.
 *
 * The v78 external validation exercised the non-prose case by hand: a private
 * test model returned a JSON action array for a narrative offense prompt, and
 * the product correctly answered with the deterministic template reporting
 * `generatedBy: template`, `modelInvoked: false` and null confidence. It found
 * no defect and recommended one regression —
 * `ai_offense_summary_rejects_action_array_synthesis` — which could not be
 * written before, because the branch selection was inline in the route handler.
 * Every gate covering it was a SOURCE pin; `tests/v73-ai-summary-provenance.ts`
 * says as much in its own header. Nothing ever ran the branches and checked what
 * the response actually said.
 *
 * That is a real gap and it was in my own prior work: 2.1183.0 added the
 * synthesis guard to this route and pinned it with
 * `/generateOffenseTemplate\(offense, summaryType\)/.test(routes)` — a source
 * regex, which would still match if the branch were rewired to never run.
 *
 * server/offenseSummarySelection.ts now holds the choice, and this drives it.
 *
 * Pure — no database, no network.
 * Run: npx tsx tests/v78-offense-summary-selection.test.ts
 */
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readFileSync } from "fs";
import { selectOffenseSummary, MAX_PROSE_CHARS, type OffenseSummary } from "../server/offenseSummarySelection";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Stand in for generateOffenseTemplate, with its real response shape.
const TEMPLATE_TEXT = "## Investigation Analysis: SSH brute force\n\n**Risk Assessment:**\n- Severity: HIGH";
const template = (): OffenseSummary => ({
  summary: TEMPLATE_TEXT,
  confidence: null,
  modelInvoked: false,
  generatedBy: "template",
  tokensUsed: 0,
  estimatedCost: 0,
});

// The payload the v78 relay returned, and the shape from the original field report.
const ACTION_ARRAY =
  '[{"action":"list_alerts","params":{"limit":10,"severity":"critical"}},' +
  '{"action":"get_offense_details","params":{"limit":5}}]';

console.log("\n=== THE v78 CONTROL: a JSON action array is not analyst-facing analysis ===");
{
  const r = selectOffenseSummary({ threats: [], rawContent: ACTION_ARRAY, template });
  ok(r.generatedBy === "template", `provenance is "template" (got "${r.generatedBy}")`);
  ok(r.modelInvoked === false, `modelInvoked is false (got ${r.modelInvoked})`);
  ok(r.confidence === null, `confidence is null, not a plausible decimal (got ${r.confidence})`);
  ok(r.summary === TEMPLATE_TEXT, "the summary is the deterministic evidence-based template");
  ok(!r.summary.includes('"action"'), "the action array does not appear in the summary at all");
  ok(r.branch === "template", `the template branch was selected (got "${r.branch}")`);
  ok(typeof r.rejectedReason === "string" && /action plan/i.test(r.rejectedReason!),
    `the refusal reason names what happened (got "${r.rejectedReason}")`);
  ok(r.tokensUsed === 0 && r.estimatedCost === 0,
    "no tokens or cost are attributed to a summary the model did not write");
}

console.log("\n=== the other non-prose completions land the same way ===");
for (const [label, content] of [
  ["an empty completion", ""],
  ["whitespace only", "   \n\t "],
  ["a bare JSON object", '{"summary":"x"}'],
  ["a fenced action array", '```json\n[{"action":"list_alerts","params":{}}]\n```'],
  ["a one-line refusal", "I am sorry, I cannot help."],
] as [string, string][]) {
  const r = selectOffenseSummary({ threats: [], rawContent: content, template });
  ok(r.generatedBy === "template" && r.modelInvoked === false,
    `${label} yields the template with modelInvoked false`);
}
{
  const r = selectOffenseSummary({ threats: null, rawContent: null, template });
  ok(r.generatedBy === "template", "a null completion yields the template");
}

console.log("\n=== a real model answer is still the model's, and is attributed to it ===");
{
  const prose = "## Risk Assessment\nHIGH. Twelve failed SSH authentications from 10.0.0.5 " +
    "in 40 minutes, consistent with T1110 credential brute force.\n\n## Recommended Actions\n- Block the source IP";
  const r = selectOffenseSummary({ threats: [], rawContent: prose, template });
  ok(r.generatedBy === "model" && r.branch === "prose", "usable prose is reported as the model's");
  ok(r.modelInvoked === true, "modelInvoked is true");
  ok(r.confidence === 0.75, `prose carries its own confidence (got ${r.confidence})`);
  ok(r.summary === prose, "the prose is returned verbatim");
  ok(r.rejectedReason === null, "nothing was rejected");
  ok(r.tokensUsed === prose.length, "usage reflects the prose actually returned");
}

console.log("\n=== parsed structured threats outrank prose ===");
{
  const threats = [{ title: "Brute force", description: "12 failed logons from 10.0.0.5" }];
  const r = selectOffenseSummary({ threats, rawContent: "some prose that is long enough to be a usable report on its own merits", template });
  ok(r.branch === "threats" && r.generatedBy === "model", "structured threats win when present");
  ok(r.confidence === 0.9, `…at their own confidence (got ${r.confidence})`);
  ok(r.summary.includes("### Brute force") && r.summary.includes("12 failed logons"),
    "the rendered summary carries the threat title and description");
}

console.log("\n=== V69-AI-001 stays fixed: no threats is a parsing gap, not an all-clear ===");
{
  // The defect this ordering exists to prevent: an empty threats array becoming
  // a fixed benign reassurance at confidence 0.9 on a real offense.
  const r = selectOffenseSummary({ threats: [], rawContent: "", template });
  ok(r.confidence !== 0.9, `an empty extraction never reports the structured-threat confidence (got ${r.confidence})`);
  ok(!/no threats identified|no threats were identified/i.test(r.summary),
    "…and never a canned all-clear sentence");
}

console.log("\n=== model prose is bounded ===");
{
  const huge = "A".repeat(MAX_PROSE_CHARS + 5000);
  const r = selectOffenseSummary({ threats: [], rawContent: huge, template });
  ok(r.summary.length === MAX_PROSE_CHARS, `prose is capped at MAX_PROSE_CHARS (got ${r.summary.length})`);
  ok(r.tokensUsed === huge.length, "…while usage still reflects what the model actually produced");
}

console.log("\n=== the route uses it, rather than keeping a second copy ===");
{
  const routes = readRouteSource();
  ok(/import \{ selectOffenseSummary \} from '\.\/offenseSummarySelection'/.test(routes),
    "routes.ts imports the selection");
  ok(/const selected = selectOffenseSummary\(\{/.test(routes),
    "…and the offense-summary handler calls it");
  ok(!/\} else if \(isUsableSynthesis\(prose\)\.ok\) \{/.test(routes),
    "the inline branch chain is gone, so there is no second copy to drift");
  // The template moved out of routes.ts into server/offenseSummaryTemplate.ts
  // (module-size ratchet, 57b2e538); the literal is pinned where it lives, and
  // the route is pinned to import it from there rather than keep a copy.
  const template = readFileSync(join(__dirname, "..", "server", "offenseSummaryTemplate.ts"), "utf8");
  ok(/generatedBy: "template" as const/.test(template),
    "the template's provenance keeps its literal type, so the contract is checked at compile time rather than cast away");
  ok(/import \{ generateOffenseTemplate \} from "\.\/offenseSummaryTemplate"/.test(routes) && !/generatedBy: "template"/.test(routes),
    "…and routes.ts imports the template rather than carrying a second copy of it");
  // The response must not leak the test-only diagnostics.
  ok(/const \{ branch: _branch, rejectedReason: _rejected, \.\.\.summaryResponse \} = selected/.test(routes),
    "branch and rejectedReason are stripped before the response — they are diagnostics, not API");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
