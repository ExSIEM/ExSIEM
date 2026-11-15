/**
 * The five V71 external-validation defects, pinned.
 *
 * V71 confirmed the V70 repairs live (GPT-5 dialect in the model test,
 * report_generation/triage routing, offense hydration, dry-run ok flag, the
 * disabled-playbook 409) and reproduced five new defects:
 *
 *  V71-OPS-001 (High) — GET /api/health/detailed HUNG (no response bytes,
 *      30s+): "/api/health" sat in the fast-lane PREFIX list, so the detailed
 *      route also skipped session/Passport; req.isAuthenticated didn't exist
 *      and the bare call threw an unhandled TypeError.
 *  V71-AI-002 (High) — the offense AI summary sent GPT-5 legacy
 *      max_tokens:2000 (empty completion), then extractContent's
 *      JSON.stringify fallback laundered the empty provider payload into
 *      "prose" served at confidence 0.75.
 *  V71-AI-001 (Med) — entity_profiling persisted via the table enum but was
 *      absent from AI_TASK_TYPES: a THIRD hand-written task list had drifted.
 *  V71-AI-003 (Med) — /ai-log-search never invoked a model: ordinary English
 *      returned total 0 while the token grammar found all eight events.
 *  V71-SOAR-001 (Med) — an offense-seeded AI draft shipped
 *      {{triggerData.message}}, a field offense hydration never supplies.
 *
 * Run: npx tsx tests/v71-fixes.test.ts   (no DB needed)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { AI_TASK_TYPES } from "../shared/schema";
import { parseNlSearchIntent, NL_SEARCH_SYSTEM_PROMPT } from "../server/lib/nlSearchIntent";
import { OFFENSE_TRIGGER_FIELDS, ALERT_TRIGGER_FIELDS, TRIGGER_FIELD_ALIASES } from "../server/lib/soarTriggerContract";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== V71-OPS-001: health probes are exact paths; auth cannot hang ===");
{
  const idx = readFileSync(join(ROOT, "server", "index.ts"), "utf8");
  ok(idx.includes("FAST_LANE_EXACT") && /FAST_LANE_EXACT = new Set\(\[[\s\S]{0,200}"\/api\/health",/.test(idx),
    "the health/liveness probes moved to an EXACT-match set — /api/health/detailed no longer startsWith its way past session/Passport");
  const prefStart = idx.indexOf("FAST_LANE_PREFIXES = [");
  const prefixList = idx.slice(prefStart, idx.indexOf("]", prefStart));
  ok(!prefixList.includes('"/api/health"') && !prefixList.includes('"/health"'),
    "…and no health path remains in the startsWith prefix list itself");
  const auth = readFileSync(join(ROOT, "server", "auth.ts"), "utf8");
  ok(/typeof \(req as any\)\.isAuthenticated !== "function" \|\| !req\.isAuthenticated\(\)/.test(auth),
    "isAuthenticated guards the method's existence: a request without Passport gets a finite 401, never a hung connection");
}

console.log("\n=== V71-AI-002: the analysis path speaks the GPT-5 dialect and never launders transport JSON ===");
{
  const ai = readFileSync(join(ROOT, "server", "aiService.ts"), "utf8");
  ok(/\.\.\.buildOpenAIChatTokenParams\(modelName, 2000\)/.test(ai),
    "buildOpenAICompatibleRequest uses the shared dialect helper — no hand-written max_tokens: 2000");
  const builderStart = ai.indexOf("function buildOpenAICompatibleRequest");
  const builderBody = ai.slice(builderStart, ai.indexOf("}", ai.indexOf("return {", builderStart) + 400))
    .replace(/^\s*\/\/.*$/gm, ""); // comments may cite the old literal; code may not
  ok(!/max_tokens:/.test(builderBody),
    "…the OpenAI-dialect builder hand-writes no token field at all (Anthropic's own max_tokens elsewhere is that API's correct native field)");
  const rawStrict = (ai.match(/rawContent: extractAssistantText\(data\)/g) ?? []).length;
  ok(rawStrict >= 4,
    `every provider branch's rawContent uses the STRICT extractor (${rawStrict}/4) — an empty completion can never surface as serialized provider JSON at confidence 0.75`);
  ok(!/rawContent: content\b|rawContent: openaiContent|rawContent: localContent/.test(ai),
    "…no branch feeds the permissive (stringify-fallback) extraction into rawContent");
}

console.log("\n=== V71-AI-001: the task registry is singular, and entity_profiling is in it ===");
{
  ok((AI_TASK_TYPES as readonly string[]).includes("entity_profiling"),
    "entity_profiling is in the canonical AI_TASK_TYPES registry");
  const schema = readFileSync(join(ROOT, "shared", "schema.ts"), "utf8");
  ok(/taskType: text\("task_type", \{ enum: AI_TASK_TYPES \}\)/.test(schema),
    "the aiTaskAssignments table enum DERIVES from AI_TASK_TYPES — nothing persistable can be unroutable");
  // The canonical list moved to shared/vocabularies.ts (no database code, so a
  // screen can read it without the schema); shared/schema.ts imports it. "Exactly
  // once" is now counted across the two files — still no second hand-written enum.
  const vocab = readFileSync(join(ROOT, "shared", "vocabularies.ts"), "utf8");
  ok(((schema + vocab).match(/"entity_profiling"/g) ?? []).length === 1 && /"entity_profiling"/.test(vocab),
    "entity_profiling is listed exactly once, in the canonical list (shared/vocabularies.ts); shared/schema.ts has no second hand-written enum");
  const provider = readFileSync(join(ROOT, "server", "aiModelProvider.ts"), "utf8");
  ok(provider.includes("AI_TASK_TYPES: readonly AiTaskType[] = SHARED_AI_TASK_TYPES"),
    "the provider still re-exports the shared list (V70 unification intact)");
}

console.log("\n=== V71-AI-003: natural-language search has a strict, SQL-free intent contract ===");
{
  const good = parseNlSearchIntent('{"sourceIp":"198.51.100.44","source":"sshd","freeText":"Failed password","interpretation":"auth failures from one IP"}');
  ok(!!good.intent && good.intent.sourceIp === "198.51.100.44" && good.intent.source === "sshd",
    "a valid model intent parses — the report's reproduction query maps to the same filters as ip:<ip> source:sshd");
  const fenced = parseNlSearchIntent('```json\n{"level":"warning","category":"authentication"}\n```');
  ok(!!fenced.intent && fenced.intent.level === "warn",
    "code fences are stripped and 'warning' normalizes to the store's 'warn' enum");
  ok(!parseNlSearchIntent('{"sourceIp":"198.51.100.44","sql":"DROP TABLE security_logs"}').intent,
    "an extra key (sql) is a validation FAILURE — the model cannot smuggle fields past the allowlist");
  ok(!parseNlSearchIntent('{"level":"catastrophic"}').intent, "an out-of-enum level is rejected");
  ok(!parseNlSearchIntent("no json here at all").intent, "non-JSON is a parse failure, not a search");
  ok(!parseNlSearchIntent('{"interpretation":"nothing else"}').intent, "an intent with no actual filters is rejected");
  ok(NL_SEARCH_SYSTEM_PROMPT.includes("Never output SQL") && NL_SEARCH_SYSTEM_PROMPT.includes("UNTRUSTED_QUERY"),
    "the system prompt forbids SQL/extra keys and fences the analyst's query as untrusted data");
  const ps = readFileSync(join(ROOT, "server", "routes", "productionSiem.ts"), "utf8");
  ok(/taskType: "log_search"/.test(ps) && ps.includes("parseNlSearchIntent"),
    "the route actually invokes the tenant's log_search assignment and validates through the shared parser");
  ok(ps.includes('"literal_fallback"') && ps.includes("mode: searchMode"),
    "model unavailability degrades to an EXPLICIT literal_fallback mode in the response — never silently labeled AI");
}

console.log("\n=== V71-SOAR-001: drafts may reference only fields the executor hydrates ===");
{
  ok((OFFENSE_TRIGGER_FIELDS as readonly string[]).includes("description") && !(OFFENSE_TRIGGER_FIELDS as readonly string[]).includes("message"),
    "the offense trigger contract exposes description, not message");
  ok(TRIGGER_FIELD_ALIASES["message"] === "description",
    "…and message is the documented unambiguous alias the generator repairs");
  const engine = readFileSync(join(ROOT, "server", "soarEngine.ts"), "utf8");
  // The hydration blocks live in runPlaybookSteps; slice from each branch's
  // entity check to the end of its Object.assign so every contract field must
  // appear in the code that actually hydrates it.
  const offStart = engine.indexOf('triggerEntityType === "offense"', engine.indexOf("async function runPlaybookSteps"));
  const offBlock = engine.slice(offStart, engine.indexOf('triggerEntityType === "alert"', offStart));
  for (const f of OFFENSE_TRIGGER_FIELDS) {
    ok(new RegExp(`[{,\\s]${f}:`).test(offBlock),
      `contract field '${f}' appears in the engine's offense hydration — the contract cannot drift from execution`);
  }
  const alStart = engine.indexOf('triggerEntityType === "alert"', offStart);
  const alBlock = engine.slice(alStart, alStart + 1600);
  for (const f of ALERT_TRIGGER_FIELDS) {
    ok(new RegExp(`[{,\\s]${f}:`).test(alBlock),
      `contract field '${f}' appears in the engine's alert hydration`);
  }
  const gen = readFileSync(join(ROOT, "server", "soarPlaybookGenerator.ts"), "utf8");
  // 2026-10-12: the seed is derived from the draft's own triggerType when the
  // caller names none, so an alert-triggered draft is checked too.
  ok(/allowedTriggerFields\(triggerSeed\)/.test(gen) && /blockingErrors\.push/.test(gen),
    "validateDraft checks every {{triggerData.*}} against the contract; unknowns become BLOCKING errors on the draft");
  ok(/repaired to \{\{triggerData\.\$\{alias\}\}\}/.test(gen),
    "…with the unambiguous alias (message → description) repaired in place, not blocked");
  ok(/isValid: blockingErrors\.length === 0/.test(gen),
    "the draft carries isValid + blockingErrors — an invalid draft is never described as executable");
  ok(gen.includes("NO triggerData.message on an offense"),
    "the generation prompt itself teaches the offense field allowlist");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
