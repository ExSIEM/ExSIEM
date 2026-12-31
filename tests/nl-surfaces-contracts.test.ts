/** ExSIEM — release regression test. */
/**
 * The plain-English surfaces other than log search: SOAR playbook
 * generation, correlation-rule generation, dashboard generation, the AI
 * Analyst and the older token-and-intent search route. Each is pinned to
 * what the engine behind it actually does, with the model mocked.
 *
 * Found by audit on 2026-10-09 and reproduced in the source:
 *   - The playbook prompt's own trigger example (`"severity": ["critical",
 *     "high"]`) was compared by the engine to a string with !==, so no
 *     AI-drafted playbook ever auto-fired; the generate dialog saved drafts
 *     through a route with no field for the execution policy the README says
 *     is re-checked on every run, and never read isValid / blockingErrors.
 *   - The rule prompt invented field names, listed no operators, could not
 *     say "per source IP", never named the time unit, used a rule type the
 *     save schema refuses, and its example `not_in "internal_network"`
 *     matched nearly every event; nothing was validated until save, and the
 *     applied rule went live enabled.
 *   - The dashboard renderer called `.join` on a severity the generator and
 *     the keyword templates both write as a string.
 *   - The AI Analyst named the configured model as the planner when the
 *     keyword fallback had planned — in the response, the history record and
 *     the signed provenance — and the page dropped every proposed-but-refused
 *     response action with the failures.
 *   - /api/siem/ai-log-search said "no model was invoked" in the same
 *     response as modelInvoked: true, set modelInvoked before knowing whether
 *     a model answered, and matched `severity:high` against a level column
 *     that only holds error/warn/info/debug.
 *
 * Run: npx tsx tests/nl-surfaces-contracts.test.ts
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string): string => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");
const slice = (s: string, from: string, to: string): string => {
  const a = s.indexOf(from); const b = a >= 0 ? s.indexOf(to, a) : -1;
  return a >= 0 && b >= 0 ? s.slice(a, b) : "";
};

async function main(): Promise<void> {
  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 1. SOAR: a generated trigger can fire, and a draft keeps its boundary and its verdict ===");
  {
    const S = await import("../server/soarEngine");
    ok(S.triggerValueMatches("critical", ["critical", "high"]), "a list under the legacy severity key means any-of");
    ok(S.triggerValueMatches("high", "High"), "a string matches case-insensitively");
    ok(!S.triggerValueMatches("low", ["critical", "high"]), "…and a value outside the list does not match");
    ok(!S.triggerValueMatches(undefined, ["critical"]), "an entity without the value does not match a list");
    const engine = read("server/soarEngine.ts");
    // Asked of the matcher the sweep calls (playbookTriggerMatches), not of
    // its source text: a generated trigger's lists under the legacy keys fire.
    const legacy = { severity: ["critical", "high"], category: ["Malware", "Brute Force"] };
    ok(/if \(!playbookTriggerMatches\(playbook\.triggerConditions, entity\)\) continue;/.test(engine)
      && S.playbookTriggerMatches(legacy, { severity: "high", category: "Brute Force" })
      && !S.playbookTriggerMatches(legacy, { severity: "low", category: "Brute Force" })
      && !S.playbookTriggerMatches(legacy, { severity: "high", category: "Phishing" }),
      "the auto-trigger sweep reads the legacy severity and category keys as any-of lists");

    const G = await import("../server/soarPlaybookGenerator");
    const tc = G.normalizeTriggerConditions({ severity: ["Critical", "high"], category: ["malware", "ransomware"], alertTitle: "x" });
    ok(JSON.stringify(tc?.alertSeverities) === '["critical","high"]' && tc?.severity === undefined,
      "validateDraft rewrites a severity list onto alertSeverities, the key the engine documents");
    ok(JSON.stringify(tc?.alertCategories) === '["malware","ransomware"]' && tc?.category === undefined && tc?.alertTitle === "x",
      "…and a category list onto alertCategories, keeping every other key");
    ok(G.normalizeTriggerConditions({ severity: "critical" })?.severity === "critical", "a single string stays as it was");
    ok(G.normalizeTriggerConditions("nonsense") === null && G.normalizeTriggerConditions([1]) === null, "a non-object is no condition");
    const gen = read("server/soarPlaybookGenerator.ts");
    ok(/alertSeverities/.test(slice(gen, "Trigger types:", "Categories:")) && !/"severity": \["critical","high"\]/.test(gen),
      "the prompt's trigger example uses alertSeverities, not the legacy key with a list");
    ok(/const triggerConditions = normalizeTriggerConditions\(raw\.triggerConditions\);/.test(gen), "validateDraft normalises through the helper");

    const routes = read("server/routes.ts");
    const createSchema = slice(routes, "const _playbookSchema = z.object({", "isEnabled: z.boolean().optional(),");
    ok(/executionPolicy: z\.object\(\{[\s\S]*allowContainmentActions/.test(createSchema), "POST /api/soar/playbooks accepts executionPolicy, so a draft saved from the dialog keeps its boundary");
    const dialog = read("client/src/components/AiPlaybookGenerateDialog.tsx");
    ok(/executionPolicy: d\.executionPolicy/.test(dialog), "the dialog sends the draft's executionPolicy when it saves");
    ok(/draft\.isValid === false/.test(dialog) && /data-testid="ai-draft-blocking-errors"/.test(dialog) && /disabled=\{busy \|\| draft\.isValid === false\}/.test(dialog),
      "the dialog shows blocking errors and will not save an invalid draft");
  }

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 2. correlation rules: a grounded prompt, grouping, and the save route's verdict before apply ===");
  {
    const C = await import("../server/claudeService");
    const { aiModelProvider } = await import("../server/aiModelProvider");
    const provider = aiModelProvider as unknown as { chat: (...a: unknown[]) => Promise<unknown> };
    const original = provider.chat;
    let systemPrompt = "";
    let userMessage = "";
    let answer: string | null = JSON.stringify({
      name: "Brute force per source", description: "d", severity: "high", category: "threat_detection", ruleType: "pattern",
      conditions: [{ field: "outcome", operator: "equals", value: "failure" }], groupBy: "sourceIp", uniqueField: "", timeWindow: 300, threshold: 5, mitreAttackIds: ["T1110"], explanation: "e",
    });
    provider.chat = async (messages: unknown): Promise<unknown> => {
      const ms = messages as Array<{ role: string; content: string }>;
      systemPrompt = ms.find((m) => m.role === "system")?.content ?? "";
      userMessage = ms.find((m) => m.role === "user")?.content ?? "";
      return answer === null ? null : { content: answer, modelUsed: "mock" };
    };
    try {
      const names = Array.from({ length: 200 }, (_, i) => `Rule ${i}`);
      const r = await C.claudeService.generateCorrelationRule("five failed logins from the same IP in five minutes", { tenantId: "t", userId: "u", existingRuleNames: names });
      ok(r.success && r.rule?.groupBy === "sourceIp" && r.rule?.uniqueField === null, "the contract carries groupBy and uniqueField (empty string → null)");
      ok(r.rule?.ruleType === "pattern_match", "the old prompt's \"pattern\" is mapped to the save schema's pattern_match");
      ok(r.validation?.ok === true && r.validation.warnings.length === 0, "a grounded, grouped draft validates with no issues");
      ok(/dest_port|process_name|event_id/.test(systemPrompt) && /sourceIp, destinationIp, user, hostname/.test(systemPrompt), "the prompt lists the typed columns and the ExNorm short names");
      ok(/not_in_referenceset/.test(systemPrompt) && /contains_any/.test(systemPrompt), "the prompt lists the engine's own operators");
      ok(/timeWindow" is in SECONDS/.test(systemPrompt) && /"groupBy": "sourceIp",\n  "uniqueField": null,/.test(systemPrompt) && /GROUPING/.test(systemPrompt),
        "the prompt states the time unit, and its output contract carries groupBy and uniqueField");
      ok(!/internal_network/.test(systemPrompt), "the match-everything negation example is gone");
      ok(/pattern_match|baseline_deviation/.test(systemPrompt) && !/"ruleType": "threshold\|sequence\|aggregation\|pattern"/.test(systemPrompt), "the prompt's rule types are the save schema's");
      ok(/\(200 in all\)/.test(systemPrompt) && (systemPrompt.match(/Rule \d+/g) ?? []).length <= 80, "existing rule names are capped in the prompt");
      ok(/<DESCRIPTION>/.test(userMessage), "the analyst's text is delimited as data");

      answer = JSON.stringify({ name: "n", description: "d", severity: "low", conditions: [{ field: "sourceIp", operator: "frobnicate", value: "x" }], timeWindow: 60, threshold: 1 });
      const bad = await C.claudeService.generateCorrelationRule("anything at all here", { tenantId: "t" });
      ok(bad.success && bad.validation?.ok === false && bad.validation.issues.length > 0, `an unknown operator is reported before apply: ${bad.validation?.issues[0] ?? ""}`);
      ok(bad.validation?.warnings.some((w) => /groupBy/.test(w)), "…and a tenant-wide threshold gets a warning");

      answer = null;
      const none = await C.claudeService.generateCorrelationRule("anything at all here", { tenantId: "t" });
      ok(none.success === false && /no model|over its monthly AI budget/i.test(none.error ?? ""), `no answer says why, not "Claude": ${none.error ?? ""}`);
    } finally {
      provider.chat = original;
    }
    const v = C.validateGeneratedRule({ conditions: [], groupBy: null, uniqueField: null, mitreAttackIds: [] });
    ok(v.ok === false && v.issues.some((i) => /no conditions/.test(i)), "an empty condition list is refused — it would match every event");
    const route = slice(read("server/routes/productionSiem.ts"), 'router.post("/correlation-rules/ai-generate"', "router.post(\"/correlation-rules\"");
    ok(/userId: \(req as any\)\.user\?\.id/.test(route) && /validation: result\.validation/.test(route), "the route passes the caller for the per-user ACL and returns the verdict");
    const page = read("client/src/pages/correlation-rules.tsx");
    ok(/data-testid="ai-rule-validation"/.test(page) && /isEnabled: false,?\n/.test(slice(page, "const applyAIGeneratedRule", "setLegacyExpression")) && !/Please (?:contact your administrator to )?set up the Anthropic API key/.test(page),
      "the page shows the verdict, applies the draft disabled, and no longer blames an Anthropic key");
  }

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 3. dashboards: a string severity renders ===");
  {
    const widget = read("client/src/components/DashboardWidget.tsx");
    ok(/Array\.isArray\(cfg\.severity\) \? cfg\.severity\.join\(","\) : String\(cfg\.severity\)/.test(widget), "the widget sends a string or a list severity without throwing");
    const prompt = read("server/aiDashboardGenerator.ts");
    ok(/severity \("low"\|"medium"\|"high"\|"critical" or comma list\)/.test(prompt), "(the generator's prompt still writes severity as a string — the renderer has to accept it)");
    ok(/"prompt": "Executive overview/.test(read("docs/API.md")) && /generatedBy/.test(read("docs/DASHBOARD_VISUALIZATION_GUIDE.md")) && !/"dashboardType": "security_operations"/.test(read("docs/DASHBOARD_VISUALIZATION_GUIDE.md")),
      "the docs describe the real request (prompt) and response (generatedBy, modelInvoked)");
  }

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 4. AI Analyst: who planned, what was proposed, and who asked ===");
  {
    const a = read("server/agenticAI.ts");
    ok(/let plannerSource: "model" \| "fallback" = "fallback";/.test(a) && /if \(plan\.length > 0\) plannerSource = "model";/.test(a), "the engine records whether the model or the keyword planner chose the actions");
    ok(/context\.agentRun\.modelId = plannerSource === "model" \? \(modelUsed \?\? null\) : null;/.test(a), "signed provenance names no model when the fallback planned");
    ok(/reportSource, synthesisRejected, plannerSource, plannerFallbackReason,/.test(a), "the result carries plannerSource and the reason");
    const planCall = slice(a, "const llm = await aiModelProvider.chat(", "temperature: 0.1");
    const synthCall = slice(a, "const synth = await aiModelProvider.chat(", "temperature: 0.3");
    ok(/userId: context\.userId/.test(planCall) && /userId: context\.userId/.test(synthCall), "both model calls name the user, so the per-user model ACL applies");
    const page = read("client/src/pages/ai-analyst.tsx");
    ok(/data-testid="fallback-planner-notice"/.test(page) && /data-testid="proposed-actions-notice"/.test(page), "the page says when the keyword planner ran and lists proposed-but-refused actions");
    ok(/a\.data\?\.proposed === true/.test(page), "proposed actions are taken from the engine's own proposed flag, not guessed from text");
    const routes = read("server/routes.ts");
    ok(/const context = \{ tenantId, userId, offenseId, agentRun/.test(routes) && /agenticInvestigate\(query\.trim\(\), context\)/.test(routes),
      "the route passes the caller's id into the investigation context");
    ok(/"query":"What is the likely attack vector/.test((read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"))) && !/"type":"offense","id":"off_123"/.test((read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"))), "README's investigate example sends query and offenseId, the fields the route reads");
    // The count is read from the registry, not pinned: agent_live_query (b5a49d6)
    // made it 22 while both documents still said 21, and a pinned 21 here could
    // only have been "fixed" by editing the test. A document that names a
    // different number than the registry holds is what fails.
    const registered = (a.match(/^reg\(\{/gm) ?? []).length;
    const docCounts = [read("docs/SOC_API_REFERENCE.md"), read("ARCHITECTURE.md")]
      .map((d) => [...d.matchAll(/\((\d+) actions\b/g)].map((m) => Number(m[1])));
    ok(registered >= 20 && docCounts.every((c) => c.length > 0 && c.every((n) => n === registered)),
      `the SOC reference's and ARCHITECTURE.md's action count matches the registry (${registered} registered; documents say ${JSON.stringify(docCounts)})`);
  }

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 5. /api/siem/ai-log-search: an honest response ===");
  {
    const I = await import("../server/lib/nlSearchIntent");
    ok(I.levelTokenToStored("high") === "error" && I.levelTokenToStored("critical") === "error", "severity:high / critical → error");
    ok(I.levelTokenToStored("warning") === "warn" && I.levelTokenToStored("medium") === "warn", "warning / medium → warn");
    ok(I.levelTokenToStored("low") === "info" && I.levelTokenToStored("debug") === "debug", "low → info, debug → debug");
    ok(I.levelTokenToStored("bogus") === "bogus", "an unknown word is left as typed (fails closed, never widens)");
    const ps = read("server/routes/productionSiem.ts");
    const route = slice(ps, 'router.post("/ai-log-search"', "// ===== ");
    ok(/modelInvoked = resp != null;/.test(route), "modelInvoked is true only when a model answered");
    ok(/eq\(securityLogs\.level, levelTokenToStored\(value\) as any\)/.test(route), "the token grammar maps severity words through the same helper");
    ok(/derivedFrom: modelInvoked \?/.test(route) && /deprecated: modelInvoked \?/.test(route) && !/derivedFrom: "aggregates over the returned rows — no model was invoked"/.test(route),
      "the response never says no model was invoked when one was");
  }

  // ───────────────────────────────────────────────────────────────────────
  console.log("\n=== 6. the deferred items (2026-10-12): scope, tokens, hunts, refinements, previews ===");
  {
    const page = read("client/src/pages/ai-analyst.tsx");
    ok(/offenseId: data\.type === 'offense' \? data\.offenseId : undefined/.test(page), "the AI Analyst page scopes to an offense only for an Offense analysis");

    const ps = read("server/routes/productionSiem.ts");
    ok(/const tokens = query\.match\(\/\\b\(\?:severity\|level\|source\|ip\|src\|category\|cat\|after\|before\):\(\\S\+\)\/gi\) \|\| \[\];/.test(ps),
      "the older search route reads only its known tokens — a time or URL no longer forces structured mode");

    const I = await import("../server/lib/nlSearchIntent");
    ok(I.parseNlSearchIntent(JSON.stringify({ lastHours: 2160, freeText: "ssh" })).intent?.lastHours === 2160, "an intent may name a 90-day window (the 30-day cap made it a literal fallback)");

    const th = read("server/threatHuntingRoutes.ts");
    ok(/userId, taskType: "threat_analysis_high"/.test(th) && /analysisSource: "model"/.test(th) && /analysisSource: "rule-based"/.test(th) && /res\.json\(\{ analysis, analysisSource, fallbackReason \}\)/.test(th),
      "hunt analysis names the user for the model ACL and says who wrote the text");
    const thPage = read("client/src/pages/threat-hunting.tsx");
    ok(/data-testid="hunt-analysis-rule-based-notice"/.test(thPage) && /Analysis complete \(rule-based\)/.test(thPage), "the hunt page says when the rule-based summary wrote the analysis");

    const gen = read("server/soarPlaybookGenerator.ts");
    ok(/policy\?: ExecutionPolicy \| null \},\n\): Promise<GeneratedPlaybookDraft>/.test(gen) && /return validateDraft\(raw, \(response as any\)\?\.modelUsed, undefined, opts\.policy \?\? null\);/.test(gen),
      "a refinement is validated under the playbook's stored execution policy");
    const routes = read("server/routes.ts");
    const refine = slice(routes, 'app.post("/api/soar/playbooks/:id/ai-refine"', "if (parsed.data.apply !== true)");
    ok(/\(existing as any\)\.executionPolicy \?\? null\); \/\/ the stored boundary/.test(refine) && /policy: \(existing as any\)\.executionPolicy \?\? null \}\);/.test(refine),
      "…for both the apply re-validation and the model refinement");
    const G = await import("../server/soarPlaybookGenerator");
    const alertDraft = G.validateDraft({ name: "x", triggerType: "alert_based", category: "incident_response", steps: [
      { name: "block", actionType: "block_ip", actionConfig: { ip: "{{triggerData.sourceIp}}" }, onSuccess: "continue", onFailure: "stop", stepOrder: 1 },
    ] });
    ok(alertDraft.isValid === false && alertDraft.blockingErrors.some((e) => /triggerData\.sourceIp/.test(e)),
      `an alert-triggered draft that reads sourceIp, which alerts never hydrate, is refused (${alertDraft.blockingErrors[0] ?? "no error"})`);
    const offenseDraft = G.validateDraft({ name: "x", triggerType: "offense_based", category: "incident_response", steps: [
      { name: "block", actionType: "block_ip", actionConfig: { ip: "{{triggerData.sourceIp}}" }, onSuccess: "continue", onFailure: "stop", stepOrder: 1 },
    ] });
    ok(!offenseDraft.blockingErrors.some((e) => /triggerData\.sourceIp/.test(e)), "…while the same field on an offense-triggered draft is allowed (offenses hydrate sourceIp; alerts do not)");

    const preview = slice(routes, 'app.post("/api/custom-dashboards/ai-preview"', "});\n  });");
    ok(/generatedBy: analysis\.generatedBy, modelInvoked: analysis\.modelInvoked/.test(preview), "the dashboard preview says who designed it, as ai-generate does");
    ok(/keyword templates, no model call/.test((read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"))), "README no longer calls ai-regenerate AI regeneration");
    ok(/`dateRange` and `storageBackend` are accepted for compatibility and ignored/.test(read("docs/API.md")), "the API reference says which request fields the older route ignores");
    const ueba = read("client/src/pages/ueba.tsx");
    ok(/data-testid="blade-nl-fallback"/.test(ueba) && /not the BLADE anomaly store/.test(ueba), "the BLADE card shows the fallback reason and does not call log rows anomalies");
  }

  console.log(`\n${failed ? "❌" : "✅"} nl-surfaces-contracts: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
