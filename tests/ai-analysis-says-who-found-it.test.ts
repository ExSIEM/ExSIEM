/** ExSIEM — release regression test. */
/**
 * AI analysis says who found it (2026-10-12 audit of the AI features beyond search).
 *
 * Four findings, each reproduced in source before it was fixed:
 *
 *  1. aiService.parseThreatsFromContent had a "Try 4" that turned ANY reply over
 *     50 characters containing high/critical/exploit/c2/… into a threat titled
 *     "AI Threat Detection", severity from the keywords. The prose "No critical
 *     or high severity threats were identified" became a critical finding at
 *     9.0; the offense summary served it as model analysis at confidence 0.9
 *     (around the v78 synthesis guard) and the upload path raised an offense.
 *  2. The offense ai-summary cached TEMPLATE answers under the model's name and
 *     reported a cache hit as generatedBy "model" for 24 h; it also took the
 *     first enabled row, ignoring the task assignment and the per-user ACLs.
 *  3. routes.ts callAIModel returned the rule-based heuristic AS a success, so
 *     three failing models saved the same findings three times under three
 *     model names; the forwarder fallback ran on the literal "Sample security
 *     log content" (always nothing) and left the file in "processing".
 *  4. The BindPlane upload never passed the file's content to the analysis.
 *
 * Run: npx tsx tests/ai-analysis-says-who-found-it.test.ts   (no DB)
 */
import { randomBytes } from "crypto";
process.env.SESSION_SECRET ||= randomBytes(32).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { parseThreatsFromContent } = await import("../server/aiService");
  const { selectOffenseSummary } = await import("../server/offenseSummarySelection");

  console.log("\n=== 1. a plain-text reply is prose, never a fabricated threat ===");
  {
    const reassurance = "After reviewing the 400 lines, no critical or high severity threats were identified. " +
      "Brute force, credential dumping and c2 beaconing were all checked for and none were observed in this window.";
    ok(parseThreatsFromContent(reassurance).length === 0,
      "a 'no critical threats found' reply yields NO threat (it used to yield a critical 'AI Threat Detection' at 9.0)");
    const actions = '[{"action":"isolate_host","host":"db-01","reason":"critical: ransomware indicators"}]';
    ok(parseThreatsFromContent(actions).length === 0,
      "a JSON action array (no title) yields no threat either — it is not a structured finding");
    const real = '{"threats":[{"title":"Brute force from 203.0.113.9","description":"41 failures","category":"threat_detection","severity":"high","confidence":"80","threatScore":"7.5","iocCount":1,"mispTags":[]}]}';
    ok(parseThreatsFromContent(real).length === 1 && parseThreatsFromContent(real)[0].title.startsWith("Brute force"),
      "…while a structured threats object still parses");
    const sel = selectOffenseSummary({ threats: parseThreatsFromContent(reassurance), rawContent: reassurance, template: () => ({ summary: "T", confidence: null, tokensUsed: 0, estimatedCost: 0, modelInvoked: false, generatedBy: "template" }) });
    ok(sel.branch !== "threats", `the offense summary no longer takes the threats branch on prose (branch: ${sel.branch})`);
    const ai = read("server/aiService.ts");
    ok(!/title: "AI Threat Detection"/.test(ai.replace(/^\s*\/\/.*$/gm, "")) && !/threatKeywords/.test(ai),
      "the keyword heuristic is gone from aiService.ts (comments aside)");
  }

  console.log("\n=== 2. the offense summary names its model and caches only a model's answer ===");
  {
    const rt = read("server/routes.ts");
    const start = rt.indexOf('"/api/offenses/:offenseId/ai-summary"');
    const handler = rt.slice(start, rt.indexOf("// ── AI-Powered Offense Investigation", start));
    ok(handler.length > 1000, "ai-summary handler located");
    ok(/if \(aiResponse\.generatedBy === "model"\) await aiCacheService\.cacheResponse\(/.test(handler),
      "only a model-generated summary is written to the cache (a cached template was served as \"model\" on every hit)");
    ok(/getClientForTask\(tenantId, "incident_response", \{ userId, allowEnvironmentFallback: false \}\)/.test(handler),
      "the model is the incident_response assignment for the calling user, through the AI plane");
    ok(/isTaskAllowedForUser\(userId, "incident_response"\)/.test(handler),
      "…and the per-user task restriction is checked (the route used to ignore userId entirely)");
    ok(!/aiModels\.find\(\(m: any\) => m\.isEnabled\)/.test(handler),
      "…not the first enabled row");
    ok(/const summaryType: string = typeof req\.body\?\.summaryType === "string" && \/\^\[a-z_\]\{1,40\}\$\/\.test/.test(handler),
      "summaryType is validated before it reaches the prompt and the template (a non-string was a 500)");
    ok(/headers: \(activeModel as any\)\.headers \|\| undefined/.test(handler),
      "the resolved row's custom headers reach the analysis call (a header-authenticated gateway failed here)");
  }

  console.log("\n=== 3. the upload and forwarder fallbacks are labelled rule-based, run once, on the logs ===");
  {
    const rt = read("server/routes.ts");
    const cam = rt.slice(rt.indexOf("async function callAIModel("), rt.indexOf("// Rule-based analysis fallback for the forwarder paths"));
    ok(cam.length > 200 && cam.length < 4000, "callAIModel located");
    ok(!/return aiPerformRuleBasedAnalysis\(/.test(cam) && (cam.match(/success: false, threats: \[\], isRuleBased: true/g) ?? []).length === 2,
      "callAIModel answers success:false (over budget, failed call) instead of returning the heuristic as the model's result");
    ok(/\$\{String\(filename \?\? ""\)\.replace\(/.test(cam), "the uploaded filename is sanitised before it enters the prompt");
    const helper = rt.slice(rt.indexOf("async function performRuleBasedAnalysis("), rt.indexOf("// Automatically create offense for critical threats"));
    ok(/performRuleBasedAnalysis\(uploadedFile: UploadedFile, tenant: Tenant, logContent: string\)/.test(helper) && /aiPerformRuleBasedAnalysis\(logContent\)/.test(helper),
      "the forwarder fallback runs the heuristic on the LOGS it was given");
    ok(!/Sample security log content"\)/.test(rt), "…never on the literal \"Sample security log content\"");
    ok(/updateFileStatus\(uploadedFile\.id, "completed"\)/.test(helper), "…and completes the file, so a no-model tenant's upload does not stay 'processing' forever");
    ok(!/async function performEnhancedRuleAnalysis/.test(rt), "the second, dead heuristic (only ever fed a constant) is gone");
    ok(/performRuleBasedAnalysis\(uploadedFile, tenant, logContent\)/.test(rt) && /performRuleBasedAnalysis\(uploadedFile, tenant, content\)/.test(rt) && /performRuleBasedAnalysis\(uploadedFile, tenant, logContent \?\? ""\)/.test(rt),
      "every caller hands the content over");
    ok(!/performRuleBasedAnalysis\(uploadedFile, tenant\)/.test(rt), "…no caller still calls it without content");
  }

  console.log("\n=== 4. BindPlane analyses the file it received ===");
  {
    const rt = read("server/routes.ts");
    ok(/await performRealAIProcessing\(uploadedFile, tenant, file\.buffer\?\.toString\("utf8"\)\)/.test(rt),
      "the BindPlane upload passes the file's content (the model used to be handed \"[No content available for …]\")");
    const shared = read("server/routes/shared.ts");
    ok(/export const upload = multer\(\{\s*storage: multer\.memoryStorage\(\)/.test(shared), "…and the upload middleware keeps the file in memory, so file.buffer exists");
  }

  console.log("\n=== 5. the documents say what the route returns ===");
  {
    const readme = (read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"));
    ok(!/\| `GET` \| `\/api\/offenses\/:offenseId\/ai-summary`/.test(readme) && /\| `POST` \| `\/api\/offenses\/:offenseId\/ai-summary`/.test(readme),
      "README lists the offense summary as POST (there is no GET)");
    const ti = read("docs/THREAT_INTELLIGENCE_GUIDE.md");
    ok(!/"focusAreas"/.test(ti) && /"generatedBy": "model"/.test(ti) && /incident_response/.test(ti),
      "the threat-intel guide documents the real request body and response (no invented focusAreas/aiModel gpt-4 shape)");
    const api = read("docs/API.md");
    ok(/ai-summary\s+— markdown risk assessment/.test(api) && !/ai-summary\s+— AI summary \+ recommended actions \+ IOCs \+ MITRE techniques/.test(api),
      "docs/API.md no longer promises IOCs + MITRE techniques the route does not return");
    const logging = read("docs/AI_LOGGING_INTEGRATION_GUIDE.md");
    ok(/is not wired into the server/.test(logging), "the AI logging guide says its middleware is not wired in");
  }

  console.log("\n=== 6. the Test button and inference agree on the endpoints the UI writes ===");
  {
    const { openAiCompatibleBaseFor, usesNativeAnthropic, normalizeOpenAiCompatibleBaseUrl } = await import("../server/aiModelProvider");
    const base = (t: string, e: string) => openAiCompatibleBaseFor(t, normalizeOpenAiCompatibleBaseUrl(e));
    ok(base("local", "http://localhost:11434/api/chat") === "http://localhost:11434/v1",
      "the UI's Local preset (…:11434/api/chat) runs against Ollama's OpenAI-compatible /v1 (the SDK posted to /api/chat/chat/completions: 404 on every call)");
    ok(base("ollama", "http://127.0.0.1:11434") === "http://127.0.0.1:11434/v1", "the onboarding wizard's bare Ollama host gets /v1");
    ok(base("vllm", "http://gpu-box:8000") === "http://gpu-box:8000/v1", "a bare vLLM host gets /v1 too");
    ok(base("ollama", "http://127.0.0.1:11434/v1") === "http://127.0.0.1:11434/v1", "a discovered Ollama row (…/v1) is left alone");
    ok(base("custom_api", "https://gw.example.com/v1") === "https://gw.example.com/v1" && base("custom_api", "https://gw.example.com/proxy") === "https://gw.example.com/proxy",
      "a custom gateway is left alone, path and all");
    ok(base("google", "https://generativelanguage.googleapis.com/v1beta/models") === "https://generativelanguage.googleapis.com/v1beta/openai/",
      "the UI's Google preset (…/v1beta/models) maps to Gemini's OpenAI-compatible surface");
    ok(usesNativeAnthropic("anthropic", "https://api.anthropic.com/v1/messages") && usesNativeAnthropic("anthropic", null) && usesNativeAnthropic("anthropic", ""),
      "the UI's Anthropic preset (api.anthropic.com/v1/messages) uses the native SDK, like an empty endpoint");
    ok(!usesNativeAnthropic("anthropic", "https://llm-gateway.corp.example/anthropic") && !usesNativeAnthropic("openai", "https://api.anthropic.com/v1/messages"),
      "…while a gateway of the operator's own, or another type, does not");
    const provider = read("server/aiModelProvider.ts");
    ok((provider.match(/usesNativeAnthropic\(model\.modelType, model\.endpoint\)/g) ?? []).length === 2 && /usesNativeAnthropic\(modelType, endpoint\)/.test(provider),
      "all three native-Anthropic decisions in the provider go through the one helper");
    const test = read("server/routes/aiModels.ts");
    ok(!/claudeService/.test(test.replace(/^\s*\/\/.*$/gm, "")) && !/name\?\.includes\("claude"\)/.test(test),
      "the Test button no longer routes a model NAMED claude… to claudeService.testConnection() (which tested the platform fallback, not the row)");
    ok(/if \(!model\.endpoint && PROVIDER_TEST_ENDPOINTS\[String\(model\.modelType\)\]\) \{/.test(test) && /anthropic: "https:\/\/api\.anthropic\.com\/v1\/messages"/.test(test) && /openai: "https:\/\/api\.openai\.com\/v1\/chat\/completions"/.test(test),
      "a provider-native row with no endpoint is tested against the provider's own API (it used to be 'untestable-configuration')");
    ok(/testEndpoint\.replace\(\/\\\/\(api\|v1\)\$\/i, ''\) \+ '\/api\/chat'/.test(test), "a discovered Ollama row's …/v1 base is tested at /api/chat, not /v1/api/chat");
    ok(/baseUrl\.replace\(\/\\\/v1\(beta\)\?\(\\\/models\|\\\/openai\)\?\$\/, ''\)/.test(test), "the Google preset's trailing /models no longer doubles into …/v1beta/models/v1beta/models/<m>");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} ai-analysis-says-who-found-it: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error("crash:", e); process.exit(2); });
