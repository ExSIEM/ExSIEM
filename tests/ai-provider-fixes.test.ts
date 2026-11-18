/**
 * AI provider layer regressions.
 *
 * Pins four fixes:
 *  1. ollamaDiscovery must store an OpenAI-compatible base (`${endpoint}/v1`) in
 *     ai_models.endpoint — NOT Ollama's native `/api/generate` route. Every
 *     consumer (aiModelProvider → OpenAI SDK baseURL, aiService, logGate, the
 *     test-connection route) appends /chat/completions-style paths, so the old
 *     value made every discovered model 404 on all inference. A migration
 *     repairs rows the old code wrote.
 *  2. Registration must report ACTUAL inserts (ai_models.name is globally
 *     unique; onConflictDoNothing can swallow rows), not attempted counts.
 *  3. aiModelProvider must not clobber an explicit temperature of 0 with `||`.
 *  4. agenticAI create_ticket must normalize planner-LLM severity into the
 *     offenses.severity enum instead of letting the insert throw.
 *
 * Source-invariant (the modules need a DB + live runtimes to execute).
 * Usage: npx tsx tests/ai-provider-fixes.test.ts
 */
import { readFileSync, existsSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== ollamaDiscovery stores an OpenAI-compatible base URL ===");
const od = read("server/ollamaDiscovery.ts");
ok(/endpoint: `\$\{result\.endpoint\}\/v1`/.test(od),
  "discovered rows store `${endpoint}/v1`");
ok(!/endpoint: `\$\{result\.endpoint\}\/api\/generate`/.test(od),
  "the dead-end /api/generate endpoint shape is gone");
ok(existsSync(join(__dirname, "..", "migrations/0018_ollama_endpoint_openai_base.sql")),
  "a migration repairs legacy /api/generate rows");
const mig = read("migrations/0018_ollama_endpoint_openai_base.sql");
ok(/model_type = 'ollama'/.test(mig) && /\/api\/generate/.test(mig) && /\/v1/.test(mig),
  "the migration rewrites ollama rows from /api/generate to /v1");

console.log("\n=== registration reports actual inserts, not attempts ===");
ok(/onConflictDoNothing\(\)\.returning\(\{ name: aiModels\.name \}\)/.test(od),
  "ollamaDiscovery counts inserted rows via returning()");
const lad = read("server/localAiDiscovery.ts");
ok(/onConflictDoNothing\(\)\.returning\(\{ name: aiModels\.name, endpoint: aiModels\.endpoint \}\)/.test(lad),
  "localAiDiscovery counts inserted rows via returning()");
ok(!/registered = newRows\.length/.test(od) && !/registered = newRows\.length/.test(lad),
  "neither file reports newRows.length as the registered count");
// handleOllamaDiscovery must reuse its own probe rather than probing twice.
ok(/autoDiscoverAndRegisterOllama\(tenantId, result\)/.test(od),
  "handleOllamaDiscovery passes its probe result through (no double probe)");
ok(/registered\.modelPriorities\[m\.name\]/.test(od),
  "the API echoes the stored (hardware-hinted) priority, not a recomputed one");

console.log("\n=== temperature 0 survives the fallback chain ===");
const amp = read("server/aiModelProvider.ts");
ok(!/temperature: (model|m)\.temperature \|\| 0\.7/.test(amp),
  "no `temperature || 0.7` clobber remains in aiModelProvider");
ok((amp.match(/temperature: (model|m)\.temperature \?\? 0\.7/g) || []).length >= 2,
  "fallback and self-heal paths use ?? for temperature");
ok(/case 'anthropic':\s*\n[\s\S]{0,400}api\.anthropic\.com/.test(amp),
  "getBaseUrl's anthropic default is api.anthropic.com, not api.openai.com");

console.log("\n=== create_ticket normalizes planner severity ===");
const ag = read("server/agenticAI.ts");
ok(/\["critical", "high", "medium", "low"\]\.includes\(sevRaw\)/.test(ag),
  "severity is allowlisted against the offenses enum");
ok(/String\(params\.severity \|\| "medium"\)\.toLowerCase\(\)/.test(ag),
  "severity is case-folded before the allowlist check");
// 21 since draft_response_playbook joined the catalog — verified by counting
// the distinct action names the file registers, not by trusting the header.
ok(/21 ACTIONS:/.test(ag),
  "the action-catalog header states the true count (21)");

console.log(`\n=== ai-provider-fixes: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
