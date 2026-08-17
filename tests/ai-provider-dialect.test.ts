/**
 * AI-provider dialect profile — GPT-5 / o-series reasoning models vs. the
 * classic OpenAI-compatible completion contract.
 *
 * The defect (proven live, v2.1002 ExQL audit): generateExQL called
 * aiModelProvider.chat() with maxTokens:200, and the OpenAI-compatible request
 * builder emitted `max_tokens: 200`. GPT-5-family models treat that as the
 * TOTAL completion budget INCLUDING hidden reasoning tokens — gpt-5-mini spent
 * all 200 on reasoning and returned finish_reason:"length" with content:null.
 * chat() then laundered that into a successful empty string, so three of four
 * ordinary prompts produced nothing and almost no query pairs entered the
 * learned cache.
 *
 * Contract under test (pure request-builder logic, no network, no DB rows):
 *   1. gpt-5* / o1* / o3* / o4* model ids (case-insensitive, on the identifier
 *      actually sent) get `max_completion_tokens` and NEVER `max_tokens`,
 *      plus `reasoning_effort` when the per-call option is set.
 *   2. Every other model id (gpt-4o, llama/ollama, mistral, …) keeps
 *      `max_tokens` exactly as before, and never receives `reasoning_effort`.
 *   3. finish_reason "length" with null/empty content is surfaced as an error,
 *      not returned as a successful empty completion.
 *
 * Usage: DATABASE_URL=postgres://dummy npx tsx tests/ai-provider-dialect.test.ts
 * (the import chain requires DATABASE_URL to be set, but no query is executed)
 */
import {
  isReasoningModel,
  buildOpenAIChatTokenParams,
  extractOpenAIChatContent,
} from "../server/aiModelProvider";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

// ── 1. Reasoning-family detection ───────────────────────────────────────────
for (const id of [
  "gpt-5", "gpt-5-mini", "gpt-5-nano", "gpt-5.1", "GPT-5-MINI",
  "o1", "o1-preview", "o1-mini", "o3", "o3-mini", "O3", "o4-mini", "o4-mini-high",
  "openai/gpt-5-mini",   // openrouter-style vendor prefix on the sent id
  "o3:latest",           // ollama-style tag suffix
]) {
  ok(isReasoningModel(id), `${id} is detected as a reasoning-family model`);
}
for (const id of [
  "gpt-4o", "gpt-4o-mini", "gpt-4-turbo", "gpt-3.5-turbo",
  "llama3.1:8b", "llama-3.3-70b", "ollama-mistral", "orca-mini", "o3x-custom",
  "mixtral-8x7b", "claude-sonnet-4-6", "gemini-1.5-pro", "phi-4", "deepseek-r1",
  "", "  ",
]) {
  ok(!isReasoningModel(id), `'${id}' is NOT detected as a reasoning-family model`);
}
ok(!isReasoningModel(null) && !isReasoningModel(undefined), "null/undefined model ids are not reasoning models");

// ── 2. Reasoning dialect: max_completion_tokens, never max_tokens ───────────
for (const id of ["gpt-5-mini", "o3", "o1-preview", "GPT-5", "o4-mini"]) {
  const p = buildOpenAIChatTokenParams(id, 600);
  ok(p.max_completion_tokens === 600, `${id}: budget goes out as max_completion_tokens (got ${p.max_completion_tokens})`);
  ok(!("max_tokens" in p), `${id}: max_tokens is absent from the request body — the live failure was 200 max_tokens eaten by hidden reasoning`);
  ok(!("reasoning_effort" in p), `${id}: reasoning_effort absent when the option is not set`);
}

const withEffort = buildOpenAIChatTokenParams("gpt-5-mini", 600, "low");
ok(withEffort.max_completion_tokens === 600 && withEffort.reasoning_effort === "low" && !("max_tokens" in withEffort),
  "gpt-5-mini + reasoningEffort:'low' emits { max_completion_tokens: 600, reasoning_effort: 'low' } and no max_tokens");
const o3Effort = buildOpenAIChatTokenParams("o3", 1024, "high");
ok(o3Effort.reasoning_effort === "high", "o3 passes an explicit reasoning_effort through");

// ── 3. Non-reasoning dialect: max_tokens kept exactly as today ──────────────
for (const id of ["gpt-4o", "gpt-4o-mini", "llama3.1:8b", "mixtral-8x7b", "gemini-1.5-pro"]) {
  const p = buildOpenAIChatTokenParams(id, 200);
  ok(p.max_tokens === 200, `${id}: keeps max_tokens (got ${p.max_tokens})`);
  ok(!("max_completion_tokens" in p), `${id}: no max_completion_tokens — many local runtimes reject the newer key`);
}
const legacyEffort = buildOpenAIChatTokenParams("gpt-4o", 200, "low");
ok(!("reasoning_effort" in legacyEffort) && legacyEffort.max_tokens === 200,
  "gpt-4o with reasoningEffort set still emits plain max_tokens and NO reasoning_effort — strict non-reasoning servers 400 on it");

// ── 4. length + empty content is an error, not a successful "" ──────────────
const lengthNull = { choices: [{ message: { content: null }, finish_reason: "length" }] };
let threw = false; let errMsg = "";
try { extractOpenAIChatContent(lengthNull, "gpt-5-mini"); } catch (e: any) { threw = true; errMsg = e?.message ?? ""; }
ok(threw, "finish_reason 'length' + content:null throws instead of returning '' — the exact live gpt-5-mini response shape");
ok(/gpt-5-mini/.test(errMsg) && /length/.test(errMsg),
  `…and the error names the model and finish_reason for the operator (got: '${errMsg.slice(0, 80)}')`);

threw = false;
try { extractOpenAIChatContent({ choices: [{ message: { content: "" }, finish_reason: "length" }] }, "o3"); }
catch { threw = true; }
ok(threw, "finish_reason 'length' + content:'' also throws (empty, not just null)");

threw = false;
try { extractOpenAIChatContent({ choices: [{ message: { content: "   " }, finish_reason: "length" }] }, "o3"); }
catch { threw = true; }
ok(threw, "finish_reason 'length' + whitespace-only content also throws");

// Truncated-but-nonempty is returned: the caller's validator decides its fate.
ok(extractOpenAIChatContent({ choices: [{ message: { content: "search index=logs" }, finish_reason: "length" }] }, "gpt-4o") === "search index=logs",
  "finish_reason 'length' with real partial content is returned (validation downstream), not thrown");

// Genuinely-empty 'stop' answers keep the existing contract (chat()'s
// empty-response self-heal path already handles them).
ok(extractOpenAIChatContent({ choices: [{ message: { content: "" }, finish_reason: "stop" }] }, "gpt-4o") === "",
  "finish_reason 'stop' with empty content still returns '' — unchanged empty-answer contract");
ok(extractOpenAIChatContent({ choices: [{ message: { content: "hello" }, finish_reason: "stop" }] }, "gpt-4o") === "hello",
  "normal completion passes through untouched");
ok(extractOpenAIChatContent({ choices: [] }, "gpt-4o") === "",
  "a response with no choices returns '' without throwing");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  AI provider dialect: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ GPT-5/o-series get max_completion_tokens (+reasoning_effort), legacy models keep max_tokens, and an exhausted budget is an error — not a silent empty answer.");
process.exit(0);
