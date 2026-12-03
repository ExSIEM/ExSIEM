/** ExSIEM — release regression test. */
/**
 * A model's answer loses credentials and regulated identifiers before it
 * reaches anyone — on every path an answer leaves an inference call.
 *
 * WHAT WAS MISSING. server/lib/aiOutboundScrub.ts guards prompts on the way to a
 * REMOTE model. Nothing guarded answers: a model quotes its evidence, and a
 * local model's prompts are deliberately not scrubbed, so a password from a log
 * line could come back in an alert summary, a case note or the AI Analyst.
 * server/lib/aiOutputFilter.ts applies the same replacements to every answer.
 *
 * WHAT THIS CHECKS.
 *   1. the filter itself: what it replaces, what it must leave (an
 *      investigation names IPs, hosts, users and commands), idempotence, off;
 *   2. the real AIModelProvider.invokeOnce, driven with a stand-in OpenAI and a
 *      stand-in Anthropic client that answer with a secret: the caller gets the
 *      answer without it;
 *   3. aiService's exported answer extraction, run on a provider response;
 *   4. every other place an answer leaves a model call (aiService's private
 *      extractor, aiLoadBalancer, the stream classifier) routes through it;
 *   5. the real AIModelProvider.chatWithModel — the harness router's path
 *      (aiSmallFirstRouter → POST /api/ai/harness/route, whose summary lands in
 *      ai_inference_events) — for an Anthropic and an OpenAI-compatible model;
 *   6. structurally, over aiModelProvider / aiService / aiLoadBalancer: no
 *      `return` hands back text read off a provider response without the filter.
 *      Shown to fail: with chatWithModel's two filterModelOutput calls removed,
 *      sections 5 and 6 go red.
 *
 * DB-free. Run: npx tsx tests/ai-output-filter.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/import_only";
process.env.SESSION_SECRET ||= "gate-only-0123456789abcdef0123456789abcdef";
delete process.env.AI_OUTPUT_FILTER;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

// Built at run time so the source holds no literal secret for a scanner to flag.
const AWS = "AKIA" + "IOSFODNN7EXAMPLE";
const CARD = ["4111", "1111", "1111", "1111"].join("");
const ANSWER = `The failed login on ws01 (10.0.0.5) by jsmith used password=Winter2026! and the attacker then ran powershell -enc SQBFAFgA with key ${AWS}; card ${CARD} appears in the export.`;

async function main() {
  const f = await import("../server/lib/aiOutputFilter");

  console.log("\n── 1. the filter ──");
  f._resetOutputFilterStatsForTests();
  const out = f.filterModelOutput(ANSWER, "gate");
  ok(!out.includes(AWS) && /\[REDACTED:aws[a-z_]*\]/.test(out), "a vendor access key is replaced");
  ok(!out.includes("Winter2026!") && out.includes("password=[REDACTED:credential]"), "a password assignment keeps its key and loses its value");
  ok(!out.includes(CARD) && out.includes("[REDACTED:credit_card]"), "a Luhn-valid card number is replaced");
  ok(["ws01", "10.0.0.5", "jsmith", "powershell -enc SQBFAFgA"].every((s) => out.includes(s)), "host, IP, user and command line stay: they are what the answer is about");
  ok(f.filterModelOutput(out, "gate") === out, "idempotent: an answer already filtered is unchanged");
  const st = f.outputFilterStats();
  ok(st.filtered === 1 && st.byKind.credential === 1 && st.byKind.credit_card === 1, `counted by kind, not by value  [${JSON.stringify(st.byKind)}]`);
  ok(f.filterModelOutput("", "gate") === "" && f.filterModelOutput("no secrets here", "gate") === "no secrets here", "empty and clean answers pass through");
  process.env.AI_OUTPUT_FILTER = "off";
  ok(f.filterModelOutput(ANSWER, "gate") === ANSWER, "AI_OUTPUT_FILTER=off passes answers as written");
  process.env.AI_OUTPUT_FILTER = "OFF ";
  ok(f.filterModelOutput(ANSWER, "gate") === ANSWER, "…case- and space-insensitive");
  process.env.AI_OUTPUT_FILTER = "of";
  ok(f.filterModelOutput(ANSWER, "gate") !== ANSWER, "…and a typo means on");
  delete process.env.AI_OUTPUT_FILTER;

  console.log("\n── 2. the real AIModelProvider.invokeOnce ──");
  const { AIModelProvider } = await import("../server/aiModelProvider");
  const provider: any = AIModelProvider.getInstance();
  const base = { model: "gate-model", maxTokens: 256, temperature: 0, modelType: "openai", systemPrompt: null };
  const openaiConfig = {
    ...base,
    client: { kind: "openai", sdk: { baseURL: "http://127.0.0.1:1/v1", chat: { completions: { create: async () => ({ choices: [{ message: { content: ANSWER } }] }) } } } },
  };
  const anthropicConfig = {
    ...base, modelType: "anthropic",
    client: { kind: "anthropic", sdk: { baseURL: "http://127.0.0.1:1", messages: { create: async () => ({ content: [{ type: "text", text: ANSWER }] }) } } },
  };
  for (const [label, cfg] of [["OpenAI-compatible", openaiConfig], ["Anthropic", anthropicConfig]] as const) {
    let got: string;
    try { got = await provider.invokeOnce(cfg, [{ role: "user", content: "summarise" }], {}); } catch (e: any) { got = `THREW ${e?.message}`; }
    ok(got.length > 0 && !got.includes(AWS) && !got.includes("Winter2026!") && got.includes("jsmith"), `${label} answer reaches the caller without the secrets  [${got.slice(0, 90)}]`);
  }

  console.log("\n── 3. aiService's answer extraction ──");
  const svc = await import("../server/aiService");
  const ext = svc.extractAssistantText({ choices: [{ message: { content: ANSWER } }] });
  ok(!ext.includes(AWS) && ext.includes("ws01"), "extractAssistantText returns the filtered answer");

  console.log("\n── 4. every other exit routes through the filter ──");
  const aiService = read("server/aiService.ts");
  ok(/function extractContent\(data: any\): string \{\s*return filterModelOutput\(extractContentRaw\(data\)/.test(aiService), "aiService's private extractContent returns the filtered answer");
  const lb = read("server/aiLoadBalancer.ts");
  ok((lb.match(/content: filterModelOutput\(/g) ?? []).length === 2 && !/content: response\.(choices|content)\[0\]/.test(lb), "aiLoadBalancer: both its answers (Anthropic, OpenAI) are filtered");
  ok(/filterModelOutput\(data\.response, "stream-classifier"\)/.test(read("server/aiStreamClassifier.ts")), "the stream classifier filters the model's answer before parsing it");
  const prov = read("server/aiModelProvider.ts");
  const inv = prov.slice(prov.indexOf("private async invokeOnce("), prov.indexOf("\n  async ", prov.indexOf("private async invokeOnce(")));
  ok(!/\n\s+return content;\n/.test(inv) && !/return extractOpenAIChatContent\(/.test(inv), "invokeOnce has no return that bypasses the filter");

  console.log("\n── 5. the real AIModelProvider.chatWithModel (the harness router's path) ──");
  // chatWithModel builds its own client, so the two builders are stood in for on
  // the instance; the call itself, its domain lock and its return are the real ones.
  const realAnthropic = provider.createAnthropicClient, realOpenAI = provider.createOpenAIClient;
  provider.createAnthropicClient = () => ({ messages: { create: async () => ({ content: [{ type: "text", text: ANSWER }], usage: {} }) } });
  provider.createOpenAIClient = () => ({ chat: { completions: { create: async () => ({ choices: [{ message: { content: ANSWER }, finish_reason: "stop" }], usage: {} }) } } });
  try {
    for (const [label, modelType] of [["Anthropic", "anthropic"], ["OpenAI-compatible", "openai"]] as const) {
      const model = { id: `gate-${modelType}`, name: "gate-model", displayName: "Gate", modelType, endpoint: null, apiKey: "gate-key", headers: null, maxTokens: 256, temperature: 0 };
      let got: string;
      try { got = (await provider.chatWithModel(model, [{ role: "user", content: "summarise" }], {})).content; } catch (e: any) { got = `THREW ${e?.message}`; }
      ok(got.length > 0 && !got.includes(AWS) && !got.includes("Winter2026!") && got.includes("jsmith"), `${label}: chatWithModel's answer reaches the router without the secrets  [${got.slice(0, 90)}]`);
    }
  } finally {
    provider.createAnthropicClient = realAnthropic; provider.createOpenAIClient = realOpenAI;
  }

  console.log("\n── 6. no provider-return path in the inference modules skips the filter ──");
  // Structural, over every method: an answer read off a provider response
  // (Anthropic content[0], OpenAI choices[0].message.content, the shared
  // extractor) may reach a `return` only through filterModelOutput. A new
  // method that returns model text unfiltered — the chatWithModel shape —
  // goes red here without anyone having to remember to add a pin for it.
  const READ = /(\.content\[0\](\?)?\.(type|text)|choices\??\.?\[0\]\??\.(message|text)|extractOpenAIChatContent\()/;
  for (const file of ["server/aiModelProvider.ts", "server/aiService.ts", "server/aiLoadBalancer.ts"]) {
    const src = read(file);
    const lines = src.split("\n");
    const bad: string[] = [];
    let fn = "";
    const tainted = new Set<string>();
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const head = line.match(/^\s*(?:export\s+)?(?:(?:private|public|static|async)\s+)*(?:function\s+)?(\w+)\s*(?:<[^>]*>)?\(/);
      if (head && /^(\s{0,2})(export |function |async |private |public )/.test(line)) { fn = head[1]; tainted.clear(); }
      // The raw extractors' only callers are the filtered wrappers pinned in section 4.
      if (/Raw$/.test(fn) || fn === "extractOpenAIChatContent") continue;
      const assigned = line.match(/^\s*(?:const|let)\s+(\w+)\s*=\s*(.*)$/);
      // Taint follows assignment: `const content = rawText` is still unfiltered.
      if (assigned && !/filterModelOutput\(/.test(assigned[2]) && (READ.test(assigned[2]) || Array.from(tainted).some((v) => new RegExp(`\\b${v}\\b`).test(assigned[2])))) tainted.add(assigned[1]);
      if (!/\breturn\b/.test(line) && !/^\s*content:/.test(line)) continue;
      const stmt = line + (/[{,(]\s*$/.test(line) ? lines.slice(i + 1, i + 4).join(" ") : "");
      if (/filterModelOutput\(/.test(stmt)) continue;
      const leaks = READ.test(stmt) || Array.from(tainted).some((v) => new RegExp(`(return\\s+${v}\\b|content:\\s*${v}\\b|[{,]\\s*${v}\\s*[,}])`).test(stmt) && !(v === "content" && /^\s*\w+\.content\b/.test(stmt)));
      if (leaks) bad.push(`${file}:${i + 1} (${fn}) ${line.trim().slice(0, 80)}`);
    }
    ok(bad.length === 0, `${file}: every return of model text goes through filterModelOutput${bad.length ? `  [${bad.join(" | ")}]` : ""}`);
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} ai-output-filter: ${passed} passed, ${failed} failed`);
    if (failed) { for (const x of failures) console.log(`  - ${x.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
