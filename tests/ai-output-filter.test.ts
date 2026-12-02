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
 *      extractor, aiLoadBalancer, the stream classifier) routes through it.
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
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} ai-output-filter: ${passed} passed, ${failed} failed`);
    if (failed) { for (const x of failures) console.log(`  - ${x.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
