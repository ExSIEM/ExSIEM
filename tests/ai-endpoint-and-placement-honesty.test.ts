/** ExSIEM — release regression test. */
/**
 * Two sentences the console tells an operator about their own hardware and
 * their own endpoint, both of which were false on the machine that reported
 * this.
 *
 * ── 1. A CPU placement is not always a VRAM failure ──────────────────────────
 *
 * `fitsHardware` phrased EVERY non-GPU placement as one:
 *
 *     too large for 0.0 GB VRAM (needs 3.2 GB) — would run on CPU from system
 *     RAM, far slower
 *
 * Both discovery paths write that string verbatim into `ai_models.description`,
 * so it is what the model card shows. On a machine with no GPU there is no VRAM
 * for a model to be too large for, and "far slower" compares it to a placement
 * that does not exist. A 1B model that runs fine on that host was described as
 * having failed to fit something.
 *
 * ── 2. The stored endpoint has to be one the SDK can drive ───────────────────
 *
 * `getBaseUrl` hands `ai_models.endpoint` to the OpenAI SDK, which appends
 * exactly `/chat/completions`. Ollama's NATIVE paths are `/api/chat` and
 * `/api/generate`, and old discovery wrote `${endpoint}/api/generate` into that
 * column — the repo's own history records shipping it. Such a row produces
 *
 *     http://host:11434/api/generate/chat/completions
 *
 * which 404s on every single inference, for a daemon that is running and
 * answering. Rows written by that version are still in operators' databases, so
 * normalising at read time repairs them without a migration.
 *
 * The connection-test route was separately taught to dial exactly what the
 * provider builds. That makes this normalisation load-bearing in a new way: a
 * native-path row now tests green at the native path while inference posts
 * somewhere else, so the two have to agree on where that row points.
 *
 * Run:  npx tsx tests/ai-endpoint-and-placement-honesty.test.ts
 */
import { fitsHardware, estimateFootprint } from "../server/aiModelFit";
import { normalizeOpenAiCompatibleBaseUrl } from "../server/aiModelProvider";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); }
  else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};
const eq = (name: string, actual: unknown, expected: unknown) =>
  ok(actual === expected, `${name} — got ${JSON.stringify(actual)}`);

// ── 1. Placement ─────────────────────────────────────────────────────────────
console.log("\n1. a CPU placement says which of the two reasons it is");
{
  const fp = estimateFootprint({ modelSize: "1.2B", quantization: "Q8_0", contextLength: 4096 });

  // The operator's box: integrated graphics, no usable VRAM, plenty of RAM.
  const noVram = fitsHardware(fp, { hasGpu: true, gpuVramGb: 0, ramGb: 31 });
  ok(noVram.placement === "cpu" && noVram.fits, "a 1.2B model fits on a 31 GB CPU-only host");
  ok(!/too large for/i.test(noVram.reason),
    `…and is NOT described as too large for a VRAM it does not have (${noVram.reason})`);
  ok(!/far slower/i.test(noVram.reason),
    "…nor compared to a GPU placement that does not exist on this host");
  ok(/no VRAM|only path/i.test(noVram.reason),
    "…it says CPU is the only path here, not a fallback");

  // A real card that is genuinely too small keeps the original sentence: that
  // one IS a spill, and calling it anything else would be the opposite lie.
  const small = fitsHardware(estimateFootprint({ modelSize: "13B", quantization: "Q4_K_M", contextLength: 4096 }),
    { hasGpu: true, gpuVramGb: 4, ramGb: 31 });
  ok(small.placement === "cpu", "a 13B model on a 4 GB card lands on the CPU");
  ok(/too large for 4\.0 GB VRAM/i.test(small.reason),
    `…and THAT one is still called a spill, because it is one (${small.reason})`);

  // The reserve boundary: VRAM that exists but is entirely reserved is still
  // "no VRAM to place a model in".
  const reserved = fitsHardware(fp, { hasGpu: true, gpuVramGb: 0.4, ramGb: 31 });
  ok(!/too large for/i.test(reserved.reason),
    `a card whose VRAM is entirely inside the display reserve reads as no usable VRAM (${reserved.reason})`);
}

// ── 2. Endpoint ──────────────────────────────────────────────────────────────
console.log("\n2. a stored native-Ollama path resolves to the base the SDK can drive");
{
  const SDK_SUFFIX = "/chat/completions";

  eq("the shape old discovery wrote is repaired",
    normalizeOpenAiCompatibleBaseUrl("http://host:11434/api/generate"), "http://host:11434/v1");
  eq("…and the native chat path too",
    normalizeOpenAiCompatibleBaseUrl("http://host:11434/api/chat"), "http://host:11434/v1");
  eq("…with a trailing slash",
    normalizeOpenAiCompatibleBaseUrl("http://host:11434/api/chat/"), "http://host:11434/v1");
  eq("…and behind a path prefix, as a reverse proxy would serve it",
    normalizeOpenAiCompatibleBaseUrl("http://host/ollama/api/chat"), "http://host/v1");

  // The whole point: what the SDK finally dials must be a route Ollama serves.
  const dialled = normalizeOpenAiCompatibleBaseUrl("http://host:11434/api/generate") + SDK_SUFFIX;
  eq("so the URL inference actually POSTs to is Ollama's OpenAI-compatible route",
    dialled, "http://host:11434/v1/chat/completions");
  ok(!/\/api\/(chat|generate)\//.test(dialled),
    "…and never the doubled path that 404'd on every call");

  // Everything the normaliser already promised must still hold.
  eq("a plain /v1 base is untouched",
    normalizeOpenAiCompatibleBaseUrl("http://host:11434/v1"), "http://host:11434/v1");
  eq("a terminal /chat/completions is still stripped",
    normalizeOpenAiCompatibleBaseUrl("http://host:11434/v1/chat/completions"), "http://host:11434/v1");
  eq("a bare host is untouched",
    normalizeOpenAiCompatibleBaseUrl("http://host:11434"), "http://host:11434");
  eq("an Azure deployment URL carrying a query is returned verbatim",
    normalizeOpenAiCompatibleBaseUrl("https://x.openai.azure.com/openai/deployments/d/chat/completions?api-version=2024-02-01"),
    "https://x.openai.azure.com/openai/deployments/d/chat/completions?api-version=2024-02-01");
  // A path that merely CONTAINS the words is not the native suffix.
  eq("a host directory called api is not a native path",
    normalizeOpenAiCompatibleBaseUrl("http://host:11434/api/chat/v1"), "http://host:11434/api/chat/v1");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} endpoint and placement honesty: ${passed} passed, ${failed} failed`);
if (failed) { console.log("Failures:\n  - " + fails.join("\n  - ")); process.exit(1); }
