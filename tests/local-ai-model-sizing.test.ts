/** ExSIEM — release regression test. */
/**
 * Does ExSIEM size, place and enable a LOCALLY discovered model correctly?
 *
 * This is the boot path. `server/index.ts` calls autoDiscoverLocalAi, which probes
 * for local inference servers and writes an ai_models row per model found. That
 * row's `tier` and `minVramGb` are what aiModelProvider.getModelsForTask compares
 * against the host's tier, and its `isEnabled` is what assessHarnessHealth counts
 * when it decides whether to tell an operator "no AI model is enabled".
 *
 * Every model that path sees arrives as a NAME. What the code then does with that
 * name is the whole of this file. It had four independent ways of getting it
 * wrong, each of which put a real model on the wrong side of a routing decision:
 *
 *   1. It re-derived the size from the tag even when the server had just TOLD it
 *      (Ollama's /api/tags carries details.parameter_size and
 *      details.quantization_level) and even when the model is in ExSIEM's own
 *      MODEL_CATALOG. A tag never states a quantisation, so bytesPerParam fell to
 *      its fp16 default and the footprint came out 2-3x too big. 13 of the 18
 *      catalogued models landed in a DIFFERENT routing tier as a result.
 *   2. It understood only a "b" suffix, so Ollama's millions tags
 *      (smollm2:135m, granite-embedding:278m) came out unsized — and an unsized
 *      row keeps tier "remote_managed", which getModelsForTask EXEMPTS from the
 *      hardware bound. The smallest models were the ones it could not place.
 *   3. It read hasGpu as permission to write gpuAccelerated: true and
 *      gpuLayers: -1 — on the Intel-iGPU laptop this came from, a device with
 *      0 MB of VRAM.
 *   4. It registered embedding models enabled and unrestricted, so
 *      nomic-embed-text was a candidate for attack-chain reasoning, and an
 *      install whose only model is an embedding model stopped being told so.
 *
 * Every assertion calls the real exported function with a real model name. No
 * database, no daemon, no GPU.
 *
 * Usage: npx tsx tests/local-ai-model-sizing.test.ts
 */
import {
  sizeFromModelName, quantizationFromModelName, sizingFactsFor,
  isNonGenerativeModel, buildDiscoveredModelRow, planDiscoveredModelRows,
  type DiscoveredServer, type DiscoveryHardware,
} from "../server/localAiDiscovery";
import { parseModelSize, estimateFootprint } from "../server/aiModelFit";
import { MODEL_CATALOG, catalogModel } from "../server/aiModelCatalog";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

const OLLAMA: Pick<DiscoveredServer, "serverType" | "modelType" | "endpoint" | "inferenceBase"> = {
  serverType: "Ollama", modelType: "ollama",
  endpoint: "http://127.0.0.1:11434", inferenceBase: "http://127.0.0.1:11434/v1",
};
/** The reporting operator's box: Intel i7-1255U, integrated graphics, 31 GB RAM. */
const CPU_ONLY: DiscoveryHardware = { hasGpu: false, gpuVramGb: 0, ramGb: 31 };
/** The same box as hardwareDetector used to describe it: an iGPU counted as a GPU. */
const IGPU_0VRAM: DiscoveryHardware = { hasGpu: true, gpuVramGb: 0, ramGb: 31 };
const GPU_16: DiscoveryHardware = { hasGpu: true, gpuVramGb: 16, ramGb: 64 };

// ── 1. Real model names must yield the right parameter count ─────────────────
{
  const cases: Array<[string, number | null]> = [
    ["llama3.2:1b", 1],
    ["qwen2.5-coder:7b", 7],
    ["deepseek-r1:671b", 671],
    ["phi4:14b-q8_0", 14],
    ["llama-3.3-70B-Instruct", 70],
    ["gemma2:2b", 2],
    ["granite3.1-dense:2b", 2],
    ["qwen2.5:0.5b", 0.5],
    ["deepseek-r1:1.5b", 1.5],
    ["Meta-Llama-3-8B-Instruct.Q4_K_M.gguf", 8],
    ["Mixtral-8x7B-Instruct-v0.1-Q4_K_M", 56],   // MoE holds every expert resident
    // Ollama tags everything under a billion in MILLIONS. A "b"-only reader left
    // these unsized, and unsized means tier "remote_managed" — the one tier
    // getModelsForTask exempts from the hardware bound.
    ["smollm2:135m", 0.135],
    ["granite-embedding:278m", 0.278],
    ["snowflake-arctic-embed:110m", 0.11],
    // Nothing to go on. Must stay null — never a fabricated size, and never the
    // string "undefinedB" that the old concatenation produced.
    ["nomic-embed-text", null],
    ["bge-m3", null],
  ];
  for (const [name, expected] of cases) {
    const stated = sizeFromModelName(name);
    ok(stated === null || !stated.startsWith("undefined"),
      `sizeFromModelName(${JSON.stringify(name)}) must never produce a "undefined…" sentinel — got ${JSON.stringify(stated)}`);
    const got = parseModelSize(stated).paramsB;
    const same = expected === null ? got === null : got !== null && Math.abs(got - expected) < 1e-9;
    ok(same, `${JSON.stringify(name)} must size to ${expected}B parameters from its name — got ${got}`);
  }
  ok(quantizationFromModelName("phi4:14b-q8_0") === "q8_0", "a quantisation stated in the tag is read");
  ok(quantizationFromModelName("Mixtral-8x7B-Instruct-v0.1-Q4_K_M") === "Q4_K_M", "…including the GGUF filename form");
  ok(quantizationFromModelName("llama3.2:1b") === undefined, "a tag that states no quantisation reports none");
}

// ── 2. First-hand facts beat the catalog, and the catalog beats the tag ──────
// Ollama's /api/tags states parameter_size and quantization_level for every model
// it holds; the probe used to map that response down to m.name and discard them.
{
  const served = sizingFactsFor("llama3.2:1b", { name: "llama3.2:1b", parameterSize: "1.2B", quantization: "Q8_0" });
  ok(served.source === "server" && served.modelSize === "1.2B" && served.quantization === "Q8_0",
    `the daemon's own parameter_size/quantization_level must win — got ${JSON.stringify(served)}`);

  // Same model, no daemon facts: ExSIEM ships the numbers itself.
  const cat = sizingFactsFor("llama3.2:1b");
  ok(cat.source === "catalog" && parseModelSize(cat.modelSize).paramsB === catalogModel("llama3.2:1b")!.paramsB,
    `a catalogued model must be sized from the catalog, not re-guessed from its tag — got ${JSON.stringify(cat)}`);
  ok(cat.quantization === catalogModel("llama3.2:1b")!.quantization,
    "…including its quantisation, which a tag never states");

  // Not catalogued, nothing reported: the tag is the fallback, as before.
  const byName = sizingFactsFor("Meta-Llama-3-8B-Instruct.Q4_K_M.gguf");
  ok(byName.source === "name" && byName.modelSize === "8B" && byName.quantization === "Q4_K_M",
    `an uncatalogued model still falls back to its name — got ${JSON.stringify(byName)}`);

  // A daemon that states a size but no quantisation must not lose the catalog's.
  const mixed = sizingFactsFor("qwen2.5:14b", { name: "qwen2.5:14b", parameterSize: "14.8B" });
  ok(mixed.modelSize === "14.8B" && mixed.quantization === "Q4_K_M",
    `each field takes its best available source independently — got ${JSON.stringify(mixed)}`);
}

// ── 3. The consequence: catalogued models must not be pushed out of their tier ─
// This is the routing decision the sizing feeds. A model sized from its tag alone
// is billed at fp16 and lands 2-3x too high; getModelsForTask then refuses it on
// exactly the hardware the catalog recommends it for.
{
  const wrongTier: string[] = [];
  for (const m of MODEL_CATALOG) {
    const row = buildDiscoveredModelRow(OLLAMA, m.tag, GPU_16, null).row;
    const truth = estimateFootprint({ modelSize: `${m.paramsB}B`, quantization: m.quantization, contextLength: 4096 });
    if (row.tier !== truth.requiredTier) wrongTier.push(`${m.tag}: row=${row.tier} catalog=${truth.requiredTier}`);
  }
  ok(wrongTier.length === 0,
    `every catalogued model must be placed at the tier its own published size implies — ${wrongTier.length} were not: ${wrongTier.slice(0, 4).join("; ")}`);

  // The model the catalog calls "a strong default for a 16 GB card" has to be
  // offered to a 16 GB card. Sized from the tag it was billed at 29.5 GB.
  const q14 = buildDiscoveredModelRow(OLLAMA, "qwen2.5:14b", GPU_16, null).row;
  ok(q14.tier === "gpu_medium",
    `qwen2.5:14b must land at gpu_medium, the tier of the card the catalog recommends it for — got ${q14.tier}`);
  ok(q14.minVramGb < 16,
    `…and must not claim to need more VRAM than that card has — claimed ${q14.minVramGb} GB`);
}

// ── 4. The reporting operator's box: a 1B model is runnable on CPU ───────────
{
  const row = buildDiscoveredModelRow(OLLAMA, "llama3.2:1b", CPU_ONLY, null).row;
  ok(row.tier === "cpu_small",
    `llama3.2:1b on a GPU-less box must be placed at cpu_small — got ${row.tier}`);
  ok(row.isEnabled === true, "…and enabled, so the harness has something to route to");
  ok(row.gpuAccelerated === false && row.gpuLayers === 0,
    `…and must not claim GPU acceleration on a box with no GPU — got gpuAccelerated=${row.gpuAccelerated} gpuLayers=${row.gpuLayers}`);
  ok(String(row.description).includes("catalog"),
    "…and must say where its size came from, so the number can be checked rather than trusted");

  // An UNSIZED model on a box whose only "GPU" is an integrated adapter with no
  // memory. hasGpu is not evidence of anywhere to offload to.
  const unsized = buildDiscoveredModelRow(OLLAMA, "some-unlisted-model", IGPU_0VRAM, null).row;
  ok(unsized.gpuAccelerated === false && unsized.gpuLayers === 0,
    `a model of unknown size on a 0 GB-VRAM host must not be written gpuAccelerated with gpuLayers -1 (offload EVERY layer) — got gpuAccelerated=${unsized.gpuAccelerated} gpuLayers=${unsized.gpuLayers}`);
  ok(unsized.tier === undefined && unsized.minVramGb === undefined,
    "…and an unsizable model must not be given a fabricated tier");
}

// ── 5. Embedding models cannot serve a chat task and must not look like they can ─
{
  for (const name of ["nomic-embed-text", "mxbai-embed-large", "bge-m3", "all-minilm",
                      "granite-embedding:278m", "snowflake-arctic-embed:110m", "bge-reranker-v2-m3"]) {
    ok(isNonGenerativeModel(name), `${name} must be recognised as a non-generative model`);
    const row = buildDiscoveredModelRow(OLLAMA, name, CPU_ONLY, null).row;
    ok(row.isEnabled === false,
      `${name} must not be registered ENABLED: an install whose only model is an embedding model must keep being told it has no usable model — got isEnabled=${row.isEnabled}`);
    // getModelsForTask: `if (tasks && tasks.length > 0 && !tasks.includes(taskType)) return false`
    // — an EMPTY supportedTasks is unrestricted, so it must not stay empty here.
    ok(Array.isArray(row.supportedTasks) && row.supportedTasks.length > 0 && !row.supportedTasks.includes("attack_chain_reasoning"),
      `${name} must carry a supportedTasks list that excludes generation tasks (an empty list reads as unrestricted) — got ${JSON.stringify(row.supportedTasks)}`);
  }
  for (const name of ["llama3.2:1b", "qwen2.5-coder:7b", "mistral:7b", "deepseek-coder:33b", "llama3.3:70b"]) {
    ok(!isNonGenerativeModel(name), `${name} is a generation model and must not be filtered out as an embedder`);
    ok(buildDiscoveredModelRow(OLLAMA, name, CPU_ONLY, null).row.isEnabled === true, `${name} must be registered enabled`);
  }
}

// ── 6. A size that is not a size must stay unknown ───────────────────────────
// ollamaDiscovery.formatModelSize(bytes) emits `${bytes}B` below a megabyte — the
// same "B" suffix a parameter count uses. "0B" (a model whose size the daemon did
// not report) read as a 0-parameter model, which passed the sized-check and was
// registered with a tier and a minVramGb as if it had been measured.
{
  ok(parseModelSize("0B").paramsB === null && parseModelSize("0B").fileGb === null,
    `"0B" must be unknown, not a zero-parameter model — got ${JSON.stringify(parseModelSize("0B"))}`);
  const fp = estimateFootprint({ modelSize: "0B", quantization: null, contextLength: 4096 });
  ok(fp.paramsB === null && fp.totalGb === 0,
    `a model of size "0B" must not be sized at the flat runtime overhead — got ${fp.totalGb} GB`);
  ok(parseModelSize("512KB").fileGb !== null && parseModelSize("512KB").paramsB === null,
    `"512KB" is a FILE size, not 512 thousand parameters — got ${JSON.stringify(parseModelSize("512KB"))}`);
  // The cases the existing sizing gate pins must not have moved.
  ok(parseModelSize("8.0B").paramsB === 8 && parseModelSize("70.6B").paramsB === 70.6,
    "Ollama's real parameter_size values still read as parameters");
  ok(parseModelSize("700000000B").fileGb === 0.7 && parseModelSize("700000000B").paramsB === null,
    "a raw byte count wearing a B suffix still reads as bytes");
}

// ── 7. Registration must not count a model it did not register ───────────────
// One daemon reachable under two names is the normal case: the boot sweep probes
// http://localhost:11434 AND http://127.0.0.1:11434.
{
  const facts = [{ name: "llama3.2:1b", parameterSize: "1.2B", quantization: "Q8_0" }];
  const twoNamesOneDaemon: DiscoveredServer[] = [
    { serverType: "Ollama", endpoint: "http://localhost:11434", modelType: "ollama", openAiCompat: true,
      inferenceBase: "http://localhost:11434/v1", models: ["llama3.2:1b"], modelFacts: facts },
    { serverType: "Ollama", endpoint: "http://127.0.0.1:11434", modelType: "ollama", openAiCompat: true,
      inferenceBase: "http://127.0.0.1:11434/v1", models: ["llama3.2:1b"], modelFacts: facts },
  ];
  const plan = planDiscoveredModelRows(twoNamesOneDaemon, new Set<string>(), CPU_ONLY, null);
  ok(plan.rows.length === 1,
    `one model behind two names for one daemon must be queued once — got ${plan.rows.length} rows`);
  ok(plan.metas.length === plan.rows.length,
    "there must be exactly one log line per row actually queued");
  ok(plan.rows.length + plan.skipped === 2,
    `every model seen must be accounted for as queued or skipped — ${plan.rows.length} + ${plan.skipped} != 2`);

  // A model already in ai_models is skipped, not re-queued.
  const already = planDiscoveredModelRows(twoNamesOneDaemon, new Set(["llama3.2:1b"]), CPU_ONLY, null);
  ok(already.rows.length === 0 && already.skipped === 2, "a model already registered is skipped, not re-queued");

  // The daemon's facts must reach the row through the plan.
  ok(plan.rows[0].modelSize === "1.2B" && plan.rows[0].quantization === "Q8_0",
    `the daemon's reported facts must survive the probe boundary — got ${plan.rows[0].modelSize} / ${plan.rows[0].quantization}`);
  ok(plan.metas[0].sizedFrom === "server", "…and the log must say the size came from the server itself");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Local AI model sizing: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ A discovered local model is sized from the best fact available, placed on the tier that size implies, and enabled only if it can answer.");
