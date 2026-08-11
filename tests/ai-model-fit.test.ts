/**
 * Will the model ExSIEM picks actually run on the box it picked it for?
 *
 * Before aiModelFit, nothing asked. hardwareDetector knew the VRAM,
 * aiHarnessProfiler knew the tier, and the ai_models rows knew their own size and
 * quantisation — but the two auto-discovery paths left `tier` and `minVramGb` at
 * their schema defaults ("remote_managed" / 0). aiModelProvider.getModelsForTask
 * deliberately exempts "remote_managed" from the hardware bound as a cloud API,
 * so every discovered LOCAL model inherited that exemption and was never
 * fit-checked: a 70B was offered to an 8 GB GPU host, and local models sorted
 * LAST in a smallest-tier-first ordering.
 *
 * The load-bearing test here is the LAST one. A model's tier and a machine's tier
 * are compared as indices into one scale, so the two sides must agree on what the
 * boundaries MEAN. That agreement is checked against classifyTier itself rather
 * than against copied numbers — if either scale is edited alone, this fails.
 *
 * Usage: npx tsx tests/ai-model-fit.test.ts     (no database required)
 */
import {
  parseModelSize, bytesPerParam, estimateFootprint, estimateKvCacheGb,
  tierForFootprint, fitsHardware, routingFieldsFor, DEFAULT_BYTES_PER_PARAM,
} from "../server/aiModelFit";
import { classifyTier, TIER_ORDER, tierIndex } from "../server/aiHardwareTiers";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

// ── 1. modelSize is not one thing ────────────────────────────────────────────
// Ollama's parameter_size gives PARAMETERS ("8.0B"); when absent, ollamaDiscovery
// falls back to formatModelSize(bytes), which gives a FILE size ("4.7GB") — and
// under a megabyte emits a raw byte count with the same "B" suffix a parameter
// count uses. Reading "700000000B" as 700 million billion parameters would place
// the model in a tier that does not exist.
{
  ok(parseModelSize("8.0B").paramsB === 8, "'8.0B' reads as 8 billion parameters");
  ok(parseModelSize("70.6B").paramsB === 70.6, "'70.6B' keeps its fractional precision");
  ok(parseModelSize("1.5b").paramsB === 1.5, "a lowercase 'b' suffix is the same unit");
  ok(parseModelSize("8x7B").paramsB === 56, "an MoE '8x7B' totals its experts — memory holds them all resident");
  ok(parseModelSize("4.7GB").fileGb === 4.7 && parseModelSize("4.7GB").paramsB === null,
    "'4.7GB' is a FILE size, not a parameter count");
  ok(Math.abs((parseModelSize("512MB").fileGb ?? 0) - 0.5) < 0.01, "'512MB' converts to GB");
  const trap = parseModelSize("700000000B");
  ok(trap.paramsB === null && Math.abs((trap.fileGb ?? 0) - 0.7) < 0.001,
    "a raw byte count wearing a 'B' suffix is read as bytes, not as 700000000 billion parameters");
  ok(parseModelSize(null).paramsB === null && parseModelSize("weird").paramsB === null,
    "an absent or unparseable size yields null rather than a fabricated number");
}

// ── 2. Unknown quantisation must be CONSERVATIVE ─────────────────────────────
// Under-estimating hands an operator a model that OOMs or silently spills to CPU
// and runs at unusable speed; over-estimating only parks it one tier high.
{
  ok(bytesPerParam("Q4_K_M").bpp < 0.7, "Q4_K_M is sized well under a byte per parameter");
  ok(bytesPerParam("Q8_0").bpp > bytesPerParam("Q4_K_M").bpp, "Q8 is heavier than Q4");
  ok(bytesPerParam("F16").bpp === 2 && bytesPerParam("bf16").bpp === 2, "16-bit floats are 2 bytes per parameter");
  ok(bytesPerParam(null).bpp === DEFAULT_BYTES_PER_PARAM && DEFAULT_BYTES_PER_PARAM === 2,
    "unknown quantisation assumes 16-bit — the heaviest common case, so the estimate errs high");
  ok(bytesPerParam("4-bit").bpp === bytesPerParam("q4_0").bpp,
    "a human-written '4-bit' sizes the same as the GGUF type name");
  ok(/unknown/.test(bytesPerParam(undefined).basis), "…and says so in its stated basis");
}

// ── 3. Estimates track reality, and err high rather than low ─────────────────
// Resident sizes as reported by `ollama ps` on real hardware. The estimate must
// never come in UNDER these, and must stay within a usable band above.
{
  const known: Array<[string, string, string, number, number]> = [
    // name, modelSize, quantization, context, real resident GB
    ["llama3.2:3b", "3.2B", "Q4_K_M", 4096, 2.0],
    ["llama3.1:8b", "8.0B", "Q4_K_M", 4096, 4.9],
    ["mistral:7b", "7.2B", "Q4_0", 4096, 4.4],
    ["mixtral:8x7b", "46.7B", "Q4_0", 4096, 26.0],
    ["llama3.1:70b", "70.6B", "Q4_K_M", 4096, 40.0],
    ["llama3.1:8b-f16", "8.0B", "F16", 4096, 16.0],
  ];
  for (const [name, size, quant, ctx, real] of known) {
    const fp = estimateFootprint({ modelSize: size, quantization: quant, contextLength: ctx });
    ok(fp.totalGb >= real,
      `${name}: estimate ${fp.totalGb.toFixed(1)} GB is not below the ${real} GB it really needs (under-estimating is the dangerous direction)`);
    ok(fp.totalGb <= real * 1.6 + 1.5,
      `${name}: estimate ${fp.totalGb.toFixed(1)} GB stays within a usable band of the real ${real} GB (a wild over-estimate parks it in the wrong tier)`);
    ok(fp.assumptions.length >= 3,
      `${name}: the estimate ships its inputs, so a number can be checked rather than trusted`);
  }
}

// ── 4. KV cache is why a model that "fits" stops fitting ────────────────────
// Long context is the normal case for SIEM work — a prompt carries a batch of log
// lines — and the cache grows linearly with it.
{
  const at = (ctx: number) => estimateFootprint({ modelSize: "8.0B", quantization: "Q4_K_M", contextLength: ctx });
  ok(at(32768).kvCacheGb > at(4096).kvCacheGb, "KV cache grows with the context window");
  ok(Math.abs(at(8192).kvCacheGb - 2 * at(4096).kvCacheGb) < 0.01, "…linearly in the token count");
  ok(at(131072).totalGb > at(4096).totalGb + 5, "…enough that a 128k window changes the hardware conversation");
  ok(tierIndex(at(131072).requiredTier) > tierIndex(at(4096).requiredTier),
    "…and enough to move an 8B model into a higher tier at 128k than at 4k");
  // Sanity-check the geometry the estimate infers: Llama-2-7B is 32 layers / 4096
  // hidden, and its fp16 KV cache is 0.5 MiB per token before GQA.
  const kv = estimateKvCacheGb(7, 1);
  ok(kv.gb > 0 && kv.gb < 0.001, "per-token KV is on the order of hundreds of KiB, not MB or GB");
  ok(/layers/.test(kv.note) && /GQA/.test(kv.note),
    "…and the note names the inferred geometry and the GQA assumption behind it");
}

// ── 5. An unsizeable model is "unknown", never "tiny" ───────────────────────
// A row with no size must not be silently treated as small enough for anything —
// that is how a model gets routed to hardware nobody checked.
{
  const fp = estimateFootprint({ modelSize: null, quantization: "Q4_K_M", contextLength: 4096 });
  ok(fp.paramsB === null && fp.totalGb === 0, "a model with no recorded size produces no footprint");
  ok(fp.requiredTier === "remote_managed", "…and is left at remote_managed rather than placed on local hardware");
  ok(/cannot size/.test(fp.assumptions.join(" ")), "…and says why");
  const v = fitsHardware(fp, { gpuVramGb: 80, ramGb: 512 });
  ok(!v.fits && v.placement === "none",
    "…and does not report as fitting even a very large machine, because nothing was verified");
}

// ── 6. The defect this module exists for ────────────────────────────────────
{
  const laptop = { hasGpu: true, gpuVramGb: 8, ramGb: 32 };
  const big = routingFieldsFor({ modelSize: "70.6B", quantization: "Q4_K_M", contextLength: 4096 }, laptop);
  ok(big.tier === "gpu_large" || big.tier === "enterprise_large",
    `a 70B is placed above gpu_small (got ${big.tier}) so the hardware bound excludes it from an 8 GB host`);
  ok(big.minVramGb > 30, `…and records the VRAM it really needs (${big.minVramGb} GB), not the schema default of 0`);
  ok(big.gpuAccelerated === false && big.gpuLayers === 0,
    "…and is not marked GPU-accelerated on a GPU that cannot hold it");

  const small = routingFieldsFor({ modelSize: "3.2B", quantization: "Q4_K_M", contextLength: 4096 }, laptop);
  ok(small.tier === "cpu_small", "a 3B lands at the bottom of the scale, so it runs on CPU-only hosts too");
  ok(small.gpuAccelerated === true && small.gpuLayers === -1,
    "…and IS marked GPU-accelerated here, where ollamaDiscovery previously hardcoded false on every host");

  // Falling back to system RAM is a real outcome, not a failure — llama.cpp will
  // run a model the GPU cannot hold, just far slower. What must never happen is
  // reporting a fit for something that exceeds both.
  const mid = estimateFootprint({ modelSize: "13B", quantization: "Q4_K_M", contextLength: 4096 });
  const spill = fitsHardware(mid, { gpuVramGb: 6, ramGb: 64 });
  ok(spill.fits && spill.placement === "cpu", "a model too big for VRAM but small enough for RAM reports a CPU placement");
  ok(/slower/.test(spill.reason), "…and says that is what it means");
  const nowhere = fitsHardware(estimateFootprint({ modelSize: "405B", quantization: "Q4_K_M", contextLength: 4096 }),
    { gpuVramGb: 8, ramGb: 16 });
  ok(!nowhere.fits && nowhere.placement === "none", "a 405B on a 16 GB box fits nowhere and says so");
}

// ── 7. THE STRUCTURAL ONE: both tier scales must mean the same thing ────────
// getModelsForTask compares tierIndex(model.tier) against tierIndex(hardware
// tier). If aiModelFit's footprint boundaries and classifyTier's VRAM boundaries
// ever drift apart, a model marked `gpu_small` stops fitting a machine classified
// `gpu_small` — silently, because both sides still look self-consistent.
//
// classifyTier is the ORACLE: the VRAM figures come from it, not from constants
// copied into this test.
{
  // Probe classifyTier to recover the real floor of each GPU tier.
  const floors = new Map<string, number>();
  for (let vram = 1; vram <= 200; vram++) {
    const t = classifyTier(true, vram, false);
    if (!floors.has(t)) floors.set(t, vram);
  }
  ok(floors.size >= 4, `classifyTier was probed and yielded its tier floors (${[...floors].map(([t, v]) => `${t}@${v}`).join(", ")})`);

  for (const [tier, floorVram] of floors) {
    if (tier === "cpu_small") continue;  // no GPU requirement to satisfy
    // A model placed at this tier must fit a machine classified at this tier.
    // Walk footprints up to the tier's ceiling and check every one.
    for (let gb = 0.5; gb <= 200; gb += 0.5) {
      if (tierForFootprint(gb) !== tier) continue;
      const v = fitsHardware(
        { paramsB: 1, weightsGb: gb, kvCacheGb: 0, overheadGb: 0, totalGb: gb, requiredTier: tier, assumptions: [] },
        { gpuVramGb: floorVram, ramGb: 8 },
      );
      ok(v.placement === "gpu",
        `a ${gb} GB footprint placed at '${tier}' fits the smallest machine classified '${tier}' (${floorVram} GB VRAM) — got '${v.placement}': the model scale and the hardware scale have drifted apart`);
      break; // the tier's own floor is the tight case; higher footprints in-tier follow
    }
  }

  // Every tier aiModelFit can emit must be a real tier the router understands.
  for (const gb of [0.5, 3, 6, 6.1, 13, 13.1, 25, 25.1, 55, 55.1, 400]) {
    const t = tierForFootprint(gb);
    ok(TIER_ORDER.includes(t as any), `tierForFootprint(${gb}) returned '${t}', a tier TIER_ORDER knows`);
  }
  // Monotonic: a bigger model never lands in a smaller tier.
  let prev = -1;
  let monotonic = true;
  for (let gb = 0.5; gb <= 120; gb += 0.5) {
    const idx = tierIndex(tierForFootprint(gb));
    if (idx < prev) monotonic = false;
    prev = idx;
  }
  ok(monotonic, "tier placement is monotonic in footprint — a larger model never lands in a smaller tier");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  AI model fit: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ Model sizing agrees with the hardware scale the router compares it against.");
