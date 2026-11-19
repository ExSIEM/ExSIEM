/**
 * Will this model actually RUN on this box?
 *
 * ExSIEM already detects the hardware (hardwareDetector) and already classifies
 * it into six tiers (aiHarnessProfiler.classifyTier). It also already stores, for
 * every registered model, the three facts needed to size it: `modelSize`
 * ("8.0B"), `quantization` ("Q4_K_M") and `contextLength`. Nothing connected the
 * two, so the routing fields that gate model selection — `tier` and `minVramGb` —
 * were left at their schema defaults by both auto-discovery paths:
 *
 *   tier        → "remote_managed", which aiModelProvider.getModelsForTask
 *                 deliberately EXEMPTS from the hardware bound ("cloud API —
 *                 always reachable"). A discovered LOCAL model inherited that
 *                 exemption, so the one check that would stop a 70B being handed
 *                 to an 8 GB GPU never applied to it. Verified live: a 70B row
 *                 shaped exactly as ollamaDiscovery builds it was offered to a
 *                 `gpu_small` host.
 *   minVramGb   → 0. A 70B model claiming to need no VRAM at all.
 *
 * The same default also sorts local models LAST in that method's
 * smallest-tier-first ordering, so the small-first router deprioritised exactly
 * the local models it exists to prefer. And `getModelPriority()` picked the
 * "best" model from a name→score table in which `llama3.1:70b` scores highest —
 * so pulling a 70B onto a laptop made it the default for threat analysis.
 *
 * WHAT THIS IS NOT. These are estimates for ROUTING, not a capacity guarantee.
 * Every number below ships its inputs in `assumptions[]` so an operator can see
 * what it assumed and check it against the real thing (`ollama ps` reports actual
 * resident size; llmfit is a useful independent cross-check). Where a fact is
 * unknown the estimate is deliberately CONSERVATIVE — unknown quantisation is
 * treated as fp16, the heaviest common case — because over-estimating parks a
 * model one tier too high, while under-estimating hands an operator a model that
 * OOMs or silently spills to CPU and runs at unusable speed.
 */

import { classifyTier, TIER_ORDER, VRAM_RESERVE_GB, type HardwareTier } from "./aiHardwareTiers";

/** Effective bytes per weight, including embedding/output tensors that GGUF
 *  keeps at higher precision than the nominal quantisation. Derived from the
 *  published bits-per-weight of each GGUF type (e.g. Q4_K_M ≈ 4.6 bpw → 0.58
 *  B/param), not from the type's name. */
const BYTES_PER_PARAM: Array<[RegExp, number, string]> = [
  [/^(?:iq1|q1)/i, 0.25, "~2.0 bpw"],
  [/^(?:iq2|q2)/i, 0.42, "~3.35 bpw"],
  [/^(?:iq3|q3)/i, 0.52, "~4.15 bpw"],
  [/(?:^|[^0-9])4[\s-]*bit|^(?:iq4|q4)/i, 0.58, "~4.6 bpw"],
  [/^(?:iq5|q5)/i, 0.70, "~5.6 bpw"],
  [/^(?:iq6|q6)/i, 0.82, "~6.6 bpw"],
  [/(?:^|[^0-9])8[\s-]*bit|^(?:iq8|q8)/i, 1.06, "~8.5 bpw"],
  [/^(?:f|fp|bf)16|half/i, 2, "16-bit"],
  [/^(?:f|fp)32|single|full/i, 4, "32-bit"],
];

/** Unknown quantisation → assume fp16. See the conservatism note in the header. */
export const DEFAULT_BYTES_PER_PARAM = 2;

export interface ParsedModelSize {
  /** Parameter count in BILLIONS, when the string expressed parameters. */
  paramsB: number | null;
  /** On-disk weight size in GB, when the string expressed bytes instead. */
  fileGb: number | null;
}

/**
 * `modelSize` is not one thing. Ollama's `details.parameter_size` gives a
 * PARAMETER count ("8.0B", "70.6B", "46.7B" for MoE totals), but when that field
 * is absent ollamaDiscovery falls back to formatModelSize(bytes), which yields a
 * FILE size ("4.7GB", "512MB") — and for a model under 1 MB even emits
 * `"${bytes}B"`, a byte count wearing the same "B" suffix a parameter count uses.
 * Reading "700000000B" as 700 000 000 billion parameters is the kind of mistake
 * that only shows up as a nonsense tier, so the unit is decided explicitly.
 */
export function parseModelSize(modelSize: string | null | undefined): ParsedModelSize {
  const s = String(modelSize ?? "").trim();
  if (!s) return { paramsB: null, fileGb: null };

  // MoE totals are sometimes written "8x7B" — memory holds ALL experts resident
  // even though only some are active per token, so the product is the right figure.
  const moe = /^(\d+(?:\.\d+)?)\s*x\s*(\d+(?:\.\d+)?)\s*b\b/i.exec(s);
  if (moe) return { paramsB: Number(moe[1]) * Number(moe[2]), fileGb: null };

  const num = /^(\d+(?:\.\d+)?)/.exec(s);
  if (!num) return { paramsB: null, fileGb: null };
  const v = Number(num[1]);
  const unit = s.slice(num[1].length).trim().toUpperCase();

  if (unit.startsWith("GB") || unit.startsWith("GIB")) return { paramsB: null, fileGb: v };
  if (unit.startsWith("MB") || unit.startsWith("MIB")) return { paramsB: null, fileGb: v / 1024 };
  if (unit.startsWith("TB")) return { paramsB: null, fileGb: v * 1024 };
  // "KB"/"KiB" is a FILE size. It has to be taken before the bare-"K" parameter
  // branch below, exactly as "MB" is taken before bare "M" — without it "512KB"
  // read as 512 THOUSAND parameters (0.000512B), a half-megabyte file reported as
  // a half-million-parameter model.
  if (unit.startsWith("KB") || unit.startsWith("KIB")) return { paramsB: null, fileGb: v / 1048576 };
  if (unit.startsWith("K")) return { paramsB: v > 0 ? v / 1e6 : null, fileGb: null };
  if (unit.startsWith("M")) return { paramsB: v > 0 ? v / 1e3 : null, fileGb: null };
  if (unit.startsWith("B")) {
    // A bare "B" is ambiguous: "8B" is 8 billion parameters, but
    // formatModelSize's sub-megabyte branch emits a raw byte count with the same
    // suffix. No real model has 1000B+ parameters, so a value that large is bytes.
    if (v >= 1000) return { paramsB: null, fileGb: v / 1e9 };
    // Zero is neither. formatModelSize(0) emits "0B" — a model whose size Ollama
    // did not report, or reported as an empty manifest. Reading it as a parameter
    // count made estimateFootprint size it at the flat runtime overhead (1.0 GB),
    // which then passed the `paramsB !== null` sized-check: a model nothing is
    // known about was registered with a tier and a minVramGb as if it had been
    // measured. Unknown must stay unknown.
    if (v <= 0) return { paramsB: null, fileGb: null };
    return { paramsB: v, fileGb: null };
  }
  // No unit at all — treat a plausible magnitude as billions of parameters.
  return v > 0 && v < 1000 ? { paramsB: v, fileGb: null } : { paramsB: null, fileGb: null };
}

/** Effective bytes per parameter for a quantisation label, with its basis. */
export function bytesPerParam(quantization: string | null | undefined): { bpp: number; basis: string } {
  const q = String(quantization ?? "").trim();
  if (q) {
    for (const [rx, bpp, basis] of BYTES_PER_PARAM) {
      if (rx.test(q)) return { bpp, basis: `${q} → ${basis}` };
    }
  }
  return { bpp: DEFAULT_BYTES_PER_PARAM, basis: "quantisation unknown → assumed 16-bit (conservative)" };
}

export interface ModelFootprint {
  paramsB: number | null;
  weightsGb: number;
  kvCacheGb: number;
  overheadGb: number;
  totalGb: number;
  /** The SMALLEST hardware tier that can hold `totalGb`. */
  requiredTier: HardwareTier;
  /** Every input this estimate used, so a number can be checked rather than trusted. */
  assumptions: string[];
}

/** Runtime cost that is not weights and not KV: CUDA/Metal context, activations,
 *  scratch buffers. Roughly flat across model sizes at inference batch 1. */
const RUNTIME_OVERHEAD_GB = 1.0;

/**
 * KV cache is what makes a model that "fits" stop fitting once the context is
 * long — and long context is the normal case for SIEM work, where a prompt
 * carries a batch of log lines. Sized from the parameter count, because ExSIEM
 * does not store layer/head geometry:
 *
 *   a dense transformer has params ≈ 12·layers·hidden², and hidden ≈ 128·layers
 *   holds closely across published models, which gives
 *   layers = (params / 196608)^(1/3)   → 7B ⇒ 33 layers / 4211 hidden
 *                                        (Llama-2-7B is 32 / 4096)
 *   KV bytes/token = 2 (K and V) · layers · hidden · 2 bytes (fp16 cache)
 *
 * Then divided by the grouped-query ratio: every current model family (Llama 3,
 * Qwen 2.5, Mistral, Gemma 2) uses GQA, which shrinks the cache several-fold
 * versus the multi-head arithmetic above. Assuming MHA instead would overstate a
 * 70B's cache by ~8× and park it a tier too high for no reason.
 */
const GQA_RATIO_LARGE = 8;   // ≥7B: 8 KV heads per 64 query heads is the common shape
const GQA_RATIO_SMALL = 4;   // smaller models group less aggressively

export function estimateKvCacheGb(paramsB: number, contextTokens: number): { gb: number; note: string } {
  const params = paramsB * 1e9;
  const layers = Math.cbrt(params / 196608);
  const hidden = 128 * layers;
  const gqa = paramsB >= 7 ? GQA_RATIO_LARGE : GQA_RATIO_SMALL;
  const bytesPerToken = (2 * layers * hidden * 2) / gqa;
  const gb = (bytesPerToken * Math.max(0, contextTokens)) / 1e9;
  return {
    gb,
    note: `KV cache ${gb.toFixed(2)} GB = ${contextTokens} tokens × ${(bytesPerToken / 1024).toFixed(1)} KiB/token `
      + `(inferred ${Math.round(layers)} layers / ${Math.round(hidden)} hidden, fp16 cache, GQA ${gqa}:1)`,
  };
}

/** Size a model from the three fields ExSIEM already stores for it. */
export function estimateFootprint(m: {
  modelSize?: string | null;
  quantization?: string | null;
  contextLength?: number | null;
}): ModelFootprint {
  const assumptions: string[] = [];
  const { paramsB, fileGb } = parseModelSize(m.modelSize);
  const { bpp, basis } = bytesPerParam(m.quantization);
  const contextTokens = m.contextLength && m.contextLength > 0 ? m.contextLength : 4096;

  let weightsGb: number;
  if (paramsB !== null) {
    weightsGb = (paramsB * 1e9 * bpp) / 1e9;
    assumptions.push(`weights ${weightsGb.toFixed(2)} GB = ${paramsB}B params × ${bpp} B/param (${basis})`);
  } else if (fileGb !== null) {
    // A file size already reflects the real quantisation — use it directly rather
    // than multiplying a guessed bpp by a parameter count we never had.
    weightsGb = fileGb;
    assumptions.push(`weights ${weightsGb.toFixed(2)} GB taken from the on-disk size (no parameter count recorded)`);
  } else {
    // Nothing to size from. Say so rather than inventing a number: callers treat a
    // null paramsB with an unknown-size note as "cannot place", not as "tiny".
    assumptions.push(`model size unparseable (${JSON.stringify(m.modelSize ?? null)}) — cannot size this model`);
    return {
      paramsB: null, weightsGb: 0, kvCacheGb: 0, overheadGb: 0, totalGb: 0,
      requiredTier: "remote_managed", assumptions,
    };
  }

  // KV needs a parameter count; a file-size-only model gets a proportional
  // stand-in (weights ≈ params × bpp inverted) rather than a zero cache.
  const kvParamsB = paramsB ?? (weightsGb * 1e9) / bpp / 1e9;
  const kv = estimateKvCacheGb(kvParamsB, contextTokens);
  assumptions.push(kv.note);
  assumptions.push(`runtime overhead ${RUNTIME_OVERHEAD_GB.toFixed(1)} GB (accelerator context, activations, scratch)`);

  const totalGb = weightsGb + kv.gb + RUNTIME_OVERHEAD_GB;
  return {
    paramsB,
    weightsGb,
    kvCacheGb: kv.gb,
    overheadGb: RUNTIME_OVERHEAD_GB,
    totalGb,
    requiredTier: tierForFootprint(totalGb),
    assumptions,
  };
}

/**
 * The smallest hardware tier that can hold a footprint.
 *
 * The boundaries are the SAME numbers aiHarnessProfiler.classifyTier uses to
 * label hardware (6 / 13 / 25 / 55 GB of VRAM). That shared scale is the whole
 * point: aiModelProvider.getModelsForTask compares a model's tier index against
 * the host's, so if the two sides used different thresholds a model marked
 * `gpu_small` could still not fit a machine classified `gpu_small`.
 *
 * A footprint at or under the gpu_small floor is placed at `cpu_small`, the
 * bottom of the scale — such a model runs anywhere, including CPU-only, so it
 * must not be excluded from a host that has no GPU at all.
 */
let _floors: Array<[HardwareTier, number]> | null = null;
function tierFloors(): Array<[HardwareTier, number]> {
  if (_floors) return _floors;
  // classifyTier is the ORACLE. Probing it for the smallest VRAM that yields each
  // tier means the two scales cannot drift: hardcoding 6/13/25/55 here worked
  // until someone edited one side, and nothing would have said so.
  const seen = new Map<HardwareTier, number>();
  for (let vram = 1; vram <= 512; vram++) {
    const t = classifyTier(true, vram, false);
    if (!seen.has(t)) seen.set(t, vram);
  }
  _floors = TIER_ORDER
    .filter((t) => t !== "cpu_small" && t !== "remote_managed" && seen.has(t))
    .map((t) => [t, seen.get(t)!] as [HardwareTier, number]);
  return _floors;
}

export function tierForFootprint(totalGb: number): HardwareTier {
  // A footprint is placed at the first tier whose SMALLEST member can actually
  // hold it — floor VRAM minus the reserve, the same figure fitsHardware applies.
  for (const [tier, floorVram] of tierFloors()) {
    if (totalGb <= floorVram - VRAM_RESERVE_GB) {
      // Anything a GPU-less box could also hold belongs at the bottom of the
      // scale, so a CPU-only host is not excluded from running it.
      return tier === tierFloors()[0][0] ? "cpu_small" : tier;
    }
  }
  return "enterprise_large";
}

export interface FitVerdict {
  fits: boolean;
  /** Where it would run: on the GPU, spilled to system RAM, or nowhere. */
  placement: "gpu" | "cpu" | "none";
  headroomGb: number;
  reason: string;
}

/**
 * Does this footprint fit THIS hardware? GPU first, then system RAM.
 *
 * Falling back to RAM is a real outcome, not a failure — llama.cpp will happily
 * run a model the GPU cannot hold, just far slower. Saying "cpu" rather than
 * "no" lets the caller decide, and lets a GPU-less install still use local
 * inference. What must never happen is reporting `fits` for something that
 * exceeds both.
 */
export function fitsHardware(
  fp: ModelFootprint,
  hw: { gpuVramGb: number; ramGb: number },
): FitVerdict {
  if (fp.paramsB === null && fp.totalGb === 0) {
    return { fits: false, placement: "none", headroomGb: 0, reason: "model size unknown — cannot verify it fits" };
  }
  // Leave the OS and ExSIEM itself room in system RAM; the whole box is not the
  // model's to take. GPUs are dedicated, so only a small display/driver reserve.
  const usableVram = Math.max(0, hw.gpuVramGb - VRAM_RESERVE_GB);
  const usableRam = Math.max(0, hw.ramGb * 0.7);

  if (usableVram >= fp.totalGb) {
    return {
      fits: true, placement: "gpu", headroomGb: usableVram - fp.totalGb,
      reason: `fits GPU: needs ${fp.totalGb.toFixed(1)} GB, ${usableVram.toFixed(1)} GB usable VRAM`,
    };
  }
  if (usableRam >= fp.totalGb) {
    // A CPU placement has two entirely different causes, and calling both of
    // them a VRAM failure libels the host. This string is written verbatim into
    // ai_models.description by both discovery paths, so on a machine with no
    // GPU at all the model card read "too large for 0.0 GB VRAM (needs 3.2 GB)
    // — would run on CPU from system RAM, far slower" about a 1B model that
    // runs there perfectly well. There is no VRAM for it to be too large for.
    return {
      fits: true, placement: "cpu", headroomGb: usableRam - fp.totalGb,
      reason: usableVram > 0
        ? `too large for ${hw.gpuVramGb.toFixed(1)} GB VRAM (needs ${fp.totalGb.toFixed(1)} GB) — would run on CPU from system RAM, far slower`
        : `runs on CPU from system RAM (needs ${fp.totalGb.toFixed(1)} GB) — this host has no VRAM a model can be placed in, so that is the only path, not a fallback`,
    };
  }
  return {
    fits: false, placement: "none", headroomGb: usableRam - fp.totalGb,
    reason: `needs ${fp.totalGb.toFixed(1)} GB; only ${usableVram.toFixed(1)} GB VRAM and ${usableRam.toFixed(1)} GB usable RAM`,
  };
}

export interface SpeedEstimate {
  tokensPerSec: number;
  /** Bytes the decode loop must read per token — the denominator of the estimate. */
  bytesPerToken: number;
  basis: string;
  /** True when the hardware was not recognised and a conservative floor was used. */
  fallback: boolean;
}

/**
 * Generation speed, computed rather than measured.
 *
 * Decode is memory-bandwidth-bound: one token requires reading every weight the
 * forward pass touches, exactly once. So the rate is a division, and needs no
 * benchmark — see aiHardwareBandwidth for why that is the same physics a timing
 * loop would measure.
 *
 * `activeWeightsGb` is what makes this correct for mixture-of-experts models:
 * Mixtral 8x7B holds 46.7B parameters resident but routes each token through only
 * ~12.9B of them, so it generates at roughly the speed of a 13B while occupying
 * the memory of a 47B. Using total weights would under-state MoE speed by ~3.5×
 * and hide the reason anyone chooses that architecture.
 */
export function estimateTokensPerSec(
  weightsGb: number,
  bandwidth: { effectiveGBps: number; basis: string; fallback: boolean },
  activeWeightsGb?: number,
): SpeedEstimate {
  const readGb = Math.max(0.01, activeWeightsGb ?? weightsGb);
  const tokensPerSec = bandwidth.effectiveGBps / readGb;
  const moe = activeWeightsGb !== undefined && activeWeightsGb < weightsGb;
  return {
    tokensPerSec,
    bytesPerToken: readGb * 1e9,
    basis: `${tokensPerSec.toFixed(0)} tok/s = ${bandwidth.effectiveGBps.toFixed(0)} GB/s ÷ ${readGb.toFixed(2)} GB read per token`
      + (moe ? ` (MoE: ${activeWeightsGb!.toFixed(2)} GB of ${weightsGb.toFixed(2)} GB active per token)` : "")
      + `. ${bandwidth.basis}`,
    fallback: bandwidth.fallback,
  };
}

/**
 * Routing fields for a model row, derived rather than defaulted.
 *
 * Both auto-discovery paths call this instead of leaving `tier` and `minVramGb`
 * to their schema defaults. `gpuAccelerated` comes from the detected hardware,
 * not a hardcoded `false` — ollamaDiscovery pinned it false even on GPU hosts.
 */
export function routingFieldsFor(
  m: { modelSize?: string | null; quantization?: string | null; contextLength?: number | null },
  hw: { hasGpu: boolean; gpuVramGb: number; ramGb: number },
): { tier: HardwareTier; minVramGb: number; gpuAccelerated: boolean; gpuLayers: number; footprint: ModelFootprint; verdict: FitVerdict } {
  const footprint = estimateFootprint(m);
  const verdict = fitsHardware(footprint, { gpuVramGb: hw.gpuVramGb, ramGb: hw.ramGb });
  const onGpu = hw.hasGpu && verdict.placement === "gpu";
  return {
    tier: footprint.requiredTier,
    // Rounded to 0.1 GB: this is an estimate, and a stored 4.6 reads as a claim
    // about reality where 4.63819 reads as a measurement it is not.
    minVramGb: Math.round(footprint.totalGb * 10) / 10,
    gpuAccelerated: onGpu,
    // -1 = offload every layer (llama.cpp/Ollama convention); 0 = CPU only.
    gpuLayers: onGpu ? -1 : 0,
    footprint,
    verdict,
  };
}
