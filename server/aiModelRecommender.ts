/**
 * Which model should this box be running?
 *
 * Scores every catalog model on four axes and returns them ranked, best first,
 * with the reasoning attached. No benchmark is run: memory comes from published
 * parameter counts and quantisation, speed from published memory bandwidth
 * divided by bytes-read-per-token, quality from the curated ordering in
 * aiModelCatalog, and context from the model's own declared window.
 *
 * The axes, and why each is scored the way it is:
 *
 *   FIT      Not a score — a GATE. A model that does not fit is not a candidate at
 *            any quality. A model that fits only by spilling into system RAM stays
 *            a candidate but is heavily penalised, because "runs" and "runs fast
 *            enough to sit in an ingest path" are different claims.
 *
 *   SPEED    Scored against a target token rate rather than maximised. Past the
 *            point where an analyst is not waiting, extra tokens per second buy
 *            nothing, and treating speed as unbounded would always pick the
 *            smallest model. Below it, speed degrades the product sharply.
 *
 *   QUALITY  The curated ordering. This is what should decide between two models
 *            that both fit and are both fast enough — which is the common case on
 *            a decent GPU, and the case the old name→priority table got wrong.
 *
 *   CONTEXT  Scored against what a SIEM prompt actually carries. An 8k window is
 *            not a small inconvenience when a batch of log lines is the input; it
 *            is the difference between analysing the batch and truncating it.
 *
 * The weights below are the one genuinely arbitrary thing here, so they are named,
 * exported, and reported alongside every recommendation.
 */

import { estimateFootprint, fitsHardware, estimateTokensPerSec, type ModelFootprint, type FitVerdict, type SpeedEstimate } from "./aiModelFit";
import { gpuBandwidth, cpuBandwidth, type BandwidthEstimate } from "./aiHardwareBandwidth";
import { MODEL_CATALOG, type CatalogModel } from "./aiModelCatalog";
import { VRAM_RESERVE_GB, type HardwareTier } from "./aiHardwareTiers";

/** Token rate past which an analyst stops noticing. Faster earns no more score. */
export const TARGET_TOKENS_PER_SEC = 30;
/** Below this, the model is too slow to be worth recommending for interactive use. */
export const FLOOR_TOKENS_PER_SEC = 5;
/** Context a batched SIEM prompt is expected to need. */
export const TARGET_CONTEXT_TOKENS = 32768;

export const SCORE_WEIGHTS = { quality: 0.45, speed: 0.35, context: 0.20 } as const;
/** Multiplier applied when a model only fits by spilling into system RAM. */
export const CPU_SPILL_PENALTY = 0.35;

export interface HardwareForRecommendation {
  hasGpu: boolean;
  gpuVramGb: number;
  ramGb: number;
  gpuName?: string | null;
  gpuVendor?: string | null;
  cpuModel?: string | null;
  tier?: HardwareTier;
}

export interface Recommendation {
  model: CatalogModel;
  footprint: ModelFootprint;
  verdict: FitVerdict;
  speed: SpeedEstimate;
  /** 0-100. Null when the model does not fit at all. */
  score: number | null;
  subScores: { quality: number; speed: number; context: number } | null;
  /** The context window this model was sized and scored at on THIS hardware. */
  usableContext: number;
  /** Plain-language why-this-ranked-here, for the UI. */
  reasons: string[];
  /** Already registered in ai_models for this tenant. */
  installed: boolean;
  /**
   * Registered AND enabled. `null` when the caller did not say — "installed" on
   * its own is not "usable": a registered-but-DISABLED model is invisible to
   * routing, which is how the console came to show a green "installed" tick for
   * the very model the harness banner was reporting as absent.
   */
  enabled: boolean | null;
}

export interface RecommendationResult {
  hardware: HardwareForRecommendation & { bandwidth: BandwidthEstimate };
  /** Best fitting model, or null when nothing in the catalog fits. */
  best: Recommendation | null;
  /** Best model NOT yet installed — what the UI offers to download. */
  bestNotInstalled: Recommendation | null;
  ranked: Recommendation[];
  /** Models that cannot run here at all, so the UI can say why rather than hide them. */
  rejected: Recommendation[];
  weights: typeof SCORE_WEIGHTS;
  /** True when hardware was unrecognised and the estimates used conservative floors. */
  estimatesAreConservative: boolean;
  /**
   * A GPU was detected but it offers no VRAM ExSIEM can place a model in, so every
   * figure here is a SYSTEM-RAM figure. The console needs this to explain why a
   * machine with a graphics chip is being sized as a CPU host.
   */
  noUsableVram: boolean;
  /** VRAM actually available to a model, after the display/driver reserve. */
  vramBudgetGb: number;
}

/** Piecewise-linear score: 0 at `floor`, 100 at `target`, flat above. */
function rampScore(value: number, floor: number, target: number): number {
  if (value <= floor) return 0;
  if (value >= target) return 100;
  return ((value - floor) / (target - floor)) * 100;
}

/**
 * Context utility is LOGARITHMIC, not linear: going 4k → 8k doubles how much of a
 * log batch survives, while 28k → 32k is a rounding error. Scored linearly, a 16k
 * window landed at 43/100 and handed an 8 GB card's recommendation to a 3B model
 * over an 8B — the 8B at 16k is plainly the better SIEM model, and the scale, not
 * the models, was wrong. On a log ramp 8k scores 50 and 16k scores 75.
 */
function logRampScore(value: number, floor: number, target: number): number {
  if (value <= floor) return 0;
  if (value >= target) return 100;
  return (Math.log(value / floor) / Math.log(target / floor)) * 100;
}
/** Below this a context window is not useful for batched log analysis at all. */
export const CONTEXT_FLOOR_TOKENS = 2048;

export function recommendModels(
  hw: HardwareForRecommendation,
  installedTags: Set<string> = new Set(),
  catalog: CatalogModel[] = MODEL_CATALOG,
  enabledTags?: Set<string>,
): RecommendationResult {
  // "HAS a GPU" is not "has VRAM a model can live in", and the difference is the
  // whole of this function's behaviour on a laptop.
  //
  // hardwareDetector cannot always put a number on VRAM. `lspci` states no memory
  // size, so both the Intel path and the AMD path (when rocm-smi is unavailable)
  // return a device with a hardcoded `vramMB: 0`. `hasGpu` is `gpus.length > 0`,
  // so such a box arrives here as `hasGpu: true, gpuVramGb: 0` — and this is true
  // of a genuinely DISCRETE Arc or Radeon seen only through lspci, not just of the
  // integrated adapter the operator's i7-1255U reported. Every branch keyed on
  // `hasGpu` then reasoned about a VRAM budget of zero as though it were a GPU the
  // model had FALLEN OUT OF:
  //
  //   · every candidate took the CPU-spill penalty — a 65% cut applied uniformly,
  //     which is not a ranking signal at all, just a smaller number;
  //   · each was described as "Spills out of VRAM into system RAM … too large for
  //     0.0 GB VRAM", on a machine where CPU execution is the ONLY path and
  //     therefore not a downgrade;
  //   · the headline bandwidth came from gpuBandwidth()'s unrecognised-device
  //     fallback (200 GB/s), while every per-model speed on the same page was
  //     computed from cpuBandwidth() (50 GB/s) — two figures for one pool of
  //     physical DDR, 4× apart, and the 200 GB/s one was presented to the
  //     operator as "conservative … under-states speed".
  //
  // The test that matters is whether a model could be PLACED on the GPU, which is
  // the same budget fitsHardware() applies: VRAM minus the display/driver reserve.
  // At or below zero there is no GPU path to fall off, and this host is a CPU
  // host — whatever lspci happened to list.
  const vramBudgetGb = Math.max(0, hw.gpuVramGb - VRAM_RESERVE_GB);
  const hasVramBudget = hw.hasGpu && vramBudgetGb > 0;
  const noUsableVram = hw.hasGpu && !hasVramBudget;

  // A GPU-less host is still a candidate for local inference — it just reads
  // weights over system RAM. Apple Silicon deliberately routes through the GPU
  // table either way, because unified memory means there is one bandwidth.
  const bandwidth = hasVramBudget
    ? gpuBandwidth(hw.gpuName, hw.gpuVendor ?? undefined)
    : cpuBandwidth(hw.cpuModel);

  const scored: Recommendation[] = catalog.map((m) => {
    // Size at the LARGEST context that still fits, not at a fixed 32k.
    //
    // A fixed window makes the estimate answer the wrong question. On an 8 GB card
    // Llama 3.1 8B needs ~8.1 GB at 32k and ~6.9 GB at 8k: sizing it at 32k reports
    // a spill and hands the recommendation to a 3B, when the operator would simply
    // run it at 8k — which is what Ollama defaults to anyway — and get a far better
    // model. So the search walks down from what a batched SIEM prompt wants to the
    // smallest window worth running, and the context SCORE below then reflects what
    // was actually achieved rather than what the model could do in principle.
    const ladder = [TARGET_CONTEXT_TOKENS, 16384, 8192, 4096].filter((c) => c <= m.contextTokens);
    const contexts = (ladder.length ? ladder : [Math.min(m.contextTokens, 4096)]);
    const sizeAt = (ctx: number) => {
      const fp = estimateFootprint({ modelSize: `${m.paramsB}B`, quantization: m.quantization, contextLength: ctx });
      return { fp, v: fitsHardware(fp, { gpuVramGb: hw.gpuVramGb, ramGb: hw.ramGb }), ctx };
    };
    // `contexts` is descending, so the first match is the LARGEST that qualifies.
    // Prefer the biggest window that fits in VRAM; failing that, the biggest that
    // fits in system RAM — a GPU-less host must not be walked down to 4k when it has
    // 32 GB of RAM to hold the cache. Failing both, size the cheapest configuration
    // so the rejection reason quotes the smallest footprint that still did not fit.
    let chosen = contexts.map(sizeAt).find((c) => c.v.placement === "gpu")
      ?? contexts.map(sizeAt).find((c) => c.v.fits)
      ?? sizeAt(contexts[contexts.length - 1]);
    const { fp: footprint, v: verdict, ctx: usableContext } = chosen;

    // MoE reads only its active experts per token, so speed follows activeParamsB
    // while memory follows paramsB.
    const bppRatio = footprint.weightsGb / m.paramsB;
    const activeWeightsGb = m.activeParamsB !== undefined ? m.activeParamsB * bppRatio : undefined;
    // On a CPU-spill placement the read goes over system RAM, not VRAM. With no
    // VRAM budget `bandwidth` is ALREADY the system-RAM figure, so this must not
    // re-key on hasGpu or the header and the per-model basis quote different
    // numbers for the same memory.
    const effBandwidth = verdict.placement === "cpu" && hasVramBudget
      ? cpuBandwidth(hw.cpuModel)
      : bandwidth;
    const speed = estimateTokensPerSec(footprint.weightsGb, effBandwidth, activeWeightsGb);

    const reasons: string[] = [];
    if (!verdict.fits) {
      reasons.push(verdict.reason);
      return { model: m, footprint, verdict, speed, score: null, subScores: null, usableContext, reasons,
        installed: installedTags.has(m.tag), enabled: enabledTags ? enabledTags.has(m.tag) : null };
    }

    const qualityScore = m.quality;
    const speedScore = rampScore(speed.tokensPerSec, FLOOR_TOKENS_PER_SEC, TARGET_TOKENS_PER_SEC);
    const contextScore = logRampScore(usableContext, CONTEXT_FLOOR_TOKENS, TARGET_CONTEXT_TOKENS);
    let score =
      qualityScore * SCORE_WEIGHTS.quality +
      speedScore * SCORE_WEIGHTS.speed +
      contextScore * SCORE_WEIGHTS.context;

    // The penalty is for FALLING BACK off a GPU that could not hold the model. On a
    // host with no VRAM budget, system RAM is not a degraded path — it is the only
    // path, and penalising every candidate equally just flattened the ranking and
    // made a 1B look competitive with a 14B.
    const tps = Math.round(speed.tokensPerSec);
    const clearsTarget = speed.tokensPerSec >= TARGET_TOKENS_PER_SEC;
    if (verdict.placement === "cpu" && hasVramBudget) {
      score *= CPU_SPILL_PENALTY;
      // Both this bullet and the speed bullet below are claims about the SAME
      // estimated token rate, so both are derived from it against the SAME named
      // threshold. The old text asserted a flat "too slow for the ingest path"
      // that consulted no number at all, and the very next line then reported
      // "fast enough that an analyst is not waiting" — one list, two verdicts,
      // neither labelled with what it was measured against.
      reasons.push(
        `Spills out of ${hw.gpuVramGb.toFixed(1)} GB VRAM into system RAM — needs ${footprint.totalGb.toFixed(1)} GB, `
        + `and only ${vramBudgetGb.toFixed(1)} GB of VRAM is available after the ${VRAM_RESERVE_GB} GB display reserve. `
        + `Score reduced ${Math.round((1 - CPU_SPILL_PENALTY) * 100)}% because a spilled model reads its weights over system RAM `
        + `instead of VRAM: ~${tps} tok/s here, against ${TARGET_TOKENS_PER_SEC} tok/s for interactive work`
        + (clearsTarget
            ? ` — it clears that bar, but it is a fraction of what this GPU would give if the model fitted.`
            : ` — below that bar, so it is too slow for the ingest path.`),
      );
    } else if (verdict.placement === "cpu") {
      // Deliberately NOT `verdict.reason`: aiModelFit phrases every non-GPU
      // placement as "too large for 0.0 GB VRAM (needs 3.2 GB)", which on a host
      // with no VRAM budget describes a constraint that does not exist.
      reasons.push(
        `Runs on CPU from system RAM — ${noUsableVram
          ? `this host's GPU reports no usable VRAM (${hw.gpuVramGb.toFixed(1)} GB detected), so`
          : "this host has no GPU, so"} CPU execution is the only path here, not a downgrade, `
        + `and no score penalty is applied for it. Needs ${footprint.totalGb.toFixed(1)} GB with `
        + `${verdict.headroomGb.toFixed(1)} GB of usable system RAM to spare.`,
      );
    } else {
      reasons.push(`Fits in VRAM at a ${(usableContext / 1024).toFixed(0)}k context with ${verdict.headroomGb.toFixed(1)} GB to spare.`);
    }
    reasons.push(`~${tps} tok/s generation, against a ${TARGET_TOKENS_PER_SEC} tok/s interactive target — ${clearsTarget ? "fast enough that an analyst is not waiting" : speed.tokensPerSec >= FLOOR_TOKENS_PER_SEC ? "usable but noticeably slow for interactive work" : "too slow for interactive use"}.`);
    reasons.push(usableContext < Math.min(m.contextTokens, TARGET_CONTEXT_TOKENS)
      ? `Sized at a ${(usableContext / 1024).toFixed(0)}k context — its native ${(m.contextTokens / 1024).toFixed(0)}k will not fit here, so a large batch of log lines would truncate.`
      : `${(usableContext / 1024).toFixed(0)}k context — ${usableContext >= TARGET_CONTEXT_TOKENS ? "holds a full batch of log lines" : "will truncate a large batch of log lines"}.`);
    reasons.push(m.siemNotes);

    return { model: m, footprint, verdict, speed, score, subScores: { quality: qualityScore, speed: speedScore, context: contextScore },
      usableContext, reasons, installed: installedTags.has(m.tag), enabled: enabledTags ? enabledTags.has(m.tag) : null };
  });

  const ranked = scored.filter((r) => r.score !== null).sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
  const rejected = scored.filter((r) => r.score === null)
    .sort((a, b) => a.footprint.totalGb - b.footprint.totalGb);

  return {
    hardware: { ...hw, bandwidth },
    best: ranked[0] ?? null,
    bestNotInstalled: ranked.find((r) => !r.installed) ?? null,
    ranked,
    rejected,
    weights: SCORE_WEIGHTS,
    estimatesAreConservative: bandwidth.fallback,
    noUsableVram,
    vramBudgetGb,
  };
}
