/**
 * How fast will a model generate on this box — computed, never benchmarked.
 *
 * Token GENERATION is memory-bandwidth-bound, not compute-bound: to produce one
 * token a dense model reads every one of its weights out of memory exactly once.
 * That gives a closed-form ceiling with no measurement involved:
 *
 *     tokens/sec ≈ (memory bandwidth × achievable fraction) ÷ bytes read per token
 *
 * so a 4.6 GB model on a card with 448 GB/s of bandwidth generates at roughly
 * 448 × 0.7 ÷ 4.6 ≈ 68 tok/s. That is the same physics a benchmark measures, which
 * is why the estimate lands close without ExSIEM ever running one — and running
 * one is not an option here anyway: a SIEM install must not spend minutes of the
 * operator's GPU on a timing loop before it will answer a question.
 *
 * WHAT THIS IS NOT. This is the DECODE ceiling for batch-1 generation. Prompt
 * ingestion (prefill) is compute-bound and much faster per token, and a heavily
 * loaded GPU will not reach the ceiling. Every figure returned carries the
 * bandwidth it used and where that number came from, so an operator can see
 * whether the estimate applies to their situation.
 *
 * The bandwidth table is published hardware specification, not a measurement:
 * memory bus width × memory clock, as the vendor states it. Where a card is not
 * listed the fallback is deliberately LOW — under-promising speed steers the
 * recommendation toward a smaller model, which is the safe direction.
 */

export interface BandwidthEstimate {
  /** Peak theoretical memory bandwidth, GB/s. */
  peakGBps: number;
  /** Fraction of peak a batch-1 decode loop actually sustains. */
  achievable: number;
  /** Effective bandwidth used for the token-rate estimate. */
  effectiveGBps: number;
  /** Where the number came from, so it can be checked. */
  basis: string;
  /** True when the device was not recognised and a conservative floor was used. */
  fallback: boolean;
}

/**
 * Published memory bandwidth by device, GB/s. Matched on a normalised substring of
 * the detected GPU name, longest pattern first so "rtx 4070 ti" does not match the
 * "rtx 4070" entry.
 */
const GPU_BANDWIDTH: Array<[RegExp, number, string]> = [
  // NVIDIA datacenter
  [/h200/i, 4800, "NVIDIA H200 (HBM3e)"],
  [/h100.*sxm|sxm.*h100/i, 3350, "NVIDIA H100 SXM (HBM3)"],
  [/h100/i, 2000, "NVIDIA H100 PCIe (HBM2e)"],
  [/a100.*80|80.*a100/i, 2039, "NVIDIA A100 80GB (HBM2e)"],
  [/a100/i, 1555, "NVIDIA A100 40GB (HBM2)"],
  [/l40s/i, 864, "NVIDIA L40S (GDDR6)"],
  [/l40/i, 864, "NVIDIA L40 (GDDR6)"],
  [/\bl4\b/i, 300, "NVIDIA L4 (GDDR6)"],
  [/a10g/i, 600, "NVIDIA A10G (GDDR6)"],
  [/\ba10\b/i, 600, "NVIDIA A10 (GDDR6)"],
  [/\bv100\b/i, 900, "NVIDIA V100 (HBM2)"],
  [/\bt4\b/i, 320, "NVIDIA T4 (GDDR6)"],
  // NVIDIA consumer — Ti/Super variants first
  [/rtx\s*50\s*90/i, 1792, "NVIDIA RTX 5090 (GDDR7)"],
  [/rtx\s*50\s*80/i, 960, "NVIDIA RTX 5080 (GDDR7)"],
  [/rtx\s*40\s*90/i, 1008, "NVIDIA RTX 4090 (GDDR6X)"],
  [/rtx\s*40\s*80\s*super/i, 736, "NVIDIA RTX 4080 Super (GDDR6X)"],
  [/rtx\s*40\s*80/i, 717, "NVIDIA RTX 4080 (GDDR6X)"],
  [/rtx\s*40\s*70\s*ti\s*super/i, 672, "NVIDIA RTX 4070 Ti Super (GDDR6X)"],
  [/rtx\s*40\s*70\s*ti/i, 504, "NVIDIA RTX 4070 Ti (GDDR6X)"],
  [/rtx\s*40\s*70\s*super/i, 504, "NVIDIA RTX 4070 Super (GDDR6X)"],
  [/rtx\s*40\s*70/i, 504, "NVIDIA RTX 4070 (GDDR6X)"],
  [/rtx\s*40\s*60\s*ti/i, 288, "NVIDIA RTX 4060 Ti (GDDR6)"],
  [/rtx\s*40\s*60/i, 272, "NVIDIA RTX 4060 (GDDR6)"],
  [/rtx\s*30\s*90/i, 936, "NVIDIA RTX 3090 (GDDR6X)"],
  [/rtx\s*30\s*80\s*ti/i, 912, "NVIDIA RTX 3080 Ti (GDDR6X)"],
  [/rtx\s*30\s*80/i, 760, "NVIDIA RTX 3080 (GDDR6X)"],
  [/rtx\s*30\s*70/i, 448, "NVIDIA RTX 3070 (GDDR6)"],
  [/rtx\s*30\s*60\s*ti/i, 448, "NVIDIA RTX 3060 Ti (GDDR6)"],
  [/rtx\s*30\s*60/i, 360, "NVIDIA RTX 3060 (GDDR6)"],
  [/rtx\s*20\s*80\s*ti/i, 616, "NVIDIA RTX 2080 Ti (GDDR6)"],
  [/rtx\s*a6000/i, 768, "NVIDIA RTX A6000 (GDDR6)"],
  [/rtx\s*a5000/i, 768, "NVIDIA RTX A5000 (GDDR6)"],
  [/rtx\s*a4000/i, 448, "NVIDIA RTX A4000 (GDDR6)"],
  // AMD
  [/mi300x/i, 5300, "AMD MI300X (HBM3)"],
  [/mi250/i, 3200, "AMD MI250 (HBM2e)"],
  [/mi210/i, 1600, "AMD MI210 (HBM2e)"],
  [/7900\s*xtx/i, 960, "AMD RX 7900 XTX (GDDR6)"],
  [/7900\s*xt/i, 800, "AMD RX 7900 XT (GDDR6)"],
  [/7800\s*xt/i, 624, "AMD RX 7800 XT (GDDR6)"],
  [/6900\s*xt/i, 512, "AMD RX 6900 XT (GDDR6)"],
  // Apple Silicon — unified memory, so this is the CPU bandwidth too
  [/m4\s*max/i, 546, "Apple M4 Max (unified LPDDR5X)"],
  [/m4\s*pro/i, 273, "Apple M4 Pro (unified LPDDR5X)"],
  [/\bm4\b/i, 120, "Apple M4 (unified LPDDR5X)"],
  [/m3\s*ultra/i, 800, "Apple M3 Ultra (unified LPDDR5)"],
  [/m3\s*max/i, 400, "Apple M3 Max (unified LPDDR5)"],
  [/m3\s*pro/i, 150, "Apple M3 Pro (unified LPDDR5)"],
  [/\bm3\b/i, 100, "Apple M3 (unified LPDDR5)"],
  [/m2\s*ultra/i, 800, "Apple M2 Ultra (unified LPDDR5)"],
  [/m2\s*max/i, 400, "Apple M2 Max (unified LPDDR5)"],
  [/m2\s*pro/i, 200, "Apple M2 Pro (unified LPDDR5)"],
  [/\bm2\b/i, 100, "Apple M2 (unified LPDDR5)"],
  [/m1\s*ultra/i, 800, "Apple M1 Ultra (unified LPDDR5)"],
  [/m1\s*max/i, 400, "Apple M1 Max (unified LPDDR5)"],
  [/m1\s*pro/i, 200, "Apple M1 Pro (unified LPDDR5)"],
  [/\bm1\b/i, 68, "Apple M1 (unified LPDDR4X)"],
];

/**
 * A batch-1 decode loop does not reach peak bandwidth: it stalls on dependent
 * reads and cannot keep every channel saturated. ~70% on a discrete GPU and ~50%
 * on a CPU are the commonly reported sustained fractions. These are the only two
 * fudge factors in the model, and they are named rather than buried.
 */
export const GPU_ACHIEVABLE_FRACTION = 0.7;
export const CPU_ACHIEVABLE_FRACTION = 0.5;

/** Unrecognised discrete GPU. Deliberately low — see the header. */
const UNKNOWN_GPU_GBPS = 200;
/** Dual-channel DDR4-3200, the floor for a server that is not new. */
const UNKNOWN_CPU_GBPS = 50;

export function gpuBandwidth(gpuName: string | null | undefined, vendor?: string): BandwidthEstimate {
  const name = String(gpuName ?? "");
  for (const [rx, peak, basis] of GPU_BANDWIDTH) {
    if (rx.test(name)) {
      return {
        peakGBps: peak, achievable: GPU_ACHIEVABLE_FRACTION,
        effectiveGBps: peak * GPU_ACHIEVABLE_FRACTION,
        basis: `${basis} — published memory bandwidth ${peak} GB/s × ${GPU_ACHIEVABLE_FRACTION} sustained`,
        fallback: false,
      };
    }
  }
  return {
    peakGBps: UNKNOWN_GPU_GBPS, achievable: GPU_ACHIEVABLE_FRACTION,
    effectiveGBps: UNKNOWN_GPU_GBPS * GPU_ACHIEVABLE_FRACTION,
    basis: `GPU "${name || "unknown"}"${vendor ? ` (${vendor})` : ""} is not in the bandwidth table — `
      + `assumed a conservative ${UNKNOWN_GPU_GBPS} GB/s, which under-states speed rather than over-stating it`,
    fallback: true,
  };
}

export function cpuBandwidth(cpuModel?: string | null): BandwidthEstimate {
  // Apple Silicon is unified memory: the CPU sees the same bandwidth the GPU does,
  // which is why a Mac runs local models far better than its core count suggests.
  const apple = /\bm[1-4]\b/i.test(String(cpuModel ?? ""));
  if (apple) {
    const bw = gpuBandwidth(cpuModel);
    if (!bw.fallback) {
      return { ...bw, achievable: CPU_ACHIEVABLE_FRACTION,
        effectiveGBps: bw.peakGBps * CPU_ACHIEVABLE_FRACTION,
        basis: `${bw.basis.split(" — ")[0]} — unified memory, ${bw.peakGBps} GB/s × ${CPU_ACHIEVABLE_FRACTION} sustained on CPU` };
    }
  }
  return {
    peakGBps: UNKNOWN_CPU_GBPS, achievable: CPU_ACHIEVABLE_FRACTION,
    effectiveGBps: UNKNOWN_CPU_GBPS * CPU_ACHIEVABLE_FRACTION,
    basis: `system RAM bandwidth is not detectable from software — assumed dual-channel DDR4-3200 `
      + `(${UNKNOWN_CPU_GBPS} GB/s) × ${CPU_ACHIEVABLE_FRACTION} sustained`,
    fallback: true,
  };
}
