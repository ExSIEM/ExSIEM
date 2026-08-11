/**
 * The hardware tier scale — pure, and deliberately free of any database import.
 *
 * These four things (the tier names, their order, the index lookup, and the VRAM
 * classifier) are the shared vocabulary that model selection speaks:
 * aiModelProvider.getModelsForTask compares `tierIndex(model.tier)` against
 * `tierIndex(hostTier)`, so a model's tier and a machine's tier are two readings
 * of ONE scale.
 *
 * They used to live in aiHarnessProfiler, which imports `./db` for profile
 * persistence — so anything wanting to reason about the scale had to provision a
 * database to do it, including the pure sizing tests and aiModelFit. Splitting
 * the scale out costs nothing (these are total functions over numbers) and lets
 * the two sides of the comparison be checked against each other without a DB.
 *
 * aiHarnessProfiler re-exports all four, so every existing import keeps working.
 */

export type HardwareTier =
  | "cpu_small"
  | "gpu_small"
  | "gpu_medium"
  | "gpu_large"
  | "enterprise_large"
  | "remote_managed";

/** Ascending capability. `remote_managed` sits at the top: a cloud API is
 *  reachable regardless of local hardware, which is why getModelsForTask exempts
 *  it from the hardware bound. */
export const TIER_ORDER: HardwareTier[] = [
  "cpu_small",
  "gpu_small",
  "gpu_medium",
  "gpu_large",
  "enterprise_large",
  "remote_managed",
];

export function tierIndex(tier: string): number {
  const idx = TIER_ORDER.indexOf(tier as HardwareTier);
  return idx === -1 ? TIER_ORDER.length : idx;
}

/**
 * VRAM that is not the model's to take: display output, driver allocations, and
 * the framework's own bookkeeping outside the weight/KV/activation budget.
 *
 * Shared deliberately. aiModelFit uses it twice — once to decide whether a
 * footprint fits a given card, and once to decide which tier a footprint belongs
 * to — and those two uses have to agree. When the reserve was applied only to the
 * fit check, a 6.5 GB model was placed at `gpu_small` while the smallest
 * `gpu_small` machine (6 GB) had just 5.5 GB usable, so a model could be routed
 * to a tier that by construction could not hold it.
 */
export const VRAM_RESERVE_GB = 0.5;

/**
 * Classify a MACHINE from its GPU situation.
 *
 * The boundaries here are the same numbers aiModelFit.tierForFootprint uses to
 * place a MODEL. That is load-bearing rather than coincidental: if the two drift
 * apart, a model marked `gpu_small` stops fitting a machine classified
 * `gpu_small` while both sides still look self-consistent. tests/ai-model-fit
 * pins the agreement by probing this function as the oracle.
 */
export function classifyTier(
  gpuAvailable: boolean,
  gpuVramGb: number,
  multiGpu: boolean
): HardwareTier {
  if (!gpuAvailable) return "cpu_small";
  if (multiGpu || gpuVramGb > 55) return "enterprise_large";
  if (gpuVramGb >= 25) return "gpu_large";
  if (gpuVramGb >= 13) return "gpu_medium";
  if (gpuVramGb >= 6) return "gpu_small";
  return "cpu_small";
}
