/**
 * AI Harness Hardware Profiler
 *
 * Wraps the existing hardwareDetector to add:
 *  - Spec-compliant tier classification (cpu_small → enterprise_large)
 *  - DB persistence to hardware_profiles table
 *  - 30-minute cache so the rest of the harness always has a fast answer
 */

import { detectHardware } from "./hardwareDetector";
import { db } from "./db";
import { hardwareProfiles } from "@shared/schema";
import { createChildLogger } from "./logger";
import os from "os";

const log = createChildLogger("ai-harness-profiler");

export type HardwareTier =
  | "cpu_small"
  | "gpu_small"
  | "gpu_medium"
  | "gpu_large"
  | "enterprise_large"
  | "remote_managed";

export interface HarnessHardwareProfile {
  hostname: string;
  osName: string;
  cpuModel: string;
  cpuCores: number;
  ramGb: number;
  diskFreeGb: number;
  gpuAvailable: boolean;
  gpuVendor: string | null;
  gpuModel: string | null;
  gpuVramGb: number;
  cudaAvailable: boolean;
  recommendedTier: HardwareTier;
  detectedAt: string;
}

// Tier thresholds matching spec section 8.3
function classifyTier(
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

let _cached: HarnessHardwareProfile | null = null;
let _cachedAt = 0;
const CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes

export async function getHardwareProfile(forceRefresh = false): Promise<HarnessHardwareProfile> {
  if (!forceRefresh && _cached && Date.now() - _cachedAt < CACHE_TTL_MS) {
    return _cached;
  }

  try {
    const hw = await detectHardware();

    const primaryGpu = hw.gpus[0] ?? null;
    const totalVramGb = hw.gpus.reduce((sum, g) => sum + g.vramMB / 1024, 0);
    const multiGpu = hw.gpus.length > 1;
    const cudaAvailable = hw.gpus.some((g) => g.cudaSupport);

    const diskFreeGb = (() => {
      try {
        // os.freemem is RAM — use a rough disk estimate from os
        // (exact disk free requires fs.statfs which isn't in older Node versions)
        return 0;
      } catch {
        return 0;
      }
    })();

    const profile: HarnessHardwareProfile = {
      hostname: os.hostname(),
      osName: `${hw.platform} ${hw.arch}`,
      cpuModel: hw.cpu.model,
      cpuCores: hw.cpu.cores,
      ramGb: Math.round((hw.ramMB / 1024) * 10) / 10,
      diskFreeGb,
      gpuAvailable: hw.hasGpu,
      gpuVendor: primaryGpu?.vendor ?? null,
      gpuModel: primaryGpu?.name ?? null,
      gpuVramGb: Math.round(totalVramGb * 10) / 10,
      cudaAvailable,
      recommendedTier: classifyTier(hw.hasGpu, totalVramGb, multiGpu),
      detectedAt: new Date().toISOString(),
    };

    _cached = profile;
    _cachedAt = Date.now();

    // Persist asynchronously — don't block the caller
    saveHardwareProfile(profile).catch((err) =>
      log.warn("Failed to persist hardware profile", {
        error: err instanceof Error ? err.message : String(err),
      })
    );

    return profile;
  } catch (err) {
    log.error("Hardware detection failed", {
      error: err instanceof Error ? err.message : String(err),
    });
    // Return a safe default so the rest of the harness doesn't crash
    const fallback: HarnessHardwareProfile = {
      hostname: os.hostname(),
      osName: process.platform,
      cpuModel: "Unknown",
      cpuCores: os.cpus().length,
      ramGb: Math.round((os.totalmem() / 1024 / 1024 / 1024) * 10) / 10,
      diskFreeGb: 0,
      gpuAvailable: false,
      gpuVendor: null,
      gpuModel: null,
      gpuVramGb: 0,
      cudaAvailable: false,
      recommendedTier: "remote_managed",
      detectedAt: new Date().toISOString(),
    };
    _cached = fallback;
    _cachedAt = Date.now();
    return fallback;
  }
}

export async function saveHardwareProfile(profile: HarnessHardwareProfile): Promise<void> {
  await db.insert(hardwareProfiles).values({
    hostname: profile.hostname,
    osName: profile.osName,
    cpuModel: profile.cpuModel,
    cpuCores: profile.cpuCores,
    ramGb: profile.ramGb,
    diskFreeGb: profile.diskFreeGb,
    gpuAvailable: profile.gpuAvailable,
    gpuVendor: profile.gpuVendor ?? undefined,
    gpuModel: profile.gpuModel ?? undefined,
    gpuVramGb: profile.gpuVramGb,
    cudaAvailable: profile.cudaAvailable,
    recommendedTier: profile.recommendedTier,
  });
}

export function invalidateHardwareCache(): void {
  _cached = null;
  _cachedAt = 0;
}

// Tier ordering for comparisons (lower index = smaller/cheaper)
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
