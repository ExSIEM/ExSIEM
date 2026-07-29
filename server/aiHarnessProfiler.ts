/**
 * AI Harness Hardware Profiler
 *
 * Wraps the existing hardwareDetector to add:
 *  - Spec-compliant tier classification (cpu_small → enterprise_large)
 *  - DB persistence to hardware_profiles table
 *  - 30-minute cache so the rest of the harness always has a fast answer
 *
 * #StumpIndustriesLLC;)
 */

import { detectHardware } from "./hardwareDetector";
import { db } from "./db";
import { hardwareProfiles } from "@shared/schema";
import { createChildLogger } from "./logger";
import os from "os";
import { statfs } from "fs/promises";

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
// Exported so tests can call directly without going through the full profiler.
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

let _cached: HarnessHardwareProfile | null = null;
let _cachedAt = 0;
const CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes

/**
 * Build a synthetic hardware profile for testing without touching real hardware.
 * Used by the hardware simulation test suite and the EXSIEM_MOCK_* env vars.
 */
export function buildMockProfile(opts: {
  gpuAvailable?: boolean;
  gpuVramGb?: number;
  gpuModel?: string;
  gpuVendor?: string;
  cudaAvailable?: boolean;
  multiGpu?: boolean;
  cpuCores?: number;
  ramGb?: number;
}): HarnessHardwareProfile {
  const gpuAvailable = opts.gpuAvailable ?? false;
  const gpuVramGb = opts.gpuVramGb ?? 0;
  const multiGpu = opts.multiGpu ?? false;
  return {
    hostname: "mock-host",
    osName: "linux x64",
    cpuModel: "Mock CPU",
    cpuCores: opts.cpuCores ?? 8,
    ramGb: opts.ramGb ?? 16,
    diskFreeGb: 100,
    gpuAvailable,
    gpuVendor: gpuAvailable ? (opts.gpuVendor ?? "NVIDIA") : null,
    gpuModel: gpuAvailable ? (opts.gpuModel ?? "Mock GPU") : null,
    gpuVramGb,
    cudaAvailable: opts.cudaAvailable ?? gpuAvailable,
    recommendedTier: classifyTier(gpuAvailable, gpuVramGb, multiGpu),
    detectedAt: new Date().toISOString(),
  };
}

export async function getHardwareProfile(forceRefresh = false): Promise<HarnessHardwareProfile> {
  // ── Test/override mode via env vars ─────────────────────────────────────
  // EXSIEM_HARDWARE_TIER_OVERRIDE=gpu_large  → inject a fake profile at that tier
  // EXSIEM_MOCK_GPU_VRAM_GB=40               → inject a fake GPU with N GB VRAM
  // EXSIEM_MOCK_GPU_COUNT=2                  → inject N GPUs (triggers multiGpu)
  const tierOverride = process.env.EXSIEM_HARDWARE_TIER_OVERRIDE as HardwareTier | undefined;
  const vramOverride = process.env.EXSIEM_MOCK_GPU_VRAM_GB
    ? parseFloat(process.env.EXSIEM_MOCK_GPU_VRAM_GB)
    : undefined;
  const gpuCountOverride = process.env.EXSIEM_MOCK_GPU_COUNT
    ? parseInt(process.env.EXSIEM_MOCK_GPU_COUNT, 10)
    : undefined;

  if (tierOverride || vramOverride !== undefined || gpuCountOverride !== undefined) {
    let mockProfile: HarnessHardwareProfile;
    if (tierOverride) {
      // Map tier name to a representative VRAM value
      const tierVram: Record<string, { vram: number; gpuAvailable: boolean }> = {
        cpu_small:       { vram: 0,   gpuAvailable: false },
        gpu_small:       { vram: 8,   gpuAvailable: true  },
        gpu_medium:      { vram: 16,  gpuAvailable: true  },
        gpu_large:       { vram: 40,  gpuAvailable: true  },
        enterprise_large:{ vram: 80,  gpuAvailable: true  },
        remote_managed:  { vram: 0,   gpuAvailable: false },
      };
      const t = tierVram[tierOverride] ?? tierVram.cpu_small;
      mockProfile = buildMockProfile({
        gpuAvailable: t.gpuAvailable,
        gpuVramGb: t.vram,
        gpuModel: t.gpuAvailable ? `Simulated GPU (${tierOverride})` : undefined,
        cudaAvailable: t.gpuAvailable,
        multiGpu: tierOverride === "enterprise_large",
      });
      // Force the tier directly — tier override takes absolute precedence
      mockProfile.recommendedTier = tierOverride;
    } else {
      const gpuCount = gpuCountOverride ?? 1;
      mockProfile = buildMockProfile({
        gpuAvailable: (vramOverride ?? 0) > 0,
        gpuVramGb: vramOverride ?? 0,
        multiGpu: gpuCount > 1,
        gpuModel: `Simulated GPU (${vramOverride}GB × ${gpuCount})`,
      });
    }
    _cached = mockProfile;
    _cachedAt = Date.now();
    return mockProfile;
  }
  // ────────────────────────────────────────────────────────────────────────

  if (!forceRefresh && _cached && Date.now() - _cachedAt < CACHE_TTL_MS) {
    return _cached;
  }

  try {
    const hw = await detectHardware();

    const primaryGpu = hw.gpus[0] ?? null;
    const totalVramGb = hw.gpus.reduce((sum, g) => sum + (Number.isFinite(g.vramMB) ? g.vramMB : 0) / 1024, 0);
    const multiGpu = hw.gpus.length > 1;
    const cudaAvailable = hw.gpus.some((g) => g.cudaSupport);

    // fs.statfs has been stable since Node 18.15; ExSIEM requires Node 22.
    // Sample / (data tier sits there for most installs) — for split-mount
    // installs, COLD_EXPORT_DIR's mount is what actually matters for the
    // model-cache decision below, but / is a reasonable signal.
    let diskFreeGb = 0;
    try {
      const probePath = process.env.COLD_EXPORT_DIR ?? "/";
      const fs = await statfs(probePath);
      diskFreeGb = Math.round((fs.bavail * fs.bsize / (1024 ** 3)) * 10) / 10;
    } catch {
      diskFreeGb = 0;
    }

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
    let fallbackDiskGb = 0;
    try {
      const fs = await statfs(process.env.COLD_EXPORT_DIR ?? "/");
      fallbackDiskGb = Math.round((fs.bavail * fs.bsize / (1024 ** 3)) * 10) / 10;
    } catch { /* keep 0 */ }
    const fallback: HarnessHardwareProfile = {
      hostname: os.hostname(),
      osName: process.platform,
      cpuModel: "Unknown",
      cpuCores: os.cpus().length,
      ramGb: Math.round((os.totalmem() / 1024 / 1024 / 1024) * 10) / 10,
      diskFreeGb: fallbackDiskGb,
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
