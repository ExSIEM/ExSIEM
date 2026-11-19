import { execSync } from 'child_process';
import os from 'os';
import { createChildLogger } from './logger';

const log = createChildLogger('hardware-detector');

export interface CpuInfo {
  model: string;
  cores: number;     // physical cores
  threads: number;   // logical (hyperthreaded)
  frequencyMHz: number;
  architecture: string;
}

export interface GpuInfo {
  index: number;
  name: string;
  vendor: 'nvidia' | 'amd' | 'apple' | 'intel' | 'unknown';
  vramMB: number;
  cudaSupport: boolean;
  rocmSupport: boolean;
  metalSupport: boolean;
  driverVersion?: string;
}

export interface HardwareInfo {
  cpu: CpuInfo;
  gpus: GpuInfo[];
  ramMB: number;
  platform: string;
  arch: string;
  hasGpu: boolean;
  hasNvidiaGpu: boolean;
  hasAmdGpu: boolean;
  hasAppleSilicon: boolean;
  recommendedAiBackend: 'cuda' | 'rocm' | 'metal' | 'cpu';
  detectedAt: string;
}

let _cache: HardwareInfo | null = null;

function run(cmd: string, timeoutMs = 6000): string {
  try {
    return execSync(cmd, {
      timeout: timeoutMs,
      stdio: ['pipe', 'pipe', 'pipe'],
    }).toString().trim();
  } catch {
    return '';
  }
}

function detectCpu(): CpuInfo {
  const cpus = os.cpus();
  const threads = cpus.length;
  const frequencyMHz = Math.round(cpus[0]?.speed || 0);

  // os.cpus()[0].model works cross-platform but may be padded on Linux
  let model = cpus[0]?.model?.replace(/\s+/g, ' ').trim() || 'Unknown CPU';

  // Linux: /proc/cpuinfo, then DMI fallback (works in VMs where /proc shows "unknown")
  if (process.platform === 'linux') {
    const m = run("grep -m 1 'model name' /proc/cpuinfo | cut -d: -f2");
    const trimmed = m.trim();
    if (trimmed && trimmed.toLowerCase() !== 'unknown') {
      model = trimmed;
    } else {
      // Try DMI/BIOS processor name (requires root-free /sys on some kernels)
      const dmi = run('cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null');
      if (dmi && dmi.toLowerCase() !== 'unknown') {
        model = `${dmi} (virtual)`;
      } else {
        // Last resort: use the os.cpus() model if it's more informative
        const osCpuModel = (cpus[0]?.model || '').trim();
        if (osCpuModel && osCpuModel.toLowerCase() !== 'unknown') model = osCpuModel;
      }
    }
  } else if (process.platform === 'darwin') {
    const m = run('sysctl -n machdep.cpu.brand_string 2>/dev/null');
    if (m) model = m;
  }

  // Physical core count (unique socket IDs × cores-per-socket)
  let cores = threads;
  if (process.platform === 'linux') {
    const physCores = run("grep -m 1 'cpu cores' /proc/cpuinfo | awk -F: '{print $2}'");
    // Count unique physical sockets, not total lines
    const sockets = parseInt(run("grep '^physical id' /proc/cpuinfo | sort -u | wc -l") || '1');
    const pc = parseInt(physCores);
    if (!isNaN(pc) && pc > 0) cores = pc * Math.max(1, sockets);
    else cores = threads; // fallback: logical = physical on this system
  } else if (process.platform === 'darwin') {
    const c = run('sysctl -n hw.physicalcpu 2>/dev/null');
    if (c && !isNaN(parseInt(c))) cores = parseInt(c);
  }

  return { model, cores, threads, frequencyMHz, architecture: os.arch() };
}

function detectNvidiaGpus(): GpuInfo[] {
  const out = run(
    'nvidia-smi --query-gpu=index,name,memory.total,driver_version --format=csv,noheader,nounits'
  );
  if (!out) return [];

  return out.split('\n').filter(Boolean).map(line => {
    const [idx, name, vram, driver] = line.split(',').map(s => s.trim());
    return {
      index: parseInt(idx || '0'),
      name: name || 'NVIDIA GPU',
      vendor: 'nvidia' as const,
      vramMB: parseInt(vram || '0'),
      cudaSupport: true,
      rocmSupport: false,
      metalSupport: false,
      driverVersion: driver,
    };
  });
}

function detectAmdGpus(): GpuInfo[] {
  // Try rocm-smi JSON output
  const rocmOut = run('rocm-smi --showproductname --showmeminfo vram --json 2>/dev/null', 8000);
  if (rocmOut) {
    try {
      const data = JSON.parse(rocmOut);
      const cards = Object.entries(data).filter(([k]) => /^card\d/.test(k));
      if (cards.length > 0) {
        return cards.map(([, v]: [string, any], i) => ({
          index: i,
          name: v['Card series'] || v['Card model'] || v['GPU model'] || 'AMD GPU',
          vendor: 'amd' as const,
          vramMB: Math.round(parseInt(v['VRAM Total Memory (B)'] || '0') / 1048576),
          cudaSupport: false,
          rocmSupport: true,
          metalSupport: false,
        }));
      }
    } catch { /* fall through to lspci */ }
  }

  // Fallback: lspci
  const lspci = run("lspci 2>/dev/null | grep -iE '(VGA|3D|Display).*AMD|AMD.*ATI'");
  if (!lspci) return [];
  return lspci.split('\n').filter(Boolean).map((line, i) => ({
    index: i,
    name: line.split(':').slice(2).join(':').trim() || 'AMD GPU',
    vendor: 'amd' as const,
    vramMB: 0,
    cudaSupport: false,
    rocmSupport: true,
    metalSupport: false,
  }));
}

function detectAppleGpus(): GpuInfo[] {
  if (process.platform !== 'darwin') return [];

  // Only Apple Silicon has integrated GPU with Metal + unified memory for AI
  const chip = run('sysctl -n machdep.cpu.brand_string 2>/dev/null');
  const isAppleSilicon = chip.startsWith('Apple') || os.arch() === 'arm64';
  if (!isAppleSilicon) return [];

  const gpuOut = run('system_profiler SPDisplaysDataType 2>/dev/null');
  const chipMatch = gpuOut.match(/Chipset Model:\s*(.+)/);
  const name = chipMatch?.[1]?.trim() || chip || 'Apple Silicon GPU';

  // Apple Silicon uses unified memory — VRAM = total RAM
  const vramMB = Math.round(os.totalmem() / 1048576);

  return [{
    index: 0,
    name,
    vendor: 'apple' as const,
    vramMB,
    cudaSupport: false,
    rocmSupport: false,
    metalSupport: true,
  }];
}

/**
 * Is this `lspci` line an INTEGRATED Intel GPU?
 *
 * This is the question `hasGpu` turns on, and getting it wrong is not cosmetic.
 * An integrated GPU has no VRAM of its own, so it is reported with `vramMB: 0`;
 * `hasGpu` then reads true while `gpuVramGb` is 0, and every consumer that
 * branches on `hasGpu` alone — localAiDiscovery writes `gpuAccelerated: true` and
 * `gpuLayers: -1` (offload EVERY layer) for a model it could not size — makes a
 * claim about acceleration that does not exist on the box.
 *
 * The old filter was a three-name list: /HD Graphics|UHD Graphics|Iris Pro
 * Graphics/. It was written against Intel's pre-2017 naming and never updated, so
 * it missed every integrated part since:
 *
 *   Intel Corporation Alder Lake-UP3 GT2 [Iris Xe Graphics]   ← the i7-1255U this
 *   Intel Corporation TigerLake-LP GT2 [Iris Xe Graphics]        report came from
 *   Intel Corporation Iris Plus Graphics 640
 *   Intel Corporation Meteor Lake-P [Intel Graphics]
 *
 * All four were reported as DISCRETE accelerators with 0 MB of VRAM.
 *
 * Two independent signals, because either alone is brittle:
 *   - the PCI address. Intel's integrated graphics are a function of the root
 *     complex and always enumerate at 00:02.x; a discrete Arc board sits on its
 *     own bus (03:00.0). This is a fact about the hardware, not a marketing
 *     string, so it does not go stale when Intel renames the product line.
 *   - the product name, kept as a fallback for output that has no BDF prefix, and
 *     widened to the families the old list missed. Intel's DISCRETE line is named
 *     DG1/DG2/Arc/Iris Xe MAX/Data Center GPU — matched first so that
 *     "Iris Xe MAX" (discrete) is never confused with "Iris Xe" (integrated).
 */
export function isIntegratedIntelGpu(lspciLine: string): boolean {
  const line = String(lspciLine ?? "");

  // The PCI address DECIDES when lspci gave one, and it decides before any name
  // is read. Panther Lake's integrated graphics are Arc-branded ("[Intel Arc
  // Graphics]") and Iris Xe MAX (DG1) is a discrete card whose name contains the
  // integrated "Iris Xe Graphics" substring — the two families cannot be told
  // apart by name at all, and the address tells them apart exactly.
  const bdf = /^(?:[0-9a-f]{4}:)?([0-9a-f]{2}):([0-9a-f]{2})\.[0-9a-f]/i.exec(line.trim());
  if (bdf) return parseInt(bdf[1], 16) === 0 && parseInt(bdf[2], 16) === 2;

  // No address in the line (lspci -mm forms, wrappers). Fall back to names, with
  // the DISCRETE families checked first for the Iris-Xe-MAX reason above.
  if (/\bDG[12]\b|\bArc\s+A\d/i.test(line)) return false;
  if (/Iris Xe MAX|Data Center GPU|\bFlex\s+\d|\bMax\s+1\d{3}\b/i.test(line)) return false;
  return /HD Graphics|UHD Graphics|Iris\s+(?:Pro|Plus|Xe)|\[Intel Graphics\]|Integrated Graphics|Graphics Controller/i.test(line);
}

/**
 * The Intel GPUs in a block of `lspci` output — DISCRETE ones only.
 *
 * Separated from the shell call so the filtering can be exercised against real
 * lspci text. The old code ended with
 * `const toReport = discrete.length > 0 ? discrete : lines`, which reported the
 * integrated adapter anyway whenever it was the only Intel device present —
 * precisely the case this has to return nothing for. An integrated-only box has
 * no GPU for inference purposes, and saying so is what keeps `hasGpu` false.
 */
export function intelGpusFrom(lspciOutput: string): GpuInfo[] {
  const lines = String(lspciOutput ?? '').split('\n').filter(Boolean);
  const toReport = lines.filter(l => !isIntegratedIntelGpu(l));

  return toReport.map((line, i) => ({
    index: i,
    name: line.split(':').slice(2).join(':').trim() || 'Intel GPU',
    vendor: 'intel' as const,
    vramMB: 0,
    cudaSupport: false,
    rocmSupport: false,
    metalSupport: false,
  }));
}

function detectIntelGpus(): GpuInfo[] {
  return intelGpusFrom(run("lspci 2>/dev/null | grep -iE '(VGA|3D|Display).*Intel'"));
}

export function detectHardware(): HardwareInfo {
  if (_cache) return _cache;

  const cpu = detectCpu();
  const ramMB = Math.round(os.totalmem() / 1048576);

  const nvidiaGpus = detectNvidiaGpus();
  const amdGpus    = detectAmdGpus();
  const appleGpus  = detectAppleGpus();
  const intelGpus  = detectIntelGpus();

  // Re-index across all vendors
  const gpus: GpuInfo[] = [...nvidiaGpus, ...amdGpus, ...appleGpus, ...intelGpus]
    .map((g, i) => ({ ...g, index: i }));

  const hasNvidiaGpu    = nvidiaGpus.length > 0;
  const hasAmdGpu       = amdGpus.length > 0;
  const hasAppleSilicon = appleGpus.some(g => g.metalSupport);

  const recommendedAiBackend: HardwareInfo['recommendedAiBackend'] =
    hasNvidiaGpu    ? 'cuda'  :
    hasAmdGpu       ? 'rocm'  :
    hasAppleSilicon ? 'metal' : 'cpu';

  _cache = {
    cpu,
    gpus,
    ramMB,
    platform: os.platform(),
    arch: os.arch(),
    hasGpu: gpus.length > 0,
    hasNvidiaGpu,
    hasAmdGpu,
    hasAppleSilicon,
    recommendedAiBackend,
    detectedAt: new Date().toISOString(),
  };

  log.info('Hardware detected', {
    cpu: `${cpu.model} (${cpu.cores}c/${cpu.threads}t @ ${cpu.frequencyMHz}MHz)`,
    ramGB: (ramMB / 1024).toFixed(1),
    gpus: gpus.length
      ? gpus.map(g => `${g.name} ${g.vramMB ? g.vramMB + 'MB' : '(shared)'}`)
      : ['none'],
    backend: recommendedAiBackend,
  });

  return _cache;
}

/** Call when hardware changes (e.g. after GPU driver install) */
export function invalidateHardwareCache(): void {
  _cache = null;
}
