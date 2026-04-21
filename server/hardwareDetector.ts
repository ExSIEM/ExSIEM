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

function detectIntelGpus(): GpuInfo[] {
  // Only detect discrete Intel Arc / Iris Xe — skip integrated if no dedicated GPU
  const lspci = run("lspci 2>/dev/null | grep -iE '(VGA|3D|Display).*Intel'");
  if (!lspci) return [];

  // Filter out Intel HD/UHD integrated graphics (not useful for AI) unless no other GPU
  const integrated = /HD Graphics|UHD Graphics|Iris Pro Graphics/i;
  const lines = lspci.split('\n').filter(Boolean);
  const discrete = lines.filter(l => !integrated.test(l));
  const toReport = discrete.length > 0 ? discrete : lines;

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
