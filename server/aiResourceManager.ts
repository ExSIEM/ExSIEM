/**
 * AI Resource Manager — Adaptive Tier Engine
 *
 * Monitors live EPS and AI processing latency, then automatically promotes or
 * demotes the active AI analysis tier so the system always uses the lightest
 * resource that can keep up with the current load.
 *
 * ┌────────────┬──────────────────────────────────────────────────────────┐
 * │ Tier       │ Description                                              │
 * ├────────────┼──────────────────────────────────────────────────────────┤
 * │ RULE_BASED │ Fast regex matching only — zero LLM calls. Used when     │
 * │            │ no AI models are configured or system is overloaded.     │
 * ├────────────┼──────────────────────────────────────────────────────────┤
 * │ CPU        │ CPU-capable models (Ollama/CPU, small local LLMs,        │
 * │            │ cloud APIs). Good up to ~50K EPS with fast models.       │
 * ├────────────┼──────────────────────────────────────────────────────────┤
 * │ GPU_PREF   │ GPU models preferred, CPU fallback if GPU unavailable.   │
 * │            │ Auto-activates above 50K EPS or 3s AI latency.          │
 * ├────────────┼──────────────────────────────────────────────────────────┤
 * │ GPU_FORCED │ All analysis routed to GPU models only. CPU models        │
 * │            │ ignored. Use when maximum analysis quality is required.  │
 * └────────────┴──────────────────────────────────────────────────────────┘
 *
 * Override modes (set via API or UI):
 *   "auto"       — Adaptive (default). Auto-escalates based on load.
 *   "cpu_only"   — Always CPU models, never GPU (cost-sensitive deployments).
 *   "gpu_always" — Always GPU models for everything (maximum quality).
 *   "rule_based" — Disable LLM analysis entirely (maximum throughput).
 *
 * System alerts emitted:
 *   WARNING  — EPS approaching CPU limits; GPU model recommended.
 *   CRITICAL — EPS exceeds CPU capacity; GPU required for reliable analysis.
 *   INFO     — Tier promoted/demoted automatically.
 *   RESOLVED — Alert condition cleared.
 *
 * #StumpIndustriesLLC;)
 */

import { EventEmitter } from "events";
import { createChildLogger } from "./logger";
const rmLog = createChildLogger("rm");
import { batchLogWriter } from "./batchLogWriter";
import { storage } from "./storage";

// ── Tier definitions ────────────────────────────────────────────────────────

export type AITier = "rule_based" | "cpu" | "gpu_preferred" | "gpu_forced";
export type AIMode = "auto" | "cpu_only" | "gpu_always" | "rule_based";

const TIER_ORDER: AITier[] = ["rule_based", "cpu", "gpu_preferred", "gpu_forced"];

// ── EPS escalation thresholds ───────────────────────────────────────────────

const EPS_CPU_WARN    = 30_000;   // WARN: approaching CPU limits
const EPS_GPU_PROMOTE = 50_000;   // Auto-promote to GPU_PREFERRED
const EPS_GPU_FORCE   = 200_000;  // Auto-promote to GPU_FORCED

const LATENCY_WARN_MS    = 3_000;  // AI latency WARN threshold
const LATENCY_GPU_PROMOTE_MS = 5_000;  // Latency forces GPU_PREFERRED
const LATENCY_GPU_FORCE_MS  = 10_000; // Latency forces GPU_FORCED

const HYSTERESIS_SECONDS = 60; // Must stay below threshold for 60s before demoting

// ── System alert types ──────────────────────────────────────────────────────

export type AlertSeverity = "info" | "warning" | "critical" | "resolved";

export interface SystemAlert {
  id: string;
  severity: AlertSeverity;
  title: string;
  message: string;
  action?: string;
  timestamp: Date;
  resolved: boolean;
  resolvedAt?: Date;
}

// ── Resource manager state ──────────────────────────────────────────────────

interface ResourceState {
  tier: AITier;
  mode: AIMode;
  currentEps: number;
  peakEps: number;
  avgAiLatencyMs: number;
  hasGpuModels: boolean;
  hasCpuModels: boolean;
  gpuModelCount: number;
  cpuModelCount: number;
  tierChangedAt: Date;
  belowThresholdSince: number | null; // timestamp for hysteresis
  lastGpuCheck: number;
}

class AIResourceManager extends EventEmitter {
  private static instance: AIResourceManager;

  private state: ResourceState = {
    tier: "cpu",
    mode: "auto",
    currentEps: 0,
    peakEps: 0,
    avgAiLatencyMs: 0,
    hasGpuModels: false,
    hasCpuModels: false,
    gpuModelCount: 0,
    cpuModelCount: 0,
    tierChangedAt: new Date(),
    belowThresholdSince: null,
    lastGpuCheck: 0,
  };

  private alerts: Map<string, SystemAlert> = new Map();
  private aiLatencies: number[] = [];
  private evaluateTimer: NodeJS.Timeout | null = null;
  private modelCheckTimer: NodeJS.Timeout | null = null;

  static getInstance(): AIResourceManager {
    if (!AIResourceManager.instance) {
      AIResourceManager.instance = new AIResourceManager();
    }
    return AIResourceManager.instance;
  }

  start(): void {
    // Evaluate tier every 5 seconds
    this.evaluateTimer = setInterval(() => {
      this.evaluate().catch(e => rmLog.error(`Evaluate error: ${(e as any)?.message ?? String(e)}`, { stack: (e as any)?.stack }));
    }, 5_000);
    if (this.evaluateTimer.unref) this.evaluateTimer.unref();

    // Refresh GPU/CPU model counts every 30 seconds
    this.modelCheckTimer = setInterval(() => {
      this.refreshModelCounts().catch(e => rmLog.error(`Model refresh error: ${(e as any)?.message ?? String(e)}`, { stack: (e as any)?.stack }));
    }, 30_000);
    if (this.modelCheckTimer.unref) this.modelCheckTimer.unref();

    // Initial model refresh
    this.refreshModelCounts().catch(() => {});
    rmLog.info("[AIResourceManager] Started — mode=auto, initial tier=cpu");
  }

  stop(): void {
    if (this.evaluateTimer) clearInterval(this.evaluateTimer);
    if (this.modelCheckTimer) clearInterval(this.modelCheckTimer);
  }

  // ── Public API ────────────────────────────────────────────────────────────

  /** Set the override mode. "auto" resumes adaptive tier selection. */
  setMode(mode: AIMode): void {
    const prev = this.state.mode;
    this.state.mode = mode;
    rmLog.info(`[AIResourceManager] Mode changed: ${prev} → ${mode}`);
    this.resolveAlert("mode-override");
    // Re-evaluation is deliberately not awaited (the mode is already set); a
    // failure must be logged, not become an unhandled rejection.
    void this.evaluate().catch((e: any) => rmLog.warn(`[AIResourceManager] evaluate after setMode failed: ${e?.message ?? String(e)}`));
    this.emit("modeChanged", { mode, tier: this.state.tier });
  }

  /** Record an AI inference latency measurement (call from AI load balancer) */
  recordLatency(latencyMs: number): void {
    this.aiLatencies.push(latencyMs);
    if (this.aiLatencies.length > 100) this.aiLatencies.shift();
    this.state.avgAiLatencyMs =
      this.aiLatencies.reduce((a, b) => a + b, 0) / this.aiLatencies.length;
  }

  /** Get the currently active tier (respects mode overrides) */
  getActiveTier(): AITier {
    switch (this.state.mode) {
      case "gpu_always":  return "gpu_forced";
      case "cpu_only":    return "cpu";
      case "rule_based":  return "rule_based";
      default:            return this.state.tier;
    }
  }

  /** Returns true if any GPU model should be used for this request */
  shouldUseGpu(): boolean {
    const tier = this.getActiveTier();
    return tier === "gpu_preferred" || tier === "gpu_forced";
  }

  /** Returns true if ONLY GPU models should be used (no CPU fallback) */
  gpuRequired(): boolean {
    return this.getActiveTier() === "gpu_forced";
  }

  getState() {
    return { ...this.state, activeTier: this.getActiveTier() };
  }

  getAlerts(): SystemAlert[] {
    return Array.from(this.alerts.values()).filter(a => !a.resolved);
  }

  getAllAlerts(): SystemAlert[] {
    return Array.from(this.alerts.values());
  }

  // ── Tier evaluation ───────────────────────────────────────────────────────

  private async evaluate(): Promise<void> {
    const batchStats = batchLogWriter.getStats();
    const eps = batchStats.eventsPerSecond;
    this.state.currentEps = eps;
    if (eps > this.state.peakEps) this.state.peakEps = eps;

    // Skip tier logic when mode overrides are active
    if (this.state.mode !== "auto") {
      this.checkGpuAlerts();
      return;
    }

    const targetTier = this.computeTargetTier(eps, this.state.avgAiLatencyMs);
    const currentTier = this.state.tier;
    const currentIdx = TIER_ORDER.indexOf(currentTier);
    const targetIdx  = TIER_ORDER.indexOf(targetTier);

    if (targetIdx > currentIdx) {
      // Escalate immediately (no hysteresis going up)
      this.setTier(targetTier, `EPS=${eps.toLocaleString()} latency=${Math.round(this.state.avgAiLatencyMs)}ms`);
      this.state.belowThresholdSince = null;
    } else if (targetIdx < currentIdx) {
      // De-escalate only after sustained lower load (hysteresis)
      if (!this.state.belowThresholdSince) {
        this.state.belowThresholdSince = Date.now();
      } else if (Date.now() - this.state.belowThresholdSince > HYSTERESIS_SECONDS * 1000) {
        this.setTier(targetTier, `Load sustained below threshold for ${HYSTERESIS_SECONDS}s`);
        this.state.belowThresholdSince = null;
      }
    } else {
      this.state.belowThresholdSince = null;
    }

    this.checkGpuAlerts();
  }

  private computeTargetTier(eps: number, latencyMs: number): AITier {
    // Latency takes priority over EPS for immediate escalation
    if (latencyMs >= LATENCY_GPU_FORCE_MS || eps >= EPS_GPU_FORCE)  return "gpu_forced";
    if (latencyMs >= LATENCY_GPU_PROMOTE_MS || eps >= EPS_GPU_PROMOTE) return "gpu_preferred";
    return "cpu";
  }

  private setTier(tier: AITier, reason: string): void {
    if (tier === this.state.tier) return;
    const prev = this.state.tier;
    this.state.tier = tier;
    this.state.tierChangedAt = new Date();
    const tierLabel = { rule_based: "RULE_BASED", cpu: "CPU", gpu_preferred: "GPU_PREFERRED", gpu_forced: "GPU_FORCED" }[tier];
    rmLog.info(`[AIResourceManager] Tier ${prev.toUpperCase()} → ${tierLabel} (${reason})`);
    this.emitAlert("tier-change", "info",
      `AI tier changed to ${tierLabel}`,
      `Reason: ${reason}. All new AI analysis requests will route to ${tierLabel} models.`
    );
    this.emit("tierChanged", { from: prev, to: tier, reason });
  }

  // ── GPU availability alerts ───────────────────────────────────────────────

  private checkGpuAlerts(): void {
    const eps = this.state.currentEps;
    const tier = this.getActiveTier();
    const { hasGpuModels, hasCpuModels } = this.state;

    // Alert: approaching CPU limits without GPU
    if (eps >= EPS_CPU_WARN && !hasGpuModels) {
      this.emitAlert("no-gpu-warn", "warning",
        "GPU model recommended — approaching CPU AI capacity",
        `Current throughput is ${eps.toLocaleString()} EPS. CPU AI models become a bottleneck above ${EPS_GPU_PROMOTE.toLocaleString()} EPS. ` +
        "Enable a GPU model (Ollama/vLLM with GPU) in Settings → AI Models to maintain analysis quality.",
        "Settings → AI Models → Add GPU Model"
      );
    } else {
      this.resolveAlert("no-gpu-warn");
    }

    // Alert: CRITICAL — EPS exceeds CPU capacity, no GPU available
    if (eps >= EPS_GPU_PROMOTE && !hasGpuModels) {
      this.emitAlert("no-gpu-critical", "critical",
        "GPU model required — CPU AI capacity exceeded",
        `Current throughput is ${eps.toLocaleString()} EPS which exceeds reliable CPU AI analysis capacity (${EPS_GPU_PROMOTE.toLocaleString()} EPS). ` +
        "Analysis quality is degraded. Configure an Ollama instance with GPU or a vLLM server in Settings → AI Models.",
        "Settings → AI Models → Add GPU Model (Ollama/vLLM)"
      );
    } else {
      this.resolveAlert("no-gpu-critical");
    }

    // Alert: gpu_always mode but no GPU models configured
    if (this.state.mode === "gpu_always" && !hasGpuModels) {
      this.emitAlert("gpu-always-missing", "critical",
        "GPU Always mode active but no GPU models configured",
        "You have set AI Resource Mode to 'GPU Always' but no GPU-accelerated models are configured. " +
        "All AI analysis is falling back to CPU models or rule-based detection.",
        "Settings → AI Models → Add GPU Model"
      );
    } else {
      this.resolveAlert("gpu-always-missing");
    }

    // Alert: GPU tier promoted but no GPU models available (falls back to CPU)
    if ((tier === "gpu_preferred" || tier === "gpu_forced") && !hasGpuModels && hasCpuModels) {
      this.emitAlert("gpu-tier-no-models", "warning",
        `Tier promoted to ${tier.replace("_", " ").toUpperCase()} but no GPU models available`,
        `ExSIEM automatically promoted the AI analysis tier to ${tier.replace("_", " ").toUpperCase()} due to high load ` +
        `(${eps.toLocaleString()} EPS), but no GPU models are configured. Falling back to CPU models with increased sampling. ` +
        "Add an Ollama/vLLM endpoint with GPU to improve analysis coverage.",
        "Settings → AI Models → Add GPU Model"
      );
    } else {
      this.resolveAlert("gpu-tier-no-models");
    }

    // Good: GPU models are configured and being used
    if (hasGpuModels && (tier === "gpu_preferred" || tier === "gpu_forced")) {
      this.resolveAlert("no-gpu-warn");
      this.resolveAlert("no-gpu-critical");
      this.resolveAlert("gpu-tier-no-models");
    }
  }

  // ── Model inventory refresh ───────────────────────────────────────────────

  private async refreshModelCounts(): Promise<void> {
    try {
      const allModels = await (storage as any).getAiModels?.();
      if (!Array.isArray(allModels)) return;

      const activeModels = allModels.filter((m: any) => m.isEnabled !== false);
      const gpuModels = activeModels.filter((m: any) =>
        m.gpuAccelerated === true ||
        (m.gpuLayers && m.gpuLayers > 0) ||
        m.modelType === "tensorrt" ||
        m.modelType === "vllm"
      );
      const cpuModels = activeModels.filter((m: any) => !gpuModels.includes(m));

      this.state.gpuModelCount = gpuModels.length;
      this.state.cpuModelCount = cpuModels.length;
      this.state.hasGpuModels = gpuModels.length > 0;
      this.state.hasCpuModels = cpuModels.length > 0;
      this.state.lastGpuCheck = Date.now();
    } catch {
      // Storage not ready yet — will retry
    }
  }

  // ── Alert helpers ─────────────────────────────────────────────────────────

  private emitAlert(
    id: string,
    severity: AlertSeverity,
    title: string,
    message: string,
    action?: string
  ): void {
    const existing = this.alerts.get(id);
    if (existing && !existing.resolved && existing.severity === severity) return; // No duplicate

    const alert: SystemAlert = {
      id,
      severity,
      title,
      message,
      action,
      timestamp: new Date(),
      resolved: false,
    };
    this.alerts.set(id, alert);
    rmLog.warn(`[AIResourceManager] [${severity.toUpperCase()}] ${title}`);
    this.emit("alert", alert);
  }

  private resolveAlert(id: string): void {
    const alert = this.alerts.get(id);
    if (alert && !alert.resolved) {
      alert.resolved = true;
      alert.resolvedAt = new Date();
      this.emit("alertResolved", alert);
    }
  }
}

export const aiResourceManager = AIResourceManager.getInstance();

// ── Sampling rate tables per tier ─────────────────────────────────────────
// Used by AIAnalysisSampler to adjust how many logs get AI analysis

export const TIER_SAMPLE_RATES: Record<AITier, Record<string, number>> = {
  rule_based: { error: 0,    warn: 0,    info: 0,     debug: 0 },
  cpu:        { error: 1.00, warn: 0.20, info: 0.03,  debug: 0.005 },
  gpu_preferred: { error: 1.00, warn: 0.50, info: 0.10, debug: 0.02 },
  gpu_forced:    { error: 1.00, warn: 1.00, info: 0.30, debug: 0.05 },
};

export const TIER_AI_RATE_CAPS: Record<AITier, number> = {
  rule_based:    0,   // No AI calls
  cpu:           20,  // 20/sec/tenant
  gpu_preferred: 100, // 100/sec/tenant (GPU can handle more)
  gpu_forced:    500, // 500/sec/tenant (dedicated GPU cluster)
};
