/**
 * ExSIEM Ollama Auto-Discovery v0.2.3
 *
 * On startup, checks if Ollama is running locally and:
 *   1. Discovers available models via /api/tags
 *   2. Auto-registers them in the ai_models table
 *   3. Sets the best available model as the default for threat detection
 *   4. Falls back gracefully if Ollama isn't installed
 *
 * Also provides an API endpoint for manual re-discovery.
 *
 * Recommended models for SIEM work:
 *   - llama3.2:3b    (3GB RAM, good for CPU-only)
 *   - llama3.1:8b    (8GB RAM, excellent balance)
 *   - mistral:7b     (7GB RAM, fast)
 *   - qwen2.5:7b     (7GB RAM, strong reasoning)
 *   - llama3.1:70b   (40GB+ RAM, GPU recommended)
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { aiModels } from "@shared/schema";
import { eq, and, inArray } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { detectHardware } from "./hardwareDetector";
import { routingFieldsFor } from "./aiModelFit";

const log = createChildLogger("ollama-discovery");

const OLLAMA_ENDPOINTS = [
  "http://localhost:11434",
  "http://127.0.0.1:11434",
  "http://host.docker.internal:11434", // Docker bridge
];

// Model quality ranking for auto-selection
const MODEL_PRIORITY: Record<string, number> = {
  "llama3.1:70b": 100,
  "llama3.1:8b": 90,
  "llama3.2:3b": 85,
  "qwen2.5:72b": 95,
  "qwen2.5:7b": 88,
  "mistral:7b": 87,
  "mixtral:8x7b": 92,
  "codellama:34b": 80,
  "deepseek-coder:33b": 82,
  "phi3:14b": 83,
  "gemma2:27b": 86,
  "gemma2:9b": 84,
};

interface OllamaModel {
  name: string;
  size: number;
  details?: {
    parameter_size?: string;
    quantization_level?: string;
    family?: string;
  };
}

export async function discoverOllama(): Promise<{ endpoint: string; models: OllamaModel[] } | null> {
  for (const endpoint of OLLAMA_ENDPOINTS) {
    try {
      const resp = await fetch(`${endpoint}/api/tags`, {
        signal: AbortSignal.timeout(5000),
      });
      if (resp.ok) {
        const data = await resp.json() as { models: OllamaModel[] };
        return { endpoint, models: data.models || [] };
      }
    } catch {
      // Not running at this endpoint, try next
    }
  }
  return null;
}

function formatModelSize(bytes: number): string {
  if (bytes >= 1e9) return `${(bytes / 1e9).toFixed(1)}GB`;
  if (bytes >= 1e6) return `${(bytes / 1e6).toFixed(0)}MB`;
  return `${bytes}B`;
}

function getModelPriority(name: string): number {
  // Check exact match first, then base name
  if (MODEL_PRIORITY[name]) return MODEL_PRIORITY[name];
  const base = name.split(":")[0];
  for (const [key, val] of Object.entries(MODEL_PRIORITY)) {
    if (key.startsWith(base)) return val;
  }
  return 50; // Unknown model gets default priority
}

export async function autoDiscoverAndRegisterOllama(tenantId: string): Promise<{
  found: boolean;
  endpoint?: string;
  modelsRegistered: number;
  defaultModel?: string;
}> {
  // Scope every write to the requesting tenant. This route is reached by a
  // per-tenant admin, so discovered models — and the "best model → priority 1"
  // re-prioritization — must land only on that tenant's rows. The prior version
  // inserted rows with a null tenantId (platform-wide, visible to EVERY tenant via
  // the isNull(tenantId) union) and re-prioritized every ollama model of that name
  // across all tenants, so one tenant's admin mutated the AI model config all
  // tenants see.
  const result = await discoverOllama();

  if (!result) {
    log.info("Ollama not detected — AI will use API models or rule-based fallback");
    return { found: false, modelsRegistered: 0 };
  }

  log.info(`Ollama found at ${result.endpoint} with ${result.models.length} models`);

  let registered = 0;
  let bestModel: { name: string; priority: number } | null = null;

  // Batch-check which models are already registered (was N+1: one SELECT per model)
  const modelNames = result.models.map((m: any) => m.name);
  const existingModels = modelNames.length > 0
    ? await db.select({ name: aiModels.name }).from(aiModels)
        .where(and(eq(aiModels.modelType, "ollama"), eq(aiModels.tenantId, tenantId), inArray(aiModels.name, modelNames)))
    : [];
  const existingSet = new Set(existingModels.map((m: any) => m.name));

  // Real hardware, so the routing fields below describe THIS box. Previously the
  // rows carried `tier` and `minVramGb` at their schema defaults
  // ("remote_managed" / 0), and aiModelProvider.getModelsForTask exempts
  // "remote_managed" from the hardware bound as a cloud API — so a discovered
  // 70B was offered to an 8 GB GPU host, and every local model sorted LAST in
  // that method's smallest-tier-first ordering.
  // detectHardware is synchronous (execSync probes, memoised) — not a promise.
  let hw: ReturnType<typeof detectHardware> | null = null;
  try { hw = detectHardware(); } catch (err: any) {
    log.warn("Hardware detection failed — sizing against 0 GB, so every model lands CPU-only", { error: err?.message });
  }
  const hwFit = {
    hasGpu: hw?.hasGpu ?? false,
    gpuVramGb: (hw?.gpus ?? []).reduce((sum, g) => sum + (g.vramMB ?? 0), 0) / 1024,
    ramGb: (hw?.ramMB ?? 0) / 1024,
  };

  const newRows: any[] = [];
  const fitByName = new Map<string, ReturnType<typeof routingFieldsFor>>();
  for (const model of result.models) {
    const paramSize = model.details?.parameter_size || formatModelSize(model.size);
    const quantization = model.details?.quantization_level || undefined;
    const fit = routingFieldsFor(
      { modelSize: paramSize, quantization, contextLength: 4096 },
      hwFit,
    );
    fitByName.set(model.name, fit);

    // The curated name ranking still expresses model QUALITY, but it now only
    // ranks candidates that actually run here. `llama3.1:70b` scores highest in
    // MODEL_PRIORITY, so pulling a 70B onto a laptop used to make it the default
    // for threat analysis purely on name.
    const priority = getModelPriority(model.name);
    if (fit.verdict.fits && (!bestModel || priority > bestModel.priority)) {
      bestModel = { name: model.name, priority };
    }

    if (existingSet.has(model.name)) continue;

    newRows.push({
      name: model.name,
      tenantId,
      displayName: `Ollama: ${model.name} (${paramSize})`,
      modelType: "ollama",
      endpoint: `${result.endpoint}/api/generate`,
      isEnabled: true,
      priority,
      maxTokens: 4096,
      temperature: 0.3,
      description: `Auto-discovered Ollama model. ${paramSize}, ${quantization || "default"} quantization. `
        + `Needs ~${fit.minVramGb} GB — ${fit.verdict.reason}.`,
      modelSize: paramSize,
      quantization,
      contextLength: 4096,
      tier: fit.tier,
      minVramGb: fit.minVramGb,
      gpuAccelerated: fit.gpuAccelerated,
      gpuLayers: fit.gpuLayers,
    });
  }

  // Log the sizing for every model, with its inputs, so an operator can check a
  // tier rather than take it on faith.
  for (const [name, fit] of fitByName) {
    log.info(`Sized ${name}`, {
      tier: fit.tier, needsGb: fit.minVramGb, placement: fit.verdict.placement,
      fits: fit.verdict.fits, assumptions: fit.footprint.assumptions,
    });
  }
  if (!bestModel && result.models.length > 0) {
    log.warn("No discovered Ollama model fits this hardware — leaving priorities unchanged", {
      gpuVramGb: hwFit.gpuVramGb.toFixed(1), ramGb: hwFit.ramGb.toFixed(1),
      models: [...fitByName].map(([n, f]) => `${n} needs ${f.minVramGb}GB`),
    });
  }

  if (newRows.length > 0) {
    await db.insert(aiModels).values(newRows).onConflictDoNothing();
    registered = newRows.length;
    log.info(`Registered ${registered} new Ollama model(s)`);
  }

  // Set the best model as highest priority
  if (bestModel) {
    await db.update(aiModels)
      .set({ priority: 1 }) // Highest priority
      .where(and(eq(aiModels.modelType, "ollama"), eq(aiModels.tenantId, tenantId), eq(aiModels.name, bestModel.name)));

    log.info(`Default AI model set to: ${bestModel.name}`);
  }

  return {
    found: true,
    endpoint: result.endpoint,
    modelsRegistered: registered,
    defaultModel: bestModel?.name,
  };
}

// API endpoint for manual re-discovery
export async function handleOllamaDiscovery(tenantId: string): Promise<any> {
  const result = await discoverOllama();

  if (!result) {
    return {
      found: false,
      message: "Ollama not detected. Install from https://ollama.ai and run: ollama pull llama3.2:3b",
      endpoints_checked: OLLAMA_ENDPOINTS,
    };
  }

  const registered = await autoDiscoverAndRegisterOllama(tenantId);

  return {
    found: true,
    endpoint: result.endpoint,
    availableModels: result.models.map(m => ({
      name: m.name,
      size: formatModelSize(m.size),
      priority: getModelPriority(m.name),
    })),
    registered: registered.modelsRegistered,
    defaultModel: registered.defaultModel,
    message: registered.modelsRegistered > 0
      ? `Registered ${registered.modelsRegistered} new model(s). AI analysis is now active.`
      : "All Ollama models already registered.",
  };
}
