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
import { ascendingPriorityFor, qualityForTag, ELECTED_DEFAULT_PRIORITY } from "./aiModelCatalog";

const log = createChildLogger("ollama-discovery");

const OLLAMA_ENDPOINTS = [
  "http://localhost:11434",
  "http://127.0.0.1:11434",
  "http://host.docker.internal:11434", // Docker bridge
];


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

/**
 * Ascending priority for a discovered model, from the ONE ranking.
 *
 * This replaced a local name→score table plus a prefix scan. Both were wrong in
 * ways that compounded: the scores were on a DESCENDING scale ("higher = better")
 * written into a column every consumer sorts ASCENDING, so a 24 GB host holding a
 * 14B, an 8B and a 3B tried the 3B first; and the scan matched any key merely
 * starting with the requested family, so `qwen2.5:32b` inherited the 72B's score
 * while `llama3.3:70b` matched nothing and took the unknown default.
 *
 * The parameter count Ollama reports is passed through, so an uncatalogued model is
 * ranked by its actual size rather than by whatever its name happens to prefix.
 */
function getModelPriority(name: string, paramsBHint?: number | null): number {
  return ascendingPriorityFor(name, paramsBHint);
}

export async function autoDiscoverAndRegisterOllama(
  tenantId: string,
  // A discovery result the caller already fetched (handleOllamaDiscovery probes
  // to build its response). Passing it avoids a second network probe whose model
  // list could differ from the one actually registered.
  prefetched?: { endpoint: string; models: OllamaModel[] } | null,
): Promise<{
  found: boolean;
  endpoint?: string;
  modelsRegistered: number;
  defaultModel?: string;
  // Hardware-hinted priority per discovered model, on the ascending scale the
  // rows were written with — so callers echo the stored ranking instead of
  // recomputing it without the parameter-count hint (which can disagree).
  modelPriorities: Record<string, number>;
}> {
  // Scope every write to the requesting tenant. This route is reached by a
  // per-tenant admin, so discovered models — and the "best model → priority 1"
  // re-prioritization — must land only on that tenant's rows. The prior version
  // inserted rows with a null tenantId (platform-wide, visible to EVERY tenant via
  // the isNull(tenantId) union) and re-prioritized every ollama model of that name
  // across all tenants, so one tenant's admin mutated the AI model config all
  // tenants see.
  const result = prefetched ?? await discoverOllama();

  if (!result) {
    log.info("Ollama not detected — AI will use API models or rule-based fallback");
    return { found: false, modelsRegistered: 0, modelPriorities: {} };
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
  const modelPriorities: Record<string, number> = {};
  for (const model of result.models) {
    const paramSize = model.details?.parameter_size || formatModelSize(model.size);
    const quantization = model.details?.quantization_level || undefined;
    const fit = routingFieldsFor(
      { modelSize: paramSize, quantization, contextLength: 4096 },
      hwFit,
    );
    fitByName.set(model.name, fit);

    // One ranking, on the column's own ASCENDING scale, over candidates that
    // actually run here. Two things were wrong before: the score came from a
    // separate name→score table on a DESCENDING scale, so the best model sorted
    // last; and "best" was picked purely by name, so pulling a 70B onto a laptop
    // made it the default for threat analysis even though it could not run.
    //
    // `LOWER wins` — flipping the scale means flipping this comparison, which is
    // exactly the kind of paired edit that silently inverts a ranking if missed.
    const paramsBHint = fit.footprint.paramsB;
    const priority = getModelPriority(model.name, paramsBHint);
    modelPriorities[model.name] = priority;
    if (fit.verdict.fits && (!bestModel || priority < bestModel.priority)) {
      bestModel = { name: model.name, priority };
    }

    if (existingSet.has(model.name)) continue;

    newRows.push({
      name: model.name,
      tenantId,
      displayName: `Ollama: ${model.name} (${paramSize})`,
      modelType: "ollama",
      // OpenAI-compatible base, matching localAiDiscovery's withV1 convention:
      // every consumer of ai_models.endpoint (aiModelProvider.getBaseUrl →
      // OpenAI SDK, aiService, logGate, the test-connection route) appends
      // /chat/completions-style paths to it. The previous value,
      // `${endpoint}/api/generate` (Ollama's NATIVE completion route), made
      // every one of those POST to .../api/generate/v1/chat/completions → 404,
      // so each model registered here failed all inference and even "Test
      // Connection" — routes.ts literally warns users against this exact shape.
      endpoint: `${result.endpoint}/v1`,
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
    // Count what was ACTUALLY inserted, not what was attempted. ai_models.name is
    // globally unique (not per-tenant), so a name already registered platform-wide
    // (startup auto-discovery, tenantId null) or by another tenant makes
    // onConflictDoNothing swallow the row — and the old `registered =
    // newRows.length` then reported "Registered N new model(s)" for zero inserts.
    const insertedRows = await db.insert(aiModels).values(newRows)
      .onConflictDoNothing().returning({ name: aiModels.name });
    registered = insertedRows.length;
    if (registered < newRows.length) {
      const insertedSet = new Set(insertedRows.map((r: { name: string }) => r.name));
      log.warn(`${newRows.length - registered} model(s) not registered — name already taken platform-wide or by another tenant (ai_models.name is globally unique)`, {
        skipped: newRows.map(r => r.name).filter(n => !insertedSet.has(n)),
      });
    }
    if (registered > 0) log.info(`Registered ${registered} new Ollama model(s)`);
  }

  // Set the best model as highest priority
  if (bestModel) {
    const elected = await db.update(aiModels)
      // 1 is reserved for the elected default, and ascendingPriorityFor floors
      // everything else at 2, so the elected model cannot tie with a merely
      // high-quality one and lose on insertion order.
      .set({ priority: ELECTED_DEFAULT_PRIORITY })
      .where(and(eq(aiModels.modelType, "ollama"), eq(aiModels.tenantId, tenantId), eq(aiModels.name, bestModel.name)))
      .returning({ id: aiModels.id });

    if (elected.length > 0) {
      log.info(`Default AI model set to: ${bestModel.name}`);
    } else {
      // No row matched: the best-fit model's name belongs to another tenant (or
      // platform-wide), so this tenant has no row to promote. Say so instead of
      // logging a default that was never set.
      log.warn(`Could not set ${bestModel.name} as default — no ai_models row for this tenant (name owned platform-wide or by another tenant)`);
      bestModel = null;
    }
  }

  return {
    found: true,
    endpoint: result.endpoint,
    modelsRegistered: registered,
    defaultModel: bestModel?.name,
    modelPriorities,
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

  // Reuse the probe above — a second discoverOllama() here could return a
  // different model list, and recomputing priority without the parameter-count
  // hint reported a ranking that disagreed with the stored rows.
  const registered = await autoDiscoverAndRegisterOllama(tenantId, result);

  return {
    found: true,
    endpoint: result.endpoint,
    availableModels: result.models.map(m => ({
      name: m.name,
      size: formatModelSize(m.size),
      priority: registered.modelPriorities[m.name] ?? getModelPriority(m.name),
    })),
    registered: registered.modelsRegistered,
    defaultModel: registered.defaultModel,
    message: registered.modelsRegistered > 0
      ? `Registered ${registered.modelsRegistered} new model(s). AI analysis is now active.`
      : "All Ollama models already registered.",
  };
}
