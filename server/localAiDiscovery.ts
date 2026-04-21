/**
 * ExSIEM Local AI Discovery
 *
 * Scans common ports for locally running AI inference servers:
 *   - Ollama       localhost:11434  /api/tags
 *   - LM Studio    localhost:1234   /v1/models
 *   - Jan.ai       localhost:1337   /v1/models
 *   - llama.cpp    localhost:8080   /v1/models
 *   - vLLM         localhost:8000   /v1/models
 *   - LocalAI      localhost:8080   /v1/models (OpenAI-compat)
 *   - GPT4All      localhost:4891   /v1/models
 *   - text-gen-ui  localhost:5000   /v1/models
 *
 * Auto-registers discovered models in the ai_models table.
 */

import { db } from './db';
import { aiModels } from '@shared/schema';
import { eq, and } from 'drizzle-orm';
import { createChildLogger } from './logger';
import { detectHardware } from './hardwareDetector';

const log = createChildLogger('local-ai-discovery');

// ── Known server types ────────────────────────────────────────────────────────

interface ServerProfile {
  name: string;
  modelType: 'ollama' | 'local' | 'vllm';
  ports: number[];
  /** Path that returns a list of models */
  probeUrl: (base: string) => string;
  /** Parse the probe response into model name strings */
  parseModels: (body: any) => string[];
  /** Whether the server speaks OpenAI-compatible /v1 chat */
  openAiCompat: boolean;
  /** Endpoint to pass to ExSIEM for actual inference */
  inferenceBase: (base: string) => string;
}

const SERVER_PROFILES: ServerProfile[] = [
  {
    name: 'Ollama',
    modelType: 'ollama',
    ports: [11434],
    probeUrl: b => `${b}/api/tags`,
    parseModels: body => (body.models || []).map((m: any) => m.name as string),
    openAiCompat: true,
    inferenceBase: b => `${b}/v1`,
  },
  {
    name: 'LM Studio',
    modelType: 'local',
    ports: [1234],
    probeUrl: b => `${b}/v1/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    openAiCompat: true,
    inferenceBase: b => `${b}/v1`,
  },
  {
    name: 'Jan',
    modelType: 'local',
    ports: [1337],
    probeUrl: b => `${b}/v1/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    openAiCompat: true,
    inferenceBase: b => `${b}/v1`,
  },
  {
    name: 'vLLM',
    modelType: 'vllm',
    ports: [8000],
    probeUrl: b => `${b}/v1/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    openAiCompat: true,
    inferenceBase: b => `${b}/v1`,
  },
  {
    name: 'llama.cpp / LocalAI / text-gen-webui',
    modelType: 'local',
    ports: [8080, 8081, 5000, 5001],
    probeUrl: b => `${b}/v1/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    openAiCompat: true,
    inferenceBase: b => `${b}/v1`,
  },
  {
    name: 'GPT4All',
    modelType: 'local',
    ports: [4891],
    probeUrl: b => `${b}/v1/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    openAiCompat: true,
    inferenceBase: b => `${b}/v1`,
  },
];

// ── Discovery helpers ─────────────────────────────────────────────────────────

export interface DiscoveredServer {
  serverType: string;
  endpoint: string;
  modelType: 'ollama' | 'local' | 'vllm';
  openAiCompat: boolean;
  inferenceBase: string;
  models: string[];
}

async function probeServer(
  profile: ServerProfile,
  port: number,
): Promise<DiscoveredServer | null> {
  const base = `http://127.0.0.1:${port}`;
  try {
    const resp = await fetch(profile.probeUrl(base), {
      signal: AbortSignal.timeout(3000),
    });
    if (!resp.ok) return null;
    const body = await resp.json();
    const models = profile.parseModels(body).filter(Boolean);
    if (models.length === 0) return null;
    return {
      serverType: profile.name,
      endpoint: base,
      modelType: profile.modelType,
      openAiCompat: profile.openAiCompat,
      inferenceBase: profile.inferenceBase(base),
      models,
    };
  } catch {
    return null;
  }
}

export async function discoverAllLocalServers(): Promise<DiscoveredServer[]> {
  const tasks: Promise<DiscoveredServer | null>[] = [];

  for (const profile of SERVER_PROFILES) {
    for (const port of profile.ports) {
      tasks.push(probeServer(profile, port));
    }
  }

  const results = await Promise.all(tasks);
  const found = results.filter((r): r is DiscoveredServer => r !== null);

  // De-duplicate: same port can match multiple profiles (e.g. llama.cpp on 8080)
  const seen = new Set<string>();
  return found.filter(r => {
    if (seen.has(r.endpoint)) return false;
    seen.add(r.endpoint);
    return true;
  });
}

// ── Model registration ────────────────────────────────────────────────────────

function inferGpuAccelerated(modelName: string, hw: ReturnType<typeof detectHardware>): boolean {
  // If the host has a GPU, assume locally running model uses it
  return hw.hasGpu;
}

function modelDisplayName(serverType: string, modelName: string): string {
  return `${serverType}: ${modelName}`;
}

export async function registerDiscoveredModels(
  servers: DiscoveredServer[],
): Promise<{ registered: number; skipped: number }> {
  const hw = detectHardware();
  let registered = 0;
  let skipped = 0;

  for (const server of servers) {
    for (const modelName of server.models) {
      const [existing] = await db.select()
        .from(aiModels)
        .where(eq(aiModels.name, modelName))
        .limit(1);

      if (existing) { skipped++; continue; }

      const gpuAccelerated = inferGpuAccelerated(modelName, hw);

      await db.insert(aiModels).values({
        name: modelName,
        displayName: modelDisplayName(server.serverType, modelName),
        modelType: server.modelType,
        endpoint: server.inferenceBase,
        isEnabled: true,
        priority: 10,
        maxTokens: 4096,
        temperature: 0.3,
        description: `Auto-discovered via ${server.serverType} at ${server.endpoint}`,
        gpuAccelerated,
        gpuLayers: gpuAccelerated ? -1 : 0,
      } as any);

      registered++;
      log.info('Registered local model', { model: modelName, server: server.serverType, gpuAccelerated });
    }
  }

  return { registered, skipped };
}

// ── Startup auto-discovery ────────────────────────────────────────────────────

export async function autoDiscoverLocalAi(): Promise<{
  serversFound: number;
  modelsRegistered: number;
  servers: DiscoveredServer[];
}> {
  const servers = await discoverAllLocalServers();

  if (servers.length === 0) {
    log.info('No local AI servers detected — AI will use API models or rule-based fallback');
    return { serversFound: 0, modelsRegistered: 0, servers: [] };
  }

  const totalModels = servers.reduce((n, s) => n + s.models.length, 0);
  log.info(`Local AI servers found: ${servers.length} (${totalModels} models)`, {
    servers: servers.map(s => `${s.serverType} @ ${s.endpoint}: ${s.models.join(', ')}`),
  });

  const { registered } = await registerDiscoveredModels(servers);

  return { serversFound: servers.length, modelsRegistered: registered, servers };
}
