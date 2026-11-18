/**
 * ExSIEM Local AI Discovery
 *
 * Scans for locally running AI inference servers and probes any custom
 * endpoint a user provides. Works with anything OpenAI-compatible:
 *
 * Auto-scanned ports (localhost):
 *   - Ollama            11434  /api/tags
 *   - LM Studio         1234   /v1/models
 *   - Jan.ai            1337   /v1/models
 *   - vLLM              8000   /v1/models
 *   - llama.cpp/LocalAI 8080,8081,5000,5001  /v1/models
 *   - GPT4All           4891   /v1/models
 *   - Koboldcpp         5001   /v1/models
 *   - TabbyAPI          5000   /v1/models
 *   - llamafile         8080   /v1/models
 *   - text-gen-webui    7860,5000  /v1/models
 *
 * User-defined endpoints via env var:
 *   LOCAL_AI_ENDPOINTS=http://gpu-box:11434,http://192.168.1.50:8080
 *
 * Any OpenAI-compatible endpoint (responds to /v1/models or /v1/chat/completions)
 * is automatically accepted, regardless of the underlying software.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from './db';
import { aiModels } from '@shared/schema';
import { and, eq, inArray, isNull } from 'drizzle-orm';
import { createChildLogger } from './logger';
import { detectHardware } from './hardwareDetector';
import { routingFieldsFor } from './aiModelFit';
import { ascendingPriorityFor } from './aiModelCatalog';
import { guardedFetch } from './lib/ssrfGuard';

const log = createChildLogger('local-ai-discovery');

// ── Probe result ──────────────────────────────────────────────────────────────

export interface DiscoveredServer {
  serverType: string;
  endpoint: string;
  modelType: 'ollama' | 'local' | 'vllm' | 'custom_api';
  openAiCompat: boolean;
  inferenceBase: string;
  models: string[];
}

// ── Generic endpoint prober ───────────────────────────────────────────────────
// Tries every known probe strategy against an arbitrary URL.
// Returns null if nothing responds, otherwise returns what was found.

/**
 * Build the canonical /v1 inference base from a user-supplied URL.
 *
 * Users routinely paste URLs that already end in /v1 (the OpenAI docs
 * use that form, every SDK example does too). The naive `${base}/v1`
 * append then produced /v1/v1, every probe 404'd, and the UI showed
 * "endpoint unreachable" against a perfectly good URL.
 *
 * Idempotent: passing a URL with or without /v1 yields the same result.
 */
function withV1(base: string): string {
  const cleaned = base.replace(/\/+$/, "");
  return cleaned.endsWith("/v1") ? cleaned : `${cleaned}/v1`;
}

/** Same as withV1 but returns the bare /v1 path without dropping later segments. */
function probeV1(base: string, suffix: string): string {
  return `${withV1(base)}${suffix}`;
}

export async function probeAnyEndpoint(rawUrl: string, opts: { guardPublic?: boolean } = {}): Promise<DiscoveredServer | null> {
  // Normalise: strip trailing slash, ensure http scheme
  const base = rawUrl.replace(/\/+$/, '');

  // The admin HTTP probe route (/api/ai/probe-endpoint) accepts an attacker-influenceable
  // URL and only pre-flight-validates it with isPublicFetchUrlSafe (a resolve-then-fetch
  // that re-resolves DNS independently), leaving a DNS-rebinding TOCTOU to loopback/
  // metadata. With guardPublic, probe via guardedFetch, which pins the socket to the
  // connect-time-validated PUBLIC ip so a rebind is refused. The startup env-var auto-
  // discovery (LOCAL_AI_ENDPOINTS/OLLAMA_BASE_URL) points at trusted, often loopback/
  // private hosts by design, so it keeps the plain fetch (guardedFetch would reject them).
  const doFetch: typeof fetch = opts.guardPublic
    ? ((input: any, init?: any) => guardedFetch(input, init) as unknown as Promise<Response>)
    : fetch;

  // Strategy 1: OpenAI-compatible /v1/models
  try {
    const resp = await doFetch(`${withV1(base)}/models`, { signal: AbortSignal.timeout(5000), redirect: "error" });
    if (resp.ok) {
      const body = await resp.json() as any;
      const models: string[] = (body.data || [])
        .map((m: any) => (m.id || m.name || '').toString())
        .filter(Boolean);
      if (models.length > 0) {
        return {
          serverType: detectServerName(base, 'openai-compat'),
          endpoint: base,
          modelType: 'custom_api',
          openAiCompat: true,
          inferenceBase: withV1(base),
          models,
        };
      }
      // /v1/models responded but returned empty list — may still accept requests
      // with a known model name; skip for auto-registration but report as found
    }
  } catch { /* try next */ }

  // Strategy 2: Ollama /api/tags
  try {
    const resp = await doFetch(`${base}/api/tags`, { signal: AbortSignal.timeout(5000), redirect: "error" });
    if (resp.ok) {
      const body = await resp.json() as any;
      const models: string[] = (body.models || [])
        .map((m: any) => (m.name || '').toString())
        .filter(Boolean);
      if (models.length > 0) {
        return {
          serverType: 'Ollama',
          endpoint: base,
          modelType: 'ollama',
          openAiCompat: true,
          inferenceBase: withV1(base),
          models,
        };
      }
    }
  } catch { /* try next */ }

  // Strategy 3: probe /v1/chat/completions with a tiny test — some servers don't
  // expose /v1/models but still accept chat requests (e.g. llamafile defaults)
  try {
    const resp = await doFetch(`${withV1(base)}/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'default', messages: [{ role: 'user', content: 'hi' }], max_tokens: 1 }),
      signal: AbortSignal.timeout(8000),
      redirect: "error",
    });
    // 200 or 400/422 (bad request but server exists) both mean the server is alive
    if (resp.status < 500) {
      let modelName = 'default';
      try {
        const body = await resp.json() as any;
        modelName = body.model || body.choices?.[0]?.message?.model || 'default';
      } catch { /* ignore */ }
      return {
        serverType: detectServerName(base, 'openai-compat'),
        endpoint: base,
        modelType: 'custom_api',
        openAiCompat: true,
        inferenceBase: withV1(base),
        models: [modelName],
      };
    }
  } catch { /* unreachable */ }

  return null;
}

/** Heuristic: guess server name from URL */
function detectServerName(url: string, fallback: string): string {
  const u = url.toLowerCase();
  if (u.includes('ollama'))      return 'Ollama';
  if (u.includes('lmstudio'))    return 'LM Studio';
  if (u.includes('jan'))         return 'Jan';
  if (u.includes('vllm'))        return 'vLLM';
  if (u.includes('kobold'))      return 'Koboldcpp';
  if (u.includes('tabby'))       return 'TabbyAPI';
  if (u.includes('llamafile'))   return 'llamafile';
  if (u.includes('localai'))     return 'LocalAI';
  if (u.includes('gpt4all'))     return 'GPT4All';
  if (u.includes('textgen'))     return 'text-generation-webui';
  return fallback;
}

// ── Known local server profiles (localhost port scan) ─────────────────────────

interface ServerProfile {
  name: string;
  modelType: 'ollama' | 'local' | 'vllm';
  ports: number[];
  probeUrl: (base: string) => string;
  parseModels: (body: any) => string[];
  inferenceBase: (base: string) => string;
}

const SERVER_PROFILES: ServerProfile[] = [
  {
    name: 'Ollama',
    modelType: 'ollama',
    ports: [11434],
    probeUrl: b => `${b}/api/tags`,
    parseModels: body => (body.models || []).map((m: any) => m.name as string),
    inferenceBase: b => withV1(b),
  },
  {
    name: 'LM Studio',
    modelType: 'local',
    ports: [1234],
    probeUrl: b => `${withV1(b)}/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    inferenceBase: b => withV1(b),
  },
  {
    name: 'Jan',
    modelType: 'local',
    ports: [1337],
    probeUrl: b => `${withV1(b)}/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    inferenceBase: b => withV1(b),
  },
  {
    name: 'vLLM',
    modelType: 'vllm',
    ports: [8000],
    probeUrl: b => `${withV1(b)}/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    inferenceBase: b => withV1(b),
  },
  {
    name: 'GPT4All',
    modelType: 'local',
    ports: [4891],
    probeUrl: b => `${withV1(b)}/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    inferenceBase: b => withV1(b),
  },
  // Catch-all for llama.cpp, LocalAI, Koboldcpp, TabbyAPI, llamafile, text-gen-webui
  {
    name: 'OpenAI-compatible server',
    modelType: 'local',
    // 11435 = ExSIEM mock-AI in pilot mode (when no real API key is set)
    ports: [11435, 8080, 8081, 5000, 5001, 7860, 3000],
    probeUrl: b => `${withV1(b)}/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    inferenceBase: b => withV1(b),
  },
];

async function probeKnownPort(
  profile: ServerProfile,
  port: number,
): Promise<DiscoveredServer | null> {
  const base = `http://127.0.0.1:${port}`;
  try {
    const resp = await fetch(profile.probeUrl(base), { signal: AbortSignal.timeout(3000), redirect: "error" });
    if (!resp.ok) return null;
    const body = await resp.json();
    const models = profile.parseModels(body).filter(Boolean);
    if (models.length === 0) return null;
    return {
      serverType: profile.name,
      endpoint: base,
      modelType: profile.modelType,
      openAiCompat: true,
      inferenceBase: profile.inferenceBase(base),
      models,
    };
  } catch {
    return null;
  }
}

// ── Scan localhost ────────────────────────────────────────────────────────────

export async function discoverAllLocalServers(): Promise<DiscoveredServer[]> {
  const tasks: Promise<DiscoveredServer | null>[] = [];
  for (const profile of SERVER_PROFILES) {
    for (const port of profile.ports) {
      tasks.push(probeKnownPort(profile, port));
    }
  }
  const results = await Promise.all(tasks);
  const found = results.filter((r): r is DiscoveredServer => r !== null);

  // De-duplicate by endpoint URL
  const seen = new Set<string>();
  return found.filter(r => {
    if (seen.has(r.endpoint)) return false;
    seen.add(r.endpoint);
    return true;
  });
}

// ── User-defined endpoints (LOCAL_AI_ENDPOINTS env var) ───────────────────────
// Comma-separated list of base URLs, e.g.:
//   LOCAL_AI_ENDPOINTS=http://192.168.1.50:11434,http://gpu-server:8080

export async function discoverEnvEndpoints(): Promise<DiscoveredServer[]> {
  const urls = new Set<string>();

  // LOCAL_AI_ENDPOINTS — comma-separated list of arbitrary OpenAI-compatible servers
  const raw = process.env.LOCAL_AI_ENDPOINTS || '';
  if (raw.trim()) {
    for (const u of raw.split(',').map(s => s.trim()).filter(Boolean)) urls.add(u);
  }

  // OLLAMA_BASE_URL — single endpoint, used by the installer to point at mock-AI
  // (port 11435) in pilot mode, or a real Ollama daemon when present.
  const ollamaBase = (process.env.OLLAMA_BASE_URL || '').trim();
  if (ollamaBase) urls.add(ollamaBase);

  if (urls.size === 0) return [];
  const results = await Promise.all([...urls].map(url => probeAnyEndpoint(url)));
  return results.filter((r): r is DiscoveredServer => r !== null);
}

// ── Model registration ────────────────────────────────────────────────────────

export async function registerDiscoveredModels(
  servers: DiscoveredServer[],
  // Tenant that owns the discovered models. NULL = platform-wide (visible to
  // every tenant) and is ONLY for the server-side startup auto-discovery of the
  // operator's own local models. The admin-triggered probe route MUST pass its
  // own tenantId: otherwise a per-tenant admin could register a model pointing at
  // an endpoint THEY control as platform-wide, and getAiModels() (which unions
  // isNull(tenantId)) would then route every other tenant's prompts to it.
  tenantId: string | null = null,
): Promise<{ registered: number; skipped: number }> {
  const hw = detectHardware();
  let registered = 0;
  let skipped = 0;

  // Batch dedup check: one query for all discovered model names (N queries → 1)
  const allModelNames = servers.flatMap(s => s.models);
  if (allModelNames.length === 0) return { registered, skipped };

  // "Already registered" means by THIS tenant at THIS endpoint — the same three
  // columns the unique index is on. Asking by name alone treated another
  // tenant's model, or the same model on a second server, as this one.
  const existingRows = await db.select({ name: aiModels.name, endpoint: aiModels.endpoint })
    .from(aiModels)
    .where(and(inArray(aiModels.name, allModelNames), tenantId ? eq(aiModels.tenantId, tenantId) : isNull(aiModels.tenantId)));
  const keyOf = (name: string, endpoint: string | null | undefined) => `${endpoint ?? ""}\u0000${name}`;
  const existingSet = new Set(existingRows.map((r: { name: string; endpoint: string | null }) => keyOf(r.name, r.endpoint)));

  const gpuAccelerated = hw.hasGpu;
  const hwFit = {
    hasGpu: hw.hasGpu,
    gpuVramGb: (hw.gpus ?? []).reduce((sum, g) => sum + (g.vramMB ?? 0), 0) / 1024,
    ramGb: (hw.ramMB ?? 0) / 1024,
  };
  const newRows: any[] = [];
  const newRowMeta: Array<{ model: string; server: string; endpoint: string; inferenceBase: string; tier: string; needsGb: number }> = [];

  for (const server of servers) {
    for (const modelName of server.models) {
      if (existingSet.has(keyOf(modelName, server.inferenceBase))) { skipped++; continue; }
      // This path recorded NO sizing at all — no modelSize, no quantization, no
      // contextLength, and `tier`/`minVramGb` left at their schema defaults
      // ("remote_managed" / 0). aiModelProvider.getModelsForTask exempts
      // "remote_managed" from the hardware bound as a cloud API, so these local
      // rows were never fit-checked and sorted last in its smallest-first order.
      //
      // vLLM/llama.cpp/LM Studio inventories give a model NAME and little else, so
      // the size is taken from the name where it states one ("…-8B-Instruct-Q4_K_M",
      // "llama3:70b"). When the name says nothing, estimateFootprint reports it
      // cannot size the model and the row keeps the remote_managed default — an
      // honest "unknown" rather than a fabricated tier.
      const fromName = /(\d+(?:\.\d+)?)\s*x\s*(\d+(?:\.\d+)?)\s*b\b/i.exec(modelName)
        ? /(\d+(?:\.\d+)?\s*x\s*\d+(?:\.\d+)?\s*b)\b/i.exec(modelName)![1]
        : /(?:^|[^a-z0-9])(\d+(?:\.\d+)?)\s*b(?![a-z0-9])/i.exec(modelName)?.[1] + "B";
      const quantFromName = /\b(iq\d[a-z_]*|q\d[a-z0-9_]*|fp?16|bf16|fp?32|[48][-\s]?bit)\b/i.exec(modelName)?.[1];
      const fit = routingFieldsFor(
        { modelSize: fromName?.startsWith("undefined") ? null : fromName, quantization: quantFromName, contextLength: 4096 },
        hwFit,
      );
      const sized = fit.footprint.paramsB !== null || fit.footprint.totalGb > 0;

      newRows.push({
        name: modelName,
        displayName: `${server.serverType}: ${modelName}`,
        modelType: server.modelType,
        endpoint: server.inferenceBase,
        tenantId,
        isEnabled: true,
        // The SAME ascending ranking ollamaDiscovery uses. A flat 10 for every
        // model put all of them ahead of most catalogued ones and made their
        // relative order insertion-dependent, so a vLLM 3B could be tried before
        // a vLLM 32B on the same server.
        priority: ascendingPriorityFor(modelName, fit.footprint.paramsB),
        maxTokens: 4096,
        temperature: 0.3,
        description: `Auto-discovered via ${server.serverType} at ${server.endpoint}`
          + (sized ? `. Needs ~${fit.minVramGb} GB — ${fit.verdict.reason}.`
                   : `. Size not stated in the model name — not hardware-classified.`),
        ...(sized ? { modelSize: fromName, quantization: quantFromName, contextLength: 4096 } : {}),
        ...(sized ? { tier: fit.tier, minVramGb: fit.minVramGb } : {}),
        gpuAccelerated: sized ? fit.gpuAccelerated : gpuAccelerated,
        gpuLayers: sized ? fit.gpuLayers : (gpuAccelerated ? -1 : 0),
      });
      newRowMeta.push({
        model: modelName, server: server.serverType, endpoint: server.endpoint, inferenceBase: server.inferenceBase,
        tier: sized ? fit.tier : "remote_managed (unsized)", needsGb: sized ? fit.minVramGb : 0,
      });
    }
  }

  if (newRows.length > 0) {
    // Count actual inserts: a row registered concurrently for the same tenant
    // and endpoint is swallowed by onConflictDoNothing — reporting
    // newRows.length would claim registrations that never happened.
    const insertedRows = await db.insert(aiModels).values(newRows)
      .onConflictDoNothing().returning({ name: aiModels.name, endpoint: aiModels.endpoint });
    registered = insertedRows.length;
    const insertedSet = new Set(insertedRows.map((r: { name: string; endpoint: string | null }) => keyOf(r.name, r.endpoint)));
    for (const meta of newRowMeta) {
      if (!insertedSet.has(keyOf(meta.model, meta.inferenceBase))) {
        log.warn('Model not registered — this tenant already has it at this endpoint (registered concurrently)', { model: meta.model, server: meta.server });
        skipped++;
        continue;
      }
      log.info('Registered model', { model: meta.model, server: meta.server, endpoint: meta.endpoint, gpuAccelerated, tier: meta.tier, needsGb: meta.needsGb });
    }
  }

  return { registered, skipped };
}

// ── Startup auto-discovery ────────────────────────────────────────────────────

export async function autoDiscoverLocalAi(tenantId: string | null = null): Promise<{
  serversFound: number;
  modelsRegistered: number;
  servers: DiscoveredServer[];
}> {
  // Scan both local ports and user-defined endpoints in parallel
  const [localServers, envServers] = await Promise.all([
    discoverAllLocalServers(),
    discoverEnvEndpoints(),
  ]);

  // Merge, de-duplicate by endpoint
  const seen = new Set<string>();
  const servers: DiscoveredServer[] = [];
  for (const s of [...localServers, ...envServers]) {
    if (!seen.has(s.endpoint)) { seen.add(s.endpoint); servers.push(s); }
  }

  if (servers.length === 0) {
    log.info('No local AI servers detected');
    return { serversFound: 0, modelsRegistered: 0, servers: [] };
  }

  const totalModels = servers.reduce((n, s) => n + s.models.length, 0);
  log.info(`Local AI: ${servers.length} server(s), ${totalModels} model(s)`, {
    servers: servers.map(s => `${s.serverType}@${s.endpoint}`),
  });

  // Scope the registered models to the requesting admin's tenant. Startup
  // discovery passes null (legitimate platform-wide operator registration);
  // the on-demand API route passes the caller's tenantId so a tenant admin
  // cannot trigger a platform-wide model write visible to every tenant.
  const { registered } = await registerDiscoveredModels(servers, tenantId);
  return { serversFound: servers.length, modelsRegistered: registered, servers };
}
