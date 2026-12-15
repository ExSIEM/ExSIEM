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
import { VRAM_RESERVE_GB } from './aiHardwareTiers';
import { ascendingPriorityFor, catalogModel } from './aiModelCatalog';
import { ollamaEndpoints } from './ollamaDiscovery';
import { guardedFetch } from './lib/ssrfGuard';

const log = createChildLogger('local-ai-discovery');

// ── Probe result ──────────────────────────────────────────────────────────────

/**
 * Sizing a server reported about its OWN model — first-hand fact, not inference.
 *
 * Ollama's `/api/tags` returns `details.parameter_size` ("1.2B") and
 * `details.quantization_level` ("Q8_0") for every model it has. The boot probe
 * mapped that response down to `m.name` and threw the rest away, after which
 * registration re-derived a worse size by regexing the name it had been left
 * with: "1B" and no quantisation at all, so `bytesPerParam` fell to its fp16
 * default and a Q8_0 1.2B model was billed at 3.2 GB instead of 2.4 GB. The
 * on-demand route (ollamaDiscovery.autoDiscoverAndRegisterOllama) reads those
 * same fields correctly, so the two paths wrote different sizing for the same
 * model on the same box — and the one that runs at boot was the worse one.
 */
export interface DiscoveredModelFacts {
  name: string;
  /** Parameter count as the SERVER reported it ("1.2B", "70.6B"). */
  parameterSize?: string;
  /** Quantisation as the SERVER reported it ("Q8_0", "Q4_K_M"). */
  quantization?: string;
}

export interface DiscoveredServer {
  serverType: string;
  endpoint: string;
  modelType: 'ollama' | 'local' | 'vllm' | 'custom_api';
  openAiCompat: boolean;
  inferenceBase: string;
  models: string[];
  /** Per-model facts the server itself stated, where it states any. */
  modelFacts?: DiscoveredModelFacts[];
}

/** Ollama `/api/tags` → the facts it reports about each model. */
export function ollamaModelFacts(body: any): DiscoveredModelFacts[] {
  return (body?.models || [])
    .map((m: any) => ({
      name: (m?.name || '').toString(),
      parameterSize: typeof m?.details?.parameter_size === 'string' ? m.details.parameter_size : undefined,
      quantization: typeof m?.details?.quantization_level === 'string' ? m.details.quantization_level : undefined,
    }))
    .filter((m: DiscoveredModelFacts) => Boolean(m.name));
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
          modelFacts: ollamaModelFacts(body),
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
    const served = await chatCompletionEvidence(resp);
    if (served) {
      return {
        serverType: detectServerName(base, 'openai-compat'),
        endpoint: base,
        modelType: 'custom_api',
        openAiCompat: true,
        inferenceBase: withV1(base),
        models: [served.model],
      };
    }
  } catch { /* unreachable */ }

  return null;
}

/**
 * Did this response PROVE there is a chat-completions API behind the URL?
 *
 * The rule used to be `resp.status < 500` — "the server is alive". Alive is not
 * the claim being made. Everything downstream treats a non-null probe result as a
 * discovered inference server and writes an ai_models row for it, enabled, with a
 * model called `default`. Reproduced against three ordinary servers on loopback:
 *
 *   a 404 HTML page          → registered as "openai-compat" serving `default`
 *   a 401 JSON auth wall     → registered as "openai-compat" serving `default`
 *   a 200 {"status":"ok"}    → registered as "openai-compat" serving `default`
 *                              (ExSIEM's own web port answers exactly like this)
 *
 * Each becomes an ai_models row named `default` that satisfies the "no model
 * enabled" check while failing every inference sent to it. (When this was
 * written a name was unique across the whole installation, so the first such
 * row also stopped every other tenant registering a real `default`; names are
 * unique per tenant and endpoint now.)
 *
 * So the response must look like the API being probed for, not merely like HTTP:
 *   - 2xx with a completion body (`choices`, or a `model` field naming the server's
 *     model). llamafile — the reason this strategy exists — answers exactly this.
 *   - 400/422 with a JSON error object: the server parsed the request and rejected
 *     its CONTENT, which only a request-aware API does.
 * A non-JSON body, an auth wall (401/403), a routing miss (404/405) and anything
 * 5xx are not evidence and are refused.
 */
async function chatCompletionEvidence(resp: Response): Promise<{ model: string } | null> {
  if (resp.status >= 500) return null;
  let body: any;
  try { body = await resp.json(); } catch { return null; }
  if (!body || typeof body !== 'object') return null;

  if (resp.ok) {
    const named = typeof body.model === 'string' && body.model ? body.model : null;
    if (Array.isArray(body.choices) || named) return { model: named ?? 'default' };
    return null;
  }
  if (resp.status === 400 || resp.status === 422) {
    const complained = body.error ?? body.message ?? body.detail;
    if (complained !== undefined && complained !== null) return { model: 'default' };
  }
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

export interface ServerProfile {
  name: string;
  modelType: 'ollama' | 'local' | 'vllm';
  ports: number[];
  probeUrl: (base: string) => string;
  parseModels: (body: any) => string[];
  /** The sizing the server states about its own models, where it states any. */
  parseFacts?: (body: any) => DiscoveredModelFacts[];
  inferenceBase: (base: string) => string;
}

export const SERVER_PROFILES: ServerProfile[] = [
  {
    name: 'Ollama',
    modelType: 'ollama',
    ports: [11434],
    probeUrl: b => `${b}/api/tags`,
    parseModels: body => (body.models || []).map((m: any) => m.name as string),
    parseFacts: ollamaModelFacts,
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
    // 11435 is not here: it was the installer's stand-in "mock AI", which answered
    // with canned text. Nothing probes for it; an operator's own server on that
    // port is named with OLLAMA_BASE_URL or LOCAL_AI_ENDPOINTS.
    ports: [8080, 8081, 5000, 5001, 7860, 3000],
    probeUrl: b => `${withV1(b)}/models`,
    parseModels: body => (body.data || []).map((m: any) => m.id as string),
    inferenceBase: b => withV1(b),
  },
];

async function probeKnownPort(
  profile: ServerProfile,
  base: string,
): Promise<DiscoveredServer | null> {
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
      ...(profile.parseFacts ? { modelFacts: profile.parseFacts(body) } : {}),
    };
  } catch {
    return null;
  }
}

// ── Scan the host ─────────────────────────────────────────────────────────────

/**
 * Every base URL the startup sweep will probe for a given profile.
 *
 * `probeKnownPort` used to build `http://127.0.0.1:${port}` itself, so the BOOT
 * path — index.ts → autoDiscoverLocalAi → discoverAllLocalServers — could only
 * ever see loopback. In the ordinary deployment (ExSIEM in a container, Ollama on
 * the host) loopback is the CONTAINER, so a running Ollama with models installed
 * was found by nothing at startup and the console said no model was enabled.
 *
 * The Ollama candidates come from `ollamaDiscovery.ollamaEndpoints()` — the list
 * that already honours OLLAMA_BASE_URL and already carries host.docker.internal
 * and the docker0 gateway — rather than from a second copy of it here. Two lists
 * of "where might Ollama be" are how the on-demand route and the boot sweep came
 * to disagree in the first place.
 *
 * The other profiles stay on loopback deliberately. Sweeping thirteen ports across
 * three hosts on every boot is a port scan of the operator's host network, and the
 * non-loopback case for those servers is what LOCAL_AI_ENDPOINTS is for.
 */
export function scanBasesFor(profile: ServerProfile, env: NodeJS.ProcessEnv = process.env): string[] {
  const bases: string[] = [];
  const add = (u: string) => { if (u && !bases.includes(u)) bases.push(u); };
  if (profile.modelType === 'ollama') {
    for (const e of ollamaEndpoints(env)) add(e);
  }
  for (const port of profile.ports) add(`http://127.0.0.1:${port}`);
  return bases;
}

export async function discoverAllLocalServers(): Promise<DiscoveredServer[]> {
  const tasks: Promise<DiscoveredServer | null>[] = [];
  for (const profile of SERVER_PROFILES) {
    for (const base of scanBasesFor(profile)) {
      tasks.push(probeKnownPort(profile, base));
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

export interface EnvEndpointScan {
  servers: DiscoveredServer[];
  /** Endpoints an operator CONFIGURED that did not answer. Never silently dropped. */
  failures: Array<{ url: string; setting: string; reason: string }>;
}

/**
 * Probe the endpoints the operator configured, and say which ones did not answer.
 *
 * A configured endpoint that fails is not the same event as no endpoint being
 * configured, and this used to report them identically: `probeAnyEndpoint`
 * returned null, the null was filtered out, and the caller logged "No local AI
 * servers detected". Reproduced with two dead configured endpoints — `[]` came
 * back in 6 ms having written not one log line. The operator who set
 * OLLAMA_BASE_URL and restarted had no way to tell whether ExSIEM had read it,
 * tried it and failed, or never looked.
 */
export async function scanEnvEndpoints(env: NodeJS.ProcessEnv = process.env): Promise<EnvEndpointScan> {
  const urls = new Map<string, string>();  // url → the setting that named it

  // LOCAL_AI_ENDPOINTS — comma-separated list of arbitrary OpenAI-compatible servers
  const raw = env.LOCAL_AI_ENDPOINTS || '';
  if (raw.trim()) {
    for (const u of raw.split(',').map(s => s.trim()).filter(Boolean)) urls.set(u, 'LOCAL_AI_ENDPOINTS');
  }

  // OLLAMA_BASE_URL — a single endpoint the operator named.
  const ollamaBase = (env.OLLAMA_BASE_URL || '').trim();
  if (ollamaBase && !urls.has(ollamaBase)) urls.set(ollamaBase, 'OLLAMA_BASE_URL');

  if (urls.size === 0) return { servers: [], failures: [] };

  const servers: DiscoveredServer[] = [];
  const failures: EnvEndpointScan['failures'] = [];
  await Promise.all([...urls].map(async ([url, setting]) => {
    let found: DiscoveredServer | null = null;
    let reason = 'no /v1/models, /api/tags or /v1/chat/completions response that identified an inference server';
    try {
      found = await probeAnyEndpoint(url);
    } catch (err: any) {
      reason = String(err?.message ?? err).slice(0, 200);
    }
    if (found) servers.push(found);
    else failures.push({ url, setting, reason });
  }));

  for (const f of failures) {
    log.warn('Configured AI endpoint did not answer — it is NOT registered', f);
  }
  return { servers, failures };
}

export async function discoverEnvEndpoints(): Promise<DiscoveredServer[]> {
  return (await scanEnvEndpoints()).servers;
}

// ── Sizing a model that arrived as nothing but a name ─────────────────────────

/**
 * The context window the footprint is sized against.
 *
 * Deliberately the RUNTIME window ExSIEM actually asks for (it writes
 * `maxTokens: 4096` on the same row), not the model's native maximum. Taking
 * llama3.2's published 131 072 would add 5.7 GB of KV cache to a 1.24B model and
 * park it at `gpu_small`, excluding it from the CPU-only box it runs on perfectly
 * well. The estimate has to describe the workload, not the datasheet.
 */
const RUNTIME_CONTEXT_TOKENS = 4096;

/**
 * Parameter count as stated by the model's NAME, or null.
 *
 * `"…-8B-Instruct-Q4_K_M"`, `"llama3:70b"`, `"Mixtral-8x7B"`. The previous form of
 * this was an inline conditional whose else-branch was
 * `…exec(name)?.[1] + "B"` — string-concatenating a possible `undefined`, so a
 * name with no size produced the literal `"undefinedB"`, guarded downstream by a
 * `startsWith("undefined")` check. Returning null says the same thing without
 * manufacturing a sentinel that has to be recognised again later.
 *
 * MILLIONS matter. Ollama tags every sub-billion model that way —
 * `smollm2:135m`, `granite-embedding:278m`, `snowflake-arctic-embed:110m` — and a
 * `b`-only regex left all of them unsized, which means `tier` stayed
 * `remote_managed`, which getModelsForTask EXEMPTS from the hardware bound. The
 * smallest models ExSIEM can run were the ones it could not place.
 */
export function sizeFromModelName(modelName: string): string | null {
  const name = String(modelName ?? "");
  const moe = /(\d+(?:\.\d+)?\s*x\s*\d+(?:\.\d+)?\s*b)\b/i.exec(name);
  if (moe) return moe[1];
  const b = /(?:^|[^a-z0-9])(\d+(?:\.\d+)?)\s*b(?![a-z0-9])/i.exec(name);
  if (b) return `${b[1]}B`;
  const m = /(?:^|[^a-z0-9])(\d+(?:\.\d+)?)\s*m(?![a-z0-9])/i.exec(name);
  if (m) return `${m[1]}M`;
  return null;
}

/** Quantisation as stated by the model's name ("…-Q4_K_M", "phi4:14b-q8_0"), or undefined. */
export function quantizationFromModelName(modelName: string): string | undefined {
  return /\b(iq\d[a-z_]*|q\d[a-z0-9_]*|fp?16|bf16|fp?32|[48][-\s]?bit)\b/i.exec(String(modelName ?? ""))?.[1];
}

/**
 * Models that do not do generation: embeddings and rerankers.
 *
 * Ollama lists them in `/api/tags` alongside chat models and nothing in the name
 * distinguishes them to a consumer. They were registered `isEnabled: true` with an
 * empty `supportedTasks`, and getModelsForTask's filter is
 * `if (tasks && tasks.length > 0 && !tasks.includes(taskType)) return false` —
 * an empty list is UNRESTRICTED, not "no tasks". So `nomic-embed-text` was a
 * candidate for attack-chain reasoning.
 * Worse, an install whose only local model is an embedding model then satisfies
 * the enabled-model count that `assessHarnessHealth` uses, so the console stops
 * saying "no AI model is enabled" while every inference fails at the endpoint.
 *
 * Conservative: an `embed`/`rerank` token in the name, plus the handful of
 * established families that carry neither (`bge-*`, `all-minilm`, `gte-*`).
 */
const EMBEDDING_FAMILIES = /^(?:bge-(?:m3|large|base|small)|all-minilm|gte-|e5-|paraphrase-multilingual)/i;
export function isNonGenerativeModel(modelName: string): boolean {
  const name = String(modelName ?? "").trim();
  const bare = name.split(/[:@]/)[0];
  return /(?:^|[-_/.])(?:embed|embedding|embeddings|rerank|reranker)(?:[-_/.:]|$)/i.test(name)
    || EMBEDDING_FAMILIES.test(bare);
}

/**
 * The size and quantisation to bill a discovered model at.
 *
 * IN ORDER: what the SERVER said, then the ExSIEM catalog, then the tag. The old
 * code used only the tag — the weakest of the three, and the only one that never
 * states a quantisation, so `bytesPerParam` fell to its conservative fp16 default
 * and the footprint came out 2-3x too big.
 *
 * Against a real Ollama daemon serving `llama3.2:1b` (parameter_size "1.2B",
 * quantization_level "Q8_0") on a GPU-less 31 GB box: the daemon's own facts size
 * it at 2.4 GB; the tag ("1B", quantisation unstated) sized it at 3.2 GB — the
 * number in the operator's recommendation panel, overstated by a third.
 *
 * Measured against the catalog's own numbers: 13 of the 18 catalogued models
 * landed in a DIFFERENT routing tier when sized from the name. `qwen2.5:14b` — the
 * model the catalog calls "a strong default for a 16 GB card" — was sized at
 * 29.5 GB / `enterprise_large` instead of 10.1 GB / `gpu_medium`, so
 * getModelsForTask excluded it from exactly the hardware it was chosen for.
 *
 * The name remains the fallback for everything not catalogued, which is most of
 * what a vLLM or LM Studio inventory returns.
 */
export function sizingFactsFor(
  modelName: string,
  reported?: DiscoveredModelFacts,
): {
  modelSize: string | null;
  quantization: string | undefined;
  source: "server" | "catalog" | "name" | "unknown";
} {
  const cat = catalogModel(String(modelName ?? "").trim());
  // Each field takes the best source available to it independently. A daemon that
  // reports a parameter count but no quantisation level should still not lose the
  // catalog's quantisation to the fp16 default.
  const modelSize =
    (reported?.parameterSize && reported.parameterSize.trim()) ||
    (cat ? `${cat.paramsB}B` : null) ||
    sizeFromModelName(modelName);
  const quantization =
    (reported?.quantization && reported.quantization.trim()) ||
    cat?.quantization ||
    quantizationFromModelName(modelName);
  const source: "server" | "catalog" | "name" | "unknown" =
    reported?.parameterSize?.trim() ? "server"
    : cat ? "catalog"
    : modelSize ? "name"
    : "unknown";
  return { modelSize: modelSize || null, quantization: quantization || undefined, source };
}

export interface DiscoveryHardware {
  hasGpu: boolean;
  gpuVramGb: number;
  ramGb: number;
}

export interface DiscoveredModelRow {
  row: Record<string, any>;
  meta: { model: string; server: string; endpoint: string; tier: string; needsGb: number; sizedFrom: string };
}

/**
 * Build the ai_models row for one discovered model. Pure — no database, no
 * hardware probe — so the row a given model and a given box produce can be
 * checked directly.
 */
export function buildDiscoveredModelRow(
  server: Pick<DiscoveredServer, 'serverType' | 'modelType' | 'endpoint' | 'inferenceBase'>,
  modelName: string,
  hw: DiscoveryHardware,
  tenantId: string | null,
  reported?: DiscoveredModelFacts,
): DiscoveredModelRow {
  const facts = sizingFactsFor(modelName, reported);
  const fit = routingFieldsFor(
    { modelSize: facts.modelSize, quantization: facts.quantization, contextLength: RUNTIME_CONTEXT_TOKENS },
    hw,
  );
  const sized = fit.footprint.paramsB !== null || fit.footprint.totalGb > 0;

  // `hasGpu` alone is not a licence to claim acceleration. An integrated GPU has
  // no memory of its own and is reported with vramMB 0, so on the Intel-iGPU
  // laptop this came from, an unsized model was written gpuAccelerated: true with
  // gpuLayers: -1 — "offload every layer" to a device with nothing to offload
  // into. Usable VRAM is the fact; the presence of a display adapter is not.
  const gpuUsable = hw.hasGpu && hw.gpuVramGb > VRAM_RESERVE_GB;
  const generative = !isNonGenerativeModel(modelName);

  const row: Record<string, any> = {
    name: modelName,
    displayName: `${server.serverType}: ${modelName}`,
    modelType: server.modelType,
    endpoint: server.inferenceBase,
    tenantId,
    // An embedding model is registered so the operator can see it was found, but
    // NOT enabled: enabling it would clear the "no AI model is enabled" banner
    // with a model that cannot answer a single harness task.
    isEnabled: generative,
    supportedTasks: generative ? [] : ['embedding'],
    // The SAME ascending ranking ollamaDiscovery uses. A flat 10 for every
    // model put all of them ahead of most catalogued ones and made their
    // relative order insertion-dependent, so a vLLM 3B could be tried before
    // a vLLM 32B on the same server.
    priority: ascendingPriorityFor(modelName, fit.footprint.paramsB),
    maxTokens: RUNTIME_CONTEXT_TOKENS,
    temperature: 0.3,
    description: `Auto-discovered via ${server.serverType} at ${server.endpoint}`
      + (!generative ? `. Embedding/reranking model — registered but not enabled: it cannot serve a generation task.` : '')
      + (sized
          ? `. Needs ~${fit.minVramGb} GB — ${fit.verdict.reason}.`
            + ` Sized from ${facts.source === 'server' ? `${server.serverType}'s own report`
                             : facts.source === 'catalog' ? 'the ExSIEM catalog'
                             : 'the model name'}`
            + ` (${facts.modelSize}${facts.quantization ? `, ${facts.quantization}` : ', quantisation not stated'}).`
          : `. Size not stated in the model name and not in the ExSIEM catalog — not hardware-classified.`),
    ...(sized ? { modelSize: facts.modelSize, quantization: facts.quantization, contextLength: RUNTIME_CONTEXT_TOKENS } : {}),
    ...(sized ? { tier: fit.tier, minVramGb: fit.minVramGb } : {}),
    gpuAccelerated: sized ? fit.gpuAccelerated : gpuUsable,
    gpuLayers: sized ? fit.gpuLayers : (gpuUsable ? -1 : 0),
  };

  return {
    row,
    meta: {
      model: modelName, server: server.serverType, endpoint: server.endpoint,
      tier: sized ? fit.tier : 'remote_managed (unsized)',
      needsGb: sized ? fit.minVramGb : 0,
      sizedFrom: facts.source,
    },
  };
}

/**
 * Which rows a batch of discovered servers should insert, and what it must NOT
 * claim to have inserted. Pure, so the accounting can be checked without a
 * database — the accounting is the part that was wrong.
 *
 * ONE daemon can appear twice in a single batch: the boot sweep probes both
 * `http://localhost:11434` and `http://127.0.0.1:11434`, and an operator who also
 * sets OLLAMA_BASE_URL adds a third name for it. The same model then landed in
 * `newRows` more than once; `ON CONFLICT DO NOTHING` inserted it once, and the
 * per-row log loop — which matched inserted rows BY NAME — reported every copy as
 * "Registered model" while `registered + skipped` came up short of the models
 * actually seen. A model is queued once and every further sighting is counted as
 * skipped, which is what happened to it.
 */
export function planDiscoveredModelRows(
  servers: DiscoveredServer[],
  existingNames: Set<string>,
  hw: DiscoveryHardware,
  tenantId: string | null,
): { rows: Record<string, any>[]; metas: DiscoveredModelRow['meta'][]; skipped: number } {
  const rows: Record<string, any>[] = [];
  const metas: DiscoveredModelRow['meta'][] = [];
  const queued = new Set<string>();
  let skipped = 0;

  for (const server of servers) {
    for (const modelName of server.models) {
      if (existingNames.has(modelName) || queued.has(modelName)) { skipped++; continue; }
      queued.add(modelName);
      const { row, meta } = buildDiscoveredModelRow(
        server, modelName, hw, tenantId,
        (server.modelFacts ?? []).find(f => f.name === modelName),
      );
      rows.push(row);
      metas.push(meta);
    }
  }
  return { rows, metas, skipped };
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

  // "Already registered" means by THIS tenant. Asking across the whole
  // installation treated another tenant's model as this one.
  const existingRows = await db.select({ name: aiModels.name, endpoint: aiModels.endpoint })
    .from(aiModels)
    .where(and(inArray(aiModels.name, allModelNames), tenantId ? eq(aiModels.tenantId, tenantId) : isNull(aiModels.tenantId)));
  // By NAME within this tenant, not by name + endpoint. The database allows one
  // tenant to hold the same model at two endpoints, and an operator can add the
  // second by hand — but discovery must not do it on its own: one daemon is
  // routinely seen under several addresses (localhost, 127.0.0.1, a configured
  // OLLAMA_BASE_URL), and keying on the endpoint would register every model it
  // serves once per address.
  const existingSet = new Set<string>(existingRows.map((r: { name: string }) => r.name));

  const hwFit: DiscoveryHardware = {
    hasGpu: hw.hasGpu,
    gpuVramGb: (hw.gpus ?? []).reduce((sum, g) => sum + (g.vramMB ?? 0), 0) / 1024,
    ramGb: (hw.ramMB ?? 0) / 1024,
  };
  const plan = planDiscoveredModelRows(servers, existingSet, hwFit, tenantId);
  const newRows = plan.rows;
  const newRowMeta = plan.metas;
  skipped += plan.skipped;

  if (newRows.length > 0) {
    // Count actual inserts: a row registered concurrently for the same tenant
    // and endpoint is swallowed by onConflictDoNothing — reporting
    // newRows.length would claim registrations that never happened.
    const insertedRows = await db.insert(aiModels).values(newRows)
      .onConflictDoNothing().returning({ name: aiModels.name, endpoint: aiModels.endpoint });
    registered = insertedRows.length;
    // planDiscoveredModelRows queues each model name once, so a name identifies
    // its row within this batch.
    const insertedSet = new Set(insertedRows.map((r: { name: string }) => r.name));
    for (const meta of newRowMeta) {
      if (!insertedSet.has(meta.model)) {
        log.warn('Model not registered — this tenant already has it at this endpoint (registered concurrently)', { model: meta.model, server: meta.server });
        skipped++;
        continue;
      }
      log.info('Registered model', { model: meta.model, server: meta.server, endpoint: meta.endpoint, tier: meta.tier, needsGb: meta.needsGb, sizedFrom: meta.sizedFrom });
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
  const [localServers, envScan] = await Promise.all([
    discoverAllLocalServers(),
    scanEnvEndpoints(),
  ]);

  // Merge, de-duplicate by endpoint. `localhost` and `127.0.0.1` are the same
  // daemon reached two ways — both are in the boot sweep — so they must not be
  // counted as two servers holding two copies of the same model.
  const key = (u: string) => u.replace('://localhost:', '://127.0.0.1:');
  const seen = new Set<string>();
  const servers: DiscoveredServer[] = [];
  for (const s of [...localServers, ...envScan.servers]) {
    if (!seen.has(key(s.endpoint))) { seen.add(key(s.endpoint)); servers.push(s); }
  }

  if (servers.length === 0) {
    // "No local AI servers detected" on its own is the line that let this reach an
    // operator: it does not say what was tried, and it reads the same whether
    // nothing is configured or a configured endpoint failed. Name both.
    const probed = SERVER_PROFILES.flatMap(p => scanBasesFor(p));
    log.info('No local AI servers detected', {
      probed,
      configuredEndpointsThatFailed: envScan.failures.map(f => `${f.url} (${f.setting})`),
      hint: envScan.failures.length > 0
        ? 'The endpoints above were configured but did not answer — check the daemon is running and reachable from this process (inside a container, the host is not 127.0.0.1).'
        : 'Set OLLAMA_BASE_URL, or LOCAL_AI_ENDPOINTS for any other OpenAI-compatible server, if inference runs somewhere not listed above.',
    });
    return { serversFound: 0, modelsRegistered: 0, servers: [] };
  }

  if (envScan.failures.length > 0) {
    log.warn('Some configured AI endpoints did not answer', {
      failed: envScan.failures.map(f => `${f.url} (${f.setting})`),
    });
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
