/**
 * AI models — registering and testing the model backends the platform calls. *
 * Lifted verbatim out of server/routes.ts as part of splitting that file, and
 * registered at exactly the position the block occupied so Express matching
 * order is unchanged. tests/route-inventory-stable.test.ts proves it: a
 * behaviour-preserving extraction produces NO diff in the recorded table.
 *
 * testAiModel and describeModelTestFailure move with the routes: the /test
 * endpoint is their only caller, and the failure describer exists to turn a
 * provider error into something an operator can act on.
 */
import type { Express } from "express";
import { maskedFieldError, maskedConfigKey } from "../lib/secretMask";
import { credentialMustBeReentered, bagCredentials } from "../lib/credentialDestination";
import { invalidateAiModelCache } from "../aiLoadBalancer";
import { requireScope } from "../apiKeyService";
import { isAuthenticated } from "../auth";
import { CacheService } from "../cacheService";
import { maskModel, maskModelHeaders, unmaskModelHeadersInto } from "../lib/aiModelMask";
import { isPublicFetchUrlSafe } from "../lib/ssrfGuard";
import { requireAdmin } from "../rbac";
import { invalidateReadiness } from "../readiness";
import { isAllowedFetchUrl, isLoopbackEndpoint } from "../routes/shared";
import { SecurityEvents, apiLimiter, assertTenantAccess, auditLog, enforceTenantIsolation } from "../security";
import { storage } from "../storage";
import { insertAiModelSchema } from "@shared/schema";
import { isUsableCompletion, buildOpenAIChatTokenParams, normalizeOpenAiCompatibleBaseUrl, aiModelProvider } from "../aiModelProvider";
import { isOverBudget } from "../aiTokenBudget";
import { isTaskAllowedForUser } from "../aiTaskAcl";
import { guardedFetch } from "../lib/ssrfGuard";
import { extractAssistantText } from "../aiService";
import { createChildLogger } from "../logger";

const routeLog = createChildLogger("routes:ai-models");

/**
 * Turn a transport exception into something an administrator can act on
 * (B55-CONFIG-005).
 *
 * The catch used to render `Connection failed: ${error.message}`. For a refused
 * local provider that is the least informative string in the chain: undici
 * raises a bare `TypeError: fetch failed` and hangs the real cause — ECONNREFUSED,
 * the address, the port — off `error.cause`, and when the message is empty the
 * operator is shown the literal "Model test failed: Connection failed:" and
 * nothing else. That is what the Build 55 audit saw. The endpoint they need to
 * check was known to us the whole time.
 *
 * So: walk the cause chain for the code and address, name the endpoint tested,
 * and for a local runtime say what to start. No secrets — the endpoint and the
 * OS error code only; the API key never appears in either.
 */
function describeModelTestFailure(error: any, model: any): string {
  const endpoint = model?.endpoint ? String(model.endpoint) : null;
  // Unwrap: fetch → TypeError("fetch failed") → cause: Error("connect ECONNREFUSED 127.0.0.1:11434")
  let cause: any = error;
  const seen = new Set<any>();
  while (cause?.cause && !seen.has(cause.cause)) { seen.add(cause.cause); cause = cause.cause; }
  const code: string | undefined = cause?.code ?? error?.code;
  const where = [cause?.address, cause?.port].filter(Boolean).join(":");
  const isLocal = endpoint ? isLoopbackEndpoint(endpoint) : false;

  const target = endpoint ? `at ${endpoint}` : "at the configured endpoint";
  const detail = code ? ` (${code}${where ? ` ${where}` : ""})` : "";

  if (error?.name === "AbortError" || code === "UND_ERR_CONNECT_TIMEOUT" || code === "ETIMEDOUT") {
    return `Timed out reaching ${model?.displayName ?? "the model"} ${target}${detail}. The host may be unreachable or blocked by a firewall.`;
  }
  if (code === "ECONNREFUSED") {
    return isLocal
      ? `Cannot reach the local model runtime ${target}${detail}. Nothing is listening there — start the runtime (e.g. \`ollama serve\`) or point the endpoint at the host and port it is actually running on.`
      : `Connection refused ${target}${detail}. Verify the host and port, and that the service is running.`;
  }
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") {
    return `Cannot resolve the hostname ${target}${detail}. Check the endpoint URL and this host's DNS.`;
  }
  if (code === "CERT_HAS_EXPIRED" || code === "DEPTH_ZERO_SELF_SIGNED_CERT" || code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE") {
    return `TLS verification failed ${target}${detail}. The provider's certificate is not trusted by this host.`;
  }
  // Anything else: still name the endpoint and whatever the chain did give us,
  // rather than an empty tail after a colon.
  const raw = (cause?.message || error?.message || "").toString().trim();
  return `Could not reach ${model?.displayName ?? "the model"} ${target}${detail}${raw ? `: ${raw}` : ""}.`;
}

// Test an AI model endpoint (Enhanced with Claude integration)
// Exported so tests/ai-model-test-connection-path.test.ts can drive the real
// function against a stand-in runtime rather than asserting on its source.
export async function testAiModel(model: any) {
  const startTime = Date.now();
  
  try {
    // A provider-native row with no endpoint is tested against the provider's
    // own API, the way inference uses it. A model merely NAMED "claude…" used to
    // be sent to claudeService.testConnection(), which tests whatever the
    // platform-wide fallback resolves — never this row's key or endpoint — and
    // wrote that verdict into THIS row's health, which gates Ask AI (2026-10-12).
    const PROVIDER_TEST_ENDPOINTS: Record<string, string> = {
      anthropic: "https://api.anthropic.com/v1/messages",
      openai: "https://api.openai.com/v1/chat/completions",
      google: "https://generativelanguage.googleapis.com/v1beta/models",
    };
    if (!model.endpoint && PROVIDER_TEST_ENDPOINTS[String(model.modelType)]) {
      model = { ...model, endpoint: PROVIDER_TEST_ENDPOINTS[String(model.modelType)] };
    }
    if (model.endpoint) {
      // Any model configured with an endpoint gets a real connectivity test —
      // local runtimes (Ollama, vLLM, llamafile, …) AND endpoint-configured
      // cloud APIs (OpenAI, Anthropic, Google, Azure, custom). Previously only
      // custom_api/openai were tested, so local models silently "passed" without
      // ever being contacted. The provider is auto-detected from the URL below.
      // SSRF guard: reject private/loopback addresses — except for local AI
      // model types, which legitimately run on the same host.
      if (!isAllowedFetchUrl(model.endpoint, model.modelType)) {
        return {
          success: false,
          message: "Endpoint URL is not allowed (must be a public HTTPS/HTTP URL, not a private address)",
          responseTime: Date.now() - startTime,
          error: "SSRF protection: private or loopback endpoints are not permitted",
        };
      }
      // DNS-resolving re-check for every non-loopback endpoint (the literal check
      // above misses a hostname that resolves to an internal/metadata IP). Gated on
      // the endpoint being a loopback LITERAL — not on the request-supplied
      // modelType — so declaring modelType:"ollama" with a hostname can't skip the
      // resolving check and turn /test into an SSRF read-oracle. Mirrors create/update.
      if (model.endpoint && !isLoopbackEndpoint(model.endpoint) &&
          !(await isPublicFetchUrlSafe(model.endpoint))) {
        return {
          success: false,
          message: "Endpoint URL is not allowed (resolves to a non-public address)",
          responseTime: Date.now() - startTime,
          error: "SSRF protection: endpoint resolves to a private/internal address",
        };
      }
      // A loopback endpoint is admitted for local model types so Ollama/vLLM on
      // this host can be tested — but only as a model endpoint. A query string
      // or fragment has no place in one, and it was the lever that turned this
      // allowance into a request/response oracle against any loopback service:
      // `http://127.0.0.1:11434/api/pull?x=/api/chat` satisfied the path
      // check, was POSTed as-is with the caller's custom headers, and the whole
      // upstream body came back in `data`.
      if (isLoopbackEndpoint(model.endpoint) && /[?#]/.test(String(model.endpoint))) {
        return {
          success: false,
          message: "A local model endpoint must be a plain base URL (no query string or fragment)",
          responseTime: Date.now() - startTime,
          error: "Loopback endpoint carries a query string or fragment",
        };
      }
      // Use the model name directly - form now properly sets the provider model ID
      const modelName = model.name;
      const isAnthropic = model.endpoint?.includes('anthropic.com');
      const isGoogle = model.endpoint?.includes('googleapis.com') || model.endpoint?.includes('generativelanguage');
      const isAzure = model.endpoint?.includes('azure.com') || model.endpoint?.includes('cognitiveservices');
      // A connection test is only worth anything if it exercises the URL an
      // INFERENCE call would build. So the only endpoint spelling that still gets
      // a native Ollama test is the one the OpenAI SDK cannot drive at all:
      // Ollama's native chat route (`…/api/chat`, or a bare `…/api`). Everything
      // else — INCLUDING a modelType "ollama" row — falls through to the
      // OpenAI-compatible branch, because that is what aiModelProvider does with
      // it (getBaseUrl → normalizeOpenAiCompatibleBaseUrl → OpenAI SDK).
      //
      // Keying this on modelType or on port 11434 was the defect. BOTH discovery
      // paths store a discovered Ollama model with the OpenAI-compatible base —
      // `${endpoint}/v1`, ollamaDiscovery's own comment calls it "the convention
      // every consumer of ai_models.endpoint appends /chat/completions-style
      // paths to" — and this branch rewrote that to `…/v1/api/chat`, which Ollama
      // does not serve. Verified against a stand-in daemon: every auto-discovered
      // Ollama model failed its own connection test with "Model 'llama3.2:1b' not
      // found — verify the model name and endpoint path", while inference against
      // `…/v1/chat/completions` answered normally. An operator following that test
      // has no reason to enable the model, which is how a working local runtime
      // ends up behind a "No AI model is enabled" banner.
      const endpointPath = (() => {
        try { return new URL(String(model.endpoint)).pathname; } catch { return String(model.endpoint || ''); }
      })();
      const isOllama = /\/api(?:\/chat)?\/?$/i.test(endpointPath);
      
      // Build request based on provider
      let requestBody: any;
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        ...(model.headers || {}),
      };

      if (isOllama) {
        // Ollama uses its native chat endpoint and payload. Treating an existing
        // `/api/chat` URL as an OpenAI base URL previously produced the invalid
        // `/api/chat/v1/chat/completions` path, so a healthy local runtime could
        // never pass the configuration test.
        let testEndpoint = model.endpoint.replace(/\/+$/, '');
        const ollamaPath = (() => { try { return new URL(testEndpoint).pathname; } catch { return testEndpoint; } })();
        // A discovered or installed Ollama row stores its OpenAI-compatible base
        // (…/v1); appending the native path to THAT made …/v1/api/chat, a 404
        // that marked a healthy local model "error" and hid Ask AI (2026-10-12).
        if (!/\/api\/chat$/i.test(ollamaPath)) {
          testEndpoint = testEndpoint.replace(/\/(api|v1)$/i, '') + '/api/chat';
        }
        requestBody = {
          model: modelName,
          messages: [{ role: 'user', content: 'Reply with OK.' }],
          stream: false,
          options: { num_predict: 64, temperature: 0.1 },
        };
        model = { ...model, endpoint: testEndpoint };
      } else if (isAnthropic) {
        // Anthropic Claude format
        headers["x-api-key"] = model.apiKey || "";
        headers["anthropic-version"] = "2023-06-01";
        requestBody = {
          model: modelName,
          max_tokens: 64,
          messages: [
            { role: "user", content: "Say OK" }
          ]
        };
      } else if (isGoogle) {
        // Google AI (Gemini) format
        // Endpoint should be like: https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent
        // Use local variable to avoid mutating model object
        let testEndpoint = model.endpoint;
        if (!testEndpoint.includes('/models/')) {
          // Normalize base URL - strip trailing slashes and version paths
          let baseUrl = testEndpoint.replace(/\/$/, '');
          // Remove an existing version path — and the UI preset's trailing
          // /models, which doubled into …/v1beta/models/v1beta/models/<m> (2026-10-12).
          baseUrl = baseUrl.replace(/\/v1(beta)?(\/models|\/openai)?$/, '');
          testEndpoint = `${baseUrl}/v1beta/models/${modelName}:generateContent`;
        }
        // Google uses x-goog-api-key header
        headers["x-goog-api-key"] = model.apiKey || "";
        requestBody = {
          contents: [
            {
              parts: [
                { text: "Say OK" }
              ]
            }
          ],
          generationConfig: {
            maxOutputTokens: 64,
            temperature: 0.1
          }
        };
        // Use testEndpoint for the actual request (stored in model.endpoint temporarily for the fetch call below)
        model = { ...model, endpoint: testEndpoint };
      } else if (isAzure) {
        // Azure OpenAI format - requires api-version query param and deployment path
        // Endpoint should be like: https://{resource}.openai.azure.com/openai/deployments/{deployment}/chat/completions?api-version=2024-02-01
        let testEndpoint = model.endpoint;
        
        // Check if endpoint looks like a base resource URL (missing deployment path)
        if (!testEndpoint.includes('/deployments/')) {
          // User needs to provide full deployment URL - return helpful error
          return {
            success: false,
            message: "Azure endpoint must include deployment path. Example: https://{resource}.openai.azure.com/openai/deployments/{deployment}/chat/completions",
            responseTime: Date.now() - startTime,
            error: "Invalid Azure OpenAI endpoint format"
          };
        }
        
        // Add api-version if missing
        if (!testEndpoint.includes('api-version=')) {
          const separator = testEndpoint.includes('?') ? '&' : '?';
          testEndpoint = `${testEndpoint}${separator}api-version=2024-02-01`;
        }
        headers["api-key"] = model.apiKey || "";
        requestBody = {
          messages: [
            { role: "user", content: "Hello, this is a connectivity test. Please respond with 'OK'." }
          ],
          // V70-AI-001: dialect-aware budget via the same helper runtime
          // inference uses — GPT-5/o-series deployments require
          // max_completion_tokens and burn a max_tokens budget on hidden
          // reasoning, returning an empty completion the (correct) V69 check
          // then reports as degraded: a healthy model looked unusable.
          ...buildOpenAIChatTokenParams(modelName, 64),
          temperature: 0.1,
        };
        // Use testEndpoint for the actual request
        model = { ...model, endpoint: testEndpoint };
      } else {
        // OpenAI and compatible APIs format (including local servers and custom endpoints)
        headers["Authorization"] = `Bearer ${model.apiKey || ""}`;
        requestBody = {
          model: modelName,
          messages: [
            { role: "user", content: "Hello, this is a connectivity test. Please respond with 'OK'." }
          ],
          // V70-AI-001: shared dialect-aware budget — GPT-5/o-series names get
          // max_completion_tokens; everything else keeps max_tokens. The model
          // test and runtime inference had diverged here, so a GPT-5-family
          // endpoint could only pass /test through a translating proxy.
          ...buildOpenAIChatTokenParams(modelName, 64),
          temperature: 0.1,
        };
        // Normalize endpoint: if the user supplied a base URL (no chat/completions path),
        // append the standard OpenAI-compatible path. If they already supplied the full
        // path, use it as-is. This supports OpenAI, Together, Groq, Mistral, local vLLM, etc.
        //
        // V75-AI-002: start from the SAME normalized base the inference path uses
        // (normalizeOpenAiCompatibleBaseUrl), so a green Test can no longer certify
        // an endpoint spelling that normal inference then 404s on — the two paths
        // resolve one effective target instead of normalizing independently.
        let testEndpoint = normalizeOpenAiCompatibleBaseUrl(model.endpoint).replace(/\/+$/, '');
        // Decide from the PATH, not the whole string: `/x?y=/chat/completions`
        // used to satisfy this check and was then POSTed verbatim, which turned
        // the loopback allowance for local model types into a way to hit any
        // path on any loopback service with a chosen body and custom headers.
        const testPath = (() => { try { return new URL(testEndpoint).pathname; } catch { return testEndpoint; } })();
        const alreadyHasPath = /\/chat\/completions$/i.test(testPath) ||
                               /\/completions$/i.test(testPath);
        if (!alreadyHasPath) {
          // Append EXACTLY what the OpenAI SDK appends to a baseURL, and nothing
          // more. The previous line stripped any `/v1` and re-added its own, so a
          // base stored WITHOUT `/v1` was silently upgraded here and nowhere else:
          // the test hit `…/v1/chat/completions` and passed, while inference —
          // which only ever appends `/chat/completions` to the stored base — hit
          // `…/chat/completions` and 404'd. That is the same class of divergence
          // V75-AI-002 set out to close, left open by the repair itself.
          testEndpoint = `${testEndpoint}/chat/completions`;
        }
        model = { ...model, endpoint: testEndpoint };
      }

      // Test custom API endpoint. guardedFetch pins the connect-time resolved IP,
      // so the pre-flight isPublicFetchUrlSafe check (above) and the actual request
      // can't diverge via DNS rebinding (a raw fetch re-resolves independently);
      // it also refuses redirects to an internal target. Mirrors /api/ai/probe-endpoint.
      // The pre-flight above deliberately admits a loopback endpoint for LOCAL
      // model types (Ollama/vLLM/llamafile legitimately run on this host), but
      // strict guardedFetch re-blocked exactly that — so /test ALWAYS failed
      // for a local model the chat path happily uses (B32 audit mock-provider
      // probe). Only a loopback endpoint that already passed the type-aware
      // pre-check reaches here, so relax to allowPrivateExceptMetadata for it:
      // metadata/link-local stays blocked and the connection stays pinned.
      const response = await guardedFetch(model.endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(requestBody),
        signal: AbortSignal.timeout(model.timeoutMs || 30000),
      }, isLoopbackEndpoint(model.endpoint) ? { allowPrivateExceptMetadata: true } : {});

      const responseTime = Date.now() - startTime;

      if (response.ok) {
        const data = await response.json();
        // V69-AI-002: transport success is not model health. The old check
        // returned green on ANY HTTP-200 body — including an empty assistant
        // completion (a reasoning model can burn a tiny token budget before
        // emitting visible text) — so an administrator saw "responding
        // correctly" while every real AI task got nothing. Require actual
        // assistant text via the strict extractor (no stringify fallback),
        // and report the empty case as a distinct degraded result.
        // Same predicate the inference path uses, so "empty" cannot mean two
        // different things in the test and in production (isUsableCompletion).
        const assistantText = extractAssistantText(data);
        if (!isUsableCompletion(assistantText)) {
          return {
            success: false,
            degraded: true,
            message: "Endpoint reachable, but the model returned an EMPTY completion — AI tasks under this configuration will receive no usable content. Check the model name, and for reasoning models ensure the deployment emits visible text.",
            responseTime,
            testedEndpoint: model.endpoint,
            // Never the raw upstream body: only what a model test is FOR.
            data: { assistantText: assistantText ?? "", model: (data as any)?.model ?? null },
          };
        }
        return {
          success: true,
          message: "Model endpoint is responding correctly",
          responseTime,
          testedEndpoint: model.endpoint,
          data: { assistantText: String(assistantText).slice(0, 2000), model: (data as any)?.model ?? null },
        };
      } else {
        let message: string;
        if (response.status === 401) {
          message = "Authentication failed — check your API key";
        } else if (response.status === 403) {
          message = "API key lacks permission for this model or organization";
        } else if (response.status === 404) {
          // The URL just tested is the URL inference builds, so a 404 here is a
          // 404 at inference time. The commonest cause by far is an endpoint
          // stored without the `/v1` segment that Ollama, vLLM, LM Studio and
          // llama.cpp all serve their OpenAI-compatible API under — say so,
          // rather than sending the operator to re-check a model name that is
          // very probably correct.
          const suggestV1 = !isOllama && !/\/v\d+(beta)?\/chat\/completions$/i.test(String(model.endpoint || ""));
          message = `Model '${modelName}' not found at ${model.endpoint} — this is the exact URL an inference call builds from the stored endpoint, so inference fails the same way`
            + (suggestV1
                ? `. Most local runtimes serve the OpenAI-compatible API under /v1: store the endpoint with a /v1 suffix and test again.`
                : `. Verify the model name and endpoint path.`);
        } else if (response.status === 429) {
          message = "Rate limited by provider — API quota may be exhausted";
        } else if (response.status >= 500) {
          message = `Provider error (HTTP ${response.status}) — endpoint may be temporarily unavailable`;
        } else {
          message = `HTTP ${response.status}: ${response.statusText}`;
        }
        return {
          success: false,
          message,
          responseTime,
          testedEndpoint: model.endpoint,
          error: `Provider returned HTTP ${response.status}`,
        };
      }
    } else {
      // NO ENDPOINT AND NO KNOWN PROVIDER — this arm cannot test anything.
      //
      // It used to "simulate success" and return "connection test completed
      // successfully" with responseTime 0. Every other arm of this function does
      // a genuine reachability check; this one told the operator their model was
      // working without sending a single byte, so a misconfigured provider looked
      // configured until the first real inference failed.
      return {
        success: false,
        message:
          `Cannot test "${model.modelType}": no endpoint URL is configured and this provider has no built-in ` +
          `connectivity check. Add an endpoint URL, or use a provider with a supported test.`,
        responseTime: 0,
        error: "untestable-configuration",
      };
    }
  } catch (error: any) {
    const responseTime = Date.now() - startTime;
    return {
      success: false,
      message: describeModelTestFailure(error, model),
      responseTime,
      testedEndpoint: (model as any)?.endpoint,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Forget every cached copy of a tenant's model list.
 *
 * GET /api/ai-models answers from `CacheService('query', "ai-models:<tenant>")`
 * for two minutes, and aiLoadBalancer keeps its own 60-second per-tenant copy.
 * The create / update / delete routes below clear both. Nothing else did — and
 * models are not only created through those routes:
 *
 *   · GET  /api/ai/discover-local      → autoDiscoverLocalAi → registerDiscoveredModels
 *   · POST /api/ai/probe-endpoint      → registerDiscoveredModels
 *   · GET  /api/ai/models/install/:id  → autoDiscoverAndRegisterOllama on completion
 *
 * all of which INSERT into ai_models with drizzle directly. So a successful
 * discovery — the exact moment an operator is watching for their model to appear
 * — left the pre-discovery list in the cache, and the console's refetch was
 * answered with it: "no models configured", for up to two minutes, right after
 * a run that reported registering some.
 *
 * A NULL tenantId means the rows landed platform-wide, and `storage.getAiModels`
 * unions those into EVERY tenant's list — so every tenant's cached list is now
 * wrong, not just the caller's. That is why the null case clears the whole
 * namespace rather than one key.
 */
export function invalidateAiModelsListCache(tenantId?: string | null): void {
  const cache = CacheService.getInstance();
  if (tenantId) cache.delete('query', `ai-models:${tenantId}`);
  else cache.deletePattern('query', '^ai-models:');
  invalidateAiModelCache(tenantId ?? undefined);
}

export function registerAiModelRoutes(app: Express): void {
app.get("/api/ai-models", isAuthenticated, apiLimiter, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const cache = CacheService.getInstance();
    const cacheKey = `ai-models:${tenantId}`;
    const cached = cache.get<any[]>('query', cacheKey);
    if (cached) {
      res.set("Cache-Control", "no-store, private"); // mutation-backed read (B56-CONFIG-001/B56-AGENT-001): the client invalidates this key after a mutation, and a browser-cached response answers that refetch with the pre-mutation state
      return res.json(cached);
    }
    const models = await storage.getAiModels(tenantId);
    // Mask stored API keys AND custom header credentials — never expose to the browser
    const masked = (models as any[]).map(maskModel);
    cache.set('query', cacheKey, masked);
    res.set("Cache-Control", "no-store, private"); // mutation-backed read (B56-CONFIG-001/B56-AGENT-001): the client invalidates this key after a mutation, and a browser-cached response answers that refetch with the pre-mutation state
    res.json(masked);
  } catch (error: any) {
    routeLog.error(`GET /api/ai-models failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch AI models" });
  }
});

// Log Search's "Ask AI" box used to always render, then told the analyst AFTER
// a search ran that no model was configured. Resolves the SAME client
// getClientForTask would pick for a "log_search" call — task assignment,
// per-user ACL, env-key fallback all included — so the client can hide the
// box up front instead of failing quietly per query.
//
// CC-03 (Hotfix Bug Assessment, 2026-10-01, severity Medium, evidence grade
// code-path-confirmed) — a resolvable client is not a WORKING one. Every real
// AI call (including the natural-language-to-ExQL translator this check
// exists for: server/exqlGenerator.ts's generateExQL -> aiModelProvider.chat)
// separately checks the tenant's monthly AI token budget and silently skips
// the call once it's exhausted (chat() returns null; callers fall back to
// the dumb heuristic translator). This check never consulted that budget, so
// a tenant that had already burned through its quota kept seeing "Ask AI"
// lit — every search would silently downgrade with no indication why.
//
// M-102-06 (Differential Hotfix Assessment, 2026-10-01, severity High) — nor
// is a resolvable client a HEALTHY one. An admin's POST /api/ai-models/:id/test
// records the outcome on that model's own ai_model_status row (status: "active"
// | "error") — the only thing that ever writes it — and this check never read
// it: a model that had just FAILED its connectivity test still resolved a
// client here and lit "Ask AI", which then silently downgraded to the
// heuristic translator on every real query. Reusing the resolved client's own
// modelId (present only for a tenant-stored model — the environment-key
// fallback has no status row to consult) closes that gap without re-running
// the assignment/ACL resolution a second time.
app.get("/api/logs/ai-search-available", isAuthenticated, apiLimiter, enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const userId = (req as any).user?.id ?? (req as any).user?.claims?.sub; // per-user ACL, same extraction as /api/logs/ai-search
    // The task restriction as well as the model one: chat() denies a user whose
    // grant omits log_search, so Ask AI lit up for them and then fell back (2026-10-13).
    if (userId && !(await isTaskAllowedForUser(userId, "log_search"))) return res.json({ available: false, reason: "task-restricted" });
    const client = await aiModelProvider.getClientForTask(tenantId, "log_search", { userId });
    let unhealthy = false;
    if (client?.modelId) {
      const statuses = await storage.getAiModelStatuses();
      const modelStatus = statuses.find((st: any) => st.modelId === client.modelId);
      unhealthy = modelStatus?.status === "error";
    }
    const available = client !== null && !unhealthy && !(await isOverBudget(tenantId));
    res.json({ available });
  } catch (error: any) {
    routeLog.error(`AI search availability check failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.json({ available: false });
  }
});

app.post("/api/ai-models", isAuthenticated, apiLimiter, requireAdmin, requireScope("manage:ai"), enforceTenantIsolation, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    // SSRF guard: reject private/loopback endpoints before storing.
    // Local model types (ollama, vllm, etc.) are exempt — they run on this host.
    if (req.body.endpoint && !isAllowedFetchUrl(req.body.endpoint, req.body.modelType)) {
      return res.status(400).json({ message: "Endpoint URL is not allowed. Private/loopback addresses are only permitted for local model types (ollama, vllm, llamafile, etc.)." });
    }
    // The literal guard above cannot see a hostname whose DNS A record points at
    // an internal/metadata IP. Resolve and re-check every non-loopback endpoint
    // (matches the DNS-resolving guard used on all other outbound fetch surfaces).
    // Gated on a loopback LITERAL — not on the request-supplied modelType — so a
    // caller can't declare modelType:"ollama" to store a hostname that resolves
    // internally as an SSRF endpoint.
    if (req.body.endpoint && !isLoopbackEndpoint(req.body.endpoint) &&
        !(await isPublicFetchUrlSafe(req.body.endpoint))) {
      return res.status(400).json({ message: "Endpoint URL is not allowed (resolves to a non-public address)." });
    }
    // The PUT below drops a round-tripped placeholder so the stored key survives.
    // A create has nothing stored, so the placeholder would be encrypted and kept
    // AS the key: the model then 401s against the provider on every call while
    // the console lists it as configured. Refuse it where the operator can see.
    {
      const maskedCreate = maskedFieldError(req.body, ["apiKey"])
        ?? (maskedConfigKey(req.body?.headers, () => true)
            ? `headers.${maskedConfigKey(req.body?.headers, () => true)} is the redaction placeholder shown in API responses, not a credential — supply the real value`
            : null);
      if (maskedCreate) return res.status(400).json({ message: maskedCreate });
    }
    // Redact BOTH apiKey and headers before logging. Custom headers routinely carry
    // outbound-auth credentials (Authorization / X-Api-Key / bearer tokens) under
    // operator-chosen names — the same reason maskModel masks them in the RESPONSE
    // (line ~7568). Logging the raw body leaked those live gateway/provider secrets
    // in cleartext to anyone with log access. Mask every header value, mirroring the
    // response path.
    const { apiKey: _redacted, headers: _rawHeaders, ...loggableBody } = req.body;
    routeLog.info("Creating AI model", { ...loggableBody, headers: maskModelHeaders(req.body.headers) });
    // Accept common field aliases so curl / integration callers don't have
    // to know the exact internal column names. Two-way mirroring between
    // displayName↔name keeps both populated; provider→modelType handles
    // OpenAI-SDK-shaped payloads; apiEndpoint→endpoint handles UI forms.
    const b = req.body;
    // `||`, not `??`: a field that arrived as an EMPTY STRING is missing, not
    // supplied. With `??` a `name: ""` skipped the displayName fallback and
    // went on to satisfy a NOT NULL column, which is how a model with no
    // identifier was persisted and reported as added (B55-CONFIG-005). The
    // schema now refuses a blank name outright; this makes the mirroring do
    // its job first, so a caller that sent only displayName still succeeds.
    const _normalisedModelBody = {
      ...b,
      name: b.name || b.displayName || b.modelName,
      displayName: b.displayName || b.name || b.modelName,
      modelType: b.modelType || b.provider,
      endpoint: b.endpoint || b.apiEndpoint || b.baseUrl,
    };
    const _modelDataParsed = insertAiModelSchema.safeParse({
      ..._normalisedModelBody,
      tenantId,
    });
    if (!_modelDataParsed.success) return res.status(400).json({ message: "Validation failed", details: _modelDataParsed.error.issues });
    const modelData = _modelDataParsed.data;
    const model = await storage.createAiModel(modelData);
    CacheService.getInstance().delete('query', `ai-models:${tenantId}`);
    invalidateAiModelCache(tenantId);
    res.status(201).json(maskModel(model));
  } catch (error: any) {
    routeLog.error(`AI model creation error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Invalid model data" });
  }
});

// Single-item GET (API_GAPS backlog closure). apiKey is masked with maskModel,
// the same helper the list route uses — the response never carries the key.
app.get("/api/ai-models/:id", isAuthenticated, apiLimiter, enforceTenantIsolation, async (req: any, res) => {
  try {
    const model = await storage.getAiModel(req.params.id);
    if (!model) return res.status(404).json({ message: "Model not found" });
    if (!assertTenantAccess(req, res, (model as any).tenantId, "Model")) return;
    res.json(maskModel(model));
  } catch (error: any) {
    routeLog.error(`Error fetching AI model: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to fetch AI model" });
  }
});

app.patch("/api/ai-models/:id", isAuthenticated, apiLimiter, requireAdmin, requireScope("manage:ai"), enforceTenantIsolation, async (req, res) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;

    // Verify model exists and belongs to tenant
    const existingModel = await storage.getAiModel(id);
    if (!existingModel) return res.status(404).json({ message: "Model not found" });
    if (!assertTenantAccess(req, res, (existingModel as any).tenantId, "Model")) return;
    
    // SSRF guard: reject private/loopback endpoints before storing.
    // Resolve modelType from the patch body or existing model for the exemption check.
    const effectiveModelType = req.body.modelType ?? (existingModel as any).modelType;
    if (req.body.endpoint && !isAllowedFetchUrl(req.body.endpoint, effectiveModelType)) {
      return res.status(400).json({ message: "Endpoint URL is not allowed. Private/loopback addresses are only permitted for local model types (ollama, vllm, llamafile, etc.)." });
    }
    // DNS-resolving re-check for every non-loopback endpoint (see create handler):
    // blocks a hostname that resolves to an internal/metadata address. Gated on a
    // loopback LITERAL, not the modelType, so it can't be bypassed by declaring a
    // local model type.
    if (req.body.endpoint && !isLoopbackEndpoint(req.body.endpoint) &&
        !(await isPublicFetchUrlSafe(req.body.endpoint))) {
      return res.status(400).json({ message: "Endpoint URL is not allowed (resolves to a non-public address)." });
    }
    // Whitelist mutable fields — prevent tenantId/id/createdAt injection
    const {
      name, displayName, modelType, endpoint, apiKey, headers, maxTokens, temperature,
      isEnabled, priority, capabilities, costPerToken, description, modelPath, modelSize,
      quantization, gpuLayers, gpuAccelerated, contextLength, batchSize, deploymentType,
      oriInstanceType, oriGpuCount, oriRegion, oriProjectId, oriInstanceId, oriInstanceStatus,
      oriEstimatedCost, healthCheckUrl, artifactStoragePath
    } = req.body;
    // Validate the enum fields the create path enforces via insertAiModelSchema
    // but this whitelist-copy PATCH did not. modelType and deploymentType are
    // TS-only `text` enums (no Postgres CHECK); getBaseUrl/getDefaultModel
    // (aiModelProvider) treat an off-enum modelType via a `default:` branch that
    // silently routes to https://api.openai.com/v1 + gpt-4o, and clampTemperature
    // keys its ceiling on modelType==="anthropic" — so a typo'd PATCH silently
    // re-provisions provider routing. Reject out-of-enum values, matching create.
    if (modelType !== undefined && !new Set(["custom_api", "openai", "anthropic", "google", "local", "ollama", "huggingface", "vllm", "llamafile", "gguf", "transformers", "onnx", "tensorrt"]).has(modelType)) {
      return res.status(400).json({ message: "modelType is not a recognized value" });
    }
    if (deploymentType !== undefined && !new Set(["cloud_api", "local_server", "docker", "native", "serverless", "ori_gpu"]).has(deploymentType)) {
      return res.status(400).json({ message: "deploymentType must be one of cloud_api|local_server|docker|native|serverless|ori_gpu" });
    }
    // The same non-blank invariant the create path enforces (B55-CONFIG-005):
    // an update may not empty out the identifier an inference request is built
    // from, and " " is as unusable as "".
    for (const [field, value] of [["name", name], ["displayName", displayName]] as const) {
      if (value !== undefined && String(value).trim() === "") {
        return res.status(400).json({ message: `${field} cannot be blank` });
      }
    }
    const updateData: Record<string, any> = {};
    const safe = { name, displayName, modelType, endpoint, apiKey, headers, maxTokens,
      temperature, isEnabled, priority, capabilities, costPerToken, description, modelPath,
      modelSize, quantization, gpuLayers, gpuAccelerated, contextLength, batchSize,
      deploymentType, oriInstanceType, oriGpuCount, oriRegion, oriProjectId, oriInstanceId,
      oriInstanceStatus, oriEstimatedCost, healthCheckUrl, artifactStoragePath };
    for (const [k, v] of Object.entries(safe)) {
      if (v !== undefined) updateData[k] = v;
    }
    // Moving the endpoint (or the model type, which picks the default base URL)
    // while the key or a header stays masked/omitted would send the stored
    // secret to the new host. The request must carry them in plaintext
    // (server/lib/credentialDestination.ts).
    const ex = existingModel as any;
    const moved =
      endpoint !== undefined && endpoint !== null && endpoint !== "" && String(endpoint) !== String(ex.endpoint ?? "") ? "endpoint"
      : modelType !== undefined && modelType !== ex.modelType ? "modelType" : null;
    const keyProblem = credentialMustBeReentered(moved, [
      { field: "apiKey", stored: ex.apiKey, incoming: apiKey },
      ...bagCredentials("headers", ex.headers, headers, () => true),
    ]);
    if (keyProblem) return res.status(400).json({ message: keyProblem });
    // Never allow updating apiKey to the placeholder mask value (sent back by the list endpoint)
    if (updateData.apiKey === "***hidden***") delete updateData.apiKey;
    // Restore any header values the client posted back unchanged as the mask
    // placeholder, so an untouched masked header doesn't overwrite the real one.
    if (updateData.headers) unmaskModelHeadersInto(updateData.headers, (existingModel as any).headers);
    const model = await storage.updateAiModel(id, updateData);
    CacheService.getInstance().delete('query', `ai-models:${tenantId}`);
    invalidateAiModelCache(tenantId);
    res.json(maskModel(model));
  } catch (error: any) {
    routeLog.error(`Error updating AI model: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(400).json({ message: "Failed to update model" });
  }
});

/**
 * Retire a model configuration (B55-CONFIG-006).
 *
 * There was no delete route and no delete action on the card — only a toggle,
 * a test and a configure — so an invalid, replaced, duplicated or
 * audit-created model could be persisted and never removed through a
 * supported path; `DELETE /api/ai-models/:id` answered 404 from the SPA
 * catch-all. Disabling is not the same thing: the record stays selectable in
 * task assignment, keeps its metadata, and can be re-enabled by accident.
 *
 * Guarded exactly like the other mutating model routes (admin + manage:ai +
 * tenant ownership), and it refuses to strand a running task: a model still
 * referenced by task assignments returns 409 naming them, so the operator
 * reassigns deliberately instead of discovering the gap at inference time.
 * `?force=true` deletes both, for the case where that IS the intent — the
 * assignment rows cascade with the model.
 */
app.delete("/api/ai-models/:id", isAuthenticated, apiLimiter, requireAdmin, requireScope("manage:ai"), enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;
    const model = await storage.getAiModel(id);
    if (!model) return res.status(404).json({ message: "Model not found" });
    if (!assertTenantAccess(req, res, (model as any).tenantId, "Model")) return;

    const assignments = (await storage.getAiTaskAssignments(tenantId))
      .filter((a: any) => a.modelId === id);
    const force = String(req.query.force ?? "") === "true";
    if (assignments.length > 0 && !force) {
      return res.status(409).json({
        message:
          `"${(model as any).displayName ?? (model as any).name}" is still assigned to ` +
          `${assignments.length} task${assignments.length === 1 ? "" : "s"}. Reassign ${assignments.length === 1 ? "it" : "them"} first, ` +
          `or delete with ?force=true to remove the assignments too.`,
        assignedTasks: assignments.map((a: any) => a.taskType),
      });
    }

    await storage.deleteAiModel(id);
    // Every surface that caches a model list or a routing decision — the list
    // endpoint's query cache, the provider-routing cache — must forget it, or
    // a deleted model keeps being offered and selected until a process restart.
    CacheService.getInstance().delete('query', `ai-models:${tenantId}`);
    invalidateAiModelCache(tenantId);
    // Model lifecycle is a configuration change with security weight: the
    // model that reads a tenant's security logs is who processes their data.
    auditLog(SecurityEvents.AI_CONFIG_CHANGE, {
      action: "ai_model_deleted",
      modelId: id,
      modelName: (model as any).name,
      deploymentType: (model as any).deploymentType,
      assignmentsRemoved: force ? assignments.length : 0,
      tenantId,
    }, req);
    res.json({ success: true, id, assignmentsRemoved: force ? assignments.length : 0 });
  } catch (error: any) {
    routeLog.error(`Error deleting AI model: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to delete model" });
  }
});

app.post("/api/ai-models/:id/test", isAuthenticated, apiLimiter, requireAdmin, requireScope("manage:ai"), enforceTenantIsolation, async (req, res) => {
  try {
    const { id } = req.params;
    const tenantId = (req as any).tenantId;
    
    // Get the actual model from storage
    const model = await storage.getAiModel(id);
    if (!model) return res.status(404).json({ message: "Model not found" });
    if (!assertTenantAccess(req, res, (model as any).tenantId, "Model")) return;

    // Test the model
    const testResult = await testAiModel(model);

    // A passed test is a measured fact worth remembering: the readiness model
    // counts a model as "answered" from ai_model_status, and a status row that
    // only the background health check writes leaves a freshly-tested model
    // reading "never answered" until the next cycle.
    try {
      const ok = !!(testResult as any)?.success;
      const prev = (await storage.getAiModelStatuses()).find((st: any) => st.modelId === id) as any;
      await storage.updateAiModelStatus(id, {
        modelId: id,
        status: ok ? "active" : "error",
        lastHealthCheck: new Date(),
        successCount: Number(prev?.successCount ?? 0) + (ok ? 1 : 0),
        errorCount: Number(prev?.errorCount ?? 0) + (ok ? 0 : 1),
        lastError: ok ? null : String((testResult as any)?.message ?? (testResult as any)?.error ?? "test failed").slice(0, 500),
        responseTime: Number((testResult as any)?.responseTime ?? (testResult as any)?.latencyMs ?? 0) || null,
      } as any);
      invalidateReadiness(tenantId);
    } catch (e: any) {
      routeLog.warn(`could not record AI model test outcome: ${e?.message ?? String(e)}`);
    }

    res.json(testResult);
  } catch (error: any) {
    routeLog.error(`POST /api/ai-models/:id/test failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Model test failed" });
  }
});
}
