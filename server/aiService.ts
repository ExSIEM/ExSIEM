/**
 * Unified AI Inference Service
 * Routes to the correct provider based on modelType:
 *   openai, anthropic, google, azure        — cloud APIs
 *   ollama, vllm, local, llamafile, gguf    — on-premise GPU/CPU
 *   huggingface, transformers, onnx, tensorrt — local inference
 *   custom_api                               — any OpenAI-compatible endpoint
 *
 * All local models are treated as OpenAI-compatible (/v1/chat/completions).
 * Ollama, vLLM, llama.cpp server, LM Studio, and llamafile all speak this protocol.
 *
 * #StumpIndustriesLLC;)
 */

import { scrubPromptFor } from "./lib/aiOutboundScrub";
import { filterModelOutput } from "./lib/aiOutputFilter";
import { createChildLogger } from "./logger";
import { guardedFetch } from "./lib/ssrfGuard";
import { buildOpenAIChatTokenParams } from "./aiModelProvider";
const aiLog = createChildLogger("ai-service");

export interface AIModelConfig {
  modelType: string;
  name: string;
  endpoint?: string;
  apiKey?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

export interface ThreatInsight {
  title: string;
  description: string;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  confidence: string;
  threatScore: string;
  iocCount: number;
  mispTags: string[];
}

export interface AIAnalysisResult {
  success: boolean;
  threats: ThreatInsight[];
  error?: string;
  modelUsed?: string;
  isRuleBased?: boolean;
  /**
   * The model's verbatim text, kept alongside the parsed threats (V69-AI-001).
   * parseThreatsFromContent is a STRUCTURED-threat extractor; callers that
   * prompt for prose (the offense summary asks for markdown) get an empty
   * threats array whenever the prose doesn't parse — which is a parsing gap,
   * not an absence of threats. Discarding the text forced those callers to
   * invent a conclusion; one invented "no specific threats identified" on a
   * live high-severity brute-force offense. Present ONLY as clearly-labeled
   * untrusted analysis output: it is model text influenced by ingested logs.
   */
  rawContent?: string;
}

const LOCAL_MODEL_TYPES = new Set([
  "ollama", "vllm", "local", "llamafile", "gguf",
  "huggingface", "transformers", "onnx", "tensorrt", "custom_api"
]);

const OLLAMA_BASE = process.env.OLLAMA_BASE_URL || "http://localhost:11434";
const LOCAL_AI_BASE = process.env.LOCAL_AI_BASE_URL || "http://localhost:8080";

const LOCAL_DEFAULT_ENDPOINTS: Record<string, string> = {
  ollama:        `${OLLAMA_BASE}/v1`,
  vllm:          `${process.env.VLLM_BASE_URL || "http://localhost:8000"}/v1`,
  local:         `${LOCAL_AI_BASE}/v1`,
  llamafile:     `${LOCAL_AI_BASE}/v1`,
  huggingface:   `${LOCAL_AI_BASE}/v1`,
  transformers:  `${LOCAL_AI_BASE}/v1`,
  tensorrt:      `${LOCAL_AI_BASE}/v1`,
  onnx:          `${LOCAL_AI_BASE}/v1`,
  gguf:          `${LOCAL_AI_BASE}/v1`,
};

function buildOpenAICompatibleRequest(modelName: string, prompt: string) {
  return {
    model: modelName,
    messages: [{ role: "user" as const, content: prompt }],
    // V71-AI-002: dialect-aware budget via the SAME helper runtime inference
    // and the model test use. This builder hand-wrote max_tokens: 2000, which
    // a GPT-5/o-series model spends entirely on hidden reasoning
    // (finish_reason "length", empty visible message) — so the analysis paths
    // got empty completions from the very model whose /test had just passed.
    ...buildOpenAIChatTokenParams(modelName, 2000),
    temperature: 0.2,
  };
}

function extractContent(data: any): string {
  return filterModelOutput(extractContentRaw(data), "aiService");
}
function extractContentRaw(data: any): string {
  if (data?.choices?.[0]?.message?.content) return data.choices[0].message.content;
  if (data?.choices?.[0]?.text) return data.choices[0].text;
  if (data?.content) return Array.isArray(data.content) ? data.content.map((c: any) => c.text).join("") : data.content;
  if (data?.candidates?.[0]?.content?.parts?.[0]?.text) return data.candidates[0].content.parts[0].text;
  if (data?.response) return data.response;
  if (typeof data === "string") return data;
  return JSON.stringify(data);
}

/**
 * STRICT assistant-text extractor for health checks (V69-AI-002). Unlike
 * extractContent above, this has NO JSON.stringify last resort — that fallback
 * makes literally any HTTP-200 body look like non-empty content, which is
 * exactly how the model test reported green on an empty completion. Returns ""
 * when the provider produced no visible assistant text. Also understands
 * Ollama's native /api/chat shape ({message:{content}}), which the inference
 * paths never see (they use the OpenAI-compatible /v1 endpoint).
 */
export function extractAssistantText(data: any): string {
  return filterModelOutput(extractAssistantTextRaw(data), "aiService");
}
function extractAssistantTextRaw(data: any): string {
  if (typeof data?.choices?.[0]?.message?.content === "string") return data.choices[0].message.content;
  if (typeof data?.choices?.[0]?.text === "string") return data.choices[0].text;
  if (typeof data?.message?.content === "string") return data.message.content;
  if (data?.content) {
    if (Array.isArray(data.content)) return data.content.map((c: any) => (typeof c?.text === "string" ? c.text : "")).join("");
    if (typeof data.content === "string") return data.content;
  }
  if (typeof data?.candidates?.[0]?.content?.parts?.[0]?.text === "string") return data.candidates[0].content.parts[0].text;
  if (typeof data?.response === "string") return data.response;
  if (typeof data === "string") return data;
  return "";
}

export function parseThreatsFromContent(content: string): ThreatInsight[] {
  // Strip markdown code fences if present
  let cleaned = content.replace(/```json?\s*/gi, "").replace(/```\s*/g, "").trim();

  try {
    // Try 1: Full JSON object with "threats" array
    const jsonMatch = cleaned.match(/\{[^{}]*"threats"\s*:\s*\[[\s\S]*?\]\s*\}/);
    if (jsonMatch) {
      const parsed = JSON.parse(jsonMatch[0]);
      if (Array.isArray(parsed.threats) && parsed.threats.length > 0) {
        return parsed.threats.filter(validateThreatInsight);
      }
    }
  } catch {}

  try {
    // Try 2: Raw JSON array of threat objects
    const arrMatch = cleaned.match(/\[[\s\S]*\]/);
    if (arrMatch) {
      const arr = JSON.parse(arrMatch[0]);
      if (Array.isArray(arr) && arr.length > 0 && arr[0].title) {
        return arr.filter(validateThreatInsight);
      }
    }
  } catch {}

  try {
    // Try 3: Single JSON threat object
    const objMatch = cleaned.match(/\{[\s\S]*"title"[\s\S]*\}/);
    if (objMatch) {
      const obj = JSON.parse(objMatch[0]);
      if (validateThreatInsight(obj)) return [obj];
    }
  } catch {}

  // No structured threats in the reply. A "Try 4" used to live here that turned
  // ANY reply over 50 characters containing high/critical/exploit/c2/brute force…
  // into one threat titled "AI Threat Detection", severity read off the
  // keywords — so the prose "No critical or high severity threats were
  // identified" became a critical finding at score 9.0, the offense summary
  // served it as model analysis at confidence 0.9 (around the synthesis guard),
  // and the upload path auto-created a critical offense from it. A plain-text
  // reply is prose: the caller gets it as rawContent and judges prose as prose
  // (2026-10-12).
  return [];
}

function validateThreatInsight(t: any): boolean {
  return t && typeof t === "object" && typeof t.title === "string" && t.title.length > 0;
}

export async function callAIForAnalysis(
  model: AIModelConfig,
  rawPrompt: string
): Promise<AIAnalysisResult> {
  const timeoutMs = model.timeoutMs || 120000;
  const modelType = model.modelType?.toLowerCase() ?? "";
  // Credentials in the evidence do not go to a model somebody else runs
  // (server/lib/aiOutboundScrub.ts). Every branch below sends `prompt`; where it
  // goes is the model's own endpoint, or — for a local model type with none
  // set — the local default. A cloud type with no endpoint is the provider's API.
  const destination = model.endpoint ?? (LOCAL_MODEL_TYPES.has(modelType) ? (LOCAL_DEFAULT_ENDPOINTS[modelType] ?? "http://localhost:11434/v1") : null);
  const prompt = scrubPromptFor(destination, rawPrompt);

  try {
    // ── Cloud: Anthropic ──────────────────────────────────────────────────
    if (modelType === "anthropic" || model.endpoint?.includes("anthropic.com")) {
      const apiKey = model.apiKey || process.env.ANTHROPIC_API_KEY;
      if (!apiKey) throw new Error("Anthropic API key not configured");
      const response = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": apiKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model: model.name || process.env.CLAUDE_MODEL || "claude-sonnet-4-6",
          max_tokens: 2000,
          // Pin the same low temperature as the OpenAI (buildOpenAICompatibleRequest,
          // 0.2) and Google (generationConfig, 0.2) branches. The Anthropic Messages
          // API defaults temperature to 1.0 when omitted, so Anthropic tenants ran
          // structured threat-analysis hot — high-variance severity/threatScore and a
          // materially higher malformed-JSON rate (which degrades to the weak keyword
          // heuristic or []), while OpenAI/Google tenants ran the identical task at 0.2.
          temperature: 0.2,
          messages: [{ role: "user", content: prompt }],
        }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) throw new Error(`Anthropic API: ${response.status} ${response.statusText}`);
      const data = await response.json();
      const content = extractContent(data);
      // rawContent is analyst-facing (V71-AI-002): STRICT extraction only —
      // extractContent's stringify fallback would launder an empty completion
      // into "prose" that is really serialized provider transport JSON.
      return { success: true, threats: parseThreatsFromContent(content), modelUsed: model.name, rawContent: extractAssistantText(data) };
    }

    // ── Cloud: Google Gemini ──────────────────────────────────────────────
    if (modelType === "google" || model.endpoint?.includes("generativelanguage")) {
      const apiKey = model.apiKey || process.env.GOOGLE_AI_API_KEY;
      if (!apiKey) throw new Error("Google AI API key not configured");
      const modelName = model.name || "gemini-1.5-pro";
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent`;
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-goog-api-key": apiKey },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { maxOutputTokens: 2000, temperature: 0.2 },
        }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) throw new Error(`Google AI API: ${response.status} ${response.statusText}`);
      const data = await response.json();
      const content = extractContent(data);
      // rawContent is analyst-facing (V71-AI-002): STRICT extraction only —
      // extractContent's stringify fallback would launder an empty completion
      // into "prose" that is really serialized provider transport JSON.
      return { success: true, threats: parseThreatsFromContent(content), modelUsed: model.name, rawContent: extractAssistantText(data) };
    }

    // ── Cloud: OpenAI ─────────────────────────────────────────────────────
    if (modelType === "openai" && !model.endpoint) {
      const apiKey = model.apiKey || process.env.OPENAI_API_KEY;
      if (!apiKey) throw new Error("OpenAI API key not configured");
      const response = await fetch("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${apiKey}`,
        },
        body: JSON.stringify(buildOpenAICompatibleRequest(model.name || "gpt-4o-mini", prompt)),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) throw new Error(`OpenAI API: ${response.status} ${response.statusText}`);
      const data = await response.json();
      const openaiContent = extractContent(data);
      return { success: true, threats: parseThreatsFromContent(openaiContent), modelUsed: model.name, rawContent: extractAssistantText(data) };
    }

    // ── Local / On-Premise: Ollama, vLLM, llamafile, LM Studio, etc. ──────
    if (LOCAL_MODEL_TYPES.has(modelType) || model.endpoint) {
      let baseUrl = model.endpoint?.replace(/\/$/, "") ?? LOCAL_DEFAULT_ENDPOINTS[modelType] ?? "http://localhost:11434/v1";

      // Normalize: Ollama base URL might be given as http://localhost:11434 (no /v1)
      if (!baseUrl.endsWith("/v1") && !baseUrl.endsWith("/v1/chat/completions") &&
          !baseUrl.includes("/v1/")) {
        baseUrl = `${baseUrl}/v1`;
      }

      const endpoint = baseUrl.endsWith("/chat/completions")
        ? baseUrl
        : `${baseUrl}/chat/completions`;

      // SSRF guard: any model type with a user-supplied endpoint must not point to
      // private ranges, with two operator-trusted exceptions (a loopback literal,
      // and a host the OPERATOR named in AI_ALLOWED_LOCAL_HOSTS / OLLAMA_BASE_URL).
      //
      // Decide whether this endpoint is an OPERATOR-TRUSTED local model host. A
      // trusted-local endpoint may reach a private address (self-hosted Ollama/
      // vLLM/llamafile); everything else must be public. Either way the request
      // goes through guardedFetch, which does the strong private/metadata blocking
      // with a CONNECT-TIME IP PIN, closing the DNS-rebinding TOCTOU, and refuses
      // redirects. Metadata/link-local is blocked even for a trusted-local endpoint.
      //
      // Trust is keyed on the ENDPOINT, never on modelType. Keying it on modelType
      // re-opened the very TOCTOU the pin exists to close: any model stored as
      // ollama/vllm/local/… got allowPrivateExceptMetadata regardless of its
      // hostname, so an admin-registered `http://gpu-box.attacker-dns.net:11434`
      // (public A record at store time — the only thing isAllowedFetchUrl and the
      // pre-flight DNS check can verify) could be rebound to 10.0.0.7 afterwards
      // and every subsequent inference call would dial it, with the model's
      // Authorization header and configured headers attached. The sibling path
      // aiModelProvider.shouldPinEndpoint already gates on a LOOPBACK LITERAL for
      // exactly this reason; the same stored model was safe through that path and
      // unsafe through this one.
      //
      // A self-hosted runtime on a private address is still supported — name its
      // host in AI_ALLOWED_LOCAL_HOSTS (or point OLLAMA_BASE_URL at it). That is an
      // operator decision made in the deploy environment, not something a
      // request-supplied modelType can assert.
      let trustedLocal = false;
      if (model.endpoint) {
        try {
          const u = new URL(endpoint);
          const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");

          // A loopback LITERAL cannot meaningfully rebind — the only shape trusted
          // on its own. (Matches aiModelProvider.isLoopbackLiteralEndpoint.)
          const isLoopbackLiteral = h === "localhost" || /^127\./.test(h) || h === "::1" || h.startsWith("::ffff:127.");

          // Operator-pinned local hosts — exact hostname match.
          const trustedHosts = new Set(
            (process.env.AI_ALLOWED_LOCAL_HOSTS || "")
              .split(",").map(s => s.trim().toLowerCase()).filter(Boolean)
          );
          const trustedByHost = trustedHosts.has(h);

          // OLLAMA_BASE_URL: compare parsed ORIGINS. The previous raw
          // `endpoint.startsWith(trustedBase)` matched on string shape alone, so
          // with the documented OLLAMA_BASE_URL=http://localhost:11434 an endpoint
          // of http://localhost:11434.attacker.net/v1 was "trusted" — re-granting
          // private-network reach even to `custom_api`, the one type the old
          // modelType carve-out deliberately excluded.
          let trustedByBase = false;
          const rawBase = (process.env.OLLAMA_BASE_URL || "").trim();
          if (rawBase) {
            try { trustedByBase = new URL(rawBase).origin.toLowerCase() === u.origin.toLowerCase(); } catch { /* misconfigured base — trust nothing */ }
          }

          trustedLocal = isLoopbackLiteral || trustedByHost || trustedByBase;
        } catch (urlErr: any) {
          aiLog.warn("SSRF guard blocked endpoint", { modelType, error: urlErr.message });
          return { success: false, threats: [], error: `Endpoint not allowed: ${urlErr.message}` };
        }
      }

      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        ...(model.headers ?? {}),
      };

      if (model.apiKey) {
        headers["Authorization"] = `Bearer ${model.apiKey}`;
      }

      const response = await guardedFetch(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(buildOpenAICompatibleRequest(model.name, prompt)),
        signal: AbortSignal.timeout(timeoutMs),
      }, { allowPrivateExceptMetadata: trustedLocal });

      if (!response.ok) {
        throw new Error(`Local model API (${endpoint}): ${response.status} ${response.statusText}`);
      }

      const data = await response.json();
      const localContent = extractContent(data);
      return {
        success: true,
        threats: parseThreatsFromContent(localContent),
        modelUsed: `${modelType}/${model.name}`,
        // STRICT visible-text only (V71-AI-002) — never serialized transport JSON.
        rawContent: extractAssistantText(data),
      };
    }

    // ── Fallback: rule-based ──────────────────────────────────────────────
    return { success: false, threats: [], error: `Unsupported model type: ${modelType}`, isRuleBased: true };

  } catch (error: any) {
    const msg = error instanceof Error ? error.message : String(error);
    // A timeout is an operating condition, not a defect, and its stack is pure
    // Node internals (AbortSignal.onAbort → listOnTimeout → processTimers) that
    // names neither the model nor the request. A field install logged 129 of
    // these — each with that useless stack — into a 38MB error log while a
    // local llama3 simply could not answer inside the window on a box at
    // load 10/12. Report it as the capacity signal it is: WARN, no stack, and
    // say what to change. Analysis still falls back to the rule-based path.
    const isTimeout = error?.name === "TimeoutError" || error?.name === "AbortError"
      || /abort|timed? ?out/i.test(msg);
    if (isTimeout) {
      _noteAiTimeout(model.name ?? modelType, timeoutMs);
    } else {
      aiLog.error(`callAIForAnalysis failed (${modelType}/${model.name}): ${msg}`, { stack: error instanceof Error ? error.stack : undefined });
    }
    return { success: false, threats: [], error: msg };
  }
}

// Repeated identical timeouts are one condition, not N incidents. Log the first
// few per model verbatim, then collapse to a periodic summary — the difference
// between a readable error log and 38MB of the same stack.
const _aiTimeoutState = new Map<string, { count: number; lastLoggedAt: number }>();
const AI_TIMEOUT_VERBOSE = 3;              // log this many per model before collapsing
const AI_TIMEOUT_SUMMARY_MS = 5 * 60_000;  // then at most one summary per 5 min

function _noteAiTimeout(modelName: string, timeoutMs: number) {
  const now = Date.now();
  const st = _aiTimeoutState.get(modelName) ?? { count: 0, lastLoggedAt: 0 };
  st.count++;
  const advice =
    `${modelName} did not answer within ${Math.round(timeoutMs / 1000)}s — falling back to rule-based analysis. ` +
    `A local model under load often needs longer: raise the model's timeoutMs, use a smaller model, or give the host more headroom.`;
  if (st.count <= AI_TIMEOUT_VERBOSE) {
    aiLog.warn(`AI analysis timed out: ${advice}`);
  } else if (now - st.lastLoggedAt >= AI_TIMEOUT_SUMMARY_MS) {
    aiLog.warn(`AI analysis timed out ${st.count}× so far for ${modelName}. ${advice}`);
    st.lastLoggedAt = now;
  }
  _aiTimeoutState.set(modelName, st);
}

/** Rule-based threat detection — used when no AI model is available */
export function performRuleBasedAnalysis(logContent: string): AIAnalysisResult {
  const threats: ThreatInsight[] = [];
  const lines = logContent.split("\n");

  const failedLogins = lines.filter(l => /failed.{0,20}(login|auth|password)/i.test(l)).length;
  if (failedLogins >= 3) {
    threats.push({
      title: "Brute Force Attack Detected",
      description: `${failedLogins} failed authentication attempts detected in logs`,
      category: "threat_detection",
      severity: failedLogins >= 10 ? "critical" : "high",
      confidence: "88.0",
      threatScore: failedLogins >= 10 ? "9.0" : "7.5",
      iocCount: 1,
      mispTags: ["brute-force", "authentication-abuse"],
    });
  }

  const blocked = lines.filter(l => /BLOCK|DENY|DROP|REJECT/i.test(l)).length;
  if (blocked > 0) {
    threats.push({
      title: "Network Traffic Blocked",
      description: `${blocked} blocked/denied connections detected`,
      category: "threat_detection",
      severity: "medium",
      confidence: "82.0",
      threatScore: "5.5",
      iocCount: blocked,
      mispTags: ["network-activity"],
    });
  }

  const malware = lines.filter(l => /malware|virus|trojan|ransomware|spyware|rootkit/i.test(l)).length;
  if (malware > 0) {
    threats.push({
      title: "Malware Indicator Detected",
      description: `${malware} log lines contain malware-related keywords`,
      category: "threat_detection",
      severity: "critical",
      confidence: "85.0",
      threatScore: "9.5",
      iocCount: malware,
      mispTags: ["malware", "malicious-code"],
    });
  }

  const privesc = lines.filter(l => /sudo|privilege|escalat|root|admin.*fail/i.test(l)).length;
  if (privesc >= 2) {
    threats.push({
      title: "Privilege Escalation Attempt",
      description: `${privesc} privilege-related events detected`,
      category: "incident_response",
      severity: "high",
      confidence: "78.0",
      threatScore: "7.0",
      iocCount: 0,
      mispTags: ["privilege-escalation"],
    });
  }

  return { success: true, threats, isRuleBased: true };
}

/** Probe a local Ollama instance and return available models */
export async function discoverOllamaModels(baseUrl = process.env.OLLAMA_BASE_URL || "http://localhost:11434"): Promise<string[]> {
  try {
    const res = await fetch(`${baseUrl}/api/tags`, { signal: AbortSignal.timeout(3000) });
    if (!res.ok) return [];
    const data = await res.json();
    return (data.models ?? []).map((m: any) => m.name);
  } catch {
    return [];
  }
}
