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
 */

import { createChildLogger } from "./logger";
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
    max_tokens: 2000,
    temperature: 0.2,
  };
}

function extractContent(data: any): string {
  if (data?.choices?.[0]?.message?.content) return data.choices[0].message.content;
  if (data?.choices?.[0]?.text) return data.choices[0].text;
  if (data?.content) return Array.isArray(data.content) ? data.content.map((c: any) => c.text).join("") : data.content;
  if (data?.candidates?.[0]?.content?.parts?.[0]?.text) return data.candidates[0].content.parts[0].text;
  if (data?.response) return data.response;
  if (typeof data === "string") return data;
  return JSON.stringify(data);
}

function parseThreatsFromContent(content: string): ThreatInsight[] {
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

  // Try 4: Extract structured threat info from plain text (only if high-confidence keywords present)
  const threatKeywords = /(?:critical|high|malicious|exploit|ransomware|trojan|c2|exfiltration|credential.?dump|brute.?force|lateral.?movement)/i;
  if (content.length > 50 && threatKeywords.test(content)) {
    // Determine severity from content
    const severity = /critical|ransomware|credential.?dump/i.test(content) ? "critical"
      : /high|exploit|trojan|c2|exfiltration/i.test(content) ? "high"
      : /malicious|brute.?force|lateral/i.test(content) ? "medium" : "low";

    return [{
      title: "AI Threat Detection",
      description: content.substring(0, 800),
      category: "threat_detection",
      severity,
      confidence: "70.0",
      threatScore: severity === "critical" ? "9.0" : severity === "high" ? "7.0" : "5.0",
      iocCount: 0,
      mispTags: ["ai-analysis"],
    }];
  }

  return [];
}

function validateThreatInsight(t: any): boolean {
  return t && typeof t === "object" && typeof t.title === "string" && t.title.length > 0;
}

export async function callAIForAnalysis(
  model: AIModelConfig,
  prompt: string
): Promise<AIAnalysisResult> {
  const timeoutMs = model.timeoutMs || 120000;
  const modelType = model.modelType?.toLowerCase() ?? "";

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
      return { success: true, threats: parseThreatsFromContent(content), modelUsed: model.name };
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
      return { success: true, threats: parseThreatsFromContent(content), modelUsed: model.name };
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
      return { success: true, threats: parseThreatsFromContent(extractContent(data)), modelUsed: model.name };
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
      // private ranges, with three operator-trusted exceptions:
      //   - the model is a known LOCAL_MODEL_TYPES (ollama/vllm/llamafile/...) —
      //     the operator's own host IS the target for these runtimes.
      //   - the OLLAMA_BASE_URL set in the deploy environment.
      //   - any URL whose hostname matches AI_ALLOWED_LOCAL_HOSTS (comma-separated).
      // The exclusion for LOCAL_MODEL_TYPES does NOT apply to `custom_api` —
      // custom_api is the catch-all type for tenant-configured external endpoints
      // and must still go through the SSRF check (set type to `local`/`ollama`
      // explicitly when self-hosting).
      const localBypassTypes = new Set([...LOCAL_MODEL_TYPES].filter(t => t !== "custom_api"));
      if (model.endpoint) {
        try {
          const u = new URL(endpoint);
          const h = u.hostname.toLowerCase();
          const privateRanges = [/^10\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^169\.254\./, /^127\./, /^0\.0\.0\.0$/, /^::1$/];
          // Also treat cloud-metadata hostnames, localhost, *.internal, and
          // non-dotted-quad IP encodings (decimal/hex integer, IPv4-mapped IPv6)
          // as private — the plain dotted-quad regexes miss all of these, and a
          // metadata endpoint (169.254.169.254 via metadata.google.internal or
          // http://2130706433) is the classic SSRF target. Trusted-local bypass
          // below still applies for a legitimately-configured local model host.
          const privateHost = privateRanges.some(p => p.test(h))
            || h === "localhost" || h === "metadata.google.internal"
            || h.endsWith(".internal") || h.endsWith(".local")
            || /^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)
            || /^::ffff:/i.test(h) || /^\[?::ffff:/i.test(h);
          if (privateHost) {
            // Operator-trusted local endpoints bypass the block.
            const trustedByType = localBypassTypes.has(modelType);
            const trustedBase = (process.env.OLLAMA_BASE_URL || "").replace(/\/$/, "").toLowerCase();
            const trustedHosts = new Set(
              (process.env.AI_ALLOWED_LOCAL_HOSTS || "")
                .split(",").map(s => s.trim().toLowerCase()).filter(Boolean)
            );
            const trustedByBase = trustedBase && endpoint.toLowerCase().startsWith(trustedBase);
            const trustedByHost = trustedHosts.has(h);
            if (!trustedByType && !trustedByBase && !trustedByHost) {
              throw new Error(`endpoint resolves to a private address: ${h}`);
            }
          }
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

      const response = await fetch(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(buildOpenAICompatibleRequest(model.name, prompt)),
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!response.ok) {
        throw new Error(`Local model API (${endpoint}): ${response.status} ${response.statusText}`);
      }

      const data = await response.json();
      return {
        success: true,
        threats: parseThreatsFromContent(extractContent(data)),
        modelUsed: `${modelType}/${model.name}`,
      };
    }

    // ── Fallback: rule-based ──────────────────────────────────────────────
    return { success: false, threats: [], error: `Unsupported model type: ${modelType}`, isRuleBased: true };

  } catch (error: any) {
    const msg = error instanceof Error ? error.message : String(error);
    aiLog.error(`callAIForAnalysis failed (${modelType}/${model.name}): ${msg}`, { stack: error instanceof Error ? error.stack : undefined });
    return { success: false, threats: [], error: msg };
  }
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
