/**
 * AI Output Validator
 *
 * Validates LLM output per task type: JSON schema checks, required field
 * extraction, confidence scoring, and retry-with-schema-prompt logic.
 *
 * #StumpIndustriesLLC;)
 */

import { AiTaskPolicy } from "./aiTaskPolicies";

export interface ValidationResult {
  valid: boolean;
  confidence: number;
  parsedOutput: unknown;
  errors: string[];
  retryWithSchemaPrompt: boolean;
  requiresEscalation: boolean;
}

// ── Per-task validation schemas ───────────────────────────────────────────────

interface FieldSpec {
  key: string;
  type: "string" | "number" | "array" | "boolean";
  required: boolean;
  validate?: (v: unknown) => string | null; // returns error string or null
}

const TASK_SCHEMAS: Record<string, FieldSpec[]> = {
  severity_score: [
    {
      key: "severity",
      type: "number",
      required: true,
      validate: (v) =>
        typeof v === "number" && v >= 1 && v <= 10
          ? null
          : "severity must be a number 1-10",
    },
    {
      key: "confidence",
      type: "number",
      required: true,
      validate: (v) =>
        typeof v === "number" && v >= 0 && v <= 1
          ? null
          : "confidence must be a float 0-1",
    },
    { key: "reason", type: "string", required: true },
    { key: "recommended_action", type: "string", required: true },
  ],
  mitre_map: [
    {
      key: "tactics",
      type: "array",
      required: true,
      validate: (v) => (Array.isArray(v) ? null : "tactics must be an array"),
    },
    {
      key: "techniques",
      type: "array",
      required: true,
      validate: (v) => {
        if (!Array.isArray(v)) return "techniques must be an array";
        const bad = (v as unknown[]).filter(
          (t) => typeof t !== "string" || !/^T\d{4}(\.\d{3})?$/.test(t as string)
        );
        return bad.length === 0
          ? null
          : `invalid technique IDs: ${bad.slice(0, 3).join(", ")}`;
      },
    },
    {
      key: "confidence",
      type: "number",
      required: true,
      validate: (v) =>
        typeof v === "number" && v >= 0 && v <= 1
          ? null
          : "confidence must be a float 0-1",
    },
  ],
  log_parse: [
    { key: "timestamp", type: "string", required: true },
    { key: "event_type", type: "string", required: true },
    {
      key: "confidence",
      type: "number",
      required: false,
      validate: (v) =>
        v === undefined || (typeof v === "number" && v >= 0 && v <= 1)
          ? null
          : "confidence must be a float 0-1",
    },
  ],
  source_classify: [
    { key: "source_type", type: "string", required: true },
    {
      key: "confidence",
      type: "number",
      required: true,
      validate: (v) =>
        typeof v === "number" && v >= 0 && v <= 1
          ? null
          : "confidence must be a float 0-1",
    },
  ],
  ioc_enrichment: [
    { key: "ioc_type", type: "string", required: true },
    { key: "verdict", type: "string", required: true },
    {
      key: "confidence",
      type: "number",
      required: false,
      validate: (v) =>
        v === undefined || (typeof v === "number" && v >= 0 && v <= 1)
          ? null
          : "confidence must be a float 0-1",
    },
  ],
  false_positive_review: [
    { key: "is_false_positive", type: "boolean", required: true },
    { key: "reason", type: "string", required: true },
    {
      key: "confidence",
      type: "number",
      required: true,
      validate: (v) =>
        typeof v === "number" && v >= 0 && v <= 1
          ? null
          : "confidence must be a float 0-1",
    },
  ],
  anomaly_detection: [
    { key: "anomaly_detected", type: "boolean", required: true },
    { key: "anomaly_type", type: "string", required: false },
    {
      key: "confidence",
      type: "number",
      required: false,
      validate: (v) =>
        v === undefined || (typeof v === "number" && v >= 0 && v <= 1)
          ? null
          : "confidence must be a float 0-1",
    },
  ],
};

// ── Confidence extraction ─────────────────────────────────────────────────────

function extractConfidence(rawOutput: string, parsed: unknown): number {
  // 1. From parsed JSON object
  if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>;
    if (typeof obj["confidence"] === "number") {
      return Math.min(1, Math.max(0, obj["confidence"] as number));
    }
  }

  // 2. Regex scan in raw text
  const m = rawOutput.match(/"confidence"\s*:\s*(0?\.\d+|1(?:\.0+)?)/);
  if (m) {
    const val = parseFloat(m[1]);
    if (!isNaN(val)) return Math.min(1, Math.max(0, val));
  }

  return -1; // caller will apply task-specific default
}

// ── Free-text tasks (no JSON required) ───────────────────────────────────────

function validateFreeText(
  taskType: string,
  rawOutput: string,
  policy: AiTaskPolicy
): ValidationResult {
  const errors: string[] = [];

  if (taskType === "executive_summary") {
    if (rawOutput.trim().length < 100) {
      errors.push("executive_summary must be at least 100 characters");
    }
  }

  // attack_chain_reasoning's ≥200-char coherence gate lives in validateOutput
  // but is only reached when policy.requireJson is true; its shipped default is
  // requireJson:false, which returns here first, so the gate never ran and a
  // 1-char "analysis" validated as coherent with no escalation. Enforce the
  // same floor on the free-text path so short/garbage reasoning is rejected.
  if (taskType === "attack_chain_reasoning") {
    if (rawOutput.trim().length < 200) {
      errors.push("reasoning output too short");
    }
  }

  const confidence = extractConfidence(rawOutput, null);
  const finalConfidence = confidence >= 0 ? confidence : 0.85;
  const valid = errors.length === 0;

  return {
    valid,
    confidence: finalConfidence,
    parsedOutput: rawOutput,
    errors,
    retryWithSchemaPrompt: false,
    requiresEscalation: !valid || finalConfidence < policy.confidenceThreshold,
  };
}

// ── JSON task validator ───────────────────────────────────────────────────────

function validateJson(
  taskType: string,
  rawOutput: string,
  policy: AiTaskPolicy
): ValidationResult {
  let parsed: unknown;
  const errors: string[] = [];

  // Attempt to extract JSON from markdown code blocks or raw text
  const jsonCandidate = extractJsonString(rawOutput);

  try {
    parsed = JSON.parse(jsonCandidate);
  } catch {
    return {
      valid: false,
      confidence: 0,
      parsedOutput: null,
      errors: ["output is not valid JSON"],
      retryWithSchemaPrompt: true,
      requiresEscalation: policy.escalateOnInvalidJson,
    };
  }

  // Field-level validation
  const schema = TASK_SCHEMAS[taskType];
  if (schema) {
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      // A scalar/array top-level value can't satisfy an object field schema, and
      // `key in obj` would throw on a non-object — treat as invalid, not a crash.
      errors.push("output is not a JSON object");
    } else {
      const obj = parsed as Record<string, unknown>;
      for (const field of schema) {
        if (field.required && !(field.key in obj)) {
          errors.push(`missing required field: ${field.key}`);
          continue;
        }
        if (!(field.key in obj)) continue;
        const val = obj[field.key];
        // Enforce the declared `type`. Previously only `required` + the optional
        // `validate` fn were checked, so type-only fields with no validate — the
        // security-gating booleans is_false_positive / anomaly_detected — accepted
        // ANY JSON type. A string like "this is NOT a false positive" passed and
        // read as truthy downstream, suppressing a genuine alert as a false positive.
        if (val === null || val === undefined) {
          // Present-but-null is malformed for a required field; optional nulls are
          // allowed (several prompts specify "<string or null>").
          if (field.required) errors.push(`field ${field.key} must be a ${field.type}`);
          continue;
        }
        const typeOk =
          field.type === "array"   ? Array.isArray(val) :
          field.type === "number"  ? typeof val === "number" :
          field.type === "boolean" ? typeof val === "boolean" :
          /* string */               typeof val === "string";
        if (!typeOk) {
          errors.push(`field ${field.key} must be a ${field.type}`);
        } else if (field.validate) {
          const err = field.validate(val);
          if (err) errors.push(err);
        }
      }
    }
  }

  const confidence = extractConfidence(rawOutput, parsed);
  const defaultConfidence =
    taskType === "attack_chain_reasoning" ? 0.7 : 0.75;
  const finalConfidence = confidence >= 0 ? confidence : defaultConfidence;

  const valid = errors.length === 0;
  return {
    valid,
    confidence: finalConfidence,
    parsedOutput: parsed,
    errors,
    retryWithSchemaPrompt: !valid && policy.requireJson,
    requiresEscalation:
      !valid ||
      (finalConfidence < policy.confidenceThreshold &&
        policy.escalateOnLowConfidence),
  };
}

// Strip markdown code fences and find the first JSON object/array embedded in prose.
function extractJsonString(raw: string): string {
  // Remove ```json ... ``` fences
  const fenceMatch = raw.match(/```(?:json)?\s*([\s\S]*?)```/);
  if (fenceMatch) return fenceMatch[1].trim();

  // Models routinely prefix the JSON with prose that itself contains brackets —
  // e.g. a MITRE citation `Mapped to [T1059]: {…}` or a bracketed severity tag.
  // The old heuristic took the FIRST `[`/`{` and paired it with the LAST matching
  // closer, so a leading `[T1059]` captured `[ … ]` all the way to a `]` *inside*
  // the real object → JSON.parse threw and a perfectly valid reply was rejected
  // (needless escalation + schema retry). Instead, scan each candidate opener and
  // return the first whose STRING-AWARE balanced span actually parses as JSON.
  for (let i = 0; i < raw.length; i++) {
    const openChar = raw[i];
    if (openChar !== "{" && openChar !== "[") continue;
    const closeChar = openChar === "{" ? "}" : "]";
    let depth = 0, inStr = false, esc = false;
    for (let j = i; j < raw.length; j++) {
      const c = raw[j];
      if (inStr) {
        if (esc) esc = false;
        else if (c === "\\") esc = true;
        else if (c === '"') inStr = false;
        continue;
      }
      if (c === '"') { inStr = true; continue; }
      // Only count brackets of the opener's own type — a nested array inside an
      // object (or vice-versa) doesn't affect this structure's depth.
      if (c === openChar) depth++;
      else if (c === closeChar) {
        depth--;
        if (depth === 0) {
          const candidate = raw.slice(i, j + 1);
          try { JSON.parse(candidate); return candidate; } catch { /* not JSON — try next opener */ }
          break;
        }
      }
    }
  }

  // Fallback: original first-bracket / last-closer heuristic — keeps prior
  // behavior for genuinely malformed replies that never parse cleanly.
  const start = raw.search(/[\[{]/);
  if (start === -1) return raw;
  const openChar = raw[start];
  const closeChar = openChar === "{" ? "}" : "]";
  const end = raw.lastIndexOf(closeChar);
  if (end > start) return raw.slice(start, end + 1);

  return raw;
}

// ── Public API ────────────────────────────────────────────────────────────────

export function validateOutput(
  taskType: string,
  rawOutput: string,
  policy: AiTaskPolicy
): ValidationResult {
  if (!rawOutput || rawOutput.trim().length === 0) {
    return {
      valid: false,
      confidence: 0,
      parsedOutput: null,
      errors: ["empty output"],
      retryWithSchemaPrompt: policy.requireJson,
      requiresEscalation: true,
    };
  }

  if (!policy.requireJson) {
    return validateFreeText(taskType, rawOutput, policy);
  }

  // attack_chain_reasoning may be free text even when requireJson is set
  if (taskType === "attack_chain_reasoning") {
    const jsonResult = validateJson(taskType, rawOutput, policy);
    if (jsonResult.valid) return jsonResult;
    // Fall back to free-text treatment with moderate confidence
    const conf = extractConfidence(rawOutput, null);
    const finalConf = conf >= 0 ? conf : 0.7;
    const isCoherent = rawOutput.trim().length >= 200;
    return {
      valid: isCoherent,
      confidence: finalConf,
      parsedOutput: rawOutput,
      errors: isCoherent ? [] : ["reasoning output too short"],
      retryWithSchemaPrompt: false,
      requiresEscalation:
        !isCoherent || finalConf < policy.confidenceThreshold,
    };
  }

  return validateJson(taskType, rawOutput, policy);
}

// ── Schema retry prompts ──────────────────────────────────────────────────────

const SCHEMA_PROMPTS: Record<string, string> = {
  severity_score: `
Respond ONLY with valid JSON matching this exact schema — no prose, no markdown:
{"severity": <integer 1-10>, "confidence": <float 0-1>, "reason": "<string>", "recommended_action": "<string>"}`,

  mitre_map: `
Respond ONLY with valid JSON matching this exact schema:
{"tactics": ["<string>", ...], "techniques": ["T####", ...], "confidence": <float 0-1>}
Technique IDs must follow the format T#### or T####.### (e.g. T1059, T1059.001).`,

  log_parse: `
Respond ONLY with valid JSON matching this exact schema:
{"timestamp": "<ISO8601>", "source_ip": "<ip or null>", "user": "<user or null>", "event_type": "<string>", "confidence": <float 0-1>}`,

  source_classify: `
Respond ONLY with valid JSON matching this exact schema:
{"source_type": "<string>", "confidence": <float 0-1>}`,

  ioc_enrichment: `
Respond ONLY with valid JSON:
{"ioc_type": "<ip|domain|hash|url>", "verdict": "<malicious|suspicious|benign|unknown>", "confidence": <float 0-1>, "details": "<string>"}`,

  false_positive_review: `
Respond ONLY with valid JSON:
{"is_false_positive": <true|false>, "reason": "<string>", "confidence": <float 0-1>}`,

  anomaly_detection: `
Respond ONLY with valid JSON:
{"anomaly_detected": <true|false>, "anomaly_type": "<string or null>", "confidence": <float 0-1>, "description": "<string>"}`,
};

export function buildSchemaRetryPrompt(taskType: string): string {
  return (
    SCHEMA_PROMPTS[taskType] ??
    `\nRespond ONLY with valid JSON. Do not include any prose or markdown.`
  );
}
