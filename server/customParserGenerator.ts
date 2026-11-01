/**
 * ExSIEM AI Custom Parser Generator v0.1.0
 *
 * CrowdStrike NG-SIEM "Charlotte AI parser" equivalent: given sample log lines
 * from an unrecognized source, an AI model drafts a complete custom parser
 * definition — detection regex, field extraction rules (core AND custom
 * fields), defaults, timestamp format — in the exact shape the existing
 * custom parser engine (customParserEngine.ts) executes.
 *
 * The generated parser is NEVER auto-persisted. The flow is human-in-the-loop,
 * mirroring the AI correlation-rule generator (claudeService.generateCorrelationRule):
 *
 *   1. Model drafts a parser config from the samples (taskType: parser_generation)
 *   2. Every regex is gated through isSafeRegex (same ReDoS gate as manual parsers)
 *   3. The draft is EXECUTED against the caller's own samples via testParser —
 *      match coverage and per-field extraction are measured, never assumed
 *   4. If the draft fails validation, the errors are fed back to the model for
 *      ONE repair round
 *   5. The validated draft + measured coverage is returned for the analyst to
 *      review, live-test, tweak, and save through the existing
 *      POST /api/custom-parsers path (which re-validates everything)
 *
 * #StumpIndustriesLLC;)
 */

import { z } from "zod";
import { aiModelProvider } from "./aiModelProvider";
import {
  testParser,
  isSafeRegex,
  isValidCustomFieldName,
  type FieldExtractionRule,
} from "./customParserEngine";
import { createChildLogger } from "./logger";

const log = createChildLogger("parser-generator");

// ── Model output contract ────────────────────────────────────────────────────

const generatedFieldRuleSchema = z.object({
  field: z.string().min(1).max(64),
  regex: z.string().max(1000).optional(),
  group: z.number().int().min(0).max(20).optional(),
  value: z.string().max(512).optional(),
  default: z.string().max(512).optional(),
  map: z.record(z.string(), z.string().max(256)).optional(),
  type: z.enum(["string", "number"]).optional(),
});

const generatedParserSchema = z.object({
  name: z.string().min(1).max(200),
  description: z.string().max(2000).optional(),
  detectRegex: z.string().min(1).max(1000),
  detectContains: z.string().max(200).optional(),
  fieldRules: z.array(generatedFieldRuleSchema).min(1).max(48),
  defaultSource: z.string().max(200).optional(),
  defaultCategory: z.string().max(200).optional(),
  defaultLevel: z.enum(["error", "warn", "info", "debug"]).optional(),
  timestampField: z.string().max(64).optional(),
  timestampFormat: z.string().max(64).optional(),
  explanation: z.string().max(4000).optional(),
});

export type GeneratedParser = z.infer<typeof generatedParserSchema>;

export interface ParserValidation {
  matchedLines: number;
  totalLines: number;
  // For each rule field: on how many of the MATCHED sample lines a value was
  // actually extracted (static `value` rules count on every matched line).
  fieldCoverage: Record<string, number>;
  warnings: string[];
  errors: string[];
}

export interface GenerateParserResult {
  success: boolean;
  parser?: GeneratedParser;
  validation?: ParserValidation;
  explanation: string;
  modelUsed?: string;
  repaired?: boolean;
  error?: string;
}

// Parse a model reply that may be wrapped in a ```json fence. Same discipline
// as claudeService.parseModelJson: only strip a fence wrapping the ENTIRE
// reply, and fall back to parsing the raw text when the fenced slice fails —
// backticks are legal inside JSON string values (e.g. a regex quoting a log
// line), so a lazy non-anchored match would slice valid JSON mid-string.
function parseModelJson<T>(content: string): T {
  const trimmed = content.trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/.exec(trimmed);
  if (fenced) {
    try { return JSON.parse(fenced[1]) as T; } catch { /* false-positive fence → raw parse below */ }
  }
  return JSON.parse(trimmed) as T;
}

const CORE_FIELDS = "timestamp, source, level, category, message, sourceIp, destinationIp, port, protocol, action, user, hostname, application";

const SYSTEM_PROMPT = `You are an expert SIEM log-parser engineer for ExSIEM. Given sample log lines from a single source, produce ONE custom parser definition that detects the format and extracts fields with regex capture groups.

PARSER SHAPE:
- "detectRegex": a regex that matches EVERY sample line (and would match future lines from the same source). Anchor it on distinctive literals of the format, not on variable data.
- "detectContains": a distinctive literal substring present in every sample line (fast pre-check; omit only if none exists).
- "fieldRules": one entry per extracted field: { "field", "regex", "group" } where group is the capture-group index (default 1). Alternatives: { "field", "value" } for a static value, plus optional "default", "map" (value normalization, e.g. {"critical":"error"}), and "type": "number" for integers.

FIELDS:
- Core fields (map to first-class SIEM columns): ${CORE_FIELDS}.
- CUSTOM fields: any OTHER name (camelCase, e.g. "transactionId", "ruleName", "bytesOut") is stored as a custom field that detection rules and searches can key on. Extract EVERY operationally useful field the format carries — that is the point of this parser.
- "level" values must normalize to error|warn|info|debug — use "map" to translate vendor severities.
- Always include a "message" rule when the format has a human-readable message part.

JSON-SHAPED SAMPLES (CrowdStrike, cloud/EDR events, etc.): the parser operates on the RAW line, so write extraction regexes against the JSON text itself, e.g. "\\"UserName\\":\\"([^\\"]+)\\"" or "\\"event_simpleName\\":\\"(\\w+)\\"". Use a distinctive JSON key as detectContains.

TIMESTAMPS:
- If lines carry an event time, add a rule extracting it (field "timestamp", or a custom field named for what it is) and set "timestampField" to that field name and "timestampFormat" to its moment-style format built from tokens: YYYY YY MM M DD D HH H hh h mm m ss s SSS MMM A Z ZZ, or "X" (epoch seconds) / "x" (epoch millis). Example: "YYYY-MM-DD HH:mm:ss" or "MMM D HH:mm:ss".

REGEX SAFETY — patterns violating these are REJECTED by a ReDoS gate:
- NO nested quantifiers: (a+)+, ((x)*)+ etc.
- NO quantified alternation groups: (a|b)+, (?:x|y)*
- NO bounded-repetition nesting: (.{1,50}){1,50}
- At most TWO broad unbounded quantifiers (".*", ".+", "[^x]*", "\\S+") in any one pattern — prefer specific classes: [\\d.]+ for IPs, \\d+ for numbers, \\w+ for words, [^",;\\s]+ for delimited values, [^"]+ inside quotes.
- Anchor every extraction on a literal key where possible: "src=([\\d.]+)" not ".*src=(.*)".

Also provide "name" (short, vendor/format-specific), "description", "defaultSource" (lowercase vendor/product slug), "defaultCategory" (e.g. firewall, authentication, application, network, ids, cloud, database), "defaultLevel", and "explanation" (2-4 sentences: what the format is, what you extracted, anything ambiguous).

OUTPUT: a single JSON object, no prose outside it:
{
  "name": "...", "description": "...",
  "detectRegex": "...", "detectContains": "...",
  "fieldRules": [ { "field": "sourceIp", "regex": "src=([\\\\d.]+)", "group": 1 } ],
  "defaultSource": "...", "defaultCategory": "...", "defaultLevel": "info",
  "timestampField": "timestamp", "timestampFormat": "YYYY-MM-DD HH:mm:ss",
  "explanation": "..."
}`;

// ── Validation: gate the draft through the same rails as manual parsers, then
// actually run it against the caller's samples. ─────────────────────────────

// Exported for unit tests (tests/custom-parser-ai-generate.test.ts) — the
// validation rails must be testable without a live AI model.
export function validateGeneratedParser(candidate: GeneratedParser, sampleLines: string[]): ParserValidation {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!isSafeRegex(candidate.detectRegex)) {
    errors.push(`detectRegex rejected by the ReDoS gate: ${candidate.detectRegex}`);
  } else {
    try { new RegExp(candidate.detectRegex); } catch (e: any) { errors.push(`detectRegex does not compile: ${e.message}`); }
  }

  const seenFields = new Set<string>();
  for (const rule of candidate.fieldRules) {
    if (seenFields.has(rule.field)) warnings.push(`Duplicate rule for field "${rule.field}" — the last extracted value wins.`);
    seenFields.add(rule.field);
    if (!isValidCustomFieldName(rule.field)) {
      errors.push(`Field name "${rule.field}" is not allowed (letters/digits/_/./- only, must start with a letter, max 64 chars, no reserved names).`);
    }
    if (!rule.regex && rule.value === undefined) {
      errors.push(`Rule for field "${rule.field}" has neither "regex" nor "value".`);
    }
    if (rule.regex) {
      if (!isSafeRegex(rule.regex)) {
        errors.push(`Regex for field "${rule.field}" rejected by the ReDoS gate: ${rule.regex}`);
      } else {
        try { new RegExp(rule.regex); } catch (e: any) { errors.push(`Regex for field "${rule.field}" does not compile: ${e.message}`); }
      }
    }
  }
  if (candidate.timestampField && !seenFields.has(candidate.timestampField)) {
    warnings.push(`timestampField "${candidate.timestampField}" has no extraction rule — event time will fall back to ingest time.`);
  }

  if (errors.length > 0) {
    return { matchedLines: 0, totalLines: sampleLines.length, fieldCoverage: {}, warnings, errors };
  }

  // Execute against the samples — measured coverage, not assumed.
  const { results, errors: testErrors } = testParser(
    {
      detectRegex: candidate.detectRegex,
      detectContains: candidate.detectContains,
      fieldRules: candidate.fieldRules as FieldExtractionRule[],
      defaultSource: candidate.defaultSource,
      defaultCategory: candidate.defaultCategory,
      defaultLevel: candidate.defaultLevel,
      timestampField: candidate.timestampField,
    },
    sampleLines,
  );
  errors.push(...testErrors);

  const matched = results.filter((r) => r !== null);
  if (matched.length === 0) {
    errors.push("detectRegex/detectContains matched NONE of the sample lines.");
  } else if (matched.length < sampleLines.length) {
    warnings.push(`Parser matched ${matched.length}/${sampleLines.length} sample lines — lines that don't match will fall through to built-in parsers.`);
  }

  const fieldCoverage: Record<string, number> = {};
  for (const rule of candidate.fieldRules) {
    let count = 0;
    for (const r of matched) {
      if (!r) continue;
      const v = (r as any)[rule.field] ?? r.fields?.[rule.field];
      // Defaults make presence uninformative for regex rules; count real extractions
      // and static values, which is what the analyst needs to judge the regex.
      if (v !== undefined && v !== null && v !== "") count++;
    }
    fieldCoverage[rule.field] = count;
    if (matched.length > 0 && count === 0 && rule.regex) {
      warnings.push(`Field "${rule.field}" extracted nothing from any matched sample line.`);
    }
  }

  return { matchedLines: matched.length, totalLines: sampleLines.length, fieldCoverage, warnings, errors };
}

// ── Public API ───────────────────────────────────────────────────────────────

export async function generateCustomParser(
  sampleLines: string[],
  opts: {
    tenantId?: string;
    userId?: string | null;
    hint?: string;
    // Iterative refinement: the analyst's current draft (from the editor form).
    // When present, `hint` is the analyst's change request ("also extract the
    // sensor id", "map action deny→blocked") and the model revises this parser
    // instead of drafting from scratch. Same validation rails either way.
    currentParser?: unknown;
  } = {},
): Promise<GenerateParserResult> {
  const samples = sampleLines
    .map((l) => String(l).trim())
    .filter((l) => l.length > 0)
    .slice(0, 20)
    .map((l) => l.slice(0, 2000));

  if (samples.length === 0) {
    return { success: false, explanation: "", error: "At least one non-empty sample log line is required." };
  }

  const sampleBlock =
    `Sample log lines (${samples.length}):\n` +
    samples.map((l, i) => `${i + 1}. ${l}`).join("\n");

  // Bound the serialized current draft so a hand-mangled form can't blow the
  // prompt (and the token budget) up; the model only needs the shape.
  let currentJson: string | null = null;
  if (opts.currentParser && typeof opts.currentParser === "object") {
    try { currentJson = JSON.stringify(opts.currentParser).slice(0, 8000); } catch { currentJson = null; }
  }

  const userPrompt = currentJson
    ? `Here is the analyst's CURRENT parser draft:\n${currentJson}\n\n` +
      `Analyst request: ${(opts.hint || "Extract every remaining operationally useful field the samples carry.").slice(0, 1000)}\n\n` +
      `Revise the parser to satisfy the request. Keep the rules that already work unless the request says otherwise, and reply with the COMPLETE updated JSON object (all fields, not a diff).\n\n` +
      sampleBlock
    : `${opts.hint ? `Analyst context: ${opts.hint.slice(0, 1000)}\n\n` : ""}` + sampleBlock;

  const messages: Array<{ role: "system" | "user" | "assistant"; content: string }> = [
    { role: "system", content: SYSTEM_PROMPT },
    { role: "user", content: userPrompt },
  ];

  try {
    let repaired = false;
    let modelUsed: string | undefined;
    let candidate: GeneratedParser | null = null;
    let validation: ParserValidation | null = null;
    let lastIssues: string[] = [];

    // Draft, then at most one repair round driven by REAL validation output.
    for (let attempt = 0; attempt < 2; attempt++) {
      const response = await aiModelProvider.chat(messages, {
        tenantId: opts.tenantId,
        userId: opts.userId,
        taskType: "parser_generation",
        maxTokens: 3000,
        temperature: 0.1,
        reasoningEffort: "low",
      });
      if (!response?.content) {
        // First attempt: no model / ACL deny / over budget → clean failure.
        // Repair attempt: fall back to the (invalid) first draft's error report.
        if (attempt === 0) {
          return {
            success: false,
            explanation: "",
            error: "No AI response — check that an AI model is configured, the parser_generation task is permitted for this user, and the tenant is within its AI token budget.",
          };
        }
        break;
      }
      modelUsed = response.modelUsed;

      let raw: unknown;
      try {
        raw = parseModelJson(response.content);
      } catch {
        lastIssues = ["Response was not valid JSON."];
        messages.push({ role: "assistant", content: response.content });
        messages.push({ role: "user", content: "That was not valid JSON. Reply with ONLY the corrected JSON object, no prose, no code fence." });
        continue;
      }

      const parsed = generatedParserSchema.safeParse(raw);
      if (!parsed.success) {
        lastIssues = parsed.error.issues.map((e) => `${e.path.join(".")}: ${e.message}`);
      } else {
        candidate = parsed.data;
        validation = validateGeneratedParser(candidate, samples);
        if (validation.errors.length === 0) break; // good draft — done
        lastIssues = validation.errors;
      }

      if (attempt === 0) {
        repaired = true;
        messages.push({ role: "assistant", content: response.content });
        messages.push({
          role: "user",
          content:
            `Your parser failed validation against the sample lines:\n- ${lastIssues.join("\n- ")}\n\n` +
            `Fix these issues and reply with ONLY the corrected JSON object.`,
        });
      }
    }

    if (!candidate || !validation) {
      return {
        success: false,
        explanation: "",
        modelUsed,
        error: `AI output failed validation: ${lastIssues.join("; ") || "no usable draft produced"}`,
      };
    }

    if (validation.errors.length > 0) {
      // Repair round didn't converge — return the draft anyway, marked failed,
      // so the analyst can see and hand-fix it rather than getting nothing.
      return {
        success: false,
        parser: candidate,
        validation,
        explanation: candidate.explanation || "",
        modelUsed,
        repaired,
        error: `Generated parser still fails validation: ${validation.errors.join("; ")}`,
      };
    }

    return {
      success: true,
      parser: candidate,
      validation,
      explanation: candidate.explanation || "AI-generated parser based on the provided sample lines.",
      modelUsed,
      repaired,
    };
  } catch (error: any) {
    log.error(`Parser generation failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return {
      success: false,
      explanation: "",
      error: error instanceof Error ? error.message : String(error),
    };
  }
}
