/**
 * AI Task Policies
 *
 * Defines per-task routing rules: which hardware tiers are allowed,
 * what confidence threshold to require, and when to escalate.
 * Seeded from built-in defaults on first startup; overridable via DB.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { aiTaskPolicies } from "@shared/schema";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-task-policies");

export type TaskType =
  | "log_parse"
  | "source_classify"
  | "severity_score"
  | "mitre_map"
  | "ioc_enrichment"
  | "attack_chain_reasoning"
  | "executive_summary"
  | "false_positive_review"
  | "anomaly_detection"
  | "agent_run";

export interface AiTaskPolicy {
  id?: string;
  taskType: string;
  defaultStrategy: string;
  minimumTier: string;
  preferredTier: string;
  maxTier: string;
  confidenceThreshold: number;
  requireJson: boolean;
  maxRetries: number;
  timeoutSeconds: number;
  escalateOnInvalidJson: boolean;
  escalateOnLowConfidence: boolean;
  escalateOnTimeout: boolean;
  isEnabled: boolean;
}

// Built-in defaults matching spec section 18.3 / task_policy.yaml
export const DEFAULT_TASK_POLICIES: Record<string, Omit<AiTaskPolicy, "id">> = {
  // Autonomous agent turns (server/aiAgentRuntime.ts): a run is many JSON
  // tool-protocol turns, so the model has to hold a schema across a long,
  // growing context. A CPU-only small model rarely does; a model on a local GPU
  // server, or a cloud model, does. The floor says so to the tier router and the
  // Task Policies page; the assignment on AI Task Assignments still decides
  // which model actually answers, and the runtime adds its own step, token and
  // time caps on top of this.
  agent_run: {
    taskType: "agent_run",
    defaultStrategy: "confidence_based",
    minimumTier: "gpu_small",
    preferredTier: "gpu_medium",
    maxTier: "enterprise_large",
    confidenceThreshold: 0.75,
    requireJson: true,
    maxRetries: 1,
    timeoutSeconds: 120,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: false,
    escalateOnTimeout: true,
    isEnabled: true,
  },
  log_parse: {
    taskType: "log_parse",
    defaultStrategy: "small_first",
    minimumTier: "cpu_small",
    preferredTier: "cpu_small",
    maxTier: "gpu_medium",
    confidenceThreshold: 0.70,
    requireJson: true,
    maxRetries: 2,
    timeoutSeconds: 30,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: true,
    escalateOnTimeout: true,
    isEnabled: true,
  },
  source_classify: {
    taskType: "source_classify",
    defaultStrategy: "small_first",
    minimumTier: "cpu_small",
    preferredTier: "gpu_small",
    maxTier: "gpu_medium",
    confidenceThreshold: 0.75,
    requireJson: true,
    maxRetries: 2,
    timeoutSeconds: 30,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: true,
    escalateOnTimeout: true,
    isEnabled: true,
  },
  severity_score: {
    taskType: "severity_score",
    defaultStrategy: "confidence_based",
    minimumTier: "gpu_small",
    preferredTier: "gpu_medium",
    maxTier: "gpu_large",
    confidenceThreshold: 0.80,
    requireJson: true,
    maxRetries: 2,
    timeoutSeconds: 60,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: true,
    escalateOnTimeout: true,
    isEnabled: true,
  },
  mitre_map: {
    taskType: "mitre_map",
    defaultStrategy: "confidence_based",
    minimumTier: "gpu_medium",
    preferredTier: "gpu_medium",
    maxTier: "gpu_large",
    confidenceThreshold: 0.80,
    requireJson: true,
    maxRetries: 2,
    timeoutSeconds: 60,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: true,
    escalateOnTimeout: true,
    isEnabled: true,
  },
  ioc_enrichment: {
    taskType: "ioc_enrichment",
    defaultStrategy: "confidence_based",
    minimumTier: "gpu_medium",
    preferredTier: "gpu_medium",
    maxTier: "gpu_large",
    confidenceThreshold: 0.75,
    requireJson: true,
    maxRetries: 2,
    timeoutSeconds: 60,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: true,
    escalateOnTimeout: false,
    isEnabled: true,
  },
  attack_chain_reasoning: {
    taskType: "attack_chain_reasoning",
    defaultStrategy: "risk_based",
    minimumTier: "gpu_medium",
    preferredTier: "gpu_large",
    maxTier: "enterprise_large",
    confidenceThreshold: 0.85,
    requireJson: false,
    maxRetries: 1,
    timeoutSeconds: 120,
    escalateOnInvalidJson: false,
    escalateOnLowConfidence: true,
    escalateOnTimeout: false,
    isEnabled: true,
  },
  executive_summary: {
    taskType: "executive_summary",
    defaultStrategy: "accuracy_optimized",
    minimumTier: "gpu_medium",
    preferredTier: "gpu_large",
    maxTier: "enterprise_large",
    confidenceThreshold: 0.80,
    requireJson: false,
    maxRetries: 1,
    timeoutSeconds: 90,
    escalateOnInvalidJson: false,
    escalateOnLowConfidence: true,
    escalateOnTimeout: false,
    isEnabled: true,
  },
  false_positive_review: {
    taskType: "false_positive_review",
    defaultStrategy: "confidence_based",
    minimumTier: "gpu_medium",
    preferredTier: "gpu_large",
    maxTier: "enterprise_large",
    confidenceThreshold: 0.80,
    requireJson: true,
    maxRetries: 2,
    timeoutSeconds: 60,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: true,
    escalateOnTimeout: true,
    isEnabled: true,
  },
  anomaly_detection: {
    taskType: "anomaly_detection",
    defaultStrategy: "confidence_based",
    minimumTier: "gpu_small",
    preferredTier: "gpu_medium",
    maxTier: "gpu_large",
    confidenceThreshold: 0.75,
    requireJson: true,
    maxRetries: 2,
    timeoutSeconds: 60,
    escalateOnInvalidJson: true,
    escalateOnLowConfidence: true,
    escalateOnTimeout: true,
    isEnabled: true,
  },
};

// In-memory cache so callers don't hit DB on every inference
let _policyCache: Map<string, AiTaskPolicy> | null = null;
let _cacheAt = 0;
const CACHE_TTL_MS = 10 * 60 * 1000;

export async function getTaskPolicy(taskType: string): Promise<AiTaskPolicy> {
  await warmCache();
  const cached = _policyCache?.get(taskType);
  if (cached) return cached;
  // Fall back to built-in defaults for unknown task types
  const def = DEFAULT_TASK_POLICIES[taskType];
  if (def) return { ...def };
  // Generic safe default
  return {
    taskType,
    defaultStrategy: "small_first",
    minimumTier: "cpu_small",
    preferredTier: "gpu_small",
    maxTier: "enterprise_large",
    confidenceThreshold: 0.75,
    requireJson: false,
    maxRetries: 2,
    timeoutSeconds: 60,
    escalateOnInvalidJson: false,
    escalateOnLowConfidence: true,
    escalateOnTimeout: true,
    isEnabled: true,
  };
}

export async function getAllTaskPolicies(): Promise<AiTaskPolicy[]> {
  await warmCache();
  return Array.from(_policyCache?.values() ?? []);
}

async function warmCache(): Promise<void> {
  if (_policyCache && Date.now() - _cacheAt < CACHE_TTL_MS) return;
  try {
    const rows = await db.select().from(aiTaskPolicies);
    const map = new Map<string, AiTaskPolicy>();
    for (const row of rows) {
      map.set(row.taskType, {
        id: row.id,
        taskType: row.taskType,
        defaultStrategy: row.defaultStrategy ?? "small_first",
        minimumTier: row.minimumTier ?? "cpu_small",
        preferredTier: row.preferredTier ?? "gpu_small",
        maxTier: row.maxTier ?? "gpu_large",
        confidenceThreshold: row.confidenceThreshold ?? 0.75,
        requireJson: row.requireJson ?? true,
        maxRetries: row.maxRetries ?? 2,
        timeoutSeconds: row.timeoutSeconds ?? 60,
        escalateOnInvalidJson: row.escalateOnInvalidJson ?? true,
        escalateOnLowConfidence: row.escalateOnLowConfidence ?? true,
        escalateOnTimeout: row.escalateOnTimeout ?? true,
        isEnabled: row.isEnabled ?? true,
      });
    }
    _policyCache = map;
    _cacheAt = Date.now();
  } catch (err) {
    log.warn("Failed to load task policies from DB, using defaults", {
      error: err instanceof Error ? err.message : String(err),
    });
    if (!_policyCache) {
      _policyCache = new Map(
        Object.entries(DEFAULT_TASK_POLICIES).map(([k, v]) => [k, { ...v }])
      );
      _cacheAt = Date.now();
    }
  }
}

export async function seedDefaultPolicies(): Promise<void> {
  try {
    const existing = await db.select().from(aiTaskPolicies);
    if (existing.length >= Object.keys(DEFAULT_TASK_POLICIES).length) return;

    const existingTypes = new Set(existing.map((r: { taskType: string }) => r.taskType));
    const toInsert = Object.values(DEFAULT_TASK_POLICIES).filter(
      (p) => !existingTypes.has(p.taskType)
    );

    if (toInsert.length === 0) return;

    await db.insert(aiTaskPolicies).values(toInsert).onConflictDoNothing();
    log.info(`Seeded ${toInsert.length} default AI task policies`);
    _policyCache = null; // invalidate cache
  } catch (err) {
    log.warn("Failed to seed AI task policies", {
      error: err instanceof Error ? err.message : String(err),
    });
  }
}
