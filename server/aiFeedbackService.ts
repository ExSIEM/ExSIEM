/**
 * AI Feedback Service
 *
 * Accepts analyst feedback on AI decisions; generates improvement
 * recommendations when statistically significant patterns emerge.
 * Recommendations are always pending — never auto-applied.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { aiFeedbackEvents, aiImprovementRecommendations, aiInferenceEvents, aiHealthEvents, aiModels, aiTaskAssignments, type AiTaskType } from "@shared/schema";
import { DEFAULT_TASK_SYSTEM_PROMPTS } from "./aiTaskDefaults";
import type { AiModel } from "@shared/schema";
import { eq, and, sql, count, avg, gte, inArray, desc, isNotNull } from "drizzle-orm";
import { storage } from "./storage";
import { tierIndex } from "./aiHarnessProfiler";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-feedback");

const MIN_FEEDBACK_THRESHOLD = 10;
const WEAK_MODEL_THRESHOLD = 20; // higher bar for "use weaker model" suggestion

// ── Types ─────────────────────────────────────────────────────────────────────

/**
 * What a rating is about when it is not one inference event: an agent run
 * (subjectId = the run id, from POST /api/ai-agent/runs, the ai_agent playbook
 * step or MCP's exsiem_agent_run) or an AI playbook step (subjectId =
 * "<executionId>:<stepIndex>"). The execution view rates these; a single model
 * call is still rated by its inferenceEventId.
 */
export const AI_FEEDBACK_SUBJECT_TYPES = ["agent_run", "ai_triage", "ai_investigate"] as const;
export type AiFeedbackSubjectType = (typeof AI_FEEDBACK_SUBJECT_TYPES)[number];
export function isFeedbackSubjectType(x: unknown): x is AiFeedbackSubjectType {
  return typeof x === "string" && (AI_FEEDBACK_SUBJECT_TYPES as readonly string[]).includes(x);
}

export interface FeedbackInput {
  /** One inference event — or none, when the rating is about a subject below. */
  inferenceEventId?: string | null;
  tenantId: string;
  analystId: string;
  rating: "correct" | "incorrect" | "partial";
  correctedSeverity?: number;
  falsePositive?: boolean;
  falseNegative?: boolean;
  notes?: string;
  subjectType?: AiFeedbackSubjectType | null;
  subjectId?: string | null;
}

export interface AiFeedbackEvent {
  id: string;
  inferenceEventId: string | null;
  tenantId: string;
  analystId: string;
  rating: string;
  correctedSeverity?: number | null;
  falsePositive?: boolean | null;
  falseNegative?: boolean | null;
  notes?: string | null;
  subjectType?: string | null;
  subjectId?: string | null;
  createdAt: Date | null;
}

export interface AiRecommendation {
  id: string;
  tenantId?: string | null;
  recommendationType?: string | null;
  taskType?: string | null;
  modelId?: string | null;
  currentValue?: string | null;
  recommendedValue?: string | null;
  reason: string;
  evidenceCount?: number | null;
  status?: string | null;
  createdAt?: Date | null;
  reviewedAt?: Date | null;
  reviewedBy?: string | null;
}

// ── Submit feedback ───────────────────────────────────────────────────────────

export async function submitFeedback(feedback: FeedbackInput): Promise<AiFeedbackEvent> {
  const hasSubject = !!(feedback.subjectType && feedback.subjectId);
  if (!feedback.inferenceEventId && !hasSubject) {
    throw new Error("feedback needs an inference event or a subject (subjectType + subjectId)");
  }
  if (feedback.subjectType && !isFeedbackSubjectType(feedback.subjectType)) {
    throw new Error(`unknown feedback subject type: ${String(feedback.subjectType)}`);
  }
  // Verify the inference event belongs to this tenant before accepting feedback
  if (feedback.inferenceEventId) {
    const [event] = await db
      .select({ id: aiInferenceEvents.id })
      .from(aiInferenceEvents)
      .where(and(
        eq(aiInferenceEvents.id, feedback.inferenceEventId),
        eq(aiInferenceEvents.tenantId, feedback.tenantId)
      ))
      .limit(1);
    if (!event) {
      throw new Error("Inference event not found or belongs to a different tenant");
    }
  }

  const [row] = await db
    .insert(aiFeedbackEvents)
    .values({
      inferenceEventId: feedback.inferenceEventId ?? null,
      subjectType: hasSubject ? feedback.subjectType : null,
      subjectId: hasSubject ? String(feedback.subjectId).slice(0, 200) : null,
      tenantId: feedback.tenantId,
      analystId: feedback.analystId,
      rating: feedback.rating,
      correctedSeverity: feedback.correctedSeverity,
      falsePositive: feedback.falsePositive ?? false,
      falseNegative: feedback.falseNegative ?? false,
      notes: feedback.notes,
    })
    .returning();

  // Async — don't await
  generateRecommendations(feedback.tenantId).catch((err) =>
    log.warn(`generateRecommendations failed: ${(err as Error)?.message ?? String(err)}`, { stack: (err as Error)?.stack })
  );

  return row as AiFeedbackEvent;
}

/** This tenant's ratings of the given subjects, newest first — shown beside each AI step on the execution view. */
export async function getFeedbackForSubjects(tenantId: string, subjects: Array<{ type: string; id: string }>): Promise<AiFeedbackEvent[]> {
  const ids = [...new Set(subjects.map((s) => s.id).filter((s) => typeof s === "string" && s.length > 0))].slice(0, 200);
  const types = [...new Set(subjects.map((s) => s.type).filter(isFeedbackSubjectType))];
  if (!ids.length || !types.length) return [];
  const rows = await db
    .select()
    .from(aiFeedbackEvents)
    .where(and(
      eq(aiFeedbackEvents.tenantId, tenantId),
      inArray(aiFeedbackEvents.subjectType, types),
      inArray(aiFeedbackEvents.subjectId, ids),
    ))
    .orderBy(desc(aiFeedbackEvents.createdAt))
    .limit(1000);
  return rows as AiFeedbackEvent[];
}

export interface SubjectFeedbackStats { total: number; correct: number; partial: number; incorrect: number; agreementRate: number }

/** Agreement per kind of AI decision: how often analysts said an agent run, a triage verdict or an investigation was right. */
export async function getFeedbackSubjectStats(tenantId: string): Promise<Record<string, SubjectFeedbackStats>> {
  const rows = await db
    .select({ subjectType: aiFeedbackEvents.subjectType, rating: aiFeedbackEvents.rating, cnt: count() })
    .from(aiFeedbackEvents)
    .where(and(eq(aiFeedbackEvents.tenantId, tenantId), isNotNull(aiFeedbackEvents.subjectType)))
    .groupBy(aiFeedbackEvents.subjectType, aiFeedbackEvents.rating);
  const out: Record<string, SubjectFeedbackStats> = {};
  for (const r of rows) {
    const k = r.subjectType ?? "unknown";
    const s = (out[k] ??= { total: 0, correct: 0, partial: 0, incorrect: 0, agreementRate: 0 });
    const n = Number(r.cnt ?? 0);
    s.total += n;
    if (r.rating === "correct") s.correct += n;
    else if (r.rating === "partial") s.partial += n;
    else if (r.rating === "incorrect") s.incorrect += n;
  }
  for (const s of Object.values(out)) s.agreementRate = s.total ? Math.round((s.correct / s.total) * 1000) / 10 : 0;
  return out;
}

// ── Recommendation generation ─────────────────────────────────────────────────

export async function generateRecommendations(tenantId: string): Promise<void> {
  try {
    await checkHighIncorrectRate(tenantId);
    await checkHighFalsePositiveRate(tenantId);
    await checkHighFalseNegativeRate(tenantId);
    await checkSmallModelExcellence(tenantId);
    await checkRepeatedInvalidJson(tenantId);
    await checkOverScoring(tenantId);
  } catch (err) {
    log.warn(`Recommendation generation error: ${(err as Error)?.message ?? String(err)}`, { stack: (err as Error)?.stack });
  }
}

async function upsertRecommendation(
  tenantId: string,
  recommendationType: string,
  taskType: string,
  modelId: string | null,
  reason: string,
  currentValue: string,
  recommendedValue: string,
  evidenceCount: number
): Promise<void> {
  // Find-or-create dedup: only insert if no pending/approved recommendation
  // already exists for this (tenant, type, taskType, model) combo. submitFeedback
  // fires generateRecommendations() UN-AWAITED, so two concurrent feedback POSTs
  // for the same tenant run this concurrently: both SELECT no existing row and
  // both INSERT, forking DUPLICATE pending recommendations (there is NO unique
  // index on ai_improvement_recommendations — only a PK on id). Serialize per-combo
  // with a transaction + pg_advisory_xact_lock and re-check existence INSIDE the
  // lock so the SELECT and the INSERT are one serialized critical section. A
  // concurrent caller either created the row before us (we reuse it, no-op) or is
  // blocked here until we commit (it then sees ours). Mirrors createBladeOffense.
  const lockKey = `${tenantId}:ai-rec:${recommendationType}:${taskType}:${modelId ?? "null"}`;
  const created = await db.transaction(async (tx: typeof db) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${lockKey}))`);

    const existing = await tx
      .select({ id: aiImprovementRecommendations.id })
      .from(aiImprovementRecommendations)
      .where(
        and(
          eq(aiImprovementRecommendations.tenantId, tenantId),
          eq(aiImprovementRecommendations.recommendationType, recommendationType),
          eq(aiImprovementRecommendations.taskType, taskType),
          modelId
            ? eq(aiImprovementRecommendations.modelId, modelId)
            : sql`${aiImprovementRecommendations.modelId} IS NULL`,
          sql`${aiImprovementRecommendations.status} IN ('pending', 'approved')`
        )
      )
      .limit(1);

    if (existing.length > 0) return false;

    await tx.insert(aiImprovementRecommendations).values({
      tenantId,
      recommendationType,
      taskType,
      modelId: modelId ?? undefined,
      reason,
      currentValue,
      recommendedValue,
      evidenceCount,
      status: "pending",
    });
    return true;
  });

  if (created) {
    log.info(`Created recommendation: ${recommendationType} for ${taskType}`, { tenantId });
  }
}

// >30% incorrect for model+taskType (≥10 events)
async function checkHighIncorrectRate(tenantId: string): Promise<void> {
  // Single query using conditional aggregation — eliminates N+1
  const rows = await db
    .select({
      taskType: aiInferenceEvents.taskType,
      selectedModel: aiInferenceEvents.selectedModel,
      incorrectCount: sql<number>`SUM(CASE WHEN ${aiFeedbackEvents.rating} = 'incorrect' THEN 1 ELSE 0 END)::int`,
      totalFeedback: count(),
    })
    .from(aiFeedbackEvents)
    .innerJoin(aiInferenceEvents, eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id))
    .where(eq(aiFeedbackEvents.tenantId, tenantId))
    .groupBy(aiInferenceEvents.taskType, aiInferenceEvents.selectedModel)
    .having(sql`COUNT(*) >= ${MIN_FEEDBACK_THRESHOLD}`);

  for (const row of rows) {
    const total = row.totalFeedback ?? 0;
    const incorrect = row.incorrectCount ?? 0;
    const incorrectRate = total > 0 ? incorrect / total : 0;
    if (incorrectRate <= 0.3) continue;

    await upsertRecommendation(
      tenantId,
      "use_stronger_model",
      row.taskType,
      null,
      `Model "${row.selectedModel}" has ${Math.round(incorrectRate * 100)}% incorrect rate for ${row.taskType} across ${total} feedback events`,
      row.selectedModel,
      "higher_tier_model",
      incorrect
    );
  }
}

// >50% false positive for taskType (≥10 events)
async function checkHighFalsePositiveRate(tenantId: string): Promise<void> {
  const rows = await db
    .select({
      taskType: aiInferenceEvents.taskType,
      fpCount: sql<number>`SUM(CASE WHEN ${aiFeedbackEvents.falsePositive} = true THEN 1 ELSE 0 END)::int`,
      totalFeedback: count(),
    })
    .from(aiFeedbackEvents)
    .innerJoin(aiInferenceEvents, eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id))
    .where(eq(aiFeedbackEvents.tenantId, tenantId))
    .groupBy(aiInferenceEvents.taskType)
    .having(sql`COUNT(*) >= ${MIN_FEEDBACK_THRESHOLD}`);

  for (const row of rows) {
    const total = row.totalFeedback ?? 0;
    const fpCount = row.fpCount ?? 0;
    const fpRate = total > 0 ? fpCount / total : 0;
    if (fpRate <= 0.5) continue;

    await upsertRecommendation(
      tenantId,
      "add_context",
      row.taskType,
      null,
      `${Math.round(fpRate * 100)}% false positive rate for ${row.taskType}. Adding known-benign context patterns may reduce noise.`,
      `false_positive_rate:${fpRate.toFixed(2)}`,
      "add_known_benign_patterns",
      fpCount
    );
  }
}

// >20% false negative for taskType (≥10 events)
async function checkHighFalseNegativeRate(tenantId: string): Promise<void> {
  const rows = await db
    .select({
      taskType: aiInferenceEvents.taskType,
      selectedModel: aiInferenceEvents.selectedModel,
      fnCount: sql<number>`SUM(CASE WHEN ${aiFeedbackEvents.falseNegative} = true THEN 1 ELSE 0 END)::int`,
      totalFeedback: count(),
    })
    .from(aiFeedbackEvents)
    .innerJoin(aiInferenceEvents, eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id))
    .where(eq(aiFeedbackEvents.tenantId, tenantId))
    .groupBy(aiInferenceEvents.taskType, aiInferenceEvents.selectedModel)
    .having(sql`COUNT(*) >= ${MIN_FEEDBACK_THRESHOLD}`);

  for (const row of rows) {
    const total = row.totalFeedback ?? 0;
    const fnCount = row.fnCount ?? 0;
    const fnRate = total > 0 ? fnCount / total : 0;
    if (fnRate <= 0.2) continue;

    await upsertRecommendation(
      tenantId,
      "use_stronger_model",
      row.taskType,
      null,
      `Model "${row.selectedModel}" has a ${Math.round(fnRate * 100)}% false negative rate for ${row.taskType}. A stronger model may catch more true positives.`,
      // currentValue must be the current MODEL name, not a rate string: the
      // use_stronger_model consumer (applyRecommendation) resolves the current
      // model by currentValue to pick the next tier up. A rate string resolved
      // to no model, defaulted curTier to the top tier, and the "stronger model"
      // escalation silently no-op'd with a false "none available" message.
      // Mirror checkHighIncorrectRate.
      row.selectedModel,
      "higher_tier_model",
      fnCount
    );
  }
}

// Small model achieves ≥95% correct — suggest downgrade to save compute
async function checkSmallModelExcellence(tenantId: string): Promise<void> {
  const rows = await db
    .select({
      taskType: aiInferenceEvents.taskType,
      selectedModel: aiInferenceEvents.selectedModel,
      correctCount: sql<number>`SUM(CASE WHEN ${aiFeedbackEvents.rating} = 'correct' THEN 1 ELSE 0 END)::int`,
      totalFeedback: count(),
    })
    .from(aiFeedbackEvents)
    .innerJoin(aiInferenceEvents, eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id))
    .where(and(
      eq(aiFeedbackEvents.tenantId, tenantId),
      eq(aiInferenceEvents.escalated, false)
    ))
    .groupBy(aiInferenceEvents.taskType, aiInferenceEvents.selectedModel)
    .having(sql`COUNT(*) >= ${WEAK_MODEL_THRESHOLD}`);

  for (const row of rows) {
    const total = row.totalFeedback ?? 0;
    const correctCount = row.correctCount ?? 0;
    const correctRate = total > 0 ? correctCount / total : 0;
    if (correctRate < 0.95) continue;

    await upsertRecommendation(
      tenantId,
      "use_weaker_model",
      row.taskType,
      null,
      `Model "${row.selectedModel}" achieves ${Math.round(correctRate * 100)}% accuracy on ${row.taskType} without escalation. Consider routing here by default to save compute.`,
      "preferred_tier",
      row.selectedModel,
      correctCount
    );
  }
}

// Repeated invalid_json health events (global) → suggest prompt revision per tenant
async function checkRepeatedInvalidJson(tenantId: string): Promise<void> {
  // ai_health_events has no tenant_id column — it records global model health signals
  const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
  const healthRows = await db
    .select({ cnt: count() })
    .from(aiHealthEvents)
    .where(and(
      eq(aiHealthEvents.status, "invalid_json"),
      gte(aiHealthEvents.createdAt, since),
    ));

  const totalInvalidJson = healthRows[0]?.cnt ?? 0;
  if (totalInvalidJson < 5) return;

  // Generate one generic prompt-revision recommendation per tenant
  await upsertRecommendation(
    tenantId,
    "revise_prompt",
    "all",
    null,
    `${totalInvalidJson} invalid JSON health events detected. Review system prompts and schema retry prompts to improve JSON compliance.`,
    `invalid_json_count:${totalInvalidJson}`,
    "revise_system_prompts",
    totalInvalidJson
  );
}

// Model over-scores severity_score → recommend lowering the base severity.
//
// Detection is gated on the false-positive signal (analysts marking a scored
// event as "not a threat"), NOT on avgCorrectedSeverity. aiInferenceEvents stores
// no original score, so there is nothing to compute a downward delta against —
// the previous `avgCorrected > 0` gate was effectively "any corrections exist"
// (correctedSeverity is a positive integer) and fired this "lower severity"
// recommendation even when analysts were correcting UPWARD (the model was
// under-scoring), i.e. the exact opposite of the analyst signal. A high
// false-positive rate is an unambiguous, data-available over-scoring indicator.
async function checkOverScoring(tenantId: string): Promise<void> {
  const [row] = await db
    .select({
      avgCorrected: avg(aiFeedbackEvents.correctedSeverity),
      fpCount: sql<number>`SUM(CASE WHEN ${aiFeedbackEvents.falsePositive} = true THEN 1 ELSE 0 END)::int`,
      cnt: count(),
    })
    .from(aiFeedbackEvents)
    .innerJoin(
      aiInferenceEvents,
      eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
    )
    .where(
      and(
        eq(aiFeedbackEvents.tenantId, tenantId),
        eq(aiInferenceEvents.taskType, "severity_score")
      )
    );

  if (!row || (row.cnt ?? 0) < MIN_FEEDBACK_THRESHOLD) return;
  const cnt = row.cnt ?? 0;
  const fpCount = row.fpCount ?? 0;
  const fpRate = cnt > 0 ? fpCount / cnt : 0;
  // Only flag when the model genuinely over-flags (majority false positives).
  if (fpRate <= 0.5) return;
  const avgCorrected = row.avgCorrected != null ? Number(row.avgCorrected) : null;

  await upsertRecommendation(
    tenantId,
    "adjust_threshold",
    "severity_score",
    null,
    `${Math.round(fpRate * 100)}% of severity_score results (${cnt} reviewed) were marked false positives${avgCorrected != null ? `; average analyst-corrected severity ${avgCorrected.toFixed(1)}` : ""}. The model may be over-scoring threats.`,
    `severity_fp_rate:${fpRate.toFixed(2)}`,
    "lower_base_severity",
    fpCount
  );
}

// ── Query helpers ─────────────────────────────────────────────────────────────

export async function getPendingRecommendations(tenantId: string): Promise<AiRecommendation[]> {
  return db
    .select()
    .from(aiImprovementRecommendations)
    .where(
      and(
        eq(aiImprovementRecommendations.tenantId, tenantId),
        eq(aiImprovementRecommendations.status, "pending")
      )
    )
    .orderBy(sql`${aiImprovementRecommendations.createdAt} DESC`)
    .limit(50) as Promise<AiRecommendation[]>;
}

export async function updateRecommendationStatus(
  id: string,
  status: "approved" | "rejected",
  reviewedBy: string,
  tenantId: string,
): Promise<void> {
  await db
    .update(aiImprovementRecommendations)
    .set({ status, reviewedAt: new Date(), reviewedBy })
    .where(and(
      eq(aiImprovementRecommendations.id, id),
      eq(aiImprovementRecommendations.tenantId, tenantId)
    ));
}

// Task types that map to an assignable model slot (ai_task_assignments enum).
// A recommendation whose taskType isn't here can't be auto-applied as a model
// reassignment — it's surfaced for manual action instead.
const ASSIGNABLE_TASK_TYPES = new Set<string>([
  "log_ingestion", "log_search",
  "threat_analysis_low", "threat_analysis_medium", "threat_analysis_high", "threat_analysis_critical",
  "ioc_extraction", "rule_generation", "report_generation", "anomaly_detection",
  "misp_correlation", "triage", "incident_response", "entity_profiling",
]);

function modelHasCreds(m: AiModel): boolean {
  return Boolean((m.apiKey && m.apiKey.length > 0) || (m.endpoint && m.endpoint.length > 0));
}

export interface ApplyRecommendationResult {
  applied: boolean;
  manual: boolean;
  detail: string;
  taskType?: string;
  modelAssigned?: string;
}

/**
 * Close the feedback loop: turn a model-routing recommendation into a real
 * task-assignment change.
 *
 * - use_weaker_model  → assign the named model to the task (save compute)
 * - use_stronger_model → assign the next-tier-up enabled model to the task
 *
 * Recommendations that aren't model reassignments (add_context, revise_prompt,
 * adjust_threshold) can't be applied by a single DB write — they need a human
 * prompt/threshold edit — so they're marked approved and reported as manual.
 * Self-heal note: assignments created here feed the same governed, self-healing
 * chat() path, so applying a recommendation immediately changes live routing.
 */
export async function applyRecommendation(
  id: string,
  tenantId: string,
  reviewedBy: string,
): Promise<ApplyRecommendationResult> {
  const [rec] = await db
    .select()
    .from(aiImprovementRecommendations)
    .where(and(
      eq(aiImprovementRecommendations.id, id),
      eq(aiImprovementRecommendations.tenantId, tenantId),
      sql`${aiImprovementRecommendations.status} IN ('pending', 'approved')`,
    ))
    .limit(1);

  if (!rec) throw new Error("Recommendation not found, not yours, or already actioned");

  const type = rec.recommendationType ?? "";
  const taskType = rec.taskType ?? "";

  // Only model-routing recommendations are auto-applicable.
  if (type !== "use_stronger_model" && type !== "use_weaker_model") {
    await updateRecommendationStatus(id, "approved", reviewedBy, tenantId);
    return { applied: false, manual: true, detail: `"${type}" needs a manual prompt/threshold change — marked approved.` };
  }
  if (!ASSIGNABLE_TASK_TYPES.has(taskType)) {
    await updateRecommendationStatus(id, "approved", reviewedBy, tenantId);
    return { applied: false, manual: true, detail: `Task "${taskType}" has no assignable model slot — marked approved for manual review.`, taskType };
  }

  const models = await storage.getAiModels(tenantId);
  const enabled = models.filter((m) => m.isEnabled && modelHasCreds(m));

  let target: AiModel | undefined;
  if (type === "use_weaker_model") {
    // recommendedValue is the specific model that already performs well.
    target = enabled.find((m) => m.displayName === rec.recommendedValue || m.name === rec.recommendedValue);
  } else {
    // use_stronger_model: pick the smallest enabled model strictly above the
    // current one's tier (remote_managed treated as the top tier).
    const current = enabled.find((m) => m.displayName === rec.currentValue || m.name === rec.currentValue);
    const curTier = tierIndex(current?.tier ?? "remote_managed");
    target = enabled
      .filter((m) => tierIndex(m.tier ?? "remote_managed") > curTier)
      .sort((a, b) => tierIndex(a.tier ?? "remote_managed") - tierIndex(b.tier ?? "remote_managed"))[0];
  }

  if (!target) {
    return {
      applied: false,
      manual: true,
      detail: type === "use_weaker_model"
        ? `Recommended model "${rec.recommendedValue}" isn't an enabled, credentialed model — assign one manually.`
        : `No enabled model of a higher tier is available — add one, then re-apply.`,
      taskType,
    };
  }

  // Upsert the task assignment so the change takes effect on the next inference.
  const existing = await storage.getAiTaskAssignments(tenantId, taskType);
  if (existing.length > 0) {
    await storage.updateAiTaskAssignment(existing[0].id, { modelId: target.id, isEnabled: true }, tenantId);
  } else {
    await storage.createAiTaskAssignment({
      tenantId,
      modelId: target.id,
      taskType: taskType as any,
      // This column is the task's SYSTEM PROMPT — getClientForTask returns it
      // verbatim as the instructions for every inference on this task. It used
      // to be set to a sentence about the assignment ("Auto-assigned from
      // harness recommendation (use_stronger_model) on 2026-09-22."), so
      // applying a recommendation replaced the task's instructions with a note
      // about why the model had changed, and the model was then asked to do its
      // job with that as its entire brief. The shipped prompt for the task goes
      // here; the provenance belongs in the log line below, which already says it.
      systemPrompt: DEFAULT_TASK_SYSTEM_PROMPTS[taskType as AiTaskType]
        ?? "You are a security AI assistant. Respond with valid JSON.",
      priority: 1,
      isEnabled: true,
    } as any);
  }

  await db
    .update(aiImprovementRecommendations)
    .set({ status: "applied", reviewedAt: new Date(), reviewedBy })
    .where(and(
      eq(aiImprovementRecommendations.id, id),
      eq(aiImprovementRecommendations.tenantId, tenantId),
    ));

  log.info(`Applied recommendation ${id}: assigned ${target.displayName} to ${taskType}`, { tenantId });
  return { applied: true, manual: false, detail: `Assigned "${target.displayName}" to ${taskType}.`, taskType, modelAssigned: target.displayName ?? target.name };
}

export async function getFeedbackStats(tenantId: string): Promise<{
  total: number;
  correct: number;
  incorrect: number;
  partial: number;
  falsePositives: number;
  falseNegatives: number;
  accuracyRate: number;
  falsePositiveRate: number;
  falseNegativeRate: number;
}> {
  const rows = await db
    .select({
      rating: aiFeedbackEvents.rating,
      cnt: count(),
    })
    .from(aiFeedbackEvents)
    .where(eq(aiFeedbackEvents.tenantId, tenantId))
    .groupBy(aiFeedbackEvents.rating);

  const [fpRow] = await db
    .select({ cnt: count() })
    .from(aiFeedbackEvents)
    .where(and(eq(aiFeedbackEvents.tenantId, tenantId), eq(aiFeedbackEvents.falsePositive, true)));

  const [fnRow] = await db
    .select({ cnt: count() })
    .from(aiFeedbackEvents)
    .where(and(eq(aiFeedbackEvents.tenantId, tenantId), eq(aiFeedbackEvents.falseNegative, true)));

  const byRating: Record<string, number> = {};
  for (const row of rows) byRating[row.rating] = row.cnt ?? 0;

  const total = Object.values(byRating).reduce((a, b) => a + b, 0);
  const correct = byRating["correct"] ?? 0;
  const incorrect = byRating["incorrect"] ?? 0;
  const partial = byRating["partial"] ?? 0;
  const falsePositives = fpRow?.cnt ?? 0;
  const falseNegatives = fnRow?.cnt ?? 0;

  return {
    total,
    correct,
    incorrect,
    partial,
    falsePositives,
    falseNegatives,
    accuracyRate: total > 0 ? correct / total : 0,
    falsePositiveRate: total > 0 ? falsePositives / total : 0,
    falseNegativeRate: total > 0 ? falseNegatives / total : 0,
  };
}
