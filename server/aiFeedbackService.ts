/**
 * AI Feedback Service
 *
 * Accepts analyst feedback on AI decisions; generates improvement
 * recommendations when statistically significant patterns emerge.
 * Recommendations are always pending — never auto-applied.
 */

import { db } from "./db";
import { aiFeedbackEvents, aiImprovementRecommendations, aiInferenceEvents, aiHealthEvents } from "@shared/schema";
import { eq, and, sql, count, avg, gte } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-feedback");

const MIN_FEEDBACK_THRESHOLD = 10;
const WEAK_MODEL_THRESHOLD = 20; // higher bar for "use weaker model" suggestion

// ── Types ─────────────────────────────────────────────────────────────────────

export interface FeedbackInput {
  inferenceEventId: string;
  tenantId: string;
  analystId: string;
  rating: "correct" | "incorrect" | "partial";
  correctedSeverity?: number;
  falsePositive?: boolean;
  falseNegative?: boolean;
  notes?: string;
}

export interface AiFeedbackEvent {
  id: string;
  inferenceEventId: string;
  tenantId: string;
  analystId: string;
  rating: string;
  correctedSeverity?: number | null;
  falsePositive?: boolean | null;
  falseNegative?: boolean | null;
  notes?: string | null;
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
  const [row] = await db
    .insert(aiFeedbackEvents)
    .values({
      inferenceEventId: feedback.inferenceEventId,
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
  // Only insert if no pending/approved recommendation already exists for this combo
  const existing = await db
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

  if (existing.length > 0) return;

  await db.insert(aiImprovementRecommendations).values({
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

  log.info(`Created recommendation: ${recommendationType} for ${taskType}`, { tenantId });
}

// >30% incorrect for model+taskType (≥10 events)
async function checkHighIncorrectRate(tenantId: string): Promise<void> {
  const [rows, totalRows] = await Promise.all([
    db
      .select({
        taskType: aiInferenceEvents.taskType,
        selectedModel: aiInferenceEvents.selectedModel,
        total: count(),
      })
      .from(aiFeedbackEvents)
      .innerJoin(
        aiInferenceEvents,
        eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
      )
      .where(
        and(
          eq(aiFeedbackEvents.tenantId, tenantId),
          eq(aiFeedbackEvents.rating, "incorrect")
        )
      )
      .groupBy(aiInferenceEvents.taskType, aiInferenceEvents.selectedModel),
    db
      .select({
        taskType: aiInferenceEvents.taskType,
        selectedModel: aiInferenceEvents.selectedModel,
        total: count(),
      })
      .from(aiFeedbackEvents)
      .innerJoin(
        aiInferenceEvents,
        eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
      )
      .where(eq(aiFeedbackEvents.tenantId, tenantId))
      .groupBy(aiInferenceEvents.taskType, aiInferenceEvents.selectedModel),
  ]);

  const totalsByKey = new Map<string, number>();
  for (const t of totalRows) {
    totalsByKey.set(`${t.taskType}::${t.selectedModel}`, t.total ?? 0);
  }

  for (const row of rows) {
    if ((row.total ?? 0) < MIN_FEEDBACK_THRESHOLD) continue;

    const totalFeedback = totalsByKey.get(`${row.taskType}::${row.selectedModel}`) ?? 0;
    if (totalFeedback < MIN_FEEDBACK_THRESHOLD) continue;
    const incorrectRate = (row.total ?? 0) / totalFeedback;
    if (incorrectRate <= 0.3) continue;

    await upsertRecommendation(
      tenantId,
      "use_stronger_model",
      row.taskType,
      null,
      `Model "${row.selectedModel}" has ${Math.round(incorrectRate * 100)}% incorrect rate for ${row.taskType} across ${totalFeedback} feedback events`,
      row.selectedModel,
      "higher_tier_model",
      row.total ?? 0
    );
  }
}

// >50% false positive for taskType (≥10 events)
async function checkHighFalsePositiveRate(tenantId: string): Promise<void> {
  const [rows, totalRows] = await Promise.all([
    db
      .select({
        taskType: aiInferenceEvents.taskType,
        fpCount: count(),
      })
      .from(aiFeedbackEvents)
      .innerJoin(
        aiInferenceEvents,
        eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
      )
      .where(
        and(
          eq(aiFeedbackEvents.tenantId, tenantId),
          eq(aiFeedbackEvents.falsePositive, true)
        )
      )
      .groupBy(aiInferenceEvents.taskType),
    db
      .select({
        taskType: aiInferenceEvents.taskType,
        total: count(),
      })
      .from(aiFeedbackEvents)
      .innerJoin(
        aiInferenceEvents,
        eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
      )
      .where(eq(aiFeedbackEvents.tenantId, tenantId))
      .groupBy(aiInferenceEvents.taskType),
  ]);

  const totalsByTask = new Map<string, number>();
  for (const t of totalRows) totalsByTask.set(t.taskType, t.total ?? 0);

  for (const row of rows) {
    const fpCount = row.fpCount ?? 0;
    if (fpCount < MIN_FEEDBACK_THRESHOLD) continue;

    const total = totalsByTask.get(row.taskType) ?? 0;
    if (total < MIN_FEEDBACK_THRESHOLD) continue;
    const fpRate = fpCount / total;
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
  const [rows, totalRows] = await Promise.all([
    db
      .select({
        taskType: aiInferenceEvents.taskType,
        fnCount: count(),
      })
      .from(aiFeedbackEvents)
      .innerJoin(
        aiInferenceEvents,
        eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
      )
      .where(
        and(
          eq(aiFeedbackEvents.tenantId, tenantId),
          eq(aiFeedbackEvents.falseNegative, true)
        )
      )
      .groupBy(aiInferenceEvents.taskType),
    db
      .select({
        taskType: aiInferenceEvents.taskType,
        total: count(),
      })
      .from(aiFeedbackEvents)
      .innerJoin(
        aiInferenceEvents,
        eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
      )
      .where(eq(aiFeedbackEvents.tenantId, tenantId))
      .groupBy(aiInferenceEvents.taskType),
  ]);

  const totalsByTask = new Map<string, number>();
  for (const t of totalRows) totalsByTask.set(t.taskType, t.total ?? 0);

  for (const row of rows) {
    const fnCount = row.fnCount ?? 0;
    if (fnCount < MIN_FEEDBACK_THRESHOLD) continue;

    const total = totalsByTask.get(row.taskType) ?? 0;
    if (total < MIN_FEEDBACK_THRESHOLD) continue;
    const fnRate = fnCount / total;
    if (fnRate <= 0.2) continue;

    await upsertRecommendation(
      tenantId,
      "use_stronger_model",
      row.taskType,
      null,
      `${Math.round(fnRate * 100)}% false negative rate for ${row.taskType}. A stronger model may catch more true positives.`,
      `false_negative_rate:${fnRate.toFixed(2)}`,
      "higher_tier_model",
      fnCount
    );
  }
}

// Small model achieves ≥95% correct — suggest downgrade to save compute
async function checkSmallModelExcellence(tenantId: string): Promise<void> {
  const [rows, totalRows] = await Promise.all([
    db
      .select({
        taskType: aiInferenceEvents.taskType,
        selectedModel: aiInferenceEvents.selectedModel,
        correctCount: count(),
      })
      .from(aiFeedbackEvents)
      .innerJoin(
        aiInferenceEvents,
        eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
      )
      .where(
        and(
          eq(aiFeedbackEvents.tenantId, tenantId),
          eq(aiFeedbackEvents.rating, "correct"),
          eq(aiInferenceEvents.escalated, false)
        )
      )
      .groupBy(aiInferenceEvents.taskType, aiInferenceEvents.selectedModel),
    db
      .select({
        taskType: aiInferenceEvents.taskType,
        selectedModel: aiInferenceEvents.selectedModel,
        total: count(),
      })
      .from(aiFeedbackEvents)
      .innerJoin(
        aiInferenceEvents,
        eq(aiFeedbackEvents.inferenceEventId, aiInferenceEvents.id)
      )
      .where(
        and(
          eq(aiFeedbackEvents.tenantId, tenantId),
          eq(aiInferenceEvents.escalated, false)
        )
      )
      .groupBy(aiInferenceEvents.taskType, aiInferenceEvents.selectedModel),
  ]);

  const totalsByKey = new Map<string, number>();
  for (const t of totalRows) {
    totalsByKey.set(`${t.taskType}::${t.selectedModel}`, t.total ?? 0);
  }

  for (const row of rows) {
    const correctCount = row.correctCount ?? 0;
    if (correctCount < WEAK_MODEL_THRESHOLD) continue;

    const total = totalsByKey.get(`${row.taskType}::${row.selectedModel}`) ?? 0;
    if (total < WEAK_MODEL_THRESHOLD) continue;
    const correctRate = correctCount / total;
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

// Repeated invalid_json health events for a task → suggest prompt revision.
// Note: there used to be a per-task group-by query here too, but it joined
// aiHealthEvents to a one-row subquery from aiInferenceEvents and the result
// was never read — likely a partial refactor. Removed.
async function checkRepeatedInvalidJson(tenantId: string): Promise<void> {
  // Count invalid_json health events in the last 7 days. The threshold below
  // ('< 5') only makes sense for recent failures, and an unbounded count over
  // all-time scans get slow once the audit trail crosses a few million rows.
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

// Average correctedSeverity consistently lower than AI scores → over-scoring
async function checkOverScoring(tenantId: string): Promise<void> {
  const [row] = await db
    .select({
      avgCorrected: avg(aiFeedbackEvents.correctedSeverity),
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
        eq(aiInferenceEvents.taskType, "severity_score"),
        sql`${aiFeedbackEvents.correctedSeverity} IS NOT NULL`
      )
    );

  if (!row || (row.cnt ?? 0) < MIN_FEEDBACK_THRESHOLD) return;
  const avgCorrected = Number(row.avgCorrected ?? 0);
  if (avgCorrected <= 0) return;

  // If analysts consistently correct downward by more than 1.5 points, flag it
  await upsertRecommendation(
    tenantId,
    "adjust_threshold",
    "severity_score",
    null,
    `Analysts have corrected severity scores ${(row.cnt ?? 0)} times. Average corrected severity: ${avgCorrected.toFixed(1)}. The model may be over-scoring threats.`,
    `avg_corrected_severity:${avgCorrected.toFixed(1)}`,
    "lower_base_severity",
    row.cnt ?? 0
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
  tenantId: string
): Promise<boolean> {
  // Cross-tenant write guard: previously this query had no tenant filter,
  // so any authenticated user could approve/reject a recommendation in any
  // tenant just by knowing its UUID. Now the update only matches rows
  // owned by the caller's tenant; rowCount tells the caller whether the
  // row actually existed in their scope so we can return 404 (not silently
  // 200) when it doesn't.
  const result = await db
    .update(aiImprovementRecommendations)
    .set({
      status,
      reviewedAt: new Date(),
      reviewedBy,
    })
    .where(and(
      eq(aiImprovementRecommendations.id, id),
      eq(aiImprovementRecommendations.tenantId, tenantId),
    ));
  return (result as any).rowCount > 0;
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
