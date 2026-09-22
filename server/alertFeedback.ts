/**
 * Alert false-positive feedback and per-rule stats — ONE implementation.
 *
 * Two routes accepted feedback with different semantics: /api/alerts/:id/feedback
 * stored `{isFalsePositive, reason}` under alerts.metadata.feedback and nothing
 * else, while /api/siem/alerts/:id/feedback set the alert's status, bumped the
 * rule's false_positive_count and wrote an alert note but recorded no metadata.
 * The two /stats endpoints then read different sources (metadata feedback vs the
 * rule counter), so the FP rate a caller saw depended on which URL had been used
 * to submit. Both routes now call this; both stats routes return the same object.
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { creditAnalystAction } from "./socGamificationRoutes";

export interface AlertFeedbackInput {
  tenantId: string;
  alertId: string;
  isFalsePositive: boolean;
  reason?: string | null;
  userId?: string | null;
  userEmail?: string | null;
}

export interface AlertFeedbackResult {
  found: boolean;
  status: "false_positive" | "resolved";
  correlationRuleId: string | null;
}

export async function recordAlertFeedback(input: AlertFeedbackInput): Promise<AlertFeedbackResult> {
  const status = input.isFalsePositive ? "false_positive" : "resolved";
  const feedback = JSON.stringify({
    isFalsePositive: input.isFalsePositive,
    reason: input.reason ?? null,
    submittedAt: new Date().toISOString(),
    submittedBy: input.userEmail ?? input.userId ?? null,
  });
  // Status, metadata and the FP counter move together, in one transaction, so
  // the stats read below can never see a half-applied feedback.
  const result = await db.transaction(async (tx: typeof db) => {
    const updated: any = await tx.execute(sql`
      UPDATE alerts
         SET status = ${status},
             metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{feedback}', ${feedback}::jsonb),
             updated_at = NOW()
       WHERE id = ${input.alertId} AND tenant_id = ${input.tenantId}
       RETURNING correlation_rule_id
    `);
    const row = (updated.rows ?? updated)[0];
    if (!row) return { found: false, status, correlationRuleId: null };
    const ruleId: string | null = row.correlation_rule_id ?? null;
    if (input.isFalsePositive && ruleId) {
      await tx.execute(sql`
        UPDATE correlation_rules
           SET false_positive_count = COALESCE(false_positive_count, 0) + 1
         WHERE id = ${ruleId} AND tenant_id = ${input.tenantId}
      `);
    }
    await tx.execute(sql`
      INSERT INTO alert_notes (id, alert_id, user_id, note_type, content, created_at)
      VALUES (gen_random_uuid(), ${input.alertId}, ${input.userId ?? null}, 'action',
              ${`Marked as ${input.isFalsePositive ? "false positive" : "true positive"}${input.reason ? ": " + String(input.reason).slice(0, 2000) : ""}`},
              NOW())
    `);
    return { found: true, status, correlationRuleId: ruleId };
  });

  // Credit the verdict — AFTER the transaction commits, because the award
  // re-reads the alert's own row and the note this just wrote. Both feedback
  // routes come through here, so wiring it once covers both.
  //
  // A verdict is the most valuable thing an analyst gives a detection pipeline
  // and it was worth nothing: the scoring endpoint that could have paid for it
  // had no caller anywhere in the product.
  if (result.found) {
    creditAnalystAction(input.tenantId, input.userId,
      input.isFalsePositive ? "false_positive_identified" : "true_positive_found",
      input.alertId);
  }
  return result;
}

export interface CorrelationRuleStats {
  ruleId: string;
  ruleName: string;
  /** Alerts this rule produced (alerts table), all time. */
  totalAlerts: number;
  last24h: number;
  last7d: number;
  lastFired: string | null;
  /** Alerts with analyst feedback, and how many of those were false positives. */
  feedbackCount: number;
  falsePositives: number;
  truePositives: number;
  /** falsePositives / feedbackCount, or null with no feedback yet. */
  fpRate: number | null;
  /** The rule row's own counters (trigger_count / false_positive_count). */
  triggerCount: number;
  falsePositiveCount: number;
  avgDailyAlerts: number;
}

export async function correlationRuleStats(tenantId: string, ruleId: string): Promise<CorrelationRuleStats | null> {
  const ruleRes: any = await db.execute(sql`
    SELECT id, name, trigger_count, false_positive_count, last_triggered
      FROM correlation_rules WHERE id = ${ruleId} AND tenant_id = ${tenantId} LIMIT 1
  `);
  const rule = (ruleRes.rows ?? ruleRes)[0];
  if (!rule) return null;
  const aggRes: any = await db.execute(sql`
    SELECT COUNT(*)::int AS total,
           MAX(created_at) AS last_fired,
           COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours')::int AS last_24h,
           COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '7 days')::int AS last_7d,
           COUNT(*) FILTER (WHERE metadata->'feedback' IS NOT NULL OR status = 'false_positive')::int AS feedback_count,
           COUNT(*) FILTER (WHERE status = 'false_positive' OR (metadata->'feedback'->>'isFalsePositive')::boolean = true)::int AS fp_count
      FROM alerts WHERE tenant_id = ${tenantId} AND correlation_rule_id = ${ruleId}
  `);
  const a = (aggRes.rows ?? aggRes)[0] ?? {};
  const total = Number(a.total ?? 0), fb = Number(a.feedback_count ?? 0), fp = Number(a.fp_count ?? 0);
  const last24h = Number(a.last_24h ?? 0);
  return {
    ruleId: String(rule.id), ruleName: String(rule.name ?? ""),
    totalAlerts: total, last24h, last7d: Number(a.last_7d ?? 0),
    lastFired: a.last_fired ? new Date(a.last_fired).toISOString() : (rule.last_triggered ? new Date(rule.last_triggered).toISOString() : null),
    feedbackCount: fb, falsePositives: fp, truePositives: Math.max(0, fb - fp),
    fpRate: fb > 0 ? parseFloat((fp / fb).toFixed(4)) : null,
    triggerCount: Number(rule.trigger_count ?? 0), falsePositiveCount: Number(rule.false_positive_count ?? 0),
    avgDailyAlerts: last24h,
  };
}
