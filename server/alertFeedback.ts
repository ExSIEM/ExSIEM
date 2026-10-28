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
import { sql, type SQL } from "drizzle-orm";
import { inheritedRuleFor, propagationFactsFor } from "./inheritedContent";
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
    // A dispositioned alert is a resolved one: stamp resolved_at on the first
    // verdict and keep it (MTTR measures time to the first resolution).
    const updated: any = await tx.execute(sql`
      UPDATE alerts
         SET status = ${status},
             metadata = jsonb_set(COALESCE(metadata, '{}'::jsonb), '{feedback}', ${feedback}::jsonb),
             resolved_at = COALESCE(resolved_at, NOW()),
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
  /** Policy propagation: the children this rule reaches from this tenant, and the alerts it raised there (counted in the totals above). */
  childTenants: number;
  childAlerts: number;
  /** True when the rule is inherited from above and this tenant reads only its own alerts from it. */
  inherited: boolean;
  avgDailyAlerts: number;
}

/**
 * Per-rule efficacy for a whole tenant, from ground truth rather than the
 * rule row's counters: every alert the rule produced, joined to the offense
 * it was stitched into. A verdict counts wherever the analyst gave it —
 *
 *   false positive: the alert's own status, its metadata.feedback, OR the
 *                   offense it belongs to marked false_positive;
 *   true positive:  the alert resolved/closed or given explicit feedback
 *                   that is not FP, OR its offense resolved/closed — and
 *                   the alert not already counted as FP above.
 *
 * Offense-level verdicts are the common case (analysts work the offense
 * queue, not the alert list) and never reach the alert rows or the rule's
 * false_positive_count; deriving them here is what makes the ranking true
 * without a cascade of writes. `precision` is TP / (TP + FP), null until
 * the rule has a verdict at all; `untriaged` is what nobody has judged yet.
 */
export interface RuleEfficacyRow {
  ruleId: string;
  ruleName: string;
  isEnabled: boolean;
  severity: string | null;
  fired: number;
  last7d: number;
  lastFired: string | null;
  falsePositives: number;
  truePositives: number;
  untriaged: number;
  /** TP / (TP + FP), 0..1, or null with no verdict yet. */
  precision: number | null;
}

/**
 * What counts as a verdict on an alert row `a` LEFT-joined to its offense `o`.
 * The one definition the Noisiest card (correlationRuleEfficacy) and the rules
 * list's per-row efficacy (server/correlationRuleList.ts) both rank by, so the
 * two cannot disagree about what a false positive is.
 *
 * COALESCE(…, false): an alert with no offense (o.* NULL) or no feedback
 * makes the OR chain NULL, not false, and `NOT NULL AND <tp>` is NULL — so
 * without it a plain resolved alert never counted as a true positive.
 */
export function alertVerdictSql(): { isFp: SQL; isTp: SQL } {
  const isFp = sql`COALESCE(a.status = 'false_positive'
      OR (a.metadata->'feedback'->>'isFalsePositive')::boolean = true
      OR o.status = 'false_positive', false)`;
  const isTp = sql`COALESCE(a.status IN ('resolved', 'closed')
      OR a.metadata->'feedback' IS NOT NULL
      OR o.status IN ('resolved', 'closed'), false)`;
  return { isFp, isTp };
}

const textArray = (ids: readonly string[]): SQL => sql`ARRAY[${sql.join(ids.map((id) => sql`${id}`), sql`, `)}]::text[]`;

export async function correlationRuleEfficacy(tenantId: string, limit = 100): Promise<RuleEfficacyRow[]> {
  const { isFp, isTp } = alertVerdictSql();
  // Policy propagation (phase 2): a rule THIS tenant propagates is judged on
  // the alerts it raised in every child it reaches as well as its own; a rule
  // inherited from above (listed when the links make it visible) is judged on
  // this tenant's own alerts from it, never the owner's or a sibling's.
  const { scope, targets } = await propagationFactsFor(tenantId);
  const alertJoin = targets.length
    ? sql`(a.tenant_id = ${tenantId} OR (r.tenant_id = ${tenantId} AND r.applies_to_children AND a.tenant_id = ANY(${textArray(targets)})))`
    : sql`a.tenant_id = ${tenantId}`;
  const ruleScope = scope.visibleOwners.length
    ? sql`(r.tenant_id = ${tenantId} OR (r.tenant_id = ANY(${textArray(scope.visibleOwners)}) AND r.applies_to_children AND r.is_enabled))`
    : sql`r.tenant_id = ${tenantId}`;
  const res: any = await db.execute(sql`
    SELECT r.id, r.name, r.is_enabled, r.output_severity,
           COUNT(a.id)::int AS fired,
           COUNT(a.id) FILTER (WHERE a.created_at >= NOW() - INTERVAL '7 days')::int AS last_7d,
           MAX(a.created_at) AS last_fired,
           COUNT(a.id) FILTER (WHERE ${isFp})::int AS false_positives,
           COUNT(a.id) FILTER (WHERE NOT ${isFp} AND ${isTp})::int AS true_positives
      FROM correlation_rules r
      JOIN alerts a ON a.correlation_rule_id = r.id AND ${alertJoin}
      LEFT JOIN offenses o ON o.id = a.offense_id AND o.tenant_id = a.tenant_id
     WHERE ${ruleScope}
     GROUP BY r.id, r.name, r.is_enabled, r.output_severity
  `);
  const rows: RuleEfficacyRow[] = ((res.rows ?? res) as any[]).map((x) => {
    const fired = Number(x.fired ?? 0), fp = Number(x.false_positives ?? 0), tp = Number(x.true_positives ?? 0);
    return {
      ruleId: String(x.id), ruleName: String(x.name ?? ""), isEnabled: !!x.is_enabled,
      severity: x.output_severity ?? null,
      fired, last7d: Number(x.last_7d ?? 0),
      lastFired: x.last_fired ? new Date(x.last_fired).toISOString() : null,
      falsePositives: fp, truePositives: tp, untriaged: Math.max(0, fired - fp - tp),
      precision: fp + tp > 0 ? parseFloat((tp / (fp + tp)).toFixed(4)) : null,
    };
  });
  // Noisiest first: most false positives, then the lowest precision, then the
  // busiest. A rule nobody has judged yet (precision null) sorts after one
  // with a verdict.
  rows.sort((a, b) => b.falsePositives - a.falsePositives
    || (a.precision ?? 2) - (b.precision ?? 2)
    || b.fired - a.fired
    || a.ruleName.localeCompare(b.ruleName));
  return rows.slice(0, limit);
}

export async function correlationRuleStats(tenantId: string, ruleId: string): Promise<CorrelationRuleStats | null> {
  const ruleRes: any = await db.execute(sql`
    SELECT id, name, trigger_count, false_positive_count, last_triggered, applies_to_children
      FROM correlation_rules WHERE id = ${ruleId} AND tenant_id = ${tenantId} LIMIT 1
  `);
  let rule = (ruleRes.rows ?? ruleRes)[0];
  // Not this tenant's own: an inherited rule it may see reads its OWN alerts
  // from it (phase 2); anything else is not found.
  let inherited = false;
  if (!rule) {
    const hit = await inheritedRuleFor(tenantId, ruleId);
    if (!hit) return null;
    const r = hit.rule.row;
    rule = { id: r.id, name: r.name, trigger_count: r.triggerCount, false_positive_count: r.falsePositiveCount, last_triggered: r.lastTriggered, applies_to_children: false };
    inherited = true;
  }
  // The owner of a propagated rule aggregates the alerts it raised in every
  // child it reaches; the per-child share is reported beside the total.
  const targets = rule.applies_to_children && !inherited ? (await propagationFactsFor(tenantId)).targets : [];
  const tenantScope = targets.length ? sql`tenant_id = ANY(${textArray([tenantId, ...targets])})` : sql`tenant_id = ${tenantId}`;
  const aggRes: any = await db.execute(sql`
    SELECT COUNT(*)::int AS total,
           COUNT(*) FILTER (WHERE tenant_id <> ${tenantId})::int AS child_total,
           MAX(created_at) AS last_fired,
           COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours')::int AS last_24h,
           COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '7 days')::int AS last_7d,
           COUNT(*) FILTER (WHERE metadata->'feedback' IS NOT NULL OR status = 'false_positive')::int AS feedback_count,
           COUNT(*) FILTER (WHERE status = 'false_positive' OR (metadata->'feedback'->>'isFalsePositive')::boolean = true)::int AS fp_count
      FROM alerts WHERE ${tenantScope} AND correlation_rule_id = ${ruleId}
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
    childTenants: targets.length, childAlerts: Number(a.child_total ?? 0), inherited,
  };
}
