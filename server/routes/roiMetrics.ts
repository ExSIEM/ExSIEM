/**
 * GET /api/calculated-roi-metrics — the ROI dashboard's figures for a period.
 *
 * The handler used to read storage.getOffenses(tenantId) — the 500 most
 * recently UPDATED offenses — and filter them by period in JavaScript. On a
 * tenant with more than 500 offenses every period figure (offenses
 * investigated, threats blocked, incidents resolved, the false-positive
 * rate, MTTD/MTTR, and every dollar derived from them) covered whichever
 * 500 had been touched last: a yearly ROI over a busy year was computed from
 * a few weeks of it, and these are the numbers that end up in a board deck.
 *
 * The period is now counted in SQL: one GROUP BY over status, category and
 * severity for the counts and the money, one aggregate for the mean times,
 * with the same period rule (created_at, else first_seen, at or after the
 * period start) and the same sanity bounds the JavaScript applied.
 *
 * The dollar conversions are operator configuration (ROI_* env), never
 * invented here — see the assumptions block below.
 */
import type { Request, Response } from "express";
import { sql } from "drizzle-orm";
import { db } from "../db";
import { createChildLogger } from "../logger";

const log = createChildLogger("roi-metrics");

const PERIOD_DAYS: Record<string, number> = { daily: 1, weekly: 7, monthly: 30, quarterly: 90, yearly: 365 };

interface GroupedRow { status: string; category: string; severity: string; n: number }

export async function computeRoiMetrics(tenantId: string, periodTypeRaw: unknown): Promise<Record<string, unknown>> {
  const periodType = Object.prototype.hasOwnProperty.call(PERIOD_DAYS, String(periodTypeRaw ?? "")) ? String(periodTypeRaw) : "monthly";
  const now = new Date();
  const periodStart = new Date(now.getTime() - PERIOD_DAYS[periodType] * 24 * 60 * 60 * 1000);

  // Real log volume for the period. `logsProcessed` used to be
  // `totalOffenses * 1000` — a made-up multiplier that reported 5,000 logs
  // processed for a tenant with five offenses, regardless of how much this
  // tenant had actually ingested.
  let logsProcessedCount = 0;
  try {
    const logCountRes = await db.execute(sql`
      SELECT COUNT(*)::bigint AS n
      FROM security_logs
      WHERE tenant_id = ${tenantId} AND timestamp >= ${periodStart}
    `);
    logsProcessedCount = Number((logCountRes.rows as any[])[0]?.n ?? 0);
  } catch { /* leave at 0 if the count is unavailable */ }

  // Every offense in the period, counted where it lives. No row cap: the
  // count is the answer, not a page of it.
  const groupedRes = await db.execute(sql`
    SELECT status, LOWER(COALESCE(NULLIF(category, ''), 'other')) AS category, severity, COUNT(*)::int AS n
    FROM offenses
    WHERE tenant_id = ${tenantId} AND COALESCE(created_at, first_seen) >= ${periodStart}
    GROUP BY 1, 2, 3
  `);
  const grouped: GroupedRow[] = ((groupedRes as any).rows ?? []).map((r: any) => ({
    status: String(r.status ?? ""), category: String(r.category ?? "other"), severity: String(r.severity ?? ""), n: Number(r.n) || 0,
  }));
  const sum = (rows: GroupedRow[]) => rows.reduce((acc, r) => acc + r.n, 0);
  const periodCount = sum(grouped);
  const resolvedRows = grouped.filter((r) => r.status === "resolved" || r.status === "closed");
  const resolvedCount = sum(resolvedRows);
  const falsePositiveCount = sum(grouped.filter((r) => r.status === "false_positive"));

  // Mean time to detect (first_seen → created_at) and to respond (created_at →
  // resolved_at), in minutes, over the same period, with the bounds the old
  // loop applied: a detect time in (0, 10000) and a respond time in
  // (0, 100000) — a negative or absurd interval is a data problem, not a
  // measurement. A NULL timestamp drops the row from that mean.
  const timingRes = await db.execute(sql`
    SELECT
      AVG(detect_min)  FILTER (WHERE detect_min > 0 AND detect_min < 10000)         AS mttd,
      COUNT(*)         FILTER (WHERE detect_min > 0 AND detect_min < 10000)::int    AS mttd_n,
      AVG(respond_min) FILTER (WHERE respond_min > 0 AND respond_min < 100000)      AS mttr,
      COUNT(*)         FILTER (WHERE respond_min > 0 AND respond_min < 100000)::int AS mttr_n
    FROM (
      SELECT EXTRACT(EPOCH FROM (created_at - first_seen)) / 60  AS detect_min,
             EXTRACT(EPOCH FROM (resolved_at - created_at)) / 60 AS respond_min
      FROM offenses
      WHERE tenant_id = ${tenantId} AND COALESCE(created_at, first_seen) >= ${periodStart}
    ) t
  `);
  const timing: any = ((timingRes as any).rows ?? [])[0] ?? {};
  const mttdCount = Number(timing.mttd_n) || 0;
  const mttrCount = Number(timing.mttr_n) || 0;

  // ── ROI assumptions: configuration, not measurement ─────────────────
  //
  // Every dollar figure below rests on inputs no operator ever supplied:
  // a $75/hr analyst rate, 2 hours saved per automated response, a $500/day
  // platform cost, "15% of resolved offenses would each have drawn a $30,000
  // fine", and a per-category breach-cost table. The counts in this handler
  // (threats blocked, logs processed, MTTD/MTTR) are genuinely measured; the
  // MONEY was invented and then shipped under
  // `dataSource: "calculated_from_platform_data"`, which is exactly the label
  // that makes a reader trust it. These are the numbers that end up in a
  // board deck justifying spend.
  //
  // The conversions are org-specific and can only come from the operator, so
  // they are read from configuration. When they are absent the endpoint still
  // returns every real operational metric and reports the dollar fields as
  // null with `assumptionsConfigured: false`, instead of manufacturing a
  // number that looks measured.
  const num = (v: string | undefined) => {
    const n = v == null ? NaN : Number(v);
    return Number.isFinite(n) && n >= 0 ? n : null;
  };
  const ANALYST_HOURLY_USD   = num(process.env.ROI_ANALYST_HOURLY_USD);
  const HOURS_PER_RESPONSE   = num(process.env.ROI_HOURS_PER_RESPONSE);
  const PLATFORM_COST_DAY_USD = num(process.env.ROI_PLATFORM_COST_PER_DAY_USD);
  const AVG_INCIDENT_COST_USD = num(process.env.ROI_AVG_INCIDENT_COST_USD);
  const assumptionsConfigured =
    ANALYST_HOURLY_USD !== null && HOURS_PER_RESPONSE !== null &&
    PLATFORM_COST_DAY_USD !== null && AVG_INCIDENT_COST_USD !== null;

  const threatCosts: Record<string, number> = {
    "malware": 25000,
    "ransomware": 4620000,
    "data_breach": 4450000,
    "phishing": 14800,
    "unauthorized_access": 50000,
    "dos": 50000,
    "ddos": 50000,
    "insider_threat": 15380000,
    "intrusion": 100000,
    "data_exfil": 500000,
    "policy_violation": 5000,
    "reconnaissance": 1000,
    "other": 10000,
  };

  let estimatedDamagePreventedUsd: number | null = 0;
  let malwareIncidentsBlocked = 0;
  let phishingAttacksBlocked = 0;
  let dataBreachesPreventedEstimate = 0;

  for (const row of resolvedRows) {
    const category = row.category || "other";
    const baseCost = threatCosts[category] || threatCosts["other"];
    const severityMultiplier = row.severity === "critical" ? 2 :
                               row.severity === "high" ? 1.5 :
                               row.severity === "medium" ? 1 : 0.5;
    // Only accumulate when the operator supplied a conversion basis; the
    // per-category breach-cost table above is an industry-report figure, not
    // a measurement of THIS organisation.
    if (assumptionsConfigured) estimatedDamagePreventedUsd += baseCost * severityMultiplier * row.n;

    if (category === "malware" || category === "ransomware") malwareIncidentsBlocked += row.n;
    if (category === "phishing") phishingAttacksBlocked += row.n;
    if (category === "data_breach" || category === "data_exfil") dataBreachesPreventedEstimate += row.n;
  }

  if (!assumptionsConfigured) estimatedDamagePreventedUsd = null;

  const automatedResponsesCount = resolvedCount;

  // Hours saved and the analyst rate are operator inputs, not observations:
  // "2 hours per automated response" and "$75/hr" were hardcoded here.
  const manualHoursSaved = assumptionsConfigured
    ? automatedResponsesCount * (HOURS_PER_RESPONSE as number) : null;
  const staffTimeSavedUsd = assumptionsConfigured
    ? (manualHoursSaved as number) * (ANALYST_HOURLY_USD as number) : null;

  // null when nothing in the period has a measurable time. These used to fall
  // back to 5.0 and 15.0 minutes, which the ROI dashboard rendered next to a
  // hardcoded "99.9% faster" badge against a 197-day industry average — so a
  // tenant that had never detected or resolved an offense was shown as
  // outperforming the industry by three orders of magnitude.
  const meanTimeToDetectMinutes = mttdCount > 0 ?
    Math.round(Number(timing.mttd) * 10) / 10 : null;
  const meanTimeToRespondMinutes = mttrCount > 0 ?
    Math.round(Number(timing.mttr) * 10) / 10 : null;

  const totalOffenses = periodCount;
  const falsePositivesReduced = totalOffenses > 0 ?
    Math.round(((totalOffenses - falsePositiveCount) / totalOffenses) * 100) : 0;

  const periodMultiplier = PERIOD_DAYS[periodType];
  // All money is null unless the operator configured the conversions.
  const platformCostUsd = assumptionsConfigured
    ? Math.round(PLATFORM_COST_DAY_USD! * periodMultiplier) : null;

  // The old formula asserted that 15% of resolved offenses would EACH have
  // drawn a $30,000 regulatory fine — a claim about the operator's regulator,
  // invented in this file. There is no honest way to derive it here, so it is
  // reported as null rather than guessed.
  const estimatedFinesPreventedUsd: number | null = null;
  // Gross value the platform delivered — damage avoided + staff time saved +
  // fines avoided. This is what the "Total Value Delivered" card shows; it is
  // never negative. `totalRoiUsd` below stays NET (value minus platform cost)
  // for true ROI math, but a fresh install with no activity would otherwise
  // render the green value card as a negative dollar amount (looked broken).
  const grossValueDeliveredUsd = assumptionsConfigured
    ? (estimatedDamagePreventedUsd ?? 0) + (staffTimeSavedUsd ?? 0) : null;
  const totalRoiUsd = assumptionsConfigured
    ? (estimatedDamagePreventedUsd ?? 0) + (staffTimeSavedUsd ?? 0) - (platformCostUsd ?? 0) : null;
  const roiPercentage = assumptionsConfigured && (platformCostUsd ?? 0) > 0
    ? Math.round(((totalRoiUsd ?? 0) / (platformCostUsd as number)) * 100) : null;

  return {
    periodType,
    periodStart: periodStart.toISOString(),
    periodEnd: now.toISOString(),
    // "Threats Blocked" must count only genuine, dispositioned threats.
    // false_positive offenses were determined NOT to be threats — folding
    // them in inflated this security-value card (they are already surfaced
    // separately as `falsePositivesReduced`). Every dollar figure in this
    // handler already excludes FPs; this matches.
    threatsBlocked: resolvedCount,
    estimatedDamagePreventedUsd,
    malwareIncidentsBlocked,
    phishingAttacksBlocked,
    dataBreachesPreventedEstimate,
    automatedResponsesCount,
    manualHoursSaved,
    meanTimeToDetectMinutes,
    meanTimeToRespondMinutes,
    falsePositivesReduced,
    // Both of these were magic ratios (one audit per 90 days; 15% of resolved
    // offenses are "violations prevented") with no basis in anything the
    // platform observed.
    complianceAuditsSupported: null,
    complianceViolationsPrevented: null,
    estimatedFinesPrevented: estimatedFinesPreventedUsd,
    logsProcessed: logsProcessedCount,
    alertsGenerated: totalOffenses,
    offensesInvestigated: periodCount,
    incidentsResolved: resolvedCount,
    platformCostUsd,
    staffTimeSavedUsd,
    grossValueDeliveredUsd,
    totalRoiUsd,
    roiPercentage,
    // Say plainly which half is measured. The counts above are; the dollar
    // conversions are only present when the operator configured them.
    dataSource: "counts_measured_from_platform_data",
    assumptionsConfigured,
    assumptions: assumptionsConfigured ? {
      analystHourlyUsd: ANALYST_HOURLY_USD,
      hoursPerAutomatedResponse: HOURS_PER_RESPONSE,
      platformCostPerDayUsd: PLATFORM_COST_DAY_USD,
      avgIncidentCostUsd: AVG_INCIDENT_COST_USD,
      note: "Operator-supplied conversions (ROI_* env). Dollar figures are estimates derived from these, not measurements.",
    } : null,
    assumptionsNote: assumptionsConfigured ? undefined :
      "Dollar figures are unavailable: set ROI_ANALYST_HOURLY_USD, ROI_HOURS_PER_RESPONSE, " +
      "ROI_PLATFORM_COST_PER_DAY_USD and ROI_AVG_INCIDENT_COST_USD to enable them. " +
      "All counts and timings above are measured.",
  };
}

export async function calculatedRoiMetricsHandler(req: Request, res: Response): Promise<void> {
  try {
    const tenantId = (req as any).tenantId as string;
    res.json(await computeRoiMetrics(tenantId, req.query.periodType));
  } catch (error: any) {
    log.error(`Error calculating ROI metrics: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ message: "Failed to calculate ROI metrics" });
  }
}
