import { sql, eq, gte, and, count, avg } from "drizzle-orm";
import { db } from "./db";
import { alerts, securityLogs, correlationRules } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import type { Express, Request, Response } from "express";
import { createChildLogger } from "./logger";

const execLog = createChildLogger("executive-risk");

// ─── Types ────────────────────────────────────────────────────────────────────

interface TopRisk {
  title: string;
  impact: "critical" | "high" | "medium";
  /** What was counted, in words. There is no likelihood percentage: nothing here models one. */
  evidence: string;
  description: string;
}

interface DayTrend {
  date: string;
  incidents: number;
  criticalAlerts: number;
}

interface ComplianceStatus {
  framework: string;
  /** null when ExSIEM has not assessed the framework's controls. */
  score: number | null;
  status: "compliant" | "at_risk" | "non_compliant" | "not_assessed";
}

interface Recommendation {
  priority: number;
  title: string;
  description: string;
  estimatedEffort: "low" | "medium" | "high";
}

export interface RiskSummary {
  /**
   * false when the last 30 days hold no event and no alert. There is then
   * nothing to score: the risk score and the grade are null, not 0 and "A".
   */
  enoughData: boolean;
  overallRiskScore: number | null;
  riskTrend: "improving" | "stable" | "worsening";
  riskTrendPercent: number;
  /** Counted, not modelled: the alerts and events of the last 30 days. */
  alertsLast30Days: { total: number; critical: number; high: number; medium: number };
  eventsLast30Days: number;
  criticalThreatsActive: number;
  /** null when no alert in the window has a measurable detect/respond time. */
  meanTimeToDetect: number | null;
  meanTimeToRespond: number | null;
  securityPostureGrade: "A" | "B" | "C" | "D" | "F" | null;
  /** Distinct MITRE ATT&CK technique IDs referenced by enabled correlation rules. */
  detectionTechniquesCovered: number;
  detectionRulesEnabled: number;
  topRisks: TopRisk[];
  weeklyTrend: DayTrend[];
  complianceStatus: ComplianceStatus[];
  recommendations: Recommendation[];
}

// ─── Calculation helpers ──────────────────────────────────────────────────────

function calcRiskScore(critical: number, high: number, medium: number, logCount: number): number {
  const weighted = critical * 4 + high * 2 + medium;
  const normalizer = Math.max(1, logCount / 1000);
  const raw = weighted / normalizer;
  return Math.min(100, Math.max(0, Math.round(raw)));
}

// There is no breach-probability function here any more, and no breach cost.
// calcBreachProbability mapped the risk score onto four literals (5, 12, 25,
// 45 — never lower than 5%), and the cost multiplied that by an industry
// average and a "size factor" guessed from log volume. An install that had
// ingested nothing therefore told its board "5% chance of a breach in the next
// 30 days, $146K exposure". Neither number was a measurement of this
// organisation or the output of any model of it. The summary now carries what
// was counted instead (alertsLast30Days, eventsLast30Days). A breach-cost
// estimate from inputs the user supplies is the Breach calculator's job.

function calcGrade(riskScore: number): "A" | "B" | "C" | "D" | "F" {
  if (riskScore <= 20) return "A";
  if (riskScore <= 40) return "B";
  if (riskScore <= 60) return "C";
  if (riskScore <= 80) return "D";
  return "F";
}

function calcTrend(current: number, previous: number): { trend: "improving" | "stable" | "worsening"; percent: number } {
  const diff = current - previous;
  const percent = previous > 0 ? Math.abs(Math.round((diff / previous) * 100)) : 0;
  if (Math.abs(diff) <= 3) return { trend: "stable", percent };
  return { trend: diff < 0 ? "improving" : "worsening", percent };
}

/**
 * Risks the last 30 days of alerts actually show — and only those.
 *
 * This used to end with two entries pushed unconditionally: "Credential-Based
 * Attack Risk — 35%" ("industry-wide increase … organisations of similar
 * size") and "Third-Party Supply Chain Exposure — 20%". They appeared on every
 * tenant, under "Top Business Risks", on a page with a Generate Board Report
 * button, and nothing had looked at this tenant's credentials or vendors. The
 * measured entries carried a "likelihood" too — 40 + 5 per critical alert — a
 * percentage with no model behind it. Each entry now says what was counted.
 * A quiet tenant gets an empty list, which is the true answer.
 */
function buildTopRisks(riskScore: number | null, criticalCount: number, highCount: number): TopRisk[] {
  const risks: TopRisk[] = [];
  const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

  if (criticalCount > 0) {
    risks.push({
      title: "Critical alerts in the last 30 days",
      impact: "critical",
      evidence: plural(criticalCount, "critical alert", "critical alerts"),
      description: "Each needs an owner and a decision. A critical alert left open is how an intrusion becomes a breach.",
    });
  }

  if (riskScore !== null && riskScore > 60) {
    risks.push({
      title: "High alert pressure for the volume of activity",
      impact: "high",
      evidence: `risk score ${riskScore} of 100`,
      description: "Weighted critical, high and medium alerts per thousand events are well above what this platform treats as normal.",
    });
  }

  if (highCount > 5) {
    risks.push({
      title: "High-severity alerts accumulating",
      impact: "high",
      evidence: plural(highCount, "high-severity alert", "high-severity alerts"),
      description: "More than a handful of high-severity alerts in one month usually means a detection that needs tuning or an incident that needs opening.",
    });
  }

  return risks;
}

/**
 * ExSIEM does not assess control compliance for any of these frameworks.
 *
 * This function used to invent the scores: literal bases of 88 / 85 / 82 / 78 /
 * 80 shifted by the risk score, then graded through a threshold so anything
 * above 75 came back "compliant". A brand-new install with no data therefore
 * reported "PCI-DSS 88/100 — Compliant" to a page that carries a "Generate
 * Board Report" button. Nothing in the product had examined a single control.
 *
 * The frameworks are still listed so the panel keeps its shape and the UI can
 * point at where real evidence lives, but a score is only ever emitted from an
 * actual assessment — and there is none, so it is null.
 */
function buildComplianceStatus(): ComplianceStatus[] {
  return ["PCI-DSS", "SOC 2", "HIPAA", "NIST CSF", "ISO 27001"].map((framework) => ({
    framework,
    score: null,
    status: "not_assessed" as const,
  }));
}

function buildRecommendations(riskScore: number | null, criticalCount: number, mttd: number | null): Recommendation[] {
  const recs: Recommendation[] = [];
  let priority = 1;

  if (criticalCount > 0) {
    recs.push({
      priority: priority++,
      title: "Resolve Active Critical Incidents",
      description: `${criticalCount} critical incident${criticalCount > 1 ? "s need" : " needs"} immediate investigation. Assign to senior analysts and activate incident response playbooks now.`,
      estimatedEffort: "high",
    });
  }

  if (mttd !== null && mttd > 24) {
    recs.push({
      priority: priority++,
      title: "Reduce Detection Response Time",
      description: `Average detection time of ${mttd.toFixed(1)} hours is above the industry benchmark of 24 hours. Enable automated alerting rules for your highest-risk assets.`,
      estimatedEffort: "medium",
    });
  }

  if (riskScore !== null && riskScore > 60) {
    recs.push({
      priority,
      title: "Deploy Additional Detection Coverage",
      description: "Risk score indicates gaps in detection coverage. Review MITRE ATT&CK coverage map and create correlation rules for uncovered high-priority techniques.",
      estimatedEffort: "high",
    });
  }

  // Nothing is appended unconditionally. Three entries used to be: MFA
  // ("credential-based attacks account for 61% of breaches … reduces breach
  // likelihood by ~40%"), a tabletop exercise, and third-party access ("15% of
  // breaches"). They appeared whatever the tenant's state — MFA was recommended
  // to tenants that enforce it — and the statistics had no source. A briefing
  // that says it is "generated from live security telemetry" lists what the
  // telemetry calls for, and nothing when it calls for nothing.
  return recs;
}

// ─── Shared calculation function (called directly by both routes) ─────────────

/**
 * A required risk input could not be read.
 *
 * Every query below used to be wrapped in a catch whose whole body was the
 * comment "gracefully skip", over a variable pre-initialised to 0. A database timeout therefore produced
 * criticalAlerts=0, highAlerts=0, logCount=0 — and the route went on to compute
 * a risk score from those zeroes, award a letter grade, estimate a breach cost
 * and return HTTP 200. The output of an unreadable database was an A-grade,
 * zero-risk executive dashboard and a board briefing to match, at exactly the
 * moment the platform could not see whether anything was on fire.
 *
 * "Gracefully skip if no data" is the right instinct for an OPTIONAL series and
 * the wrong one for a REQUIRED input: no data and no answer are different facts,
 * and only one of them is evidence about risk. The same file already learned
 * this once — meanTimeToDetect/meanTimeToRespond were changed from a fabricated
 * 4.2h/18.0h to null so an unmeasured metric reads as unmeasured — but the three
 * inputs that actually feed the score kept their zeros.
 */
export class RiskDataUnavailable extends Error {
  constructor(public readonly input: string, cause: unknown) {
    super(`risk input "${input}" is unavailable: ${(cause as any)?.message ?? String(cause)}`);
    this.name = "RiskDataUnavailable";
  }
}

export async function buildRiskSummary(tenantId: string): Promise<RiskSummary> {
      const now = new Date();
      const thirtyDaysAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
      const sevenDaysAgo  = new Date(now.getTime() -  7 * 24 * 60 * 60 * 1000);
      // Prior 30-day period (days 60→30), DISJOINT from the current 30-day
      // window. Previously this was `now - 14d` with no upper bound — the last
      // 14 days, a SUBSET of the current 30-day counts. That made prevScore <=
      // riskScore for every tenant, so the trend could never be "improving" and
      // read "worsening" even for a perfectly steady alert rate.
      const sixtyDaysAgo  = new Date(now.getTime() - 60 * 24 * 60 * 60 * 1000);

      // ── Alert counts by severity (last 30 days) ───────────────────────────
      let criticalAlerts = 0;
      let highAlerts = 0;
      let mediumAlerts = 0;
      let totalAlerts = 0;

      // ── Previous period alert counts (days 60-30, disjoint) for trend ─────
      let prevCritical = 0;
      let prevHigh = 0;
      let prevMedium = 0;

      // ── Log volume (last 30 days) for normalisation ───────────────────────
      let logCount = 0;

      // ── Mean time calculations ────────────────────────────────────────────
      // null until measured. These used to default to 4.2h and 18.0h, which the
      // exec dashboard then rendered as "4.2h — On target" in green on installs
      // that had never detected or resolved anything. An unmeasured metric must
      // read as unmeasured, not as a passing grade.
      let meanTimeToDetect: number | null = null;
      let meanTimeToRespond: number | null = null;

      try {
        // Aggregate counts + MTTD/MTTR in a single SQL query — pulling rows
        // and counting in JS used to truncate at 10k alerts/30d for any
        // tenant with non-trivial volume, silently low-balling the exec
        // dashboard. Postgres FILTER + AVG handles it accurately at any
        // scale and in one round-trip.
        const aggRes = await db.execute(sql`
          SELECT
            COUNT(*)::int                                                            AS total,
            COUNT(*) FILTER (WHERE severity = 'critical')::int                       AS critical,
            COUNT(*) FILTER (WHERE severity = 'high')::int                           AS high,
            COUNT(*) FILTER (WHERE severity = 'medium')::int                         AS medium,
            AVG(EXTRACT(EPOCH FROM (created_at - first_seen_at)))
              FILTER (WHERE first_seen_at IS NOT NULL AND created_at >= first_seen_at) AS detect_seconds,
            AVG(EXTRACT(EPOCH FROM (resolved_at - created_at)))
              FILTER (WHERE resolved_at IS NOT NULL AND resolved_at >= created_at)     AS respond_seconds
          FROM alerts
          WHERE tenant_id = ${tenantId} AND created_at >= ${thirtyDaysAgo}
        `);
        const agg = (aggRes.rows as any[])[0];

        if (agg) {
          totalAlerts    = Number(agg.total    ?? 0);
          criticalAlerts = Number(agg.critical ?? 0);
          highAlerts     = Number(agg.high     ?? 0);
          mediumAlerts   = Number(agg.medium   ?? 0);
          if (agg.detect_seconds  != null) meanTimeToDetect  = +(Number(agg.detect_seconds)  / 3600).toFixed(1);
          if (agg.respond_seconds != null) meanTimeToRespond = +(Number(agg.respond_seconds) / 3600).toFixed(1);
        }

        // Previous period for trend — same aggregate shape
        const prevRes = await db.execute(sql`
          SELECT
            COUNT(*) FILTER (WHERE severity = 'critical')::int AS critical,
            COUNT(*) FILTER (WHERE severity = 'high')::int     AS high,
            COUNT(*) FILTER (WHERE severity = 'medium')::int   AS medium
          FROM alerts
          WHERE tenant_id = ${tenantId}
            AND created_at >= ${sixtyDaysAgo}
            AND created_at <  ${thirtyDaysAgo}
        `);
        const prev = (prevRes.rows as any[])[0];
        if (prev) {
          prevCritical = Number(prev.critical ?? 0);
          prevHigh     = Number(prev.high     ?? 0);
          prevMedium   = Number(prev.medium   ?? 0);
        }
      } catch (e) { throw new RiskDataUnavailable("alert-counts", e); }

      try {
        const logResult = await db
          .select({ cnt: count() })
          .from(securityLogs)
          .where(
            and(
              eq(securityLogs.tenantId, tenantId),
              gte(securityLogs.timestamp, thirtyDaysAgo)
            )
          );
        logCount = Number(logResult[0]?.cnt ?? 0);
      } catch (e) { throw new RiskDataUnavailable("log-volume", e); }

      // Real detection coverage. The dashboard used to display
      // `100 - riskScore * 0.4` as "Detection Coverage — Of known attack
      // techniques", which reported 100% on an install that had ingested
      // nothing: the formula is a function of the risk score and never looked
      // at a single detection rule. These two counts are measurable.
      let detectionTechniquesCovered = 0;
      let detectionRulesEnabled = 0;
      try {
        const covRes = await db.execute(sql`
          SELECT
            (SELECT COUNT(*)::int FROM correlation_rules
              WHERE tenant_id = ${tenantId} AND is_enabled) AS rules,
            (SELECT COUNT(DISTINCT t)::int FROM correlation_rules cr, unnest(cr.mitre_technique_ids) t
              WHERE cr.tenant_id = ${tenantId} AND cr.is_enabled) AS techniques
        `);
        const cov = (covRes.rows as any[])[0];
        if (cov) {
          detectionRulesEnabled = Number(cov.rules ?? 0);
          detectionTechniquesCovered = Number(cov.techniques ?? 0);
        }
      } catch (e) { throw new RiskDataUnavailable("detection-coverage", e); }

      // No event and no alert in 30 days is not a clean bill of health — it is
      // nothing to look at. That case used to score 0 and grade "A": a server
      // installed this morning, with no log source connected, told its board
      // the security posture was A. Score and grade are null until there is
      // something to score.
      const enoughData = logCount > 0 || totalAlerts > 0;
      const scored = calcRiskScore(criticalAlerts, highAlerts, mediumAlerts, logCount);
      const riskScore: number | null = enoughData ? scored : null;
      const prevScore = calcRiskScore(prevCritical, prevHigh, prevMedium, Math.max(1, logCount));
      const { trend: riskTrend, percent: riskTrendPercent } = enoughData ? calcTrend(scored, prevScore) : { trend: "stable" as const, percent: 0 };
      const securityPostureGrade = enoughData ? calcGrade(scored) : null;

      // ── Weekly trend (last 7 days) ────────────────────────────────────────
      const weeklyTrend: DayTrend[] = [];
      try {
        const rows = await db.execute(sql`
          SELECT
            date_trunc('day', created_at) AS day,
            COUNT(*) AS incidents,
            COUNT(*) FILTER (WHERE severity = 'critical') AS critical_count
          FROM alerts
          WHERE tenant_id = ${tenantId}
            AND created_at >= ${sevenDaysAgo}
          GROUP BY date_trunc('day', created_at)
          ORDER BY day
        `);

        const byDay: Record<string, { incidents: number; critical: number }> = {};
        for (const r of ((rows.rows ?? []) as Array<{ day: string; incidents: string; critical_count: string }>)) {
          if (!r.day) continue;
          const dt = new Date(r.day);
          if (isNaN(dt.getTime())) continue;
          const d = dt.toISOString().split("T")[0];
          byDay[d] = { incidents: parseInt(r.incidents, 10) || 0, critical: parseInt(r.critical_count, 10) || 0 };
        }

        for (let i = 6; i >= 0; i--) {
          const d = new Date(now.getTime() - i * 86_400_000).toISOString().split("T")[0];
          const dayData = byDay[d] ?? { incidents: 0, critical: 0 };
          // The day's counts, and nothing else. Each day used to carry a
          // "riskScore" too: TODAY's 30-day score scaled by 0.9–1.0 according to
          // that day's share of criticals — so the chart drew a week of a number
          // that was never computed for any of those days.
          weeklyTrend.push({
            date: d,
            incidents: dayData.incidents,
            criticalAlerts: dayData.critical,
          });
        }
      } catch (e) {
        // The old fallback invented a week of history: a decay curve derived from
        // the CURRENT risk score, with incidents: 0 on every day. It rendered as
        // a real chart of a real week that had never been measured. An
        // unavailable series is empty; the client draws nothing rather than a
        // fabricated trend.
        execLog.warn(`weekly trend unavailable for tenant ${tenantId}: ${(e as any)?.message ?? String(e)}`);
        weeklyTrend.length = 0;
      }

      return {
        enoughData,
        overallRiskScore: riskScore,
        riskTrend,
        riskTrendPercent,
        alertsLast30Days: { total: totalAlerts, critical: criticalAlerts, high: highAlerts, medium: mediumAlerts },
        eventsLast30Days: logCount,
        criticalThreatsActive: criticalAlerts,
        meanTimeToDetect,
        meanTimeToRespond,
        detectionTechniquesCovered,
        detectionRulesEnabled,
        securityPostureGrade,
        topRisks: buildTopRisks(riskScore, criticalAlerts, highAlerts),
        weeklyTrend,
        complianceStatus: buildComplianceStatus(),
        recommendations: buildRecommendations(riskScore, criticalAlerts, meanTimeToDetect),
      };
}

/**
 * The board briefing, as text, from a summary. A function of its own so that a
 * test can read what a board would be told for a given tenant
 * (tests/executive-summary-counts-not-guesses.test.ts).
 */
export function renderBriefing(summary: RiskSummary): string {
    // Read directly, with no `??` defaults. buildRiskSummary now either returns
    // every one of these as a measurement or throws RiskDataUnavailable, so a
    // default here could only ever substitute an invented number for a missing
    // one — which is what "grade C, risk 0, 5%, $0.21M" was doing.
    const grade = summary.securityPostureGrade;
    const riskScore = summary.overallRiskScore;
    const trend = summary.riskTrend;
    const a30 = summary.alertsLast30Days;
    const events30 = summary.eventsLast30Days;
    // A board briefing must never quote a number the product did not measure.
    // These used to fall back to 4.2 / 18.0 hours and the template then graded
    // them "EXCEEDING TARGET", so a system that had never detected anything
    // produced a briefing claiming best-in-class detection.
    const mttd = summary.meanTimeToDetect ?? null;
    const mttr = summary.meanTimeToRespond ?? null;
    const benchmark = (v: number | null, excellentBelow: number) =>
      v === null
        ? "Not enough resolved incidents in the reporting period to measure."
        : `${v} hours ${v <= excellentBelow ? "(industry benchmark: <24 hours — EXCEEDING TARGET)" : v <= 24 ? "(industry benchmark: <24 hours — ON TARGET)" : "(industry benchmark: <24 hours — ACTION REQUIRED)"}`;
    const criticals = summary.criticalThreatsActive;
    const today = new Date().toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric" });
    // No default title: "Review security posture" was printed as "the security
    // team's top priority recommendation" when there was no recommendation.
    const recs = summary.recommendations ?? [];
    const n = (v: number) => v.toLocaleString("en-US");
    // The trend is a comparison of two counts. It used to be explained as well
    // ("reflecting recent investments in detection capability") — a cause
    // nobody had established.
    const trendText = trend === "improving" ? "improving: fewer weighted alerts per thousand events than in the 30 days before"
      : trend === "worsening" ? "worsening: more weighted alerts per thousand events than in the 30 days before"
      : "stable against the 30 days before";
    const posture = summary.enoughData
      ? `OVERALL SECURITY POSTURE: ${grade} (Risk Score: ${riskScore}/100)\n\n` +
        `As of ${today}, the organisation's security posture is rated "${grade}" with an overall risk score of ${riskScore} out of 100. ` +
        `The score weighs the period's critical, high and medium alerts against the volume of events analysed. The trend is ${trendText}.`
      : "OVERALL SECURITY POSTURE: NOT RATED\n\n" +
        `As of ${today} there is nothing to rate: no event was received and no alert was raised in the last 30 days. ` +
        "This is not a low-risk result. Connect a log source and regenerate this briefing once it has data.";
    // What was counted. This section used to be "BREACH RISK OUTLOOK": a breach
    // probability and a dollar exposure that no model of this organisation produced.
    const activity =
      `• Events analysed: ${n(events30)}\n` +
      `• Alerts raised: ${n(a30.total)} (${n(a30.critical)} critical, ${n(a30.high)} high, ${n(a30.medium)} medium)\n` +
      "ExSIEM does not estimate the probability or the cost of a breach in this briefing; neither can be read off alert counts. " +
      "A cost estimate from figures you supply is available from the Breach calculator.";

    return `
SECURITY POSTURE EXECUTIVE BRIEFING
Generated: ${today}
Prepared for: Board of Directors / C-Suite

${posture}

ALERT ACTIVITY (LAST 30 DAYS)
${activity}

OPERATIONAL METRICS
• Mean Time to Detect (MTTD): ${benchmark(mttd, 4)}
• Mean Time to Respond (MTTR): ${benchmark(mttr, 4)}
• Critical Active Threats: ${criticals} ${criticals === 0 ? "(no critical incidents — satisfactory)" : "(requires immediate executive oversight)"}

KEY RECOMMENDATIONS FOR BOARD CONSIDERATION
${recs.length === 0 ? "Nothing in the last 30 days of alerts calls for a recommendation." : `The top priority is: "${recs[0].title}."${recs.slice(1, 3).map(r => `\n  • ${r.title}: ${r.description}`).join("")}`}

COMPLIANCE SUMMARY
ExSIEM does not assess control compliance for these frameworks; no score is implied by this briefing.
${(summary.complianceStatus ?? []).map(c => `  • ${c.framework}: ${c.score === null ? "Not assessed" : `${c.score}% (${c.status.replace(/_/g, " ").toUpperCase()})`}`).join("\n")}

This report is generated automatically from live security telemetry. For detailed technical analysis, please consult the ExSIEM Security Operations Centre dashboard.
    `.trim();
}

// ─── Route registration ───────────────────────────────────────────────────────

export function registerExecutiveRiskRoutes(app: Express): void {

  // GET /api/executive/risk-summary
  app.get("/api/executive/risk-summary", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId: string = (req as any).tenantId;
      const summary = await buildRiskSummary(tenantId);
      res.json({ ...summary, dataAvailable: true });
    } catch (err: any) {
      if (err instanceof RiskDataUnavailable) {
        // 503, not 200-with-zeroes, and NO grade/score/probability/cost/
        // recommendations in the body — there is nothing to grade.
        execLog.error(`GET /api/executive/risk-summary: ${err.message}`);
        return res.status(503).json({
          dataAvailable: false,
          unavailableInput: err.input,
          message: "Risk posture cannot be computed: a required input could not be read. This is not a low-risk result.",
        });
      }
      execLog.error(`GET /api/executive/risk-summary failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });

  // GET /api/executive/report — plain-text board-deck paragraph
  app.get("/api/executive/report", isAuthenticated, enforceTenantIsolation, async (req: Request, res: Response) => {
    try {
      const tenantId: string = (req as any).tenantId;
      // Call the shared calculation directly (no HTTP self-fetch needed)
      // No `.catch(() => ({}))`. That swallow turned an unreadable database into a
      // board briefing built entirely from the ?? defaults below — grade "C",
      // risk 0, breach probability 5%, cost "$0.21M" — presented as measurement.
      const summary: RiskSummary = await buildRiskSummary(tenantId);

      const reportText = renderBriefing(summary);

      res.setHeader("Content-Type", "text/plain");
      res.send(reportText);
    } catch (err: any) {
      if (err instanceof RiskDataUnavailable) {
        // A board briefing is the last place to guess. No grade, no score, no
        // breach probability, no financial exposure — say which input is missing.
        execLog.error(`GET /api/executive/report: ${err.message}`);
        res.status(503).setHeader("Content-Type", "text/plain");
        return res.send(
          "SECURITY POSTURE EXECUTIVE BRIEFING — NOT AVAILABLE\n\n" +
          `This briefing could not be produced: the required input "${err.input}" could not be read ` +
          "from the security data store.\n\n" +
          "No grade, risk score, breach probability or financial exposure is shown, because none was " +
          "measured. THIS IS NOT A LOW-RISK RESULT — it is an absence of evidence. Restore the data " +
          "store and regenerate before presenting anything to the board.\n"
        );
      }
      execLog.error(`GET /api/executive/report failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ message: "Internal server error" });
    }
  });
}
