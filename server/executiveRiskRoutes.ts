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
  likelihood: number; // 0-100
  description: string;
}

interface DayTrend {
  date: string;
  riskScore: number;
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

interface RiskSummary {
  overallRiskScore: number;
  riskTrend: "improving" | "stable" | "worsening";
  riskTrendPercent: number;
  breachProbability30Days: number;
  estimatedBreachCost: number;
  criticalThreatsActive: number;
  /** null when no alert in the window has a measurable detect/respond time. */
  meanTimeToDetect: number | null;
  meanTimeToRespond: number | null;
  securityPostureGrade: "A" | "B" | "C" | "D" | "F";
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

function calcBreachProbability(riskScore: number): number {
  if (riskScore > 80) return 45;
  if (riskScore > 60) return 25;
  if (riskScore > 40) return 12;
  return 5;
}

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

function buildTopRisks(riskScore: number, criticalCount: number, highCount: number): TopRisk[] {
  const risks: TopRisk[] = [];

  if (criticalCount > 0) {
    risks.push({
      title: "Active Critical Security Incidents",
      impact: "critical",
      likelihood: Math.min(99, 40 + criticalCount * 5),
      description: `${criticalCount} critical threat${criticalCount > 1 ? "s" : ""} currently active — immediate response required to prevent potential data breach.`,
    });
  }

  if (riskScore > 60) {
    risks.push({
      title: "Elevated Breach Risk",
      impact: "high",
      likelihood: calcBreachProbability(riskScore),
      description: "Current threat activity level significantly increases the likelihood of a security breach within 30 days.",
    });
  }

  if (highCount > 5) {
    risks.push({
      title: "Unresolved High-Severity Alerts",
      impact: "high",
      likelihood: Math.min(90, 30 + highCount * 2),
      description: `${highCount} high-severity alerts remain unaddressed. Each unresolved alert extends attacker dwell time.`,
    });
  }

  risks.push({
    title: "Credential-Based Attack Risk",
    impact: "medium",
    likelihood: 35,
    description: "Industry-wide increase in credential stuffing and phishing attacks targeting organisations of similar size.",
  });

  risks.push({
    title: "Third-Party Supply Chain Exposure",
    impact: "medium",
    likelihood: 20,
    description: "Vendors and partners with access to your network represent an indirect attack surface that requires continuous monitoring.",
  });

  return risks.slice(0, 5);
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
function buildComplianceStatus(_riskScore: number): ComplianceStatus[] {
  return ["PCI-DSS", "SOC 2", "HIPAA", "NIST CSF", "ISO 27001"].map((framework) => ({
    framework,
    score: null,
    status: "not_assessed" as const,
  }));
}

function buildRecommendations(riskScore: number, criticalCount: number, mttd: number | null): Recommendation[] {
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

  if (riskScore > 60) {
    recs.push({
      priority: priority++,
      title: "Deploy Additional Detection Coverage",
      description: "Risk score indicates gaps in detection coverage. Review MITRE ATT&CK coverage map and create correlation rules for uncovered high-priority techniques.",
      estimatedEffort: "high",
    });
  }

  recs.push({
    priority: priority++,
    title: "Enable Multi-Factor Authentication Enforcement",
    description: "Enforce MFA across all privileged accounts. Credential-based attacks account for 61% of breaches. This single control reduces breach likelihood by ~40%.",
    estimatedEffort: "low",
  });

  recs.push({
    priority: priority++,
    title: "Conduct Tabletop Exercise",
    description: "Schedule a quarterly incident response tabletop exercise with the security team and business stakeholders to validate response procedures.",
    estimatedEffort: "low",
  });

  recs.push({
    priority: priority++,
    title: "Review Third-Party Access Controls",
    description: "Audit vendor access to internal systems and remove any unnecessary permissions. 15% of breaches originate via compromised third-party credentials.",
    estimatedEffort: "medium",
  });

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

async function buildRiskSummary(tenantId: string): Promise<RiskSummary> {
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

      const riskScore = calcRiskScore(criticalAlerts, highAlerts, mediumAlerts, logCount);
      const prevScore = calcRiskScore(prevCritical, prevHigh, prevMedium, Math.max(1, logCount));
      const { trend: riskTrend, percent: riskTrendPercent } = calcTrend(riskScore, prevScore);
      const breachProbability30Days = calcBreachProbability(riskScore);
      // IBM/Ponemon 2024 global average breach cost: $4.88M; scale by log volume proxy for org size
      const avgBreachCostUsd = 4_880_000;
      const sizeFactor = logCount > 100_000 ? 2.5 : logCount > 10_000 ? 1.5 : logCount > 1_000 ? 1.0 : 0.6;
      const estimatedBreachCost = Math.round(breachProbability30Days / 100 * avgBreachCostUsd * sizeFactor);
      const securityPostureGrade = calcGrade(riskScore);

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
          // Approximate daily risk from that day's alert composition
          weeklyTrend.push({
            date: d,
            riskScore: Math.min(100, Math.max(0, Math.round(riskScore * (0.9 + (dayData.critical / Math.max(dayData.incidents, 1)) * 0.1)))),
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
        overallRiskScore: riskScore,
        riskTrend,
        riskTrendPercent,
        breachProbability30Days,
        estimatedBreachCost,
        criticalThreatsActive: criticalAlerts,
        meanTimeToDetect,
        meanTimeToRespond,
        detectionTechniquesCovered,
        detectionRulesEnabled,
        securityPostureGrade,
        topRisks: buildTopRisks(riskScore, criticalAlerts, highAlerts),
        weeklyTrend,
        complianceStatus: buildComplianceStatus(riskScore),
        recommendations: buildRecommendations(riskScore, criticalAlerts, meanTimeToDetect),
      };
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

      // Read directly, with no `??` defaults. buildRiskSummary now either returns
      // every one of these as a measurement or throws RiskDataUnavailable, so a
      // default here could only ever substitute an invented number for a missing
      // one — which is what "grade C, risk 0, 5%, $0.21M" was doing.
      const grade = summary.securityPostureGrade;
      const riskScore = summary.overallRiskScore;
      const trend = summary.riskTrend;
      const breachProb = summary.breachProbability30Days;
      const cost = `$${(summary.estimatedBreachCost / 1_000_000).toFixed(2)}M`;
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
      const topRec = summary.recommendations?.[0]?.title ?? "Review security posture";
      const today = new Date().toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric" });

      const reportText = `
SECURITY POSTURE EXECUTIVE BRIEFING
Generated: ${today}
Prepared for: Board of Directors / C-Suite

OVERALL SECURITY POSTURE: ${grade} (Risk Score: ${riskScore}/100)

As of ${today}, the organisation's security posture is rated "${grade}" with an overall risk score of ${riskScore} out of 100. The security risk trend is currently ${trend === "improving" ? "improving — a positive development reflecting recent investments in detection capability" : trend === "worsening" ? "worsening — requiring immediate board-level attention and resource allocation" : "stable — consistent with prior reporting periods"}.

BREACH RISK OUTLOOK (NEXT 30 DAYS)
The estimated probability of a security breach within the next 30 days stands at ${breachProb}%. Based on IBM's 2024 Cost of a Data Breach report ($4.88M average), the risk-adjusted financial exposure is approximately ${cost}. This figure accounts for regulatory fines, remediation costs, reputational damage, and business disruption.

OPERATIONAL METRICS
• Mean Time to Detect (MTTD): ${benchmark(mttd, 4)}
• Mean Time to Respond (MTTR): ${benchmark(mttr, 4)}
• Critical Active Threats: ${criticals} ${criticals === 0 ? "(no critical incidents — satisfactory)" : "(requires immediate executive oversight)"}

KEY RECOMMENDATIONS FOR BOARD CONSIDERATION
The security team's top priority recommendation is: "${topRec}."${(summary.recommendations ?? []).slice(1, 3).map(r => `\n  • ${r.title}: ${r.description}`).join("")}

COMPLIANCE SUMMARY
ExSIEM does not assess control compliance for these frameworks; no score is implied by this briefing.
${(summary.complianceStatus ?? []).map(c => `  • ${c.framework}: ${c.score === null ? "Not assessed" : `${c.score}% (${c.status.replace(/_/g, " ").toUpperCase()})`}`).join("\n")}

This report is generated automatically from live security telemetry. For detailed technical analysis, please consult the ExSIEM Security Operations Centre dashboard.
      `.trim();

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
