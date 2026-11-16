// INTEGRATION: import ExecutiveDashboard from "@/pages/executive-dashboard";
import { RoleGuard } from "@/components/RoleGuard";
// <Route path="/executive-dashboard" component={ExecutiveDashboard} />
import { ExecutiveReportButton } from "@/components/ExecutiveReportButton";

import { useState } from "react";
import { useLocation } from "wouter";
import { useQuery } from "@tanstack/react-query";
import { quickActionParam } from "@/lib/quickActions";
import {
  RadialBarChart,
  RadialBar,
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  Legend,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { PageContainer } from "@/components/layout/PageContainer";
import { SEVERITY_COLORS } from "@/lib/chartTheme";
import {
  TrendingUp,
  TrendingDown,
  Minus,
  AlertTriangle,
  Shield,
  Clock,
  Activity,
  CheckCircle2,
  XCircle,
  AlertCircle,
  FileText,
  Users,
  Cpu,
  Copy,
  Check,
  Loader2,
  RefreshCw,
} from "lucide-react";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { formatNumber, formatTick } from "@/lib/clock";

// ─── Types ────────────────────────────────────────────────────────────────────

interface TopRisk {
  title: string;
  impact: "critical" | "high" | "medium";
  /** What was counted, in words — there is no likelihood percentage. */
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

interface RiskSummary {
  /** false when the last 30 days hold no event and no alert: score and grade are then null. */
  enoughData: boolean;
  overallRiskScore: number | null;
  riskTrend: "improving" | "stable" | "worsening";
  riskTrendPercent: number;
  alertsLast30Days: { total: number; critical: number; high: number; medium: number };
  eventsLast30Days: number;
  criticalThreatsActive: number;
  /** null when the window contains no measurable detect/respond time. */
  meanTimeToDetect: number | null;
  meanTimeToRespond: number | null;
  securityPostureGrade: "A" | "B" | "C" | "D" | "F" | null;
  detectionTechniquesCovered?: number;
  detectionRulesEnabled?: number;
  topRisks: TopRisk[];
  weeklyTrend: DayTrend[];
  complianceStatus: ComplianceStatus[];
  recommendations: Recommendation[];
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function gradeColor(grade: string): string {
  switch (grade) {
    case "A": return SEVERITY_COLORS.low;
    case "B": return "hsl(var(--success))";
    case "C": return SEVERITY_COLORS.medium;
    case "D": return SEVERITY_COLORS.high;
    case "F": return SEVERITY_COLORS.critical;
    default:  return "hsl(var(--muted-foreground))";
  }
}

function riskScoreColor(score: number): string {
  if (score <= 33) return SEVERITY_COLORS.low;
  if (score <= 66) return SEVERITY_COLORS.medium;
  return SEVERITY_COLORS.critical;
}

function impactBadgeClass(impact: "critical" | "high" | "medium"): string {
  switch (impact) {
    case "critical": return "bg-red-500/20 text-red-400 border border-red-500/30";
    case "high":     return "bg-orange-500/20 text-orange-400 border border-orange-500/30";
    default:         return "bg-yellow-500/20 text-yellow-400 border border-yellow-500/30";
  }
}

function effortBadge(effort: "low" | "medium" | "high") {
  const map = {
    low:    { label: "Low Effort",    class: "bg-green-500/20 text-green-400 border border-green-500/30" },
    medium: { label: "Medium Effort", class: "bg-yellow-500/20 text-yellow-400 border border-yellow-500/30" },
    high:   { label: "High Effort",   class: "bg-red-500/20 text-red-400 border border-red-500/30" },
  };
  return map[effort];
}

function complianceStatusClass(status: string): string {
  switch (status) {
    case "compliant":     return "text-green-400";
    case "at_risk":       return "text-yellow-400";
    case "non_compliant": return "text-red-400";
    default:              return "text-muted-foreground";
  }
}

function complianceIcon(status: string) {
  switch (status) {
    case "compliant":     return <CheckCircle2 className="h-4 w-4 text-green-400" />;
    case "at_risk":       return <AlertCircle className="h-4 w-4 text-yellow-400" />;
    case "non_compliant": return <XCircle className="h-4 w-4 text-red-400" />;
    default:              return null;
  }
}

function TrendIcon({ trend }: { trend: "improving" | "stable" | "worsening" }) {
  if (trend === "improving") return <TrendingDown className="h-5 w-5 text-green-400" />;
  if (trend === "worsening") return <TrendingUp className="h-5 w-5 text-red-400" />;
  return <Minus className="h-5 w-5 text-yellow-400" />;
}

// Risk-trend axis label; the tooltip rows carry the zone.
const formatDate = (iso: string): string => formatTick(iso, "day");

// ─── Risk Score Gauge ─────────────────────────────────────────────────────────

function RiskGauge({ score, grade }: { score: number | null; grade: string | null }) {
  // Nothing received and nothing raised in 30 days: there is no score to draw.
  // This used to be a full green gauge reading 0 with the grade "A".
  if (score === null || grade === null) {
    return (
      <div className="flex h-[236px] flex-col items-center justify-center px-2 text-center" data-testid="risk-not-rated">
        <p className="text-3xl font-black text-muted-foreground">Not rated</p>
        <p className="mt-2 text-sm text-muted-foreground">No event was received and no alert was raised in the last 30 days.</p>
        <p className="mt-1 text-xs text-muted-foreground">This is not a low-risk result — connect a log source.</p>
      </div>
    );
  }
  const color = riskScoreColor(score);
  const gc = gradeColor(grade);

  // RadialBar data — background track + filled value
  const data = [
    { name: "Risk", value: score, fill: color },
    { name: "bg",   value: 100,  fill: "hsl(var(--muted))" },
  ];

  return (
    <div className="relative flex flex-col items-center">
      <div style={{ width: 220, height: 180 }}>
        <ResponsiveContainer width="100%" height="100%">
          <RadialBarChart
            cx="50%"
            cy="70%"
            innerRadius={60}
            outerRadius={90}
            startAngle={180}
            endAngle={0}
            data={data}
            barSize={18}
          >
            <RadialBar
              dataKey="value"
              cornerRadius={8}
              background={false}
            />
          </RadialBarChart>
        </ResponsiveContainer>
      </div>
      <div className="absolute inset-0 flex flex-col items-center justify-center mt-4">
        <p className="text-5xl font-black" style={{ color }}>{score}</p>
        <p className="text-sm text-muted-foreground mt-1">Risk Score</p>
        <p className="text-xs text-muted-foreground">out of 100</p>
      </div>
      <div className="mt-1 text-center">
        <p className="text-sm text-muted-foreground">Security Posture</p>
        <p className="text-4xl font-black" style={{ color: gc }}>{grade}</p>
      </div>
    </div>
  );
}

// ─── Metric Card ──────────────────────────────────────────────────────────────

function MetricCard({
  title,
  value,
  subtitle,
  icon: Icon,
  color,
  trend,
  trendLabel,
}: {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: React.ComponentType<{ className?: string }>;
  color: string;
  trend?: "up" | "down" | "neutral";
  trendLabel?: string;
}) {
  return (
    <Card>
      <CardContent className="pt-5 pb-5">
        <div className="flex items-start justify-between mb-3">
          <div className={`p-2.5 rounded-xl bg-muted`}>
            <Icon className={`h-5 w-5 ${color}`} />
          </div>
          {trend && trendLabel && (
            <div className={`flex items-center gap-1 text-xs px-2 py-0.5 rounded-full ${
              trend === "down" ? "bg-green-500/10 text-green-400" :
              trend === "up"   ? "bg-red-500/10 text-red-400" :
              "bg-muted text-muted-foreground"
            }`}>
              {trend === "down" ? <TrendingDown className="h-3 w-3" /> :
               trend === "up"   ? <TrendingUp className="h-3 w-3" /> :
               <Minus className="h-3 w-3" />}
              {trendLabel}
            </div>
          )}
        </div>
        <p className={`text-3xl font-black ${color}`}>{value}</p>
        <p className="text-sm text-muted-foreground mt-1">{title}</p>
        {subtitle && <p className="text-xs text-muted-foreground mt-0.5">{subtitle}</p>}
      </CardContent>
    </Card>
  );
}

// ─── Risk Trend Chart ─────────────────────────────────────────────────────────

function RiskTrendChart({ data }: { data: DayTrend[] }) {
  const chartData = data.map((d) => ({
    date: formatDate(d.date),
    Incidents: d.incidents,
    Critical: d.criticalAlerts,
  }));

  if (chartData.length === 0) {
    return (
      <div className="flex items-center justify-center h-[200px] text-muted-foreground text-sm">
        No trend data available
      </div>
    );
  }

  return (
    <ResponsiveContainer width="100%" height={200}>
      <LineChart data={chartData} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
        <XAxis dataKey="date" tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 11 }} />
        <YAxis tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 11 }} />
        <RechartsTooltip
          contentStyle={{ backgroundColor: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: "8px" }}
          labelStyle={{ color: "hsl(var(--muted-foreground))" }}
          itemStyle={{ color: "hsl(var(--foreground))" }}
        />
        <Legend wrapperStyle={{ fontSize: "11px", color: "hsl(var(--muted-foreground))" }} />
        <Line type="monotone" dataKey="Incidents" stroke={SEVERITY_COLORS.high} strokeWidth={2} dot={false} />
        <Line type="monotone" dataKey="Critical" stroke={SEVERITY_COLORS.critical} strokeWidth={1.5} strokeDasharray="5 3" dot={false} />
      </LineChart>
    </ResponsiveContainer>
  );
}

// ─── Compliance Card ──────────────────────────────────────────────────────────

// A null score means the framework was never assessed. The card used to render
// an invented number (the server shipped literal bases of 88/85/82/78/80) as a
// big coloured "/100" with a filled progress bar and a green "Compliant" label.
function ComplianceCard({ item }: { item: ComplianceStatus }) {
  const statusLabel = item.status.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());

  if (item.score === null) {
    return (
      <Card data-testid={`compliance-${item.framework}`}>
        <CardContent className="pt-4 pb-4">
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm font-semibold text-foreground">{item.framework}</span>
            {complianceIcon(item.status)}
          </div>
          <div className="flex items-end gap-1 mb-2">
            <span className="text-2xl font-black text-muted-foreground">&mdash;</span>
          </div>
          <div className="h-2 bg-muted rounded-full overflow-hidden mb-2" />
          <span className="text-xs font-medium text-muted-foreground">{statusLabel}</span>
        </CardContent>
      </Card>
    );
  }

  const scoreColor = item.score >= 75 ? SEVERITY_COLORS.low : item.score >= 50 ? SEVERITY_COLORS.medium : SEVERITY_COLORS.critical;

  return (
    <Card data-testid={`compliance-${item.framework}`}>
      <CardContent className="pt-4 pb-4">
        <div className="flex items-center justify-between mb-2">
          <span className="text-sm font-semibold text-foreground">{item.framework}</span>
          {complianceIcon(item.status)}
        </div>
        <div className="flex items-end gap-1 mb-2">
          <span className="text-2xl font-black" style={{ color: scoreColor }}>{item.score}</span>
          <span className="text-muted-foreground text-sm mb-0.5">/100</span>
        </div>
        <div className="h-2 bg-muted rounded-full overflow-hidden mb-2">
          <div
            className="h-full rounded-full transition-all"
            style={{ width: `${item.score}%`, backgroundColor: scoreColor }}
          />
        </div>
        <span className={`text-xs font-medium ${complianceStatusClass(item.status)}`}>{statusLabel}</span>
      </CardContent>
    </Card>
  );
}

// ─── Board Report Modal ───────────────────────────────────────────────────────

function BoardReportModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const { data: reportText, isLoading, isError, error, refetch } = useQuery<string>({
    queryKey: ["/api/executive/report"],
    enabled: open,
    queryFn: async () => {
      const res = await apiRequest("/api/executive/report", "GET");
      return res.text();
    },
    staleTime: 5 * 60 * 1000,
  });

  const handleCopy = async () => {
    // The "Copied" state is a claim — only make it when the write succeeded.
    if (reportText && (await copyText(reportText))) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="max-w-3xl max-h-[80vh] flex flex-col">
        <DialogHeader>
          <DialogTitle className="text-lg font-bold text-foreground flex items-center gap-2">
            <FileText className="h-5 w-5 text-cyan-400" />
            Board Security Briefing Report
          </DialogTitle>
        </DialogHeader>
        {isLoading ? (
          <div className="flex items-center justify-center py-12">
            <Loader2 className="h-8 w-8 animate-spin text-cyan-400" />
          </div>
        ) : isError ? (
          // Same philosophy as the page's own risk-summary error state: a board
          // briefing that failed must say so, never render as an empty box next
          // to an enabled Copy button that quietly does nothing.
          <div className="flex flex-col items-center justify-center py-12 text-center" data-testid="board-report-unavailable">
            <XCircle className="h-10 w-10 text-red-500 mb-3" />
            <p className="text-base font-semibold text-foreground">Board briefing could not be generated</p>
            <p className="text-sm text-muted-foreground mt-2 max-w-md">
              {(error as any)?.message || "The report request failed."}
            </p>
            <Button onClick={() => void refetch()} variant="outline" className="mt-4">
              <RefreshCw className="h-4 w-4 mr-2" /> Retry
            </Button>
          </div>
        ) : (
          <div className="flex flex-col gap-3 overflow-hidden">
            <div className="flex-1 overflow-y-auto bg-muted rounded-lg p-4 border border-border">
              <pre className="text-sm text-foreground/80 whitespace-pre-wrap font-mono leading-relaxed">
                {reportText}
              </pre>
            </div>
            <Button
              onClick={handleCopy}
              className="w-full bg-cyan-600 hover:bg-cyan-700 text-zinc-50"
            >
              {copied ? (
                <><Check className="h-4 w-4 mr-2" /> Copied to Clipboard</>
              ) : (
                <><Copy className="h-4 w-4 mr-2" /> Copy Report Text</>
              )}
            </Button>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

export default function ExecutiveDashboard({ embedded = false }: { embedded?: boolean }) {
  // `?report=1` is the SOC dashboard's Generate Report: open the report, not just this page.
  const [showReport, setShowReport] = useState(() => quickActionParam(window.location.search, "report") === "1");
  const [, setLocation] = useLocation();

  const {
    data,
    isLoading,
    error,
    refetch,
  } = useQuery<RiskSummary>({
    queryKey: ["/api/executive/risk-summary"],
    staleTime: 10 * 60 * 1000,
  });

  if (isLoading) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <div className="text-center">
          <Loader2 className="h-10 w-10 animate-spin text-cyan-400 mx-auto mb-3" />
          <p className="text-muted-foreground">Loading executive risk dashboard…</p>
        </div>
      </div>
    );
  }

  if (error || !data) {
    // The server returns 503 with { dataAvailable: false, unavailableInput }
    // when a required risk input could not be read. It used to answer 200 with a
    // score computed from zeros — an A grade and 0/100 risk on an unreadable
    // database — so this branch is the one that must never imply "low risk".
    const unavailableInput = (error as any)?.body?.unavailableInput
      ?? (typeof (error as any)?.message === "string"
        ? /"unavailableInput"\s*:\s*"([^"]+)"/.exec((error as any).message)?.[1]
        : undefined);
    return (
      <div className="flex min-h-[60vh] items-center justify-center p-6">
        <div className="text-center max-w-lg" data-testid="risk-data-unavailable">
          <XCircle className="h-10 w-10 text-red-500 mx-auto mb-3" />
          <p className="text-lg font-semibold text-foreground">Risk posture cannot be computed</p>
          <p className="text-sm text-muted-foreground mt-2">
            {unavailableInput
              ? <>A required input (<code className="font-mono">{unavailableInput}</code>) could not be read from the security data store.</>
              : <>A required input could not be read from the security data store.</>}
          </p>
          <p className="text-sm text-amber-700 dark:text-amber-300 mt-3">
            No grade, risk score or breach estimate is shown, because none was measured.
            <strong> This is not a low-risk result</strong> — it is an absence of evidence.
          </p>
          <Button onClick={() => refetch()} variant="outline" className="mt-4">
            <RefreshCw className="h-4 w-4 mr-2" /> Retry
          </Button>
        </div>
      </div>
    );
  }

  const {
    overallRiskScore,
    riskTrend,
    riskTrendPercent,
    enoughData,
    alertsLast30Days,
    eventsLast30Days,
    criticalThreatsActive,
    meanTimeToDetect,
    meanTimeToRespond,
    securityPostureGrade,
    detectionTechniquesCovered = 0,
    detectionRulesEnabled = 0,
    topRisks = [],
    weeklyTrend = [], // default like its siblings — RiskTrendChart does data.map() with no guard, so a null/omitted weeklyTrend white-screened the whole page
    complianceStatus = [],
    recommendations = [],
  } = data;

  const trendDirection: "up" | "down" | "neutral" =
    riskTrend === "improving" ? "down" :
    riskTrend === "worsening" ? "up" : "neutral";

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <EmbeddableHeader embedded={embedded}
          title="Executive Risk Dashboard"
          icon={Shield}
          showRefresh={true}
        >
          <div className="flex items-center gap-3">
            <div className={`flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium ${
              riskTrend === "improving" ? "bg-green-500/10 text-green-400 border border-green-500/20" :
              riskTrend === "worsening" ? "bg-red-500/10 text-red-400 border border-red-500/20" :
              "bg-muted text-muted-foreground border border-border"
            }`}>
              <TrendIcon trend={riskTrend} />
              Risk {riskTrend === "improving" ? "Improving" : riskTrend === "worsening" ? "Worsening" : "Stable"}
              {riskTrendPercent > 0 && ` (${riskTrendPercent}%)`}
            </div>
            <Button
              onClick={() => setShowReport(true)}
              className="bg-cyan-600 hover:bg-cyan-700 text-zinc-50"
            >
              <FileText className="h-4 w-4 mr-2" />
              Generate Board Report
            </Button>
            <ExecutiveReportButton className="ml-auto" />
          </div>
        </EmbeddableHeader>

        <PageContainer wide>

          {/* ── Hero section: Gauge + grade ──────────────────────────────────── */}
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
            {/* Gauge card */}
            <Card className="lg:col-span-1">
              <CardContent className="pt-6 pb-4 flex flex-col items-center">
                <RiskGauge score={overallRiskScore} grade={securityPostureGrade} />
                {enoughData && (
                <div className={`mt-3 flex items-center gap-1.5 text-sm ${
                  riskTrend === "improving" ? "text-green-400" :
                  riskTrend === "worsening" ? "text-red-400" : "text-yellow-400"
                }`}>
                  <TrendIcon trend={riskTrend} />
                  <span className="capitalize">{riskTrend}</span>
                  {/* The comparison is with the 30 days before (it said "last week"). */}
                  {riskTrendPercent > 0 && <span className="text-muted-foreground">vs. the 30 days before</span>}
                </div>
                )}
              </CardContent>
            </Card>

            {/* Row 1 — Business risk metrics */}
            <div className="lg:col-span-3 grid grid-cols-2 md:grid-cols-2 xl:grid-cols-4 gap-4">
              {/* Counted, not modelled. These two tiles were "Breach Probability —
                  next 30 days" and "Estimated Breach Cost — risk-adjusted
                  exposure": a percentage picked from four literals by the risk
                  score (never under 5%) and that percentage times an industry
                  average. An install with no data showed 5% and $146K. */}
              <MetricCard
                title="Alerts, Last 30 Days"
                value={formatNumber(alertsLast30Days.total)}
                subtitle={alertsLast30Days.total === 0 ? "None raised" : `${formatNumber(alertsLast30Days.critical)} critical · ${formatNumber(alertsLast30Days.high)} high`}
                icon={AlertTriangle}
                color={alertsLast30Days.critical > 0 ? "text-red-400" : alertsLast30Days.high > 0 ? "text-yellow-400" : "text-green-400"}
                trend={!enoughData ? undefined : riskTrend === "improving" ? "down" : riskTrend === "worsening" ? "up" : "neutral"}
                trendLabel={enoughData ? `${riskTrendPercent}% shift` : undefined}
              />
              <MetricCard
                title="Events Analysed"
                value={formatNumber(eventsLast30Days)}
                subtitle={eventsLast30Days === 0 ? "Nothing received in 30 days" : "Last 30 days"}
                icon={Activity}
                color={eventsLast30Days === 0 ? "text-muted-foreground" : "text-cyan-400"}
              />
              {/* An unmeasured mean time reads as unmeasured. These used to fall
                  back to server-side constants of 4.2h and 18h and were then
                  rendered green as "On target" on installs that had never
                  detected or resolved a single incident. */}
              <MetricCard
                title="Mean Time to Detect"
                value={meanTimeToDetect === null ? "—" : `${meanTimeToDetect}h`}
                subtitle={meanTimeToDetect === null ? "Not enough resolved incidents" : meanTimeToDetect <= 4 ? "Excellent" : meanTimeToDetect <= 24 ? "On target" : "Needs work"}
                icon={Clock}
                color={meanTimeToDetect === null ? "text-muted-foreground" : meanTimeToDetect <= 4 ? "text-green-400" : meanTimeToDetect <= 24 ? "text-yellow-400" : "text-red-400"}
              />
              <MetricCard
                title="Mean Time to Respond"
                value={meanTimeToRespond === null ? "—" : `${meanTimeToRespond}h`}
                subtitle={meanTimeToRespond === null ? "Not enough resolved incidents" : meanTimeToRespond <= 4 ? "Excellent" : meanTimeToRespond <= 24 ? "On target" : "Needs work"}
                icon={Activity}
                color={meanTimeToRespond === null ? "text-muted-foreground" : meanTimeToRespond <= 4 ? "text-green-400" : meanTimeToRespond <= 24 ? "text-yellow-400" : "text-red-400"}
              />
            </div>
          </div>

          {/* ── Row 2 — Threat status cards ──────────────────────────────────── */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <MetricCard
              title="Active Critical Threats"
              value={criticalThreatsActive}
              subtitle={criticalThreatsActive === 0 ? "All clear" : "Requires immediate action"}
              icon={AlertTriangle}
              color={criticalThreatsActive > 0 ? "text-red-400" : "text-green-400"}
            />
            {/* These three used to be decoration: "Systems Monitored: Real-time",
                "Analysts on Duty: Active", and a "Detection Coverage" percentage
                computed as 100 - riskScore * 0.4 — a function of the risk score
                that never consulted a detection rule, so a system with nothing
                ingested advertised 100% coverage of known attack techniques.
                All three now report counts the server actually measures. */}
            <MetricCard
              title="Detection Rules"
              value={formatNumber(detectionRulesEnabled)}
              subtitle={detectionRulesEnabled === 0 ? "None enabled" : "Enabled and evaluating"}
              icon={Cpu}
              color={detectionRulesEnabled === 0 ? "text-red-400" : "text-cyan-400"}
            />
            <MetricCard
              title="ATT&CK Techniques Covered"
              value={formatNumber(detectionTechniquesCovered)}
              subtitle={detectionTechniquesCovered === 0 ? "No techniques mapped" : "By enabled rules"}
              icon={Shield}
              color={detectionTechniquesCovered === 0 ? "text-red-400" : "text-blue-400"}
            />
            <MetricCard
              title="Open Critical Offenses"
              value={formatNumber(criticalThreatsActive)}
              subtitle={criticalThreatsActive === 0 ? "None open" : "Awaiting analyst action"}
              icon={Users}
              color={criticalThreatsActive > 0 ? "text-red-400" : "text-purple-400"}
            />
          </div>

          {/* ── Row 3 — Trend chart + Top risks ──────────────────────────────── */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* 7-day risk trend */}
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm text-foreground/80 font-semibold">Alerts, Last 7 Days</CardTitle>
              </CardHeader>
              <CardContent>
                <RiskTrendChart data={weeklyTrend} />
              </CardContent>
            </Card>

            {/* Top risks table */}
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm text-foreground/80 font-semibold">What the Alerts Show</CardTitle>
              </CardHeader>
              <CardContent>
                {topRisks.length === 0 && (
                  <p className="py-6 text-center text-sm text-muted-foreground" data-testid="no-top-risks">
                    {enoughData ? "Nothing in the last 30 days of alerts stands out as a risk." : "No data yet — nothing has been received to assess."}
                  </p>
                )}
                <div className="space-y-3">
                  {topRisks.map((risk, idx) => (
                    <div key={idx} className="flex items-start gap-3 p-3 rounded-lg bg-muted border border-border">
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 mb-1 flex-wrap">
                          <span className="text-sm font-medium text-foreground truncate">{risk.title}</span>
                          <Badge className={`text-xs shrink-0 ${impactBadgeClass(risk.impact)}`}>
                            {risk.impact.charAt(0).toUpperCase() + risk.impact.slice(1)}
                          </Badge>
                        </div>
                        <p className="text-xs text-muted-foreground leading-relaxed">{risk.description}</p>
                        {/* What was counted. There was a "Likelihood NN%" bar here; nothing computed a likelihood. */}
                        <p className={`mt-2 text-xs font-medium ${
                          risk.impact === "critical" ? "text-red-400" :
                          risk.impact === "high" ? "text-orange-400" : "text-yellow-400"
                        }`}>{risk.evidence}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* ── Row 4 — Compliance status ─────────────────────────────────────── */}
          <div>
            <h2 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider mb-1">
              Regulatory Compliance Status
            </h2>
            {complianceStatus.some((c) => c.score === null) && (
              <p className="text-xs text-muted-foreground mb-3">
                ExSIEM does not assess control compliance for these frameworks. A framework shows a
                score only when an assessment has been recorded.
              </p>
            )}
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4">
              {complianceStatus.map((item) => (
                <ComplianceCard key={item.framework} item={item} />
              ))}
            </div>
          </div>

          {/* ── Row 5 — Recommendations ───────────────────────────────────────── */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-sm text-foreground/80 font-semibold flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-cyan-400" />
                Recommended Security Improvements
              </CardTitle>
              <p className="text-xs text-muted-foreground">Only what the last 30 days of alerts call for</p>
            </CardHeader>
            <CardContent>
              {recommendations.length === 0 && (
                <p className="py-4 text-center text-sm text-muted-foreground" data-testid="no-recommendations">
                  Nothing in the last 30 days of alerts calls for a recommendation.
                </p>
              )}
              <div className="space-y-3">
                {recommendations.map((rec) => {
                  const effort = effortBadge(rec.estimatedEffort);
                  return (
                    <div
                      key={rec.priority}
                      className="flex items-start gap-4 p-4 rounded-lg bg-muted border border-border hover:border-primary/40 transition-colors"
                    >
                      {/* Priority badge */}
                      <div className="shrink-0 w-7 h-7 rounded-full bg-card border border-border flex items-center justify-center text-xs font-bold text-cyan-400">
                        {rec.priority}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-start justify-between gap-2 mb-1">
                          <p className="text-sm font-semibold text-foreground">{rec.title}</p>
                          <Badge className={`text-[11px] shrink-0 ${effort.class}`}>{effort.label}</Badge>
                        </div>
                        <p className="text-xs text-muted-foreground leading-relaxed">{rec.description}</p>
                      </div>
                      <Button
                        variant="outline"
                        size="sm"
                        className="shrink-0 h-8 text-xs hover:border-cyan-500/50 hover:text-cyan-400"
                        onClick={() => setLocation(`/cases?create=1&title=${encodeURIComponent(rec.title)}&description=${encodeURIComponent(rec.description ?? "")}`)}
                        title="Opens a new case pre-filled with this recommendation"
                      >
                        <Users className="h-3 w-3 mr-1" />
                        Assign
                      </Button>
                    </div>
                  );
                })}
              </div>
            </CardContent>
          </Card>

          {/* ── Bottom CTA ────────────────────────────────────────────────────── */}
          <div className="flex justify-center pt-2 pb-6">
            <Button
              onClick={() => setShowReport(true)}
              size="lg"
              className="bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-700 hover:to-blue-700 text-zinc-50 font-semibold px-8 py-3 text-base shadow-lg shadow-cyan-500/20"
            >
              <FileText className="h-5 w-5 mr-2" />
              Generate Board Presentation Report
            </Button>
          </div>
        </PageContainer>

        {/* Board report modal */}
        <BoardReportModal open={showReport} onClose={() => setShowReport(false)} />
      </div>
    </RoleGuard>
  );
}
