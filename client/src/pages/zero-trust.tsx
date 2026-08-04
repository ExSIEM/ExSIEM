// INTEGRATION: import ZeroTrust from "@/pages/zero-trust"; <Route path="/zero-trust" component={ZeroTrust} />
import { RoleGuard } from "@/components/RoleGuard";

import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  RadialBarChart,
  RadialBar,
  PolarAngleAxis,
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from "recharts";
import {
  UserCheck,
  Monitor,
  Network,
  Globe,
  Database,
  Eye,
  RefreshCw,
  Loader2,
  AlertTriangle,
  CheckCircle,
  Shield,
  TrendingUp,
  ChevronRight,
  Clock,
  Zap,
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

type MaturityLevel = "initial" | "advanced" | "optimal";
type ImpactLevel = "high" | "medium" | "low";
type EffortLevel = "low" | "medium" | "high";

interface PillarScores {
  identity: number;
  device: number;
  network: number;
  application: number;
  data: number;
  visibility: number;
}

interface Gap {
  pillar: keyof PillarScores;
  issue: string;
  recommendation: string;
  impact: ImpactLevel;
}

interface Improvement {
  pillar: keyof PillarScores;
  action: string;
  estimatedScoreGain: number;
  effort: EffortLevel;
  description: string;
}

interface Assessment {
  id: string;
  tenantId: string;
  assessedAt: string;
  overallScore: number;
  maturityLevel: MaturityLevel;
  pillarScores: PillarScores;
  gaps: Gap[];
  improvements: Improvement[];
  createdAt: string;
  /**
   * TRUE when no assessment has run yet and the server returned a placeholder
   * (overallScore 0, maturity "initial") while it computes one in the background.
   * The API has always sent this; nothing here read it, so a first load rendered
   * a real-looking Zero Trust score of 0 — indistinguishable from an assessment
   * that ran and genuinely scored zero.
   */
  pending?: boolean;
}

// ── Constants ─────────────────────────────────────────────────────────────────

const PILLAR_MAX: Record<keyof PillarScores, number> = {
  identity: 25,
  device: 20,
  network: 20,
  application: 15,
  data: 10,
  visibility: 10,
};

const PILLAR_LABELS: Record<keyof PillarScores, string> = {
  identity: "Identity",
  device: "Device",
  network: "Network",
  application: "Application",
  data: "Data",
  visibility: "Visibility & Analytics",
};

const PILLAR_ICONS: Record<keyof PillarScores, React.ComponentType<{ className?: string }>> = {
  identity: UserCheck,
  device: Monitor,
  network: Network,
  application: Globe,
  data: Database,
  visibility: Eye,
};

const PILLAR_DESCRIPTIONS: Record<keyof PillarScores, string> = {
  identity: "MFA usage, privileged account monitoring, SSO presence",
  device: "Endpoint detection coverage, device compliance logs",
  network: "Micro-segmentation, east-west monitoring, firewall coverage",
  application: "WAF presence, API security, least-privilege access logs",
  data: "DLP evidence, data classification, encryption in transit",
  visibility: "SIEM coverage, UEBA activity, log source completeness",
};

const MATURITY_CONFIG: Record<
  MaturityLevel,
  { label: string; color: string; bgColor: string; description: string }
> = {
  initial: {
    label: "Initial",
    color: "text-red-600 dark:text-red-400",
    bgColor: "bg-red-100 dark:bg-red-900/30",
    description:
      "Foundational Zero Trust controls are missing or incomplete. Significant gaps leave the organization vulnerable to lateral movement and insider threats.",
  },
  advanced: {
    label: "Advanced",
    color: "text-yellow-600 dark:text-yellow-400",
    bgColor: "bg-yellow-100 dark:bg-yellow-900/30",
    description:
      "Core Zero Trust pillars are partially implemented. Some gaps remain in identity verification, network segmentation, or data protection.",
  },
  optimal: {
    label: "Optimal",
    color: "text-green-600 dark:text-green-400",
    bgColor: "bg-green-100 dark:bg-green-900/30",
    description:
      "Strong Zero Trust posture across all pillars. Continuous verification, least-privilege access, and assume-breach mindset are evident in log data.",
  },
};

// ── Score color helpers ────────────────────────────────────────────────────────

function getScoreColor(score: number, max: number): string {
  const pct = score / max;
  if (pct >= 0.7) return "text-green-600 dark:text-green-400";
  if (pct >= 0.4) return "text-yellow-600 dark:text-yellow-400";
  return "text-red-600 dark:text-red-400";
}

function getScoreBarColor(score: number, max: number): string {
  const pct = score / max;
  if (pct >= 0.7) return "bg-green-500";
  if (pct >= 0.4) return "bg-yellow-500";
  return "bg-red-500";
}

function getPillarStatus(score: number, max: number): { label: string; class: string } {
  const pct = score / max;
  if (pct >= 0.7) return { label: "Good", class: "bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400" };
  if (pct >= 0.4) return { label: "At Risk", class: "bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-400" };
  return { label: "Critical", class: "bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400" };
}

function getGaugeColor(score: number): string {
  if (score >= 71) return "#22c55e";
  if (score >= 41) return "#eab308";
  return "#ef4444";
}

const IMPACT_COLORS: Record<ImpactLevel, string> = {
  high: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
  medium: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400",
  low: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400",
};

const EFFORT_COLORS: Record<EffortLevel, string> = {
  low: "bg-green-100 text-green-700 dark:bg-green-900/20 dark:text-green-400",
  medium: "bg-yellow-100 text-yellow-700 dark:bg-yellow-900/20 dark:text-yellow-400",
  high: "bg-red-100 text-red-700 dark:bg-red-900/20 dark:text-red-400",
};

// ── Gauge ─────────────────────────────────────────────────────────────────────

function ScoreGauge({ score }: { score: number }) {
  const data = [{ value: score, fill: getGaugeColor(score) }];

  return (
    <div className="relative">
      <ResponsiveContainer width={260} height={180}>
        <RadialBarChart
          cx="50%"
          cy="72%"
          innerRadius="55%"
          outerRadius="90%"
          startAngle={180}
          endAngle={0}
          barSize={18}
          data={data}
        >
          <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
          <RadialBar
            dataKey="value"
            cornerRadius={8}
            background={{ fill: "#e5e7eb" }}
          />
        </RadialBarChart>
      </ResponsiveContainer>
      {/* Score overlay */}
      <div className="absolute inset-0 flex flex-col items-center justify-end pb-2">
        <span
          className="text-5xl font-bold leading-none"
          style={{ color: getGaugeColor(score) }}
        >
          {Math.round(score)}
        </span>
        <span className="text-sm text-gray-500 dark:text-gray-400 mt-0.5">/ 100</span>
      </div>
    </div>
  );
}

// ── Main Page ──────────────────────────────────────────────────────────────────

export default function ZeroTrustPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // ── Queries ──────────────────────────────────────────────────────────────────

  const {
    data: assessment,
    isLoading,
    isError,
  } = useQuery<Assessment>({
    queryKey: ["/api/zero-trust/assessment"],
    refetchInterval: 5 * 60 * 1000,
  });

  const { data: history = [] } = useQuery<Assessment[]>({
    queryKey: ["/api/zero-trust/history"],
  });

  // ── Mutations ─────────────────────────────────────────────────────────────────

  const assessMutation = useMutation({
    mutationFn: () => apiJson("/api/zero-trust/assess", "POST"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/zero-trust/assessment"] });
      queryClient.invalidateQueries({ queryKey: ["/api/zero-trust/history"] });
      toast({ title: "Assessment complete", description: "Zero Trust posture has been re-evaluated." });
    },
    onError: (e: any) => {
      toast({ title: "Assessment failed", description: e?.message || "Could not complete assessment.", variant: "destructive" });
    },
  });

  // ── Derived ───────────────────────────────────────────────────────────────────

  const maturity = assessment ? MATURITY_CONFIG[assessment.maturityLevel] : null;

  const historicalChartData = [...history]
    .reverse()
    .map((a) => ({
      date: a.assessedAt && !isNaN(new Date(a.assessedAt).getTime()) ? new Date(a.assessedAt).toLocaleDateString("en-US", { month: "short", day: "numeric" }) : "—",
      score: Math.round(a.overallScore),
      identity: Math.round(((a.pillarScores?.identity ?? 0) / 25) * 100),
      device: Math.round(((a.pillarScores?.device ?? 0) / 20) * 100),
      network: Math.round(((a.pillarScores?.network ?? 0) / 20) * 100),
    }));

  const pillars = Object.keys(PILLAR_MAX) as Array<keyof PillarScores>;

  // ── Loading / Error states ────────────────────────────────────────────────────

  if (isLoading) {
    return (
      <div className="flex h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Zero Trust Posture Score" />
        <div className="flex-1 flex items-center justify-center gap-3 text-gray-500 dark:text-gray-400">
          <Loader2 className="h-6 w-6 animate-spin" />
          <span>Running Zero Trust assessment…</span>
        </div>
      </div>
    );
  }

  if (isError || !assessment) {
    return (
      <div className="flex h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Zero Trust Posture Score" />
        <div className="flex-1 flex flex-col items-center justify-center gap-4 text-gray-500 dark:text-gray-400">
          <AlertTriangle className="h-10 w-10 text-red-400" />
          <p>Failed to load Zero Trust assessment.</p>
          <Button onClick={() => assessMutation.mutate()} variant="outline" disabled={assessMutation.isPending}>
            Retry Assessment
          </Button>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="flex h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Zero Trust Posture Score" />

        <div className="flex-1 overflow-auto">
          <div className="p-6 space-y-6 max-w-7xl mx-auto">
            {/* Header */}
            <div className="flex items-start justify-between">
              <div>
                <h1 className="text-2xl font-bold text-gray-900 dark:text-white flex items-center gap-2">
                  <Shield className="h-7 w-7 text-blue-500" />
                  Zero Trust Posture Score
                </h1>
                <p className="text-sm text-gray-500 dark:text-gray-400 mt-1">
                  NIST SP 800-207 — Six-pillar Zero Trust evaluation from your log evidence
                </p>
              </div>
              <div className="flex items-center gap-3 text-sm text-gray-500 dark:text-gray-400">
                <Clock className="h-4 w-4" />
                <span>
                  Last assessed:{" "}
                  <span className="font-medium text-gray-700 dark:text-gray-300">
                    {assessment.assessedAt && !isNaN(new Date(assessment.assessedAt).getTime()) ? new Date(assessment.assessedAt).toLocaleString() : "—"}
                  </span>
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => assessMutation.mutate()}
                  disabled={assessMutation.isPending}
                  className="gap-1.5 ml-2"
                >
                  {assessMutation.isPending ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <RefreshCw className="h-4 w-4" />
                  )}
                  {assessMutation.isPending ? "Assessing…" : "Reassess Now"}
                </Button>
              </div>
            </div>

            {/* Hero: Score + Maturity */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Gauge */}
              <Card className="flex flex-col items-center justify-center py-4">
                {assessment.pending ? (
                  <div className="text-center px-6 py-10">
                    <div className="text-3xl font-bold text-muted-foreground">—</div>
                    <p className="text-sm font-medium mt-2">Assessment running</p>
                    <p className="text-xs text-muted-foreground mt-1 max-w-[16rem]">
                      No assessment has completed yet. This is not a score of zero —
                      refresh in a moment for the first result.
                    </p>
                  </div>
                ) : (
                  <ScoreGauge score={assessment.overallScore} />
                )}
                <div className="mt-2 text-center px-4 pb-4">
                  {!assessment.pending && (
                    <div
                      className={`inline-flex items-center px-3 py-1 rounded-full text-sm font-semibold ${maturity?.bgColor} ${maturity?.color}`}
                    >
                      {maturity?.label} Maturity
                    </div>
                  )}
                  <p className="text-xs text-gray-500 dark:text-gray-400 mt-2 leading-relaxed">
                    {maturity?.description}
                  </p>
                </div>
              </Card>

              {/* Pillar Cards (2x3 grid in the remaining 2 cols) */}
              <div className="lg:col-span-2 grid grid-cols-2 md:grid-cols-3 gap-3">
                {pillars.map((pillar) => {
                  const Icon = PILLAR_ICONS[pillar];
                  const score = assessment.pillarScores[pillar] ?? 0;
                  const max = PILLAR_MAX[pillar];
                  const status = getPillarStatus(score, max);
                  const pct = Math.round((score / max) * 100);

                  return (
                    <Card key={pillar} className="p-4 flex flex-col gap-2.5">
                      <div className="flex items-center gap-2">
                        <div className="h-8 w-8 rounded-lg bg-blue-50 dark:bg-blue-900/20 flex items-center justify-center flex-shrink-0">
                          <Icon className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                        </div>
                        <div>
                          <p className="text-xs font-semibold text-gray-700 dark:text-gray-300 leading-tight">
                            {PILLAR_LABELS[pillar]}
                          </p>
                          <p className={`text-sm font-bold leading-tight ${getScoreColor(score, max)}`}>
                            {score}
                            <span className="text-xs font-normal text-gray-500 dark:text-gray-400">/{max}</span>
                          </p>
                        </div>
                      </div>
                      <div className="space-y-1">
                        <div className="flex items-center justify-between">
                          <Badge className={`text-xs border-0 px-1.5 py-0.5 ${status.class}`}>
                            {status.label}
                          </Badge>
                          <span className="text-xs text-gray-500 dark:text-gray-400">{pct}%</span>
                        </div>
                        <div className="w-full bg-gray-200 dark:bg-gray-700 rounded-full h-1.5">
                          <div
                            className={`h-1.5 rounded-full transition-all ${getScoreBarColor(score, max)}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                        <p className="text-xs text-gray-500 dark:text-gray-400 leading-tight line-clamp-2">
                          {PILLAR_DESCRIPTIONS[pillar]}
                        </p>
                      </div>
                    </Card>
                  );
                })}
              </div>
            </div>

            {/* Tabs: Gaps, Roadmap, History */}
            <Tabs defaultValue="gaps">
              <TabsList>
                <TabsTrigger value="gaps">
                  Gaps & Recommendations
                  {(assessment.gaps?.length ?? 0) > 0 && (
                    <span className="ml-1.5 bg-orange-500 text-white text-xs rounded-full px-1.5 py-0.5">
                      {assessment.gaps.length}
                    </span>
                  )}
                </TabsTrigger>
                <TabsTrigger value="roadmap">Improvement Roadmap</TabsTrigger>
                <TabsTrigger value="history">Assessment History</TabsTrigger>
              </TabsList>

              {/* Gaps Tab */}
              <TabsContent value="gaps">
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-sm font-semibold">
                      Security Gaps &amp; Recommendations
                    </CardTitle>
                    <p className="text-xs text-gray-500 dark:text-gray-400">
                      Gaps identified from evidence in your log data, sorted by impact severity.
                    </p>
                  </CardHeader>
                  <CardContent className="p-0">
                    {!assessment.gaps?.length ? (
                      <div className="flex flex-col items-center justify-center py-16 gap-2 text-gray-500 dark:text-gray-400">
                        <CheckCircle className="h-10 w-10 text-green-400" />
                        <p className="font-medium">No significant gaps identified</p>
                        <p className="text-sm">Your Zero Trust posture looks strong across all pillars.</p>
                      </div>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="text-xs w-28">Pillar</TableHead>
                            <TableHead className="text-xs">Issue</TableHead>
                            <TableHead className="text-xs">Recommendation</TableHead>
                            <TableHead className="text-xs w-24">Impact</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {(assessment.gaps as Gap[]).map((gap, i) => {
                            const Icon = PILLAR_ICONS[gap.pillar];
                            return (
                              <TableRow key={`gap-${gap.pillar}-${i}`}>
                                <TableCell>
                                  <div className="flex items-center gap-1.5">
                                    <Icon className="h-3.5 w-3.5 text-blue-500 flex-shrink-0" />
                                    <span className="text-xs font-medium capitalize">
                                      {gap.pillar}
                                    </span>
                                  </div>
                                </TableCell>
                                <TableCell className="text-xs text-gray-700 dark:text-gray-300 max-w-xs">
                                  <div className="flex items-start gap-1.5">
                                    <AlertTriangle className="h-3.5 w-3.5 text-orange-400 flex-shrink-0 mt-0.5" />
                                    {gap.issue}
                                  </div>
                                </TableCell>
                                <TableCell className="text-xs text-gray-500 dark:text-gray-400 max-w-sm">
                                  <div className="flex items-start gap-1.5">
                                    <ChevronRight className="h-3.5 w-3.5 text-blue-400 flex-shrink-0 mt-0.5" />
                                    {gap.recommendation}
                                  </div>
                                </TableCell>
                                <TableCell>
                                  <Badge className={`text-xs border-0 uppercase font-semibold ${IMPACT_COLORS[gap.impact]}`}>
                                    {gap.impact}
                                  </Badge>
                                </TableCell>
                              </TableRow>
                            );
                          })}
                        </TableBody>
                      </Table>
                    )}
                  </CardContent>
                </Card>
              </TabsContent>

              {/* Roadmap Tab */}
              <TabsContent value="roadmap">
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-sm font-semibold">Improvement Roadmap</CardTitle>
                    <p className="text-xs text-gray-500 dark:text-gray-400">
                      Prioritized actions to improve your Zero Trust score, sorted by estimated impact.
                    </p>
                  </CardHeader>
                  <CardContent>
                    {!assessment.improvements?.length ? (
                      <div className="flex flex-col items-center justify-center py-12 gap-2 text-gray-500 dark:text-gray-400">
                        <TrendingUp className="h-10 w-10 text-green-400" />
                        <p className="font-medium">Excellent posture!</p>
                        <p className="text-sm">No significant improvements identified.</p>
                      </div>
                    ) : (
                      <div className="space-y-3">
                        {(assessment.improvements as Improvement[]).map((item, i) => {
                          const Icon = PILLAR_ICONS[item.pillar];
                          return (
                            <div
                              key={`${item.pillar}-${item.action?.slice(0, 20) ?? i}`}
                              className="flex items-start gap-4 p-4 rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800/50 hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors"
                            >
                              {/* Priority number */}
                              <div className="flex-shrink-0 w-7 h-7 rounded-full bg-blue-100 dark:bg-blue-900/30 flex items-center justify-center">
                                <span className="text-xs font-bold text-blue-600 dark:text-blue-400">
                                  {i + 1}
                                </span>
                              </div>

                              {/* Content */}
                              <div className="flex-1 min-w-0">
                                <div className="flex items-center gap-2 flex-wrap mb-1">
                                  <div className="flex items-center gap-1.5">
                                    <Icon className="h-3.5 w-3.5 text-blue-500 flex-shrink-0" />
                                    <span className="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase">
                                      {item.pillar}
                                    </span>
                                  </div>
                                  <span className="text-sm font-semibold text-gray-900 dark:text-white">
                                    {item.action}
                                  </span>
                                </div>
                                <p className="text-xs text-gray-500 dark:text-gray-400 leading-relaxed">
                                  {item.description}
                                </p>
                              </div>

                              {/* Badges */}
                              <div className="flex-shrink-0 flex flex-col items-end gap-2">
                                <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800">
                                  <Zap className="h-3 w-3 text-green-500" />
                                  <span className="text-xs font-bold text-green-600 dark:text-green-400">
                                    +{item.estimatedScoreGain} pts
                                  </span>
                                </div>
                                <Badge className={`text-xs border-0 ${EFFORT_COLORS[item.effort]}`}>
                                  {item.effort} effort
                                </Badge>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </CardContent>
                </Card>
              </TabsContent>

              {/* History Tab */}
              <TabsContent value="history">
                <div className="space-y-4">
                  {/* Line chart */}
                  <Card>
                    <CardHeader className="pb-2">
                      <CardTitle className="text-sm font-semibold">Score Trend Over Time</CardTitle>
                    </CardHeader>
                    <CardContent>
                      {historicalChartData.length < 2 ? (
                        <div className="h-48 flex items-center justify-center text-gray-500 dark:text-gray-400 text-sm">
                          Need at least 2 assessments to show a trend. Click "Reassess Now" periodically.
                        </div>
                      ) : (
                        <ResponsiveContainer width="100%" height={220}>
                          <LineChart data={historicalChartData}>
                            <CartesianGrid strokeDasharray="3 3" stroke="currentColor" strokeOpacity={0.1} />
                            <XAxis
                              dataKey="date"
                              tick={{ fontSize: 11 }}
                              stroke="currentColor"
                              strokeOpacity={0.3}
                            />
                            <YAxis
                              domain={[0, 100]}
                              tick={{ fontSize: 11 }}
                              stroke="currentColor"
                              strokeOpacity={0.3}
                            />
                            <Tooltip
                              contentStyle={{
                                backgroundColor: "hsl(var(--popover))",
                                border: "1px solid hsl(var(--border))",
                                borderRadius: "8px",
                                fontSize: "12px",
                              }}
                            />
                            <Legend iconType="circle" iconSize={8} />
                            <Line
                              type="monotone"
                              dataKey="score"
                              stroke="#3b82f6"
                              strokeWidth={2.5}
                              dot={{ fill: "#3b82f6", strokeWidth: 2 }}
                              name="Overall Score"
                            />
                            <Line
                              type="monotone"
                              dataKey="identity"
                              stroke="#8b5cf6"
                              strokeWidth={1.5}
                              dot={false}
                              strokeDasharray="4 4"
                              name="Identity %"
                            />
                            <Line
                              type="monotone"
                              dataKey="network"
                              stroke="#06b6d4"
                              strokeWidth={1.5}
                              dot={false}
                              strokeDasharray="4 4"
                              name="Network %"
                            />
                          </LineChart>
                        </ResponsiveContainer>
                      )}
                    </CardContent>
                  </Card>

                  {/* History table */}
                  <Card>
                    <CardHeader className="pb-2">
                      <CardTitle className="text-sm font-semibold">All Assessments</CardTitle>
                    </CardHeader>
                    <CardContent className="p-0">
                      {history.length === 0 ? (
                        <div className="py-12 text-center text-gray-500 dark:text-gray-400 text-sm">
                          No assessments yet.
                        </div>
                      ) : (
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead className="text-xs">Assessed At</TableHead>
                              <TableHead className="text-xs w-24">Score</TableHead>
                              <TableHead className="text-xs w-28">Maturity</TableHead>
                              <TableHead className="text-xs w-24">Identity</TableHead>
                              <TableHead className="text-xs w-24">Device</TableHead>
                              <TableHead className="text-xs w-24">Network</TableHead>
                              <TableHead className="text-xs w-28">Application</TableHead>
                              <TableHead className="text-xs w-20">Data</TableHead>
                              <TableHead className="text-xs w-24">Visibility</TableHead>
                              <TableHead className="text-xs w-20">Gaps</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {history.map((a) => {
                              const m = MATURITY_CONFIG[a.maturityLevel] ?? Object.values(MATURITY_CONFIG)[0];
                              return (
                                <TableRow key={a.id}>
                                  <TableCell className="text-xs">
                                    {a.assessedAt && !isNaN(new Date(a.assessedAt).getTime()) ? new Date(a.assessedAt).toLocaleString() : "—"}
                                  </TableCell>
                                  <TableCell>
                                    <span
                                      className="text-sm font-bold"
                                      style={{ color: getGaugeColor(a.overallScore) }}
                                    >
                                      {Math.round(a.overallScore)}
                                    </span>
                                  </TableCell>
                                  <TableCell>
                                    <Badge className={`text-xs border-0 ${m.bgColor} ${m.color}`}>
                                      {m.label}
                                    </Badge>
                                  </TableCell>
                                  <TableCell className={`text-xs font-medium ${getScoreColor(a.pillarScores.identity, 25)}`}>
                                    {a.pillarScores.identity}/25
                                  </TableCell>
                                  <TableCell className={`text-xs font-medium ${getScoreColor(a.pillarScores.device, 20)}`}>
                                    {a.pillarScores.device}/20
                                  </TableCell>
                                  <TableCell className={`text-xs font-medium ${getScoreColor(a.pillarScores.network, 20)}`}>
                                    {a.pillarScores.network}/20
                                  </TableCell>
                                  <TableCell className={`text-xs font-medium ${getScoreColor(a.pillarScores.application, 15)}`}>
                                    {a.pillarScores.application}/15
                                  </TableCell>
                                  <TableCell className={`text-xs font-medium ${getScoreColor(a.pillarScores.data, 10)}`}>
                                    {a.pillarScores.data}/10
                                  </TableCell>
                                  <TableCell className={`text-xs font-medium ${getScoreColor(a.pillarScores.visibility, 10)}`}>
                                    {a.pillarScores.visibility}/10
                                  </TableCell>
                                  <TableCell className="text-xs text-gray-500 dark:text-gray-400">
                                    {Array.isArray(a.gaps) ? a.gaps.length : 0}
                                  </TableCell>
                                </TableRow>
                              );
                            })}
                          </TableBody>
                        </Table>
                      )}
                    </CardContent>
                  </Card>
                </div>
              </TabsContent>
            </Tabs>
          </div>
        </div>
      </div>
    </RoleGuard>
  );
}
