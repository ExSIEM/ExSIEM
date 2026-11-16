import { useState, useCallback, useMemo, useEffect } from "react";
import { ThreatWorldMap } from "@/components/ThreatWorldMap";
import { RoleGuard } from "@/components/RoleGuard";
import { ExecutiveReportButton } from "@/components/ExecutiveReportButton";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { slaChipFor } from "@/lib/slaRemaining";
import { useLocation } from "wouter";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  RadialBarChart,
  RadialBar,
  PolarAngleAxis,
  BarChart,
  Bar,
  Cell,
  PieChart,
  Pie,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { LiveEpsWidget } from "@/components/LiveEpsWidget";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { PageContainer } from "@/components/layout/PageContainer";
import {
  AlertTriangle,
  Shield,
  Activity,
  Clock,
  RefreshCw,
  TrendingUp,
  TrendingDown,
  Minus,
  ChevronRight,
  CheckCircle2,
  AlertCircle,
  Zap,
  Target,
  Users,
  BarChart2,
  Globe,
  Server,
  UserX,
  Loader2,
} from "lucide-react";

// ─── TypeScript Interfaces ────────────────────────────────────────────────────

interface Offense {
  id: string;
  title: string;
  severity: string;
  status: string;
  riskScore: number;
  category: string;
  source: string;
  assignedTo?: string;
  iocCount: number;
  logCount: number;
  firstSeen: string;
  lastUpdated: string;
  createdAt: string;
  /** Set by the offense list route from the tenant's SLA policy; absent when none applies. */
  slaDeadline?: string | null;
}

interface AttackChain {
  id: string;
  name?: string;
  title?: string;
  chainName?: string;
  tenantId: string;
  status: string;
  severity: string;
  stage: number;
  stageCount: number;
  affectedAssets?: number;
  targetAssets?: string[];
  firstAlertAt?: string;
  startedAt?: string;
  firstObservedAt?: string;
  createdAt: string;
  killChainProgress?: number;
}

interface AttackChainsResponse {
  chains: AttackChain[];
  total: number;
}

interface DrivingFactor {
  name: string;
  weight: number;
  value: number;
  description: string;
}

interface BreachLikelihood {
  probability1h: number;
  /** The index itself, 0.0–1.0. (1h and 24h are fixed multiples of it; the screen shows this one.) */
  probability4h: number;
  probability24h: number;
  /** How many of the ten indicators are present; absent on a score computed before the field existed. */
  signalsPresent?: number;
  riskLevel: string;
  drivingFactors: DrivingFactor[];
  recommendations: string[];
  computedAt: string;
}

// ─── Helper Functions ─────────────────────────────────────────────────────────

function severityColor(severity: string): string {
  switch (severity?.toLowerCase()) {
    case "critical": return "#ef4444";
    case "high":     return "#f97316";
    case "medium":   return "#eab308";
    case "low":      return "#3b82f6";
    default:         return "#6b7280";
  }
}

function severityBg(severity: string): string {
  switch (severity?.toLowerCase()) {
    case "critical": return "bg-red-500/10 text-red-400 border-red-500/30";
    case "high":     return "bg-orange-500/10 text-orange-400 border-orange-500/30";
    case "medium":   return "bg-yellow-500/10 text-yellow-400 border-yellow-500/30";
    case "low":      return "bg-blue-500/10 text-blue-400 border-blue-500/30";
    default:         return "bg-muted text-muted-foreground border-border";
  }
}

function riskScoreColor(score: number): string {
  if (score >= 80) return "bg-red-500";
  if (score >= 60) return "bg-orange-500";
  if (score >= 40) return "bg-yellow-500";
  return "bg-blue-500";
}

/** Gauge colour, on the same thresholds as the tile and the server's risk level (high from 60, medium from 35). */
function probabilityColor(pct: number): string {
  if (pct >= 60) return "#ef4444";
  if (pct >= 35) return "#f97316";
  return "#22c55e";
}

function timeAgo(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  const mins  = Math.floor(diff / 60_000);
  const hours = Math.floor(diff / 3_600_000);
  const days  = Math.floor(diff / 86_400_000);
  if (mins < 1)   return "just now";
  if (mins < 60)  return `${mins}m ago`;
  if (hours < 24) return `${hours}h ago`;
  return `${days}d ago`;
}

/**
 * The server's aggregates for this page (GET /api/soc-command-center/overview).
 * The timeline, category breakdown, attack-source table and MTTD used to be
 * built in the browser from `/api/offenses?limit=50` — the 50 most recently
 * UPDATED offenses, whatever their age or status — so on any tenant past fifty
 * offenses every one of those views was a sample of what had been touched
 * lately. They are now counted in SQL over every offense CREATED in the
 * window; the workload strip is the whole active queue.
 */
const OVERVIEW_DAYS = 7;

interface SocOverview {
  window: { days: number; since: string; until: string };
  activeDefinition: string;
  timeline: Array<{ date: string; label: string; critical: number; high: number; medium: number; low: number }>;
  categories: Array<{ name: string; count: number; topSeverity: string }>;
  sources: Array<{ source: string; type: string; count: number; severity: string; lastSeen: string | null }>;
  workload: { entries: Array<{ assignedTo: string | null; count: number }>; total: number };
  mttd: { avgHours: number | null; samples: number };
}

/** Mean time to detect as the tile shows it; "N/A" when the window has no sample. */
function formatMttdHours(avgHours: number | null | undefined): string {
  if (avgHours === null || avgHours === undefined || !Number.isFinite(avgHours)) return "N/A";
  if (avgHours < 1) return `${(avgHours * 60).toFixed(0)}m`;
  return `${avgHours.toFixed(1)}h`;
}

// ─── Sub-components ───────────────────────────────────────────────────────────

function SkeletonCard({ height = "h-40" }: { height?: string }) {
  return (
    <Card className="border border-border">
      <CardContent className={`p-4 ${height}`}>
        <Skeleton className="h-full w-full rounded-lg" />
      </CardContent>
    </Card>
  );
}

function DataUnavailableBadge() {
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs bg-muted text-muted-foreground border border-border">
      <AlertCircle className="h-3 w-3" /> Data unavailable
    </span>
  );
}

/** The radial gauge for the breach risk index (0–100). */
function BreachGauge({
  label,
  pct,
}: {
  label: string;
  pct: number;
}) {
  const color = probabilityColor(pct);
  const data  = [{ name: label, value: pct, fill: color }];

  return (
    <div className="flex flex-col items-center gap-1">
      <div style={{ width: 110, height: 90 }}>
        <ResponsiveContainer width="100%" height="100%">
          <RadialBarChart
            cx="50%"
            cy="80%"
            innerRadius={30}
            outerRadius={48}
            startAngle={180}
            endAngle={0}
            data={data}
          >
            {/* Fix the angular scale to 0–100. Without it Recharts infers the max
                from the single datum, so 5% and 90% both filled the whole semicircle. */}
            <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
            {/* No re-animation: this page polls every 15s and an animated gauge
                replays its fill tween on every poll cycle. */}
            <RadialBar dataKey="value" cornerRadius={4} background={{ fill: "#1f2937" }} isAnimationActive={false} />
          </RadialBarChart>
        </ResponsiveContainer>
      </div>
      <p className="text-2xl font-black leading-none" style={{ color }}>
        {pct.toFixed(0)}
      </p>
      <p className="text-xs text-muted-foreground text-center">{label}</p>
    </div>
  );
}

/** Custom tooltip for the area timeline */
function TimelineTooltip({ active, payload, label }: { active?: boolean; payload?: { name: string; value: number; fill: string }[]; label?: string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-popover border border-border rounded-lg p-3 text-xs shadow-xl">
      <p className="font-semibold text-foreground mb-1">{label}</p>
      {payload.map((p) => (
        <div key={p.name} className="flex items-center gap-2 capitalize">
          <span className="inline-block w-2 h-2 rounded-full" style={{ background: p.fill }} />
          <span className="text-muted-foreground">{p.name}</span>
          <span className="font-bold text-foreground ml-auto">{p.value}</span>
        </div>
      ))}
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

/** The queries this page owns — what "Refresh" refetches and the badge speaks for. */
const SOC_QUERY_PREFIXES = [
  "/api/soc-command-center/overview",
  "/api/offenses/counts",
  "/api/offenses?status=active&sort=risk",
  "/api/attack-chains/active",
  "/api/breach-likelihood",
];

export default function SocCommandCenter({ embedded = false }: { embedded?: boolean }) {
  const [, setLocation] = useLocation();
  const queryClient = useQueryClient();
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [lastRefresh, setLastRefresh] = useState<Date>(new Date());
  // Re-render every 30s so "Refreshed Nm ago" keeps counting while nothing
  // else changes — it used to be stamped once and then stand still.
  const [, setTick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), 30_000);
    return () => clearInterval(t);
  }, []);

  const refetchInterval = autoRefresh ? 15_000 : false;
  // Attack-chain correlation and breach-likelihood are expensive server-side and
  // change slowly — poll them at 60s instead of the 15s KPI cadence.
  const slowRefetchInterval = autoRefresh ? 60_000 : false;

  // ── Data fetching ──────────────────────────────────────────────────────────

  // The workload strip buckets offenses by assigned_to, which is a users.id.
  // It printed that id, so an assigned offense read as "8f3a10c2…" where an
  // analyst's name belongs — invisible until now only because nothing in the
  // product could assign an offense at all, so every bucket was "Unassigned".
  // Same directory the assignee pickers use: id, name, email, nothing else.
  const { data: assignableUsers = [] as Array<{ id: string; firstName?: string | null; lastName?: string | null; email?: string | null }> } =
    useQuery<Array<{ id: string; firstName?: string | null; lastName?: string | null; email?: string | null }>>({
      queryKey: ["/api/users/assignable"],
      staleTime: 300_000,
    });

  // One request for the five aggregates (timeline, categories, sources,
  // workload, MTTD), counted in SQL over a stated window — see SocOverview.
  const {
    data: overview,
    isLoading: overviewLoading,
    isError: offensesError,
    dataUpdatedAt: offensesUpdatedAt,
  } = useQuery<SocOverview>({
    queryKey: [`/api/soc-command-center/overview?days=${OVERVIEW_DAYS}`],
    refetchInterval,
    staleTime: 10_000,
    retry: 1,
  });

  // Server-computed counts for the KPI tiles (accurate across all offenses).
  // `open` is the counts route's open + investigating — the ONE definition of
  // "active" this page uses, for the tile, the Priority Queue and the workload
  // strip alike. The tile used to show `byStatus.open` (status open only)
  // under a subtitle counting open + investigating criticals.
  // Response posture: what automation is doing right now and what it has done.
  // /api/soar/metrics is the run rollup (running, total, success rate); recent
  // soar_actions give the containment verbs taken in the last 24h.
  const { data: soarMetrics } = useQuery<{
    totalPlaybooks: number; totalExecutions: number; successfulExecutions: number;
    failedExecutions: number; runningExecutions: number; successRate: number;
  }>({ queryKey: ["/api/soar/metrics"], refetchInterval: 30_000 });
  const { data: soarActions = [] } = useQuery<Array<{ actionType: string; status: string; createdAt: string; target: string; playbookName: string | null }>>({
    queryKey: ["/api/soar/actions", "posture"],
    queryFn: () => apiJson("/api/soar/actions?limit=200"),
    refetchInterval: 30_000,
  });

  const posture = useMemo(() => {
    const since = Date.now() - 24 * 3600 * 1000;
    const recent = soarActions.filter((a) => { const t = new Date(a.createdAt).getTime(); return Number.isFinite(t) && t >= since; });
    const done = (a: { status: string }) => a.status === "success" || a.status === "completed";
    const countVerb = (verb: string) => { const v = recent.filter((a) => a.actionType === verb); return { total: v.length, done: v.filter(done).length }; };
    return {
      last24: recent.length,
      contained: recent.filter(done).length,
      failed: recent.filter((a) => a.status === "failed").length,
      isolate: countVerb("isolate_host"),
      block: countVerb("block_ip"),
      disable: countVerb("disable_user"),
    };
  }, [soarActions]);

  const { data: offenseCounts } = useQuery<{
    open?: number;
    activeBySeverity?: { critical: number; high: number };
  }>({
    queryKey: ["/api/offenses/counts"],
    refetchInterval,
    staleTime: 10_000,
    retry: false,
  });

  const {
    data: attackChainsRaw,
    isLoading: chainsLoading,
    isError: chainsError,
  } = useQuery<AttackChainsResponse>({
    queryKey: ["/api/attack-chains/active"],
    refetchInterval: slowRefetchInterval,
    staleTime: 10_000,
    retry: 1,
  });

  const {
    data: breachData,
    isLoading: breachLoading,
    isError: breachError,
  } = useQuery<BreachLikelihood>({
    queryKey: ["/api/breach-likelihood"],
    refetchInterval: slowRefetchInterval,
    staleTime: 10_000,
    retry: 1,
  });

  // Update last-refresh timestamp when data arrives. This was a useMemo (a state
  // update as a render side-effect, which React warns on); an effect is the
  // correct place to sync state to changing data.
  useEffect(() => {
    if (offensesUpdatedAt) setLastRefresh(new Date(offensesUpdatedAt));
  }, [offensesUpdatedAt]);

  // ── Derived data ────────────────────────────────────────────────────────────

  const chains: AttackChain[] = attackChainsRaw?.chains ?? [];
  const chainsTotal = attackChainsRaw?.total ?? chains.length;

  // KPI tile NUMBERS come from the server aggregate so they're correct across
  // ALL offenses. Active = open or investigating, everywhere on this page.
  const openCount = offenseCounts?.open ?? 0;
  const criticalCount = offenseCounts?.activeBySeverity?.critical ?? 0;
  const highCount = offenseCounts?.activeBySeverity?.high ?? 0;
  // The queue ranks EVERY active offense by risk on the server. It used to rank
  // the 50 most recently touched ones, so on a busy tenant the highest-risk
  // open offense was missing from "Priority Queue" whenever it had not been
  // touched lately — which is exactly when it needs surfacing.
  const { data: rankedOffenses = [] } = useQuery<Offense[]>({
    queryKey: ["/api/offenses?status=active&sort=risk&limit=15"],
    refetchInterval,
    staleTime: 10_000,
    retry: 1,
  });
  const priorityQueue = rankedOffenses;

  const timelineData    = overview?.timeline ?? [];
  const timelineTotal   = timelineData.reduce((s, d) => s + d.critical + d.high + d.medium + d.low, 0);
  const categoryData    = useMemo(
    () => (overview?.categories ?? []).map((c) => ({ name: c.name, count: c.count, fill: severityColor(c.topSeverity) })),
    [overview],
  );
  const analystWorkload = useMemo(() => ({
    // `assignedTo` is offenses.assigned_to, bucketed by the server over the
    // whole active queue; null is nobody.
    entries: (overview?.workload.entries ?? []).map((e): [string, number] => [e.assignedTo ?? "__unassigned__", e.count]),
    total: overview?.workload.total ?? 0,
  }), [overview]);
  const analystName = useCallback((uid: string) => {
    const u = assignableUsers.find((x) => x.id === uid);
    // An id with no user behind it (they left) stays a fragment rather than
    // becoming blank: "nobody owns this" and "the owner is gone" differ.
    if (!u) return uid.slice(0, 8) + "…";
    if (u.firstName && u.lastName) return `${u.firstName} ${u.lastName}`;
    return u.email ?? uid;
  }, [assignableUsers]);
  const mttd            = formatMttdHours(overview?.mttd.avgHours);
  const windowLabel     = `Last ${overview?.window.days ?? OVERVIEW_DAYS} Days`;

  // probability1h/4h/24h are 0.0–1.0 fractions from the server; the display below
  // (toFixed(0)%, the >70/>40 threshold colouring, and the gauges) all expect a
  // 0–100 percentage, so scale here. Without this a real 60% risk rendered "1%",
  // anything below 0.5 rendered "0%", and the card/gauges never left green/empty.
  //
  // ONE number is shown: the 4-hour figure, which is the model's actual output.
  // The screen used to show three gauges — 1 Hour, 4 Hours, 24 Hours — and a
  // "Breach Risk 24h" tile, as percentages. The 1-hour and 24-hour figures are
  // 0.4× and 2.2× the 4-hour one, not separate estimates, and none of them is a
  // calibrated probability: it is a weighted index of ten indicators. It is
  // labelled as that.
  const breachIndex = (breachData?.probability4h ?? 0) * 100;
  const noSignals   = breachData?.signalsPresent === 0;
  const factors    = breachData?.drivingFactors?.slice(0, 3) ?? [];

  // A manual refresh REFETCHES every query this page owns; the stamp then
  // follows the data (the effect above). It used to only reset the stamp, so
  // "Refreshed just now" could sit over 15-minute-old numbers.
  const handleManualRefresh = useCallback(() => {
    void queryClient.invalidateQueries({
      predicate: (q) => SOC_QUERY_PREFIXES.some((p) => String(q.queryKey[0] ?? "").startsWith(p)),
    });
  }, [queryClient]);

  const isInitialLoad = overviewLoading && !overview;

  // ── Render ──────────────────────────────────────────────────────────────────

  return (
    <div>
      {/* ── Navigation ── */}
      <EmbeddableHeader embedded={embedded} title="SOC Command Center" showRefresh={false}>
        <div className="flex items-center gap-3">
          {/* Freshness badge — LIVE only while the page is actually polling;
              it used to read LIVE unconditionally, paused or not. */}
          <div
            className={`flex items-center gap-2 px-3 py-1.5 rounded-full border ${autoRefresh ? "bg-green-500/10 border-green-500/30" : "bg-muted border-border"}`}
            data-testid="soc-freshness-badge"
          >
            <span className="relative flex h-2 w-2">
              {autoRefresh && <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75" />}
              <span className={`relative inline-flex rounded-full h-2 w-2 ${autoRefresh ? "bg-green-500" : "bg-muted-foreground"}`} />
            </span>
            <span className={`text-xs font-semibold tracking-wider ${autoRefresh ? "text-green-400" : "text-muted-foreground"}`}>
              {autoRefresh ? "LIVE" : "PAUSED"}
            </span>
          </div>

          {/* Last refresh — the overview's dataUpdatedAt, re-read every 30s */}
          <span className="text-xs text-muted-foreground" data-testid="soc-last-refresh">
            Refreshed {timeAgo(lastRefresh.toISOString())}
          </span>

          {/* Auto-refresh toggle: pausing pauses, nothing else */}
          <Button
            size="sm"
            variant={autoRefresh ? "default" : "outline"}
            onClick={() => setAutoRefresh((v) => !v)}
            className="h-8 gap-1.5 text-xs"
            aria-label={autoRefresh ? "Pause auto-refresh" : "Resume auto-refresh"}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${autoRefresh ? "animate-spin [animation-duration:3s]" : ""}`} />
            {autoRefresh ? "Auto" : "Paused"}
          </Button>

          {/* Manual refresh: refetches every query on the page */}
          <Button
            size="sm"
            variant="outline"
            onClick={handleManualRefresh}
            className="h-8 gap-1.5 text-xs"
            aria-label="Refresh now"
            data-testid="soc-refresh-now"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>

          {/* Executive report download */}
          <ExecutiveReportButton className="h-8 text-xs" />
        </div>
      </EmbeddableHeader>

      <PageContainer className="max-w-[1600px]">

        {/* ══ Live EPS Widget ══════════════════════════════════════════════════ */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <LiveEpsWidget />
        </div>

        {/* ══ Top Metrics Row ══════════════════════════════════════════════════ */}
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4">

          {/* Active Offenses — open or investigating, the page's one definition */}
          <MetricCard
            loading={isInitialLoad}
            title="Active Offenses"
            value={openCount}
            icon={<AlertTriangle className="h-5 w-5" />}
            colorClass={criticalCount > 0 ? "text-red-400" : highCount > 0 ? "text-orange-400" : "text-blue-400"}
            trend={openCount > 10 ? "up" : openCount < 5 ? "down" : "neutral"}
            subtitle={`${criticalCount} critical · open or investigating`}
            error={offensesError}
          />

          {/* Critical Active */}
          <MetricCard
            loading={isInitialLoad}
            title="Critical Active"
            value={criticalCount}
            icon={<Zap className="h-5 w-5 text-red-400" />}
            colorClass="text-red-400"
            cardClass={criticalCount > 0 ? "border-red-500/40 bg-red-500/5" : ""}
            trend={criticalCount > 3 ? "up" : "neutral"}
            subtitle="needs immediate action"
            error={offensesError}
          />

          {/* Breach risk index (thresholds are the server's: high from 60, medium from 35) */}
          <MetricCard
            loading={breachLoading && !breachData}
            title="Breach Risk Index"
            value={`${breachIndex.toFixed(0)} / 100`}
            icon={<Shield className="h-5 w-5" />}
            colorClass={
              breachIndex >= 60 ? "text-red-400" : breachIndex >= 35 ? "text-orange-400" : "text-green-400"
            }
            trend={breachIndex >= 60 ? "up" : breachIndex < 15 ? "down" : "neutral"}
            subtitle={noSignals ? "no indicators present" : (breachData?.riskLevel ?? "—")}
            error={breachError}
          />

          {/* Active Attack Chains */}
          <MetricCard
            loading={chainsLoading && !attackChainsRaw}
            title="Attack Chains"
            value={chainsTotal}
            icon={<Target className="h-5 w-5 text-purple-400" />}
            colorClass={chainsTotal > 0 ? "text-purple-400" : "text-green-400"}
            trend={chainsTotal > 2 ? "up" : "neutral"}
            subtitle={chainsTotal === 0 ? "All clear" : "active chains"}
            error={chainsError}
          />

          {/* MTTD */}
          <MetricCard
            loading={isInitialLoad}
            title="Mean Time to Detect"
            value={mttd}
            icon={<Clock className="h-5 w-5 text-cyan-400" />}
            colorClass="text-cyan-400"
            trend="neutral"
            subtitle={`avg detection lag · ${windowLabel.toLowerCase()}${overview?.mttd.samples ? ` · ${overview.mttd.samples} offense${overview.mttd.samples === 1 ? "" : "s"}` : ""}`}
            error={offensesError}
          />
        </div>

        {/* ══ Two-Column Main Section ══════════════════════════════════════════ */}
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">

          {/* Left column — 60% = 3/5 */}
          <div className="lg:col-span-3 space-y-5">

            {/* Offense Severity Timeline */}
            <Card className="border border-border">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-sm font-semibold flex items-center gap-2">
                    <BarChart2 className="h-4 w-4 text-blue-400" />
                    Offense Severity Timeline — {windowLabel}
                    <span className="text-xs font-normal text-muted-foreground">offenses created, by day (UTC)</span>
                  </CardTitle>
                  {offensesError && <DataUnavailableBadge />}
                </div>
              </CardHeader>
              <CardContent>
                {isInitialLoad ? (
                  <Skeleton className="h-48 w-full rounded-lg" />
                ) : timelineTotal === 0 ? (
                  <div className="h-48 flex items-center justify-center text-muted-foreground text-sm">No offenses were created in the {windowLabel.toLowerCase()}</div>
                ) : (
                  <ResponsiveContainer width="100%" height={200}>
                    <AreaChart data={timelineData} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                      <defs>
                        {(["critical", "high", "medium", "low"] as const).map((sev) => (
                          <linearGradient key={sev} id={`grad-${sev}`} x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%"  stopColor={severityColor(sev)} stopOpacity={0.4} />
                            <stop offset="95%" stopColor={severityColor(sev)} stopOpacity={0.05} />
                          </linearGradient>
                        ))}
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#374151" opacity={0.4} />
                      <XAxis dataKey="label" tick={{ fill: "#9ca3af", fontSize: 11 }} axisLine={false} tickLine={false} />
                      <YAxis tick={{ fill: "#9ca3af", fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
                      <RechartsTooltip content={<TimelineTooltip />} />
                      {(["low", "medium", "high", "critical"] as const).map((sev) => (
                        <Area
                          key={sev}
                          type="monotone"
                          dataKey={sev}
                          stackId="1"
                          stroke={severityColor(sev)}
                          fill={`url(#grad-${sev})`}
                          strokeWidth={1.5}
                          dot={false}
                        />
                      ))}
                    </AreaChart>
                  </ResponsiveContainer>
                )}
                {/* Legend */}
                <div className="flex gap-4 mt-2 justify-end flex-wrap">
                  {(["critical", "high", "medium", "low"] as const).map((sev) => (
                    <div key={sev} className="flex items-center gap-1.5 text-xs capitalize text-muted-foreground">
                      <span className="inline-block w-3 h-2 rounded-sm" style={{ background: severityColor(sev) }} />
                      {sev}
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Priority Queue */}
            <Card className="border border-border">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-sm font-semibold flex items-center gap-2">
                    <AlertTriangle className="h-4 w-4 text-orange-400" />
                    Priority Queue — Unresolved Offenses
                  </CardTitle>
                  <div className="flex items-center gap-2">
                    {offensesError && <DataUnavailableBadge />}
                    <Badge variant="outline" className="text-xs">
                      {priorityQueue.length} offense{priorityQueue.length !== 1 ? "s" : ""}
                    </Badge>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="p-0">
                {isInitialLoad ? (
                  <div className="p-4 space-y-3">
                    {[1, 2, 3].map((i) => <Skeleton key={i} className="h-16 w-full rounded-lg" />)}
                  </div>
                ) : priorityQueue.length === 0 ? (
                  <div className="flex flex-col items-center justify-center py-12 text-center">
                    <CheckCircle2 className="h-10 w-10 text-green-400 mb-3" />
                    <p className="font-semibold text-green-400">All Clear</p>
                    <p className="text-sm text-muted-foreground mt-1">No open or investigating offenses</p>
                  </div>
                ) : (
                  <div className="max-h-[460px] overflow-y-auto divide-y divide-border">
                    {priorityQueue.map((offense) => {
                      // The chip is the SERVER's deadline (tenant SLA policy), or
                      // nothing: the page used to invent one from a fixed
                      // 8/24/72/168h table counted from createdAt.
                      const slaChip = slaChipFor(offense.slaDeadline);
                      const score   = offense.riskScore ?? 0;

                      return (
                        <div
                          key={offense.id}
                          className="flex items-stretch gap-0 hover:bg-muted/50 cursor-pointer transition-colors"
                          onClick={() => setLocation(`/offenses/${offense.id}`)}
                        >
                          {/* Severity strip */}
                          <div
                            className="w-1 flex-shrink-0 rounded-l"
                            style={{ background: severityColor(offense.severity) }}
                          />
                          <div className="flex-1 px-4 py-3 min-w-0">
                            <div className="flex items-start justify-between gap-2">
                              <p className="font-semibold text-sm text-foreground truncate leading-tight">
                                {offense.title}
                              </p>
                              <div className="flex items-center gap-1.5 flex-shrink-0">
                                <Badge className={`text-xs border ${severityBg(offense.severity)} capitalize`}>
                                  {offense.severity}
                                </Badge>
                              </div>
                            </div>
                            <div className="flex items-center gap-2 mt-1 flex-wrap">
                              <span className="text-xs text-muted-foreground bg-muted px-1.5 py-0.5 rounded capitalize">
                                {offense.category}
                              </span>
                              {offense.source && (
                                <span className="text-xs text-muted-foreground truncate max-w-[140px]">
                                  {offense.source}
                                </span>
                              )}
                              {slaChip && (
                                <span className={`text-xs font-medium ml-auto ${slaChip.color}`} title="From the tenant's SLA policy" data-testid="offense-sla-chip">
                                  SLA: {slaChip.label}
                                </span>
                              )}
                            </div>
                            <div className="flex items-center gap-2 mt-2">
                              <span className="text-xs text-muted-foreground w-14 flex-shrink-0">Risk {score}</span>
                              <div className="flex-1 h-1.5 bg-muted rounded-full overflow-hidden">
                                <div
                                  className={`h-full rounded-full transition-all ${riskScoreColor(score)}`}
                                  style={{ width: `${score}%` }}
                                />
                              </div>
                              <ChevronRight className="h-3.5 w-3.5 text-muted-foreground flex-shrink-0" />
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Right column — 40% = 2/5 */}
          <div className="lg:col-span-2 space-y-5">

            {/* Response posture — what automation is doing now and what it did in the last 24h */}
            <Card className="border border-border" data-testid="response-posture-tile">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold flex items-center gap-2">
                  <Zap className="h-4 w-4 text-purple-500" />
                  Response Posture
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-3 gap-3 text-center">
                  <div>
                    <div className="text-2xl font-bold flex items-center justify-center gap-1" data-testid="posture-running">
                      {(soarMetrics?.runningExecutions ?? 0) > 0 && <Loader2 className="h-4 w-4 animate-spin text-purple-500" />}
                      {soarMetrics?.runningExecutions ?? 0}
                    </div>
                    <div className="text-[11px] text-muted-foreground">Playbooks running</div>
                  </div>
                  <div>
                    <div className="text-2xl font-bold text-green-600 dark:text-green-400" data-testid="posture-contained">{posture.contained}</div>
                    <div className="text-[11px] text-muted-foreground">Contained (24h)</div>
                  </div>
                  <div>
                    {/* A dash until a playbook has run: the server sends 0 for "none ran", and "0%" read as "every run failed". */}
                    <div className="text-2xl font-bold" data-testid="posture-success-rate">{(soarMetrics?.totalExecutions ?? 0) > 0 ? `${soarMetrics?.successRate ?? 0}%` : "—"}</div>
                    <div className="text-[11px] text-muted-foreground">Success rate</div>
                  </div>
                </div>
                <div className="space-y-1.5">
                  <p className="text-[11px] text-muted-foreground font-medium">Actions in the last 24h</p>
                  {([["Hosts isolated", Server, posture.isolate, "text-orange-500"], ["IPs blocked", Shield, posture.block, "text-red-500"], ["Users disabled", UserX, posture.disable, "text-purple-500"]] as const).map(([label, Icon, v, color]) => (
                    <div key={label} className="flex items-center gap-2 text-sm">
                      <Icon className={`h-3.5 w-3.5 ${color}`} />
                      <span className="text-muted-foreground">{label}</span>
                      <span className="ml-auto font-medium" data-testid={`posture-verb-${label.split(" ")[0].toLowerCase()}`}>
                        {v.done}{v.total > v.done ? <span className="text-muted-foreground font-normal"> / {v.total} tried</span> : null}
                      </span>
                    </div>
                  ))}
                  {posture.last24 === 0 && (
                    <p className="text-xs text-muted-foreground italic">No containment actions in the last 24 hours.</p>
                  )}
                </div>
                {posture.failed > 0 && (
                  <div className="flex items-center gap-2 text-xs text-red-500" data-testid="posture-failed">
                    <AlertCircle className="h-3.5 w-3.5" />
                    {posture.failed} action{posture.failed === 1 ? "" : "s"} did not carry out — an effector may be missing.
                  </div>
                )}
                <Button variant="ghost" size="sm" className="w-full text-xs h-7" onClick={() => setLocation("/soar-playbooks")} data-testid="posture-open-soar">
                  Open SOAR <ChevronRight className="h-3 w-3 ml-1" />
                </Button>
              </CardContent>
            </Card>

            {/* Breach Likelihood Gauges */}
            <Card className="border border-border">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-sm font-semibold flex items-center gap-2">
                    <Shield className="h-4 w-4 text-red-400" />
                    Breach Risk Index
                  </CardTitle>
                  {breachError && <DataUnavailableBadge />}
                </div>
              </CardHeader>
              <CardContent>
                {(breachLoading && !breachData) ? (
                  <Skeleton className="h-32 w-full rounded-lg" />
                ) : breachError && !breachData ? (
                  <div className="flex flex-col items-center py-8 text-center text-muted-foreground">
                    <AlertCircle className="h-8 w-8 mb-2 text-muted-foreground" />
                    <p className="text-sm">Breach risk index unavailable</p>
                  </div>
                ) : (
                  <>
                    <div className="flex items-center gap-4 py-2">
                      <BreachGauge label="of 100" pct={breachIndex} />
                      <p className="text-xs leading-relaxed text-muted-foreground" data-testid="breach-index-explained">
                        {noSignals
                          ? "None of the ten indicators is present, so there is nothing to score."
                          : "A weighted score of ten indicators: open critical offenses, active attack chains, dwell time, lateral movement, IOC hits and others."}
                        {" "}It is an index, not a calibrated probability of a breach.
                      </p>
                    </div>
                    {factors.length > 0 && (
                      <div className="mt-4 border-t border-border pt-3 space-y-2">
                        <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-2">
                          Top Driving Factors
                        </p>
                        {factors.map((f) => (
                          <div key={f.name} className="space-y-0.5">
                            <div className="flex items-center justify-between text-xs">
                              <span className="text-foreground/80 font-medium truncate max-w-[70%]">
                                {f.name}
                              </span>
                              <span className="text-muted-foreground font-mono">
                                w:{((f.weight ?? 0) * 100).toFixed(0)}%
                              </span>
                            </div>
                            <div className="h-1 bg-muted rounded-full overflow-hidden">
                              <div
                                className="h-full rounded-full bg-gradient-to-r from-orange-500 to-red-500"
                                // Bar length = this factor's contribution relative to the
                                // leading one, so it matches the sorted `weight` ranking and
                                // the `w:%` label. (Previously it used the RAW value, which
                                // pegged any count-based factor — e.g. 3 offenses → 300% → the
                                // bar was always full and told the analyst nothing.)
                                style={{ width: `${factors[0]?.weight ? Math.min(((f.weight ?? 0) / factors[0].weight) * 100, 100) : 0}%` }}
                              />
                            </div>
                            {f.description && (
                              <p className="text-xs text-muted-foreground leading-tight">{f.description}</p>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </CardContent>
            </Card>

            {/* Active Attack Chains */}
            <Card className="border border-border">
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-sm font-semibold flex items-center gap-2">
                    <Target className="h-4 w-4 text-purple-400" />
                    Active Attack Chains
                  </CardTitle>
                  <div className="flex items-center gap-2">
                    {chainsError && <DataUnavailableBadge />}
                    <Badge variant="outline" className="text-xs">{chainsTotal} active</Badge>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="p-0">
                {(chainsLoading && !attackChainsRaw) ? (
                  <div className="p-4 space-y-3">
                    <Skeleton className="h-14 w-full rounded-lg" />
                    <Skeleton className="h-14 w-full rounded-lg" />
                  </div>
                ) : chains.length === 0 ? (
                  <div className="flex flex-col items-center justify-center py-10 text-center">
                    <CheckCircle2 className="h-10 w-10 text-green-400 mb-3" />
                    <p className="font-semibold text-green-400">No Active Chains</p>
                    <p className="text-sm text-muted-foreground mt-1">No kill chains detected</p>
                  </div>
                ) : (
                  <div className="divide-y divide-border max-h-[360px] overflow-y-auto">
                    {chains.slice(0, 10).map((chain) => {
                      const chainName    = chain.name ?? chain.title ?? chain.chainName ?? `Chain ${chain.id.slice(0, 8)}`;
                      const started      = chain.firstAlertAt ?? chain.startedAt ?? chain.firstObservedAt ?? chain.createdAt;
                      const stage        = chain.stage ?? Math.round((chain.killChainProgress ?? 0) * 7 / 100);
                      const stageCount   = chain.stageCount ?? 7;
                      const pct          = stageCount > 0 ? Math.round((stage / stageCount) * 100) : 0;
                      const assetCount   = chain.affectedAssets ?? chain.targetAssets?.length ?? 0;

                      return (
                        <div key={chain.id} className="px-4 py-3 hover:bg-muted/40 transition-colors">
                          <div className="flex items-start justify-between gap-2">
                            <p className="font-semibold text-sm text-foreground truncate leading-tight">
                              {chainName}
                            </p>
                            <Badge className={`text-xs border flex-shrink-0 ${severityBg(chain.severity)} capitalize`}>
                              {chain.severity}
                            </Badge>
                          </div>
                          <div className="mt-2 space-y-1.5">
                            <div className="flex items-center gap-2 text-xs text-muted-foreground">
                              <span>Stage {stage}/{stageCount}</span>
                              <div className="flex-1 h-1.5 bg-muted rounded-full overflow-hidden">
                                <div
                                  className="h-full rounded-full bg-gradient-to-r from-purple-500 to-red-500"
                                  style={{ width: `${pct}%` }}
                                />
                              </div>
                              <span className="font-mono">{pct}%</span>
                            </div>
                            <div className="flex items-center justify-between text-xs text-muted-foreground">
                              <span>{assetCount > 0 ? `${assetCount} asset${assetCount !== 1 ? "s" : ""}` : "No assets"}</span>
                              <span>{timeAgo(started)}</span>
                            </div>
                          </div>
                          <div className="mt-2">
                            <Button
                              size="sm"
                              variant="outline"
                              className="h-6 text-xs px-2"
                              onClick={() => setLocation(`/attack-chains?chain=${chain.id}`)}
                            >
                              View
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </div>

        {/* ══ Bottom Full-Width Section ════════════════════════════════════════ */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">

          {/* Attack Source Table */}
          <Card className="border border-border">
            <CardHeader className="pb-2">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold flex items-center gap-2">
                  <Activity className="h-4 w-4 text-orange-400" />
                  Attack Source Intelligence — {windowLabel}
                </CardTitle>
                {offensesError && <DataUnavailableBadge />}
              </div>
            </CardHeader>
            <CardContent className="p-0">
              <AttackSourceTable sources={overview?.sources ?? []} loading={isInitialLoad} />
            </CardContent>
          </Card>

          {/* Category Breakdown */}
          <Card className="border border-border">
            <CardHeader className="pb-2">
              <div className="flex items-center justify-between">
                <CardTitle className="text-sm font-semibold flex items-center gap-2">
                  <TrendingUp className="h-4 w-4 text-blue-400" />
                  Offense Category Breakdown — {windowLabel}
                </CardTitle>
                {offensesError && <DataUnavailableBadge />}
              </div>
            </CardHeader>
            <CardContent>
              {isInitialLoad ? (
                <Skeleton className="h-48 w-full rounded-lg" />
              ) : categoryData.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-10 text-muted-foreground">
                  <BarChart2 className="h-8 w-8 mb-2 text-muted-foreground" />
                  <p className="text-sm">No offenses were created in the {windowLabel.toLowerCase()}</p>
                </div>
              ) : (
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart
                    data={categoryData.slice(0, 10)}
                    layout="vertical"
                    margin={{ top: 0, right: 16, left: 8, bottom: 0 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#374151" opacity={0.3} horizontal={false} />
                    <XAxis type="number" tick={{ fill: "#9ca3af", fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={90}
                      tick={{ fill: "#9ca3af", fontSize: 10 }}
                      axisLine={false}
                      tickLine={false}
                      tickFormatter={(v: string) => v.replace(/_/g, " ").slice(0, 14)}
                    />
                    <RechartsTooltip
                      contentStyle={{ background: "#111827", border: "1px solid #374151", borderRadius: 8 }}
                      labelStyle={{ color: "#e5e7eb", fontWeight: 600 }}
                      itemStyle={{ color: "#9ca3af" }}
                    />
                    <Bar dataKey="count" radius={[0, 4, 4, 0]} maxBarSize={18}>
                      {categoryData.slice(0, 10).map((entry, idx) => (
                        <Cell key={idx} fill={entry.fill} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              )}
            </CardContent>
          </Card>
        </div>

        {/* ══ Analyst Workload Strip ══════════════════════════════════════════ */}
        <Card className="border border-border">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Users className="h-4 w-4 text-cyan-400" />
              Analyst Workload
              <span className="text-xs font-normal text-muted-foreground">the active queue — {overview?.activeDefinition ?? "open or investigating"}</span>
            </CardTitle>
          </CardHeader>
          <CardContent>
            {isInitialLoad ? (
              <Skeleton className="h-10 w-full rounded-lg" />
            ) : (
              <AnalystWorkloadStrip workload={analystWorkload} analystName={analystName} />
            )}
          </CardContent>
        </Card>

        {/* ══ Global Threat Map ═══════════════════════════════════════════════ */}
        <Card className="border border-border">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Globe className="h-4 w-4 text-blue-400" />
              Global Threat Map
              <span className="ml-auto text-xs font-normal text-muted-foreground">
                Live · Last 5 min
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0 overflow-hidden rounded-b-lg">
            <ThreatWorldMap height={300} compact />
          </CardContent>
        </Card>
      </PageContainer>
    </div>
  );
}

// ─── Metric Card ──────────────────────────────────────────────────────────────

interface MetricCardProps {
  loading: boolean;
  title: string;
  value: string | number;
  icon: React.ReactNode;
  colorClass: string;
  cardClass?: string;
  trend: "up" | "down" | "neutral";
  subtitle: string;
  error: boolean;
}

function MetricCard({
  loading,
  title,
  value,
  icon,
  colorClass,
  cardClass = "",
  trend,
  subtitle,
  error,
}: MetricCardProps) {
  const TrendIcon =
    trend === "up"   ? <TrendingUp   className="h-4 w-4 text-red-400" /> :
    trend === "down" ? <TrendingDown className="h-4 w-4 text-green-400" /> :
                       <Minus         className="h-4 w-4 text-muted-foreground" />;

  if (loading) return <SkeletonCard height="h-28" />;

  return (
    <Card className={`border border-border ${cardClass}`}>
      <CardContent className="p-4">
        <div className="flex items-start justify-between">
          <div className={colorClass}>{icon}</div>
          <div className="flex items-center gap-1">
            {error && <DataUnavailableBadge />}
            {TrendIcon}
          </div>
        </div>
        <p className={`text-3xl font-black mt-2 leading-none ${colorClass}`}>
          {String(value)}
        </p>
        <p className="text-xs font-semibold text-foreground/80 mt-1">{title}</p>
        <p className="text-xs text-muted-foreground capitalize mt-0.5 truncate">{subtitle}</p>
      </CardContent>
    </Card>
  );
}

// ─── Attack Source Table ──────────────────────────────────────────────────────

interface SourceRow {
  rank: number;
  source: string;
  type: string;
  count: number;
  severity: string;
  lastSeen: string;
}

function AttackSourceTable({ sources, loading }: { sources: SocOverview["sources"]; loading: boolean }) {
  // Counted by the server over every offense created in the window (top 10 by
  // count); the browser only ranks what it is given.
  const rows: SourceRow[] = useMemo(
    () => sources.map((s, i) => ({ rank: i + 1, source: s.source, type: s.type, count: s.count, severity: s.severity, lastSeen: s.lastSeen ?? "" })),
    [sources],
  );

  if (loading) {
    return (
      <div className="p-4 space-y-2">
        {[1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-8 w-full rounded" />)}
      </div>
    );
  }

  if (rows.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-12 text-center text-muted-foreground">
        <Activity className="h-8 w-8 mb-2 text-muted-foreground" />
        <p className="text-sm font-medium">No attack source data</p>
        <p className="text-xs mt-1">Populate offense sources to see intelligence</p>
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="border-b border-border">
            {["#", "Source", "Type", "Count", "Severity", "Last Seen"].map((h) => (
              <th key={h} className="px-3 py-2 text-left font-semibold text-muted-foreground uppercase tracking-wider whitespace-nowrap">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {rows.map((row) => (
            <tr key={row.source} className="hover:bg-muted/40 transition-colors">
              <td className="px-3 py-2 font-mono text-muted-foreground">{row.rank}</td>
              <td className="px-3 py-2 font-mono text-foreground/80 max-w-[140px] truncate">{row.source}</td>
              <td className="px-3 py-2 capitalize text-muted-foreground">{row.type}</td>
              <td className="px-3 py-2 font-bold text-foreground">{row.count}</td>
              <td className="px-3 py-2">
                <Badge className={`text-xs border ${severityBg(row.severity)} capitalize`}>{row.severity}</Badge>
              </td>
              <td className="px-3 py-2 text-muted-foreground whitespace-nowrap">{row.lastSeen ? timeAgo(row.lastSeen) : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ─── Analyst Workload Strip ───────────────────────────────────────────────────

function AnalystWorkloadStrip({
  workload,
  analystName,
}: {
  workload: { entries: [string, number][]; total: number };
  /** Resolves a users.id to a name — the bar used to be labelled with the id. */
  analystName: (id: string) => string;
}) {
  const { entries, total } = workload;

  if (total === 0) {
    return (
      <div className="flex items-center gap-2 text-sm text-muted-foreground">
        <CheckCircle2 className="h-4 w-4 text-green-400" />
        No active offense assignments
      </div>
    );
  }

  const maxCount = Math.max(...entries.map(([, n]) => n), 1);

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="flex flex-wrap gap-3 items-end">
        {entries.map(([analyst, count]) => {
          const label = analyst === "__unassigned__" ? "Unassigned" : analystName(analyst);
          const pct   = Math.round((count / maxCount) * 100);
          const isUnassigned = analyst === "__unassigned__";

          return (
            <div key={analyst} className="flex flex-col items-center gap-1 min-w-[70px]">
              <div className="text-xs font-bold text-foreground">{count}</div>
              <div className="w-full h-12 bg-muted rounded-t-md flex items-end overflow-hidden">
                <div
                  className={`w-full rounded-t-md transition-all ${isUnassigned ? "bg-muted-foreground/60" : "bg-blue-500"}`}
                  style={{ height: `${pct}%` }}
                />
              </div>
              <div
                className={`text-xs text-center leading-tight truncate w-full ${
                  isUnassigned ? "text-muted-foreground" : "text-foreground/80"
                }`}
                title={label}
              >
                {label.length > 10 ? label.slice(0, 9) + "…" : label}
              </div>
            </div>
          );
        })}
        <div className="ml-auto text-xs text-muted-foreground self-center">
          {total} active (open or investigating)
        </div>
      </div>
    </RoleGuard>
  );
}
