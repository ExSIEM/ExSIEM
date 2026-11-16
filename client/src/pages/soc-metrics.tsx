import { useState, useMemo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Progress } from "@/components/ui/progress";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { formatMttr } from "@/lib/formatMttr";
import { PageContainer } from "@/components/layout/PageContainer";
import { chartColor } from "@/lib/chartTheme";
import {
  Trophy,
  Zap,
  Target,
  Shield,
  Clock,
  TrendingUp,
  Star,
  Flame,
  Activity,
  Users,
  AlertTriangle,
  CheckCircle,
  Lock,
  Loader2,
  Award,
  BarChart3,
  Eye,
  Crosshair,
} from "lucide-react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  RadialBarChart,
  RadialBar,
  PolarAngleAxis,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import { formatDate } from "@/lib/clock";

// ─── Types ────────────────────────────────────────────────────────────────────

interface Badge {
  badge: string;
  earnedAt: string;
}

interface RankInfo {
  name: string;
  color: string;
  nextThreshold: number;
  progress: number;
}

interface AnalystMetrics {
  id: string;
  userId: string;
  periodType: "daily" | "weekly" | "monthly" | "all_time";
  alertsTriaged: number;
  alertsCorrectlyClosed: number;
  falsePositives: number;
  falseNegatives: number;
  offensesCreated: number;
  offensesResolved: number;
  playbooksExecuted: number;
  meanTimeToAcknowledge: number;
  meanTimeToResolve: number;
  threatHuntsCompleted: number;
  truePositivesFound: number;
  streakDays: number;
  score: number;
  rank: string;
  badges: Badge[];
}

interface MyStats {
  metrics: AnalystMetrics;
  rankInfo: RankInfo;
  achievements: any[];
  history: { date: string; score: number; events: number }[];
}

interface LeaderboardEntry {
  position: number;
  userId: string;
  displayName: string;
  score: number;
  rank: string;
  alertsTriaged: number;
  offensesResolved: number;
  threatHuntsCompleted: number;
  meanTimeToResolve: number;
  truePositiveRate: number;
  rankInfo: RankInfo;
}

interface Achievement {
  achievementId: string;
  achievementName: string;
  description: string;
  iconEmoji: string;
  requirement: string;
  category: string;
}

interface EarnedAchievement {
  id: string;
  userId: string;
  achievementId: string;
  achievementName: string;
  description: string;
  iconEmoji: string;
  earnedAt: string;
}

interface TeamSummary {
  totalAnalysts: number;
  totalAlertsTriaged: number;
  totalOffensesResolved: number;
  totalThreatHunts: number;
  avgMttr: number;
  avgFalsePositiveRate: number;
  totalScore: number;
  topPerformer: { userId: string; displayName: string; score: number; rank: string } | null;
  /** Distinct analysts with recorded activity per weekday × hour (UTC), last 7 days. */
  coverageGrid: { day: string; hour: number; count: number }[];
  /** How the grid was measured; `measured` false (activityRows 0) means there is nothing to show. */
  coverage?: { windowDays: number; since: string; timezone: string; activityRows: number; analysts: number; sources: string[]; measured: boolean };
  weaknesses: string[];
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

const RANK_COLORS: Record<string, string> = {
  "Intern": "#9CA3AF",
  "Analyst I": "#60A5FA",
  "Analyst II": "#34D399",
  "Senior Analyst": "#A78BFA",
  "Lead Analyst": "#F59E0B",
  "Principal Analyst": "#EF4444",
  "SOC Manager": "#EC4899",
  "Threat Hunter": "#F97316",
  "Red Team": "#DC2626",
  "CISO": "#7C3AED",
};

const RANK_TIERS: Record<string, number> = {
  "Intern": 0, "Analyst I": 1, "Analyst II": 2, "Senior Analyst": 3,
  "Lead Analyst": 4, "Principal Analyst": 5, "SOC Manager": 6,
  "Threat Hunter": 7, "Red Team": 8, "CISO": 9,
};

function getRankBg(rank: string): string {
  const tier = RANK_TIERS[rank] ?? 0;
  const bgs = [
    "bg-gray-500/20 border-gray-500/30",
    "bg-blue-500/20 border-blue-500/30",
    "bg-green-500/20 border-green-500/30",
    "bg-purple-500/20 border-purple-500/30",
    "bg-yellow-500/20 border-yellow-500/30",
    "bg-red-500/20 border-red-500/30",
    "bg-pink-500/20 border-pink-500/30",
    "bg-orange-500/20 border-orange-500/30",
    "bg-red-700/20 border-red-700/30",
    "bg-violet-500/20 border-violet-500/30",
  ];
  return bgs[tier] || bgs[0];
}

function formatNumber(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function getPositionMedal(pos: number): string {
  if (pos === 1) return "🥇";
  if (pos === 2) return "🥈";
  if (pos === 3) return "🥉";
  return `#${pos}`;
}

const ACHIEVEMENT_CATEGORY_COLORS: Record<string, string> = {
  milestone: "border-yellow-500/40 bg-yellow-500/10",
  performance: "border-blue-500/40 bg-blue-500/10",
  hunting: "border-orange-500/40 bg-orange-500/10",
  accuracy: "border-green-500/40 bg-green-500/10",
  dedication: "border-purple-500/40 bg-purple-500/10",
  automation: "border-cyan-500/40 bg-cyan-500/10",
};

// ─── Sub-components ───────────────────────────────────────────────────────────

function MyStatsCard({ myStats }: { myStats: MyStats }) {
  const m = myStats.metrics;
  const rank = myStats.rankInfo;
  // Infinity serializes to null over JSON, so `=== Infinity` never matched and a
  // max-rank analyst saw the literal "null". Treat any non-finite/absent value as MAX.
  const nextLabel = (rank.nextThreshold == null || !isFinite(rank.nextThreshold)) ? "MAX" : formatNumber(rank.nextThreshold);
  const rankColor = RANK_COLORS[m.rank] || "#9CA3AF";

  const truePositiveRate = m.alertsTriaged > 0
    ? Math.round((m.truePositivesFound / m.alertsTriaged) * 100)
    : 0;

  return (
    <Card className="mb-6">
      <CardContent className="pt-6">
        <div className="flex flex-wrap gap-6 items-start">
          {/* Rank badge */}
          <div className="text-center">
            <div
              className={`inline-flex items-center justify-center w-20 h-20 rounded-2xl border-2 text-4xl mb-2 ${getRankBg(m.rank)}`}
              style={{ borderColor: rankColor + "60" }}
            >
              {RANK_TIERS[m.rank] >= 7 ? "🎯" :
               RANK_TIERS[m.rank] >= 5 ? "⚔️" :
               RANK_TIERS[m.rank] >= 3 ? "🛡️" : "🔰"}
            </div>
            <p className="text-sm font-bold text-foreground" style={{ color: rankColor }}>{m.rank}</p>
            <p className="text-xs text-muted-foreground">Rank</p>
          </div>

          {/* Score + progress */}
          <div className="flex-1 min-w-[200px]">
            <div className="flex items-end gap-2 mb-1">
              <span className="text-3xl font-bold text-foreground tabular-nums">
                {formatNumber(m.score)}
              </span>
              <span className="text-sm text-muted-foreground mb-1">XP</span>
            </div>
            <div className="mb-1">
              <div className="flex items-center justify-between text-xs text-muted-foreground mb-1">
                <span>{m.rank}</span>
                <span>{nextLabel}</span>
              </div>
              <div className="h-3 bg-muted rounded-full overflow-hidden">
                <div
                  className="h-full rounded-full transition-all"
                  style={{
                    width: `${rank.progress}%`,
                    background: `linear-gradient(90deg, ${rankColor}80, ${rankColor})`,
                  }}
                />
              </div>
              <p className="text-xs text-muted-foreground mt-1">{rank.progress}% to next rank</p>
            </div>
          </div>

          {/* Streak */}
          <div className="text-center px-4 py-3 rounded-lg bg-orange-500/10 border border-orange-500/20">
            <div className="text-3xl mb-1">🔥</div>
            <p className="text-xl font-bold text-orange-400">{m.streakDays}</p>
            <p className="text-xs text-muted-foreground">Day Streak</p>
          </div>

          {/* Key stats */}
          <div className="grid grid-cols-2 gap-3">
            {[
              { label: "Alerts Triaged", value: formatNumber(m.alertsTriaged), icon: <Activity className="w-4 h-4 text-blue-400" /> },
              { label: "Offenses Resolved", value: formatNumber(m.offensesResolved), icon: <CheckCircle className="w-4 h-4 text-green-400" /> },
              { label: "Hunts Completed", value: formatNumber(m.threatHuntsCompleted), icon: <Crosshair className="w-4 h-4 text-orange-400" /> },
              { label: "Avg MTTR", value: formatMttr(m.meanTimeToResolve, m.offensesResolved), icon: <Clock className="w-4 h-4 text-purple-400" /> },
            ].map(stat => (
              <div key={stat.label} className="flex items-center gap-2 p-2 rounded-lg bg-muted/50">
                {stat.icon}
                <div>
                  <p className="text-sm font-bold text-foreground">{stat.value}</p>
                  <p className="text-xs text-muted-foreground">{stat.label}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function LeaderboardTab({
  myUserId,
}: {
  myUserId: string;
}) {
  const [period, setPeriod] = useState<"all_time" | "monthly">("all_time");

  // The route falls back to the All Time board when the requested period has
  // no standings yet, and says which it answered in X-Leaderboard-Period. Read
  // it, so "This Month" never shows all-time standings without saying so.
  const { data: board, isLoading, isError: boardError } = useQuery<{ entries: LeaderboardEntry[]; answeredPeriod: string }>({
    queryKey: ["/api/soc-metrics/leaderboard", period],
    queryFn: async () => {
      const r = await apiRequest(`/api/soc-metrics/leaderboard?period=${period}`, "GET");
      if (!r.ok) throw new Error(`Failed to fetch leaderboard: ${r.status}`);
      const entries = await r.json();
      return { entries: Array.isArray(entries) ? entries : [], answeredPeriod: r.headers.get("X-Leaderboard-Period") || period };
    },
    staleTime: 30000,
  });
  const leaderboard: LeaderboardEntry[] = board?.entries ?? [];
  const fellBackToAllTime = !!board && period !== "all_time" && board.answeredPeriod === "all_time";

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-foreground/80 uppercase tracking-wider">Top Analysts</h3>
        <div className="flex gap-1 bg-muted rounded-lg p-1">
          <button
            onClick={() => setPeriod("monthly")}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
              period === "monthly" ? "bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
            }`}
          >
            This Month
          </button>
          <button
            onClick={() => setPeriod("all_time")}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
              period === "all_time" ? "bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
            }`}
          >
            All Time
          </button>
        </div>
      </div>

      {fellBackToAllTime && !isLoading && (
        <p className="text-xs text-muted-foreground mb-3" data-testid="leaderboard-period-fallback">
          No standings recorded for this month yet — this is the All Time board.
        </p>
      )}

      {isLoading ? (
        <div className="flex items-center justify-center h-40 text-muted-foreground">
          <Loader2 className="w-5 h-5 animate-spin mr-2" />
          Loading leaderboard...
        </div>
      ) : boardError ? (
        // A failed fetch is not an empty board: "No analyst activity yet" on a
        // 500 reads as an all-clear.
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-6 text-center text-sm text-destructive" data-testid="leaderboard-error">
          Could not load the leaderboard. Retry, or check the server log.
        </div>
      ) : (leaderboard as LeaderboardEntry[]).length === 0 ? (
        // An empty board is the correct state for a tenant whose analysts have
        // not triaged anything yet. It used to be filled by the server inserting
        // ten invented analysts into soc_analyst_metrics on first view.
        <div
          className="rounded-lg border border-border p-12 text-center text-muted-foreground"
          data-testid="leaderboard-empty"
        >
          <Trophy className="w-10 h-10 mx-auto mb-3 opacity-40" />
          <p className="font-medium text-foreground/80 mb-1">No analyst activity yet</p>
          <p className="text-sm">
            Analysts appear here once they triage alerts, resolve offenses or complete threat hunts.
          </p>
        </div>
      ) : (
        <div className="rounded-lg border border-border overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow className="border-border bg-muted">
                <TableHead className="text-muted-foreground w-12">Rank</TableHead>
                <TableHead className="text-muted-foreground">Analyst</TableHead>
                <TableHead className="text-muted-foreground">Title</TableHead>
                <TableHead className="text-muted-foreground text-right">Score</TableHead>
                <TableHead className="text-muted-foreground text-right">Alerts</TableHead>
                <TableHead className="text-muted-foreground text-right">Offenses</TableHead>
                <TableHead className="text-muted-foreground text-right">Hunts</TableHead>
                <TableHead className="text-muted-foreground text-right">MTTR</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(leaderboard as LeaderboardEntry[]).map(entry => {
                const isMe = entry.userId === myUserId;
                const rankColor = RANK_COLORS[entry.rank] || "#9CA3AF";
                return (
                  <TableRow
                    key={entry.userId}
                    className={`border-border transition-colors ${
                      isMe
                        ? "bg-yellow-500/10 hover:bg-yellow-500/15"
                        : "hover:bg-muted/50"
                    }`}
                  >
                    <TableCell>
                      <span className="text-xl">{getPositionMedal(entry.position)}</span>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <div
                          className="w-8 h-8 rounded-full flex items-center justify-center text-sm font-bold"
                          style={{ backgroundColor: rankColor + "30", color: rankColor }}
                        >
                          {entry.displayName.charAt(0)}
                        </div>
                        <div>
                          <p className="text-sm font-medium text-foreground">
                            {entry.displayName}
                            {isMe && <span className="ml-2 text-xs text-yellow-400">(You)</span>}
                          </p>
                          <p className="text-xs text-muted-foreground">TP Rate: {entry.truePositiveRate}%</p>
                        </div>
                      </div>
                    </TableCell>
                    <TableCell>
                      <span
                        className={`text-xs px-2 py-0.5 rounded-full border ${getRankBg(entry.rank)}`}
                        style={{ color: rankColor }}
                      >
                        {entry.rank}
                      </span>
                    </TableCell>
                    <TableCell className="text-right">
                      <span className="font-bold text-foreground">{formatNumber(entry.score)}</span>
                    </TableCell>
                    <TableCell className="text-right text-foreground/80">{entry.alertsTriaged}</TableCell>
                    <TableCell className="text-right text-foreground/80">{entry.offensesResolved}</TableCell>
                    <TableCell className="text-right text-foreground/80">{entry.threatHuntsCompleted}</TableCell>
                    <TableCell className="text-right text-foreground/80">{formatMttr(entry.meanTimeToResolve, entry.offensesResolved)}</TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  );
}

function MyStatsTab({ myStats }: { myStats: MyStats }) {
  const m = myStats.metrics;
  const history = myStats.history || [];

  const truePositiveRate = m.alertsTriaged > 0
    ? Math.round((m.truePositivesFound / m.alertsTriaged) * 100)
    : 0;

  const falsePositiveRate = m.alertsTriaged > 0
    ? Math.round((m.falsePositives / m.alertsTriaged) * 100)
    : 0;

  const donutData = [
    { name: "True Positives", value: m.truePositivesFound, fill: "hsl(var(--success))" },
    { name: "False Positives", value: m.falsePositives, fill: "hsl(var(--destructive))" },
    { name: "Correctly Closed", value: m.alertsCorrectlyClosed, fill: chartColor(0) },
  ];

  const mttrGaugeData = [
    {
      name: "MTTR",
      value: Math.min(100, Math.max(0, 100 - (m.meanTimeToResolve / 120) * 100)),
      fill: m.meanTimeToResolve < 30 ? "hsl(var(--success))" : m.meanTimeToResolve < 60 ? "hsl(var(--sev-medium))" : "hsl(var(--destructive))",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Score over time */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm font-medium text-foreground/80">XP Progress — Last 30 Days</CardTitle>
        </CardHeader>
        <CardContent>
          {history.length === 0 ? (
            <div className="h-[180px] flex items-center justify-center text-muted-foreground text-sm">No XP history yet</div>
          ) : (
            <ResponsiveContainer width="100%" height={180}>
              <LineChart data={history}>
                <XAxis
                  dataKey="date"
                  tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 10 }}
                  tickFormatter={(v) => v.slice(5)}
                  interval={6}
                />
                <YAxis tick={{ fill: "hsl(var(--muted-foreground))", fontSize: 10 }} width={40} />
                <Tooltip
                  contentStyle={{ backgroundColor: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: "8px" }}
                  labelStyle={{ color: "hsl(var(--muted-foreground))" }}
                  itemStyle={{ color: chartColor(0) }}
                />
                <Line
                  type="monotone"
                  dataKey="score"
                  stroke={chartColor(0)}
                  strokeWidth={2}
                  dot={false}
                  activeDot={{ r: 4 }}
                />
              </LineChart>
            </ResponsiveContainer>
          )}
        </CardContent>
      </Card>

      {/* Stats grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          { label: "Alerts Triaged", value: m.alertsTriaged, icon: <Activity className="w-4 h-4" />, color: "text-blue-400" },
          { label: "Correctly Closed", value: m.alertsCorrectlyClosed, icon: <CheckCircle className="w-4 h-4" />, color: "text-green-400" },
          { label: "False Positives", value: m.falsePositives, icon: <AlertTriangle className="w-4 h-4" />, color: "text-yellow-400" },
          { label: "True Positives", value: m.truePositivesFound, icon: <Target className="w-4 h-4" />, color: "text-orange-400" },
          { label: "Offenses Created", value: m.offensesCreated, icon: <Shield className="w-4 h-4" />, color: "text-purple-400" },
          { label: "Offenses Resolved", value: m.offensesResolved, icon: <Lock className="w-4 h-4" />, color: "text-green-400" },
          { label: "Playbooks Run", value: m.playbooksExecuted, icon: <Zap className="w-4 h-4" />, color: "text-cyan-400" },
          { label: "Threat Hunts", value: m.threatHuntsCompleted, icon: <Crosshair className="w-4 h-4" />, color: "text-red-400" },
        ].map(stat => (
          <div key={stat.label} className="p-3 rounded-lg bg-muted border border-border">
            <div className={`mb-1 ${stat.color}`}>{stat.icon}</div>
            <p className="text-xl font-bold text-foreground">{formatNumber(stat.value)}</p>
            <p className="text-xs text-muted-foreground">{stat.label}</p>
          </div>
        ))}
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-2 gap-4">
        {/* MTTR gauge */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium text-foreground/80">MTTR Performance</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-center justify-center">
              <div className="relative">
                <ResponsiveContainer width={160} height={160}>
                  <RadialBarChart
                    cx="50%"
                    cy="50%"
                    innerRadius="60%"
                    outerRadius="90%"
                    data={mttrGaugeData}
                    startAngle={180}
                    endAngle={0}
                  >
                    {/* Fix the angular scale to 0–100. Without it Recharts infers
                        the max from the single datum, so the arc filled the whole
                        semicircle for any MTTR (a 110-min MTTR looked "full"). */}
                    <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
                    <RadialBar
                      dataKey="value"
                      cornerRadius={8}
                      background={{ fill: "hsl(var(--muted))" }}
                    />
                  </RadialBarChart>
                </ResponsiveContainer>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <p className="text-xl font-bold text-foreground">{formatMttr(m.meanTimeToResolve, m.offensesResolved)}</p>
                  <p className="text-xs text-muted-foreground">Avg MTTR</p>
                </div>
              </div>
            </div>
            <p className={`text-xs text-center mt-1 ${
              m.meanTimeToResolve < 30 ? "text-green-400" :
              m.meanTimeToResolve < 60 ? "text-yellow-400" : "text-red-400"
            }`}>
              {m.meanTimeToResolve < 30 ? "Excellent" :
               m.meanTimeToResolve < 60 ? "Good" : "Needs improvement"}
            </p>
          </CardContent>
        </Card>

        {/* Accuracy donut */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium text-foreground/80">Alert Accuracy</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-4">
              <ResponsiveContainer width={120} height={120}>
                <PieChart>
                  <Pie
                    data={donutData}
                    cx="50%"
                    cy="50%"
                    innerRadius={35}
                    outerRadius={55}
                    dataKey="value"
                    paddingAngle={2}
                  >
                    {donutData.map((entry, i) => (
                      <Cell key={i} fill={entry.fill} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: "hsl(var(--popover))", border: "1px solid hsl(var(--border))", borderRadius: "8px", fontSize: "12px" }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="space-y-2">
                {donutData.map(d => (
                  <div key={d.name} className="flex items-center gap-2">
                    <div className="w-3 h-3 rounded-full shrink-0" style={{ backgroundColor: d.fill }} />
                    <div>
                      <p className="text-xs font-medium text-foreground">{d.value}</p>
                      <p className="text-xs text-muted-foreground">{d.name}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function AchievementsTab({
  allAchievements,
  earnedAchievements,
  meUserId,
}: {
  allAchievements: Achievement[];
  earnedAchievements: EarnedAchievement[];
  meUserId: string;
}) {
  const myEarned = new Set(
    earnedAchievements
      .filter(e => e.userId === meUserId)
      .map(e => e.achievementId)
  );

  const earnedMap: Record<string, EarnedAchievement> = {};
  for (const e of earnedAchievements.filter(e => e.userId === meUserId)) {
    earnedMap[e.achievementId] = e;
  }

  const categories = [...new Set(allAchievements.map(a => a.category))];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <p className="text-sm text-muted-foreground">
          {myEarned.size} / {allAchievements.length} achievements unlocked
        </p>
        <div className="flex gap-2">
          <div className="h-2 flex-1 w-32 bg-muted rounded-full overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-yellow-500 to-orange-500 rounded-full"
              style={{ width: `${allAchievements.length > 0 ? (myEarned.size / allAchievements.length) * 100 : 0}%` }}
            />
          </div>
          <span className="text-xs text-muted-foreground">{allAchievements.length > 0 ? Math.round((myEarned.size / allAchievements.length) * 100) : 0}%</span>
        </div>
      </div>

      {categories.map(category => (
        <div key={category}>
          <h4 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-3 capitalize">
            {category}
          </h4>
          <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
            {allAchievements.filter(a => a.category === category).map(achievement => {
              const isUnlocked = myEarned.has(achievement.achievementId);
              const earned = earnedMap[achievement.achievementId];
              return (
                <div
                  key={achievement.achievementId}
                  className={`p-4 rounded-lg border transition-all ${
                    isUnlocked
                      ? ACHIEVEMENT_CATEGORY_COLORS[category] || "border-border bg-muted"
                      : "border-border bg-card opacity-50"
                  }`}
                  title={achievement.description}
                >
                  <div className="flex items-start gap-3">
                    <div className={`text-2xl ${isUnlocked ? "" : "grayscale opacity-40"}`}>
                      {achievement.iconEmoji}
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className={`text-sm font-semibold truncate ${isUnlocked ? "text-foreground" : "text-muted-foreground"}`}>
                        {achievement.achievementName}
                      </p>
                      <p className={`text-xs mt-0.5 ${isUnlocked ? "text-foreground/80" : "text-muted-foreground/70"}`}>
                        {isUnlocked ? achievement.description : achievement.requirement}
                      </p>
                      {isUnlocked && earned && (
                        <p className="text-xs text-green-400 mt-1">
                          ✓ Earned {formatDate(earned.earnedAt)}
                        </p>
                      )}
                    </div>
                    {isUnlocked && (
                      <CheckCircle className="w-4 h-4 text-green-400 shrink-0" />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
}

function TeamPerformanceTab({ teamSummary }: { teamSummary: TeamSummary }) {
  const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const hours = Array.from({ length: 24 }, (_, i) => i);

  const maxCount = Math.max(...(teamSummary.coverageGrid || []).map(c => c.count), 1);

  const getHeatColor = (count: number): string => {
    if (count === 0) return "hsl(var(--muted))";
    const intensity = count / maxCount;
    if (intensity < 0.25) return "hsl(var(--chart-1) / 0.3)";
    if (intensity < 0.5) return "hsl(var(--chart-1) / 0.55)";
    if (intensity < 0.75) return "hsl(var(--chart-1) / 0.8)";
    return "hsl(var(--chart-1))";
  };

  return (
    <div className="space-y-6">
      {/* Team stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          { label: "Total Analysts", value: teamSummary.totalAnalysts, icon: <Users className="w-4 h-4" />, color: "text-blue-400" },
          { label: "Alerts Triaged", value: formatNumber((teamSummary.totalAlertsTriaged ?? 0)), icon: <Activity className="w-4 h-4" />, color: "text-green-400" },
          { label: "Offenses Resolved", value: formatNumber((teamSummary.totalOffensesResolved ?? 0)), icon: <CheckCircle className="w-4 h-4" />, color: "text-purple-400" },
          { label: "Team XP", value: formatNumber(teamSummary.totalScore ?? 0), icon: <Trophy className="w-4 h-4" />, color: "text-yellow-400" },
          { label: "Avg MTTR", value: formatMttr(teamSummary.avgMttr ?? 0, teamSummary.totalOffensesResolved ?? 0), icon: <Clock className="w-4 h-4" />, color: "text-orange-400" },
          { label: "Avg FP Rate", value: `${teamSummary.avgFalsePositiveRate ?? 0}%`, icon: <AlertTriangle className="w-4 h-4" />, color: "text-red-400" },
          { label: "Threat Hunts", value: formatNumber((teamSummary.totalThreatHunts ?? 0)), icon: <Crosshair className="w-4 h-4" />, color: "text-cyan-400" },
          {
            label: "Top Performer",
            value: teamSummary.topPerformer?.displayName || "N/A",
            icon: <Star className="w-4 h-4" />,
            color: "text-yellow-400",
          },
        ].map(stat => (
          <div key={stat.label} className="p-3 rounded-lg bg-muted border border-border">
            <div className={`mb-1 ${stat.color}`}>{stat.icon}</div>
            <p className="text-lg font-bold text-foreground truncate">{stat.value}</p>
            <p className="text-xs text-muted-foreground">{stat.label}</p>
          </div>
        ))}
      </div>

      {/* Coverage heatmap — measured from recorded case, offense and alert
          activity. It used to be a fixed weekday 08–18 fill rendered as data. */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm font-medium text-foreground/80">Analyst Coverage Heatmap (7-Day)</CardTitle>
          <CardDescription className="text-xs text-muted-foreground">
            Distinct analysts with recorded case, offense or alert activity per hour ({teamSummary.coverage?.timezone ?? "UTC"}), last {teamSummary.coverage?.windowDays ?? 7} days
            {teamSummary.coverage?.measured ? ` — ${teamSummary.coverage.activityRows} actions by ${teamSummary.coverage.analysts} analyst${teamSummary.coverage.analysts === 1 ? "" : "s"}` : ""}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {!teamSummary.coverage?.measured ? (
            <div className="py-8 text-center text-sm text-muted-foreground" data-testid="coverage-no-activity">
              No analyst activity recorded in the last {teamSummary.coverage?.windowDays ?? 7} days — the heatmap measures case, offense and alert activity, and there is none yet to show.
            </div>
          ) : (
          <div className="overflow-x-auto">
            <div className="flex items-start gap-1 min-w-[600px]">
              {/* Hour axis label */}
              <div className="flex flex-col">
                <div className="h-5 w-8" />
                {hours.filter(h => h % 3 === 0).map(h => (
                  <div key={h} className="h-[calc(18px*3+2px*3)] flex items-start">
                    <span className="text-xs text-muted-foreground w-7 text-right">{h}:00</span>
                  </div>
                ))}
              </div>
              {/* Day columns */}
              {days.map(day => (
                <div key={day} className="flex flex-col gap-0.5">
                  <div className="h-5 w-10 flex items-center justify-center">
                    <span className="text-xs text-muted-foreground">{day}</span>
                  </div>
                  {hours.map(hour => {
                    const cell = (teamSummary.coverageGrid || []).find(c => c.day === day && c.hour === hour);
                    const cellCount = cell?.count || 0;
                    return (
                      <div
                        key={hour}
                        title={`${day} ${hour}:00 — ${cellCount} analyst${cellCount !== 1 ? "s" : ""}`}
                        className="w-10 h-[18px] rounded-sm transition-opacity cursor-default"
                        style={{ backgroundColor: getHeatColor(cellCount) }}
                      />
                    );
                  })}
                </div>
              ))}
            </div>
            <div className="flex items-center gap-2 mt-3 text-xs text-muted-foreground">
              <span>Low coverage</span>
              {[0, 0.25, 0.5, 0.75, 1].map(i => (
                <div
                  key={i}
                  className="w-4 h-4 rounded-sm"
                  style={{ backgroundColor: getHeatColor(Math.round(i * maxCount)) }}
                />
              ))}
              <span>High coverage</span>
            </div>
          </div>
          )}
        </CardContent>
      </Card>

      {/* Weaknesses */}
      {(teamSummary.weaknesses || []).length > 0 && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium text-red-400 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" />
              Team Weaknesses Identified
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              {(teamSummary.weaknesses || []).map((w, i) => (
                <div key={`weakness-${i}`} className="flex items-start gap-2 p-3 rounded-lg bg-red-500/10 border border-red-500/20">
                  <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  <p className="text-sm text-foreground/80">{w}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

export default function SOCMetrics({ embedded = false }: { embedded?: boolean }) {
  const [activeTab, setActiveTab] = useState("leaderboard");

  const { data: myStats, isLoading: meLoading, isError: myStatsError } = useQuery<MyStats>({
    queryKey: ["/api/soc-metrics/me"],
    queryFn: () => apiJson("/api/soc-metrics/me"),
    retry: false,
  });

  const { data: allAchievements = [], isLoading: achievementsLoading } = useQuery<Achievement[]>({
    queryKey: ["/api/soc-metrics/achievements"],
    queryFn: () => apiJson("/api/soc-metrics/achievements"),
    retry: false,
  });

  const { data: earnedAchievements = [], isLoading: earnedLoading } = useQuery<EarnedAchievement[]>({
    queryKey: ["/api/soc-metrics/achievements/earned"],
    queryFn: () => apiJson("/api/soc-metrics/achievements/earned"),
    retry: false,
  });

  const { data: teamSummary, isLoading: teamLoading, isError: teamError } = useQuery<TeamSummary>({
    queryKey: ["/api/soc-metrics/team-summary"],
    queryFn: () => apiJson("/api/soc-metrics/team-summary"),
    retry: false,
  });

  const myUserId = myStats?.metrics?.userId || "";

  const defaultMetrics: AnalystMetrics = {
    id: "",
    userId: "",
    periodType: "all_time",
    alertsTriaged: 0,
    alertsCorrectlyClosed: 0,
    falsePositives: 0,
    falseNegatives: 0,
    offensesCreated: 0,
    offensesResolved: 0,
    playbooksExecuted: 0,
    meanTimeToAcknowledge: 0,
    meanTimeToResolve: 0,
    threatHuntsCompleted: 0,
    truePositivesFound: 0,
    streakDays: 0,
    score: 0,
    rank: "Intern",
    badges: [],
  };

  const displayStats: MyStats = myStats || {
    metrics: defaultMetrics,
    rankInfo: { name: "Intern", color: "#9CA3AF", nextThreshold: 500, progress: 0 },
    achievements: [],
    history: [],
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <EmbeddableHeader embedded={embedded} title="SOC Analyst Metrics & Gamification" />
        <PageContainer className="max-w-[1400px]">
          {/* Header */}
          <div className="mb-6">
            {!embedded && (<div className="flex items-center gap-3 mb-1">
              <div className="p-2 rounded-lg bg-yellow-500/20 border border-yellow-500/30">
                <Trophy className="w-5 h-5 text-yellow-400" />
              </div>
              <h1 className="text-2xl font-bold text-foreground">SOC Analyst Metrics & Gamification</h1>
            </div>)}
            <p className={embedded ? "text-muted-foreground" : "text-muted-foreground ml-12"}>Track performance, earn achievements, and compete with your team</p>
          </div>

          {/* My stats hero card */}
          {myStatsError ? (
            <Card className="mb-6">
              <CardContent className="pt-6 flex items-center justify-center h-32">
                <AlertTriangle className="w-6 h-6 text-red-400 mr-2" />
                <span className="text-muted-foreground">Failed to load your stats.</span>
              </CardContent>
            </Card>
          ) : meLoading ? (
            <Card className="mb-6">
              <CardContent className="pt-6 flex items-center justify-center h-32">
                <Loader2 className="w-6 h-6 animate-spin text-yellow-400 mr-2" />
                <span className="text-muted-foreground">Loading your stats...</span>
              </CardContent>
            </Card>
          ) : (
            <MyStatsCard myStats={displayStats} />
          )}

          {/* Tabs */}
          <Tabs value={activeTab} onValueChange={setActiveTab}>
            <TabsList className="bg-muted border border-border mb-6">
              <TabsTrigger value="leaderboard">
                <Trophy className="w-4 h-4 mr-2" />
                Leaderboard
              </TabsTrigger>
              <TabsTrigger value="mystats">
                <BarChart3 className="w-4 h-4 mr-2" />
                My Stats
              </TabsTrigger>
              <TabsTrigger value="achievements">
                <Award className="w-4 h-4 mr-2" />
                Achievements
              </TabsTrigger>
              <TabsTrigger value="team">
                <Users className="w-4 h-4 mr-2" />
                Team Performance
              </TabsTrigger>
            </TabsList>

            <TabsContent value="leaderboard">
              <Card>
                <CardContent className="pt-6">
                  <LeaderboardTab myUserId={myUserId} />
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="mystats">
              <Card>
                <CardContent className="pt-6">
                  {meLoading ? (
                    <div className="flex items-center justify-center h-40 text-muted-foreground">
                      <Loader2 className="w-5 h-5 animate-spin mr-2" />
                      Loading...
                    </div>
                  ) : (
                    <MyStatsTab myStats={displayStats} />
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="achievements">
              <Card>
                <CardContent className="pt-6">
                  {achievementsLoading || earnedLoading ? (
                    <div className="flex items-center justify-center h-40 text-muted-foreground">
                      <Loader2 className="w-5 h-5 animate-spin mr-2" />
                      Loading achievements...
                    </div>
                  ) : (
                    <AchievementsTab
                      allAchievements={allAchievements as Achievement[]}
                      earnedAchievements={earnedAchievements as EarnedAchievement[]}
                      meUserId={myUserId}
                    />
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="team">
              <Card>
                <CardContent className="pt-6">
                  {teamLoading ? (
                    <div className="flex items-center justify-center h-40 text-muted-foreground">
                      <Loader2 className="w-5 h-5 animate-spin mr-2" />
                      Loading team data...
                    </div>
                  ) : teamError ? (
                    <div className="text-center py-12 text-destructive" data-testid="team-summary-error">
                      <p className="text-sm">Could not load team data. Retry, or check the server log.</p>
                    </div>
                  ) : teamSummary ? (
                    <TeamPerformanceTab teamSummary={teamSummary} />
                  ) : (
                    <div className="text-center py-12 text-muted-foreground">
                      <Users className="w-8 h-8 mx-auto mb-3 opacity-30" />
                      <p>No team data available</p>
                    </div>
                  )}
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </PageContainer>
      </div>
    </RoleGuard>
  );
}
