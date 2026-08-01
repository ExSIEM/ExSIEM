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
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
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
  coverageGrid: { day: string; hour: number; count: number }[];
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

function formatMttr(minutes: number): string {
  if (minutes < 1) return "<1m";
  if (minutes < 60) return `${Math.round(minutes)}m`;
  return `${Math.floor(minutes / 60)}h ${Math.round(minutes % 60)}m`;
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
    <Card className="bg-gray-900 border-gray-700 mb-6">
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
            <p className="text-sm font-bold text-white" style={{ color: rankColor }}>{m.rank}</p>
            <p className="text-xs text-gray-400">Rank</p>
          </div>

          {/* Score + progress */}
          <div className="flex-1 min-w-[200px]">
            <div className="flex items-end gap-2 mb-1">
              <span className="text-3xl font-bold text-white tabular-nums">
                {formatNumber(m.score)}
              </span>
              <span className="text-sm text-gray-400 mb-1">XP</span>
            </div>
            <div className="mb-1">
              <div className="flex items-center justify-between text-xs text-gray-400 mb-1">
                <span>{m.rank}</span>
                <span>{nextLabel}</span>
              </div>
              <div className="h-3 bg-gray-800 rounded-full overflow-hidden">
                <div
                  className="h-full rounded-full transition-all"
                  style={{
                    width: `${rank.progress}%`,
                    background: `linear-gradient(90deg, ${rankColor}80, ${rankColor})`,
                  }}
                />
              </div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">{rank.progress}% to next rank</p>
            </div>
          </div>

          {/* Streak */}
          <div className="text-center px-4 py-3 rounded-lg bg-orange-500/10 border border-orange-500/20">
            <div className="text-3xl mb-1">🔥</div>
            <p className="text-xl font-bold text-orange-400">{m.streakDays}</p>
            <p className="text-xs text-gray-400">Day Streak</p>
          </div>

          {/* Key stats */}
          <div className="grid grid-cols-2 gap-3">
            {[
              { label: "Alerts Triaged", value: formatNumber(m.alertsTriaged), icon: <Activity className="w-4 h-4 text-blue-400" /> },
              { label: "Offenses Resolved", value: formatNumber(m.offensesResolved), icon: <CheckCircle className="w-4 h-4 text-green-400" /> },
              { label: "Hunts Completed", value: formatNumber(m.threatHuntsCompleted), icon: <Crosshair className="w-4 h-4 text-orange-400" /> },
              { label: "Avg MTTR", value: formatMttr(m.meanTimeToResolve), icon: <Clock className="w-4 h-4 text-purple-400" /> },
            ].map(stat => (
              <div key={stat.label} className="flex items-center gap-2 p-2 rounded-lg bg-gray-800/50">
                {stat.icon}
                <div>
                  <p className="text-sm font-bold text-white">{stat.value}</p>
                  <p className="text-xs text-gray-400">{stat.label}</p>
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

  const { data: leaderboard = [], isLoading } = useQuery<LeaderboardEntry[]>({
    queryKey: ["/api/soc-metrics/leaderboard", period],
    queryFn: () => apiJson(`/api/soc-metrics/leaderboard?period=${period}`),
    staleTime: 30000,
  });

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-gray-300 uppercase tracking-wider">Top Analysts</h3>
        <div className="flex gap-1 bg-gray-800 rounded-lg p-1">
          <button
            onClick={() => setPeriod("monthly")}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
              period === "monthly" ? "bg-gray-700 text-white" : "text-gray-400 hover:text-white"
            }`}
          >
            This Month
          </button>
          <button
            onClick={() => setPeriod("all_time")}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
              period === "all_time" ? "bg-gray-700 text-white" : "text-gray-400 hover:text-white"
            }`}
          >
            All Time
          </button>
        </div>
      </div>

      {isLoading ? (
        <div className="flex items-center justify-center h-40 text-gray-400">
          <Loader2 className="w-5 h-5 animate-spin mr-2" />
          Loading leaderboard...
        </div>
      ) : (leaderboard as LeaderboardEntry[]).length === 0 ? (
        // An empty board is the correct state for a tenant whose analysts have
        // not triaged anything yet. It used to be filled by the server inserting
        // ten invented analysts into soc_analyst_metrics on first view.
        <div
          className="rounded-lg border border-gray-700 p-12 text-center text-gray-400"
          data-testid="leaderboard-empty"
        >
          <Trophy className="w-10 h-10 mx-auto mb-3 opacity-40" />
          <p className="font-medium text-gray-300 mb-1">No analyst activity yet</p>
          <p className="text-sm">
            Analysts appear here once they triage alerts, resolve offenses or complete threat hunts.
          </p>
        </div>
      ) : (
        <div className="rounded-lg border border-gray-700 overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow className="border-gray-700 bg-gray-800">
                <TableHead className="text-gray-400 w-12">Rank</TableHead>
                <TableHead className="text-gray-400">Analyst</TableHead>
                <TableHead className="text-gray-400">Title</TableHead>
                <TableHead className="text-gray-400 text-right">Score</TableHead>
                <TableHead className="text-gray-400 text-right">Alerts</TableHead>
                <TableHead className="text-gray-400 text-right">Offenses</TableHead>
                <TableHead className="text-gray-400 text-right">Hunts</TableHead>
                <TableHead className="text-gray-400 text-right">MTTR</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(leaderboard as LeaderboardEntry[]).map(entry => {
                const isMe = entry.userId === myUserId;
                const rankColor = RANK_COLORS[entry.rank] || "#9CA3AF";
                return (
                  <TableRow
                    key={entry.userId}
                    className={`border-gray-700 transition-colors ${
                      isMe
                        ? "bg-yellow-500/10 hover:bg-yellow-500/15"
                        : "hover:bg-gray-800/50"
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
                          <p className="text-sm font-medium text-white">
                            {entry.displayName}
                            {isMe && <span className="ml-2 text-xs text-yellow-400">(You)</span>}
                          </p>
                          <p className="text-xs text-gray-400">TP Rate: {entry.truePositiveRate}%</p>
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
                      <span className="font-bold text-white">{formatNumber(entry.score)}</span>
                    </TableCell>
                    <TableCell className="text-right text-gray-300">{entry.alertsTriaged}</TableCell>
                    <TableCell className="text-right text-gray-300">{entry.offensesResolved}</TableCell>
                    <TableCell className="text-right text-gray-300">{entry.threatHuntsCompleted}</TableCell>
                    <TableCell className="text-right text-gray-300">{formatMttr(entry.meanTimeToResolve)}</TableCell>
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
    { name: "True Positives", value: m.truePositivesFound, fill: "#34D399" },
    { name: "False Positives", value: m.falsePositives, fill: "#EF4444" },
    { name: "Correctly Closed", value: m.alertsCorrectlyClosed, fill: "#60A5FA" },
  ];

  const mttrGaugeData = [
    {
      name: "MTTR",
      value: Math.min(100, Math.max(0, 100 - (m.meanTimeToResolve / 120) * 100)),
      fill: m.meanTimeToResolve < 30 ? "#34D399" : m.meanTimeToResolve < 60 ? "#F59E0B" : "#EF4444",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Score over time */}
      <Card className="bg-gray-800/50 border-gray-700">
        <CardHeader className="pb-2">
          <CardTitle className="text-sm font-medium text-gray-300">XP Progress — Last 30 Days</CardTitle>
        </CardHeader>
        <CardContent>
          {history.length === 0 ? (
            <div className="h-[180px] flex items-center justify-center text-gray-500 dark:text-gray-400 text-sm">No XP history yet</div>
          ) : (
            <ResponsiveContainer width="100%" height={180}>
              <LineChart data={history}>
                <XAxis
                  dataKey="date"
                  tick={{ fill: "#6B7280", fontSize: 10 }}
                  tickFormatter={(v) => v.slice(5)}
                  interval={6}
                />
                <YAxis tick={{ fill: "#6B7280", fontSize: 10 }} width={40} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#1F2937", border: "1px solid #374151", borderRadius: "8px" }}
                  labelStyle={{ color: "#9CA3AF" }}
                  itemStyle={{ color: "#60A5FA" }}
                />
                <Line
                  type="monotone"
                  dataKey="score"
                  stroke="#60A5FA"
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
          <div key={stat.label} className="p-3 rounded-lg bg-gray-800 border border-gray-700">
            <div className={`mb-1 ${stat.color}`}>{stat.icon}</div>
            <p className="text-xl font-bold text-white">{stat.value.toLocaleString()}</p>
            <p className="text-xs text-gray-400">{stat.label}</p>
          </div>
        ))}
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-2 gap-4">
        {/* MTTR gauge */}
        <Card className="bg-gray-800/50 border-gray-700">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium text-gray-300">MTTR Performance</CardTitle>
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
                      background={{ fill: "#374151" }}
                    />
                  </RadialBarChart>
                </ResponsiveContainer>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <p className="text-xl font-bold text-white">{formatMttr(m.meanTimeToResolve)}</p>
                  <p className="text-xs text-gray-400">Avg MTTR</p>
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
        <Card className="bg-gray-800/50 border-gray-700">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm font-medium text-gray-300">Alert Accuracy</CardTitle>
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
                    contentStyle={{ backgroundColor: "#1F2937", border: "1px solid #374151", borderRadius: "8px", fontSize: "12px" }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="space-y-2">
                {donutData.map(d => (
                  <div key={d.name} className="flex items-center gap-2">
                    <div className="w-3 h-3 rounded-full shrink-0" style={{ backgroundColor: d.fill }} />
                    <div>
                      <p className="text-xs font-medium text-white">{d.value}</p>
                      <p className="text-xs text-gray-400">{d.name}</p>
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
        <p className="text-sm text-gray-400">
          {myEarned.size} / {allAchievements.length} achievements unlocked
        </p>
        <div className="flex gap-2">
          <div className="h-2 flex-1 w-32 bg-gray-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-yellow-500 to-orange-500 rounded-full"
              style={{ width: `${allAchievements.length > 0 ? (myEarned.size / allAchievements.length) * 100 : 0}%` }}
            />
          </div>
          <span className="text-xs text-gray-400">{allAchievements.length > 0 ? Math.round((myEarned.size / allAchievements.length) * 100) : 0}%</span>
        </div>
      </div>

      {categories.map(category => (
        <div key={category}>
          <h4 className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-3 capitalize">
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
                      ? ACHIEVEMENT_CATEGORY_COLORS[category] || "border-gray-600 bg-gray-800"
                      : "border-gray-700 bg-gray-900 opacity-50"
                  }`}
                  title={achievement.description}
                >
                  <div className="flex items-start gap-3">
                    <div className={`text-2xl ${isUnlocked ? "" : "grayscale opacity-40"}`}>
                      {achievement.iconEmoji}
                    </div>
                    <div className="flex-1 min-w-0">
                      <p className={`text-sm font-semibold truncate ${isUnlocked ? "text-white" : "text-gray-500 dark:text-gray-400"}`}>
                        {achievement.achievementName}
                      </p>
                      <p className={`text-xs mt-0.5 ${isUnlocked ? "text-gray-300" : "text-gray-600"}`}>
                        {isUnlocked ? achievement.description : achievement.requirement}
                      </p>
                      {isUnlocked && earned && (
                        <p className="text-xs text-green-400 mt-1">
                          ✓ Earned {earned.earnedAt && !isNaN(new Date(earned.earnedAt).getTime()) ? new Date(earned.earnedAt).toLocaleDateString() : "—"}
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
    if (count === 0) return "#111827";
    const intensity = count / maxCount;
    if (intensity < 0.25) return "#1E3A5F";
    if (intensity < 0.5) return "#1D4ED8";
    if (intensity < 0.75) return "#2563EB";
    return "#3B82F6";
  };

  return (
    <div className="space-y-6">
      {/* Team stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {[
          { label: "Total Analysts", value: teamSummary.totalAnalysts, icon: <Users className="w-4 h-4" />, color: "text-blue-400" },
          { label: "Alerts Triaged", value: (teamSummary.totalAlertsTriaged ?? 0).toLocaleString(), icon: <Activity className="w-4 h-4" />, color: "text-green-400" },
          { label: "Offenses Resolved", value: (teamSummary.totalOffensesResolved ?? 0).toLocaleString(), icon: <CheckCircle className="w-4 h-4" />, color: "text-purple-400" },
          { label: "Team XP", value: formatNumber(teamSummary.totalScore ?? 0), icon: <Trophy className="w-4 h-4" />, color: "text-yellow-400" },
          { label: "Avg MTTR", value: formatMttr(teamSummary.avgMttr ?? 0), icon: <Clock className="w-4 h-4" />, color: "text-orange-400" },
          { label: "Avg FP Rate", value: `${teamSummary.avgFalsePositiveRate ?? 0}%`, icon: <AlertTriangle className="w-4 h-4" />, color: "text-red-400" },
          { label: "Threat Hunts", value: (teamSummary.totalThreatHunts ?? 0).toLocaleString(), icon: <Crosshair className="w-4 h-4" />, color: "text-cyan-400" },
          {
            label: "Top Performer",
            value: teamSummary.topPerformer?.displayName || "N/A",
            icon: <Star className="w-4 h-4" />,
            color: "text-yellow-400",
          },
        ].map(stat => (
          <div key={stat.label} className="p-3 rounded-lg bg-gray-800 border border-gray-700">
            <div className={`mb-1 ${stat.color}`}>{stat.icon}</div>
            <p className="text-lg font-bold text-white truncate">{stat.value}</p>
            <p className="text-xs text-gray-400">{stat.label}</p>
          </div>
        ))}
      </div>

      {/* Coverage heatmap */}
      <Card className="bg-gray-800/50 border-gray-700">
        <CardHeader className="pb-2">
          <CardTitle className="text-sm font-medium text-gray-300">Analyst Coverage Heatmap (7-Day)</CardTitle>
          <CardDescription className="text-xs text-gray-400">Number of active analysts per hour</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <div className="flex items-start gap-1 min-w-[600px]">
              {/* Hour axis label */}
              <div className="flex flex-col">
                <div className="h-5 w-8" />
                {hours.filter(h => h % 3 === 0).map(h => (
                  <div key={h} className="h-[calc(18px*3+2px*3)] flex items-start">
                    <span className="text-xs text-gray-500 dark:text-gray-400 w-7 text-right">{h}:00</span>
                  </div>
                ))}
              </div>
              {/* Day columns */}
              {days.map(day => (
                <div key={day} className="flex flex-col gap-0.5">
                  <div className="h-5 w-10 flex items-center justify-center">
                    <span className="text-xs text-gray-400">{day}</span>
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
            <div className="flex items-center gap-2 mt-3 text-xs text-gray-400">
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
        </CardContent>
      </Card>

      {/* Weaknesses */}
      {(teamSummary.weaknesses || []).length > 0 && (
        <Card className="bg-gray-800/50 border-gray-700">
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
                  <p className="text-sm text-gray-300">{w}</p>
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

export default function SOCMetrics() {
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

  const { data: teamSummary, isLoading: teamLoading } = useQuery<TeamSummary>({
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
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 text-gray-900 dark:text-white">
        <SIEMNavigation title="SOC Analyst Metrics & Gamification" />
        <div className="max-w-[1400px] mx-auto px-4 py-6">
          {/* Header */}
          <div className="mb-6">
            <div className="flex items-center gap-3 mb-1">
              <div className="p-2 rounded-lg bg-yellow-500/20 border border-yellow-500/30">
                <Trophy className="w-5 h-5 text-yellow-400" />
              </div>
              <h1 className="text-2xl font-bold text-gray-900 dark:text-white">SOC Analyst Metrics & Gamification</h1>
            </div>
            <p className="text-gray-500 dark:text-gray-400 ml-12">Track performance, earn achievements, and compete with your team</p>
          </div>

          {/* My stats hero card */}
          {myStatsError ? (
            <Card className="bg-gray-900 border-gray-700 mb-6">
              <CardContent className="pt-6 flex items-center justify-center h-32">
                <AlertTriangle className="w-6 h-6 text-red-400 mr-2" />
                <span className="text-gray-400">Failed to load your stats.</span>
              </CardContent>
            </Card>
          ) : meLoading ? (
            <Card className="bg-gray-900 border-gray-700 mb-6">
              <CardContent className="pt-6 flex items-center justify-center h-32">
                <Loader2 className="w-6 h-6 animate-spin text-yellow-400 mr-2" />
                <span className="text-gray-400">Loading your stats...</span>
              </CardContent>
            </Card>
          ) : (
            <MyStatsCard myStats={displayStats} />
          )}

          {/* Tabs */}
          <Tabs value={activeTab} onValueChange={setActiveTab}>
            <TabsList className="bg-gray-100 dark:bg-gray-800 border border-gray-200 dark:border-gray-700 mb-6">
              <TabsTrigger value="leaderboard" className="text-gray-700 dark:text-gray-300 data-[state=active]:bg-gray-700 data-[state=active]:text-white">
                <Trophy className="w-4 h-4 mr-2" />
                Leaderboard
              </TabsTrigger>
              <TabsTrigger value="mystats" className="text-gray-700 dark:text-gray-300 data-[state=active]:bg-gray-700 data-[state=active]:text-white">
                <BarChart3 className="w-4 h-4 mr-2" />
                My Stats
              </TabsTrigger>
              <TabsTrigger value="achievements" className="text-gray-700 dark:text-gray-300 data-[state=active]:bg-gray-700 data-[state=active]:text-white">
                <Award className="w-4 h-4 mr-2" />
                Achievements
              </TabsTrigger>
              <TabsTrigger value="team" className="text-gray-700 dark:text-gray-300 data-[state=active]:bg-gray-700 data-[state=active]:text-white">
                <Users className="w-4 h-4 mr-2" />
                Team Performance
              </TabsTrigger>
            </TabsList>

            <TabsContent value="leaderboard">
              <Card className="bg-gray-900 border-gray-700">
                <CardContent className="pt-6">
                  <LeaderboardTab myUserId={myUserId} />
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="mystats">
              <Card className="bg-gray-900 border-gray-700">
                <CardContent className="pt-6">
                  {meLoading ? (
                    <div className="flex items-center justify-center h-40 text-gray-400">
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
              <Card className="bg-gray-900 border-gray-700">
                <CardContent className="pt-6">
                  {achievementsLoading || earnedLoading ? (
                    <div className="flex items-center justify-center h-40 text-gray-400">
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
              <Card className="bg-gray-900 border-gray-700">
                <CardContent className="pt-6">
                  {teamLoading ? (
                    <div className="flex items-center justify-center h-40 text-gray-400">
                      <Loader2 className="w-5 h-5 animate-spin mr-2" />
                      Loading team data...
                    </div>
                  ) : teamSummary ? (
                    <TeamPerformanceTab teamSummary={teamSummary} />
                  ) : (
                    <div className="text-center py-12 text-gray-400">
                      <Users className="w-8 h-8 mx-auto mb-3 opacity-30" />
                      <p>No team data available</p>
                    </div>
                  )}
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </div>
      </div>
    </RoleGuard>
  );
}
