import { useState, useEffect, useMemo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useRole } from "@/hooks/useRole";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Progress } from "@/components/ui/progress";
import { useToast } from "@/hooks/use-toast";
import { useWebSocket } from "@/hooks/use-websocket";
import { apiJson, apiRequest, tenantHeaders } from "@/lib/queryClient";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { PageContainer } from "@/components/layout/PageContainer";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import {
  User,
  AlertTriangle,
  Shield,
  TrendingUp,
  Clock,
  MapPin,
  Monitor,
  Activity,
  Eye,
  Search,
  Loader2,
  Calendar,
  Laptop,
  Globe,
  BarChart2,
  Sparkles,
} from "lucide-react";
import { formatDate, formatDateTime, formatTime } from "@/lib/clock";

interface UserProfile {
  id: string;
  username: string;
  email: string;
  department: string;
  role: string;
  riskScore: number;
  riskLevel: string;
  riskFactors: any;
  behaviorBaselineComplete: boolean;
  normalLocations: string[];
  normalDevices: string[];
  normalApplications: string[];
  averageSessionDuration: number;
  lastActivityAt: string;
  lastLoginAt: string;
  lastAnomalyAt: string;
  anomalyCount30Days: number;
  isWatched: boolean;
  watchReason: string;
  createdAt: string;
  anomalies?: Anomaly[];
}

/** Estate-wide UEBA totals from GET /api/ueba/stats, counted in SQL.
 *  `watchedProfiles` / `newAnomalies` are -1 when the count could not be taken
 *  exactly — the UI renders a dash for that rather than a plausible-looking
 *  wrong number. */
interface UebaStats {
  totalProfiles: number;
  openAnomalies: number;
  byRiskLevel: { critical: number; high: number; medium: number; low: number; none: number };
  watchedProfiles: number;
  newAnomalies: number;
  highRiskProfiles: number;
}

interface Anomaly {
  id: string;
  userProfileId: string;
  anomalyType: string;
  anomalyCategory: string;
  severity: string;
  riskContribution: number;
  description: string;
  detectedAt: string;
  eventTimestamp: string;
  baselineDeviation: number;
  sourceIp: string;
  sourceLocation: string;
  deviceInfo: string;
  applicationAccessed: string;
  resourceAccessed: string;
  actionType: string;
  status: string;
  assignedTo: string;
  resolvedAt: string;
}

interface RiskRule {
  id: string;
  name: string;
  description: string;
  ruleCategory: string;
  isEnabled: boolean;
  isSystemRule: boolean;
  riskScoreImpact: number;
  anomalyType: string;
  anomalySeverity: string;
  triggerCount: number;
  lastTriggeredAt: string;
}

interface TimelineEntry {
  date: string;
  logs: number;
  anomalies: number;
  riskScore: number;
}

interface EntityTimelineData {
  entityId: string;
  timeline: TimelineEntry[];
  recentLogs: any[];
  anomalies: any[];
}

interface PeerComparisonData {
  userId: string;
  userScore: number;
  avgPeerScore: number;
  maxPeerScore: number;
  percentile: number;
  totalPeers: number;
}

const anomalyTypes = [
  { value: "impossible_travel", label: "Impossible Travel", icon: Globe },
  { value: "unusual_hours", label: "Unusual Hours", icon: Clock },
  { value: "excessive_access", label: "Excessive Data Access", icon: Activity },
  { value: "privilege_escalation", label: "Privilege Escalation", icon: TrendingUp },
  { value: "data_hoarding", label: "Data Hoarding", icon: Activity },
  { value: "new_device", label: "New Device", icon: Laptop },
  { value: "failed_auth_spike", label: "Failed Auth Spike", icon: AlertTriangle },
];

// ── Peer Comparison Widget ──────────────────────────────────────────────────
function PeerComparisonWidget({ userId, username }: { userId: string; username: string }) {
  const { data, isLoading } = useQuery<PeerComparisonData>({
    queryKey: ["/api/ueba/peer-comparison", userId],
    queryFn: async () => {
      const res = await apiRequest(`/api/ueba/peer-comparison/${encodeURIComponent(userId)}`, "GET");
      return res.json();
    },
    enabled: !!userId,
  });

  if (isLoading) {
    return (
      <Card>
        <CardContent className="p-4 flex items-center justify-center">
          <Loader2 className="h-4 w-4 animate-spin mr-2" />
          <span className="text-sm text-muted-foreground">Loading peer comparison...</span>
        </CardContent>
      </Card>
    );
  }

  if (!data) return null;

  const maxBar = Math.max(data.maxPeerScore, data.userScore, 100);

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <CardTitle className="text-base flex items-center gap-2">
            <BarChart2 className="h-4 w-4 text-blue-600" />
            Peer Comparison
          </CardTitle>
          {data.percentile > 90 && (
            <Badge className="bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300">
              High Risk — Top {100 - data.percentile}%
            </Badge>
          )}
        </div>
        <CardDescription className="text-xs">
          Compared against {data.totalPeers} peer{data.totalPeers !== 1 ? "s" : ""} in this tenant
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-3">
          <div>
            <div className="flex justify-between text-sm mb-1">
              <span className="font-medium">{username}</span>
              <span className="font-bold">{data.userScore}</span>
            </div>
            <div className="h-3 bg-muted rounded-full overflow-hidden">
              <div
                className={`h-full rounded-full transition-all ${
                  data.userScore >= 70 ? "bg-red-500" : data.userScore >= 30 ? "bg-yellow-500" : "bg-green-500"
                }`}
                style={{ width: `${(data.userScore / maxBar) * 100}%` }}
              />
            </div>
          </div>

          <div>
            <div className="flex justify-between text-sm mb-1">
              <span className="text-muted-foreground">Peer Average</span>
              <span>{data.avgPeerScore}</span>
            </div>
            <div className="h-3 bg-muted rounded-full overflow-hidden">
              <div
                className="h-full rounded-full bg-blue-400 transition-all"
                style={{ width: `${(data.avgPeerScore / maxBar) * 100}%` }}
              />
            </div>
          </div>

          <div>
            <div className="flex justify-between text-sm mb-1">
              <span className="text-muted-foreground">Peer Max</span>
              <span>{data.maxPeerScore}</span>
            </div>
            <div className="h-3 bg-muted rounded-full overflow-hidden">
              <div
                className="h-full rounded-full bg-muted-foreground/60 transition-all"
                style={{ width: `${(data.maxPeerScore / maxBar) * 100}%` }}
              />
            </div>
          </div>
        </div>

        <div className="pt-2 border-t text-xs text-muted-foreground">
          <span>Risk percentile: </span>
          <span className={`font-semibold ${data.percentile > 90 ? "text-red-600" : data.percentile > 70 ? "text-yellow-600" : "text-green-600"}`}>
            {data.percentile}th
          </span>
        </div>
      </CardContent>
    </Card>
  );
}

// ── Risk Score Sparkline Bar ────────────────────────────────────────────────
function RiskScoreBar({ score }: { score: number }) {
  const color =
    score >= 70 ? "bg-red-500" : score >= 30 ? "bg-yellow-500" : "bg-green-500";
  return (
    <div className="flex items-center gap-2">
      <div className="h-2 w-20 bg-muted rounded-full overflow-hidden">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${Math.min(score, 100)}%` }} />
      </div>
      <span className={`text-xs font-medium ${score >= 70 ? "text-red-600" : score >= 30 ? "text-yellow-600" : "text-green-600"}`}>
        {score?.toFixed(0) ?? 0}
      </span>
    </div>
  );
}

// ── Entity Timeline Tab ─────────────────────────────────────────────────────
function EntityTimelineTab() {
  const [entityInput, setEntityInput] = useState("");
  const [entityId, setEntityId] = useState("");
  const [days, setDays] = useState(30);

  const { data, isLoading, isFetching, isError: timelineError } = useQuery<EntityTimelineData>({
    queryKey: ["/api/ueba/entity-timeline", entityId, days],
    queryFn: async () => {
      const res = await apiRequest(
        `/api/ueba/entity-timeline/${encodeURIComponent(entityId)}?days=${days}`,
        "GET",
      );
      return res.json();
    },
    enabled: !!entityId,
  });

  const handleSearch = () => {
    const trimmed = entityInput.trim();
    if (trimmed) setEntityId(trimmed);
  };

  return (
    <div className="space-y-4">
      {/* Search controls */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Activity className="h-4 w-4 text-cyan-600" />
            Entity Risk Timeline
          </CardTitle>
          <CardDescription>
            Enter a username, IP address, or entity ID to view their risk history
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex items-center gap-3 flex-wrap">
            <div className="relative flex-1 min-w-[200px] max-w-md">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Username or IP address..."
                value={entityInput}
                onChange={(e) => setEntityInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleSearch()}
                className="pl-10"
              />
            </div>
            <Select value={String(days)} onValueChange={(v) => setDays(Number(v))}>
              <SelectTrigger className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="7">Last 7 days</SelectItem>
                <SelectItem value="14">Last 14 days</SelectItem>
                <SelectItem value="30">Last 30 days</SelectItem>
                <SelectItem value="90">Last 90 days</SelectItem>
              </SelectContent>
            </Select>
            <Button onClick={handleSearch} disabled={!entityInput.trim() || isLoading}>
              {isLoading || isFetching ? (
                <Loader2 className="h-4 w-4 animate-spin mr-2" />
              ) : (
                <Search className="h-4 w-4 mr-2" />
              )}
              Analyze
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* No entity selected */}
      {!entityId && (
        <Card>
          <CardContent className="p-12 text-center">
            <Activity className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
            <h3 className="text-lg font-medium mb-2">Enter an Entity to Analyze</h3>
            <p className="text-muted-foreground text-sm">
              Search for a username or IP address above to view their risk event timeline
            </p>
          </CardContent>
        </Card>
      )}

      {/* Loading */}
      {entityId && (isLoading || isFetching) && (
        <Card>
          <CardContent className="p-12 text-center">
            <Loader2 className="h-8 w-8 animate-spin mx-auto mb-4 text-cyan-600" />
            <p className="text-muted-foreground">Loading timeline for {entityId}...</p>
          </CardContent>
        </Card>
      )}

      {/* Error */}
      {entityId && timelineError && !isLoading && (
        <Card>
          <CardContent className="p-12 text-center text-red-500">
            <p>Failed to load entity timeline. Please try again.</p>
          </CardContent>
        </Card>
      )}

      {/* Results */}
      {data && !isLoading && (
        <>
          {/* Area chart */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base">
                Risk Score Timeline — <span className="font-mono text-cyan-600">{data.entityId}</span>
              </CardTitle>
              <CardDescription>
                {data.timeline.length} day(s) of activity data over the last {days} days
              </CardDescription>
            </CardHeader>
            <CardContent>
              {data.timeline.length === 0 ? (
                <div className="text-center py-8 text-muted-foreground">
                  <Shield className="h-8 w-8 mx-auto mb-2 text-green-600" />
                  <p>No risk events found for this entity in the selected period</p>
                </div>
              ) : (
                <ResponsiveContainer width="100%" height={220}>
                  <AreaChart data={data.timeline} margin={{ top: 10, right: 20, left: 0, bottom: 0 }}>
                    <defs>
                      <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3} />
                        <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="logGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.2} />
                        <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" className="opacity-30" />
                    <XAxis
                      dataKey="date"
                      tick={{ fontSize: 11 }}
                      tickFormatter={(v) => v.slice(5)}
                    />
                    <YAxis tick={{ fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{ fontSize: 12 }}
                      formatter={(value: number, name: string) => [
                        value,
                        name === "riskScore" ? "Risk Score" : name === "logs" ? "Log Events" : "Anomalies",
                      ]}
                      labelFormatter={(label) => `Date: ${label}`}
                    />
                    <Area
                      type="monotone"
                      dataKey="riskScore"
                      stroke="#ef4444"
                      fill="url(#riskGrad)"
                      strokeWidth={2}
                      name="riskScore"
                    />
                    <Area
                      type="monotone"
                      dataKey="logs"
                      stroke="#3b82f6"
                      fill="url(#logGrad)"
                      strokeWidth={1.5}
                      name="logs"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              )}
            </CardContent>
          </Card>

          {/* Recent anomalies table */}
          {data.anomalies.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-orange-600" />
                  Recent Anomalies
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  {data.anomalies.map((anom: any, idx: number) => (
                    <div key={anom.id || idx} className="flex items-center justify-between p-3 border rounded-lg text-sm">
                      <div className="flex items-center gap-3">
                        <AlertTriangle className={`h-4 w-4 ${
                          anom.severity === "critical" ? "text-red-600" :
                          anom.severity === "high" ? "text-orange-600" :
                          anom.severity === "medium" ? "text-yellow-600" : "text-green-600"
                        }`} />
                        <div>
                          <p className="font-medium">{anom.description || anom.anomalyType}</p>
                          <p className="text-xs text-muted-foreground">
                            {anom.anomalyType?.replace(/_/g, " ")} •{" "}
                            {formatDateTime(anom.detectedAt, "Unknown time")}
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {anom.riskContribution != null && (
                          <span className="text-xs text-muted-foreground">+{anom.riskContribution} pts</span>
                        )}
                        <Badge variant="outline" className={
                          anom.severity === "critical" ? "border-red-500 text-red-600" :
                          anom.severity === "high" ? "border-orange-500 text-orange-600" :
                          anom.severity === "medium" ? "border-yellow-500 text-yellow-600" :
                          "border-green-500 text-green-600"
                        }>{anom.severity}</Badge>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          {/* Recent log events */}
          {data.recentLogs.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <Monitor className="h-4 w-4 text-blue-600" />
                  Recent Log Events
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-1 max-h-64 overflow-y-auto">
                  {data.recentLogs.map((log: any, idx: number) => (
                    <div key={log.id ?? `${log.timestamp}-${idx}`} className="flex items-start gap-2 p-2 rounded border text-xs">
                      <span className={`shrink-0 font-mono px-1.5 py-0.5 rounded text-[10px] ${
                        log.level === "error" ? "bg-red-100 text-red-700" :
                        log.level === "warn" ? "bg-yellow-100 text-yellow-700" :
                        "bg-muted text-muted-foreground"
                      }`}>
                        {log.level?.toUpperCase() ?? "INFO"}
                      </span>
                      <span className="text-muted-foreground shrink-0">
                        {formatTime(log.timestamp, "")}
                      </span>
                      <span className="flex-1 font-mono truncate">{log.message}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}

export default function UebaPage({ embedded = false }: { embedded?: boolean }) {
  const [selectedUser, setSelectedUser] = useState<UserProfile | null>(null);
  const [riskLevelFilter, setRiskLevelFilter] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState("");
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { subscribe } = useWebSocket();
  // Anomaly triage/feedback/resolve/watch mutations all require analyst; reads are
  // viewer-accessible by design. The page has no RoleGuard, so a viewer sees the
  // action buttons and every click 403s — disable them for non-analysts (view stays).
  const { isAnalyst: canAct } = useRole();

  // Subscribe to real-time BLADE anomaly detections
  useEffect(() => {
    const unsubAnomaly = subscribe("ueba_anomalies", (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/anomalies"] });
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/user-profiles"] });
      // The server's `ueba_anomalies` broadcast payload is { count, detectors, timestamp }
      // (uebaEngine.ts) — an aggregate cycle summary, NOT a single anomaly. The old toast
      // read data.anomalyType / data.severity, which never exist on this payload, so it
      // always degraded to a bare "Anomaly Detected" with no detail. Reflect the real
      // count instead (mirrors the sibling threat_intel_match handler below).
      const n = Number(data?.count) || 0;
      toast({ title: "BLADE Anomaly Detection", description: n > 0 ? `${n} new anomal${n === 1 ? "y" : "ies"} detected` : "New anomaly detected" });
    });
    const unsubThreat = subscribe("threat_intel_match", (data: any) => {
      toast({ title: `Threat Intel Match`, description: `${data.matches || 0} IOC matches from ${data.feed || "feed"}` });
    });
    return () => { unsubAnomaly(); unsubThreat(); };
  }, [subscribe, queryClient, toast]);

  // The search box and the risk filter go to the server. The page used to
  // fetch the first 500 profiles (riskScore DESC) and search them in the
  // browser, so on a larger tenant the rest could not be found. The term is
  // debounced; the list pages by offset and reads X-Total-Count.
  const [profileSearch, setProfileSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setProfileSearch(searchQuery.trim()), 300);
    return () => clearTimeout(t);
  }, [searchQuery]);
  const USERS_PAGE = 50;
  const {
    data: profilePages, isLoading: usersLoading, fetchNextPage: fetchMoreUsers, hasNextPage: hasMoreUsers, isFetchingNextPage: isFetchingMoreUsers,
  } = useInfiniteQuery<{ items: UserProfile[]; total: number }>({
    queryKey: ["/api/ueba/user-profiles", riskLevelFilter, profileSearch],
    queryFn: async ({ pageParam }) => {
      const params = new URLSearchParams({ limit: String(USERS_PAGE), offset: String(pageParam) });
      if (riskLevelFilter && riskLevelFilter !== "all") params.set("riskLevel", riskLevelFilter);
      if (profileSearch) params.set("search", profileSearch);
      const res = await fetch(`/api/ueba/user-profiles?${params}`, { credentials: "include", headers: tenantHeaders() });
      if (!res.ok) throw new Error(`Failed to fetch user profiles: ${res.status}`);
      const data = await res.json();
      const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
      return { items: Array.isArray(data) ? data : [], total: Number.isFinite(total) ? total : 0 };
    },
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, p) => n + p.items.length, 0);
      return last.items.length === USERS_PAGE && loaded < last.total ? loaded : undefined;
    },
  });
  const userProfiles = useMemo(() => profilePages?.pages.flatMap((p) => p.items) ?? [], [profilePages]);
  const usersTotal = profilePages?.pages[0]?.total ?? userProfiles.length;

  const { data: anomaliesData = [], isError: anomaliesError } = useQuery<Anomaly[]>({
    queryKey: ["/api/ueba/anomalies"],
    refetchInterval: 30000,  // Auto-refresh every 30s for new detections
  });
  const anomalies = Array.isArray(anomaliesData) ? anomaliesData : [];

  const { data: uebaStats } = useQuery<UebaStats>({
    queryKey: ["/api/ueba/stats"],
    refetchInterval: 30000,
  });

  // The API can return up to 500 anomalies — rendering them all at once locks up
  // the tab. Window the list and reveal more on demand.
  const ANOMALIES_PAGE = 50;
  const [anomaliesShown, setAnomaliesShown] = useState(ANOMALIES_PAGE);
  useEffect(() => {
    setAnomaliesShown(ANOMALIES_PAGE);
  }, [anomaliesData]);

  const { data: riskRulesData = [] } = useQuery<RiskRule[]>({
    queryKey: ["/api/ueba/risk-rules"],
  });
  const riskRules = Array.isArray(riskRulesData) ? riskRulesData : [];

  // BLADE engine detector stats
  const { data: bladeStats } = useQuery<any>({
    queryKey: ["/api/blade/detectors"],
  });

  const { data: userDetails } = useQuery<UserProfile>({
    queryKey: ["/api/ueba/user-profiles", selectedUser?.id],
    queryFn: async () => {
      const res = await fetch(`/api/ueba/user-profiles/${selectedUser?.id}`, { credentials: "include", headers: tenantHeaders() });
      return res.json();
    },
    enabled: !!selectedUser?.id,
  });

  // The detail panel renders the FRESHEST copy of the selected profile. `selectedUser`
  // is the list card the analyst clicked — a snapshot — and it used to be what the
  // header, the Watch/Stop Watching button and the stat tiles read. A PATCH that
  // flipped is_watched refreshed the list and this details query, but nothing read the
  // details for anything except the anomaly list, so the button kept its old label
  // until the analyst clicked another card and came back. Prefer the details response
  // when it is for the same profile; fall back to the snapshot until it lands (or when
  // the response is an error body with no id).
  const shownUser: UserProfile | null = selectedUser
    ? (userDetails?.id === selectedUser.id ? { ...selectedUser, ...userDetails } : selectedUser)
    : null;

  const updateAnomalyMutation = useMutation({
    mutationFn: async ({ id, status }: { id: string; status: string }) =>
      apiJson(`/api/ueba/anomalies/${id}`, "PATCH", { status }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/anomalies"] });
      toast({ title: "Anomaly status updated" });
    },
    onError: (e: any) => {
      toast({ title: "Failed to update anomaly", description: e?.message, variant: "destructive" });
    },
  });

  // AI triage results, keyed by anomaly id, rendered inline under each anomaly.
  const [triageById, setTriageById] = useState<Record<string, any>>({});
  const triageMutation = useMutation({
    mutationFn: async (id: string) => apiJson<any>(`/api/ueba/anomalies/${id}/triage`, "POST"),
    onSuccess: (data: any, id: string) => {
      setTriageById((m) => ({ ...m, [id]: data }));
      if (!data?.available) toast({ title: "AI triage unavailable", description: "Assign a model to the 'anomaly_detection' task in AI Tasks settings.", variant: "destructive" });
    },
    onError: (e: any) => toast({ title: "Triage failed", description: e?.message, variant: "destructive" }),
  });

  // Verdict feedback — updates status AND teaches the per-tenant AI triage model.
  const feedbackMutation = useMutation({
    mutationFn: async ({ id, verdict }: { id: string; verdict: "confirmed" | "false_positive" }) =>
      apiJson(`/api/ueba/anomalies/${id}/feedback`, "POST", { verdict }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/anomalies"] });
      toast({ title: "Recorded — BLADE AI will learn from this verdict" });
    },
    onError: (e: any) => toast({ title: "Failed to record verdict", description: e?.message, variant: "destructive" }),
  });

  const watchUserMutation = useMutation({
    mutationFn: async ({ id, isWatched, reason }: { id: string; isWatched: boolean; reason?: string }) =>
      apiJson<UserProfile>(`/api/ueba/user-profiles/${id}`, "PATCH", { isWatched, watchReason: reason }),
    onSuccess: (updated) => {
      // The route answers with the updated row. Apply it to the snapshot the panel
      // falls back to and to the details cache, so the button flips on the click —
      // the invalidation below re-fetches the list and the details behind it.
      if (updated?.id) {
        setSelectedUser((prev) => (prev && prev.id === updated.id ? { ...prev, ...updated } : prev));
        queryClient.setQueryData(["/api/ueba/user-profiles", updated.id], (old: UserProfile | undefined) => (old ? { ...old, ...updated } : old));
      }
      queryClient.invalidateQueries({ queryKey: ["/api/ueba/user-profiles"] });
      toast({ title: updated?.isWatched ? `Now watching ${updated.username}` : `Stopped watching ${updated?.username ?? "user"}` });
    },
    onError: (e: any) => {
      toast({ title: "Failed to update watch status", description: e?.message, variant: "destructive" });
    },
  });

  const getRiskColor = (riskLevel: string) => {
    switch (riskLevel) {
      case "critical": return "text-red-600 bg-red-100 dark:bg-red-900/20";
      case "high": return "text-orange-600 bg-orange-100 dark:bg-orange-900/20";
      case "medium": return "text-yellow-600 bg-yellow-100 dark:bg-yellow-900/20";
      case "low": return "text-green-600 bg-green-100 dark:bg-green-900/20";
      default: return "text-muted-foreground bg-muted";
    }
  };

  const getRiskProgressColor = (score: number) => {
    if (score >= 80) return "bg-red-500";
    if (score >= 60) return "bg-orange-500";
    if (score >= 40) return "bg-yellow-500";
    return "bg-green-500";
  };

  // The server did the searching and the risk filtering; these are its rows,
  // one page at a time (each renders as a heavy Card, so 50 per fetch).
  const filteredUsers = userProfiles;

  // These four headline cards are estate-wide totals and must NOT be folded over
  // `userProfiles` / `anomalies` — those lists are capped (500 profiles ordered
  // riskScore DESC, 200 anomalies). Folding them made "Monitored Users" top out
  // at 500 and, worse, biased "High Risk Users" upward: the loaded page IS the
  // highest-risk profiles, so on a >500-user tenant nearly all of them counted
  // as high risk. /api/ueba/stats has counted these in SQL since that skew was
  // first found; this page simply never consumed it. A dash is shown rather than
  // a wrong number if the count is unavailable.
  const highRiskUsers = uebaStats?.highRiskProfiles;
  const newAnomalies = uebaStats && uebaStats.newAnomalies >= 0 ? uebaStats.newAnomalies : undefined;
  const watchedUsers = uebaStats && uebaStats.watchedProfiles >= 0 ? uebaStats.watchedProfiles : undefined;
  const activeRules = riskRules.filter(r => r.isEnabled).length;

  return (
    <div>
      <EmbeddableHeader embedded={embedded}
        title="User Behavior Analytics"
        icon={User}
        backTo="/"
      />

      <PageContainer>
        {!embedded && (<div className="flex items-center justify-between mb-6">
          <div>
            <h2 className="text-2xl font-bold">User & Entity Behavior Analytics (UEBA)</h2>
            <p className="text-muted-foreground">Detect insider threats and anomalous user behavior</p>
          </div>
        </div>)}

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <User className="h-5 w-5 text-blue-600" />
                <div>
                  <p className="text-2xl font-bold">{uebaStats?.totalProfiles ?? "—"}</p>
                  <p className="text-sm text-muted-foreground">Monitored Users</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-5 w-5 text-red-600" />
                <div>
                  <p className="text-2xl font-bold">{highRiskUsers ?? "—"}</p>
                  <p className="text-sm text-muted-foreground">High Risk Users</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <Activity className="h-5 w-5 text-orange-600" />
                <div>
                  <p className="text-2xl font-bold">{newAnomalies ?? "—"}</p>
                  <p className="text-sm text-muted-foreground">New Anomalies</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <Eye className="h-5 w-5 text-purple-600" />
                <div>
                  <p className="text-2xl font-bold">{watchedUsers ?? "—"}</p>
                  <p className="text-sm text-muted-foreground">Watched Users</p>
                </div>
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center gap-2">
                <Shield className="h-5 w-5 text-cyan-600" />
                <div>
                  <p className="text-2xl font-bold">{bladeStats?.totalDetectors || 0}</p>
                  <p className="text-sm text-muted-foreground">BLADE Detectors ({bladeStats?.tactics || 0} tactics)</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        <Tabs defaultValue="users" className="space-y-4">
          <TabsList>
            <TabsTrigger value="users">User Profiles</TabsTrigger>
            <TabsTrigger value="anomalies">Anomalies</TabsTrigger>
            <TabsTrigger value="rules">Risk Rules</TabsTrigger>
            <TabsTrigger value="timeline">Entity Timeline</TabsTrigger>
            <TabsTrigger value="blade">BLADE Detectors</TabsTrigger>
          </TabsList>

          <TabsContent value="users" className="space-y-4">
            <div className="flex items-center gap-4 mb-4">
              <div className="relative flex-1 max-w-md">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search users..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-10"
                />
              </div>
              <Select value={riskLevelFilter} onValueChange={setRiskLevelFilter}>
                <SelectTrigger className="w-40">
                  <SelectValue placeholder="All Risk Levels" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Levels</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-1 space-y-4 max-h-[600px] overflow-y-auto">
                {usersLoading ? (
                  <div className="flex items-center justify-center py-12">
                    <Loader2 className="h-6 w-6 animate-spin" />
                  </div>
                ) : filteredUsers.length === 0 ? (
                  <Card>
                    <CardContent className="p-8 text-center">
                      <User className="h-8 w-8 mx-auto text-muted-foreground mb-2" />
                      <p className="text-muted-foreground">No users found</p>
                    </CardContent>
                  </Card>
                ) : (
                  <>
                  {usersTotal > filteredUsers.length && (
                    <p className="text-xs text-muted-foreground" data-testid="users-shown-of-total">
                      Showing {filteredUsers.length} of {usersTotal} profiles
                    </p>
                  )}
                  {filteredUsers.map((user) => (
                    <Card
                      key={user.id}
                      className={`cursor-pointer transition-colors ${
                        selectedUser?.id === user.id
                          ? "border-blue-500 bg-blue-50 dark:bg-blue-900/20"
                          : "hover:bg-muted/50"
                      }`}
                      onClick={() => setSelectedUser(user)}
                    >
                      <CardContent className="p-4">
                        <div className="flex items-center justify-between mb-2">
                          <div className="flex items-center gap-3">
                            <div className={`p-2 rounded-full ${getRiskColor(user.riskLevel)}`}>
                              <User className="h-4 w-4" />
                            </div>
                            <div>
                              <p className="font-medium">{user.username}</p>
                              <p className="text-xs text-muted-foreground">{user.department || "No department"}</p>
                            </div>
                          </div>
                          {user.isWatched && (
                            <Eye className="h-4 w-4 text-purple-600" />
                          )}
                        </div>
                        <div className="space-y-2">
                          <div className="flex items-center justify-between text-sm">
                            <span>Risk Score</span>
                            <span className="font-medium">{(user.riskScore ?? 0).toFixed(0)}%</span>
                          </div>
                          {/* Risk score sparkline/color bar */}
                          <RiskScoreBar score={user.riskScore || 0} />
                          <div className="flex items-center justify-between text-xs text-muted-foreground">
                            <span>{user.anomalyCount30Days || 0} anomalies (30d)</span>
                            <Badge variant="outline" className={getRiskColor(user.riskLevel)}>
                              {user.riskLevel}
                            </Badge>
                          </div>
                        </div>
                      </CardContent>
                    </Card>
                  ))}
                  {hasMoreUsers && (
                    <div className="text-center pt-2">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => void fetchMoreUsers()}
                        disabled={isFetchingMoreUsers}
                        data-testid="button-load-more-users">
                        {isFetchingMoreUsers ? "Loading…" : `Load ${Math.min(USERS_PAGE, usersTotal - filteredUsers.length)} more (${usersTotal - filteredUsers.length} on the server)`}
                      </Button>
                    </div>
                  )}
                  </>
                )}
              </div>

              <div className="lg:col-span-2">
                {shownUser ? (
                  <div className="space-y-4">
                    <Card>
                      <CardHeader>
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-4">
                            <div className={`p-4 rounded-full ${getRiskColor(shownUser.riskLevel)}`}>
                              <User className="h-8 w-8" />
                            </div>
                            <div>
                              <CardTitle>{shownUser.username}</CardTitle>
                              <CardDescription>{shownUser.email}</CardDescription>
                            </div>
                          </div>
                          <Button
                            variant={shownUser.isWatched ? "destructive" : "outline"}
                            onClick={() => watchUserMutation.mutate({
                              id: shownUser.id,
                              isWatched: !shownUser.isWatched,
                              reason: "Manual watch"
                            })}
                           disabled={!canAct || watchUserMutation.isPending}>
                            <Eye className="h-4 w-4 mr-2" />
                            {shownUser.isWatched ? "Stop Watching" : "Watch User"}
                          </Button>
                        </div>
                      </CardHeader>
                      <CardContent>
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                          <div className="text-center p-3 bg-muted rounded-lg">
                            <p className="text-2xl font-bold">{( shownUser.riskScore ?? 0).toFixed(0)}</p>
                            <p className="text-xs text-muted-foreground">Risk Score</p>
                          </div>
                          <div className="text-center p-3 bg-muted rounded-lg">
                            <p className="text-2xl font-bold">{shownUser.anomalyCount30Days || 0}</p>
                            <p className="text-xs text-muted-foreground">Anomalies (30d)</p>
                          </div>
                          <div className="text-center p-3 bg-muted rounded-lg">
                            <p className="text-2xl font-bold">{shownUser.normalDevices?.length || 0}</p>
                            <p className="text-xs text-muted-foreground">Known Devices</p>
                          </div>
                          <div className="text-center p-3 bg-muted rounded-lg">
                            <p className="text-2xl font-bold">{shownUser.normalLocations?.length || 0}</p>
                            <p className="text-xs text-muted-foreground">Known Locations</p>
                          </div>
                        </div>

                        <div className="grid grid-cols-2 gap-4 text-sm">
                          <div>
                            <p className="text-muted-foreground mb-1">Department</p>
                            <p className="font-medium">{shownUser.department || "Not specified"}</p>
                          </div>
                          <div>
                            <p className="text-muted-foreground mb-1">Role</p>
                            <p className="font-medium">{shownUser.role || "Not specified"}</p>
                          </div>
                          <div>
                            <p className="text-muted-foreground mb-1">Last Login</p>
                            <p className="font-medium">
                              {shownUser.lastLoginAt && !isNaN(new Date(shownUser.lastLoginAt).getTime())
                                ? formatDateTime(shownUser.lastLoginAt)
                                : "Never"}
                            </p>
                          </div>
                          <div>
                            <p className="text-muted-foreground mb-1">Last Anomaly</p>
                            <p className="font-medium">
                              {shownUser.lastAnomalyAt && !isNaN(new Date(shownUser.lastAnomalyAt).getTime())
                                ? formatDateTime(shownUser.lastAnomalyAt)
                                : "None"}
                            </p>
                          </div>
                        </div>
                      </CardContent>
                    </Card>

                    {/* Peer Comparison widget for selected user */}
                    {shownUser.id && (
                      <PeerComparisonWidget userId={shownUser.id} username={shownUser.username} />
                    )}

                    <Card>
                      <CardHeader>
                        <CardTitle className="text-base">Recent Anomalies</CardTitle>
                      </CardHeader>
                      <CardContent>
                        {(userDetails?.anomalies || []).length === 0 ? (
                          <div className="text-center py-6 text-muted-foreground">
                            <Shield className="h-8 w-8 mx-auto mb-2 text-green-600" />
                            <p>No anomalies detected for this user</p>
                          </div>
                        ) : (
                          <div className="space-y-3">
                            {(userDetails?.anomalies || []).slice(0, 5).map((anomaly) => (
                              <div key={anomaly.id} className="flex items-center justify-between p-3 border rounded-lg">
                                <div className="flex items-center gap-3">
                                  <AlertTriangle className={`h-5 w-5 ${
                                    anomaly.severity === "critical" ? "text-red-600" :
                                    anomaly.severity === "high" ? "text-orange-600" :
                                    anomaly.severity === "medium" ? "text-yellow-600" : "text-green-600"
                                  }`} />
                                  <div>
                                    <p className="font-medium text-sm">{anomaly.description}</p>
                                    <p className="text-xs text-muted-foreground">
                                      {anomaly.anomalyType.replace(/_/g, " ")} • {formatDateTime(anomaly.detectedAt)}
                                    </p>
                                  </div>
                                </div>
                                <Badge className={getRiskColor(anomaly.severity)}>{anomaly.severity}</Badge>
                              </div>
                            ))}
                          </div>
                        )}
                      </CardContent>
                    </Card>
                  </div>
                ) : (
                  <Card>
                    <CardContent className="p-12 text-center">
                      <User className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                      <h3 className="text-lg font-medium mb-2">Select a User</h3>
                      <p className="text-muted-foreground">Choose a user from the list to view their behavior profile and anomalies</p>
                    </CardContent>
                  </Card>
                )}
              </div>
            </div>
          </TabsContent>

          <TabsContent value="anomalies" className="space-y-4">
            <BladeNaturalLanguageSearch />
            <Card>
              <CardHeader>
                <CardTitle>Recent Anomalies</CardTitle>
                <CardDescription>Behavioral anomalies detected across all monitored users</CardDescription>
              </CardHeader>
              <CardContent>
                {anomaliesError ? (
                  <div className="text-center py-12 text-muted-foreground">
                    <AlertTriangle className="h-12 w-12 mx-auto mb-4 text-red-500" />
                    <h3 className="text-lg font-medium mb-2 text-red-500">Couldn't load anomalies</h3>
                    <p>This is a load error, not an all-clear — anomaly detection status is unknown. Please retry.</p>
                  </div>
                ) : anomalies.length === 0 ? (
                  <div className="text-center py-12 text-muted-foreground">
                    <Shield className="h-12 w-12 mx-auto mb-4 text-green-600" />
                    <h3 className="text-lg font-medium mb-2">No Anomalies Detected</h3>
                    <p>All user behavior appears normal</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {anomalies.slice(0, anomaliesShown).map((anomaly) => (
                      <div key={anomaly.id} className="flex items-start justify-between p-4 border rounded-lg">
                        <div className="flex items-start gap-4">
                          <AlertTriangle className={`h-6 w-6 mt-1 ${
                            anomaly.severity === "critical" ? "text-red-600" :
                            anomaly.severity === "high" ? "text-orange-600" :
                            anomaly.severity === "medium" ? "text-yellow-600" : "text-green-600"
                          }`} />
                          <div>
                            <div className="flex items-center gap-2 mb-1">
                              <Badge variant="outline">{anomaly.anomalyType.replace(/_/g, " ")}</Badge>
                              <Badge className={getRiskColor(anomaly.severity)}>{anomaly.severity}</Badge>
                              <Badge variant="secondary">{anomaly.status}</Badge>
                            </div>
                            <p className="font-medium">{anomaly.description}</p>
                            <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                              {anomaly.sourceIp && <span>IP: {anomaly.sourceIp}</span>}
                              {anomaly.sourceLocation && (
                                <span className="flex items-center gap-1">
                                  <MapPin className="h-3 w-3" />
                                  {anomaly.sourceLocation}
                                </span>
                              )}
                              {anomaly.deviceInfo && (
                                <span className="flex items-center gap-1">
                                  <Monitor className="h-3 w-3" />
                                  {anomaly.deviceInfo}
                                </span>
                              )}
                              <span className="flex items-center gap-1">
                                <Calendar className="h-3 w-3" />
                                {formatDateTime(anomaly.detectedAt)}
                              </span>
                            </div>
                            {/* AI triage result (BLADE AI — model assigned to the
                                anomaly_detection task) */}
                            {triageById[anomaly.id]?.available && (
                              <div className="mt-3 rounded-md border border-blue-200 dark:border-blue-900 bg-blue-50 dark:bg-blue-950/40 p-3 text-sm" data-testid="ai-triage">
                                <div className="flex items-center gap-2 mb-1 font-medium text-blue-800 dark:text-blue-300">
                                  <Sparkles className="h-4 w-4" />
                                  AI triage: {String(triageById[anomaly.id].triage?.verdict || "").replace(/_/g, " ")}
                                  <Badge variant="outline">threat {Math.round((triageById[anomaly.id].triage?.threatLikelihood ?? 0) * 100)}%</Badge>
                                  <Badge variant="outline">false-positive {Math.round((triageById[anomaly.id].triage?.falsePositiveLikelihood ?? 0) * 100)}%</Badge>
                                </div>
                                <p className="text-foreground/80">{triageById[anomaly.id].triage?.explanation}</p>
                                {(triageById[anomaly.id].triage?.recommendations ?? []).length > 0 && (
                                  <ul className="list-disc ml-5 mt-1 text-muted-foreground">
                                    {triageById[anomaly.id].triage.recommendations.map((r: string, i: number) => <li key={i}>{r}</li>)}
                                  </ul>
                                )}
                              </div>
                            )}
                          </div>
                        </div>
                        <div className="flex gap-2">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => triageMutation.mutate(anomaly.id)}
                            disabled={!canAct || (triageMutation.isPending && triageMutation.variables === anomaly.id)}
                            data-testid="ai-triage-btn">
                            <Sparkles className="h-4 w-4 mr-1" /> AI Triage
                          </Button>
                          {anomaly.status === "new" && (
                            <>
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "investigating" })}
                               disabled={!canAct || (updateAnomalyMutation.isPending && updateAnomalyMutation.variables?.id === anomaly.id)}>
                                Investigate
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => feedbackMutation.mutate({ id: anomaly.id, verdict: "false_positive" })}
                               disabled={!canAct || (feedbackMutation.isPending && feedbackMutation.variables?.id === anomaly.id)}>
                                False Positive
                              </Button>
                            </>
                          )}
                          {anomaly.status === "investigating" && (
                            <>
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => feedbackMutation.mutate({ id: anomaly.id, verdict: "confirmed" })}
                               disabled={!canAct || (feedbackMutation.isPending && feedbackMutation.variables?.id === anomaly.id)}>
                                Confirm
                              </Button>
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "resolved" })}
                               disabled={!canAct || (updateAnomalyMutation.isPending && updateAnomalyMutation.variables?.id === anomaly.id)}>
                                Resolve
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => feedbackMutation.mutate({ id: anomaly.id, verdict: "false_positive" })}
                               disabled={!canAct || (feedbackMutation.isPending && feedbackMutation.variables?.id === anomaly.id)}>
                                False Positive
                              </Button>
                            </>
                          )}
                          {anomaly.status === "confirmed" && (
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => updateAnomalyMutation.mutate({ id: anomaly.id, status: "resolved" })}
                             disabled={!canAct || (updateAnomalyMutation.isPending && updateAnomalyMutation.variables?.id === anomaly.id)}>
                              Resolve
                            </Button>
                          )}
                        </div>
                      </div>
                    ))}
                    {anomalies.length > anomaliesShown && (
                      <div className="text-center pt-2">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => setAnomaliesShown((n) => n + ANOMALIES_PAGE)}
                          data-testid="show-more-anomalies">
                          Show more ({anomalies.length - anomaliesShown} remaining)
                        </Button>
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="rules" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>Risk Detection Rules</CardTitle>
                <CardDescription>Rules that trigger anomaly detection and risk score adjustments</CardDescription>
              </CardHeader>
              <CardContent>
                {riskRules.length === 0 ? (
                  <div className="text-center py-12 text-muted-foreground">
                    <Shield className="h-12 w-12 mx-auto mb-4" />
                    <h3 className="text-lg font-medium mb-2">No Risk Rules Configured</h3>
                    <p>Add rules to detect specific user behavior patterns</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {riskRules.map((rule) => (
                      <div key={rule.id} className="flex items-center justify-between p-4 border rounded-lg">
                        <div>
                          <div className="flex items-center gap-2 mb-1">
                            <h3 className="font-medium">{rule.name}</h3>
                            {rule.isSystemRule && <Badge variant="secondary">System</Badge>}
                            <Badge variant="outline">{rule.ruleCategory}</Badge>
                          </div>
                          <p className="text-sm text-muted-foreground">{rule.description}</p>
                          <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                            <span>Impact: +{rule.riskScoreImpact} points</span>
                            <span>Triggered: {rule.triggerCount || 0} times</span>
                            {rule.lastTriggeredAt && !isNaN(new Date(rule.lastTriggeredAt).getTime()) && (
                              <span>Last: {formatDate(rule.lastTriggeredAt)}</span>
                            )}
                          </div>
                        </div>
                        <Badge className={rule.isEnabled ? "bg-green-100 text-green-800" : "bg-muted text-muted-foreground"}>
                          {rule.isEnabled ? "Enabled" : "Disabled"}
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* New Entity Timeline Tab */}
          <TabsContent value="timeline" className="space-y-4">
            <EntityTimelineTab />
          </TabsContent>

          <TabsContent value="blade" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle>BLADE — Behavioral Learning & Anomaly Detection Engine</CardTitle>
                <CardDescription>
                  {bladeStats?.totalDetectors || 0} detectors across {bladeStats?.tactics || 0} MITRE ATT&CK tactics.
                  Cycle: every {bladeStats?.config?.cycleIntervalSeconds || 300}s.
                  Baseline window: {bladeStats?.config?.baselineWindowDays || 14} days.
                  Anomaly threshold: z&ge;{bladeStats?.config?.anomalyZScoreThreshold || 2.5}.
                </CardDescription>
              </CardHeader>
              <CardContent>
                {bladeStats?.detectorsByTactic?.length > 0 ? (
                  <div className="space-y-4">
                    {bladeStats.detectorsByTactic.map((group: any) => (
                      <div key={group.tactic} className="border rounded-lg p-3">
                        <h4 className="font-semibold text-sm mb-2 flex items-center gap-2">
                          <Shield className="h-4 w-4 text-cyan-600" />
                          {group.tactic}
                          <span className="text-xs text-muted-foreground font-normal">({group.detectors.length} {group.detectors.length === 1 ? 'detector' : 'detectors'})</span>
                        </h4>
                        <div className="flex flex-wrap gap-2">
                          {group.detectors.map((d: string) => (
                            <span key={d} className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-cyan-100 text-cyan-800 dark:bg-cyan-900 dark:text-cyan-200">
                              {d.replace(/_/g, " ")}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-center py-8 text-muted-foreground">
                    <Shield className="h-8 w-8 mx-auto mb-2" />
                    <p>BLADE detector information unavailable</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </PageContainer>
    </div>
  );
}
// ══════════════════════════════════════════════════════════════════════════════
// BLADE NATURAL LANGUAGE SEARCH — Ask questions about behavioral anomalies
// ══════════════════════════════════════════════════════════════════════════════
function BladeNaturalLanguageSearch() {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<any>(null);
  const [isSearching, setIsSearching] = useState(false);
  const { toast } = useToast();

  const suggestions = [
    "Show me BLADE anomalies in the last hour",
    "Critical anomalies this week",
    "Brute force attempts today",
    "Lateral movement last 24h",
    "Privilege escalation anomalies",
    "Beaconing activity last 7 days",
  ];

  const runSearch = async (q: string) => {
    if (!q.trim()) return;
    setIsSearching(true);
    try {
      const res = await apiRequest("/api/logs/ai-search", "POST", {
        query: q.includes("anomal") || q.includes("BLADE") || q.includes("blade") ? q : `${q} BLADE anomalies`,
      });
      const data = await res.json();
      setResults(data);
    } catch (e: any) {
      toast({ title: "Search failed", description: e?.message || 'Operation failed', variant: "destructive" });
    } finally {
      setIsSearching(false);
    }
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <Card className="border-purple-500/40 bg-purple-50/30 dark:bg-purple-900/10">
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Search className="h-4 w-4 text-purple-600" />
            Ask BLADE in natural language
          </CardTitle>
          <CardDescription className="text-xs">
            No syntax required. Uses ExQL engine under the hood.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex gap-2">
            <Input
              placeholder='e.g. "lateral movement attempts last hour"'
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && runSearch(query)}
              className="flex-1"
              data-testid="blade-nl-search"
            />
            <Button
              onClick={() => runSearch(query)}
              disabled={isSearching || !query.trim()}
              data-testid="btn-blade-search"
            >
              {isSearching ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
            </Button>
          </div>

          {!results && (
            <div className="flex flex-wrap gap-1.5">
              {suggestions.map((s) => (
                <button
                  key={s}
                  onClick={() => { setQuery(s); runSearch(s); }}
                  className="text-[11px] px-2 py-1 rounded-full bg-purple-100 dark:bg-purple-900/30 text-purple-700 dark:text-purple-300 hover:bg-purple-200 dark:hover:bg-purple-900/50"
                >
                  {s}
                </button>
              ))}
            </div>
          )}

          {results && (
            <div className="border-t pt-3 space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-sm flex-wrap">
                  <Badge>{results.resultCount || 0} results</Badge>
                  {results.exqlQuery && (
                    <code className="text-[10px] bg-muted px-2 py-0.5 rounded font-mono">{results.exqlQuery}</code>
                  )}
                  {/* The route says how the question was read and whether the
                      answer is reliable; this card used to show neither
                      (2026-10-12). */}
                  {results.naturalLanguage && results.queryOrigin === "heuristic" && (
                    <span className="text-[10px] text-amber-700 dark:text-amber-300" data-testid="blade-nl-fallback" title={Array.isArray(results.aiRejectedBecause) ? results.aiRejectedBecause.join("\n") : undefined}>
                      {results.aiFallbackReason === "model-rejected"
                        ? "model answer rejected — built-in translation ran"
                        : "no model answered — built-in translation ran"}
                    </span>
                  )}
                  {Array.isArray(results.warnings) && results.warnings.length > 0 && (
                    <span className="text-[10px] text-amber-700 dark:text-amber-300" title={results.warnings.join("\n")}>{results.warnings[0]}</span>
                  )}
                </div>
                <Button variant="ghost" size="sm" onClick={() => { setResults(null); setQuery(""); }}>
                  Clear
                </Button>
              </div>
              {Array.isArray(results.rows) && results.rows.length > 0 ? (
                <div className="max-h-64 overflow-y-auto space-y-1">
                  {results.rows.slice(0, 25).map((row: any, i: number) => (
                    <div key={row.id ?? i} className="text-xs p-2 bg-background rounded border">
                      <pre className="font-mono whitespace-pre-wrap">{JSON.stringify(row, null, 2).substring(0, 300)}</pre>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  {typeof results.exqlQuery === "string" && !/^blade:anomalies\b/i.test(results.exqlQuery)
                    ? "No matching events. The query ran against the logs, not the BLADE anomaly store — ask for \"anomalies\" to search detections."
                    : "No matching anomalies."}
                </p>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </RoleGuard>
  );
}
