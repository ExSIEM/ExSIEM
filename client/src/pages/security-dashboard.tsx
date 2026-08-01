import { useQuery, useMutation } from "@tanstack/react-query";
import { RoleGuard } from "@/components/RoleGuard";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiRequest, queryClient } from "@/lib/queryClient";
import {
  Shield,
  ShieldAlert,
  Monitor,
  LogIn,
  AlertTriangle,
  Trash2,
  RefreshCw,
} from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from "recharts";

interface DashboardSummary {
  last24Hours: {
    loginSuccesses: number;
    loginFailures: number;
    totalSecurityEvents: number;
    criticalEvents: number;
  };
  suspiciousLogins: Array<{
    id?: string;
    ipAddress?: string;
    userAgent?: string;
    reason?: string;
    timestamp?: string;
    username?: string;
  }>;
  recentCriticalEvents: Array<{
    id?: string;
    type?: string;
    message?: string;
    severity?: string;
    timestamp?: string;
    source?: string;
  }>;
  eventSummary: Array<{
    type: string;
    count: number;
    severity?: string;
  }>;
}

interface ActiveSession {
  id: string;
  sessionId: string;
  userId: string;
  tenantId: string;
  ipAddress: string;
  userAgent: string;
  deviceInfo: string;
  lastSeenAt: string;
  revokedAt: string | null;
  createdAt: string;
  isCurrent: boolean;
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22d3ee",
  info: "#3b82f6",
};

function getSeverityColor(severity?: string): string {
  return SEVERITY_COLORS[severity?.toLowerCase() || "info"] || "#3b82f6";
}

function parseDevice(userAgent?: string, deviceInfo?: string): string {
  if (deviceInfo) return deviceInfo;
  if (!userAgent) return "Unknown Device";
  if (userAgent.includes("Chrome")) return "Chrome Browser";
  if (userAgent.includes("Firefox")) return "Firefox Browser";
  if (userAgent.includes("Safari")) return "Safari Browser";
  if (userAgent.includes("Edge")) return "Edge Browser";
  return "Unknown Browser";
}

function timeAgo(timestamp?: string): string {
  if (!timestamp) return "N/A";
  const diff = Date.now() - new Date(timestamp).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "Just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export default function SecurityDashboard() {
  const { toast } = useToast();

  const {
    data: summary,
    isLoading: summaryLoading,
    isError: summaryError,
    refetch: refetchSummary,
  } = useQuery<DashboardSummary>({
    queryKey: ["/api/security/dashboard-summary"],
    refetchInterval: 30000,
  });

  const {
    data: sessions,
    isLoading: sessionsLoading,
    isError: sessionsError,
    refetch: refetchSessions,
  } = useQuery<ActiveSession[]>({
    queryKey: ["/api/security/sessions/active"],
    refetchInterval: 30000,
  });

  const revokeMutation = useMutation({
    mutationFn: async (sessionId: string) => {
      await apiRequest(`/api/security/sessions/${sessionId}/revoke`, "POST");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/security/sessions/active"] });
      toast({ title: "Session Revoked", description: "The session has been revoked successfully." });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const revokeAllMutation = useMutation({
    mutationFn: async () => {
      await apiRequest("/api/security/sessions/revoke-all", "POST");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/security/sessions/active"] });
      toast({ title: "Sessions Revoked", description: "All other sessions have been revoked." });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const stats = summary?.last24Hours;
  const isLoading = summaryLoading || sessionsLoading;

  if (summaryError) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 flex items-center justify-center">
        <div className="text-center">
          <ShieldAlert className="h-8 w-8 text-red-500 mx-auto mb-2" />
          <p className="text-gray-500 dark:text-gray-400">Failed to load security dashboard.</p>
        </div>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 flex items-center justify-center">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-cyan-400"></div>
      </div>
    );
  }

  const summaryCards = [
    {
      title: "Login Successes (24h)",
      value: stats?.loginSuccesses ?? 0,
      icon: LogIn,
      accent: "border-green-500",
      textColor: "text-green-400",
      bgGlow: "bg-green-500/10",
    },
    {
      title: "Login Failures (24h)",
      value: stats?.loginFailures ?? 0,
      icon: ShieldAlert,
      accent: "border-red-500",
      textColor: "text-red-400",
      bgGlow: "bg-red-500/10",
    },
    {
      title: "Total Security Events (24h)",
      value: stats?.totalSecurityEvents ?? 0,
      icon: Shield,
      accent: "border-blue-500",
      textColor: "text-blue-400",
      bgGlow: "bg-blue-500/10",
    },
    {
      title: "Critical Events (24h)",
      value: stats?.criticalEvents ?? 0,
      icon: AlertTriangle,
      accent: "border-orange-500",
      textColor: "text-orange-400",
      bgGlow: "bg-orange-500/10",
    },
  ];

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 text-gray-900 dark:text-white">
        <div className="border-b border-gray-800 bg-gray-900/80 dark:bg-gray-900/80 backdrop-blur">
          <div className="container mx-auto px-6 py-4 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <Shield className="h-6 w-6 text-cyan-400" />
              <h1 className="text-xl font-bold bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent">
                Security Dashboard
              </h1>
            </div>
            <Button
              variant="outline"
              size="sm"
              className="border-cyan-400/30 text-cyan-400 hover:bg-cyan-400/10 dark:border-cyan-400/30 dark:text-cyan-400"
              onClick={() => {
                refetchSummary();
                refetchSessions();
              }}
            >
              <RefreshCw className="h-4 w-4 mr-2" />
              Refresh
            </Button>
          </div>
        </div>

        <main className="container mx-auto px-6 py-6 space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            {summaryCards.map((card) => (
              <Card
                key={card.title}
                className={`bg-gray-900 dark:bg-gray-900 border-l-4 ${card.accent} border-gray-800 dark:border-gray-800 ${card.bgGlow}`}
              >
                <CardHeader className="pb-2 flex flex-row items-center justify-between space-y-0">
                  <CardTitle className="text-sm font-medium text-gray-400 dark:text-gray-400">
                    {card.title}
                  </CardTitle>
                  <card.icon className={`h-5 w-5 ${card.textColor}`} />
                </CardHeader>
                <CardContent>
                  <div className={`text-3xl font-bold ${card.textColor}`}>{card.value}</div>
                </CardContent>
              </Card>
            ))}
          </div>

          <Card className="bg-gray-900 dark:bg-gray-900 border-gray-800 dark:border-gray-800">
            <CardHeader className="flex flex-row items-center justify-between space-y-0">
              <CardTitle className="text-cyan-400 dark:text-cyan-400 flex items-center gap-2">
                <Monitor className="h-5 w-5" />
                Active Sessions
              </CardTitle>
              <Button
                variant="outline"
                size="sm"
                className="border-red-500/30 text-red-400 hover:bg-red-500/10 dark:border-red-500/30 dark:text-red-400"
                onClick={() => revokeAllMutation.mutate()}
                disabled={revokeAllMutation.isPending}
              >
                <Trash2 className="h-4 w-4 mr-2" />
                Revoke All Other Sessions
              </Button>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow className="border-gray-800 dark:border-gray-800 hover:bg-transparent">
                    <TableHead className="text-gray-400 dark:text-gray-400">Device</TableHead>
                    <TableHead className="text-gray-400 dark:text-gray-400">IP Address</TableHead>
                    <TableHead className="text-gray-400 dark:text-gray-400">Last Active</TableHead>
                    <TableHead className="text-gray-400 dark:text-gray-400">Status</TableHead>
                    <TableHead className="text-gray-400 dark:text-gray-400">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {Array.isArray(sessions) && sessions.length > 0 ? (
                    sessions.map((session) => (
                      <TableRow
                        key={session.id}
                        className="border-gray-800 dark:border-gray-800 hover:bg-gray-800/50"
                      >
                        <TableCell className="text-gray-300 dark:text-gray-300">
                          {parseDevice(session.userAgent, session.deviceInfo)}
                        </TableCell>
                        <TableCell className="text-gray-300 dark:text-gray-300 font-mono text-sm">
                          {session.ipAddress || "N/A"}
                        </TableCell>
                        <TableCell className="text-gray-400 dark:text-gray-400">
                          {timeAgo(session.lastSeenAt)}
                        </TableCell>
                        <TableCell>
                          {session.isCurrent ? (
                            <Badge className="bg-cyan-500/20 text-cyan-400 border-cyan-500/30">
                              Current
                            </Badge>
                          ) : (
                            <Badge variant="outline" className="text-gray-400 border-gray-600">
                              Active
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          {!session.isCurrent && (
                            <Button
                              variant="ghost"
                              size="sm"
                              className="text-red-400 hover:text-red-300 hover:bg-red-500/10"
                              onClick={() => revokeMutation.mutate(session.sessionId)}
                              disabled={revokeMutation.isPending}
                            >
                              <Trash2 className="h-4 w-4 mr-1" />
                              Revoke
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))
                  ) : (
                    <TableRow className="border-gray-800">
                      <TableCell colSpan={5} className={`text-center py-8 ${sessionsError ? "text-red-500" : "text-gray-500 dark:text-gray-400"}`}>
                        {sessionsError
                          ? "Couldn't load active sessions — session status is unknown, not empty."
                          : "No active sessions found"}
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card className="bg-gray-900 dark:bg-gray-900 border-gray-800 dark:border-gray-800">
              <CardHeader>
                <CardTitle className="text-cyan-400 dark:text-cyan-400 flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5 text-yellow-400" />
                  Suspicious Logins
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {summary?.suspiciousLogins && summary.suspiciousLogins.length > 0 ? (
                    summary.suspiciousLogins.map((login, idx) => (
                      <div
                        key={login.id ?? `login-${idx}`}
                        className="flex items-start gap-3 p-3 rounded-lg bg-gray-800/50 dark:bg-gray-800/50 border border-yellow-500/20"
                      >
                        <AlertTriangle className="h-5 w-5 text-yellow-400 mt-0.5 shrink-0" />
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between">
                            <span className="text-sm font-medium text-gray-200 dark:text-gray-200">
                              {login.username || login.ipAddress || "Unknown"}
                            </span>
                            <span className="text-xs text-gray-500 dark:text-gray-400">{timeAgo(login.timestamp)}</span>
                          </div>
                          <p className="text-xs text-yellow-400/80 mt-1">{login.reason || "Suspicious activity detected"}</p>
                          {login.ipAddress && (
                            <p className="text-xs text-gray-500 dark:text-gray-400 font-mono mt-1">{login.ipAddress}</p>
                          )}
                        </div>
                      </div>
                    ))
                  ) : (
                    <div className="text-center text-gray-500 dark:text-gray-400 py-6">
                      No suspicious logins detected
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gray-900 dark:bg-gray-900 border-gray-800 dark:border-gray-800">
              <CardHeader>
                <CardTitle className="text-cyan-400 dark:text-cyan-400 flex items-center gap-2">
                  <ShieldAlert className="h-5 w-5 text-red-400" />
                  Recent Critical Events
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {summary?.recentCriticalEvents && summary.recentCriticalEvents.length > 0 ? (
                    summary.recentCriticalEvents.slice(0, 5).map((event, idx) => (
                      <div
                        key={event.id ?? `event-${idx}`}
                        className="flex items-start gap-3 p-3 rounded-lg bg-gray-800/50 dark:bg-gray-800/50 border border-red-500/20"
                      >
                        <ShieldAlert className="h-5 w-5 text-red-400 mt-0.5 shrink-0" />
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between">
                            <span className="text-sm font-medium text-gray-200 dark:text-gray-200">
                              {event.type || "Critical Event"}
                            </span>
                            <Badge className="bg-red-500/20 text-red-400 border-red-500/30 text-xs">
                              {event.severity || "critical"}
                            </Badge>
                          </div>
                          <p className="text-xs text-gray-400 mt-1">{event.message || "No details available"}</p>
                          <div className="flex items-center gap-2 mt-1">
                            {event.source && (
                              <span className="text-xs text-gray-500 dark:text-gray-400">Source: {event.source}</span>
                            )}
                            <span className="text-xs text-gray-500 dark:text-gray-400">{timeAgo(event.timestamp)}</span>
                          </div>
                        </div>
                      </div>
                    ))
                  ) : (
                    <div className="text-center text-gray-500 dark:text-gray-400 py-6">
                      No critical events in the last 24 hours
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>

          <Card className="bg-gray-900 dark:bg-gray-900 border-gray-800 dark:border-gray-800">
            <CardHeader>
              <CardTitle className="text-cyan-400 dark:text-cyan-400 flex items-center gap-2">
                <Shield className="h-5 w-5" />
                Event Breakdown by Type
              </CardTitle>
            </CardHeader>
            <CardContent>
              {summary?.eventSummary && summary.eventSummary.length > 0 ? (
                <ResponsiveContainer width="100%" height={300}>
                  <BarChart data={summary.eventSummary}>
                    <XAxis
                      dataKey="type"
                      tick={{ fill: "#9ca3af", fontSize: 12 }}
                      axisLine={{ stroke: "#374151" }}
                      tickLine={{ stroke: "#374151" }}
                    />
                    <YAxis
                      tick={{ fill: "#9ca3af", fontSize: 12 }}
                      axisLine={{ stroke: "#374151" }}
                      tickLine={{ stroke: "#374151" }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#1f2937",
                        border: "1px solid #374151",
                        borderRadius: "8px",
                        color: "#e5e7eb",
                      }}
                    />
                    {/* Cap bar width so a single event category doesn't balloon
                        into one giant block spanning the whole chart. */}
                    <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={64}>
                      {summary.eventSummary.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={getSeverityColor(entry.severity)} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="text-center text-gray-500 dark:text-gray-400 py-12">
                  No event data available
                </div>
              )}
            </CardContent>
          </Card>
        </main>
      </div>
    </RoleGuard>
  );
}
