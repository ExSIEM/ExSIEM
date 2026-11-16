import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useRole } from "@/hooks/useRole";
import { useQuery } from "@tanstack/react-query";
import { Link } from "wouter";
import { timeAgo } from "@/lib/safeDate";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Skeleton } from "@/components/ui/skeleton";
import { 
  RefreshCw,
  Activity,
  AlertTriangle,
  Bell,
  Shield,
  Server,
  Plug,
  Clock,
  CheckCircle,
  XCircle,
  MinusCircle,
  Cpu,
  HardDrive,
  Wifi,
  Target
} from "lucide-react";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, BarChart, Bar, PieChart, Pie, Cell } from "recharts";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { formatNumber } from "@/lib/clock";

interface DashboardSummary {
  timestamp: string;
  cards: Array<{
    id: string;
    title: string;
    value: number;
    icon: string;
    color: string;
  }>;
  alerts: {
    total: number;
    today: number;
    thisWeek: number;
    critical: number;
    open: number;
  };
  infrastructure: {
    correlationRules: number;
    logSources: number;
    integrations: number;
    slaConfigs: number;
    complianceReports: number;
  };
  health: {
    status: string;
    uptime: number;
  };
}

interface SystemHealth {
  status: string;
  timestamp: string;
  components: Record<string, { status: string; uptimeSeconds?: number; connections?: number; eventsPerSecond?: number; droppedEvents?: number; rulesActive?: number; queueDepth?: number; usagePercent?: number | null }>;
  metrics: {
    cpuUsage: number;
    memoryUsage: number;
    /** null when disk usage could not be measured — render as unknown, not 0%. */
    diskUsage: number | null;
    activeConnections: number;
  };
  uptime: number;
}

interface AlertTrends {
  period: { days: number; startDate: string };
  trends: Array<{ date: string; total: number; critical: number; high: number; medium: number; low: number }>;
  summary: { totalAlerts: number; avgPerDay: number; mostCommonSeverity: string };
}


export default function OperationsDashboard({ embedded = false }: { embedded?: boolean }) {
  const [refreshInterval, setRefreshInterval] = useState(30000);

  const { data: summary, isLoading: summaryLoading, isError: summaryError, refetch: refetchSummary, dataUpdatedAt: summaryUpdatedAt } = useQuery<DashboardSummary>({
    queryKey: ['/api/siem/dashboard/summary'],
    refetchInterval: refreshInterval,
  });

  // /api/siem/system-health is requireAdmin (process-level, non-tenant data).
  // Fetching it as an analyst 403'd and the card then rendered "0 % CPU, 0 %
  // memory, 0 s uptime, System Status Unknown" — a measured-looking claim
  // nobody measured. Skip the request and show that the card is admin-only.
  const { isAdmin } = useRole();
  const { data: health, isLoading: healthLoading, refetch: refetchHealth } = useQuery<SystemHealth>({
    queryKey: ['/api/siem/system-health'],
    refetchInterval: refreshInterval,
    enabled: isAdmin,
  });

  // One interval for every widget on the page. The trend chart had none, so
  // it stood at its first fetch while its neighbours polled every 30s — and
  // Refresh skipped it and the realtime metrics too.
  const { data: trends, isLoading: trendsLoading, refetch: refetchTrends } = useQuery<AlertTrends>({
    queryKey: ['/api/siem/metrics/alert-trends'],
    refetchInterval: refreshInterval,
  });

  const { data: realtimeMetrics, isLoading: metricsLoading, refetch: refetchMetrics } = useQuery<any>({
    queryKey: ['/api/siem/metrics/realtime'],
    refetchInterval: refreshInterval,
  });

  // summary and health are independent parallel queries feeding always-rendered
  // cards. With `&&`, isLoading flips false as soon as the FASTER one resolves, so
  // the skeleton is dismissed while the other's data is still undefined — the System
  // Health card then flashes "System Issues Detected" with 0% CPU/Memory/Disk and
  // "0s" uptime on every cold load until health arrives. Gate on `||` so the skeleton
  // holds until both have resolved.
  const isLoading = summaryLoading || healthLoading;

  const formatUptime = (seconds: number) => {
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    if (days > 0) return `${days}d ${hours}h`;
    if (hours > 0) return `${hours}h ${mins}m`;
    return `${mins}m`;
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'healthy': return 'text-green-500';
      case 'degraded': return 'text-yellow-500';
      case 'unhealthy': return 'text-red-500';
      default: return 'text-gray-500 dark:text-gray-400';
    }
  };

  const getCardIcon = (icon: string) => {
    const icons: Record<string, any> = {
      'alert-triangle': AlertTriangle,
      'bell': Bell,
      'activity': Activity,
      'git-branch': Target,
      'server': Server,
      'plug': Plug
    };
    return icons[icon] || Activity;
  };

  const getCardColor = (color: string) => {
    const colors: Record<string, string> = {
      red: 'text-red-500',
      orange: 'text-orange-500',
      blue: 'text-blue-500',
      purple: 'text-purple-500',
      green: 'text-green-500',
      indigo: 'text-indigo-500'
    };
    return colors[color] || 'text-gray-500 dark:text-gray-400';
  };

  const severityPieData = realtimeMetrics?.alerts?.bySeverity ? [
    { name: 'Critical', value: realtimeMetrics.alerts.bySeverity.critical, color: '#ef4444' },
    { name: 'High', value: realtimeMetrics.alerts.bySeverity.high, color: '#f97316' },
    { name: 'Medium', value: realtimeMetrics.alerts.bySeverity.medium, color: '#eab308' },
    { name: 'Low', value: realtimeMetrics.alerts.bySeverity.low, color: '#3b82f6' },
    { name: 'Info', value: realtimeMetrics.alerts.bySeverity.informational, color: '#6b7280' }
  ].filter(d => d.value > 0) : [];

  if (summaryError) {
    return (
      <div className="flex min-h-[60vh] items-center justify-center">
        <p className="text-red-500 text-lg">Failed to load operations dashboard. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div>
        <EmbeddableHeader embedded={embedded} title="Operations Dashboard" />
        <div className="container mx-auto py-6 px-4">
          <div className="flex items-center justify-between mb-6">
            <div>
              <Skeleton className="h-7 w-56 mb-2" />
              <Skeleton className="h-4 w-72" />
            </div>
            <Skeleton className="h-10 w-28" />
          </div>
          <div className="grid grid-cols-3 gap-4 mb-6">
            {[1, 2, 3].map((i) => (
              <Card key={i}>
                <CardContent className="pt-6">
                  <Skeleton className="h-16 w-full" />
                </CardContent>
              </Card>
            ))}
          </div>
          <div className="grid grid-cols-6 gap-4 mb-6">
            {[1, 2, 3, 4, 5, 6].map((i) => (
              <Card key={i}>
                <CardContent className="pt-6">
                  <Skeleton className="h-12 w-full" />
                </CardContent>
              </Card>
            ))}
          </div>
          <div className="grid grid-cols-12 gap-6 mb-6">
            <Card className="col-span-8">
              <CardHeader><Skeleton className="h-5 w-40" /></CardHeader>
              <CardContent><Skeleton className="h-64 w-full" /></CardContent>
            </Card>
            <Card className="col-span-4">
              <CardHeader><Skeleton className="h-5 w-40" /></CardHeader>
              <CardContent><Skeleton className="h-64 w-full" /></CardContent>
            </Card>
          </div>
          <div className="grid grid-cols-3 gap-6">
            {[1, 2, 3].map((i) => (
              <Card key={i}>
                <CardHeader><Skeleton className="h-5 w-32" /></CardHeader>
                <CardContent><Skeleton className="h-40 w-full" /></CardContent>
              </Card>
            ))}
          </div>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <EmbeddableHeader embedded={embedded} title="Operations Dashboard" />
      
        <div className="container mx-auto py-6 px-4">
            <div className="flex items-center justify-between mb-6">
              <div>
                <h1 className="text-2xl font-semibold text-foreground" data-testid="page-title">
                  Operations Dashboard
                </h1>
                <p className="text-sm text-gray-500 dark:text-gray-400">
                  Real-time SIEM metrics and system health monitoring
                </p>
              </div>
              <div className="flex items-center gap-4">
                <div className="flex items-center gap-2">
                  {/* The server used to hardcode status: 'healthy', so this read
                      "All Systems Operational" even when the database probe had
                      failed. It is now derived from the components. */}
                  <span className={`h-3 w-3 rounded-full ${
                    health?.status === 'healthy' ? 'bg-green-500 animate-pulse'
                      : health?.status === 'degraded' ? 'bg-red-500'
                      : 'bg-gray-400'
                  }`} />
                  <span className="text-sm text-gray-500 dark:text-gray-400">
                    {health?.status === 'healthy' ? 'All Systems Operational'
                      : health?.status === 'degraded' ? 'System Issues Detected'
                      : 'System Status Unknown'}
                  </span>
                </div>
                <span className="text-xs text-muted-foreground" data-testid="ops-last-updated">
                  Updated {summaryUpdatedAt ? timeAgo(summaryUpdatedAt) : "—"}
                </span>
                <Button variant="outline" onClick={() => { void refetchSummary(); void refetchHealth(); void refetchTrends(); void refetchMetrics(); }} data-testid="ops-refresh">
                  <RefreshCw className="h-4 w-4 mr-2" />
                  Refresh
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-4 mb-6">
              <Link href="/siem-alerts">
                <Card className="cursor-pointer hover:border-orange-400/40 transition-colors">
                  <CardContent className="pt-6">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-xs font-medium text-gray-500 dark:text-gray-400">Total Alerts</p>
                        <p className="text-2xl font-bold text-orange-500">{summary?.alerts?.total || 0}</p>
                      </div>
                      <AlertTriangle className="h-6 w-6 text-orange-500" />
                    </div>
                    <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">Click to view all alerts</p>
                  </CardContent>
                </Card>
              </Link>
              <Link href="/correlation-rules">
                <Card className="cursor-pointer hover:border-purple-400/40 transition-colors">
                  <CardContent className="pt-6">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-xs font-medium text-gray-500 dark:text-gray-400">Correlation Rules</p>
                        <p className="text-2xl font-bold text-purple-500">{summary?.infrastructure?.correlationRules || 0}</p>
                      </div>
                      <Target className="h-6 w-6 text-purple-500" />
                    </div>
                    <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">Click to manage rules</p>
                  </CardContent>
                </Card>
              </Link>
              <Link href="/log-sources">
                <Card className="cursor-pointer hover:border-blue-400/40 transition-colors">
                  <CardContent className="pt-6">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-xs font-medium text-gray-500 dark:text-gray-400">Log Sources</p>
                        <p className="text-2xl font-bold text-blue-500">{summary?.infrastructure?.logSources || 0}</p>
                      </div>
                      <Server className="h-6 w-6 text-blue-500" />
                    </div>
                    <p className="text-xs text-gray-500 dark:text-gray-400 mt-2">Click to manage sources</p>
                  </CardContent>
                </Card>
              </Link>
            </div>

            <div className="grid grid-cols-6 gap-4 mb-6">
              {(summary?.cards ?? []).map((card) => {
                const Icon = getCardIcon(card.icon);
                return (
                  <Card key={card.id} data-testid={`card-${card.id}`}>
                    <CardContent className="pt-6">
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-xs font-medium text-gray-500 dark:text-gray-400">{card.title}</p>
                          <p className={`text-2xl font-bold ${getCardColor(card.color)}`}>{card.value}</p>
                        </div>
                        <Icon className={`h-6 w-6 ${getCardColor(card.color)}`} />
                      </div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>

            <div className="grid grid-cols-12 gap-6 mb-6">
              <Card className="col-span-8" data-testid="card-alert-trends">
                <CardHeader>
                  <CardTitle>Alert Trends (7 Days)</CardTitle>
                  <CardDescription>Daily alert counts by severity</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="h-64">
                    {(trends?.trends || []).length === 0 ? (
                      <div className="h-full flex items-center justify-center text-muted-foreground text-sm">No alert trend data available</div>
                    ) : (
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={trends?.trends || []}>
                          <CartesianGrid strokeDasharray="3 3" />
                          <XAxis dataKey="date" tick={{ fontSize: 12 }} />
                          <YAxis tick={{ fontSize: 12 }} />
                          <Tooltip />
                          <Bar dataKey="critical" stackId="a" fill="#ef4444" name="Critical" />
                          <Bar dataKey="high" stackId="a" fill="#f97316" name="High" />
                          <Bar dataKey="medium" stackId="a" fill="#eab308" name="Medium" />
                          <Bar dataKey="low" stackId="a" fill="#3b82f6" name="Low" />
                        </BarChart>
                      </ResponsiveContainer>
                    )}
                  </div>
                </CardContent>
              </Card>

              <Card className="col-span-4" data-testid="card-severity-distribution">
                <CardHeader>
                  <CardTitle>Severity Distribution</CardTitle>
                  {/* /api/siem/metrics/realtime folds EVERY alert status, all
                      time, into bySeverity — so this is the all-time picture,
                      not the queue, and the label says so (it used to say
                      "Current alerts"). */}
                  <CardDescription>All alerts by severity — every status, all time</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="h-64">
                    {severityPieData.length === 0 ? (
                      <div className="h-full flex items-center justify-center text-muted-foreground text-sm">No alerts to display</div>
                    ) : (
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={severityPieData}
                            cx="50%"
                            cy="50%"
                            innerRadius={60}
                            outerRadius={80}
                            paddingAngle={2}
                            dataKey="value"
                          >
                            {severityPieData.map((entry, index) => (
                              <Cell key={`cell-${index}`} fill={entry.color} />
                            ))}
                          </Pie>
                          <Tooltip />
                        </PieChart>
                      </ResponsiveContainer>
                    )}
                  </div>
                  <div className="flex flex-wrap justify-center gap-2 mt-2">
                    {severityPieData.map((entry) => (
                      <div key={entry.name} className="flex items-center gap-1 text-xs">
                        <div className="w-3 h-3 rounded" style={{ backgroundColor: entry.color }} />
                        <span>{entry.name}: {entry.value}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>

            <div className="grid grid-cols-3 gap-6 mb-6">
              <Card data-testid="card-system-health">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Activity className="h-5 w-5" />
                    System Health
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {health?.components && Object.entries(health.components).map(([name, comp]) => (
                      <div key={name} className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          {comp.status === 'healthy' ? (
                            <CheckCircle className="h-4 w-4 text-green-500" />
                          ) : comp.status === 'degraded' ? (
                            <XCircle className="h-4 w-4 text-red-500" />
                          ) : (
                            <MinusCircle className="h-4 w-4 text-gray-400" />
                          )}
                          <span className="text-sm capitalize">{name.replace(/_/g, ' ')}</span>
                        </div>
                        {/* 'inactive' (no AI models configured, no rules enabled)
                            and 'unknown' are not failures — only 'degraded' is. */}
                        <Badge variant={
                          comp.status === 'healthy' ? 'outline'
                            : comp.status === 'degraded' ? 'destructive'
                            : 'secondary'
                        }>
                          {comp.status}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>

              <Card data-testid="card-resource-usage">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Cpu className="h-5 w-5" />
                    Resource Usage
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!isAdmin ? (
                    <p className="text-sm text-gray-500 dark:text-gray-400" data-testid="text-resource-usage-admin-only">
                      Host resource metrics are visible to administrators only.
                    </p>
                  ) : (
                  <div className="space-y-4">
                    <div>
                      <div className="flex justify-between text-sm mb-1">
                        <span>CPU Usage</span>
                        <span>{health?.metrics?.cpuUsage || 0}%</span>
                      </div>
                      <Progress value={health?.metrics?.cpuUsage || 0} className="h-2" />
                    </div>
                    <div>
                      <div className="flex justify-between text-sm mb-1">
                        <span>Memory Usage</span>
                        <span>{health?.metrics?.memoryUsage || 0}%</span>
                      </div>
                      <Progress value={health?.metrics?.memoryUsage || 0} className="h-2" />
                    </div>
                    <div>
                      <div className="flex justify-between text-sm mb-1">
                        <span>Disk Usage</span>
                        <span>
                          {health?.metrics?.diskUsage == null ? "Unknown" : `${health.metrics.diskUsage}%`}
                        </span>
                      </div>
                      <Progress value={health?.metrics?.diskUsage ?? 0} className="h-2" />
                    </div>
                    <div className="pt-2 border-t">
                      <div className="flex items-center justify-between text-sm">
                        <span className="text-gray-500 dark:text-gray-400">Uptime</span>
                        <span className="font-medium">{formatUptime(health?.uptime || 0)}</span>
                      </div>
                    </div>
                  </div>
                  )}
                </CardContent>
              </Card>

              <Card data-testid="card-performance">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Wifi className="h-5 w-5" />
                    Performance Metrics
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="flex items-center justify-between">
                      <span className="text-sm text-gray-500 dark:text-gray-400">Active Connections</span>
                      <span className="text-lg font-bold">{health?.metrics?.activeConnections || 0}</span>
                    </div>
                    {/* "Requests/min" and "Avg Latency" were removed: the server
                        emitted literal zeros for both, so the card displayed
                        "0 requests/min" and "0ms latency" while actively serving
                        this very request. Nothing counts them yet. */}
                    <div className="flex items-center justify-between">
                      <span className="text-sm text-gray-500 dark:text-gray-400">Enabled Rules</span>
                      <span className="text-lg font-bold">
                        {formatNumber((health?.components?.correlation_engine?.rulesActive ?? 0))}
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-sm text-gray-500 dark:text-gray-400">Dropped Events</span>
                      <span className={`text-lg font-bold ${(health?.components?.log_ingestion?.droppedEvents ?? 0) > 0 ? "text-red-500" : ""}`}>
                        {formatNumber((health?.components?.log_ingestion?.droppedEvents ?? 0))}
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-sm text-gray-500 dark:text-gray-400">Events/sec</span>
                      <span className="text-lg font-bold">{realtimeMetrics?.logIngestion?.eventsPerSecond || 0}</span>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>

            <Card data-testid="card-infrastructure">
              <CardHeader>
                <CardTitle>Infrastructure Summary</CardTitle>
                <CardDescription>SIEM components and configurations</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-5 gap-4">
                  <div className="border rounded-lg p-4 text-center">
                    <Target className="h-8 w-8 mx-auto text-purple-500 mb-2" />
                    <p className="text-2xl font-bold">{summary?.infrastructure?.correlationRules || 0}</p>
                    <p className="text-sm text-gray-500 dark:text-gray-400">Correlation Rules</p>
                  </div>
                  <div className="border rounded-lg p-4 text-center">
                    <Server className="h-8 w-8 mx-auto text-blue-500 mb-2" />
                    <p className="text-2xl font-bold">{summary?.infrastructure?.logSources || 0}</p>
                    <p className="text-sm text-gray-500 dark:text-gray-400">Log Sources</p>
                  </div>
                  <div className="border rounded-lg p-4 text-center">
                    <Plug className="h-8 w-8 mx-auto text-green-500 mb-2" />
                    <p className="text-2xl font-bold">{summary?.infrastructure?.integrations || 0}</p>
                    <p className="text-sm text-gray-500 dark:text-gray-400">Integrations</p>
                  </div>
                  <div className="border rounded-lg p-4 text-center">
                    <Clock className="h-8 w-8 mx-auto text-orange-500 mb-2" />
                    <p className="text-2xl font-bold">{summary?.infrastructure?.slaConfigs || 0}</p>
                    <p className="text-sm text-gray-500 dark:text-gray-400">SLA Configs</p>
                  </div>
                  <div className="border rounded-lg p-4 text-center">
                    <Shield className="h-8 w-8 mx-auto text-red-500 mb-2" />
                    <p className="text-2xl font-bold">{summary?.infrastructure?.complianceReports || 0}</p>
                    <p className="text-sm text-gray-500 dark:text-gray-400">Compliance Reports</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
      </div>
    </RoleGuard>
  );
}
