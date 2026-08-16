import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { RoleGuard } from "@/components/RoleGuard";
import { useRole } from "@/hooks/useRole";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Activity,
  Gauge,
  Cpu,
  HardDrive,
  Zap,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Clock,
  TrendingUp,
  Server,
  Brain,
  RefreshCw,
  ArrowLeft,
  Database,
  BarChart3,
  Shield,
  Layers,
  Radio,
  ChevronRight,
  BellRing
} from "lucide-react";
import { Link } from "wouter";


interface AIResourceState {
  tier: string;
  mode: string;
  activeTier: string;
  currentEps: number;
  peakEps: number;
  avgAiLatencyMs: number;
  hasGpuModels: boolean;
  hasCpuModels: boolean;
  gpuModelCount: number;
  cpuModelCount: number;
  tierChangedAt: string;
}

interface AIResourceAlert {
  id: string;
  severity: 'info' | 'warning' | 'critical' | 'resolved';
  title: string;
  message: string;
  action?: string;
  timestamp: string;
  resolved: boolean;
}

interface AIResourceData {
  state: AIResourceState;
  alerts: AIResourceAlert[];
}

interface ObservabilityData {
  timestamp: string;
  healthScore: number;
  eventQueue: {
    eventsPerSecond: number;
    totalEnqueued: number;
    totalProcessed: number;
    totalFailed: number;
    queueDepth: {
      critical: number;
      high: number;
      medium: number;
      low: number;
    };
    backPressure: boolean;
    avgProcessingTime: number;
    deadLetterSize: number;
    circuitBreakerOpen: boolean;
  };
  aiModels: {
    totalRequests: number;
    successRate: string;
    avgLatency: number;
    queueDepth: number;
    totalTokens: number;
    activeModels: number;
    healthyModels: number;
    circuitBreakersOpen: number;
    models: Array<{
      id: string;
      healthy: boolean;
      circuitOpen: boolean;
      avgLatency: number;
      errorRate: string;
      requestsPerMinute: number;
    }>;
  };
  batchWriter?: {
    eventsPerSecond: number;
    peakEps: number;
    totalEnqueued: number;
    totalWritten: number;
    totalDropped: number;
    totalBatches: number;
    avgBatchSize: number;
    lastFlushMs: number;
    queueDepths: { critical: number; high: number; medium: number; low: number };
  };
  budget?: {
    tokensUsed: number;
    tokenLimit: number;
    usagePercent: string;
    // Server emits token accounting only (enterpriseRoutes.ts /observability):
    // remaining/over/period. It never returned costUsed/costLimit/alerts, so the
    // old cost card rendered a bare "$" and the alert panel was always empty.
    remaining: number;
    over: boolean;
    period: string;
  };
  system: {
    uptime: number;
    memoryMB: number;
    memoryMaxMB: number;
  };
}

function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  
  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

function formatNumber(n: number): string {
  if (n >= 1000000) return `${(n / 1000000).toFixed(1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}K`;
  return n.toString();
}

// Static color→class map for the AI-resource tier cards. Interpolated Tailwind
// classes (`border-${color}-500`) are PURGED by the JIT (it only keeps classes it
// sees literally), so the active tier rendered with no color. Full literal strings
// survive purging.
const TIER_COLOR_CLASSES: Record<string, { box: string; dot: string; text: string }> = {
  gray:   { box: "border-gray-500 bg-gray-50 dark:bg-gray-950/40",     dot: "bg-gray-500",   text: "text-gray-700 dark:text-gray-300" },
  blue:   { box: "border-blue-500 bg-blue-50 dark:bg-blue-950/40",     dot: "bg-blue-500",   text: "text-blue-700 dark:text-blue-300" },
  purple: { box: "border-purple-500 bg-purple-50 dark:bg-purple-950/40", dot: "bg-purple-500", text: "text-purple-700 dark:text-purple-300" },
  orange: { box: "border-orange-500 bg-orange-50 dark:bg-orange-950/40", dot: "bg-orange-500", text: "text-orange-700 dark:text-orange-300" },
};

export default function ObservabilityPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  // The AI resource-mode override is a process-global control the server gates at
  // superadmin (enterpriseRoutes POST /ai-resource/mode). The page renders for
  // admin, so disable the mode buttons for a non-superadmin admin — otherwise
  // clicking them just 403s. (Read-only view stays available to admins.)
  const { isSuperAdmin } = useRole();

  const { data: aiResource, isLoading: aiResourceLoading } = useQuery<AIResourceData>({
    queryKey: ['/api/enterprise/ai-resource'],
    refetchInterval: 30_000,
  });

  const setModeMutation = useMutation({
    // async/await so every failure path — network unreachable (fetch rejects
    // with a TypeError), non-2xx status, malformed body — resolves to a thrown
    // standard Error that React Query routes to onError (B38 static review).
    // statusText is empty under HTTP/2, so prefer the server's JSON message.
    mutationFn: async (mode: string) => {
      const r = await fetch('/api/enterprise/ai-resource/mode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ mode }),
      });
      if (!r.ok) {
        const detail = await r.json().then((d: any) => d?.message || d?.error).catch(() => null);
        throw new Error(detail || `Request failed (HTTP ${r.status})`);
      }
      return r.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/enterprise/ai-resource'] });
      toast({ title: 'AI Resource Mode Updated', description: 'Mode change takes effect immediately.' });
    },
    onError: (e: any) => toast({ title: 'Error', description: e?.message || 'Operation failed', variant: 'destructive' }),
  });

  const { data, isLoading, isError: dataError, refetch, isFetching } = useQuery<ObservabilityData>({
    queryKey: ["/api/enterprise/observability"],
    refetchInterval: 10_000
  });

  const handleRetryDeadLetter = async () => {
    try {
      await apiJson("/api/enterprise/queue/dead-letter/retry", "POST", {});
      toast({ title: "Success", description: "Dead letter queue retry initiated" });
      refetch();
    } catch (error: any) {
      toast({ title: "Error", description: error?.message || 'Operation failed', variant: "destructive" });
    }
  };

  if (dataError) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900 flex items-center justify-center">
        <div className="text-center">
          <XCircle className="h-8 w-8 text-red-500 mx-auto mb-2" />
          <p className="text-gray-500 dark:text-gray-400">Failed to load observability data.</p>
        </div>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900 flex items-center justify-center">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600"></div>
      </div>
    );
  }

  const healthColor = (score: number) => {
    if (score >= 90) return "text-green-600";
    if (score >= 70) return "text-yellow-600";
    return "text-red-600";
  };

  const healthBg = (score: number) => {
    if (score >= 90) return "bg-green-100 dark:bg-green-900/30";
    if (score >= 70) return "bg-yellow-100 dark:bg-yellow-900/30";
    return "bg-red-100 dark:bg-red-900/30";
  };

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
      <SIEMNavigation title="System Observability" icon={Gauge} backTo="/">
        <Button 
          variant="outline" 
          size="sm" 
          onClick={() => refetch()} 
          disabled={isFetching}
        >
          <RefreshCw className={`h-4 w-4 mr-2 ${isFetching ? 'animate-spin' : ''}`} />
          Refresh
        </Button>
      </SIEMNavigation>

      <main className="container mx-auto px-4 py-6 space-y-6">
        {/* AI Resource Manager Alert Banner */}
        {aiResource?.alerts && aiResource.alerts.length > 0 && aiResource.alerts.some(a => !a.resolved) && (
          <div className="space-y-2">
            {aiResource.alerts.filter(a => !a.resolved).map(alert => (
              <div key={alert.id} className={`flex items-start gap-3 p-4 rounded-lg border ${
                alert.severity === 'critical' ? 'bg-red-50 border-red-200 dark:bg-red-950/30 dark:border-red-800' :
                alert.severity === 'warning' ? 'bg-yellow-50 border-yellow-200 dark:bg-yellow-950/30 dark:border-yellow-800' :
                'bg-blue-50 border-blue-200 dark:bg-blue-950/30 dark:border-blue-800'
              }`}>
                <BellRing className={`h-5 w-5 mt-0.5 flex-shrink-0 ${
                  alert.severity === 'critical' ? 'text-red-600' :
                  alert.severity === 'warning' ? 'text-yellow-600' : 'text-blue-600'
                }`} />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className={`text-sm font-semibold ${
                      alert.severity === 'critical' ? 'text-red-800 dark:text-red-200' :
                      alert.severity === 'warning' ? 'text-yellow-800 dark:text-yellow-200' :
                      'text-blue-800 dark:text-blue-200'
                    }`}>{alert.title}</span>
                    <Badge variant="outline" className={`text-xs ${
                      alert.severity === 'critical' ? 'border-red-400 text-red-700 dark:text-red-300' :
                      alert.severity === 'warning' ? 'border-yellow-400 text-yellow-700 dark:text-yellow-300' :
                      'border-blue-400 text-blue-700 dark:text-blue-300'
                    }`}>{(alert.severity || 'info').toUpperCase()}</Badge>
                  </div>
                  <p className="text-sm text-muted-foreground mt-1">{alert.message}</p>
                  {alert.action && (
                    <p className="text-xs font-medium mt-1 flex items-center gap-1">
                      <ChevronRight className="h-3 w-3" />
                      Action: {alert.action}
                    </p>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <Card className={healthBg(data?.healthScore || 0)}>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium flex items-center gap-2">
                <Activity className="h-4 w-4" />
                Health Score
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className={`text-4xl font-bold ${healthColor(data?.healthScore || 0)}`}>
                {data?.healthScore || 0}%
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                {(data?.healthScore ?? 0) >= 90 ? "All systems operational" :
                 (data?.healthScore ?? 0) >= 70 ? "Some issues detected" :
                 "Critical issues detected"}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium flex items-center gap-2">
                <Zap className="h-4 w-4" />
                Events/Second
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold">
                {formatNumber(data?.eventQueue?.eventsPerSecond || 0)}
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                {formatNumber(data?.eventQueue?.totalProcessed || 0)} total processed
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium flex items-center gap-2">
                <Brain className="h-4 w-4" />
                AI Success Rate
              </CardTitle>
            </CardHeader>
            <CardContent>
              {/* null = no AI requests yet — an unmeasured rate must not read
                  as a perfect one (the old fallback rendered "100%"). */}
              <div className="text-4xl font-bold">
                {data?.aiModels?.successRate == null ? "—" : `${data.aiModels.successRate}%`}
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                {data?.aiModels?.successRate == null
                  ? (data?.aiModels?.activeModels ? "No AI requests yet" : "No AI models configured")
                  : `${data?.aiModels?.healthyModels}/${data?.aiModels?.activeModels} models healthy`}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium flex items-center gap-2">
                <Clock className="h-4 w-4" />
                Uptime
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold">
                {formatUptime(data?.system?.uptime || 0)}
              </div>
              <p className="text-xs text-muted-foreground mt-1">
                Memory: {data?.system?.memoryMB}MB / {data?.system?.memoryMaxMB}MB
              </p>
            </CardContent>
          </Card>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Server className="h-5 w-5" />
                Event Queue Status
              </CardTitle>
              <CardDescription>
                Priority-based event processing queues
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Back Pressure</span>
                <Badge variant={data?.eventQueue?.backPressure ? "destructive" : "secondary"}>
                  {data?.eventQueue?.backPressure ? "ACTIVE" : "Normal"}
                </Badge>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium">Circuit Breaker</span>
                <Badge variant={data?.eventQueue?.circuitBreakerOpen ? "destructive" : "secondary"}>
                  {data?.eventQueue?.circuitBreakerOpen ? "OPEN" : "Closed"}
                </Badge>
              </div>

              <div className="space-y-3 pt-2">
                <div>
                  <div className="flex justify-between text-sm mb-1">
                    <span className="text-red-600 font-medium">Critical</span>
                    <span>{formatNumber(data?.eventQueue?.queueDepth?.critical || 0)}</span>
                  </div>
                  <Progress 
                    value={Math.min(100, (data?.eventQueue?.queueDepth?.critical || 0) / 1000 * 100)} 
                    className="h-2"
                  />
                </div>
                <div>
                  <div className="flex justify-between text-sm mb-1">
                    <span className="text-orange-600 font-medium">High</span>
                    <span>{formatNumber(data?.eventQueue?.queueDepth?.high || 0)}</span>
                  </div>
                  <Progress 
                    value={Math.min(100, (data?.eventQueue?.queueDepth?.high || 0) / 2500 * 100)} 
                    className="h-2"
                  />
                </div>
                <div>
                  <div className="flex justify-between text-sm mb-1">
                    <span className="text-yellow-600 font-medium">Medium</span>
                    <span>{formatNumber(data?.eventQueue?.queueDepth?.medium || 0)}</span>
                  </div>
                  <Progress 
                    value={Math.min(100, (data?.eventQueue?.queueDepth?.medium || 0) / 5000 * 100)} 
                    className="h-2"
                  />
                </div>
                <div>
                  <div className="flex justify-between text-sm mb-1">
                    <span className="text-blue-600 font-medium">Low</span>
                    <span>{formatNumber(data?.eventQueue?.queueDepth?.low || 0)}</span>
                  </div>
                  <Progress 
                    value={Math.min(100, (data?.eventQueue?.queueDepth?.low || 0) / 10000 * 100)} 
                    className="h-2"
                  />
                </div>
              </div>

              <div className="pt-4 border-t space-y-2">
                <div className="flex justify-between text-sm">
                  <span>Avg Processing Time</span>
                  <span className="font-medium">{data?.eventQueue?.avgProcessingTime?.toFixed(0) || 0}ms</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span>Failed Events</span>
                  <span className="font-medium text-red-600">{formatNumber(data?.eventQueue?.totalFailed || 0)}</span>
                </div>
                <div className="flex justify-between text-sm items-center">
                  <span>Dead Letter Queue</span>
                  <div className="flex items-center gap-2">
                    <span className="font-medium">{formatNumber(data?.eventQueue?.deadLetterSize || 0)}</span>
                    {(data?.eventQueue?.deadLetterSize || 0) > 0 && (
                      <Button size="sm" variant="outline" onClick={handleRetryDeadLetter}>
                        Retry All
                      </Button>
                    )}
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="h-5 w-5 text-blue-600" />
                Batch Log Writer — High-Throughput Ingest
              </CardTitle>
              <CardDescription>
                Bulk INSERT pipeline — accumulates syslog/HTTP/file logs and flushes in batches (target: 500K+ EPS)
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                <div className="text-center p-3 bg-blue-50 dark:bg-blue-950 rounded-lg border border-blue-200 dark:border-blue-800">
                  <div className="text-3xl font-bold text-blue-600">{formatNumber(data?.batchWriter?.eventsPerSecond || 0)}</div>
                  <div className="text-xs text-muted-foreground mt-1">Current EPS</div>
                </div>
                <div className="text-center p-3 bg-purple-50 dark:bg-purple-950 rounded-lg border border-purple-200 dark:border-purple-800">
                  <div className="text-3xl font-bold text-purple-600">{formatNumber(data?.batchWriter?.peakEps || 0)}</div>
                  <div className="text-xs text-muted-foreground mt-1">Peak EPS</div>
                </div>
                <div className="text-center p-3 bg-green-50 dark:bg-green-950 rounded-lg border border-green-200 dark:border-green-800">
                  <div className="text-3xl font-bold text-green-600">{data?.batchWriter?.avgBatchSize || 0}</div>
                  <div className="text-xs text-muted-foreground mt-1">Avg Batch Size</div>
                </div>
                <div className="text-center p-3 bg-orange-50 dark:bg-orange-950 rounded-lg border border-orange-200 dark:border-orange-800">
                  <div className="text-3xl font-bold text-orange-600">{data?.batchWriter?.lastFlushMs || 0}ms</div>
                  <div className="text-xs text-muted-foreground mt-1">Last Flush Time</div>
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="space-y-2">
                  <h4 className="text-sm font-semibold">Throughput Totals</h4>
                  <div className="flex justify-between text-sm">
                    <span className="text-muted-foreground">Total Enqueued</span>
                    <span className="font-medium">{formatNumber(data?.batchWriter?.totalEnqueued || 0)}</span>
                  </div>
                  <div className="flex justify-between text-sm">
                    <span className="text-muted-foreground">Total Written to DB</span>
                    <span className="font-medium text-green-600">{formatNumber(data?.batchWriter?.totalWritten || 0)}</span>
                  </div>
                  <div className="flex justify-between text-sm">
                    <span className="text-muted-foreground">Dropped (back-pressure)</span>
                    <span className={`font-medium ${(data?.batchWriter?.totalDropped || 0) > 0 ? 'text-red-600' : 'text-muted-foreground'}`}>
                      {formatNumber(data?.batchWriter?.totalDropped || 0)}
                    </span>
                  </div>
                  <div className="flex justify-between text-sm">
                    <span className="text-muted-foreground">Total Batch Flushes</span>
                    <span className="font-medium">{formatNumber(data?.batchWriter?.totalBatches || 0)}</span>
                  </div>
                </div>
                <div className="space-y-3">
                  <h4 className="text-sm font-semibold">Priority Lane Depths</h4>
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="text-red-600 font-medium">Critical (10ms flush)</span>
                      <span>{formatNumber(data?.batchWriter?.queueDepths?.critical || 0)}</span>
                    </div>
                    <Progress value={Math.min(100, (data?.batchWriter?.queueDepths?.critical || 0) / 500 * 100)} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="text-orange-600 font-medium">High (25ms flush)</span>
                      <span>{formatNumber(data?.batchWriter?.queueDepths?.high || 0)}</span>
                    </div>
                    <Progress value={Math.min(100, (data?.batchWriter?.queueDepths?.high || 0) / 1000 * 100)} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="text-yellow-600 font-medium">Medium (50ms flush)</span>
                      <span>{formatNumber(data?.batchWriter?.queueDepths?.medium || 0)}</span>
                    </div>
                    <Progress value={Math.min(100, (data?.batchWriter?.queueDepths?.medium || 0) / 2500 * 100)} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="text-blue-600 font-medium">Low (100ms flush)</span>
                      <span>{formatNumber(data?.batchWriter?.queueDepths?.low || 0)}</span>
                    </div>
                    <Progress value={Math.min(100, (data?.batchWriter?.queueDepths?.low || 0) / 5000 * 100)} className="h-2" />
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Brain className="h-5 w-5" />
                AI Model Health
              </CardTitle>
              <CardDescription>
                Load balancer and model status
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="text-center p-3 bg-gray-100 dark:bg-gray-800 rounded-lg">
                  <div className="text-2xl font-bold">{formatNumber(data?.aiModels?.totalRequests || 0)}</div>
                  <div className="text-xs text-muted-foreground">Total Requests</div>
                </div>
                <div className="text-center p-3 bg-gray-100 dark:bg-gray-800 rounded-lg">
                  <div className="text-2xl font-bold">{data?.aiModels?.avgLatency || 0}ms</div>
                  <div className="text-xs text-muted-foreground">Avg Latency</div>
                </div>
                <div className="text-center p-3 bg-gray-100 dark:bg-gray-800 rounded-lg">
                  <div className="text-2xl font-bold">{formatNumber(data?.aiModels?.totalTokens || 0)}</div>
                  <div className="text-xs text-muted-foreground">Tokens Used</div>
                </div>
                <div className="text-center p-3 bg-gray-100 dark:bg-gray-800 rounded-lg">
                  <div className="text-2xl font-bold">{data?.aiModels?.queueDepth || 0}</div>
                  <div className="text-xs text-muted-foreground">Queue Depth</div>
                </div>
              </div>

              <div className="flex items-center justify-between pt-2">
                <span className="text-sm font-medium">Circuit Breakers Open</span>
                <Badge variant={data?.aiModels?.circuitBreakersOpen ? "destructive" : "secondary"}>
                  {data?.aiModels?.circuitBreakersOpen || 0}
                </Badge>
              </div>

              <div className="space-y-2 pt-2">
                <h4 className="text-sm font-medium">Model Status</h4>
                {data?.aiModels?.models && data.aiModels.models.length > 0 ? (
                  data.aiModels.models.map((model) => (
                    <div 
                      key={model.id} 
                      className="flex items-center justify-between p-2 bg-gray-50 dark:bg-gray-800 rounded"
                    >
                      <div className="flex items-center gap-2">
                        {model.healthy && !model.circuitOpen ? (
                          <CheckCircle className="h-4 w-4 text-green-600" />
                        ) : model.circuitOpen ? (
                          <AlertTriangle className="h-4 w-4 text-yellow-600" />
                        ) : (
                          <XCircle className="h-4 w-4 text-red-600" />
                        )}
                        <span className="text-sm font-medium truncate max-w-[150px]">
                          {model.id.substring(0, 8)}...
                        </span>
                      </div>
                      <div className="flex items-center gap-3 text-xs text-muted-foreground">
                        <span>{model.avgLatency}ms</span>
                        <span>{model.errorRate}% err</span>
                        <span>{model.requestsPerMinute}/min</span>
                      </div>
                    </div>
                  ))
                ) : (
                  <p className="text-sm text-muted-foreground">No models configured yet</p>
                )}
              </div>
            </CardContent>
          </Card>
        </div>

        {data?.budget && (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <TrendingUp className="h-5 w-5" />
                Token Budget
              </CardTitle>
              <CardDescription>
                AI usage and cost tracking for this billing period
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div>
                  <div className="flex justify-between text-sm mb-2">
                    <span>Token Usage</span>
                    <span className="font-medium">
                      {formatNumber(data.budget.tokensUsed)} / {formatNumber(data.budget.tokenLimit)}
                    </span>
                  </div>
                  <Progress
                    value={Math.min(100, parseFloat(data.budget.usagePercent) || 0)}
                    className="h-3"
                  />
                  <p className="text-xs text-muted-foreground mt-1">
                    {data.budget.usagePercent}% used
                  </p>
                </div>
                <div className="text-center">
                  <div className="text-3xl font-bold">{formatNumber(data.budget.remaining)}</div>
                  <p className="text-sm text-muted-foreground">
                    tokens remaining this {data.budget.period}
                  </p>
                </div>
                <div>
                  {data.budget.over ? (
                    <div className="flex items-center gap-2 text-sm text-yellow-600">
                      <AlertTriangle className="h-4 w-4" />
                      Token budget exceeded for this {data.budget.period}
                    </div>
                  ) : (
                    <div className="flex items-center gap-2 text-sm text-green-600">
                      <CheckCircle className="h-4 w-4" />
                      Within token budget
                    </div>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* AI Resource Manager Panel */}
        <Card className="border-2 border-blue-200 dark:border-blue-800">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <CardTitle className="flex items-center gap-2">
                <Shield className="h-5 w-5 text-blue-600" />
                AI Resource Manager
              </CardTitle>
              <Badge variant="outline" className="font-mono text-xs">
                Mode: {aiResource?.state?.mode?.toUpperCase() ?? 'AUTO'}
              </Badge>
            </div>
            <CardDescription>
              Adaptive tier routing — automatically escalates from CPU → GPU based on EPS load and AI latency.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Tier Gauge */}
              <div>
                <h4 className="text-sm font-semibold mb-3 flex items-center gap-2">
                  <Layers className="h-4 w-4" />
                  Active Analysis Tier
                </h4>
                <div className="grid grid-cols-4 gap-1">
                  {[
                    { tier: 'rule_based', label: 'RULE BASED', color: 'gray', desc: 'Regex only' },
                    { tier: 'cpu', label: 'CPU', color: 'blue', desc: 'LLM on CPU' },
                    { tier: 'gpu_preferred', label: 'GPU PREF', color: 'purple', desc: 'GPU + CPU fallback' },
                    { tier: 'gpu_forced', label: 'GPU ONLY', color: 'orange', desc: 'GPU required' },
                  ].map(({ tier, label, color, desc }) => {
                    const active = aiResource?.state?.activeTier === tier;
                    const auto_tier = aiResource?.state?.tier;
                    const is_auto_tier = auto_tier === tier;
                    const tc = TIER_COLOR_CLASSES[color] ?? TIER_COLOR_CLASSES.gray;
                    return (
                      <div key={tier} className={`relative p-2 rounded-lg border-2 text-center transition-all ${
                        active
                          ? tc.box
                          : 'border-gray-200 dark:border-gray-700 opacity-50'
                      }`}>
                        {active && (
                          <div className={`absolute -top-1.5 left-1/2 -translate-x-1/2 w-3 h-3 rounded-full ${tc.dot} animate-pulse`} />
                        )}
                        <div className={`text-xs font-bold ${active ? tc.text : 'text-muted-foreground'}`}>
                          {label}
                        </div>
                        <div className="text-xs text-muted-foreground mt-0.5">{desc}</div>
                        {is_auto_tier && aiResource?.state?.mode === 'auto' && !active && (
                          <div className="text-xs text-muted-foreground italic">auto</div>
                        )}
                      </div>
                    );
                  })}
                </div>
                <div className="mt-3 grid grid-cols-2 gap-3 text-sm">
                  <div className="p-2 rounded bg-gray-50 dark:bg-gray-800">
                    <div className="text-muted-foreground text-xs">Current EPS</div>
                    <div className="font-bold">{(aiResource?.state?.currentEps ?? 0).toLocaleString()}</div>
                  </div>
                  <div className="p-2 rounded bg-gray-50 dark:bg-gray-800">
                    <div className="text-muted-foreground text-xs">Avg AI Latency</div>
                    <div className="font-bold">{Math.round(aiResource?.state?.avgAiLatencyMs ?? 0)}ms</div>
                  </div>
                  <div className="p-2 rounded bg-gray-50 dark:bg-gray-800">
                    <div className="text-muted-foreground text-xs">GPU Models</div>
                    <div className={`font-bold ${(aiResource?.state?.gpuModelCount ?? 0) > 0 ? 'text-green-600' : 'text-muted-foreground'}`}>
                      {aiResource?.state?.gpuModelCount ?? 0} configured
                    </div>
                  </div>
                  <div className="p-2 rounded bg-gray-50 dark:bg-gray-800">
                    <div className="text-muted-foreground text-xs">CPU Models</div>
                    <div className="font-bold">{aiResource?.state?.cpuModelCount ?? 0} configured</div>
                  </div>
                </div>
              </div>

              {/* Mode Override Controls */}
              <div>
                <h4 className="text-sm font-semibold mb-3 flex items-center gap-2">
                  <Radio className="h-4 w-4" />
                  Resource Mode Override
                </h4>
                <div className="space-y-2">
                  {[
                    { mode: 'auto', label: 'Auto (Adaptive)', desc: 'Automatically escalates tier based on load', icon: '🤖' },
                    { mode: 'cpu_only', label: 'CPU Only', desc: 'Always use CPU models — ignores GPU entirely', icon: '🖥️' },
                    { mode: 'gpu_always', label: 'GPU Always', desc: 'Force all analysis to GPU models (max quality)', icon: '⚡' },
                    { mode: 'rule_based', label: 'Rule-Based Only', desc: 'Disable LLM — fast regex matching only', icon: '📋' },
                  ].map(({ mode, label, desc, icon }) => {
                    const isActive = aiResource?.state?.mode === mode;
                    return (
                      <button
                        key={mode}
                        onClick={() => setModeMutation.mutate(mode)}
                        disabled={setModeMutation.isPending || !isSuperAdmin}
                        title={!isSuperAdmin ? "Global AI resource mode is superadmin-only" : undefined}
                        className={`w-full text-left p-3 rounded-lg border-2 transition-all flex items-start gap-3 disabled:opacity-60 disabled:cursor-not-allowed ${
                          isActive
                            ? 'border-blue-500 bg-blue-50 dark:bg-blue-950/40'
                            : 'border-gray-200 dark:border-gray-700 hover:border-gray-300 dark:hover:border-gray-600'
                        }`}
                      >
                        <span className="text-lg leading-none">{icon}</span>
                        <div className="min-w-0">
                          <div className={`text-sm font-medium ${isActive ? 'text-blue-700 dark:text-blue-300' : ''}`}>
                            {label}
                            {isActive && <Badge className="ml-2 text-xs" variant="default">Active</Badge>}
                          </div>
                          <div className="text-xs text-muted-foreground">{desc}</div>
                        </div>
                      </button>
                    );
                  })}
                </div>
                <p className="text-xs text-muted-foreground mt-3">
                  Tier auto-escalates: CPU → GPU_PREFERRED at 50K EPS or 5s latency → GPU_FORCED at 200K EPS or 10s latency.
                  60-second hysteresis prevents flapping.
                </p>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="h-5 w-5" />
              System Resources
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div>
                <div className="flex justify-between text-sm mb-2">
                  <span>Memory Usage</span>
                  <span className="font-medium">
                    {data?.system?.memoryMB}MB / {data?.system?.memoryMaxMB}MB
                  </span>
                </div>
                <Progress 
                  value={((data?.system?.memoryMB || 0) / (data?.system?.memoryMaxMB || 1)) * 100} 
                  className="h-3"
                />
              </div>
              <div className="text-center">
                <div className="text-sm text-muted-foreground">System Uptime</div>
                <div className="text-2xl font-bold mt-1">
                  {formatUptime(data?.system?.uptime || 0)}
                </div>
              </div>
              <div className="text-center">
                <div className="text-sm text-muted-foreground">Last Updated</div>
                <div className="text-sm font-medium mt-1">
                  {data?.timestamp && !isNaN(new Date(data.timestamp).getTime()) ? new Date(data.timestamp).toLocaleTimeString() : '-'}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      </main>
    </div>
    </RoleGuard>
  );
}
