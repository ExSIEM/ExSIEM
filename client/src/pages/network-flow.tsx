import { useState, useCallback, useMemo } from "react";
import { ThreatWorldMap } from "@/components/ThreatWorldMap";
import { RoleGuard, AdminOnly } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BarChart2,
  Clock,
  Database,
  ExternalLink,
  Globe,
  Loader2,
  Network,
  RefreshCw,
  Search,
  Server,
  Shield,
  Wifi,
} from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  LineChart,
  Line,
  ResponsiveContainer,
} from "recharts";

// ── Types ─────────────────────────────────────────────────────────────────────

interface NetworkFlow {
  id: string;
  tenantId: string | null;
  collectorIp: string;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: number;
  protocolName: string;
  bytes: number;
  packets: number;
  durationMs: number;
  tcpFlags: number;
  tos: number;
  srcAsn: number;
  dstAsn: number;
  flowVersion: number;
  flowDirection: string;
  threatScore: number;
  isAnomalous: boolean;
  tags: string[];
  flowStartAt: string | null;
  flowEndAt: string | null;
  createdAt: string;
}

interface FlowsResponse {
  flows: NetworkFlow[];
  total: number;
  page: number;
  pageSize: number;
}

interface TalkerEntry {
  ip: string;
  bytes: number;
  flows: number;
}

interface ProtocolEntry {
  protocol: string;
  count: number;
  bytes: number;
}

interface PortEntry {
  port: number;
  count: number;
  bytes: number;
}

interface NetflowStats {
  totalFlows: number;
  totalBytes: number;
  totalPackets: number;
  anomalousFlows: number;
  topSources: TalkerEntry[];
  topDestinations: TalkerEntry[];
  protocolBreakdown: ProtocolEntry[];
  portBreakdown: PortEntry[];
  activeCollectors: number;
}

interface TimelineBucket {
  time: string;
  flows: number;
  bytes: number;
  anomalous: number;
}

interface Conversation {
  srcIp: string;
  dstIp: string;
  bytes: number;
  packets: number;
  flows: number;
  maxThreat: number;
}

interface Collector {
  collectorIp: string;
  totalFlows: number;
  lastSeen: string;
}

// ── Formatters ────────────────────────────────────────────────────────────────

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  return `${(ms / 60_000).toFixed(1)}m`;
}

function formatTime(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? "—" : d.toLocaleTimeString();
}

function formatBucketTime(iso: string): string {
  const d = new Date(iso);
  return `${d.getHours().toString().padStart(2, "0")}:${d.getMinutes().toString().padStart(2, "0")}`;
}

function protocolColor(name: string): string {
  switch (name) {
    case "TCP":   return "text-blue-600 bg-blue-50 dark:bg-blue-900/20";
    case "UDP":   return "text-green-600 bg-green-50 dark:bg-green-900/20";
    case "ICMP":  return "text-yellow-600 bg-yellow-50 dark:bg-yellow-900/20";
    default:      return "text-gray-600 bg-gray-100 dark:bg-gray-800";
  }
}

function threatColor(score: number): string {
  if (score > 7)  return "bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400";
  if (score >= 4) return "bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400";
  if (score >= 1) return "bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-400";
  return "bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400";
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export default function NetworkFlowPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // Filters
  const [srcIpFilter,   setSrcIpFilter]   = useState("");
  const [dstIpFilter,   setDstIpFilter]   = useState("");
  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [anomalousOnly, setAnomalousOnly] = useState(false);
  const [timeRange,     setTimeRange]     = useState("1h");
  const [page,          setPage]          = useState(1);
  const PAGE_SIZE = 50;

  // Applied filters (only applied when user clicks Search)
  const [appliedFilters, setAppliedFilters] = useState({
    srcIp: "", dstIp: "", protocol: "ALL", anomalousOnly: false,
  });

  const applyFilters = useCallback(() => {
    setAppliedFilters({ srcIp: srcIpFilter, dstIp: dstIpFilter, protocol: protocolFilter, anomalousOnly });
    setPage(1);
  }, [srcIpFilter, dstIpFilter, protocolFilter, anomalousOnly]);

  // ── Queries ────────────────────────────────────────────────────────────────

  const flowsQuery = useQuery<FlowsResponse>({
    queryKey: ["/api/netflow/flows", appliedFilters, timeRange, page],
    queryFn: () => {
      const params = new URLSearchParams({ page: String(page), pageSize: String(PAGE_SIZE), timeRange });
      if (appliedFilters.srcIp)              params.set("srcIp", appliedFilters.srcIp);
      if (appliedFilters.dstIp)              params.set("dstIp", appliedFilters.dstIp);
      if (appliedFilters.protocol !== "ALL") params.set("protocol", String(protoNumber(appliedFilters.protocol)));
      if (appliedFilters.anomalousOnly)      params.set("isAnomalous", "true");
      return apiJson<FlowsResponse>(`/api/netflow/flows?${params}`);
    },
    refetchInterval: 30_000,
  });

  const statsQuery = useQuery<NetflowStats>({
    queryKey: ["/api/netflow/stats", timeRange],
    queryFn: () => apiJson<NetflowStats>(`/api/netflow/stats?timeRange=${timeRange}`),
    refetchInterval: 30_000,
  });

  const timelineQuery = useQuery<TimelineBucket[]>({
    queryKey: ["/api/netflow/timeline"],
    queryFn: () => apiJson<TimelineBucket[]>("/api/netflow/timeline"),
    refetchInterval: 60_000,
  });

  const convoQuery = useQuery<Conversation[]>({
    queryKey: ["/api/netflow/top-conversations", timeRange],
    queryFn: () => apiJson<Conversation[]>(`/api/netflow/top-conversations?timeRange=${timeRange}`),
    refetchInterval: 60_000,
  });

  const collectorsQuery = useQuery<Collector[]>({
    queryKey: ["/api/netflow/collectors"],
    queryFn: () => apiJson<Collector[]>("/api/netflow/collectors"),
    refetchInterval: 60_000,
  });

  // ── Mutations ──────────────────────────────────────────────────────────────

  const deleteMutation = useMutation({
    mutationFn: (days: number) => apiJson("/api/netflow/flows", "DELETE", { days }),
    onSuccess: () => {
      // The netflow queries use flat compound keys ("/api/netflow/flows", …), so a
      // queryKey:["/api/netflow"] match hits NONE of them (React Query compares
      // array elements by equality, not string prefix). Use a prefix predicate.
      queryClient.invalidateQueries({ predicate: q => String(q.queryKey[0]).startsWith("/api/netflow") });
      toast({ title: "Old flows deleted successfully" });
    },
    onError: (e: any) => {
      toast({ title: "Failed to delete flows", description: e?.message, variant: "destructive" });
    },
  });

  // ── Stats ──────────────────────────────────────────────────────────────────

  const stats     = statsQuery.data;
  const flows     = flowsQuery.data?.flows    ?? [];
  const total     = flowsQuery.data?.total    ?? 0;
  const timeline  = timelineQuery.data        ?? [];
  const convos    = convoQuery.data           ?? [];
  const collectors = collectorsQuery.data     ?? [];
  const anomalous = flows.filter(f => f.isAnomalous);
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  // Chart data transforms hoisted out of the JSX: building these arrays inline
  // handed Recharts a fresh reference on every render (these queries refetch
  // every 30–60s), forcing needless chart re-processing.
  const topSourcesChartData = useMemo(
    () =>
      (stats?.topSources ?? []).map(s => ({
        name: s.ip && s.ip.length > 15 ? s.ip.slice(0, 15) + "…" : s.ip,
        bytes: s.bytes,
        flows: s.flows,
      })),
    [stats]
  );

  const timelineChartData = useMemo(
    () => (timelineQuery.data ?? []).map(b => ({ ...b, time: formatBucketTime(b.time) })),
    [timelineQuery.data]
  );

  function protoNumber(name: string): number {
    if (name === "TCP")  return 6;
    if (name === "UDP")  return 17;
    if (name === "ICMP") return 1;
    return 0;
  }

  const handleRefreshAll = () => {
    // Prefix-match all flat "/api/netflow/*" query keys (see deleteMutation note).
    queryClient.invalidateQueries({ predicate: q => String(q.queryKey[0]).startsWith("/api/netflow") });
  };

  // Any backing API failing must surface as a prominent recoverable error, not
  // as zero-valued stat tiles (the stats/timeline/collectors tiles render 0 on
  // undefined data, which reads as "no telemetry" when the server is actually
  // failing — Build 50 audit, B50-UI-001).
  const failedQueries = [
    { label: "flows",             q: flowsQuery },
    { label: "statistics",        q: statsQuery },
    { label: "timeline",          q: timelineQuery },
    { label: "top conversations", q: convoQuery },
    { label: "collectors",        q: collectorsQuery },
  ].filter(entry => entry.q.isError);

  // ── Render ─────────────────────────────────────────────────────────────────

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Network Flow Analysis" icon={Network} backTo="/" />

        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">

          {/* Header row */}
          <div className="flex items-center justify-between mb-6">
            <div>
              <h2 className="text-2xl font-bold">Network Flow Analysis</h2>
              <p className="text-muted-foreground">NetFlow v5/v9 and IPFIX traffic intelligence</p>
            </div>
            <div className="flex items-center gap-3">
              <Select value={timeRange} onValueChange={(v) => { setTimeRange(v); setPage(1); }}>
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="1h">Last 1h</SelectItem>
                  <SelectItem value="6h">Last 6h</SelectItem>
                  <SelectItem value="24h">Last 24h</SelectItem>
                  <SelectItem value="7d">Last 7d</SelectItem>
                  <SelectItem value="30d">Last 30d</SelectItem>
                </SelectContent>
              </Select>
              <Button variant="outline" size="sm" onClick={handleRefreshAll}>
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
              {/* Purging flow records is admin-only server-side (DELETE
                  /api/netflow/flows rejects non-admins with 403 "Admin access
                  required to delete flow records"). The page itself is
                  analyst-visible, so gate JUST this destructive control to
                  admins — otherwise every analyst/content-developer saw a Purge
                  button that 403'd on click. Mirrors the admin-only destructive
                  actions on the dark-web page. */}
              <AdminOnly>
                <Button
                  variant="outline"
                  size="sm"
                  className="text-red-600 border-red-200 hover:bg-red-50"
                  onClick={() => deleteMutation.mutate(30)}
                  disabled={deleteMutation.isPending}
                >
                  {deleteMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
                  Purge &gt;30d
                </Button>
              </AdminOnly>
            </div>
          </div>

          {/* ── Backend failure banner ────────────────────────────────────────── */}
          {failedQueries.length > 0 && (
            <Card className="mb-6 border-red-300 bg-red-50 dark:bg-red-900/20 dark:border-red-800" role="alert">
              <CardContent className="p-4 flex items-start gap-3">
                <AlertTriangle className="h-5 w-5 text-red-600 flex-shrink-0 mt-0.5" />
                <div className="flex-1">
                  <p className="font-medium text-red-700 dark:text-red-400">
                    Network Flow data could not be loaded
                  </p>
                  <p className="text-sm text-red-600/90 dark:text-red-400/90 mt-1">
                    The server failed to return {failedQueries.map(f => f.label).join(", ")}.
                    The figures below may be incomplete — this is a server error, not an absence of network telemetry.
                  </p>
                </div>
                <Button variant="outline" size="sm" onClick={handleRefreshAll}>
                  <RefreshCw className="h-4 w-4 mr-2" />
                  Retry
                </Button>
              </CardContent>
            </Card>
          )}

          {/* ── Stats Row ─────────────────────────────────────────────────────── */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-3">
                  <Activity className="h-5 w-5 text-blue-600 flex-shrink-0" />
                  <div>
                    <p className="text-2xl font-bold">{(stats?.totalFlows ?? 0).toLocaleString()}</p>
                    <p className="text-sm text-muted-foreground">Total Flows</p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-3">
                  <Database className="h-5 w-5 text-purple-600 flex-shrink-0" />
                  <div>
                    <p className="text-2xl font-bold">{formatBytes(stats?.totalBytes ?? 0)}</p>
                    <p className="text-sm text-muted-foreground">Total Bytes</p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-3">
                  <AlertTriangle className={`h-5 w-5 flex-shrink-0 ${(stats?.anomalousFlows ?? 0) > 0 ? "text-red-600" : "text-gray-500 dark:text-gray-400"}`} />
                  <div>
                    <p className={`text-2xl font-bold ${(stats?.anomalousFlows ?? 0) > 0 ? "text-red-600" : ""}`}>
                      {(stats?.anomalousFlows ?? 0).toLocaleString()}
                    </p>
                    <p className="text-sm text-muted-foreground">Anomalous Flows</p>
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center gap-3">
                  <Server className="h-5 w-5 text-green-600 flex-shrink-0" />
                  <div>
                    <p className="text-2xl font-bold">{stats?.activeCollectors ?? collectors.length}</p>
                    <p className="text-sm text-muted-foreground">Active Collectors</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* ── Tabs ──────────────────────────────────────────────────────────── */}
          <Tabs defaultValue="flows" className="space-y-4">
            <TabsList>
              <TabsTrigger value="flows">Flow Table</TabsTrigger>
              <TabsTrigger value="talkers">Top Talkers</TabsTrigger>
              <TabsTrigger value="timeline">Timeline</TabsTrigger>
              <TabsTrigger value="threats">Threat Map</TabsTrigger>
            </TabsList>

            {/* ── Flow Table ─────────────────────────────────────────────────── */}
            <TabsContent value="flows" className="space-y-4">
              {/* Filter bar */}
              <Card>
                <CardContent className="p-4">
                  <div className="flex flex-wrap gap-3 items-end">
                    <div className="flex flex-col gap-1">
                      <Label className="text-xs text-muted-foreground">Src IP</Label>
                      <Input
                        placeholder="e.g. 192.168.1.1"
                        value={srcIpFilter}
                        onChange={(e) => setSrcIpFilter(e.target.value)}
                        className="w-40"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <Label className="text-xs text-muted-foreground">Dst IP</Label>
                      <Input
                        placeholder="e.g. 10.0.0.1"
                        value={dstIpFilter}
                        onChange={(e) => setDstIpFilter(e.target.value)}
                        className="w-40"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <Label className="text-xs text-muted-foreground">Protocol</Label>
                      <Select value={protocolFilter} onValueChange={setProtocolFilter}>
                        <SelectTrigger className="w-32">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="ALL">All</SelectItem>
                          <SelectItem value="TCP">TCP</SelectItem>
                          <SelectItem value="UDP">UDP</SelectItem>
                          <SelectItem value="ICMP">ICMP</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="flex items-center gap-2 pb-1">
                      <Switch
                        id="anomalous-only"
                        checked={anomalousOnly}
                        onCheckedChange={setAnomalousOnly}
                      />
                      <Label htmlFor="anomalous-only" className="text-sm cursor-pointer">
                        Anomalous only
                      </Label>
                    </div>
                    <Button onClick={applyFilters} size="sm">
                      <Search className="h-4 w-4 mr-2" />
                      Search
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        setSrcIpFilter("");
                        setDstIpFilter("");
                        setProtocolFilter("ALL");
                        setAnomalousOnly(false);
                        setAppliedFilters({ srcIp: "", dstIp: "", protocol: "ALL", anomalousOnly: false });
                        setPage(1);
                      }}
                    >
                      Clear
                    </Button>
                  </div>
                </CardContent>
              </Card>

              {/* Table */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base flex items-center justify-between">
                    <span>
                      Flows
                      <span className="ml-2 text-sm font-normal text-muted-foreground">
                        ({total.toLocaleString()} total)
                      </span>
                    </span>
                  </CardTitle>
                </CardHeader>
                <CardContent className="p-0">
                  {flowsQuery.isLoading ? (
                    <div className="flex items-center justify-center py-12">
                      <Loader2 className="h-6 w-6 animate-spin" />
                    </div>
                  ) : flowsQuery.isError ? (
                    <div className="py-12 text-center text-red-500">
                      <p>Failed to load network flows. Please refresh the page.</p>
                    </div>
                  ) : flows.length === 0 ? (
                    <div className="py-12 text-center">
                      <Wifi className="h-8 w-8 mx-auto text-muted-foreground mb-3" />
                      <p className="text-muted-foreground">No flows found</p>
                      <p className="text-xs text-muted-foreground mt-1">Configure NetFlow export on your routers/switches pointing to UDP port 2055</p>
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Src IP</TableHead>
                            <TableHead>Dst IP</TableHead>
                            <TableHead className="text-right">Src Port</TableHead>
                            <TableHead className="text-right">Dst Port</TableHead>
                            <TableHead>Protocol</TableHead>
                            <TableHead className="text-right">Bytes</TableHead>
                            <TableHead className="text-right">Packets</TableHead>
                            <TableHead className="text-right">Duration</TableHead>
                            <TableHead className="text-right">Threat</TableHead>
                            <TableHead>Time</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {flows.map((flow) => (
                            <TableRow
                              key={flow.id}
                              className={flow.isAnomalous ? "bg-red-50/50 dark:bg-red-900/10" : ""}
                            >
                              <TableCell className="font-mono text-xs">{flow.srcIp}</TableCell>
                              <TableCell className="font-mono text-xs">{flow.dstIp}</TableCell>
                              <TableCell className="text-right font-mono text-xs">{flow.srcPort}</TableCell>
                              <TableCell className="text-right font-mono text-xs">{flow.dstPort}</TableCell>
                              <TableCell>
                                <Badge variant="outline" className={`text-xs ${protocolColor(flow.protocolName)}`}>
                                  {flow.protocolName}
                                </Badge>
                              </TableCell>
                              <TableCell className="text-right text-xs">{formatBytes(flow.bytes)}</TableCell>
                              <TableCell className="text-right text-xs">{(flow.packets ?? 0).toLocaleString()}</TableCell>
                              <TableCell className="text-right text-xs">{formatDuration(flow.durationMs)}</TableCell>
                              <TableCell className="text-right">
                                {flow.threatScore > 0 ? (
                                  <Badge className={`text-xs ${threatColor(flow.threatScore)}`}>
                                    {(flow.threatScore ?? 0).toFixed(1)}
                                  </Badge>
                                ) : (
                                  <span className="text-xs text-muted-foreground">0</span>
                                )}
                              </TableCell>
                              <TableCell className="text-xs text-muted-foreground">{formatTime(flow.createdAt)}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  )}

                  {/* Pagination */}
                  {totalPages > 1 && (
                    <div className="flex items-center justify-between px-4 py-3 border-t">
                      <p className="text-sm text-muted-foreground">
                        Page {page} of {totalPages}
                      </p>
                      <div className="flex gap-2">
                        <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage(p => Math.max(1, p - 1))}>
                          Previous
                        </Button>
                        <Button variant="outline" size="sm" disabled={page >= totalPages} onClick={() => setPage(p => Math.min(totalPages, p + 1))}>
                          Next
                        </Button>
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            {/* ── Top Talkers ────────────────────────────────────────────────── */}
            <TabsContent value="talkers" className="space-y-4">
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Top Sources table */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <Globe className="h-4 w-4 text-blue-600" />
                      Top Sources (by Bytes)
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="p-0">
                    {statsQuery.isLoading ? (
                      <div className="flex items-center justify-center py-8">
                        <Loader2 className="h-5 w-5 animate-spin" />
                      </div>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>#</TableHead>
                            <TableHead>IP Address</TableHead>
                            <TableHead className="text-right">Bytes</TableHead>
                            <TableHead className="text-right">Flows</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {(stats?.topSources ?? []).map((src, i) => (
                            <TableRow key={src.ip}>
                              <TableCell className="text-muted-foreground text-xs w-8">{i + 1}</TableCell>
                              <TableCell className="font-mono text-xs">{src.ip}</TableCell>
                              <TableCell className="text-right text-xs">{formatBytes(src.bytes)}</TableCell>
                              <TableCell className="text-right text-xs">{(src.flows ?? 0).toLocaleString()}</TableCell>
                            </TableRow>
                          ))}
                          {(stats?.topSources ?? []).length === 0 && (
                            <TableRow>
                              <TableCell colSpan={4} className="text-center text-muted-foreground py-6 text-sm">
                                No data available
                              </TableCell>
                            </TableRow>
                          )}
                        </TableBody>
                      </Table>
                    )}
                  </CardContent>
                </Card>

                {/* Top Destinations table */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <Shield className="h-4 w-4 text-purple-600" />
                      Top Destinations (by Bytes)
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="p-0">
                    {statsQuery.isLoading ? (
                      <div className="flex items-center justify-center py-8">
                        <Loader2 className="h-5 w-5 animate-spin" />
                      </div>
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>#</TableHead>
                            <TableHead>IP Address</TableHead>
                            <TableHead className="text-right">Bytes</TableHead>
                            <TableHead className="text-right">Flows</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {(stats?.topDestinations ?? []).map((dst, i) => (
                            <TableRow key={dst.ip}>
                              <TableCell className="text-muted-foreground text-xs w-8">{i + 1}</TableCell>
                              <TableCell className="font-mono text-xs">{dst.ip}</TableCell>
                              <TableCell className="text-right text-xs">{formatBytes(dst.bytes)}</TableCell>
                              <TableCell className="text-right text-xs">{(dst.flows ?? 0).toLocaleString()}</TableCell>
                            </TableRow>
                          ))}
                          {(stats?.topDestinations ?? []).length === 0 && (
                            <TableRow>
                              <TableCell colSpan={4} className="text-center text-muted-foreground py-6 text-sm">
                                No data available
                              </TableCell>
                            </TableRow>
                          )}
                        </TableBody>
                      </Table>
                    )}
                  </CardContent>
                </Card>
              </div>

              {/* Bar chart — top 10 sources */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <BarChart2 className="h-4 w-4 text-blue-600" />
                    Top 10 Source IPs — Traffic Volume
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {statsQuery.isLoading ? (
                    <div className="flex items-center justify-center h-48">
                      <Loader2 className="h-6 w-6 animate-spin" />
                    </div>
                  ) : (stats?.topSources ?? []).length === 0 ? (
                    <div className="flex items-center justify-center h-48 text-muted-foreground">
                      <p className="text-sm">No flow data yet. Configure NetFlow export on your network devices.</p>
                    </div>
                  ) : (
                    <ResponsiveContainer width="100%" height={280}>
                      <BarChart
                        data={topSourcesChartData}
                        margin={{ top: 5, right: 20, left: 20, bottom: 60 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
                        <XAxis
                          dataKey="name"
                          angle={-35}
                          textAnchor="end"
                          tick={{ fontSize: 11 }}
                          interval={0}
                        />
                        <YAxis
                          tickFormatter={(v: number) => formatBytes(v)}
                          tick={{ fontSize: 11 }}
                          width={70}
                        />
                        <Tooltip
                          formatter={(value: number, name: string) =>
                            name === "bytes" ? [formatBytes(value), "Bytes"] : [value.toLocaleString(), "Flows"]
                          }
                        />
                        <Legend />
                        <Bar dataKey="bytes" name="Bytes" fill="#3b82f6" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                      </BarChart>
                    </ResponsiveContainer>
                  )}
                </CardContent>
              </Card>

              {/* Protocol & Port breakdown */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Protocol Breakdown</CardTitle>
                  </CardHeader>
                  <CardContent className="p-0">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Protocol</TableHead>
                          <TableHead className="text-right">Flows</TableHead>
                          <TableHead className="text-right">Bytes</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {(stats?.protocolBreakdown ?? []).map(p => (
                          <TableRow key={p.protocol}>
                            <TableCell>
                              <Badge variant="outline" className={`text-xs ${protocolColor(p.protocol)}`}>
                                {p.protocol}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-right text-xs">{(p.count ?? 0).toLocaleString()}</TableCell>
                            <TableCell className="text-right text-xs">{formatBytes(p.bytes)}</TableCell>
                          </TableRow>
                        ))}
                        {(stats?.protocolBreakdown ?? []).length === 0 && (
                          <TableRow>
                            <TableCell colSpan={3} className="text-center py-4 text-sm text-muted-foreground">
                              No data
                            </TableCell>
                          </TableRow>
                        )}
                      </TableBody>
                    </Table>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Top Destination Ports</CardTitle>
                  </CardHeader>
                  <CardContent className="p-0">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Port</TableHead>
                          <TableHead className="text-right">Flows</TableHead>
                          <TableHead className="text-right">Bytes</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {(stats?.portBreakdown ?? []).map(p => (
                          <TableRow key={p.port}>
                            <TableCell className="font-mono text-xs">{p.port}</TableCell>
                            <TableCell className="text-right text-xs">{(p.count ?? 0).toLocaleString()}</TableCell>
                            <TableCell className="text-right text-xs">{formatBytes(p.bytes)}</TableCell>
                          </TableRow>
                        ))}
                        {(stats?.portBreakdown ?? []).length === 0 && (
                          <TableRow>
                            <TableCell colSpan={3} className="text-center py-4 text-sm text-muted-foreground">
                              No data
                            </TableCell>
                          </TableRow>
                        )}
                      </TableBody>
                    </Table>
                  </CardContent>
                </Card>
              </div>
            </TabsContent>

            {/* ── Timeline ───────────────────────────────────────────────────── */}
            <TabsContent value="timeline" className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <Clock className="h-4 w-4 text-blue-600" />
                    Flow Count — Last Hour (5-min buckets)
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {timelineQuery.isLoading ? (
                    <div className="flex items-center justify-center h-48">
                      <Loader2 className="h-6 w-6 animate-spin" />
                    </div>
                  ) : timeline.length === 0 ? (
                    <div className="flex items-center justify-center h-[280px] text-gray-500 dark:text-gray-400 text-sm">No flow timeline data available</div>
                  ) : (
                    <ResponsiveContainer width="100%" height={280}>
                      <LineChart
                        data={timelineChartData}
                        margin={{ top: 5, right: 20, left: 20, bottom: 5 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" opacity={0.3} />
                        <XAxis dataKey="time" tick={{ fontSize: 11 }} />
                        <YAxis yAxisId="left" tick={{ fontSize: 11 }} />
                        <YAxis
                          yAxisId="right"
                          orientation="right"
                          tickFormatter={(v: number) => formatBytes(v)}
                          tick={{ fontSize: 11 }}
                          width={70}
                        />
                        <Tooltip
                          formatter={(value: number, name: string) => {
                            if (name === "bytes") return [formatBytes(value), "Bytes"];
                            return [value.toLocaleString(), name === "flows" ? "Flows" : "Anomalous"];
                          }}
                        />
                        <Legend />
                        <Line
                          yAxisId="left"
                          type="monotone"
                          dataKey="flows"
                          stroke="#3b82f6"
                          strokeWidth={2}
                          dot={false}
                          name="Flows"
                          isAnimationActive={false}
                        />
                        <Line
                          yAxisId="right"
                          type="monotone"
                          dataKey="bytes"
                          stroke="#8b5cf6"
                          strokeWidth={2}
                          dot={false}
                          name="Bytes"
                          isAnimationActive={false}
                        />
                        <Line
                          yAxisId="left"
                          type="monotone"
                          dataKey="anomalous"
                          stroke="#ef4444"
                          strokeWidth={2}
                          dot={false}
                          name="Anomalous"
                          strokeDasharray="4 2"
                          isAnimationActive={false}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  )}
                </CardContent>
              </Card>

              {/* Top conversations table */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">Top 20 Conversations</CardTitle>
                </CardHeader>
                <CardContent className="p-0">
                  {convoQuery.isLoading ? (
                    <div className="flex items-center justify-center py-8">
                      <Loader2 className="h-5 w-5 animate-spin" />
                    </div>
                  ) : convos.length === 0 ? (
                    <div className="py-8 text-center text-sm text-muted-foreground">
                      No conversation data available
                    </div>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Src IP</TableHead>
                          <TableHead></TableHead>
                          <TableHead>Dst IP</TableHead>
                          <TableHead className="text-right">Bytes</TableHead>
                          <TableHead className="text-right">Packets</TableHead>
                          <TableHead className="text-right">Flows</TableHead>
                          <TableHead className="text-right">Max Threat</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {convos.map((c, i) => (
                          <TableRow key={`${c.srcIp}-${c.dstIp}-${i}`}>
                            <TableCell className="font-mono text-xs">{c.srcIp}</TableCell>
                            <TableCell className="text-muted-foreground">
                              <ArrowRight className="h-3 w-3" />
                            </TableCell>
                            <TableCell className="font-mono text-xs">{c.dstIp}</TableCell>
                            <TableCell className="text-right text-xs">{formatBytes(c.bytes)}</TableCell>
                            <TableCell className="text-right text-xs">{(c.packets ?? 0).toLocaleString()}</TableCell>
                            <TableCell className="text-right text-xs">{(c.flows ?? 0).toLocaleString()}</TableCell>
                            <TableCell className="text-right">
                              {c.maxThreat > 0 ? (
                                <Badge className={`text-xs ${threatColor(c.maxThreat)}`}>
                                  {(c.maxThreat ?? 0).toFixed(1)}
                                </Badge>
                              ) : (
                                <span className="text-xs text-muted-foreground">0</span>
                              )}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            {/* ── Threat Map ─────────────────────────────────────────────────── */}
            <TabsContent value="threats" className="space-y-4">
              {/* Summary stats */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <Card className="border-red-200 bg-red-50/50 dark:bg-red-900/10">
                  <CardContent className="p-4 flex items-center gap-3">
                    <AlertTriangle className="h-6 w-6 text-red-600 flex-shrink-0" />
                    <div>
                      <p className="text-xl font-bold text-red-600">
                        {flows.filter(f => f.isAnomalous).length}
                      </p>
                      <p className="text-xs text-muted-foreground">Anomalous (current page)</p>
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="p-4 flex items-center gap-3">
                    <Shield className="h-6 w-6 text-orange-500 flex-shrink-0" />
                    <div>
                      <p className="text-xl font-bold">
                        {flows.filter(f => f.threatScore >= 4 && f.threatScore <= 7).length}
                      </p>
                      <p className="text-xs text-muted-foreground">Medium Threat (4–7)</p>
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="p-4 flex items-center gap-3">
                    <Server className="h-6 w-6 text-green-500 flex-shrink-0" />
                    <div>
                      <p className="text-xl font-bold">{collectors.length}</p>
                      <p className="text-xs text-muted-foreground">Collector Sources</p>
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Live threat world map */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <Globe className="h-4 w-4 text-blue-500" />
                    Live Attack Origins
                  </CardTitle>
                </CardHeader>
                <CardContent className="p-0 overflow-hidden rounded-b-lg">
                  <ThreatWorldMap height={480} />
                </CardContent>
              </Card>

              {/* Collectors list */}
              {collectors.length > 0 && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <Server className="h-4 w-4 text-green-600" />
                      Active NetFlow Collectors
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="p-0">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Collector IP</TableHead>
                          <TableHead className="text-right">Total Flows</TableHead>
                          <TableHead>Last Seen</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {collectors.map(c => (
                          <TableRow key={c.collectorIp}>
                            <TableCell className="font-mono text-xs">{c.collectorIp}</TableCell>
                            <TableCell className="text-right text-xs">{(c.totalFlows ?? 0).toLocaleString()}</TableCell>
                            <TableCell className="text-xs text-muted-foreground">
                              {c.lastSeen && !isNaN(new Date(c.lastSeen).getTime()) ? new Date(c.lastSeen).toLocaleString() : "—"}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </CardContent>
                </Card>
              )}

              {/* Anomalous flows list */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base flex items-center gap-2">
                    <AlertTriangle className="h-4 w-4 text-red-600" />
                    Anomalous Flows (current page)
                  </CardTitle>
                </CardHeader>
                <CardContent className="p-0">
                  {flowsQuery.isLoading ? (
                    <div className="flex items-center justify-center py-8">
                      <Loader2 className="h-5 w-5 animate-spin" />
                    </div>
                  ) : anomalous.length === 0 ? (
                    <div className="py-10 text-center">
                      <Shield className="h-8 w-8 mx-auto text-green-500 mb-3" />
                      <p className="text-sm text-muted-foreground">No anomalous flows detected in current view</p>
                      <p className="text-xs text-muted-foreground mt-1">Switch to the Flow Table tab and filter by time range to load more data</p>
                    </div>
                  ) : (
                    <div className="divide-y">
                      {anomalous.map((flow) => (
                        <div key={flow.id} className="p-4 hover:bg-gray-50 dark:hover:bg-gray-800/50 transition-colors">
                          <div className="flex items-start justify-between gap-4">
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2 mb-2">
                                <Badge className={`text-xs ${threatColor(flow.threatScore)}`}>
                                  Threat: {(flow.threatScore ?? 0).toFixed(1)}
                                </Badge>
                                <Badge variant="outline" className={`text-xs ${protocolColor(flow.protocolName)}`}>
                                  {flow.protocolName}
                                </Badge>
                                <span className="text-xs text-muted-foreground">
                                  {flow.flowDirection}
                                </span>
                              </div>

                              <div className="flex items-center gap-2 font-mono text-sm">
                                <span className="font-medium">{flow.srcIp}:{flow.srcPort}</span>
                                <ArrowRight className="h-3 w-3 text-muted-foreground flex-shrink-0" />
                                <span className="font-medium">{flow.dstIp}:{flow.dstPort}</span>
                              </div>

                              <div className="flex items-center gap-4 mt-1 text-xs text-muted-foreground">
                                <span>{formatBytes(flow.bytes)}</span>
                                <span>{(flow.packets ?? 0).toLocaleString()} pkts</span>
                                <span>{formatDuration(flow.durationMs)}</span>
                                <span>v{flow.flowVersion}</span>
                                <span>{formatTime(flow.createdAt)}</span>
                              </div>

                              {Array.isArray(flow.tags) && flow.tags.length > 0 && (
                                <div className="flex flex-wrap gap-1 mt-2">
                                  {flow.tags.map((tag: string) => (
                                    <Badge
                                      key={tag}
                                      variant="outline"
                                      className="text-xs bg-red-50 text-red-700 border-red-200 dark:bg-red-900/20 dark:text-red-400"
                                    >
                                      {tag}
                                    </Badge>
                                  ))}
                                </div>
                              )}
                            </div>

                            <Button
                              variant="ghost"
                              size="sm"
                              className="flex-shrink-0 text-xs"
                              onClick={() => {
                                const params = new URLSearchParams({
                                  q: `srcIp:"${flow.srcIp}" OR dstIp:"${flow.dstIp}"`,
                                });
                                window.open(`/log-search?${params}`, "_blank");
                              }}
                            >
                              <ExternalLink className="h-3 w-3 mr-1" />
                              Log Search
                            </Button>
                          </div>
                        </div>
                      ))}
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
