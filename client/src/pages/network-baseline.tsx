import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery } from "@tanstack/react-query";
import { apiJson } from "@/lib/queryClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Activity,
  AlertTriangle,
  Clock,
  RefreshCw,
  Server,
  TrendingUp,
  Wifi,
  Loader2,
  ChevronRight,
  BarChart2,
} from "lucide-react";
import { queryClient } from "@/lib/queryClient";

interface TopIp {
  ip: string;
  events: number;
  lastSeen: string;
}

interface NetworkBaseline {
  entityId: string;
  entityType: "ip" | "subnet";
  tenantId: string;
  avgDailyEvents: number;
  stdDevDailyEvents: number;
  topDestinationPorts: number[];
  topProtocols: string[];
  typicalActiveHours: number[];
  topCategories: string[];
  firstSeen: string;
  lastUpdated: string;
  sampleDays: number;
}

interface NetworkAnomaly {
  entityId: string;
  anomalyType: "volume_spike" | "new_port" | "off_hours" | "new_destination" | "protocol_change";
  severity: "low" | "medium" | "high" | "critical";
  description: string;
  observedValue: number | string;
  expectedValue: number | string;
  timestamp: string;
}

interface BaselineData {
  baseline: NetworkBaseline;
  anomalies: NetworkAnomaly[];
}

const severityColors: Record<string, string> = {
  low: "bg-blue-500/20 text-blue-300 border-blue-500/30",
  medium: "bg-yellow-500/20 text-yellow-300 border-yellow-500/30",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/30",
  critical: "bg-red-500/20 text-red-300 border-red-500/30",
};

const anomalyTypeLabels: Record<string, string> = {
  volume_spike: "Volume Spike",
  new_port: "New Port",
  off_hours: "Off-Hours",
  new_destination: "New Destination",
  protocol_change: "Protocol Change",
};

function HoursHeatmap({ hours }: { hours: number[] }) {
  const activeSet = new Set(hours);
  return (
    <div className="flex flex-wrap gap-1">
      {Array.from({ length: 24 }, (_, h) => (
        <div
          key={h}
          title={`${String(h).padStart(2, "0")}:00`}
          className={`w-6 h-6 rounded text-xs flex items-center justify-center font-mono border ${
            activeSet.has(h)
              ? "bg-cyan-500/40 border-cyan-400 text-cyan-200"
              : "bg-slate-800/50 border-slate-700 text-slate-600"
          }`}
        >
          {h}
        </div>
      ))}
    </div>
  );
}

function BaselinePanel({ ip }: { ip: string }) {
  const { data, isLoading, isError, error } = useQuery<BaselineData>({
    queryKey: ["/api/network/baseline", ip],
    queryFn: () => apiJson<BaselineData>(`/api/network/baseline/${encodeURIComponent(ip)}`),
    staleTime: 60_000,
    retry: false,
  });

  if (isLoading) {
    return (
      <div className="flex items-center gap-2 p-6 text-slate-400">
        <Loader2 className="h-4 w-4 animate-spin" />
        Computing baseline for {ip}…
      </div>
    );
  }

  if (isError || !data) {
    return (
      <div className="p-6 text-slate-400">
        {/* apiJson throws Error(extractMessage(res)) with NO status prefix, so match the
            server's actual 404 body ("No baseline data available…") — the old 404/status
            checks never matched, so the friendly empty state was dead. */}
        {(error as any)?.message?.includes("No baseline") || (error as any)?.message?.includes("404") || (error as any)?.status === 404
          ? `No baseline data available for ${ip} — needs at least some recent log activity.`
          : `Failed to load baseline for ${ip}.`}
      </div>
    );
  }

  // Normalize possibly-partial payloads: a server response missing the arrays
  // would crash the panel (`.length`/`.map` on undefined).
  const baseline = { ...(data.baseline ?? {}) } as BaselineData["baseline"];
  baseline.typicalActiveHours = Array.isArray(baseline.typicalActiveHours) ? baseline.typicalActiveHours : [];
  baseline.topCategories = Array.isArray(baseline.topCategories) ? baseline.topCategories : [];
  const anomalies = Array.isArray(data.anomalies) ? data.anomalies : [];

  return (
    <div className="space-y-4 p-4">
      {/* Baseline Stats */}
      <div className="grid grid-cols-3 gap-3">
        <div className="bg-slate-800/60 rounded-lg p-3 border border-slate-700">
          <div className="text-xs text-slate-400 mb-1">Avg Daily Events</div>
          <div className="text-xl font-bold text-cyan-300">{(baseline.avgDailyEvents ?? 0).toLocaleString()}</div>
          <div className="text-xs text-slate-500 dark:text-slate-400">±{(baseline.stdDevDailyEvents ?? 0).toLocaleString()} std dev</div>
        </div>
        <div className="bg-slate-800/60 rounded-lg p-3 border border-slate-700">
          <div className="text-xs text-slate-400 mb-1">Sample Days</div>
          <div className="text-xl font-bold text-cyan-300">{baseline.sampleDays}</div>
          <div className="text-xs text-slate-500 dark:text-slate-400">since {baseline.firstSeen}</div>
        </div>
        <div className="bg-slate-800/60 rounded-lg p-3 border border-slate-700">
          <div className="text-xs text-slate-400 mb-1">Anomalies</div>
          <div className={`text-xl font-bold ${anomalies.length > 0 ? "text-red-400" : "text-green-400"}`}>
            {anomalies.length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400">detected now</div>
        </div>
      </div>

      {/* Active Hours Heatmap */}
      <div className="bg-slate-800/40 rounded-lg p-4 border border-slate-700">
        <div className="text-sm font-medium text-slate-300 mb-3 flex items-center gap-2">
          <Clock className="h-4 w-4 text-cyan-400" />
          Typical Active Hours
        </div>
        {baseline.typicalActiveHours.length > 0 ? (
          <HoursHeatmap hours={baseline.typicalActiveHours} />
        ) : (
          <span className="text-slate-500 dark:text-slate-400 text-sm">No hour data available</span>
        )}
      </div>

      {/* Top Categories */}
      {baseline.topCategories.length > 0 && (
        <div className="bg-slate-800/40 rounded-lg p-4 border border-slate-700">
          <div className="text-sm font-medium text-slate-300 mb-3 flex items-center gap-2">
            <BarChart2 className="h-4 w-4 text-cyan-400" />
            Top Event Categories
          </div>
          <div className="flex flex-wrap gap-2">
            {baseline.topCategories.map((cat) => (
              <Badge key={cat} variant="outline" className="text-xs text-slate-300 border-slate-600">
                {cat}
              </Badge>
            ))}
          </div>
        </div>
      )}

      {/* Anomalies */}
      {anomalies.length > 0 && (
        <div className="bg-slate-800/40 rounded-lg p-4 border border-red-800/30">
          <div className="text-sm font-medium text-red-300 mb-3 flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-red-400" />
            Detected Anomalies
          </div>
          <div className="space-y-2">
            {anomalies.map((anomaly, idx) => (
              <div
                key={`${anomaly.anomalyType ?? "a"}-${anomaly.severity ?? "s"}-${idx}`}
                className="flex items-start gap-3 p-3 rounded bg-slate-900/60 border border-slate-700"
              >
                <Badge
                  variant="outline"
                  className={`text-xs shrink-0 ${severityColors[anomaly.severity] ?? "text-slate-300 border-slate-600"}`}
                >
                  {(anomaly.severity ?? "unknown").toUpperCase()}
                </Badge>
                <div className="min-w-0">
                  <div className="text-xs font-medium text-slate-300">
                    {anomalyTypeLabels[anomaly.anomalyType] ?? anomaly.anomalyType}
                  </div>
                  <div className="text-xs text-slate-400 mt-0.5 break-words">{anomaly.description}</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                    Observed: <span className="text-slate-300">{anomaly.observedValue}</span>
                    {" / "}
                    Expected: <span className="text-slate-300">{anomaly.expectedValue}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="text-xs text-slate-600">
        Last updated: {baseline.lastUpdated && !isNaN(new Date(baseline.lastUpdated).getTime()) ? new Date(baseline.lastUpdated).toLocaleString() : "—"}
      </div>
    </div>
  );
}

export default function NetworkBaselinePage() {
  const { toast } = useToast();
  const [selectedIp, setSelectedIp] = useState<string | null>(null);

  const {
    data: topIpsData,
    isLoading: topIpsLoading,
    refetch: refetchTopIps,
  } = useQuery<{ ips: TopIp[] }>({
    queryKey: ["/api/network/top-ips"],
    queryFn: () => apiJson<{ ips: TopIp[] }>("/api/network/top-ips?limit=20"),
    staleTime: 60_000,
  });

  const ips = topIpsData?.ips ?? [];

  // Aggregate stats
  const totalIps = ips.length;
  const totalEvents = ips.reduce((sum, ip) => sum + ip.events, 0);
  const avgEventsPerIp = totalIps > 0 ? Math.round(totalEvents / totalIps) : 0;

  function handleRefresh() {
    queryClient.invalidateQueries({ queryKey: ["/api/network/top-ips"] });
    if (selectedIp) {
      queryClient.invalidateQueries({ queryKey: ["/api/network/baseline", selectedIp] });
    }
    refetchTopIps();
    toast({ title: "Refreshed", description: "Network baseline data refreshed." });
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-[#060e1a] text-white">
        <SIEMNavigation title="Network Baseline" />
        <div className="p-6 space-y-6">
          {/* Header */}
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-bold text-white flex items-center gap-2">
                <Activity className="h-6 w-6 text-cyan-400" />
                Network Baseline
              </h1>
              <p className="text-sm text-slate-400 mt-1">
                Traffic profiling and behavioral anomaly detection per IP address
              </p>
            </div>
            <Button
              onClick={handleRefresh}
              variant="outline"
              className="border-slate-600 text-slate-300 hover:bg-slate-800"
            >
              <RefreshCw className="h-4 w-4 mr-2" />
              Refresh Baseline
            </Button>
          </div>

          {/* Stats Cards */}
          <div className="grid grid-cols-3 gap-4">
            <Card className="bg-slate-900/60 border-slate-700">
              <CardContent className="p-4 flex items-center gap-3">
                <div className="p-2 bg-cyan-500/10 rounded-lg">
                  <Wifi className="h-5 w-5 text-cyan-400" />
                </div>
                <div>
                  <div className="text-xs text-slate-400">Monitored IPs</div>
                  <div className="text-2xl font-bold text-white">{totalIps}</div>
                </div>
              </CardContent>
            </Card>
            <Card className="bg-slate-900/60 border-slate-700">
              <CardContent className="p-4 flex items-center gap-3">
                <div className="p-2 bg-orange-500/10 rounded-lg">
                  <AlertTriangle className="h-5 w-5 text-orange-400" />
                </div>
                <div>
                  <div className="text-xs text-slate-400">Selected IP Anomalies</div>
                  <div className="text-2xl font-bold text-white">
                    {selectedIp ? "—" : "—"}
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="bg-slate-900/60 border-slate-700">
              <CardContent className="p-4 flex items-center gap-3">
                <div className="p-2 bg-purple-500/10 rounded-lg">
                  <TrendingUp className="h-5 w-5 text-purple-400" />
                </div>
                <div>
                  <div className="text-xs text-slate-400">Avg Events / IP (7d)</div>
                  <div className="text-2xl font-bold text-white">{avgEventsPerIp.toLocaleString()}</div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Main Content: IP Table + Baseline Panel */}
          <div className="grid grid-cols-2 gap-6">
            {/* Top Active IPs Table */}
            <Card className="bg-slate-900/60 border-slate-700">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium text-slate-300 flex items-center gap-2">
                  <Server className="h-4 w-4 text-cyan-400" />
                  Top Active IPs (Last 7 Days)
                </CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                {topIpsLoading ? (
                  <div className="flex items-center justify-center p-8 text-slate-400">
                    <Loader2 className="h-5 w-5 animate-spin mr-2" />
                    Loading…
                  </div>
                ) : ips.length === 0 ? (
                  <div className="p-8 text-center text-slate-500 dark:text-slate-400 text-sm">
                    No IP activity found in the last 7 days
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow className="border-slate-700 hover:bg-transparent">
                        <TableHead className="text-slate-400 text-xs">IP Address</TableHead>
                        <TableHead className="text-slate-400 text-xs text-right">Events</TableHead>
                        <TableHead className="text-slate-400 text-xs">Last Seen</TableHead>
                        <TableHead className="w-8" />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {ips.map((ip) => (
                        <TableRow
                          key={ip.ip}
                          className={`border-slate-700/50 cursor-pointer transition-colors ${
                            selectedIp === ip.ip
                              ? "bg-cyan-500/10 hover:bg-cyan-500/15"
                              : "hover:bg-slate-800/60"
                          }`}
                          onClick={() => setSelectedIp(ip.ip === selectedIp ? null : ip.ip)}
                        >
                          <TableCell className="font-mono text-xs text-cyan-300 py-2">
                            {ip.ip}
                          </TableCell>
                          <TableCell className="text-right text-xs text-slate-300 py-2">
                            {ip.events.toLocaleString()}
                          </TableCell>
                          <TableCell className="text-xs text-slate-400 py-2">
                            {ip.lastSeen && !isNaN(new Date(ip.lastSeen).getTime()) ? new Date(ip.lastSeen).toLocaleDateString() : "—"}
                          </TableCell>
                          <TableCell className="py-2">
                            <ChevronRight
                              className={`h-3 w-3 transition-transform ${
                                selectedIp === ip.ip ? "rotate-90 text-cyan-400" : "text-slate-600"
                              }`}
                            />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>

            {/* Baseline Detail Panel */}
            <Card className="bg-slate-900/60 border-slate-700">
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium text-slate-300 flex items-center gap-2">
                  <Activity className="h-4 w-4 text-cyan-400" />
                  {selectedIp ? (
                    <>
                      Baseline:{" "}
                      <span className="font-mono text-cyan-300">{selectedIp}</span>
                    </>
                  ) : (
                    "Baseline Details"
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                {!selectedIp ? (
                  <div className="flex flex-col items-center justify-center p-12 text-slate-500 dark:text-slate-400">
                    <Activity className="h-10 w-10 mb-3 opacity-30" />
                    <p className="text-sm">Select an IP address to view its baseline</p>
                  </div>
                ) : (
                  <BaselinePanel ip={selectedIp} />
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </RoleGuard>
  );
}
