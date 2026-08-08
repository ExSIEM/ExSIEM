import { useState } from "react";
import { useLocation } from "wouter";
import { RoleGuard } from "@/components/RoleGuard";
import { useRole } from "@/hooks/useRole";
import { useQuery, useMutation } from "@tanstack/react-query";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  Legend,
  ResponsiveContainer,
} from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import SIEMNavigation from "@/components/SIEMNavigation";
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiRequest } from "@/lib/queryClient";
import {
  Server,
  Database,
  Cpu,
  Wifi,
  WifiOff,
  Activity,
  AlertTriangle,
  HardDrive,
  Zap,
  RefreshCw,
  Globe,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

interface FleetNode {
  nodeId: string;
  nodeName: string;
  nodeType: "manager" | "ingest" | "database";
  ipAddress: string;
  port: number;
  status: "online" | "offline" | "degraded";
  epsCurrent: number;
  alertsCritical: number;
  alertsHigh: number;
  alertsTotal24h: number;
  cpuPercent: number | null;
  ramUsedMb: number | null;
  ramTotalMb: number | null;
  diskUsedGb: number | null;
  diskTotalGb: number | null;
  responseMs: number | null;
  lastSeen: string;
  version: string | null;
}

interface FleetOverview {
  totalNodes: number;
  onlineNodes: number;
  totalEps: number;
  totalAlerts24h: number;
  totalCritical: number;
  totalLogsGb: number;
  nodes: FleetNode[];
}

interface EpsTrendSeries {
  nodeId: string;
  nodeName: string;
  data: Array<{ time: string; eps: number }>;
}

interface EpsTrend {
  series: EpsTrendSeries[];
}

interface FleetAlert {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  createdAt: string;
  nodeId: string;
  nodeName: string;
  nodeIp: string;
  sourceIp?: string;
  category?: string;
}

// EX-006: fleet alert coverage. `partial` means at least one online node was not
// successfully queried, so an empty/short alert list must NOT be read as a
// fleet-wide all-clear.
interface FleetCoverageNode {
  nodeId: string;
  nodeName: string;
  nodeIp: string;
  status: "ok" | "skipped" | "failed";
  reason?: string;
}
interface FleetCoverage {
  partial: boolean;
  requestedNodes: number;
  queriedNodes: number;
  successfulNodes: number;
  skippedNodes: number;
  failedNodes: number;
  nodes: FleetCoverageNode[];
}
interface FleetAlertsResponse {
  alerts: FleetAlert[];
  coverage: FleetCoverage;
}

interface StorageNode {
  nodeId: string;
  nodeName: string;
  diskUsedGb: number | null;
  diskTotalGb: number | null;
  logsTotal: number;
  sampledAt: string;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const NODE_COLORS = ["#06b6d4", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6", "#ec4899"];

// ─── Helpers ──────────────────────────────────────────────────────────────────

function formatWithCommas(n: number): string {
  return n.toLocaleString();
}

function formatHHMM(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", hour12: false });
  } catch {
    return iso;
  }
}

function formatRelativeTime(iso: string): string {
  try {
    const diffMs = Date.now() - new Date(iso).getTime();
    const diffSec = Math.floor(diffMs / 1000);
    if (diffSec < 60) return `${diffSec}s ago`;
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHour = Math.floor(diffMin / 60);
    return `${diffHour}h ago`;
  } catch {
    return "unknown";
  }
}

function formatAlertTime(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", hour12: false });
  } catch {
    return iso;
  }
}

function getNodeTypeBadgeClass(nodeType: FleetNode["nodeType"]): string {
  switch (nodeType) {
    case "manager":
      return "bg-blue-500/20 text-blue-300 border-blue-500/30";
    case "ingest":
      return "bg-cyan-500/20 text-cyan-300 border-cyan-500/30";
    case "database":
      return "bg-purple-500/20 text-purple-300 border-purple-500/30";
  }
}

function getStatusDotClass(status: FleetNode["status"]): string {
  switch (status) {
    case "online":
      return "bg-green-400";
    case "degraded":
      return "bg-yellow-400";
    case "offline":
      return "bg-red-400";
  }
}

function getSeverityBadgeClass(severity: FleetAlert["severity"]): string {
  switch (severity) {
    case "critical":
      return "bg-red-500/20 text-red-400 border border-red-500/30";
    case "high":
      return "bg-orange-500/20 text-orange-400 border border-orange-500/30";
    case "medium":
      return "bg-yellow-500/20 text-yellow-400 border border-yellow-500/30";
    case "low":
      return "bg-blue-500/20 text-blue-400 border border-blue-500/30";
  }
}

function getNodeTypeIcon(nodeType: FleetNode["nodeType"]) {
  switch (nodeType) {
    case "manager":
      return <Server className="w-4 h-4 text-blue-400" />;
    case "ingest":
      return <Cpu className="w-4 h-4 text-cyan-400" />;
    case "database":
      return <Database className="w-4 h-4 text-purple-400" />;
  }
}

function getDiskBarColor(usedPct: number): string {
  if (usedPct > 75) return "bg-red-500";
  if (usedPct > 50) return "bg-yellow-500";
  return "bg-green-500";
}

// ─── EPS Trend Chart ──────────────────────────────────────────────────────────

function EpsTrendChart({ trend }: { trend: EpsTrend | undefined }) {
  if (!trend || trend.series.length === 0) {
    return (
      <div className="flex items-center justify-center h-60 text-gray-500 dark:text-gray-400">
        <Activity className="w-6 h-6 mr-2 opacity-40" />
        <span className="text-sm">No EPS trend data available</span>
      </div>
    );
  }

  // Merge all data points by time for recharts (needs flat array of { time, nodeA, nodeB, ... }).
  // Key and sort by the REAL timestamp, not the "HH:MM" label: over a 24h window
  // that crosses midnight, lexicographic label order put 00:15 before 23:50 (so
  // post-midnight samples plotted at the left, out of chronological order), and
  // two different days sharing an HH:MM collapsed into one bucket. HH:MM is kept
  // only as the axis display label.
  const timeMap = new Map<string, { ts: number; label: string; vals: Record<string, number> }>();
  trend.series.forEach((s) => {
    s.data.forEach((pt) => {
      if (!timeMap.has(pt.time)) timeMap.set(pt.time, { ts: new Date(pt.time).getTime(), label: formatHHMM(pt.time), vals: {} });
      timeMap.get(pt.time)!.vals[s.nodeName] = pt.eps;
    });
  });
  const chartData = Array.from(timeMap.values())
    .sort((a, b) => a.ts - b.ts)
    .map(({ label, vals }) => ({ time: label, ...vals }));

  return (
    <ResponsiveContainer width="100%" height={240}>
      <LineChart data={chartData} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#1e3a5f" />
        <XAxis dataKey="time" tick={{ fill: "#6b7280", fontSize: 11 }} />
        <YAxis tick={{ fill: "#6b7280", fontSize: 11 }} />
        <RechartsTooltip
          contentStyle={{ backgroundColor: "#0d1b2a", border: "1px solid #1e3a5f", borderRadius: "8px" }}
          labelStyle={{ color: "#9ca3af" }}
          itemStyle={{ color: "#e5e7eb" }}
        />
        <Legend wrapperStyle={{ fontSize: "11px", color: "#9ca3af" }} />
        {trend.series.map((s, i) => (
          <Line
            key={s.nodeId}
            type="monotone"
            dataKey={s.nodeName}
            stroke={NODE_COLORS[i % NODE_COLORS.length]}
            strokeWidth={2}
            dot={false}
          />
        ))}
      </LineChart>
    </ResponsiveContainer>
  );
}

// ─── Resource Bar ─────────────────────────────────────────────────────────────

function ResourceBar({
  label,
  value,
  max,
  unit,
  warnThreshold,
  critThreshold,
}: {
  label: string;
  value: number;
  max: number;
  unit: string;
  warnThreshold: number;
  critThreshold: number;
}) {
  const pct = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  const barColor =
    pct > critThreshold
      ? "bg-red-500"
      : pct > warnThreshold
      ? "bg-yellow-500"
      : "bg-green-500";

  return (
    <div className="space-y-0.5">
      <div className="flex items-center justify-between text-xs text-gray-400">
        <span>{label}</span>
        <span className="tabular-nums">
          {value.toFixed(1)}/{max.toFixed(1)} {unit}
        </span>
      </div>
      <div className="h-1.5 bg-gray-700 rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all ${barColor}`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}

// ─── Node Card ────────────────────────────────────────────────────────────────

function NodeCard({ node }: { node: FleetNode }) {
  const { toast } = useToast();
  const [pingResult, setPingResult] = useState<string | null>(null);

  const pingMutation = useMutation({
    mutationFn: () => apiRequest(`/api/fleet/nodes/${node.nodeId}/ping`, "POST"),
    onSuccess: () => {
      setPingResult("ok");
      toast({ title: "Ping successful", description: `${node.nodeName} responded` });
      setTimeout(() => setPingResult(null), 3000);
    },
    onError: (err: any) => {
      setPingResult("fail");
      toast({
        title: "Ping failed",
        description: err.message || `Could not reach ${node.nodeName}`,
        variant: "destructive",
      });
      setTimeout(() => setPingResult(null), 3000);
    },
  });

  const isOffline = node.status === "offline";

  return (
    <div
      className={`relative rounded-xl border bg-gray-800/50 p-4 flex flex-col gap-3 transition-all
        ${isOffline ? "opacity-50 border-gray-700" : "border-gray-700 hover:border-gray-500"}
      `}
    >
      {/* OFFLINE banner */}
      {isOffline && (
        <div className="absolute inset-0 flex items-center justify-center rounded-xl pointer-events-none z-10">
          <span className="px-3 py-1 rounded font-bold text-xs tracking-widest bg-red-900/80 text-red-300 border border-red-700/60">
            OFFLINE
          </span>
        </div>
      )}

      {/* Header */}
      <div className="flex items-start justify-between">
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded-lg bg-gray-700/60">{getNodeTypeIcon(node.nodeType)}</div>
          <div>
            <p className="text-sm font-semibold text-white leading-tight">{node.nodeName}</p>
            <span
              className={`inline-block text-xs px-2 py-0.5 rounded-full border font-medium mt-0.5 ${getNodeTypeBadgeClass(node.nodeType)}`}
            >
              {node.nodeType}
            </span>
          </div>
        </div>
        <div className="flex items-center gap-1.5 mt-1">
          <span className={`inline-block w-2.5 h-2.5 rounded-full ${getStatusDotClass(node.status)}`} />
          <span className="text-xs text-gray-400 capitalize">{node.status}</span>
        </div>
      </div>

      {/* IP:Port */}
      <p className="font-mono text-xs text-gray-400">
        {node.ipAddress}:{node.port}
        {node.version && (
          <span className="ml-2 text-gray-600">v{node.version}</span>
        )}
      </p>

      {/* EPS + Alerts */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-1.5">
          <Zap className="w-3.5 h-3.5 text-yellow-400" />
          <span className="text-sm font-bold text-white tabular-nums">
            {formatWithCommas(node.epsCurrent)}
          </span>
          <span className="text-xs text-gray-500 dark:text-gray-400">EPS</span>
        </div>
        {node.alertsCritical > 0 && (
          <span className="text-xs px-1.5 py-0.5 rounded bg-red-500/20 text-red-400 border border-red-500/30 font-medium tabular-nums">
            {node.alertsCritical} critical
          </span>
        )}
        {node.alertsHigh > 0 && (
          <span className="text-xs px-1.5 py-0.5 rounded bg-orange-500/20 text-orange-400 border border-orange-500/30 font-medium tabular-nums">
            {node.alertsHigh} high
          </span>
        )}
      </div>

      {/* Resource bars */}
      <div className="space-y-2">
        {node.cpuPercent !== null && (
          <ResourceBar
            label="CPU"
            value={node.cpuPercent}
            max={100}
            unit="%"
            warnThreshold={70}
            critThreshold={85}
          />
        )}
        {node.ramUsedMb !== null && node.ramTotalMb !== null && (
          <ResourceBar
            label="RAM"
            value={node.ramUsedMb}
            max={node.ramTotalMb}
            unit="MB"
            warnThreshold={70}
            critThreshold={80}
          />
        )}
        {node.diskUsedGb !== null && node.diskTotalGb !== null && (
          <ResourceBar
            label="Disk"
            value={node.diskUsedGb}
            max={node.diskTotalGb}
            unit="GB"
            warnThreshold={60}
            critThreshold={75}
          />
        )}
      </div>

      {/* Footer row */}
      <div className="flex items-center justify-between text-xs text-gray-500 dark:text-gray-400">
        <div className="flex flex-col gap-0.5">
          {node.responseMs !== null && (
            <span>{node.responseMs}ms response</span>
          )}
          <span>
            Last:{" "}
            <span
              className={
                node.status === "online"
                  ? "text-green-400"
                  : node.status === "degraded"
                  ? "text-yellow-400"
                  : "text-red-400"
              }
            >
              {node.status === "offline" ? "offline" : formatRelativeTime(node.lastSeen)}
            </span>
          </span>
        </div>
        <Button
          size="sm"
          variant="outline"
          disabled={pingMutation.isPending}
          onClick={() => pingMutation.mutate()}
          className={`h-7 text-xs border-gray-600 hover:bg-gray-700
            ${pingResult === "ok" ? "border-green-500/50 text-green-400" : ""}
            ${pingResult === "fail" ? "border-red-500/50 text-red-400" : ""}
          `}
        >
          {pingMutation.isPending ? (
            <RefreshCw className="w-3 h-3 animate-spin" />
          ) : pingResult === "ok" ? (
            "Pong!"
          ) : pingResult === "fail" ? (
            "Failed"
          ) : (
            <>
              <Wifi className="w-3 h-3 mr-1" />
              Ping
            </>
          )}
        </Button>
      </div>
    </div>
  );
}

// ─── Alert Feed ───────────────────────────────────────────────────────────────

// EX-006: a partial-coverage banner. When one or more online nodes were skipped
// (unsafe address) or failed (timeout / auth / unreachable), the alert list is
// INCOMPLETE — surfaced here so the operator never reads it as a fleet-wide state.
function CoverageBanner({ coverage }: { coverage: FleetCoverage | undefined }) {
  if (!coverage || !coverage.partial) return null;
  const missing = coverage.nodes.filter((n) => n.status !== "ok");
  return (
    <div className="mb-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2" data-testid="fleet-alerts-coverage-warning">
      <div className="flex items-center gap-2 text-amber-300 text-xs font-medium">
        <AlertTriangle className="w-4 h-4 shrink-0" />
        Partial coverage — {coverage.successfulNodes}/{coverage.requestedNodes} nodes reported.
        This list may be incomplete.
      </div>
      <ul className="mt-1.5 space-y-0.5 text-[11px] text-amber-200/80">
        {missing.slice(0, 6).map((n) => (
          <li key={n.nodeId} className="font-mono">
            {n.status === "skipped" ? "⤫" : "✕"} {n.nodeName} ({n.nodeIp}) — {n.status}: {n.reason ?? "unknown"}
          </li>
        ))}
        {missing.length > 6 && <li>…and {missing.length - 6} more</li>}
      </ul>
    </div>
  );
}

function AlertFeed({ alerts, coverage, isError }: { alerts: FleetAlert[] | undefined; coverage?: FleetCoverage; isError?: boolean }) {
  const [, setLocation] = useLocation();
  const displayed = alerts ? alerts.slice(0, 50) : [];

  // An ERROR must not render as a permanent loading skeleton.
  if (isError) {
    return <p className="text-sm text-red-500 py-4">Couldn't load fleet alerts. Please retry.</p>;
  }
  if (!alerts) {
    return (
      <div className="space-y-2">
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-10 w-full bg-gray-700/50" />
        ))}
      </div>
    );
  }

  const criticalOrHigh = displayed.filter(
    (a) => a.severity === "critical" || a.severity === "high"
  );

  if (criticalOrHigh.length === 0 && displayed.length === 0) {
    // EX-006: never present a green "no alerts" all-clear when coverage is
    // partial — an empty list under partial coverage is UNKNOWN, not clean.
    if (coverage?.partial) {
      return (
        <div>
          <CoverageBanner coverage={coverage} />
          <div className="flex items-center gap-2 py-4 justify-center text-amber-300 text-sm">
            <AlertTriangle className="w-5 h-5" />
            No alerts from the nodes that responded — coverage is partial, so this is not a fleet-wide all-clear.
          </div>
        </div>
      );
    }
    return (
      <div className="flex items-center gap-2 py-6 justify-center text-green-400 text-sm">
        <Wifi className="w-5 h-5" />
        No critical or high alerts across fleet
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <CoverageBanner coverage={coverage} />
      <table className="w-full text-xs">
        <thead>
          <tr className="border-b border-gray-700 text-gray-400">
            <th className="py-2 pr-3 text-left font-medium">Severity</th>
            <th className="py-2 pr-3 text-left font-medium">Time</th>
            <th className="py-2 pr-3 text-left font-medium">Alert</th>
            <th className="py-2 pr-3 text-left font-medium">Node</th>
            <th className="py-2 text-left font-medium">Source IP</th>
          </tr>
        </thead>
        <tbody>
          {displayed.map((alert) => (
            <tr
              key={alert.id}
              className="border-b border-gray-700/50 hover:bg-gray-800/50 transition-colors"
            >
              <td className="py-2 pr-3">
                <span className={`px-1.5 py-0.5 rounded text-xs font-medium ${getSeverityBadgeClass(alert.severity)}`}>
                  {alert.severity}
                </span>
              </td>
              <td className="py-2 pr-3 text-gray-400 tabular-nums whitespace-nowrap">
                {formatAlertTime(alert.createdAt)}
              </td>
              <td className="py-2 pr-3 text-gray-200 max-w-xs truncate">{alert.title}</td>
              <td className="py-2 pr-3">
                <div className="flex flex-col">
                  <span className="text-gray-300">{alert.nodeName}</span>
                  <span className="font-mono text-gray-500 dark:text-gray-400">{alert.nodeIp}</span>
                </div>
              </td>
              <td className="py-2 font-mono text-gray-400">
                {alert.sourceIp ?? "—"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {alerts.length > 50 && (
        <div className="py-3 text-center text-xs text-gray-500 dark:text-gray-400">
          Showing 50 of {alerts.length} alerts.{" "}
          <button onClick={() => setLocation("/siem-alerts")} className="text-cyan-400 hover:underline">View All</button>
        </div>
      )}
    </div>
  );
}

// ─── Storage Overview ─────────────────────────────────────────────────────────

function StorageOverview({ storage, isError }: { storage: StorageNode[] | undefined; isError?: boolean }) {
  if (isError) {
    return <p className="text-sm text-red-500 py-4">Couldn't load storage nodes. Please retry.</p>;
  }
  if (!storage) {
    return (
      <div className="space-y-3">
        {[0, 1, 2].map((i) => (
          <Skeleton key={i} className="h-10 w-full bg-gray-700/50" />
        ))}
      </div>
    );
  }

  if (storage.length === 0) {
    return (
      <div className="flex items-center justify-center py-6 text-gray-500 dark:text-gray-400 text-sm">
        <HardDrive className="w-5 h-5 mr-2 opacity-40" />
        No storage data available
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {storage.map((node) => {
        const hasData = node.diskUsedGb != null && node.diskTotalGb != null && node.diskTotalGb > 0;
        const pct = hasData ? Math.min(100, ((node.diskUsedGb as number) / (node.diskTotalGb as number)) * 100) : 0;
        const barColor = getDiskBarColor(pct);

        return (
          <div key={node.nodeId} className="flex items-center gap-3">
            <span className="text-sm text-gray-300 w-32 truncate shrink-0">{node.nodeName}</span>
            {hasData ? (
              <>
                <div className="flex-1 h-2 bg-gray-700 rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all ${barColor}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
                <span className="text-xs text-gray-400 tabular-nums whitespace-nowrap w-28 text-right">
                  {(node.diskUsedGb ?? 0).toFixed(1)} / {(node.diskTotalGb ?? 0).toFixed(1)} GB
                </span>
              </>
            ) : (
              <span className="text-xs text-gray-600 italic">No data</span>
            )}
          </div>
        );
      })}
    </div>
  );
}

// ─── Stats Bar ────────────────────────────────────────────────────────────────

function StatsBar({ overview }: { overview: FleetOverview | undefined }) {
  if (!overview) {
    return (
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-24 rounded-xl bg-gray-700/50" />
        ))}
      </div>
    );
  }

  const allOnline = overview.onlineNodes === overview.totalNodes && overview.totalNodes > 0;

  return (
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
      {/* Fleet Status */}
      <Card className="bg-gray-800/50 border-gray-700">
        <CardContent className="pt-5 pb-4">
          <div className="flex items-center gap-2 mb-2">
            <span
              className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                allOnline ? "bg-green-400" : "bg-red-400"
              }`}
            />
            <p className="text-xs text-gray-400 font-medium uppercase tracking-wider">Fleet Status</p>
          </div>
          <p className="text-2xl font-bold text-white tabular-nums">
            {overview.onlineNodes}
            <span className="text-base text-gray-500 dark:text-gray-400"> / {overview.totalNodes}</span>
          </p>
          <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">nodes online</p>
        </CardContent>
      </Card>

      {/* Combined EPS */}
      <Card className="bg-gray-800/50 border-yellow-500/20 bg-yellow-500/5">
        <CardContent className="pt-5 pb-4">
          <div className="flex items-center gap-2 mb-2">
            <Activity className="w-4 h-4 text-yellow-400" />
            <p className="text-xs text-gray-400 font-medium uppercase tracking-wider">Combined EPS</p>
          </div>
          <p className="text-2xl font-bold text-white tabular-nums">
            {formatWithCommas(overview.totalEps)}
          </p>
          <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">events/sec</p>
        </CardContent>
      </Card>

      {/* Critical Alerts */}
      <Card className={`bg-gray-800/50 border-gray-700 ${overview.totalCritical > 0 ? "border-red-500/30 bg-red-500/5" : "border-green-500/20 bg-green-500/5"}`}>
        <CardContent className="pt-5 pb-4">
          <div className="flex items-center gap-2 mb-2">
            <AlertTriangle className={`w-4 h-4 ${overview.totalCritical > 0 ? "text-red-400" : "text-green-400"}`} />
            <p className="text-xs text-gray-400 font-medium uppercase tracking-wider">Critical Alerts</p>
          </div>
          <p className={`text-2xl font-bold tabular-nums ${overview.totalCritical > 0 ? "text-red-400" : "text-green-400"}`}>
            {overview.totalCritical}
          </p>
          <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">{overview.totalAlerts24h} total / 24h</p>
        </CardContent>
      </Card>

      {/* Total Storage */}
      <Card className="bg-gray-800/50 border-blue-500/20 bg-blue-500/5">
        <CardContent className="pt-5 pb-4">
          <div className="flex items-center gap-2 mb-2">
            <HardDrive className="w-4 h-4 text-blue-400" />
            <p className="text-xs text-gray-400 font-medium uppercase tracking-wider">Total Storage</p>
          </div>
          <p className="text-2xl font-bold text-white tabular-nums">
            {(overview.totalLogsGb ?? 0).toFixed(1)}
          </p>
          <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">GB logs stored</p>
        </CardContent>
      </Card>
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

export default function FleetDashboard() {
  // The RoleGuard below decides what to RENDER. It does not decide what to
  // FETCH — these hooks run on mount, before the guard is ever consulted, so a
  // non-superadmin who reaches this URL (bookmark, shared link, typed path)
  // still fired all four superadmin-only requests and got four 403s. With
  // refetchInterval set, that was not a one-off either: it repeated every 60
  // seconds for as long as the tab stayed open, writing a permanent stream of
  // authorization failures into the audit log of a product whose job is to
  // notice exactly that pattern.
  //
  // Gating on the same role the guard uses keeps the two in step: nothing is
  // requested that the viewer is not allowed to see.
  const { canAccess } = useRole();
  const mayViewFleet = canAccess("superadmin");

  const { data: overview, isLoading: overviewLoading, isError: overviewError } = useQuery<FleetOverview>({
    queryKey: ["/api/fleet/overview"],
    queryFn: () => apiJson<FleetOverview>("/api/fleet/overview"),
    refetchInterval: 60_000,
    enabled: mayViewFleet,
  });

  const { data: epsTrend } = useQuery<EpsTrend>({
    queryKey: ["/api/fleet/eps-trend"],
    queryFn: () => apiJson<EpsTrend>("/api/fleet/eps-trend"),
    refetchInterval: 60_000,
    enabled: mayViewFleet,
  });

  const { data: alertsResponse, isError: alertsError } = useQuery<FleetAlertsResponse>({
    queryKey: ["/api/fleet/alerts"],
    queryFn: () => apiJson<FleetAlertsResponse>("/api/fleet/alerts"),
    refetchInterval: 60_000,
    enabled: mayViewFleet,
  });
  const alerts = alertsResponse?.alerts;
  const coverage = alertsResponse?.coverage;

  const { data: storage, isError: storageError } = useQuery<StorageNode[]>({
    queryKey: ["/api/fleet/storage"],
    queryFn: () => apiJson<StorageNode[]>("/api/fleet/storage"),
    refetchInterval: 60000,
    enabled: mayViewFleet,
  });

  const nodes = overview?.nodes ?? [];
  // Reflect the actual node type (the old ternary returned "MANAGER" on both branches).
  const deploymentMode = (nodes[0]?.nodeType ?? "manager").toUpperCase();

  return (
    // The fleet overview/eps-trend/alerts/storage APIs require superadmin; guarding the
    // page at "admin" let a non-superadmin admin in only to hit four 403s and a
    // permanently broken page. Match the API requirement.
    <RoleGuard minimum="superadmin" fallback="page">
      <div className="flex h-screen bg-gray-900 text-white">
        <SIEMNavigation title="Fleet Management" icon={Globe} />
        <div className="flex-1 overflow-auto">
          <div className="p-6 space-y-6 max-w-screen-2xl mx-auto">

            {/* ── Header ───────────────────────────────────────────── */}
            <div className="flex items-center justify-between">
              <div>
                <h1 className="text-2xl font-bold text-white">Fleet Management</h1>
                <p className="text-gray-400 text-sm mt-0.5">Central pane of glass for all ExSIEM nodes</p>
              </div>
              <Badge className="bg-blue-500/20 text-blue-300 border border-blue-500/30 text-xs font-semibold px-3 py-1">
                {deploymentMode}
              </Badge>
            </div>

            {/* ── Stats Bar ────────────────────────────────────────── */}
            <StatsBar overview={overview} />

            {/* ── EPS Trend ────────────────────────────────────────── */}
            <Card className="bg-[#0d1b2a] border-[#1e3a5f]">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-semibold text-gray-300 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-cyan-400" />
                  EPS Trend — Last 24 Hours
                </CardTitle>
              </CardHeader>
              <CardContent>
                <EpsTrendChart trend={epsTrend} />
              </CardContent>
            </Card>

            {/* ── Node Cards Grid ──────────────────────────────────── */}
            <div>
              <h2 className="text-sm font-semibold text-gray-300 uppercase tracking-wider mb-4 flex items-center gap-2">
                <Server className="w-4 h-4 text-gray-400" />
                Connected Nodes
                {!overviewLoading && (
                  <span className="text-gray-500 dark:text-gray-400 font-normal normal-case tracking-normal">
                    ({nodes.length} registered)
                  </span>
                )}
              </h2>

              {overviewError ? (
                <div className="flex items-center gap-2 py-8 text-red-400 text-sm">
                  <AlertTriangle className="w-5 h-5" />
                  Failed to load fleet overview.
                </div>
              ) : overviewLoading ? (
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {[0, 1, 2].map((i) => (
                    <div key={i} className="rounded-xl border border-gray-700 bg-gray-800/50 p-5 animate-pulse">
                      <div className="flex items-center gap-3 mb-4">
                        <div className="w-8 h-8 rounded-lg bg-gray-700" />
                        <div className="h-4 w-32 bg-gray-700 rounded" />
                      </div>
                      <div className="space-y-2">
                        <div className="h-3 w-24 bg-gray-700 rounded" />
                        <div className="h-3 w-16 bg-gray-700 rounded" />
                        <div className="h-3 w-20 bg-gray-700 rounded" />
                      </div>
                    </div>
                  ))}
                </div>
              ) : nodes.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-16 gap-3 border border-dashed border-gray-700 rounded-xl text-center">
                  <WifiOff className="w-10 h-10 text-gray-600" />
                  <p className="text-gray-400 font-medium">No nodes registered yet</p>
                  <p className="text-gray-500 dark:text-gray-400 text-sm max-w-md">
                    Install ExSIEM on additional servers using &apos;Ingest Node&apos; mode to see them here.
                  </p>
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {nodes.map((node) => (
                    <NodeCard key={node.nodeId} node={node} />
                  ))}
                </div>
              )}
            </div>

            {/* ── Alert Feed + Storage (side by side on lg+) ───────── */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Alert Feed */}
              <Card className="bg-gray-800/50 border-gray-700">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-semibold text-gray-200 flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-orange-400" />
                    Unified Alert Feed
                    {alerts && alerts.length > 0 && (
                      <span className="ml-auto text-xs font-normal text-gray-400">
                        {alerts.length} alert{alerts.length !== 1 ? "s" : ""}
                      </span>
                    )}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <AlertFeed alerts={alerts} coverage={coverage} isError={alertsError} />
                </CardContent>
              </Card>

              {/* Storage Overview */}
              <Card className="bg-gray-800/50 border-gray-700">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-semibold text-gray-200 flex items-center gap-2">
                    <HardDrive className="w-4 h-4 text-blue-400" />
                    Storage Overview
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <StorageOverview storage={storage} isError={storageError} />
                </CardContent>
              </Card>
            </div>

          </div>
        </div>
      </div>
    </RoleGuard>
  );
}
