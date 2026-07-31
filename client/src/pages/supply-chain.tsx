// INTEGRATION: import SupplyChain from "@/pages/supply-chain"; <Route path="/supply-chain" component={SupplyChain} />
import { RoleGuard } from "@/components/RoleGuard";

import { useState, Fragment } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer, Legend } from "recharts";
import {
  AlertTriangle,
  Shield,
  Package,
  RefreshCw,
  Loader2,
  ChevronDown,
  ChevronRight,
  Plus,
  Trash2,
  Activity,
  Clock,
  Search,
  CheckCircle,
  XCircle,
  Eye,
  Lock,
  Cpu,
  GitBranch,
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

type RiskType =
  | "malicious_package"
  | "compromised_dependency"
  | "build_tool_anomaly"
  | "ci_cd_compromise"
  | "update_mechanism_abuse"
  | "typosquat"
  | "dependency_confusion";

type Severity = "critical" | "high" | "medium" | "low";
type RiskStatus = "active" | "investigating" | "resolved" | "false_positive";

interface SupplyChainRisk {
  id: string;
  tenantId: string;
  riskType: RiskType;
  severity: Severity;
  title: string;
  description: string;
  affectedComponent: string;
  evidence: Record<string, any>;
  iocMatches: Array<{ type: string; value: string }>;
  status: RiskStatus;
  detectedAt: string;
  resolvedAt: string | null;
  alertId: string | null;
  createdAt: string;
  updatedAt: string;
}

interface StatsData {
  activeRisks: number;
  criticalRisks: number;
  highRisks: number;
  mediumRisks: number;
  lowRisks: number;
  investigating: number;
  resolved: number;
  falsePositives: number;
  componentsAffected: number;
  riskTypeBreakdown: Array<{ riskType: string; count: number }>;
  lastScan: {
    scanned_at: string;
    logs_analyzed: number;
    risks_found: number;
    scan_duration_ms: number;
  } | null;
}

interface AllowlistData {
  builtIn: string[];
  custom: Array<{ id: string; hostname: string; description: string; created_at: string }>;
}

interface ScanHistory {
  id: string;
  scanned_at: string;
  logs_analyzed: number;
  risks_found: number;
  scan_duration_ms: number;
}

// ── Constants ─────────────────────────────────────────────────────────────────

const RISK_TYPE_LABELS: Record<RiskType, string> = {
  malicious_package: "Malicious Package",
  compromised_dependency: "Compromised Dependency",
  build_tool_anomaly: "Build Tool Anomaly",
  ci_cd_compromise: "CI/CD Compromise",
  update_mechanism_abuse: "Update Mechanism Abuse",
  typosquat: "Typosquatting",
  dependency_confusion: "Dependency Confusion",
};

const RISK_TYPE_COLORS: Record<RiskType, string> = {
  malicious_package: "#ef4444",
  compromised_dependency: "#f97316",
  build_tool_anomaly: "#eab308",
  ci_cd_compromise: "#dc2626",
  update_mechanism_abuse: "#8b5cf6",
  typosquat: "#ec4899",
  dependency_confusion: "#06b6d4",
};

const DONUT_COLORS = [
  "#ef4444", "#f97316", "#eab308", "#dc2626",
  "#8b5cf6", "#ec4899", "#06b6d4",
];

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
  high: "bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-400",
  medium: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400",
  low: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400",
};

const STATUS_COLORS: Record<RiskStatus, string> = {
  active: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
  investigating: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400",
  resolved: "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400",
  false_positive: "bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400",
};

// ── Sub-components ─────────────────────────────────────────────────────────────

function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge className={`${SEVERITY_COLORS[severity]} border-0 font-semibold text-xs uppercase`}>
      {severity}
    </Badge>
  );
}

function StatusBadge({ status }: { status: RiskStatus }) {
  return (
    <Badge className={`${STATUS_COLORS[status]} border-0 text-xs capitalize`}>
      {status.replace("_", " ")}
    </Badge>
  );
}

function RiskTypeBadge({ riskType }: { riskType: RiskType }) {
  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium"
      style={{
        backgroundColor: RISK_TYPE_COLORS[riskType] + "20",
        color: RISK_TYPE_COLORS[riskType],
      }}
    >
      {RISK_TYPE_LABELS[riskType]}
    </span>
  );
}

function EvidenceExpander({ evidence }: { evidence: Record<string, any> }) {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <button
        onClick={() => setOpen(v => !v)}
        className="flex items-center gap-1 text-xs text-blue-600 dark:text-blue-400 hover:underline"
      >
        {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
        View evidence
      </button>
      {open && (
        <pre className="mt-2 p-2 bg-gray-50 dark:bg-gray-900 rounded text-xs overflow-auto max-h-40 whitespace-pre-wrap break-all">
          {JSON.stringify(evidence, null, 2)}
        </pre>
      )}
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export default function SupplyChainPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [typeFilter, setTypeFilter] = useState<string>("all");
  const [expandedRisk, setExpandedRisk] = useState<string | null>(null);
  const [addAllowlistOpen, setAddAllowlistOpen] = useState(false);
  const [newHostname, setNewHostname] = useState("");
  const [newDescription, setNewDescription] = useState("");

  // ── Queries ──────────────────────────────────────────────────────────────────

  const { data: risks = [], isLoading: risksLoading, isError: risksError } = useQuery<SupplyChainRisk[]>({
    queryKey: ["/api/supply-chain/risks", statusFilter, severityFilter, typeFilter],
    queryFn: () => {
      const params = new URLSearchParams();
      if (statusFilter !== "all") params.set("status", statusFilter);
      if (severityFilter !== "all") params.set("severity", severityFilter);
      if (typeFilter !== "all") params.set("riskType", typeFilter);
      return apiJson(`/api/supply-chain/risks?${params.toString()}`);
    },
    refetchInterval: 60_000,
  });

  const { data: stats, isLoading: statsLoading } = useQuery<StatsData>({
    queryKey: ["/api/supply-chain/stats"],
    refetchInterval: 60_000,
  });

  const { data: allowlistData } = useQuery<AllowlistData>({
    queryKey: ["/api/supply-chain/allowlist"],
  });

  const { data: scanHistory = [] } = useQuery<ScanHistory[]>({
    queryKey: ["/api/supply-chain/scan-history"],
    refetchInterval: 120_000,
  });

  // ── Mutations ─────────────────────────────────────────────────────────────────

  const scanMutation = useMutation({
    mutationFn: () => apiJson("/api/supply-chain/scan", "POST"),
    onSuccess: (data: any) => {
      toast({
        title: "Scan complete",
        description: `${data.risksFound} new risk(s) found in ${data.logsAnalyzed} logs.`,
      });
      queryClient.invalidateQueries({ queryKey: ["/api/supply-chain/risks"] });
      queryClient.invalidateQueries({ queryKey: ["/api/supply-chain/stats"] });
      queryClient.invalidateQueries({ queryKey: ["/api/supply-chain/scan-history"] });
    },
    onError: (e: any) => {
      toast({ title: "Scan failed", description: e?.message || "Could not complete scan.", variant: "destructive" });
    },
  });

  const updateStatusMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      apiJson(`/api/supply-chain/risks/${id}`, "PATCH", { status }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/supply-chain/risks"] });
      queryClient.invalidateQueries({ queryKey: ["/api/supply-chain/stats"] });
      toast({ title: "Status updated" });
    },
    onError: (e: any) => {
      toast({ title: "Update failed", description: e?.message || "Could not update status.", variant: "destructive" });
    },
  });

  const addAllowlistMutation = useMutation({
    mutationFn: (data: { hostname: string; description: string }) =>
      apiJson("/api/supply-chain/allowlist", "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/supply-chain/allowlist"] });
      setAddAllowlistOpen(false);
      setNewHostname("");
      setNewDescription("");
      toast({ title: "Added to allowlist" });
    },
    onError: (err: any) => {
      toast({
        title: "Failed to add",
        description: err?.message ?? "Hostname may already exist.",
        variant: "destructive",
      });
    },
  });

  const removeAllowlistMutation = useMutation({
    mutationFn: (id: string) =>
      apiJson(`/api/supply-chain/allowlist/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/supply-chain/allowlist"] });
      toast({ title: "Removed from allowlist" });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to remove from allowlist", variant: "destructive" });
    },
  });

  // ── Derived values ──────────────────────────────────────────────────────────

  const hasCritical = (stats?.criticalRisks ?? 0) > 0;

  const donutData = (stats?.riskTypeBreakdown ?? []).map((r, i) => ({
    name: RISK_TYPE_LABELS[r.riskType as RiskType] ?? r.riskType,
    value: r.count,
    color: DONUT_COLORS[i % DONUT_COLORS.length],
  }));

  const lastScan = stats?.lastScan;
  const lastScanTime = lastScan && lastScan.scanned_at && !isNaN(new Date(lastScan.scanned_at).getTime())
    ? new Date(lastScan.scanned_at).toLocaleString()
    : "Never";

  // ── Render ────────────────────────────────────────────────────────────────────

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="flex h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Supply Chain Risk Monitor" />

        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Critical Risk Banner */}
          {hasCritical && (
            <div className="relative overflow-hidden bg-red-600 text-white px-6 py-3 flex items-center gap-3">
              <div className="absolute inset-0 bg-red-500 opacity-0 animate-pulse" />
              <AlertTriangle className="h-5 w-5 flex-shrink-0 animate-bounce" />
              <span className="font-bold tracking-wide text-sm">
                SUPPLY CHAIN COMPROMISE DETECTED — Immediate action required
              </span>
              <span className="ml-auto text-red-200 text-xs font-medium">
                {stats?.criticalRisks} critical risk{stats?.criticalRisks !== 1 ? "s" : ""} active
              </span>
            </div>
          )}

          <div className="flex-1 overflow-auto p-6 space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
              <div>
                <h1 className="text-2xl font-bold text-gray-900 dark:text-white flex items-center gap-2">
                  <GitBranch className="h-7 w-7 text-orange-500" />
                  Supply Chain Risk Monitor
                </h1>
                <p className="text-sm text-gray-500 dark:text-gray-400 mt-1">
                  Detects supply chain compromise indicators in your log data — typosquats, CI/CD
                  compromise, dependency confusion, and more.
                </p>
              </div>
              <Button
                onClick={() => scanMutation.mutate()}
                disabled={scanMutation.isPending}
                className="gap-2"
              >
                {scanMutation.isPending ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Search className="h-4 w-4" />
                )}
                {scanMutation.isPending ? "Scanning..." : "Scan Now"}
              </Button>
            </div>

            {/* Stats Row */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Card>
                <CardContent className="pt-5">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wide">
                        Active Risks
                      </p>
                      <p className="text-3xl font-bold text-gray-900 dark:text-white mt-1">
                        {statsLoading ? "—" : stats?.activeRisks ?? 0}
                      </p>
                    </div>
                    <AlertTriangle className="h-9 w-9 text-orange-400 opacity-80" />
                  </div>
                </CardContent>
              </Card>

              <Card className={hasCritical ? "border-red-500 dark:border-red-700" : ""}>
                <CardContent className="pt-5">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wide">
                        Critical Risks
                      </p>
                      <p
                        className={`text-3xl font-bold mt-1 ${
                          hasCritical
                            ? "text-red-600 dark:text-red-400"
                            : "text-gray-900 dark:text-white"
                        }`}
                      >
                        {statsLoading ? "—" : stats?.criticalRisks ?? 0}
                      </p>
                    </div>
                    <Shield
                      className={`h-9 w-9 ${
                        hasCritical ? "text-red-500 animate-pulse" : "text-gray-500 dark:text-gray-400"
                      }`}
                    />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="pt-5">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wide">
                        Components Monitored
                      </p>
                      <p className="text-3xl font-bold text-gray-900 dark:text-white mt-1">
                        {statsLoading ? "—" : stats?.componentsAffected ?? 0}
                      </p>
                    </div>
                    <Package className="h-9 w-9 text-purple-400 opacity-80" />
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="pt-5">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wide">
                        Last Scan
                      </p>
                      <p className="text-sm font-semibold text-gray-900 dark:text-white mt-1">
                        {statsLoading ? "—" : lastScanTime}
                      </p>
                      {lastScan && (
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-0.5">
                          {(lastScan.logs_analyzed ?? 0).toLocaleString()} logs analyzed
                        </p>
                      )}
                    </div>
                    <Clock className="h-9 w-9 text-blue-400 opacity-80" />
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Charts + Tabs */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Donut chart */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-semibold">Risk Type Breakdown</CardTitle>
                </CardHeader>
                <CardContent>
                  {donutData.length === 0 ? (
                    <div className="h-48 flex items-center justify-center text-gray-500 dark:text-gray-400 text-sm">
                      No active risks detected
                    </div>
                  ) : (
                    <ResponsiveContainer width="100%" height={200}>
                      <PieChart>
                        <Pie
                          data={donutData}
                          cx="50%"
                          cy="50%"
                          innerRadius={55}
                          outerRadius={80}
                          dataKey="value"
                          strokeWidth={2}
                        >
                          {donutData.map((entry, i) => (
                            <Cell key={i} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip
                          formatter={(value: any, name: any) => [value, name]}
                          contentStyle={{
                            backgroundColor: "hsl(var(--popover))",
                            border: "1px solid hsl(var(--border))",
                            borderRadius: "6px",
                            fontSize: "12px",
                          }}
                        />
                        <Legend
                          iconType="circle"
                          iconSize={8}
                          formatter={(value) => (
                            <span className="text-xs text-gray-600 dark:text-gray-400">{value}</span>
                          )}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                  )}
                </CardContent>
              </Card>

              {/* Scan history + severity breakdown */}
              <Card className="lg:col-span-2">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm font-semibold">Scan History</CardTitle>
                </CardHeader>
                <CardContent>
                  {scanHistory.length === 0 ? (
                    <div className="h-48 flex items-center justify-center text-gray-500 dark:text-gray-400 text-sm">
                      No scans recorded yet. Click "Scan Now" to run the first scan.
                    </div>
                  ) : (
                    <div className="overflow-auto max-h-48">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead className="text-xs">Scanned At</TableHead>
                            <TableHead className="text-xs">Logs Analyzed</TableHead>
                            <TableHead className="text-xs">Risks Found</TableHead>
                            <TableHead className="text-xs">Duration</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {scanHistory.map((scan) => (
                            <TableRow key={scan.id}>
                              <TableCell className="text-xs">
                                {scan.scanned_at && !isNaN(new Date(scan.scanned_at).getTime()) ? new Date(scan.scanned_at).toLocaleString() : "—"}
                              </TableCell>
                              <TableCell className="text-xs">
                                {(scan.logs_analyzed ?? 0).toLocaleString()}
                              </TableCell>
                              <TableCell className="text-xs">
                                {scan.risks_found > 0 ? (
                                  <span className="text-red-500 font-semibold">{scan.risks_found}</span>
                                ) : (
                                  <span className="text-green-600">0</span>
                                )}
                              </TableCell>
                              <TableCell className="text-xs">{scan.scan_duration_ms}ms</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Main content tabs */}
            <Tabs defaultValue="risks">
              <TabsList>
                <TabsTrigger value="risks">
                  Active Risks{" "}
                  {(stats?.activeRisks ?? 0) > 0 && (
                    <span className="ml-1.5 bg-red-500 text-white text-xs rounded-full px-1.5 py-0.5">
                      {stats?.activeRisks}
                    </span>
                  )}
                </TabsTrigger>
                <TabsTrigger value="allowlist">Trusted Sources</TabsTrigger>
              </TabsList>

              {/* Risks Tab */}
              <TabsContent value="risks">
                <Card>
                  <CardHeader className="pb-3">
                    <div className="flex flex-wrap items-center gap-3">
                      <CardTitle className="text-sm font-semibold">Risk Events</CardTitle>
                      <div className="flex items-center gap-2 ml-auto flex-wrap">
                        <Select value={statusFilter} onValueChange={setStatusFilter}>
                          <SelectTrigger className="w-36 h-8 text-xs">
                            <SelectValue placeholder="Status" />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="all">All statuses</SelectItem>
                            <SelectItem value="active">Active</SelectItem>
                            <SelectItem value="investigating">Investigating</SelectItem>
                            <SelectItem value="resolved">Resolved</SelectItem>
                            <SelectItem value="false_positive">False Positive</SelectItem>
                          </SelectContent>
                        </Select>

                        <Select value={severityFilter} onValueChange={setSeverityFilter}>
                          <SelectTrigger className="w-32 h-8 text-xs">
                            <SelectValue placeholder="Severity" />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="all">All severities</SelectItem>
                            <SelectItem value="critical">Critical</SelectItem>
                            <SelectItem value="high">High</SelectItem>
                            <SelectItem value="medium">Medium</SelectItem>
                            <SelectItem value="low">Low</SelectItem>
                          </SelectContent>
                        </Select>

                        <Select value={typeFilter} onValueChange={setTypeFilter}>
                          <SelectTrigger className="w-44 h-8 text-xs">
                            <SelectValue placeholder="Risk Type" />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="all">All types</SelectItem>
                            {Object.entries(RISK_TYPE_LABELS).map(([k, v]) => (
                              <SelectItem key={k} value={k}>{v}</SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="p-0">
                    {risksError ? (
                      <div className="flex items-center justify-center py-16 gap-2 text-red-500 dark:text-red-400">
                        <XCircle className="h-5 w-5" /> Failed to load risks.
                      </div>
                    ) : risksLoading ? (
                      <div className="flex items-center justify-center py-16 gap-2 text-gray-500 dark:text-gray-400">
                        <Loader2 className="h-5 w-5 animate-spin" /> Loading risks...
                      </div>
                    ) : risks.length === 0 ? (
                      <div className="flex flex-col items-center justify-center py-16 gap-2 text-gray-500 dark:text-gray-400">
                        <CheckCircle className="h-10 w-10 text-green-400" />
                        <p className="font-medium text-gray-600 dark:text-gray-300">No risks found</p>
                        <p className="text-sm">
                          {statusFilter === "all"
                            ? "No supply chain risks detected. Run a scan to check."
                            : `No risks with status "${statusFilter}".`}
                        </p>
                      </div>
                    ) : (
                      <div className="overflow-auto">
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead className="text-xs w-24">Severity</TableHead>
                              <TableHead className="text-xs w-44">Type</TableHead>
                              <TableHead className="text-xs w-40">Component</TableHead>
                              <TableHead className="text-xs">Description</TableHead>
                              <TableHead className="text-xs w-36">Detected</TableHead>
                              <TableHead className="text-xs w-32">Status</TableHead>
                              <TableHead className="text-xs w-28">Evidence</TableHead>
                              <TableHead className="text-xs w-28">Actions</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {risks.map((risk) => (
                              <Fragment key={risk.id}>
                                <TableRow className="hover:bg-gray-50/50 dark:hover:bg-gray-800/50">
                                  <TableCell>
                                    <SeverityBadge severity={risk.severity} />
                                  </TableCell>
                                  <TableCell>
                                    <RiskTypeBadge riskType={risk.riskType} />
                                  </TableCell>
                                  <TableCell className="text-xs font-mono text-gray-700 dark:text-gray-300 max-w-xs truncate">
                                    {risk.affectedComponent}
                                  </TableCell>
                                  <TableCell className="text-xs text-gray-600 dark:text-gray-400 max-w-xs">
                                    <span className="line-clamp-2">{risk.description}</span>
                                  </TableCell>
                                  <TableCell className="text-xs text-gray-500 dark:text-gray-400">
                                    {risk.detectedAt && !isNaN(new Date(risk.detectedAt).getTime()) ? new Date(risk.detectedAt).toLocaleString() : "—"}
                                  </TableCell>
                                  <TableCell>
                                    <StatusBadge status={risk.status} />
                                  </TableCell>
                                  <TableCell>
                                    {risk.evidence && Object.keys(risk.evidence).length > 0 ? (
                                      <EvidenceExpander evidence={risk.evidence} />
                                    ) : (
                                      <span className="text-xs text-gray-500 dark:text-gray-400">—</span>
                                    )}
                                  </TableCell>
                                  <TableCell>
                                    <Select
                                      value={risk.status}
                                      onValueChange={(val) =>
                                        updateStatusMutation.mutate({ id: risk.id, status: val })
                                      }
                                    >
                                      <SelectTrigger className="h-7 w-28 text-xs">
                                        <SelectValue />
                                      </SelectTrigger>
                                      <SelectContent>
                                        <SelectItem value="active">Active</SelectItem>
                                        <SelectItem value="investigating">Investigating</SelectItem>
                                        <SelectItem value="resolved">Resolved</SelectItem>
                                        <SelectItem value="false_positive">False Positive</SelectItem>
                                      </SelectContent>
                                    </Select>
                                  </TableCell>
                                </TableRow>
                              </Fragment>
                            ))}
                          </TableBody>
                        </Table>
                      </div>
                    )}
                  </CardContent>
                </Card>
              </TabsContent>

              {/* Trusted Sources Tab */}
              <TabsContent value="allowlist">
                <Card>
                  <CardHeader className="pb-3">
                    <div className="flex items-center justify-between">
                      <div>
                        <CardTitle className="text-sm font-semibold">Trusted Package Sources</CardTitle>
                        <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                          Hosts on this list will not trigger supply chain alerts. The built-in list covers
                          all major package registries.
                        </p>
                      </div>
                      <Button
                        size="sm"
                        onClick={() => setAddAllowlistOpen(true)}
                        className="gap-1.5"
                      >
                        <Plus className="h-4 w-4" /> Add Source
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {/* Built-in */}
                      <div>
                        <h3 className="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wide mb-2 flex items-center gap-1.5">
                          <Lock className="h-3.5 w-3.5" /> Built-in (read-only)
                        </h3>
                        <div className="flex flex-wrap gap-2">
                          {(allowlistData?.builtIn ?? []).map((host) => (
                            <span
                              key={host}
                              className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-medium bg-green-50 text-green-700 dark:bg-green-900/20 dark:text-green-400 border border-green-200 dark:border-green-800"
                            >
                              <CheckCircle className="h-3 w-3 mr-1" />
                              {host}
                            </span>
                          ))}
                        </div>
                      </div>

                      {/* Custom */}
                      <div>
                        <h3 className="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase tracking-wide mb-2 flex items-center gap-1.5">
                          <Shield className="h-3.5 w-3.5" /> Custom (tenant-specific)
                        </h3>
                        {!allowlistData?.custom?.length ? (
                          <p className="text-sm text-gray-500 dark:text-gray-400 py-4 text-center">
                            No custom sources added yet.
                          </p>
                        ) : (
                          <Table>
                            <TableHeader>
                              <TableRow>
                                <TableHead className="text-xs">Hostname</TableHead>
                                <TableHead className="text-xs">Description</TableHead>
                                <TableHead className="text-xs">Added</TableHead>
                                <TableHead className="text-xs w-16" />
                              </TableRow>
                            </TableHeader>
                            <TableBody>
                              {allowlistData.custom.map((entry) => (
                                <TableRow key={entry.id}>
                                  <TableCell className="text-xs font-mono">{entry.hostname}</TableCell>
                                  <TableCell className="text-xs text-gray-500 dark:text-gray-400">
                                    {entry.description || "—"}
                                  </TableCell>
                                  <TableCell className="text-xs text-gray-500 dark:text-gray-400">
                                    {entry.created_at && !isNaN(new Date(entry.created_at).getTime()) ? new Date(entry.created_at).toLocaleDateString() : "—"}
                                  </TableCell>
                                  <TableCell>
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      onClick={() => removeAllowlistMutation.mutate(entry.id)}
                                      className="h-7 w-7 p-0 text-red-500 hover:text-red-700 hover:bg-red-50"
                                      aria-label={`Remove trusted source ${entry.hostname}`}
                                     disabled={removeAllowlistMutation.isPending}>
                                      <Trash2 className="h-3.5 w-3.5" />
                                    </Button>
                                  </TableCell>
                                </TableRow>
                              ))}
                            </TableBody>
                          </Table>
                        )}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              </TabsContent>
            </Tabs>
          </div>
        </div>

        {/* Add Allowlist Dialog */}
        <Dialog open={addAllowlistOpen} onOpenChange={setAddAllowlistOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Add Trusted Package Source</DialogTitle>
            </DialogHeader>
            <div className="space-y-4 py-2">
              <div className="space-y-1.5">
                <Label htmlFor="hostname">Hostname</Label>
                <Input
                  id="hostname"
                  placeholder="e.g. npm.mycompany.internal"
                  value={newHostname}
                  onChange={(e) => setNewHostname(e.target.value)}
                />
                <p className="text-xs text-gray-500 dark:text-gray-400">
                  Enter the hostname only (no https:// or trailing slashes).
                </p>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="description">Description (optional)</Label>
                <Input
                  id="description"
                  placeholder="e.g. Internal npm proxy registry"
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                />
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setAddAllowlistOpen(false)}>
                Cancel
              </Button>
              <Button
                onClick={() =>
                  addAllowlistMutation.mutate({
                    hostname: newHostname.trim(),
                    description: newDescription.trim(),
                  })
                }
                disabled={!newHostname.trim() || addAllowlistMutation.isPending}
              >
                {addAllowlistMutation.isPending ? (
                  <Loader2 className="h-4 w-4 animate-spin mr-2" />
                ) : null}
                Add to Allowlist
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </RoleGuard>
  );
}
