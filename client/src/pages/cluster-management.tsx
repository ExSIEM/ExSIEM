import { useQuery, useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useRole } from "@/hooks/useRole";
import { useToast } from "@/hooks/use-toast";
import { copyText } from "@/lib/copyText";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import {
  Server,
  Database,
  Cpu,
  Wifi,
  WifiOff,
  Activity,
  Plus,
  CheckCircle,
  XCircle,
  AlertCircle,
  Loader2,
  RefreshCw,
  Network,
  KeyRound,
  Copy,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

interface ClusterStatus {
  mode: "standalone" | "manager" | "ingest";
  nodeCount: number;
  onlineCount: number;
  totalEps: number;
  managerIp: string;
}

interface ClusterNode {
  id: string;
  nodeName: string;
  nodeType: "manager" | "ingest" | "database";
  ipAddress: string;
  port: number;
  status: "online" | "offline" | "degraded";
  epsCurrent: number;
  epsPeak: number;
  logsForwardedTotal: number;
  lastHeartbeat: string;
  registeredAt: string;
  secondsSinceHeartbeat: number;
}

interface AiEndpoint {
  url: string;
  healthy: boolean;
  latencyMs: number;
  requestCount: number;
}

interface AiPool {
  configured: number;
  healthy: number;
  endpoints: AiEndpoint[];
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function formatNumber(raw: number): string {
  const n = Number.isFinite(raw) ? raw : 0;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function formatWithCommas(raw: number): string {
  return formatNumber((Number.isFinite(raw) ? raw : 0));
}

function formatHeartbeat(raw: number): string {
  if (!Number.isFinite(raw)) return "unknown";
  const seconds = Math.max(0, raw);
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ago`;
}

function getNodeIcon(nodeType: ClusterNode["nodeType"]) {
  switch (nodeType) {
    case "manager":
      return <Server className="w-5 h-5 text-blue-400" />;
    case "database":
      return <Database className="w-5 h-5 text-purple-400" />;
    case "ingest":
      return <Cpu className="w-5 h-5 text-green-400" />;
    // The server may add node types this build has never heard of; render a
    // neutral icon rather than nothing at all.
    default:
      return <Server className="w-5 h-5 text-muted-foreground" />;
  }
}

function getNodeTypeBadgeClass(nodeType: ClusterNode["nodeType"]): string {
  switch (nodeType) {
    case "manager":
      return "bg-blue-500/20 text-blue-300 border-blue-500/30";
    case "ingest":
      return "bg-green-500/20 text-green-300 border-green-500/30";
    case "database":
      return "bg-purple-500/20 text-purple-300 border-purple-500/30";
    default:
      return "bg-muted text-foreground/80 border-border";
  }
}

function getStatusDot(status: ClusterNode["status"]): string {
  switch (status) {
    case "online":
      return "bg-green-400";
    case "degraded":
      return "bg-yellow-400";
    case "offline":
      return "bg-red-400";
    default:
      return "bg-muted-foreground/60";
  }
}

// ─── Skeleton ─────────────────────────────────────────────────────────────────

function SkeletonCard() {
  return (
    <div className="rounded-xl border border-border bg-muted/40 p-5 animate-pulse">
      <div className="flex items-center gap-3 mb-4">
        <div className="w-8 h-8 rounded-lg bg-muted" />
        <div className="h-4 w-32 bg-muted rounded" />
      </div>
      <div className="space-y-2">
        <div className="h-3 w-24 bg-muted rounded" />
        <div className="h-3 w-16 bg-muted rounded" />
        <div className="h-3 w-20 bg-muted rounded" />
      </div>
    </div>
  );
}

// ─── Mode Banner ──────────────────────────────────────────────────────────────

function ModeBanner({ status }: { status: ClusterStatus }) {
  if (status.mode === "standalone") {
    return (
      <div className="flex items-start gap-3 px-4 py-3 rounded-lg border border-blue-500/30 bg-blue-500/10 mb-6">
        <AlertCircle className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
        <div>
          <p className="text-sm font-medium text-blue-300">Standalone Deployment</p>
          <p className="text-sm text-blue-200/70 mt-0.5">
            This is a standalone deployment. To scale beyond 30k EPS, reinstall as Manager Node and add Ingest Nodes.
          </p>
        </div>
      </div>
    );
  }

  if (status.mode === "manager") {
    return (
      <div className="flex items-start gap-3 px-4 py-3 rounded-lg border border-green-500/30 bg-green-500/10 mb-6">
        <CheckCircle className="w-5 h-5 text-green-400 shrink-0 mt-0.5" />
        <div>
          <p className="text-sm font-medium text-green-300">Manager Node Active</p>
          <p className="text-sm text-green-200/70 mt-0.5">
            Manager IP: <span className="font-mono text-green-300">{status.managerIp}</span> — ingest nodes can register to this address.
          </p>
        </div>
      </div>
    );
  }

  // ingest mode
  return (
    <div className="flex items-start gap-3 px-4 py-3 rounded-lg border border-blue-500/30 bg-blue-500/10 mb-6">
      <AlertCircle className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
      <div>
        <p className="text-sm font-medium text-blue-300">Ingest Node</p>
        <p className="text-sm text-blue-200/70 mt-0.5">
          This node is forwarding logs to manager at{" "}
          <span className="font-mono text-blue-300">{status.managerIp}</span>.
        </p>
      </div>
    </div>
  );
}

// ─── Stats Cards ──────────────────────────────────────────────────────────────

function StatsCards({ status, aiPool }: { status: ClusterStatus; aiPool: AiPool | undefined }) {
  const cards = [
    {
      label: "Deployment Mode",
      value: status.mode.toUpperCase(),
      icon: <Network className="w-5 h-5 text-blue-400" />,
      sub: null,
      accent: "border-blue-500/20 bg-blue-500/5",
    },
    {
      label: "Total Nodes",
      value: `${status.onlineCount} / ${status.nodeCount}`,
      icon: <Server className="w-5 h-5 text-green-400" />,
      sub: "online / total",
      accent: "border-green-500/20 bg-green-500/5",
    },
    {
      label: "Combined EPS",
      value: formatNumber(status.totalEps),
      icon: <Activity className="w-5 h-5 text-yellow-400" />,
      sub: "events per second",
      accent: "border-yellow-500/20 bg-yellow-500/5",
    },
    {
      label: "AI Endpoints",
      value: aiPool ? `${aiPool.healthy} / ${aiPool.configured}` : "—",
      icon: <Wifi className="w-5 h-5 text-purple-400" />,
      sub: "healthy / total",
      accent: "border-purple-500/20 bg-purple-500/5",
    },
  ];

  return (
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
      {cards.map((card) => (
        <Card key={card.label} className={`border ${card.accent}`}>
          <CardContent className="pt-5">
            <div className="flex items-center gap-2 mb-2">
              {card.icon}
              <p className="text-xs text-muted-foreground font-medium uppercase tracking-wider">{card.label}</p>
            </div>
            <p className="text-2xl font-bold text-foreground tabular-nums">{card.value}</p>
            {card.sub && <p className="text-xs text-muted-foreground mt-1">{card.sub}</p>}
          </CardContent>
        </Card>
      ))}
    </div>
  );
}

// ─── Node Card ────────────────────────────────────────────────────────────────

function NodeCard({ node }: { node: ClusterNode }) {
  return (
    <div className="rounded-xl border border-border bg-card p-5 flex flex-col gap-3 hover:border-muted-foreground/50 transition-colors">
      {/* Header row */}
      <div className="flex items-start justify-between">
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded-lg bg-muted/60">
            {getNodeIcon(node.nodeType)}
          </div>
          <div>
            <p className="text-sm font-semibold text-foreground leading-tight">{node.nodeName}</p>
            <span
              className={`inline-block text-xs px-2 py-0.5 rounded-full border font-medium mt-0.5 ${getNodeTypeBadgeClass(node.nodeType)}`}
            >
              {node.nodeType}
            </span>
          </div>
        </div>
        {/* Status dot */}
        <div className="flex items-center gap-1.5 mt-1">
          <span className={`inline-block w-2.5 h-2.5 rounded-full ${getStatusDot(node.status)}`} />
          <span className="text-xs text-muted-foreground capitalize">{node.status}</span>
        </div>
      </div>

      {/* Info rows */}
      <div className="space-y-1.5 text-xs text-muted-foreground">
        <div className="flex items-center gap-1.5">
          <Network className="w-3.5 h-3.5 shrink-0" />
          <span className="font-mono text-foreground/80">
            {node.ipAddress}:{node.port}
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <Activity className="w-3.5 h-3.5 shrink-0" />
          <span>
            <span className={`font-semibold ${node.epsCurrent > 0 ? "text-green-400" : "text-muted-foreground"}`}>
              {formatWithCommas(node.epsCurrent)}
            </span>
            {node.epsCurrent > 0 && (
              <span className="ml-1 text-green-400">✦</span>
            )}
            <span className="ml-1">EPS current</span>
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <Server className="w-3.5 h-3.5 shrink-0" />
          <span>
            <span className="text-foreground/80">{formatWithCommas(node.logsForwardedTotal)}</span>
            <span className="ml-1">logs forwarded</span>
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <RefreshCw className="w-3.5 h-3.5 shrink-0" />
          <span>
            Heartbeat:{" "}
            <span
              className={
                node.secondsSinceHeartbeat < 30
                  ? "text-green-400"
                  : node.secondsSinceHeartbeat < 120
                  ? "text-yellow-400"
                  : "text-red-400"
              }
            >
              {formatHeartbeat(node.secondsSinceHeartbeat)}
            </span>
          </span>
        </div>
      </div>
    </div>
  );
}

// ─── AI Pool Panel ────────────────────────────────────────────────────────────

function AiPoolPanel({ pool, isLoading, isError, refetch }: {
  pool: AiPool | undefined;
  isLoading: boolean;
  isError: boolean;
  refetch: () => void;
}) {
  return (
    <Card className="flex flex-col">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm font-semibold text-foreground flex items-center gap-2">
          <Wifi className="w-4 h-4 text-purple-400" />
          AI Endpoint Pool
          {pool && (
            <span className="ml-auto text-xs font-normal text-muted-foreground">
              {pool.healthy}/{pool.configured} healthy
            </span>
          )}
        </CardTitle>
      </CardHeader>
      <CardContent className="flex-1">
        {isLoading ? (
          <div className="flex items-center justify-center h-24 text-muted-foreground">
            <Loader2 className="w-4 h-4 animate-spin mr-2" />
            Loading endpoints...
          </div>
        ) : isError ? (
          <div className="flex flex-col items-center justify-center h-24 gap-3">
            <p className="text-sm text-red-400">Failed to load AI endpoints</p>
            <Button
              variant="outline"
              size="sm"
              onClick={refetch}
              
            >
              <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
              Retry
            </Button>
          </div>
        ) : !pool || pool.endpoints.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-24 text-muted-foreground">
            <WifiOff className="w-6 h-6 mb-2 opacity-40" />
            <p className="text-sm">No AI endpoints configured</p>
          </div>
        ) : (
          <div className="rounded-lg border border-border overflow-hidden">
            <Table>
              <TableHeader>
                <TableRow className="border-border bg-muted/50">
                  <TableHead className="text-muted-foreground text-xs py-2">URL</TableHead>
                  <TableHead className="text-muted-foreground text-xs py-2">Status</TableHead>
                  <TableHead className="text-muted-foreground text-xs py-2 text-right">Latency</TableHead>
                  <TableHead className="text-muted-foreground text-xs py-2 text-right">Requests</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pool.endpoints.map((ep, i) => (
                  <TableRow key={ep.url ?? i} className="border-border hover:bg-muted/50">
                    <TableCell className="py-2">
                      <span className="font-mono text-xs text-foreground/80 break-all">{ep.url}</span>
                    </TableCell>
                    <TableCell className="py-2">
                      <div className="flex items-center gap-1.5">
                        {ep.healthy ? (
                          <>
                            <span className="inline-block w-2 h-2 rounded-full bg-green-400" />
                            <span className="text-xs text-green-400">Healthy</span>
                          </>
                        ) : (
                          <>
                            <span className="inline-block w-2 h-2 rounded-full bg-red-400" />
                            <span className="text-xs text-red-400">Unhealthy</span>
                          </>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="py-2 text-right">
                      <span className={`text-xs tabular-nums ${ep.latencyMs < 100 ? "text-green-400" : ep.latencyMs < 500 ? "text-yellow-400" : "text-red-400"}`}>
                        {ep.latencyMs}ms
                      </span>
                    </TableCell>
                    <TableCell className="py-2 text-right">
                      <span className="text-xs text-foreground/80 tabular-nums">{formatWithCommas(ep.requestCount)}</span>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ─── Enroll Node (mint token) ─────────────────────────────────────────────────

interface EnrollmentTokenResponse {
  token: string;
  tenantId: string;
  expiresInMinutes: number;
}

// EX-001/EX-002: an ingest node's tenant binding is established by a superadmin-
// issued, single-use, expiring enrollment token — never by node-supplied data.
// This panel mints one and shows it once for the operator to paste into the
// installer prompt.
function EnrollNodePanel() {
  const { toast } = useToast();
  const [token, setToken] = useState<string | null>(null);
  const [ttl, setTtl] = useState<number>(60);

  const mint = useMutation({
    mutationFn: () =>
      apiJson<EnrollmentTokenResponse>("/api/cluster/enrollment-tokens", "POST", {
        ttlMinutes: ttl,
      }),
    onSuccess: (data) => {
      setToken(data.token);
      toast({
        title: "Enrollment token issued",
        description: `Single-use, expires in ${data.expiresInMinutes} minutes. Copy it now — it is shown only once.`,
      });
    },
    onError: (err: any) => {
      toast({
        title: "Could not issue token",
        description: err?.message ?? "Request failed",
        variant: "destructive",
      });
    },
  });

  const copy = () => {
    if (!token) return;
    // On a plain-HTTP deployment navigator.clipboard does not exist, so
    // `navigator.clipboard?.writeText(token)` copied nothing and the toast
    // still said "Copied" — for the enrollment token, on exactly the LAN
    // install that has no TLS yet. copyText falls back to execCommand and
    // reports what actually happened.
    void copyText(token).then((copied) => toast(copied
      ? { title: "Copied", description: "Enrollment token copied to clipboard." }
      : { title: "Copy failed", description: "Clipboard unavailable on this origin — select the token and copy it manually.", variant: "destructive" }));
  };

  return (
    <div className="mb-4 rounded-lg border border-border bg-muted/40 p-3">
      <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground flex items-center gap-2 mb-2">
        <KeyRound className="w-3.5 h-3.5 text-yellow-400" />
        Enrollment token
      </p>
      <p className="text-xs text-muted-foreground mb-3">
        Binds the new node to <span className="text-foreground">your tenant</span>. Single-use and
        expiring — paste it into the installer's enrollment-token prompt.
      </p>
      <div className="flex items-center gap-2 mb-2">
        <label className="text-xs text-muted-foreground">Expires in</label>
        <select
          value={ttl}
          onChange={(e) => setTtl(parseInt(e.target.value, 10))}
          className="bg-background border border-border rounded px-2 py-1 text-xs text-foreground"
          data-testid="select-enroll-ttl"
        >
          <option value={15}>15 minutes</option>
          <option value={60}>1 hour</option>
          <option value={720}>12 hours</option>
          <option value={1440}>1 day</option>
        </select>
        <Button
          size="sm"
          onClick={() => mint.mutate()}
          disabled={mint.isPending}
          className="bg-green-600 hover:bg-green-700 text-zinc-50"
          data-testid="button-mint-enrollment-token"
        >
          {mint.isPending ? (
            <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin" />
          ) : (
            <KeyRound className="w-3.5 h-3.5 mr-1.5" />
          )}
          Generate token
        </Button>
      </div>
      {token && (
        <div className="flex items-center gap-2">
          <code
            className="flex-1 px-2 py-1.5 rounded bg-sidebar border border-sidebar-border text-xs text-yellow-300 font-mono break-all"
            data-testid="text-enrollment-token"
          >
            {token}
          </code>
          <Button
            variant="outline"
            size="sm"
            onClick={copy}
            className="shrink-0"
            data-testid="button-copy-enrollment-token"
          >
            <Copy className="w-3.5 h-3.5" />
          </Button>
        </div>
      )}
    </div>
  );
}

// ─── Add Node Instructions ────────────────────────────────────────────────────

function AddNodeCard({ isSuperAdmin }: { isSuperAdmin: boolean }) {
  return (
    <Card className="flex flex-col">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm font-semibold text-foreground flex items-center gap-2">
          <Plus className="w-4 h-4 text-green-400" />
          Add an Ingest Node
        </CardTitle>
      </CardHeader>
      <CardContent className="flex-1">
        {isSuperAdmin && <EnrollNodePanel />}
        <p className="text-xs text-muted-foreground mb-3 font-medium uppercase tracking-wider">How to expand your cluster:</p>
        <ol className="space-y-3 text-sm text-foreground/80">
          <li className="flex gap-2">
            <span className="shrink-0 w-5 h-5 rounded-full bg-muted text-foreground/80 text-xs flex items-center justify-center font-bold">1</span>
            <span>Provision a new <span className="text-foreground font-medium">Ubuntu 22.04/24.04</span> server</span>
          </li>
          <li className="flex gap-2">
            <span className="shrink-0 w-5 h-5 rounded-full bg-muted text-foreground/80 text-xs flex items-center justify-center font-bold">2</span>
            <div>
              <p>Copy the ExSIEM installer to the new host:</p>
              <code className="block mt-1 px-3 py-1.5 rounded bg-sidebar border border-sidebar-border text-xs text-green-300 font-mono break-all">
                scp install.sh user@&lt;new-host&gt;:~/
              </code>
            </div>
          </li>
          <li className="flex gap-2">
            <span className="shrink-0 w-5 h-5 rounded-full bg-muted text-foreground/80 text-xs flex items-center justify-center font-bold">3</span>
            <div>
              <p>Run:</p>
              <code className="block mt-1 px-3 py-1.5 rounded bg-sidebar border border-sidebar-border text-xs text-green-300 font-mono">
                sudo bash install.sh --mode ingest
              </code>
            </div>
          </li>
          <li className="flex gap-2">
            <span className="shrink-0 w-5 h-5 rounded-full bg-muted text-foreground/80 text-xs flex items-center justify-center font-bold">4</span>
            <div>
              <p>When prompted, enter:</p>
              <div className="mt-1 px-3 py-2 rounded bg-sidebar border border-sidebar-border text-xs font-mono space-y-1">
                <p>
                  <span className="text-muted-foreground">Manager URL: </span>
                  <span className="text-blue-300">http://&lt;this-server-ip&gt;:5000</span>
                </p>
                <p>
                  <span className="text-muted-foreground">Cluster Key: </span>
                  <span className="text-yellow-300">&lt;shown in Manager .env as CLUSTER_KEY&gt;</span>
                </p>
                <p>
                  <span className="text-muted-foreground">Enrollment Token: </span>
                  <span className="text-yellow-300">&lt;generated above — binds the node to your tenant&gt;</span>
                </p>
              </div>
            </div>
          </li>
          <li className="flex gap-2">
            <span className="shrink-0 w-5 h-5 rounded-full bg-green-600 text-zinc-50 text-xs flex items-center justify-center font-bold">5</span>
            <span>
              The new node appears in this dashboard within{" "}
              <span className="text-green-400 font-medium">60 seconds</span>
            </span>
          </li>
        </ol>
      </CardContent>
    </Card>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function ClusterManagement({ embedded = false }: { embedded?: boolean } = {}) {
  // /api/cluster/status and /api/cluster/nodes are superadmin-only: the
  // deployment mode, node totals, fleet EPS and the manager's address are facts
  // about the PLATFORM, not about a tenant, and a customer's admin in an MSSP
  // deployment has no business learning the shared SIEM's manager IP. This page
  // is admin-guarded because the AI pool is admin-visible, so the platform reads
  // are only fetched for a superadmin — a plain admin would otherwise get a 403
  // and a red "Failed to load" box — and a note renders in their place.
  const { isSuperAdmin } = useRole();
  const {
    data: status,
    isLoading: statusLoading,
    isError: statusError,
    refetch: refetchStatus,
  } = useQuery<ClusterStatus>({
    queryKey: ["/api/cluster/status"],
    queryFn: () => apiJson<ClusterStatus>("/api/cluster/status"),
    refetchInterval: 30_000,
    enabled: isSuperAdmin,
  });

  const {
    data: nodes = [],
    isLoading: nodesLoading,
    isError: nodesError,
    refetch: refetchNodes,
  } = useQuery<ClusterNode[]>({
    queryKey: ["/api/cluster/nodes"],
    queryFn: () => apiJson<ClusterNode[]>("/api/cluster/nodes"),
    refetchInterval: 30_000,
    enabled: isSuperAdmin,
  });

  const {
    data: aiPool,
    isLoading: aiLoading,
    isError: aiError,
    refetch: refetchAi,
  } = useQuery<AiPool>({
    queryKey: ["/api/cluster/ai-pool"],
    queryFn: () => apiJson<AiPool>("/api/cluster/ai-pool"),
    refetchInterval: 30_000,
  });

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="flex flex-col h-screen">
      {!embedded && <SIEMNavigation title="Cluster Management" />}
      <div className="flex-1 overflow-auto">
      <PageContainer wide>

        {/* ── Status Banner ──────────────────────────────────────── */}
        {!isSuperAdmin && (
          <div className="flex items-start gap-3 px-4 py-3 rounded-lg border border-dashed border-border bg-muted/30 mb-6" data-testid="text-cluster-status-superadmin-only">
            <Server className="w-5 h-5 text-muted-foreground shrink-0 mt-0.5" />
            <p className="text-sm text-muted-foreground">
              Cluster status — deployment mode, node totals, fleet EPS and the manager address — is platform-wide and visible to superadmins only.
            </p>
          </div>
        )}
        {statusLoading ? (
          <div className="h-12 rounded-lg bg-muted/40 border border-border animate-pulse mb-6" />
        ) : statusError ? (
          <div className="flex items-center gap-3 px-4 py-3 rounded-lg border border-red-500/30 bg-red-500/10 mb-6">
            <XCircle className="w-5 h-5 text-red-400 shrink-0" />
            <p className="text-sm text-red-300 flex-1">Failed to load cluster status.</p>
            <Button
              variant="outline"
              size="sm"
              onClick={() => refetchStatus()}
              
            >
              <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
              Retry
            </Button>
          </div>
        ) : status ? (
          <ModeBanner status={status} />
        ) : null}

        {/* ── Stats Cards ────────────────────────────────────────── */}
        {statusLoading ? (
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
            {[0, 1, 2, 3].map((i) => (
              <div key={i} className="h-24 rounded-xl bg-muted/40 border border-border animate-pulse" />
            ))}
          </div>
        ) : status ? (
          <StatsCards status={status} aiPool={aiPool} />
        ) : null}

        {/* ── Node Grid ──────────────────────────────────────────── */}
        <div className="mb-6">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-foreground/80 uppercase tracking-wider flex items-center gap-2">
              <Server className="w-4 h-4 text-muted-foreground" />
              Cluster Nodes
              {!nodesLoading && !nodesError && (
                <span className="ml-1 text-muted-foreground font-normal normal-case tracking-normal">
                  ({nodes.length} registered)
                </span>
              )}
            </h2>
            {nodesError && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => refetchNodes()}
                
              >
                <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
                Retry
              </Button>
            )}
          </div>

          {!isSuperAdmin ? (
            <div className="flex flex-col items-center justify-center h-32 text-muted-foreground gap-2 border border-dashed border-border rounded-xl">
              <Server className="w-7 h-7 opacity-30" />
              <p className="text-sm">The per-node registry is visible to superadmins only.</p>
            </div>
          ) : nodesLoading ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
              {[0, 1, 2, 3].map((i) => (
                <SkeletonCard key={i} />
              ))}
            </div>
          ) : nodesError ? (
            <div className="flex flex-col items-center justify-center h-32 text-red-400 gap-2">
              <XCircle className="w-6 h-6" />
              <p className="text-sm">Failed to load nodes</p>
            </div>
          ) : nodes.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-32 text-muted-foreground gap-2 border border-dashed border-border rounded-xl">
              <Server className="w-7 h-7 opacity-30" />
              <p className="text-sm">No nodes registered yet</p>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
              {(nodes as ClusterNode[]).map((node) => (
                <NodeCard key={node.id} node={node} />
              ))}
            </div>
          )}
        </div>

        {/* ── AI Pool + Add Node (side by side) ──────────────────── */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <AiPoolPanel
            pool={aiPool}
            isLoading={aiLoading}
            isError={aiError}
            refetch={refetchAi}
          />
          <AddNodeCard isSuperAdmin={isSuperAdmin} />
        </div>

      </PageContainer>
      </div>
    </div>
    </RoleGuard>
  );
}
