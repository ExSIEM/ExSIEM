import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Activity, RefreshCw, CheckCircle2, AlertTriangle, AlertOctagon, ShieldCheck, Bell, Lock, Upload,
  HelpCircle, MinusCircle, Globe,
} from "lucide-react";
import { formatDate, formatDateTime } from "@/lib/clock";

/**
 * What GET /api/system/reachability reports.
 *
 * Two kinds of claim, kept apart deliberately: what this host could prove by
 * dialling its own address, and what only an arriving request can prove. See
 * server/lib/reachabilityCheck.ts — the panel below renders the distinction
 * rather than collapsing it into one green tick.
 */
interface ReachabilityFinding {
  id: "address" | "bound" | "networks" | "agents";
  state: "ok" | "warn" | "fail" | "unknown";
  summary: string;
  evidence: string;
  remedy?: string;
}
interface ReachabilityReport {
  address: string | null;
  addressSource: string | null;
  findings: ReachabilityFinding[];
  worst: "ok" | "warn" | "fail" | "unknown";
  checkedAt: string;
}

interface MaintenanceAlert {
  id: string;
  check_key: string;
  status: "warning" | "critical";
  title: string;
  message: string;
  details: any;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
}
/**
 * The measured status of a probe, not merely "does it have an open alert".
 *
 * "ok" is the only value that means a capability was observed working. A clean
 * deployment with no TLS certificate, no AI model, no ClickHouse and zero
 * ingested events reported "All systems healthy" with every one of those tiles
 * green, because a tile was green whenever no alert row existed — and none of
 * those conditions opens an alert. They are not problems; they are not health
 * either. See server/maintenanceMonitor.ts for the full vocabulary.
 */
type CheckStatus = "ok" | "not_verified" | "warning" | "critical" | "disabled" | "unknown";
interface CheckConfig {
  key: string;
  label: string;
  enabled: boolean;
  status?: CheckStatus;
  /** The check's one-line conclusion — "The fleet needs more nodes". */
  title?: string;
  message?: string;
  checkedAt?: string;
}

const fmt = (ts?: string | null): string => formatDateTime(ts);

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function SystemHealthPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: alertsData, isLoading } = useQuery<{ alerts: MaintenanceAlert[]; openCount: number }>({
    queryKey: ["/api/maintenance-alerts"],
    refetchInterval: 30000,
  });
  const { data: configData } = useQuery<{ checks: CheckConfig[] }>({
    queryKey: ["/api/maintenance-alerts/config"],
  });
  const { data: tlsCert } = useQuery<{ configured: boolean; path: string; info?: { subject: string; validTo: string; daysLeft: number; sans: string[] }; error?: string }>({
    queryKey: ["/api/system/tls-certificate"],
  });
  // Dials this host's own advertised address, so it is a real request rather
  // than a cached opinion — but not one worth repeating on a timer.
  const { data: reach, isFetching: reachFetching, refetch: refetchReach } =
    useQuery<ReachabilityReport>({ queryKey: ["/api/system/reachability"], staleTime: 60_000 });

  const [certOpen, setCertOpen] = useState(false);
  const [certText, setCertText] = useState("");
  const [keyText, setKeyText] = useState("");
  const [validateRes, setValidateRes] = useState<any>(null);
  const [installRes, setInstallRes] = useState<any>(null);

  const validateCertMutation = useMutation({
    mutationFn: async () => apiJson<any>("/api/system/tls-certificate/validate", "POST", { cert: certText, key: keyText }),
    onSuccess: (r) => setValidateRes(r),
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Validation failed", variant: "destructive" }),
  });
  const installCertMutation = useMutation({
    mutationFn: async () => apiJson<any>("/api/system/tls-certificate/install", "POST", { cert: certText, key: keyText }),
    onSuccess: (r: any) => {
      setInstallRes(r);
      queryClient.invalidateQueries({ queryKey: ["/api/system/tls-certificate"] });
      queryClient.invalidateQueries({ queryKey: ["/api/maintenance-alerts"] });
      if (r.written && r.reloaded) toast({ title: "Certificate installed", description: "nginx reloaded — the new certificate is live." });
      else if (r.written) toast({ title: "Certificate written", description: "Reload nginx to apply (see command)." });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Install failed", variant: "destructive" }),
  });

  const alerts = alertsData?.alerts ?? [];
  const openAlerts = alerts.filter((a) => !a.resolved_at);
  const resolvedAlerts = alerts.filter((a) => a.resolved_at);
  const checks = configData?.checks ?? [];

  // An open alert still wins — it is the live, escalated view of the same check —
  // but its ABSENCE is no longer read as "ok". With no alert we report what the
  // probe actually measured, which may be "never demonstrated" or "not
  // configured here".
  const { data: fleet } = useQuery<{ nodes: Array<{ node: string; workers: number; cores: number; busyAvgPct: number; rssMb: number; memLimitMb: number; laggingPct: number; needs: string[] }> }>({
    queryKey: ["/api/maintenance-alerts/capacity-fleet"],
    refetchInterval: 5 * 60_000,
    retry: false,
  });
  const statusForCheck = (c: CheckConfig): CheckStatus => {
    const open = openAlerts.find((a) => a.check_key === c.key);
    if (open) return open.status;
    return c.status ?? "not_verified";
  };

  const enabledChecks = checks.filter((c) => c.enabled);
  const criticalCount = openAlerts.filter((a) => a.status === "critical").length;
  const warningCount = openAlerts.filter((a) => a.status === "warning").length;
  const verifiedCount = enabledChecks.filter((c) => statusForCheck(c) === "ok").length;
  const unverifiedChecks = enabledChecks.filter((c) => statusForCheck(c) === "not_verified");
  const unconfiguredChecks = enabledChecks.filter((c) => statusForCheck(c) === "disabled");

  // "healthy" now requires evidence from every enabled check, not the absence of
  // complaints. Anything unmeasured lands in "unverified", which is deliberately
  // NOT rendered as a problem — a first-day install is not broken — and equally
  // deliberately not rendered as green.
  const overall: "healthy" | "warning" | "critical" | "unverified" =
    criticalCount > 0 ? "critical"
      : warningCount > 0 ? "warning"
      : unverifiedChecks.length > 0 || enabledChecks.length === 0 ? "unverified"
      : "healthy";

  const runMutation = useMutation({
    mutationFn: async () => apiJson("/api/maintenance-alerts/run", "POST", {}),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/maintenance-alerts"] });
      // The measured per-check status rides on the config query. Without this the
      // page kept the pre-run statuses after "Run checks now" — the operator
      // pressed the button and was shown the answer from before they pressed it.
      queryClient.invalidateQueries({ queryKey: ["/api/maintenance-alerts/config"] });
      toast({ title: "Checks run", description: "Health probes completed." });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Failed to run checks", variant: "destructive" }),
  });

  const ackMutation = useMutation({
    mutationFn: async (id: string) => apiJson(`/api/maintenance-alerts/${id}/ack`, "POST", {}),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/maintenance-alerts"] });
      toast({ title: "Acknowledged" });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Failed to acknowledge", variant: "destructive" }),
  });

  const toggleMutation = useMutation({
    mutationFn: async ({ key, enabled }: { key: string; enabled: boolean }) =>
      apiJson(`/api/maintenance-alerts/config/${key}`, "PUT", { enabled }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/maintenance-alerts/config"] });
      queryClient.invalidateQueries({ queryKey: ["/api/maintenance-alerts"] });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Failed to update check", variant: "destructive" }),
  });

  const statusBadge = (status: CheckStatus) => {
    if (status === "critical") return <Badge variant="destructive" className="gap-1"><AlertOctagon className="h-3 w-3" /> Critical</Badge>;
    if (status === "warning") return <Badge className="gap-1 bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200"><AlertTriangle className="h-3 w-3" /> Warning</Badge>;
    if (status === "unknown") return <Badge className="gap-1 bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200"><AlertTriangle className="h-3 w-3" /> Check failed</Badge>;
    // Neither of the next two is a fault, and neither is green. They are the
    // distinction the page was missing: nothing has proven this works, versus
    // this component is deliberately not installed here.
    if (status === "not_verified") return <Badge className="gap-1 bg-muted text-muted-foreground"><HelpCircle className="h-3 w-3" /> Not verified</Badge>;
    if (status === "disabled") return <Badge variant="outline" className="gap-1"><MinusCircle className="h-3 w-3" /> Not configured</Badge>;
    return <Badge className="gap-1 bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200"><CheckCircle2 className="h-3 w-3" /> Verified</Badge>;
  };

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="System Health" icon={Activity} />}
        <div className="container mx-auto px-4 py-8 space-y-6">
          {/* Header */}
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div>
              <h1 className="text-3xl font-bold text-foreground flex items-center gap-3">
                <Activity className="h-8 w-8 text-purple-600" /> System Health
              </h1>
              <p className="text-gray-600 dark:text-gray-300 mt-1">
                Platform maintenance alerts — disk, database, ClickHouse, ingestion, AI and more. Operators are
                notified by email and notification channels on problems and recoveries.
              </p>
            </div>
            <Button onClick={() => runMutation.mutate()} disabled={runMutation.isPending} data-testid="button-run-checks">
              <RefreshCw className={`h-4 w-4 mr-2 ${runMutation.isPending ? "animate-spin" : ""}`} />
              Run checks now
            </Button>
          </div>

          {/* Overall status */}
          <Card className={
            overall === "critical" ? "border-red-300 dark:border-red-800"
              : overall === "warning" ? "border-amber-300 dark:border-amber-800"
              : overall === "unverified" ? "border-slate-300 dark:border-slate-700"
              : "border-green-300 dark:border-green-800"}>
            <CardContent className="py-5 flex items-start gap-4">
              {overall === "healthy" ? (
                <ShieldCheck className="h-10 w-10 text-green-600 flex-shrink-0" />
              ) : overall === "warning" ? (
                <AlertTriangle className="h-10 w-10 text-amber-600 flex-shrink-0" />
              ) : overall === "unverified" ? (
                <HelpCircle className="h-10 w-10 text-slate-500 flex-shrink-0" />
              ) : (
                <AlertOctagon className="h-10 w-10 text-red-600 flex-shrink-0" />
              )}
              <div className="min-w-0">
                <div className="text-xl font-semibold" data-testid="text-overall-health">
                  {overall === "healthy"
                    ? "All checks verified"
                    : overall === "warning" ? "Degraded — warnings active"
                    : overall === "critical" ? "Critical issues active"
                    : `Operating — ${unverifiedChecks.length} of ${enabledChecks.length} checks not verified`}
                </div>
                <div className="text-sm text-muted-foreground">
                  {verifiedCount} verified · {unverifiedChecks.length} not verified · {unconfiguredChecks.length} not configured ·{" "}
                  {criticalCount} critical · {warningCount} warning
                </div>
                {overall !== "healthy" && (
                  <p className="text-sm text-gray-700 dark:text-gray-300 mt-2">
                    {overall === "unverified"
                      ? "No fault is detected, but the checks below have not demonstrated the capability they cover. This is normal on a new deployment and is not a production-readiness signal."
                      : "Resolve the conditions below before treating this deployment as ready."}
                  </p>
                )}
                {/* The finding this banner exists to answer: process and database
                    liveness were being presented as deployment readiness. */}
                <p className="text-xs text-muted-foreground mt-2">
                  This page reports service health — whether the running platform's own components are working. It is not
                  a go-live gate: identity, notification delivery, agent rollout, detection content and response
                  governance are proven elsewhere.
                </p>
              </div>
            </CardContent>
          </Card>

          {/* Can anything outside this machine get here? */}
          <Card data-testid="card-reachability">
            <CardHeader>
              <div className="flex items-start justify-between gap-4">
                <div>
                  <CardTitle className="text-lg flex items-center gap-2">
                    <Globe className="h-5 w-5" />
                    Reachability
                  </CardTitle>
                  <CardDescription>
                    The address endpoints are given, whether this host answers on it, and whether anything
                    has actually arrived.
                  </CardDescription>
                </div>
                <Button variant="outline" size="sm" onClick={() => refetchReach()} disabled={reachFetching} data-testid="button-recheck-reachability">
                  <RefreshCw className={`h-4 w-4 mr-2 ${reachFetching ? "animate-spin" : ""}`} />
                  Re-check
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              {!reach && <p className="text-sm text-muted-foreground">Checking…</p>}
              {reach?.address && (
                <div className="rounded-lg border p-3 bg-muted/50">
                  <code className="text-xs break-all" data-testid="text-reachability-address">{reach.address}</code>
                  {reach.addressSource && (
                    <p className="text-xs text-muted-foreground mt-1">source: {reach.addressSource}</p>
                  )}
                </div>
              )}
              {reach?.findings.map((f) => (
                <div key={f.id} className="flex gap-3 p-3 rounded-lg border border-gray-200 dark:border-gray-700" data-testid={`reachability-${f.id}`}>
                  {f.state === "ok" && <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5 text-green-500" />}
                  {f.state === "warn" && <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-500" />}
                  {f.state === "fail" && <AlertOctagon className="h-4 w-4 shrink-0 mt-0.5 text-red-500" />}
                  {f.state === "unknown" && <HelpCircle className="h-4 w-4 shrink-0 mt-0.5 text-muted-foreground" />}
                  <div className="min-w-0 space-y-1">
                    <p className="text-sm font-medium">{f.summary}</p>
                    {/* The evidence is shown, not summarised away: it is what
                        separates "we proved this" from "we assume this".
                        whitespace-pre-line, because the multi-network finding
                        lists one line per network and a collapsed list of
                        subnets is unreadable — which is the entire point of it. */}
                    <p className="text-xs text-muted-foreground whitespace-pre-line">{f.evidence}</p>
                    {f.remedy && <p className="text-xs text-cyan-600 dark:text-cyan-400">{f.remedy}</p>}
                  </div>
                </div>
              ))}
              {reach && (
                <p className="text-xs text-muted-foreground">
                  A green result here means this host answers on that address and that endpoints have been
                  arriving. It cannot prove a network between them stays open — a switch, VLAN, security
                  group or client firewall is not visible from this machine.
                </p>
              )}
            </CardContent>
          </Card>

          {/* Checks control panel */}
          {/* Does this server need to grow? The three capacity checks, said in
              one place and in words: what was measured over the last hour and
              what to change (server/growthAdvisor.ts). */}
          {checks.some((c) => c.key.startsWith("capacity_") && c.enabled) && (
            <Card data-testid="card-capacity">
              <CardHeader>
                <CardTitle className="text-lg">Does this server need to grow?</CardTitle>
                <CardDescription>From this server's own measurements over the last hour. When it does, the same message goes out as an alert.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                {checks.filter((c) => c.key.startsWith("capacity_") && c.enabled).map((c) => {
                  const s = statusForCheck(c);
                  const grow = s === "warning" || s === "critical";
                  return (
                    <div key={c.key} className={`rounded-lg border p-3 ${grow ? "border-amber-500/60 bg-amber-500/10" : "border-gray-200 dark:border-gray-700"}`} data-testid={`capacity-${c.key}`} data-grow={grow ? "yes" : "no"}>
                      <div className="flex items-center gap-3 flex-wrap">
                        {statusBadge(s)}
                        <span className="font-medium">{c.label.replace(/^Capacity: /, "").replace(/^./, (ch) => ch.toUpperCase())}</span>
                      </div>
                      {/* The conclusion in a line — "The fleet needs more nodes" — before the figures it rests on. */}
                      {c.title && c.title !== c.label && <p className="text-sm font-medium mt-1" data-testid={`capacity-headline-${c.key}`}>{c.title}</p>}
                      {c.message && <p className="text-sm text-muted-foreground mt-1">{c.message}</p>}
                    </div>
                  );
                })}
                {/* The fleet, node by node — shown when there is more than one, so
                    "which node?" has an answer beside "what should the fleet do?". */}
                {fleet && fleet.nodes.length > 1 && (
                  <div className="overflow-x-auto" data-testid="capacity-fleet-nodes">
                    <p className="text-sm font-medium mt-2 mb-1">{fleet.nodes.length} nodes reporting</p>
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="text-left text-xs text-muted-foreground">
                          <th className="py-1 pr-3 font-normal">Node</th><th className="py-1 pr-3 font-normal">Workers / cores</th><th className="py-1 pr-3 font-normal">Busy (avg)</th>
                          <th className="py-1 pr-3 font-normal">Memory</th><th className="py-1 pr-3 font-normal">Ingest behind</th><th className="py-1 font-normal">Needs</th>
                        </tr>
                      </thead>
                      <tbody>
                        {fleet.nodes.map((n) => (
                          <tr key={n.node} className="border-t border-gray-200 dark:border-gray-700" data-testid={`fleet-node-${n.node}`}>
                            <td className="py-1 pr-3 font-mono text-xs">{n.node}</td>
                            <td className="py-1 pr-3">{n.workers || "–"} / {n.cores || "–"}</td>
                            <td className="py-1 pr-3">{n.busyAvgPct}%</td>
                            <td className="py-1 pr-3">{(n.rssMb / 1024).toFixed(1)} of {(n.memLimitMb / 1024).toFixed(1)} GB</td>
                            <td className="py-1 pr-3">{n.laggingPct}% of the hour</td>
                            <td className="py-1">{n.needs.length === 0 ? <span className="text-muted-foreground">has room</span> : <Badge variant="outline" className="border-amber-500 text-amber-700 dark:text-amber-400">more {n.needs.join(", ")}</Badge>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </CardContent>
            </Card>
          )}

          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Monitored checks</CardTitle>
              <CardDescription>Toggle a check off to mute it (its open alert, if any, is resolved).</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              {checks.map((c) => (
                <div key={c.key} className="flex items-start justify-between gap-3 p-3 rounded-lg border border-gray-200 dark:border-gray-700" data-testid={`check-row-${c.key}`}>
                  <div className="min-w-0">
                    <div className="flex items-center gap-3 flex-wrap">
                      {c.enabled ? statusBadge(statusForCheck(c)) : <Badge variant="outline">Muted</Badge>}
                      <span className="font-medium">{c.label}</span>
                      <code className="text-xs text-muted-foreground">{c.key}</code>
                    </div>
                    {/* The message is what separates "not configured" from "never
                        proven" in words, so the operator knows what to do next
                        rather than only that the tile isn't green. */}
                    {c.enabled && c.message && (
                      <p className="text-sm text-muted-foreground mt-1" data-testid={`check-message-${c.key}`}>{c.message}</p>
                    )}
                    {c.enabled && c.checkedAt && (
                      <p className="text-xs text-muted-foreground mt-0.5">Last checked {fmt(c.checkedAt)}</p>
                    )}
                  </div>
                  <Switch
                    checked={c.enabled}
                    onCheckedChange={(enabled) => toggleMutation.mutate({ key: c.key, enabled })}
                    data-testid={`switch-check-${c.key}`}
                    aria-label={`${c.enabled ? 'Disable' : 'Enable'} ${c.label || c.key} health check`}
                  />
                </div>
              ))}
              {checks.length === 0 && <p className="text-sm text-muted-foreground">Loading checks…</p>}
            </CardContent>
          </Card>

          {/* TLS certificate */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2"><Lock className="h-5 w-5" /> TLS Certificate</CardTitle>
              <CardDescription>Paste a new certificate + key — we validate the pair and install it (no SSH, no editing nginx).</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {tlsCert?.configured && tlsCert.info ? (
                <div className="text-sm space-y-1">
                  <div><span className="text-muted-foreground">Subject:</span> {tlsCert.info.subject}</div>
                  <div>
                    <span className="text-muted-foreground">Expires:</span> {formatDate(tlsCert.info.validTo)}{" "}
                    <span className={tlsCert.info.daysLeft <= 14 ? "text-amber-600" : "text-muted-foreground"}>({tlsCert.info.daysLeft} days left)</span>
                  </div>
                  {tlsCert.info.sans?.length > 0 && <div><span className="text-muted-foreground">SANs:</span> {tlsCert.info.sans.join(", ")}</div>}
                  <div className="text-xs text-muted-foreground">{tlsCert.path}</div>
                </div>
              ) : (
                <p className="text-sm text-muted-foreground">{tlsCert?.error || "No certificate installed."} <span className="text-xs">({tlsCert?.path})</span></p>
              )}
              <Button variant="outline" onClick={() => { setCertOpen(true); setValidateRes(null); setInstallRes(null); }} data-testid="button-update-cert">
                <Upload className="h-4 w-4 mr-2" /> Update certificate
              </Button>
            </CardContent>
          </Card>

          {/* Active alerts */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2"><Bell className="h-5 w-5" /> Active alerts ({openAlerts.length})</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
              {!isLoading && openAlerts.length === 0 && (
                <div className="flex items-center gap-2 text-green-600 dark:text-green-400 text-sm">
                  <CheckCircle2 className="h-4 w-4" /> No active maintenance alerts.
                </div>
              )}
              {openAlerts.map((a) => (
                <div key={a.id} className="p-4 rounded-lg border border-gray-200 dark:border-gray-700" data-testid={`alert-${a.id}`}>
                  <div className="flex items-start justify-between gap-3 flex-wrap">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        {statusBadge(a.status)}
                        <span className="font-semibold">{a.title}</span>
                        {a.acknowledged_at && <Badge variant="outline" className="text-xs">Acknowledged</Badge>}
                      </div>
                      <p className="text-sm text-gray-700 dark:text-gray-300 mt-1">{a.message}</p>
                      <p className="text-xs text-muted-foreground mt-1">
                        First seen {fmt(a.first_seen)} · last seen {fmt(a.last_seen)}
                      </p>
                    </div>
                    {!a.acknowledged_at && (
                      <Button size="sm" variant="outline" onClick={() => ackMutation.mutate(a.id)} disabled={ackMutation.isPending} data-testid={`button-ack-${a.id}`}>
                        Acknowledge
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>

          {/* Recently resolved */}
          {resolvedAlerts.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle className="text-lg text-muted-foreground">Recently resolved ({resolvedAlerts.length})</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {resolvedAlerts.slice(0, 50).map((a) => (
                  <div key={a.id} className="flex items-center justify-between p-3 rounded-lg border border-border text-sm" data-testid={`resolved-${a.id}`}>
                    <div className="flex items-center gap-2 min-w-0">
                      <CheckCircle2 className="h-4 w-4 text-green-500 flex-shrink-0" />
                      <span className="font-medium truncate">{a.title}</span>
                      <span className="text-muted-foreground truncate">{a.message}</span>
                    </div>
                    <span className="text-xs text-muted-foreground flex-shrink-0">{fmt(a.resolved_at)}</span>
                  </div>
                ))}
              </CardContent>
            </Card>
          )}
        </div>

        {/* Update certificate dialog */}
        <Dialog open={certOpen} onOpenChange={setCertOpen}>
          <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Update TLS Certificate</DialogTitle>
              <DialogDescription>
                Paste your PEM certificate (include the full chain) and private key. We verify the key matches the
                cert, then install it and reload nginx.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              <div className="space-y-1">
                <Label>Certificate (PEM — full chain)</Label>
                <Textarea rows={6} value={certText} onChange={(e) => setCertText(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" className="font-mono text-xs" data-testid="textarea-cert" />
              </div>
              <div className="space-y-1">
                <Label>Private key (PEM)</Label>
                <Textarea rows={5} value={keyText} onChange={(e) => setKeyText(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" className="font-mono text-xs" data-testid="textarea-key" />
              </div>

              {validateRes && (
                <div className={`rounded-md border p-3 text-sm ${validateRes.valid ? "border-green-300 bg-green-50 dark:bg-green-900/20" : "border-red-300 bg-red-50 dark:bg-red-900/20"}`}>
                  {validateRes.valid ? (
                    <div className="flex items-center gap-2 text-green-700 dark:text-green-300 font-medium"><CheckCircle2 className="h-4 w-4" /> Valid — the key matches the certificate</div>
                  ) : (
                    <div className="text-red-700 dark:text-red-300 font-medium">Not valid</div>
                  )}
                  {validateRes.info && (
                    <div className="mt-2 text-xs space-y-0.5 text-gray-700 dark:text-gray-300">
                      <div>Subject: {validateRes.info.subject}</div>
                      <div>Issuer: {validateRes.info.issuer}</div>
                      <div>Expires: {formatDate(validateRes.info.validTo)} ({validateRes.info.daysLeft} days)</div>
                      {validateRes.info.sans?.length > 0 && <div>SANs: {validateRes.info.sans.join(", ")}</div>}
                    </div>
                  )}
                  {validateRes.errors?.map((er: string, i: number) => <div key={i} className="text-red-700 dark:text-red-300 text-xs mt-1">• {er}</div>)}
                  {validateRes.warnings?.map((w: string, i: number) => <div key={i} className="text-amber-700 dark:text-amber-300 text-xs mt-1">⚠ {w}</div>)}
                </div>
              )}

              {installRes && (
                <div className="rounded-md border border-gray-300 dark:border-gray-700 p-3 text-sm space-y-1">
                  <div>{installRes.written ? `✅ Written to ${installRes.certPath}` : "⚠ Not written directly"}</div>
                  <div>{installRes.reloaded ? "✅ nginx reloaded — certificate is live" : "nginx not reloaded yet"}</div>
                  {installRes.errors?.map((er: string, i: number) => <div key={i} className="text-red-700 dark:text-red-300 text-xs">• {er}</div>)}
                  {installRes.manualCommand && (
                    <div className="mt-2">
                      <div className="text-xs text-muted-foreground mb-1">Run this once as root to finish:</div>
                      <pre className="text-xs bg-muted p-2 rounded overflow-x-auto whitespace-pre-wrap" data-testid="text-manual-command">{installRes.manualCommand}</pre>
                    </div>
                  )}
                </div>
              )}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => validateCertMutation.mutate()} disabled={!certText.trim() || !keyText.trim() || validateCertMutation.isPending} data-testid="button-validate-cert">
                {validateCertMutation.isPending ? "Validating…" : "Validate"}
              </Button>
              <Button onClick={() => installCertMutation.mutate()} disabled={!validateRes?.valid || installCertMutation.isPending} data-testid="button-install-cert">
                {installCertMutation.isPending ? "Installing…" : "Install"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </RoleGuard>
  );
}
