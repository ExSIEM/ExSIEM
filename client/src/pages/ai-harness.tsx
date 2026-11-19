import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { apiRequest } from "@/lib/queryClient";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { Cpu, Zap, RefreshCw, CheckCircle, XCircle, AlertTriangle, TrendingUp, Wand2, RotateCcw, ShieldAlert } from "lucide-react";
import { assessHarnessHealth, type HarnessHealth } from "@shared/aiHarnessHealth";
import { Link } from "wouter";
import { RoleGuard } from "@/components/RoleGuard";
import SIEMNavigation from "@/components/SIEMNavigation";
import { formatDateTime, formatTime } from "@/lib/clock";

// ── Tier badge ────────────────────────────────────────────────────────────────

const TIER_STYLE: Record<string, string> = {
  cpu_small: "bg-muted text-muted-foreground",
  gpu_small: "bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300",
  gpu_medium: "bg-purple-100 text-purple-700 dark:bg-purple-900/40 dark:text-purple-300",
  gpu_large: "bg-orange-100 text-orange-700 dark:bg-orange-900/40 dark:text-orange-300",
  enterprise_large: "bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-300",
  remote_managed: "bg-green-100 text-green-700 dark:bg-green-900/40 dark:text-green-300",
};

function TierBadge({ tier }: { tier: string }) {
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold ${TIER_STYLE[tier] ?? TIER_STYLE.remote_managed}`}>
      {tier}
    </span>
  );
}

// ── Metric card ───────────────────────────────────────────────────────────────

function MetricCard({ label, value, sub }: { label: string; value: string | number; sub?: string }) {
  return (
    <Card>
      <CardContent className="pt-6">
        <p className="text-sm text-muted-foreground">{label}</p>
        <p className="text-2xl font-bold mt-1">{value}</p>
        {sub && <p className="text-xs text-muted-foreground mt-1">{sub}</p>}
      </CardContent>
    </Card>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function AiHarnessPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const hwQuery = useQuery({
    queryKey: ["/api/ai/harness/hardware"],
    queryFn: () => apiRequest("/api/ai/harness/hardware", "GET").then((r) => r.json()),
  });

  const configQuery = useQuery({
    queryKey: ["/api/ai/harness/config"],
    queryFn: () => apiRequest("/api/ai/harness/config", "GET").then((r) => r.json()),
  });

  const metricsQuery = useQuery({
    queryKey: ["/api/ai/harness/metrics"],
    queryFn: () => apiRequest("/api/ai/harness/metrics", "GET").then((r) => r.json()),
    refetchInterval: 60_000,
  });

  const recsQuery = useQuery({
    queryKey: ["/api/ai/harness/recommendations"],
    queryFn: () => apiRequest("/api/ai/harness/recommendations", "GET").then((r) => r.json()),
  });

  const fbStatsQuery = useQuery({
    queryKey: ["/api/ai/harness/feedback/stats"],
    queryFn: () => apiRequest("/api/ai/harness/feedback/stats", "GET").then((r) => r.json()),
  });

  const reDetectMutation = useMutation({
    mutationFn: () =>
      apiRequest("/api/ai/harness/hardware?refresh=1", "GET").then((r) => r.json()),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ai/harness/hardware"] });
      toast({ title: "Hardware profile refreshed" });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || "Failed to refresh hardware profile", variant: "destructive" });
    },
  });

  const recActionMutation = useMutation({
    mutationFn: ({ id, status }: { id: string; status: "approved" | "rejected" }) =>
      apiRequest(`/api/ai/harness/recommendations/${id}`, "PATCH", { status }).then((r) => r.json()),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ai/harness/recommendations"] });
      toast({ title: "Recommendation updated" });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || "Failed to update recommendation", variant: "destructive" });
    },
  });

  const applyMutation = useMutation({
    mutationFn: (id: string) =>
      apiRequest(`/api/ai/harness/recommendations/${id}/apply`, "POST").then((r) => r.json()),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/ai/harness/recommendations"] });
      queryClient.invalidateQueries({ queryKey: ["/api/ai/harness/metrics"] });
      toast({
        title: data?.applied ? "Recommendation applied" : "Marked for manual action",
        description: data?.detail,
      });
    },
    onError: (error: any) => {
      toast({ title: "Error", description: error?.message || "Failed to apply recommendation", variant: "destructive" });
    },
  });

  // Model-routing recommendations can be applied automatically (a task-
  // assignment change); others need a manual prompt/threshold edit.
  const isApplicable = (t?: string) => t === "use_stronger_model" || t === "use_weaker_model";

  const hw = hwQuery.data;
  const policies: any[] = configQuery.data?.policies ?? [];
  const metrics = metricsQuery.data;
  const recs: any[] = recsQuery.data ?? [];
  const fbStats = fbStatsQuery.data;

  // Whether the harness is working is a question about inferences, not about
  // how many tuning recommendations happen to be pending (B55-CONFIG-007).
  // The server sends the verdict with the metrics; recompute locally only if an
  // older server did not, so this page can never fall back to the green check
  // it used to show while every inference was failing.
  const health: HarnessHealth | null = metrics
    ? (metrics.health ?? assessHarnessHealth({
        totalInferences24h: metrics.totalInferences24h ?? 0,
        failedInferences24h: metrics.failedInferences24h ?? 0,
        avgConfidence: metrics.avgConfidence ?? 0,
        enabledModelCount: metrics.enabledModelCount ?? null,
        registeredModelCount: metrics.registeredModelCount ?? null,
      }))
    : null;

  if (hwQuery.isError || configQuery.isError || metricsQuery.isError) return (
    <div className="p-6">
      <div className="bg-red-900/20 border border-red-500/30 rounded-lg p-4 text-red-400">
        Failed to load data. Please refresh the page.
      </div>
    </div>
  );

  return (
    <RoleGuard minimum="content_developer" fallback="page">
    <div>
      {!embedded && <SIEMNavigation title="AI Harness" icon={Cpu} />}
    <div className="container mx-auto p-6 space-y-6 max-w-7xl">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <Cpu className="h-6 w-6" />
            AI Harness
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            Hardware-adaptive model routing, output validation, and analyst feedback
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          onClick={() => reDetectMutation.mutate()}
          disabled={reDetectMutation.isPending}
        >
          <RefreshCw className={`h-4 w-4 mr-2 ${reDetectMutation.isPending ? "animate-spin" : ""}`} />
          Re-detect Hardware
        </Button>
      </div>

      {/* ── Section 1: Hardware Profile ─────────────────────────────────── */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base flex items-center gap-2">
            <Cpu className="h-4 w-4" />
            Hardware Profile
          </CardTitle>
          <CardDescription>
            {hw ? `Detected at ${formatDateTime(hw.detectedAt)}` : "Loading…"}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {hw ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
              <div>
                <p className="text-xs text-muted-foreground">Hostname</p>
                <p className="text-sm font-medium">{hw.hostname}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">OS</p>
                <p className="text-sm font-medium">{hw.osName}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">CPU</p>
                <p className="text-sm font-medium">{hw.cpuModel} ({hw.cpuCores} cores)</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">RAM</p>
                <p className="text-sm font-medium">{hw.ramGb} GB</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">GPU</p>
                <p className="text-sm font-medium">
                  {hw.gpuAvailable ? (hw.gpuModel ?? "Unknown GPU") : "None"}
                </p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">VRAM</p>
                <p className="text-sm font-medium">{hw.gpuVramGb} GB</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">CUDA</p>
                <p className="text-sm font-medium">{hw.cudaAvailable ? "Available" : "N/A"}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Recommended Tier</p>
                <TierBadge tier={hw.recommendedTier} />
              </div>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">Loading hardware profile…</p>
          )}
        </CardContent>
      </Card>

      {/* ── Section 2: Task Routing Configuration ──────────────────────── */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base flex items-center gap-2">
            <Zap className="h-4 w-4" />
            Task Routing Policies
          </CardTitle>
          <CardDescription>Per-task model selection rules and confidence thresholds</CardDescription>
        </CardHeader>
        <CardContent>
          {policies.length > 0 ? (
            <div className="overflow-x-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Task Type</TableHead>
                    <TableHead>Strategy</TableHead>
                    <TableHead>Min Tier</TableHead>
                    <TableHead>Max Tier</TableHead>
                    <TableHead>Confidence</TableHead>
                    <TableHead>Retries</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {policies.map((p: any) => (
                    <TableRow key={p.taskType}>
                      <TableCell className="font-mono text-xs">{p.taskType}</TableCell>
                      <TableCell className="text-xs">{p.defaultStrategy}</TableCell>
                      <TableCell><TierBadge tier={p.minimumTier} /></TableCell>
                      <TableCell><TierBadge tier={p.maxTier} /></TableCell>
                      <TableCell className="text-xs">{((p.confidenceThreshold ?? 0) * 100).toFixed(0)}%</TableCell>
                      <TableCell className="text-xs">{p.maxRetries}</TableCell>
                      <TableCell>
                        {p.isEnabled ? (
                          <Badge variant="outline" className="text-green-600 border-green-300">Enabled</Badge>
                        ) : (
                          <Badge variant="outline" className="text-gray-500 dark:text-gray-400 border-gray-300">Disabled</Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">No task policies found.</p>
          )}
        </CardContent>
      </Card>

      {/* ── Harness health ──────────────────────────────────────────────
          Directly above the metrics it is derived from, so the conclusion and
          the numbers behind it can never be read separately — which is how a
          green check sat above 9 failed inferences out of 9. */}
      {health && (
        <Card
          data-testid="harness-health"
          data-health-status={health.status}
          className={
            health.status === "failing" || health.status === "unconfigured"
              ? "border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/30"
              : health.status === "degraded"
                ? "border-amber-300 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/30"
                : ""
          }
        >
          <CardContent className="pt-6">
            <div className="flex items-start gap-3">
              {health.ok ? (
                <CheckCircle className={`h-5 w-5 mt-0.5 shrink-0 ${health.status === "idle" ? "text-muted-foreground" : "text-green-500"}`} />
              ) : health.status === "degraded" ? (
                <AlertTriangle className="h-5 w-5 mt-0.5 shrink-0 text-amber-600" />
              ) : (
                <ShieldAlert className="h-5 w-5 mt-0.5 shrink-0 text-red-600" />
              )}
              <div className="space-y-2">
                <p className={`text-sm font-semibold ${
                  health.status === "failing" || health.status === "unconfigured"
                    ? "text-red-700 dark:text-red-300"
                    : health.status === "degraded"
                      ? "text-amber-700 dark:text-amber-300"
                      : ""
                }`}>
                  {health.headline}
                </p>
                {health.detail && (
                  <p className="text-sm text-muted-foreground max-w-3xl">{health.detail}</p>
                )}
                {health.actions.length > 0 && (
                  <div className="flex flex-wrap gap-2 pt-1">
                    {health.actions.map((a) => (
                      <Link key={a.href} href={a.href}>
                        <Button size="sm" variant="outline" data-testid={`harness-health-action-${a.href.replace(/\W+/g, "-")}`}>
                          {a.label}
                        </Button>
                      </Link>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* ── Section 3: Performance Metrics ─────────────────────────────── */}
      <div>
        <h2 className="text-base font-semibold mb-3 flex items-center gap-2">
          <TrendingUp className="h-4 w-4" />
          Performance Metrics (last 24h)
        </h2>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 mb-4">
          <MetricCard
            label="Total Inferences"
            value={metrics?.totalInferences24h ?? "—"}
          />
          <MetricCard
            label="Escalation Rate"
            value={metrics ? `${(metrics.escalationRate * 100).toFixed(1)}%` : "—"}
            sub={`${metrics?.escalations24h ?? 0} escalations`}
          />
          <MetricCard
            label="Self-Heal Recoveries"
            value={metrics?.selfHealRecoveries24h ?? "—"}
            sub="auto-recovered from a failing model"
          />
          <MetricCard
            label="Failed Inferences"
            value={metrics?.failedInferences24h ?? "—"}
            sub="no valid result"
          />
          <MetricCard
            label="Avg Confidence"
            value={metrics ? `${(metrics.avgConfidence * 100).toFixed(1)}%` : "—"}
          />
          <MetricCard
            label="Avg Latency"
            value={metrics ? `${Math.round(metrics.avgLatencyMs)}ms` : "—"}
          />
        </div>

        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Recent Inferences</CardTitle>
          </CardHeader>
          <CardContent>
            {metrics?.recent?.length ? (
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Time</TableHead>
                      <TableHead>Task</TableHead>
                      <TableHead>Model</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Confidence</TableHead>
                      <TableHead>Latency</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {metrics.recent.map((ev: any) => {
                      const recovered = ev.escalated && ev.valid && ev.strategy === "self_heal";
                      const failed = ev.valid === false;
                      const prev = Array.isArray(ev.previousModels) ? ev.previousModels.filter(Boolean) : [];
                      const rowClass = failed
                        ? "bg-red-50 dark:bg-red-900/10"
                        : recovered
                          ? "bg-blue-50 dark:bg-blue-900/10"
                          : ev.escalated
                            ? "bg-amber-50 dark:bg-amber-900/10"
                            : "";
                      return (
                      <TableRow key={ev.id} className={rowClass}>
                        <TableCell className="text-xs text-muted-foreground">
                          {formatTime(ev.createdAt)}
                        </TableCell>
                        <TableCell className="font-mono text-xs">{ev.taskType}</TableCell>
                        <TableCell className="text-xs">
                          {ev.selectedModel}
                          {prev.length > 0 && (
                            <span className="block text-[10px] text-muted-foreground" title={ev.routingReason ?? ""}>
                              from: {prev.join(" → ")}
                            </span>
                          )}
                        </TableCell>
                        <TableCell>
                          {failed ? (
                            <span className="inline-flex items-center gap-1 text-xs text-red-600" title={ev.error ?? "no valid result"}>
                              <XCircle className="h-3.5 w-3.5" /> Failed
                            </span>
                          ) : recovered ? (
                            <span className="inline-flex items-center gap-1 text-xs text-blue-600" title={ev.routingReason ?? "self-healed"}>
                              <RotateCcw className="h-3.5 w-3.5" /> Recovered
                            </span>
                          ) : ev.escalated ? (
                            <span className="inline-flex items-center gap-1 text-xs text-amber-600" title={ev.routingReason ?? "escalated"}>
                              <AlertTriangle className="h-3.5 w-3.5" /> Escalated
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-xs text-green-600">
                              <CheckCircle className="h-3.5 w-3.5" /> OK
                            </span>
                          )}
                        </TableCell>
                        <TableCell className="text-xs">
                          {ev.confidence != null ? `${(ev.confidence * 100).toFixed(0)}%` : "—"}
                        </TableCell>
                        <TableCell className="text-xs">
                          {ev.latencyMs != null ? `${ev.latencyMs}ms` : "—"}
                        </TableCell>
                      </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            ) : (
              <p className="text-sm text-muted-foreground">No recent inferences.</p>
            )}
          </CardContent>
        </Card>
      </div>

      {/* ── Section 4: Feedback & Recommendations ──────────────────────── */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Feedback stats */}
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Analyst Feedback</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {fbStats ? (
              <>
                <div className="flex justify-between text-sm">
                  <span className="text-muted-foreground">Total</span>
                  <span className="font-medium">{fbStats.total}</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-muted-foreground">Accuracy</span>
                  <span className="font-medium text-green-600">{((fbStats.accuracyRate ?? 0) * 100).toFixed(1)}%</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-muted-foreground">False Positive Rate</span>
                  <span className="font-medium text-amber-600">{((fbStats.falsePositiveRate ?? 0) * 100).toFixed(1)}%</span>
                </div>
                <div className="flex justify-between text-sm">
                  <span className="text-muted-foreground">False Negative Rate</span>
                  <span className="font-medium text-red-600">{((fbStats.falseNegativeRate ?? 0) * 100).toFixed(1)}%</span>
                </div>
              </>
            ) : (
              <p className="text-sm text-muted-foreground">No feedback data yet.</p>
            )}
          </CardContent>
        </Card>

        {/* Recommendations */}
        <div className="lg:col-span-2 space-y-3">
          <h3 className="text-sm font-semibold">Pending Recommendations</h3>
          {recs.length === 0 ? (
            <Card>
              <CardContent className="pt-6 flex items-center gap-2 text-muted-foreground text-sm">
                {/* An empty recommendation list is a statement about TUNING
                    advice, and nothing else. Recommendations are derived from
                    patterns in successful routing, so a harness that fails
                    every inference generates none of them — which is exactly
                    when this card used to render a green check and "the
                    harness is performing well" (B55-CONFIG-007). The health
                    verdict above is the only place that judges health. */}
                <CheckCircle className="h-4 w-4 text-muted-foreground" />
                No pending tuning recommendations.
              </CardContent>
            </Card>
          ) : (
            recs.map((rec: any) => (
              <Card key={rec.id} className="border-amber-200 dark:border-amber-800/50">
                <CardContent className="pt-4 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <Badge variant="outline" className="text-amber-600 border-amber-300 mr-2">
                        {rec.recommendationType}
                      </Badge>
                      <span className="text-xs text-muted-foreground font-mono">
                        {rec.taskType}
                      </span>
                    </div>
                    <span className="text-xs text-muted-foreground whitespace-nowrap">
                      {rec.evidenceCount} events
                    </span>
                  </div>
                  <p className="text-sm">{rec.reason}</p>
                  {isApplicable(rec.recommendationType) && (
                    <p className="text-xs text-muted-foreground flex items-center gap-1">
                      <Wand2 className="h-3 w-3" />
                      Apply will reassign the model for <span className="font-mono">{rec.taskType}</span> automatically.
                    </p>
                  )}
                  <div className="flex gap-2 flex-wrap">
                    <Button
                      size="sm"
                      className="bg-indigo-600 hover:bg-indigo-700 text-zinc-50"
                      onClick={() => applyMutation.mutate(rec.id)}
                      disabled={applyMutation.isPending}
                      title={isApplicable(rec.recommendationType)
                        ? "Reassign the task to the recommended model"
                        : "This recommendation needs a manual change; Apply will mark it approved"}
                    >
                      <Wand2 className="h-3.5 w-3.5 mr-1" />
                      Apply
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="text-green-600 border-green-300 hover:bg-green-50"
                      onClick={() => recActionMutation.mutate({ id: rec.id, status: "approved" })}
                      disabled={recActionMutation.isPending}
                    >
                      <CheckCircle className="h-3.5 w-3.5 mr-1" />
                      Approve
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="text-red-600 border-red-300 hover:bg-red-50"
                      onClick={() => recActionMutation.mutate({ id: rec.id, status: "rejected" })}
                      disabled={recActionMutation.isPending}
                    >
                      <XCircle className="h-3.5 w-3.5 mr-1" />
                      Reject
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))
          )}
        </div>
      </div>
    </div>
    </div>
    </RoleGuard>
  );
}

