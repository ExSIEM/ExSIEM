import React, { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { NumberInput } from "@/components/ui/number-input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { HeartPulse, Activity, AlertTriangle, WifiOff, HelpCircle, ShieldAlert, RefreshCw } from "lucide-react";
import { apiJson } from "@/lib/queryClient";

// Fleet health SLA (Wave 8b). The server watches for agents that miss their
// heartbeat window (→ stale) or report degraded resource health, raises alerts
// through the normal pipeline, and can OPTIONALLY auto-quarantine a REACHABLE,
// tamper-flagged agent. It cannot quarantine a silent (dead) agent — that is
// detect + alert + status-change only.

type HealthStatus = "healthy" | "degraded" | "stale" | "unknown";

interface FleetAgent {
  id: string;
  name: string;
  hostname?: string | null;
  status: string;
  healthStatus: HealthStatus;
  lastHeartbeatAt?: string | null;
  lastSeen?: string | null;
  version?: string | null;
  capabilities?: string[] | null;
  health: {
    cpuPercent?: number | null;
    ramPercent?: number | null;
    diskPercent?: number | null;
    queueDepth?: number | null;
    degradedReasons?: string[];
    reportedAt?: string | null;
  };
}

interface FleetHealthResponse {
  policy: {
    staleAfterSecs: number;
    degradedCpuPct: number;
    degradedRamPct: number;
    degradedDiskPct: number;
    autoQuarantineOnTamper: boolean;
    enabled: boolean;
  };
  counts: { healthy: number; degraded: number; stale: number; unknown: number; total: number };
  agents: FleetAgent[];
}

const STATUS_META: Record<HealthStatus, { label: string; cls: string; Icon: any }> = {
  healthy: { label: "Healthy", cls: "bg-emerald-500/15 text-emerald-500 border-emerald-500/30", Icon: Activity },
  degraded: { label: "Degraded", cls: "bg-amber-500/15 text-amber-500 border-amber-500/30", Icon: AlertTriangle },
  stale: { label: "Stale", cls: "bg-red-500/15 text-red-500 border-red-500/30", Icon: WifiOff },
  unknown: { label: "Unknown", cls: "bg-muted text-muted-foreground border-border", Icon: HelpCircle },
};

function relTime(iso?: string | null): string {
  if (!iso) return "never";
  const then = new Date(iso).getTime();
  const secs = Math.max(0, Math.round((Date.now() - then) / 1000));
  if (secs < 60) return `${secs}s ago`;
  if (secs < 3600) return `${Math.round(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.round(secs / 3600)}h ago`;
  return `${Math.round(secs / 86400)}d ago`;
}

function pct(v?: number | null): string {
  return typeof v === "number" ? `${Math.round(v)}%` : "—";
}

function StatCard({ status, count }: { status: HealthStatus; count: number }) {
  const meta = STATUS_META[status];
  return (
    <Card data-testid={`stat-${status}`}>
      <CardContent className="flex items-center gap-3 p-4">
        <div className={`rounded-md border p-2 ${meta.cls}`}><meta.Icon className="h-5 w-5" /></div>
        <div>
          <div className="text-2xl font-semibold">{count}</div>
          <div className="text-xs text-muted-foreground">{meta.label}</div>
        </div>
      </CardContent>
    </Card>
  );
}

function FleetHealthInner() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data, isLoading, isError, refetch, isFetching } = useQuery<FleetHealthResponse>({
    queryKey: ["/api/fleet/health"],
    refetchInterval: 30_000,
  });

  const [form, setForm] = useState({
    staleAfterSecs: 300,
    degradedCpuPct: 90,
    degradedRamPct: 90,
    degradedDiskPct: 90,
    autoQuarantineOnTamper: false,
    enabled: true,
  });

  // Seed the policy editor from the loaded policy once available.
  useEffect(() => {
    if (data?.policy) setForm({ ...data.policy });
  }, [data?.policy?.staleAfterSecs, data?.policy?.degradedCpuPct, data?.policy?.degradedRamPct,
      data?.policy?.degradedDiskPct, data?.policy?.autoQuarantineOnTamper, data?.policy?.enabled]);

  const saveMutation = useMutation({
    mutationFn: async () => apiJson("/api/fleet/health-policy", "PUT", {
      staleAfterSecs: Number(form.staleAfterSecs),
      degradedCpuPct: Number(form.degradedCpuPct),
      degradedRamPct: Number(form.degradedRamPct),
      degradedDiskPct: Number(form.degradedDiskPct),
      autoQuarantineOnTamper: !!form.autoQuarantineOnTamper,
      enabled: !!form.enabled,
    }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/fleet/health"] });
      toast({ title: "SLA policy saved", description: "The health sweep will use the new thresholds on its next run." });
    },
    onError: (e: any) => toast({ title: "Save failed", description: e?.message || "Could not save policy", variant: "destructive" }),
  });

  const counts = data?.counts ?? { healthy: 0, degraded: 0, stale: 0, unknown: 0, total: 0 };

  return (
    <div className="space-y-6 p-6" data-testid="fleet-health-page">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <HeartPulse className="h-6 w-6 text-primary" />
          <div>
            <h1 className="text-2xl font-semibold">Fleet Health</h1>
            <p className="text-sm text-muted-foreground">
              Heartbeat SLA + stale-agent detection. Stale/degraded findings also surface as normal alerts.
            </p>
          </div>
        </div>
        <Button variant="outline" size="sm" onClick={() => refetch()} disabled={isFetching} data-testid="button-refresh">
          <RefreshCw className={`mr-2 h-4 w-4 ${isFetching ? "animate-spin" : ""}`} /> Refresh
        </Button>
      </div>

      {/* Summary cards */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard status="healthy" count={counts.healthy} />
        <StatCard status="degraded" count={counts.degraded} />
        <StatCard status="stale" count={counts.stale} />
        <StatCard status="unknown" count={counts.unknown} />
      </div>

      {/* Agents table */}
      <Card>
        <CardHeader>
          <CardTitle>Agents ({counts.total})</CardTitle>
          <CardDescription>Sorted by severity. Last-seen is relative to now.</CardDescription>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <p className="text-sm text-muted-foreground">Loading fleet…</p>
          ) : isError ? (
            <p className="text-sm text-destructive">Failed to load fleet health.</p>
          ) : (data?.agents?.length ?? 0) === 0 ? (
            <p className="text-sm text-muted-foreground">No agents enrolled yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Health</th>
                    <th className="py-2 pr-3">Last heartbeat</th>
                    <th className="py-2 pr-3">CPU</th>
                    <th className="py-2 pr-3">RAM</th>
                    <th className="py-2 pr-3">Disk</th>
                    <th className="py-2 pr-3">Queue</th>
                    <th className="py-2 pr-3">Version</th>
                  </tr>
                </thead>
                <tbody>
                  {data!.agents.map((a) => {
                    const meta = STATUS_META[a.healthStatus] ?? STATUS_META.unknown;
                    return (
                      <tr key={a.id} className="border-b last:border-0" data-testid={`agent-row-${a.id}`}>
                        <td className="py-2 pr-3">
                          <div className="font-medium">{a.name}</div>
                          <div className="text-xs text-muted-foreground">{a.hostname || "unknown host"}</div>
                        </td>
                        <td className="py-2 pr-3">
                          <Badge variant="outline" className={meta.cls} data-testid={`badge-health-${a.id}`}>
                            <meta.Icon className="mr-1 h-3 w-3" />{meta.label}
                          </Badge>
                          {a.healthStatus === "degraded" && (a.health.degradedReasons?.length ?? 0) > 0 && (
                            <div className="mt-1 text-xs text-amber-500">{a.health.degradedReasons!.join("; ")}</div>
                          )}
                        </td>
                        <td className="py-2 pr-3" title={a.lastHeartbeatAt || ""}>{relTime(a.lastHeartbeatAt)}</td>
                        <td className="py-2 pr-3">{pct(a.health.cpuPercent)}</td>
                        <td className="py-2 pr-3">{pct(a.health.ramPercent)}</td>
                        <td className="py-2 pr-3">{pct(a.health.diskPercent)}</td>
                        <td className="py-2 pr-3">{typeof a.health.queueDepth === "number" ? a.health.queueDepth : "—"}</td>
                        <td className="py-2 pr-3">{a.version || "—"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* SLA policy editor */}
      <Card>
        <CardHeader>
          <CardTitle>SLA Policy</CardTitle>
          <CardDescription>Tenant-wide heartbeat SLA and degraded-health thresholds used by the server health sweep.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <Label htmlFor="staleAfterSecs">Stale after (seconds)</Label>
              <NumberInput id="staleAfterSecs" min={30} max={86400} value={form.staleAfterSecs}
                onValueChange={(v) => setForm((f) => ({ ...f, staleAfterSecs: v }))}
                fallback={300}
                data-testid="input-stale-after" />
              <p className="mt-1 text-xs text-muted-foreground">Missed heartbeats past this → stale + alert.</p>
            </div>
            <div>
              <Label htmlFor="cpu">Degraded CPU %</Label>
              <NumberInput id="cpu" min={1} max={100} value={form.degradedCpuPct}
                onValueChange={(v) => setForm((f) => ({ ...f, degradedCpuPct: v }))}
                fallback={90}
                data-testid="input-cpu" />
            </div>
            <div>
              <Label htmlFor="ram">Degraded RAM %</Label>
              <NumberInput id="ram" min={1} max={100} value={form.degradedRamPct}
                onValueChange={(v) => setForm((f) => ({ ...f, degradedRamPct: v }))}
                fallback={90}
                data-testid="input-ram" />
            </div>
            <div>
              <Label htmlFor="disk">Degraded Disk %</Label>
              <NumberInput id="disk" min={1} max={100} value={form.degradedDiskPct}
                onValueChange={(v) => setForm((f) => ({ ...f, degradedDiskPct: v }))}
                fallback={90}
                data-testid="input-disk" />
            </div>
          </div>

          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <Label>SLA enabled</Label>
              <p className="text-xs text-muted-foreground">Master switch — turn off to pause all health alerting for this tenant.</p>
            </div>
            <Switch checked={form.enabled} onCheckedChange={(v) => setForm((f) => ({ ...f, enabled: v }))} data-testid="switch-enabled" />
          </div>

          <div className="flex items-start justify-between gap-4 rounded-md border border-amber-500/40 bg-amber-500/5 p-3">
            <div className="flex gap-2">
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-amber-500" />
              <div>
                <Label>Auto-quarantine on tamper</Label>
                <p className="text-xs text-muted-foreground">
                  DANGEROUS. When ON, a <strong>reachable</strong> agent with a recent tamper signal is automatically
                  isolated from the network (isolate_host). This cannot quarantine a <strong>silent</strong> agent — a
                  dead agent can't execute the command, so silent agents are detected + alerted only. Default OFF.
                </p>
              </div>
            </div>
            <Switch checked={form.autoQuarantineOnTamper}
              onCheckedChange={(v) => setForm((f) => ({ ...f, autoQuarantineOnTamper: v }))}
              data-testid="switch-auto-quarantine" />
          </div>

          <div className="flex justify-end">
            <Button onClick={() => saveMutation.mutate()} disabled={saveMutation.isPending} data-testid="button-save-policy">
              {saveMutation.isPending ? "Saving…" : "Save policy"}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function FleetHealthPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  return (
    <RoleGuard minimum="admin" fallback="page">
      <FleetHealthInner />
    </RoleGuard>
  );
}
