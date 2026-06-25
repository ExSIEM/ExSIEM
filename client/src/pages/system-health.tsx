import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Activity, RefreshCw, CheckCircle2, AlertTriangle, AlertOctagon, ShieldCheck, Bell,
} from "lucide-react";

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
interface CheckConfig { key: string; label: string; enabled: boolean }

function fmt(ts?: string | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  return isNaN(d.getTime()) ? "—" : d.toLocaleString();
}

export default function SystemHealthPage() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: alertsData, isLoading } = useQuery<{ alerts: MaintenanceAlert[]; openCount: number }>({
    queryKey: ["/api/maintenance-alerts"],
    refetchInterval: 30000,
  });
  const { data: configData } = useQuery<{ checks: CheckConfig[] }>({
    queryKey: ["/api/maintenance-alerts/config"],
  });

  const alerts = alertsData?.alerts ?? [];
  const openAlerts = alerts.filter((a) => !a.resolved_at);
  const resolvedAlerts = alerts.filter((a) => a.resolved_at);
  const checks = configData?.checks ?? [];

  const statusForCheck = (key: string): "ok" | "warning" | "critical" => {
    const open = openAlerts.find((a) => a.check_key === key);
    return open ? open.status : "ok";
  };

  const criticalCount = openAlerts.filter((a) => a.status === "critical").length;
  const warningCount = openAlerts.filter((a) => a.status === "warning").length;
  const overall: "healthy" | "warning" | "critical" =
    criticalCount > 0 ? "critical" : warningCount > 0 ? "warning" : "healthy";

  const runMutation = useMutation({
    mutationFn: async () => apiJson("/api/maintenance-alerts/run", "POST", {}),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/maintenance-alerts"] });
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

  const statusBadge = (status: "ok" | "warning" | "critical") => {
    if (status === "critical") return <Badge variant="destructive" className="gap-1"><AlertOctagon className="h-3 w-3" /> Critical</Badge>;
    if (status === "warning") return <Badge className="gap-1 bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200"><AlertTriangle className="h-3 w-3" /> Warning</Badge>;
    return <Badge className="gap-1 bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200"><CheckCircle2 className="h-3 w-3" /> OK</Badge>;
  };

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="System Health" icon={Activity} />
        <div className="container mx-auto px-4 py-8 space-y-6">
          {/* Header */}
          <div className="flex items-center justify-between flex-wrap gap-3">
            <div>
              <h1 className="text-3xl font-bold text-gray-900 dark:text-white flex items-center gap-3">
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
          <Card className={overall === "critical" ? "border-red-300 dark:border-red-800" : overall === "warning" ? "border-amber-300 dark:border-amber-800" : "border-green-300 dark:border-green-800"}>
            <CardContent className="py-5 flex items-center gap-4">
              {overall === "healthy" ? (
                <ShieldCheck className="h-10 w-10 text-green-600" />
              ) : overall === "warning" ? (
                <AlertTriangle className="h-10 w-10 text-amber-600" />
              ) : (
                <AlertOctagon className="h-10 w-10 text-red-600" />
              )}
              <div>
                <div className="text-xl font-semibold">
                  {overall === "healthy" ? "All systems healthy" : overall === "warning" ? "Degraded — warnings active" : "Critical issues active"}
                </div>
                <div className="text-sm text-muted-foreground">
                  {criticalCount} critical · {warningCount} warning · {checks.length} checks monitored
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Checks control panel */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Monitored checks</CardTitle>
              <CardDescription>Toggle a check off to mute it (its open alert, if any, is resolved).</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              {checks.map((c) => (
                <div key={c.key} className="flex items-center justify-between p-3 rounded-lg border border-gray-200 dark:border-gray-700" data-testid={`check-row-${c.key}`}>
                  <div className="flex items-center gap-3">
                    {c.enabled ? statusBadge(statusForCheck(c.key)) : <Badge variant="outline">Muted</Badge>}
                    <span className="font-medium">{c.label}</span>
                    <code className="text-xs text-muted-foreground">{c.key}</code>
                  </div>
                  <Switch
                    checked={c.enabled}
                    onCheckedChange={(enabled) => toggleMutation.mutate({ key: c.key, enabled })}
                    data-testid={`switch-check-${c.key}`}
                  />
                </div>
              ))}
              {checks.length === 0 && <p className="text-sm text-muted-foreground">Loading checks…</p>}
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
                  <div key={a.id} className="flex items-center justify-between p-3 rounded-lg border border-gray-100 dark:border-gray-800 text-sm" data-testid={`resolved-${a.id}`}>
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
      </div>
    </RoleGuard>
  );
}
