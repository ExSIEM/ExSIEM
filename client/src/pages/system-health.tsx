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
  const { data: tlsCert } = useQuery<{ configured: boolean; path: string; info?: { subject: string; validTo: string; daysLeft: number; sans: string[] }; error?: string }>({
    queryKey: ["/api/system/tls-certificate"],
  });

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
                    <span className="text-muted-foreground">Expires:</span> {new Date(tlsCert.info.validTo).toLocaleDateString()}{" "}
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
                      <div>Expires: {new Date(validateRes.info.validTo).toLocaleDateString()} ({validateRes.info.daysLeft} days)</div>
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
                      <pre className="text-xs bg-gray-100 dark:bg-gray-800 p-2 rounded overflow-x-auto whitespace-pre-wrap" data-testid="text-manual-command">{installRes.manualCommand}</pre>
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
