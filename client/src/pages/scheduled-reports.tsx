import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { formatDateTime } from "@/lib/clock";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { AiDraftButton } from "@/components/AiDraftButton";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { ToastAction } from "@/components/ui/toast";
import { apiJson } from "@/lib/queryClient";
import { useRole } from "@/hooks/useRole";
import {
  CalendarClock,
  Plus,
  Play,
  Trash2,
  RefreshCw,
  Clock,
  CheckCircle,
  AlertCircle,
  Loader2,
  FileText,
  Mail,
} from "lucide-react";

// ── Types ──────────────────────────────────────────────────────────────────────

interface ScheduledReport {
  id: string;
  tenant_id: string;
  name: string;
  report_type: string;
  framework: string | null;
  schedule: string;
  recipients: string[];
  format: string;
  last_run_at: string | null;
  /** Computed on save and after every run (UTC cron); null when the expression never fires. */
  next_run_at: string | null;
  /** How the last run ended: "ok", "failed", or null before the first run. */
  last_status?: string | null;
  last_error?: string | null;
  /** The artifact the last run produced — kept even when its e-mail failed. */
  last_artifact_url?: string | null;
  is_active: boolean;
  created_at: string;
}

// ── Cron helpers ───────────────────────────────────────────────────────────────

const SCHEDULE_PRESETS: Record<string, { label: string; cron: string }> = {
  daily:   { label: "Daily at 8am UTC",          cron: "0 8 * * *"   },
  weekly:  { label: "Weekly Mon at 8am UTC",      cron: "0 8 * * 1"   },
  monthly: { label: "Monthly 1st at 8am UTC",     cron: "0 8 1 * *"   },
  custom:  { label: "Custom cron expression",     cron: ""             },
};

function humanCron(expr: string): string {
  for (const preset of Object.values(SCHEDULE_PRESETS)) {
    if (preset.cron === expr) return preset.label;
  }
  return expr;
}

/**
 * A run time WITH its zone ("2026-10-06 09:00:00 GMT+2"). The presets are
 * labelled UTC while these render in the analyst's chosen zone; without the
 * suffix the two columns looked like the same clock and were not. The shared
 * formatter names the zone on every value, so this is now the app-wide rule.
 */
const formatDate = (iso: string | null | undefined): string => formatDateTime(iso);

// ── New Schedule Dialog ────────────────────────────────────────────────────────

interface NewScheduleDialogProps {
  open: boolean;
  onClose: () => void;
  onSave: (data: Partial<ScheduledReport>) => void;
  isSaving: boolean;
}

function NewScheduleDialog({ open, onClose, onSave, isSaving }: NewScheduleDialogProps) {
  const [name, setName] = useState("");
  const [reportType, setReportType] = useState("compliance");
  const [framework, setFramework] = useState("");
  const [schedulePreset, setSchedulePreset] = useState("weekly");
  const [customCron, setCustomCron] = useState("0 8 * * 1");
  const [recipientsRaw, setRecipientsRaw] = useState("");

  const effectiveCron =
    schedulePreset === "custom" ? customCron : SCHEDULE_PRESETS[schedulePreset]?.cron ?? "";

  function handleSave() {
    const recipients = recipientsRaw
      .split(/[,\n\s]+/)
      .map((r) => r.trim())
      .filter(Boolean);
    onSave({
      name,
      report_type: reportType,
      framework: reportType === "compliance" ? framework : undefined,
      schedule: effectiveCron,
      recipients,
      format: "json",
    });
  }

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <CalendarClock className="h-4 w-4 text-sky-400" />
            New Scheduled Report
          </DialogTitle>
        </DialogHeader>
        <div>
          <AiDraftButton kind="scheduled_report" what="scheduled report" size="sm"
            example="A PCI DSS compliance report every Monday morning to ciso@example.com"
            onApply={(d) => {
              setName(String(d.name ?? "")); setReportType(String(d.reportType ?? "executive")); setFramework(String(d.framework ?? ""));
              setSchedulePreset(String(d.schedulePreset ?? "weekly")); setCustomCron(String(d.customCron ?? "0 8 * * 1")); setRecipientsRaw(String(d.recipientsRaw ?? ""));
            }} />
        </div>

        <div className="space-y-4 py-2">
          {/* Name */}
          <div className="space-y-1">
            <Label>Report Name</Label>
            <Input
              placeholder="e.g. Weekly SOC2 Compliance"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>

          {/* Type */}
          <div className="space-y-1">
            <Label>Report Type</Label>
            <Select value={reportType} onValueChange={setReportType}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="compliance">Compliance</SelectItem>
                <SelectItem value="executive">Executive</SelectItem>
                <SelectItem value="threat">Threat Summary</SelectItem>
                <SelectItem value="vulnerability">Vulnerability</SelectItem>
                <SelectItem value="tenant_health">Tenant Health</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {/* Framework (compliance only) */}
          {reportType === "compliance" && (
            <div className="space-y-1">
              <Label>Framework</Label>
              <Select value={framework} onValueChange={setFramework}>
                <SelectTrigger>
                  <SelectValue placeholder="Select framework" />
                </SelectTrigger>
                <SelectContent>
                  {/* The ids the compliance report renders (server/complianceReportRender.ts
                      COMPLIANCE_FRAMEWORKS). GDPR was offered here and nothing rendered it. */}
                  <SelectItem value="SOC2">SOC 2</SelectItem>
                  <SelectItem value="PCI_DSS">PCI DSS</SelectItem>
                  <SelectItem value="HIPAA">HIPAA</SelectItem>
                  <SelectItem value="ISO27001">ISO 27001</SelectItem>
                  <SelectItem value="NIST_CSF">NIST CSF</SelectItem>
                </SelectContent>
              </Select>
            </div>
          )}

          {/* Schedule Preset */}
          <div className="space-y-1">
            <Label>Schedule</Label>
            <Select value={schedulePreset} onValueChange={setSchedulePreset}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="daily">Daily at 8am UTC</SelectItem>
                <SelectItem value="weekly">Weekly Mon at 8am UTC</SelectItem>
                <SelectItem value="monthly">Monthly 1st at 8am UTC</SelectItem>
                <SelectItem value="custom">Custom cron expression</SelectItem>
              </SelectContent>
            </Select>
            {schedulePreset === "custom" && (
              <Input
                placeholder="0 8 * * 1"
                value={customCron}
                onChange={(e) => setCustomCron(e.target.value)}
                className="mt-1 font-mono text-sm"
              />
            )}
            {effectiveCron && (
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 font-mono">{effectiveCron}</p>
            )}
          </div>

          {/* Recipients */}
          <div className="space-y-1">
            <Label>Recipients (emails, comma or newline separated)</Label>
            <textarea
              className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring min-h-[70px] resize-none"
              placeholder="alice@example.com, bob@example.com"
              value={recipientsRaw}
              onChange={(e) => setRecipientsRaw(e.target.value)}
            />
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={isSaving}>
            Cancel
          </Button>
          <Button onClick={handleSave} disabled={isSaving || !name || !effectiveCron}>
            {isSaving ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : null}
            Create Schedule
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ── Severity/status badge ──────────────────────────────────────────────────────

function ActiveBadge({ active }: { active: boolean }) {
  return active ? (
    <Badge variant="outline" className="text-green-400 border-green-400/40 gap-1">
      <CheckCircle className="h-3 w-3" /> Active
    </Badge>
  ) : (
    <Badge variant="outline" className="text-slate-400 border-slate-400/40 gap-1">
      <AlertCircle className="h-3 w-3" /> Inactive
    </Badge>
  );
}

function TypeBadge({ type }: { type: string }) {
  const colors: Record<string, string> = {
    compliance: "text-sky-400 border-sky-400/40",
    executive:  "text-violet-400 border-violet-400/40",
    threat:     "text-amber-400 border-amber-400/40",
  };
  return (
    <Badge variant="outline" className={colors[type] ?? "text-slate-400"}>
      {type.charAt(0).toUpperCase() + type.slice(1)}
    </Badge>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function ScheduledReportsPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { canAccess } = useRole();
  const isAdmin = canAccess("admin");

  const [showNewDialog, setShowNewDialog] = useState(false);

  // Fetch schedules
  const { data: schedules = [], isLoading, isError: schedulesError, refetch } = useQuery<ScheduledReport[]>({
    queryKey: ["/api/scheduled-reports"],
    staleTime: 30_000,
  });

  // Create mutation
  const createMutation = useMutation({
    mutationFn: (data: Partial<ScheduledReport>) =>
      apiJson("/api/scheduled-reports", "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/scheduled-reports"] });
      setShowNewDialog(false);
      toast({ title: "Schedule created", description: "Report will run on the configured schedule." });
    },
    onError: (err: any) => {
      toast({ title: "Failed to create schedule", description: err?.message, variant: "destructive" });
    },
  });

  // Delete mutation
  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/scheduled-reports/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/scheduled-reports"] });
      toast({ title: "Schedule deleted" });
    },
    onError: (e: any) => {
      toast({ title: "Failed to delete schedule", description: e?.message || "Could not delete schedule.", variant: "destructive" });
    },
  });

  // Run-now mutation
  const runNowMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/scheduled-reports/${id}/run-now`, "POST", {}),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: ["/api/scheduled-reports"] });
      // The route runs the report synchronously and answers with the outcome and,
      // when the artifact was kept, its download URL — it is done, not "running".
      // A run whose e-mail did not go out answers success:false WITH a
      // downloadUrl: the report exists, the delivery did not. Say so, and keep
      // the artifact reachable from the row's Last Run as well as this toast.
      toast({
        title: data?.success === false ? (data?.downloadUrl ? "Report generated — not emailed" : "Report did not run") : "Report generated",
        description: data?.message ?? "The report ran now.",
        variant: data?.success === false ? "destructive" : undefined,
        action: data?.downloadUrl ? (
          <ToastAction altText="Download report" onClick={() => window.open(data.downloadUrl, "_blank", "noopener")}>Download</ToastAction>
        ) : undefined,
      });
    },
    onError: (e: any) => {
      toast({ title: "Failed to run report", description: e?.message || "Could not trigger report.", variant: "destructive" });
    },
  });

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <CalendarClock className="h-6 w-6 text-sky-400" />
          <div>
            <h1 className="text-xl font-bold text-foreground">Scheduled Reports</h1>
            <p className="text-sm text-slate-400">
              Automate compliance, executive, and threat report delivery
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => refetch()}
            className="gap-1.5"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          <Button
            size="sm"
            onClick={() => setShowNewDialog(true)}
            className="gap-1.5 bg-sky-600 hover:bg-sky-700 text-zinc-50"
          >
            <Plus className="h-3.5 w-3.5" />
            New Schedule
          </Button>
        </div>
      </div>

      {/* Stats bar */}
      <div className="grid grid-cols-3 gap-4">
        {[
          { label: "Total Schedules", value: schedules.length },
          { label: "Active",          value: schedules.filter((s) => s.is_active).length },
          { label: "Inactive",        value: schedules.filter((s) => !s.is_active).length },
        ].map((stat) => (
          <Card key={stat.label}>
            <CardContent className="p-4 flex items-center justify-between">
              <p className="text-xs text-slate-400">{stat.label}</p>
              <p className="text-2xl font-bold text-foreground">{stat.value}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Table */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm font-medium text-slate-300 flex items-center gap-2">
            <FileText className="h-4 w-4" />
            Report Schedules
          </CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          {isLoading ? (
            <div className="flex items-center justify-center h-32">
              <Loader2 className="h-5 w-5 animate-spin text-sky-400" />
            </div>
          ) : schedulesError ? (
            <div className="flex items-center justify-center h-32 text-red-500">
              <p className="text-sm">Failed to load scheduled reports. Please refresh the page.</p>
            </div>
          ) : schedules.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-40 gap-3 text-slate-500 dark:text-slate-400">
              <CalendarClock className="h-10 w-10 opacity-30" />
              <p className="text-sm">No scheduled reports yet. Click "New Schedule" to create one.</p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-white/[0.06] text-left">
                    {["Name", "Type", "Schedule", "Recipients", "Last Run", "Next Run", "Status", "Actions"].map((h) => (
                      <th key={h} className="px-4 py-3 text-xs font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {schedules.map((sched) => (
                    <tr
                      key={sched.id}
                      className="border-b border-border/60 hover:bg-muted/40 transition-colors"
                    >
                      {/* Name */}
                      <td className="px-4 py-3 font-medium text-foreground">
                        {sched.name}
                        {sched.framework && (
                          <span className="ml-1.5 text-xs text-slate-500 dark:text-slate-400">({sched.framework})</span>
                        )}
                      </td>

                      {/* Type */}
                      <td className="px-4 py-3">
                        <TypeBadge type={sched.report_type} />
                      </td>

                      {/* Schedule */}
                      <td className="px-4 py-3">
                        <span className="flex items-center gap-1.5 text-slate-300">
                          <Clock className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
                          <span className="font-mono text-xs">{sched.schedule}</span>
                        </span>
                        <span className="text-xs text-slate-500 dark:text-slate-400">{humanCron(sched.schedule)}</span>
                      </td>

                      {/* Recipients */}
                      <td className="px-4 py-3">
                        {(sched.recipients?.length ?? 0) > 0 ? (
                          <span className="flex items-center gap-1 text-slate-300 text-xs">
                            <Mail className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400 shrink-0" />
                            {sched.recipients!.length === 1
                              ? sched.recipients![0]
                              : `${sched.recipients![0]} +${sched.recipients!.length - 1}`}
                          </span>
                        ) : (
                          <span className="text-slate-600 text-xs">—</span>
                        )}
                      </td>

                      {/* Last Run — and how it ended: a withheld run used to be
                          indistinguishable from a delivered one here. */}
                      <td className="px-4 py-3 text-xs text-slate-400">
                        {formatDate(sched.last_run_at)}
                        {sched.last_artifact_url && (
                          <a
                            href={sched.last_artifact_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="ml-2 text-sky-400 hover:text-sky-300 underline"
                            data-testid="schedule-last-artifact"
                          >
                            Download
                          </a>
                        )}
                        {sched.last_status === "failed" && sched.last_error && (
                          <div className="mt-0.5 max-w-[16rem] text-red-500" title={sched.last_error} data-testid="schedule-last-error">
                            Last run failed: {sched.last_error}
                          </div>
                        )}
                      </td>

                      {/* Next Run — computed on save and after every run; it used
                          to be a column nothing wrote and the page never showed. */}
                      <td className="px-4 py-3 text-xs text-slate-400" data-testid="schedule-next-run">
                        {sched.is_active ? formatDate(sched.next_run_at) : "— (paused)"}
                      </td>

                      {/* Status */}
                      <td className="px-4 py-3">
                        <ActiveBadge active={sched.is_active} />
                      </td>

                      {/* Actions */}
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            title="Run now"
                            onClick={() => runNowMutation.mutate(sched.id)}
                            disabled={runNowMutation.isPending && runNowMutation.variables === sched.id}
                            className="h-7 w-7 text-sky-400 hover:text-sky-300"
                          >
                            {runNowMutation.isPending && runNowMutation.variables === sched.id ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Play className="h-3.5 w-3.5" />
                            )}
                          </Button>
                          {isAdmin && (
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              title="Delete"
                              onClick={() => {
                                if (confirm(`Delete "${sched.name}"?`)) {
                                  deleteMutation.mutate(sched.id);
                                }
                              }}
                              disabled={deleteMutation.isPending && deleteMutation.variables === sched.id}
                              className="h-7 w-7 text-red-400 hover:text-red-300"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* New Schedule Dialog */}
      <NewScheduleDialog
        open={showNewDialog}
        onClose={() => setShowNewDialog(false)}
        onSave={(data) => createMutation.mutate(data)}
        isSaving={createMutation.isPending}
      />
    </div>
    </RoleGuard>
  );
}
