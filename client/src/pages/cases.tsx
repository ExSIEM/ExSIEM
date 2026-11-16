import { useState, useEffect, useRef, useCallback, useMemo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useLocation, useSearch } from "wouter";
import { useQueueCursor } from "@/hooks/use-queue-cursor";
import { decodeQueueState, encodeQueueState, syncQueueUrl, CASE_QUEUE_SPEC } from "@/lib/queueUrlState";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Checkbox } from "@/components/ui/checkbox";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { bulkApply } from "@/lib/bulkApply";
import { localInputToIso } from "@/lib/dates";
import {
  Plus,
  Clock,
  AlertTriangle,
  Loader2,
  FolderOpen,
  ExternalLink,
  UserCheck,
  XCircle,
  Filter,
  Zap,
  Settings2,
  Inbox,
  Keyboard,
  ExternalLink as ExternalLinkIcon,
} from "lucide-react";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { CaseSearchBar } from "@/components/CaseSearchBar";
import { ShortcutsDialog, type Shortcut } from "@/components/ShortcutsDialog";
import { useAuth } from "@/hooks/useAuth";
import { useRole } from "@/hooks/useRole";
import { useWebSocket } from "@/hooks/use-websocket";
import { cn } from "@/lib/utils";
import { formatDate, formatNumber } from "@/lib/clock";
import { TenantBadge, TenantFacet } from "@/components/TenantScopeControls";
import { useAggregatedView } from "@/lib/tenantScope";

// ─── Types ────────────────────────────────────────────────────────────────────

interface Case {
  id: string;
  tenantId: string;
  /** The tenant's name — present on every row of the aggregated view (tenant hierarchy, phase 3). */
  tenantName?: string;
  title: string;
  description?: string;
  status: "open" | "in_progress" | "pending" | "resolved" | "closed";
  priority: "critical" | "high" | "medium" | "low";
  severity: "critical" | "high" | "medium" | "low";
  category?: string;
  disposition?: string | null;
  assignedTo?: string;
  offenseId?: string;
  tags?: string[];
  slaDeadline?: string;
  slaBreached: boolean;
  resolutionNotes?: string;
  closedAt?: string;
  evidenceCount: number;
  activityCount: number;
  /** Triage score, 0-100, higher first. Computed server-side — see server/caseTriageScore.ts. */
  triageScore?: number;
  /** The arithmetic behind it: [{key,label,points,detail}], summing to the score. */
  triageFactors?: Array<{ key: string; label: string; points: number; detail: string }>;
  /** True once a human set `priority` by hand, which holds the score to that band. */
  priorityPinned?: boolean;
  createdBy?: string;
  createdAt: string;
  updatedAt: string;
  /** SOAR digest attached by the list endpoint. */
  soarRunCount?: number;
  soarLastStatus?: string | null;
  soarLastRunAt?: string | null;
}

interface CaseStats {
  total: number;
  byStatus: Record<string, number>;
  byPriority: Record<string, number>;
  slaBreached: number;
}

interface User {
  id: string;
  email?: string;
  firstName?: string;
  lastName?: string;
}

// ─── Badge helpers ────────────────────────────────────────────────────────────

function PriorityBadge({ priority }: { priority: string }) {
  const map: Record<string, string> = {
    critical: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200 border-red-300",
    high: "bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200 border-orange-300",
    medium: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200 border-yellow-300",
    low: "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200 border-blue-300",
  };
  return (
    <Badge variant="outline" className={map[priority] ?? ""}>
      {priority.charAt(0).toUpperCase() + priority.slice(1)}
    </Badge>
  );
}

/**
 * The triage score, with the reasons behind it.
 *
 * The breakdown is not a nicety: a number that silently reorders an analyst's
 * work and cannot be interrogated gets ignored or, worse, trusted blindly. Every
 * factor the server used is listed with its points, and they sum to the number
 * shown — including a negative row when a manual priority held the case down.
 */
function TriageScore({ c }: { c: Case }) {
  const score = c.triageScore ?? 0;
  const band =
    score >= 75 ? "text-red-700 dark:text-red-300 bg-red-100 dark:bg-red-900/40 border-red-300"
    : score >= 50 ? "text-orange-700 dark:text-orange-300 bg-orange-100 dark:bg-orange-900/40 border-orange-300"
    : score >= 25 ? "text-yellow-700 dark:text-yellow-300 bg-yellow-100 dark:bg-yellow-900/40 border-yellow-300"
    : "text-blue-700 dark:text-blue-300 bg-blue-100 dark:bg-blue-900/40 border-blue-300";
  const factors = c.triageFactors ?? [];
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          className={`inline-flex min-w-[2.5rem] justify-center rounded border px-1.5 py-0.5 font-mono text-sm font-semibold tabular-nums ${band}`}
          data-testid={`triage-score-${c.id}`}
          aria-label={`Triage score ${score} of 100`}
        >
          {score}
        </span>
      </TooltipTrigger>
      <TooltipContent side="right" className="max-w-xs">
        <div className="mb-1 font-semibold">Triage score {score}/100</div>
        {factors.length === 0 ? (
          <div className="text-xs text-muted-foreground">Not scored yet — the next sweep will score it.</div>
        ) : (
          <ul className="space-y-0.5 text-xs">
            {factors.map((f) => (
              <li key={f.key} className="flex gap-2">
                <span className={`w-8 shrink-0 text-right font-mono tabular-nums ${f.points < 0 ? "text-blue-400" : ""}`}>
                  {f.points > 0 ? `+${f.points}` : f.points}
                </span>
                <span>
                  <span className="font-medium">{f.label}</span>
                  <span className="text-muted-foreground"> — {f.detail}</span>
                </span>
              </li>
            ))}
          </ul>
        )}
      </TooltipContent>
    </Tooltip>
  );
}

function StatusBadge({ status }: { status: string }) {
  const map: Record<string, string> = {
    open: "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200",
    in_progress: "bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-200",
    pending: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
    resolved: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
    closed: "bg-muted text-muted-foreground",
  };
  const label: Record<string, string> = {
    open: "Open",
    in_progress: "In Progress",
    pending: "Pending",
    resolved: "Resolved",
    closed: "Closed",
  };
  return (
    <Badge variant="secondary" className={map[status] ?? ""}>
      {label[status] ?? status}
    </Badge>
  );
}

// ─── Queue helpers ────────────────────────────────────────────────────────────

/**
 * The queue tabs a SOC front page needs: what's mine, what nobody owns, what's
 * about to blow its SLA, what already has. Each maps to server-side filters so
 * the counts and pages are true across the whole tenant, not the loaded slice.
 */
const QUEUE_TABS = [
  { key: "active", label: "Active" },
  { key: "mine", label: "My Cases" },
  { key: "unassigned", label: "Unassigned" },
  { key: "at_risk", label: "SLA At Risk" },
  { key: "breached", label: "SLA Breached" },
  { key: "all", label: "All" },
] as const;
type QueueTab = (typeof QUEUE_TABS)[number]["key"];

/** Live SLA countdown cell — red once past, amber inside the 4-hour runway.
 *  Settled cases report the historical truth: met when closed before the
 *  deadline, missed when closed after it. */
function SlaCell({ deadline, breached, status, closedAt }: { deadline?: string; breached: boolean; status: string; closedAt?: string }) {
  if (!deadline || isNaN(new Date(deadline).getTime())) {
    return <span className="text-xs text-muted-foreground">—</span>;
  }
  if (status === "resolved" || status === "closed") {
    const closedTime = closedAt ? new Date(closedAt).getTime() : NaN;
    if (!isNaN(closedTime) && closedTime > new Date(deadline).getTime()) {
      return <span className="text-xs text-red-600 font-medium">missed</span>;
    }
    return <span className="text-xs text-muted-foreground">{isNaN(closedTime) ? "—" : "met"}</span>;
  }
  const diff = new Date(deadline).getTime() - Date.now();
  if (breached || diff <= 0) {
    const over = Math.abs(diff);
    const h = Math.floor(over / 3600000);
    return (
      <span className="flex items-center gap-1 text-xs text-red-600 font-semibold">
        <Clock className="h-3.5 w-3.5 shrink-0" />
        {h >= 48 ? `${Math.floor(h / 24)}d over` : h > 0 ? `${h}h over` : "breached"}
      </span>
    );
  }
  const h = Math.floor(diff / 3600000);
  const m = Math.floor((diff % 3600000) / 60000);
  const atRisk = diff < 4 * 3600000;
  return (
    <span className={cn("flex items-center gap-1 text-xs", atRisk ? "text-amber-600 font-medium" : "text-muted-foreground")}>
      <Clock className="h-3.5 w-3.5 shrink-0" />
      {h >= 48 ? `${Math.floor(h / 24)}d` : h > 0 ? `${h}h ${m}m` : `${m}m`}
    </span>
  );
}

/** Compact "what automation did" cell: run count + newest run's state. */
function SoarCell({ count, lastStatus }: { count?: number; lastStatus?: string | null }) {
  if (!count) return <span className="text-xs text-muted-foreground">—</span>;
  const color =
    lastStatus === "failed" ? "text-red-500"
    : lastStatus === "completed_with_errors" ? "text-yellow-600"
    : lastStatus === "running" ? "text-blue-500"
    : lastStatus === "waiting_approval" ? "text-amber-500"
    : "text-green-600";
  const title =
    lastStatus === "waiting_approval" ? "latest run awaiting approval"
    : lastStatus ? `latest run ${String(lastStatus).replace(/_/g, " ")}`
    : "playbook runs";
  return (
    <span className={cn("flex items-center gap-1 text-xs font-medium", color)} title={title}>
      <Zap className="h-3.5 w-3.5 shrink-0" />
      {count}
    </span>
  );
}

// ─── Case SLA Settings ────────────────────────────────────────────────────────

interface SlaConfigRow {
  id: string;
  name: string;
  isDefault?: boolean | null;
  criticalResolutionMinutes?: number | null;
  highResolutionMinutes?: number | null;
  mediumResolutionMinutes?: number | null;
  lowResolutionMinutes?: number | null;
}

/** The platform fallbacks (hours) shown when the tenant has no policy yet. */
const SLA_FALLBACK_HOURS: Record<string, number> = { critical: 4, high: 24, medium: 72, low: 72 };
const SLA_SEVERITIES = ["critical", "high", "medium", "low"] as const;

/**
 * Edits the per-severity case deadlines behind the SLA queue: the hours a new
 * case of each severity gets before its SLA deadline. Backed by the tenant's
 * default /api/siem/sla-configs row (resolution minutes) — the same policy the
 * full /sla-config page manages; changes apply to cases created from then on.
 */
function CaseSlaSettingsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [, setLocation] = useLocation();
  const [hours, setHours] = useState<Record<string, string>>({});

  const { data: configs = [], isLoading } = useQuery<SlaConfigRow[]>({
    queryKey: ["/api/siem/sla-configs"],
    queryFn: () => apiJson<SlaConfigRow[]>("/api/siem/sla-configs"),
    enabled: open,
  });
  const policy = configs.find((c) => c.isDefault) ?? configs[0];

  // Seed the form from the live policy (or the fallbacks) each time it opens.
  useEffect(() => {
    if (!open) return;
    const minutes: Record<string, number | null | undefined> = {
      critical: policy?.criticalResolutionMinutes,
      high: policy?.highResolutionMinutes,
      medium: policy?.mediumResolutionMinutes,
      low: policy?.lowResolutionMinutes,
    };
    setHours(Object.fromEntries(SLA_SEVERITIES.map((sev) => [
      sev,
      String(minutes[sev] != null ? Math.round((minutes[sev] as number) / 6) / 10 : SLA_FALLBACK_HOURS[sev]),
    ])));
  }, [open, policy?.id]);

  const save = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = {};
      for (const sev of SLA_SEVERITIES) {
        const h = parseFloat(hours[sev]);
        if (!Number.isFinite(h) || h <= 0) throw new Error(`${sev}: enter a positive number of hours`);
        body[`${sev}ResolutionMinutes`] = Math.max(1, Math.round(h * 60));
      }
      return policy
        ? apiJson(`/api/siem/sla-configs/${policy.id}`, "PATCH", body)
        : apiJson("/api/siem/sla-configs", "POST", { name: "Case SLA Policy", isDefault: true, ...body });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/siem/sla-configs"] });
      toast({ title: "Case SLA policy saved", description: "New deadlines apply to cases created from now on." });
      onClose();
    },
    onError: (err: any) => {
      toast({ title: "Failed to save SLA policy", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Settings2 className="h-5 w-5" />
            Case SLA Policy
          </DialogTitle>
        </DialogHeader>
        {isLoading ? (
          <div className="flex justify-center py-6"><Loader2 className="h-6 w-6 animate-spin text-muted-foreground" /></div>
        ) : (
          <div className="space-y-3 py-2">
            <p className="text-xs text-muted-foreground">
              Hours a new case has until its SLA deadline, by severity. The SLA At Risk /
              Breached queue tabs, countdowns, and the breach sweeper all run off these.
            </p>
            {SLA_SEVERITIES.map((sev) => (
              <div key={sev} className="flex items-center justify-between gap-3">
                <Label className="capitalize w-24">{sev}</Label>
                <div className="flex items-center gap-2 flex-1">
                  <Input
                    type="number"
                    min="0.5"
                    step="0.5"
                    value={hours[sev] ?? ""}
                    onChange={(e) => setHours((prev) => ({ ...prev, [sev]: e.target.value }))}
                    className="h-8"
                    aria-label={`${sev} case SLA hours`}
                    data-testid={`input-sla-hours-${sev}`}
                  />
                  <span className="text-xs text-muted-foreground shrink-0">hours</span>
                </div>
              </div>
            ))}
            <button
              className="text-xs text-blue-600 dark:text-blue-400 hover:underline flex items-center gap-1"
              onClick={() => setLocation("/sla-config")}
            >
              <ExternalLinkIcon className="h-3 w-3" />
              Full SLA policy (response targets, business hours, multiple policies)
            </button>
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={save.isPending}>Cancel</Button>
          <Button onClick={() => save.mutate()} disabled={save.isPending || isLoading} data-testid="button-save-sla-policy">
            {save.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Save Policy
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ─── Create Case Dialog ───────────────────────────────────────────────────────

interface CreateCaseFormData {
  title: string;
  description: string;
  priority: string;
  severity: string;
  category: string;
  assignedTo: string;
  offenseId: string;
  slaDeadline: string;
}

const defaultForm: CreateCaseFormData = {
  title: "",
  description: "",
  priority: "medium",
  severity: "medium",
  category: "",
  assignedTo: "unassigned",
  offenseId: "",
  slaDeadline: "",
};

function CreateCaseDialog({
  open,
  onClose,
  users,
  onCreated,
  prefill,
}: {
  open: boolean;
  onClose: () => void;
  users: User[];
  onCreated: () => void;
  /** Title/description carried in from another page (e.g. the Breach
   *  Calculator's computed exposure) — applied fresh each time the dialog
   *  opens, so a stale prefill from a previous open never lingers. */
  prefill?: { title?: string; description?: string } | null;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [form, setForm] = useState<CreateCaseFormData>(defaultForm);

  useEffect(() => {
    if (open) setForm({ ...defaultForm, ...(prefill ?? {}) });
  }, [open, prefill]);

  const createMutation = useMutation({
    mutationFn: (data: Partial<CreateCaseFormData>) =>
      apiJson("/api/cases", "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
      toast({ title: "Case created successfully" });
      setForm(defaultForm);
      onCreated();
      onClose();
    },
    onError: (err: any) => {
      toast({ title: "Failed to create case", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const handleSubmit = () => {
    if (!form.title.trim()) {
      toast({ title: "Title is required", variant: "destructive" });
      return;
    }
    const payload: any = {
      title: form.title,
      description: form.description || undefined,
      priority: form.priority,
      severity: form.severity,
      category: form.category || undefined,
      assignedTo: (form.assignedTo === "unassigned" || form.assignedTo === "") ? null : form.assignedTo,
      offenseId: form.offenseId || undefined,
      slaDeadline: localInputToIso(form.slaDeadline),
    };
    createMutation.mutate(payload);
  };

  const set = (k: keyof CreateCaseFormData, v: string) =>
    setForm((prev) => ({ ...prev, [k]: v }));

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FolderOpen className="h-5 w-5" />
            Create New Case
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <div className="space-y-1">
            <Label htmlFor="case-title">Title *</Label>
            <Input
              id="case-title"
              placeholder="Case title"
              value={form.title}
              onChange={(e) => set("title", e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="case-desc">Description</Label>
            <Textarea
              id="case-desc"
              placeholder="Describe the case…"
              value={form.description}
              onChange={(e) => set("description", e.target.value)}
              rows={3}
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label>Priority</Label>
              <Select value={form.priority} onValueChange={(v) => set("priority", v)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-1">
              <Label>Severity</Label>
              <Select value={form.severity} onValueChange={(v) => set("severity", v)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="space-y-1">
            <Label>Category</Label>
            <Select value={form.category} onValueChange={(v) => set("category", v)}>
              <SelectTrigger>
                <SelectValue placeholder="Select category" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ransomware">Ransomware</SelectItem>
                <SelectItem value="brute_force">Brute Force</SelectItem>
                <SelectItem value="insider_threat">Insider Threat</SelectItem>
                <SelectItem value="data_exfil">Data Exfiltration</SelectItem>
                <SelectItem value="phishing">Phishing</SelectItem>
                <SelectItem value="malware">Malware</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <Label>Assign To</Label>
            <Select value={form.assignedTo} onValueChange={(v) => set("assignedTo", v)}>
              <SelectTrigger>
                <SelectValue placeholder="Unassigned" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="unassigned">Unassigned</SelectItem>
                {users.map((u) => (
                  <SelectItem key={u.id} value={u.id}>
                    {u.firstName && u.lastName
                      ? `${u.firstName} ${u.lastName}`
                      : u.email ?? u.id}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <Label htmlFor="offense-id">Linked Offense ID (optional)</Label>
            <Input
              id="offense-id"
              placeholder="offense-uuid"
              value={form.offenseId}
              onChange={(e) => set("offenseId", e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="sla-deadline">SLA Deadline (optional)</Label>
            <Input
              id="sla-deadline"
              type="datetime-local"
              value={form.slaDeadline}
              onChange={(e) => set("slaDeadline", e.target.value)}
            />
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={createMutation.isPending}>
            Cancel
          </Button>
          <Button onClick={handleSubmit} disabled={createMutation.isPending}>
            {createMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Create Case
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ─── Bulk Actions Dialog ──────────────────────────────────────────────────────

function BulkActionsDialog({
  open,
  onClose,
  selectedIds,
  users,
  onDone,
  onPartial,
}: {
  open: boolean;
  onClose: () => void;
  selectedIds: string[];
  users: User[];
  onDone: () => void;
  /** Narrow the selection to the cases that did NOT apply, so a retry hits only those. */
  onPartial: (remaining: string[]) => void;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [action, setAction] = useState<"close" | "assign">("close");
  const [assignTo, setAssignTo] = useState("unassigned");
  // One verdict for the whole batch. PATCH refuses a closed case without a
  // disposition, and a bulk close that recorded none is how the precision and
  // tuning figures lost whole nights of cases.
  const [disposition, setDisposition] = useState("true_positive");
  const [loading, setLoading] = useState(false);

  // One request per case, because PATCH /api/cases/:id is where the side
  // effects live — the activity row, the rescore, the SLA recompute. That part
  // was right. How the requests were ISSUED was not: `Promise.all` rejected on
  // the first failure with the rest still in flight, the catch invalidated
  // nothing so the queue kept showing the pre-change state for rows that HAD
  // changed, nothing bounded the fan-out into the shared per-tenant rate
  // limiter, and the happy path claimed the whole selection without ever asking
  // how much of it applied. client/src/lib/bulkApply.ts answers that question.
  const handleApply = async () => {
    setLoading(true);
    const updates =
      action === "close"
        ? { status: "closed", disposition }
        : { assignedTo: (assignTo === "unassigned" || assignTo === "") ? null : assignTo };

    let outcome;
    try {
      outcome = await bulkApply(selectedIds, (id) => apiJson(`/api/cases/${id}`, "PATCH", updates));
    } finally {
      // Whatever happened, rows may have moved. Refetching is how the queue
      // stops lying about them.
      void queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
      setLoading(false);
    }

    if (outcome.failed.length === 0) {
      toast({ title: `Bulk ${action} applied to ${outcome.applied.length} case${outcome.applied.length === 1 ? "" : "s"}` });
      onDone();
      onClose();
      return;
    }
    toast({
      title: `${outcome.applied.length} of ${selectedIds.length} case${selectedIds.length === 1 ? "" : "s"} updated`,
      description: `${outcome.failed.length} failed${outcome.firstError ? `: ${outcome.firstError}` : ""}. They are still selected — Apply again to retry just those.`,
      variant: "destructive",
    });
    // Narrow the selection to what did NOT apply, so a retry is one click on
    // exactly the remainder rather than a re-run over everything.
    onPartial(outcome.failed);
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle>Bulk Actions ({selectedIds.length} selected)</DialogTitle>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <div className="space-y-1">
            <Label>Action</Label>
            <Select value={action} onValueChange={(v: any) => setAction(v)}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="close">Close Selected</SelectItem>
                <SelectItem value="assign">Assign Selected</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {action === "close" && (
            <div className="space-y-1">
              <Label>Disposition for all {selectedIds.length}</Label>
              <Select value={disposition} onValueChange={setDisposition}>
                <SelectTrigger data-testid="select-bulk-disposition">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="true_positive">True Positive</SelectItem>
                  <SelectItem value="false_positive">False Positive</SelectItem>
                  <SelectItem value="benign">Benign</SelectItem>
                  <SelectItem value="duplicate">Duplicate</SelectItem>
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">A closed case records its verdict; the same one is written to every case in the batch.</p>
            </div>
          )}

          {action === "assign" && (
            <div className="space-y-1">
              <Label>Assign To</Label>
              <Select value={assignTo} onValueChange={setAssignTo}>
                <SelectTrigger>
                  <SelectValue placeholder="Select user" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="unassigned">Unassigned</SelectItem>
                  {users.map((u) => (
                    <SelectItem key={u.id} value={u.id}>
                      {u.firstName && u.lastName
                        ? `${u.firstName} ${u.lastName}`
                        : u.email ?? u.id}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={loading}>
            Cancel
          </Button>
          <Button onClick={handleApply} disabled={loading}>
            {loading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Apply
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ─── Keyboard shortcuts ───────────────────────────────────────────────────────

/**
 * The queue's keys. The dialog that renders them is shared with case detail
 * (components/ShortcutsDialog.tsx) so `?` means the same thing on both screens.
 */
const SHORTCUTS: ReadonlyArray<Shortcut> = [
  ["t", "Take the next case — claims the highest-scoring unassigned case and opens it"],
  ["j / ↓", "Move down the queue"],
  ["k / ↑", "Move up the queue"],
  ["Enter", "Open the case under the cursor"],
  ["a", "Assign the case under the cursor to me"],
  ["x", "Select the case under the cursor (for bulk actions)"],
  ["/", "Jump to search"],
  ["Esc", "Clear the cursor and the selection"],
  ["?", "This list"],
];

// ─── Main Cases Page ──────────────────────────────────────────────────────────

export default function Cases({ embedded = false }: { embedded?: boolean }) {
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const { canAccess } = useRole();
  const myUserId: string | undefined =
    (user as any)?.id ?? (user as any)?.claims?.sub ?? undefined;

  // The view lives in the URL: Back from a case returns to the same tab,
  // filters, search and page; a refresh keeps them; a filtered queue is a
  // link. Read once on mount, written on every change (replace, not push).
  const searchString = useSearch();
  const [initialView] = useState(() => decodeQueueState(searchString, CASE_QUEUE_SPEC));
  const [queueTab, setQueueTab] = useState<QueueTab>(initialView.tab as QueueTab);
  const [statusFilter, setStatusFilter] = useState(initialView.status);
  const [priorityFilter, setPriorityFilter] = useState(initialView.priority);
  // The aggregated view (tenant hierarchy, phase 3): one tenant of the set, or all of it ("").
  const [tenantFilter, setTenantFilter] = useState("");
  const { on: aggregated } = useAggregatedView();
  const scopeTenant = aggregated ? tenantFilter : "";
  const [search, setSearch] = useState(initialView.q);
  const [createOpen, setCreateOpen] = useState(false);
  const [createPrefill, setCreatePrefill] = useState<{ title?: string; description?: string } | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [slaSettingsOpen, setSlaSettingsOpen] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const searchRef = useRef<HTMLInputElement | null>(null);
  const rowRefs = useRef<Array<HTMLTableRowElement | null>>([]);

  // ── Take next ───────────────────────────────────────────────────────────
  // One action for "give me the next thing to work on": the server claims the
  // highest-scoring unassigned open case atomically and hands it back already
  // assigned. Replaces read-the-queue → pick → open → find assignment → choose
  // yourself → confirm, every case, all day.
  const takeNext = useMutation({
    mutationFn: async () => apiJson("/api/cases/take-next", "POST"),
    onSuccess: (data: any) => {
      if (!data?.taken) {
        toast({ title: "Queue is clear", description: "Nothing unassigned is waiting." });
        return;
      }
      // Deliberate fire-and-forget: the refetch is a display refresh, and the
      // navigation below does not wait on it.
      void queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
      toast({
        title: `Took “${data.taken.title}”`,
        description: `Triage score ${data.taken.triageScore ?? 0} — it is yours and open.`,
      });
      // Straight into the work. The point of one action is that it ends with
      // the case in front of you, not with a refreshed list to click again.
      setLocation(`/cases/${data.taken.id}`);
    },
    onError: (err: any) =>
      toast({ title: "Could not take the next case", description: String(err?.message ?? err), variant: "destructive" }),
  });

  // Claim the case under the cursor without leaving the queue. `take-next`
  // answers "what should I work on"; this answers "that one, and I am on it" —
  // which is the other half of the loop, and used to be three clicks and a
  // dialog.
  const assignToMe = useMutation({
    mutationFn: async (id: string) =>
      apiJson(`/api/cases/${id}`, "PATCH", { assignedTo: myUserId }),
    onSuccess: (_d, id) => {
      void queryClient.invalidateQueries({ queryKey: ["/api/cases"] });          // display refresh
      void queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
      toast({ title: "Assigned to you", description: `Case ${String(id).slice(0, 8)}… is yours.` });
    },
    onError: (err: any) =>
      toast({ title: "Assign failed", description: String(err?.message ?? err), variant: "destructive" }),
  });

  // Live queue: any case event for this tenant refreshes the list and stats
  // immediately — the 30s poll stays as the fallback for a dropped socket.
  const ws = useWebSocket();
  useEffect(() => {
    const invalidate = () => {
      queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
    };
    const unsubs = [
      ws.subscribe("case:created", invalidate),
      ws.subscribe("case:updated", invalidate),
      ws.subscribe("case:sla-breached", invalidate),
    ];
    return () => unsubs.forEach((u) => u());
  }, [ws, queryClient]);

  // Debounce the search box so typing doesn't fire a request per keystroke.
  const [debouncedSearch, setDebouncedSearch] = useState(initialView.q);
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search.trim()), 350);
    return () => clearTimeout(t);
  }, [search]);

  // Server-side pagination: a tenant with thousands of cases pages through them
  // instead of receiving one capped slice with no way to reach the rest.
  const CASES_PAGE_SIZE = 25;
  const [casePage, setCasePage] = useState(initialView.page);
  // A filter change starts at page one — but not the mount run, whose values
  // ARE the URL's, including the page Back just restored.
  const viewSeen = useRef(false);
  useEffect(() => {
    if (!viewSeen.current) { viewSeen.current = true; return; }
    setCasePage(0);
  }, [debouncedSearch, statusFilter, priorityFilter, queueTab]);
  useEffect(() => {
    syncQueueUrl(encodeQueueState(
      { tab: queueTab, status: statusFilter, priority: priorityFilter, q: search, page: casePage },
      CASE_QUEUE_SPEC,
    ));
  }, [queueTab, statusFilter, priorityFilter, search, casePage]);
  // The selection refers to visible rows; changing page or filter would leave it
  // pointing at off-screen cases a bulk action then silently hits.
  useEffect(() => { setSelected(new Set()); }, [casePage, debouncedSearch, statusFilter, priorityFilter, queueTab]);

  // A one-shot "open Create New Case, pre-filled" deep link from another page
  // (the Breach Calculator's computed exposure, so far) — deliberately NOT
  // part of CASE_QUEUE_SPEC: that spec round-trips into the URL on every
  // subsequent view change, which would leave a stale title/description
  // parked in the address bar forever. Consumed once and stripped instead,
  // the same shape as log-search.tsx's ?q= and the observable pivot's ?case=.
  useEffect(() => {
    const params = new URLSearchParams(searchString.startsWith("?") ? searchString.slice(1) : searchString);
    if (params.get("create") !== "1") return;
    setCreatePrefill({ title: params.get("title") ?? undefined, description: params.get("description") ?? undefined });
    setCreateOpen(true);
    params.delete("create"); params.delete("title"); params.delete("description");
    const rest = params.toString();
    window.history.replaceState(window.history.state, "", window.location.pathname + (rest ? `?${rest}` : ""));
  }, [searchString]);

  // Build query params — the queue tab contributes server-side filters so its
  // pages and totals are true across the whole tenant, not the loaded slice.
  const params = new URLSearchParams();
  if (statusFilter !== "all") params.set("status", statusFilter);
  if (priorityFilter !== "all") params.set("priority", priorityFilter);
  // `q` is the query language (server/caseQuery.ts). The old `search` param
  // still works and runs through the same compiler; the queue uses `q` because
  // that is the name the syntax is documented under.
  if (debouncedSearch) params.set("q", debouncedSearch);
  if (queueTab === "active" || queueTab === "mine" || queueTab === "unassigned" || queueTab === "at_risk") {
    params.set("active", "true");
  }
  if (queueTab === "mine" && myUserId) params.set("assignedTo", myUserId);
  if (queueTab === "unassigned") params.set("unassigned", "true");
  if (queueTab === "at_risk") params.set("sla", "at_risk");
  if (queueTab === "breached") params.set("sla", "breached");
  if (scopeTenant) params.set("scopeTenant", scopeTenant); // one tenant of the aggregated set
  params.set("limit", String(CASES_PAGE_SIZE));
  params.set("offset", String(casePage * CASES_PAGE_SIZE));
  const queryStr = params.toString();

  const { data: casesResult, isLoading, isError: casesError, error: casesErrorObj } = useQuery<{ items: Case[]; total: number }>({
    queryKey: ["/api/cases", queryStr],
    queryFn: async () => {
      const res = await apiRequest(`/api/cases?${queryStr}`, "GET");
      const items = await res.json();
      const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
      return {
        items: Array.isArray(items) ? items : [],
        total: Number.isFinite(total) ? total : (Array.isArray(items) ? items.length : 0),
      };
    },
    refetchInterval: 30000,
    placeholderData: (prev) => prev, // keep the current page visible while the next loads
  });
  // A 400 from the list route is the search being refused, and the server sent
  // the reason. Showing "Failed to load cases. Please refresh." for a typo'd
  // field tells the analyst the product is broken when their query is.
  const searchErrors = useMemo<string[] | null>(() => {
    const msg = (casesErrorObj as Error | null)?.message ?? "";
    if (!msg.startsWith("400")) return null;
    try {
      const body = JSON.parse(msg.slice(msg.indexOf("{")));
      const details = Array.isArray(body?.details) ? body.details.filter((d: unknown) => typeof d === "string") : [];
      return details.length ? details : [String(body?.error ?? "That search could not be run.")];
    } catch {
      return ["That search could not be run."];
    }
  }, [casesErrorObj]);

  const casesData = casesResult?.items ?? [];
  // Which row the keyboard is on: stored as the case's ID, read back as an
  // index into the list as it is NOW. -1 = nothing focused yet, so the first
  // `j` lands on the top of the queue, which is the case that should be
  // worked next. A plain index pointed at a different case after `a`, when
  // the rescored list re-sorted under it (client/src/hooks/use-queue-cursor.ts).
  const caseIds = useMemo(() => casesData.map((c) => c.id), [casesData]);
  const { cursor, setCursor } = useQueueCursor(caseIds);
  const totalCases = casesResult?.total ?? 0;
  const totalCasePages = Math.max(1, Math.ceil(totalCases / CASES_PAGE_SIZE));

  const { data: stats, isError: statsError } = useQuery<CaseStats>({
    queryKey: ["/api/cases/stats/summary"],
    queryFn: () => apiJson<CaseStats>("/api/cases/stats/summary"),
    refetchInterval: 30000,
  });

  // Use the assignable directory (id/name/email, any authenticated role) rather
  // than the admin-only /api/users, so analysts can populate the assignee picker.
  const { data: usersData = [] as User[] } = useQuery<User[]>({
    queryKey: ["/api/users/assignable"],
    queryFn: () => apiJson<User[]>("/api/users/assignable"),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/cases/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
      toast({ title: "Case deleted" });
    },
    onError: (err: any) => {
      toast({ title: "Delete failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const userLabel = (id?: string) => {
    if (!id) return "—";
    const u = usersData.find((x) => x.id === id);
    if (!u) return id.slice(0, 8) + "…";
    if (u.firstName && u.lastName) return `${u.firstName} ${u.lastName}`;
    return u.email ?? id;
  };

  const toggleSelect = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    if (selected.size === casesData.length) {
      setSelected(new Set());
    } else {
      setSelected(new Set(casesData.map((c) => c.id)));
    }
  };

  // ── Eyes on glass: the whole loop without the mouse ────────────────────────
  // An analyst working a queue does the same five things all day — move down,
  // open, claim, mark, search. Every one of those as a mouse trip is a second of
  // their own mean-time-to-acknowledge, which this product then scores them on.
  // So they are keys, the same ones every triage tool uses (j/k from mutt and
  // Gmail, / for search, ? for help), and the row under the cursor is visibly
  // focused so "eyes on glass" means looking at one place, not hunting a pointer.
  const openCursor = useCallback((idx: number) => {
    const c = casesData[idx];
    if (c) setLocation(`/cases/${c.id}`);
  }, [casesData, setLocation]);

  // A page or filter change re-renders a different set of rows under the same
  // index; leaving the cursor where it was would silently point it at a
  // different case, and `a` would then claim one the analyst never looked at.
  useEffect(() => { setCursor(-1); }, [casePage, debouncedSearch, statusFilter, priorityFilter, queueTab]);

  // Keep the focused row on screen. A cursor that scrolls off is a cursor that
  // acts on something invisible.
  useEffect(() => {
    if (cursor < 0) return;
    rowRefs.current[cursor]?.scrollIntoView({ block: "nearest" });
  }, [cursor]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // Never steal a keystroke from something being typed into, and never from
      // a modal — a dialog owns the keyboard while it is open.
      const t = e.target as HTMLElement | null;
      const tag = t?.tagName?.toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || t?.isContentEditable) {
        if (e.key === "Escape") (t as HTMLElement).blur();
        return;
      }
      if (createOpen || bulkOpen || slaSettingsOpen || shortcutsOpen) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      const last = casesData.length - 1;
      switch (e.key) {
        case "j":
        case "ArrowDown":
          e.preventDefault();
          setCursor((i) => Math.min(last, i + 1));
          return;
        case "k":
        case "ArrowUp":
          e.preventDefault();
          setCursor((i) => Math.max(0, i - 1));
          return;
        case "Enter":
          if (cursor >= 0) { e.preventDefault(); openCursor(cursor); }
          return;
        case "t":
          e.preventDefault();
          if (!takeNext.isPending) takeNext.mutate();
          return;
        case "a": {
          if (cursor < 0) return;
          e.preventDefault();
          const c = casesData[cursor];
          if (!c || !myUserId) return;
          if (c.assignedTo === myUserId) {
            toast({ title: "Already yours", description: c.title });
            return;
          }
          assignToMe.mutate(c.id);
          return;
        }
        case "x": {
          if (cursor < 0) return;
          e.preventDefault();
          const c = casesData[cursor];
          if (c) toggleSelect(c.id);
          return;
        }
        case "/":
          e.preventDefault();
          searchRef.current?.focus();
          return;
        case "?":
          e.preventDefault();
          setShortcutsOpen(true);
          return;
        case "Escape":
          setCursor(-1);
          setSelected(new Set());
          return;
        default:
      }
    };
    // Capture phase: GlobalSearch's own "/" listener (client/src/components/
    // GlobalSearch.tsx) is also on window, in the default bubble phase — a
    // capture-phase listener on the same target always runs first, so this
    // page's preventDefault() on "/" reliably reaches GlobalSearch (which
    // checks e.defaultPrevented) before it can open the palette on top of
    // the search box this handler just focused.
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [casesData, cursor, myUserId, createOpen, bulkOpen, slaSettingsOpen, shortcutsOpen,
      openCursor, takeNext, assignToMe, toast]);

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <EmbeddableHeader embedded={embedded} title="Case Management" icon={FolderOpen} backTo="/" />

        <main className="container mx-auto px-4 py-6 space-y-6">
          {/* Stats bar */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <FolderOpen className="h-8 w-8 text-blue-500" />
                <div>
                  <p className="text-xs text-muted-foreground">Total Cases</p>
                  <p className="text-2xl font-bold">{statsError && !stats ? "—" : (stats?.total ?? 0)}</p>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <AlertTriangle className="h-8 w-8 text-blue-400" />
                <div>
                  <p className="text-xs text-muted-foreground">Open</p>
                  <p className="text-2xl font-bold">{statsError && !stats ? "—" : (stats?.byStatus?.open ?? 0)}</p>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <Loader2 className="h-8 w-8 text-purple-500" />
                <div>
                  <p className="text-xs text-muted-foreground">In Progress</p>
                  <p className="text-2xl font-bold">{statsError && !stats ? "—" : (stats?.byStatus?.in_progress ?? 0)}</p>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <Clock className="h-8 w-8 text-red-500" />
                <div>
                  <p className="text-xs text-muted-foreground">SLA Breached</p>
                  <p className="text-2xl font-bold text-red-600">{statsError && !stats ? "—" : (stats?.slaBreached ?? 0)}</p>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Filter bar + Create */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-col sm:flex-row gap-3 items-start sm:items-center justify-between">
                <CardTitle className="text-lg">Cases</CardTitle>
                <div className="flex items-center gap-2 flex-wrap">
                  <Button
                    size="sm"
                    onClick={() => takeNext.mutate()}
                    disabled={takeNext.isPending}
                    data-testid="button-take-next"
                    aria-label="Take the next case (t)"
                    title="Claim the highest-scoring unassigned case and open it — shortcut: t"
                  >
                    {takeNext.isPending
                      ? <Loader2 className="mr-1 h-4 w-4 animate-spin" />
                      : <Inbox className="mr-1 h-4 w-4" />}
                    Take next
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setShortcutsOpen(true)}
                    aria-label="Keyboard shortcuts"
                    title="Keyboard shortcuts (?)"
                    data-testid="button-shortcuts"
                  >
                    <Keyboard className="h-4 w-4" />
                  </Button>
                  {selected.size > 0 && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setBulkOpen(true)}
                    >
                      <UserCheck className="mr-1 h-4 w-4" />
                      Bulk Actions ({selected.size})
                    </Button>
                  )}
                  {canAccess("admin") && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setSlaSettingsOpen(true)}
                      aria-label="Case SLA settings"
                      title="Case SLA settings"
                      data-testid="button-sla-settings"
                    >
                      <Settings2 className="mr-1 h-4 w-4" />
                      SLA
                    </Button>
                  )}
                  <Button size="sm" onClick={() => setCreateOpen(true)}>
                    <Plus className="mr-1 h-4 w-4" />
                    New Case
                  </Button>
                </div>
              </div>

              {/* Queue tabs — the SOC working sets, filtered server-side */}
              <div className="flex flex-wrap gap-1 mt-2" role="tablist" aria-label="Case queues">
                {QUEUE_TABS.map((t) => (
                  <button
                    key={t.key}
                    role="tab"
                    aria-selected={queueTab === t.key}
                    data-testid={`queue-tab-${t.key}`}
                    onClick={() => setQueueTab(t.key)}
                    className={cn(
                      "px-3 py-1 rounded-full text-xs font-medium transition-colors",
                      queueTab === t.key
                        ? "bg-primary text-primary-foreground"
                        : "bg-muted text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-col sm:flex-row gap-2 mt-2">
                <CaseSearchBar ref={searchRef} value={search} onChange={setSearch} errors={searchErrors} />

                <Select
                  value={statusFilter}
                  onValueChange={(v) => {
                    setStatusFilter(v);
                    // The active-scoped tabs exclude resolved/closed, so picking a
                    // settled status there would always show a misleading empty
                    // page — jump to All, where the status filter can match.
                    if ((v === "resolved" || v === "closed") && queueTab !== "all") setQueueTab("all");
                  }}
                >
                  <SelectTrigger className="w-[150px]">
                    <Filter className="mr-1 h-4 w-4 text-muted-foreground" />
                    <SelectValue placeholder="Status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Statuses</SelectItem>
                    <SelectItem value="open">Open</SelectItem>
                    <SelectItem value="in_progress">In Progress</SelectItem>
                    <SelectItem value="pending">Pending</SelectItem>
                    <SelectItem value="resolved">Resolved</SelectItem>
                    <SelectItem value="closed">Closed</SelectItem>
                  </SelectContent>
                </Select>

                <Select value={priorityFilter} onValueChange={setPriorityFilter}>
                  <SelectTrigger className="w-[150px]">
                    <SelectValue placeholder="Priority" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Priorities</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
                {/* The tenant facet of the aggregated view (tenant hierarchy, phase 3): renders only there. */}
                <TenantFacet value={tenantFilter} onChange={(v) => { setTenantFilter(v); setCasePage(0); }} className="w-[200px]" testId="select-case-tenant" />
              </div>
            </CardHeader>

            <CardContent className="p-0">
              {casesError && searchErrors ? (
                <div className="text-center py-8 text-muted-foreground space-y-1" data-testid="text-case-search-refused">
                  <p className="text-red-600 dark:text-red-400">That search could not be run.</p>
                  <p className="text-sm">The reason is under the search box. Nothing is wrong with the queue.</p>
                </div>
              ) : casesError ? (
                <div className="text-center py-8 text-red-500">
                  <p>Failed to load cases. Please refresh the page.</p>
                </div>
              ) : isLoading ? (
                <div className="flex justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
                </div>
              ) : casesData.length === 0 ? (
                <div className="text-center py-12 text-muted-foreground space-y-2">
                  <FolderOpen className="h-10 w-10 mx-auto opacity-40" />
                  <p>No cases found.</p>
                  <p className="text-sm">Create your first case to get started.</p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-10">
                          <Checkbox
                            checked={selected.size === casesData.length && casesData.length > 0}
                            onCheckedChange={toggleAll}
                            aria-label="Select all cases"
                          />
                        </TableHead>
                        <TableHead className="w-16" title="Triage score, 0-100 — the order this queue is in. Hover a score for the reasons behind it.">
                          Score
                        </TableHead>
                        <TableHead className="w-28">ID</TableHead>
                        <TableHead>Title</TableHead>
                        <TableHead className="w-24">Priority</TableHead>
                        <TableHead className="w-28">Status</TableHead>
                        <TableHead className="w-32">Assigned To</TableHead>
                        <TableHead className="w-28">SLA</TableHead>
                        <TableHead className="w-16" title="SOAR playbook runs against this case">SOAR</TableHead>
                        <TableHead className="w-24">Offense</TableHead>
                        <TableHead className="w-32">Created</TableHead>
                        <TableHead className="w-20">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {casesData.map((c, idx) => (
                        <TableRow
                          key={c.id}
                          ref={(el) => { rowRefs.current[idx] = el; }}
                          data-testid={`case-row-${idx}`}
                          data-focused={cursor === idx ? "true" : undefined}
                          className={cn(
                            "cursor-pointer hover:bg-muted/50",
                            cursor === idx && "bg-primary/10 ring-1 ring-inset ring-primary/40",
                          )}
                          onClick={() => { setCursor(idx); setLocation(`/cases/${c.id}`); }}
                        >
                          <TableCell onClick={(e) => e.stopPropagation()}>
                            <Checkbox
                              checked={selected.has(c.id)}
                              onCheckedChange={() => toggleSelect(c.id)}
                              aria-label={`Select case ${c.title}`}
                            />
                          </TableCell>
                          <TableCell>
                            <TriageScore c={c} />
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground">
                            {c.id.slice(0, 8)}…
                          </TableCell>
                          <TableCell>
                            <div className="font-medium">{c.title}</div>
                            <div className="flex flex-wrap items-center gap-1 mt-0.5">
                              <TenantBadge tenantId={c.tenantId} tenantName={c.tenantName} className="text-[10px] px-1 py-0" />
                              {c.category && (
                                <span className="text-xs text-muted-foreground capitalize">
                                  {c.category.replace(/_/g, " ")}
                                </span>
                              )}
                              {c.disposition && (
                                <Badge variant="outline" className="text-[10px] px-1 py-0 capitalize">
                                  {c.disposition.replace(/_/g, " ")}
                                </Badge>
                              )}
                              {(c.tags ?? []).slice(0, 3).map((t) => (
                                <Badge key={t} variant="secondary" className="text-[10px] px-1 py-0">
                                  {t}
                                </Badge>
                              ))}
                            </div>
                          </TableCell>
                          <TableCell>
                            <PriorityBadge priority={c.priority} />
                            {c.priorityPinned && (
                              <div className="mt-0.5 text-[10px] text-muted-foreground" title="Set by an analyst — the triage score is held to this band">
                                set by hand
                              </div>
                            )}
                          </TableCell>
                          <TableCell>
                            <StatusBadge status={c.status} />
                          </TableCell>
                          <TableCell className="text-sm">
                            {userLabel(c.assignedTo)}
                          </TableCell>
                          <TableCell>
                            <SlaCell deadline={c.slaDeadline} breached={c.slaBreached} status={c.status} closedAt={c.closedAt} />
                          </TableCell>
                          <TableCell>
                            <SoarCell count={c.soarRunCount} lastStatus={c.soarLastStatus} />
                          </TableCell>
                          <TableCell>
                            {c.offenseId ? (
                              <span
                                className="font-mono text-xs text-blue-600 dark:text-blue-400 hover:underline"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setLocation(`/offenses/${c.offenseId}`);
                                }}
                              >
                                <ExternalLink className="inline h-3 w-3 mr-0.5" />
                                {c.offenseId.slice(0, 6)}…
                              </span>
                            ) : (
                              <span className="text-xs text-muted-foreground">—</span>
                            )}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            {formatDate(c.createdAt)}
                          </TableCell>
                          <TableCell onClick={(e) => e.stopPropagation()}>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="text-red-500 hover:text-red-700 h-7 px-2"
                              aria-label={`Delete case ${c.title}`}
                              title={`Delete case ${c.title}`}
                              onClick={() => {
                                if (confirm(`Delete case "${c.title}"?`)) {
                                  deleteMutation.mutate(c.id);
                                }
                              }}
                            >
                              <XCircle className="h-4 w-4" />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}

              {/* Server-side pagination — page through the full filtered set. */}
              {totalCases > 0 && (
                <div className="flex items-center justify-between border-t border-gray-200 dark:border-gray-700 pt-4 mt-4">
                  <p className="text-sm text-muted-foreground">
                    Showing {casePage * CASES_PAGE_SIZE + 1}–{Math.min((casePage + 1) * CASES_PAGE_SIZE, totalCases)} of {formatNumber(totalCases)}
                  </p>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={casePage === 0 || isLoading}
                      onClick={() => setCasePage((p) => Math.max(0, p - 1))}
                    >
                      Previous
                    </Button>
                    <span className="text-sm text-muted-foreground">
                      Page {casePage + 1} of {formatNumber(totalCasePages)}
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={casePage + 1 >= totalCasePages || isLoading}
                      onClick={() => setCasePage((p) => p + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </main>

        <CreateCaseDialog
          open={createOpen}
          onClose={() => { setCreateOpen(false); setCreatePrefill(null); }}
          users={usersData}
          onCreated={() => setSelected(new Set())}
          prefill={createPrefill}
        />

        <BulkActionsDialog
          open={bulkOpen}
          onClose={() => setBulkOpen(false)}
          selectedIds={Array.from(selected)}
          users={usersData}
          onDone={() => setSelected(new Set())}
          onPartial={(remaining) => setSelected(new Set(remaining))}
        />

        <CaseSlaSettingsDialog
          open={slaSettingsOpen}
          onClose={() => setSlaSettingsOpen(false)}
        />

        <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} shortcuts={SHORTCUTS} />
      </div>
    </RoleGuard>
  );
}
