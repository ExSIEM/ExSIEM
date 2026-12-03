import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useParams, useLocation } from "wouter";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Separator } from "@/components/ui/separator";
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiUpload } from "@/lib/queryClient";
import { CaseNotebooksCard } from "@/components/cases/CaseNotebooksCard";
import { ObservablePivots } from "@/components/ObservablePivots";
import { TuneDialog } from "@/components/TuneDialog";
import { ShortcutsDialog, type Shortcut } from "@/components/ShortcutsDialog";
import { extractObservablesFrom, logSearchHref } from "@/lib/observables";
import { useAuth } from "@/hooks/useAuth";
import {
  MessageSquare,
  RefreshCw,
  Paperclip,
  AlertTriangle,
  Shield,
  Clock,
  UserCheck,
  Link2,
  Plus,
  Loader2,
  Inbox,
  FolderOpen,
  FileText,
  Globe,
  Hash,
  Image,
  File,
  StickyNote,
  ArrowUpCircle,
  CheckCircle,
  ExternalLink,
  Zap,
  Play,
  Bot,
  Download,
  Sparkles,
  ChevronDown,
  ChevronRight,
  Ban,
  XCircle,
  VolumeX,
  Pencil,
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { SoarActionsPanel } from "@/components/SoarActionsPanel";
import { CaseInvestigationPanel } from "@/components/CaseInvestigationPanel";
import { CaseInfoRequestPanel } from "@/components/CaseInfoRequestPanel";
import { CaseMetricsStrip } from "@/components/CaseMetricsStrip";
import { CommentThread } from "@/components/CommentThread";
import { caseActivityLabel, caseCommentThread, caseHistory } from "@/lib/commentThread";
import { useWebSocket } from "@/hooks/use-websocket";
import { formatDate, formatDateTime } from "@/lib/clock";
import { TenantBadge } from "@/components/TenantScopeControls";

// ─── Types ────────────────────────────────────────────────────────────────────

interface CaseActivity {
  id: string;
  caseId: string;
  tenantId: string;
  activityType: string;
  content?: string;
  oldValue?: string;
  newValue?: string;
  performedBy?: string;
  createdAt: string;
}

interface CaseEvidence {
  id: string;
  caseId: string;
  evidenceType: string;
  title: string;
  description?: string;
  content?: string;
  source?: string;
  collectedBy?: string;
  collectedAt: string;
  createdAt: string;
  /** Present on file evidence — the downloadable attachment behind it. */
  attachment?: { id: string; originalName: string; mimeType?: string; fileSize?: number };
}

// The Jira issue / ServiceNow incident linked to a case (GET /api/cases/:id → ticketLinks).
interface TicketLink {
  id: string;
  provider: string;
  externalKey: string;
  url?: string | null;
  lastStatus?: string | null;
  lastCaseStatus?: string | null;
  lastSyncedAt?: string | null;
  lastSyncSource?: string | null;
  lastError?: string | null;
}

interface CaseDetail {
  id: string;
  tenantId: string;
  /** The tenant's name — carried when the case was opened from the aggregated view (tenant hierarchy, phase 3). */
  tenantName?: string;
  title: string;
  description?: string;
  status: string;
  priority: string;
  severity: string;
  category?: string;
  disposition?: string | null;
  assignedTo?: string;
  offenseId?: string;
  tags?: string[];
  slaDeadline?: string;
  slaBreached: boolean;
  /** Triage score 0-100 and the arithmetic behind it (server/caseTriageScore.ts). */
  triageScore?: number;
  triageFactors?: Array<{ key: string; label: string; points: number; detail: string }>;
  priorityPinned?: boolean;
  resolutionNotes?: string;
  closedAt?: string;
  evidenceCount: number;
  activityCount: number;
  createdBy?: string;
  createdAt: string;
  updatedAt: string;
  activities: CaseActivity[];
  /** The case's Comments thread, oldest first (server/caseRoutes.ts listCaseComments). */
  comments?: CaseActivity[];
  evidence: CaseEvidence[];
  ticketLinks?: TicketLink[];
}

interface User {
  id: string;
  email?: string;
  firstName?: string;
  lastName?: string;
}

// One SOAR playbook run that acted on this case (GET /api/cases/:id/soar).
interface SoarRun {
  id: string;
  playbookId: string;
  playbookName?: string | null;
  status: string;
  triggerSource: string;
  triggerEntityType?: string | null;
  triggerEntityId?: string | null;
  triggeredBy?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
  duration?: number | null;
  totalSteps?: number | null;
  stepsCompleted?: number | null;
  stepsFailed?: number | null;
  errorMessage?: string | null;
  approvedBy?: string | null;
  createdAt: string;
}

interface SoarRunDetail extends SoarRun {
  executionLog?: Array<{
    stepName?: string;
    actionType?: string;
    status?: string;
    error?: string | null;
    output?: any;
    startedAt?: string;
    completedAt?: string;
  }> | null;
}

interface OffenseSummary {
  id: string;
  title?: string;
  description?: string;
  severity?: string;
  status?: string;
  magnitude?: number;
  riskScore?: number;
  source?: string;
  category?: string;
  logCount?: number;
  createdAt?: string;
}

interface PlaybookOption {
  id: string;
  name: string;
  description?: string;
  isEnabled?: boolean;
  requiresApproval?: boolean;
  category?: string;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/**
 * Why this case is where it is in the queue.
 *
 * Shown open rather than behind a hover, because on the detail page the
 * question is not "what is the number" but "do I agree with it" — and an
 * analyst who disagrees is exactly the person who should be able to see the
 * reasoning and then set the priority by hand, which holds the score to the
 * band they chose.
 */
function TriageBreakdown({ score, factors, pinned }: {
  score?: number;
  factors?: Array<{ key: string; label: string; points: number; detail: string }>;
  pinned?: boolean;
}) {
  const n = score ?? 0;
  const band =
    n >= 75 ? "border-red-300 bg-red-50 dark:bg-red-950/30"
    : n >= 50 ? "border-orange-300 bg-orange-50 dark:bg-orange-950/30"
    : n >= 25 ? "border-yellow-300 bg-yellow-50 dark:bg-yellow-950/30"
    : "border-blue-300 bg-blue-50 dark:bg-blue-950/30";
  const rows = factors ?? [];
  return (
    <div className={`rounded-md border p-3 ${band}`} data-testid="triage-breakdown">
      <div className="flex items-baseline gap-2">
        <span className="font-mono text-2xl font-bold tabular-nums">{n}</span>
        <span className="text-xs text-muted-foreground">/ 100 triage score</span>
        {pinned && (
          <span className="ml-auto text-[10px] uppercase tracking-wide text-muted-foreground">
            priority set by hand
          </span>
        )}
      </div>
      {rows.length === 0 ? (
        <p className="mt-2 text-xs text-muted-foreground">
          Not scored yet — the next sweep will score it.
        </p>
      ) : (
        <ul className="mt-2 space-y-1 text-xs">
          {rows.map((f) => (
            <li key={f.key} className="flex gap-2">
              <span className={`w-8 shrink-0 text-right font-mono tabular-nums ${f.points < 0 ? "text-blue-600 dark:text-blue-400" : "text-foreground"}`}>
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
    </div>
  );
}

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

function activityIcon(type: string) {
  switch (type) {
    case "comment":
      return <MessageSquare className="h-4 w-4 text-blue-500" />;
    case "status_change":
      return <RefreshCw className="h-4 w-4 text-purple-500" />;
    case "evidence_added":
      return <Paperclip className="h-4 w-4 text-green-500" />;
    case "assignment":
      return <UserCheck className="h-4 w-4 text-orange-500" />;
    case "linked_offense":
      return <Link2 className="h-4 w-4 text-cyan-500" />;
    case "sla_breach":
      return <AlertTriangle className="h-4 w-4 text-red-500" />;
    case "escalation":
      return <ArrowUpCircle className="h-4 w-4 text-red-500" />;
    case "note":
      return <StickyNote className="h-4 w-4 text-muted-foreground" />;
    case "playbook_run":
      return <Zap className="h-4 w-4 text-amber-500" />;
    case "field_change":
      return <Pencil className="h-4 w-4 text-muted-foreground" />;
    case "containment":
      return <Ban className="h-4 w-4 text-red-500" />;
    case "ai_summary":
      return <Bot className="h-4 w-4 text-purple-500" />;
    default:
      return <FileText className="h-4 w-4 text-muted-foreground" />;
  }
}

const DISPOSITION_LABEL: Record<string, string> = {
  true_positive: "True Positive",
  false_positive: "False Positive",
  benign: "Benign",
  duplicate: "Duplicate",
};

function DispositionBadge({ disposition }: { disposition?: string | null }) {
  if (!disposition) return null;
  const map: Record<string, string> = {
    true_positive: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200 border-red-300",
    false_positive: "bg-muted text-muted-foreground border-border",
    benign: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200 border-green-300",
    duplicate: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200 border-yellow-300",
  };
  return (
    <Badge variant="outline" className={map[disposition] ?? ""}>
      {DISPOSITION_LABEL[disposition] ?? disposition}
    </Badge>
  );
}

function runStatusBadge(status: string) {
  const map: Record<string, string> = {
    completed: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
    completed_with_errors: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
    failed: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200",
    running: "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200",
    waiting_approval: "bg-amber-100 text-amber-800 dark:bg-amber-900 dark:text-amber-200",
    cancelled: "bg-muted text-muted-foreground",
    pending: "bg-muted text-muted-foreground",
  };
  const label: Record<string, string> = {
    completed: "Completed",
    completed_with_errors: "Completed w/ errors",
    failed: "Failed",
    running: "Running",
    waiting_approval: "Awaiting approval",
    cancelled: "Cancelled",
    pending: "Pending",
  };
  return (
    <Badge variant="secondary" className={map[status] ?? ""}>
      {label[status] ?? status}
    </Badge>
  );
}

function evidenceTypeIcon(type: string) {
  switch (type) {
    case "ip_address":
      return <Globe className="h-4 w-4 text-blue-500" />;
    case "domain":
      return <Globe className="h-4 w-4 text-cyan-500" />;
    case "hash":
      return <Hash className="h-4 w-4 text-purple-500" />;
    case "screenshot":
      return <Image className="h-4 w-4 text-pink-500" />;
    case "file":
      return <File className="h-4 w-4 text-muted-foreground" />;
    case "log_snippet":
      return <FileText className="h-4 w-4 text-green-500" />;
    case "artifact":
      return <Shield className="h-4 w-4 text-orange-500" />;
    default:
      return <StickyNote className="h-4 w-4 text-muted-foreground" />;
  }
}

function SlaTimer({ deadline, breached }: { deadline?: string; breached: boolean }) {
  const [remaining, setRemaining] = useState("");

  useEffect(() => {
    if (!deadline) return;
    const update = () => {
      const diff = new Date(deadline).getTime() - Date.now();
      if (diff <= 0) {
        setRemaining("Expired");
        return;
      }
      const h = Math.floor(diff / 3600000);
      const m = Math.floor((diff % 3600000) / 60000);
      setRemaining(`${h}h ${m}m`);
    };
    update();
    const id = setInterval(update, 60000);
    return () => clearInterval(id);
  }, [deadline]);

  if (!deadline) return null;

  return (
    <div className={`flex items-center gap-1 text-sm ${breached ? "text-red-600" : "text-muted-foreground"}`}>
      <Clock className={`h-4 w-4 ${breached ? "text-red-500" : ""}`} />
      <span>SLA: {remaining || (formatDateTime(deadline))}</span>
      {breached && (
        <Badge variant="destructive" className="ml-1 text-xs py-0">BREACHED</Badge>
      )}
    </div>
  );
}

// ─── Add Evidence Dialog ──────────────────────────────────────────────────────

function AddEvidenceDialog({
  open,
  onClose,
  caseId,
  onAdded,
}: {
  open: boolean;
  onClose: () => void;
  caseId: string;
  onAdded: () => void;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [form, setForm] = useState({
    evidenceType: "note",
    title: "",
    description: "",
    content: "",
    source: "",
  });
  const [file, setFile] = useState<File | null>(null);

  const mutation = useMutation({
    // With a file chosen, the upload endpoint stores the bytes AND creates the
    // linked evidence row; otherwise the classic typed-evidence JSON path.
    mutationFn: (data: typeof form) => {
      if (file) {
        const fd = new FormData();
        fd.append("file", file);
        if (data.description) fd.append("description", data.description);
        return apiUpload(`/api/cases/${caseId}/attachments`, fd);
      }
      return apiJson(`/api/cases/${caseId}/evidence`, "POST", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      toast({ title: file ? "File attached as evidence" : "Evidence added" });
      setForm({ evidenceType: "note", title: "", description: "", content: "", source: "" });
      setFile(null);
      onAdded();
      onClose();
    },
    onError: (err: any) => {
      toast({ title: "Failed to add evidence", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const set = (k: keyof typeof form, v: string) =>
    setForm((prev) => ({ ...prev, [k]: v }));

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Paperclip className="h-5 w-5" />
            Add Evidence
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <div className="space-y-1">
            <Label htmlFor="evidence-file">Attach a file (optional)</Label>
            <Input
              id="evidence-file"
              type="file"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              data-testid="input-evidence-file"
            />
            {file && (
              <p className="text-xs text-muted-foreground">
                {file.name} ({(file.size / 1024).toFixed(1)} KB) — stored as file evidence; the fields below are ignored except Description.
              </p>
            )}
          </div>

          <div className="space-y-1">
            <Label>Evidence Type</Label>
            <Select value={form.evidenceType} onValueChange={(v) => set("evidenceType", v)}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="log_snippet">Log Snippet</SelectItem>
                <SelectItem value="screenshot">Screenshot</SelectItem>
                <SelectItem value="file">File</SelectItem>
                <SelectItem value="ip_address">IP Address</SelectItem>
                <SelectItem value="domain">Domain</SelectItem>
                <SelectItem value="hash">Hash</SelectItem>
                <SelectItem value="note">Note</SelectItem>
                <SelectItem value="artifact">Artifact</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1">
            <Label>Title *</Label>
            <Input
              placeholder="Evidence title"
              value={form.title}
              onChange={(e) => set("title", e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <Label>Description</Label>
            <Textarea
              placeholder="Brief description"
              value={form.description}
              onChange={(e) => set("description", e.target.value)}
              rows={2}
            />
          </div>

          <div className="space-y-1">
            <Label>Content / Value</Label>
            <Textarea
              placeholder="Evidence content (log lines, IP, hash, etc.)"
              value={form.content}
              onChange={(e) => set("content", e.target.value)}
              rows={4}
              className="font-mono text-sm"
            />
          </div>

          <div className="space-y-1">
            <Label>Source</Label>
            <Input
              placeholder="Where was this collected?"
              value={form.source}
              onChange={(e) => set("source", e.target.value)}
            />
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={mutation.isPending}>
            Cancel
          </Button>
          <Button
            onClick={() => {
              if (!file && !form.title.trim()) {
                toast({ title: "Title is required", variant: "destructive" });
                return;
              }
              mutation.mutate(form);
            }}
            disabled={mutation.isPending}
          >
            {mutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Add Evidence
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ─── Run Playbook Dialog ──────────────────────────────────────────────────────

function RunPlaybookDialog({
  open,
  onClose,
  caseData,
}: {
  open: boolean;
  onClose: () => void;
  caseData: CaseDetail;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [playbookId, setPlaybookId] = useState("");

  const { data: playbooks = [] } = useQuery<PlaybookOption[]>({
    queryKey: ["/api/soar/playbooks"],
    queryFn: () => apiJson<PlaybookOption[]>("/api/soar/playbooks"),
    enabled: open,
  });
  const enabled = playbooks.filter((p) => p.isEnabled !== false);
  const selected = enabled.find((p) => p.id === playbookId);

  const runMutation = useMutation({
    mutationFn: (pid: string) =>
      apiJson(`/api/soar/playbooks/${pid}/execute`, "POST", {
        triggerSource: "manual",
        // Target the linked offense when there is one (containment steps
        // resolve their entity from it); otherwise the case itself.
        triggerEntityType: caseData.offenseId ? "offense" : "case",
        triggerEntityId: caseData.offenseId ?? caseData.id,
        inputData: {
          id: caseData.offenseId ?? caseData.id,
          caseId: caseData.id,
          title: caseData.title,
          severity: caseData.severity,
        },
      }),
    onSuccess: (data: any) => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseData.id}/soar`] });
      // Branch on what the server did (201 + status waiting_approval vs 202), not
      // on the cached playbook's requiresApproval — the list can be stale since the
      // dialog opened, and the SOAR page already reads the response the same way.
      toast(data?.status === "waiting_approval"
        ? { title: "Playbook queued — awaiting approval", description: "Nothing has run yet. A different analyst must approve it under Executions before any action fires." }
        : { title: "Playbook execution started" });
      setPlaybookId("");
      onClose();
    },
    onError: (err: any) => {
      toast({ title: "Failed to run playbook", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Play className="h-5 w-5" />
            Run Playbook on This Case
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div className="space-y-1">
            <Label>Playbook</Label>
            <Select value={playbookId} onValueChange={setPlaybookId}>
              <SelectTrigger data-testid="select-run-playbook">
                <SelectValue placeholder="Choose a playbook…" />
              </SelectTrigger>
              <SelectContent>
                {enabled.map((p) => (
                  <SelectItem key={p.id} value={p.id}>
                    {p.name}{p.requiresApproval ? " (requires approval)" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {selected?.description && (
            <p className="text-xs text-muted-foreground">{selected.description}</p>
          )}
          <p className="text-xs text-muted-foreground">
            The run targets {caseData.offenseId ? "the linked offense" : "this case"} and its
            outcome is recorded on the case timeline.
          </p>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={runMutation.isPending}>Cancel</Button>
          <Button
            onClick={() => playbookId && runMutation.mutate(playbookId)}
            disabled={!playbookId || runMutation.isPending}
            data-testid="button-run-playbook"
          >
            {runMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Run Playbook
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ─── Resolve Case Dialog ──────────────────────────────────────────────────────

function ResolveCaseDialog({
  open,
  onClose,
  onResolve,
  pending,
  targetStatus = "resolved",
  linkedOffense,
}: {
  open: boolean;
  onClose: () => void;
  onResolve: (disposition: string, resolutionNotes: string, settleOffense: boolean) => void;
  pending: boolean;
  /** Which terminal state the verdict settles the case into: the dialog is the
   *  ONE path to both, since PATCH refuses either without a disposition. */
  targetStatus?: "resolved" | "closed";
  /** The offense this case was opened for, when it has one and it is still open. */
  linkedOffense?: { id: string; status?: string; title?: string } | null;
}) {
  const [disposition, setDisposition] = useState("true_positive");
  const [notes, setNotes] = useState("");
  // Settling the case used to leave its offense open in the queue, and the
  // analyst went to the offense page to say the same thing again. Offered
  // here, on by default when there is an offense to settle; a false-positive
  // disposition marks the offense a false positive (terminal), anything else
  // resolves it. The server does it in the same request, under tenant checks.
  const [settleOffense, setSettleOffense] = useState(true);
  const offenseSettleable = !!linkedOffense && linkedOffense.status !== "closed" && linkedOffense.status !== "false_positive";
  const offenseTarget = disposition === "false_positive" ? "false positive" : "resolved";
  const verb = targetStatus === "closed" ? "Close" : "Resolve";

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <CheckCircle className="h-5 w-5 text-green-600" />
            {verb} Case
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div className="space-y-1">
            <Label>Disposition</Label>
            <Select value={disposition} onValueChange={setDisposition}>
              <SelectTrigger data-testid="select-disposition">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="true_positive">True Positive</SelectItem>
                <SelectItem value="false_positive">False Positive</SelectItem>
                <SelectItem value="benign">Benign</SelectItem>
                <SelectItem value="duplicate">Duplicate</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label>Resolution notes</Label>
            <Textarea
              placeholder="What was found, what was done, why this disposition…"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              rows={4}
            />
          </div>
          {offenseSettleable && (
            <label className="flex items-start gap-2 text-sm cursor-pointer" data-testid="settle-offense-option">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 rounded"
                checked={settleOffense}
                onChange={(e) => setSettleOffense(e.target.checked)}
                data-testid="checkbox-settle-offense"
              />
              <span>
                Also mark the linked offense <span className="font-medium">{offenseTarget}</span>
                {disposition === "false_positive" && <span className="text-muted-foreground"> (terminal: it cannot be reopened)</span>}
                <span className="block text-xs text-muted-foreground truncate">{linkedOffense?.title ?? linkedOffense?.id}</span>
              </span>
            </label>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={pending}>Cancel</Button>
          <Button
            onClick={() => onResolve(disposition, notes, offenseSettleable && settleOffense)}
            disabled={pending}
            data-testid="button-confirm-resolve"
          >
            {pending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            {verb} Case
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ─── Automation (SOAR) panel ──────────────────────────────────────────────────

function SoarRunItem({ run, caseId }: { run: SoarRun; caseId: string }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [expanded, setExpanded] = useState(false);

  // Step-level drill-down is fetched lazily — the run list stays light, the
  // (potentially megabytes of) executionLog loads only when opened.
  const { data: detail, isLoading: detailLoading } = useQuery<SoarRunDetail>({
    queryKey: [`/api/soar/executions/${run.id}`],
    queryFn: () => apiJson<SoarRunDetail>(`/api/soar/executions/${run.id}`),
    enabled: expanded,
  });

  const transition = useMutation({
    mutationFn: (status: string) => apiJson(`/api/soar/executions/${run.id}`, "PATCH", { status }),
    onSuccess: (_d, status) => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}/soar`] });
      queryClient.invalidateQueries({ queryKey: [`/api/soar/executions/${run.id}`] });
      toast({ title: status === "approved" ? "Run approved" : status === "rejected" ? "Run rejected" : "Run cancelled" });
    },
    onError: (err: any) => {
      toast({ title: "Action failed", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  // executionLog is untyped jsonb: engine runs write an array, but seeded/legacy
  // rows carry an object ({steps:[…]}) — never let a shape difference crash the page.
  const rawLog: any = detail?.executionLog;
  const steps: NonNullable<SoarRunDetail["executionLog"]> =
    Array.isArray(rawLog) ? rawLog
    : Array.isArray(rawLog?.steps) ? rawLog.steps
    : [];

  return (
    <div className="rounded border bg-muted/30">
      <button
        className="w-full flex items-center gap-2 p-2 text-left"
        onClick={() => setExpanded((e) => !e)}
        aria-expanded={expanded}
        aria-label={`Toggle details for playbook run ${run.playbookName ?? run.id}`}
      >
        {expanded ? <ChevronDown className="h-3.5 w-3.5 shrink-0" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0" />}
        <Zap className="h-3.5 w-3.5 text-amber-500 shrink-0" />
        <span className="text-sm font-medium truncate flex-1">
          {run.playbookName ?? "(deleted playbook)"}
        </span>
        {runStatusBadge(run.status)}
      </button>
      <div className="px-2 pb-2 pl-8 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
        <span className="capitalize">{String(run.triggerSource ?? "").replace(/_/g, " ")}</span>
        {run.totalSteps != null && run.totalSteps > 0 && (
          <span>
            {run.stepsCompleted ?? 0}/{run.totalSteps} steps
            {(run.stepsFailed ?? 0) > 0 && <span className="text-red-500"> · {run.stepsFailed} failed</span>}
          </span>
        )}
        {run.duration != null && <span>{(run.duration / 1000).toFixed(1)}s</span>}
        <span>{formatDateTime(run.createdAt)}</span>
        <Link href={`/response/runs/${run.id}`} className="text-primary hover:underline" data-testid={`link-case-run-${run.id}`}>Open the run</Link>
        {run.status === "waiting_approval" && (
          <span className="ml-auto flex gap-1">
            <Button
              variant="outline" size="sm" className="h-6 px-2 text-green-600 border-green-300"
              onClick={() => transition.mutate("approved")}
              disabled={transition.isPending}
              data-testid={`button-approve-run-${run.id}`}
            >
              <CheckCircle className="h-3 w-3 mr-1" /> Approve
            </Button>
            <Button
              variant="outline" size="sm" className="h-6 px-2 text-red-600 border-red-300"
              onClick={() => transition.mutate("rejected")}
              disabled={transition.isPending}
            >
              <XCircle className="h-3 w-3 mr-1" /> Reject
            </Button>
          </span>
        )}
        {run.status === "running" && (
          <Button
            variant="outline" size="sm" className="h-6 px-2 ml-auto text-red-600 border-red-300"
            onClick={() => transition.mutate("cancelled")}
            disabled={transition.isPending}
          >
            <Ban className="h-3 w-3 mr-1" /> Cancel
          </Button>
        )}
      </div>
      {run.errorMessage && (
        <p className="px-2 pb-2 pl-8 text-xs text-red-600 dark:text-red-400 break-all">{run.errorMessage}</p>
      )}
      {expanded && (
        <div className="border-t px-2 py-2 pl-8 space-y-1.5">
          {detailLoading ? (
            <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : steps.length === 0 ? (
            <p className="text-xs text-muted-foreground">No step log recorded.</p>
          ) : (
            steps.map((s, i) => (
              <div key={i} className="flex items-start gap-2 text-xs">
                {s.status === "failed"
                  ? <XCircle className="h-3.5 w-3.5 text-red-500 shrink-0 mt-0.5" />
                  : s.status === "skipped"
                  ? <Ban className="h-3.5 w-3.5 text-muted-foreground shrink-0 mt-0.5" />
                  : <CheckCircle className="h-3.5 w-3.5 text-green-500 shrink-0 mt-0.5" />}
                <div className="min-w-0">
                  <span className="font-medium">{s.stepName ?? s.actionType ?? `Step ${i + 1}`}</span>
                  {s.actionType && s.stepName && <span className="text-muted-foreground"> · {s.actionType}</span>}
                  {s.error && <p className="text-red-500 break-all">{s.error}</p>}
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}

function AutomationPanel({
  caseData,
  runs,
  isLoading,
  onRunPlaybook,
}: {
  caseData: CaseDetail;
  runs: SoarRun[];
  isLoading: boolean;
  onRunPlaybook: () => void;
}) {
  const active = runs.filter((r) => r.status === "running" || r.status === "waiting_approval").length;
  return (
    <Card data-testid="panel-automation">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <CardTitle className="text-base flex items-center gap-2">
            <Zap className="h-4 w-4 text-amber-500" />
            Automation
            {runs.length > 0 && (
              <Badge variant="secondary" className="ml-1 text-xs">{runs.length}</Badge>
            )}
            {active > 0 && (
              <Badge className="text-xs bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200" variant="secondary">
                {active} active
              </Badge>
            )}
          </CardTitle>
          <Button size="sm" className="h-7" onClick={onRunPlaybook} data-testid="button-open-run-playbook">
            <Play className="h-3.5 w-3.5 mr-1" />
            Run Playbook
          </Button>
        </div>
        <p className="text-xs text-muted-foreground">
          Every SOAR playbook run that acted on this case{caseData.offenseId ? " or its linked offense" : ""}.
        </p>
      </CardHeader>
      <CardContent>
        {isLoading ? (
          <div className="flex justify-center py-4">
            <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
          </div>
        ) : runs.length === 0 ? (
          <div className="text-center py-4 text-sm text-muted-foreground space-y-1">
            <Zap className="h-6 w-6 mx-auto opacity-40" />
            <p>No automation has run against this case yet.</p>
          </div>
        ) : (
          <div className="space-y-2 max-h-[360px] overflow-y-auto pr-1">
            {runs.map((r) => <SoarRunItem key={r.id} run={r} caseId={caseData.id} />)}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ─── Linked offense card ──────────────────────────────────────────────────────

// The external ticket raised for this case. Two-way: the service desk's
// status flows into the case (webhook or poll), and resolving the case here
// posts back to the ticket. Small on purpose — the case is the record.
function TicketCard({ caseId, links }: { caseId: string; links: TicketLink[] }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const create = useMutation({
    mutationFn: (provider: "jira" | "servicenow") => apiJson(`/api/cases/${caseId}/ticket`, "POST", { provider }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      toast({ title: "Ticket created" });
    },
    onError: (e: any) => toast({ title: "Ticket not created", description: e?.message ?? String(e), variant: "destructive" }),
  });
  const label = (p: string) => (p === "jira" ? "Jira" : p === "servicenow" ? "ServiceNow" : p);
  const when = (iso?: string | null) =>
    formatDateTime(iso);
  return (
    <Card data-testid="panel-ticket">
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center gap-2">
          <Link2 className="h-4 w-4" />
          Ticket
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {links.length === 0 ? (
          <>
            <p className="text-xs text-muted-foreground">No Jira or ServiceNow ticket is linked to this case.</p>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" disabled={create.isPending} onClick={() => create.mutate("jira")} data-testid="btn-create-ticket-jira">
                Create in Jira
              </Button>
              <Button size="sm" variant="outline" disabled={create.isPending} onClick={() => create.mutate("servicenow")} data-testid="btn-create-ticket-servicenow">
                Create in ServiceNow
              </Button>
            </div>
          </>
        ) : (
          links.map((l) => (
            <div key={l.id} className="space-y-2" data-testid={`ticket-link-${l.provider}`}>
              <div className="flex justify-between items-center gap-2">
                <span className="text-muted-foreground">{label(l.provider)}</span>
                {l.url ? (
                  <a href={l.url} target="_blank" rel="noreferrer noopener" className="font-medium underline inline-flex items-center gap-1">
                    {l.externalKey}
                    <ExternalLink className="h-3 w-3" />
                  </a>
                ) : (
                  <span className="font-medium">{l.externalKey}</span>
                )}
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">Ticket status</span>
                <span>{l.lastStatus ?? "not yet reported"}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-muted-foreground">Last synced</span>
                <span className="text-right">
                  {when(l.lastSyncedAt)}
                  {l.lastSyncedAt && l.lastSyncSource ? ` (${l.lastSyncSource})` : ""}
                </span>
              </div>
              {l.lastError && (
                <p className="text-xs text-red-600 dark:text-red-400">Last sync error: {l.lastError}</p>
              )}
            </div>
          ))
        )}
      </CardContent>
    </Card>
  );
}

function LinkedOffenseCard({ offenseId }: { offenseId: string }) {
  const [, setLocation] = useLocation();

  const { data: offense } = useQuery<OffenseSummary>({
    queryKey: [`/api/offenses/${offenseId}`],
    queryFn: () => apiJson<OffenseSummary>(`/api/offenses/${offenseId}`),
  });
  const { data: narrative } = useQuery<{ content?: string } | null>({
    queryKey: [`/api/offenses/${offenseId}/narrative`],
    queryFn: () => apiJson<{ content?: string }>(`/api/offenses/${offenseId}/narrative`).catch(() => null),
  });

  return (
    <Card data-testid="panel-linked-offense">
      <CardHeader className="pb-2">
        <CardTitle className="text-base flex items-center gap-2">
          <Shield className="h-4 w-4 text-red-500" />
          Linked Offense
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        <button
          className="text-left font-medium text-blue-600 dark:text-blue-400 hover:underline flex items-center gap-1"
          onClick={() => setLocation(`/offenses/${offenseId}`)}
          data-testid="link-offense-detail"
        >
          <ExternalLink className="h-3.5 w-3.5 shrink-0" />
          <span className="truncate">{offense?.title ?? `Offense ${offenseId.slice(0, 8)}…`}</span>
        </button>
        {offense && (
          <div className="flex flex-wrap gap-2 items-center">
            {offense.severity && <PriorityBadge priority={offense.severity} />}
            {offense.status && (
              <Badge variant="secondary" className="capitalize">{offense.status.replace(/_/g, " ")}</Badge>
            )}
            {offense.magnitude != null && (
              <span className="text-xs text-muted-foreground">magnitude {offense.magnitude}</span>
            )}
            {offense.logCount != null && (
              <span className="text-xs text-muted-foreground">{offense.logCount} events</span>
            )}
          </div>
        )}
        {narrative?.content && (
          <div className="pt-1">
            <p className="text-xs font-medium flex items-center gap-1 mb-1">
              <Bot className="h-3.5 w-3.5 text-purple-500" />
              AI Incident Narrative
            </p>
            <p className="text-xs text-muted-foreground whitespace-pre-wrap max-h-40 overflow-y-auto">
              {narrative.content}
            </p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ─── AI case briefing ─────────────────────────────────────────────────────────

function AiBriefingCard({ caseId, activities }: { caseId: string; activities: CaseActivity[] }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // The latest persisted briefing — it lives on the timeline (engine-only
  // "ai_summary" activity), so it survives reloads and is part of the record.
  const latest = activities.find((a) => a.activityType === "ai_summary");

  const generate = useMutation({
    mutationFn: () => apiJson<{ summary: string }>(`/api/cases/${caseId}/ai-summary`, "POST"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      toast({ title: "Briefing generated" });
    },
    onError: (err: any) => {
      toast({ title: "Failed to generate briefing", description: err?.message || "Is an AI model configured?", variant: "destructive" });
    },
  });

  return (
    <Card data-testid="panel-ai-briefing">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <CardTitle className="text-base flex items-center gap-2">
            <Bot className="h-4 w-4 text-purple-500" />
            AI Briefing
          </CardTitle>
          <Button
            variant="outline"
            size="sm"
            className="h-7"
            onClick={() => generate.mutate()}
            disabled={generate.isPending}
            data-testid="button-generate-briefing"
          >
            {generate.isPending
              ? <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />
              : <Sparkles className="h-3.5 w-3.5 mr-1" />}
            {latest ? "Refresh" : "Brief me"}
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {latest ? (
          <div>
            <p className="text-xs whitespace-pre-wrap max-h-56 overflow-y-auto">{latest.content}</p>
            <p className="text-[10px] text-muted-foreground mt-1">
              {latest.newValue ? `${latest.newValue} · ` : ""}
              {formatDateTime(latest.createdAt, "")}
            </p>
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">
            Summarizes the timeline, evidence, and automation runs into a hand-off
            briefing, saved to the case record.
          </p>
        )}
      </CardContent>
    </Card>
  );
}

// ─── Case Detail Page ─────────────────────────────────────────────────────────

/**
 * The case page's keys. Deliberately the SAME letters as the queue where they
 * mean the same thing (`t` take next, `a` assign to me, `?` this list), so an
 * analyst learns one alphabet and not two.
 */
const CASE_SHORTCUTS: ReadonlyArray<Shortcut> = [
  ["t", "Take the next case — claims it and replaces this page with it"],
  ["r", "Resolve this case (opens the disposition dialog)"],
  ["i", "Mark in progress"],
  ["a", "Assign to me"],
  ["s", "Search the logs for this case's first observable"],
  ["u", "Back up to the case queue"],
  ["?", "This list"],
];

export default function CaseDetailPage() {
  const params = useParams<{ id: string }>();
  const caseId = params.id;
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const myUserId: string | undefined =
    (user as any)?.id ?? (user as any)?.claims?.sub ?? undefined;

  const [addEvidenceOpen, setAddEvidenceOpen] = useState(false);
  const [runPlaybookOpen, setRunPlaybookOpen] = useState(false);
  const [resolveOpen, setResolveOpen] = useState(false);
  // Which terminal state the dialog settles into. Resolved and Closed are both
  // conclusions, and the server refuses either without a disposition, so the
  // Change Status select's terminal choices open this dialog instead of
  // writing { status } alone (which is how a case got settled with no verdict).
  const [settleStatus, setSettleStatus] = useState<"resolved" | "closed">("resolved");
  // The timeline arrives NEWEST-FIRST, up to 200 activities; rendering them
  // all at once makes a long-lived case's page jank, so show the newest and
  // expand on demand. It used to reverse the list first, which put the OLDEST
  // 50 on screen and hid a comment just added behind "Show more … older".
  const [activitiesShown, setActivitiesShown] = useState(50);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  // Tuning proposals read history, so they are built on demand, not on render.
  const [tuneOpen, setTuneOpen] = useState(false);

  const { data: caseData, isLoading, isError } = useQuery<CaseDetail>({
    queryKey: [`/api/cases/${caseId}`],
    queryFn: () => apiJson<CaseDetail>(`/api/cases/${caseId}`),
    refetchInterval: 30000,
    enabled: !!caseId,
  });

  // Live updates: an event naming THIS case refreshes the page immediately —
  // a SOAR run finishing, a teammate's comment, the SLA sweeper latching a
  // breach. Polling stays as the dropped-socket fallback.
  const ws = useWebSocket();
  useEffect(() => {
    if (!caseId) return;
    const onEvent = (payload: any) => {
      if (payload?.id && payload.id !== caseId) return;
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}/soar`] });
    };
    const unsubs = [
      ws.subscribe("case:updated", onEvent),
      ws.subscribe("case:sla-breached", onEvent),
    ];
    return () => unsubs.forEach((u) => u());
  }, [ws, caseId, queryClient]);

  // What SOAR did to this case: every playbook run carrying this case's id or
  // triggered by the case / its linked offense. Refreshes faster than the case
  // itself so a running containment playbook reads live.
  // Outstanding questions asked outside the SOC, for the metrics strip. MUST sit
  // with the other hooks, above the isLoading/not-found early returns — placing
  // it beside `activities` further down made it a CONDITIONAL hook, which React
  // rejects, and the whole case body stopped rendering (artifacts included).
  const { data: infoRequests = [] } = useQuery<Array<{ status: string }>>({
    queryKey: [`/api/cases/${caseId}/info-requests`],
    enabled: !!caseId,
  });
  const openQuestionCount = infoRequests.filter((r) => r.status === "pending").length;

  // The linked offense, for the Resolve dialog's "also settle it" option —
  // the same key LinkedOffenseCard reads, so this is the cached row, not a
  // second request.
  const { data: linkedOffense } = useQuery<OffenseSummary>({
    queryKey: [`/api/offenses/${caseData?.offenseId}`],
    queryFn: () => apiJson<OffenseSummary>(`/api/offenses/${caseData?.offenseId}`),
    enabled: !!caseData?.offenseId,
  });

  // The offense's artifacts, for the Observables panel — the same key the
  // Artifacts panel fetches under, so this is the cached list, not a second
  // request. An address recorded as an artifact used to be pivotable only
  // when the case's own prose happened to repeat it.
  const { data: linkedArtifacts = [] } = useQuery<Array<{ value: string }>>({
    queryKey: [`/api/offense-artifacts?offenseId=${caseData?.offenseId}`],
    enabled: !!caseData?.offenseId,
  });

  const { data: soarRuns = [], isLoading: soarLoading } = useQuery<SoarRun[]>({
    queryKey: [`/api/cases/${caseId}/soar`],
    queryFn: () => apiJson<SoarRun[]>(`/api/cases/${caseId}/soar`),
    refetchInterval: 15000,
    enabled: !!caseId,
  });

  // Use /api/users/assignable (open to any authenticated user), not /api/users
  // which is admin-only (403). The page is analyst-gated, so /api/users returned
  // 403, usersData stayed [], and assignee/author names fell back to raw UUID
  // fragments and the Assign-To dropdown was empty. Matches cases.tsx.
  const { data: usersData = [] as User[] } = useQuery<User[]>({
    queryKey: ["/api/users/assignable"],
    queryFn: () => apiJson<User[]>("/api/users/assignable"),
  });

  const updateMutation = useMutation({
    mutationFn: (updates: Record<string, any>) =>
      apiJson(`/api/cases/${caseId}`, "PATCH", updates),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
      toast({ title: "Case updated" });
    },
    onError: (err: any) => {
      toast({ title: "Update failed", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  // ── Closing the loop, inside the case ────────────────────────────────────
  // The queue understands t/j/k/a; the case did not, so working one ended with
  // a mouse trip back to Cases and another click to pick the next. `t` here
  // takes the next case and REPLACES this page with it, so an analyst can run
  // take → work → resolve → take without the pointer or the queue.
  const takeNext = useMutation({
    mutationFn: async () => apiJson("/api/cases/take-next", "POST"),
    onSuccess: (data: any) => {
      if (!data?.taken) {
        toast({ title: "Queue is clear", description: "Nothing unassigned is waiting." });
        return;
      }
      void queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      void queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
      toast({
        title: `Took “${data.taken.title}”`,
        description: `Triage score ${data.taken.triageScore ?? 0} — it is yours and open.`,
      });
      setLocation(`/cases/${data.taken.id}`);
    },
    onError: (err: any) =>
      toast({ title: "Could not take the next case", description: String(err?.message ?? err), variant: "destructive" }),
  });

  const addCommentMutation = useMutation({
    mutationFn: (content: string) =>
      apiJson(`/api/cases/${caseId}/activities`, "POST", { content, activityType: "comment" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      toast({ title: "Comment added" });
    },
    onError: (err: any) => {
      toast({ title: "Failed to add comment", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  const deleteEvidenceMutation = useMutation({
    mutationFn: (evidenceId: string) =>
      apiJson(`/api/cases/${caseId}/evidence/${evidenceId}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      toast({ title: "Evidence removed" });
    },
    onError: (err: any) => {
      toast({ title: "Failed to remove evidence", description: err?.message || 'Operation failed', variant: "destructive" });
    },
  });

  // The first thing `s` will search for — the same extraction the Observables
  // panel renders, so the key and the panel can never disagree about what the
  // case is "about".
  const firstObservable = extractObservablesFrom(
    caseData?.title,
    caseData?.description,
    ...(caseData?.evidence ?? []).flatMap((e) => [e.title, e.description, e.content]),
  )[0];

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const tag = t?.tagName?.toLowerCase();
      // Never steal a keystroke from something being typed into — this page has
      // a comment box, a resolution note and several dialogs.
      if (tag === "input" || tag === "textarea" || tag === "select" || t?.isContentEditable) return;
      // Every dialog this page can open — Tune included; a key pressed with
      // focus on a dialog's button is not "typed into" anything.
      if (addEvidenceOpen || runPlaybookOpen || resolveOpen || shortcutsOpen || tuneOpen) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (!caseData) return;

      switch (e.key) {
        case "t":
          e.preventDefault();
          if (!takeNext.isPending) takeNext.mutate();
          return;
        case "r":
          // The RESOLVE DIALOG, not a blind status write: a resolution carries a
          // disposition, and skipping it is how a case ends up settled with no
          // recorded conclusion.
          e.preventDefault();
          setSettleStatus("resolved");
          setResolveOpen(true);
          return;
        case "i":
          e.preventDefault();
          if (caseData.status !== "in_progress") updateMutation.mutate({ status: "in_progress" });
          return;
        case "a":
          e.preventDefault();
          if (myUserId && caseData.assignedTo !== myUserId) updateMutation.mutate({ assignedTo: myUserId });
          else toast({ title: "Already yours", description: caseData.title });
          return;
        case "s":
          e.preventDefault();
          if (firstObservable) setLocation(logSearchHref(firstObservable.value, caseData.id));
          else toast({ title: "Nothing to search", description: "This case names no address, hash, domain or CVE." });
          return;
        case "u":
          e.preventDefault();
          setLocation("/cases");
          return;
        case "?":
          e.preventDefault();
          setShortcutsOpen(true);
          return;
        default:
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [caseData, myUserId, firstObservable, addEvidenceOpen, runPlaybookOpen, resolveOpen,
      shortcutsOpen, tuneOpen, takeNext, updateMutation, setLocation, toast]);

  const userLabel = (id?: string) => {
    if (!id) return "Unassigned";
    const u = usersData.find((x) => x.id === id);
    if (!u) return id.slice(0, 8) + "…";
    if (u.firstName && u.lastName) return `${u.firstName} ${u.lastName}`;
    return u.email ?? id;
  };

  if (isLoading) {
    return (
      <div>
        <SIEMNavigation title="Case Detail" icon={FolderOpen} backTo="/cases" />
        <div className="flex justify-center py-20">
          <Loader2 className="h-10 w-10 animate-spin text-muted-foreground" />
        </div>
      </div>
    );
  }

  if (isError || !caseData) {
    return (
      <div>
        <SIEMNavigation title="Case Detail" icon={FolderOpen} backTo="/cases" />
        <div className="container mx-auto px-4 py-12 text-center space-y-3">
          <AlertTriangle className="h-12 w-12 text-red-500 mx-auto" />
          <p className="text-lg font-medium">Case not found</p>
          <Button onClick={() => setLocation("/cases")}>Back to Cases</Button>
        </div>
      </div>
    );
  }

  const activities = caseData.activities ?? [];
  // One Comments thread, and a timeline of everything else: a comment is in
  // exactly one of the two (client/src/lib/commentThread.ts).
  const comments = caseData.comments ?? [];
  const history = caseHistory(activities, comments);

  const evidence = caseData.evidence ?? [];

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        <SIEMNavigation title="Case Detail" icon={FolderOpen} backTo="/cases" />

        <PageContainer wide className="space-y-4">
          {/* Header */}
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-bold">{caseData.title}</h1>
                <TenantBadge tenantId={caseData.tenantId} tenantName={caseData.tenantName} />
                <PriorityBadge priority={caseData.priority} />
                <StatusBadge status={caseData.status} />
                <DispositionBadge disposition={caseData.disposition} />
              </div>
              {caseData.description && (
                <p className="text-sm text-muted-foreground max-w-2xl">{caseData.description}</p>
              )}
              <SlaTimer deadline={caseData.slaDeadline} breached={caseData.slaBreached} />
            </div>
            <div className="w-full sm:w-72 shrink-0">
              <TriageBreakdown
                score={caseData.triageScore}
                factors={caseData.triageFactors}
                pinned={caseData.priorityPinned}
              />
            </div>
            <div className="text-xs text-muted-foreground shrink-0 text-right space-y-0.5">
              <div>Case ID: <span className="font-mono">{caseData.id.slice(0, 12)}…</span></div>
              <div>Created: {formatDateTime(caseData.createdAt)}</div>
            </div>
          </div>

          {/* How this case is being handled, before what it contains. */}
          <CaseMetricsStrip
            createdAt={caseData.createdAt}
            activities={activities}
            playbookRuns={soarRuns.length}
            openQuestions={openQuestionCount}
          />

          {/* Two-column layout */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">

            {/* Left column: Investigation + Automation + Comments + Timeline (2/3) */}
            <div className="lg:col-span-2 space-y-4">
              {/* What fired, what it touched, and what to do about it — first,
                  because it is what an analyst needs before anything else. The
                  linked offense used to be plain text in the timeline below. */}
              <CaseInvestigationPanel
                caseId={caseData.id}
                offenseId={(caseData as any).offenseId}
              />

              {/* The question a disposition turns on is often one only someone
                  outside the SOC can answer. Asking it here keeps the answer on
                  the case instead of in an inbox. */}
              <CaseInfoRequestPanel caseId={caseData.id} />

              {/* What SOAR did to this case — the automation record, front and center */}
              <AutomationPanel
                caseData={caseData}
                runs={soarRuns}
                isLoading={soarLoading}
                onRunPlaybook={() => setRunPlaybookOpen(true)}
              />

              {/* Comments — the case's one thread: read and add in one place. */}
              <Card>
                <CardContent className="pt-6">
                  <CommentThread
                    comments={caseCommentThread(comments, userLabel)}
                    onAdd={(content) => addCommentMutation.mutateAsync(content)}
                    isPosting={addCommentMutation.isPending}
                  />
                </CardContent>
              </Card>

              {/* Timeline — everything that happened to the case except the comments above */}
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Clock className="h-4 w-4" />
                    Activity Timeline
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {history.length === 0 ? (
                    <p className="text-sm text-muted-foreground text-center py-6">No activity yet.</p>
                  ) : (
                    <div className="space-y-3 max-h-[480px] overflow-y-auto pr-1">
                      {history.slice(0, activitiesShown).map((a) => (
                        <div key={a.id} className="flex items-start gap-3">
                          <div className="mt-0.5 shrink-0">{activityIcon(a.activityType)}</div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="text-xs font-medium capitalize">
                                {caseActivityLabel(a.activityType)}
                              </span>
                              <span className="text-xs text-muted-foreground ml-auto shrink-0">
                                {formatDateTime(a.createdAt)}
                              </span>
                            </div>
                            {a.content && (
                              <p className="text-sm mt-0.5 whitespace-pre-wrap">{a.content}</p>
                            )}
                            {/* Assignment rows carry user ids; name them. Every other
                                row's values are already words. */}
                            {a.activityType === "assignment" && (a.oldValue || a.newValue) ? (
                              <p className="text-xs text-muted-foreground mt-0.5" data-testid="assignment-change">
                                {userLabel(a.oldValue || undefined)} → {userLabel(a.newValue || undefined)}
                              </p>
                            ) : a.oldValue != null && a.newValue != null && a.oldValue !== "" && (
                              <p className="text-xs text-muted-foreground mt-0.5">
                                {a.oldValue} → {a.newValue}
                              </p>
                            )}
                            {a.performedBy && (
                              <p className="text-xs text-muted-foreground">{userLabel(a.performedBy)}</p>
                            )}
                          </div>
                        </div>
                      ))}
                      {history.length > activitiesShown && (
                        <Button
                          variant="outline"
                          size="sm"
                          className="w-full"
                          onClick={() => setActivitiesShown((n) => n + 100)}
                          data-testid="button-show-more-activities"
                        >
                          Show more ({history.length - activitiesShown} older)
                        </Button>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Right column: Quick Actions FIRST, then briefing, observables, offense,
                ticket, info, SOAR, evidence (1/3). Status, assignment, Take next and
                Tune are the controls a case is worked with; they sat sixth in this
                column, under five cards of context, so on a laptop every state change
                started with a scroll. Context reads well below the controls; the
                controls do not read well below the context. */}
            <div className="space-y-4">
              {/* Quick Actions */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base flex items-center gap-2">
                    <RefreshCw className="h-4 w-4" />
                    Quick Actions
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  {/* The other half of `t`. Without it the fastest way to the
                      next case is still a trip back to the queue, and the key
                      is invisible to anyone who has not pressed `?`. */}
                  <Button
                    size="sm"
                    className="w-full"
                    onClick={() => takeNext.mutate()}
                    disabled={takeNext.isPending}
                    data-testid="button-take-next"
                    title="Claim the highest-scoring unassigned case and open it — shortcut: t"
                  >
                    {takeNext.isPending
                      ? <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                      : <Inbox className="mr-2 h-4 w-4" />}
                    Take next case
                  </Button>

                  {/* Tune from HERE. The analyst reading this case is the one
                      who knows it is noise, and until now saying so meant
                      leaving the investigation for a settings page and
                      retyping a rule from memory — which is why tuning does
                      not happen. Every option the dialog offers is measured
                      against real history first, including how many OTHER open
                      cases would not exist, because that is what separates a
                      tuning from an outage. */}
                  <Button
                    size="sm"
                    variant="outline"
                    className="w-full"
                    onClick={() => setTuneOpen(true)}
                    data-testid="button-tune-case"
                    title="Propose a suppression rule built from this case's own event, with its blast radius measured first"
                  >
                    <VolumeX className="mr-2 h-4 w-4" />
                    Tune this out
                  </Button>

                  <div className="space-y-1">
                    <Label className="text-xs">Change Status</Label>
                    <Select
                      value={caseData.status}
                      onValueChange={(v) => {
                        // A terminal choice is a conclusion: ask for the
                        // disposition unless the case already has one
                        // (resolved → closed keeps it; the server allows that).
                        if ((v === "resolved" || v === "closed") && !caseData.disposition) {
                          setSettleStatus(v);
                          setResolveOpen(true);
                          return;
                        }
                        updateMutation.mutate({ status: v });
                      }}
                      disabled={updateMutation.isPending}
                    >
                      <SelectTrigger className="h-8 text-sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="open">Open</SelectItem>
                        <SelectItem value="in_progress">In Progress</SelectItem>
                        <SelectItem value="pending">Pending</SelectItem>
                        <SelectItem value="resolved">Resolved</SelectItem>
                        <SelectItem value="closed">Closed</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-1">
                    <Label className="text-xs">Assign To</Label>
                    <Select
                      value={caseData.assignedTo ?? "unassigned"}
                      onValueChange={(v) => updateMutation.mutate({ assignedTo: v === "unassigned" ? null : v })}
                      disabled={updateMutation.isPending}
                    >
                      <SelectTrigger className="h-8 text-sm">
                        <SelectValue placeholder="Unassigned" />
                      </SelectTrigger>
                      <SelectContent>
                        {/* Radix Select.Item throws on value="" — use the "unassigned" sentinel (mapped back to null above). */}
                        <SelectItem value="unassigned">Unassigned</SelectItem>
                        {usersData.map((u) => (
                          <SelectItem key={u.id} value={u.id}>
                            {u.firstName && u.lastName
                              ? `${u.firstName} ${u.lastName}`
                              : u.email ?? u.id}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>

                  <Button
                    variant="outline"
                    size="sm"
                    className="w-full text-orange-600 border-orange-300 hover:bg-orange-50 dark:hover:bg-orange-900/20"
                    onClick={() =>
                      updateMutation.mutate({
                        priority: "critical",
                        status: "in_progress",
                        // Marks this as the Escalate button, so the timeline
                        // gets an `escalation` row rather than a plain edit.
                        escalation: true,
                      })
                    }
                    disabled={updateMutation.isPending}
                  >
                    <ArrowUpCircle className="mr-2 h-4 w-4" />
                    Escalate to Critical
                  </Button>

                  {caseData.status !== "resolved" && caseData.status !== "closed" && (
                    <Button
                      variant="outline"
                      size="sm"
                      className="w-full text-green-600 border-green-300 hover:bg-green-50 dark:hover:bg-green-900/20"
                      onClick={() => setResolveOpen(true)}
                      disabled={updateMutation.isPending}
                    >
                      <CheckCircle className="mr-2 h-4 w-4" />
                      Mark Resolved
                    </Button>
                  )}
                </CardContent>
              </Card>


              {/* AI hand-off briefing, persisted to the timeline */}
              <AiBriefingCard caseId={caseData.id} activities={activities} />

              {/* Every address, hash, domain, mailbox and CVE this case names —
                  one click to the logs for it. Placed ABOVE the offense and the
                  info card because "what else did this touch?" is the first
                  question asked about a case, and it used to cost five
                  interactions (select, copy, open the palette, paste, enter).
                  Reads the case's own words plus its evidence; renders nothing
                  when there is nothing to pivot on. */}
              <ObservablePivots
                caseId={caseData.id}
                sources={[
                  caseData.title,
                  caseData.description,
                  ...(caseData.evidence ?? []).flatMap((e) => [e.title, e.description, e.content]),
                  ...linkedArtifacts.map((a) => a.value),
                ]}
              />

              {/* Linked offense — severity, live status, AI narrative, deep link */}
              {caseData.offenseId && <LinkedOffenseCard offenseId={caseData.offenseId} />}

              {/* Investigation notebooks linked to this case, and a new one already linked */}
              <CaseNotebooksCard caseId={caseData.id} caseTitle={caseData.title} />

              {/* Linked Jira / ServiceNow ticket — key, last status, last sync */}
              <TicketCard caseId={caseData.id} links={caseData.ticketLinks ?? []} />

              {/* Case Info */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base flex items-center gap-2">
                    <FileText className="h-4 w-4" />
                    Case Info
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3 text-sm">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Assignee</span>
                    <span className="font-medium">{userLabel(caseData.assignedTo)}</span>
                  </div>
                  <Separator />
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Severity</span>
                    <PriorityBadge priority={caseData.severity} />
                  </div>
                  <Separator />
                  {caseData.category && (
                    <>
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Category</span>
                        <span className="capitalize">{caseData.category.replace(/_/g, " ")}</span>
                      </div>
                      <Separator />
                    </>
                  )}
                  {caseData.disposition && (
                    <>
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Disposition</span>
                        <DispositionBadge disposition={caseData.disposition} />
                      </div>
                      <Separator />
                    </>
                  )}
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Created</span>
                    <span>{formatDate(caseData.createdAt)}</span>
                  </div>
                  {caseData.closedAt && (
                    <>
                      <Separator />
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Closed</span>
                        <span>{formatDate(caseData.closedAt)}</span>
                      </div>
                    </>
                  )}
                  {caseData.resolutionNotes && (
                    <>
                      <Separator />
                      <div>
                        <span className="text-muted-foreground block mb-1">Resolution Notes</span>
                        <p className="text-xs whitespace-pre-wrap">{caseData.resolutionNotes}</p>
                      </div>
                    </>
                  )}
                </CardContent>
              </Card>

              {/* One-click SOAR actions against the linked offense. The panel is
                  styled for the dark offense/alert consoles, so force the dark
                  variant scope here — this page is theme-aware and the panel is
                  otherwise illegible in light mode. caseId: the route writes the
                  outcome onto this case's timeline — it used to land in
                  soar_actions only, so the case said nothing had been tried. */}
              {caseData.offenseId && (
                <div className="dark">
                  <SoarActionsPanel offenseId={caseData.offenseId} caseId={caseData.id} alertTitle={caseData.title} />
                </div>
              )}

              {/* Evidence Panel */}
              <Card>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-base flex items-center gap-2">
                      <Paperclip className="h-4 w-4" />
                      Evidence
                      {evidence.length > 0 && (
                        <Badge variant="secondary" className="ml-1 text-xs">
                          {evidence.length}
                        </Badge>
                      )}
                    </CardTitle>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2"
                      aria-label="Add evidence"
                      onClick={() => setAddEvidenceOpen(true)}
                    >
                      <Plus className="h-4 w-4" />
                    </Button>
                  </div>
                </CardHeader>
                <CardContent>
                  {evidence.length === 0 ? (
                    <div className="text-center py-4 text-sm text-muted-foreground space-y-2">
                      <Paperclip className="h-6 w-6 mx-auto opacity-40" />
                      <p>No evidence yet.</p>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setAddEvidenceOpen(true)}
                      >
                        <Plus className="mr-1 h-4 w-4" />
                        Add Evidence
                      </Button>
                    </div>
                  ) : (
                    <div className="space-y-2 max-h-64 overflow-y-auto">
                      {evidence.map((ev) => (
                        <div
                          key={ev.id}
                          className="flex items-start gap-2 p-2 rounded border bg-muted/30 group"
                        >
                          <div className="mt-0.5 shrink-0">
                            {evidenceTypeIcon(ev.evidenceType)}
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="text-sm font-medium truncate">{ev.title}</p>
                            {ev.description && (
                              <p className="text-xs text-muted-foreground truncate">
                                {ev.description}
                              </p>
                            )}
                            {ev.source && (
                              <p className="text-xs text-muted-foreground">src: {ev.source}</p>
                            )}
                            {/* The captured value itself (log lines, an IP, a hash) —
                                previously write-only: stored but never rendered. */}
                            {ev.content && (
                              <details className="mt-1">
                                <summary className="text-xs text-blue-600 dark:text-blue-400 cursor-pointer select-none">
                                  view content
                                </summary>
                                <pre className="text-[11px] font-mono whitespace-pre-wrap break-all bg-muted/50 rounded p-1.5 mt-1 max-h-40 overflow-y-auto">
                                  {ev.content}
                                </pre>
                              </details>
                            )}
                          </div>
                          {ev.attachment && (
                            <a
                              href={`/api/cases/${caseData.id}/attachments/${ev.attachment.id}/download`}
                              className="text-muted-foreground hover:text-blue-500 shrink-0 mt-0.5"
                              aria-label={`Download ${ev.attachment.originalName}`}
                              title={`Download ${ev.attachment.originalName}${ev.attachment.fileSize ? ` (${(ev.attachment.fileSize / 1024).toFixed(1)} KB)` : ""}`}
                              download
                            >
                              <Download className="h-3.5 w-3.5" />
                            </a>
                          )}
                          <button
                            className="text-muted-foreground hover:text-red-500 opacity-0 group-hover:opacity-100 transition-opacity shrink-0 ml-1"
                            onClick={() => {
                              if (confirm(`Remove evidence "${ev.title}"?`)) {
                                deleteEvidenceMutation.mutate(ev.id);
                              }
                            }}
                            title="Remove evidence"
                          >
                            ×
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </div>
        </PageContainer>

        <AddEvidenceDialog
          open={addEvidenceOpen}
          onClose={() => setAddEvidenceOpen(false)}
          caseId={caseId}
          onAdded={() => {}}
        />

        <RunPlaybookDialog
          open={runPlaybookOpen}
          onClose={() => setRunPlaybookOpen(false)}
          caseData={caseData}
        />

        <ResolveCaseDialog
          open={resolveOpen}
          onClose={() => setResolveOpen(false)}
          pending={updateMutation.isPending}
          targetStatus={settleStatus}
          linkedOffense={caseData.offenseId ? (linkedOffense ?? { id: caseData.offenseId }) : null}
          onResolve={(disposition, resolutionNotes, settleOffense) => {
            updateMutation.mutate(
              { status: settleStatus, disposition, resolutionNotes, settleOffense },
              {
                onSuccess: (res: any) => {
                  setResolveOpen(false);
                  if (caseData.offenseId) {
                    void queryClient.invalidateQueries({ queryKey: [`/api/offenses/${caseData.offenseId}`] });
                    void queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
                    void queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"] });
                  }
                  if (res?.offenseSettled) {
                    toast({ title: `Linked offense marked ${String(res.offenseSettled.to).replace("_", " ")}` });
                  }
                },
              },
            );
          }}
        />

        <ShortcutsDialog
          open={shortcutsOpen}
          onClose={() => setShortcutsOpen(false)}
          shortcuts={CASE_SHORTCUTS}
        />

      <TuneDialog
        open={tuneOpen}
        onClose={() => setTuneOpen(false)}
        proposalsUrl={`/api/cases/${caseData?.id ?? ""}/tuning-proposals`}
        originLabel={`case ${String(caseData?.id ?? "").slice(0, 8)}`}
        originCaseId={caseData?.id}
      />
      </div>
    </RoleGuard>
  );
}
