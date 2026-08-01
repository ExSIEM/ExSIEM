import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useParams, useLocation } from "wouter";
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
import { apiJson } from "@/lib/queryClient";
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
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";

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
}

interface CaseDetail {
  id: string;
  tenantId: string;
  title: string;
  description?: string;
  status: string;
  priority: string;
  severity: string;
  category?: string;
  assignedTo?: string;
  offenseId?: string;
  tags?: string[];
  slaDeadline?: string;
  slaBreached: boolean;
  resolutionNotes?: string;
  closedAt?: string;
  evidenceCount: number;
  activityCount: number;
  createdBy?: string;
  createdAt: string;
  updatedAt: string;
  activities: CaseActivity[];
  evidence: CaseEvidence[];
}

interface User {
  id: string;
  email?: string;
  firstName?: string;
  lastName?: string;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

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
    closed: "bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-300",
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
      return <StickyNote className="h-4 w-4 text-gray-500 dark:text-gray-400" />;
    default:
      return <FileText className="h-4 w-4 text-gray-400" />;
  }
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
      return <File className="h-4 w-4 text-gray-500 dark:text-gray-400" />;
    case "log_snippet":
      return <FileText className="h-4 w-4 text-green-500" />;
    case "artifact":
      return <Shield className="h-4 w-4 text-orange-500" />;
    default:
      return <StickyNote className="h-4 w-4 text-gray-400" />;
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
      <span>SLA: {remaining || (deadline && !isNaN(new Date(deadline).getTime()) ? new Date(deadline).toLocaleString() : "—")}</span>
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

  const mutation = useMutation({
    mutationFn: (data: typeof form) =>
      apiJson(`/api/cases/${caseId}/evidence`, "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      toast({ title: "Evidence added" });
      setForm({ evidenceType: "note", title: "", description: "", content: "", source: "" });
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
              if (!form.title.trim()) {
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

// ─── Case Detail Page ─────────────────────────────────────────────────────────

export default function CaseDetailPage() {
  const params = useParams<{ id: string }>();
  const caseId = params.id;
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [comment, setComment] = useState("");
  const [addEvidenceOpen, setAddEvidenceOpen] = useState(false);
  // The timeline arrives with up to 500 activities; rendering them all at once
  // makes a long-lived case's page jank. Newest-first, expand on demand.
  const [activitiesShown, setActivitiesShown] = useState(50);

  const { data: caseData, isLoading, isError } = useQuery<CaseDetail>({
    queryKey: [`/api/cases/${caseId}`],
    queryFn: () => apiJson<CaseDetail>(`/api/cases/${caseId}`),
    refetchInterval: 30000,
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

  const addCommentMutation = useMutation({
    mutationFn: (content: string) =>
      apiJson(`/api/cases/${caseId}/activities`, "POST", { content, activityType: "comment" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [`/api/cases/${caseId}`] });
      setComment("");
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

  const userLabel = (id?: string) => {
    if (!id) return "Unassigned";
    const u = usersData.find((x) => x.id === id);
    if (!u) return id.slice(0, 8) + "…";
    if (u.firstName && u.lastName) return `${u.firstName} ${u.lastName}`;
    return u.email ?? id;
  };

  if (isLoading) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Case Detail" icon={FolderOpen} backTo="/cases" />
        <div className="flex justify-center py-20">
          <Loader2 className="h-10 w-10 animate-spin text-muted-foreground" />
        </div>
      </div>
    );
  }

  if (isError || !caseData) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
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
  const evidence = caseData.evidence ?? [];

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Case Detail" icon={FolderOpen} backTo="/cases" />

        <main className="container mx-auto px-4 py-6 space-y-4">
          {/* Header */}
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-bold">{caseData.title}</h1>
                <PriorityBadge priority={caseData.priority} />
                <StatusBadge status={caseData.status} />
              </div>
              {caseData.description && (
                <p className="text-sm text-muted-foreground max-w-2xl">{caseData.description}</p>
              )}
              <SlaTimer deadline={caseData.slaDeadline} breached={caseData.slaBreached} />
            </div>
            <div className="text-xs text-muted-foreground shrink-0 text-right space-y-0.5">
              <div>Case ID: <span className="font-mono">{caseData.id.slice(0, 12)}…</span></div>
              <div>Created: {caseData.createdAt && !isNaN(new Date(caseData.createdAt).getTime()) ? new Date(caseData.createdAt).toLocaleString() : "—"}</div>
            </div>
          </div>

          {/* Two-column layout */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">

            {/* Left column: Timeline + Comment box (2/3) */}
            <div className="lg:col-span-2 space-y-4">
              {/* Timeline */}
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Clock className="h-4 w-4" />
                    Activity Timeline
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {activities.length === 0 ? (
                    <p className="text-sm text-muted-foreground text-center py-6">No activity yet.</p>
                  ) : (
                    <div className="space-y-3 max-h-[480px] overflow-y-auto pr-1">
                      {[...activities].reverse().slice(0, activitiesShown).map((a) => (
                        <div key={a.id} className="flex items-start gap-3">
                          <div className="mt-0.5 shrink-0">{activityIcon(a.activityType)}</div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="text-xs font-medium capitalize">
                                {a.activityType.replace(/_/g, " ")}
                              </span>
                              <span className="text-xs text-muted-foreground ml-auto shrink-0">
                                {a.createdAt && !isNaN(new Date(a.createdAt).getTime()) ? new Date(a.createdAt).toLocaleString() : "—"}
                              </span>
                            </div>
                            {a.content && (
                              <p className="text-sm mt-0.5 whitespace-pre-wrap">{a.content}</p>
                            )}
                            {a.oldValue != null && a.newValue != null && a.oldValue !== "" && (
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
                      {activities.length > activitiesShown && (
                        <Button
                          variant="outline"
                          size="sm"
                          className="w-full"
                          onClick={() => setActivitiesShown((n) => n + 100)}
                          data-testid="button-show-more-activities"
                        >
                          Show more ({activities.length - activitiesShown} older)
                        </Button>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Add Comment */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base flex items-center gap-2">
                    <MessageSquare className="h-4 w-4" />
                    Add Comment
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    <Textarea
                      placeholder="Write a comment or investigation note…"
                      value={comment}
                      onChange={(e) => setComment(e.target.value)}
                      rows={3}
                    />
                    <Button
                      size="sm"
                      disabled={!comment.trim() || addCommentMutation.isPending}
                      onClick={() => addCommentMutation.mutate(comment)}
                    >
                      {addCommentMutation.isPending && (
                        <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                      )}
                      Post Comment
                    </Button>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Right column: Info, Evidence, Quick Actions (1/3) */}
            <div className="space-y-4">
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
                  {caseData.offenseId && (
                    <>
                      <div className="flex justify-between items-center">
                        <span className="text-muted-foreground">Linked Offense</span>
                        <button
                          className="font-mono text-xs text-blue-600 dark:text-blue-400 hover:underline flex items-center gap-1"
                          onClick={() => setLocation("/offenses")}
                        >
                          <ExternalLink className="h-3 w-3" />
                          {caseData.offenseId.slice(0, 8)}…
                        </button>
                      </div>
                      <Separator />
                    </>
                  )}
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Created</span>
                    <span>{caseData.createdAt && !isNaN(new Date(caseData.createdAt).getTime()) ? new Date(caseData.createdAt).toLocaleDateString() : "—"}</span>
                  </div>
                  {caseData.closedAt && (
                    <>
                      <Separator />
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Closed</span>
                        <span>{!isNaN(new Date(caseData.closedAt).getTime()) ? new Date(caseData.closedAt).toLocaleDateString() : "—"}</span>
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

              {/* Quick Actions */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base flex items-center gap-2">
                    <RefreshCw className="h-4 w-4" />
                    Quick Actions
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="space-y-1">
                    <Label className="text-xs">Change Status</Label>
                    <Select
                      value={caseData.status}
                      onValueChange={(v) => updateMutation.mutate({ status: v })}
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
                      onClick={() => updateMutation.mutate({ status: "resolved" })}
                      disabled={updateMutation.isPending}
                    >
                      <CheckCircle className="mr-2 h-4 w-4" />
                      Mark Resolved
                    </Button>
                  )}
                </CardContent>
              </Card>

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
                          </div>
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
        </main>

        <AddEvidenceDialog
          open={addEvidenceOpen}
          onClose={() => setAddEvidenceOpen(false)}
          caseId={caseId}
          onAdded={() => {}}
        />
      </div>
    </RoleGuard>
  );
}
