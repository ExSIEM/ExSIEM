import { useState, useEffect } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useLocation } from "wouter";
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
import { useToast } from "@/hooks/use-toast";
import { apiJson, apiRequest } from "@/lib/queryClient";
import {
  Plus,
  Search,
  Clock,
  AlertTriangle,
  Loader2,
  FolderOpen,
  ExternalLink,
  UserCheck,
  XCircle,
  Filter,
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";

// ─── Types ────────────────────────────────────────────────────────────────────

interface Case {
  id: string;
  tenantId: string;
  title: string;
  description?: string;
  status: "open" | "in_progress" | "pending" | "resolved" | "closed";
  priority: "critical" | "high" | "medium" | "low";
  severity: "critical" | "high" | "medium" | "low";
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
}: {
  open: boolean;
  onClose: () => void;
  users: User[];
  onCreated: () => void;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [form, setForm] = useState<CreateCaseFormData>(defaultForm);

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
      slaDeadline: form.slaDeadline || undefined,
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
}: {
  open: boolean;
  onClose: () => void;
  selectedIds: string[];
  users: User[];
  onDone: () => void;
}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [action, setAction] = useState<"close" | "assign">("close");
  const [assignTo, setAssignTo] = useState("unassigned");
  const [loading, setLoading] = useState(false);

  const handleApply = async () => {
    setLoading(true);
    try {
      const updates =
        action === "close"
          ? { status: "closed" }
          : { assignedTo: (assignTo === "unassigned" || assignTo === "") ? null : assignTo };

      await Promise.all(
        selectedIds.map((id) => apiJson(`/api/cases/${id}`, "PATCH", updates)),
      );

      queryClient.invalidateQueries({ queryKey: ["/api/cases"] });
      queryClient.invalidateQueries({ queryKey: ["/api/cases/stats/summary"] });
      toast({ title: `Bulk ${action} applied to ${selectedIds.length} case(s)` });
      onDone();
      onClose();
    } catch (err: any) {
      toast({ title: "Bulk action failed", description: err?.message || 'Operation failed', variant: "destructive" });
    } finally {
      setLoading(false);
    }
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

// ─── Main Cases Page ──────────────────────────────────────────────────────────

export default function Cases() {
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [statusFilter, setStatusFilter] = useState("all");
  const [priorityFilter, setPriorityFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());

  // Debounce the search box so typing doesn't fire a request per keystroke.
  const [debouncedSearch, setDebouncedSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search.trim()), 350);
    return () => clearTimeout(t);
  }, [search]);

  // Server-side pagination: a tenant with thousands of cases pages through them
  // instead of receiving one capped slice with no way to reach the rest.
  const CASES_PAGE_SIZE = 25;
  const [casePage, setCasePage] = useState(0);
  useEffect(() => { setCasePage(0); }, [debouncedSearch, statusFilter, priorityFilter]);

  // Build query params
  const params = new URLSearchParams();
  if (statusFilter !== "all") params.set("status", statusFilter);
  if (priorityFilter !== "all") params.set("priority", priorityFilter);
  if (debouncedSearch) params.set("search", debouncedSearch);
  params.set("limit", String(CASES_PAGE_SIZE));
  params.set("offset", String(casePage * CASES_PAGE_SIZE));
  const queryStr = params.toString();

  const { data: casesResult, isLoading, isError: casesError } = useQuery<{ items: Case[]; total: number }>({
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
  const casesData = casesResult?.items ?? [];
  const totalCases = casesResult?.total ?? 0;
  const totalCasePages = Math.max(1, Math.ceil(totalCases / CASES_PAGE_SIZE));

  const { data: stats } = useQuery<CaseStats>({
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

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="min-h-screen bg-gray-50 dark:bg-gray-900">
        <SIEMNavigation title="Case Management" icon={FolderOpen} backTo="/" />

        <main className="container mx-auto px-4 py-6 space-y-6">
          {/* Stats bar */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <FolderOpen className="h-8 w-8 text-blue-500" />
                <div>
                  <p className="text-xs text-muted-foreground">Total Cases</p>
                  <p className="text-2xl font-bold">{stats?.total ?? 0}</p>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <AlertTriangle className="h-8 w-8 text-blue-400" />
                <div>
                  <p className="text-xs text-muted-foreground">Open</p>
                  <p className="text-2xl font-bold">{stats?.byStatus?.open ?? 0}</p>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <Loader2 className="h-8 w-8 text-purple-500" />
                <div>
                  <p className="text-xs text-muted-foreground">In Progress</p>
                  <p className="text-2xl font-bold">{stats?.byStatus?.in_progress ?? 0}</p>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <Clock className="h-8 w-8 text-red-500" />
                <div>
                  <p className="text-xs text-muted-foreground">SLA Breached</p>
                  <p className="text-2xl font-bold text-red-600">{stats?.slaBreached ?? 0}</p>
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
                  <Button size="sm" onClick={() => setCreateOpen(true)}>
                    <Plus className="mr-1 h-4 w-4" />
                    New Case
                  </Button>
                </div>
              </div>

              <div className="flex flex-col sm:flex-row gap-2 mt-2">
                <div className="relative flex-1">
                  <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search by ID, title, or description…"
                    className="pl-8"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                </div>

                <Select value={statusFilter} onValueChange={setStatusFilter}>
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
              </div>
            </CardHeader>

            <CardContent className="p-0">
              {casesError ? (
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
                        <TableHead className="w-28">ID</TableHead>
                        <TableHead>Title</TableHead>
                        <TableHead className="w-24">Priority</TableHead>
                        <TableHead className="w-28">Status</TableHead>
                        <TableHead className="w-32">Assigned To</TableHead>
                        <TableHead className="w-28">SLA</TableHead>
                        <TableHead className="w-24">Offense</TableHead>
                        <TableHead className="w-32">Created</TableHead>
                        <TableHead className="w-20">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {casesData.map((c) => (
                        <TableRow
                          key={c.id}
                          className="cursor-pointer hover:bg-muted/50"
                          onClick={() => setLocation(`/cases/${c.id}`)}
                        >
                          <TableCell onClick={(e) => e.stopPropagation()}>
                            <Checkbox
                              checked={selected.has(c.id)}
                              onCheckedChange={() => toggleSelect(c.id)}
                              aria-label={`Select case ${c.title}`}
                            />
                          </TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground">
                            {c.id.slice(0, 8)}…
                          </TableCell>
                          <TableCell>
                            <div className="font-medium">{c.title}</div>
                            {c.category && (
                              <div className="text-xs text-muted-foreground capitalize">
                                {c.category.replace(/_/g, " ")}
                              </div>
                            )}
                          </TableCell>
                          <TableCell>
                            <PriorityBadge priority={c.priority} />
                          </TableCell>
                          <TableCell>
                            <StatusBadge status={c.status} />
                          </TableCell>
                          <TableCell className="text-sm">
                            {userLabel(c.assignedTo)}
                          </TableCell>
                          <TableCell>
                            {c.slaDeadline ? (
                              <div className="flex items-center gap-1">
                                {c.slaBreached && (
                                  <Clock className="h-3.5 w-3.5 text-red-500 shrink-0" />
                                )}
                                <span
                                  className={`text-xs ${c.slaBreached ? "text-red-600 font-medium" : "text-muted-foreground"}`}
                                >
                                  {c.slaDeadline && !isNaN(new Date(c.slaDeadline).getTime()) ? new Date(c.slaDeadline).toLocaleDateString() : "—"}
                                </span>
                              </div>
                            ) : (
                              <span className="text-xs text-muted-foreground">—</span>
                            )}
                          </TableCell>
                          <TableCell>
                            {c.offenseId ? (
                              <span
                                className="font-mono text-xs text-blue-600 dark:text-blue-400 hover:underline"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setLocation(`/offenses`);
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
                            {c.createdAt && !isNaN(new Date(c.createdAt).getTime()) ? new Date(c.createdAt).toLocaleDateString() : "—"}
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
                    Showing {casePage * CASES_PAGE_SIZE + 1}–{Math.min((casePage + 1) * CASES_PAGE_SIZE, totalCases)} of {totalCases.toLocaleString()}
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
                      Page {casePage + 1} of {totalCasePages.toLocaleString()}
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
          onClose={() => setCreateOpen(false)}
          users={usersData}
          onCreated={() => setSelected(new Set())}
        />

        <BulkActionsDialog
          open={bulkOpen}
          onClose={() => setBulkOpen(false)}
          selectedIds={Array.from(selected)}
          users={usersData}
          onDone={() => setSelected(new Set())}
        />
      </div>
    </RoleGuard>
  );
}
