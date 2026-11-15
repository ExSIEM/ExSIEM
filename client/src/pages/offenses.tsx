import { useState, useEffect, useRef, useCallback, useMemo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Checkbox } from "@/components/ui/checkbox";
import { useToast } from "@/hooks/use-toast";
import { copyText } from "@/lib/copyText";
import { useWebSocket } from "@/hooks/use-websocket";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { coalesce } from "@/lib/coalesce";
import { 
  AlertTriangle, 
  Plus, 
  Search, 
  Clock, 
  Shield,
  Eye,
  CheckCircle,
  AlertCircle,
  Loader2,
  UserPlus,
  ListChecks,
  ShieldAlert,
  ChevronDown
} from "lucide-react";
import { Link, useSearch, useLocation } from "wouter";
import { useQueueCursor } from "@/hooks/use-queue-cursor";
import { useAuth } from "@/hooks/useAuth";
import { ShortcutsDialog, type Shortcut } from "@/components/ShortcutsDialog";
import { SoarActionsPanel } from "@/components/SoarActionsPanel";
import { OffenseKillChain } from "@/components/OffenseKillChain";
import { decodeQueueState, encodeQueueState, syncQueueUrl, OFFENSE_QUEUE_SPEC } from "@/lib/queueUrlState";
import { quickActionParam } from "@/lib/quickActions";
import { EmbeddableHeader } from "@/components/layout/Embeddable";
import { PageContainer } from "@/components/layout/PageContainer";
import { formatDateTime, formatNumber } from "@/lib/clock";
import { TenantBadge, TenantFacet } from "@/components/TenantScopeControls";
import { useAggregatedView } from "@/lib/tenantScope";

interface Offense {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  category: string;
  source: string;
  assignedTo?: string;
  riskScore: number;
  impactAssessment?: string;
  responseActions?: string[];
  iocCount: number;
  logCount: number;
  artifactCount: number;
  relatedOffenses?: string[];
  mispTags?: string[];
  tenantId?: string;
  /** The tenant's name — present on every row of the aggregated view (tenant hierarchy, phase 3). */
  tenantName?: string;
  createdBy?: string;
  firstSeen: string;
  lastUpdated: string;
  resolvedAt?: string;
  createdAt: string;
}

// The detail modal's Timeline tab (UnifiedTimeline: alerts, BLADE anomalies,
// IOC matches and logs on one pane, with an entity-dossier pivot) is gone with
// the modal. The offense page has its own Attack Timeline and Contributing
// Alerts; nothing here replaced it one-for-one — see the commit message.

// The case queue taught these; the offense queue answers the same ones. The
// help sheet is rendered from this list, and tests/offense-queue-keys.test.ts
// derives the keys the handler handles from its switch and demands they match.
const OFFENSE_QUEUE_SHORTCUTS: ReadonlyArray<Shortcut> = [
  ["j / ↓", "Move down the queue"],
  ["k / ↑", "Move up the queue"],
  ["Enter", "Open the offense under the cursor — its page, where a i r s t c u work"],
  ["a", "Assign the offense under the cursor to me"],
  ["i", "Acknowledge the offense under the cursor (mark investigating)"],
  ["x", "Select the offense under the cursor (for bulk actions)"],
  ["/", "Jump to search"],
  ["Esc", "Clear the cursor and the selection"],
  ["?", "This list"],
];

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function OffensesPage({ embedded = false }: { embedded?: boolean } = {}) {
  // The view lives in the URL (see cases.tsx): read once on mount, written
  // on every change, replacing the history entry rather than pushing one.
  const searchString = useSearch();
  // `?new=1` is the phone dashboard's Create Offense: open the dialog, not
  // just the list. The URL sync below rewrites the query, so a reload does not reopen it.
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(() => quickActionParam(searchString, "new") === "1");
  const [initialView] = useState(() => decodeQueueState(searchString, OFFENSE_QUEUE_SPEC));
  const [searchQuery, setSearchQuery] = useState(initialView.q);
  const [statusFilter, setStatusFilter] = useState(initialView.status);
  const [severityFilter, setSeverityFilter] = useState(initialView.severity);
  // The aggregated view (tenant hierarchy, phase 3): one tenant of the set, or all of it ("").
  const [tenantFilter, setTenantFilter] = useState("");
  const { on: aggregated } = useAggregatedView();
  const scopeTenant = aggregated ? tenantFilter : "";
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // ── Working more than one offense at a time ─────────────────────────────
  // /api/offenses/bulk/acknowledge, /bulk/close and /bulk/update have existed,
  // tenant-scoped and MTTR-correct, with NO client caller at all — the alerts
  // page got its bulk bar and this one never did. So a night of the same noisy
  // detector had to be worked one row at a time, or not at all, which is how a
  // queue stops being a queue.
  const [selectedOffenseIds, setSelectedOffenseIds] = useState<Set<string>>(new Set());
  // One row's inline response panel at a time: Respond mounts SoarActionsPanel +
  // the kill chain for that offense, so an analyst contains and sees the attack
  // progression from the queue without opening the detail page. Single-open so a
  // kill chain is fetched only when its row is opened, never for the whole page.
  const [respondId, setRespondId] = useState<string | null>(null);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const rowRefs = useRef<Array<HTMLDivElement | null>>([]);
  const searchRef = useRef<HTMLInputElement | null>(null);
  const [, setLocation] = useLocation();
  const { user } = useAuth();
  const myUserId: string | undefined = (user as any)?.id ?? (user as any)?.claims?.sub ?? undefined;
  const clearSelection = () => setSelectedOffenseIds(new Set());
  const toggleOffense = (id: string) => {
    setSelectedOffenseIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const { data: assignableUsers = [] as Array<{ id: string; firstName?: string | null; lastName?: string | null; email?: string | null }> } =
    useQuery<Array<{ id: string; firstName?: string | null; lastName?: string | null; email?: string | null }>>({
      queryKey: ["/api/users/assignable"],
      staleTime: 300_000,
    });

  const afterBulk = (verb: string) => (data: any) => {
    toast({
      title: `${verb} ${data?.updated ?? selectedOffenseIds.size} offense${(data?.updated ?? selectedOffenseIds.size) === 1 ? "" : "s"}`,
      // The server refuses to reopen what is already closed or a false
      // positive, so "selected" and "changed" can legitimately differ. Say the
      // number it actually changed rather than the number you clicked.
      description: (data?.updated ?? 0) < selectedOffenseIds.size
        ? `${selectedOffenseIds.size - (data?.updated ?? 0)} were already in a state this does not reopen.`
        : undefined,
    });
    clearSelection();
    void queryClient.invalidateQueries({ queryKey: ["/api/offenses"], exact: false });
    void queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"], exact: false });
  };
  const bulkFailed = (what: string) => (e: any) =>
    toast({ title: `Bulk ${what} failed`, description: e?.message || "Operation failed", variant: "destructive" });

  const bulkAcknowledge = useMutation({
    mutationFn: () => apiJson<any>("/api/offenses/bulk/acknowledge", "POST", { offenseIds: [...selectedOffenseIds] }),
    onSuccess: afterBulk("Acknowledged"), onError: bulkFailed("acknowledge"),
  });
  const bulkClose = useMutation({
    mutationFn: () => apiJson<any>("/api/offenses/bulk/close", "POST", { offenseIds: [...selectedOffenseIds] }),
    onSuccess: afterBulk("Closed"), onError: bulkFailed("close"),
  });
  const bulkAssign = useMutation({
    mutationFn: (assignedTo: string) =>
      apiJson<any>("/api/offenses/bulk/update", "POST", { offenseIds: [...selectedOffenseIds], assignedTo }),
    onSuccess: afterBulk("Assigned"), onError: bulkFailed("assign"),
  });
  const { subscribe } = useWebSocket();

  // Subscribe to real-time offense + attack chain events. Coalesced so an
  // event burst (correlation engine catching up, mass rule match) doesn't fire
  // a refetch + toast per event.
  useEffect(() => {
    const lastOffense = { current: null as any };
    const flushOffenses = coalesce((n) => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"] });
      const d = lastOffense.current;
      toast({
        title: n === 1 ? `New Offense: ${d?.title || "Offense"}` : `${n} new offenses`,
        description: n === 1 ? `Severity: ${d?.severity || "unknown"}` : undefined,
      });
    }, 3000);
    const lastChain = { current: null as any };
    const flushChains = coalesce((n) => {
      queryClient.invalidateQueries({ queryKey: ["/api/attack-paths"] });
      const d = lastChain.current;
      toast({
        title: n === 1 ? "Attack Chain Discovered" : `${n} attack chains discovered`,
        description: n === 1 ? `${d?.events || 0} events, root cause: ${d?.rootCause || "unknown"}` : undefined,
      });
    }, 3000);
    const unsubOffense = subscribe("offense_created", (data: any) => { lastOffense.current = data; flushOffenses(); });
    const unsubChain = subscribe("attack_chain_discovered", (data: any) => { lastChain.current = data; flushChains(); });
    return () => { unsubOffense(); unsubChain(); flushOffenses.cancel(); flushChains.cancel(); };
  }, [subscribe, queryClient, toast]);

  // New offense form state
  const [newOffense, setNewOffense] = useState({
    title: "",
    description: "",
    severity: "medium",
    category: "",
    source: "",
    impactAssessment: "",
  });

  // Server-side paginated + filtered offenses so a tenant with thousands of
  // active offenses pages through them instead of loading (and truncating at) a
  // single 500-row slice. Search/status/severity are applied server-side, so the
  // page controls and totals stay correct across the whole filtered set.
  const OFFENSES_PAGE_SIZE = 25;
  const [offensePage, setOffensePage] = useState(initialView.page);
  const [debouncedSearch, setDebouncedSearch] = useState(initialView.q);
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchQuery), 350);
    return () => clearTimeout(t);
  }, [searchQuery]);
  // Any filter change returns to the first page (otherwise you can land on an
  // out-of-range page with no rows).
  // A filter change starts at page one — but not the mount run, whose values
  // ARE the URL's, including the page Back just restored.
  const viewSeen = useRef(false);
  useEffect(() => {
    if (!viewSeen.current) { viewSeen.current = true; return; }
    setOffensePage(0);
  }, [debouncedSearch, statusFilter, severityFilter]);
  // The selection refers to the rows on screen — the label says "on this
  // page". A page or filter change used to keep it, so a bulk action then
  // silently hit offenses the analyst could no longer see. (cases.tsx clears
  // its selection the same way.)
  useEffect(() => { setSelectedOffenseIds(new Set()); }, [offensePage, debouncedSearch, statusFilter, severityFilter]);
  useEffect(() => {
    syncQueueUrl(encodeQueueState(
      { q: searchQuery, status: statusFilter, severity: severityFilter, page: offensePage },
      OFFENSE_QUEUE_SPEC,
    ));
  }, [searchQuery, statusFilter, severityFilter, offensePage]);

  const { data: offensesPage, isLoading, isError: offensesError } = useQuery<{ items: Offense[]; total: number }>({
    queryKey: ["/api/offenses", "page", statusFilter, severityFilter, debouncedSearch, offensePage, scopeTenant],
    queryFn: async () => {
      const params = new URLSearchParams();
      // The offenses page is active-only; "all" means "all active statuses".
      params.set("status", statusFilter === "all" ? "active" : statusFilter);
      if (severityFilter !== "all") params.set("severity", severityFilter);
      if (debouncedSearch) params.set("search", debouncedSearch);
      if (scopeTenant) params.set("scopeTenant", scopeTenant); // one tenant of the aggregated set
      params.set("limit", String(OFFENSES_PAGE_SIZE));
      params.set("offset", String(offensePage * OFFENSES_PAGE_SIZE));
      const res = await apiRequest(`/api/offenses?${params.toString()}`, "GET");
      const items = await res.json();
      const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
      return {
        items: Array.isArray(items) ? items : [],
        total: Number.isFinite(total) ? total : (Array.isArray(items) ? items.length : 0),
      };
    },
    refetchInterval: 30000,  // Auto-refresh every 30s
    placeholderData: (prev) => prev, // keep the current page visible while the next loads
  });
  const offenses = offensesPage?.items ?? [];
  // Which row the keyboard is on: the offense's ID, read back as an index
  // into the list as it is NOW. -1 = nothing focused yet, so the first `j`
  // lands on the top. The queue orders by lastUpdated, so `i` on a row moved
  // it to the top and a plain index was left on whatever slid into its slot.
  const offenseIds = useMemo(() => offenses.map((o) => o.id), [offenses]);
  const { cursor, setCursor } = useQueueCursor(offenseIds);
  const totalOffenses = offensesPage?.total ?? 0;
  const totalOffensePages = Math.max(1, Math.ceil(totalOffenses / OFFENSES_PAGE_SIZE));

  // Stat cards read server-computed counts so they're correct across ALL offenses,
  // not just the (capped) list page loaded for the table below.
  const { data: offenseCounts } = useQuery<{
    totalArtifacts?: number;
    byStatus?: { open: number; investigating: number; resolved: number; closed: number };
    /** The aggregated view's per-tenant open counts (the tenant facet's numbers). */
    byTenant?: Array<{ tenantId: string; tenantName: string; total: number; open: number }>;
  }>({
    queryKey: ["/api/offenses/counts"],
    refetchInterval: 30000,
    retry: false,
  });

  // The detail modal that used to live here — timeline, kill chain, overview,
  // artifacts, logs, notes, AI summary, causality chain, three more dialogs —
  // is gone. The row (and Enter, and the queue's own Investigate button) all
  // open the offense's PAGE now, which carries every capability that was worth
  // keeping: status and severity controls, Add Artifact, the live kill chain,
  // the case activity feed, both AI investigation panels, forensic export.
  // The one piece intentionally NOT ported is the old "Link Logs" dialog: it
  // never called an API — it was static instructions for a manual process —
  // so nothing was lost by removing it.

  const createOffenseMutation = useMutation({
    mutationFn: async (offenseData: any) => {
      return apiJson("/api/offenses", "POST", offenseData);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"] });
      queryClient.invalidateQueries({ queryKey: ["/api/system-status"] });
      queryClient.invalidateQueries({ queryKey: ["/api/dashboard-stats"] });
      setIsCreateModalOpen(false);
      setNewOffense({
        title: "",
        description: "",
        severity: "medium",
        category: "",
        source: "",
        impactAssessment: "",
      });
      toast({
        title: "Offense Created",
        description: "New offense has been created successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Create Offense",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },  });

  const updateOffenseMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/offenses/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"] });
      queryClient.invalidateQueries({ queryKey: ["/api/system-status"] });
      queryClient.invalidateQueries({ queryKey: ["/api/dashboard-stats"] });
      toast({
        title: "Offense Updated",
        description: "Offense has been updated successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Update Offense",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },  });

  // Filtering + the active-only scope now happen server-side (see the query
  // above), so this is just the current page of rows.
  const filteredOffenses = offenses;

  const getSeverityColor = (severity: string) => {
    switch ((severity || 'unknown').toLowerCase()) {
      case "critical": return "text-red-600 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900";
      case "high": return "text-orange-600 dark:text-orange-400 bg-orange-50 dark:bg-orange-950/40 border-orange-200 dark:border-orange-900";
      case "medium": return "text-yellow-600 dark:text-yellow-400 bg-yellow-50 dark:bg-yellow-950/40 border-yellow-200 dark:border-yellow-900";
      case "low": return "text-green-600 dark:text-green-400 bg-green-50 dark:bg-green-950/40 border-green-200 dark:border-green-900";
      default: return "text-muted-foreground bg-muted border-border";
    }  };

  const getStatusColor = (status: string) => {
    switch ((status || 'unknown').toLowerCase()) {
      case "open": return "text-red-600 bg-red-50";
      case "investigating": return "text-blue-600 bg-blue-50";
      case "resolved": return "text-green-600 bg-green-50";
      case "closed": return "text-gray-600 bg-gray-50";
      case "false_positive": return "text-purple-600 bg-purple-50";
      default: return "text-gray-600 bg-gray-50";
    }  };

  const formatTimestamp = (timestamp: string) => formatDateTime(timestamp);

  const handleCreateOffense = () => {
    if (!newOffense.title || !newOffense.description || !newOffense.category) {
      toast({
        title: "Missing Information",
        description: "Please fill in all required fields",
        variant: "destructive",
      });
      return;
    }

    createOffenseMutation.mutate(newOffense);
  };

  const handleStatusChange = (offenseId: string, newStatus: string) => {
    updateOffenseMutation.mutate({
      id: offenseId,
      data: {
        status: newStatus,
        resolvedAt: newStatus === "resolved" || newStatus === "closed" ? new Date().toISOString() : null
      }
    });
  };

  // The cursor means nothing once the rows under it change: a new page, a new
  // filter, a new search. -1 again, so the next `j` starts from the top.
  useEffect(() => { setCursor(-1); }, [offensePage, debouncedSearch, statusFilter, severityFilter]);
  useEffect(() => {
    if (cursor < 0) return;
    rowRefs.current[cursor]?.scrollIntoView({ block: "nearest" });
  }, [cursor]);

  const openCursor = useCallback((idx: number) => {
    const o = offenses[idx];
    if (o) setLocation(`/offenses/${o.id}`);
  }, [offenses, setLocation]);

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
      if (isCreateModalOpen || shortcutsOpen) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      const last = offenses.length - 1;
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
        case "a": {
          if (cursor < 0) return;
          e.preventDefault();
          const o = offenses[cursor];
          if (!o || !myUserId) return;
          if (o.status === "closed" || o.status === "false_positive") {
            toast({ title: "Frozen", description: `${o.title} is ${o.status.replace("_", " ")} — the server will not change it.` });
            return;
          }
          if (o.assignedTo === myUserId) { toast({ title: "Already yours", description: o.title }); return; }
          updateOffenseMutation.mutate({ id: o.id, data: { assignedTo: myUserId } });
          return;
        }
        case "i": {
          if (cursor < 0) return;
          e.preventDefault();
          const o = offenses[cursor];
          if (!o) return;
          if (o.status === "closed" || o.status === "false_positive") {
            toast({ title: "Frozen", description: `${o.title} is ${o.status.replace("_", " ")} — the server will not change it.` });
            return;
          }
          if (o.status !== "investigating") handleStatusChange(o.id, "investigating");
          return;
        }
        case "x": {
          if (cursor < 0) return;
          e.preventDefault();
          const o = offenses[cursor];
          if (o) toggleOffense(o.id);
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
          setSelectedOffenseIds(new Set());
          return;
        default:
      }
    };
    // Capture phase: see the matching comment in cases.tsx — GlobalSearch's
    // own "/" listener is on window in the default bubble phase, and a
    // capture-phase listener on the same target always runs first.
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [offenses, cursor, myUserId, isCreateModalOpen, shortcutsOpen, openCursor, updateOffenseMutation, toast]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-muted-foreground">Loading offenses...</p>
        </div>
      </div>
    );
  }

  if (offensesError) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="text-center">
          <p className="text-red-500 text-lg">Failed to load offenses. Please refresh the page.</p>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="bg-background">
        {/* Header */}
        <EmbeddableHeader embedded={embedded}
          title="Security Offenses" 
          icon={AlertTriangle}
          backTo="/"
        >
          <Button onClick={() => setIsCreateModalOpen(true)} data-testid="button-create-offense">
            <Plus className="h-4 w-4 mr-2" />
            Create Offense
          </Button>
        </EmbeddableHeader>

        <PageContainer>
          {/* Search and Filters */}
          <Card className="mb-6">
            <CardContent className="p-6">
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="md:col-span-2">
                  <div className="relative">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <Input
                      ref={searchRef}
                      placeholder="Search by ID, title, description, or category…"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="pl-10"
                    />
                  </div>
                </div>
                <div>
                  <Select value={statusFilter} onValueChange={setStatusFilter}>
                    <SelectTrigger>
                      <SelectValue placeholder="Status" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Active</SelectItem>
                      <SelectItem value="open">Open</SelectItem>
                      <SelectItem value="investigating">Investigating</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Select value={severityFilter} onValueChange={setSeverityFilter}>
                    <SelectTrigger>
                      <SelectValue placeholder="Severity" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Severities</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="low">Low</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                {/* The tenant facet of the aggregated view (tenant hierarchy, phase 3): renders only there. */}
                <TenantFacet
                  value={tenantFilter}
                  onChange={(v) => { setTenantFilter(v); setOffensePage(0); }}
                  counts={Object.fromEntries((offenseCounts?.byTenant ?? []).map((t) => [t.tenantId, t.open]))}
                  testId="select-offense-tenant"
                />
              </div>
            </CardContent>
          </Card>

          {/* Statistics Cards */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center">
                  <div className="p-2 bg-red-100 rounded-lg">
                    <AlertTriangle className="h-6 w-6 text-red-600" />
                  </div>
                  <div className="ml-4">
                    <p className="text-2xl font-bold">
                      {offenseCounts?.byStatus?.open ?? (Array.isArray(offenses) ? offenses : []).filter((o: Offense) => o.status === "open").length}
                    </p>
                    <p className="text-sm text-muted-foreground">Open Offenses</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center">
                  <div className="p-2 bg-orange-100 rounded-lg">
                    <Shield className="h-6 w-6 text-orange-600" />
                  </div>
                  <div className="ml-4">
                    <p className="text-2xl font-bold">
                      {offenseCounts?.totalArtifacts ?? (Array.isArray(offenses) ? offenses : []).reduce((sum: number, o: Offense) => sum + (o.artifactCount || 0), 0)}
                    </p>
                    <p className="text-sm text-muted-foreground">Artifacts</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center">
                  <div className="p-2 bg-blue-100 rounded-lg">
                    <Eye className="h-6 w-6 text-blue-600" />
                  </div>
                  <div className="ml-4">
                    <p className="text-2xl font-bold">
                      {offenseCounts?.byStatus?.investigating ?? (Array.isArray(offenses) ? offenses : []).filter((o: Offense) => o.status === "investigating").length}
                    </p>
                    <p className="text-sm text-muted-foreground">Investigating</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center">
                  <div className="p-2 bg-green-100 rounded-lg">
                    <CheckCircle className="h-6 w-6 text-green-600" />
                  </div>
                  <div className="ml-4">
                    <p className="text-2xl font-bold">
                      {offenseCounts?.byStatus ? (offenseCounts.byStatus.resolved + offenseCounts.byStatus.closed) : (Array.isArray(offenses) ? offenses : []).filter((o: Offense) => o.status === "resolved" || o.status === "closed").length}
                    </p>
                    <p className="text-sm text-muted-foreground">Resolved</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Offenses Table */}
          <Card>
            <CardHeader>
              <CardTitle>Active Offenses ({formatNumber(totalOffenses)})</CardTitle>
              <CardDescription>
                Security incidents and threat detections requiring analyst attention
              </CardDescription>
            </CardHeader>
            <CardContent>
              {/* Select-all covers THIS PAGE, and says so: the list is paged
                  server-side, so "all" cannot honestly mean the whole estate. */}
              {filteredOffenses.length > 0 && (
                <div className="flex items-center gap-2 pb-3 text-sm">
                  <Checkbox
                    checked={selectedOffenseIds.size > 0 && filteredOffenses.every((o: Offense) => selectedOffenseIds.has(o.id))}
                    onCheckedChange={(v) =>
                      setSelectedOffenseIds(v ? new Set(filteredOffenses.map((o: Offense) => o.id)) : new Set())}
                    aria-label="Select every offense on this page"
                    data-testid="checkbox-select-all-offenses"
                  />
                  <span className="text-muted-foreground">
                    {selectedOffenseIds.size > 0
                      ? `${selectedOffenseIds.size} selected on this page`
                      : `Select all ${filteredOffenses.length} on this page`}
                  </span>
                </div>
              )}

              {selectedOffenseIds.size > 0 && (
                <div className="flex flex-wrap items-center gap-2 mb-4 p-3 rounded-lg border bg-muted/50" data-testid="bar-offense-bulk-actions">
                  <ListChecks className="h-4 w-4 text-muted-foreground" />
                  <span className="text-sm font-medium">{selectedOffenseIds.size} offense{selectedOffenseIds.size === 1 ? "" : "s"}</span>
                  <Button
                    size="sm" variant="outline" data-testid="button-bulk-acknowledge"
                    disabled={bulkAcknowledge.isPending}
                    onClick={() => bulkAcknowledge.mutate()}
                    title="Move these to investigating — the state that says somebody has them"
                  >
                    {bulkAcknowledge.isPending ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <Eye className="h-3 w-3 mr-1" />}
                    Acknowledge
                  </Button>
                  <Button
                    size="sm" variant="outline" data-testid="button-bulk-close"
                    disabled={bulkClose.isPending}
                    onClick={() => { if (confirm(`Close ${selectedOffenseIds.size} offense${selectedOffenseIds.size === 1 ? "" : "s"}? Closed offenses cannot be reopened.`)) bulkClose.mutate(); }}
                    title="Close them. Each keeps its FIRST resolution time, so MTTR is not inflated by the close"
                  >
                    {bulkClose.isPending ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <CheckCircle className="h-3 w-3 mr-1" />}
                    Close
                  </Button>
                  <Select onValueChange={(v) => bulkAssign.mutate(v)} disabled={bulkAssign.isPending}>
                    <SelectTrigger className="h-8 w-[170px] text-xs" data-testid="select-bulk-assign" aria-label="Assign the selected offenses to an analyst">
                      {bulkAssign.isPending ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <UserPlus className="h-3 w-3 mr-1 shrink-0" />}
                      <SelectValue placeholder="Assign to…" />
                    </SelectTrigger>
                    <SelectContent>
                      {assignableUsers.map((u) => (
                        <SelectItem key={u.id} value={u.id}>
                          {u.firstName && u.lastName ? `${u.firstName} ${u.lastName}` : u.email ?? u.id}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button size="sm" variant="ghost" onClick={clearSelection} data-testid="button-bulk-clear">Clear</Button>
                </div>
              )}

              <div className="space-y-4">
                {filteredOffenses.map((offense: Offense, idx: number) => (
                  <div
                    key={offense.id}
                    ref={(el) => { rowRefs.current[idx] = el; }}
                    data-cursor={idx === cursor ? "true" : undefined}
                    className={`border rounded-lg p-4 hover:bg-muted cursor-pointer transition-colors${idx === cursor ? " ring-2 ring-primary bg-muted/60" : ""}`}
                    onClick={() => { setCursor(idx); openCursor(idx); }}
                  >
                    <div className="flex items-start justify-between">
                      {/* The checkbox must not open the row it is sitting on. */}
                      <div className="pr-3 pt-1" onClick={(e) => e.stopPropagation()}>
                        <Checkbox
                          checked={selectedOffenseIds.has(offense.id)}
                          onCheckedChange={() => toggleOffense(offense.id)}
                          aria-label={`Select offense ${offense.title}`}
                          data-testid={`checkbox-offense-${offense.id}`}
                        />
                      </div>
                      <div className="flex-1">
                        <div className="flex items-center gap-3 mb-2">
                          <h3 className="font-semibold text-lg">{offense.title}</h3>
                          {offense.id && (
                            <span
                              className="font-mono text-xs px-1.5 py-0.5 rounded bg-muted text-muted-foreground"
                              title={`Offense ID: ${offense.id}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                void copyText(String(offense.id)).then((copied) => toast(copied
                                  ? { title: "Offense ID copied" }
                                  : { title: "Copy failed", description: "Clipboard unavailable on this origin — copy the ID manually.", variant: "destructive" }));
                              }}
                            >
                              #{String(offense.id).slice(0, 8)}
                            </span>
                          )}
                          <TenantBadge tenantId={offense.tenantId} tenantName={offense.tenantName} />
                          <Badge
                            variant="outline"
                            className={getSeverityColor(offense.severity)}
                          >
                            {(offense.severity || 'unknown').toUpperCase()}
                          </Badge>
                          <Badge
                            variant="outline"
                            className={getStatusColor(offense.status)}
                          >
                            {(offense.status || 'unknown').replace("_", " ").toUpperCase()}
                          </Badge>
                        </div>
                      
                        <p className="text-sm text-muted-foreground mb-3">
                          {offense.description}
                        </p>
                      
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                          <div>
                            <span className="font-medium">Category:</span> {offense.category}
                          </div>
                          <div>
                            <span className="font-medium">Risk Score:</span> {offense.riskScore}/100
                          </div>
                          <div>
                            <span className="font-medium">Logs:</span> {offense.logCount}
                          </div>
                          <div>
                            <span className="font-medium">Artifacts:</span> {offense.artifactCount}
                          </div>
                        </div>
                      
                        <div className="flex items-center gap-4 mt-3 text-sm text-muted-foreground">
                          <div className="flex items-center gap-1">
                            <Clock className="h-3 w-3" />
                            Created: {formatTimestamp(offense.createdAt)}
                          </div>
                          <div className="flex items-center gap-1">
                            <Clock className="h-3 w-3" />
                            Updated: {formatTimestamp(offense.lastUpdated)}
                          </div>
                        </div>
                      </div>
                    
                      <div className="flex items-center gap-2 ml-4">
                        <div className="text-right">
                          <div className="text-2xl font-bold">{offense.riskScore}</div>
                          <div className="text-xs text-muted-foreground">Risk Score</div>
                        </div>
                      
                        <div className="flex flex-col gap-1">
                          <Button
                            variant="outline"
                            size="sm"
                            aria-label={`Change status (currently ${offense.status}) of ${offense.title}`}
                            title={offense.status === "open" ? "Mark investigating" : offense.status === "investigating" ? "Mark resolved" : "Reopen"}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleStatusChange(offense.id,
                                offense.status === "open" ? "investigating" :
                                offense.status === "investigating" ? "resolved" : "open"
                              );
                            }}
                          >
                            {offense.status === "open" ? <Eye className="h-3 w-3" /> :
                             offense.status === "investigating" ? <CheckCircle className="h-3 w-3" /> :
                             <AlertCircle className="h-3 w-3" />}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            className="text-xs px-2 gap-1"
                            aria-expanded={respondId === offense.id}
                            aria-label={`Respond to ${offense.title}`}
                            title="Contain from the queue: SOAR actions and the attack progression, without leaving this page"
                            data-testid={`button-respond-${offense.id}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              setRespondId((cur) => (cur === offense.id ? null : offense.id));
                            }}
                          >
                            <ShieldAlert className="h-3 w-3" />
                            Respond
                            <ChevronDown className={`h-3 w-3 transition-transform ${respondId === offense.id ? "rotate-180" : ""}`} />
                          </Button>
                          <Link href={`/offenses/${offense.id}`}>
                            <Button
                              variant="default"
                              size="sm"
                              onClick={(e) => e.stopPropagation()}
                              className="text-xs px-2"
                            >
                              Investigate
                            </Button>
                          </Link>
                        </div>
                      </div>
                    </div>

                    {respondId === offense.id && (
                      <div
                        className="mt-4 pt-4 border-t space-y-4"
                        onClick={(e) => e.stopPropagation()}
                        data-testid={`respond-panel-${offense.id}`}
                      >
                        <OffenseKillChain offenseId={offense.id} />
                        <SoarActionsPanel offenseId={offense.id} />
                      </div>
                    )}
                  </div>
                ))}
              
                {filteredOffenses.length === 0 && (
                  <div className="text-center py-12">
                    <AlertTriangle className="mx-auto h-12 w-12 text-muted-foreground mb-4" />
                    <h3 className="text-lg font-medium text-foreground mb-2">
                      No Offenses Found
                    </h3>
                    <p className="text-gray-600 dark:text-gray-300 max-w-md mx-auto">
                      {searchQuery || statusFilter !== "all" || severityFilter !== "all"
                        ? "No offenses match your current filters."
                        : "Offenses are auto-created when correlation rules match, when an alert exceeds the auto-offense threshold (configurable per tenant), or when an analyst creates one manually. Ingest some logs and enable rules to see them appear here."}
                    </p>
                  </div>
                )}
              </div>

              {/* Pagination — page through the full filtered set instead of
                  loading it all (thousands of offenses stay responsive). */}
              {totalOffenses > 0 && (
                <div className="flex items-center justify-between border-t border-border pt-4 mt-4">
                  <p className="text-sm text-muted-foreground">
                    Showing {offensePage * OFFENSES_PAGE_SIZE + 1}–{Math.min((offensePage + 1) * OFFENSES_PAGE_SIZE, totalOffenses)} of {formatNumber(totalOffenses)}
                  </p>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={offensePage === 0 || isLoading}
                      onClick={() => setOffensePage((p) => Math.max(0, p - 1))}
                    >
                      Previous
                    </Button>
                    <span className="text-sm text-muted-foreground">
                      Page {offensePage + 1} of {formatNumber(totalOffensePages)}
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={offensePage + 1 >= totalOffensePages || isLoading}
                      onClick={() => setOffensePage((p) => p + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Create Offense Modal */}
          <Dialog open={isCreateModalOpen} onOpenChange={setIsCreateModalOpen}>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>Create New Offense</DialogTitle>
              </DialogHeader>
              <div className="space-y-4">
                <div>
                  <label className="text-sm font-medium">Title *</label>
                  <Input
                    value={newOffense.title}
                    onChange={(e) => setNewOffense({...newOffense, title: e.target.value})}
                    placeholder="Security incident title"
                  />
                </div>
              
                <div>
                  <label className="text-sm font-medium">Description *</label>
                  <Textarea
                    value={newOffense.description}
                    onChange={(e) => setNewOffense({...newOffense, description: e.target.value})}
                    placeholder="Detailed description of the security incident"
                    rows={3}
                  />
                </div>
              
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium">Severity</label>
                    <Select 
                      value={newOffense.severity} 
                      onValueChange={(value) => setNewOffense({...newOffense, severity: value})}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="low">Low</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="critical">Critical</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                
                  <div>
                    <label className="text-sm font-medium">Category *</label>
                    <Input
                      value={newOffense.category}
                      onChange={(e) => setNewOffense({...newOffense, category: e.target.value})}
                      placeholder="e.g., malware, data_breach, unauthorized_access"
                    />
                  </div>
                </div>
              
                <div>
                  <label className="text-sm font-medium">Source</label>
                  <Input
                    value={newOffense.source}
                    onChange={(e) => setNewOffense({...newOffense, source: e.target.value})}
                    placeholder="Detection source (e.g., SIEM, IDS, Manual)"
                  />
                </div>
              
                <div>
                  <label className="text-sm font-medium">Impact Assessment</label>
                  <Textarea
                    value={newOffense.impactAssessment}
                    onChange={(e) => setNewOffense({...newOffense, impactAssessment: e.target.value})}
                    placeholder="Assessment of potential impact and affected systems"
                    rows={2}
                  />
                </div>
              
                <div className="flex justify-end gap-2 pt-4">
                  <Button 
                    variant="outline" 
                    onClick={() => setIsCreateModalOpen(false)}
                  >
                    Cancel
                  </Button>
                  <Button 
                    onClick={handleCreateOffense}
                    disabled={createOffenseMutation.isPending}
                  >
                    {createOffenseMutation.isPending ? "Creating..." : "Create Offense"}
                  </Button>
                </div>
              </div>
            </DialogContent>
          </Dialog>


        </PageContainer>
        <ShortcutsDialog
          open={shortcutsOpen}
          onClose={() => setShortcutsOpen(false)}
          shortcuts={OFFENSE_QUEUE_SHORTCUTS}
        />
      </div>
    </RoleGuard>
  );
}