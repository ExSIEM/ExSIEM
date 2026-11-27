import { AlertSealBadge } from "@/components/AssuranceCards";
import { useState, useEffect, useMemo } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { coalesce } from "@/lib/coalesce";
import { useQuery, useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { useWebSocket } from "@/hooks/use-websocket";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { classifyAiInvestigationFailure } from "@/lib/aiInvestigationFailure";
import { IpReputationBadge } from "@/components/IpReputationBadge";
import { SoarActionsPanel } from "@/components/SoarActionsPanel";
import { EnrichmentBadge } from "@/components/EnrichmentBadge";
import { quickActionParam } from "@/lib/quickActions";
import {
  AlertTriangle,
  Bell,
  Search,
  Filter,
  Clock,
  CheckCircle,
  XCircle,
  AlertCircle,
  ArrowUp,
  RefreshCw,
  Eye,
  ChevronDown,
  ChevronUp,
  Loader2,
  TrendingUp,
  Shield,
  Target,
  Brain,
  ShieldAlert,
  Layers,
} from "lucide-react";
import { Link, useSearch } from "wouter";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { AlertClusterView } from "@/components/AlertClusterView";
import { alertRuleLabel, alertRuleHref, alertOffenseHref } from "@/lib/alertLinks";
import { BULK_ALERT_MAX, retainVisibleSelection, selectAllWithin, allSelectableSelected } from "@/lib/alertSelection";
import { formatDateTime } from "@/lib/clock";
import { CommentThread } from "@/components/CommentThread";
import { alertCommentThread, alertHistory } from "@/lib/commentThread";
import { TenantBadge, TenantFacet } from "@/components/TenantScopeControls";
import { useAggregatedView } from "@/lib/tenantScope";

interface Alert {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  source: string;
  /** The tenant's name — present on every row of the aggregated view (tenant hierarchy, phase 3). */
  tenantName?: string;
  sourceIp?: string;
  destinationIp?: string;
  ruleId?: string;
  ruleName?: string;
  // The row arrives with these (GET /alerts spreads the whole row); the page
  // used to render none of them, so an alert's offense, owner and rule were
  // one page away each.
  correlationRuleId?: string | null;
  // Policy propagation (tenant hierarchy, phase 2): the rule is a parent's,
  // evaluated here; ruleOpenable is false when the links keep it hidden — the
  // name is shown, with no link to a rule this tenant cannot open.
  ruleInherited?: boolean;
  ruleOpenable?: boolean;
  offenseId?: string | null;
  assignedTo?: string | null;
  mitreAttackId?: string;
  duplicateCount: number;
  acknowledgedAt?: string;
  acknowledgedBy?: string;
  resolvedAt?: string;
  resolvedBy?: string;
  // The escalation the row really carries: a users.id (or null for "next
  // level") and how many times it has been escalated. There is no escalatedAt
  // column — the page used to read one and so never showed an escalation; the
  // time of each escalation is in the alert's notes (the detail dialog).
  escalatedTo?: string | null;
  escalationLevel?: number;
  tenantId: string;
  createdAt: string;
  updatedAt?: string;
}

/** A row of GET /api/siem/alerts/:id/notes — the alert's own history. */
interface AlertNote {
  id: string;
  noteType: string;
  content: string;
  userId?: string | null;
  createdAt: string;
}

/** What GET /api/users/assignable returns: id + name + email, nothing else. */
interface AssignableUser {
  id: string;
  firstName?: string | null;
  lastName?: string | null;
  email?: string | null;
}

// ── Mini AI Investigation Button for alerts ───────────────────────────────────

interface AlertInvestigateResponse {
  investigation: string;
  alertId: string;
  generatedAt: string;
}

// HTML-escape AI output before applying the restricted markdown-ish
// substitutions below. Matches the pattern used in AiInvestigationPanel —
// AI prompt injection can otherwise insert <script>/<img onerror>/etc into
// the alert investigation panel via the model's response.
function _escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function AlertAiInvestigateButton({ alert }: { alert: Alert }) {
  const [result, setResult] = useState<string | null>(null);
  const [expanded, setExpanded] = useState(false);

  const investigate = useMutation({
    mutationFn: () =>
      apiJson<AlertInvestigateResponse>(`/api/alerts/${alert.id}/investigate`, 'POST'),
    onSuccess: (data) => {
      setResult(data.investigation);
      setExpanded(true);
    },
    onError: (error: any) => {
      // Deterministic fallback so the analyst still gets actionable guidance,
      // but B42-P3-02 (already applied to the sibling AiInvestigationPanel,
      // missed here): name the REAL failure class instead of presenting a
      // plausible-looking answer with no indication the AI call ever failed.
      const reason = classifyAiInvestigationFailure(error?.message ?? "");
      setResult(
        `**Attack Summary**\nAlert "${alert.title}" triggered with ${alert.severity} severity. Manual investigation required.\n\n${reason}\n\n**Why This Alert Fired**\n${alert.description || 'No description available'}\n\n**Recommended Actions**\n- Review source IP ${alert.sourceIp || 'unknown'}\n- Check related offense context\n- Escalate if severity is high/critical`
      );
      setExpanded(true);
    },
  });

  return (
    <div className="mt-3">
      {!result && (
        <Button
          size="sm"
          variant="outline"
          className="border-blue-500/50 text-blue-400 hover:bg-blue-500/10 text-xs h-7"
          onClick={() => investigate.mutate()}
          disabled={investigate.isPending}
        >
          {investigate.isPending ? (
            <><Loader2 className="h-3 w-3 mr-1 animate-spin" /> Investigating...</>
          ) : (
            <><Brain className="h-3 w-3 mr-1" /> Investigate with AI</>
          )}
        </Button>
      )}
      {result && (
        <div className="mt-2 rounded-md border border-blue-500/30 bg-blue-950/20 p-3">
          <div
            className="flex items-center justify-between cursor-pointer mb-1"
            onClick={() => setExpanded((e) => !e)}
          >
            <span className="text-xs font-semibold text-blue-400 flex items-center gap-1">
              <Brain className="h-3 w-3" /> AI Investigation
            </span>
            <span className="text-muted-foreground">
              {expanded ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
            </span>
          </div>
          {expanded && (
            <div className="space-y-1 text-xs text-muted-foreground leading-relaxed">
              {result.split('\n\n').map((para, i) => (
                <p
                  key={i}
                  dangerouslySetInnerHTML={{
                    __html: _escapeHtml(para)
                      .replace(/\*\*(.+?)\*\*/g, '<strong class="text-foreground">$1</strong>')
                      .replace(/^- /gm, '• ')
                      .replace(/\n/g, '<br/>'),
                  }}
                />
              ))}
            </div>
          )}
          <Button
            size="sm"
            variant="ghost"
            className="mt-2 text-xs text-blue-400 hover:text-blue-300 h-6"
            onClick={() => investigate.mutate()}
            disabled={investigate.isPending}
          >
            {investigate.isPending ? 'Re-investigating...' : '↻ Re-investigate'}
          </Button>
        </div>
      )}
    </div>
  );
}
/** The alert's rule, as a link to the rules page filtered to it (or the name alone when it has no id). */
function AlertRuleLink({ alert, fallback }: { alert: Alert; fallback?: string }) {
  const label = alertRuleLabel(alert);
  const href = alertRuleHref(alert);
  if (!label) return fallback ? <span>{fallback}</span> : null;
  if (!href) {
    // An inherited rule this tenant may not open: named, never linked.
    return <span data-testid={`text-alert-rule-${alert.id}`}>{fallback ? label : `Rule: ${label}`}{alert.ruleInherited ? " (inherited from the parent tenant)" : ""}</span>;
  }
  return (
    <Link href={href} className="text-blue-600 hover:underline dark:text-blue-400" title={alert.correlationRuleId ?? alert.ruleId ?? undefined} data-testid={`link-alert-rule-${alert.id}`}>
      {fallback ? label : `Rule: ${label}`}
    </Link>
  );
}
// ─────────────────────────────────────────────────────────────────────────────

const severityColors: Record<string, string> = {
  critical: "bg-red-500 text-zinc-50",
  high: "bg-orange-500 text-zinc-50",
  medium: "bg-yellow-500 text-black",
  low: "bg-blue-500 text-zinc-50",
  informational: "bg-muted text-foreground"
};

const statusColors: Record<string, string> = {
  new: "bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200",
  acknowledged: "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200",
  investigating: "bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-200",
  escalated: "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200",
  resolved: "bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200",
  closed: "bg-muted text-muted-foreground",
  false_positive: "bg-muted text-muted-foreground"
};

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function SIEMAlerts({ embedded = false }: { embedded?: boolean } = {}) {
  const [mode, setMode] = useState<"raw" | "clustered">("raw");
  const [searchQuery, setSearchQuery] = useState("");
  // `?status=new` is the phone dashboard's Acknowledge Alert: open on the alerts
  // still waiting for one. Only a status this page offers is taken.
  const [statusFilter, setStatusFilter] = useState(() => {
    const s = quickActionParam(window.location.search, "status");
    return s && Object.prototype.hasOwnProperty.call(statusColors, s) ? s : "all";
  });
  const [severityFilter, setSeverityFilter] = useState("all");
  // The aggregated view (tenant hierarchy, phase 3): one tenant of the set, or all of it ("").
  const [tenantFilter, setTenantFilter] = useState("");
  const { on: aggregated } = useAggregatedView();
  const scopeTenant = aggregated ? tenantFilter : "";
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [isDetailOpen, setIsDetailOpen] = useState(false);
  const [expandedAlertId, setExpandedAlertId] = useState<string | null>(null);
  const [selectedAlertIds, setSelectedAlertIds] = useState<Set<string>>(new Set());
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { subscribe } = useWebSocket();

  // The bulk routes answer { updated: N } — the rows the server actually
  // changed, which is fewer than the selection when a selected alert is no
  // longer in this tenant (deleted meanwhile, or the list was stale across a
  // tenant switch). `data?.updated || size` read a truthful 0 as "use the
  // selection size": "Acknowledged 5 alerts" when nothing changed. The toast
  // now reports the server's count against the request, and is not a success
  // when nothing was updated.
  const bulkOutcome = (verb: string, data: any, requested: number) => {
    const n = Number(data?.updated ?? 0);
    if (n === 0) return { title: `No alerts ${verb}`, description: `None of the ${requested} selected are in this tenant any more — refresh the list.`, variant: "destructive" as const };
    if (n < requested) return { title: `${verb[0].toUpperCase()}${verb.slice(1)} ${n} of ${requested} alerts`, description: `${requested - n} of the selection are no longer in this tenant — refresh the list.` };
    return { title: `${verb[0].toUpperCase()}${verb.slice(1)} ${n} alert${n === 1 ? "" : "s"}` };
  };
  const bulkAcknowledge = useMutation({
    mutationFn: () => apiJson<any>("/api/alerts/bulk/acknowledge", "POST", { alertIds: [...selectedAlertIds] }),
    onSuccess: (data: any) => {
      toast(bulkOutcome("acknowledged", data, selectedAlertIds.size));
      setSelectedAlertIds(new Set());
      queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'], exact: false });
    },
    onError: (e: any) => toast({ title: "Bulk acknowledge failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const bulkClose = useMutation({
    mutationFn: () => apiJson<any>("/api/alerts/bulk/close", "POST", { alertIds: [...selectedAlertIds] }),
    onSuccess: (data: any) => {
      toast(bulkOutcome("closed", data, selectedAlertIds.size));
      setSelectedAlertIds(new Set());
      queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'], exact: false });
    },
    onError: (e: any) => toast({ title: "Bulk close failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const bulkEscalate = useMutation({
    mutationFn: () => apiJson<any>("/api/alerts/bulk/escalate", "POST", { alertIds: [...selectedAlertIds] }),
    onSuccess: (data: any) => {
      toast(bulkOutcome("escalated", data, selectedAlertIds.size));
      setSelectedAlertIds(new Set());
      queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'], exact: false });
    },
    onError: (e: any) => toast({ title: "Bulk escalate failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const toggleSelect = (id: string) => {
    const next = new Set(selectedAlertIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelectedAlertIds(next);
  };

  // Subscribe to real-time alert events via WebSocket. Invalidations and toasts
  // are coalesced: an alert storm delivers tens of events per second, and
  // refetching the 200-row list + firing a toast PER EVENT turned this page into
  // a network/render storm exactly when the operator most needs it.
  useEffect(() => {
    const lastAlert = { current: null as any };
    const flushAlerts = coalesce((n) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'], exact: false });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/metrics/realtime'] });
      const d = lastAlert.current;
      toast({
        title: n === 1 ? `New Alert: ${d?.title || "Alert"}` : `${n} new alerts`,
        description: n === 1 && d?.severity ? `Severity: ${d.severity}` : undefined,
      });
    }, 3000);
    const flushOffenses = coalesce(() => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'], exact: false });
    }, 3000);
    const unsubAlert = subscribe("alert_created", (data: any) => { lastAlert.current = data; flushAlerts(); });
    const unsubOffense = subscribe("offense_created", () => flushOffenses());
    return () => { unsubAlert(); unsubOffense(); flushAlerts.cancel(); flushOffenses.cancel(); };
  }, [subscribe, queryClient, toast]);

  // The search box used to filter the 200 newest rows in the browser, so on a
  // tenant with thousands of alerts a search for "phishing" found only the
  // matches among the newest 200 and there was no way to reach the rest. The
  // route already searched title/description server-side, paged by offset and
  // answered X-Total-Count; the page now uses all three. The term is debounced
  // so a keystroke is not a request.
  const [searchTerm, setSearchTerm] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setSearchTerm(searchQuery.trim()), 300);
    return () => clearTimeout(t);
  }, [searchQuery]);

  // A rules-page link opens this page as /siem-alerts?ruleId=<correlation rule
  // id>. The id goes to the server as ?ruleId= and is ALSO applied to the rows
  // here (correlationRuleId), so the filter is truthful on what is shown even
  // where the list route does not filter by it yet.
  const searchString = useSearch();
  const ruleIdFilter = new URLSearchParams(searchString).get("ruleId")?.trim() ?? "";

  const ALERTS_FETCH = 200;
  const alertQueryParams = new URLSearchParams({ limit: String(ALERTS_FETCH) });
  if (severityFilter !== "all") alertQueryParams.set("severity", severityFilter);
  if (statusFilter !== "all") alertQueryParams.set("status", statusFilter);
  if (searchTerm) alertQueryParams.set("search", searchTerm);
  if (ruleIdFilter) alertQueryParams.set("ruleId", ruleIdFilter);
  if (scopeTenant) alertQueryParams.set("scopeTenant", scopeTenant); // one tenant of the aggregated set

  const {
    data: alertPages, isLoading, isError: alertsError, fetchNextPage, hasNextPage, isFetchingNextPage,
  } = useInfiniteQuery<{ items: Alert[]; total: number }>({
    // Prefix-matches the ['/api/siem/alerts'] invalidations the mutations fire.
    queryKey: ['/api/siem/alerts', severityFilter, statusFilter, searchTerm, ruleIdFilter, scopeTenant],
    // Tenant-aware: the raw request omitted X-Selected-Tenant, so the alert list
    // queried the default tenant and missed the selected tenant's alerts entirely.
    queryFn: async ({ pageParam }) => {
      const r = await apiRequest(`/api/siem/alerts?${alertQueryParams}&offset=${pageParam}`, "GET");
      if (!r.ok) throw new Error(`Failed to fetch alerts: ${r.status}`);
      const items = await r.json();
      const total = parseInt(r.headers.get("X-Total-Count") || "0", 10);
      return { items: Array.isArray(items) ? items : [], total: Number.isFinite(total) ? total : 0 };
    },
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const loaded = pages.reduce((n, p) => n + p.items.length, 0);
      return last.items.length === ALERTS_FETCH && loaded < last.total ? loaded : undefined;
    },
    refetchInterval: 30_000,
  });
  const alerts = useMemo(() => alertPages?.pages.flatMap((p) => p.items) ?? [], [alertPages]);
  // The predicate's population on the server, which the header and the
  // load-more control report; never the loaded subset dressed up as the total.
  const alertsTotal = alertPages?.pages[0]?.total ?? alerts.length;

  const { data: metrics, isError: metricsError } = useQuery<any>({
    queryKey: ['/api/siem/metrics/realtime'],
    refetchInterval: 30_000,
  });

  // The open alert's notes — newest first from the route; fetched only while
  // the details dialog shows that alert. They are its Comments thread (rows of
  // type "comment") and its history (every other row): one store, two lists.
  const { data: alertNotes = [] as AlertNote[], isLoading: notesLoading } = useQuery<AlertNote[]>({
    queryKey: [`/api/siem/alerts/${selectedAlert?.id}/notes`],
    enabled: isDetailOpen && !!selectedAlert,
  });
  const alertHistoryRows = alertHistory(alertNotes);

  // POST /alerts/:id/notes stores a comment (noteType "comment"). The route
  // existed and the page offered no way to call it.
  const addAlertComment = useMutation({
    mutationFn: ({ alertId, content }: { alertId: string; content: string }) =>
      apiJson(`/api/siem/alerts/${alertId}/notes`, 'POST', { content }),
    onSuccess: (_data, vars) => {
      void queryClient.invalidateQueries({ queryKey: [`/api/siem/alerts/${vars.alertId}/notes`] });
      toast({ title: "Comment added" });
    },
    onError: (err: any) => {
      toast({ title: "Could not add the comment", description: err?.message || "Operation failed", variant: "destructive" });
    },
  });

  const acknowledgeMutation = useMutation({
    mutationFn: async (alertId: string) => {
      return apiJson(`/api/siem/alerts/${alertId}/acknowledge`, 'POST');
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'], exact: false });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/metrics/realtime'] });
      toast({ title: "Alert acknowledged", description: "The alert has been acknowledged." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to acknowledge alert.", variant: "destructive" });
    }
  });

  const resolveMutation = useMutation({
    mutationFn: async ({ alertId, isFalsePositive }: { alertId: string; isFalsePositive: boolean }) => {
      return apiJson(`/api/siem/alerts/${alertId}/resolve`, 'POST', { isFalsePositive, resolution: isFalsePositive ? 'Marked as false positive' : 'Resolved' });
    },
    onSuccess: (_data, vars) => {
      queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'], exact: false });
      queryClient.invalidateQueries({ queryKey: ['/api/siem/metrics/realtime'] });
      // Say what happened: a false positive is not "resolved" in the analyst's
      // vocabulary, and the toast used to read the same for both.
      toast(vars.isFalsePositive
        ? { title: "Marked as false positive", description: "The alert has been closed as a false positive." }
        : { title: "Alert resolved", description: "The alert has been resolved." });
      // Close the details dialog only when the alert it shows is the one that was
      // resolved. Resolving a ROW inline while an unrelated alert's details were
      // open used to close that dialog under the analyst.
      if (selectedAlert?.id === vars.alertId) setIsDetailOpen(false);
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to resolve alert.", variant: "destructive" });
    }
  });

  // Escalation names a person, or nobody. alerts.escalated_to is a foreign key
  // to users, and this page used to send the label "security-team" there, so
  // every per-alert Escalate was a foreign-key violation and a 500. The row's
  // button now opens a picker over /api/users/assignable (the same directory
  // the case and offense pages assign from) and sends that user's id — or
  // nothing, which the route takes as "escalate to the next level".
  const { data: assignableUsers = [] as AssignableUser[] } = useQuery<AssignableUser[]>({
    queryKey: ["/api/users/assignable"],
    staleTime: 300_000,
  });
  const userLabel = (uid?: string | null) => {
    if (!uid) return "Unassigned";
    const u = assignableUsers.find((x) => x.id === uid);
    if (!u) return uid.slice(0, 8) + "…";
    if (u.firstName && u.lastName) return `${u.firstName} ${u.lastName}`;
    return u.email ?? uid;
  };
  const NEXT_LEVEL = "next-level";
  const [escalateTarget, setEscalateTarget] = useState<Alert | null>(null);
  const [escalateTo, setEscalateTo] = useState<string>(NEXT_LEVEL);
  const [escalateReason, setEscalateReason] = useState("Requires further investigation");
  const openEscalate = (alert: Alert) => {
    setEscalateTo(NEXT_LEVEL);
    setEscalateReason("Requires further investigation");
    setEscalateTarget(alert);
  };

  const escalateMutation = useMutation({
    mutationFn: async ({ alertId, escalatedTo, reason }: { alertId: string; escalatedTo: string | null; reason: string }) => {
      return apiJson(`/api/siem/alerts/${alertId}/escalate`, 'POST', { escalatedTo: escalatedTo ?? undefined, reason });
    },
    onSuccess: (_data, vars) => {
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'], exact: false });
      void queryClient.invalidateQueries({ queryKey: ['/api/siem/metrics/realtime'] });
      toast({
        title: "Alert escalated",
        description: vars.escalatedTo ? `Escalated to ${userLabel(vars.escalatedTo)}.` : "Escalated to the next level.",
      });
      setEscalateTarget(null);
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to escalate alert.", variant: "destructive" });
    }
  });

  const safeAlerts = useMemo(() => (Array.isArray(alerts) ? alerts : []), [alerts]);

  // The search is the server's (title, description, category); only the
  // status/severity guards remain here, for rows a live event pushed in.
  const filteredAlerts = useMemo(() => {
    return safeAlerts.filter((alert: Alert) => {
      const matchesStatus = statusFilter === "all" || alert?.status === statusFilter;
      const matchesSeverity = severityFilter === "all" || alert?.severity === severityFilter;
      const matchesRule = !ruleIdFilter || (alert?.correlationRuleId ?? alert?.ruleId) === ruleIdFilter;
      return matchesStatus && matchesSeverity && matchesRule;
    });
  }, [safeAlerts, statusFilter, severityFilter, ruleIdFilter]);

  // Cap what reaches the DOM. The list fetches limit:200 and mapped every row —
  // each one an expanding card with badges, action buttons, an AI-investigate
  // control and a SOAR panel, ~32 nodes apiece. Measured: 6,399 DOM nodes on the
  // page an analyst keeps open all shift.
  //
  // The KPI cards are unaffected: they already read global totals from
  // /metrics/realtime, not from this list. "Select all" is likewise unchanged —
  // it still acts on every FILTERED alert and says how many, because capping the
  // render must not quietly change what "all" selects.
  const ALERTS_PAGE = 50;
  const [alertsShown, setAlertsShown] = useState(ALERTS_PAGE);
  useEffect(() => { setAlertsShown(ALERTS_PAGE); }, [searchQuery, statusFilter, severityFilter]);
  const visibleAlerts = filteredAlerts.slice(0, alertsShown);

  // The selection follows the list. A filter or search change refetches a
  // different set of rows, and the ticked ids used to survive it — "3 alerts
  // selected" over a list that showed none of them, and bulk Close closing
  // rows the analyst could no longer see. Whenever the filtered list changes
  // (filter, search, poll, load-more), drop whatever is no longer in it.
  useEffect(() => {
    setSelectedAlertIds((prev) => retainVisibleSelection(prev, filteredAlerts.map((a: Alert) => a.id)));
  }, [filteredAlerts]);

  const openAlerts = useMemo(
    () => safeAlerts.filter((a: Alert) => !['resolved', 'closed', 'false_positive'].includes(a?.status || '')),
    [safeAlerts]
  );
  // Critical AND still active — the same population the metrics route's
  // `active` block counts, so the tile means one thing before and after the
  // metrics load. It used to count critical AND new here, then every critical
  // alert ever once the (all-status) metrics arrived.
  const criticalAlerts = useMemo(
    () => safeAlerts.filter((a: Alert) => a?.severity === 'critical' && !['resolved', 'closed', 'false_positive'].includes(a?.status || '')),
    [safeAlerts]
  );

  // KPI cards must reflect GLOBAL totals, not the filtered/limit:200 alerts fetch.
  // Selecting Status="Resolved" refetches only resolved alerts, which made
  // "Open"/"Critical" read 0 and "Total" cap at 200. Drive the cards from the
  // unfiltered /metrics/realtime query, falling back to the list while it loads.
  const mAlerts = metrics?.alerts;
  // ACTIVE critical alerts (new/acknowledged/investigating/escalated), not
  // every critical alert the tenant has ever had: bySeverity is grouped over
  // all statuses and belongs to the all-time pie, not to a "what needs me"
  // tile.
  const kpiCritical = mAlerts?.active?.bySeverity?.critical ?? criticalAlerts.length;
  const kpiOpen = mAlerts?.byStatus
    // Include `acknowledged` (a valid open status the list-derived count already
    // treats as open) and coalesce each term — a missing key made the whole sum NaN.
    ? ((mAlerts.byStatus.new ?? 0) + (mAlerts.byStatus.investigating ?? 0)
       + (mAlerts.byStatus.escalated ?? 0) + (mAlerts.byStatus.acknowledged ?? 0))
    : openAlerts.length;
  const kpiTotal = mAlerts?.total ?? alertsTotal;

  // "Select all" acts on every FILTERED alert (not just the rendered window),
  // up to what one bulk request may carry: the server refuses more than
  // BULK_ALERT_MAX ids with a 400, and after a few Load-more pages the loaded
  // list exceeds that. The cap is said out loud rather than discovered as a
  // failed action.
  const allSelected = allSelectableSelected(selectedAlertIds.size, filteredAlerts.length, BULK_ALERT_MAX);
  const selectAll = () => {
    if (allSelected) { setSelectedAlertIds(new Set()); return; }
    const r = selectAllWithin(filteredAlerts.map((a: Alert) => a.id), BULK_ALERT_MAX);
    setSelectedAlertIds(r.ids);
    if (r.capped) {
      toast({
        title: `Selected the first ${BULK_ALERT_MAX} of ${r.total}`,
        description: `A bulk action applies to at most ${BULK_ALERT_MAX} alerts at once. Act on these, then select the rest.`,
      });
    }
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="Alert Management" />}
      
        <PageContainer wide>
            <div className="flex items-center justify-between mb-6">
              <div>
                <h1 className="text-2xl font-semibold text-foreground" data-testid="page-title">
                  Alert Management
                </h1>
                <p className="text-sm text-muted-foreground">
                  View and manage security alerts from correlation rules
                </p>
              </div>
              <Button onClick={() => queryClient.invalidateQueries({ queryKey: ['/api/siem/alerts'] })} data-testid="btn-refresh">
                <RefreshCw className="h-4 w-4 mr-2" />
                Refresh
              </Button>
            </div>

            <div className="grid grid-cols-4 gap-4 mb-6">
              <Card data-testid="card-critical-alerts">
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-muted-foreground">Critical Alerts</p>
                      <p className="text-3xl font-bold text-red-600">{kpiCritical}</p>
                      <p className="text-xs text-muted-foreground" data-testid="critical-alerts-scope">active — not yet resolved or closed</p>
                    </div>
                    <AlertTriangle className="h-8 w-8 text-red-500" />
                  </div>
                </CardContent>
              </Card>
              <Card data-testid="card-open-alerts">
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-muted-foreground">Open Alerts</p>
                      <p className="text-3xl font-bold text-orange-600">{kpiOpen}</p>
                    </div>
                    <Bell className="h-8 w-8 text-orange-500" />
                  </div>
                </CardContent>
              </Card>
              <Card data-testid="card-total-alerts">
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-muted-foreground">Total Alerts</p>
                      <p className="text-3xl font-bold text-blue-600">{kpiTotal}</p>
                      <p className="text-xs text-muted-foreground">all time, every status</p>
                    </div>
                    <Shield className="h-8 w-8 text-blue-500" />
                  </div>
                </CardContent>
              </Card>
              <Card data-testid="card-active-rules">
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-muted-foreground">Active Rules</p>
                      <p className="text-3xl font-bold text-purple-600">{metricsError && !metrics ? "—" : (metrics?.correlationRules?.active || 0)}</p>
                    </div>
                    <Target className="h-8 w-8 text-purple-500" />
                  </div>
                </CardContent>
              </Card>
            </div>

            <Card className="mb-6" data-testid="card-filters">
              <CardContent className="pt-6">
                <div className="flex items-center gap-4">
                  {/* Raw / Clustered toggle */}
                  <div className="flex items-center gap-1 rounded-lg border border-white/10 p-0.5 shrink-0">
                    <Button
                      size="sm"
                      variant={mode === "raw" ? "default" : "ghost"}
                      onClick={() => setMode("raw")}
                      data-testid="btn-mode-raw"
                    >
                      Raw
                    </Button>
                    <Button
                      size="sm"
                      variant={mode === "clustered" ? "default" : "ghost"}
                      onClick={() => setMode("clustered")}
                      data-testid="btn-mode-clustered"
                    >
                      <Layers className="h-3 w-3 mr-1" /> Clustered
                    </Button>
                  </div>

                  <div className="relative flex-1">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <Input
                      placeholder="Search alerts..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="pl-10"
                      data-testid="input-search"
                    />
                  </div>
                  <Select value={statusFilter} onValueChange={setStatusFilter}>
                    <SelectTrigger className="w-48" data-testid="select-status">
                      <SelectValue placeholder="Filter by status" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Statuses</SelectItem>
                      <SelectItem value="new">New</SelectItem>
                      <SelectItem value="acknowledged">Acknowledged</SelectItem>
                      <SelectItem value="investigating">Investigating</SelectItem>
                      <SelectItem value="escalated">Escalated</SelectItem>
                      <SelectItem value="resolved">Resolved</SelectItem>
                      <SelectItem value="closed">Closed</SelectItem>
                      <SelectItem value="false_positive">False Positive</SelectItem>
                    </SelectContent>
                  </Select>
                  <Select value={severityFilter} onValueChange={setSeverityFilter}>
                    <SelectTrigger className="w-48" data-testid="select-severity">
                      <SelectValue placeholder="Filter by severity" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Severities</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="low">Low</SelectItem>
                      <SelectItem value="informational">Informational</SelectItem>
                    </SelectContent>
                  </Select>
                  {/* The tenant facet of the aggregated view (tenant hierarchy, phase 3): renders only there. */}
                  <TenantFacet value={tenantFilter} onChange={setTenantFilter} className="w-56" testId="select-alert-tenant" />
                </div>
              </CardContent>
            </Card>

            {ruleIdFilter && (
              <div className="mb-4 flex items-center gap-2 rounded-lg border border-purple-300 bg-purple-50 px-3 py-2 text-sm dark:border-purple-800 dark:bg-purple-900/20" data-testid="rule-filter-chip">
                <Target className="h-4 w-4 text-purple-500" />
                <span>Showing alerts from rule <span className="font-mono">{ruleIdFilter.slice(0, 8)}…</span></span>
                <Link href={alertRuleHref({ correlationRuleId: ruleIdFilter }) ?? "/correlation-rules"} className="text-blue-600 hover:underline dark:text-blue-400">open the rule</Link>
                <div className="flex-1" />
                <Link href="/siem-alerts" className="text-muted-foreground hover:underline" data-testid="rule-filter-clear">Show all alerts</Link>
              </div>
            )}

            <Card data-testid="card-alerts-list">
              <CardHeader>
                <CardTitle>
                  {mode === "clustered" ? "Clustered Alerts" : alertsTotal > filteredAlerts.length ? `Alerts (${filteredAlerts.length} of ${alertsTotal})` : `Alerts (${filteredAlerts.length})`}
                </CardTitle>
                <CardDescription>
                  {mode === "clustered"
                    ? "Alerts grouped by pattern — identical noise collapsed into single rows"
                    : "Security alerts from correlation rules and detection engines"}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {/* Clustered view */}
                {mode === "clustered" && (
                  <AlertClusterView
                    severityFilter={severityFilter !== "all" ? severityFilter : undefined}
                    hours={1}
                    limit={50}
                  />
                )}

                {/* Raw view (existing content) — hidden when clustered */}
                {mode === "raw" && (
                <>
                {/* Bulk action bar */}
                {selectedAlertIds.size > 0 && (
                  <div className="mb-4 flex items-center gap-2 p-3 rounded-lg bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800">
                    <span className="text-sm font-medium text-blue-900 dark:text-blue-100">
                      {selectedAlertIds.size} alert{selectedAlertIds.size === 1 ? "" : "s"} selected
                    </span>
                    <div className="flex-1" />
                    <Button size="sm" variant="outline" onClick={() => bulkAcknowledge.mutate()} disabled={bulkAcknowledge.isPending} data-testid="btn-bulk-ack">
                      <CheckCircle className="h-4 w-4 mr-1" /> Acknowledge
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => bulkEscalate.mutate()} disabled={bulkEscalate.isPending} data-testid="btn-bulk-escalate">
                      <TrendingUp className="h-4 w-4 mr-1" /> Escalate
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => bulkClose.mutate()} disabled={bulkClose.isPending} data-testid="btn-bulk-close">
                      <XCircle className="h-4 w-4 mr-1" /> Close
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setSelectedAlertIds(new Set())}>
                      Clear
                    </Button>
                  </div>
                )}

                {/* Select-all header */}
                {filteredAlerts.length > 0 && (
                  <div className="mb-2 flex items-center gap-2 px-4 py-2 text-xs text-muted-foreground border-b">
                    <input
                      type="checkbox"
                      checked={allSelected}
                      onChange={selectAll}
                      className="h-4 w-4 rounded cursor-pointer"
                      data-testid="checkbox-select-all"
                      aria-label={filteredAlerts.length > BULK_ALERT_MAX ? `Select the first ${BULK_ALERT_MAX} of ${filteredAlerts.length} alerts` : `Select all ${filteredAlerts.length} alerts`}
                    />
                    <span>
                      {filteredAlerts.length > BULK_ALERT_MAX ? `Select the first ${BULK_ALERT_MAX} of ${filteredAlerts.length}` : `Select all ${filteredAlerts.length}`}
                      {alertsTotal > filteredAlerts.length ? ` loaded (${alertsTotal - filteredAlerts.length} more on the server)` : ""}
                    </span>
                  </div>
                )}

                {isLoading ? (
                  <div className="flex items-center justify-center py-12">
                    <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
                  </div>
                ) : alertsError ? (
                  <div className="text-center py-12 text-red-500">
                    <p>Failed to load alerts. Please refresh the page.</p>
                  </div>
                ) : filteredAlerts.length === 0 ? (
                  <div className="text-center py-12 text-muted-foreground">
                    <Bell className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
                    {alerts.length === 0 ? (
                      <>
                        <p className="text-base font-medium mb-1">No alerts yet</p>
                        <p className="text-sm">Correlation rules generate alerts when matching events are ingested. Enable rules under <span className="font-mono text-xs">Detection Rules</span> and feed logs to see results.</p>
                      </>
                    ) : (
                      <p>No alerts match your filters</p>
                    )}
                  </div>
                ) : (
                  <div className="space-y-2">
                    {visibleAlerts.map((alert: Alert) => (
                      <div
                        key={alert.id}
                        className={`border rounded-lg p-4 hover:bg-muted/50 transition-colors ${
                          selectedAlertIds.has(alert.id) ? "bg-blue-50 dark:bg-blue-900/10 border-blue-300" : ""
                        }`}
                        data-testid={`alert-row-${alert.id}`}
                      >
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-4 flex-1">
                            <input
                              type="checkbox"
                              checked={selectedAlertIds.has(alert.id)}
                              onChange={() => toggleSelect(alert.id)}
                              onClick={(e) => e.stopPropagation()}
                              className="mt-1 h-4 w-4 rounded cursor-pointer"
                              data-testid={`checkbox-alert-${alert.id}`}
                              aria-label={`Select alert ${alert.title}`}
                            />
                            <div className={`w-1 h-full min-h-[60px] rounded ${
                              alert.severity === 'critical' ? 'bg-red-500' :
                              alert.severity === 'high' ? 'bg-orange-500' :
                              alert.severity === 'medium' ? 'bg-yellow-500' :
                              alert.severity === 'low' ? 'bg-blue-500' : 'bg-muted-foreground/60'
                            }`} />
                            <div className="flex-1">
                              <div className="flex items-center gap-2 mb-1">
                                <span className="font-medium text-foreground">{alert.title}</span>
                                <TenantBadge tenantId={alert.tenantId} tenantName={alert.tenantName} />
                                <Badge className={severityColors[alert.severity]}>{alert.severity}</Badge>
                                <Badge className={statusColors[alert.status]}>{(alert.status || '').replace('_', ' ')}</Badge>
                                {alert.duplicateCount > 1 && (
                                  <Badge variant="outline">x{alert.duplicateCount}</Badge>
                                )}
                              </div>
                              <p className="text-sm text-muted-foreground dark:text-muted-foreground line-clamp-2">{alert.description}</p>
                              <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                                <span className="flex items-center gap-1">
                                  <Clock className="h-3 w-3" />
                                  {formatDateTime(alert.createdAt)}
                                </span>
                                {alert.source && <span>Source: {alert.source}</span>}
                                <AlertRuleLink alert={alert} />
                                {alert.offenseId && (
                                  <Link href={alertOffenseHref(alert.offenseId)} className="text-blue-600 hover:underline dark:text-blue-400" data-testid={`link-alert-offense-${alert.id}`}>
                                    Offense #{alert.offenseId.slice(0, 8)}
                                  </Link>
                                )}
                                {alert.assignedTo && <span data-testid={`alert-owner-${alert.id}`}>Owner: {userLabel(alert.assignedTo)}</span>}
                                {alert.mitreAttackId && <span>MITRE: {alert.mitreAttackId}</span>}
                              </div>
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            {alert.status === 'new' && (
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() => acknowledgeMutation.mutate(alert.id)}
                                disabled={acknowledgeMutation.isPending && acknowledgeMutation.variables === alert.id}
                                data-testid={`btn-ack-${alert.id}`}
                              >
                                <CheckCircle className="h-4 w-4 mr-1" />
                                Acknowledge
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => {
                                setSelectedAlert(alert);
                                setIsDetailOpen(true);
                              }}
                              data-testid={`btn-view-${alert.id}`}
                              aria-label="View alert details"
                              title="View alert details"
                            >
                              <Eye className="h-4 w-4" />
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => setExpandedAlertId(expandedAlertId === alert.id ? null : alert.id)}
                              aria-expanded={expandedAlertId === alert.id}
                              aria-label={expandedAlertId === alert.id ? "Collapse alert" : "Expand alert"}
                              title={expandedAlertId === alert.id ? "Collapse alert" : "Expand alert"}
                            >
                              {expandedAlertId === alert.id ? (
                                <ChevronUp className="h-4 w-4" />
                              ) : (
                                <ChevronDown className="h-4 w-4" />
                              )}
                            </Button>
                          </div>
                        </div>
                        {expandedAlertId === alert.id && (
                          <div className="mt-4 pl-5 border-l-2 border-border">
                            <div className="grid grid-cols-2 gap-4 text-sm">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="text-muted-foreground">Source IP:</span>
                                {alert.sourceIp
                                  ? <><IpReputationBadge ip={alert.sourceIp} /><EnrichmentBadge ip={alert.sourceIp} /></>
                                  : <span className="ml-2 font-mono text-muted-foreground">N/A</span>
                                }
                              </div>
                              <div>
                                <span className="text-muted-foreground">Destination IP:</span>
                                <span className="ml-2 font-mono">{alert.destinationIp || 'N/A'}</span>
                              </div>
                              {alert.acknowledgedAt && (
                                <div>
                                  <span className="text-muted-foreground">Acknowledged:</span>
                                  <span className="ml-2">{formatDateTime(alert.acknowledgedAt)}</span>
                                </div>
                              )}
                              {(alert.status === 'escalated' || (alert.escalationLevel ?? 0) > 0) && (
                                <div data-testid={`alert-escalation-${alert.id}`}>
                                  <span className="text-muted-foreground">Escalated:</span>
                                  <span className="ml-2">
                                    level {alert.escalationLevel || 1}
                                    {alert.escalatedTo ? ` to ${userLabel(alert.escalatedTo)}` : " (no specific person)"}
                                  </span>
                                </div>
                              )}
                            </div>
                            <div className="flex gap-2 mt-4">
                              {!['resolved', 'closed', 'false_positive'].includes(alert.status) && (
                                <>
                                  <Button
                                    size="sm"
                                    onClick={() => resolveMutation.mutate({ alertId: alert.id, isFalsePositive: false })}
                                    disabled={resolveMutation.isPending && resolveMutation.variables?.alertId === alert.id}
                                    data-testid={`btn-resolve-${alert.id}`}
                                  >
                                    <CheckCircle className="h-4 w-4 mr-1" />
                                    Resolve
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    onClick={() => resolveMutation.mutate({ alertId: alert.id, isFalsePositive: true })}
                                    disabled={resolveMutation.isPending && resolveMutation.variables?.alertId === alert.id}
                                    data-testid={`btn-false-positive-${alert.id}`}
                                  >
                                    <XCircle className="h-4 w-4 mr-1" />
                                    False Positive
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    onClick={() => openEscalate(alert)}
                                    disabled={escalateMutation.isPending && escalateMutation.variables?.alertId === alert.id}
                                    data-testid={`btn-escalate-${alert.id}`}
                                  >
                                    <ArrowUp className="h-4 w-4 mr-1" />
                                    Escalate
                                  </Button>
                                </>
                              )}
                            </div>
                            {/* AI Investigation */}
                            <AlertAiInvestigateButton alert={alert} />
                            {/* SOAR One-Click Actions */}
                            <SoarActionsPanel
                              alertId={alert.id}
                              sourceIp={alert.sourceIp}
                              alertTitle={alert.title}
                            />
                          </div>
                        )}
                      </div>
                    ))}
                    {filteredAlerts.length > visibleAlerts.length && (
                      <div className="flex justify-center pt-2">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => setAlertsShown((n) => n + ALERTS_PAGE)}
                          data-testid="button-show-more-alerts"
                        >
                          Show more ({filteredAlerts.length - visibleAlerts.length} remaining)
                        </Button>
                      </div>
                    )}
                    {filteredAlerts.length <= visibleAlerts.length && hasNextPage && (
                      <div className="flex justify-center pt-2">
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => void fetchNextPage()}
                          disabled={isFetchingNextPage}
                          data-testid="button-load-more-alerts"
                        >
                          {isFetchingNextPage ? "Loading…" : `Load ${Math.min(ALERTS_FETCH, alertsTotal - alerts.length)} more (${alertsTotal - alerts.length} on the server)`}
                        </Button>
                      </div>
                    )}
                  </div>
                )}
                </>
                )}
              </CardContent>
            </Card>
          </PageContainer>

        <Dialog open={isDetailOpen} onOpenChange={setIsDetailOpen}>
          <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Alert Details</DialogTitle>
            </DialogHeader>
            {selectedAlert && (
              <div className="space-y-4">
                <div className="flex items-center gap-2">
                  <Badge className={severityColors[selectedAlert.severity]}>{selectedAlert.severity}</Badge>
                  <Badge className={statusColors[selectedAlert.status]}>{(selectedAlert.status || '').replace('_', ' ')}</Badge>
                </div>
                <h3 className="text-lg font-semibold">{selectedAlert.title}</h3>
                <p className="text-muted-foreground dark:text-muted-foreground">{selectedAlert.description}</p>
                <AlertSealBadge alertId={selectedAlert.id} />
                <div className="grid grid-cols-2 gap-4 text-sm">
                  <div><span className="text-muted-foreground">Source:</span> {selectedAlert.source}</div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-muted-foreground">Source IP:</span>
                    {selectedAlert.sourceIp
                      ? <><IpReputationBadge ip={selectedAlert.sourceIp} /><EnrichmentBadge ip={selectedAlert.sourceIp} /></>
                      : <span className="ml-1 text-muted-foreground">N/A</span>
                    }
                  </div>
                  <div><span className="text-muted-foreground">Destination IP:</span> {selectedAlert.destinationIp || 'N/A'}</div>
                  <div><span className="text-muted-foreground">Rule:</span> <AlertRuleLink alert={selectedAlert} fallback="N/A" /></div>
                  <div><span className="text-muted-foreground">MITRE ATT&CK:</span> {selectedAlert.mitreAttackId || 'N/A'}</div>
                  <div>
                    <span className="text-muted-foreground">Offense:</span>{' '}
                    {selectedAlert.offenseId
                      ? <Link href={alertOffenseHref(selectedAlert.offenseId)} className="text-blue-600 hover:underline dark:text-blue-400" data-testid="link-detail-offense">#{selectedAlert.offenseId.slice(0, 8)}</Link>
                      : 'none'}
                  </div>
                  <div><span className="text-muted-foreground">Owner:</span> {userLabel(selectedAlert.assignedTo)}</div>
                  <div><span className="text-muted-foreground">Duplicates:</span> {selectedAlert.duplicateCount}</div>
                  <div><span className="text-muted-foreground">Created:</span> {formatDateTime(selectedAlert.createdAt)}</div>
                  {selectedAlert.acknowledgedAt && (
                    <div><span className="text-muted-foreground">Acknowledged:</span> {formatDateTime(selectedAlert.acknowledgedAt)}</div>
                  )}
                </div>
                {/* The alert's one Comments thread — read and add in one place.
                    Keyed by the alert, so a draft never carries over to the next one. */}
                <CommentThread
                  key={selectedAlert.id}
                  comments={alertCommentThread(alertNotes, userLabel)}
                  onAdd={(content) => addAlertComment.mutateAsync({ alertId: selectedAlert.id, content })}
                  isPosting={addAlertComment.isPending}
                  isLoading={notesLoading}
                  titleClassName="text-sm font-medium"
                />
                {/* The alert's own history: every acknowledge, escalation and
                    resolution writes a row, and nothing on the page read them. */}
                <div data-testid="alert-notes">
                  <h4 className="text-sm font-medium mb-1">History</h4>
                  {alertHistoryRows.length === 0 ? (
                    <p className="text-xs text-muted-foreground">{notesLoading ? "Loading…" : "Nothing has happened to this alert yet."}</p>
                  ) : (
                    <ul className="space-y-1 max-h-48 overflow-y-auto text-sm">
                      {alertHistoryRows.map((n) => (
                        <li key={n.id} className="flex items-start gap-2" data-testid="alert-note">
                          <Badge variant="outline" className="shrink-0 text-[10px]">{n.noteType.replace(/_/g, ' ')}</Badge>
                          <span className="flex-1 min-w-0">{n.content}</span>
                          <span className="shrink-0 text-xs text-muted-foreground">
                            {userLabel(n.userId)} · {formatDateTime(n.createdAt)}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                {/* AI Investigation */}
                <AlertAiInvestigateButton alert={selectedAlert} />
              </div>
            )}
            <DialogFooter>
              {selectedAlert && !['resolved', 'closed', 'false_positive'].includes(selectedAlert.status) && (
                <>
                  <Button
                    variant="outline"
                    onClick={() => resolveMutation.mutate({ alertId: selectedAlert.id, isFalsePositive: true })}
                    disabled={resolveMutation.isPending}
                  >
                    False Positive
                  </Button>
                  <Button
                    onClick={() => resolveMutation.mutate({ alertId: selectedAlert.id, isFalsePositive: false })}
                    disabled={resolveMutation.isPending}
                  >
                    Resolve
                  </Button>
                </>
              )}
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Escalate: to whom, and why. The target is a user id the route can
            store, or none; the reason lands in the alert's notes. */}
        <Dialog open={!!escalateTarget} onOpenChange={(o) => { if (!o) setEscalateTarget(null); }}>
          <DialogContent className="max-w-md" data-testid="dialog-escalate-alert">
            <DialogHeader>
              <DialogTitle>Escalate alert</DialogTitle>
            </DialogHeader>
            {escalateTarget && (
              <div className="space-y-3 py-2">
                <p className="text-sm text-muted-foreground truncate" title={escalateTarget.title}>{escalateTarget.title}</p>
                <div className="space-y-1">
                  <Label className="text-xs">Escalate to</Label>
                  <Select value={escalateTo} onValueChange={setEscalateTo}>
                    <SelectTrigger data-testid="select-escalate-to">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={NEXT_LEVEL}>Next level (no specific person)</SelectItem>
                      {assignableUsers.map((u) => (
                        <SelectItem key={u.id} value={u.id}>{userLabel(u.id)}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Reason</Label>
                  <Input
                    value={escalateReason}
                    onChange={(e) => setEscalateReason(e.target.value)}
                    maxLength={1000}
                    data-testid="input-escalate-reason"
                  />
                </div>
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={() => setEscalateTarget(null)} disabled={escalateMutation.isPending}>Cancel</Button>
              <Button
                onClick={() => escalateTarget && escalateMutation.mutate({
                  alertId: escalateTarget.id,
                  escalatedTo: escalateTo === NEXT_LEVEL ? null : escalateTo,
                  reason: escalateReason,
                })}
                disabled={escalateMutation.isPending}
                data-testid="button-confirm-escalate"
              >
                {escalateMutation.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                <ArrowUp className="h-4 w-4 mr-1" />
                Escalate
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </RoleGuard>
  );
}
