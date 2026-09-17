import { useState, useEffect, useCallback } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { apiJson, apiRequest } from "@/lib/queryClient";
import { useRoute, useLocation } from "wouter";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Plus,
  Edit3,
  Trash2,
  Share2,
  Eye,
  LayoutDashboard,
  Search,
  Tag,
  Clock,
  Check,
  ArrowLeft,
  Save,
  RefreshCw,
} from "lucide-react";
import { DashboardCreationModal } from "@/components/DashboardCreationModal";
import { DashboardBuilder } from "@/components/DashboardBuilder";
import { ToastAction } from "@/components/ui/toast";
import { useToast } from "@/hooks/use-toast";
import { useRole } from "@/hooks/useRole";
import { copyText } from "@/lib/copyText";
import { DASHBOARD_CATALOG } from "@/lib/navigation";
import type { CustomDashboard } from "@shared/schema";
import { useExternalAddress } from "@/hooks/useExternalAddress";

// ─── Dashboard List View ─────────────────────────────────────────────────────

function DashboardListView() {
  // A shared dashboard link is opened by someone else, on another machine, so
  // it needs the address THEY reach ExSIEM at — not the one this browser is
  // pointed at. See client/src/hooks/useExternalAddress.ts.
  const shareOrigin = useExternalAddress().origin;
  const [, navigate] = useLocation();
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const { data: dashboards = [], isLoading, isError: dashboardsError } = useQuery<CustomDashboard[]>({
    queryKey: ["/api/custom-dashboards"],
  });

  const deleteDashboard = useMutation({
    mutationFn: async (id: string) => {
      await apiRequest(`/api/custom-dashboards/${id}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/custom-dashboards"] });
      toast({ title: "Dashboard Deleted", description: "Dashboard removed successfully." });
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to delete dashboard.", variant: "destructive" });
    },
  });

  const shareDashboard = async (dashboard: CustomDashboard) => {
    const url = `${shareOrigin}/custom-dashboards/${dashboard.id}`;
    if (await copyText(url)) {
      toast({ title: "Link Copied", description: "Dashboard link copied to clipboard." });
    } else {
      toast({ title: "Share URL", description: url });
    }
  };

  const filtered = dashboards.filter((d) =>
    d.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
    d.description?.toLowerCase().includes(searchQuery.toLowerCase())
  );

  // Built-in gallery, from the navigation catalog (the single source of truth
  // for every routed page). Role-gated with the same effectiveRole contract the
  // sidebar and global search use, so the hub never advertises a view that
  // answers with "Access Restricted". The search box filters both sections.
  const { canAccess } = useRole();
  const q = searchQuery.toLowerCase();
  const builtIns = DASHBOARD_CATALOG
    .filter((d) => !d.effectiveRole || canAccess(d.effectiveRole))
    .filter((d) =>
      !q ||
      d.label.toLowerCase().includes(q) ||
      d.description?.toLowerCase().includes(q) ||
      (d.keywords ?? []).some((k) => k.includes(q))
    );

  return (
    <div className="p-6 space-y-6">
      {/* Page Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <LayoutDashboard className="h-6 w-6 text-blue-600" />
            Dashboard Hub
          </h1>
          <p className="text-sm text-gray-500 dark:text-gray-400 mt-1">
            Every dashboard in one place — open a built-in view, or build your own by hand or with AI
          </p>
        </div>
        <Button onClick={() => setShowCreateModal(true)} data-testid="button-create-dashboard">
          <Plus className="h-4 w-4 mr-2" />
          New Dashboard
        </Button>
      </div>

      {/* Search */}
      <div className="relative max-w-sm">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-gray-400" />
        <Input
          placeholder="Search dashboards..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          className="pl-9"
          data-testid="input-search-dashboards"
        />
      </div>

      {/* Built-in dashboards */}
      {builtIns.length > 0 && (
        <div className="space-y-3">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">
            Built-in dashboards
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
            {builtIns.map((d) => {
              const Icon = d.icon;
              return (
                <Card
                  key={d.href}
                  role="link"
                  tabIndex={0}
                  aria-label={`Open ${d.label}`}
                  className="hover:shadow-md hover:border-blue-500/40 transition-all cursor-pointer"
                  onClick={() => navigate(d.href)}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); navigate(d.href); } }}
                  data-testid={`card-builtin${d.href.replace(/\//g, "-")}`}
                >
                  <CardHeader className="pb-2">
                    <CardTitle className="text-base flex items-center gap-2">
                      <Icon className="h-4 w-4 text-blue-600 flex-shrink-0" />
                      <span className="truncate">{d.label}</span>
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-xs text-gray-500 dark:text-gray-400 line-clamp-2">
                      {d.description}
                    </p>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </div>
      )}

      {/* Your dashboards */}
      <h2 className="text-sm font-semibold uppercase tracking-wide text-gray-500 dark:text-gray-400">
        Your dashboards
      </h2>

      {/* Dashboard Grid */}
      {dashboardsError ? (
        <div className="text-center py-16 text-red-500">
          <p>Failed to load dashboards. Please refresh the page.</p>
        </div>
      ) : isLoading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {[1, 2, 3].map((i) => (
            <Card key={i} className="animate-pulse">
              <CardHeader>
                <div className="h-5 bg-gray-200 dark:bg-gray-700 rounded w-3/4" />
                <div className="h-4 bg-gray-200 dark:bg-gray-700 rounded w-1/2 mt-2" />
              </CardHeader>
              <CardContent>
                <div className="h-20 bg-gray-200 dark:bg-gray-700 rounded" />
              </CardContent>
            </Card>
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <div
          className="text-center py-16 border-2 border-dashed border-gray-300 dark:border-gray-700 rounded-lg"
          data-testid="empty-dashboards"
        >
          <LayoutDashboard className="h-12 w-12 mx-auto text-gray-400 mb-4" />
          <h3 className="text-lg font-medium text-foreground mb-2">
            {searchQuery ? "No dashboards found" : "No custom dashboards yet"}
          </h3>
          <p className="text-gray-500 dark:text-gray-400 mb-6">
            {searchQuery
              ? "Try a different search term"
              : "Create your first dashboard to visualize security data"}
          </p>
          {!searchQuery && (
            <Button onClick={() => setShowCreateModal(true)}>
              <Plus className="h-4 w-4 mr-2" />
              Create Dashboard
            </Button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {filtered.map((dashboard) => (
            <Card
              key={dashboard.id}
              className="hover:shadow-md transition-shadow cursor-pointer group"
              data-testid={`card-dashboard-${dashboard.id}`}
            >
              <CardHeader className="pb-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex-1 min-w-0">
                    <CardTitle
                      className="text-base truncate"
                      data-testid={`text-dashboard-name-${dashboard.id}`}
                    >
                      {dashboard.name}
                    </CardTitle>
                    {dashboard.description && (
                      <CardDescription className="mt-1 line-clamp-2">
                        {dashboard.description}
                      </CardDescription>
                    )}
                  </div>
                  {dashboard.isShared && (
                    <Badge variant="secondary" className="flex-shrink-0 text-xs">
                      Shared
                    </Badge>
                  )}
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                {/* Tags */}
                {dashboard.tags && dashboard.tags.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {dashboard.tags.slice(0, 4).map((tag) => (
                      <Badge key={tag} variant="outline" className="text-xs">
                        <Tag className="h-2.5 w-2.5 mr-1" />
                        {tag}
                      </Badge>
                    ))}
                    {dashboard.tags.length > 4 && (
                      <Badge variant="outline" className="text-xs">
                        +{dashboard.tags.length - 4}
                      </Badge>
                    )}
                  </div>
                )}

                {/* Meta */}
                <div className="flex items-center text-xs text-gray-500 dark:text-gray-400 gap-3">
                  <span className="flex items-center gap-1">
                    <Clock className="h-3 w-3" />
                    {dashboard.updatedAt && !isNaN(new Date(dashboard.updatedAt).getTime()) ? new Date(dashboard.updatedAt).toLocaleDateString() : "—"}
                  </span>
                </div>

                {/* Actions */}
                <div className="flex items-center gap-2 pt-1">
                  <Button
                    size="sm"
                    className="flex-1"
                    onClick={() => navigate(`/custom-dashboards/${dashboard.id}`)}
                    data-testid={`button-view-dashboard-${dashboard.id}`}
                  >
                    <Eye className="h-3 w-3 mr-1" />
                    View
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => navigate(`/custom-dashboards/${dashboard.id}?edit=true`)}
                    aria-label={`Edit dashboard ${dashboard.id}`}
                    data-testid={`button-edit-dashboard-${dashboard.id}`}
                  >
                    <Edit3 className="h-3 w-3" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => shareDashboard(dashboard)}
                    data-testid={`button-share-dashboard-${dashboard.id}`}
                    aria-label="Share dashboard"
                    title="Share dashboard"
                  >
                    <Share2 className="h-3 w-3" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="text-red-600 hover:text-red-700"
                    onClick={() => {
                      if (confirm(`Delete "${dashboard.name}"?`)) {
                        deleteDashboard.mutate(dashboard.id);
                      }
                    }}
                    data-testid={`button-delete-dashboard-${dashboard.id}`}
                    aria-label="Delete dashboard"
                    title="Delete dashboard"
                  >
                    <Trash2 className="h-3 w-3" />
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* Create Modal */}
      <DashboardCreationModal
        open={showCreateModal}
        onOpenChange={setShowCreateModal}
        onSuccess={(dashboard) => navigate(`/custom-dashboards/${dashboard.id}?edit=true`)}
      />
    </div>
  );
}

// ─── Dashboard Detail View ───────────────────────────────────────────────────

function DashboardDetailView({ dashboardId }: { dashboardId: string }) {
  // As in DashboardListView: the recipient is not this browser.
  const shareOrigin = useExternalAddress().origin;
  const [, navigate] = useLocation();
  // A freshly-created dashboard (manual or AI) lands here with ?edit=true.
  // Open straight into edit mode and auto-start a refresh timer so the new
  // widgets pull live data as it lands instead of waiting on a manual reload.
  const createdFresh = (() => {
    try {
      return new URLSearchParams(window.location.search).get("edit") === "true";
    } catch {
      return false;
    }
  })();
  const [isEditing, setIsEditing] = useState(createdFresh);
  const [editingName, setEditingName] = useState(false);
  const [nameValue, setNameValue] = useState("");
  const [copied, setCopied] = useState(false);
  // Auto-refresh interval in seconds (null = off). Starts at 30s for a freshly
  // created dashboard so its data populates without intervention.
  const [refreshSeconds, setRefreshSeconds] = useState<number | null>(createdFresh ? 30 : null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastRefreshed, setLastRefreshed] = useState<Date | null>(null);
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // Refresh every widget's *data* (not the layout/widgets-list query, which
  // would clobber unsaved drag edits). Covers all widget data sources:
  // dashboard-stats, offenses, the dashboard-data/* endpoints, and sessions.
  const refreshData = useCallback(async () => {
    setIsRefreshing(true);
    try {
      // refetchType "active" limits the refetch to queries with mounted
      // observers — widgets already run their own refetchInterval, so
      // refetching inactive cache entries here just double-fetches.
      await queryClient.invalidateQueries({
        refetchType: "active",
        predicate: (q) => {
          const k = q.queryKey?.[0];
          return (
            typeof k === "string" &&
            (k.startsWith("/api/dashboard-data") ||
              k === "/api/dashboard-stats" ||
              k === "/api/offenses" ||
              k.startsWith("/api/security/sessions"))
          );
        },
      });
      setLastRefreshed(new Date());
    } finally {
      setIsRefreshing(false);
    }
  }, [queryClient]);

  // Auto-refresh ticker.
  useEffect(() => {
    if (!refreshSeconds) return;
    const id = setInterval(() => {
      // Skip ticks while the tab is hidden — the data refreshes on the next
      // visible tick, and hidden-tab refetches are wasted requests.
      if (document.visibilityState === "hidden") return;
      void refreshData();
    }, refreshSeconds * 1000);
    return () => clearInterval(id);
  }, [refreshSeconds, refreshData]);

  // Prompt the user to load data on a freshly created dashboard. Auto-refresh
  // (30s) is already running, but the popup gives them an immediate one-click
  // refresh so they don't wait for the first tick.
  useEffect(() => {
    if (createdFresh) {
      toast({
        title: "Dashboard ready",
        description: "Click Refresh to load your widgets' latest data. It also auto-refreshes every 30s.",
        action: (
          <ToastAction altText="Refresh now" onClick={() => void refreshData()}>
            Refresh now
          </ToastAction>
        ),
      });
    }
    // The dependency list is intentionally narrower than what the effect reads.
  }, []);

  const { data: dashboard, isLoading } = useQuery<CustomDashboard | null>({
    queryKey: ["/api/custom-dashboards", dashboardId],
    // A missing/forbidden dashboard (404/403 — e.g. a stale or shared link)
    // resolves to null so the friendly "not found" empty state renders instead
    // of trying to draw an error body as a dashboard.
    queryFn: async () => {
      const r = await apiRequest(`/api/custom-dashboards/${dashboardId}`, "GET");
      if (!r.ok) return null;
      return r.json();
    },
    retry: false,
  });

  const updateDashboard = useMutation({
    mutationFn: async (data: Partial<CustomDashboard>) => {
      return await apiJson<CustomDashboard>(`/api/custom-dashboards/${dashboardId}`, "PUT", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/custom-dashboards", dashboardId] });
      queryClient.invalidateQueries({ queryKey: ["/api/custom-dashboards"] });
      toast({ title: "Saved", description: "Dashboard saved successfully." });
      setIsEditing(false);
      setEditingName(false);
    },
    onError: (err: any) => {
      toast({ title: "Error", description: err?.message || "Failed to save dashboard.", variant: "destructive" });
    },
  });

  const handleShare = async () => {
    const url = `${shareOrigin}/custom-dashboards/${dashboardId}`;
    if (await copyText(url)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
      toast({ title: "Link Copied", description: "Dashboard link copied to clipboard." });
    } else {
      toast({ title: "Share URL", description: url });
    }
  };

  const handleNameSave = () => {
    if (nameValue.trim()) {
      updateDashboard.mutate({ name: nameValue.trim() });
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]" data-testid="loading-dashboard-detail">
        <div className="text-muted-foreground">Loading dashboard...</div>
      </div>
    );
  }

  if (!dashboard) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="text-center">
          <p className="text-muted-foreground">Dashboard not found.</p>
          <Button variant="outline" className="mt-4" onClick={() => navigate("/custom-dashboards")}>
            Back to Dashboards
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="p-6 space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => navigate("/custom-dashboards")}
            data-testid="button-back-to-list"
          >
            <ArrowLeft className="h-4 w-4 mr-1" />
            Back
          </Button>

          {editingName ? (
            <div className="flex items-center gap-2">
              <Input
                value={nameValue}
                onChange={(e) => setNameValue(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") handleNameSave();
                  if (e.key === "Escape") setEditingName(false);
                }}
                className="h-8 text-lg font-bold"
                autoFocus
                data-testid="input-dashboard-name-inline"
              />
              <Button size="sm" onClick={handleNameSave} data-testid="button-save-name" aria-label="Save dashboard name" title="Save name">
                <Check className="h-3 w-3" />
              </Button>
            </div>
          ) : (
            <h1
              className="text-xl font-bold text-foreground truncate cursor-pointer hover:text-blue-600 transition-colors"
              onClick={() => {
                setNameValue(dashboard.name);
                setEditingName(true);
              }}
              title="Click to rename"
              data-testid="text-dashboard-title"
            >
              {dashboard.name}
            </h1>
          )}

          <Badge variant={isEditing ? "default" : "outline"}>
            {isEditing ? "Edit Mode" : "View Mode"}
          </Badge>
          {dashboard.isShared && <Badge variant="secondary">Shared</Badge>}
        </div>

        <div className="flex items-center gap-2">
          {/* Auto-refresh interval */}
          <select
            value={refreshSeconds ?? 0}
            onChange={(e) => setRefreshSeconds(Number(e.target.value) || null)}
            className="h-8 rounded-md border border-input bg-background px-2 text-xs"
            title="Auto-refresh interval"
            data-testid="select-auto-refresh"
          >
            <option value={0}>Auto-refresh: Off</option>
            <option value={30}>Every 30s</option>
            <option value={60}>Every 1m</option>
            <option value={300}>Every 5m</option>
          </select>

          {/* Manual refresh */}
          <Button
            variant="outline"
            size="sm"
            onClick={() => void refreshData()}
            disabled={isRefreshing}
            title={lastRefreshed ? `Last refreshed ${lastRefreshed.toLocaleTimeString()}` : "Refresh widget data"}
            data-testid="button-refresh-dashboard"
          >
            <RefreshCw className={`h-4 w-4 mr-1 ${isRefreshing ? "animate-spin" : ""}`} />
            Refresh
          </Button>

          <Button
            variant="outline"
            size="sm"
            onClick={handleShare}
            data-testid="button-share"
          >
            {copied ? <Check className="h-4 w-4 mr-1" /> : <Share2 className="h-4 w-4 mr-1" />}
            {copied ? "Copied!" : "Share"}
          </Button>

          {isEditing ? (
            <>
              <Button
                size="sm"
                onClick={() => updateDashboard.mutate({})}
                disabled={updateDashboard.isPending}
                data-testid="button-save-dashboard"
              >
                <Save className="h-4 w-4 mr-1" />
                {updateDashboard.isPending ? "Saving..." : "Save"}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setIsEditing(false)}
                data-testid="button-cancel-edit"
              >
                Cancel
              </Button>
            </>
          ) : (
            <Button
              size="sm"
              variant="outline"
              onClick={() => setIsEditing(true)}
              data-testid="button-edit-mode"
            >
              <Edit3 className="h-4 w-4 mr-1" />
              Edit
            </Button>
          )}
        </div>
      </div>

      {/* Builder */}
      <DashboardBuilder
        dashboardId={dashboardId}
        isEditing={isEditing}
        onSave={() => updateDashboard.mutate({})}
        onCancel={() => setIsEditing(false)}
      />
    </div>
  );
}

// ─── Page Router ─────────────────────────────────────────────────────────────

export default function CustomDashboardsPage() {
  const [matchDetail, paramsDetail] = useRoute("/custom-dashboards/:id");

  if (matchDetail && paramsDetail?.id) {
    return (
      <RoleGuard minimum="analyst" fallback="page">
        <DashboardDetailView dashboardId={paramsDetail.id} />
      </RoleGuard>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <DashboardListView />
    </RoleGuard>
  );
}
