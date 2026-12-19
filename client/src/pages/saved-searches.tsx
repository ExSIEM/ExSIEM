import { useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { AiDraftButton } from "@/components/AiDraftButton";
import { Input } from "@/components/ui/input";
import { NumberInput } from "@/components/ui/number-input";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter, DialogTrigger } from "@/components/ui/dialog";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { InheritedBadge, OptOutButton, PropagatedBadge, PropagationSwitches, usePropagationScope } from "@/components/tenants/PropagationControls";
import { Link } from "wouter";
import { logSearchHrefFor } from "@/lib/exqlWindow";
import {
  Bookmark,
  Play,
  Plus,
  Trash2,
  Edit,
  Clock,
  Bell,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Loader2,
  Search,
} from "lucide-react";
import SIEMNavigation from "@/components/SIEMNavigation";
import { formatDateTime, formatNumber } from "@/lib/clock";

interface CachedResult {
  cached: boolean;
  cachedAt: string | null;
  totalCount: number | null;
  complete: boolean;
}

function timeAgo(iso: string | null): string {
  if (!iso) return "";
  const ms = Date.now() - new Date(iso).getTime();
  if (ms < 0) return "now";
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

/**
 * Renders a small "Last result: N · X ago" badge per saved-search row.
 * Hits /api/saved-searches/:id/cached — sub-10ms response from the
 * materialised result cache, no ExQL re-execution.
 *
 * Silently renders nothing on error so a broken cache lookup never
 * breaks list rendering. Refetches every 60s so the timestamp stays
 * roughly fresh without hammering the API.
 */
function CachedPreview({ searchId }: { searchId: string }) {
  const { data } = useQuery<CachedResult>({
    queryKey: [`/api/saved-searches/${searchId}/cached`],
    refetchInterval: 60_000,
    retry: false,
  });
  if (!data) return null;
  if (!data.cached) {
    return (
      <Badge variant="outline" className="text-xs bg-muted text-gray-500 dark:text-gray-400" data-testid={`cached-${searchId}`}>
        Not yet run
      </Badge>
    );
  }
  const ago = timeAgo(data.cachedAt);
  const count = data.totalCount ?? 0;
  const truncated = !data.complete;
  return (
    <Badge variant="outline" className="text-xs bg-blue-50 text-blue-700" data-testid={`cached-${searchId}`}>
      Last result: {formatNumber(count)}{truncated ? "+" : ""} · {ago}
    </Badge>
  );
}

interface SavedSearch {
  id: string;
  name: string;
  query: string;
  description?: string;
  schedule?: string;
  isEnabled: boolean;
  alertOnResults: boolean;
  alertSeverity: "critical" | "high" | "medium" | "low";
  alertMinResults: number;
  createdAt: string;
  updatedAt: string;
  runCount: number;
  lastRunAt?: string;
  lastRunResults?: number;
  lastRunMs?: number;
  // Policy propagation (tenant hierarchy, phase 2b): an own search can be
  // listed and run in the tenants below; an inherited one arrives read-only,
  // marked with the owner's NAME, runnable here over this tenant's events.
  appliesToChildren?: boolean;
  childMayDisable?: boolean;
  inherited?: boolean;
  inheritedFrom?: string | null;
  readOnly?: boolean;
  optedOut?: boolean;
  inheritedBy?: number;
  optOutCount?: number;
}

const SCHEDULE_PRESETS = [
  { label: "Every 5 minutes", value: "*/5 * * * *" },
  { label: "Every 15 minutes", value: "*/15 * * * *" },
  { label: "Every 30 minutes", value: "*/30 * * * *" },
  { label: "Every hour", value: "0 * * * *" },
  { label: "Every 6 hours", value: "0 */6 * * *" },
  { label: "Every day at 9am", value: "0 9 * * *" },
  { label: "Manual only", value: "" },
];

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function SavedSearchesPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [editingSearch, setEditingSearch] = useState<SavedSearch | null>(null);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [lastRunResult, setLastRunResult] = useState<any>(null);

  const { data: searches = [], isLoading, isError: searchesError } = useQuery<SavedSearch[]>({
    queryKey: ["/api/saved-searches"],
    refetchInterval: 30000,
  });
  // The propagation switches are offered only where they can reach something.
  const { hasDescendants } = usePropagationScope();

  const [formData, setFormData] = useState({
    name: "",
    description: "",
    query: "",
    schedule: "",
    isEnabled: true,
    alertOnResults: false,
    alertSeverity: "medium" as "critical" | "high" | "medium" | "low",
    alertMinResults: 1,
    appliesToChildren: false,
    childMayDisable: false,
  });

  const resetForm = () => {
    setFormData({
      name: "",
      description: "",
      query: "",
      schedule: "",
      isEnabled: true,
      alertOnResults: false,
      alertSeverity: "medium",
      alertMinResults: 1,
      appliesToChildren: false,
      childMayDisable: false,
    });
    setEditingSearch(null);
  };

  // A child's opt-out of an inherited search (where the owner allows it).
  const optOutMutation = useMutation({
    mutationFn: async ({ id, optOut }: { id: string; optOut: boolean }) =>
      apiJson(`/api/saved-searches/${id}/opt-out`, optOut ? "POST" : "DELETE", optOut ? { reason: "opted out from the saved searches page" } : undefined),
    onSuccess: (_d, vars) => {
      void queryClient.invalidateQueries({ queryKey: ["/api/saved-searches"] });
      toast({ title: vars.optOut ? "Opted out" : "Opted back in" });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Could not change the opt-out.", variant: "destructive" }),
  });

  const createMutation = useMutation({
    mutationFn: async (data: typeof formData) => apiJson("/api/saved-searches", "POST", data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/saved-searches"] });
      toast({ title: "Saved search created" });
      setIsCreateOpen(false);
      resetForm();
    },
    onError: (e: any) => toast({ title: "Create failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const updateMutation = useMutation({
    mutationFn: async (data: { id: string; patch: any }) => apiJson(`/api/saved-searches/${data.id}`, "PATCH", data.patch),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/saved-searches"] });
      toast({ title: "Saved search updated" });
      setIsCreateOpen(false);
      resetForm();
    },
    onError: (e: any) => toast({ title: "Update failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => apiJson(`/api/saved-searches/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/saved-searches"] });
      toast({ title: "Saved search deleted" });
    },
    onError: (e: any) => toast({ title: "Delete failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const runMutation = useMutation({
    mutationFn: async (id: string) => {
      setRunningId(id);
      return apiJson(`/api/saved-searches/${id}/run`, "POST", {});
    },
    onSuccess: (result, id) => {
      setLastRunResult(result);
      queryClient.invalidateQueries({ queryKey: ["/api/saved-searches"] });
      // The row's "Last result N · ago" badge reads its own key, which the list
      // key above does not match (keys match element-wise); the server rewrote
      // that cache on this run.
      void queryClient.invalidateQueries({ queryKey: [`/api/saved-searches/${id}/cached`] });
      // executeExQL answers { success:false, error } on a parse error or a tier
      // timeout rather than throwing, so a failed run used to toast "0 results".
      const r = (result as any)?.result;
      if (r && r.success === false) {
        toast({ title: "Search failed", description: r.error || "The query did not run", variant: "destructive" });
      } else {
        toast({ title: "Search executed", description: `${r?.totalCount || 0} results` });
      }
      // Clear the spinner of the row that ran — not of whichever row is running now.
      setRunningId((cur) => (cur === id ? null : cur));
    },
    onError: (e: any, id) => {
      toast({ title: "Run failed", description: e?.message || 'Operation failed', variant: "destructive" });
      setRunningId((cur) => (cur === id ? null : cur));
    },
  });

  const toggleMutation = useMutation({
    mutationFn: async (data: { id: string; isEnabled: boolean }) =>
      apiJson(`/api/saved-searches/${data.id}`, "PATCH", { isEnabled: data.isEnabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["/api/saved-searches"] }),
    onError: (e: any) => toast({ title: "Toggle failed", description: e?.message || 'Operation failed', variant: "destructive" }),
  });

  const openEdit = (search: SavedSearch) => {
    setEditingSearch(search);
    setFormData({
      name: search.name,
      description: search.description || "",
      query: search.query,
      schedule: search.schedule || "",
      isEnabled: search.isEnabled,
      alertOnResults: search.alertOnResults,
      alertSeverity: search.alertSeverity,
      alertMinResults: search.alertMinResults,
      appliesToChildren: search.appliesToChildren === true,
      childMayDisable: search.childMayDisable === true,
    });
    setIsCreateOpen(true);
  };

  const handleSubmit = () => {
    if (!formData.name || !formData.query) {
      toast({ title: "Name and query are required", variant: "destructive" });
      return;
    }
    if (editingSearch) {
      updateMutation.mutate({ id: editingSearch.id, patch: formData });
    } else {
      createMutation.mutate(formData);
    }
  };

  const severityColor = (sev: string) => {
    switch (sev) {
      case "critical": return "bg-red-100 text-red-800";
      case "high": return "bg-orange-100 text-orange-800";
      case "medium": return "bg-yellow-100 text-yellow-800";
      default: return "bg-muted text-muted-foreground";
    }
  };

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
        {!embedded && <SIEMNavigation title="Saved Searches" icon={Bookmark} />}
        <div className="container mx-auto p-6 space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-3xl font-bold flex items-center gap-2">
                <Bookmark className="h-8 w-8" /> Saved Searches
              </h1>
              <p className="text-muted-foreground">Schedule ExQL queries and get alerted when results match</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
            <AiDraftButton kind="saved_search" what="saved search"
              example="Failed admin logins from outside the country, checked every hour, alert me when there are any"
              onApply={(d) => { setEditingSearch(null); setFormData((f) => ({ ...f, appliesToChildren: false, childMayDisable: false, ...d })); setIsCreateOpen(true); }} />
            <Dialog open={isCreateOpen} onOpenChange={(o) => { setIsCreateOpen(o); if (!o) resetForm(); }}>
              <DialogTrigger asChild>
                <Button data-testid="btn-new-search"><Plus className="h-4 w-4 mr-2" /> New Saved Search</Button>
              </DialogTrigger>
              <DialogContent className="max-w-2xl">
                <DialogHeader>
                  <DialogTitle>{editingSearch ? "Edit" : "Create"} Saved Search</DialogTitle>
                </DialogHeader>
                <div className="space-y-4">
                  <div>
                    <Label>Name</Label>
                    <Input
                      value={formData.name}
                      onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                      placeholder="e.g. Failed SSH logins from external IPs"
                    />
                  </div>
                  <div>
                    <Label>Description (optional)</Label>
                    <Textarea
                      value={formData.description}
                      onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                      placeholder="What does this search detect?"
                      rows={2}
                    />
                  </div>
                  <div>
                    <Label>ExQL Query</Label>
                    <Textarea
                      value={formData.query}
                      onChange={(e) => setFormData({ ...formData, query: e.target.value })}
                      placeholder='category=authentication level=error last 1h | top 10 sourceIp'
                      rows={3}
                      className="font-mono text-sm"
                    />
                  </div>
                  <div>
                    <Label>Schedule</Label>
                    <Select value={formData.schedule || "manual"} onValueChange={(v) => setFormData({ ...formData, schedule: v === "manual" ? "" : v })}>
                      <SelectTrigger><SelectValue placeholder="Manual only" /></SelectTrigger>
                      <SelectContent>
                        {SCHEDULE_PRESETS.map((p) => (
                          <SelectItem key={p.value || "manual"} value={p.value || "manual"}>{p.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex items-center justify-between">
                    <Label>Enabled</Label>
                    <Switch checked={formData.isEnabled} onCheckedChange={(v) => setFormData({ ...formData, isEnabled: v })} />
                  </div>
                  <div className="flex items-center justify-between border-t pt-4">
                    <Label>Create alert when results found</Label>
                    <Switch checked={formData.alertOnResults} onCheckedChange={(v) => setFormData({ ...formData, alertOnResults: v })} />
                  </div>
                  {formData.alertOnResults && (
                    <>
                      <div>
                        <Label>Alert Severity</Label>
                        <Select value={formData.alertSeverity} onValueChange={(v: any) => setFormData({ ...formData, alertSeverity: v })}>
                          <SelectTrigger><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="critical">Critical</SelectItem>
                            <SelectItem value="high">High</SelectItem>
                            <SelectItem value="medium">Medium</SelectItem>
                            <SelectItem value="low">Low</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div>
                        <Label>Minimum Results to Trigger</Label>
                        <NumberInput
                          min={1}
                          value={formData.alertMinResults}
                          onValueChange={(v) => setFormData({ ...formData, alertMinResults: v })}
                          fallback={1}
                        />
                      </div>
                    </>
                  )}
                  {hasDescendants && (
                    <PropagationSwitches kind="savedSearch" value={{ appliesToChildren: formData.appliesToChildren, childMayDisable: formData.childMayDisable }}
                      onChange={(next) => setFormData({ ...formData, ...next })} />
                  )}
                </div>
                <DialogFooter>
                  <Button variant="outline" onClick={() => setIsCreateOpen(false)}>Cancel</Button>
                  <Button onClick={handleSubmit} disabled={createMutation.isPending || updateMutation.isPending}>
                    {(createMutation.isPending || updateMutation.isPending) && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                    {editingSearch ? "Update" : "Create"}
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
            </div>
          </div>

          {/* Saved search list */}
          {isLoading ? (
            <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin" /></div>
          ) : searchesError ? (
            <Card>
              <CardContent className="py-12 text-center text-red-500">
                <p>Failed to load saved searches. Please refresh the page.</p>
              </CardContent>
            </Card>
          ) : searches.length === 0 ? (
            <Card>
              <CardContent className="py-12 text-center text-muted-foreground">
                <Search className="h-12 w-12 mx-auto mb-3 opacity-50" />
                <p>No saved searches yet.</p>
                <p className="text-sm mt-1">Create one to schedule ExQL queries and get alerted on matches.</p>
              </CardContent>
            </Card>
          ) : (
            <div className="grid gap-4">
              {searches.map((search) => (
                <Card key={search.id} data-testid={`search-${search.id}`}>
                  <CardHeader>
                    <div className="flex items-start justify-between">
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-1">
                          <CardTitle className="text-lg">{search.name}</CardTitle>
                          {search.isEnabled ? (
                            <Badge variant="outline" className="bg-green-50 text-green-700">
                              <CheckCircle2 className="h-3 w-3 mr-1" /> Enabled
                            </Badge>
                          ) : (
                            <Badge variant="outline" className="bg-gray-100 text-gray-600">
                              <XCircle className="h-3 w-3 mr-1" /> Disabled
                            </Badge>
                          )}
                          {search.alertOnResults && (
                            <Badge className={severityColor(search.alertSeverity)}>
                              <Bell className="h-3 w-3 mr-1" /> Alerts {search.alertSeverity}
                            </Badge>
                          )}
                          {search.schedule && (
                            <Badge variant="outline">
                              <Clock className="h-3 w-3 mr-1" /> {search.schedule}
                            </Badge>
                          )}
                          {search.inherited && <InheritedBadge id={search.id} from={search.inheritedFrom} optedOut={search.optedOut} kind="savedSearch" />}
                          {!search.inherited && search.appliesToChildren && <PropagatedBadge id={search.id} reaches={search.inheritedBy} optOutCount={search.optOutCount} childMayDisable={search.childMayDisable} />}
                        </div>
                        {search.description && (
                          <CardDescription>{search.description}</CardDescription>
                        )}
                        <pre className="mt-2 p-2 rounded bg-muted text-xs font-mono overflow-x-auto">{search.query}</pre>
                      </div>
                      <div className="flex items-center gap-2 ml-4">
                        {/* The stored text is the executed ExQL (window and filters
                            in the text), so Log Search can run it exactly, on the
                            range it carries, with the results page's facets, rows
                            and pivots — this page's own result view is a raw dump. */}
                        <Link href={logSearchHrefFor(search.query)} data-testid={`link-open-in-log-search-${search.id}`} title={`Open "${search.name}" in Log Search and run it there`}>
                          <Button size="sm" variant="outline" aria-label={`Open ${search.name} in Log Search`}>
                            <Search className="h-4 w-4 mr-1" />
                            Open in Log Search
                          </Button>
                        </Link>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => runMutation.mutate(search.id)}
                          disabled={runningId === search.id}
                          data-testid={`btn-run-${search.id}`}
                          aria-label={`Run ${search.name}`}
                          title={`Run ${search.name}`}
                        >
                          {runningId === search.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                        </Button>
                        {search.inherited ? (
                          // Read-only here: the parent edits it, once, for every tenant it reaches.
                          <div className="flex items-center gap-2" data-testid={`row-readonly-${search.id}`}>
                            <span className="text-xs text-muted-foreground">Read-only</span>
                            {search.childMayDisable && (
                              <OptOutButton id={search.id} optedOut={search.optedOut === true} pending={optOutMutation.isPending} onToggle={(optOut) => optOutMutation.mutate({ id: search.id, optOut })} />
                            )}
                          </div>
                        ) : (
                        <>
                        <Switch
                          checked={search.isEnabled}
                          onCheckedChange={(v) => toggleMutation.mutate({ id: search.id, isEnabled: v })}
                          aria-label={`${search.isEnabled ? 'Disable' : 'Enable'} ${search.name}`}
                        />
                        <Button size="sm" variant="ghost" onClick={() => openEdit(search)} aria-label={`Edit ${search.name}`} title={`Edit ${search.name}`}>
                          <Edit className="h-4 w-4" />
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => { if (confirm(`Delete "${search.name}"?`)) deleteMutation.mutate(search.id); }}
                          disabled={deleteMutation.isPending && deleteMutation.variables === search.id}
                          aria-label={`Delete ${search.name}`}
                          title={`Delete ${search.name}`}
                        >
                          {deleteMutation.isPending && deleteMutation.variables === search.id ? (
                            <Loader2 className="h-4 w-4 animate-spin text-red-500" />
                          ) : (
                            <Trash2 className="h-4 w-4 text-red-500" />
                          )}
                        </Button>
                        </>
                        )}
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="flex items-center gap-4 text-xs text-muted-foreground flex-wrap">
                      <CachedPreview searchId={search.id} />
                      <span>Runs: {search.runCount || 0}</span>
                      {search.lastRunAt && !isNaN(new Date(search.lastRunAt).getTime()) && <span>Last: {formatDateTime(search.lastRunAt)}</span>}
                      {search.lastRunResults != null && <span>Last results: {search.lastRunResults}</span>}
                      {search.lastRunMs != null && <span>Took: {search.lastRunMs}ms</span>}
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          )}

          {/* Last run result inline display */}
          {lastRunResult && (
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle>Last Run Result</CardTitle>
                  <Button size="sm" variant="ghost" onClick={() => setLastRunResult(null)}>×</Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="flex items-center gap-4 mb-3 text-sm">
                  <Badge>{lastRunResult.result?.totalCount || 0} results</Badge>
                  <span className="text-muted-foreground">Query: <code className="font-mono">{lastRunResult.query}</code></span>
                </div>
                {Array.isArray(lastRunResult.result?.rows) && lastRunResult.result.rows.length > 0 && (
                  <div className="max-h-80 overflow-y-auto">
                    <pre className="text-xs font-mono">{JSON.stringify(lastRunResult.result.rows.slice(0, 20), null, 2)}</pre>
                  </div>
                )}
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </RoleGuard>
  );
}
