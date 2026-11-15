import { useState, useEffect, useRef } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { formatDateTime } from "@/lib/clock";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Separator } from "@/components/ui/separator";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import SIEMNavigation from "@/components/SIEMNavigation";
import {
  Search, Plus, Trash2, RefreshCw, ChevronDown, ChevronUp,
  Globe, Activity, AlertTriangle, Shield, FileText,
  Loader2, CheckCircle2, XCircle, Clock, Wifi, WifiOff,
  Server, Database, Zap, Eye, PlugZap
} from "lucide-react";

// ── Types ─────────────────────────────────────────────────────────────────────

interface FederatedInstance {
  id: string;
  name: string;
  description?: string;
  baseUrl: string;
  isActive: boolean;
  lastSeenAt?: string;
  lastPingMs?: number;
  version?: string;
  instanceTenantId?: string;
  tags?: Record<string, string>;
  createdAt: string;
}

interface FederatedResult {
  id: string;
  queryId: string;
  instanceId: string;
  instanceName: string;
  resultType: "log" | "alert" | "offense" | "ioc";
  resultData: Record<string, unknown>;
  relevanceScore: number;
  error?: string;
}

/**
 * What happened to each instance the analyst asked to search — the server's
 * per-instance receipt (server/federatedSearch.ts). Without it an inactive
 * instance vanished silently, a blocked one returned nothing with no error,
 * and a remote failure became an empty list: partners down read as "no
 * results".
 */
interface FederatedInstanceStatus {
  instanceId: string;
  instanceName: string;
  status: "searched" | "zero" | "error" | "skipped";
  reason?: string;
  count: number;
}

type ResultType = "all" | "logs" | "alerts" | "offenses" | "iocs";

// ── Helpers ───────────────────────────────────────────────────────────────────

function StatusDot({ ok, ms }: { ok: boolean; ms?: number }) {
  return (
    <span className="flex items-center gap-1.5">
      <span
        className={`inline-block w-2.5 h-2.5 rounded-full ${ok ? "bg-green-500" : "bg-red-500"}`}
      />
      {ms !== undefined && ms > 0 && (
        <span className="text-xs text-muted-foreground">{ms}ms</span>
      )}
    </span>
  );
}

function resultTypeIcon(type: string) {
  switch (type) {
    case "alert":
      return <AlertTriangle className="h-4 w-4 text-yellow-400" />;
    case "offense":
      return <Shield className="h-4 w-4 text-red-400" />;
    case "ioc":
      return <Zap className="h-4 w-4 text-purple-400" />;
    default:
      return <FileText className="h-4 w-4 text-blue-400" />;
  }
}

const formatTs = (ts?: string): string => formatDateTime(ts);

function resultSummary(r: FederatedResult): string {
  const d = r.resultData;
  if (typeof d.message === "string") return d.message.slice(0, 120);
  if (typeof d.name === "string") return d.name;
  if (typeof d.description === "string") return (d.description as string).slice(0, 120);
  if (typeof d.value === "string") return d.value;
  return JSON.stringify(d).slice(0, 120);
}

function resultTimestamp(r: FederatedResult): string {
  const d = r.resultData;
  return formatTs(
    (d.timestamp || d.createdAt || d.created_at || d.time) as string | undefined,
  );
}

// ── Instance card ─────────────────────────────────────────────────────────────

function InstanceCard({
  instance,
  onPing,
  onDelete,
  pinging,
}: {
  instance: FederatedInstance;
  onPing: (id: string) => void;
  onDelete: (id: string) => void;
  pinging: boolean;
}) {
  const isRecent =
    instance.lastSeenAt
      ? Date.now() - new Date(instance.lastSeenAt).getTime() < 10 * 60 * 1000
      : false;

  return (
    <Card className="bg-card border-border">
      <CardHeader className="pb-2">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-muted-foreground" />
            <CardTitle className="text-sm font-semibold">{instance.name}</CardTitle>
          </div>
          <StatusDot ok={isRecent && instance.isActive} ms={instance.lastPingMs ?? undefined} />
        </div>
        <CardDescription className="text-xs font-mono break-all">{instance.baseUrl}</CardDescription>
      </CardHeader>
      <CardContent className="pt-0 space-y-2">
        {instance.description && (
          <p className="text-xs text-muted-foreground">{instance.description}</p>
        )}
        <div className="flex flex-wrap gap-1 text-xs text-muted-foreground">
          {instance.lastSeenAt && (
            <span className="flex items-center gap-1">
              <Clock className="h-3 w-3" />
              {formatTs(instance.lastSeenAt)}
            </span>
          )}
          {instance.version && (
            <Badge variant="outline" className="text-[10px] px-1">{instance.version}</Badge>
          )}
        </div>
        <div className="flex gap-1 pt-1">
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-2 text-xs"
            onClick={() => onPing(instance.id)}
            disabled={pinging}
          >
            {pinging ? <Loader2 className="h-3 w-3 animate-spin" /> : <Activity className="h-3 w-3" />}
            <span className="ml-1">Ping</span>
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-2 text-xs text-destructive hover:text-destructive"
            aria-label={`Delete search instance ${instance.id}`}
            onClick={() => { if (confirm(`Delete search instance "${instance.name}"? This cannot be undone.`)) onDelete(instance.id); }}
          >
            <Trash2 className="h-3 w-3" />
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

// ── Add instance dialog ────────────────────────────────────────────────────────

function AddInstanceDialog({
  open,
  onOpenChange,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [form, setForm] = useState({
    name: "",
    description: "",
    baseUrl: "",
    apiKey: "",
    instanceTenantId: "",
  });
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; ms: number; status?: number } | null>(null);

  const saveMutation = useMutation({
    mutationFn: (data: typeof form) =>
      apiJson("/api/federated/instances", "POST", data),
    onSuccess: () => {
      toast({ title: "Instance added", description: `${form.name} has been registered.` });
      onOpenChange(false);
      onSaved();
      setForm({ name: "", description: "", baseUrl: "", apiKey: "", instanceTenantId: "" });
      setTestResult(null);
    },
    onError: (err: any) =>
      toast({ title: "Failed to add instance", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  async function handleTest() {
    if (!form.baseUrl) return;
    setTesting(true);
    setTestResult(null);
    try {
      const start = Date.now();
      const res = await fetch(`${form.baseUrl}/api/health`);
      const ms = Date.now() - start;
      // Only a 2xx is "connected": a 401/403 means the node is there but refused us,
      // a 404 means there is no ExSIEM health endpoint at that URL. Both used to
      // render green as "Connected" (the old test was status < 500).
      setTestResult({ ok: res.ok, ms, status: res.status });
    } catch {
      setTestResult({ ok: false, ms: 0 });
    } finally {
      setTesting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <PlugZap className="h-5 w-5 text-cyan-400" />
            Add Federated Instance
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-3">
          <div>
            <Label htmlFor="fed-name">Name *</Label>
            <Input
              id="fed-name"
              placeholder="SIEM Branch Office"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </div>
          <div>
            <Label htmlFor="fed-desc">Description</Label>
            <Input
              id="fed-desc"
              placeholder="Remote instance in EU region"
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
            />
          </div>
          <div>
            <Label htmlFor="fed-url">Base URL *</Label>
            <div className="flex gap-2">
              <Input
                id="fed-url"
                placeholder="https://siem2.company.com"
                value={form.baseUrl}
                onChange={(e) => setForm({ ...form, baseUrl: e.target.value })}
                className="flex-1"
              />
              <Button
                variant="outline"
                size="sm"
                onClick={handleTest}
                disabled={testing || !form.baseUrl}
                className="shrink-0"
              >
                {testing ? <Loader2 className="h-3 w-3 animate-spin" /> : <Activity className="h-3 w-3" />}
                <span className="ml-1">Test</span>
              </Button>
            </div>
            {testResult && (
              <p className={`text-xs mt-1 flex items-center gap-1 ${testResult.ok ? "text-green-400" : "text-red-400"}`}>
                {testResult.ok
                  ? <><CheckCircle2 className="h-3 w-3" /> Connected ({testResult.ms}ms)</>
                  : testResult.status === 401 || testResult.status === 403
                    ? <><XCircle className="h-3 w-3" /> Reachable, but refused (HTTP {testResult.status}) — check the API token</>
                    : testResult.status === 404
                      ? <><XCircle className="h-3 w-3" /> Reachable, but no ExSIEM health endpoint at this URL (HTTP 404)</>
                      : <><XCircle className="h-3 w-3" /> Unreachable{testResult.status ? ` (HTTP ${testResult.status})` : ""}</>}
              </p>
            )}
          </div>
          <div>
            <Label htmlFor="fed-key">API Key *</Label>
            <Input
              id="fed-key"
              type="password"
              placeholder="Shared API key from remote instance"
              value={form.apiKey}
              onChange={(e) => setForm({ ...form, apiKey: e.target.value })}
            />
          </div>
          <div>
            <Label htmlFor="fed-tid">Remote Tenant ID</Label>
            <Input
              id="fed-tid"
              placeholder="Leave blank for default tenant"
              value={form.instanceTenantId}
              onChange={(e) => setForm({ ...form, instanceTenantId: e.target.value })}
            />
          </div>
        </div>
        <DialogFooter className="gap-2">
          <Button variant="outline" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button
            onClick={() => saveMutation.mutate(form)}
            disabled={saveMutation.isPending || !form.name || !form.baseUrl || !form.apiKey}
          >
            {saveMutation.isPending && <Loader2 className="h-4 w-4 animate-spin mr-2" />}
            Add Instance
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ── Main page ──────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function FederatedSearchPage({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // UI state
  const [searchQuery, setSearchQuery] = useState("");
  const [resultType, setResultType] = useState<ResultType>("all");
  const [selectedInstances, setSelectedInstances] = useState<Set<string>>(new Set());
  const [addDialogOpen, setAddDialogOpen] = useState(false);
  const [mgmtOpen, setMgmtOpen] = useState(false);
  const [searchResults, setSearchResults] = useState<FederatedResult[] | null>(null);
  const [instanceStatuses, setInstanceStatuses] = useState<FederatedInstanceStatus[]>([]);
  const [searching, setSearching] = useState(false);
  const [pingingId, setPingingId] = useState<string | null>(null);

  // Fetch instances
  const { data: instances = [] as FederatedInstance[], isLoading: loadingInstances, isError: instancesError } =
    useQuery<FederatedInstance[]>({
      queryKey: ["/api/federated/instances"],
      refetchInterval: 30_000,
    });

  // Fetch search history
  const { data: history = [] as any[] } = useQuery<any[]>({
    queryKey: ["/api/federated/search/history"],
  });

  // Delete instance
  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiJson(`/api/federated/instances/${id}`, "DELETE"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/federated/instances"] });
      toast({ title: "Instance removed" });
    },
    onError: (err: any) =>
      toast({ title: "Failed to remove", description: err?.message || 'Operation failed', variant: "destructive" }),
  });

  // Ping instance
  async function handlePing(id: string) {
    setPingingId(id);
    try {
      const res = await apiJson<{ ok: boolean; ms: number; error?: string }>(
        `/api/federated/instances/${id}/ping`,
        "POST",
      );
      queryClient.invalidateQueries({ queryKey: ["/api/federated/instances"] });
      toast({
        title: res.ok ? "Instance reachable" : "Instance unreachable",
        description: res.ok ? `Responded in ${res.ms}ms` : res.error || "Timeout",
        variant: res.ok ? "default" : "destructive",
      });
    } catch (err: any) {
      toast({ title: "Ping failed", description: err?.message || 'Operation failed', variant: "destructive" });
    } finally {
      setPingingId(null);
    }
  }

  // Toggle instance selection
  // Seed the selection with ALL instances once loaded so `checked` is a direct
  // membership test. Previously the set started empty and `checked` treated
  // empty as "all checked" — so unchecking one box ADDED it, leaving only that
  // one checked and searched (the exact inverse of intent).
  // Auto-select instances as they APPEAR (initial load selects all; an instance
  // registered later is also auto-selected), instead of a one-shot seed that silently
  // excluded newly-added instances from searches. Tracks known ids so a user-unchecked
  // instance stays unchecked — only genuinely new ids are added.
  const knownIdsRef = useRef<Set<string>>(new Set());
  useEffect(() => {
    if (instances.length === 0) return;
    const newIds = instances.map((i) => i.id).filter((id) => !knownIdsRef.current.has(id));
    if (newIds.length === 0) return;
    setSelectedInstances((prev) => {
      const next = new Set(prev);
      for (const id of newIds) next.add(id);
      return next;
    });
    for (const id of newIds) knownIdsRef.current.add(id);
  }, [instances]);

  function toggleInstance(id: string) {
    setSelectedInstances((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  }

  function selectAll() {
    setSelectedInstances(new Set(instances.map((i) => i.id)));
  }

  function deselectAll() {
    setSelectedInstances(new Set());
  }

  // Execute search
  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!searchQuery.trim()) return;

    setSearching(true);
    setSearchResults(null);

    // "None" means none. This used to substitute every instance for an empty
    // selection, silently inverting the analyst's scoping choice.
    if (selectedInstances.size === 0) {
      toast({ title: "No instances selected", description: "Select at least one instance to search.", variant: "destructive" });
      setSearching(false);
      return;
    }
    const ids = Array.from(selectedInstances);

    try {
      const data = await apiJson<{ results: FederatedResult[]; instances?: FederatedInstanceStatus[]; count: number }>(
        "/api/federated/search",
        "POST",
        {
          query: searchQuery,
          resultType: resultType === "all" ? undefined : resultType,
          instanceIds: ids,
        },
      );
      setSearchResults(data.results || []);
      setInstanceStatuses(data.instances ?? []);
      queryClient.invalidateQueries({ queryKey: ["/api/federated/search/history"] });
    } catch (err: any) {
      toast({ title: "Search failed", description: err?.message || 'Operation failed', variant: "destructive" });
      setSearchResults([]);
      setInstanceStatuses([]);
    } finally {
      setSearching(false);
    }
  }

  // Group results by instance
  const resultsByInstance = (searchResults || []).reduce<
    Record<string, FederatedResult[]>
  >((acc, r) => {
    const key = r.instanceName || r.instanceId;
    if (!acc[key]) acc[key] = [];
    acc[key].push(r);
    return acc;
  }, {});

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div>
      {!embedded && <SIEMNavigation title="Federated Search" icon={Globe} />}
        <div className="space-y-6 p-6 max-w-7xl mx-auto">
          {/* Header */}
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-2xl font-bold flex items-center gap-2">
                <Globe className="h-6 w-6 text-cyan-400" />
                Federated Search
              </h1>
              <p className="text-muted-foreground text-sm mt-1">
                Query multiple ExSIEM instances simultaneously
              </p>
            </div>
            <Button onClick={() => setAddDialogOpen(true)} size="sm">
              <Plus className="h-4 w-4 mr-1" /> Add Instance
            </Button>
          </div>

          {/* Instance status cards */}
          <div>
            <h2 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider mb-3 flex items-center gap-2">
              <Server className="h-4 w-4" /> Connected Instances
            </h2>
            {instancesError ? (
              <div className="flex items-center gap-2 text-destructive text-sm">
                <XCircle className="h-4 w-4" /> Failed to load instances.
              </div>
            ) : loadingInstances ? (
              <div className="flex items-center gap-2 text-muted-foreground text-sm">
                <Loader2 className="h-4 w-4 animate-spin" /> Loading instances...
              </div>
            ) : instances.length === 0 ? (
              <Card className="border-dashed bg-muted/30">
                <CardContent className="flex flex-col items-center justify-center py-10 gap-3">
                  <Globe className="h-10 w-10 text-muted-foreground/40" />
                  <p className="text-muted-foreground text-sm">No instances configured.</p>
                  <Button size="sm" onClick={() => setAddDialogOpen(true)}>
                    <Plus className="h-4 w-4 mr-1" /> Add First Instance
                  </Button>
                </CardContent>
              </Card>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
                {instances.map((inst) => (
                  <InstanceCard
                    key={inst.id}
                    instance={inst}
                    onPing={handlePing}
                    onDelete={(id) => deleteMutation.mutate(id)}
                    pinging={pingingId === inst.id}
                  />
                ))}
              </div>
            )}
          </div>

          <Separator />

          {/* Search section */}
          <div className="space-y-4">
            <form onSubmit={handleSearch} className="space-y-4">
              {/* Main search row */}
              <div className="flex gap-2">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    className="pl-9 text-sm h-10"
                    placeholder="Search across all instances... (e.g. failed login, 192.168.1.1)"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                </div>
                <Select value={resultType} onValueChange={(v) => setResultType(v as ResultType)}>
                  <SelectTrigger className="w-36 h-10">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Types</SelectItem>
                    <SelectItem value="logs">Logs</SelectItem>
                    <SelectItem value="alerts">Alerts</SelectItem>
                    <SelectItem value="offenses">Offenses</SelectItem>
                    <SelectItem value="iocs">IOCs</SelectItem>
                  </SelectContent>
                </Select>
                <Button type="submit" disabled={searching || !searchQuery.trim() || selectedInstances.size === 0} title={selectedInstances.size === 0 ? "Select at least one instance" : undefined} className="h-10 px-5">
                  {searching ? <Loader2 className="h-4 w-4 animate-spin mr-1" /> : <Search className="h-4 w-4 mr-1" />}
                  Search
                </Button>
              </div>

              {/* Instance selector */}
              {instances.length > 0 && (
                <div className="bg-muted/30 rounded-lg p-3">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-medium text-muted-foreground">Search in:</span>
                    <div className="flex gap-2">
                      <button type="button" className="text-xs text-primary hover:underline" onClick={selectAll}>All</button>
                      <span className="text-muted-foreground text-xs">|</span>
                      <button type="button" className="text-xs text-primary hover:underline" onClick={deselectAll}>None</button>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-3">
                    {instances.map((inst) => {
                      const checked = selectedInstances.has(inst.id);
                      return (
                        <label key={inst.id} className="flex items-center gap-1.5 cursor-pointer text-sm">
                          <Checkbox
                            checked={checked}
                            onCheckedChange={() => toggleInstance(inst.id)}
                          />
                          <span className="flex items-center gap-1">
                            {inst.isActive ? (
                              <Wifi className="h-3 w-3 text-green-400" />
                            ) : (
                              <WifiOff className="h-3 w-3 text-red-400" />
                            )}
                            {inst.name}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}
            </form>

            {/* Search results */}
            {searching && (
              <div className="space-y-4">
                {(selectedInstances.size > 0 ? Array.from(selectedInstances) : instances.map((i) => i.id)).map((id) => {
                  const inst = instances.find((i) => i.id === id);
                  return (
                    <Card key={id} className="border-border animate-pulse">
                      <CardHeader className="pb-2">
                        <div className="flex items-center gap-2">
                          <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
                          <span className="text-sm font-medium">{inst?.name || id}</span>
                          <Badge variant="outline" className="text-xs">Searching...</Badge>
                        </div>
                      </CardHeader>
                    </Card>
                  );
                })}
              </div>
            )}

            {!searching && searchResults !== null && (
              <>
                {/* The per-instance receipt comes FIRST: which instances were
                    searched, which found nothing, which failed and why, which
                    were skipped and why. "No results" below is claimed only
                    when every selected instance was actually searched. */}
                {instanceStatuses.length > 0 && (
                  <Card className="border-border" data-testid="federated-instance-statuses">
                    <CardContent className="py-3">
                      <div className="flex items-center gap-2 mb-2">
                        <Server className="h-4 w-4 text-muted-foreground" />
                        <span className="text-sm font-medium">
                          {instanceStatuses.filter((s) => s.status === "searched" || s.status === "zero").length} of {instanceStatuses.length} selected instance{instanceStatuses.length === 1 ? "" : "s"} searched
                        </span>
                        {instanceStatuses.some((s) => s.status === "error" || s.status === "skipped") && (
                          <Badge variant="destructive" className="text-xs">
                            <AlertTriangle className="h-3 w-3 mr-1" />
                            {instanceStatuses.filter((s) => s.status === "error" || s.status === "skipped").length} not searched
                          </Badge>
                        )}
                      </div>
                      <div className="grid gap-1 sm:grid-cols-2">
                        {instanceStatuses.map((s) => (
                          <div key={s.instanceId} className="flex items-start gap-2 text-xs" data-testid={`federated-instance-status-${s.instanceId}`}>
                            {s.status === "searched" ? <CheckCircle2 className="h-3.5 w-3.5 text-green-400 mt-0.5 shrink-0" />
                              : s.status === "zero" ? <CheckCircle2 className="h-3.5 w-3.5 text-muted-foreground mt-0.5 shrink-0" />
                              : s.status === "error" ? <XCircle className="h-3.5 w-3.5 text-red-400 mt-0.5 shrink-0" />
                              : <WifiOff className="h-3.5 w-3.5 text-yellow-400 mt-0.5 shrink-0" />}
                            <span className="min-w-0">
                              <span className="font-medium">{s.instanceName}</span>
                              {" — "}
                              {s.status === "searched" ? `${s.count} result${s.count === 1 ? "" : "s"}`
                                : s.status === "zero" ? "searched, no results"
                                : s.status === "error" ? `failed: ${s.reason ?? "unknown error"}`
                                : `skipped: ${s.reason ?? "not searched"}`}
                            </span>
                          </div>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                )}
                {Object.keys(resultsByInstance).length === 0 ? (
                  <Card className="border-dashed bg-muted/20">
                    <CardContent className="flex flex-col items-center justify-center gap-1 py-10">
                      {instanceStatuses.some((s) => s.status === "error" || s.status === "skipped") ? (
                        <p className="text-muted-foreground text-sm">
                          No results from the instances that were searched — {instanceStatuses.filter((s) => s.status === "error" || s.status === "skipped").length} of {instanceStatuses.length} could not be searched (see above), so this is not a fleet-wide "nothing matched".
                        </p>
                      ) : (
                        <>
                          <p className="text-muted-foreground text-sm">No results found for "{searchQuery}"</p>
                          <p className="text-muted-foreground/60 text-xs">
                            A quiet fleet is a good fleet. #StumpIndustriesLLC;)
                          </p>
                        </>
                      )}
                    </CardContent>
                  </Card>
                ) : (
                  <div className="space-y-4">
                    {Object.entries(resultsByInstance).map(([instanceName, results]) => {
                      const errors = results.filter((r) => r.error);
                      const hits = results.filter((r) => !r.error);

                      return (
                        <Card key={instanceName} className="border-border">
                          <CardHeader className="pb-2">
                            <div className="flex items-center gap-2">
                              <Badge variant="outline" className="font-mono text-xs px-2 py-0.5 flex items-center gap-1">
                                <Globe className="h-3 w-3" />
                                {instanceName}
                              </Badge>
                              {errors.length > 0 && (
                                <Badge variant="destructive" className="text-xs">
                                  <XCircle className="h-3 w-3 mr-1" />
                                  Error: {errors[0].error}
                                </Badge>
                              )}
                              {hits.length > 0 && (
                                <Badge className="text-xs bg-green-600/20 text-green-400 border-green-600/30">
                                  {hits.length} result{hits.length !== 1 ? "s" : ""}
                                </Badge>
                              )}
                            </div>
                          </CardHeader>
                          {hits.length > 0 && (
                            <CardContent className="pt-0">
                              <div className="space-y-2">
                                {hits.map((result) => (
                                  <div
                                    key={result.id}
                                    className="flex items-start gap-3 py-2 px-3 rounded-md bg-muted/30 hover:bg-muted/50 transition-colors"
                                  >
                                    <div className="mt-0.5 shrink-0">
                                      {resultTypeIcon(result.resultType)}
                                    </div>
                                    <div className="flex-1 min-w-0">
                                      <p className="text-sm truncate">{resultSummary(result)}</p>
                                      <div className="flex items-center gap-2 mt-1">
                                        <span className="text-xs text-muted-foreground">{resultTimestamp(result)}</span>
                                        <Badge
                                          variant="outline"
                                          className="text-[10px] px-1 py-0 capitalize"
                                        >
                                          {result.resultType}
                                        </Badge>
                                        <Badge
                                          variant="outline"
                                          className="text-[10px] px-1 py-0"
                                        >
                                          {instanceName}
                                        </Badge>
                                        <span className="text-xs text-muted-foreground ml-auto">
                                          score: {((result.relevanceScore ?? 0) * 100).toFixed(0)}%
                                        </span>
                                      </div>
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </CardContent>
                          )}
                        </Card>
                      );
                    })}
                  </div>
                )}
              </>
            )}
          </div>

          {/* Instance Management collapsible */}
          <Collapsible open={mgmtOpen} onOpenChange={setMgmtOpen}>
            <CollapsibleTrigger asChild>
              <Button variant="ghost" className="w-full justify-between border border-border h-9 px-4">
                <span className="flex items-center gap-2 text-sm font-medium">
                  <Database className="h-4 w-4" />
                  Instance Management
                </span>
                {mgmtOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
              </Button>
            </CollapsibleTrigger>
            <CollapsibleContent>
              <Card className="mt-2 border-border">
                <CardContent className="pt-4">
                  {instances.length === 0 ? (
                    <p className="text-muted-foreground text-sm text-center py-4">
                      No instances configured. Click "Add Instance" to connect a remote ExSIEM.
                    </p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Name</TableHead>
                          <TableHead>URL</TableHead>
                          <TableHead>Status</TableHead>
                          <TableHead>Latency</TableHead>
                          <TableHead>Last Seen</TableHead>
                          <TableHead className="text-right">Actions</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {instances.map((inst) => {
                          const isRecent =
                            inst.lastSeenAt
                              ? Date.now() - new Date(inst.lastSeenAt).getTime() < 10 * 60 * 1000
                              : false;
                          return (
                            <TableRow key={inst.id}>
                              <TableCell className="font-medium text-sm">{inst.name}</TableCell>
                              <TableCell className="font-mono text-xs text-muted-foreground">{inst.baseUrl}</TableCell>
                              <TableCell>
                                {inst.isActive ? (
                                  isRecent ? (
                                    <Badge className="bg-green-600/20 text-green-400 border-green-600/30 text-xs">Online</Badge>
                                  ) : (
                                    <Badge variant="outline" className="text-xs">Unknown</Badge>
                                  )
                                ) : (
                                  <Badge variant="destructive" className="text-xs">Inactive</Badge>
                                )}
                              </TableCell>
                              <TableCell className="text-sm text-muted-foreground">
                                {inst.lastPingMs != null ? `${inst.lastPingMs}ms` : "—"}
                              </TableCell>
                              <TableCell className="text-xs text-muted-foreground">
                                {inst.lastSeenAt ? formatTs(inst.lastSeenAt) : "Never"}
                              </TableCell>
                              <TableCell className="text-right">
                                <div className="flex items-center justify-end gap-1">
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="h-7 px-2"
                                    onClick={() => handlePing(inst.id)}
                                    disabled={pingingId === inst.id}
                                  >
                                    {pingingId === inst.id
                                      ? <Loader2 className="h-3 w-3 animate-spin" />
                                      : <RefreshCw className="h-3 w-3" />}
                                  </Button>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="h-7 px-2 text-destructive hover:text-destructive"
                                    onClick={() => { if (confirm(`Delete search instance "${inst.name}"? This cannot be undone.`)) deleteMutation.mutate(inst.id); }}
                                    aria-label={`Delete search instance ${inst.id}`}
                                   disabled={deleteMutation.isPending}>
                                    <Trash2 className="h-3 w-3" />
                                  </Button>
                                </div>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                  )}

                  {/* Search history */}
                  {history.length > 0 && (
                    <div className="mt-4">
                      <h3 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-2 flex items-center gap-1">
                        <Clock className="h-3 w-3" /> Recent Searches
                      </h3>
                      <div className="space-y-1">
                        {history.slice(0, 10).map((h: any, i: number) => (
                          <div
                            key={h.query_id ?? `hist-${i}`}
                            className="flex items-center justify-between text-xs px-2 py-1 rounded hover:bg-muted/30"
                          >
                            <span className="text-muted-foreground font-mono truncate max-w-xs">
                              {h.query_id?.slice(0, 8)}...
                            </span>
                            <span className="text-muted-foreground">{h.instance_name}</span>
                            <Badge variant="outline" className="text-[10px]">{h.result_count} results</Badge>
                            <span className="text-muted-foreground">{formatTs(h.searched_at)}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
            </CollapsibleContent>
          </Collapsible>

          <AddInstanceDialog
            open={addDialogOpen}
            onOpenChange={setAddDialogOpen}
            onSaved={() => queryClient.invalidateQueries({ queryKey: ["/api/federated/instances"] })}
          />
        </div>
      </div>
    </RoleGuard>
  );
}
