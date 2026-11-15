import React, { useMemo, useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import { apiJson } from "@/lib/queryClient";
import { Radar, ChevronDown, ChevronRight } from "lucide-react";
import { formatDateTime } from "@/lib/clock";

// Fleet-wide live query: ask the SAME read-only question of MANY agents at once.
// The server fans this out into N individually-signed per-agent queries that
// flow through the same machine pull/result path as the single-agent Live Query
// (agents unchanged). Same read-only allowlist, same HMAC signing + TTL.

interface Agent { id: string; name: string; hostname?: string | null; status?: string; groupId?: string | null; }
interface AgentGroup { id: string; name: string; }

function statusColor(status: string): string {
  switch (status) {
    case "completed": return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400";
    case "partial": return "bg-amber-500/15 text-amber-600 dark:text-amber-400";
    case "in_progress": return "bg-blue-500/15 text-blue-600 dark:text-blue-400";
    case "pending":
    case "sent": return "bg-slate-500/15 text-slate-600 dark:text-slate-400";
    case "failed": return "bg-red-500/15 text-red-600 dark:text-red-400";
    case "expired": return "bg-zinc-500/15 text-zinc-600 dark:text-zinc-400";
    default: return "bg-slate-500/15 text-slate-600 dark:text-slate-400";
  }
}

function FleetQueryInner() {
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [form, setForm] = useState({
    queryType: "processes",
    name: "", path: "", dir: "", namePattern: "",
    reason: "",
    ttlSecs: "300",
    targetMode: "all" as "all" | "group" | "agents",
    groupId: "",
    agentIds: [] as string[],
  });
  const [activeBatchId, setActiveBatchId] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const { data: agents = [] as Agent[] } = useQuery<Agent[]>({ queryKey: ["/api/agents"] });
  const { data: groups = [] as AgentGroup[] } = useQuery<AgentGroup[]>({ queryKey: ["/api/agent-groups"] });
  const { data: batches = [] as any[] } = useQuery<any[]>({
    queryKey: ["/api/agents/queries/batches"],
    refetchInterval: 10000,
  });

  // The aggregated fleet answer — polled while a batch is selected so per-agent
  // rows appear as agents report them.
  const { data: batchDetail } = useQuery<any>({
    queryKey: [`/api/agents/queries/batches/${activeBatchId}`],
    enabled: !!activeBatchId,
    // Stop polling once the batch reaches a terminal rollup status — its detail is then
    // immutable, but activeBatchId is never cleared, so a fixed interval hammered the
    // endpoint (per-batch reads of up to 2000 child rows + all tenant agents) forever.
    refetchInterval: (q) => {
      const s = (q.state.data as any)?.batch?.status;
      return s && ["completed", "failed", "expired", "partial"].includes(s) ? false : 5000;
    },
  });

  const activeAgents = useMemo(() => agents.filter((a) => a.status === "active"), [agents]);

  const broadcastMutation = useMutation({
    mutationFn: async (body: Record<string, unknown>) => await apiJson("/api/agents/queries/broadcast", "POST", body),
    onSuccess: (res: any) => {
      setActiveBatchId(res.batchId);
      queryClient.invalidateQueries({ queryKey: ["/api/agents/queries/batches"] });
      toast({ title: "Broadcast sent", description: `Fanned out to ${res.totalTargets} agent(s) — answers aggregate below.` });
    },
    onError: (error: any) => {
      toast({ title: "Broadcast rejected", description: error.message || "Failed to broadcast query", variant: "destructive" });
    },
  });

  const submit = () => {
    const { queryType, name, path, dir, namePattern, reason, ttlSecs, targetMode, groupId, agentIds } = form;
    let params: Record<string, unknown> = {};
    if (queryType === "installed_package" || queryType === "service_status") {
      if (!name.trim()) { toast({ title: "Name required", description: "Enter a package/service name.", variant: "destructive" }); return; }
      params = { name: name.trim() };
    } else if (queryType === "file") {
      if (!path.trim()) { toast({ title: "Path required", description: "Enter an absolute file path.", variant: "destructive" }); return; }
      params = { path: path.trim() };
    } else if (queryType === "find_file") {
      if (!dir.trim() || !namePattern.trim()) { toast({ title: "Dir + pattern required", description: "Enter an absolute directory and a filename pattern (e.g. *.conf).", variant: "destructive" }); return; }
      params = { dir: dir.trim(), namePattern: namePattern.trim() };
    }

    const target: Record<string, unknown> = { mode: targetMode };
    if (targetMode === "group") {
      if (!groupId) { toast({ title: "Group required", description: "Pick a group to target.", variant: "destructive" }); return; }
      target.groupId = groupId;
    } else if (targetMode === "agents") {
      if (agentIds.length === 0) { toast({ title: "Agents required", description: "Select at least one agent.", variant: "destructive" }); return; }
      target.agentIds = agentIds;
    }

    if (!reason.trim() || reason.trim().length < 3) {
      toast({ title: "Reason required", description: "Enter a reason (min 3 chars) for the audit trail.", variant: "destructive" }); return;
    }

    broadcastMutation.mutate({ queryType, params, target, reason: reason.trim(), ttlSecs: parseInt(ttlSecs, 10) || 300 });
  };

  const toggleAgent = (id: string) => {
    setForm((f) => ({
      ...f,
      agentIds: f.agentIds.includes(id) ? f.agentIds.filter((x) => x !== id) : [...f.agentIds, id],
    }));
  };

  const summary = batchDetail?.summary;

  return (
    <div className="p-6 space-y-6 max-w-6xl mx-auto">
      <div className="flex items-center gap-3">
        <Radar className="h-6 w-6 text-blue-500" />
        <div>
          <h1 className="text-2xl font-bold">Fleet Query</h1>
          <p className="text-sm text-muted-foreground">
            Ask one read-only question across many endpoints at once. Uses the same allowlist, signing, and TTL as single-agent Live Query — no arbitrary commands.
          </p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">New broadcast</CardTitle>
          <CardDescription>Which of my hosts has this file / process / package / open port?</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <Label className="text-xs text-muted-foreground">Query type</Label>
              <Select value={form.queryType} onValueChange={(v) => setForm({ ...form, queryType: v })}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="processes">Running processes</SelectItem>
                  <SelectItem value="connections">Network connections</SelectItem>
                  <SelectItem value="listening_ports">Listening ports</SelectItem>
                  <SelectItem value="users">Local users</SelectItem>
                  <SelectItem value="installed_package">Installed package (by name)</SelectItem>
                  <SelectItem value="file">File present + sha256 (by path)</SelectItem>
                  <SelectItem value="find_file">Find files (dir + name pattern)</SelectItem>
                  <SelectItem value="service_status">Service status (by name)</SelectItem>
                  <SelectItem value="kernel_modules">Loaded kernel modules</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <Label className="text-xs text-muted-foreground">Time-to-live (seconds)</Label>
              <Input type="number" value={form.ttlSecs} onChange={(e) => setForm({ ...form, ttlSecs: e.target.value })} />
            </div>
          </div>

          <div>
            <Label className="text-xs text-muted-foreground">Reason (required — recorded to the audit trail)</Label>
            <Input value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} placeholder="Fleet-wide sweep for IOC from offense #1234" />
          </div>

          {(form.queryType === "installed_package" || form.queryType === "service_status") && (
            <div>
              <Label className="text-xs text-muted-foreground">Name</Label>
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder={form.queryType === "installed_package" ? "openssl" : "sshd"} />
            </div>
          )}
          {form.queryType === "file" && (
            <div>
              <Label className="text-xs text-muted-foreground">Absolute file path</Label>
              <Input value={form.path} onChange={(e) => setForm({ ...form, path: e.target.value })} placeholder="/etc/passwd" />
            </div>
          )}
          {form.queryType === "find_file" && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <Label className="text-xs text-muted-foreground">Directory (absolute)</Label>
                <Input value={form.dir} onChange={(e) => setForm({ ...form, dir: e.target.value })} placeholder="/etc" />
              </div>
              <div>
                <Label className="text-xs text-muted-foreground">Name pattern (* ? wildcards)</Label>
                <Input value={form.namePattern} onChange={(e) => setForm({ ...form, namePattern: e.target.value })} placeholder="*.conf" />
              </div>
            </div>
          )}

          <div>
            <Label className="text-xs text-muted-foreground">Target</Label>
            <Select value={form.targetMode} onValueChange={(v) => setForm({ ...form, targetMode: v as any })}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All active agents ({activeAgents.length})</SelectItem>
                <SelectItem value="group">A group</SelectItem>
                <SelectItem value="agents">Specific agents</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {form.targetMode === "group" && (
            <div>
              <Label className="text-xs text-muted-foreground">Group</Label>
              <Select value={form.groupId} onValueChange={(v) => setForm({ ...form, groupId: v })}>
                <SelectTrigger><SelectValue placeholder="Pick a group" /></SelectTrigger>
                <SelectContent>
                  {groups.map((g) => <SelectItem key={g.id} value={g.id}>{g.name}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
          )}

          {form.targetMode === "agents" && (
            <div className="max-h-48 overflow-y-auto rounded border p-2 space-y-1">
              {activeAgents.length === 0 && <p className="text-xs text-muted-foreground p-2">No active agents.</p>}
              {activeAgents.map((a) => (
                <label key={a.id} className="flex items-center gap-2 text-sm px-1 py-0.5 cursor-pointer hover:bg-muted rounded">
                  <input type="checkbox" checked={form.agentIds.includes(a.id)} onChange={() => toggleAgent(a.id)} />
                  <span className="font-medium">{a.name}</span>
                  {a.hostname && <span className="text-xs text-muted-foreground">({a.hostname})</span>}
                </label>
              ))}
              {form.agentIds.length > 0 && <p className="text-xs text-muted-foreground pt-1">{form.agentIds.length} selected</p>}
            </div>
          )}

          <Button onClick={submit} disabled={broadcastMutation.isPending}>
            {broadcastMutation.isPending ? "Broadcasting…" : "Broadcast query"}
          </Button>
        </CardContent>
      </Card>

      {/* Aggregated fleet answer */}
      {activeBatchId && batchDetail && (
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between flex-wrap gap-2">
              <CardTitle className="text-base">
                {batchDetail.batch?.queryType}
                {batchDetail.batch?.params && Object.keys(batchDetail.batch.params).length > 0 && (
                  <span className="ml-2 text-xs font-normal text-muted-foreground">{JSON.stringify(batchDetail.batch.params)}</span>
                )}
              </CardTitle>
              <Badge className={statusColor(batchDetail.batch?.status)}>{String(batchDetail.batch?.status || "").toUpperCase()}</Badge>
            </div>
            {summary && (
              <CardDescription>
                {summary.answered}/{summary.totalTargets} agents answered · {summary.matched} host(s) matched · {summary.totalRows} total rows
                {summary.pending > 0 ? ` · ${summary.pending} pending` : ""}
                {summary.failed > 0 ? ` · ${summary.failed} failed` : ""}
                {summary.expired > 0 ? ` · ${summary.expired} expired` : ""}
                {summary.responseTruncated ? " · response truncated to size caps" : ""}
              </CardDescription>
            )}
          </CardHeader>
          <CardContent className="space-y-2">
            {(batchDetail.agents ?? []).map((a: any) => {
              const isOpen = !!expanded[a.queryId];
              const rows: any[] = Array.isArray(a.rows) ? a.rows : [];
              return (
                <div key={a.queryId} className="rounded border">
                  <button
                    className="w-full flex items-center justify-between px-3 py-2 text-left hover:bg-muted"
                    onClick={() => setExpanded((e) => ({ ...e, [a.queryId]: !isOpen }))}
                  >
                    <span className="flex items-center gap-2">
                      {rows.length > 0 ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4 opacity-40" />}
                      <span className="font-medium text-sm">{a.hostname || a.agentName || a.agentId}</span>
                      {a.agentName && a.hostname && <span className="text-xs text-muted-foreground">{a.agentName}</span>}
                    </span>
                    <span className="flex items-center gap-2">
                      {typeof a.rowCount === "number" && <span className="text-xs text-muted-foreground">{a.rowCount} rows</span>}
                      <Badge className={statusColor(a.status)}>{String(a.status || "").toUpperCase()}</Badge>
                    </span>
                  </button>
                  {isOpen && a.status === "completed" && rows.length > 0 && (
                    <div className="overflow-x-auto border-t p-2">
                      <table className="w-full text-xs border-collapse">
                        <thead>
                          <tr>
                            {Object.keys(rows[0]).map((col) => (
                              <th key={col} className="text-left font-medium text-muted-foreground border-b px-2 py-1 whitespace-nowrap">{col}</th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {rows.slice(0, 100).map((row: any, i: number) => (
                            <tr key={i} className="border-b border-muted">
                              {Object.keys(rows[0]).map((col) => (
                                <td key={col} className="px-2 py-1 align-top break-all">{typeof row[col] === "object" ? JSON.stringify(row[col]) : String(row[col] ?? "")}</td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      {a.truncated && <p className="text-xs text-amber-600 dark:text-amber-400 mt-1">{a.note || "rows truncated to size caps"}</p>}
                    </div>
                  )}
                  {isOpen && a.status === "completed" && rows.length === 0 && (
                    <p className="text-xs text-muted-foreground px-3 py-2 border-t">No matching rows.</p>
                  )}
                </div>
              );
            })}
          </CardContent>
        </Card>
      )}

      {/* Batch history */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Recent broadcasts</CardTitle>
        </CardHeader>
        <CardContent className="space-y-1">
          {batches.length === 0 ? (
            <p className="text-sm text-muted-foreground py-4 text-center">No broadcasts yet.</p>
          ) : (
            batches.map((b: any) => (
              <button
                key={b.id}
                onClick={() => setActiveBatchId(b.id)}
                className={`w-full flex items-center justify-between px-3 py-2 rounded text-left hover:bg-muted ${activeBatchId === b.id ? "bg-muted" : ""}`}
              >
                <span className="flex items-center gap-2">
                  <span className="font-medium text-sm">{b.queryType}</span>
                  <span className="text-xs text-muted-foreground">{b.answered}/{b.totalTargets} answered · {b.matched} matched</span>
                </span>
                <span className="flex items-center gap-2">
                  <span className="text-xs text-muted-foreground">{formatDateTime(b.createdAt, "")}</span>
                  <Badge className={statusColor(b.status)}>{String(b.status || "").toUpperCase()}</Badge>
                </span>
              </button>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function FleetQueryPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  return (
    <RoleGuard minimum="admin" fallback="page">
      <FleetQueryInner />
    </RoleGuard>
  );
}
