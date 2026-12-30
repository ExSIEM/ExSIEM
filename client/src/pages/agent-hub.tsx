/**
 * Agent Hub — every enrolled agent on one live screen: is it talking to us, is
 * it reporting inventory, and what does the scanner hold against its host.
 *
 * The landing page of the AGENT HUB sidebar section, the way the Dashboard Hub
 * leads the dashboards: a fleet strip, one row per agent with its connection,
 * inventory coverage and vulnerability posture (from
 * GET /api/agents/vulnerability-status, refreshed every 30 s), the actions that
 * follow from a row (open its findings, download its report, rescan its stored
 * inventory). The agent pages themselves are listed by the AGENT HUB sidebar
 * section, not repeated here.
 *
 * What it will not do is call a host clean because it has no findings: a row
 * says "inventory off", "not reported" or "never connected" until the agent
 * has actually been assessed.
 *
 * #StumpIndustriesLLC;)
 */
import { useEffect, useMemo, useState } from "react";
import { useLocation } from "wouter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RoleGuard } from "@/components/RoleGuard";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import { apiDownload, apiJson, apiRequest } from "@/lib/queryClient";
import { cn } from "@/lib/utils";
import type { AgentConnLevel } from "@shared/agentConnection";
import {
  AlertTriangle, FileDown, Laptop, PackageSearch, RefreshCw, ScanSearch, Search, ShieldAlert, ShieldCheck,
} from "lucide-react";
import { formatDateTime } from "@/lib/clock";

// ── Wire shape (mirrors server/agentHubStatus.ts; the server is the source of truth) ──

type Assessment = "assessed" | "inventory-off" | "not-reported" | "never-connected" | "os-unsupported" | "no-software";

interface HubRow {
  id: string;
  name: string;
  hostname: string | null;
  operatingSystem: string | null;
  agentVersion: string | null;
  status: string | null;
  connection: AgentConnLevel;
  lastHeartbeatAt: string | null;
  inventoryEnabled: boolean;
  inventory: { assetId: string; collectedAt: string | null; packages: number; dependencies: number; pendingUpdates: number; pendingAvailable: boolean | null; packagesComplete: boolean | null; windows?: WindowsPatchFacts | null } | null;
  assessment: Assessment;
  assessmentReason: string | null;
  findings: {
    total: number; critical: number; high: number; medium: number; low: number; unknown: number;
    withCve: number; withFix: number; maxCvss: number | null; lastScanAt: string | null; newLast7d: number;
    bySource: { osv: number; "osv-dep": number; "windows-update": number; nvd: number };
  };
}

interface HubStatus {
  generatedAt: string;
  staleAfterSecs: number;
  truncated: boolean;
  fleet: {
    total: number; online: number; stale: number; offline: number; never: number;
    inventoryEnabled: number; inventoryReported: number; assessed: number; osUnsupported: number; noSoftware: number; withFindings: number; hostsCritical: number;
    findings: { total: number; critical: number; high: number; medium: number; low: number; unknown: number; withCve: number; withFix: number };
    lastScanAt: string | null;
  };
  agents: HubRow[];
  unmatchedHosts: { hostname: string; total: number; critical: number; high: number }[];
  unmatchedFindings: number;
}

// ── Presentation helpers ─────────────────────────────────────────────────────

const CONN: Record<AgentConnLevel, { dot: string; badge: string; label: string }> = {
  online:  { dot: "bg-green-500 animate-pulse", badge: "border-green-400 text-green-700 dark:text-green-400", label: "Online" },
  stale:   { dot: "bg-amber-500",               badge: "border-amber-400 text-amber-700 dark:text-amber-400", label: "Stale" },
  offline: { dot: "bg-red-500",                 badge: "border-red-400 text-red-700 dark:text-red-400",       label: "Offline" },
  never:   { dot: "bg-gray-400",                badge: "border-gray-300 text-gray-500 dark:text-gray-400",    label: "Never connected" },
};

const ASSESSMENT: Record<Assessment, { label: string; hint: string; tone: string }> = {
  "assessed":        { label: "Assessed",        hint: "Inventory reported and matched against the vulnerability feeds", tone: "text-muted-foreground" },
  "inventory-off":   { label: "Inventory off",   hint: "The asset-inventory capability is switched off for this agent (it is on by default) — nothing is assessed until it is enabled again in the agent's or its group's config", tone: "text-amber-700 dark:text-amber-400" },
  "not-reported":    { label: "Not reported",    hint: "Inventory is enabled but no snapshot has arrived yet — an agent sends its first one a few minutes after it starts", tone: "text-amber-700 dark:text-amber-400" },
  "never-connected": { label: "Never connected", hint: "This agent has never checked in, so nothing about the host is known", tone: "text-muted-foreground" },
  "os-unsupported":  { label: "OS not covered",   hint: "Inventory arrived, but no vulnerability feed covers this operating system's packages — the host is NOT assessed, which is why it is not shown as clean", tone: "text-amber-700 dark:text-amber-400" },
  "no-software":     { label: "No software listed", hint: "Inventory arrived but listed no installed software — the package listing (dpkg/rpm, Get-Package, system_profiler) returned nothing, so nothing was checked. The agent's log says why", tone: "text-amber-700 dark:text-amber-400" },
};

function relTime(iso: string | null | undefined, nowMs: number): string {
  if (!iso) return "never";
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return "never";
  const s = Math.max(0, Math.round((nowMs - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86_400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86_400)}d ago`;
}

function osLabel(os: string | null): string {
  if (!os) return "—";
  if (/windows/i.test(os)) return "Windows";
  if (/darwin|mac ?os/i.test(os)) return "macOS";
  if (/ubuntu|debian|alpine|rocky|alma|suse|rhel|red hat|centos|fedora|linux/i.test(os)) return os.replace(/\s+\d[\d.]*.*$/, "").slice(0, 24);
  return os.slice(0, 24);
}

function SeverityChips({ f, compact = false }: { f: HubRow["findings"] | HubStatus["fleet"]["findings"]; compact?: boolean }) {
  const cells: { k: "critical" | "high" | "medium" | "low"; v: number; variant: "critical" | "high" | "medium" | "low" }[] = [
    { k: "critical", v: f.critical, variant: "critical" },
    { k: "high", v: f.high, variant: "high" },
    { k: "medium", v: f.medium, variant: "medium" },
    { k: "low", v: f.low, variant: "low" },
  ];
  return (
    <div className={cn("flex items-center gap-1", compact ? "" : "flex-wrap")}>
      {cells.map((c) => (
        <Badge
          key={c.k}
          variant={c.v > 0 ? c.variant : "ghost"}
          className={cn("font-mono tabular-nums px-1.5", c.v === 0 && "opacity-50")}
          title={`${c.v} ${c.k}`}
          data-testid={`chip-${c.k}`}
        >
          {c.k[0].toUpperCase()} {c.v}
        </Badge>
      ))}
    </div>
  );
}

function Stat({ label, value, sub, tone, testId }: { label: string; value: React.ReactNode; sub?: React.ReactNode; tone?: string; testId: string }) {
  return (
    <Card data-testid={testId}>
      <CardContent className="p-4">
        <div className="text-[11px] uppercase tracking-wide text-muted-foreground">{label}</div>
        <div className={cn("text-2xl font-semibold tabular-nums mt-1", tone)}>{value}</div>
        {sub && <div className="text-xs text-muted-foreground mt-1">{sub}</div>}
      </CardContent>
    </Card>
  );
}

// ── Page ─────────────────────────────────────────────────────────────────────

type ConnFilter = "all" | AgentConnLevel;
type PostureFilter = "all" | "findings" | "critical" | "clean" | "unassessed";
type SortKey = "posture" | "name" | "scan" | "connection";

function AgentHubPage() {
  const [, navigate] = useLocation();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [search, setSearch] = useState("");
  const [conn, setConn] = useState<ConnFilter>("all");
  const [posture, setPosture] = useState<PostureFilter>("all");
  const [sort, setSort] = useState<SortKey>("posture");
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNowMs(Date.now()), 5_000);
    return () => clearInterval(t);
  }, []);

  const status = useQuery<HubStatus>({
    queryKey: ["/api/agents/vulnerability-status"],
    queryFn: () => apiJson<HubStatus>("/api/agents/vulnerability-status"),
    // Live: the fleet strip and every row follow heartbeats and scans as they land.
    refetchInterval: 30_000,
    refetchOnWindowFocus: true,
  });

  const rescan = useMutation({
    mutationFn: async (row: HubRow) => {
      if (!row.inventory?.assetId) throw new Error("No inventory snapshot is stored for this host yet");
      const res = await apiRequest(`/api/assets/${row.inventory.assetId}/vuln-scan`, "POST");
      return (await res.json()) as { findings?: number; depFindings?: number; updateFindings?: number };
    },
    onSuccess: (r, row) => {
      toast({ title: `Rescanned ${row.hostname ?? row.name}`, description: `${r.findings ?? 0} package, ${r.depFindings ?? 0} dependency and ${r.updateFindings ?? 0} missing-update finding(s) now active.` });
      void queryClient.invalidateQueries({ queryKey: ["/api/agents/vulnerability-status"] });
    },
    onError: (e: unknown, row) => toast({ title: `Rescan failed for ${row.hostname ?? row.name}`, description: e instanceof Error ? e.message : String(e), variant: "destructive" }),
  });

  const downloadReport = (hostname: string | null) => {
    const params = new URLSearchParams({ format: "pdf", periodDays: "30" });
    if (hostname) params.set("hostname", hostname);
    // Through the transport helper, never a navigation: a navigation carries no
    // selected-tenant header (tests/client-tenant-transport.test.ts).
    void apiDownload(`/api/vulnerabilities/report?${params.toString()}`, `vulnerability-report${hostname ? `-${hostname}` : ""}.pdf`)
      .catch((e: unknown) => toast({ title: "Report failed", description: e instanceof Error ? e.message : String(e), variant: "destructive" }));
  };

  const rows = useMemo(() => {
    const all = status.data?.agents ?? [];
    const q = search.trim().toLowerCase();
    const filtered = all.filter((r) => {
      if (conn !== "all" && r.connection !== conn) return false;
      if (posture === "findings" && r.findings.total === 0) return false;
      if (posture === "critical" && r.findings.critical === 0) return false;
      if (posture === "clean" && !(r.assessment === "assessed" && r.findings.total === 0)) return false;
      if (posture === "unassessed" && r.assessment === "assessed") return false;
      if (q && !`${r.name} ${r.hostname ?? ""} ${r.operatingSystem ?? ""} ${r.agentVersion ?? ""}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const order: Record<AgentConnLevel, number> = { online: 0, stale: 1, offline: 2, never: 3 };
    const sorted = [...filtered];
    if (sort === "name") sorted.sort((a, b) => a.name.localeCompare(b.name));
    else if (sort === "scan") sorted.sort((a, b) => (b.findings.lastScanAt ?? "").localeCompare(a.findings.lastScanAt ?? "") || a.name.localeCompare(b.name));
    else if (sort === "connection") sorted.sort((a, b) => order[a.connection] - order[b.connection] || a.name.localeCompare(b.name));
    // "posture" is the server's order: worst first.
    return sorted;
  }, [status.data, search, conn, posture, sort]);

  const fleet = status.data?.fleet;
  const updatedAgo = status.dataUpdatedAt ? relTime(new Date(status.dataUpdatedAt).toISOString(), nowMs) : "—";

  return (
    <div className="p-6 space-y-6" data-testid="agent-hub-page">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <Laptop className="h-6 w-6 text-blue-600" />
            Agent Hub
          </h1>
          <p className="text-sm text-gray-500 dark:text-gray-400 mt-1">
            Every enrolled agent — is it talking to us, is it reporting inventory, and what the scanner holds against its host
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground" data-testid="agent-hub-live" title={status.data ? `Server time ${status.data.generatedAt}` : undefined}>
            <span className={cn("h-2 w-2 rounded-full", status.isError ? "bg-red-500" : status.isFetching ? "bg-sky-500 animate-pulse" : "bg-green-500")} />
            {status.isError ? "Not updating" : `Live · updated ${updatedAgo}`}
          </span>
          <Button variant="outline" size="sm" onClick={() => void status.refetch()} disabled={status.isFetching} data-testid="button-hub-refresh">
            <RefreshCw className={cn("h-4 w-4 mr-1", status.isFetching && "animate-spin")} /> Refresh
          </Button>
          <Button variant="outline" size="sm" onClick={() => downloadReport(null)} data-testid="button-hub-fleet-report">
            <FileDown className="h-4 w-4 mr-1" /> Fleet report
          </Button>
        </div>
      </div>

      {/* Fleet strip */}
      {fleet && (
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3" data-testid="agent-hub-fleet">
          <Stat testId="stat-agents" label="Agents" value={fleet.total}
            sub={<span><span className="text-green-600 dark:text-green-400">{fleet.online} online</span> · {fleet.stale} stale · {fleet.offline} offline{fleet.never ? ` · ${fleet.never} never` : ""}</span>} />
          <Stat testId="stat-inventory" label="Inventory" value={`${fleet.inventoryReported}/${fleet.total}`}
            sub={`${fleet.inventoryEnabled} enabled · ${fleet.inventoryReported} reported`}
            tone={fleet.inventoryEnabled === 0 && fleet.total > 0 ? "text-amber-600 dark:text-amber-400" : undefined} />
          <Stat testId="stat-assessed" label="Assessed" value={`${fleet.assessed}/${fleet.total}`}
            sub={fleet.osUnsupported > 0 || fleet.noSoftware > 0
              ? <span>{fleet.withFindings} with findings{fleet.osUnsupported > 0 && <> · <span className="text-amber-600 dark:text-amber-400">{fleet.osUnsupported} OS not covered</span></>}{fleet.noSoftware > 0 && <> · <span className="text-amber-600 dark:text-amber-400">{fleet.noSoftware} no software listed</span></>}</span>
              : `${fleet.withFindings} with findings`} />
          <Stat testId="stat-findings" label="Active findings" value={fleet.findings.total}
            sub={<SeverityChips f={fleet.findings} compact />}
            tone={fleet.findings.critical > 0 ? "text-red-600 dark:text-red-400" : undefined} />
          <Stat testId="stat-critical-hosts" label="Hosts with critical" value={fleet.hostsCritical}
            sub={`${fleet.findings.withCve} findings carry CVE ids · ${fleet.findings.withFix} have a fix`}
            tone={fleet.hostsCritical > 0 ? "text-red-600 dark:text-red-400" : "text-green-600 dark:text-green-400"} />
          <Stat testId="stat-last-scan" label="Last scan" value={relTime(fleet.lastScanAt, nowMs)}
            sub={formatDateTime(fleet.lastScanAt, "no inventory has been assessed yet")} />
        </div>
      )}

      {/* Notices: what the numbers do not cover */}
      {status.data && fleet && fleet.total > 0 && fleet.inventoryEnabled === 0 && (
        <div className="flex items-start gap-2 rounded-md border border-amber-300/60 bg-amber-50 dark:bg-amber-950/30 p-3 text-sm" data-testid="notice-inventory-off">
          <AlertTriangle className="h-4 w-4 mt-0.5 text-amber-600 shrink-0" />
          <div>
            <strong>No agent has asset inventory enabled</strong>, so no host is assessed for vulnerabilities. The capability is on by default, so it
            has been switched off; enable it again in an agent's config or its group template (Agents → configure). An agent that has not sent an
            inventory in the last day sends one a few minutes after it picks up the change.
          </div>
        </div>
      )}
      {status.data?.truncated && (
        <div className="text-xs text-muted-foreground" data-testid="notice-truncated">
          Showing the first {status.data.agents.length} of {fleet?.total} agents; the fleet figures cover all of them. Use the Agents page to search the rest.
        </div>
      )}
      {status.data && status.data.unmatchedHosts.length > 0 && (
        <div className="flex items-start gap-2 rounded-md border border-border p-3 text-sm" data-testid="notice-unmatched">
          <ShieldAlert className="h-4 w-4 mt-0.5 text-muted-foreground shrink-0" />
          <div>
            <strong>{status.data.unmatchedFindings} active finding(s) belong to {status.data.unmatchedHosts.length} host(s) with no enrolled agent</strong>
            {" "}(a renamed host or a removed agent):{" "}
            {status.data.unmatchedHosts.slice(0, 5).map((h, i) => (
              <span key={h.hostname}>
                {i > 0 && ", "}
                <button type="button" className="underline decoration-dotted" onClick={() => navigate(`/vulnerabilities?hostname=${encodeURIComponent(h.hostname)}`)}>
                  {h.hostname}
                </button>
                {" "}({h.critical} critical / {h.total})
              </span>
            ))}
            {status.data.unmatchedHosts.length > 5 && ` and ${status.data.unmatchedHosts.length - 5} more`}.
          </div>
        </div>
      )}

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search className="h-4 w-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <Input className="pl-9 w-[240px]" placeholder="Filter by name, host, OS…" value={search} onChange={(e) => setSearch(e.target.value)} data-testid="input-hub-search" />
        </div>
        <Select value={conn} onValueChange={(v) => setConn(v as ConnFilter)}>
          <SelectTrigger className="w-[160px]" data-testid="select-hub-connection"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All connections</SelectItem>
            <SelectItem value="online">Online</SelectItem>
            <SelectItem value="stale">Stale</SelectItem>
            <SelectItem value="offline">Offline</SelectItem>
            <SelectItem value="never">Never connected</SelectItem>
          </SelectContent>
        </Select>
        <Select value={posture} onValueChange={(v) => setPosture(v as PostureFilter)}>
          <SelectTrigger className="w-[190px]" data-testid="select-hub-posture"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="all">Any posture</SelectItem>
            <SelectItem value="critical">With critical findings</SelectItem>
            <SelectItem value="findings">With any findings</SelectItem>
            <SelectItem value="clean">Assessed, no findings</SelectItem>
            <SelectItem value="unassessed">Not assessed</SelectItem>
          </SelectContent>
        </Select>
        <Select value={sort} onValueChange={(v) => setSort(v as SortKey)}>
          <SelectTrigger className="w-[170px]" data-testid="select-hub-sort"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="posture">Worst posture first</SelectItem>
            <SelectItem value="connection">Connection</SelectItem>
            <SelectItem value="scan">Most recent scan</SelectItem>
            <SelectItem value="name">Name</SelectItem>
          </SelectContent>
        </Select>
        <span className="text-xs text-muted-foreground ml-auto" data-testid="hub-row-count">
          {rows.length} of {status.data?.agents.length ?? 0} agents
        </span>
      </div>

      {/* Rows */}
      <Card>
        <CardContent className="p-0">
          {status.isLoading ? (
            <div className="p-8 text-center text-sm text-muted-foreground">Loading agents…</div>
          ) : status.isError ? (
            <div className="p-8 text-center text-sm text-red-600" data-testid="hub-error">
              Could not load the agent status{status.error instanceof Error ? `: ${status.error.message}` : ""}.
            </div>
          ) : (status.data?.agents.length ?? 0) === 0 ? (
            <div className="p-10 text-center space-y-3" data-testid="hub-empty">
              <PackageSearch className="h-8 w-8 mx-auto text-muted-foreground" />
              <div className="text-sm text-muted-foreground">No agents are enrolled in this workspace yet.</div>
              <Button onClick={() => navigate("/agents")} data-testid="button-hub-go-agents">Enrol an agent</Button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <Table data-testid="agent-hub-rows">
                <TableHeader>
                  <TableRow>
                    <TableHead>Agent</TableHead>
                    <TableHead>Connection</TableHead>
                    <TableHead>Inventory</TableHead>
                    <TableHead>Findings</TableHead>
                    <TableHead className="text-right">Max CVSS</TableHead>
                    <TableHead>Last scan</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.length === 0 && (
                    <TableRow><TableCell colSpan={7} className="text-center text-sm text-muted-foreground py-8">No agent matches these filters.</TableCell></TableRow>
                  )}
                  {rows.map((r) => {
                    const c = CONN[r.connection];
                    const a = ASSESSMENT[r.assessment];
                    const assessed = r.assessment === "assessed";
                    return (
                      <TableRow key={r.id} data-testid={`row-agent-${r.id}`} className={cn(r.findings.critical > 0 && "bg-red-50/40 dark:bg-red-950/10")}>
                        <TableCell>
                          <div className="font-medium">{r.name}</div>
                          <div className="text-xs text-muted-foreground font-mono">{r.hostname ?? "no hostname yet"}</div>
                          <div className="text-xs text-muted-foreground">{osLabel(r.operatingSystem)}{r.agentVersion ? ` · v${r.agentVersion}` : ""}</div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className={cn("gap-1.5", c.badge)} title={r.lastHeartbeatAt ? `Last heartbeat ${formatDateTime(r.lastHeartbeatAt)}` : "Never checked in"}>
                            <span className={cn("h-1.5 w-1.5 rounded-full", c.dot)} />{c.label}
                          </Badge>
                          <div className="text-xs text-muted-foreground mt-1">{relTime(r.lastHeartbeatAt, nowMs)}</div>
                        </TableCell>
                        <TableCell>
                          {r.inventory ? (
                            <div className="text-xs">
                              <div>{r.inventory.packages} packages{r.inventory.packagesComplete === false && <span className="text-amber-600 dark:text-amber-400" title="The package listing was cut off on the agent (or exceeded the server's cap): what it shows is recorded, and nothing is marked fixed from it"> (partial)</span>} · {r.inventory.dependencies} deps</div>
                              <div className="text-muted-foreground">
                                collected {relTime(r.inventory.collectedAt, nowMs)}
                                {r.inventory.pendingAvailable === true && !r.inventory.windows && ` · ${r.inventory.pendingUpdates} pending update(s)`}
                                {!r.inventoryEnabled && " · capability now off"}
                              </div>
                              {r.inventory.windows && <WindowsPatchLine w={r.inventory.windows} pendingAvailable={r.inventory.pendingAvailable} pendingUpdates={r.inventory.pendingUpdates} />}
                            </div>
                          ) : (
                            <span className={cn("text-xs", a.tone)} title={a.hint}>{r.inventoryEnabled ? "Enabled, not reported yet" : "Off"}</span>
                          )}
                        </TableCell>
                        <TableCell>
                          {assessed ? (
                            <div className="space-y-1">
                              <SeverityChips f={r.findings} compact />
                              <div className="text-xs text-muted-foreground">
                                {r.findings.total === 0
                                  ? <span className="inline-flex items-center gap-1 text-green-600 dark:text-green-400"><ShieldCheck className="h-3 w-3" /> no active findings</span>
                                  : <>{r.findings.total} active · {r.findings.withCve} with CVE · {r.findings.withFix} with fix{r.findings.newLast7d ? ` · ${r.findings.newLast7d} new this week` : ""}</>}
                              </div>
                            </div>
                          ) : (
                            <span className={cn("text-xs", a.tone)} title={r.assessmentReason ?? a.hint} data-testid={`assessment-${r.assessment}`}>{a.label}</span>
                          )}
                        </TableCell>
                        <TableCell className="text-right font-mono tabular-nums">
                          {r.findings.maxCvss == null ? <span className="text-muted-foreground">—</span> : r.findings.maxCvss.toFixed(1)}
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground" title={r.findings.lastScanAt ? formatDateTime(r.findings.lastScanAt) : undefined}>
                          {relTime(r.findings.lastScanAt, nowMs)}
                        </TableCell>
                        <TableCell className="text-right whitespace-nowrap">
                          <Button variant="ghost" size="sm" onClick={() => navigate(`/vulnerabilities?hostname=${encodeURIComponent(r.hostname ?? "")}`)} disabled={!r.hostname} title="Open this host's findings" data-testid={`button-hub-findings-${r.id}`}>
                            <ShieldAlert className="h-4 w-4" />
                          </Button>
                          <Button variant="ghost" size="sm" onClick={() => downloadReport(r.hostname)} disabled={!r.hostname} title="Download this host's vulnerability report (PDF, last 30 days)" data-testid={`button-hub-report-${r.id}`}>
                            <FileDown className="h-4 w-4" />
                          </Button>
                          <Button variant="ghost" size="sm" onClick={() => rescan.mutate(r)} disabled={!r.inventory?.assetId || (rescan.isPending && rescan.variables?.id === r.id)} title={r.inventory?.assetId ? "Rescan the stored inventory snapshot now" : "No inventory snapshot to rescan"} data-testid={`button-hub-rescan-${r.id}`}>
                            <ScanSearch className={cn("h-4 w-4", rescan.isPending && rescan.variables?.id === r.id && "animate-spin")} />
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <QueryPacksCard />

      {/* No "Agent pages" gallery: the AGENT HUB sidebar section lists them, and
          repeating it here put every agent-page button on screen twice
          (tests/hub-buttons-appear-once.test.ts). */}
    </div>
  );
}

// ── Query packs: scheduled live queries whose answers are diffed into events ──
type QueryPack = {
  id: string; name: string; description: string | null; enabled: boolean; queryType: string; params: Record<string, unknown>;
  targetSpec: { mode: string }; intervalSecs: number; emitEvents: boolean; emitRemoved: boolean; severity: string;
  lastRunAt: string | null; lastBatchId: string | null; lastError: string | null;
};
const PACK_QUERY_TYPES: Array<{ value: string; label: string; param?: "name" | "path" | "find" }> = [
  { value: "listening_ports", label: "Listening ports" },
  { value: "processes", label: "Running processes" },
  { value: "connections", label: "Network connections" },
  { value: "users", label: "Local users" },
  { value: "kernel_modules", label: "Kernel modules (Linux)" },
  { value: "installed_package", label: "Installed package", param: "name" },
  { value: "service_status", label: "Service status", param: "name" },
  { value: "file", label: "File (hash, size, mode)", param: "path" },
  { value: "find_file", label: "Find files", param: "find" },
];
const PACK_INTERVALS: Array<[string, string]> = [["300", "every 5 min"], ["900", "every 15 min"], ["3600", "hourly"], ["21600", "every 6 h"], ["86400", "daily"]];
const packInterval = (secs: number) => PACK_INTERVALS.find(([v]) => Number(v) === secs)?.[1] ?? `every ${secs} s`;

function QueryPacksCard() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const packs = useQuery<QueryPack[]>({ queryKey: ["/api/agent-query-packs"] });
  const [form, setForm] = useState({ name: "", queryType: "listening_ports", paramName: "", path: "", dir: "", namePattern: "", intervalSecs: "900", severity: "medium", emitRemoved: true });
  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ["/api/agent-query-packs"] });
  const fail = (title: string) => (e: unknown) => toast({ title, description: e instanceof Error ? e.message : String(e), variant: "destructive" });
  const kind = PACK_QUERY_TYPES.find((t) => t.value === form.queryType);
  const create = useMutation({
    mutationFn: async () => {
      const params: Record<string, unknown> = {};
      if (kind?.param === "name") params.name = form.paramName.trim();
      if (kind?.param === "path") params.path = form.path.trim();
      if (kind?.param === "find") { params.dir = form.dir.trim(); params.namePattern = form.namePattern.trim(); }
      return apiJson<QueryPack>("/api/agent-query-packs", "POST", {
        name: form.name.trim(), queryType: form.queryType, params, targetSpec: { mode: "all" },
        intervalSecs: parseInt(form.intervalSecs, 10), severity: form.severity, emitEvents: true, emitRemoved: form.emitRemoved,
      });
    },
    onSuccess: (p) => { toast({ title: `Query pack "${p.name}" created`, description: `${packInterval(p.intervalSecs)}; the first answer from each agent is its baseline.` }); setForm((f) => ({ ...f, name: "", paramName: "", path: "", dir: "", namePattern: "" })); invalidate(); },
    onError: fail("Could not create the query pack"),
  });
  const run = useMutation({
    mutationFn: (id: string) => apiJson<{ batchId: string; totalTargets: number }>(`/api/agent-query-packs/${id}/run`, "POST"),
    onSuccess: (r) => { toast({ title: `Fanned out to ${r.totalTargets} agent${r.totalTargets === 1 ? "" : "s"}` }); invalidate(); },
    onError: fail("The pack did not run"),
  });
  const toggle = useMutation({ mutationFn: (p: QueryPack) => apiJson(`/api/agent-query-packs/${p.id}`, "PATCH", { enabled: !p.enabled }), onSuccess: invalidate, onError: fail("Could not update the pack") });
  const remove = useMutation({ mutationFn: (id: string) => apiJson(`/api/agent-query-packs/${id}`, "DELETE"), onSuccess: invalidate, onError: fail("Could not delete the pack") });
  const rows = packs.data ?? [];
  return (
    <Card data-testid="query-packs-card">
      <CardContent className="p-4 space-y-4">
        <div>
          <div className="font-semibold text-foreground">Query packs</div>
          <p className="text-xs text-muted-foreground">
            A live query asked of every active agent on a schedule. Each agent's first answer is its baseline; afterwards only what appeared or
            vanished becomes an event (category <code>agent_query_pack</code>), so a new listening port or an unknown process is searchable and
            detectable like any other log.
          </p>
        </div>
        {packs.isError ? (
          <div className="text-sm text-red-600" data-testid="query-packs-error">Could not load the query packs{packs.error instanceof Error ? `: ${packs.error.message}` : ""}.</div>
        ) : rows.length === 0 ? (
          <div className="text-sm text-muted-foreground" data-testid="query-packs-empty">{packs.isLoading ? "Loading…" : "No query packs yet."}</div>
        ) : (
          <div className="overflow-x-auto">
            <Table data-testid="query-packs-table">
              <TableHeader>
                <TableRow>
                  <TableHead>Pack</TableHead><TableHead>Query</TableHead><TableHead>Schedule</TableHead><TableHead>Severity</TableHead><TableHead>Last run</TableHead><TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((p) => (
                  <TableRow key={p.id} data-testid={`query-pack-${p.id}`}>
                    <TableCell className="font-medium">{p.name}{!p.enabled && <Badge variant="secondary" className="ml-2">paused</Badge>}</TableCell>
                    <TableCell className="text-xs">{PACK_QUERY_TYPES.find((t) => t.value === p.queryType)?.label ?? p.queryType}{Object.keys(p.params ?? {}).length ? ` ${JSON.stringify(p.params)}` : ""}</TableCell>
                    <TableCell className="text-xs">{packInterval(p.intervalSecs)}{p.emitRemoved ? "" : " · additions only"}</TableCell>
                    <TableCell><Badge variant={p.severity === "critical" || p.severity === "high" ? "destructive" : "outline"}>{p.severity}</Badge></TableCell>
                    <TableCell className="text-xs">{p.lastError ? <span className="text-red-600" title={p.lastError}>failed: {p.lastError.slice(0, 60)}</span> : p.lastRunAt ? formatDateTime(p.lastRunAt) : "never"}</TableCell>
                    <TableCell className="text-right whitespace-nowrap">
                      <Button variant="ghost" size="sm" onClick={() => run.mutate(p.id)} disabled={run.isPending} title="Fan out now" data-testid={`query-pack-run-${p.id}`}><RefreshCw className={cn("h-4 w-4", run.isPending && run.variables === p.id && "animate-spin")} /></Button>
                      <Button variant="ghost" size="sm" onClick={() => toggle.mutate(p)} disabled={toggle.isPending} data-testid={`query-pack-toggle-${p.id}`}>{p.enabled ? "Pause" : "Resume"}</Button>
                      <Button variant="ghost" size="sm" onClick={() => remove.mutate(p.id)} disabled={remove.isPending} data-testid={`query-pack-delete-${p.id}`}>Delete</Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
        <form className="grid gap-2 md:grid-cols-6 items-end" onSubmit={(e) => { e.preventDefault(); create.mutate(); }} data-testid="query-pack-form">
          <div className="md:col-span-2">
            <label className="text-xs text-muted-foreground">Name</label>
            <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Listening ports, every 15 min" data-testid="query-pack-name" />
          </div>
          <div>
            <label className="text-xs text-muted-foreground">Query</label>
            <Select value={form.queryType} onValueChange={(v) => setForm({ ...form, queryType: v })}>
              <SelectTrigger data-testid="query-pack-type"><SelectValue /></SelectTrigger>
              <SelectContent>{PACK_QUERY_TYPES.map((t) => <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>)}</SelectContent>
            </Select>
          </div>
          {kind?.param === "name" && <div><label className="text-xs text-muted-foreground">Package / service</label><Input value={form.paramName} onChange={(e) => setForm({ ...form, paramName: e.target.value })} placeholder="openssh-server" /></div>}
          {kind?.param === "path" && <div><label className="text-xs text-muted-foreground">Path</label><Input value={form.path} onChange={(e) => setForm({ ...form, path: e.target.value })} placeholder="/etc/passwd" /></div>}
          {kind?.param === "find" && <>
            <div><label className="text-xs text-muted-foreground">Directory</label><Input value={form.dir} onChange={(e) => setForm({ ...form, dir: e.target.value })} placeholder="/tmp" /></div>
            <div><label className="text-xs text-muted-foreground">Name pattern</label><Input value={form.namePattern} onChange={(e) => setForm({ ...form, namePattern: e.target.value })} placeholder="*.sh" /></div>
          </>}
          <div>
            <label className="text-xs text-muted-foreground">Schedule</label>
            <Select value={form.intervalSecs} onValueChange={(v) => setForm({ ...form, intervalSecs: v })}>
              <SelectTrigger data-testid="query-pack-interval"><SelectValue /></SelectTrigger>
              <SelectContent>{PACK_INTERVALS.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}</SelectContent>
            </Select>
          </div>
          <div>
            <label className="text-xs text-muted-foreground">Event severity</label>
            <Select value={form.severity} onValueChange={(v) => setForm({ ...form, severity: v })}>
              <SelectTrigger data-testid="query-pack-severity"><SelectValue /></SelectTrigger>
              <SelectContent>{["info", "medium", "high", "critical"].map((v) => <SelectItem key={v} value={v}>{v}</SelectItem>)}</SelectContent>
            </Select>
          </div>
          <div className="flex gap-2">
            <Button type="button" variant={form.emitRemoved ? "secondary" : "outline"} size="sm" onClick={() => setForm({ ...form, emitRemoved: !form.emitRemoved })} title="Also emit an event when a row vanishes" data-testid="query-pack-removed">{form.emitRemoved ? "Removals: on" : "Removals: off"}</Button>
            <Button type="submit" size="sm" disabled={create.isPending || form.name.trim().length < 2} data-testid="query-pack-create">Create pack</Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
/** A Windows host's patch facts as its agent reported them (server/windowsPatchFacts.ts). */
interface WindowsPatchFacts {
  build: string | null; productName: string | null; installationType: string | null;
  updateService: string | null; wsusServer: string | null; searchError: string | null;
  rebootRequired: boolean | null; lastInstalled: string | null; installedKbs: number;
}

const UPDATE_SERVICE_LABEL: Record<string, string> = { wsus: "WSUS", "microsoft-update": "Microsoft Update", "windows-update": "Windows Update" };

/**
 * One line under a Windows host's inventory: its build and edition, where its
 * updates come from, and whether Windows Update could be searched at all. A
 * search that failed is said in amber with its reason — the host is then
 * assessed from its build alone (WIN-OS-BEHIND), not from a pending list.
 */
function WindowsPatchLine({ w, pendingAvailable, pendingUpdates }: { w: WindowsPatchFacts; pendingAvailable: boolean | null; pendingUpdates: number }) {
  const service = w.updateService ? UPDATE_SERVICE_LABEL[w.updateService] ?? w.updateService : null;
  return (
    <div className="text-muted-foreground" data-testid="windows-patch-line">
      {w.build ? <span title={[w.productName, w.installationType].filter(Boolean).join(" · ") || undefined}>build {w.build}</span> : "build unknown"}
      {w.installationType && /server/i.test(w.installationType) && " · server"}
      {` · ${w.installedKbs} KB(s) installed`}
      {pendingAvailable === true
        ? <> · {pendingUpdates} pending{service && <span title={w.wsusServer ?? undefined}> via {service}</span>}</>
        : <span className="text-amber-600 dark:text-amber-400" title={`${w.searchError ?? "The search did not complete"}. The host is assessed from its build instead.`}> · Windows Update not searched</span>}
      {w.rebootRequired === true && <span className="text-amber-600 dark:text-amber-400"> · reboot pending</span>}
      {w.lastInstalled && ` · last installed ${w.lastInstalled.slice(0, 10)}`}
    </div>
  );
}

export default function AgentHub({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  return (
    <RoleGuard minimum="analyst" fallback="page">
      <AgentHubPage />
    </RoleGuard>
  );
}
