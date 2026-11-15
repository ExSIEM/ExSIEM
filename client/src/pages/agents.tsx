import React, { useCallback, useEffect, useMemo, useState } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/hooks/use-toast";
import { useForm } from "react-hook-form";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { z } from "zod";
import type { InsertAgent, Agent as AgentRow } from "@shared/schema";
import { lazyZodResolver } from "@/lib/lazyZodResolver";

// GET /api/agents returns each row plus `liveQueryEnabled`, resolved server-side
// from the group template merged with the agent's own config — the same merge
// the endpoint pulls, which is the only place that question can be answered
// correctly (B56-AGENT-002). Optional so an older server simply leaves it
// undefined and the action stays available rather than being wrongly blocked.
type Agent = AgentRow & { liveQueryEnabled?: boolean };

/** A staged rollout as GET /api/agents/rollouts returns it: the row plus the
 *  member-state rollup, so the list can show progress without N round trips. */
interface AgentRollout {
  id: string;
  targetVersion: string;
  reason: string;
  status: "in_progress" | "completed" | "halted";
  haltReason: string | null;
  canarySize: number;
  waveSize: number;
  failureThreshold: number;
  currentWave: number;
  totalWaves: number;
  totalTargets: number;
  counts: Record<string, number>;
  createdAt: string | null;
}

/**
 * One agent in a rollout, as GET /api/agents/rollouts/:id returns it: the
 * member row plus `agentName` resolved server-side. `detail` is where the
 * rollout engine (server/agentRollout.ts) says why a member is where it is —
 * the dispatch retry line ("could not enqueue the update (attempt 2 of 3,
 * retrying next tick): …") and the failure or unreachable reason. Without it
 * on the page a failed or stuck member was a number in the counts with no
 * explanation anywhere an operator could see.
 */
interface AgentRolloutMember {
  id: string;
  agentId: string;
  agentName: string;
  wave: number;
  status: string;
  detail: string | null;
  fromVersion: string | null;
  dispatchedAt: string | null;
  upgradedAt: string | null;
  settledAt: string | null;
}
type AgentRolloutDetail = AgentRollout & { members: AgentRolloutMember[] };

/**
 * The address the server will bake into an installer, as it reports it.
 *
 * This is shown BEFORE the download rather than discovered from a failed
 * install. Every installer used to inherit the Host header of the browser that
 * clicked Download, so an administrator working on the ExSIEM box shipped
 * http://127.0.0.1:5000 to the whole fleet with nothing on this page saying so.
 * The server now refuses to choose an unreachable address on its own
 * (server/lib/installerBaseUrl.ts); this panel makes the choice visible and
 * lets the operator overrule it for one download.
 */
interface InstallerAddressCandidate {
  url: string;
  kind: "dns-name" | "interface";
  detail: string;
}
interface ResolvedServerAddress {
  url: string;
  source: "override" | "PUBLIC_BASE_URL" | "request" | "dns-name" | "interface";
  originClass: string;
  reachable: boolean;
  secure: boolean;
  note: string;
  candidates: InstallerAddressCandidate[];
  guidance: string[];
}
type InstallerServerAddress =
  | ResolvedServerAddress
  | { error: string; guidance: string[]; candidates: InstallerAddressCandidate[] };

// The REGISTRATION FORM's schema — the operator-provided fields only.
//
// This form used to resolve against `insertAgentSchema` directly. That is the
// database insert schema, and `agents.tenantId` is `.notNull()`, so the resolver
// required a field the dialog deliberately never renders: tenant comes from the
// authenticated selected-tenant context on the server, which is the correct
// design — a client asserting its own tenantId would be the bug. The result was
// that a fully and correctly filled form could not submit. No network request,
// no field error, no toast, dialog open, button apparently inert, because
// react-hook-form had nowhere to attach an error for a control that does not
// exist. Manual endpoint enrollment through the UI was simply unavailable; the
// one-click deploy path only kept working because it bypasses this resolver.
//
// Omitting the server-owned field here does not weaken anything: POST /api/agents
// has its own strict schema and derives tenantId from the session.
//
// The schema is loaded when the form first validates (lib/lazyZodResolver).
const loadAgentRegistrationSchema = () => import("@shared/schema").then(({ insertAgentSchema }) => insertAgentSchema.omit({ tenantId: true }));
type AgentRegistrationSchema = Awaited<ReturnType<typeof loadAgentRegistrationSchema>>;
type AgentRegistrationForm = z.infer<AgentRegistrationSchema>;
import { agentConnectionState, isAgentConnUp, type AgentConnLevel } from "@shared/agentConnection";
import { AGENT_INSTALLER_OPTIONS, TRUST_CARRYING_INSTALLER_VARIANTS, defaultEndpointAgentName, detectAgentOs, capabilityOsFor, type AgentInstallerOs } from "@shared/agentInstallers";
import { isAgentOutdated } from "@shared/agentVersion";
import { defaultOnCountForOs } from "@shared/agentCapabilities";
import { AgentCapabilityMatrix } from "@/components/AgentCapabilityMatrix";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Plus, Settings2, Shield, Trash2, Eye, EyeOff, Copy, Activity, Download, Loader2, Zap, ShieldAlert, Search, Cloud, Monitor, Apple, Container, Terminal, Package, ListChecks, FileCode, AlertTriangle, type LucideIcon } from "lucide-react";
import { apiRequest, apiJson } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { formatDate, formatDateTime, formatNumber } from "@/lib/clock";

// A face for each OS in the picker. Purely presentational — the list itself
// still comes from AGENT_INSTALLER_OPTIONS, so adding an OS there shows up here
// (with a generic icon) rather than being silently omitted.
const OS_ICON: Record<string, LucideIcon> = {
  "windows-exe": Monitor,
  windows: Package,
  "windows-ps1": FileCode,
  linux: Terminal,
  debian: Package,
  // The Apple goes on the option named "macOS" — the .pkg, which a Mac starts
  // on; the script is the Terminal one.
  "macos-pkg": Apple,
  macos: Terminal,
  docker: Container,
};

// Per-OS installer metadata for the Install dialog. `os` maps to the
// ?os= query param accepted by GET /api/agents/:id/installer. The per-OS
// metadata (label/filename/blurb/installCmd) is single-sourced in
// shared/agentInstallers.ts and cross-checked against the server generator by
// tests, so the dropdown can't drift from the installers it downloads.
const INSTALLER_OPTIONS = AGENT_INSTALLER_OPTIONS;

interface AgentConfig {
  fimPaths?: string[];
  fimIntervalSecs?: number;
  enableFim?: boolean;
  enableFimRealtime?: boolean;
  fimDebounceMs?: number;
  fimMaxWatchedDirs?: number;
  intervalSecs?: number;
  logSources?: string[];
  enableSyslog?: boolean;
  syslogPort?: number;
  enableWinEventLog?: boolean;
  enableOsLog?: boolean;
  agentCpuPercent?: number;
  agentMaxMemoryMb?: number;
  osLogPriority?: number;
  osLogUnits?: string[];
  osLogPollSecs?: number;
  osLogMaxEventsPerPoll?: number;
  osLogMaxEventsPerSec?: number;
  winlogChannels?: string[];
  winlogPollSecs?: number;
  winlogMaxEventsPerPoll?: number;
  winlogMaxEventsPerSec?: number;
  enableProcessMonitor?: boolean;
  enableSca?: boolean;
  scaIntervalSecs?: number;
  scaPolicies?: string[];
  enableInventory?: boolean;
  inventoryIntervalSecs?: number;
  enableRootcheck?: boolean;
  rootcheckIntervalSecs?: number;
  rootcheckPaths?: string[];
  enableWhodata?: boolean;
  registryPaths?: string[];
  enableActiveResponse?: boolean;
  actionPollSecs?: number;
  enableLiveQuery?: boolean;
  queryPollSecs?: number;
  enableAutoUpgrade?: boolean;
  enableRemoteUpgrade?: boolean;
  enableWatchdog?: boolean;
  upgradeCheckSecs?: number;
  queueMaxDiskMb?: number;
  enableKernelTelemetry?: boolean;
  kernelTelemetryAutoProvision?: boolean;
  kernelTelemetrySidecarPath?: string;
  kernelTelemetrySidecarSha256?: string;
  reported?: {
    capabilities?: string[];
    nodeVersion?: string;
    intervalSeconds?: number;
  };
}

interface AgentGroup {
  id: string;
  name: string;
  description?: string | null;
  memberCount?: number;
}

function getAgentConfig(agent: Agent): AgentConfig {
  return (agent.config as AgentConfig | null) ?? {};
}

const linesToArray = (text: string) => text.split("\n").map((l) => l.trim()).filter(Boolean);
const arrayToLines = (arr?: string[]) => (arr ?? []).join("\n");

// Mirrors the agent's built-in registry FIM defaults (exsiem-regfim.js) so
// the Configure dialog shows what an unconfigured agent actually watches.
// Pushing an empty list disables registry FIM.
const DEFAULT_REGISTRY_PATHS = [
  "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
  "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
  "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
  "HKLM\\SYSTEM\\CurrentControlSet\\Services",
  "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
  "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
];

const getStatusColor = (status: string) => {
  // Handle both the lifecycle vocabulary (active/revoked/…) and the schema
  // enum (connected/disconnected/error/pending) so the badge is never a
  // meaningless gray for a valid status.
  switch ((status || '').toLowerCase()) {
    case 'active':
    case 'connected': return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200';
    case 'inactive':
    case 'pending': return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200';
    case 'revoked':
    case 'disconnected':
    case 'error': return 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200';
    case 'suspended': return 'bg-muted text-muted-foreground';
    default: return 'bg-muted text-muted-foreground';
  }
};

// Human-readable "time ago" for the last check-in.
const relTime = (t: number) => {
  const s = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60); if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60); if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
};

// Live connection state derived from the last heartbeat (agent checks in every
// ~60s), showing Active / Disconnected / Never connected. This is
// distinct from the lifecycle `status` (active/revoked): an enrolled agent
// stays "active" but goes Offline the moment it stops checking in.
// Presentation for each level; the level/label decision lives in the shared,
// unit-tested agentConnectionState() so the list can't drift from Fleet Health.
const CONN_STYLES: Record<AgentConnLevel, { dot: string; badge: string }> = {
  online:  { dot: "bg-green-500 animate-pulse", badge: "border-green-400 text-green-700 dark:text-green-400" },
  stale:   { dot: "bg-amber-500",               badge: "border-amber-400 text-amber-700 dark:text-amber-400" },
  offline: { dot: "bg-red-500",                 badge: "border-red-400 text-red-700 dark:text-red-400" },
  never:   { dot: "bg-gray-400",                badge: "border-gray-300 text-gray-500 dark:text-gray-400" },
};

const connectionStateFor = (lastSeen: string | null | undefined, nowMs: number, staleAfterSecs: number) => {
  const t = lastSeen ? new Date(lastSeen).getTime() : null;
  const lastMs = t != null && Number.isFinite(t) ? t : null;
  const { level, label } = agentConnectionState(lastMs, nowMs, staleAfterSecs);
  const title = lastMs == null ? "This agent has never checked in" : `Last check-in ${relTime(lastMs)}`;
  return { label, level, title, ...CONN_STYLES[level] };
};
type AgentConn = ReturnType<typeof connectionStateFor>;

const getAgentTypeIcon = (type: string) => {
  switch (type) {
    case 'endpoint': return '🖥️';
    case 'fluentbit': return '🚀';
    case 'bindplane': return '📡';
    case 'opentelemetry': return '🛰️';
    case 'syslog': return '📋';
    case 'custom': return '🔧';
    default: return '📊';
  }
};

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function AgentsPage({ embedded = false }: { embedded?: boolean } = {}) {
  void embedded; // this screen draws no shared page header, so there is nothing to leave out
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [isCreateDialogOpen, setIsCreateDialogOpen] = useState(false);
  const [selectedAgent, setSelectedAgent] = useState<Agent | null>(null);
  const [showApiKey, setShowApiKey] = useState<string | null>(null);
  const [configAgent, setConfigAgent] = useState<Agent | null>(null);
  const [installAgent, setInstallAgent] = useState<Agent | null>(null);
  // The OS was hard-coded to "windows" on every path into the install dialog —
  // a coin-flip dressed up as a default. Guess from the browser instead, and
  // leave it EMPTY when the guess is unsafe so the operator is asked rather
  // than handed a PowerShell script for their Mac.
  const detectedOs = detectAgentOs(typeof navigator !== "undefined" ? navigator.userAgent : "");
  const [installOs, setInstallOs] = useState<AgentInstallerOs | "">(detectedOs ?? "");
  // Whether THIS server can hand out the Windows MSI (cached + customisable).
  // Asked only while the dialog is open; the answer changes only when an
  // operator runs the fetch script or installs msitools, so no polling.
  const installerCaps = useQuery<{
    windowsExe?: { available: boolean; reason?: string };
    windowsMsi: { available: boolean; bakeable: boolean; version: string; filename: string; reason?: string };
    serverAddress?: InstallerServerAddress;
    // What the installers carry to trust the server's certificate
    // (server/lib/serverTrustAnchor.ts) — "unknown" means they carry nothing
    // and the summary says what to set.
    serverTrust?: { mode: "plain" | "public" | "anchor" | "pin" | "unknown"; source: string; summary: string; subject?: string; notAfter?: string; fingerprint?: string };
  }>({
    queryKey: ["/api/agents/installer-capabilities"],
    queryFn: () => apiJson("/api/agents/installer-capabilities"),
    enabled: !!installAgent,
    staleTime: 60_000,
  });
  // An address the operator typed for THIS download, overriding what the server
  // worked out. Empty means "use the server's answer", which is the normal case.
  const [addressOverride, setAddressOverride] = useState("");
  const [editingAddress, setEditingAddress] = useState(false);
  const serverAddress = installerCaps.data?.serverAddress;
  const resolvedAddress = "url" in (serverAddress ?? {}) ? (serverAddress as ResolvedServerAddress) : null;
  const effectiveAddress = addressOverride.trim() || resolvedAddress?.url || "";
  const [showCapabilities, setShowCapabilities] = useState(false);
  const [agentSearch, setAgentSearch] = useState("");
  const [connFilter, setConnFilter] = useState<"all" | "online" | "offline">("all");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [showBulkRevoke, setShowBulkRevoke] = useState(false);
  const [bulkUpgradeIds, setBulkUpgradeIds] = useState<string[]>([]);
  const [uninstallIds, setUninstallIds] = useState<string[]>([]);
  const [uninstallReason, setUninstallReason] = useState("Decommissioning this endpoint");
  const [deleteIds, setDeleteIds] = useState<string[]>([]);
  const [deleteForce, setDeleteForce] = useState(false);
  const [bulkUpgradeReason, setBulkUpgradeReason] = useState("Fleet update to the agent version this server ships");
  // Staged rollout. Defaults ON when the update goes to more than a handful of
  // endpoints: an unstaged fleet-wide update is one click away from taking the
  // monitoring off every host at once, and there is no way to push a fix to an
  // agent that has stopped working.
  const [stagedRollout, setStagedRollout] = useState(true);
  const [rolloutCanary, setRolloutCanary] = useState("3");
  const [rolloutWave, setRolloutWave] = useState("25");
  const [haltRolloutId, setHaltRolloutId] = useState<string | null>(null);
  const [downloadingOs, setDownloadingOs] = useState<string | null>(null);
  const [responseAgent, setResponseAgent] = useState<Agent | null>(null);
  const [historyAgent, setHistoryAgent] = useState<Agent | null>(null);
  const [responseForm, setResponseForm] = useState<{
    actionType: string; ip: string; pid: string; processName: string;
    username: string; filePath: string; reason: string; ttlSecs: string;
    persistSurface: string; persistId: string; restartDelaySecs: string;
    sha256: string; artifactId: string;
  }>({ actionType: "block_ip", ip: "", pid: "", processName: "", username: "", filePath: "", reason: "", ttlSecs: "900",
       persistSurface: "", persistId: "", restartDelaySecs: "60", sha256: "", artifactId: "" });
  const [configForm, setConfigForm] = useState<{
    fimPaths: string; fimIntervalSecs: string; enableFim: boolean;
    intervalSecs: string; logSources: string; enableSyslog: boolean; syslogPort: string;
    enableProcessMonitor: boolean;
    enableSca: boolean; scaIntervalSecs: string; scaPolicies: string;
    enableInventory: boolean; inventoryIntervalSecs: string;
    enableRootcheck: boolean; rootcheckIntervalSecs: string; rootcheckPaths: string;
    enableWhodata: boolean; registryPaths: string;
    enableActiveResponse: boolean; actionPollSecs: string;
    enableLiveQuery: boolean; queryPollSecs: string;
    enableAutoUpgrade: boolean; upgradeCheckSecs: string; enableRemoteUpgrade: boolean; enableWatchdog: boolean;
    queueMaxDiskMb: string;
    enableKernelTelemetry: boolean; kernelTelemetryAutoProvision: boolean;
    kernelTelemetrySidecarPath: string; kernelTelemetrySidecarSha256: string;
  } | null>(null);
  const [liveQueryAgent, setLiveQueryAgent] = useState<Agent | null>(null);
  const [liveQueryForm, setLiveQueryForm] = useState<{
    queryType: string; name: string; path: string; dir: string; namePattern: string; reason: string; ttlSecs: string;
  }>({ queryType: "processes", name: "", path: "", dir: "", namePattern: "", reason: "", ttlSecs: "300" });

  const downloadInstaller = async (agent: Agent, os: string, filename: string, baseUrl?: string) => {
    setDownloadingOs(os);
    try {
      // baseUrl is the address the agent will dial for the rest of its life.
      // Sent only when the operator overrode it; otherwise the server resolves
      // it (server/lib/installerBaseUrl.ts) and never picks a loopback one.
      const query = `os=${encodeURIComponent(os)}` +
        (baseUrl ? `&baseUrl=${encodeURIComponent(baseUrl)}` : "");
      const res = await apiRequest(`/api/agents/${agent.id}/installer?${query}`, "GET");
      // The server may legitimately hand back a DIFFERENT installer than the one
      // asked for — the PowerShell script when the Windows MSI is not cached or
      // cannot be customised — and it says so in a header. Name the file from
      // the response so a .ps1 is never saved as "ExSIEMAgent.msi", and tell
      // the operator why in the same breath.
      const cd = res.headers.get("content-disposition") ?? "";
      const served = /filename="?([^";]+)"?/i.exec(cd)?.[1]?.trim() || filename;
      const fallback = res.headers.get("x-exsiem-installer-fallback");
      if (fallback) {
        toast({
          title: `Served ${served} instead of ${filename}`,
          description: fallback,
          variant: "destructive",
        });
      }
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = served;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.URL.revokeObjectURL(url);
    } catch (error: any) {
      toast({ title: "Download failed", description: error?.message || "Could not generate installer", variant: "destructive" });
    } finally {
      setDownloadingOs(null);
    }
  };

  const openConfigDialog = useCallback((agent: Agent) => {
    const cfg = getAgentConfig(agent);
    setConfigAgent(agent);
    setConfigForm({
      fimPaths: arrayToLines(cfg.fimPaths),
      fimIntervalSecs: String(cfg.fimIntervalSecs ?? 300),
      enableFim: cfg.enableFim ?? true,
      intervalSecs: String(cfg.intervalSecs ?? 30),
      logSources: arrayToLines(cfg.logSources),
      enableSyslog: cfg.enableSyslog ?? false,
      syslogPort: String(cfg.syslogPort ?? 514),
      enableProcessMonitor: cfg.enableProcessMonitor ?? true,
      enableSca: cfg.enableSca ?? false,
      scaIntervalSecs: String(cfg.scaIntervalSecs ?? 86400),
      scaPolicies: arrayToLines(cfg.scaPolicies),
      // On unless switched off (server/agentConfig.ts AGENT_FLEET_DEFAULTS): reading
      // an unset value as false would write false on the next Save of any setting.
      enableInventory: cfg.enableInventory ?? true,
      inventoryIntervalSecs: String(cfg.inventoryIntervalSecs ?? 86400),
      enableRootcheck: cfg.enableRootcheck ?? false,
      rootcheckIntervalSecs: String(cfg.rootcheckIntervalSecs ?? 3600),
      rootcheckPaths: arrayToLines(cfg.rootcheckPaths),
      enableWhodata: cfg.enableWhodata ?? false,
      // undefined = agent built-in defaults; show them so clearing the box
      // is an explicit "disable registry FIM" (empty list).
      registryPaths: arrayToLines(cfg.registryPaths ?? DEFAULT_REGISTRY_PATHS),
      enableActiveResponse: cfg.enableActiveResponse ?? false,
      actionPollSecs: String(cfg.actionPollSecs ?? 30),
      enableLiveQuery: cfg.enableLiveQuery ?? false,
      queryPollSecs: String(cfg.queryPollSecs ?? 30),
      enableAutoUpgrade: cfg.enableAutoUpgrade ?? false,
      enableRemoteUpgrade: cfg.enableRemoteUpgrade ?? true,
      enableWatchdog: cfg.enableWatchdog ?? true,
      upgradeCheckSecs: String(cfg.upgradeCheckSecs ?? 3600),
      queueMaxDiskMb: String(cfg.queueMaxDiskMb ?? 50),
      enableKernelTelemetry: cfg.enableKernelTelemetry ?? false,
      kernelTelemetryAutoProvision: cfg.kernelTelemetryAutoProvision ?? false,
      kernelTelemetrySidecarPath: String(cfg.kernelTelemetrySidecarPath ?? ""),
      kernelTelemetrySidecarSha256: String(cfg.kernelTelemetrySidecarSha256 ?? ""),
    });
  }, []);

  // The tenant's Fleet Health SLA drives when an agent counts as "down", so the
  // list's Online/Offline boundary matches the Fleet Health page (which marks an
  // agent stale once it misses this heartbeat window). Defaults to 300s.
  const { data: healthPolicy } = useQuery<{ policy?: { staleAfterSecs?: number } }>({
    queryKey: ["/api/fleet/health-policy"],
    retry: false,
  });
  // Guard falsy/degenerate values (0 = "disabled" sentinel or misconfig) — `??`
  // would keep 0 and classify the whole fleet Offline against a 1s window.
  const _slaSecs = healthPolicy?.policy?.staleAfterSecs;
  const staleAfterSecs = typeof _slaSecs === "number" && _slaSecs > 0 ? _slaSecs : 300;

  // Server-side fleet search + connection filter + paging. The list used to fetch
  // every agent (capped at 1000) and filter in the browser, so a large fleet both
  // shipped every row on each 30s poll and could never show agents past the cap.
  const AGENTS_PAGE_SIZE = 25;
  const [agentPage, setAgentPage] = useState(0);
  const [debouncedAgentSearch, setDebouncedAgentSearch] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setDebouncedAgentSearch(agentSearch.trim()), 350);
    return () => clearTimeout(t);
  }, [agentSearch]);
  useEffect(() => { setAgentPage(0); }, [debouncedAgentSearch, connFilter]);

  const agentsQs = (() => {
    const p = new URLSearchParams();
    if (debouncedAgentSearch) p.set("search", debouncedAgentSearch);
    if (connFilter !== "all") { p.set("conn", connFilter); p.set("staleAfterSecs", String(staleAfterSecs)); }
    p.set("limit", String(AGENTS_PAGE_SIZE));
    p.set("offset", String(agentPage * AGENTS_PAGE_SIZE));
    return p.toString();
  })();

  const { data: agentsResult, isLoading, isError: agentsError } = useQuery<{ items: Agent[]; total: number }>({
    queryKey: ["/api/agents", agentsQs],
    queryFn: async () => {
      const res = await apiRequest(`/api/agents?${agentsQs}`, "GET");
      const items = await res.json();
      const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
      return {
        items: Array.isArray(items) ? items : [],
        total: Number.isFinite(total) ? total : (Array.isArray(items) ? items.length : 0),
      };
    },
    // Poll so the live connection state (Online/Stale/Offline) stays current
    // without a manual refresh.
    refetchInterval: 30_000,
    placeholderData: (prev) => prev,
  });
  const agents = agentsResult?.items ?? [];
  const totalAgents = agentsResult?.total ?? 0;
  const totalAgentPages = Math.max(1, Math.ceil(totalAgents / AGENTS_PAGE_SIZE));

  // Fleet stat cards computed server-side over ALL agents (the page on screen is
  // only one slice). `byVersion` lets the "outdated" rule stay client-side.
  const { data: fleetSummary } = useQuery<{ total: number; online: number; offline: number; byVersion: Record<string, number> }>({
    queryKey: [`/api/agents/summary?staleAfterSecs=${staleAfterSecs}`],
    refetchInterval: 30_000,
    retry: false,
  });

  // Agent groups (for the per-agent group selector + badge) and the server's
  // current agent runtime version (for the "outdated" badge + fleet summary).
  const { data: groups = [] as AgentGroup[] } = useQuery<AgentGroup[]>({ queryKey: ["/api/agent-groups"] });
  const { data: agentVersionInfo } = useQuery<{ version: string }>({ queryKey: ["/api/agent-version"] });
  const serverAgentVersion = agentVersionInfo?.version ?? null;

  // Staged rollouts. Polled while one is running so an operator watching a
  // canary sees it turn healthy (or fail) without reloading the page — a gate
  // nobody can see the state of is a gate nobody trusts.
  const { data: rollouts = [] as AgentRollout[] } = useQuery<AgentRollout[]>({
    queryKey: ["/api/agents/rollouts"],
    refetchInterval: 15_000,
    retry: false,
  });
  const activeRollout = rollouts.find((r) => r.status === "in_progress") ?? null;
  // The rollout the status card shows: the running one, else the last halted
  // one. Its members come from the detail route — the only place a member's
  // `detail` (the retry line, the failure reason) is returned — and are
  // re-polled on the same cadence while the rollout is running.
  const shownRollout = activeRollout ?? rollouts.find((r) => r.status === "halted") ?? null;
  const { data: shownRolloutDetail } = useQuery<AgentRolloutDetail>({
    queryKey: ["/api/agents/rollouts", shownRollout?.id ?? ""],
    enabled: !!shownRollout,
    refetchInterval: activeRollout ? 15_000 : false,
    retry: false,
  });

  /**
   * Every agent-derived query, not just the list.
   *
   * The fleet summary is a SEPARATE query (`/api/agents/summary?...`) computed
   * server-side over all agents, and six mutation handlers each invalidated
   * `["/api/agents"]` alone. React Query matches by key prefix, and
   * "/api/agents/summary?staleAfterSecs=300" is a different first element, so
   * none of them reached it: registering your first agent showed the new agent
   * card beside "0 Agents, 0 Online, 0 Offline" until the 30-second poll caught
   * up (B54-UX-002). The product confirmed the agent existed and denied it in
   * the same view.
   *
   * A predicate rather than a list of keys, because the list is what drifted —
   * six handlers, six chances to forget the second key, and a seventh handler
   * would have been a seventh. This matches every query whose key starts with
   * "/api/agents", so per-agent action and query panes refresh too, and
   * "/api/agent-groups" / "/api/agent-version" (different prefixes) are left
   * alone and invalidated explicitly where they are actually affected.
   */
  const invalidateAgentQueries = useCallback(() => {
    queryClient.invalidateQueries({
      predicate: (q) => typeof q.queryKey[0] === "string" && (q.queryKey[0] as string).startsWith("/api/agents"),
    });
  }, []);

  const assignGroupMutation = useMutation({
    mutationFn: async ({ agentId, groupId }: { agentId: string; groupId: string | null }) => {
      return await apiJson(`/api/agents/${agentId}/group`, "POST", { groupId });
    },
    onSuccess: () => {
      invalidateAgentQueries();
      queryClient.invalidateQueries({ queryKey: ["/api/agent-groups"] });
      toast({ title: "Group updated", description: "The agent will pull its group-resolved config on the next heartbeat." });
    },
    onError: (e: any) => toast({ title: "Assignment failed", description: e?.message || "Could not update group", variant: "destructive" }),
  });

  const form = useForm<z.input<AgentRegistrationSchema>, unknown, AgentRegistrationForm>({
    resolver: lazyZodResolver(loadAgentRegistrationSchema),
    defaultValues: {
      name: "",
      type: "endpoint",
      description: "",
      hostname: "",
      ipAddress: "",
      operatingSystem: "",
      agentVersion: "",
      logSources: [],
      tags: [],
      // NB: no `status` here. The server's POST /api/agents schema is .strict()
      // and does not accept `status` (the DB defaults it to "active"), so a
      // defaultValues.status carried into the submit payload made every
      // Register-Agent request 400 ("Unrecognized key 'status'").
    },
  });

  const createAgentMutation = useMutation({
    mutationFn: async (agent: InsertAgent) => {
      return await apiRequest('/api/agents', 'POST', agent);
    },
    onSuccess: () => {
      invalidateAgentQueries();
      setIsCreateDialogOpen(false);
      form.reset();
      toast({
        title: "Agent Created",
        description: "The agent has been successfully created with a secure API key.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to create agent",
        variant: "destructive",
      });
    },
  });

  // One-click deploy: create an agent with a default name and immediately open
  // the download dialog for it (key baked into the installer). Removes the
  // "register an agent first" step so an operator can just grab an installer.
  const quickDeployMutation = useMutation({
    mutationFn: async () => {
      const name = defaultEndpointAgentName(Date.now());
      const res = await apiRequest('/api/agents', 'POST', { name, type: "endpoint" });
      return await res.json();
    },
    onSuccess: (agent: Agent) => {
      invalidateAgentQueries();
      // Keep whatever OS the operator already chose in the header picker; only
      // fall back to the browser guess. Resetting to "windows" here is what
      // made the dropdown feel like it never took effect.
      setInstallAgent(agent);
      toast({
        title: "Agent ready",
        description: `Created "${agent.name}". Download the installer and run it on the endpoint.`,
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to create agent",
        variant: "destructive",
      });
    },
  });

  const revokeAgentMutation = useMutation({
    mutationFn: async (agentId: string) => {
      return await apiRequest(`/api/agents/${agentId}/revoke`, 'POST');
    },
    onSuccess: () => {
      invalidateAgentQueries();
      toast({
        title: "Agent Revoked",
        description: "The agent's access has been revoked and it can no longer send logs.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to revoke agent",
        variant: "destructive",
      });
    },
  });

  // Bulk revoke — reuses the per-agent revoke endpoint, tolerating partial
  // failure so one bad agent doesn't abort the batch.
  const bulkRevokeMutation = useMutation({
    mutationFn: async (ids: string[]) => {
      const results = await Promise.allSettled(
        ids.map((id) => apiRequest(`/api/agents/${id}/revoke`, "POST")),
      );
      return { total: ids.length, failed: results.filter((r) => r.status === "rejected").length };
    },
    onSuccess: ({ total, failed }) => {
      invalidateAgentQueries();
      setSelectedIds(new Set());
      setShowBulkRevoke(false);
      toast({
        title: "Bulk revoke complete",
        description: failed ? `${total - failed} revoked, ${failed} failed.` : `${total} agent(s) revoked.`,
        variant: failed ? "destructive" : undefined,
      });
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Bulk revoke failed", variant: "destructive" });
    },
  });

  // Bulk "update the agents that are behind". One enqueue per agent through the
  // same audited action endpoint a single update uses — no second code path
  // that could drift from it, and each agent still verifies the signed manifest
  // itself. Tolerates partial failure so one unreachable agent does not abort
  // the batch.
  const bulkUpgradeMutation = useMutation({
    mutationFn: async ({ ids, reason }: { ids: string[]; reason: string }) => {
      const results = await Promise.allSettled(
        ids.map((id) => apiJson(`/api/agents/${id}/actions`, "POST", {
          actionType: "upgrade_agent", params: {}, reason, ttlSecs: 86400,
        })),
      );
      return { total: ids.length, failed: results.filter((r) => r.status === "rejected").length };
    },
    onSuccess: ({ total, failed }) => {
      invalidateAgentQueries();
      setSelectedIds(new Set());
      setBulkUpgradeIds([]);
      toast({
        title: failed ? "Update queued with failures" : "Update queued",
        // 24h TTL, not the 15-minute default: a laptop that is off now should
        // still pick the update up when it comes back, which is most of a fleet.
        description: failed
          ? `${total - failed} agent(s) queued, ${failed} rejected.`
          : `${total} agent(s) will upgrade on their next poll and report the outcome. Offline agents pick it up within 24 hours.`,
        variant: failed ? "destructive" : undefined,
      });
    },
    onError: (e: any) => {
      toast({ title: "Error", description: e?.message || "Bulk update failed", variant: "destructive" });
    },
  });

  // Start a STAGED rollout instead of updating everything at once. The server
  // owns the waves and the gate between them — a rollout driven from a browser
  // tab is a rollout that a closed tab abandons half-applied.
  const startRolloutMutation = useMutation({
    mutationFn: async ({ ids, reason }: { ids: string[]; reason: string }) => {
      return await apiJson("/api/agents/rollouts", "POST", {
        target: { mode: "agents", agentIds: ids },
        reason,
        canarySize: Number(rolloutCanary) || 3,
        waveSize: Number(rolloutWave) || 25,
      });
    },
    onSuccess: (r: any) => {
      invalidateAgentQueries();
      setSelectedIds(new Set());
      setBulkUpgradeIds([]);
      toast({
        title: "Rollout started",
        description: `${r.totalTargets} agent(s) in ${r.totalWaves} wave(s). The canary of ${r.waveSizes?.[0] ?? r.canarySize} goes first; the rest is released only once it comes back healthy on v${r.targetVersion}.`,
      });
    },
    onError: (e: any) => toast({ title: "Could not start the rollout", description: e?.message || "Failed", variant: "destructive" }),
  });

  const haltRolloutMutation = useMutation({
    mutationFn: async (id: string) => await apiJson(`/api/agents/rollouts/${id}/halt`, "POST", { reason: "Halted from the fleet page" }),
    onSuccess: (r: any) => {
      invalidateAgentQueries();
      setHaltRolloutId(null);
      toast({ title: "Rollout halted", description: r?.message ?? "The rollout was stopped." });
    },
    onError: (e: any) => toast({ title: "Could not halt", description: e?.message || "Failed", variant: "destructive" }),
  });

  // Bulk "take these off their machines". Same audited action endpoint as one
  // agent, so there is no second path that could drift from it. The record is
  // deleted by the server when the endpoint confirms — not here, and not on a
  // timer, because "removed" must mean the machine said so.
  const bulkUninstallMutation = useMutation({
    mutationFn: async ({ ids, reason }: { ids: string[]; reason: string }) => {
      const results = await Promise.allSettled(
        ids.map((id) => apiJson(`/api/agents/${id}/actions`, "POST", {
          actionType: "uninstall_agent", params: {}, reason, ttlSecs: 86400,
        })),
      );
      return { total: ids.length, failed: results.filter((r) => r.status === "rejected").length };
    },
    onSuccess: ({ total, failed }) => {
      invalidateAgentQueries();
      setSelectedIds(new Set());
      setUninstallIds([]);
      toast({
        title: failed ? "Removal queued with failures" : "Removal queued",
        description: failed
          ? `${total - failed} agent(s) queued, ${failed} rejected.`
          : `${total} agent(s) will remove themselves on their next poll. Each record disappears once its endpoint confirms.`,
        variant: failed ? "destructive" : undefined,
      });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Removal failed", variant: "destructive" }),
  });

  // Delete the RECORD only — for a machine that is already gone. The server
  // refuses while an agent is still checking in unless force is set, so a live
  // agent cannot be turned invisible by accident.
  const deleteRecordsMutation = useMutation({
    mutationFn: async ({ ids, force }: { ids: string[]; force: boolean }) => {
      const results = await Promise.allSettled(
        ids.map((id) => apiRequest(`/api/agents/${id}${force ? "?force=true" : ""}`, "DELETE")),
      );
      const refused = results.filter((r) => r.status === "rejected").length;
      return { total: ids.length, refused };
    },
    onSuccess: ({ total, refused }) => {
      invalidateAgentQueries();
      setSelectedIds(new Set());
      setDeleteIds([]);
      toast({
        title: refused ? "Some records were not deleted" : "Records deleted",
        description: refused
          ? `${total - refused} deleted. ${refused} refused — those agents are still checking in; use Uninstall & remove, or tick "delete anyway".`
          : `${total} record(s) deleted. Their logs are kept.`,
        variant: refused ? "destructive" : undefined,
      });
    },
    onError: (e: any) => toast({ title: "Error", description: e?.message || "Delete failed", variant: "destructive" }),
  });

  const updateConfigMutation = useMutation({
    mutationFn: async ({ agentId, config }: { agentId: string; config: Record<string, unknown> }) => {
      return await apiJson(`/api/agents/${agentId}/config`, "PATCH", config);
    },
    onSuccess: () => {
      invalidateAgentQueries();
      setConfigAgent(null);
      setConfigForm(null);
      toast({
        title: "Configuration Updated",
        description: "The agent will pick up these settings on its next heartbeat.",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Error",
        description: error.message || "Failed to update agent configuration",
        variant: "destructive",
      });
    },
  });

  // Active response: enqueue a privileged action against an agent.
  const createActionMutation = useMutation({
    mutationFn: async ({ agentId, body }: { agentId: string; body: Record<string, unknown> }) => {
      return await apiJson(`/api/agents/${agentId}/actions`, "POST", body);
    },
    onSuccess: () => {
      if (responseAgent) queryClient.invalidateQueries({ queryKey: [`/api/agents/${responseAgent.id}/actions`] });
      setResponseAgent(null);
      toast({
        title: "Action queued",
        description: "The agent will pick it up on its next poll and report the outcome.",
      });
    },
    onError: (error: any) => {
      toast({ title: "Action rejected", description: error.message || "Failed to queue action", variant: "destructive" });
    },
  });

  // Action history for the audit view (only fetched while the dialog is open).
  const { data: actionHistory = [] as any[] } = useQuery<any[]>({
    queryKey: [`/api/agents/${historyAgent?.id}/actions`],
    enabled: !!historyAgent,
  });

  // Live query: enqueue a one-shot READ-ONLY query against an agent.
  const createQueryMutation = useMutation({
    mutationFn: async ({ agentId, body }: { agentId: string; body: Record<string, unknown> }) => {
      return await apiJson(`/api/agents/${agentId}/queries`, "POST", body);
    },
    onSuccess: () => {
      if (liveQueryAgent) queryClient.invalidateQueries({ queryKey: [`/api/agents/${liveQueryAgent.id}/queries`] });
      toast({ title: "Query sent", description: "The agent will answer on its next poll — results appear below." });
    },
    onError: (error: any) => {
      toast({ title: "Query rejected", description: error.message || "Failed to send query", variant: "destructive" });
    },
  });

  // Live query history/results — polled while the dialog is open so answers
  // appear as soon as the agent reports them (async / poll-based feature).
  const { data: queryHistory = [] as any[] } = useQuery<any[]>({
    queryKey: [`/api/agents/${liveQueryAgent?.id}/queries`],
    enabled: !!liveQueryAgent,
    refetchInterval: liveQueryAgent ? 5000 : false,
  });

  const openLiveQueryDialog = useCallback((agent: Agent) => {
    setLiveQueryForm({ queryType: "processes", name: "", path: "", dir: "", namePattern: "", reason: "", ttlSecs: "300" });
    setLiveQueryAgent(agent);
  }, []);

  const submitLiveQuery = () => {
    if (!liveQueryAgent) return;
    const { queryType, name, path, dir, namePattern, reason, ttlSecs } = liveQueryForm;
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
    if (!reason.trim() || reason.trim().length < 3) {
      toast({ title: "Reason required", description: "Enter a reason (min 3 chars) for the audit trail.", variant: "destructive" }); return;
    }
    createQueryMutation.mutate({
      agentId: liveQueryAgent.id,
      body: { queryType, params, reason: reason.trim(), ttlSecs: parseInt(ttlSecs, 10) || 300 },
    });
  };

  const openResponseDialog = useCallback((agent: Agent) => {
    setResponseForm({ actionType: "block_ip", ip: "", pid: "", processName: "", username: "", filePath: "", reason: "", ttlSecs: "900",
                      persistSurface: "", persistId: "", restartDelaySecs: "60", sha256: "", artifactId: "" });
    setResponseAgent(agent);
  }, []);

  const submitAction = () => {
    if (!responseAgent) return;
    const { actionType, ip, pid, processName, username, filePath, reason, ttlSecs,
            persistSurface, persistId, restartDelaySecs, sha256, artifactId } = responseForm;
    if (!reason.trim() || reason.trim().length < 3) {
      toast({ title: "Reason required", description: "Enter a reason (min 3 chars) for the audit trail.", variant: "destructive" });
      return;
    }
    let params: Record<string, unknown> = {};
    if (actionType === "block_ip" || actionType === "unblock_ip") params = { ip: ip.trim() };
    else if (actionType === "kill_process") {
      params = {};
      if (pid.trim()) (params as any).pid = parseInt(pid.trim(), 10);
      if (processName.trim()) (params as any).processName = processName.trim();
    } else if (actionType === "disable_user") params = { username: username.trim() };
    else if (actionType === "collect_file" || actionType === "quarantine_file") params = { path: filePath.trim() };
    else if (actionType === "restore_file") {
      // The server signs { sha256, path, quarantinePath? }. Name the quarantine
      // RECORD and it resolves the rest from what this agent reported when it
      // quarantined; or give the hash and the original path yourself. Never
      // both — see restore_file in server/activeResponse.ts.
      params = artifactId.trim()
        ? { artifactId: artifactId.trim() }
        : { sha256: sha256.trim().toLowerCase(), path: filePath.trim() };
    }
    else if (actionType === "restart_host") params = { delaySecs: parseInt(restartDelaySecs, 10) || 0 };
    else if (actionType === "remove_persistence") {
      // Both fields come from a persistence event the agent itself raised. They
      // are pasted, not typed from memory — an id the agent did not mint will
      // not match anything on the endpoint and the removal will refuse.
      params = { surface: persistSurface.trim(), id: persistId.trim() };
    }
    createActionMutation.mutate({
      agentId: responseAgent.id,
      body: { actionType, params, reason: reason.trim(), ttlSecs: parseInt(ttlSecs, 10) || 900 },
    });
  };

  const actionStatusColor = (status: string) => {
    switch (status) {
      case 'completed': return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200';
      case 'failed': return 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200';
      case 'expired': return 'bg-muted text-muted-foreground';
      case 'pending': case 'sent': return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200';
      default: return 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200';
    }
  };

  const submitConfig = () => {
    if (!configAgent || !configForm) return;
    updateConfigMutation.mutate({
      agentId: configAgent.id,
      config: {
        fimPaths: linesToArray(configForm.fimPaths),
        fimIntervalSecs: parseInt(configForm.fimIntervalSecs, 10) || 300,
        enableFim: configForm.enableFim,
        intervalSecs: parseInt(configForm.intervalSecs, 10) || 30,
        logSources: linesToArray(configForm.logSources),
        enableSyslog: configForm.enableSyslog,
        syslogPort: parseInt(configForm.syslogPort, 10) || 514,
        enableProcessMonitor: configForm.enableProcessMonitor,
        enableSca: configForm.enableSca,
        scaIntervalSecs: parseInt(configForm.scaIntervalSecs, 10) || 86400,
        scaPolicies: linesToArray(configForm.scaPolicies),
        enableInventory: configForm.enableInventory,
        inventoryIntervalSecs: parseInt(configForm.inventoryIntervalSecs, 10) || 86400,
        enableRootcheck: configForm.enableRootcheck,
        rootcheckIntervalSecs: Math.max(300, parseInt(configForm.rootcheckIntervalSecs, 10) || 3600),
        rootcheckPaths: linesToArray(configForm.rootcheckPaths),
        enableWhodata: configForm.enableWhodata,
        // Empty list is meaningful: it disables registry FIM on the agent
        registryPaths: linesToArray(configForm.registryPaths),
        enableActiveResponse: configForm.enableActiveResponse,
        actionPollSecs: Math.min(3600, Math.max(10, parseInt(configForm.actionPollSecs, 10) || 30)),
        enableLiveQuery: configForm.enableLiveQuery,
        queryPollSecs: Math.min(3600, Math.max(10, parseInt(configForm.queryPollSecs, 10) || 30)),
        enableAutoUpgrade: configForm.enableAutoUpgrade,
        enableRemoteUpgrade: configForm.enableRemoteUpgrade,
        enableWatchdog: configForm.enableWatchdog,
        upgradeCheckSecs: Math.min(604800, Math.max(300, parseInt(configForm.upgradeCheckSecs, 10) || 3600)),
        // 0 is meaningful here (disables disk spooling), so only fall back on NaN
        queueMaxDiskMb: Number.isNaN(parseInt(configForm.queueMaxDiskMb, 10)) ? 50 : parseInt(configForm.queueMaxDiskMb, 10),
        enableKernelTelemetry: configForm.enableKernelTelemetry,
        kernelTelemetryAutoProvision: configForm.kernelTelemetryAutoProvision,
        // Trim; empty string clears the manual override (relevant only when
        // auto-provision is off).
        kernelTelemetrySidecarPath: configForm.kernelTelemetrySidecarPath.trim(),
        kernelTelemetrySidecarSha256: configForm.kernelTelemetrySidecarSha256.trim().toLowerCase(),
      },
    });
  };

  // react-hook-form swallows a validation failure it cannot attach to a rendered
  // control: no request, no message, dialog stays open, button looks inert. That
  // is exactly how this form died silently for an invisible `tenantId`. Surface
  // anything unmappable so the next schema drift is a message an operator can
  // report, not a dead button.
  const onInvalid = (errors: Record<string, any>) => {
    const shown = new Set(["name", "type", "description", "hostname", "ipAddress", "operatingSystem", "agentVersion", "logSources", "tags"]);
    const hidden = Object.keys(errors).filter((k) => !shown.has(k));
    if (hidden.length) {
      toast({
        title: "Cannot submit",
        description: `The form failed validation on ${hidden.join(", ")}, which ${hidden.length === 1 ? "is" : "are"} not an editable field. This is a bug — please report it.`,
        variant: "destructive",
      });
    }
  };

  const onSubmit = (data: AgentRegistrationForm) => {
    createAgentMutation.mutate(data as InsertAgent);
  };

  const copyToClipboard = useCallback(async (text: string, label: string) => {
    if (await copyText(text)) {
      toast({
        title: "Copied to Clipboard",
        description: `${label} has been copied to your clipboard.`,
      });
    } else {
      toast({
        title: "Copy failed",
        description: `Could not copy ${label} to the clipboard.`,
        variant: "destructive",
      });
    }
  }, [toast]);

  // Each agent's connection state, computed ONCE per data refresh (the date
  // parsing inside is not free at fleet scale) and reused by the filter, sort,
  // counts, and cards. "now" is captured once inside the memo so all of them
  // classify a boundary agent identically.
  const connByAgent = useMemo(() => {
    const nowMs = Date.now();
    const m = new Map<string, AgentConn>();
    for (const a of agents) m.set(a.id, connectionStateFor((a as any).lastHeartbeatAt, nowMs, staleAfterSecs));
    return m;
  }, [agents, staleAfterSecs]);

  // Online = within the SLA heartbeat window. Stale/Offline (both past the SLA)
  // and Never connected all count as down, matching the Fleet Health page.
  const isAgentOnline = (a: Agent) => {
    return isAgentConnUp(connByAgent.get(a.id)!.level);
  };
  // Search and the online/offline filter run SERVER-side (see the agents query), so
  // `agents` is already the current page. Sort worst-first so problem agents surface
  // to the top, reusing the per-poll connection map rather than recomputing per row.
  const visibleAgents = useMemo(() => {
    const connRank = (a: Agent) => {
      const l = connByAgent.get(a.id)!.label;
      return l === "Offline" ? 0 : l === "Never connected" ? 1 : l === "Stale" ? 2 : 3;
    };
    return [...agents].sort((a, b) => connRank(a) - connRank(b));
  }, [agents, connByAgent]);

  // One pass over the fleet for the summary card + filter-button counts,
  // instead of five separate filter() sweeps per render.
  const fleetCounts = useMemo(() => {
    let online = 0;
    let outdated = 0;
    for (const a of agents) {
      if (isAgentConnUp(connByAgent.get(a.id)!.level)) online++;
      if (isAgentOutdated(a.agentVersion, serverAgentVersion)) outdated++;
    }
    return { online, offline: agents.length - online, outdated };
  }, [agents, connByAgent, serverAgentVersion]);

  // The agents the Outdated tile is counting, so "update the ones that are
  // behind" is one click rather than a manual selection across pages. Only the
  // agents this page has loaded — the tile's count can come from the server-side
  // fleet summary and be larger, which the dialog says rather than hides.
  const outdatedIds = useMemo(
    () => agents.filter((a) => isAgentOutdated(a.agentVersion, serverAgentVersion)).map((a) => a.id),
    [agents, serverAgentVersion],
  );

  const toggleSelect = useCallback((id: string) => setSelectedIds((prev) => {
    const n = new Set(prev);
    n.has(id) ? n.delete(id) : n.add(id);
    return n;
  }), []);
  const toggleApiKey = useCallback((id: string) => setShowApiKey((prev) => (prev === id ? null : id)), []);
  const assignGroup = useCallback(
    (agentId: string, groupId: string | null) => assignGroupMutation.mutate({ agentId, groupId }),
    [assignGroupMutation.mutate],
  );
  const allVisibleSelected = visibleAgents.length > 0 && visibleAgents.every((a) => selectedIds.has(a.id));
  const toggleSelectAll = () => setSelectedIds((prev) => {
    const n = new Set(prev);
    if (visibleAgents.every((a) => n.has(a.id))) visibleAgents.forEach((a) => n.delete(a.id));
    else visibleAgents.forEach((a) => n.add(a.id));
    return n;
  });

  if (agentsError) {
    return (
      <div className="text-center py-8 text-red-500">
        <p>Failed to load agents. Please refresh the page.</p>
      </div>
    );
  }

  if (isLoading) {
    return <div className="p-6">Loading agents...</div>;
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
      <div className="p-6 space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Agent Management</h1>
            <p className="text-muted-foreground">
              Securely manage log collection agents with API key authentication
            </p>
          </div>
        
          <div className="flex flex-wrap items-center gap-2">
          {/* OS first, THEN download. The OS choice used to live inside a dialog
              you could only reach after an agent already existed, so the most
              consequential decision in the flow was invisible until after it
              had been made for you. */}
          <Select value={installOs} onValueChange={(v) => setInstallOs(v as AgentInstallerOs)}>
            <SelectTrigger className="w-[190px]" data-testid="select-deploy-os">
              <SelectValue placeholder="Select OS…" />
            </SelectTrigger>
            <SelectContent>
              {INSTALLER_OPTIONS.map((o) => {
                const Icon = OS_ICON[o.os] ?? Terminal;
                return (
                  <SelectItem key={o.os} value={o.os}>
                    <span className="flex items-center gap-2">
                      <Icon className="w-4 h-4" />
                      {o.label}
                      {detectedOs === o.os && <span className="text-xs text-muted-foreground">(detected)</span>}
                    </span>
                  </SelectItem>
                );
              })}
            </SelectContent>
          </Select>
          <Button
            variant="secondary"
            onClick={() => quickDeployMutation.mutate()}
            disabled={quickDeployMutation.isPending || !installOs}
            title={installOs ? undefined : "Select an operating system first"}
            data-testid="button-quick-deploy"
          >
            {quickDeployMutation.isPending
              ? <><Loader2 className="w-4 h-4 mr-2 animate-spin" />Preparing…</>
              : <><Download className="w-4 h-4 mr-2" />Download Agent</>}
          </Button>
          <Button
            variant="outline"
            onClick={() => setShowCapabilities(true)}
            data-testid="button-view-capabilities"
          >
            <ListChecks className="w-4 h-4 mr-2" />
            What it does
          </Button>
          <Dialog open={isCreateDialogOpen} onOpenChange={setIsCreateDialogOpen}>
            <DialogTrigger asChild>
              <Button variant="outline" data-testid="button-create-agent">
                <Plus className="w-4 h-4 mr-2" />
                Register Agent
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>Register New Agent</DialogTitle>
                <DialogDescription>
                  Create a new log collection agent with secure API key authentication.
                </DialogDescription>
              </DialogHeader>
            
              <Form {...form}>
                <form onSubmit={form.handleSubmit(onSubmit, onInvalid)} className="space-y-6">
                  <div className="grid grid-cols-2 gap-4">
                    <FormField
                      control={form.control}
                      name="name"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Agent Name</FormLabel>
                          <FormControl>
                            <Input placeholder="web-server-logs" {...field} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="type"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Agent Type</FormLabel>
                          <Select onValueChange={field.onChange} defaultValue={field.value}>
                            <FormControl>
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                            </FormControl>
                            <SelectContent>
                              <SelectItem value="endpoint">Endpoint (host agent)</SelectItem>
                              <SelectItem value="fluentbit">Fluent Bit</SelectItem>
                              <SelectItem value="bindplane">BindPlane</SelectItem>
                              <SelectItem value="opentelemetry">OpenTelemetry</SelectItem>
                              <SelectItem value="syslog">Syslog</SelectItem>
                              <SelectItem value="custom">Custom</SelectItem>
                            </SelectContent>
                          </Select>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>

                  <FormField
                    control={form.control}
                    name="description"
                    render={({ field }) => (
                      <FormItem>
                        <FormLabel>Description</FormLabel>
                        <FormControl>
                          <Textarea 
                            placeholder="Collects web server access logs and error logs from nginx..."
                            {...field}
                            value={field.value ?? ''}
                          />
                        </FormControl>
                        <FormMessage />
                      </FormItem>
                    )}
                  />

                  <div className="grid grid-cols-2 gap-4">
                    <FormField
                      control={form.control}
                      name="hostname"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Hostname</FormLabel>
                          <FormControl>
                            <Input placeholder="web-01.company.com" {...field} value={field.value || ""} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />

                    <FormField
                      control={form.control}
                      name="operatingSystem"
                      render={({ field }) => (
                        <FormItem>
                          <FormLabel>Operating System</FormLabel>
                          <FormControl>
                            <Input placeholder="Ubuntu 24.04" {...field} value={field.value || ""} />
                          </FormControl>
                          <FormMessage />
                        </FormItem>
                      )}
                    />
                  </div>

                  <DialogFooter>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => setIsCreateDialogOpen(false)}
                    >
                      Cancel
                    </Button>
                    <Button type="submit" disabled={createAgentMutation.isPending}>
                      {createAgentMutation.isPending ? "Creating..." : "Create Agent"}
                    </Button>
                  </DialogFooter>
                </form>
              </Form>
            </DialogContent>
          </Dialog>
          </div>
        </div>

        <Dialog open={!!configAgent} onOpenChange={(open) => { if (!open) { setConfigAgent(null); setConfigForm(null); } }}>
          <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Configure {configAgent?.name}</DialogTitle>
              <DialogDescription>
                Pushed centrally — the agent applies this on its next heartbeat (interval/toggle changes
                take effect immediately; log source and syslog changes need an agent restart).
              </DialogDescription>
            </DialogHeader>

            {configForm && (
              <div className="space-y-6">
                <div className="space-y-3">
                  <h4 className="text-sm font-semibold">Log Collection</h4>
                  <div>
                    <Label className="text-xs text-muted-foreground">Custom log sources (one path per line)</Label>
                    <Textarea
                      rows={3}
                      value={configForm.logSources}
                      onChange={(e) => setConfigForm({ ...configForm, logSources: e.target.value })}
                      placeholder="/var/log/nginx/access.log"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-4 items-center">
                    <div className="flex items-center space-x-2">
                      <Switch
                        checked={configForm.enableSyslog}
                        onCheckedChange={(v) => setConfigForm({ ...configForm, enableSyslog: v })}
                      />
                      <Label>Enable syslog listener</Label>
                    </div>
                    <Input
                      type="number"
                      value={configForm.syslogPort}
                      onChange={(e) => setConfigForm({ ...configForm, syslogPort: e.target.value })}
                      disabled={!configForm.enableSyslog}
                      placeholder="Syslog port"
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Metric collection interval (seconds)</Label>
                    <Input
                      type="number"
                      value={configForm.intervalSecs}
                      onChange={(e) => setConfigForm({ ...configForm, intervalSecs: e.target.value })}
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Offline disk spool cap (MB, 0 disables)</Label>
                    <Input
                      type="number"
                      value={configForm.queueMaxDiskMb}
                      onChange={(e) => setConfigForm({ ...configForm, queueMaxDiskMb: e.target.value })}
                    />
                  </div>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold">File Integrity Monitoring</h4>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableFim}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableFim: v })}
                    />
                    <Label>Enable FIM</Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Watched paths (one per line)</Label>
                    <Textarea
                      rows={4}
                      value={configForm.fimPaths}
                      onChange={(e) => setConfigForm({ ...configForm, fimPaths: e.target.value })}
                      disabled={!configForm.enableFim}
                      placeholder="/etc/passwd"
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Re-scan interval (seconds)</Label>
                    <Input
                      type="number"
                      value={configForm.fimIntervalSecs}
                      onChange={(e) => setConfigForm({ ...configForm, fimIntervalSecs: e.target.value })}
                      disabled={!configForm.enableFim}
                    />
                  </div>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableWhodata}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableWhodata: v })}
                      disabled={!configForm.enableFim}
                    />
                    <Label>Who-data: attribute FIM changes to user/process via auditd (Linux; needs auditd installed)</Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">
                      Windows registry keys to monitor (one per line; clear to disable registry FIM)
                    </Label>
                    <Textarea
                      rows={4}
                      value={configForm.registryPaths}
                      onChange={(e) => setConfigForm({ ...configForm, registryPaths: e.target.value })}
                      disabled={!configForm.enableFim}
                      placeholder={"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}
                    />
                  </div>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold">Process Monitor</h4>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableProcessMonitor}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableProcessMonitor: v })}
                    />
                    <Label>Detect suspicious processes</Label>
                  </div>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold">Configuration Assessment (SCA)</h4>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableSca}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableSca: v })}
                    />
                    <Label>Enable compliance benchmark scanning</Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Policy files (one per line)</Label>
                    <Textarea
                      rows={2}
                      value={configForm.scaPolicies}
                      onChange={(e) => setConfigForm({ ...configForm, scaPolicies: e.target.value })}
                      disabled={!configForm.enableSca}
                      placeholder="linux-baseline.json"
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Scan interval (seconds)</Label>
                    <Input
                      type="number"
                      value={configForm.scaIntervalSecs}
                      onChange={(e) => setConfigForm({ ...configForm, scaIntervalSecs: e.target.value })}
                      disabled={!configForm.enableSca}
                    />
                  </div>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold">Asset Inventory</h4>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableInventory}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableInventory: v })}
                    />
                    <Label>Collect installed packages, ports, users, patches, firewall status</Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Collection interval (seconds)</Label>
                    <Input
                      type="number"
                      value={configForm.inventoryIntervalSecs}
                      onChange={(e) => setConfigForm({ ...configForm, inventoryIntervalSecs: e.target.value })}
                      disabled={!configForm.enableInventory}
                    />
                  </div>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold">Rootkit &amp; Anomaly Checks</h4>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableRootcheck}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableRootcheck: v })}
                    />
                    <Label>Detect hidden processes/ports, new SUID binaries, world-writable and unowned files</Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">SUID audit paths (one per line; empty = built-in defaults)</Label>
                    <Textarea
                      rows={3}
                      value={configForm.rootcheckPaths}
                      onChange={(e) => setConfigForm({ ...configForm, rootcheckPaths: e.target.value })}
                      disabled={!configForm.enableRootcheck}
                      placeholder={"/usr/bin\n/usr/local/bin\n/tmp"}
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Scan interval (seconds, min 300)</Label>
                    <Input
                      type="number"
                      value={configForm.rootcheckIntervalSecs}
                      onChange={(e) => setConfigForm({ ...configForm, rootcheckIntervalSecs: e.target.value })}
                      disabled={!configForm.enableRootcheck}
                    />
                  </div>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold text-red-600 dark:text-red-400">Active Response (privileged)</h4>
                  <p className="text-xs text-muted-foreground">
                    Lets analysts command this agent to block IPs, kill processes, disable users, or isolate the
                    host. The agent must run as root/Administrator. Off by default — enable only for endpoints you
                    intend to respond on. Guardrails on the agent refuse self-harm (blocking the SIEM/gateway,
                    killing PID 1 or the agent, disabling root, isolating without a reachable SIEM link).
                  </p>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableActiveResponse}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableActiveResponse: v })}
                    />
                    <Label>Enable active response on this agent</Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Action poll interval (seconds, min 10)</Label>
                    <Input
                      type="number"
                      value={configForm.actionPollSecs}
                      onChange={(e) => setConfigForm({ ...configForm, actionPollSecs: e.target.value })}
                      disabled={!configForm.enableActiveResponse}
                    />
                  </div>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold text-blue-600 dark:text-blue-400">Live Query (on-demand, read-only)</h4>
                  <p className="text-xs text-muted-foreground">
                    Lets analysts ask this endpoint a one-shot READ-ONLY question (running processes, live
                    connections, a file + its sha256, an installed package, …) and get rows back within one poll
                    interval — no waiting for the next scheduled scan. Off by default. Read-only by design: an
                    allowlist of collectors only, no arbitrary command execution.
                  </p>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableLiveQuery}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableLiveQuery: v })}
                    />
                    <Label>Enable live query on this agent</Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Query poll interval (seconds, min 10)</Label>
                    <Input
                      type="number"
                      value={configForm.queryPollSecs}
                      onChange={(e) => setConfigForm({ ...configForm, queryPollSecs: e.target.value })}
                      disabled={!configForm.enableLiveQuery}
                    />
                  </div>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold text-amber-600 dark:text-amber-400">Signed self-upgrade (powerful)</h4>
                  <p className="text-xs text-muted-foreground">
                    When enabled, the agent checks the server for a newer signed runtime, verifies each file's
                    sha256, and swaps + restarts (with a .bak rollback). Off by default — opt in per agent, or
                    fleet-wide via a group template. Trust model: TLS + Bearer is the trust boundary; sha256 gives
                    per-file integrity. Set an <code>updateVerifyToken</code> (env/config) to also verify the
                    manifest signature end to end.
                  </p>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableAutoUpgrade}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableAutoUpgrade: v })}
                    />
                    <Label>Enable auto-upgrade on this agent</Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Upgrade check interval (seconds, min 300)</Label>
                    <Input
                      type="number"
                      value={configForm.upgradeCheckSecs}
                      onChange={(e) => setConfigForm({ ...configForm, upgradeCheckSecs: e.target.value })}
                      disabled={!configForm.enableAutoUpgrade}
                    />
                  </div>
                  {/* Separate switch, and separate question. The one above is
                      "may this agent replace itself on a timer, unattended".
                      This one is "may an admin ask it to". */}
                  <div className="flex items-center space-x-2 pt-1">
                    <Switch
                      checked={configForm.enableRemoteUpgrade}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableRemoteUpgrade: v })}
                      data-testid="switch-remote-upgrade"
                    />
                    <Label>Allow "Update agent" from this console</Label>
                  </div>
                  <div className="flex items-center space-x-2 pt-1">
                    <Switch
                      checked={configForm.enableWatchdog}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableWatchdog: v })}
                      data-testid="switch-watchdog"
                    />
                    <Label>Service watchdog — restore the service if it is removed</Label>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    On by default. Deleting the scheduled task or disabling the unit is a one-liner that leaves the
                    agent running until the next reboot — nothing looks wrong until the endpoint simply never comes
                    back. The watchdog notices, puts it back where it can, and reports it either way. It does not make
                    the agent unkillable: anything running as SYSTEM or root can remove it outright.
                  </p>
                  <p className="text-xs text-muted-foreground">
                    On by default. The upgrade runs the same signed, sha256-verified, all-or-nothing swap as the
                    timer above — an admin pressing Update only skips the timer, never a check. Turn it off for a
                    host whose software must change only through your own change process.
                  </p>
                </div>

                <div className="space-y-3 pt-3 border-t">
                  <h4 className="text-sm font-semibold">Kernel Telemetry — eBPF (Linux) / ETW (Windows)</h4>
                  <p className="text-xs text-muted-foreground">
                    Real-time, kernel-level process / network / credential-access telemetry from an optional
                    native sidecar — the event-driven visibility of a kernel-EDR sensor, with no between-poll
                    gaps. Off by default; the pure-JS agent degrades to userland polling without it. The agent
                    verifies the sidecar binary's sha256 before executing it.
                  </p>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.enableKernelTelemetry}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, enableKernelTelemetry: v })}
                    />
                    <Label>Enable kernel telemetry on this agent</Label>
                  </div>
                  <div className="flex items-center space-x-2">
                    <Switch
                      checked={configForm.kernelTelemetryAutoProvision}
                      onCheckedChange={(v) => setConfigForm({ ...configForm, kernelTelemetryAutoProvision: v })}
                      disabled={!configForm.enableKernelTelemetry}
                    />
                    <Label>
                      Auto-provision the sidecar (zero-touch): download the signed binary matching this host's
                      OS/arch, verify its hash, and enable it
                    </Label>
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">
                      Sidecar path (manual override — leave blank when auto-provisioning)
                    </Label>
                    <Input
                      value={configForm.kernelTelemetrySidecarPath}
                      onChange={(e) => setConfigForm({ ...configForm, kernelTelemetrySidecarPath: e.target.value })}
                      disabled={!configForm.enableKernelTelemetry || configForm.kernelTelemetryAutoProvision}
                      placeholder="/opt/exsiem-agent/exsiem-ktel-ebpf"
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">
                      Pinned sidecar sha256 (verify-before-spawn; leave blank when auto-provisioning)
                    </Label>
                    <Input
                      value={configForm.kernelTelemetrySidecarSha256}
                      onChange={(e) => setConfigForm({ ...configForm, kernelTelemetrySidecarSha256: e.target.value })}
                      disabled={!configForm.enableKernelTelemetry || configForm.kernelTelemetryAutoProvision}
                      placeholder="64-hex sha256 from GET /api/agents/addons"
                    />
                  </div>
                </div>
              </div>
            )}

            <DialogFooter>
              <Button variant="outline" onClick={() => { setConfigAgent(null); setConfigForm(null); }}>
                Cancel
              </Button>
              <Button onClick={submitConfig} disabled={updateConfigMutation.isPending}>
                {updateConfigMutation.isPending ? "Saving..." : "Save Configuration"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Install dialog — per-OS downloadable installers with the key baked in */}
        <Dialog open={!!installAgent} onOpenChange={(open) => { if (!open) { setInstallAgent(null); /* A typed address belongs to one download, not to the next agent someone opens. */ setAddressOverride(""); setEditingAddress(false); } }}>
          <DialogContent className="max-w-3xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Deploy agent: {installAgent?.name}</DialogTitle>
              <DialogDescription>
                A ready-to-run installer with this agent's server URL and API key already baked in.
                Run it on the endpoint and the agent registers, applies its config, and starts reporting.
              </DialogDescription>
            </DialogHeader>

            {installAgent && (() => {
              // No silent fallback to INSTALLER_OPTIONS[0]. If nothing is
              // selected the dialog ASKS, because picking for the operator is
              // how a Mac admin ends up with a PowerShell script.
              const opt = INSTALLER_OPTIONS.find((o) => o.os === installOs);
              return (
                <div className="space-y-5">
                  {/* Step 1 — pick the OS. Big, first, and impossible to miss. */}
                  <div className="space-y-2">
                    <Label className="block text-sm font-medium">1. Operating system</Label>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                      {INSTALLER_OPTIONS.map((o) => {
                        const Icon = OS_ICON[o.os] ?? Terminal;
                        const active = installOs === o.os;
                        return (
                          <button
                            key={o.os}
                            type="button"
                            onClick={() => setInstallOs(o.os)}
                            aria-pressed={active}
                            className={`flex flex-col items-center gap-1.5 rounded-lg border p-3 text-xs transition-colors ${
                              active
                                ? "border-primary bg-primary/10 text-foreground"
                                : "hover:border-primary/40 hover:bg-muted/50 text-muted-foreground"
                            }`}
                            data-testid={`button-install-os-${o.os}`}
                          >
                            <Icon className="w-5 h-5" />
                            <span className="text-center leading-tight">{o.label}</span>
                          </button>
                        );
                      })}
                    </div>
                    <Select value={installOs} onValueChange={(v) => setInstallOs(v as AgentInstallerOs)}>
                      <SelectTrigger className="w-full" data-testid="select-install-os">
                        <SelectValue placeholder="Choose an OS…" />
                      </SelectTrigger>
                      <SelectContent>
                        {INSTALLER_OPTIONS.map((o) => (
                          <SelectItem key={o.os} value={o.os}>{o.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <p className="text-sm text-muted-foreground" data-testid="text-os-blurb">
                      {opt ? opt.blurb : "Pick the platform this endpoint runs so you get the right installer."}
                    </p>
                  </div>

                  {opt && (
                    <Tabs defaultValue="install">
                      <TabsList>
                        <TabsTrigger value="install" data-testid="tab-install">Install</TabsTrigger>
                        <TabsTrigger value="capabilities" data-testid="tab-capabilities">
                          What it does ({defaultOnCountForOs(capabilityOsFor(opt.os))} on by default)
                        </TabsTrigger>
                      </TabsList>

                      <TabsContent value="install" className="space-y-5 pt-4">
                        {/* Step 2 — the address this endpoint will dial, shown before
                            it is baked in rather than discovered from a failed install. */}
                        <div className="space-y-2">
                          <Label className="block text-sm font-medium">2. Address this endpoint will use</Label>
                          {installerCaps.isLoading && (
                            <p className="text-xs text-muted-foreground">Working out how endpoints reach this server…</p>
                          )}
                          {serverAddress && "error" in serverAddress && (
                            <div className="flex gap-2 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs" data-testid="notice-address-unresolved">
                              <AlertTriangle className="w-4 h-4 shrink-0 text-destructive" />
                              <div className="space-y-1">
                                <p className="font-medium">ExSIEM cannot tell what address your endpoints should dial.</p>
                                <p className="text-muted-foreground">{serverAddress.error}</p>
                                {serverAddress.guidance.map((g, i) => (
                                  <p key={i} className="text-muted-foreground">{g}</p>
                                ))}
                              </div>
                            </div>
                          )}
                          {resolvedAddress && !editingAddress && (
                            <div className="rounded-lg border p-3 bg-muted/50 space-y-2" data-testid="panel-installer-address">
                              <div className="flex items-center gap-2">
                                <code className="text-xs break-all flex-1" data-testid="text-installer-base-url">{effectiveAddress}</code>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  onClick={() => { setAddressOverride(effectiveAddress); setEditingAddress(true); }}
                                  data-testid="button-edit-installer-address"
                                >
                                  Change
                                </Button>
                              </div>
                              <p className="text-xs text-muted-foreground">
                                {addressOverride.trim() ? "The address you entered for this download." : resolvedAddress.note}
                              </p>
                              {!addressOverride.trim() && resolvedAddress.guidance.map((g, i) => (
                                <p key={i} className="text-xs text-amber-600 dark:text-amber-500" data-testid="text-installer-address-guidance">{g}</p>
                              ))}
                              {/* The certificate the agent will trust at that address. The agent
                                  runs on Node, which reads neither the Windows store nor the macOS
                                  keychain, so on the default self-signed install this line is the
                                  difference between an agent that connects and one that fails its
                                  first handshake (on a Mac or Linux host, its first download). */}
                              {TRUST_CARRYING_INSTALLER_VARIANTS.includes(opt.os) && installerCaps.data?.serverTrust && !addressOverride.trim() && (
                                <p
                                  className={installerCaps.data.serverTrust.mode === "unknown"
                                    ? "text-xs text-amber-600 dark:text-amber-500"
                                    : "text-xs text-muted-foreground"}
                                  data-testid="text-installer-trust"
                                  data-trust-mode={installerCaps.data.serverTrust.mode}
                                >
                                  <span className="font-medium">Server certificate: </span>{installerCaps.data.serverTrust.summary}
                                </p>
                              )}
                            </div>
                          )}
                          {resolvedAddress && editingAddress && (
                            <div className="rounded-lg border p-3 space-y-2">
                              <Input
                                value={addressOverride}
                                onChange={(e) => setAddressOverride(e.target.value)}
                                placeholder="https://siem.example.com"
                                data-testid="input-installer-address"
                              />
                              <div className="flex flex-wrap gap-2">
                                {resolvedAddress.candidates.map((c) => (
                                  <Button
                                    key={c.url}
                                    variant="outline"
                                    size="sm"
                                    className="text-xs"
                                    title={c.detail}
                                    onClick={() => setAddressOverride(c.url)}
                                    data-testid={`button-address-candidate-${c.kind}`}
                                  >
                                    {c.url}
                                  </Button>
                                ))}
                              </div>
                              <p className="text-xs text-muted-foreground">
                                This is baked into the installer and is what the agent dials forever after. Endpoints
                                must be able to reach it — a loopback address like <code>127.0.0.1</code> resolves to
                                the endpoint itself. Set <code>PUBLIC_BASE_URL</code> on the server to make an answer
                                permanent instead of typing it per download.
                              </p>
                              <div className="flex gap-2">
                                <Button size="sm" onClick={() => setEditingAddress(false)} data-testid="button-use-installer-address">Use this address</Button>
                                <Button size="sm" variant="outline" onClick={() => { setAddressOverride(""); setEditingAddress(false); }}>
                                  Reset
                                </Button>
                              </div>
                            </div>
                          )}
                        </div>

                        {/* Step 3 — download the installer (key baked in) */}
                        <div className="space-y-2">
                          <Label className="block text-sm font-medium">3. Download the installer</Label>
                          {/* A download MINTS a new key for this agent (the old one cannot be
                              read back to embed). Said before the click, because the machine
                              already running this agent goes silent the moment it happens. */}
                          {(installAgent.lastSeen || installAgent.lastHeartbeatAt) && (
                            <div className="flex gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs" data-testid="notice-redownload-rotates-key">
                              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-600" />
                              <p>
                                This agent has already connected{installAgent.hostname ? <> from <span className="font-medium">{installAgent.hostname}</span></> : null}.
                                Downloading a new installer gives it a <span className="font-medium">new key</span>: the copy
                                running there stops reporting until you run the new file on it. To add a different machine,
                                create a new agent instead.
                              </p>
                            </div>
                          )}
                          <Button
                            onClick={() => downloadInstaller(installAgent, opt.os, opt.filename, addressOverride.trim() || undefined)}
                            disabled={downloadingOs === opt.os || (!!serverAddress && "error" in serverAddress && !addressOverride.trim())}
                          >
                            {downloadingOs === opt.os
                              ? <><Loader2 className="w-4 h-4 mr-2 animate-spin" />Generating…</>
                              : <><Download className="w-4 h-4 mr-2" />Download {opt.label} installer</>}
                          </Button>
                          <div className="rounded-lg border p-3 bg-muted/50">
                            <code className="text-xs break-all">{opt.filename}</code>
                          </div>
                          {opt.os === "windows-exe" && installerCaps.data?.windowsExe?.available !== false && (
                            <p className="text-xs text-muted-foreground" data-testid="text-exe-build-time">
                              This server builds the executable on demand — the first one takes about 15 seconds
                              while it fetches and verifies the official Windows Node runtime, later ones about 12.
                              The file is ~80 MB because that runtime travels inside it.
                            </p>
                          )}
                          {opt.os === "windows-exe" && installerCaps.data?.windowsExe && !installerCaps.data.windowsExe.available && (
                            <div className="flex gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs" data-testid="notice-exe-unavailable">
                              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-600" />
                              <div className="space-y-1">
                                <p className="font-medium">This server cannot build the .exe yet.</p>
                                <p className="text-muted-foreground">{installerCaps.data.windowsExe.reason}</p>
                              </div>
                            </div>
                          )}
                          {opt.os === "windows" && installerCaps.data && !installerCaps.data.windowsMsi.bakeable && (
                            <div className="flex gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs" data-testid="notice-msi-unavailable">
                              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-600" />
                              <div className="space-y-1">
                                <p className="font-medium">
                                  This server cannot produce the MSI yet — the download will be the PowerShell installer instead.
                                </p>
                                <p className="text-muted-foreground">{installerCaps.data.windowsMsi.reason}</p>
                                {installerCaps.data.windowsMsi.available && (
                                  <p className="text-muted-foreground">
                                    The generic package is still served for <code>msiexec</code>/GPO use at <code>/downloads/agent/ExSIEMAgent.msi</code>.
                                  </p>
                                )}
                              </div>
                            </div>
                          )}
                        </div>

                        {/* Step 3 — run this on the endpoint to install */}
                        <div className="space-y-2">
                          <Label className="block text-sm font-medium">4. Run this on the endpoint to install</Label>
                          {opt.os === "windows-exe" && (
                            <ol className="list-decimal pl-5 space-y-1 text-xs text-muted-foreground" data-testid="list-exe-steps">
                              <li>Copy <code>ExSIEMAgent.exe</code> to the endpoint and double-click it.</li>
                              <li>
                                Windows asks <span className="font-medium">"Do you want to allow this app to make changes?"</span> —
                                click <span className="font-medium">Yes</span>. It needs Administrator rights to install a SYSTEM
                                task, and asks for them itself.
                              </li>
                              <li>
                                If SmartScreen says <span className="font-medium">"Windows protected your PC"</span>, click{" "}
                                <span className="font-medium">More info → Run anyway</span>. The file is built by this server for
                                this agent and is not code-signed; sign it with your organisation's code-signing certificate to
                                remove the prompt across a fleet.
                              </li>
                              <li>
                                The window checks the endpoint can reach ExSIEM before installing anything, and ends with{" "}
                                <span className="font-medium">DONE</span> when the agent is running and connected — or says
                                exactly what to fix. It tries this machine's Windows proxy settings if a direct connection fails.
                              </li>
                              <li>
                                Check it any time: <code>"C:\Program Files\ExSIEM Agent\ExSIEMAgent.exe" --status</code> —
                                it reports the task, the connection and the agent's own log.
                              </li>
                            </ol>
                          )}
                          {opt.os === "macos" && (
                            <ol className="list-decimal pl-5 space-y-1 text-xs text-muted-foreground" data-testid="list-macos-steps">
                              <li>
                                Open <span className="font-medium">Terminal</span> (press <span className="font-medium">⌘ Space</span>,
                                type <span className="font-medium">Terminal</span>, press Return).
                              </li>
                              <li>
                                Paste the command below and press Return. Do not double-click the file: a browser saves it
                                without permission to run, and macOS blocks a downloaded script that Apple has not notarised.
                                If you saved it somewhere other than Downloads, change the path.
                              </li>
                              <li>
                                Enter your Mac password when asked — the agent runs as a system service (launchd).
                              </li>
                              <li>
                                It ends with <span className="font-medium">ExSIEM agent installed and started</span>, or says
                                what to fix — including when the server's certificate is refused.
                              </li>
                              <li>
                                Check it any time: <code>sudo launchctl list com.exsiem.agent</code> (a PID means it is running).
                              </li>
                            </ol>
                          )}
                          {opt.os === "macos-pkg" && (
                            <ol className="list-decimal pl-5 space-y-1 text-xs text-muted-foreground" data-testid="list-macos-pkg-steps">
                              <li>Double-click <code>ExSIEMAgent.pkg</code> in Downloads.</li>
                              <li>
                                macOS says it <span className="font-medium">could not verify</span> the package: this server built it
                                for this agent, and it is not signed by Apple. Click <span className="font-medium">Done</span>, open{" "}
                                <span className="font-medium">System Settings → Privacy &amp; Security</span>, scroll down and click{" "}
                                <span className="font-medium">Open Anyway</span>. (macOS 14 and earlier: Control-click the file →{" "}
                                <span className="font-medium">Open</span> → <span className="font-medium">Open</span>.)
                              </li>
                              <li>
                                Click <span className="font-medium">Continue → Install</span> and enter your Mac password. The package
                                installs the agent as a system service (launchd) and starts it.
                              </li>
                              <li>
                                If it reports a failure, the reason is in <code>/var/log/install.log</code> (Console → Log Reports →
                                install.log).
                              </li>
                              <li>
                                Check it any time: <code>sudo launchctl list com.exsiem.agent</code> (a PID means it is running).
                              </li>
                              <li>Prefer Terminal? The command below installs the same package, with no Gatekeeper prompt.</li>
                            </ol>
                          )}
                          <div className="flex items-center gap-2 rounded-lg border p-3 bg-muted/50">
                            <code className="text-xs break-all flex-1">{opt.installCmd}</code>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => copyToClipboard(opt.installCmd, "Install command")}
                              aria-label="Copy install command"
                              data-testid="button-copy-install-cmd"
                            >
                              <Copy className="w-4 h-4" />
                            </Button>
                          </div>
                        </div>

                        <p className="text-xs text-muted-foreground">
                          The installer contains this agent's API key — treat it as a secret. No prerequisites:
                          the MSI bundles Node; the PowerShell/Linux/macOS installers auto-download a private
                          Node.js runtime if the host doesn't already have Node 18+ (the Debian package pulls it
                          via apt; Docker bundles it).
                        </p>
                      </TabsContent>

                      <TabsContent value="capabilities" className="pt-4">
                        <AgentCapabilityMatrix os={capabilityOsFor(opt.os)} />
                      </TabsContent>
                    </Tabs>
                  )}
                </div>
              );
            })()}

            <DialogFooter>
              <Button variant="outline" onClick={() => { setInstallAgent(null); setAddressOverride(""); setEditingAddress(false); }}>Close</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Standalone capability matrix — answers "what does this agent do and
            what does it send you" WITHOUT first having to create an agent. */}
        <Dialog open={showCapabilities} onOpenChange={setShowCapabilities}>
          <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>What the ExSIEM agent does</DialogTitle>
              <DialogDescription>
                Every capability the endpoint agent ships with, what it watches, and exactly what it sends
                back. Capabilities vary by platform — switch the OS to see that platform's matrix.
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-4">
              <Select value={installOs} onValueChange={(v) => setInstallOs(v as AgentInstallerOs)}>
                <SelectTrigger className="w-[220px]" data-testid="select-capability-os">
                  <SelectValue placeholder="Choose an OS…" />
                </SelectTrigger>
                <SelectContent>
                  {INSTALLER_OPTIONS.map((o) => (
                    <SelectItem key={o.os} value={o.os}>{o.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {installOs
                ? <AgentCapabilityMatrix os={capabilityOsFor(installOs)} />
                : <p className="text-sm text-muted-foreground">Select an operating system to see its capabilities.</p>}
            </div>

            <DialogFooter>
              <Button variant="outline" onClick={() => setShowCapabilities(false)}>Close</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Active Response dialog — enqueue a privileged action with a required reason */}
        <Dialog open={!!responseAgent} onOpenChange={(open) => { if (!open) setResponseAgent(null); }}>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-red-500" />
                Active Response: {responseAgent?.name}
              </DialogTitle>
              <DialogDescription>
                Command this endpoint to take a privileged action. The agent verifies structure and enforces
                safety guardrails before executing, then reports the outcome. This is audited.
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-4">
              <div>
                <Label className="text-xs text-muted-foreground">Action</Label>
                <Select value={responseForm.actionType} onValueChange={(v) => setResponseForm({ ...responseForm, actionType: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="block_ip">Block IP</SelectItem>
                    <SelectItem value="unblock_ip">Unblock IP</SelectItem>
                    <SelectItem value="kill_process">Kill Process</SelectItem>
                    <SelectItem value="disable_user">Disable User</SelectItem>
                    <SelectItem value="isolate_host">Isolate Host</SelectItem>
                    <SelectItem value="unisolate_host">Un-isolate Host</SelectItem>
                    <SelectItem value="upgrade_agent">Update Agent</SelectItem>
                    <SelectItem value="collect_file">Collect File (copy it here for analysis)</SelectItem>
                    <SelectItem value="quarantine_file">Quarantine File (move it out of harm's way)</SelectItem>
                    <SelectItem value="restore_file">Restore File (undo a quarantine)</SelectItem>
                    <SelectItem value="collect_diagnostics">Collect Diagnostics Bundle</SelectItem>
                    <SelectItem value="restart_agent">Restart Agent (bounce the service)</SelectItem>
                    <SelectItem value="remove_persistence">Remove Autorun (an entry this agent reported)</SelectItem>
                    <SelectItem value="restart_host">Restart Host (reboot the machine)</SelectItem>
                    <SelectItem value="uninstall_agent">Uninstall Agent (remove from endpoint)</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {(responseForm.actionType === "block_ip" || responseForm.actionType === "unblock_ip") && (
                <div>
                  <Label className="text-xs text-muted-foreground">IP address (IPv4 or IPv6)</Label>
                  <Input value={responseForm.ip} onChange={(e) => setResponseForm({ ...responseForm, ip: e.target.value })} placeholder="203.0.113.10" />
                </div>
              )}

              {responseForm.actionType === "kill_process" && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <Label className="text-xs text-muted-foreground">PID</Label>
                    <Input type="number" value={responseForm.pid} onChange={(e) => setResponseForm({ ...responseForm, pid: e.target.value })} placeholder="12345" />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">or Process name</Label>
                    <Input value={responseForm.processName} onChange={(e) => setResponseForm({ ...responseForm, processName: e.target.value })} placeholder="malware.exe" />
                  </div>
                </div>
              )}

              {responseForm.actionType === "disable_user" && (
                <div>
                  <Label className="text-xs text-muted-foreground">Username</Label>
                  <Input value={responseForm.username} onChange={(e) => setResponseForm({ ...responseForm, username: e.target.value })} placeholder="compromised.user" />
                </div>
              )}

              {(responseForm.actionType === "isolate_host" || responseForm.actionType === "unisolate_host") && (
                <p className="text-xs text-muted-foreground rounded border p-3 bg-muted/50">
                  {responseForm.actionType === "isolate_host"
                    ? "Installs a default-drop firewall policy that permits only the SIEM link, DNS and DHCP. The prior ruleset is snapshotted so it can be restored."
                    : "Restores the firewall ruleset snapshotted when the host was isolated."}
                </p>
              )}

              {(responseForm.actionType === "collect_file" || responseForm.actionType === "quarantine_file") && (
                <div>
                  <Label className="text-xs text-muted-foreground">Absolute path on the endpoint</Label>
                  <Input
                    value={responseForm.filePath}
                    onChange={(e) => setResponseForm({ ...responseForm, filePath: e.target.value })}
                    placeholder="C:\Users\jane\Downloads\invoice.pdf.exe"
                    data-testid="input-file-path"
                  />
                </div>
              )}

              {responseForm.actionType === "restore_file" && (
                <div className="space-y-3" data-testid="form-restore-file">
                  <div>
                    <Label className="text-xs text-muted-foreground">Quarantine record id (the completed Quarantine File action, from Response history)</Label>
                    <Input
                      value={responseForm.artifactId}
                      onChange={(e) => setResponseForm({ ...responseForm, artifactId: e.target.value })}
                      placeholder="id of the quarantine to undo"
                      data-testid="input-restore-artifact-id"
                    />
                  </div>
                  <p className="text-xs text-muted-foreground">…or name the file yourself, leaving the record id blank:</p>
                  <div>
                    <Label className="text-xs text-muted-foreground">sha256 it was quarantined under</Label>
                    <Input
                      value={responseForm.sha256}
                      onChange={(e) => setResponseForm({ ...responseForm, sha256: e.target.value })}
                      placeholder="64-hex sha256 from the quarantine result"
                      data-testid="input-restore-sha256"
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Original path of the quarantined file</Label>
                    <Input
                      value={responseForm.filePath}
                      onChange={(e) => setResponseForm({ ...responseForm, filePath: e.target.value })}
                      placeholder="C:\Users\jane\Downloads\invoice.pdf.exe"
                      data-testid="input-file-path"
                    />
                  </div>
                  <p className="text-xs text-muted-foreground rounded border p-3 bg-muted/50">
                    Either form becomes the one signed instruction the agent executes: the hash locates the quarantined
                    copy, the path is where it goes back. The agent refuses a copy outside its own quarantine directory,
                    a symlink, and any destination the machine needs in order to boot.
                  </p>
                </div>
              )}

              {responseForm.actionType === "collect_file" && (
                <p className="text-xs text-muted-foreground rounded border p-3 bg-muted/50">
                  Copies the file here for analysis and <strong>changes nothing</strong> on the endpoint. It arrives as
                  an opaque blob named by its sha256 — never under the name it had on the machine, because a collected
                  artifact is frequently the malware itself and "invoice.pdf.exe" is how a sample gets double-clicked by
                  the person investigating it. Symlinks are refused; the limit is 64 MB.
                </p>
              )}

              {responseForm.actionType === "quarantine_file" && (
                <p className="text-xs rounded border border-amber-500/40 bg-amber-500/10 p-3" data-testid="text-quarantine-explainer">
                  <span className="font-medium text-amber-700 dark:text-amber-400">Moves the file</span> into the
                  agent's quarantine directory, where it cannot execute, keeping its hash and its original path so this
                  is <strong>reversible</strong> with Restore File. The agent refuses anything the machine needs in
                  order to boot, and anything belonging to the agent itself — an operator with a typo must not be able
                  to make a fleet unbootable.
                </p>
              )}

              {responseForm.actionType === "collect_diagnostics" && (
                <p className="text-xs text-muted-foreground rounded border p-3 bg-muted/50">
                  Runs the agent's own support-bundle collector and sends the result here — secrets redacted — so a
                  support conversation does not start by asking someone to email logs from a machine they cannot reach.
                </p>
              )}

              {responseForm.actionType === "uninstall_agent" && (
                <p className="text-xs rounded border border-red-500/40 bg-red-500/10 p-3" data-testid="text-uninstall-explainer">
                  <span className="font-medium text-red-600 dark:text-red-400">This removes the agent from the machine.</span>{" "}
                  It unregisters the service or scheduled task and deletes the install directory. The agent reports the
                  outcome first, then removes itself — so the console can tell "uninstalled" from "went offline". Once it
                  confirms, this agent's record is deleted here too. Its <strong>logs are kept</strong>. The endpoint stops
                  being monitored immediately; reinstalling means downloading a new installer.
                </p>
              )}

              {responseForm.actionType === "remove_persistence" && (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <Label className="text-xs text-muted-foreground">Surface</Label>
                      <Input
                        value={responseForm.persistSurface}
                        onChange={(e) => setResponseForm({ ...responseForm, persistSurface: e.target.value })}
                        placeholder="run-key"
                        data-testid="input-persist-surface"
                      />
                    </div>
                    <div>
                      <Label className="text-xs text-muted-foreground">Autorun id (from the persistence event)</Label>
                      <Input
                        value={responseForm.persistId}
                        onChange={(e) => setResponseForm({ ...responseForm, persistId: e.target.value })}
                        placeholder="run-key|HKLM\\…\\Run|Updater"
                        data-testid="input-persist-id"
                      />
                    </div>
                  </div>
                  <p className="text-xs rounded border border-amber-500/40 bg-amber-500/10 p-3" data-testid="text-persist-explainer">
                    <span className="font-medium text-amber-700 dark:text-amber-400">Paste both fields from the
                    persistence event</span> the agent raised — they are the identifier it minted for that autorun.
                    There is deliberately <strong>no path box here</strong>: a console that could name a file would be a
                    console that can delete <code>/etc/crontab</code>, or Winlogon's <code>Userinit</code>, on every host
                    it manages. The agent re-enumerates its own autoruns and acts only on an entry it can still see with
                    that exact identifier; anything else is reported as not present.
                    <br /><br />
                    Systemd units and scheduled tasks are <strong>disabled, not deleted</strong> — the definition stays
                    for whoever investigates. Registry values and crontab lines are backed up into the agent's quarantine
                    directory first. Winlogon entries, Windows services and whole-file autoruns (shell profiles,
                    rc.local) are <strong>refused</strong>; quarantine the file instead.
                  </p>
                </div>
              )}

              {responseForm.actionType === "restart_host" && (
                <div className="space-y-3">
                  <div>
                    <Label className="text-xs text-muted-foreground">Delay before the reboot (seconds)</Label>
                    <Input
                      type="number" min={0} max={3600}
                      value={responseForm.restartDelaySecs}
                      onChange={(e) => setResponseForm({ ...responseForm, restartDelaySecs: e.target.value })}
                      data-testid="input-restart-delay"
                    />
                  </div>
                  <p className="text-xs rounded border border-red-500/40 bg-red-500/10 p-3" data-testid="text-restart-host-explainer">
                    <span className="font-medium text-red-600 dark:text-red-400">This reboots the machine.</span>{" "}
                    Anyone working on it loses unsaved work, so the default gives them a minute's warning. There is no
                    "shut down" here on purpose — a console that could power hosts off could leave a site dark with
                    nobody near the power buttons. This is rate-capped with the containment actions.
                  </p>
                </div>
              )}

              {responseForm.actionType === "restart_agent" && (
                <p className="text-xs text-muted-foreground rounded border p-3 bg-muted/50" data-testid="text-restart-agent-explainer">
                  Bounces the agent's own service or scheduled task. The machine is untouched and nothing stops being
                  monitored for more than a few seconds. The agent reports the outcome <strong>before</strong> it goes,
                  so the console can tell "restarted as asked" from "went offline". If it does not come back, its next
                  missed heartbeat raises the usual fleet-health alert.
                </p>
              )}

              {responseForm.actionType === "upgrade_agent" && (
                <p className="text-xs text-muted-foreground rounded border p-3 bg-muted/50" data-testid="text-upgrade-explainer">
                  Tells the agent to upgrade itself to the runtime this server signs
                  {serverAgentVersion ? ` (v${serverAgentVersion})` : ""}. It fetches the
                  signed manifest, verifies every file's sha256, swaps all-or-nothing with a rollback copy, and
                  restarts. An agent installed as <code>ExSIEMAgent.exe</code> replaces its executable instead —
                  the .js runtime is compiled inside it. Nothing happens if it is already current.
                </p>
              )}

              <div>
                <Label className="text-xs text-muted-foreground">Reason (required — for audit)</Label>
                <Textarea rows={2} value={responseForm.reason} onChange={(e) => setResponseForm({ ...responseForm, reason: e.target.value })} placeholder="Confirmed C2 beacon to this IP in offense #1234" />
              </div>
              <div>
                <Label className="text-xs text-muted-foreground">Time-to-live (seconds — expires if the agent is offline)</Label>
                <Input type="number" value={responseForm.ttlSecs} onChange={(e) => setResponseForm({ ...responseForm, ttlSecs: e.target.value })} />
              </div>
            </div>

            <DialogFooter>
              <Button variant="outline" onClick={() => setResponseAgent(null)}>Cancel</Button>
              <Button variant="destructive" onClick={submitAction} disabled={createActionMutation.isPending}>
                {createActionMutation.isPending ? "Queuing…" : "Queue action"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Action history — audit view of issued actions and their outcomes */}
        <Dialog open={!!historyAgent} onOpenChange={(open) => { if (!open) setHistoryAgent(null); }}>
          <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>Response history: {historyAgent?.name}</DialogTitle>
              <DialogDescription>Privileged actions issued to this agent and their reported outcomes.</DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              {actionHistory.length === 0 ? (
                <p className="text-sm text-muted-foreground py-6 text-center">No actions issued yet.</p>
              ) : (
                actionHistory.map((a: any) => (
                  <div key={a.id} className="rounded border p-3 space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-medium text-sm">{a.actionType}</span>
                      <Badge className={actionStatusColor(a.status)}>{(a.status || "").toUpperCase()}</Badge>
                    </div>
                    <p className="text-xs text-muted-foreground break-all">params: {JSON.stringify(a.params)}</p>
                    <p className="text-xs">Reason: {a.reason}</p>
                    {a.result?.message && <p className="text-xs text-muted-foreground">Result: {a.result.message}</p>}
                    <p className="text-xs text-muted-foreground">{formatDateTime(a.createdAt, "")}</p>
                    {a.actionType === "quarantine_file" && a.status === "completed" && historyAgent && (
                      <Button
                        size="sm"
                        variant="outline"
                        data-testid={`button-restore-${a.id}`}
                        onClick={() => {
                          // Undo THIS quarantine: the action's id is the record the
                          // server resolves into the signed restore.
                          const agent = historyAgent;
                          setHistoryAgent(null);
                          setResponseForm({ actionType: "restore_file", ip: "", pid: "", processName: "", username: "", filePath: "",
                                            reason: "", ttlSecs: "900", persistSurface: "", persistId: "", restartDelaySecs: "60",
                                            sha256: "", artifactId: a.id });
                          setResponseAgent(agent);
                        }}
                      >
                        Restore this file
                      </Button>
                    )}
                  </div>
                ))
              )}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setHistoryAgent(null)}>Close</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Live Query dialog — osquery-style on-demand READ-ONLY interrogation */}
        <Dialog open={!!liveQueryAgent} onOpenChange={(open) => { if (!open) setLiveQueryAgent(null); }}>
          <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Search className="w-5 h-5 text-blue-500" />
                Live Query: {liveQueryAgent?.name}
              </DialogTitle>
              <DialogDescription>
                Ask this endpoint a one-shot READ-ONLY question and get rows back within one poll interval.
                Read-only by design — an allowlist of collectors only, no arbitrary command execution. The
                answer appears below once the agent reports it.
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-4">
              <div>
                <Label className="text-xs text-muted-foreground">Query</Label>
                <Select value={liveQueryForm.queryType} onValueChange={(v) => setLiveQueryForm({ ...liveQueryForm, queryType: v })}>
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

              {(liveQueryForm.queryType === "installed_package" || liveQueryForm.queryType === "service_status") && (
                <div>
                  <Label className="text-xs text-muted-foreground">Name</Label>
                  <Input value={liveQueryForm.name} onChange={(e) => setLiveQueryForm({ ...liveQueryForm, name: e.target.value })} placeholder={liveQueryForm.queryType === "installed_package" ? "openssl" : "sshd"} />
                </div>
              )}
              {liveQueryForm.queryType === "file" && (
                <div>
                  <Label className="text-xs text-muted-foreground">Absolute file path</Label>
                  <Input value={liveQueryForm.path} onChange={(e) => setLiveQueryForm({ ...liveQueryForm, path: e.target.value })} placeholder="/etc/passwd" />
                </div>
              )}
              {liveQueryForm.queryType === "find_file" && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <Label className="text-xs text-muted-foreground">Directory (absolute)</Label>
                    <Input value={liveQueryForm.dir} onChange={(e) => setLiveQueryForm({ ...liveQueryForm, dir: e.target.value })} placeholder="/etc" />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Name pattern (* ? wildcards)</Label>
                    <Input value={liveQueryForm.namePattern} onChange={(e) => setLiveQueryForm({ ...liveQueryForm, namePattern: e.target.value })} placeholder="*.conf" />
                  </div>
                </div>
              )}
              <div>
                <Label className="text-xs text-muted-foreground">Reason (required — recorded to the audit trail)</Label>
                <Textarea rows={2} value={liveQueryForm.reason} onChange={(e) => setLiveQueryForm({ ...liveQueryForm, reason: e.target.value })} placeholder="Investigating suspicious process on this host (offense #1234)" />
              </div>
              <div>
                <Label className="text-xs text-muted-foreground">Time-to-live (seconds — expires if the agent is offline)</Label>
                <Input type="number" value={liveQueryForm.ttlSecs} onChange={(e) => setLiveQueryForm({ ...liveQueryForm, ttlSecs: e.target.value })} />
              </div>
              <Button className="w-full" onClick={submitLiveQuery} disabled={createQueryMutation.isPending}>
                {createQueryMutation.isPending ? "Sending…" : "Run query"}
              </Button>

              {/* Results / history — newest first, polled every 3s while open */}
              <div className="space-y-3 pt-2 border-t">
                <h4 className="text-sm font-semibold">Results & history</h4>
                {queryHistory.length === 0 ? (
                  <p className="text-sm text-muted-foreground py-4 text-center">No queries run yet.</p>
                ) : (
                  queryHistory.map((q: any) => (
                    <div key={q.id} className="rounded border p-3 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-sm">{q.queryType}</span>
                        <Badge className={actionStatusColor(q.status)}>
                          {(q.status || "").toUpperCase()}{typeof q.rowCount === "number" ? ` · ${q.rowCount} rows` : ""}
                        </Badge>
                      </div>
                      {q.params && Object.keys(q.params).length > 0 && (
                        <p className="text-xs text-muted-foreground break-all">params: {JSON.stringify(q.params)}</p>
                      )}
                      {q.status === "completed" && Array.isArray(q.result?.rows) && q.result.rows.length > 0 && (
                        <div className="overflow-x-auto mt-1">
                          <table className="w-full text-xs border-collapse">
                            <thead>
                              <tr>
                                {Object.keys(q.result.rows[0]).map((col) => (
                                  <th key={col} className="text-left font-medium text-muted-foreground border-b px-2 py-1 whitespace-nowrap">{col}</th>
                                ))}
                              </tr>
                            </thead>
                            <tbody>
                              {q.result.rows.slice(0, 100).map((row: any, i: number) => (
                                <tr key={i} className="border-b border-muted">
                                  {Object.keys(q.result.rows[0]).map((col) => (
                                    <td key={col} className="px-2 py-1 align-top break-all">{typeof row[col] === "object" ? JSON.stringify(row[col]) : String(row[col] ?? "")}</td>
                                  ))}
                                </tr>
                              ))}
                            </tbody>
                          </table>
                          {q.result.rows.length > 100 && (
                            <p className="text-xs text-muted-foreground mt-1">Showing first 100 of {q.result.rows.length} rows.</p>
                          )}
                        </div>
                      )}
                      {q.status === "completed" && (!q.result?.rows || q.result.rows.length === 0) && (
                        <p className="text-xs text-muted-foreground">No matching rows.</p>
                      )}
                      {q.result?.note && <p className="text-xs text-amber-600 dark:text-amber-400">{q.result.note}</p>}
                      {q.status === "failed" && <p className="text-xs text-red-600 dark:text-red-400">Error: {q.result?.error || "query failed"}</p>}
                      {(q.status === "pending" || q.status === "sent") && <p className="text-xs text-muted-foreground">Waiting for the agent to answer…</p>}
                      <p className="text-xs text-muted-foreground">{formatDateTime(q.createdAt, "")}</p>
                    </div>
                  ))
                )}
              </div>
            </div>

            <DialogFooter>
              <Button variant="outline" onClick={() => setLiveQueryAgent(null)}>Close</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {totalAgents > 0 && (
          <Card>
            <CardContent className="flex flex-wrap items-center gap-6 py-4">
              <div>
                <div className="text-2xl font-bold">{formatNumber((fleetSummary?.total ?? totalAgents))}</div>
                <div className="text-xs text-muted-foreground">Agents</div>
              </div>
              <div>
                <div className="text-2xl font-bold text-green-600 dark:text-green-400">
                  {formatNumber((fleetSummary?.online ?? fleetCounts.online))}
                </div>
                <div className="text-xs text-muted-foreground">Online</div>
              </div>
              <div>
                <div className="text-2xl font-bold text-red-600 dark:text-red-400">
                  {formatNumber((fleetSummary?.offline ?? fleetCounts.offline))}
                </div>
                <div className="text-xs text-muted-foreground">Offline</div>
              </div>
              <div>
                <div className="text-2xl font-bold text-amber-600 dark:text-amber-400">
                  {formatNumber((fleetSummary
                    ? Object.entries(fleetSummary.byVersion ?? {}).reduce(
                        (n, [v, c]) => n + (isAgentOutdated(v === "unknown" ? null : v, serverAgentVersion) ? c : 0), 0)
                    : fleetCounts.outdated))}
                </div>
                <div className="text-xs text-muted-foreground">Outdated</div>
                {outdatedIds.length > 0 && (
                  <Button
                    size="sm"
                    variant="link"
                    className="h-auto p-0 text-xs"
                    onClick={() => setBulkUpgradeIds(outdatedIds)}
                    data-testid="button-update-outdated"
                  >
                    Update {outdatedIds.length}
                  </Button>
                )}
              </div>
              <div>
                <div className="text-2xl font-bold">{groups.length}</div>
                <div className="text-xs text-muted-foreground">Groups</div>
              </div>
              {serverAgentVersion && (
                <div className="ml-auto text-xs text-muted-foreground">
                  Current agent version: <span className="font-mono font-medium">v{serverAgentVersion}</span>
                </div>
              )}
            </CardContent>
          </Card>
        )}

        {/* A rollout in progress, and the last one that finished. Without this the
            gate is invisible: an operator who started a staged update would have
            no way to see the canary turn healthy, or to stop it if it did not. */}
        {(activeRollout || rollouts.some((r) => r.status === "halted")) && (
          <Card data-testid="card-rollout-status">
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                {activeRollout ? "Staged rollout in progress" : "Last rollout"}
                {rollouts[0]?.status === "halted" && !activeRollout && (
                  <Badge variant="destructive">Halted</Badge>
                )}
              </CardTitle>
              <CardDescription>
                {(() => {
                  const r = activeRollout ?? rollouts.find((x) => x.status === "halted")!;
                  const c = r.counts ?? {};
                  const done = (c.healthy ?? 0) + (c.failed ?? 0) + (c.unreachable ?? 0) + (c.skipped ?? 0);
                  return (
                    <>
                      Wave {Math.max(0, r.currentWave) + 1} of {r.totalWaves} → v{r.targetVersion}
                      {" · "}{done}/{r.totalTargets} settled
                      {" · "}{c.healthy ?? 0} healthy
                      {(c.failed ?? 0) > 0 && <span className="text-red-600 dark:text-red-400">{" · "}{c.failed} failed</span>}
                      {(c.unreachable ?? 0) > 0 && <>{" · "}{c.unreachable} unreachable</>}
                      {(c.skipped ?? 0) > 0 && <>{" · "}{c.skipped} never sent</>}
                    </>
                  );
                })()}
              </CardDescription>
            </CardHeader>
            <CardContent className="pt-0 space-y-2">
              {rollouts.find((r) => r.status === "halted")?.haltReason && !activeRollout && (
                <p className="text-xs text-red-600 dark:text-red-400" data-testid="text-rollout-halt-reason">
                  {rollouts.find((r) => r.status === "halted")!.haltReason}
                </p>
              )}
              {/* Per-member state, with the engine's own words for each one. The
                  counts above say HOW MANY failed; this says WHICH and WHY — the
                  dispatch retry line while an enqueue keeps failing, the failure
                  reason once it has. */}
              {shownRolloutDetail?.members && shownRolloutDetail.members.length > 0 && (
                <div className="overflow-x-auto max-h-72 overflow-y-auto" data-testid="table-rollout-members">
                  <table className="w-full text-xs border-collapse">
                    <thead>
                      <tr>
                        <th className="text-left font-medium text-muted-foreground border-b px-2 py-1 whitespace-nowrap">Agent</th>
                        <th className="text-left font-medium text-muted-foreground border-b px-2 py-1 whitespace-nowrap">Wave</th>
                        <th className="text-left font-medium text-muted-foreground border-b px-2 py-1 whitespace-nowrap">Status</th>
                        <th className="text-left font-medium text-muted-foreground border-b px-2 py-1">Detail</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[...shownRolloutDetail.members]
                        .sort((a, b) => a.wave - b.wave || a.agentName.localeCompare(b.agentName))
                        .map((member) => (
                          <tr key={member.id} className="border-b border-muted" data-testid={`row-rollout-member-${member.id}`}>
                            <td className="px-2 py-1 align-top whitespace-nowrap">{member.agentName}</td>
                            <td className="px-2 py-1 align-top whitespace-nowrap">{member.wave === 0 ? "1 (canary)" : member.wave + 1}</td>
                            <td className="px-2 py-1 align-top whitespace-nowrap">
                              <Badge variant={member.status === "failed" ? "destructive" : member.status === "healthy" ? "default" : "outline"}>
                                {member.status}
                              </Badge>
                            </td>
                            <td
                              className={`px-2 py-1 align-top break-words ${member.status === "failed" ? "text-red-600 dark:text-red-400" : "text-muted-foreground"}`}
                              data-testid={`text-rollout-member-detail-${member.id}`}
                            >
                              {member.detail ?? ""}
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              )}
              {activeRollout && (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setHaltRolloutId(activeRollout.id)}
                  data-testid="button-halt-rollout"
                >
                  Halt rollout
                </Button>
              )}
            </CardContent>
          </Card>
        )}

        {agents.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <Checkbox
              checked={allVisibleSelected}
              onCheckedChange={toggleSelectAll}
              aria-label="Select all visible agents"
              data-testid="checkbox-select-all-agents"
            />
            <div className="relative flex-1 min-w-[200px]">
              <Search className="absolute left-2.5 top-2.5 w-4 h-4 text-muted-foreground" />
              <Input
                placeholder="Search agents by name or hostname…"
                value={agentSearch}
                onChange={(e) => setAgentSearch(e.target.value)}
                className="pl-8"
                data-testid="input-agent-search"
              />
            </div>
            {(["all", "online", "offline"] as const).map((f) => (
              <Button
                key={f}
                size="sm"
                variant={connFilter === f ? "default" : "outline"}
                onClick={() => setConnFilter(f)}
                data-testid={`filter-agents-${f}`}
              >
                {f === "all" ? "All" : f === "online" ? "Online" : "Offline"}
                {f !== "all" && (
                  <span className="ml-1.5 text-xs opacity-70">
                    {f === "online"
                      ? (fleetSummary?.online ?? fleetCounts.online)
                      : (fleetSummary?.offline ?? fleetCounts.offline)}
                  </span>
                )}
              </Button>
            ))}
          </div>
        )}

        {selectedIds.size > 0 && (
          <div className="flex items-center gap-3 rounded-md border bg-muted/40 px-3 py-2">
            <span className="text-sm font-medium">{selectedIds.size} selected</span>
            <Button
              size="sm"
              variant="destructive"
              onClick={() => setShowBulkRevoke(true)}
              disabled={bulkRevokeMutation.isPending}
              data-testid="button-bulk-revoke"
            >
              <ShieldAlert className="w-4 h-4 mr-1.5" />
              Revoke selected
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => setBulkUpgradeIds(Array.from(selectedIds))}
              disabled={bulkUpgradeMutation.isPending}
              data-testid="button-bulk-upgrade"
            >
              <Download className="w-4 h-4 mr-1.5" />
              Update selected
            </Button>
            <Button
              size="sm"
              variant="destructive"
              onClick={() => setUninstallIds(Array.from(selectedIds))}
              disabled={bulkUninstallMutation.isPending}
              data-testid="button-bulk-uninstall"
            >
              <Trash2 className="w-4 h-4 mr-1.5" />
              Uninstall &amp; remove
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => { setDeleteForce(false); setDeleteIds(Array.from(selectedIds)); }}
              disabled={deleteRecordsMutation.isPending}
              data-testid="button-bulk-delete-records"
            >
              Delete record only
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
              Clear
            </Button>
          </div>
        )}

        {/* Bulk update confirmation — a reason is required, exactly as for a
            single action, because this is the same audited endpoint. */}
        <Dialog open={bulkUpgradeIds.length > 0} onOpenChange={(o) => { if (!o) setBulkUpgradeIds([]); }}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Update {bulkUpgradeIds.length} agent(s)?</DialogTitle>
              <DialogDescription>
                Each selected agent upgrades itself to the runtime this server signs
                {serverAgentVersion ? ` (v${serverAgentVersion})` : ""}: signed manifest,
                sha256 per file, all-or-nothing swap with a rollback copy, then a restart. An agent already on that
                version reports "up to date" and does nothing.{" "}
                {stagedRollout
                  ? "Each wave's updates expire after an hour, so an agent that is off now settles as unreachable rather than holding the rollout open — update those afterwards."
                  : "Agents that are offline now pick it up when they come back, within 24 hours."}
              </DialogDescription>
            </DialogHeader>
            <div>
              <Label className="text-xs text-muted-foreground">Reason (required — for audit)</Label>
              <Textarea
                rows={2}
                value={bulkUpgradeReason}
                onChange={(e) => setBulkUpgradeReason(e.target.value)}
                data-testid="input-bulk-upgrade-reason"
              />
            </div>
            {/* Staged rollout. The failure this guards against has no undo:
                the channel that would push a fix to a broken agent IS the
                agent that stopped working. */}
            <div className="rounded-md border p-3 space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <Label className="text-sm font-medium">Staged rollout</Label>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Update a small canary first and release the rest only once every canary agent has
                    checked back in on v{serverAgentVersion ?? "the new version"}. If the build installs and
                    then fails to start, the rollout halts and the rest of the fleet is never sent it.
                  </p>
                </div>
                <Switch
                  checked={stagedRollout}
                  onCheckedChange={setStagedRollout}
                  aria-label="Staged rollout"
                  data-testid="switch-staged-rollout"
                />
              </div>
              {stagedRollout && (
                <div className="flex flex-wrap gap-3">
                  <div>
                    <Label className="text-xs text-muted-foreground">Canary agents</Label>
                    <Input
                      className="w-24 h-8" type="number" min={1}
                      value={rolloutCanary}
                      onChange={(e) => setRolloutCanary(e.target.value)}
                      data-testid="input-rollout-canary"
                    />
                  </div>
                  <div>
                    <Label className="text-xs text-muted-foreground">Then per wave</Label>
                    <Input
                      className="w-24 h-8" type="number" min={1}
                      value={rolloutWave}
                      onChange={(e) => setRolloutWave(e.target.value)}
                      data-testid="input-rollout-wave"
                    />
                  </div>
                  <p className="text-xs text-muted-foreground self-end pb-1">
                    Agents that are switched off do not hold the rollout up — they settle as unreachable
                    and can be updated afterwards.
                  </p>
                </div>
              )}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setBulkUpgradeIds([])}>Cancel</Button>
              <Button
                onClick={() => (stagedRollout ? startRolloutMutation : bulkUpgradeMutation)
                  .mutate({ ids: bulkUpgradeIds, reason: bulkUpgradeReason })}
                disabled={bulkUpgradeMutation.isPending || startRolloutMutation.isPending || bulkUpgradeReason.trim().length < 3}
                data-testid="button-confirm-bulk-upgrade"
              >
                {bulkUpgradeMutation.isPending || startRolloutMutation.isPending
                  ? "Queuing…"
                  : stagedRollout ? `Roll out to ${bulkUpgradeIds.length}` : `Update ${bulkUpgradeIds.length} at once`}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <Dialog open={!!haltRolloutId} onOpenChange={(o) => { if (!o) setHaltRolloutId(null); }}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Halt this rollout?</DialogTitle>
              <DialogDescription>
                No further waves are dispatched, and updates that have gone out but no endpoint has
                collected yet are cancelled. An agent that has already collected its update will still
                apply it — that cannot be recalled.
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="outline" onClick={() => setHaltRolloutId(null)}>Keep going</Button>
              <Button
                variant="destructive"
                onClick={() => haltRolloutMutation.mutate(haltRolloutId!)}
                disabled={haltRolloutMutation.isPending}
                data-testid="button-confirm-halt-rollout"
              >
                {haltRolloutMutation.isPending ? "Halting…" : "Halt rollout"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Uninstall & remove — destructive, and it says exactly what it does. */}
        <Dialog open={uninstallIds.length > 0} onOpenChange={(o) => { if (!o) setUninstallIds([]); }}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-red-500" />
                Remove {uninstallIds.length} agent(s) from their machines?
              </DialogTitle>
              <DialogDescription asChild>
                <div className="space-y-2 text-sm">
                  <p>
                    Each agent unregisters its own service or scheduled task and deletes its install directory. It
                    reports the outcome <strong>before</strong> removing itself, so this console can tell "uninstalled"
                    from "went offline" — and each record here disappears once its endpoint confirms.
                  </p>
                  <p>
                    Those endpoints stop being monitored immediately. Their <strong>logs are kept</strong>. Getting them
                    back means downloading a new installer and running it on each machine.
                  </p>
                  <p className="text-muted-foreground">
                    An agent that is offline right now picks this up when it returns, within 24 hours.
                  </p>
                </div>
              </DialogDescription>
            </DialogHeader>
            <div>
              <Label className="text-xs text-muted-foreground">Reason (required — for audit)</Label>
              <Textarea rows={2} value={uninstallReason} onChange={(e) => setUninstallReason(e.target.value)} data-testid="input-uninstall-reason" />
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setUninstallIds([])}>Cancel</Button>
              <Button
                variant="destructive"
                onClick={() => bulkUninstallMutation.mutate({ ids: uninstallIds, reason: uninstallReason })}
                disabled={bulkUninstallMutation.isPending || uninstallReason.trim().length < 3}
                data-testid="button-confirm-uninstall"
              >
                {bulkUninstallMutation.isPending ? "Queuing…" : `Remove ${uninstallIds.length}`}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Delete the record only — for a machine that no longer exists. */}
        <Dialog open={deleteIds.length > 0} onOpenChange={(o) => { if (!o) setDeleteIds([]); }}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Delete {deleteIds.length} record(s)?</DialogTitle>
              <DialogDescription asChild>
                <div className="space-y-2 text-sm">
                  <p>
                    This removes the entry from this console <strong>only</strong>. It does not touch the machine — use
                    <strong> Uninstall &amp; remove</strong> for that. Use this for an endpoint that is already gone:
                    reimaged, scrapped, or a duplicate left by a re-enrolment.
                  </p>
                  <p>
                    The agents' <strong>logs are kept</strong>. Any files or diagnostics bundles collected FROM these
                    endpoints are deleted with them — download anything worth keeping first.
                  </p>
                </div>
              </DialogDescription>
            </DialogHeader>
            <div className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
              <Checkbox checked={deleteForce} onCheckedChange={(v) => setDeleteForce(!!v)} data-testid="checkbox-delete-force" />
              <div>
                <p className="font-medium">Delete even if the agent is still checking in</p>
                <p className="text-muted-foreground">
                  Without this, the server refuses to delete a live agent's record — it would stay installed and keep
                  reporting under an id this console can no longer resolve.
                </p>
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setDeleteIds([])}>Cancel</Button>
              <Button
                variant="destructive"
                onClick={() => deleteRecordsMutation.mutate({ ids: deleteIds, force: deleteForce })}
                disabled={deleteRecordsMutation.isPending}
                data-testid="button-confirm-delete-records"
              >
                {deleteRecordsMutation.isPending ? "Deleting…" : `Delete ${deleteIds.length}`}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Bulk revoke confirmation */}
        <Dialog open={showBulkRevoke} onOpenChange={setShowBulkRevoke}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Revoke {selectedIds.size} agent(s)?</DialogTitle>
              <DialogDescription>
                Each selected agent's API key is revoked and it can no longer send logs. This can't be undone —
                the endpoint must be re-enrolled with a new installer to reconnect.
              </DialogDescription>
            </DialogHeader>
            <DialogFooter>
              <Button variant="outline" onClick={() => setShowBulkRevoke(false)}>Cancel</Button>
              <Button
                variant="destructive"
                onClick={() => bulkRevokeMutation.mutate(Array.from(selectedIds))}
                disabled={bulkRevokeMutation.isPending}
              >
                {bulkRevokeMutation.isPending
                  ? <><Loader2 className="w-4 h-4 mr-2 animate-spin" />Revoking…</>
                  : `Revoke ${selectedIds.size}`}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <div className="grid gap-6">
          {agents.length === 0 ? (
            <Card>
              <CardContent className="flex flex-col items-center justify-center py-12">
                <Shield className="w-12 h-12 text-muted-foreground mb-4" />
                <h3 className="text-lg font-semibold mb-2">No Agents Registered</h3>
                <p className="text-muted-foreground text-center mb-4">
                  Get started by registering your first log collection agent with secure API key authentication.
                </p>
                <Dialog open={isCreateDialogOpen} onOpenChange={setIsCreateDialogOpen}>
                  <DialogTrigger asChild>
                    <Button>
                      <Plus className="w-4 h-4 mr-2" />
                      Register First Agent
                    </Button>
                  </DialogTrigger>
                </Dialog>
              </CardContent>
            </Card>
          ) : visibleAgents.length === 0 ? (
            <Card>
              <CardContent className="flex flex-col items-center justify-center py-12">
                <Search className="w-10 h-10 text-muted-foreground mb-3" />
                <h3 className="text-lg font-semibold mb-1">No matching agents</h3>
                <p className="text-muted-foreground text-center mb-4">
                  No agents match your search or filter.
                </p>
                <Button variant="outline" onClick={() => { setAgentSearch(""); setConnFilter("all"); }}>
                  Clear filters
                </Button>
              </CardContent>
            </Card>
          ) : (
            visibleAgents.map((agent: Agent) => (
              <AgentCard
                key={agent.id}
                agent={agent}
                conn={connByAgent.get(agent.id)!}
                serverAgentVersion={serverAgentVersion}
                groups={groups}
                selected={selectedIds.has(agent.id)}
                apiKeyVisible={showApiKey === agent.id}
                revokePending={revokeAgentMutation.isPending && revokeAgentMutation.variables === agent.id}
                onToggleSelect={toggleSelect}
                onToggleApiKey={toggleApiKey}
                onCopyApiKey={copyToClipboard}
                onAssignGroup={assignGroup}
                onInstall={setInstallAgent}
                onConfigure={openConfigDialog}
                onLiveQuery={openLiveQueryDialog}
                onResponse={openResponseDialog}
                onHistory={setHistoryAgent}
                onRevoke={revokeAgentMutation.mutate}
              />
            ))
          )}

          {/* Server-side pagination — page through the whole (filtered) fleet. */}
          {totalAgents > AGENTS_PAGE_SIZE && (
            <div className="flex items-center justify-between border-t border-gray-200 dark:border-gray-700 pt-4 mt-2">
              <p className="text-sm text-muted-foreground">
                Showing {agentPage * AGENTS_PAGE_SIZE + 1}–{Math.min((agentPage + 1) * AGENTS_PAGE_SIZE, totalAgents)} of {formatNumber(totalAgents)}
              </p>
              <div className="flex items-center gap-2">
                <Button variant="outline" size="sm" disabled={agentPage === 0 || isLoading}
                  onClick={() => setAgentPage((p) => Math.max(0, p - 1))}>Previous</Button>
                <span className="text-sm text-muted-foreground">
                  Page {agentPage + 1} of {formatNumber(totalAgentPages)}
                </span>
                <Button variant="outline" size="sm" disabled={agentPage + 1 >= totalAgentPages || isLoading}
                  onClick={() => setAgentPage((p) => p + 1)}>Next</Button>
              </div>
            </div>
          )}
        </div>
      </div>
    </RoleGuard>
  );
}

interface AgentCardProps {
  agent: Agent;
  conn: AgentConn;
  serverAgentVersion: string | null;
  groups: AgentGroup[];
  selected: boolean;
  apiKeyVisible: boolean;
  revokePending: boolean;
  onToggleSelect: (id: string) => void;
  onToggleApiKey: (id: string) => void;
  onCopyApiKey: (text: string, label: string) => void;
  onAssignGroup: (agentId: string, groupId: string | null) => void;
  onInstall: (agent: Agent) => void;
  onConfigure: (agent: Agent) => void;
  onLiveQuery: (agent: Agent) => void;
  onResponse: (agent: Agent) => void;
  onHistory: (agent: Agent) => void;
  onRevoke: (id: string) => void;
}

// Per-agent card, memoized so typing in the search box (or any other unrelated
// state change) only re-renders the cards whose props actually changed.
const AgentCard = React.memo(function AgentCard({
  agent,
  conn,
  serverAgentVersion,
  groups,
  selected,
  apiKeyVisible,
  revokePending,
  onToggleSelect,
  onToggleApiKey,
  onCopyApiKey,
  onAssignGroup,
  onInstall,
  onConfigure,
  onLiveQuery,
  onResponse,
  onHistory,
  onRevoke,
}: AgentCardProps) {
  return (
              <Card data-testid={`card-agent-${agent.id}`}>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-3">
                      <Checkbox
                        checked={selected}
                        onCheckedChange={() => onToggleSelect(agent.id)}
                        aria-label={`Select ${agent.name}`}
                        data-testid={`checkbox-agent-${agent.id}`}
                      />
                      <span className="text-2xl">{getAgentTypeIcon(agent.type)}</span>
                      <div>
                        <CardTitle className="text-lg">{agent.name}</CardTitle>
                        <CardDescription>
                          {((agent.type || 'unknown').charAt(0).toUpperCase() + (agent.type || 'unknown').slice(1))} Agent
                        </CardDescription>
                      </div>
                    </div>
                    <div className="flex items-center space-x-2">
                      <Badge variant="outline" className={`flex items-center gap-1.5 ${conn.badge}`} title={conn.title}>
                        <span className={`inline-block w-2 h-2 rounded-full ${conn.dot}`} />
                        {conn.label}
                      </Badge>
                      <Badge className={getStatusColor(agent.status)}>
                        {(agent.status || 'unknown').toUpperCase()}
                      </Badge>
                      {agent.agentVersion && (
                        isAgentOutdated(agent.agentVersion, serverAgentVersion) ? (
                          <Badge variant="outline" className="border-amber-400 text-amber-600 dark:text-amber-400" title={`Server ships v${serverAgentVersion}`}>
                            v{agent.agentVersion} · outdated
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="font-mono">v{agent.agentVersion}</Badge>
                        )
                      )}
                      {(() => {
                        const last = (agent as any).lastHeartbeatAt;
                        if (!last || isNaN(new Date(last).getTime())) return null;
                        return (
                          <Badge variant="outline" className="flex items-center" title={formatDateTime(last)}>
                            <Activity className="w-3 h-3 mr-1" />
                            {relTime(new Date(last).getTime())}
                          </Badge>
                        );
                      })()}
                      {(agent as any).cloudMetadata?.cloud && (
                        <Badge
                          variant="outline"
                          className="flex items-center font-mono"
                          title={[
                            `Cloud: ${(agent as any).cloudMetadata.cloud}`,
                            (agent as any).cloudMetadata.instanceId && `Instance: ${(agent as any).cloudMetadata.instanceId}`,
                            (agent as any).cloudMetadata.region && `Region: ${(agent as any).cloudMetadata.region}`,
                            (agent as any).cloudMetadata.accountId && `Account: ${(agent as any).cloudMetadata.accountId}`,
                            (agent as any).cloudMetadata.projectId && `Project: ${(agent as any).cloudMetadata.projectId}`,
                            (agent as any).cloudMetadata.subscriptionId && `Subscription: ${(agent as any).cloudMetadata.subscriptionId}`,
                            (agent as any).cloudMetadata.iamRole && `Role: ${(agent as any).cloudMetadata.iamRole}`,
                            (agent as any).cloudMetadata.serviceAccount && `Service account: ${(agent as any).cloudMetadata.serviceAccount}`,
                          ].filter(Boolean).join("\n")}
                          data-testid={`badge-cloud-${agent.id}`}
                        >
                          <Cloud className="w-3 h-3 mr-1" />
                          {String((agent as any).cloudMetadata.cloud).toUpperCase()}
                          {(agent as any).cloudMetadata.region ? ` · ${(agent as any).cloudMetadata.region}` : ""}
                        </Badge>
                      )}
                    </div>
                  </div>
                </CardHeader>

                <CardContent className="space-y-4">
                  {agent.description && (
                    <p className="text-muted-foreground">{agent.description}</p>
                  )}

                  {!!getAgentConfig(agent).reported?.capabilities?.length && (
                    <div className="flex flex-wrap items-center gap-1">
                      <Label className="text-muted-foreground text-xs mr-1">Capabilities:</Label>
                      {getAgentConfig(agent).reported!.capabilities!.map((cap) => (
                        <Badge key={cap} variant="secondary" className="text-xs">{cap}</Badge>
                      ))}
                    </div>
                  )}

                  {(() => {
                    const h = (agent as any).lastHealth;
                    if (!h || (h.cpuPercent == null && h.ramPercent == null && h.diskPercent == null)) return null;
                    const metric = (label: string, val: number | null | undefined) =>
                      val == null ? null : (
                        <div className="flex-1 min-w-[90px]">
                          <div className="flex justify-between text-xs mb-0.5">
                            <span className="text-muted-foreground">{label}</span>
                            <span className="font-medium">{Math.round(val)}%</span>
                          </div>
                          <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                            <div
                              className={`h-full ${val >= 90 ? "bg-red-500" : val >= 75 ? "bg-amber-500" : "bg-green-500"}`}
                              style={{ width: `${Math.min(100, Math.max(0, val))}%` }}
                            />
                          </div>
                        </div>
                      );
                    return (
                      <div className="flex flex-wrap gap-4" title={h.reportedAt ? `Reported ${relTime(new Date(h.reportedAt).getTime())}` : undefined}>
                        {metric("CPU", h.cpuPercent)}
                        {metric("RAM", h.ramPercent)}
                        {metric("Disk", h.diskPercent)}
                      </div>
                    );
                  })()}

                  <div className="flex flex-wrap items-center gap-2">
                    <Label className="text-muted-foreground text-xs">Group:</Label>
                    {(agent as any).groupId && (
                      <Badge variant="secondary" className="text-xs">
                        {groups.find((g) => g.id === (agent as any).groupId)?.name ?? "assigned"}
                      </Badge>
                    )}
                    <Select
                      value={(agent as any).groupId ?? "__none__"}
                      onValueChange={(v) => onAssignGroup(agent.id, v === "__none__" ? null : v)}
                    >
                      <SelectTrigger className="h-7 w-56 text-xs" data-testid={`select-group-${agent.id}`}>
                        <SelectValue placeholder="No group" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="__none__">No group (own config only)</SelectItem>
                        {groups.map((g) => (
                          <SelectItem key={g.id} value={g.id}>{g.name}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    {(agent as any).groupId && (
                      <span className="text-xs text-muted-foreground">effective config = group template ⊕ this agent's overrides</span>
                    )}
                  </div>

                  <div className="grid grid-cols-2 gap-4 text-sm">
                    {agent.hostname && (
                      <div>
                        <Label className="text-muted-foreground">Hostname</Label>
                        <p className="font-medium">{agent.hostname}</p>
                      </div>
                    )}
                    {agent.operatingSystem && (
                      <div>
                        <Label className="text-muted-foreground">OS</Label>
                        <p className="font-medium">{agent.operatingSystem}</p>
                      </div>
                    )}
                    {agent.lastIpAddress && (
                      <div>
                        <Label className="text-muted-foreground">Last IP</Label>
                        <p className="font-medium">{agent.lastIpAddress}</p>
                      </div>
                    )}
                    <div>
                      <Label className="text-muted-foreground">Created</Label>
                      <p className="font-medium">{formatDate(agent.createdAt, 'Unknown')}</p>
                    </div>
                    {(agent as any).cloudMetadata?.instanceId && (
                      <div>
                        <Label className="text-muted-foreground">Cloud instance</Label>
                        <p className="font-medium font-mono text-xs break-all">{(agent as any).cloudMetadata.instanceId}</p>
                      </div>
                    )}
                    {((agent as any).cloudMetadata?.iamRole || (agent as any).cloudMetadata?.serviceAccount) && (
                      <div>
                        <Label className="text-muted-foreground">Cloud identity (role)</Label>
                        <p className="font-medium font-mono text-xs break-all">{(agent as any).cloudMetadata.iamRole || (agent as any).cloudMetadata.serviceAccount}</p>
                      </div>
                    )}
                  </div>

                  <div className="border rounded-lg p-4 bg-muted/50">
                    <div className="flex items-center justify-between mb-2">
                      <Label className="text-sm font-medium">API Key</Label>
                      <div className="flex items-center space-x-2">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => onToggleApiKey(agent.id)}
                        >
                          {apiKeyVisible ? (
                            <EyeOff className="w-4 h-4" />
                          ) : (
                            <Eye className="w-4 h-4" />
                          )}
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-label={`Copy API key for agent ${agent.id}`}
                          onClick={() => onCopyApiKey(agent.apiKey ?? "", "API Key")}
                        >
                          <Copy className="w-4 h-4" />
                        </Button>
                      </div>
                    </div>
                    <code className="text-xs bg-background p-2 rounded block">
                      {apiKeyVisible ? agent.apiKey : '•'.repeat(20)}
                    </code>
                  </div>

                  {agent.type === 'fluentbit' && (
                    <div className="border rounded-lg p-4 bg-blue-50 dark:bg-blue-950">
                      <Label className="text-sm font-medium mb-2 block">Fluent Bit Configuration</Label>
                      <code className="text-xs bg-background p-3 rounded block whitespace-pre">
  {`[OUTPUT]
      Name        http
      Match       *
      Host        your-exsiem-host.com
      Port        443
      URI         /api/agents/logs
      Format      json
      Header      Authorization Bearer ${apiKeyVisible ? agent.apiKey : 'YOUR_API_KEY'}
      tls         on
      tls.verify  on`}
                      </code>
                    </div>
                  )}

                  {agent.type === 'opentelemetry' && (
                    <div className="border rounded-lg p-4 bg-blue-50 dark:bg-blue-950">
                      <Label className="text-sm font-medium mb-2 block">OpenTelemetry Collector Configuration</Label>
                      <code className="text-xs bg-background p-3 rounded block whitespace-pre overflow-x-auto">
  {`receivers:
  filelog:
    include: [ /var/log/*.log ]

exporters:
  otlphttp/exsiem:
    logs_endpoint: https://your-exsiem-host.com/api/agents/logs
    encoding: json
    headers:
      Authorization: "Bearer ${apiKeyVisible ? agent.apiKey : 'YOUR_API_KEY'}"
    tls:
      insecure: false

service:
  pipelines:
    logs:
      receivers: [ filelog ]
      exporters: [ otlphttp/exsiem ]`}
                      </code>
                      <p className="text-xs text-muted-foreground mt-2">
                        Ships logs to ExSIEM as OTLP/JSON — they're auto-parsed by the OpenTelemetry log parser.
                      </p>
                    </div>
                  )}

                  <div className="flex items-center justify-between pt-4 border-t">
                    <div className="flex items-center space-x-2">
                      <Button variant="outline" size="sm" onClick={() => onInstall(agent)}>
                        <Download className="w-4 h-4 mr-2" />
                        Install
                      </Button>
                      <Button variant="outline" size="sm" onClick={() => onConfigure(agent)}>
                        <Settings2 className="w-4 h-4 mr-2" />
                        Configure
                      </Button>
                      {/* A live query is only collected by an endpoint whose
                          query worker is armed, and the capability is off by
                          default — offering it otherwise queues a request
                          nothing will ever answer, under a toast promising a
                          reply on the next poll (B56-AGENT-002). */}
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => onLiveQuery(agent)}
                        disabled={agent.liveQueryEnabled === false}
                        data-testid={`button-live-query-${agent.id}`}
                        title={
                          agent.liveQueryEnabled === false
                            ? "Live query is not enabled on this agent — turn on \"Enable live query\" in Configure, then wait for its next heartbeat"
                            : undefined
                        }
                      >
                        <Activity className="w-4 h-4 mr-2" />
                        View Activity
                      </Button>
                      {agent.liveQueryEnabled === false && (
                        <span className="text-xs text-muted-foreground self-center">
                          Live query disabled
                        </span>
                      )}
                      {getAgentConfig(agent).reported?.capabilities?.includes("active-response") && agent.status === 'active' && (
                        <>
                          <Button
                            variant="outline"
                            size="sm"
                            className="border-red-300 text-red-600 hover:text-red-700 dark:border-red-800 dark:text-red-400"
                            onClick={() => onResponse(agent)}
                            data-testid={`button-response-${agent.id}`}
                          >
                            <Zap className="w-4 h-4 mr-2" />
                            Response
                          </Button>
                          <Button variant="ghost" size="sm" onClick={() => onHistory(agent)}>
                            History
                          </Button>
                        </>
                      )}
                      {getAgentConfig(agent).reported?.capabilities?.includes("live-query") && agent.status === 'active' && (
                        <Button
                          variant="outline"
                          size="sm"
                          className="border-blue-300 text-blue-600 hover:text-blue-700 dark:border-blue-800 dark:text-blue-400"
                          onClick={() => onLiveQuery(agent)}
                          data-testid={`button-livequery-${agent.id}`}
                        >
                          <Search className="w-4 h-4 mr-2" />
                          Live Query
                        </Button>
                      )}
                    </div>

                    {agent.status === 'active' && (
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={() => { if (confirm(`Revoke access for agent "${agent.hostname ?? agent.id}"? Its API key is revoked and it can no longer send logs. This cannot be undone.`)) onRevoke(agent.id); }}
                        disabled={revokePending}
                        data-testid={`button-revoke-${agent.id}`}
                      >
                        <Trash2 className="w-4 h-4 mr-2" />
                        Revoke Access
                      </Button>
                    )}
                  </div>
                </CardContent>
              </Card>
  );
});