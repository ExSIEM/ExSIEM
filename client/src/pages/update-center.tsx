import { useState, useEffect, useRef } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { formatTime } from "@/lib/clock";
import { useRole } from "@/hooks/useRole";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Collapsible,
  CollapsibleTrigger,
  CollapsibleContent,
} from "@/components/ui/collapsible";
import {
  Package,
  CheckCircle,
  AlertCircle,
  RefreshCw,
  Terminal,
  Download,
  Server,
  ChevronDown,
  Copy,
  Loader2,
  XCircle,
} from "lucide-react";
import { apiJson, tenantHeaders } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { useToast } from "@/hooks/use-toast";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";

// ─── Types ────────────────────────────────────────────────────────────────────

interface UpdateStatus {
  currentVersion: string;
  latestVersion: string | null;
  updateAvailable: boolean;
  releaseNotes: string | null;
  releaseUrl: string | null;
  checkedAt: string;
  channel: "stable" | "unknown";
  /** From the server: how to take an available update, or why no release was checked. */
  note?: string;
}

interface VersionInfo {
  version: string;
  mode: string;
  nodeCount?: number;
}

interface UpdateStarted {
  started: boolean;
}

type UpdateMode = "single" | "cluster";

// ─── Helpers ──────────────────────────────────────────────────────────────────

function relativeTime(dateStr: string): string {
  const d = new Date(dateStr);
  if (isNaN(d.getTime())) return "—";
  const diff = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diff < 60) return `${diff} seconds ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)} minutes ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} hours ago`;
  return `${Math.floor(diff / 86400)} days ago`;
}

// Bound the live update-log terminal buffer. It renders every line unvirtualized
// and smooth-scrolls on each change, so an unbounded append during a long/chatty
// cluster update froze the tab. 2000 lines is ample scrollback for an update run.
const MAX_UPDATE_LOG_LINES = 2000;

const nowHHMMSS = (): string => formatTime(Date.now());

function lineColor(line: string): string {
  const lower = line.toLowerCase();
  if (lower.includes("error") || lower.includes("failed")) return "text-red-400";
  if (lower.includes("warning") || lower.includes("warn")) return "text-yellow-400";
  return "text-green-400";
}

// ─── Release Notes Modal ──────────────────────────────────────────────────────

function ReleaseNotesModal({
  notes,
  version,
  onClose,
}: {
  notes: string;
  version: string;
  onClose: () => void;
}) {
  const lines = notes.split("\n").filter((l) => l.trim() !== "");

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60">
      <div className="bg-popover border border-border rounded-xl shadow-2xl w-full max-w-lg mx-4 max-h-[80vh] flex flex-col">
        <div className="flex items-center justify-between px-6 py-4 border-b border-border">
          <h2 className="text-lg font-semibold text-foreground flex items-center gap-2">
            <Package className="w-5 h-5 text-blue-400" />
            What's new in {version}
          </h2>
          <button
            onClick={onClose}
            className="text-muted-foreground hover:text-foreground transition-colors text-xl leading-none"
            aria-label="Close"
          >
            ×
          </button>
        </div>
        <div className="overflow-y-auto px-6 py-4 space-y-2 flex-1">
          {lines.map((line, i) => {
            if (line.startsWith("# ")) {
              return (
                <h3 key={i} className="text-base font-bold text-foreground mt-3 first:mt-0">
                  {line.slice(2)}
                </h3>
              );
            }
            if (line.startsWith("## ")) {
              return (
                <h4 key={i} className="text-sm font-semibold text-foreground mt-2">
                  {line.slice(3)}
                </h4>
              );
            }
            if (line.startsWith("- ") || line.startsWith("* ")) {
              return (
                <p key={i} className="text-sm text-foreground/80 flex gap-2">
                  <span className="text-blue-400 shrink-0">•</span>
                  <span>{line.slice(2)}</span>
                </p>
              );
            }
            return (
              <p key={i} className="text-sm text-foreground/80">
                {line}
              </p>
            );
          })}
        </div>
        <div className="px-6 py-4 border-t border-border flex justify-end">
          <Button
            variant="outline"
            size="sm"
            onClick={onClose}
            
          >
            Close
          </Button>
        </div>
      </div>
    </div>
  );
}

// ─── Update Mode Choice Modal ─────────────────────────────────────────────────

function UpdateChoiceModal({
  onSingle,
  onCluster,
  onClose,
}: {
  onSingle: () => void;
  onCluster: () => void;
  onClose: () => void;
}) {
  const [choice, setChoice] = useState<UpdateMode>("cluster");

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60">
      <div className="bg-popover border border-border rounded-xl shadow-2xl w-full max-w-md mx-4">
        <div className="flex items-center justify-between px-6 py-4 border-b border-border">
          <h2 className="text-lg font-semibold text-foreground flex items-center gap-2">
            <Download className="w-5 h-5 text-blue-400" />
            How would you like to update?
          </h2>
          <button
            onClick={onClose}
            className="text-muted-foreground hover:text-foreground transition-colors text-xl leading-none"
            aria-label="Close"
          >
            ×
          </button>
        </div>
        <div className="px-6 py-4 space-y-3">
          {/* Single node option */}
          <label
            className={`flex items-start gap-3 rounded-lg border p-4 cursor-pointer transition-colors ${
              choice === "single"
                ? "border-blue-500/60 bg-blue-500/10"
                : "border-border bg-muted/40 hover:border-muted-foreground/50"
            }`}
          >
            <input
              type="radio"
              name="updateMode"
              value="single"
              checked={choice === "single"}
              onChange={() => setChoice("single")}
              className="mt-0.5 accent-blue-500"
            />
            <div>
              <p className="text-sm font-medium text-foreground">Update this Manager only</p>
              <p className="text-xs text-muted-foreground mt-0.5">
                Other nodes continue running the current version.
              </p>
            </div>
          </label>

          {/* Cluster option */}
          <label
            className={`flex items-start gap-3 rounded-lg border p-4 cursor-pointer transition-colors ${
              choice === "cluster"
                ? "border-blue-500/60 bg-blue-500/10"
                : "border-border bg-muted/40 hover:border-muted-foreground/50"
            }`}
          >
            <input
              type="radio"
              name="updateMode"
              value="cluster"
              checked={choice === "cluster"}
              onChange={() => setChoice("cluster")}
              className="mt-0.5 accent-blue-500"
            />
            <div>
              <p className="text-sm font-medium text-foreground flex items-center gap-1.5">
                Update entire cluster
                <span className="text-xs bg-green-500/20 text-green-300 border border-green-500/30 px-1.5 py-0.5 rounded-full font-normal">
                  recommended
                </span>
              </p>
              <p className="text-xs text-muted-foreground mt-0.5">
                DB nodes → Ingest nodes → Manager. ~2-5 minutes, zero log loss.
              </p>
            </div>
          </label>
        </div>
        <div className="px-6 py-4 border-t border-border flex justify-end gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={onClose}
            
          >
            Cancel
          </Button>
          <Button
            size="sm"
            onClick={choice === "cluster" ? onCluster : onSingle}
            className="bg-blue-600 hover:bg-blue-700 text-zinc-50"
          >
            Start Update
          </Button>
        </div>
      </div>
    </div>
  );
}

// ─── Copy Button ──────────────────────────────────────────────────────────────

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const { toast } = useToast();

  const handleCopy = async () => {
    try {
      if (!(await copyText(text))) throw new Error("copy failed");
      setCopied(true);
      toast({ title: "Copied to clipboard" });
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast({ title: "Failed to copy", variant: "destructive" });
    }
  };

  return (
    <button
      onClick={handleCopy}
      className="text-muted-foreground hover:text-foreground/80 transition-colors"
      aria-label="Copy"
    >
      {copied ? (
        <CheckCircle className="w-4 h-4 text-green-400" />
      ) : (
        <Copy className="w-4 h-4" />
      )}
    </button>
  );
}

// ─── Code Block ───────────────────────────────────────────────────────────────

function CodeBlock({ code }: { code: string }) {
  return (
    <div className="relative group rounded-lg bg-sidebar border border-sidebar-border px-4 py-3">
      <div className="absolute top-2.5 right-2.5 opacity-0 group-hover:opacity-100 transition-opacity">
        <CopyButton text={code} />
      </div>
      <pre className="font-mono text-sm text-green-300 whitespace-pre-wrap break-all pr-6">{code}</pre>
    </div>
  );
}

// ─── Node Status Row ──────────────────────────────────────────────────────────

function NodeStatusRow({
  name,
  status,
}: {
  name: string;
  status: string;
}) {
  let icon: React.ReactNode;
  let statusColor = "text-muted-foreground";

  if (status === "done" || status === "Done") {
    icon = <CheckCircle className="w-4 h-4 text-green-400" />;
    statusColor = "text-green-400";
  } else if (status === "updating" || status === "Updating") {
    icon = <Loader2 className="w-4 h-4 text-blue-400 animate-spin" />;
    statusColor = "text-blue-400";
  } else if (status === "error" || status === "Error" || status === "failed") {
    icon = <XCircle className="w-4 h-4 text-red-400" />;
    statusColor = "text-red-400";
  } else {
    icon = <span className="w-4 h-4 flex items-center justify-center text-muted-foreground">○</span>;
    statusColor = "text-muted-foreground";
  }

  return (
    <div className="flex items-center justify-between text-sm py-1.5 border-b border-border last:border-0">
      <span className="text-foreground/80 font-mono text-xs">{name}</span>
      <span className={`flex items-center gap-1.5 text-xs font-medium ${statusColor}`}>
        {icon}
        {status}
      </span>
    </div>
  );
}

// ─── Main Page ────────────────────────────────────────────────────────────────

/** `embedded` — rendered as a tab of a combined screen (components/layout/TabbedScreen.tsx): no page header of its own. */
export default function UpdateCenter({ embedded = false }: { embedded?: boolean } = {}) {
  const { toast } = useToast();

  // ── Modal state ──────────────────────────────────────────────────────────
  const [showReleaseNotes, setShowReleaseNotes] = useState(false);
  const [showChoiceModal, setShowChoiceModal] = useState(false);

  // ── Update state ─────────────────────────────────────────────────────────
  const [isUpdating, setIsUpdating] = useState(false);
  const [updateLog, setUpdateLog] = useState<string[]>([]);
  const [updateDone, setUpdateDone] = useState<{
    success: boolean;
    error?: string;
  } | null>(null);
  const [nodeStatuses, setNodeStatuses] = useState<Record<string, string>>({});
  const [countdown, setCountdown] = useState<number | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);

  const logEndRef = useRef<HTMLDivElement>(null);

  // The update log and the live update stream are the PLATFORM's installer
  // output — paths, remotes, build output for the shared SIEM — and the server
  // serves both to superadmins only, like the update trigger itself. Read the
  // role here so a tenant admin never opens a request the server will refuse:
  // a 403 on an EventSource is an onerror the browser would otherwise retry.
  const { isSuperAdmin } = useRole();

  // ── Data fetching ─────────────────────────────────────────────────────────
  const {
    data: updateStatus,
    isLoading: statusLoading,
    isError: statusError,
    refetch: refetchStatus,
  } = useQuery<UpdateStatus>({
    queryKey: ["/api/system/update-status"],
    queryFn: () => apiJson<UpdateStatus>("/api/system/update-status"),
    refetchInterval: 5 * 60 * 1000,
  });

  const { data: versionInfo, isLoading: versionLoading } = useQuery<VersionInfo>({
    queryKey: ["/api/system/version"],
    queryFn: () => apiJson<VersionInfo>("/api/system/version"),
  });

  const { data: historyData } = useQuery<string>({
    queryKey: ["/api/system/update/history"],
    queryFn: async () => {
      // Raw on purpose: a missing history file is an empty panel, not an error.
      const res = await fetch("/api/system/update/history", { credentials: "include", headers: tenantHeaders() });
      if (!res.ok) return "";
      // The endpoint returns JSON `{ log: "line1\nline2\n..." }`, not text/plain.
      // Reading it with res.text() yielded the JSON-escaped blob (newlines as the
      // literal two chars `\n`), so the panel showed `{"log":"...\n..."}` on one
      // line and the empty-state check never triggered. Unwrap the log field.
      const json = await res.json().catch(() => ({ log: "" }));
      return typeof json?.log === "string" ? json.log : "";
    },
    enabled: historyOpen && isSuperAdmin,
  });

  // ── Mutations ─────────────────────────────────────────────────────────────
  const singleUpdateMutation = useMutation<UpdateStarted>({
    mutationFn: () => apiJson<UpdateStarted>("/api/system/update", "POST"),
    onSuccess: () => {
      setIsUpdating(true);
      setUpdateLog([]);
      setUpdateDone(null);
      setNodeStatuses({});
      toast({ title: "Update started", description: "Updating this node..." });
    },
    onError: (err: any) => {
      toast({
        title: "Failed to start update",
        description: err?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const clusterUpdateMutation = useMutation<UpdateStarted>({
    mutationFn: () => apiJson<UpdateStarted>("/api/system/cluster-update", "POST"),
    onSuccess: () => {
      setIsUpdating(true);
      setUpdateLog([]);
      setUpdateDone(null);
      setNodeStatuses({});
      toast({ title: "Cluster update started", description: "Rolling update in progress..." });
    },
    onError: (err: any) => {
      toast({
        title: "Failed to start cluster update",
        description: err?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  // ── SSE connection ────────────────────────────────────────────────────────
  useEffect(() => {
    // isUpdating is only ever set by a successful (superadmin-only) trigger, so
    // the role check is belt-and-braces; it keeps the stream from being opened
    // by anyone the server would answer with a 403.
    if (!isUpdating || !isSuperAdmin) return;

    if (typeof EventSource === "undefined") {
      setUpdateLog(["[SSE not supported] Please use the CLI to check update progress."]);
      return;
    }

    const es = new EventSource("/api/system/update/stream");

    es.onmessage = (e: MessageEvent) => {
      const raw: string = e.data;

      // Try JSON done message
      try {
        const parsed = JSON.parse(raw) as { done?: boolean; success?: boolean; error?: string };
        if (parsed.done) {
          setUpdateDone({ success: !!parsed.success, error: parsed.error });
          setIsUpdating(false);
          es.close();
          return;
        }
      } catch {
        // not JSON, treat as log line
      }

      // Check for node status pattern: [NODE:<name>:<status>]
      const nodeMatch = raw.match(/\[NODE:([^:]+):([^\]]+)\]/);
      if (nodeMatch) {
        const [, nodeName, nodeStatus] = nodeMatch;
        setNodeStatuses((prev) => ({ ...prev, [nodeName]: nodeStatus }));
      }

      const timestamp = nowHHMMSS();
      // Cap the live buffer: this terminal renders every line unvirtualized and
      // smooth-scrolls on each change, so a long/chatty cluster update (thousands
      // of lines) grew the array + DOM without bound and froze the tab. Keep the
      // last MAX_UPDATE_LOG_LINES, matching the slice(-N) convention used across
      // the live client (use-websocket slice(-49), live-logs slice(-maxLogs)).
      setUpdateLog((prev) => [...prev, `[${timestamp}] ${raw}`].slice(-MAX_UPDATE_LOG_LINES));
    };

    es.onerror = () => {
      const timestamp = nowHHMMSS();
      setUpdateLog((prev) => [
        ...prev,
        `[${timestamp}] Connection to update stream lost.`,
      ].slice(-MAX_UPDATE_LOG_LINES));
      // Close, never let the browser auto-reconnect: a refused stream (403)
      // would otherwise be reopened in a loop for as long as the page is up.
      es.close();
    };

    return () => es.close();
  }, [isUpdating, isSuperAdmin]);

  // ── Auto-scroll ───────────────────────────────────────────────────────────
  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [updateLog]);

  // ── Countdown after success ───────────────────────────────────────────────
  useEffect(() => {
    if (updateDone?.success) {
      setCountdown(8);
    }
  }, [updateDone]);

  useEffect(() => {
    if (countdown === null) return;
    if (countdown <= 0) {
      window.location.reload();
      return;
    }
    const timer = setTimeout(() => setCountdown((c) => (c !== null ? c - 1 : null)), 1000);
    return () => clearTimeout(timer);
  }, [countdown]);

  // ── Handlers ──────────────────────────────────────────────────────────────
  const handleUpdateNow = () => {
    if (versionInfo?.mode === "manager") {
      setShowChoiceModal(true);
    } else {
      singleUpdateMutation.mutate();
    }
  };

  const handleSingleUpdate = () => {
    setShowChoiceModal(false);
    singleUpdateMutation.mutate();
  };

  const handleClusterUpdate = () => {
    setShowChoiceModal(false);
    clusterUpdateMutation.mutate();
  };

  const isClusterUpdate = Object.keys(nodeStatuses).length > 0;
  const isMutating =
    singleUpdateMutation.isPending || clusterUpdateMutation.isPending;

  // ── Render ────────────────────────────────────────────────────────────────
  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="flex flex-col h-screen">
      {!embedded && <SIEMNavigation title="About ExSIEM" />}

      {/* Modals */}
      {showReleaseNotes &&
        updateStatus?.releaseNotes &&
        updateStatus.latestVersion && (
          <ReleaseNotesModal
            notes={updateStatus.releaseNotes}
            version={`v${updateStatus.latestVersion}`}
            onClose={() => setShowReleaseNotes(false)}
          />
        )}

      {showChoiceModal && (
        <UpdateChoiceModal
          onSingle={handleSingleUpdate}
          onCluster={handleClusterUpdate}
          onClose={() => setShowChoiceModal(false)}
        />
      )}

      <div className="flex-1 overflow-auto p-6">
        <PageContainer className="max-w-4xl">

          {/* ── About Header ─────────────────────────────────────────── */}
          <div className="flex items-center gap-4 pb-2 border-b border-border">
            <div className="p-3 bg-blue-500/10 rounded-xl border border-blue-500/20">
              <Package className="w-8 h-8 text-blue-400" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-foreground">ExSIEM</h1>
              <p className="text-sm text-muted-foreground">Security Information and Event Management Platform</p>
              <p className="text-xs text-muted-foreground mt-0.5">Free, open-source — disrupting the SIEM market</p>
            </div>
          </div>

          {/* ── Section 1: Version Status Card ──────────────────────── */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base font-semibold text-foreground flex items-center gap-2">
                <Package className="w-5 h-5 text-blue-400" />
                Version Status
              </CardTitle>
            </CardHeader>
            <CardContent>
              {statusLoading || versionLoading ? (
                <div className="space-y-3">
                  <Skeleton className="h-10 w-40" />
                  <Skeleton className="h-4 w-56" />
                  <Skeleton className="h-4 w-48" />
                </div>
              ) : statusError ? (
                <div className="flex flex-col items-center gap-3 py-4">
                  <p className="text-sm text-red-400">Failed to load update status.</p>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => refetchStatus()}
                    
                  >
                    <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
                    Retry
                  </Button>
                </div>
              ) : (
                <div className="space-y-4">
                  {/* Version + mode row */}
                  <div className="flex flex-wrap items-center gap-3">
                    <div className="flex items-center gap-2">
                      <Package className="w-6 h-6 text-blue-400" />
                      <span className="text-3xl font-bold text-foreground tracking-tight">
                        v{updateStatus?.currentVersion ?? versionInfo?.version ?? "—"}
                      </span>
                    </div>

                    {versionInfo?.mode && (
                      <Badge className="bg-blue-500/20 text-blue-300 border-blue-500/30 border capitalize">
                        {versionInfo.mode}
                      </Badge>
                    )}

                    {versionInfo?.mode === "manager" && versionInfo.nodeCount !== undefined && (
                      <Badge className="bg-muted text-foreground/80 border-border border">
                        <Server className="w-3 h-3 mr-1" />
                        {versionInfo.nodeCount} node{versionInfo.nodeCount !== 1 ? "s" : ""}
                      </Badge>
                    )}

                    {updateStatus?.channel === "stable" && (
                      <Badge className="bg-green-500/20 text-green-300 border-green-500/30 border text-xs">
                        stable
                      </Badge>
                    )}
                  </div>

                  {/* Last checked */}
                  <div className="flex items-center gap-3 flex-wrap">
                    <p className="text-xs text-muted-foreground">
                      Last checked:{" "}
                      <span className="text-muted-foreground">
                        {updateStatus ? relativeTime(updateStatus.checkedAt) : "—"}
                      </span>
                    </p>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => refetchStatus()}
                      className="h-7 text-xs"
                    >
                      <RefreshCw className="w-3 h-3 mr-1" />
                      Check Now
                    </Button>
                  </div>

                  {/* Update available / up to date */}
                  {updateStatus?.updateAvailable ? (
                    <div className="flex flex-col gap-3">
                      <div className="flex items-center gap-2">
                        <span className="relative flex h-2.5 w-2.5">
                          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75" />
                          <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-green-500" />
                        </span>
                        <span className="text-sm font-semibold text-green-400">
                          Update Available: v{updateStatus.latestVersion}
                        </span>
                      </div>

                      <div className="flex flex-wrap gap-2">
                        {updateStatus.releaseNotes && (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => setShowReleaseNotes(true)}
                            
                          >
                            <Package className="w-3.5 h-3.5 mr-1.5" />
                            What's new
                          </Button>
                        )}
                        <Button
                          size="sm"
                          onClick={handleUpdateNow}
                          disabled={isUpdating || isMutating}
                          className="bg-blue-600 hover:bg-blue-700 text-zinc-50"
                        >
                          {isMutating ? (
                            <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                          ) : (
                            <Download className="w-3.5 h-3.5 mr-1.5" />
                          )}
                          Update Now
                        </Button>
                      </div>
                      {/* How to take the update (Update Now, or --source on a host without GitHub). */}
                      {updateStatus.note && (
                        <p className="text-xs text-muted-foreground" data-testid="text-update-how">{updateStatus.note}</p>
                      )}
                    </div>
                  ) : updateStatus?.note ? (
                    // No release was checked — say why and how to update,
                    // rather than "latest" about a check that never ran.
                    <p className="text-sm text-muted-foreground" data-testid="text-update-note">{updateStatus.note}</p>
                  ) : !updateStatus?.latestVersion ? (
                    <p className="text-sm text-muted-foreground" data-testid="text-update-unchecked">
                      Could not check for a newer version (no network, or EXSIEM_OFFLINE is set).
                    </p>
                  ) : (
                    <div className="flex items-center gap-2 text-sm text-green-400">
                      <CheckCircle className="w-4 h-4" />
                      You are on the latest version
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          {/* ── Section 2: Update Mode Selector (manager + update available) ── */}
          {updateStatus?.updateAvailable &&
            versionInfo?.mode === "manager" &&
            !isUpdating &&
            !updateDone && (
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base font-semibold text-foreground flex items-center gap-2">
                    <Server className="w-5 h-5 text-purple-400" />
                    Update Mode
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <p className="text-sm text-muted-foreground">
                    How would you like to update?
                  </p>
                  <div className="space-y-2">
                    <div className="flex items-start gap-3 rounded-lg border border-border bg-muted/40 p-4">
                      <span className="mt-0.5 w-4 h-4 rounded-full border-2 border-muted-foreground/50 shrink-0" />
                      <div>
                        <p className="text-sm font-medium text-foreground">Update this Manager only</p>
                        <p className="text-xs text-muted-foreground mt-0.5">
                          Other nodes continue running the current version.
                        </p>
                      </div>
                    </div>
                    <div className="flex items-start gap-3 rounded-lg border border-blue-500/50 bg-blue-500/10 p-4">
                      <span className="mt-0.5 w-4 h-4 rounded-full border-2 border-blue-500 bg-blue-500 shrink-0 flex items-center justify-center">
                        <span className="w-2 h-2 rounded-full bg-current" />
                      </span>
                      <div>
                        <p className="text-sm font-medium text-foreground flex items-center gap-1.5">
                          Update entire cluster
                          <span className="text-xs bg-green-500/20 text-green-300 border border-green-500/30 px-1.5 py-0.5 rounded-full font-normal">
                            recommended
                          </span>
                        </p>
                        <p className="text-xs text-muted-foreground mt-0.5">
                          DB nodes → Ingest nodes → Manager. ~2-5 minutes, zero log loss.
                        </p>
                      </div>
                    </div>
                  </div>
                  <Button
                    size="sm"
                    onClick={handleUpdateNow}
                    disabled={isUpdating || isMutating}
                    className="bg-blue-600 hover:bg-blue-700 text-zinc-50"
                  >
                    {isMutating ? (
                      <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                    ) : (
                      <Download className="w-3.5 h-3.5 mr-1.5" />
                    )}
                    Start Update
                  </Button>
                </CardContent>
              </Card>
            )}

          {/* ── Section 3: Live Update Progress ─────────────────────── */}
          {(isUpdating || updateDone) && (
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base font-semibold text-foreground flex items-center gap-2">
                  <Terminal className="w-5 h-5 text-green-400" />
                  Update Progress
                  {isUpdating && (
                    <Loader2 className="w-4 h-4 animate-spin text-blue-400 ml-1" />
                  )}
                  {updateDone?.success && (
                    <CheckCircle className="w-4 h-4 text-green-400 ml-1" />
                  )}
                  {updateDone && !updateDone.success && (
                    <XCircle className="w-4 h-4 text-red-400 ml-1" />
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {/* Done banners */}
                {updateDone?.success && (
                  <div className="flex items-center gap-2 px-4 py-3 rounded-lg bg-green-500/10 border border-green-500/30 text-green-400 text-sm font-medium">
                    <CheckCircle className="w-4 h-4 shrink-0" />
                    Update complete! Reconnecting
                    {countdown !== null ? ` in ${countdown}s...` : "..."}
                  </div>
                )}
                {updateDone && !updateDone.success && (
                  <div className="flex flex-col gap-1 px-4 py-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-sm">
                    <div className="flex items-center gap-2 font-medium">
                      <AlertCircle className="w-4 h-4 shrink-0" />
                      Update failed — Rollback triggered automatically
                    </div>
                    {updateDone.error && (
                      <p className="text-xs text-red-300 ml-6">{updateDone.error}</p>
                    )}
                  </div>
                )}

                {/* Per-node statuses (cluster update) */}
                {isClusterUpdate && (
                  <div className="rounded-lg border border-border bg-muted/60 px-4 py-2">
                    <p className="text-xs text-muted-foreground font-medium uppercase tracking-wider mb-2">
                      Node Status
                    </p>
                    {Object.entries(nodeStatuses).map(([name, status]) => (
                      <NodeStatusRow key={name} name={name} status={status} />
                    ))}
                  </div>
                )}

                {/* SSE not supported notice */}
                {typeof EventSource === "undefined" && (
                  <div className="flex items-center gap-2 px-4 py-3 rounded-lg bg-yellow-500/10 border border-yellow-500/30 text-yellow-400 text-sm">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    Your browser does not support live streaming. Please use the CLI to
                    monitor progress: <code className="font-mono ml-1">exsiem-update</code>
                  </div>
                )}

                {/* Terminal log */}
                <div className="bg-sidebar text-sidebar-foreground rounded-lg p-4 h-80 overflow-y-auto font-mono text-sm">
                  {updateLog.length === 0 ? (
                    <span className="text-sidebar-foreground/50 italic">Waiting for output...</span>
                  ) : (
                    updateLog.map((line, i) => (
                      <div key={i} className={lineColor(line)}>
                        {line}
                      </div>
                    ))
                  )}
                  <div ref={logEndRef} />
                </div>
              </CardContent>
            </Card>
          )}

          {/* ── Section 4: Update History ────────────────────────────── */}
          <Card>
            <Collapsible open={historyOpen} onOpenChange={setHistoryOpen}>
              <CollapsibleTrigger asChild>
                <CardHeader className="pb-3 cursor-pointer hover:bg-muted/50 transition-colors rounded-t-xl">
                  <CardTitle className="text-base font-semibold text-foreground flex items-center gap-2">
                    <Download className="w-5 h-5 text-muted-foreground" />
                    Update History
                    <ChevronDown
                      className={`w-4 h-4 text-muted-foreground ml-auto transition-transform ${
                        historyOpen ? "rotate-180" : ""
                      }`}
                    />
                  </CardTitle>
                </CardHeader>
              </CollapsibleTrigger>
              <CollapsibleContent>
                <CardContent className="pt-0">
                  {!isSuperAdmin ? (
                    <p className="text-sm text-muted-foreground py-4" data-testid="text-update-history-superadmin-only">
                      The update log is the platform's installer output and is visible to superadmins only.
                    </p>
                  ) : historyData === undefined && historyOpen ? (
                    <div className="flex items-center gap-2 text-muted-foreground text-sm py-4">
                      <Loader2 className="w-4 h-4 animate-spin" />
                      Loading history...
                    </div>
                  ) : !historyData ? (
                    <p className="text-sm text-muted-foreground py-4">No update history yet.</p>
                  ) : (
                    <div className="bg-sidebar rounded-lg p-4 max-h-64 overflow-y-auto font-mono text-xs text-sidebar-foreground/80">
                      {historyData
                        .split("\n")
                        .slice(-100)
                        .map((line, i) => (
                          <div key={i} className={lineColor(line) || "text-muted-foreground"}>
                            {line}
                          </div>
                        ))}
                    </div>
                  )}
                </CardContent>
              </CollapsibleContent>
            </Collapsible>
          </Card>

          {/* ── Section 5: Manual Update Instructions ───────────────── */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base font-semibold text-foreground flex items-center gap-2">
                <Terminal className="w-5 h-5 text-muted-foreground" />
                Manual Update Instructions
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div>
                <p className="text-xs text-muted-foreground font-medium uppercase tracking-wider mb-2">
                  Single node
                </p>
                <CodeBlock code="exsiem-update" />
              </div>

              <div>
                <p className="text-xs text-muted-foreground font-medium uppercase tracking-wider mb-2">
                  Via Docker
                </p>
                <CodeBlock code="docker compose pull && docker compose up -d" />
              </div>

              <div>
                <p className="text-xs text-muted-foreground font-medium uppercase tracking-wider mb-2">
                  Rollback
                </p>
                <CodeBlock code="exsiem-rollback" />
              </div>
            </CardContent>
          </Card>

        </PageContainer>
      </div>
    </div>
    </RoleGuard>
  );
}
