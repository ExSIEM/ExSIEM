import { useEffect } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Link, useLocation } from "wouter";
import { useAuth } from "@/hooks/useAuth";
import { useToast } from "@/hooks/use-toast";
import { apiJson, queryClient } from "@/lib/queryClient";
import { copyText } from "@/lib/copyText";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { RoleGuard } from "@/components/RoleGuard";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Database,
  Download,
  RefreshCw,
  ArrowLeft,
  HardDrive,
  Cloud,
  Clock,
  FileJson,
  FileSpreadsheet,
  Shield,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Loader2,
  ShieldAlert,
  Copy,
} from "lucide-react";

interface StorageInfo {
  storageBackend: string;
  backupDir: string;
  // Storage readiness computed by the server BEFORE a backup is attempted
  // (B54-OPS-004). Optional so an older server that doesn't send them leaves
  // the page in its previous (unblocked) behaviour rather than blocking on
  // `undefined`.
  backupDirReady?: boolean;
  backupDirConfigured?: boolean;
  backupDirProblem?: string | null;
  backupDirRemediation?: string | null;
  backupCount: number;
  totalBackupSize: number;
  // The server sends lastBackup as an object (or null), not a bare timestamp.
  lastBackup: { id?: string; timestamp?: string; status?: string; totalRecords?: number; sizeBytes?: number } | null;
  publicDir: string;
  privateDir: string;
}

interface BackupMetadata {
  id: string;
  timestamp: string;
  tables: string[];
  totalRecords: number;
  sizeBytes: number;
  status: "completed" | "running" | "failed";
  storagePath: string;
  error?: string;
  createdBy: string;
  // Additive truncation surfacing (item #235): a row-capped backup completes
  // with status "completed" but truncated=true + per-table detail.
  truncated?: boolean;
  truncatedTables?: {
    table: string;
    rowsKept: number;
    rowsTotal: number | null;
    rowsDropped: number | null;
    reason: string;
  }[];
}

const EXPORTABLE_TABLES = [
  "users",
  "offenses",
  "alerts",
  "correlation_rules",
  "ioc_entries",
  "soar_playbooks",
  "compliance_reports",
  "login_events",
  "security_audit_events",
  "integration_connectors",
];

function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

function formatTimestamp(ts: string | null): string {
  if (!ts) return "Never";
  const d = new Date(ts);
  return isNaN(d.getTime()) ? "—" : d.toLocaleString();
}

function getTableIcon(table: string) {
  switch (table) {
    case "users":
    case "login_events":
      return Shield;
    case "offenses":
    case "alerts":
    case "security_audit_events":
      return AlertTriangle;
    case "correlation_rules":
    case "soar_playbooks":
      return Database;
    default:
      return HardDrive;
  }
}

const handleDownload = (url: string, filename: string) => {
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  } catch {
    // Download link generation failed silently — no toast available at module level
  }
};

export default function BackupDashboard() {
  const { user } = useAuth();
  const { toast } = useToast();
  const [, navigate] = useLocation();

  // Auth is enforced globally in App.tsx; the old `if (!user) → "/"` effect fired
  // during the auth-loading window (user briefly undefined) and bounced the page.

  const {
    data: storageInfo,
    isLoading: storageLoading,
  } = useQuery<StorageInfo>({
    queryKey: ["/api/storage-info"],
  });

  const {
    data: backups,
    isLoading: backupsLoading,
    isError: backupsError,
  } = useQuery<BackupMetadata[]>({
    queryKey: ["/api/backups"],
  });

  const createBackupMutation = useMutation({
    mutationFn: async () => {
      const backup = await apiJson<BackupMetadata>("/api/backups", "POST");
      // B54-OPS-007. A backup that did not complete must never reach the
      // success path. The server now answers 422 for it (so apiJson throws
      // before we get here), but the confirmation an operator reads during a
      // recovery-control action is too important to rest on the transport
      // status alone: the service records preflight failure as a persisted
      // metadata row — status "failed", zero bytes, nothing on disk — and any
      // caller that only distinguishes 2xx from non-2xx will announce that
      // record as a backup. Judge the artifact, not the envelope.
      if (!backup || backup.status !== "completed") {
        throw new Error(
          backup?.error ||
            `Backup did not complete (status: ${backup?.status ?? "unknown"}). No recovery artifact was written.`,
        );
      }
      return backup;
    },
    onSuccess: (backup) => {
      queryClient.invalidateQueries({ queryKey: ["/api/backups"] });
      queryClient.invalidateQueries({ queryKey: ["/api/storage-info"] });
      toast(
        backup?.truncated
          ? {
              title: "Backup Created — PARTIAL",
              description: `Completed with ${formatBytes(backup.sizeBytes)} written, but rows were withheld at the per-table cap (${(backup.truncatedTables ?? []).map((t) => t.table).join(", ")}). This backup is incomplete.`,
            }
          : {
              title: "Backup Created",
              description: `Completed — ${formatBytes(backup.sizeBytes)}, ${backup.totalRecords.toLocaleString()} records written.`,
            },
      );
    },
    onError: (error: any) => {
      // Refresh both surfaces on failure too: the failed row belongs in the
      // history table where the operator is now looking, and the storage card
      // carries the readiness state that most likely explains the failure.
      queryClient.invalidateQueries({ queryKey: ["/api/backups"] });
      queryClient.invalidateQueries({ queryKey: ["/api/storage-info"] });
      toast({ title: "Backup Failed", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  // Recovery readiness. `false` only when the server actively reported the
  // destination unusable — an older server (or a load still in flight) leaves
  // this undefined and the action stays enabled.
  const storageBlocked = storageInfo?.backupDirReady === false;

  const sortedBackups = backups
    ? [...backups].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
    : [];

  const isLoading = storageLoading || backupsLoading;

  if (backupsError) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 flex items-center justify-center">
        <div className="text-center text-red-500">
          <AlertTriangle className="h-8 w-8 mx-auto mb-4" />
          <p>Failed to load backups.</p>
        </div>
      </div>
    );
  }

  if (isLoading) {
    return (
      <div className="min-h-screen bg-gray-50 dark:bg-gray-950 flex items-center justify-center">
        <div className="text-center">
          <Loader2 className="h-8 w-8 animate-spin text-primary mx-auto mb-4" />
          <p className="text-gray-500 dark:text-gray-400">Loading backup dashboard...</p>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="admin" fallback="page">
    <div className="min-h-screen bg-gray-50 dark:bg-gray-950">
      <div className="border-b border-gray-200 dark:border-gray-800 bg-white dark:bg-gray-900/80 backdrop-blur">
        <div className="container mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Button
              variant="ghost"
              size="sm"
              className="text-gray-600 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white"
              onClick={() => navigate("/")}
            >
              <ArrowLeft className="h-4 w-4 mr-2" />
              Back
            </Button>
            <Database className="h-6 w-6 text-primary" />
            <h1 className="text-xl font-bold text-gray-900 dark:text-white">
              Backup & Recovery Dashboard
            </h1>
          </div>
          <Button
            onClick={() => createBackupMutation.mutate()}
            // Blocked destinations disable the action rather than letting the
            // operator discover the problem by pressing it (B54-OPS-004).
            disabled={createBackupMutation.isPending || storageBlocked}
            title={storageBlocked ? "Backup storage requires configuration — see the readiness card below" : undefined}
            data-testid="create-backup"
          >
            {createBackupMutation.isPending ? (
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
            ) : (
              <Database className="h-4 w-4 mr-2" />
            )}
            Create Backup
          </Button>
        </div>
      </div>

      <main className="container mx-auto px-6 py-6 space-y-6">
        {/*
          Recovery readiness (B54-OPS-004). The dashboard used to present the
          default backup path as if it were provisioned and offer Create Backup
          beside it; on a from-source install nothing creates
          /var/lib/exsiem/backups for the service user, so the first indication
          that recovery was never configured was a failed backup at the moment
          it was needed. State it up front, with the exact command to run.
        */}
        {storageBlocked && (
          <Card className="border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/40" data-testid="backup-readiness-blocked">
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-red-700 dark:text-red-300 text-base">
                <ShieldAlert className="h-5 w-5" />
                Recovery readiness: blocked — backup storage requires configuration
              </CardTitle>
              <CardDescription className="text-red-700/80 dark:text-red-300/80">
                {storageInfo?.backupDirProblem ||
                  `Backups cannot be written to ${storageInfo?.backupDir ?? "the configured destination"}.`}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {storageInfo?.backupDirRemediation && (
                <div className="flex items-start gap-2">
                  <code className="flex-1 rounded bg-gray-900 text-gray-100 text-xs px-3 py-2 overflow-x-auto whitespace-pre-wrap break-all">
                    {storageInfo.backupDirRemediation}
                  </code>
                  <Button
                    variant="outline"
                    size="sm"
                    data-testid="copy-backup-remediation"
                    onClick={async () => {
                      const copied = await copyText(storageInfo.backupDirRemediation as string);
                      toast(
                        copied
                          ? { title: "Command copied" }
                          : { title: "Copy failed", description: "Select the command and copy it manually.", variant: "destructive" },
                      );
                    }}
                  >
                    <Copy className="h-4 w-4 mr-1" />
                    Copy
                  </Button>
                </div>
              )}
              <p className="text-xs text-red-700/80 dark:text-red-300/80">
                {storageInfo?.backupDirConfigured
                  ? "BACKUP_DIR is set explicitly — point it at a directory the ExSIEM service user can write, or fix that directory's ownership."
                  : "BACKUP_DIR is unset, so the built-in default is in use. Set BACKUP_DIR in .env (see .env.example) to choose a destination the ExSIEM service user owns."}{" "}
                Creating a backup is disabled until the destination is writable.
              </p>
            </CardContent>
          </Card>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2 flex flex-row items-center justify-between space-y-0">
              <CardTitle className="text-sm font-medium text-gray-500 dark:text-gray-400">
                Backup Storage
              </CardTitle>
              <Cloud className="h-5 w-5 text-blue-500" />
            </CardHeader>
            <CardContent>
              <div className="text-lg font-semibold text-gray-900 dark:text-white truncate">
                {storageInfo?.backupDir || "Not configured"}
              </div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">
                {storageInfo?.storageBackend === 'cloud' ? 'Cloud Storage' : 'Local Filesystem'}
                {storageBlocked
                  ? " — not writable"
                  : storageInfo?.backupDirReady === true
                    ? " — writable"
                    : ""}
              </p>
            </CardContent>
          </Card>

          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2 flex flex-row items-center justify-between space-y-0">
              <CardTitle className="text-sm font-medium text-gray-500 dark:text-gray-400">
                Total Backups
              </CardTitle>
              <HardDrive className="h-5 w-5 text-green-500" />
            </CardHeader>
            <CardContent>
              <div className="text-3xl font-bold text-gray-900 dark:text-white">
                {storageInfo?.backupCount ?? 0}
              </div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Backup files</p>
            </CardContent>
          </Card>

          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2 flex flex-row items-center justify-between space-y-0">
              <CardTitle className="text-sm font-medium text-gray-500 dark:text-gray-400">
                Total Backup Size
              </CardTitle>
              <Database className="h-5 w-5 text-purple-500" />
            </CardHeader>
            <CardContent>
              <div className="text-3xl font-bold text-gray-900 dark:text-white">
                {formatBytes(storageInfo?.totalBackupSize ?? 0)}
              </div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Storage used</p>
            </CardContent>
          </Card>

          <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
            <CardHeader className="pb-2 flex flex-row items-center justify-between space-y-0">
              <CardTitle className="text-sm font-medium text-gray-500 dark:text-gray-400">
                Last Backup
              </CardTitle>
              <Clock className="h-5 w-5 text-orange-500" />
            </CardHeader>
            <CardContent>
              <div className="text-lg font-semibold text-gray-900 dark:text-white">
                {formatTimestamp(storageInfo?.lastBackup?.timestamp ?? null)}
              </div>
              <p className="text-xs text-gray-500 dark:text-gray-400 mt-1">Most recent</p>
            </CardContent>
          </Card>
        </div>

        <Card className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
          <CardHeader>
            <CardTitle className="text-gray-900 dark:text-white flex items-center gap-2">
              <HardDrive className="h-5 w-5 text-primary" />
              Backup History
            </CardTitle>
            <CardDescription className="text-gray-500 dark:text-gray-400">
              All backup operations sorted by most recent
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow className="border-gray-200 dark:border-gray-800 hover:bg-transparent">
                  <TableHead className="text-gray-500 dark:text-gray-400">Backup ID</TableHead>
                  <TableHead className="text-gray-500 dark:text-gray-400">Timestamp</TableHead>
                  <TableHead className="text-gray-500 dark:text-gray-400">Tables</TableHead>
                  <TableHead className="text-gray-500 dark:text-gray-400">Records</TableHead>
                  <TableHead className="text-gray-500 dark:text-gray-400">Size</TableHead>
                  <TableHead className="text-gray-500 dark:text-gray-400">Status</TableHead>
                  <TableHead className="text-gray-500 dark:text-gray-400">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sortedBackups.length > 0 ? (
                  sortedBackups.map((backup) => (
                    <TableRow
                      key={backup.id}
                      className="border-gray-200 dark:border-gray-800 hover:bg-gray-50 dark:hover:bg-gray-800/50"
                    >
                      <TableCell className="text-gray-700 dark:text-gray-300 font-mono text-sm">
                        {backup.id.substring(0, 8)}...
                      </TableCell>
                      <TableCell className="text-gray-700 dark:text-gray-300">
                        {formatTimestamp(backup.timestamp)}
                      </TableCell>
                      <TableCell className="text-gray-700 dark:text-gray-300">
                        {backup.tables?.length ?? 0}
                      </TableCell>
                      <TableCell className="text-gray-700 dark:text-gray-300">
                        {backup.totalRecords?.toLocaleString() ?? 0}
                      </TableCell>
                      <TableCell className="text-gray-700 dark:text-gray-300">
                        {formatBytes(backup.sizeBytes ?? 0)}
                      </TableCell>
                      <TableCell>
                        {backup.status === "completed" && backup.truncated && (
                          // A row-capped backup is NOT a complete backup — show it
                          // as Partial (amber) so the operator never mistakes it
                          // for a full snapshot. Tooltip lists the cut tables.
                          <Badge
                            className="bg-amber-100 text-amber-700 dark:bg-amber-500/20 dark:text-amber-400 border-amber-200 dark:border-amber-500/30"
                            title={(backup.truncatedTables ?? [])
                              .map((t) => `${t.table}: kept ${t.rowsKept.toLocaleString()} rows${t.rowsDropped != null ? `, dropped ${t.rowsDropped.toLocaleString()}` : ""} (${t.reason})`)
                              .join("\n")}
                          >
                            <AlertTriangle className="h-3 w-3 mr-1" />
                            Partial
                          </Badge>
                        )}
                        {backup.status === "completed" && !backup.truncated && (
                          <Badge className="bg-green-100 text-green-700 dark:bg-green-500/20 dark:text-green-400 border-green-200 dark:border-green-500/30">
                            <CheckCircle className="h-3 w-3 mr-1" />
                            Completed
                          </Badge>
                        )}
                        {backup.status === "running" && (
                          <Badge className="bg-yellow-100 text-yellow-700 dark:bg-yellow-500/20 dark:text-yellow-400 border-yellow-200 dark:border-yellow-500/30">
                            <RefreshCw className="h-3 w-3 mr-1 animate-spin" />
                            Running
                          </Badge>
                        )}
                        {backup.status === "failed" && (
                          <div className="space-y-1">
                            <Badge className="bg-red-100 text-red-700 dark:bg-red-500/20 dark:text-red-400 border-red-200 dark:border-red-500/30">
                              <XCircle className="h-3 w-3 mr-1" />
                              Failed
                            </Badge>
                            {/* The reason, not just the state. A "Failed" badge
                                alone sends the operator back to the server logs
                                for what the record already knows — usually the
                                destination and the permission that stopped it. */}
                            {backup.error && (
                              <p
                                className="text-xs text-red-600 dark:text-red-400 max-w-md break-words"
                                title={backup.error}
                                data-testid="backup-failure-reason"
                              >
                                {backup.error}
                              </p>
                            )}
                          </div>
                        )}
                      </TableCell>
                      <TableCell>
                        {backup.status === "completed" && (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-primary hover:text-primary/80"
                            onClick={() =>
                              handleDownload(
                                `/api/backups/${backup.id}/download`,
                                `backup-${backup.id}.json`
                              )
                            }
                          >
                            <Download className="h-4 w-4 mr-1" />
                            Download
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))
                ) : (
                  <TableRow className="border-gray-200 dark:border-gray-800">
                    <TableCell colSpan={7} className="text-center text-gray-500 dark:text-gray-400 py-8">
                      No backups found. Create your first backup to get started.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <div>
          <div className="flex items-center gap-2 mb-4">
            <FileJson className="h-5 w-5 text-primary" />
            <h2 className="text-lg font-semibold text-gray-900 dark:text-white">Data Export</h2>
            <span className="text-sm text-gray-500 dark:text-gray-400">Export individual tables as JSON or CSV</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
            {EXPORTABLE_TABLES.map((table) => {
              const Icon = getTableIcon(table);
              const displayName = table.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
              return (
                <Card key={table} className="bg-white dark:bg-gray-900 border-gray-200 dark:border-gray-800">
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm font-medium text-gray-900 dark:text-white flex items-center gap-2">
                      <Icon className="h-4 w-4 text-primary" />
                      {displayName}
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="flex gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        className="flex-1 text-xs"
                        onClick={() =>
                          handleDownload(
                            `/api/exports/${table}?format=json`,
                            `${table}.json`
                          )
                        }
                      >
                        <FileJson className="h-3 w-3 mr-1" />
                        JSON
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="flex-1 text-xs"
                        onClick={() =>
                          handleDownload(
                            `/api/exports/${table}?format=csv`,
                            `${table}.csv`
                          )
                        }
                      >
                        <FileSpreadsheet className="h-3 w-3 mr-1" />
                        CSV
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </div>
      </main>
    </div>
    </RoleGuard>
  );
}
