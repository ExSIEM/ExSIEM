import { useEffect } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Link, useLocation } from "wouter";
import { useAuth } from "@/hooks/useAuth";
import { useToast } from "@/hooks/use-toast";
import { apiJson, queryClient } from "@/lib/queryClient";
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
} from "lucide-react";

interface StorageInfo {
  storageBackend: string;
  backupDir: string;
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
    mutationFn: () => apiJson<BackupMetadata>("/api/backups", "POST"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/backups"] });
      queryClient.invalidateQueries({ queryKey: ["/api/storage-info"] });
      toast({ title: "Backup Created", description: "A new backup has been initiated successfully." });
    },
    onError: (error: any) => {
      toast({ title: "Backup Failed", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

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
            disabled={createBackupMutation.isPending}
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
                          <Badge className="bg-red-100 text-red-700 dark:bg-red-500/20 dark:text-red-400 border-red-200 dark:border-red-500/30">
                            <XCircle className="h-3 w-3 mr-1" />
                            Failed
                          </Badge>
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
