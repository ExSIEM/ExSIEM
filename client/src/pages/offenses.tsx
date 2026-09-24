import { useState, useEffect, useMemo, useRef, useCallback } from "react";
import { RoleGuard } from "@/components/RoleGuard";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Slider } from "@/components/ui/slider";
import { Checkbox } from "@/components/ui/checkbox";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import { copyText } from "@/lib/copyText";
import { useWebSocket } from "@/hooks/use-websocket";
import { apiJson, apiRequest, apiUpload } from "@/lib/queryClient";
import { coalesce } from "@/lib/coalesce";
import { 
  AlertTriangle, 
  ArrowLeft, 
  Plus, 
  Search, 
  Filter, 
  Users, 
  Clock, 
  FileText, 
  ExternalLink,
  Shield,
  Target,
  Network,
  Activity,
  Database,
  Eye,
  Download,
  Link2,
  Trash2,
  Edit,
  CheckCircle,
  XCircle,
  AlertCircle,
  Pencil,
  Brain,
  Loader2,
  RefreshCw,
  GitBranch,
  TrendingUp,
  DollarSign,
  Paperclip,
  Image,
  File,
  Upload,
  X,
  UserPlus,
  ListChecks
} from "lucide-react";
import { Link, useSearch, useLocation } from "wouter";
import { useAuth } from "@/hooks/useAuth";
import { ShortcutsDialog, type Shortcut } from "@/components/ShortcutsDialog";
import { decodeQueueState, encodeQueueState, syncQueueUrl, OFFENSE_QUEUE_SPEC } from "@/lib/queueUrlState";
import SIEMNavigation from "@/components/SIEMNavigation";
import { PageContainer } from "@/components/layout/PageContainer";
import { IpReputationBadge } from "@/components/IpReputationBadge";
import { OffenseKillChain } from "@/components/OffenseKillChain";

interface Offense {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  category: string;
  source: string;
  assignedTo?: string;
  riskScore: number;
  impactAssessment?: string;
  responseActions?: string[];
  iocCount: number;
  logCount: number;
  artifactCount: number;
  relatedOffenses?: string[];
  mispTags?: string[];
  tenantId?: string;
  createdBy?: string;
  firstSeen: string;
  lastUpdated: string;
  resolvedAt?: string;
  createdAt: string;
}

interface OffenseArtifact {
  id: string;
  offenseId: string;
  artifactType: string;
  value: string;
  description?: string;
  source: string;
  confidence: number;
  isMalicious: boolean;
  threatIntelMatch: boolean;
  metadata?: any;
  firstSeen: string;
  lastSeen: string;
  createdAt: string;
}

interface LogEntry {
  id: string;
  timestamp: string;
  source: string;
  level: string;
  message: string;
  category: string;
  threatScore?: number;
  iocs?: string[];
}

interface OffenseNote {
  id: string;
  offenseId: string;
  authorId: string;
  title: string;
  content: string;
  noteType: 'investigation' | 'analysis' | 'evidence' | 'action_taken' | 'decision' | 'communication' | 'technical' | 'general';
  priority: 'low' | 'medium' | 'high' | 'critical';
  tags: string[];
  aiAccessible: boolean;
  createdAt: string;
  updatedAt?: string;
  editedBy?: string;
}

interface NoteAttachment {
  id: string;
  noteId: string;
  offenseId: string;
  filename: string;
  originalName: string;
  mimeType: string;
  fileSize: number;
  storagePath: string;
  description?: string;
  fileType: 'screenshot' | 'document' | 'image' | 'log' | 'pcap' | 'evidence' | 'report' | 'other';
  uploadedBy: string;
  tenantId: string;
  createdAt: string;
}

// ══════════════════════════════════════════════════════════════════════════════
// UNIFIED TIMELINE — Single pane of glass for offense investigation
// Pulls alerts, BLADE anomalies, IOC matches, and related logs into one view
// ══════════════════════════════════════════════════════════════════════════════

function UnifiedTimeline({ offenseId }: { offenseId: string }) {
  const [pivotEntity, setPivotEntity] = useState<{ type: string; value: string } | null>(null);
  const { data, isLoading, isError } = useQuery<any>({
    queryKey: ["/api/offenses", offenseId, "timeline"],
    queryFn: async () => {
      const res = await apiRequest(`/api/offenses/${offenseId}/timeline`, "GET");
      return res.json();
    },
    enabled: !!offenseId,
    refetchInterval: 30000,
    retry: 1,
  });

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
      </div>
    );
  }

  if (isError) {
    return (
      <div className="text-center py-8 space-y-2">
        <AlertTriangle className="h-6 w-6 text-red-400 mx-auto" />
        <p className="text-sm text-muted-foreground">Failed to load timeline. Please refresh.</p>
      </div>
    );
  }

  const timeline = data?.timeline || [];
  const summary = data?.summary || {};

  const typeIcon = (type: string) => {
    switch (type) {
      case "alert": return <AlertTriangle className="h-4 w-4 text-red-500" />;
      case "anomaly": return <Activity className="h-4 w-4 text-purple-500" />;
      case "ioc_match": return <Shield className="h-4 w-4 text-orange-500" />;
      case "log": return <FileText className="h-4 w-4 text-blue-500" />;
      default: return <Clock className="h-4 w-4 text-muted-foreground" />;
    }
  };

  const typeLabel = (type: string) => {
    switch (type) {
      case "alert": return "Alert";
      case "anomaly": return "BLADE";
      case "ioc_match": return "IOC";
      case "log": return "Log";
      default: return type;
    }
  };

  const severityColor = (sev: string) => {
    switch (sev) {
      case "critical": return "bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200";
      case "high": return "bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200";
      case "medium": return "bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200";
      default: return "bg-muted text-foreground/80";
    }
  };

  return (
    <div className="space-y-4">
      {/* Summary bar */}
      {summary.totalEvents > 0 && (
        <div className="flex items-center gap-4 text-sm text-muted-foreground border-b pb-3">
          <span className="font-medium text-foreground">{summary.totalEvents} events</span>
          {summary.alerts > 0 && <span className="flex items-center gap-1"><AlertTriangle className="h-3 w-3 text-red-500" />{summary.alerts} alerts</span>}
          {summary.anomalies > 0 && <span className="flex items-center gap-1"><Activity className="h-3 w-3 text-purple-500" />{summary.anomalies} anomalies</span>}
          {summary.iocMatches > 0 && <span className="flex items-center gap-1"><Shield className="h-3 w-3 text-orange-500" />{summary.iocMatches} IOC matches</span>}
          {summary.logs > 0 && <span className="flex items-center gap-1"><FileText className="h-3 w-3 text-blue-500" />{summary.logs} logs</span>}
          {summary.entities?.ips?.length > 0 && (
            <span className="ml-auto font-mono text-xs">{summary.entities.ips.join(", ")}</span>
          )}
        </div>
      )}

      {/* Timeline */}
      {timeline.length === 0 ? (
        <div className="text-center py-8 text-muted-foreground">
          <Clock className="h-8 w-8 mx-auto mb-2 opacity-50" />
          <p>No correlated events found for this offense.</p>
          <p className="text-xs mt-1">Events appear here as alerts, BLADE anomalies, IOC matches, and logs are linked to this offense's entities.</p>
        </div>
      ) : (
        <div className="space-y-1 max-h-[500px] overflow-y-auto">
          {timeline.map((event: any, i: number) => (
            <div key={`${event.type}-${event.id}-${i}`} className="flex items-start gap-3 p-2.5 rounded hover:bg-muted/50 border-l-2 border-transparent hover:border-l-2 hover:border-blue-400 transition-colors">
              <div className="mt-0.5 shrink-0">{typeIcon(event.type)}</div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-0.5">
                  <Badge variant="outline" className={`text-[10px] px-1.5 py-0 ${severityColor(event.severity)}`}>
                    {event.severity}
                  </Badge>
                  <Badge variant="secondary" className="text-[10px] px-1.5 py-0">
                    {typeLabel(event.type)}
                  </Badge>
                  {event.mitreTactic && (
                    <span className="text-[10px] text-muted-foreground">{event.mitreTactic}</span>
                  )}
                  <span className="text-[10px] text-muted-foreground ml-auto shrink-0">
                    {event.timestamp && !isNaN(new Date(event.timestamp).getTime()) ? new Date(event.timestamp).toLocaleString() : "—"}
                  </span>
                </div>
                <p className="text-sm font-medium truncate">{event.title}</p>
                {event.description && (
                  <p className="text-xs text-muted-foreground line-clamp-2 mt-0.5">{event.description}</p>
                )}
                {event.sourceIp && (
                  <div className="flex items-center gap-1 mt-0.5" onClick={(e) => e.stopPropagation()}>
                    <IpReputationBadge ip={event.sourceIp} />
                    <button
                      onClick={(e) => { e.stopPropagation(); setPivotEntity({ type: "ip", value: event.sourceIp }); }}
                      className="text-[10px] font-mono text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
                      data-testid={`pivot-${event.sourceIp}`}
                    >
                      pivot
                    </button>
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
      {pivotEntity && (
        <EntityDossierDialog
          entity={pivotEntity}
          onClose={() => setPivotEntity(null)}
        />
      )}
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// ENTITY DOSSIER DIALOG — Click an IP, see everything about it
// ══════════════════════════════════════════════════════════════════════════════
function EntityDossierDialog({ entity, onClose }: { entity: { type: string; value: string }; onClose: () => void }) {
  const { data: dossier, isLoading, isError } = useQuery<any>({
    queryKey: [`/api/entities/${entity.type}/${entity.value}/dossier`],
    queryFn: async () => {
      const res = await apiRequest(`/api/entities/${entity.type}/${entity.value}/dossier`, "GET");
      return res.json();
    },
    retry: 1,
  });

  const verdictColor = (v: string) => {
    switch (v) {
      case "HIGH RISK": return "bg-red-500 text-foreground";
      case "SUSPICIOUS": return "bg-orange-500 text-foreground";
      case "LOW RISK": return "bg-yellow-500 text-yellow-950";
      case "CLEAN": return "bg-green-500 text-foreground";
      default: return "bg-gray-500 text-foreground";
    }
  };

  return (
    <Dialog open={true} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Network className="h-5 w-5" />
            Entity Dossier: <code className="font-mono text-base">{entity.value}</code>
          </DialogTitle>
        </DialogHeader>

        {isLoading ? (
          <div className="flex justify-center py-12">
            <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
          </div>
        ) : isError ? (
          <div className="text-center py-8 space-y-2">
            <AlertTriangle className="h-8 w-8 text-red-400 mx-auto" />
            <p className="text-muted-foreground">Failed to load entity data. Please try again.</p>
          </div>
        ) : !dossier ? (
          <p className="text-muted-foreground text-center py-8">No data found.</p>
        ) : (
          <div className="space-y-4">
            {/* Verdict header */}
            <div className="flex items-center justify-between p-4 rounded border">
              <div>
                <p className="text-xs text-muted-foreground">Verdict</p>
                <Badge className={`text-base ${verdictColor(dossier.verdict)}`}>{dossier.verdict}</Badge>
              </div>
              <div className="text-right">
                <p className="text-xs text-muted-foreground">Risk Score</p>
                <p className="text-3xl font-bold">{dossier.riskScore || 0}<span className="text-sm text-muted-foreground">/100</span></p>
              </div>
            </div>

            {/* Threat Intel */}
            {dossier.threatIntel?.matched && (
              <Card className="border-red-500/40 bg-red-50/30 dark:bg-red-900/10">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm flex items-center gap-2">
                    <Shield className="h-4 w-4 text-red-500" /> Threat Intelligence Match
                  </CardTitle>
                </CardHeader>
                <CardContent className="text-xs space-y-1">
                  {(dossier.threatIntel.entries ?? []).map((e: any, i: number) => (
                    <div key={`ti-${e.source ?? i}-${e.threatLevel}`} className="flex items-center gap-2">
                      <Badge variant="outline" className="text-[10px]">{e.threatLevel}</Badge>
                      <span className="font-medium">{e.source}</span>
                      <span className="text-muted-foreground">confidence {e.confidence}%</span>
                      {e.tags && e.tags.length > 0 && (
                        <span className="text-muted-foreground">tags: {e.tags.join(", ")}</span>
                      )}
                    </div>
                  ))}
                </CardContent>
              </Card>
            )}

            {/* Summary grid */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              {dossier.alerts && (
                <Card><CardContent className="p-3">
                  <p className="text-xs text-muted-foreground">Alerts</p>
                  <p className="text-2xl font-bold">{dossier.alerts.total}</p>
                  {dossier.alerts.bySeverity?.critical > 0 && (
                    <p className="text-xs text-red-500">{dossier.alerts.bySeverity.critical} critical</p>
                  )}
                </CardContent></Card>
              )}
              {dossier.offenses && (
                <Card><CardContent className="p-3">
                  <p className="text-xs text-muted-foreground">Offenses</p>
                  <p className="text-2xl font-bold">{dossier.offenses.total}</p>
                </CardContent></Card>
              )}
              {dossier.bladeAnomalies && (
                <Card><CardContent className="p-3">
                  <p className="text-xs text-muted-foreground">BLADE Anomalies</p>
                  <p className="text-2xl font-bold">{dossier.bladeAnomalies.total}</p>
                </CardContent></Card>
              )}
              {dossier.logVolume && (
                <Card><CardContent className="p-3">
                  <p className="text-xs text-muted-foreground">Logs (30d)</p>
                  <p className="text-2xl font-bold">{dossier.logVolume.total.toLocaleString()}</p>
                </CardContent></Card>
              )}
            </div>

            {/* Recent alerts */}
            {dossier.alerts?.recent?.length > 0 && (
              <div>
                <h3 className="text-sm font-semibold mb-2">Recent Alerts</h3>
                <div className="space-y-1 max-h-48 overflow-y-auto">
                  {(dossier.alerts.recent ?? []).map((a: any) => (
                    <div key={a.id} className="flex items-center gap-2 p-2 rounded hover:bg-muted text-xs">
                      <Badge variant="outline" className="text-[10px]">{a.severity}</Badge>
                      <span className="flex-1 truncate">{a.title}</span>
                      <span className="text-muted-foreground">{a.createdAt && !isNaN(new Date(a.createdAt).getTime()) ? new Date(a.createdAt).toLocaleString() : "—"}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* BLADE anomalies by tactic */}
            {dossier.bladeAnomalies?.byTactic && Object.keys(dossier.bladeAnomalies.byTactic).length > 0 && (
              <div>
                <h3 className="text-sm font-semibold mb-2">BLADE by MITRE Tactic</h3>
                <div className="flex flex-wrap gap-2">
                  {Object.entries(dossier.bladeAnomalies.byTactic).map(([tactic, count]: [string, any]) => (
                    <Badge key={tactic} variant="secondary" className="text-xs">
                      {tactic}: {count}
                    </Badge>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

// The case queue taught these; the offense queue answers the same ones. The
// help sheet is rendered from this list, and tests/offense-queue-keys.test.ts
// derives the keys the handler handles from its switch and demands they match.
const OFFENSE_QUEUE_SHORTCUTS: ReadonlyArray<Shortcut> = [
  ["j / ↓", "Move down the queue"],
  ["k / ↑", "Move up the queue"],
  ["Enter", "Open the offense under the cursor — its page, where a i r s t c u work"],
  ["a", "Assign the offense under the cursor to me"],
  ["i", "Acknowledge the offense under the cursor (mark investigating)"],
  ["x", "Select the offense under the cursor (for bulk actions)"],
  ["/", "Jump to search"],
  ["Esc", "Clear the cursor and the selection"],
  ["?", "This list"],
];

export default function OffensesPage() {
  const [selectedOffense, setSelectedOffense] = useState<Offense | null>(null);
  const [isDetailModalOpen, setIsDetailModalOpen] = useState(false);
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  // The view lives in the URL (see cases.tsx): read once on mount, written
  // on every change, replacing the history entry rather than pushing one.
  const searchString = useSearch();
  const [initialView] = useState(() => decodeQueueState(searchString, OFFENSE_QUEUE_SPEC));
  const [searchQuery, setSearchQuery] = useState(initialView.q);
  const [statusFilter, setStatusFilter] = useState(initialView.status);
  const [severityFilter, setSeverityFilter] = useState(initialView.severity);
  const [activeTab, setActiveTab] = useState("timeline");
  const [noteForm, setNoteForm] = useState<{
    title: string;
    content: string;
    noteType: 'investigation' | 'analysis' | 'evidence' | 'action_taken' | 'decision' | 'communication' | 'technical' | 'general';
    priority: 'low' | 'medium' | 'high' | 'critical';
    tags: string[];
    aiAccessible: boolean;
  }>({
    title: "",
    content: "",
    noteType: "general",
    priority: "medium",
    tags: [],
    aiAccessible: true,
  });
  const [isNoteDialogOpen, setIsNoteDialogOpen] = useState(false);
  const [editingNote, setEditingNote] = useState<OffenseNote | null>(null);
  const [aiSummary, setAiSummary] = useState<any>(null);
  const [aiSummaryType, setAiSummaryType] = useState<"remediation" | "investigation" | "threat_analysis">("remediation");
  const [isGeneratingAi, setIsGeneratingAi] = useState(false);
  const [expandedNoteId, setExpandedNoteId] = useState<string | null>(null);
  const [uploadingNoteId, setUploadingNoteId] = useState<string | null>(null);
  const [isArtifactDialogOpen, setIsArtifactDialogOpen] = useState(false);
  const [isLinkLogsDialogOpen, setIsLinkLogsDialogOpen] = useState(false);
  const [newArtifact, setNewArtifact] = useState({
    artifactType: "ip_address",
    value: "",
    description: "",
    confidence: 80,
    isMalicious: false,
  });
  const { toast } = useToast();
  const queryClient = useQueryClient();

  // ── Working more than one offense at a time ─────────────────────────────
  // /api/offenses/bulk/acknowledge, /bulk/close and /bulk/update have existed,
  // tenant-scoped and MTTR-correct, with NO client caller at all — the alerts
  // page got its bulk bar and this one never did. So a night of the same noisy
  // detector had to be worked one row at a time, or not at all, which is how a
  // queue stops being a queue.
  const [selectedOffenseIds, setSelectedOffenseIds] = useState<Set<string>>(new Set());
  // Which row the keyboard is on. -1 = nothing focused yet, so the first `j`
  // lands on the top of the queue.
  const [cursor, setCursor] = useState(-1);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const rowRefs = useRef<Array<HTMLDivElement | null>>([]);
  const searchRef = useRef<HTMLInputElement | null>(null);
  const [, setLocation] = useLocation();
  const { user } = useAuth();
  const myUserId: string | undefined = (user as any)?.id ?? (user as any)?.claims?.sub ?? undefined;
  const clearSelection = () => setSelectedOffenseIds(new Set());
  const toggleOffense = (id: string) => {
    setSelectedOffenseIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const { data: assignableUsers = [] as Array<{ id: string; firstName?: string | null; lastName?: string | null; email?: string | null }> } =
    useQuery<Array<{ id: string; firstName?: string | null; lastName?: string | null; email?: string | null }>>({
      queryKey: ["/api/users/assignable"],
      staleTime: 300_000,
    });

  const afterBulk = (verb: string) => (data: any) => {
    toast({
      title: `${verb} ${data?.updated ?? selectedOffenseIds.size} offense${(data?.updated ?? selectedOffenseIds.size) === 1 ? "" : "s"}`,
      // The server refuses to reopen what is already closed or a false
      // positive, so "selected" and "changed" can legitimately differ. Say the
      // number it actually changed rather than the number you clicked.
      description: (data?.updated ?? 0) < selectedOffenseIds.size
        ? `${selectedOffenseIds.size - (data?.updated ?? 0)} were already in a state this does not reopen.`
        : undefined,
    });
    clearSelection();
    void queryClient.invalidateQueries({ queryKey: ["/api/offenses"], exact: false });
    void queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"], exact: false });
  };
  const bulkFailed = (what: string) => (e: any) =>
    toast({ title: `Bulk ${what} failed`, description: e?.message || "Operation failed", variant: "destructive" });

  const bulkAcknowledge = useMutation({
    mutationFn: () => apiJson<any>("/api/offenses/bulk/acknowledge", "POST", { offenseIds: [...selectedOffenseIds] }),
    onSuccess: afterBulk("Acknowledged"), onError: bulkFailed("acknowledge"),
  });
  const bulkClose = useMutation({
    mutationFn: () => apiJson<any>("/api/offenses/bulk/close", "POST", { offenseIds: [...selectedOffenseIds] }),
    onSuccess: afterBulk("Closed"), onError: bulkFailed("close"),
  });
  const bulkAssign = useMutation({
    mutationFn: (assignedTo: string) =>
      apiJson<any>("/api/offenses/bulk/update", "POST", { offenseIds: [...selectedOffenseIds], assignedTo }),
    onSuccess: afterBulk("Assigned"), onError: bulkFailed("assign"),
  });
  const { subscribe } = useWebSocket();

  // Subscribe to real-time offense + attack chain events. Coalesced so an
  // event burst (correlation engine catching up, mass rule match) doesn't fire
  // a refetch + toast per event.
  useEffect(() => {
    const lastOffense = { current: null as any };
    const flushOffenses = coalesce((n) => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"] });
      const d = lastOffense.current;
      toast({
        title: n === 1 ? `New Offense: ${d?.title || "Offense"}` : `${n} new offenses`,
        description: n === 1 ? `Severity: ${d?.severity || "unknown"}` : undefined,
      });
    }, 3000);
    const lastChain = { current: null as any };
    const flushChains = coalesce((n) => {
      queryClient.invalidateQueries({ queryKey: ["/api/attack-paths"] });
      const d = lastChain.current;
      toast({
        title: n === 1 ? "Attack Chain Discovered" : `${n} attack chains discovered`,
        description: n === 1 ? `${d?.events || 0} events, root cause: ${d?.rootCause || "unknown"}` : undefined,
      });
    }, 3000);
    const unsubOffense = subscribe("offense_created", (data: any) => { lastOffense.current = data; flushOffenses(); });
    const unsubChain = subscribe("attack_chain_discovered", (data: any) => { lastChain.current = data; flushChains(); });
    return () => { unsubOffense(); unsubChain(); flushOffenses.cancel(); flushChains.cancel(); };
  }, [subscribe, queryClient, toast]);

  // New offense form state
  const [newOffense, setNewOffense] = useState({
    title: "",
    description: "",
    severity: "medium",
    category: "",
    source: "",
    impactAssessment: "",
  });

  // Server-side paginated + filtered offenses so a tenant with thousands of
  // active offenses pages through them instead of loading (and truncating at) a
  // single 500-row slice. Search/status/severity are applied server-side, so the
  // page controls and totals stay correct across the whole filtered set.
  const OFFENSES_PAGE_SIZE = 25;
  const [offensePage, setOffensePage] = useState(initialView.page);
  const [debouncedSearch, setDebouncedSearch] = useState(initialView.q);
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchQuery), 350);
    return () => clearTimeout(t);
  }, [searchQuery]);
  // Any filter change returns to the first page (otherwise you can land on an
  // out-of-range page with no rows).
  // A filter change starts at page one — but not the mount run, whose values
  // ARE the URL's, including the page Back just restored.
  const viewSeen = useRef(false);
  useEffect(() => {
    if (!viewSeen.current) { viewSeen.current = true; return; }
    setOffensePage(0);
  }, [debouncedSearch, statusFilter, severityFilter]);
  useEffect(() => {
    syncQueueUrl(encodeQueueState(
      { q: searchQuery, status: statusFilter, severity: severityFilter, page: offensePage },
      OFFENSE_QUEUE_SPEC,
    ));
  }, [searchQuery, statusFilter, severityFilter, offensePage]);

  const { data: offensesPage, isLoading, isError: offensesError } = useQuery<{ items: Offense[]; total: number }>({
    queryKey: ["/api/offenses", "page", statusFilter, severityFilter, debouncedSearch, offensePage],
    queryFn: async () => {
      const params = new URLSearchParams();
      // The offenses page is active-only; "all" means "all active statuses".
      params.set("status", statusFilter === "all" ? "active" : statusFilter);
      if (severityFilter !== "all") params.set("severity", severityFilter);
      if (debouncedSearch) params.set("search", debouncedSearch);
      params.set("limit", String(OFFENSES_PAGE_SIZE));
      params.set("offset", String(offensePage * OFFENSES_PAGE_SIZE));
      const res = await apiRequest(`/api/offenses?${params.toString()}`, "GET");
      const items = await res.json();
      const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
      return {
        items: Array.isArray(items) ? items : [],
        total: Number.isFinite(total) ? total : (Array.isArray(items) ? items.length : 0),
      };
    },
    refetchInterval: 30000,  // Auto-refresh every 30s
    placeholderData: (prev) => prev, // keep the current page visible while the next loads
  });
  const offenses = offensesPage?.items ?? [];
  const totalOffenses = offensesPage?.total ?? 0;
  const totalOffensePages = Math.max(1, Math.ceil(totalOffenses / OFFENSES_PAGE_SIZE));

  // Stat cards read server-computed counts so they're correct across ALL offenses,
  // not just the (capped) list page loaded for the table below.
  const { data: offenseCounts } = useQuery<{
    totalArtifacts?: number;
    byStatus?: { open: number; investigating: number; resolved: number; closed: number };
  }>({
    queryKey: ["/api/offenses/counts"],
    refetchInterval: 30000,
    retry: false,
  });

  const { data: offenseArtifacts = [], isError: artifactsError } = useQuery<OffenseArtifact[]>({
    queryKey: ["/api/offense-artifacts", selectedOffense?.id],
    queryFn: async () => {
      if (!selectedOffense?.id) return [];
      const response = await apiRequest(`/api/offense-artifacts?offenseId=${selectedOffense.id}`, "GET");
      return response.json();
    },
    enabled: !!selectedOffense?.id,
    retry: 1,
  });

  // Linked logs are paged: a noisy offense can link far more than one screenful,
  // and the previous read silently truncated with no way to reach the rest.
  const OFFENSE_LOGS_PAGE_SIZE = 50;
  const [offenseLogPage, setOffenseLogPage] = useState(0);
  useEffect(() => { setOffenseLogPage(0); }, [selectedOffense?.id]);

  const { data: offenseLogsResult } = useQuery<{ items: LogEntry[]; total: number }>({
    queryKey: ["/api/offenses/logs", selectedOffense?.id, offenseLogPage],
    queryFn: async () => {
      if (!selectedOffense?.id) return { items: [], total: 0 };
      const res = await apiRequest(
        `/api/offenses/${selectedOffense.id}/logs?limit=${OFFENSE_LOGS_PAGE_SIZE}&offset=${offenseLogPage * OFFENSE_LOGS_PAGE_SIZE}`,
        "GET",
      );
      const items = await res.json();
      const total = parseInt(res.headers.get("X-Total-Count") || "0", 10);
      return {
        items: Array.isArray(items) ? items : [],
        total: Number.isFinite(total) ? total : (Array.isArray(items) ? items.length : 0),
      };
    },
    enabled: !!selectedOffense?.id,
    placeholderData: (prev) => prev,
  });
  const offenseLogs = offenseLogsResult?.items ?? [];
  const totalOffenseLogs = offenseLogsResult?.total ?? 0;
  const totalOffenseLogPages = Math.max(1, Math.ceil(totalOffenseLogs / OFFENSE_LOGS_PAGE_SIZE));

  const { data: offenseNotes = [] } = useQuery<OffenseNote[]>({
    queryKey: ["/api/offenses", selectedOffense?.id, "notes"],
    queryFn: async () => {
      if (!selectedOffense?.id) return [];
      const response = await apiRequest(`/api/offenses/${selectedOffense.id}/notes`, "GET");
      return response.json();
    },
    enabled: !!selectedOffense?.id,
  });

  // Fetch attachments for all offense
  const { data: offenseAttachments = [] } = useQuery<NoteAttachment[]>({
    queryKey: ["/api/offenses", selectedOffense?.id, "attachments"],
    queryFn: async () => {
      if (!selectedOffense?.id) return [];
      const response = await apiRequest(`/api/offenses/${selectedOffense.id}/attachments`, "GET");
      return response.json();
    },
    enabled: !!selectedOffense?.id,
  });

  // Get attachments for a specific note
  const getAttachmentsForNote = (noteId: string): NoteAttachment[] => {
    return offenseAttachments.filter((att: NoteAttachment) => att.noteId === noteId);
  };

  const createOffenseMutation = useMutation({
    mutationFn: async (offenseData: any) => {
      return apiJson("/api/offenses", "POST", offenseData);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"] });
      queryClient.invalidateQueries({ queryKey: ["/api/system-status"] });
      queryClient.invalidateQueries({ queryKey: ["/api/dashboard-stats"] });
      setIsCreateModalOpen(false);
      setNewOffense({
        title: "",
        description: "",
        severity: "medium",
        category: "",
        source: "",
        impactAssessment: "",
      });
      toast({
        title: "Offense Created",
        description: "New offense has been created successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Create Offense",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const updateOffenseMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/offenses/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"] });
      queryClient.invalidateQueries({ queryKey: ["/api/system-status"] });
      queryClient.invalidateQueries({ queryKey: ["/api/dashboard-stats"] });
      toast({
        title: "Offense Updated",
        description: "Offense has been updated successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Update Offense",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const createNoteMutation = useMutation({
    mutationFn: async (noteData: any) => {
      const response = await apiRequest(`/api/offenses/${selectedOffense?.id}/notes`, 'POST', noteData);
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses", selectedOffense?.id, "notes"] });
      setIsNoteDialogOpen(false);
      setNoteForm({
        title: "",
        content: "",
        noteType: "general",
        priority: "medium",
        tags: [],
        aiAccessible: true,
      });
      toast({
        title: "Note Added",
        description: "Offense note has been added successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Add Note",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const updateNoteMutation = useMutation({
    mutationFn: async ({ id, data }: { id: string; data: any }) => {
      return apiJson(`/api/offense-notes/${id}`, "PATCH", data);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses", selectedOffense?.id, "notes"] });
      setIsNoteDialogOpen(false);
      setEditingNote(null);
      setNoteForm({
        title: "",
        content: "",
        noteType: "general",
        priority: "medium",
        tags: [],
        aiAccessible: true,
      });
      toast({
        title: "Note Updated",
        description: "Offense note has been updated successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Update Note",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  const deleteNoteMutation = useMutation({
    mutationFn: async (noteId: string) => {
      return apiJson(`/api/offense-notes/${noteId}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses", selectedOffense?.id, "notes"] });
      toast({
        title: "Note Deleted",
        description: "Offense note has been deleted successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Delete Note",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  // Delete attachment mutation
  const deleteAttachmentMutation = useMutation({
    mutationFn: async (attachmentId: string) => {
      return apiJson(`/api/note-attachments/${attachmentId}`, "DELETE");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offenses", selectedOffense?.id, "attachments"] });
      toast({
        title: "Attachment Deleted",
        description: "File has been removed successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Delete Attachment",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  // Create artifact mutation
  const createArtifactMutation = useMutation({
    mutationFn: async (artifactData: typeof newArtifact) => {
      const response = await apiRequest(`/api/offense-artifacts`, 'POST', {
        ...artifactData,
        offenseId: selectedOffense?.id,
      });
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/offense-artifacts", selectedOffense?.id] });
      setIsArtifactDialogOpen(false);
      setNewArtifact({
        artifactType: "ip_address",
        value: "",
        description: "",
        confidence: 80,
        isMalicious: false,
      });
      toast({
        title: "Artifact Added",
        description: "Digital artifact has been added successfully",
      });
    },
    onError: (error: any) => {
      toast({
        title: "Failed to Add Artifact",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    },
  });

  // Handle file upload to a note
  const handleFileUpload = async (noteId: string, files: FileList) => {
    if (!selectedOffense || !files.length) return;
    
    setUploadingNoteId(noteId);
    
    try {
      for (const file of Array.from(files)) {
        const formData = new FormData();
        formData.append('file', file);
        formData.append('description', '');
        
        // apiUpload preserves the multipart framing while attaching the selected
        // tenant centrally, so the evidence lands on the note in the workspace
        // the analyst is actually looking at.
        await apiUpload(`/api/offense-notes/${noteId}/attachments`, formData);
      }
      
      queryClient.invalidateQueries({ queryKey: ["/api/offenses", selectedOffense.id, "attachments"] });
      toast({
        title: "File(s) Uploaded",
        description: `Successfully uploaded ${files.length} file(s)`,
      });
    } catch (error: any) {
      toast({
        title: "Upload Failed",
        description: error?.message || 'Operation failed',
        variant: "destructive",
      });
    } finally {
      setUploadingNoteId(null);
    }
  };

  // Format file size for display
  const formatFileSize = (bytes: number): string => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  // Get icon for file type
  const getFileTypeIcon = (fileType: string) => {
    switch (fileType) {
      case 'screenshot':
      case 'image':
        return <Image className="h-4 w-4" />;
      case 'document':
        return <FileText className="h-4 w-4" />;
      case 'log':
        return <FileText className="h-4 w-4" />;
      case 'pcap':
        return <Network className="h-4 w-4" />;
      default:
        return <File className="h-4 w-4" />;
    }
  };

  // AI Summary generation mutation
  const generateAiSummaryMutation = useMutation({
    mutationFn: async (data: { offenseId: string; summaryType: string; aiModel?: string }) => {
      const response = await apiRequest(`/api/offenses/${data.offenseId}/ai-summary`, "POST", {
        summaryType: data.summaryType,
        aiModel: data.aiModel || "gpt-5",
      });
      return response.json();
    },
    onSuccess: (data: any) => {
      setAiSummary(data);
      setIsGeneratingAi(false);
      queryClient.invalidateQueries({ queryKey: ["/api/offenses"] });
      queryClient.invalidateQueries({ queryKey: ["/api/offenses/counts"] });
      toast({
        title: data.cached ? "AI Summary Retrieved" : "AI Summary Generated",
        description: data.cached 
          ? `Retrieved cached analysis (used ${data.cacheHitCount} times)`
          : `Generated new analysis (${data.tokensUsed} tokens, $${data.estimatedCost?.toFixed(4)} cost)`,
      });
    },
    onError: (error: any) => {
      setIsGeneratingAi(false);
      toast({
        title: "Failed to generate AI summary",
        description: error.message || "Please try again",
        variant: "destructive",
      });
    },
  });

  // Generate AI Summary function
  const generateAiSummary = (summaryType: "remediation" | "investigation" | "threat_analysis") => {
    if (!selectedOffense) return;
    
    setIsGeneratingAi(true);
    setAiSummaryType(summaryType);
    setAiSummary(null);
    
    generateAiSummaryMutation.mutate({
      offenseId: selectedOffense.id,
      summaryType,
      aiModel: "gpt-5"
    });
  };

  // Causality chain analysis for an offense
  const [chainResult, setChainResult] = useState<any>(null);
  const analyzeChainMutation = useMutation({
    mutationFn: async (offenseId: string) => {
      return apiJson(`/api/causality/offense/${offenseId}`, "POST");
    },
    onSuccess: (data: any) => {
      setChainResult(data);
      queryClient.invalidateQueries({ queryKey: ["/api/attack-paths"] });
      toast({
        title: data.chainId ? "Attack Chain Discovered" : "No Chain Found",
        description: data.chainId
          ? `${data.timeline?.length || 0} events, ${data.killChainPhases?.length || 0} kill chain phases. Root cause: ${data.rootCause?.title || "unknown"}`
          : "No correlated attack chain found for this offense",
      });
    },
    onError: (error: any) => {
      toast({ title: "Chain Analysis Failed", description: error?.message || 'Operation failed', variant: "destructive" });
    },
  });

  // Helper functions for notes
  const handleAddNote = () => {
    setEditingNote(null);
    setNoteForm({
      title: "",
      content: "",
      noteType: "general",
      priority: "medium",
      tags: [],
      aiAccessible: true,
    });
    setIsNoteDialogOpen(true);
  };

  const handleEditNote = (note: OffenseNote) => {
    setEditingNote(note);
    setNoteForm({
      title: note.title,
      content: note.content,
      noteType: note.noteType,
      priority: note.priority,
      tags: note.tags,
      aiAccessible: note.aiAccessible,
    });
    setIsNoteDialogOpen(true);
  };

  const handleSubmitNote = () => {
    if (editingNote) {
      updateNoteMutation.mutate({
        id: editingNote.id,
        data: noteForm,
      });
    } else {
      createNoteMutation.mutate(noteForm);
    }
  };

  const handleDeleteNote = (noteId: string) => {
    if (confirm("Are you sure you want to delete this note?")) {
      deleteNoteMutation.mutate(noteId);
    }
  };

  // Covers the full note-type union declared on OffenseNote. The old switch only
  // knew "investigation"/"resolution"/"escalation" — two of which aren't even valid
  // values — so six of the eight real types all rendered the same grey badge.
  const NOTE_TYPE_COLORS: Record<string, string> = {
    investigation: "bg-blue-100 text-blue-800 dark:bg-blue-950/40 dark:text-blue-300",
    analysis:      "bg-indigo-100 text-indigo-800 dark:bg-indigo-950/40 dark:text-indigo-300",
    evidence:      "bg-amber-100 text-amber-800 dark:bg-amber-950/40 dark:text-amber-300",
    action_taken:  "bg-green-100 text-green-800 dark:bg-green-950/40 dark:text-green-300",
    decision:      "bg-purple-100 text-purple-800 dark:bg-purple-950/40 dark:text-purple-300",
    communication: "bg-cyan-100 text-cyan-800 dark:bg-cyan-950/40 dark:text-cyan-300",
    technical:     "bg-muted text-foreground/80",
    general:       "bg-muted text-foreground/80",
  };

  const getNoteTypeColor = (type: string) =>
    NOTE_TYPE_COLORS[(type || "general").toLowerCase()] ??
    "bg-muted text-foreground/80";

  const getPriorityColor = (priority: string) => {
    switch (priority) {
      case "critical": return "bg-red-500";
      case "high": return "bg-orange-500";
      case "medium": return "bg-yellow-500";
      case "low": return "bg-green-500";
      default: return "bg-gray-500";
    }
  };

  // Filtering + the active-only scope now happen server-side (see the query
  // above), so this is just the current page of rows.
  const filteredOffenses = offenses;

  const getSeverityColor = (severity: string) => {
    switch ((severity || 'unknown').toLowerCase()) {
      case "critical": return "text-red-600 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900";
      case "high": return "text-orange-600 dark:text-orange-400 bg-orange-50 dark:bg-orange-950/40 border-orange-200 dark:border-orange-900";
      case "medium": return "text-yellow-600 dark:text-yellow-400 bg-yellow-50 dark:bg-yellow-950/40 border-yellow-200 dark:border-yellow-900";
      case "low": return "text-green-600 dark:text-green-400 bg-green-50 dark:bg-green-950/40 border-green-200 dark:border-green-900";
      default: return "text-muted-foreground bg-muted border-border";
    }
  };

  const getStatusColor = (status: string) => {
    switch ((status || 'unknown').toLowerCase()) {
      case "open": return "text-red-600 bg-red-50";
      case "investigating": return "text-blue-600 bg-blue-50";
      case "resolved": return "text-green-600 bg-green-50";
      case "closed": return "text-gray-600 bg-gray-50";
      case "false_positive": return "text-purple-600 bg-purple-50";
      default: return "text-gray-600 bg-gray-50";
    }
  };

  const getArtifactTypeIcon = (type: string) => {
    switch (type) {
      case "ip_address": return <Network className="h-4 w-4" />;
      case "domain": case "url": return <ExternalLink className="h-4 w-4" />;
      case "file_hash": return <FileText className="h-4 w-4" />;
      case "email": return <Database className="h-4 w-4" />;
      case "user_account": return <Users className="h-4 w-4" />;
      default: return <Target className="h-4 w-4" />;
    }
  };

  const formatTimestamp = (timestamp: string) => {
    if (!timestamp) return "—";
    const d = new Date(timestamp);
    return isNaN(d.getTime()) ? "—" : d.toLocaleString();
  };

  const openOffenseDetail = (offense: Offense) => {
    setSelectedOffense(offense);
    setIsDetailModalOpen(true);
  };

  const handleCreateOffense = () => {
    if (!newOffense.title || !newOffense.description || !newOffense.category) {
      toast({
        title: "Missing Information",
        description: "Please fill in all required fields",
        variant: "destructive",
      });
      return;
    }

    createOffenseMutation.mutate(newOffense);
  };

  const handleStatusChange = (offenseId: string, newStatus: string) => {
    // Optimistic update for immediate UI feedback
    if (selectedOffense && selectedOffense.id === offenseId) {
      setSelectedOffense({ ...selectedOffense, status: newStatus });
    }
    updateOffenseMutation.mutate({
      id: offenseId,
      data: { 
        status: newStatus,
        resolvedAt: newStatus === "resolved" || newStatus === "closed" ? new Date().toISOString() : null
      }
    }, {
      onError: () => {
        // Revert optimistic update on error
        if (selectedOffense) {
          setSelectedOffense(selectedOffense);
        }
      }
    });
  };

  // The cursor means nothing once the rows under it change: a new page, a new
  // filter, a new search. -1 again, so the next `j` starts from the top.
  useEffect(() => { setCursor(-1); }, [offensePage, debouncedSearch, statusFilter, severityFilter]);
  useEffect(() => {
    if (cursor < 0) return;
    rowRefs.current[cursor]?.scrollIntoView({ block: "nearest" });
  }, [cursor]);

  const openCursor = useCallback((idx: number) => {
    const o = offenses[idx];
    if (o) setLocation(`/offenses/${o.id}`);
  }, [offenses, setLocation]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // Never steal a keystroke from something being typed into, and never from
      // a modal — a dialog owns the keyboard while it is open.
      const t = e.target as HTMLElement | null;
      const tag = t?.tagName?.toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || t?.isContentEditable) {
        if (e.key === "Escape") (t as HTMLElement).blur();
        return;
      }
      if (isDetailModalOpen || isCreateModalOpen || isNoteDialogOpen || isArtifactDialogOpen || isLinkLogsDialogOpen || shortcutsOpen) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      const last = offenses.length - 1;
      switch (e.key) {
        case "j":
        case "ArrowDown":
          e.preventDefault();
          setCursor((i) => Math.min(last, i + 1));
          return;
        case "k":
        case "ArrowUp":
          e.preventDefault();
          setCursor((i) => Math.max(0, i - 1));
          return;
        case "Enter":
          if (cursor >= 0) { e.preventDefault(); openCursor(cursor); }
          return;
        case "a": {
          if (cursor < 0) return;
          e.preventDefault();
          const o = offenses[cursor];
          if (!o || !myUserId) return;
          if (o.status === "closed" || o.status === "false_positive") {
            toast({ title: "Frozen", description: `${o.title} is ${o.status.replace("_", " ")} — the server will not change it.` });
            return;
          }
          if (o.assignedTo === myUserId) { toast({ title: "Already yours", description: o.title }); return; }
          updateOffenseMutation.mutate({ id: o.id, data: { assignedTo: myUserId } });
          return;
        }
        case "i": {
          if (cursor < 0) return;
          e.preventDefault();
          const o = offenses[cursor];
          if (!o) return;
          if (o.status === "closed" || o.status === "false_positive") {
            toast({ title: "Frozen", description: `${o.title} is ${o.status.replace("_", " ")} — the server will not change it.` });
            return;
          }
          if (o.status !== "investigating") handleStatusChange(o.id, "investigating");
          return;
        }
        case "x": {
          if (cursor < 0) return;
          e.preventDefault();
          const o = offenses[cursor];
          if (o) toggleOffense(o.id);
          return;
        }
        case "/":
          e.preventDefault();
          searchRef.current?.focus();
          return;
        case "?":
          e.preventDefault();
          setShortcutsOpen(true);
          return;
        case "Escape":
          setCursor(-1);
          setSelectedOffenseIds(new Set());
          return;
        default:
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [offenses, cursor, myUserId, isDetailModalOpen, isCreateModalOpen, isNoteDialogOpen, isArtifactDialogOpen,
      isLinkLogsDialogOpen, shortcutsOpen, openCursor, updateOffenseMutation, toast]);

  const handleSeverityChange = (offenseId: string, newSeverity: string) => {
    // Optimistic update for immediate UI feedback
    if (selectedOffense && selectedOffense.id === offenseId) {
      setSelectedOffense({ ...selectedOffense, severity: newSeverity });
    }
    updateOffenseMutation.mutate({
      id: offenseId,
      data: { severity: newSeverity }
    }, {
      onError: () => {
        // Revert optimistic update on error
        if (selectedOffense) {
          setSelectedOffense(selectedOffense);
        }
      }
    });
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mx-auto"></div>
          <p className="mt-4 text-muted-foreground">Loading offenses...</p>
        </div>
      </div>
    );
  }

  if (offensesError) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="text-center">
          <p className="text-red-500 text-lg">Failed to load offenses. Please refresh the page.</p>
        </div>
      </div>
    );
  }

  return (
    <RoleGuard minimum="analyst" fallback="page">
      <div className="bg-background">
        {/* Header */}
        <SIEMNavigation
          title="Security Offenses" 
          icon={AlertTriangle}
          backTo="/"
        >
          <Button onClick={() => setIsCreateModalOpen(true)} data-testid="button-create-offense">
            <Plus className="h-4 w-4 mr-2" />
            Create Offense
          </Button>
        </SIEMNavigation>

        <PageContainer>
          {/* Search and Filters */}
          <Card className="mb-6">
            <CardContent className="p-6">
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="md:col-span-2">
                  <div className="relative">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <Input
                      ref={searchRef}
                      placeholder="Search by ID, title, description, or category…"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="pl-10"
                    />
                  </div>
                </div>
                <div>
                  <Select value={statusFilter} onValueChange={setStatusFilter}>
                    <SelectTrigger>
                      <SelectValue placeholder="Status" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Active</SelectItem>
                      <SelectItem value="open">Open</SelectItem>
                      <SelectItem value="investigating">Investigating</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <Select value={severityFilter} onValueChange={setSeverityFilter}>
                    <SelectTrigger>
                      <SelectValue placeholder="Severity" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Severities</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="low">Low</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Statistics Cards */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center">
                  <div className="p-2 bg-red-100 rounded-lg">
                    <AlertTriangle className="h-6 w-6 text-red-600" />
                  </div>
                  <div className="ml-4">
                    <p className="text-2xl font-bold">
                      {offenseCounts?.byStatus?.open ?? (Array.isArray(offenses) ? offenses : []).filter((o: Offense) => o.status === "open").length}
                    </p>
                    <p className="text-sm text-muted-foreground">Open Offenses</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center">
                  <div className="p-2 bg-orange-100 rounded-lg">
                    <Shield className="h-6 w-6 text-orange-600" />
                  </div>
                  <div className="ml-4">
                    <p className="text-2xl font-bold">
                      {offenseCounts?.totalArtifacts ?? (Array.isArray(offenses) ? offenses : []).reduce((sum: number, o: Offense) => sum + (o.artifactCount || 0), 0)}
                    </p>
                    <p className="text-sm text-muted-foreground">Artifacts</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center">
                  <div className="p-2 bg-blue-100 rounded-lg">
                    <Eye className="h-6 w-6 text-blue-600" />
                  </div>
                  <div className="ml-4">
                    <p className="text-2xl font-bold">
                      {offenseCounts?.byStatus?.investigating ?? (Array.isArray(offenses) ? offenses : []).filter((o: Offense) => o.status === "investigating").length}
                    </p>
                    <p className="text-sm text-muted-foreground">Investigating</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center">
                  <div className="p-2 bg-green-100 rounded-lg">
                    <CheckCircle className="h-6 w-6 text-green-600" />
                  </div>
                  <div className="ml-4">
                    <p className="text-2xl font-bold">
                      {offenseCounts?.byStatus ? (offenseCounts.byStatus.resolved + offenseCounts.byStatus.closed) : (Array.isArray(offenses) ? offenses : []).filter((o: Offense) => o.status === "resolved" || o.status === "closed").length}
                    </p>
                    <p className="text-sm text-muted-foreground">Resolved</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Offenses Table */}
          <Card>
            <CardHeader>
              <CardTitle>Active Offenses ({totalOffenses.toLocaleString()})</CardTitle>
              <CardDescription>
                Security incidents and threat detections requiring analyst attention
              </CardDescription>
            </CardHeader>
            <CardContent>
              {/* Select-all covers THIS PAGE, and says so: the list is paged
                  server-side, so "all" cannot honestly mean the whole estate. */}
              {filteredOffenses.length > 0 && (
                <div className="flex items-center gap-2 pb-3 text-sm">
                  <Checkbox
                    checked={selectedOffenseIds.size > 0 && filteredOffenses.every((o: Offense) => selectedOffenseIds.has(o.id))}
                    onCheckedChange={(v) =>
                      setSelectedOffenseIds(v ? new Set(filteredOffenses.map((o: Offense) => o.id)) : new Set())}
                    aria-label="Select every offense on this page"
                    data-testid="checkbox-select-all-offenses"
                  />
                  <span className="text-muted-foreground">
                    {selectedOffenseIds.size > 0
                      ? `${selectedOffenseIds.size} selected on this page`
                      : `Select all ${filteredOffenses.length} on this page`}
                  </span>
                </div>
              )}

              {selectedOffenseIds.size > 0 && (
                <div className="flex flex-wrap items-center gap-2 mb-4 p-3 rounded-lg border bg-muted/50" data-testid="bar-offense-bulk-actions">
                  <ListChecks className="h-4 w-4 text-muted-foreground" />
                  <span className="text-sm font-medium">{selectedOffenseIds.size} offense{selectedOffenseIds.size === 1 ? "" : "s"}</span>
                  <Button
                    size="sm" variant="outline" data-testid="button-bulk-acknowledge"
                    disabled={bulkAcknowledge.isPending}
                    onClick={() => bulkAcknowledge.mutate()}
                    title="Move these to investigating — the state that says somebody has them"
                  >
                    {bulkAcknowledge.isPending ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <Eye className="h-3 w-3 mr-1" />}
                    Acknowledge
                  </Button>
                  <Button
                    size="sm" variant="outline" data-testid="button-bulk-close"
                    disabled={bulkClose.isPending}
                    onClick={() => bulkClose.mutate()}
                    title="Close them. Each keeps its FIRST resolution time, so MTTR is not inflated by the close"
                  >
                    {bulkClose.isPending ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <CheckCircle className="h-3 w-3 mr-1" />}
                    Close
                  </Button>
                  <Select onValueChange={(v) => bulkAssign.mutate(v)} disabled={bulkAssign.isPending}>
                    <SelectTrigger className="h-8 w-[170px] text-xs" data-testid="select-bulk-assign" aria-label="Assign the selected offenses to an analyst">
                      {bulkAssign.isPending ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <UserPlus className="h-3 w-3 mr-1 shrink-0" />}
                      <SelectValue placeholder="Assign to…" />
                    </SelectTrigger>
                    <SelectContent>
                      {assignableUsers.map((u) => (
                        <SelectItem key={u.id} value={u.id}>
                          {u.firstName && u.lastName ? `${u.firstName} ${u.lastName}` : u.email ?? u.id}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button size="sm" variant="ghost" onClick={clearSelection} data-testid="button-bulk-clear">Clear</Button>
                </div>
              )}

              <div className="space-y-4">
                {filteredOffenses.map((offense: Offense, idx: number) => (
                  <div
                    key={offense.id}
                    ref={(el) => { rowRefs.current[idx] = el; }}
                    data-cursor={idx === cursor ? "true" : undefined}
                    className={`border rounded-lg p-4 hover:bg-muted cursor-pointer transition-colors${idx === cursor ? " ring-2 ring-primary bg-muted/60" : ""}`}
                    onClick={() => { setCursor(idx); openOffenseDetail(offense); }}
                  >
                    <div className="flex items-start justify-between">
                      {/* The checkbox must not open the row it is sitting on. */}
                      <div className="pr-3 pt-1" onClick={(e) => e.stopPropagation()}>
                        <Checkbox
                          checked={selectedOffenseIds.has(offense.id)}
                          onCheckedChange={() => toggleOffense(offense.id)}
                          aria-label={`Select offense ${offense.title}`}
                          data-testid={`checkbox-offense-${offense.id}`}
                        />
                      </div>
                      <div className="flex-1">
                        <div className="flex items-center gap-3 mb-2">
                          <h3 className="font-semibold text-lg">{offense.title}</h3>
                          {offense.id && (
                            <span
                              className="font-mono text-xs px-1.5 py-0.5 rounded bg-muted text-muted-foreground"
                              title={`Offense ID: ${offense.id}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                void copyText(String(offense.id)).then((copied) => toast(copied
                                  ? { title: "Offense ID copied" }
                                  : { title: "Copy failed", description: "Clipboard unavailable on this origin — copy the ID manually.", variant: "destructive" }));
                              }}
                            >
                              #{String(offense.id).slice(0, 8)}
                            </span>
                          )}
                          <Badge
                            variant="outline"
                            className={getSeverityColor(offense.severity)}
                          >
                            {(offense.severity || 'unknown').toUpperCase()}
                          </Badge>
                          <Badge
                            variant="outline"
                            className={getStatusColor(offense.status)}
                          >
                            {(offense.status || 'unknown').replace("_", " ").toUpperCase()}
                          </Badge>
                        </div>
                      
                        <p className="text-sm text-muted-foreground mb-3">
                          {offense.description}
                        </p>
                      
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                          <div>
                            <span className="font-medium">Category:</span> {offense.category}
                          </div>
                          <div>
                            <span className="font-medium">Risk Score:</span> {offense.riskScore}/100
                          </div>
                          <div>
                            <span className="font-medium">Logs:</span> {offense.logCount}
                          </div>
                          <div>
                            <span className="font-medium">Artifacts:</span> {offense.artifactCount}
                          </div>
                        </div>
                      
                        <div className="flex items-center gap-4 mt-3 text-sm text-muted-foreground">
                          <div className="flex items-center gap-1">
                            <Clock className="h-3 w-3" />
                            Created: {formatTimestamp(offense.createdAt)}
                          </div>
                          <div className="flex items-center gap-1">
                            <Clock className="h-3 w-3" />
                            Updated: {formatTimestamp(offense.lastUpdated)}
                          </div>
                        </div>
                      </div>
                    
                      <div className="flex items-center gap-2 ml-4">
                        <div className="text-right">
                          <div className="text-2xl font-bold">{offense.riskScore}</div>
                          <div className="text-xs text-muted-foreground">Risk Score</div>
                        </div>
                      
                        <div className="flex flex-col gap-1">
                          <Button
                            variant="outline"
                            size="sm"
                            aria-label={`Change status (currently ${offense.status}) of ${offense.title}`}
                            title={offense.status === "open" ? "Mark investigating" : offense.status === "investigating" ? "Mark resolved" : "Reopen"}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleStatusChange(offense.id,
                                offense.status === "open" ? "investigating" :
                                offense.status === "investigating" ? "resolved" : "open"
                              );
                            }}
                          >
                            {offense.status === "open" ? <Eye className="h-3 w-3" /> :
                             offense.status === "investigating" ? <CheckCircle className="h-3 w-3" /> :
                             <AlertCircle className="h-3 w-3" />}
                          </Button>
                          <Link href={`/offenses/${offense.id}`}>
                            <Button
                              variant="default"
                              size="sm"
                              onClick={(e) => e.stopPropagation()}
                              className="text-xs px-2"
                            >
                              Investigate
                            </Button>
                          </Link>
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              
                {filteredOffenses.length === 0 && (
                  <div className="text-center py-12">
                    <AlertTriangle className="mx-auto h-12 w-12 text-muted-foreground mb-4" />
                    <h3 className="text-lg font-medium text-foreground mb-2">
                      No Offenses Found
                    </h3>
                    <p className="text-gray-600 dark:text-gray-300 max-w-md mx-auto">
                      {searchQuery || statusFilter !== "all" || severityFilter !== "all"
                        ? "No offenses match your current filters."
                        : "Offenses are auto-created when correlation rules match, when an alert exceeds the auto-offense threshold (configurable per tenant), or when an analyst creates one manually. Ingest some logs and enable rules to see them appear here."}
                    </p>
                  </div>
                )}
              </div>

              {/* Pagination — page through the full filtered set instead of
                  loading it all (thousands of offenses stay responsive). */}
              {totalOffenses > 0 && (
                <div className="flex items-center justify-between border-t border-border pt-4 mt-4">
                  <p className="text-sm text-muted-foreground">
                    Showing {offensePage * OFFENSES_PAGE_SIZE + 1}–{Math.min((offensePage + 1) * OFFENSES_PAGE_SIZE, totalOffenses)} of {totalOffenses.toLocaleString()}
                  </p>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={offensePage === 0 || isLoading}
                      onClick={() => setOffensePage((p) => Math.max(0, p - 1))}
                    >
                      Previous
                    </Button>
                    <span className="text-sm text-muted-foreground">
                      Page {offensePage + 1} of {totalOffensePages.toLocaleString()}
                    </span>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={offensePage + 1 >= totalOffensePages || isLoading}
                      onClick={() => setOffensePage((p) => p + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Create Offense Modal */}
          <Dialog open={isCreateModalOpen} onOpenChange={setIsCreateModalOpen}>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>Create New Offense</DialogTitle>
              </DialogHeader>
              <div className="space-y-4">
                <div>
                  <label className="text-sm font-medium">Title *</label>
                  <Input
                    value={newOffense.title}
                    onChange={(e) => setNewOffense({...newOffense, title: e.target.value})}
                    placeholder="Security incident title"
                  />
                </div>
              
                <div>
                  <label className="text-sm font-medium">Description *</label>
                  <Textarea
                    value={newOffense.description}
                    onChange={(e) => setNewOffense({...newOffense, description: e.target.value})}
                    placeholder="Detailed description of the security incident"
                    rows={3}
                  />
                </div>
              
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium">Severity</label>
                    <Select 
                      value={newOffense.severity} 
                      onValueChange={(value) => setNewOffense({...newOffense, severity: value})}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="low">Low</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="critical">Critical</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                
                  <div>
                    <label className="text-sm font-medium">Category *</label>
                    <Input
                      value={newOffense.category}
                      onChange={(e) => setNewOffense({...newOffense, category: e.target.value})}
                      placeholder="e.g., malware, data_breach, unauthorized_access"
                    />
                  </div>
                </div>
              
                <div>
                  <label className="text-sm font-medium">Source</label>
                  <Input
                    value={newOffense.source}
                    onChange={(e) => setNewOffense({...newOffense, source: e.target.value})}
                    placeholder="Detection source (e.g., SIEM, IDS, Manual)"
                  />
                </div>
              
                <div>
                  <label className="text-sm font-medium">Impact Assessment</label>
                  <Textarea
                    value={newOffense.impactAssessment}
                    onChange={(e) => setNewOffense({...newOffense, impactAssessment: e.target.value})}
                    placeholder="Assessment of potential impact and affected systems"
                    rows={2}
                  />
                </div>
              
                <div className="flex justify-end gap-2 pt-4">
                  <Button 
                    variant="outline" 
                    onClick={() => setIsCreateModalOpen(false)}
                  >
                    Cancel
                  </Button>
                  <Button 
                    onClick={handleCreateOffense}
                    disabled={createOffenseMutation.isPending}
                  >
                    {createOffenseMutation.isPending ? "Creating..." : "Create Offense"}
                  </Button>
                </div>
              </div>
            </DialogContent>
          </Dialog>

          {/* Offense Detail Modal */}
          <Dialog open={isDetailModalOpen} onOpenChange={setIsDetailModalOpen}>
            <DialogContent className="max-w-6xl max-h-[90vh] overflow-y-auto">
              <DialogHeader>
                <div className="flex items-center justify-between">
                  <DialogTitle className="flex items-center gap-2">
                    <AlertTriangle className="h-5 w-5" />
                    {selectedOffense?.title}
                  </DialogTitle>
                  {selectedOffense && (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        const url = `/api/offenses/${selectedOffense.id}/export`;
                        window.open(url, "_blank");
                      }}
                      data-testid="btn-export-offense"
                    >
                      <Download className="h-4 w-4 mr-2" />
                      Export Report
                    </Button>
                  )}
                </div>
              </DialogHeader>
              {selectedOffense && (
                <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
                  <TabsList className="flex w-full overflow-x-auto">
                    <TabsTrigger value="timeline" className="flex items-center gap-2">
                      <Clock className="h-4 w-4" />
                      Timeline
                    </TabsTrigger>
                    <TabsTrigger value="overview">Overview</TabsTrigger>
                    <TabsTrigger value="artifacts">Artifacts ({selectedOffense.artifactCount})</TabsTrigger>
                    <TabsTrigger value="logs">Logs ({selectedOffense.logCount})</TabsTrigger>
                    <TabsTrigger value="notes">Notes ({offenseNotes?.length || 0})</TabsTrigger>
                    <TabsTrigger value="ai-summary" className="flex items-center gap-2">
                      <Brain className="h-4 w-4" />
                      AI
                    </TabsTrigger>
                    <TabsTrigger value="chain" className="flex items-center gap-2">
                      <GitBranch className="h-4 w-4" />
                      Chain
                    </TabsTrigger>
                    <TabsTrigger value="kill-chain" className="flex items-center gap-2">
                      <Target className="h-4 w-4" />
                      Kill Chain
                    </TabsTrigger>
                  </TabsList>

                  {/* UNIFIED TIMELINE — the single pane of glass */}
                  <TabsContent value="timeline" className="space-y-4">
                    <UnifiedTimeline offenseId={selectedOffense.id} />
                  </TabsContent>

                  {/* LIVE KILL CHAIN — full MITRE progression incl. endpoint data */}
                  <TabsContent value="kill-chain" className="space-y-4">
                    <OffenseKillChain offenseId={selectedOffense.id} />
                  </TabsContent>

                  <TabsContent value="overview" className="space-y-6">
                    <div className="grid grid-cols-2 gap-6">
                      <div className="space-y-4">
                        <div>
                          <label className="text-sm font-medium">Status</label>
                          <div className="flex items-center gap-2">
                            <Badge className={getStatusColor(selectedOffense.status)}>
                              {(selectedOffense.status || 'unknown').replace("_", " ").toUpperCase()}
                            </Badge>
                            <Select
                              value={selectedOffense.status}
                              onValueChange={(value) => handleStatusChange(selectedOffense.id, value)}
                              disabled={updateOffenseMutation.isPending}
                            >
                              <SelectTrigger className="w-32" data-testid="select-status">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="open">Open</SelectItem>
                                <SelectItem value="investigating">Investigating</SelectItem>
                                <SelectItem value="resolved">Resolved</SelectItem>
                                <SelectItem value="closed">Closed</SelectItem>
                                <SelectItem value="false_positive">False Positive</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                        </div>
                      
                        <div>
                          <label className="text-sm font-medium">Severity</label>
                          <div className="flex items-center gap-2">
                            <Badge className={getSeverityColor(selectedOffense.severity)}>
                              {(selectedOffense.severity || 'unknown').toUpperCase()}
                            </Badge>
                            <Select
                              value={selectedOffense.severity}
                              onValueChange={(value) => handleSeverityChange(selectedOffense.id, value)}
                              disabled={updateOffenseMutation.isPending}
                            >
                              <SelectTrigger className="w-32" data-testid="select-severity">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="low">Low</SelectItem>
                                <SelectItem value="medium">Medium</SelectItem>
                                <SelectItem value="high">High</SelectItem>
                                <SelectItem value="critical">Critical</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                        </div>
                      
                        <div>
                          <label className="text-sm font-medium">Category</label>
                          <p>{selectedOffense.category}</p>
                        </div>
                      
                        <div>
                          <label className="text-sm font-medium">Source</label>
                          <p>{selectedOffense.source}</p>
                        </div>
                      </div>
                    
                      <div className="space-y-4">
                        <div>
                          <label className="text-sm font-medium">Risk Score</label>
                          <div className="text-3xl font-bold">{selectedOffense.riskScore}/100</div>
                        </div>
                      
                        <div>
                          <label className="text-sm font-medium">First Seen</label>
                          <p>{formatTimestamp(selectedOffense.firstSeen)}</p>
                        </div>
                      
                        <div>
                          <label className="text-sm font-medium">Last Updated</label>
                          <p>{formatTimestamp(selectedOffense.lastUpdated)}</p>
                        </div>
                      
                        {selectedOffense.resolvedAt && (
                          <div>
                            <label className="text-sm font-medium">Resolved At</label>
                            <p>{formatTimestamp(selectedOffense.resolvedAt)}</p>
                          </div>
                        )}
                      </div>
                    </div>
                  
                    <div>
                      <label className="text-sm font-medium">Description</label>
                      <p className="text-sm text-muted-foreground mt-1">{selectedOffense.description}</p>
                    </div>
                  
                    {selectedOffense.impactAssessment && (
                      <div>
                        <label className="text-sm font-medium">Impact Assessment</label>
                        <p className="text-sm text-muted-foreground mt-1">{selectedOffense.impactAssessment}</p>
                      </div>
                    )}
                  
                    {selectedOffense.mispTags && selectedOffense.mispTags.length > 0 && (
                      <div>
                        <label className="text-sm font-medium">MISP Tags</label>
                        <div className="flex flex-wrap gap-2 mt-1">
                          {selectedOffense.mispTags.map((tag) => (
                            <Badge key={tag} variant="outline">{tag}</Badge>
                          ))}
                        </div>
                      </div>
                    )}
                  
                    <div className="grid grid-cols-3 gap-4">
                      <Card>
                        <CardContent className="p-4 text-center">
                          <p className="text-2xl font-bold">{selectedOffense.logCount}</p>
                          <p className="text-sm text-muted-foreground">Associated Logs</p>
                        </CardContent>
                      </Card>
                      <Card>
                        <CardContent className="p-4 text-center">
                          <p className="text-2xl font-bold">{selectedOffense.artifactCount}</p>
                          <p className="text-sm text-muted-foreground">Digital Artifacts</p>
                        </CardContent>
                      </Card>
                      <Card>
                        <CardContent className="p-4 text-center">
                          <p className="text-2xl font-bold">{selectedOffense.iocCount}</p>
                          <p className="text-sm text-muted-foreground">IOCs</p>
                        </CardContent>
                      </Card>
                    </div>
                  </TabsContent>

                  <TabsContent value="artifacts" className="space-y-4">
                    <div className="flex justify-between items-center">
                      <h3 className="text-lg font-medium">Digital Artifacts</h3>
                      <Button size="sm" onClick={() => setIsArtifactDialogOpen(true)} data-testid="button-add-artifact">
                        <Plus className="h-4 w-4 mr-2" />
                        Add Artifact
                      </Button>
                    </div>
                  
                    <div className="space-y-3">
                      {Array.isArray(offenseArtifacts) && offenseArtifacts.map((artifact: OffenseArtifact) => (
                        <div key={artifact.id} className="border rounded-lg p-4">
                          <div className="flex items-start justify-between">
                            <div className="flex items-center gap-3">
                              {getArtifactTypeIcon(artifact.artifactType)}
                              <div>
                                <div className="font-medium">{artifact.value}</div>
                                <div className="text-sm text-muted-foreground">
                                  {artifact.artifactType.replace("_", " ")} • Confidence: {artifact.confidence}%
                                </div>
                                {artifact.description && (
                                  <div className="text-sm text-muted-foreground mt-1">
                                    {artifact.description}
                                  </div>
                                )}
                              </div>
                            </div>
                            <div className="flex items-center gap-2">
                              {artifact.isMalicious && (
                                <Badge variant="destructive">Malicious</Badge>
                              )}
                              {artifact.threatIntelMatch && (
                                <Badge variant="outline">Threat Intel Match</Badge>
                              )}
                            </div>
                          </div>
                        </div>
                      ))}
                    
                      {artifactsError && (
                        <div className="text-center py-8">
                          <AlertTriangle className="mx-auto h-8 w-8 text-red-400 mb-2" />
                          <p className="text-sm text-muted-foreground">Failed to load artifacts. Please try again.</p>
                        </div>
                      )}
                      {!artifactsError && (!offenseArtifacts || offenseArtifacts.length === 0) && (
                        <div className="text-center py-8">
                          <Target className="mx-auto h-8 w-8 text-muted-foreground mb-2" />
                          <p className="text-sm text-muted-foreground">No artifacts found for this offense</p>
                        </div>
                      )}
                    </div>
                  </TabsContent>

                  <TabsContent value="logs" className="space-y-4">
                    <div className="flex justify-between items-center">
                      <h3 className="text-lg font-medium">Associated Logs</h3>
                      <Button size="sm" onClick={() => setIsLinkLogsDialogOpen(true)} data-testid="button-link-logs">
                        <Link2 className="h-4 w-4 mr-2" />
                        Link Logs
                      </Button>
                    </div>
                  
                    <div className="space-y-3">
                      {Array.isArray(offenseLogs) && offenseLogs.map((log: LogEntry) => (
                        <div key={log.id} className="border rounded-lg p-4">
                          <div className="flex items-start justify-between mb-2">
                            <div className="flex items-center gap-3">
                              <Badge variant="outline">{(log.level || 'info').toUpperCase()}</Badge>
                              <Badge variant="secondary">{log.category}</Badge>
                              <span className="text-sm text-muted-foreground">
                                {formatTimestamp(log.timestamp)}
                              </span>
                            </div>
                            {log.threatScore && (
                              <Badge variant="outline">Threat: {log.threatScore}%</Badge>
                            )}
                          </div>
                          <p className="text-sm font-mono bg-muted p-2 rounded">
                            {log.message}
                          </p>
                          <div className="text-sm text-muted-foreground mt-2">
                            Source: {log.source}
                          </div>
                        </div>
                      ))}
                    
                      {(!offenseLogs || offenseLogs.length === 0) && (
                        <div className="text-center py-8">
                          <FileText className="mx-auto h-8 w-8 text-muted-foreground mb-2" />
                          <p className="text-sm text-muted-foreground">No logs associated with this offense</p>
                        </div>
                      )}

                      {/* Page through all linked logs rather than truncating. */}
                      {totalOffenseLogs > OFFENSE_LOGS_PAGE_SIZE && (
                        <div className="flex items-center justify-between border-t pt-3 mt-3">
                          <p className="text-xs text-muted-foreground">
                            Showing {offenseLogPage * OFFENSE_LOGS_PAGE_SIZE + 1}–{Math.min((offenseLogPage + 1) * OFFENSE_LOGS_PAGE_SIZE, totalOffenseLogs)} of {totalOffenseLogs.toLocaleString()}
                          </p>
                          <div className="flex items-center gap-2">
                            <Button variant="outline" size="sm" disabled={offenseLogPage === 0}
                              onClick={() => setOffenseLogPage((p) => Math.max(0, p - 1))}>Previous</Button>
                            <span className="text-xs text-muted-foreground">
                              Page {offenseLogPage + 1} of {totalOffenseLogPages.toLocaleString()}
                            </span>
                            <Button variant="outline" size="sm" disabled={offenseLogPage + 1 >= totalOffenseLogPages}
                              onClick={() => setOffenseLogPage((p) => p + 1)}>Next</Button>
                          </div>
                        </div>
                      )}
                    </div>
                  </TabsContent>

                  <TabsContent value="notes" className="space-y-4">
                    <div className="flex justify-between items-center">
                      <h3 className="text-lg font-medium">Case Management Notes</h3>
                      <Button size="sm" onClick={handleAddNote} data-testid="button-add-note">
                        <Plus className="h-4 w-4 mr-2" />
                        Add Note
                      </Button>
                    </div>
                  
                    <div className="space-y-3">
                      {Array.isArray(offenseNotes) && offenseNotes.length > 0 ? (
                        offenseNotes.map((note: OffenseNote) => (
                          <div key={note.id} className="border rounded-lg p-4" data-testid={`note-card-${note.id}`}>
                            <div className="flex items-start justify-between mb-3">
                              <div className="flex items-center gap-3">
                                <div className="flex items-center gap-2">
                                  <div className={`w-3 h-3 rounded-full ${getPriorityColor(note.priority)}`}></div>
                                  <Badge className={getNoteTypeColor(note.noteType)} data-testid={`badge-note-type-${note.noteType}`}>
                                    {(note.noteType || 'note').replace("_", " ").toUpperCase()}
                                  </Badge>
                                </div>
                                <span className="text-sm text-muted-foreground">
                                  {formatTimestamp(note.createdAt)}
                                </span>
                                {note.aiAccessible && (
                                  <Badge variant="outline" className="text-xs" data-testid="badge-ai-accessible">
                                    🤖 AI Accessible
                                  </Badge>
                                )}
                              </div>
                              <div className="flex items-center gap-2">
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => handleEditNote(note)}
                                  data-testid={`button-edit-note-${note.id}`}
                                  aria-label="Edit note"
                                  title="Edit note"
                                >
                                  <Pencil className="h-3 w-3" />
                                </Button>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => handleDeleteNote(note.id)}
                                  className="text-red-600 hover:text-red-700"
                                  data-testid={`button-delete-note-${note.id}`}
                                  aria-label="Delete note"
                                  title="Delete note"
                                >
                                  <Trash2 className="h-3 w-3" />
                                </Button>
                              </div>
                            </div>
                          
                            <h4 className="font-semibold mb-2" data-testid={`text-note-title-${note.id}`}>{note.title}</h4>
                            <p className="text-sm text-muted-foreground whitespace-pre-wrap mb-3" data-testid={`text-note-content-${note.id}`}>
                              {note.content}
                            </p>
                          
                            {note.tags && note.tags.length > 0 && (
                              <div className="flex flex-wrap gap-1">
                                {note.tags.map((tag) => (
                                  <Badge key={tag} variant="secondary" className="text-xs" data-testid={`tag-${tag}`}>
                                    #{tag}
                                  </Badge>
                                ))}
                              </div>
                            )}

                            {/* Attachments Section */}
                            <div className="mt-3 pt-3 border-t">
                              <div className="flex items-center justify-between mb-2">
                                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                                  <Paperclip className="h-4 w-4" />
                                  <span>Attachments ({getAttachmentsForNote(note.id).length})</span>
                                </div>
                                <label className="cursor-pointer">
                                  <input
                                    type="file"
                                    multiple
                                    className="hidden"
                                    accept="image/*,.pdf,.doc,.docx,.xls,.xlsx,.txt,.csv,.json,.log,.pcap,.zip"
                                    onChange={(e) => e.target.files && handleFileUpload(note.id, e.target.files)}
                                    data-testid={`input-upload-file-${note.id}`}
                                  />
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    disabled={uploadingNoteId === note.id}
                                    asChild
                                  >
                                    <span>
                                      {uploadingNoteId === note.id ? (
                                        <Loader2 className="h-3 w-3 mr-1 animate-spin" />
                                      ) : (
                                        <Upload className="h-3 w-3 mr-1" />
                                      )}
                                      Upload
                                    </span>
                                  </Button>
                                </label>
                              </div>
                            
                              {getAttachmentsForNote(note.id).length > 0 && (
                                <div className="space-y-2">
                                  {getAttachmentsForNote(note.id).map((attachment: NoteAttachment) => (
                                    <div
                                      key={attachment.id}
                                      className="flex items-center justify-between p-2 bg-muted rounded-lg"
                                      data-testid={`attachment-${attachment.id}`}
                                    >
                                      <div className="flex items-center gap-2 flex-1 min-w-0">
                                        {getFileTypeIcon(attachment.fileType)}
                                        <div className="flex-1 min-w-0">
                                          <p className="text-sm font-medium truncate">{attachment.originalName}</p>
                                          <p className="text-xs text-muted-foreground">
                                            {formatFileSize(attachment.fileSize)} • {attachment.fileType}
                                          </p>
                                        </div>
                                      </div>
                                      <div className="flex items-center gap-1">
                                        <a
                                          href={`/api/note-attachments/${attachment.id}/download`}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="p-1 hover:bg-gray-200 dark:hover:bg-gray-700 rounded"
                                          data-testid={`button-download-${attachment.id}`}
                                        >
                                          <Download className="h-4 w-4" />
                                        </a>
                                        <button
                                          onClick={() => deleteAttachmentMutation.mutate(attachment.id)}
                                          className="p-1 hover:bg-red-100 dark:hover:bg-red-900 rounded text-red-600"
                                          aria-label={`Delete attachment ${attachment.id}`}
                                          data-testid={`button-delete-attachment-${attachment.id}`}
                                        >
                                          <X className="h-4 w-4" />
                                        </button>
                                      </div>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          
                            {note.editedBy && note.updatedAt && (
                              <div className="text-xs text-muted-foreground mt-2 border-t pt-2">
                                Last edited {formatTimestamp(note.updatedAt)}
                              </div>
                            )}
                          </div>
                        ))
                      ) : (
                        <div className="text-center py-8 text-muted-foreground" data-testid="text-no-notes">
                          <FileText className="h-8 w-8 mx-auto mb-2 opacity-50" />
                          <p>No notes added yet</p>
                          <p className="text-sm">Add notes to track investigation progress and findings</p>
                        </div>
                      )}
                    </div>
                  </TabsContent>

                  <TabsContent value="ai-summary" className="space-y-4">
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="text-lg font-medium">AI Analysis & Recommendations</h3>
                      <div className="flex items-center gap-2">
                        <Select value={aiSummaryType} onValueChange={(value) => setAiSummaryType(value as any)}>
                          <SelectTrigger className="w-48">
                            <SelectValue placeholder="Select analysis type" />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="remediation">Remediation Guide</SelectItem>
                            <SelectItem value="investigation">Investigation Plan</SelectItem>
                            <SelectItem value="threat_analysis">Threat Analysis</SelectItem>
                          </SelectContent>
                        </Select>
                        <Button 
                          onClick={() => generateAiSummary(aiSummaryType)}
                          disabled={isGeneratingAi}
                          size="sm"
                          data-testid="button-generate-ai-summary"
                        >
                          {isGeneratingAi ? (
                            <>
                              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                              Generating...
                            </>
                          ) : (
                            <>
                              <Brain className="h-4 w-4 mr-2" />
                              Generate Analysis
                            </>
                          )}
                        </Button>
                      </div>
                    </div>

                    {aiSummary ? (
                      <div className="space-y-4">
                        {aiSummary.cached && (
                          <div className="bg-blue-50 border border-blue-200 rounded-lg p-3">
                            <div className="flex items-center gap-2 text-blue-700 text-sm font-medium mb-1">
                              <TrendingUp className="h-4 w-4" />
                              Cached Result (Cost Optimized)
                            </div>
                            <p className="text-blue-600 text-sm">
                              This analysis was retrieved from cache (accessed {aiSummary.cacheHitCount} times). 
                              Generated on {aiSummary.generatedAt && !isNaN(new Date(aiSummary.generatedAt).getTime()) ? new Date(aiSummary.generatedAt).toLocaleDateString() : "—"}.
                            </p>
                          </div>
                        )}

                        <div className="bg-muted/50 border rounded-lg p-6" data-testid="ai-summary-content">
                          <div className="prose prose-sm dark:prose-invert max-w-none">
                            <div className="whitespace-pre-wrap text-foreground">{aiSummary.summary}</div>
                          </div>
                        </div>

                        {!aiSummary.cached && (
                          <div className="grid grid-cols-3 gap-4 text-sm text-muted-foreground">
                            <div className="flex items-center gap-2">
                              <Brain className="h-4 w-4" />
                              Confidence: {((aiSummary.confidence ?? 0) * 100).toFixed(1)}%
                            </div>
                            <div className="flex items-center gap-2">
                              <FileText className="h-4 w-4" />
                              Tokens: {aiSummary.tokensUsed}
                            </div>
                            <div className="flex items-center gap-2">
                              <DollarSign className="h-4 w-4" />
                              Cost: ${aiSummary.estimatedCost?.toFixed(4)}
                            </div>
                          </div>
                        )}

                        <div className="flex gap-2">
                          <Button 
                            variant="outline" 
                            size="sm"
                            onClick={() => generateAiSummary(aiSummaryType)}
                            disabled={isGeneratingAi}
                            data-testid="button-regenerate-ai"
                          >
                            <RefreshCw className="h-4 w-4 mr-2" />
                            Regenerate
                          </Button>
                        </div>
                      </div>
                    ) : (
                      <div className="text-center py-12 text-muted-foreground" data-testid="ai-summary-empty">
                        <Brain className="h-12 w-12 mx-auto mb-4 opacity-50" />
                        <p className="text-lg font-medium mb-2">AI Analysis Ready</p>
                        <p className="max-w-md mx-auto">
                          Generate comprehensive AI-powered analysis and recommendations for this offense. 
                          Our AI will analyze the threat data and provide actionable insights.
                        </p>
                      </div>
                    )}
                  </TabsContent>

                  <TabsContent value="chain" className="space-y-4">
                    <Card>
                      <CardHeader>
                        <div className="flex items-center justify-between">
                          <CardTitle className="text-base">Causality Chain Analysis</CardTitle>
                          <Button
                            size="sm"
                            onClick={() => analyzeChainMutation.mutate(selectedOffense.id)}
                            disabled={analyzeChainMutation.isPending}
                          >
                            {analyzeChainMutation.isPending ? (
                              <><Loader2 className="h-4 w-4 animate-spin mr-1" /> Analyzing...</>
                            ) : (
                              <><GitBranch className="h-4 w-4 mr-1" /> Analyze Chain</>
                            )}
                          </Button>
                        </div>
                      </CardHeader>
                      <CardContent>
                        {chainResult ? (
                          <div className="space-y-4">
                            {chainResult.rootCause && (
                              <div className="border rounded-lg p-3 bg-red-50 dark:bg-red-950">
                                <p className="text-sm font-semibold text-red-700 dark:text-red-300">Root Cause</p>
                                <p className="text-sm">{chainResult.rootCause.title}</p>
                                <p className="text-xs text-muted-foreground mt-1">
                                  {chainResult.rootCause.mitreTactic} • {chainResult.rootCause.timestamp && !isNaN(new Date(chainResult.rootCause.timestamp).getTime()) ? new Date(chainResult.rootCause.timestamp).toLocaleString() : "—"} • {chainResult.rootCause.sourceIp || "N/A"}
                                </p>
                              </div>
                            )}
                            {chainResult.killChainPhases?.length > 0 && (
                              <div>
                                <p className="text-sm font-medium mb-2">Kill Chain Coverage</p>
                                <div className="flex flex-wrap gap-1">
                                  {chainResult.killChainPhases.map((p: string) => (
                                    <Badge key={p} variant="outline" className="text-xs">{p}</Badge>
                                  ))}
                                </div>
                              </div>
                            )}
                            {chainResult.attackZone?.length > 0 && (
                              <div>
                                <p className="text-sm font-medium mb-2">Attack Zone ({chainResult.attackZone.length} entities)</p>
                                <div className="flex flex-wrap gap-1">
                                  {chainResult.attackZone.map((e: string) => (
                                    <Badge key={e} variant="secondary" className="text-xs font-mono">{e}</Badge>
                                  ))}
                                </div>
                              </div>
                            )}
                            {chainResult.timeline?.length > 0 && (
                              <div>
                                <p className="text-sm font-medium mb-2">Timeline ({chainResult.timeline.length} events)</p>
                                <div className="max-h-60 overflow-y-auto space-y-1">
                                  {chainResult.timeline.map((evt: any) => (
                                    <div key={evt.id ?? `${evt.timestamp}-${evt.title}`} className="flex items-start gap-2 text-xs border-l-2 border-muted pl-2 py-1">
                                      <Badge variant={evt.severity === "critical" ? "destructive" : "outline"} className="text-[10px] shrink-0">{evt.severity}</Badge>
                                      <div>
                                        <span className="font-medium">{evt.title}</span>
                                        <span className="text-muted-foreground ml-2">{evt.mitreTactic}</span>
                                        <p className="text-muted-foreground">{evt.timestamp && !isNaN(new Date(evt.timestamp).getTime()) ? new Date(evt.timestamp).toLocaleString() : "—"} • {evt.sourceIp || ""}</p>
                                      </div>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}
                            {chainResult.confidence > 0 && (
                              <p className="text-xs text-muted-foreground">Confidence: {Math.round(chainResult.confidence * 100)}%</p>
                            )}
                          </div>
                        ) : (
                          <div className="text-center py-8 text-muted-foreground">
                            <GitBranch className="h-8 w-8 mx-auto mb-2" />
                            <p>Click "Analyze Chain" to discover correlated attack events</p>
                            <p className="text-xs mt-1">Correlates alerts, BLADE anomalies, and logs by shared entities</p>
                          </div>
                        )}
                      </CardContent>
                    </Card>
                  </TabsContent>
                </Tabs>
              )}
            </DialogContent>
          </Dialog>

          {/* Note Dialog */}
          <Dialog open={isNoteDialogOpen} onOpenChange={setIsNoteDialogOpen}>
            <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
              <DialogHeader>
                <DialogTitle data-testid="dialog-note-title">
                  {editingNote ? "Edit Note" : "Add New Note"}
                </DialogTitle>
              </DialogHeader>
            
              <div className="space-y-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Title</label>
                  <Input
                    value={noteForm.title}
                    onChange={(e) => setNoteForm(prev => ({ ...prev, title: e.target.value }))}
                    placeholder="Enter note title..."
                    data-testid="input-note-title"
                  />
                </div>
              
                <div className="space-y-2">
                  <label className="text-sm font-medium">Content</label>
                  <Textarea
                    value={noteForm.content}
                    onChange={(e) => setNoteForm(prev => ({ ...prev, content: e.target.value }))}
                    placeholder="Enter note content..."
                    className="min-h-[120px]"
                    data-testid="input-note-content"
                  />
                </div>
              
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Type</label>
                    <Select
                      value={noteForm.noteType}
                      onValueChange={(value: any) => setNoteForm(prev => ({ ...prev, noteType: value }))}
                    >
                      <SelectTrigger data-testid="select-note-type">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="general">General</SelectItem>
                        <SelectItem value="investigation">Investigation</SelectItem>
                        <SelectItem value="analysis">Analysis</SelectItem>
                        <SelectItem value="evidence">Evidence</SelectItem>
                        <SelectItem value="action_taken">Action Taken</SelectItem>
                        <SelectItem value="decision">Decision</SelectItem>
                        <SelectItem value="communication">Communication</SelectItem>
                        <SelectItem value="technical">Technical</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Priority</label>
                    <Select
                      value={noteForm.priority}
                      onValueChange={(value: any) => setNoteForm(prev => ({ ...prev, priority: value }))}
                    >
                      <SelectTrigger data-testid="select-note-priority">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="low">Low</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="critical">Critical</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              
                <div className="space-y-2">
                  <label className="text-sm font-medium">Tags (comma-separated)</label>
                  <Input
                    value={noteForm.tags.join(", ")}
                    onChange={(e) => setNoteForm(prev => ({ 
                      ...prev, 
                      tags: e.target.value.split(",").map(tag => tag.trim()).filter(Boolean)
                    }))}
                    placeholder="investigation, incident-response, escalated..."
                    data-testid="input-note-tags"
                  />
                </div>
              
                <div className="flex items-center space-x-2">
                  <input
                    type="checkbox"
                    id="aiAccessible"
                    checked={noteForm.aiAccessible}
                    onChange={(e) => setNoteForm(prev => ({ ...prev, aiAccessible: e.target.checked }))}
                    data-testid="checkbox-ai-accessible"
                  />
                  <label htmlFor="aiAccessible" className="text-sm">
                    Allow AI access to this note for learning and pattern recognition
                  </label>
                </div>
              
                <div className="flex justify-end gap-3 pt-4">
                  <Button 
                    variant="outline" 
                    onClick={() => setIsNoteDialogOpen(false)}
                    data-testid="button-cancel-note"
                  >
                    Cancel
                  </Button>
                  <Button 
                    onClick={handleSubmitNote}
                    disabled={!noteForm.title.trim() || !noteForm.content.trim() || createNoteMutation.isPending || updateNoteMutation.isPending}
                    data-testid="button-save-note"
                  >
                    {createNoteMutation.isPending || updateNoteMutation.isPending ? "Saving..." : editingNote ? "Update Note" : "Add Note"}
                  </Button>
                </div>
              </div>
            </DialogContent>
          </Dialog>

          {/* Add Artifact Dialog */}
          <Dialog open={isArtifactDialogOpen} onOpenChange={setIsArtifactDialogOpen}>
            <DialogContent className="max-w-md">
              <DialogHeader>
                <DialogTitle>Add Digital Artifact</DialogTitle>
                <DialogDescription>
                  Add a new artifact (IP, domain, hash, URL, etc.) to this offense
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Artifact Type</label>
                  <Select
                    value={newArtifact.artifactType}
                    onValueChange={(value) => setNewArtifact(prev => ({ ...prev, artifactType: value }))}
                  >
                    <SelectTrigger data-testid="select-artifact-type">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ip_address">IP Address</SelectItem>
                      <SelectItem value="domain">Domain</SelectItem>
                      <SelectItem value="url">URL</SelectItem>
                      <SelectItem value="hash_md5">Hash (MD5)</SelectItem>
                      <SelectItem value="hash_sha1">Hash (SHA1)</SelectItem>
                      <SelectItem value="hash_sha256">Hash (SHA256)</SelectItem>
                      <SelectItem value="email">Email Address</SelectItem>
                      <SelectItem value="file_name">File Name</SelectItem>
                      <SelectItem value="user_agent">User Agent</SelectItem>
                      <SelectItem value="registry_key">Registry Key</SelectItem>
                      <SelectItem value="process">Process</SelectItem>
                      <SelectItem value="port">Port</SelectItem>
                      <SelectItem value="other">Other</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Value *</label>
                  <Input
                    value={newArtifact.value}
                    onChange={(e) => setNewArtifact(prev => ({ ...prev, value: e.target.value }))}
                    placeholder="Enter artifact value (e.g., 192.168.1.1)"
                    data-testid="input-artifact-value"
                  />
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Description</label>
                  <Textarea
                    value={newArtifact.description}
                    onChange={(e) => setNewArtifact(prev => ({ ...prev, description: e.target.value }))}
                    placeholder="Additional context about this artifact"
                    data-testid="input-artifact-description"
                  />
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Confidence ({newArtifact.confidence}%)</label>
                  <Slider
                    value={[newArtifact.confidence]}
                    onValueChange={([value]) => setNewArtifact(prev => ({ ...prev, confidence: value }))}
                    max={100}
                    min={0}
                    step={5}
                    data-testid="slider-artifact-confidence"
                  />
                </div>

                <div className="flex items-center space-x-2">
                  <input
                    type="checkbox"
                    id="isMalicious"
                    checked={newArtifact.isMalicious}
                    onChange={(e) => setNewArtifact(prev => ({ ...prev, isMalicious: e.target.checked }))}
                    data-testid="checkbox-is-malicious"
                  />
                  <label htmlFor="isMalicious" className="text-sm">
                    Mark as malicious
                  </label>
                </div>

                <div className="flex justify-end gap-3 pt-4">
                  <Button 
                    variant="outline" 
                    onClick={() => setIsArtifactDialogOpen(false)}
                    data-testid="button-cancel-artifact"
                  >
                    Cancel
                  </Button>
                  <Button 
                    onClick={() => createArtifactMutation.mutate(newArtifact)}
                    disabled={!newArtifact.value.trim() || createArtifactMutation.isPending}
                    data-testid="button-save-artifact"
                  >
                    {createArtifactMutation.isPending ? "Adding..." : "Add Artifact"}
                  </Button>
                </div>
              </div>
            </DialogContent>
          </Dialog>

          {/* Link Logs Dialog */}
          <Dialog open={isLinkLogsDialogOpen} onOpenChange={setIsLinkLogsDialogOpen}>
            <DialogContent className="max-w-lg">
              <DialogHeader>
                <DialogTitle>Link Logs to Offense</DialogTitle>
                <DialogDescription>
                  Log linking allows you to associate existing log entries with this offense.
                  Use the Log Search feature to find relevant logs, then link them here.
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 py-4">
                <div className="bg-muted p-4 rounded-lg">
                  <h4 className="font-medium mb-2">How to Link Logs:</h4>
                  <ol className="text-sm text-muted-foreground space-y-2 list-decimal list-inside">
                    <li>Go to the Log Search page from the main navigation</li>
                    <li>Search for relevant logs using keywords, time range, or source filters</li>
                    <li>Select the logs you want to link</li>
                    <li>Use the "Link to Offense" action and select this offense</li>
                  </ol>
                </div>
              
                <div className="text-center py-4">
                  <Link2 className="mx-auto h-12 w-12 text-muted-foreground mb-2" />
                  <p className="text-sm text-muted-foreground">
                    Currently linked: <span className="font-medium">{totalOffenseLogs.toLocaleString()}</span> logs
                  </p>
                </div>
              
                <div className="flex justify-end gap-3">
                  <Button 
                    variant="outline" 
                    onClick={() => setIsLinkLogsDialogOpen(false)}
                    data-testid="button-close-link-logs"
                  >
                    Close
                  </Button>
                </div>
              </div>
            </DialogContent>
          </Dialog>
        </PageContainer>
        <ShortcutsDialog
          open={shortcutsOpen}
          onClose={() => setShortcutsOpen(false)}
          shortcuts={OFFENSE_QUEUE_SHORTCUTS}
        />
      </div>
    </RoleGuard>
  );
}